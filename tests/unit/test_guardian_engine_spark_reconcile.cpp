// test_guardian_engine_spark_reconcile.cpp - GuardianEngine's rung-7 reconcile
// op: the mutual-exclusion invariant between the spark and legacy IGuard
// detection paths. Tested against a REAL SparkEngine with a fake mechanism
// (Sol's rev-1 review resolution: this is the right vehicle, not a separate
// fake-backend injection seam - it exercises wire_spark_engine's real
// register_consumer/arm/disarm calls, not a shortcut around them).

#include <yuzu/agent/guardian_engine.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp> // sha256_file (#4045: the expected baseline hashes)

#include "guaranteed_state.pb.h"
#include "guardian_arm_ack.hpp" // kWedgeSuppressMaxDecisions (#5459: the held-generation valve test)
#include "guardian_emit_seq.hpp" // GuardianEmitSeqSource (UP-14: one sequence across both emit paths)
#include "guardian_legacy_sink_executor.hpp" // LegacySendOutcome (the legacy EventSink's return type)
#include "guardian_baseline_heartbeat.hpp" // emit_guardian_baseline_persist_heartbeat_tags (#4045)
#include "guardian_baseline_persister.hpp" // GuardianBaselinePersister (#4045)
#include "guardian_arm_heartbeat.hpp" // GuardianArmStats complete type (rung 9c PR-3)
#include "guardian_backend.hpp" // guardian_backend_from_state/label (#2298 F13)
#include "guardian_convergence_scheduler.hpp" // ConvergenceScheduler (started_for_test, #2238)
#include "guardian_journal_format.hpp" // kJournalNamespace, parse_journal_batch (item 7 PR-Ag)
#include "guardian_health_heartbeat.hpp" // #5403: the pending-Disarm age / deadline-count emitters
#include "guardian_detached_worker_role.hpp" // on_guardian_detached_worker_thread (#5766 E1: the send executor's role marker)
#include "guardian_joined_thread_role.hpp" // GuardianJoinedThreadRole (death test below)
#include "guardian_io_ceiling_heartbeat.hpp" // #10874: the dormancy check of its tags
#include "guardian_io_executor.hpp" // GuardianIoExecutor::submit() (rung 9c R5.1 death test)
#include "guardian_journal_heartbeat.hpp" // emit_guardian_journal_heartbeat_tags (aggregate inertness)
#include "guardian_lifecycle_journal.hpp" // GuardianLifecycleJournal (for the _for_test fault seam)
#include "guardian_outbox.hpp" // OutboxEntry, SendResult - full definitions for the test's send_fn
#include "guardian_outbox_drain_worker.hpp" // GuardianOutboxDrainWorker (started_for_test, #2238)
#include "guardian_spark_runtime.hpp" // GuardianSparkRuntime::set_detach_fault_for_test (rung 9c PR-2 Unit 6 test (b))
#include "guardian_spark_send.hpp" // guardian_outbox_entry_to_event (UP-14 parity with the legacy wire event)
#include "shutdown_deadline_guard.hpp" // #2233 item 3 ("S+") wedge-pattern test
#include "spark_engine.hpp"
#include "spark_heartbeat.hpp" // emit_spark_heartbeat_tags (#4685 AC8)
#include "spark_mechanism.hpp"

#include "test_bounded_return.hpp" // must_return_within (#5551: the stop() under test must RETURN)
#include "test_helpers.hpp"
#include "test_log_capture.hpp" // LogCapture (#5551: the tick's persist-failure warning)
#include "test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp> // #4045: the persisted baseline record

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <atomic>
#include <condition_variable>
#include <thread>
#include <version> // __cpp_lib_jthread
#include <vector>

#include <google/protobuf/io/coded_stream.h> // UP-14: raw wire scan of the emit-pair fields
#include <google/protobuf/wire_format_lite.h>

#include <sqlite3.h> // real KV-write-failure seam (test_kv_store.cpp's own "drop the table
                     // through a second connection" pattern) - no fault-injection stand-in

#ifndef _WIN32
#  include <sys/wait.h>
#  include <unistd.h>
#endif

#ifndef _WIN32
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace gpb = ::yuzu::guardian::v1;
using yuzu::agent::emit_spark_heartbeat_tags; // #4685 AC8
using yuzu::agent::FileMechanismTestControls; // #4685 AC2 (Windows-only real-mechanism test)
using yuzu::agent::FileSparkParams;           // #4685 AC2/AC7 raw-consumer spec
using yuzu::agent::GuardianBaselinePersister;
using yuzu::agent::GuardianEngine;
using yuzu::agent::ISparkMechanism;
using yuzu::agent::KvStore;
using yuzu::agent::make_file_mechanism;
using yuzu::agent::make_registry_mechanism;
using yuzu::agent::make_service_mechanism;
using yuzu::agent::OutboxEntry;
using yuzu::agent::RegistryMechanismTestControls; // #4685 AC3 (Windows-only real-mechanism test)
using yuzu::agent::RegistrySparkParams;            // #4685 AC3 raw-consumer spec
using yuzu::agent::SendResult;
using yuzu::agent::set_file_test_controls_for_test;     // #4685 AC2
using yuzu::agent::set_registry_test_controls_for_test; // #4685 AC3
using yuzu::agent::ServiceSparkParams; // #2818 pin: the raw sibling's spec
using yuzu::agent::SparkData;
using yuzu::agent::SparkEmitFn;
using yuzu::agent::SparkEngine;
using yuzu::agent::SparkEvent; // #2818 pin: the raw sibling's queued handler
using yuzu::agent::SparkFaultFn;
using yuzu::agent::SparkMechanismStats; // #4685
using yuzu::agent::SparkParams;
using yuzu::agent::spark_type_token; // #4685 AC8
using yuzu::agent::SparkSpec; // #2818 pin
using yuzu::agent::SparkType;

namespace {

/// Real KV-write-failure seam (rung 9c PR-2 Unit 6 gate, coordinator finding): opens a
/// SECOND connection to the SAME on-disk KvStore file and drops/recreates the
/// `kv_store` table, so `KvStore::set()` genuinely fails (a real SQLite "no such
/// table" error) or genuinely succeeds again on the SAME already-open KvStore object -
/// no fault-injection stand-in. Mirrors test_kv_store.cpp's own "dropping the table
/// through a second connection makes prepare_v2 fail for real" pattern. The schema
/// matches kv_store.cpp's own CREATE TABLE exactly (governance would flag drift here
/// as a truth mismatch against the real store).
/// RAII owner for the raw `sqlite3*` the two test helpers below open - governance
/// finding (Gate 3, cpp-safety, policy floor): sqlite3_open() allocates a handle
/// EVEN ON FAILURE (SQLite's own contract - it must always be closed), and the
/// bare-pointer version of these helpers called REQUIRE(sqlite3_open(...) ==
/// SQLITE_OK) BEFORE any sqlite3_close(), so a REQUIRE failure on that line threw
/// past the close and leaked the handle. A small scope-guard restores RAII without
/// otherwise changing either helper's shape.
struct ScopedTestSqlite3 {
    sqlite3* raw{nullptr};
    ~ScopedTestSqlite3() {
        if (raw)
            sqlite3_close(raw);
    }
    // Governance finding (Gate 8, cpp-safety, SHOULD): non-copyable so a future
    // accidental copy can never double-close this handle - neither helper below
    // copies it today, but the invariant should be compiler-enforced, not implicit.
    ScopedTestSqlite3() = default;
    ScopedTestSqlite3(const ScopedTestSqlite3&) = delete;
    ScopedTestSqlite3& operator=(const ScopedTestSqlite3&) = delete;
};

void drop_kv_store_table_for_test(const std::filesystem::path& db_path) {
    ScopedTestSqlite3 db;
    REQUIRE(sqlite3_open(db_path.string().c_str(), &db.raw) == SQLITE_OK);
    // The engine's own KvStore connection holds this file open in WAL mode with a 5 s busy
    // timeout; this second connection must wait for it too, or the DDL races a checkpoint
    // or a commit under load and fails SQLITE_BUSY (observed as rc 5 at 24-40 parallel runs).
    sqlite3_busy_timeout(db.raw, 5000);
    char* err = nullptr;
    const int rc = sqlite3_exec(db.raw, "DROP TABLE kv_store", nullptr, nullptr, &err);
    if (err)
        sqlite3_free(err);
    REQUIRE(rc == SQLITE_OK);
}
void recreate_kv_store_table_for_test(const std::filesystem::path& db_path) {
    ScopedTestSqlite3 db;
    REQUIRE(sqlite3_open(db_path.string().c_str(), &db.raw) == SQLITE_OK);
    // The engine's own KvStore connection holds this file open in WAL mode with a 5 s busy
    // timeout; this second connection must wait for it too, or the DDL races a checkpoint
    // or a commit under load and fails SQLITE_BUSY (observed as rc 5 at 24-40 parallel runs).
    sqlite3_busy_timeout(db.raw, 5000);
    char* err = nullptr;
    const int rc = sqlite3_exec(db.raw,
                                "CREATE TABLE IF NOT EXISTS kv_store ("
                                "    plugin     TEXT NOT NULL,"
                                "    key        TEXT NOT NULL,"
                                "    value      TEXT,"
                                "    updated_at INTEGER,"
                                "    PRIMARY KEY(plugin, key)"
                                ")",
                                nullptr, nullptr, &err);
    if (err)
        sqlite3_free(err);
    REQUIRE(rc == SQLITE_OK);
}

/// Runs the DDL `sql` on a second connection to the engine's database, retrying only on
/// SQLITE_BUSY until a kSpinScale-scaled deadline.
void exec_trigger_ddl_for_test(const std::filesystem::path& db_path, const char* sql) {
    ScopedTestSqlite3 db;
    REQUIRE(sqlite3_open(db_path.string().c_str(), &db.raw) == SQLITE_OK);
    // The engine's own connection holds this file open (WAL). The busy timeout and the retry
    // deadline scale with kSpinScale; the deadline is steady_clock liveness only. Every
    // statement passed here is idempotent (IF NOT EXISTS / IF EXISTS), so a retry after a
    // partial run is safe.
    sqlite3_busy_timeout(db.raw, 5000 * yuzu::test::kSpinScale);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds{10 * yuzu::test::kSpinScale};
    int rc = SQLITE_OK;
    int busy_retries = 0;
    for (;;) {
        rc = sqlite3_exec(db.raw, sql, nullptr, nullptr, nullptr);
        if (rc != SQLITE_BUSY || std::chrono::steady_clock::now() >= deadline)
            break;
        ++busy_retries;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    INFO("sqlite rc " << rc << ": " << sqlite3_errmsg(db.raw));
    INFO("busy retries: " << busy_retries);
    REQUIRE(rc == SQLITE_OK);
}

/// #5551 gap 2: veto every write of the ONE generation key (`__guardian__` /
/// `meta:policy_generation`), and nothing else, so a persist of the generation fails while the
/// rest of the store (the lifecycle journal, the rule rows) keeps working.
/// drop_kv_store_table_for_test cannot do this: it fails every write, so the tick would fail at the
/// journal persist before it reached the generation. KvStore::set is an upsert, and SQLite fires
/// BEFORE INSERT for the insert arm and BEFORE UPDATE only when the row exists, so both triggers
/// are needed (settled empirically on SQLite 3.46.1: either alone leaves a hole). The trigger names
/// carry the yuzu_test_ prefix; each test has its own database file, so they need no further salt.
void veto_generation_writes_for_test(const std::filesystem::path& db_path) {
    exec_trigger_ddl_for_test(
        db_path,
        "CREATE TRIGGER IF NOT EXISTS yuzu_test_gen_veto_ins BEFORE INSERT ON kv_store "
        "WHEN NEW.plugin = '__guardian__' AND NEW.key = 'meta:policy_generation' "
        "BEGIN SELECT RAISE(ABORT, 'yuzu_test injected generation write failure'); END;"
        "CREATE TRIGGER IF NOT EXISTS yuzu_test_gen_veto_upd BEFORE UPDATE ON kv_store "
        "WHEN NEW.plugin = '__guardian__' AND NEW.key = 'meta:policy_generation' "
        "BEGIN SELECT RAISE(ABORT, 'yuzu_test injected generation write failure'); END;");
}

void allow_generation_writes_for_test(const std::filesystem::path& db_path) {
    exec_trigger_ddl_for_test(db_path,
                              "DROP TRIGGER IF EXISTS yuzu_test_gen_veto_ins;"
                              "DROP TRIGGER IF EXISTS yuzu_test_gen_veto_upd;");
}

std::string uid_suffix() {
#ifdef _WIN32
    if (const char* u = yuzu::test::get_env("USERNAME")) return std::string("_") + u;
    return "_unknown";
#else
    return "_" + std::to_string(static_cast<unsigned long>(::geteuid()));
#endif
}
fs::path unique_kv_path() {
    const auto dir = fs::temp_directory_path() / ("yuzu_test_guardian_reconcile" + uid_suffix());
    return dir / (yuzu::test::unique_temp_path("reconcile_").filename().string() + ".db");
}

/// A minimal cross-platform stand-in for the real service mechanism (mirrors
/// test_spark_mechanism.cpp's FakeMechanism, trimmed to what these tests
/// need): records watch()/unwatch() calls, can be told to fail its NEXT
/// watch() (for the arm-failure test), and can be told to HANG its next
/// watch()/unwatch() until released (#2233 item 3 liveness repro, governance
/// Gate 3/4 consistency-auditor: this doc comment previously predated that
/// capability).
class FakeServiceMechanism final : public ISparkMechanism {
public:
    void start(SparkEmitFn, SparkFaultFn) override {}
    std::expected<void, std::string> watch(const std::string& key, const SparkParams&) override {
        // rung 9c PR-2 Unit 6 test (a): counts every real invocation, unconditionally -
        // unlike watching_count() (reflects watched_, populated only past the hang
        // gate/failure checks below), this proves a SUPPRESSED retry never reaches the
        // mechanism at all, not merely that it hasn't (yet) committed.
        // #5459 FU-10: the 1-based ORDER in which watch() calls entered (SparkEngine serialises a
        // type's mechanism calls, so for one type this is the lock order).
        const int ordinal = watch_calls_.fetch_add(1, std::memory_order_relaxed) + 1;
        bool hang = false;
        bool do_throw = false;
        {
            std::lock_guard<std::mutex> lk{mu_};
            if (first_watch_key_.empty())
                first_watch_key_ = key; // #5459: the key the (hung) first arm was for
            if (fail_next_watch_) {
                fail_next_watch_ = false;
                return std::unexpected("forced watch failure");
            }
            hang = hang_next_watch_;
            hang_next_watch_ = false;
            if (hang_on_ordinal_ != 0 && ordinal == hang_on_ordinal_) {
                hang = true; // #5459 FU-10: the Nth watch() to enter hangs, whichever rule it is for
                hang_on_ordinal_ = 0;
            }
            if (hang)
                hung_watch_key_ = key;
            do_throw = throw_next_watch_;
            throw_next_watch_ = false;
        }
        // #2233 item 3: the gate wait is deliberately OUTSIDE mu_ so release_hang()
        // (which only touches gate_mu_, never mu_) can never deadlock against a
        // concurrent is_watching()/watching_count() poll, and a parked test thread
        // never blocks this mechanism's own mu_ for the main thread. Shared by the
        // "S+" watchdog test (proves ShutdownDeadlineGuard fires during a real wedge)
        // and the raw characterisation tests below it (prove the wedge itself, with
        // no watchdog involved).
        if (hang) {
            std::unique_lock<std::mutex> gate_lk{gate_mu_};
            entered_hang_ = true;
            gate_cv_.notify_all();
            gate_cv_.wait(gate_lk, [this] { return released_; });
        }
        // #5168: park-ALL gate, unlike the one-shot hang above. Every watch() blocks
        // here until release_park_all(), so a test can hold the Service class's whole
        // I/O quota AND its compensating-disarm reservation exhausted at once and
        // assert what the runtime does with the arms that cannot be admitted -
        // deterministically, with no dependence on how fast a fake watch() returns.
        {
            std::unique_lock<std::mutex> gate_lk{gate_mu_};
            if (park_all_) {
                ++parked_watches_;
                gate_cv_.notify_all();
                gate_cv_.wait(gate_lk, [this] { return !park_all_; });
                --parked_watches_;
            }
        }
        // #2818 pin: THROW rather than return std::unexpected, and do it AFTER the hang
        // gate. Both halves matter. `fail_next_watch_` is checked before the gate and
        // returns immediately, so it cannot produce the state that pin needs — a watch
        // still IN FLIGHT (key committed in armed_, teardown not yet run) while a second
        // consumer dedups onto it, which only THEN fails. Throwing also routes the
        // failure through watch_guarded's catch arm, the shape a real mechanism produces
        // under memory pressure.
        if (do_throw)
            throw std::runtime_error("forced watch throw");
        // #5459: a ONE-SHOT outcome decided AFTER the gate, i.e. while the arm is parked
        // and only when it is finally released. fail_next_watch_ cannot do this (it
        // returns before the gate, so the arm never hangs) and do_throw above is captured
        // at ENTRY, so a test that decides the outcome after the arm is already parked
        // needs this one. Consumed here, so a later watch() (a recovery attempt) is never
        // affected: injection cannot be left on.
        LateWatchOutcome late = LateWatchOutcome::None;
        {
            std::lock_guard<std::mutex> lk{mu_};
            late = late_watch_outcome_;
            late_watch_outcome_ = LateWatchOutcome::None;
        }
        if (late == LateWatchOutcome::Refuse)
            return std::unexpected("forced late watch refusal");
        if (late == LateWatchOutcome::Throw)
            throw std::runtime_error("forced late watch throw");
        std::lock_guard<std::mutex> lk{mu_};
        watched_.insert(key);
        return {};
    }
    void unwatch(const std::string& key) override {
        bool hang = false;
        {
            std::lock_guard<std::mutex> lk{mu_};
            hang = hang_next_unwatch_;
            hang_next_unwatch_ = false;
        }
        if (hang) {
            std::unique_lock<std::mutex> gate_lk{gate_mu_};
            entered_hang_ = true;
            gate_cv_.notify_all();
            gate_cv_.wait(gate_lk, [this] { return released_; });
        }
        // #4472: an unwatch() hang with its OWN gate, so a test can hold a disarm after the
        // shared gate above has already been released for a hung arm (that gate latches open).
        bool isolated_hang = false;
        {
            std::lock_guard<std::mutex> lk{mu_};
            isolated_hang = isolated_hang_next_unwatch_;
            isolated_hang_next_unwatch_ = false;
        }
        if (isolated_hang) {
            std::unique_lock<std::mutex> gate_lk{isolated_gate_mu_};
            isolated_entered_ = true;
            isolated_gate_cv_.notify_all();
            isolated_gate_cv_.wait(gate_lk, [this] { return isolated_released_; });
        }
        {
            std::lock_guard<std::mutex> lk{mu_};
            watched_.erase(key);
        }
        unwatch_completed_.fetch_add(1, std::memory_order_relaxed);
    }
    void stop() override {}
    /// #4685: drives Guardian's capability-set inputs directly - both default false,
    /// matching SparkMechanismStats' own field defaults, so a test that never calls
    /// either sees byte-identical stats() output to before this seam existed
    /// (governance risk-register item 6: this default must never silently flip a
    /// pre-existing test onto the Unsupported path). Lock-free, like every real
    /// mechanism's stats() - called under the engine's own lock, never this
    /// mechanism's mu_.
    [[nodiscard]] SparkMechanismStats stats() const override {
        return {.inert = inert_for_test_.load(std::memory_order_relaxed),
                .boot_inert = boot_inert_for_test_.load(std::memory_order_relaxed)};
    }
    void set_inert(bool b) { inert_for_test_.store(b, std::memory_order_relaxed); }
    void set_boot_inert(bool b) { boot_inert_for_test_.store(b, std::memory_order_relaxed); }
    void set_fail_next_watch() {
        std::lock_guard<std::mutex> lk{mu_};
        fail_next_watch_ = true;
    }
    /// #2818 pin: next watch() THROWS (after the hang gate, if one is armed) instead of
    /// returning std::unexpected. See watch() for why the distinction is load-bearing.
    void set_throw_next_watch() {
        std::lock_guard<std::mutex> lk{mu_};
        throw_next_watch_ = true;
    }
    /// Next watch() blocks until release_hang() is called, from inside watch() with
    /// this mechanism's own mu_ released (mirrors the real contract: SparkEngine calls
    /// mechanism methods with its own lock released, spark_engine.cpp:759).
    void hang_next_watch() {
        std::lock_guard<std::mutex> lk{mu_};
        hang_next_watch_ = true;
    }
    void hang_next_unwatch() {
        std::lock_guard<std::mutex> lk{mu_};
        hang_next_unwatch_ = true;
    }
    /// #5459: what the next watch() does once it is released from the hang gate (see the
    /// consume site in watch()). None = succeed. One-shot. Refuse returns an error; Throw
    /// throws, which SparkEngine's watch_guarded() turns into the SAME refusal-shaped
    /// failure (a mechanism throw can never surface as the runtime's IoFailure::WorkerThrew).
    enum class LateWatchOutcome { None, Refuse, Throw };
    void set_late_watch_outcome(LateWatchOutcome o) {
        std::lock_guard<std::mutex> lk{mu_};
        late_watch_outcome_ = o;
    }
    /// #5459: the key of the FIRST watch() this mechanism ever received; empty before one.
    std::string first_watch_key() {
        std::lock_guard<std::mutex> lk{mu_};
        return first_watch_key_;
    }
    /// #5459 FU-10: the Nth watch() to ENTER this mechanism (1-based, counted from construction)
    /// hangs on the shared gate, whichever rule it is for. Lets a test that arms two same-type
    /// rules in ONE push hang exactly the second to enter without depending on which rule the
    /// engine's two arm workers reach the type lock with first: the first one commits, the second
    /// hangs. One-shot; 0 = off (the default, so every other test is unaffected).
    void hang_watch_ordinal(int n) {
        std::lock_guard<std::mutex> lk{mu_};
        hang_on_ordinal_ = n;
    }
    /// #5459 FU-10: the key of the watch() that took the hang gate (either hang_next_watch() or
    /// hang_watch_ordinal()); empty before one.
    std::string hung_watch_key() {
        std::lock_guard<std::mutex> lk{mu_};
        return hung_watch_key_;
    }
    /// #5459: unwatch() calls that RAN TO COMPLETION (after any hang gate), so a test can
    /// tell a stale subscription's disarm having finished from it merely being parked.
    int unwatch_completed_count() const { return unwatch_completed_.load(std::memory_order_relaxed); }
    /// #4472: the next unwatch() parks on a gate independent of hang_next_watch()'s.
    void hang_next_unwatch_isolated() {
        std::lock_guard<std::mutex> lk{mu_};
        isolated_hang_next_unwatch_ = true;
    }
    bool wait_entered_isolated_unwatch(std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> gate_lk{isolated_gate_mu_};
        return isolated_gate_cv_.wait_for(gate_lk, timeout, [this] { return isolated_entered_; });
    }
    void release_isolated_unwatch_hang() {
        {
            std::lock_guard<std::mutex> gate_lk{isolated_gate_mu_};
            isolated_released_ = true;
        }
        isolated_gate_cv_.notify_all();
    }
    /// Blocks until a hung watch()/unwatch() has actually entered its wait (avoids a
    /// racy sleep-based poll for "is it parked yet").
    bool wait_entered_hang(std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> gate_lk{gate_mu_};
        return gate_cv_.wait_for(gate_lk, timeout, [this] { return entered_hang_; });
    }
    void release_hang() {
        {
            std::lock_guard<std::mutex> gate_lk{gate_mu_};
            released_ = true;
        }
        gate_cv_.notify_all();
    }
    bool is_watching(const std::string& key) {
        std::lock_guard<std::mutex> lk{mu_};
        return watched_.count(key) > 0;
    }
    std::size_t watching_count() {
        std::lock_guard<std::mutex> lk{mu_};
        return watched_.size();
    }
    std::set<std::string> watched_snapshot() {
        std::lock_guard<std::mutex> lk{mu_};
        return watched_;
    }
    int watch_call_count() const { return watch_calls_.load(std::memory_order_relaxed); }
    /// #5168: every subsequent watch() parks until release_park_all().
    void set_park_all_watches() {
        std::lock_guard<std::mutex> gate_lk{gate_mu_};
        park_all_ = true;
    }
    void release_park_all() {
        {
            std::lock_guard<std::mutex> gate_lk{gate_mu_};
            park_all_ = false;
        }
        gate_cv_.notify_all();
    }
    int parked_watch_count() {
        std::lock_guard<std::mutex> gate_lk{gate_mu_};
        return parked_watches_;
    }
    /// Opens every gate above (each one latches or is idempotent), so no watch()/unwatch()
    /// - parked now or entering later - can block. Fixture teardown only.
    void release_all_gates() {
        release_hang();
        release_park_all();
        release_isolated_unwatch_hang();
    }

private:
    std::atomic<int> watch_calls_{0};
    std::atomic<int> unwatch_completed_{0}; ///< #5459
    LateWatchOutcome late_watch_outcome_{LateWatchOutcome::None}; ///< #5459, guarded by mu_
    std::string first_watch_key_;                                  ///< #5459, guarded by mu_
    int hang_on_ordinal_{0};                                       ///< #5459 FU-10, guarded by mu_
    std::string hung_watch_key_;                                   ///< #5459 FU-10, guarded by mu_
    std::atomic<bool> inert_for_test_{false};
    std::atomic<bool> boot_inert_for_test_{false};
    std::mutex mu_;
    std::set<std::string> watched_;
    bool fail_next_watch_{false};
    bool throw_next_watch_{false};
    bool hang_next_watch_{false};
    bool hang_next_unwatch_{false};
    bool isolated_hang_next_unwatch_{false}; ///< #4472, guarded by mu_
    std::mutex isolated_gate_mu_;
    std::condition_variable isolated_gate_cv_;
    bool isolated_entered_{false};  ///< guarded by isolated_gate_mu_
    bool isolated_released_{false}; ///< guarded by isolated_gate_mu_
    // Gate is a SEPARATE lock from mu_ (see watch()'s comment) - release_hang() must
    // never need mu_, or a caller blocked trying to take mu_ mid-hang (e.g. a concurrent
    // is_watching() from the test's own polling) could never be released.
    std::mutex gate_mu_;
    std::condition_variable gate_cv_;
    bool entered_hang_{false};
    bool released_{false};
    bool park_all_{false};      ///< #5168, guarded by gate_mu_
    int parked_watches_{0};     ///< #5168, guarded by gate_mu_
};

// Service: the ONE type with a mechanism registered in this fixture -> Arm.
// `service` defaults to "Spooler" so every existing call site is unaffected;
// tests that need to distinguish which of several rules armed pass a distinct
// name (#2238 item 1 - three rules sharing one service name would all derive
// the same spark key and be indistinguishable in the mechanism's watch set).
gpb::GuaranteedStateRule make_service_rule(const std::string& id, bool enabled = true,
                                           const std::string& service = "Spooler") {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(id);
    r.set_enabled(enabled);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("service-status-change");
    auto* a = r.mutable_assertion();
    a->set_type("service-running");
    (*a->mutable_params())["service_name"] = service;
    return r;
}

// #4415: an identical re-push of a healthy, committed rule is a skip (no teardown, no re-arm). A
// test that needs the rule REBUILT by a later push (a refused re-arm, a re-seeded baseline) pushes
// it with changed content; the name is content but not part of the spark key.
gpb::GuaranteedStateRule renamed_rule(gpb::GuaranteedStateRule r, const std::string& name) {
    r.set_name(name);
    return r;
}

// File: NO mechanism registered in this fixture -> a routine Unsupported gap.
// `path` defaults to a fixed placeholder (this fixture never registers a File
// mechanism, so nothing ever opens it); #4685's real-mechanism tests pass a real
// ScratchDir path instead, mirroring make_service_rule's `service` parameter.
gpb::GuaranteedStateRule
make_file_rule(const std::string& id, bool enabled = true,
               const std::string& path = "/tmp/yuzu-reconcile-test-target") {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(id);
    r.set_enabled(enabled);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("file-change");
    auto* a = r.mutable_assertion();
    a->set_type("file-exists");
    (*a->mutable_params())["path"] = path;
    return r;
}

// #4045: file-hash-equals, no authored expected_hash by default (baseline-on-arm). Spark type
// file-change, so under prefer_spark_=true with a File mechanism registered it arms via Spark.
gpb::GuaranteedStateRule
make_file_hash_rule(const std::string& id, const std::string& path,
                    const std::string& expected_hash = "") {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(id);
    r.set_enabled(true);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("file-change");
    auto* a = r.mutable_assertion();
    a->set_type("file-hash-equals");
    (*a->mutable_params())["path"] = path;
    if (!expected_hash.empty())
        (*a->mutable_params())["expected_hash"] = expected_hash;
    return r;
}

// Registry: also NO mechanism registered in this fixture -> also a routine
// Unsupported gap (F7). Field shape mirrors test_guardian_engine.cpp's
// make_registry_rule() so validation/spec derivation succeeds identically.
// `key` defaults to a fixed placeholder; #4685's real-mechanism test passes a
// real ScratchRegKey subkey instead, mirroring make_service_rule's `service`
// parameter.
gpb::GuaranteedStateRule
make_registry_rule(const std::string& id, bool enabled = true,
                   const std::string& key = "SOFTWARE\\YuzuTest\\GuardStatusTest") {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(id);
    r.set_enabled(enabled);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("registry-change");
    auto* a = r.mutable_assertion();
    a->set_type("registry-value-equals");
    (*a->mutable_params())["hive"] = "HKCU";
    (*a->mutable_params())["key"] = key;
    (*a->mutable_params())["value_name"] = "Flag";
    (*a->mutable_params())["value_type"] = "REG_DWORD";
    (*a->mutable_params())["expected"] = "1";
    return r;
}

// Invalid: an unrecognized spark type -> an authoring fault, never armed anywhere.
gpb::GuaranteedStateRule make_invalid_rule(const std::string& id) {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(id);
    r.set_enabled(true);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("banana");
    r.mutable_assertion()->set_type("whatever");
    return r;
}

struct SparkReconcileFixture {
    yuzu::test::TempDbFile db_{unique_kv_path()};
    std::unique_ptr<KvStore> kv;
    SparkEngine spark_engine;
    FakeServiceMechanism* mechanism{nullptr}; // borrowed; owned by spark_engine
    /// #5459: a SECOND, independent mechanism registered under SparkType::Registry when the
    /// fixture is built with `with_registry_sibling`, so a test can hold the Service type's
    /// watch() parked (mechanism ops are serialised PER TYPE) while a healthy Registry rule arms,
    /// commits and is observably torn down / re-armed (or, being suppressed, left alone).
    FakeServiceMechanism* sibling_mechanism{nullptr}; // borrowed; owned by spark_engine
    std::unique_ptr<GuardianEngine> engine;
    std::mutex sent_mu;
    std::vector<OutboxEntry> sent;

    /// `periodic_bound_ms > 0` pins the drain worker's backstop before it is constructed,
    /// so a test can attribute a page to the reconnect kick rather than the backstop.
    /// `backend_op_deadline`, when set, shrinks GuardianSparkRuntime::Config's bounded
    /// arm/disarm wait (production default 5s) so a test can drive a deterministic
    /// "backend parked" scenario without a real multi-second wait (rung 9c PR-2:
    /// set_spark_backend_op_deadline_for_test, guardian_engine.hpp). `mechanism_type`
    /// (#4685) defaults to Service, unchanged for every existing call site - a test
    /// wanting Registry parity for a fake-mechanism scenario passes
    /// SparkType::Registry and builds its rules with make_registry_rule() instead of
    /// make_service_rule(); FakeServiceMechanism is entirely type-agnostic (its
    /// watch()/unwatch() do not look at which SparkType it is registered under), so
    /// this changes only what the fixture registers it AS, nothing else.
    /// `wire_first` (#5513) selects the PRODUCTION boot order, wire_spark_engine() BEFORE
    /// start_local() (agent.cpp), so spark is Available while the boot re-arm walk runs.
    /// Default false keeps the historical order (start_local() first, so the walk never
    /// reaches spark) that every pre-existing fixture user was written against.
    /// `boot_epoch` (UP-14) is the engine's claimed epoch; 0 (default) is the unordered engine
    /// every pre-UP-14 caller built.
    explicit SparkReconcileFixture(
        std::uint64_t periodic_bound_ms = 0,
        std::optional<std::chrono::milliseconds> backend_op_deadline = std::nullopt,
        SparkType mechanism_type = SparkType::Service, bool with_registry_sibling = false,
        bool wire_first = false, std::uint64_t boot_epoch = 0) {
        auto opened = KvStore::open(db_.path);
        REQUIRE(opened.has_value());
        kv = std::make_unique<KvStore>(std::move(*opened));

        auto mech = std::make_unique<FakeServiceMechanism>();
        mechanism = mech.get();
        REQUIRE(spark_engine.register_mechanism(mechanism_type, std::move(mech)).has_value());
        if (with_registry_sibling) {
            REQUIRE(mechanism_type != SparkType::Registry);
            auto sib = std::make_unique<FakeServiceMechanism>();
            sibling_mechanism = sib.get();
            REQUIRE(spark_engine.register_mechanism(SparkType::Registry, std::move(sib)).has_value());
        }
        spark_engine.start();

        engine = std::make_unique<GuardianEngine>(kv.get(), "agent-test", /*prefer_spark=*/true,
                                                  boot_epoch);
        // The two timing seams must precede wire_spark_engine() (it constructs the worker and
        // the runtime), and are harmless before start_local(), so one lambda serves both orders.
        const auto configure_and_wire = [&] {
            if (periodic_bound_ms > 0)
                engine->set_drain_worker_timing_for_test(periodic_bound_ms);
            if (backend_op_deadline)
                engine->set_spark_backend_op_deadline_for_test(*backend_op_deadline);
            engine->wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                                      [this](const OutboxEntry& e) {
                                          std::lock_guard<std::mutex> lk{sent_mu};
                                          sent.push_back(e);
                                          return SendResult::Sent;
                                      });
        };
        if (wire_first)
            configure_and_wire();
        REQUIRE(engine->start_local().has_value());
        if (!wire_first)
            configure_and_wire();
        REQUIRE(engine->spark_availability() == GuardianEngine::SparkAvailability::Available);
    }

    // GuardianEngine (and therefore spark_runtime_/scheduler/drain-worker) is
    // stopped/joined FIRST (via engine.reset(), whose dtor calls stop()) -
    // mirrors the production shutdown order (rung 7.7): Guardian's spark
    // teardown must complete before the SparkEngine it borrowed from is torn
    // down, since GuardianSparkEngineBackend holds a borrowed SparkEngine*.
    ~SparkReconcileFixture() {
        // Quiesce the detached arm/disarm workers BEFORE anything they touch is destroyed.
        // Releasing a parked mechanism does not wait for its worker: it resumes into
        // SparkEngine::arm() on `spark_engine`, a member of this fixture, so without an
        // edge from "worker finished" to "fixture destroyed" it can run after the frame
        // is gone (nightly ASan stack-use-after-return in SparkEngine::arm, 2026-10-11, in
        // the #2233 item 3 test). active_io_workers() counts a worker until its payload is
        // destroyed (#4147), so 0 means none can still reach the mechanism or the engine.
        // Bounded, like BootRig5513::shutdown(): a worker that never finishes is reported
        // on stderr (no CHECK/REQUIRE -- this can run during unwind) and teardown proceeds
        // as before. Not covered: a test that resets `engine` itself skips this wait.
        if (mechanism)
            mechanism->release_all_gates();
        if (sibling_mechanism)
            sibling_mechanism->release_all_gates();
        if (engine &&
            !yuzu::test::spin_until([this] { return engine->active_io_workers() == 0; },
                                    std::chrono::seconds{10})) {
            std::fprintf(stderr,
                         "~SparkReconcileFixture: workers still alive after the bounded wait; "
                         "proceeding with teardown anyway\n");
        }
        engine.reset();
        spark_engine.stop();
    }

    // Serialize-then-dispatch, NOT engine->apply_rules(p) directly: every rule
    // here carries an assertion params Map (service_name/hive/key/path), and on
    // Windows MSVC debug, populating that Map in the TEST EXE and then reading it
    // DLL-side hits the #501 cross-image abseil hash-seed split - .find() silently
    // misses ~50% of the time, producing an empty string exactly as if the field
    // were never set (confirmed on DGRHP: every service-type test here failed
    // spark validation with "spec derivation failed", i.e. guardian_assertion_
    // param("service_name") read back empty). guardian_dispatch_push_
    // bytes_for_test deserializes the bytes INSIDE the DLL, so the Map is
    // populated using the DLL's own seed - see guardian_engine.hpp's doc comment
    // on the helper for the full mechanism. Linux is blind to this class of bug
    // (single shared object, no split seed), which is why this went uncaught
    // until the first real Windows compile.
    //
    // rung 9c PR-2 Unit 6: does NOT settle - returns as soon as apply_rules()
    // does, which may be before an Accepted rule's arm has resolved. Most callers
    // want apply() below instead; use this raw form only when a test's own
    // premise is about that pre-settlement window (a persist-retry/durability
    // race against a specific injected fault - see the two journal tests that use
    // it directly instead of apply()).
    yuzu::agent::GuardianDispatchResult dispatch_raw(const gpb::GuaranteedStateRule& rule,
                                                     bool full_sync = true) {
        gpb::GuaranteedStatePush p;
        p.set_full_sync(full_sync);
        *p.add_rules() = rule;
        return yuzu::agent::guardian_dispatch_push_bytes_for_test(*engine, p.SerializeAsString());
    }

    void apply(const gpb::GuaranteedStateRule& rule, bool full_sync = true) {
        auto dr = dispatch_raw(rule, full_sync);
        REQUIRE(dr.exit_code == 0);
        // rung 9c PR-2 Unit 6: apply_rules() no longer waits for an accepted arm to
        // resolve (§R5.1/R5.3) - settle here so every pre-existing caller of this
        // helper keeps observing "the push is fully reconciled" the way every one
        // of them assumed pre-cutover, rather than each test re-deriving its own
        // poll. The tick both drains resolved receipts (ack_pending_count_for_test
        // -> 0) and retries any pending journal persist, so one loop covers both
        // "is it armed yet" and "is it journaled yet" callers; an all-Unsupported/
        // Inert push never add_pending()s anything, so this returns at once.
        //
        // ack_pending_count_for_test() alone only covers ACCEPTED ARMS - a disable/
        // replace push's DISARM (Unit 3's own non-waiting cutover, unconditional
        // regardless of prefer_spark_) is never added to the ledger at all, so it
        // needs its own settle signal: active_io_workers() is the runtime's real
        // "any backend arm/disarm call still physically running" count (also used
        // for the F3 hard_exit orphan-worker contract), zero only once every
        // dispatched backend call - arm OR disarm - has actually finished.
        REQUIRE(yuzu::test::spin_until([&] {
            engine->journal_maintenance_tick();
            return engine->ack_pending_count_for_test() == 0 && engine->active_io_workers() == 0;
        }));
        // journal_maintenance_tick() persists BEFORE it drains the ack ledger (its own
        // doc comment: "neither reads the other's result"), so the very tick call
        // whose drain step FIRST observes ack_pending_count_for_test() drop to 0 may
        // have already run ITS OWN persist step against a pending_journal_ that still
        // predates the commit - the worker can stage the "armed" record in the gap
        // between this call's persist and drain steps. One more tick, now that the
        // settle loop above has already proven the commit (and therefore the staging
        // that happens-before it under the same lock) has happened, is guaranteed to
        // see it.
        engine->journal_maintenance_tick();
    }
};

} // namespace

TEST_CASE("#2818 — Guardian is notified when a sibling's failed watch kills their shared "
          "key, and reports the rule errored instead of still-armed",
          "[spark][guardian][reconcile]") {
    // The engine-level halves of this fix are pinned in test_spark_mechanism.cpp. THIS
    // case is the one that says why it matters: it shows the notification landing on
    // GUARDIAN, the real consumer, and shows what Guardian now reports afterwards.
    //
    // Guardian cannot be its own sibling - GuardianSparkRuntime's per-key claim FIFO
    // (rung 9c R5.2: a second same-key attach queues behind the in-flight head and joins
    // its subscription, never dispatching a second backend arm) makes two concurrent
    // Guardian arms of one key impossible. So the sibling here is a RAW SparkEngine consumer, which is exactly the
    // situation Stage 2 creates the moment anything other than Guardian arms a spark.
    SparkReconcileFixture f;

    // A raw consumer arms the SAME spec Guardian derives from make_service_rule("r1")
    // — SparkType::Service + service_name "Spooler" — and parks inside watch().
    auto raw = f.spark_engine.register_consumer("raw-sibling-2818", [](const SparkEvent&) {});
    REQUIRE(raw.has_value());
    const SparkSpec spec{SparkType::Service, ServiceSparkParams{"Spooler"}};

    f.mechanism->hang_next_watch();     // park mid-watch: key committed, watch in flight
    f.mechanism->set_throw_next_watch(); // …and fail once released
    std::expected<SparkEngine::SubscriptionId, std::string> raw_sub;
    std::thread armer([&] { raw_sub = f.spark_engine.arm(*raw, spec); });
    // cpp-safety Gate 3 finding (same class as the "hung watch()/unwatch() wedges
    // stop()" tests above): a REQUIRE between a thread spawn and its join can throw
    // and unwind past a still-joinable std::thread -> std::terminate() on the WHOLE
    // binary. Guard releases the hang and joins `armer` on any unwind path; harmless
    // no-op on the happy path below (release_hang() only matters once, join() on an
    // already-joined thread is a no-op via the joinable() check).
    struct ArmerGuard {
        FakeServiceMechanism* mech;
        std::thread* t;
        ~ArmerGuard() {
            mech->release_hang();
            if (t->joinable())
                t->join();
        }
    } armer_guard{f.mechanism, &armer};
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds{5}));

    // Guardian now applies its rule. It derives the same spark key, dedups onto the raw
    // consumer's in-flight entry, and is handed a real subscription id. From Guardian's
    // side this is an ordinary, successful arm.
    f.apply(make_service_rule("r1"));
    CHECK(f.engine->spark_armed_rule_count() == 1);
    CHECK(f.spark_engine.stats().subscriptions == 2); // raw + Guardian
    CHECK(f.spark_engine.stats().armed_sparks == 1);

    // Release: the raw consumer's watch throws, and arm_impl tears down the WHOLE key.
    f.mechanism->release_hang();
    armer.join();
    CHECK_FALSE(raw_sub.has_value()); // the raw consumer learns its arm failed

    // Nothing is armed and nothing is watched at the engine level…
    CHECK(f.spark_engine.stats().armed_sparks == 0);
    CHECK(f.spark_engine.stats().subscriptions == 0);
    CHECK(f.mechanism->watching_count() == 0);
    // …and Guardian is now told, asynchronously (the Lost notification crosses its own
    // "guardian-spark" consumer's dispatch thread), and detaches the rule as errored
    // rather than continuing to report it armed.
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 0; }));
    // No self-heal in this PR (Dave's call, 2026-09-06): the rule sits errored until the
    // next server-issued PushRules or an agent restart re-attaches it.
    // The legacy path does NOT pick the rule up either — this is not a silent fallback to
    // IGuard, it stays a genuine, honestly-reported detection hole until re-attached.
    CHECK(f.engine->armed_guard_count() == 0);

    // The lifecycle audit reflects WHY the rule stopped being enforced: "errored", not
    // "disarmed" (guardian_outbox.hpp's documented vocabulary) — Guardian didn't
    // withdraw the rule, its enforcement broke out from under it.
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{f.sent_mu};
        return std::any_of(f.sent.begin(), f.sent.end(), [](const OutboxEntry& e) {
            return e.rule_id == "r1" && e.lifecycle_kind == "errored";
        });
    }));
}

TEST_CASE("a supported type arms via spark, never in legacy guards_",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1"));

    CHECK(f.engine->spark_armed_rule_count() == 1);
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.mechanism->watching_count() == 1);
}

TEST_CASE("an unsupported type arms neither backend - a distinct terminal state, "
          "never a legacy fallback",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));

    // File has no mechanism registered in this fixture - a ROUTINE gap, terminal
    // per F7/#2298 rung 2: enforced by NEITHER backend (previously this test only
    // proved spark never claimed it and never checked armed_guard_count(), so it
    // passed identically under the old legacy-fallback behavior too).
    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.mechanism->watching_count() == 0);
    const auto counts = f.engine->unsupported_counts_by_type();
    REQUIRE(counts.count(SparkType::File) == 1);
    CHECK(counts.at(SparkType::File) == 1);
}

TEST_CASE("repeating the same unsupported rule keeps the count at one",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    f.apply(make_file_rule("r1"), /*full_sync=*/false); // re-push, unchanged content
    CHECK(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1); // still 1, not 2
}

TEST_CASE("two unsupported rules of the same type aggregate to two",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    f.apply(make_file_rule("r2"), /*full_sync=*/false);
    CHECK(f.engine->unsupported_counts_by_type().at(SparkType::File) == 2);
}

TEST_CASE("an unsupported rule's type change moves the count between buckets, "
          "never double-counts",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    // Same rule_id, spark type edited to a different (also-unsupported) type.
    // Registry has no mechanism registered in this fixture either.
    f.apply(make_registry_rule("r1"), /*full_sync=*/false);
    const auto counts = f.engine->unsupported_counts_by_type();
    CHECK(counts.count(SparkType::File) == 0);
    REQUIRE(counts.count(SparkType::Registry) == 1);
    CHECK(counts.at(SparkType::Registry) == 1);
}

TEST_CASE("unsupported -> Arm (mechanism becomes available) clears the count",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    // Same rule_id, now a type WITH a mechanism registered in this fixture.
    f.apply(make_service_rule("r1"), /*full_sync=*/false);
    CHECK(f.engine->unsupported_counts_by_type().count(SparkType::File) == 0);
    CHECK(f.engine->spark_armed_rule_count() == 1);
}

TEST_CASE("unsupported -> disabled clears the count", "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    f.apply(make_file_rule("r1", /*enabled=*/false), /*full_sync=*/false);
    CHECK(f.engine->unsupported_counts_by_type().count(SparkType::File) == 0);
}

TEST_CASE("unsupported -> invalid (unrecognized spark type) clears the count",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    f.apply(make_invalid_rule("r1"), /*full_sync=*/false);
    CHECK(f.engine->unsupported_counts_by_type().count(SparkType::File) == 0);
}

TEST_CASE("full_sync omitting a previously-unsupported rule clears its count",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1"));
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    // A full_sync naming only a DIFFERENT rule must forget r1's unsupported
    // bookkeeping too, exactly like it withdraws a spark-armed rule the new
    // push omits (see the sibling full_sync test below).
    f.apply(make_service_rule("r2"), /*full_sync=*/true);
    CHECK(f.engine->unsupported_counts_by_type().count(SparkType::File) == 0);
}

TEST_CASE("full_sync retaining a still-unsupported rule stays idempotent",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1")); // full_sync #1
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    // A second full_sync retaining r1 unchanged: the count must stay exactly 1,
    // not double-count or drop it. NOTE what this does NOT verify: a blanket
    // unsupported_rules_.clear() before the per-rule loop (instead of the
    // precise post-loop sweep apply_rules actually uses) would make r1 look
    // "newly" unsupported and spuriously re-log on every full_sync, but it
    // converges to the SAME final count this asserts - the two designs are
    // indistinguishable by count alone. The log-edge-detection design (erase-
    // then-reinsert per outcome, sweep-not-blanket-clear on full_sync) is
    // verified by code inspection, not a runtime assertion here - this
    // codebase has no log-capture test seam to assert on spdlog output.
    f.apply(make_file_rule("r1"), /*full_sync=*/true);
    CHECK(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);
}

// Governance finding (quality-engineer, F7 #2298): the interaction between the new
// Unsupported branch and the pre-existing policy_generation hold-on-failure logic
// (apply_rules only advances policy_generation_ when reconcile_failures == 0) was
// previously asserted only in a code comment, never at runtime. An Unsupported
// classification returns false WITHOUT throwing, so it must never increment
// reconcile_failures and must never block generation advancement - holding the
// generation on an all-Unsupported push (e.g. every rule on macOS) would make that
// agent re-push forever.
TEST_CASE("an all-unsupported push still advances policy_generation, never holds it",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    REQUIRE(f.engine->policy_generation() == 0);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(5);
    *p.add_rules() = make_file_rule("r1"); // unsupported: no mechanism in this fixture
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    CHECK(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);
    CHECK(f.engine->policy_generation() == 5); // advanced, not held
}

TEST_CASE("a production-order restart reconstructs unsupported_rules_ from cached KV",
          "[spark][guardian][reconcile][boot]") {
    // Mirrors "PRODUCTION boot order: wire_spark_engine before start_local" below -
    // unsupported_rules_ has no persisted representation of its own (it is derived
    // purely from re-running classify() against each cached rule during the
    // start_local() re-arm walk), so a restart must rebuild it correctly, in the
    // real wire-then-start_local order, not just the fixture's simplified order.
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};

    // Phase 1: persist a rule that is unsupported in THIS process, then go away.
    {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine; // no mechanism registered - file-change is unsupported
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        *p.add_rules() = make_file_rule("r1");
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        REQUIRE(engine.unsupported_counts_by_type().at(SparkType::File) == 1);
        engine.stop();
        spark_engine.stop();
    }

    // Phase 2: a fresh boot in PRODUCTION order (wire_spark_engine before start_local)
    // over that same store - no push this time, unsupported_rules_ must come back
    // purely from the start_local() re-arm walk over the cached rule.
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
    REQUIRE(engine.start_local().has_value());

    CHECK(engine.rule_count() == 1);
    CHECK(engine.spark_armed_rule_count() == 0);
    CHECK(engine.armed_guard_count() == 0);
    const auto counts = engine.unsupported_counts_by_type();
    REQUIRE(counts.count(SparkType::File) == 1);
    CHECK(counts.at(SparkType::File) == 1);

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("start_local degrades per-rule when a re-arm throws: the other cached rules "
          "still arm",
          "[spark][guardian][reconcile][boot]") {
    // #2238 item 1 (fixes BLOCKING-2a): guardian_engine.cpp's start_local() catches a
    // std::system_error thrown while re-arming a single cached rule (modelling a legacy
    // guard's std::thread ctor throwing under thread-creation failure) and continues to
    // the next rule instead of letting the throw escape and terminate the agent. Nothing
    // in production can force that throw deterministically (see the handover's survey of
    // guard_systemd.cpp / guard_file.cpp / guard_registry.cpp), so this drives it via
    // set_rearm_fault_hook_for_test, aimed at exactly one rule by id, and proves: (a)
    // start_local() still returns success, (b) the OTHER cached rules still arm, and (c)
    // an error is logged naming the failed rule.
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};

    // Phase 1: seed three rules with distinct service names, all armable via spark.
    {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        auto mech = std::make_unique<FakeServiceMechanism>();
        REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        *p.add_rules() = make_service_rule("r1", true, "SvcA");
        *p.add_rules() = make_service_rule("r2", true, "SvcB");
        *p.add_rules() = make_service_rule("r3", true, "SvcC");
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        // rung 9c PR-2 Unit 6: the arms are Accepted, not yet resolved, when dispatch
        // returns - settle before asserting the seeded state a later phase depends on.
        REQUIRE(yuzu::test::spin_until([&] { return engine.spark_armed_rule_count() == 3; }));
        engine.stop();
        spark_engine.stop();
    }

    // Phase 2: production order (wire_spark_engine before start_local), so spark is
    // Available during the re-arm walk and the un-poisoned rules can actually arm on
    // Linux (legacy guard start() stubs return false here - only the spark backend can
    // demonstrate "other rules still arm").
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    FakeServiceMechanism* mechanism = mech.get();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    engine.set_rearm_fault_hook_for_test([](const std::string& rule_id) {
        if (rule_id == "r2")
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "injected thread exhaustion");
    });

    REQUIRE(engine.start_local().has_value()); // degrade contract: success despite one poisoned rule

    // rung 9c PR-2 Unit 6: r1/r3's boot re-arms are Accepted, not yet resolved, when
    // start_local() returns - settle before asserting the degrade outcome.
    REQUIRE(yuzu::test::spin_until([&] { return engine.spark_armed_rule_count() == 2; }));

    // Assert BEFORE stop() - stop() unwinds spark watch state.
    CHECK(engine.rule_count() == 3);           // cache intact, including the poisoned rule
    CHECK(engine.spark_armed_rule_count() == 2); // r1 + r3 only
    const auto watched = mechanism->watched_snapshot();
    const bool has_a =
        std::any_of(watched.begin(), watched.end(), [](const std::string& k) { return k.find("SvcA") != std::string::npos; });
    const bool has_b =
        std::any_of(watched.begin(), watched.end(), [](const std::string& k) { return k.find("SvcB") != std::string::npos; });
    const bool has_c =
        std::any_of(watched.begin(), watched.end(), [](const std::string& k) { return k.find("SvcC") != std::string::npos; });
    CHECK(has_a);
    CHECK_FALSE(has_b); // the poisoned rule never armed
    CHECK(has_c);
    CHECK(mechanism->watching_count() == 2);

    // Read directly off the engine, not via spdlog: a captured-logger swap in the test
    // binary was found (macOS CI) to be invisible to spdlog:: calls made inside guardian_engine.cpp,
    // which is compiled into the separate libyuzu_agent_core shared library - the same class
    // of cross-image state-duplication problem as the #501 abseil hash-seed split. Plain
    // object-member state has no such hazard, hence last_rearm_degrade_message_for_test().
    // "re-armed=2" is deliberately not re-checked here - spark_armed_rule_count()==2 above
    // already proves the same fact more directly.
    const std::string degrade_msg = engine.last_rearm_degrade_message_for_test();
    CHECK(degrade_msg.find("r2") != std::string::npos);
    CHECK(degrade_msg.find("failed to re-arm") != std::string::npos);
    CHECK(degrade_msg.find("NOT enforcing") != std::string::npos);
    CHECK(degrade_msg.find("injected thread exhaustion") != std::string::npos);

    engine.set_rearm_fault_hook_for_test(nullptr);
    engine.stop();
    spark_engine.stop();
}

// ---------------------------------------------------------------------------
// #5513 boot re-arm catch-up
//
// A boot re-arm that failed at an already-acknowledged generation used to leave the agent
// reporting that generation, so the server's heartbeat reconcile (which only pushes while the
// reported value is BEHIND its current) never re-sent the rule. The engine now reports 0 while a
// boot re-arm is unresolved (GuardianEngine::boot_rearm_unresolved()) and clears that on the first
// clean application, so the server's catch-up push re-arms the rule.
//
// LIVE vs DORMANT. Production runs prefer_spark=false, where journal_maintenance_tick() returns at
// its `!prefer_spark_` guard: only the synchronous set (the start_local() walk) and the
// apply_rules() tail clear are reachable there. Every case below whose name says "dormant" needs
// prefer_spark=true (the tick-side set from a drained boot receipt, the tick-side clear, and the
// ledger latch) and is dormant code today; it is here so the flip PR knows what it turns on.
//
// Every Spark BOOT case runs in PRODUCTION ORDER (wire_spark_engine() before start_local()) over a
// RESTARTED engine on the same on-disk KV (the one post-boot case uses the fixture's wire_first
// flag instead), and forces its interleaving with the fake mechanism's
// gates rather than assuming what attach_rule() returns. hang_next_watch()/release_hang() is the
// FIRST park only: release_hang() latches open for the life of the mechanism, so any SECOND park
// in a case uses set_park_all_watches()/release_park_all(). set_late_watch_outcome() is consumed
// after both gates. A "flag HOLDS" assertion is only made after draining to quiescence (pending 0
// and no live backend worker), never while an arm may still be in flight.
// ---------------------------------------------------------------------------
namespace {

constexpr std::uint64_t kGen5513 = 7; // the persisted, already-acknowledged generation

std::string push_bytes_5513(const std::vector<gpb::GuaranteedStateRule>& rules,
                            std::uint64_t generation, bool full_sync = true) {
    gpb::GuaranteedStatePush p;
    p.set_full_sync(full_sync);
    p.set_policy_generation(generation);
    for (const auto& r : rules)
        *p.add_rules() = r;
    return p.SerializeAsString();
}

/// The same injected thread-creation-failure throw the "start_local degrades per-rule" test uses,
/// aimed at exactly one rule by id.
std::function<void(const std::string&)> rearm_throw_hook_5513(std::string target) {
    return [target = std::move(target)](const std::string& rule_id) {
        if (rule_id == target)
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "injected thread exhaustion");
    };
}

/// A restartable engine over ONE on-disk KV. SparkReconcileFixture cannot be used for the boot
/// cases because they need a SECOND engine incarnation reading what the first one persisted
/// (the fixture's KV, SparkEngine and mechanism live exactly as long as its one engine). Every
/// incarnation gets a fresh KvStore, SparkEngine and mechanism(s), the shape the "start_local
/// degrades per-rule" test already uses for its two phases. The backend-op deadline is widened
/// so no real clock can expire a parked claim: a case that needs a wedge expires the claim
/// itself with the runtime's synthetic clock.
struct BootRig5513 {
    yuzu::test::TempDbFile db_{unique_kv_path()}; // declared first: destroyed last
    std::unique_ptr<KvStore> kv;
    std::unique_ptr<SparkEngine> spark_engine; // null when built without spark
    FakeServiceMechanism* mechanism{nullptr};  // borrowed; owned by spark_engine
    FakeServiceMechanism* sibling_mechanism{nullptr}; // Registry type, only with_registry_sibling
    std::unique_ptr<GuardianEngine> engine;

    BootRig5513() = default;
    BootRig5513(const BootRig5513&) = delete;
    BootRig5513& operator=(const BootRig5513&) = delete;
    ~BootRig5513() { shutdown(); }

    void construct(bool prefer_spark, bool with_spark, bool with_registry_sibling = false) {
        auto opened = KvStore::open(db_.path);
        REQUIRE(opened.has_value());
        kv = std::make_unique<KvStore>(std::move(*opened));
        if (with_spark) {
            spark_engine = std::make_unique<SparkEngine>();
            auto mech = std::make_unique<FakeServiceMechanism>();
            mechanism = mech.get();
            REQUIRE(spark_engine->register_mechanism(SparkType::Service, std::move(mech))
                        .has_value());
            if (with_registry_sibling) {
                auto sib = std::make_unique<FakeServiceMechanism>();
                sibling_mechanism = sib.get();
                REQUIRE(spark_engine->register_mechanism(SparkType::Registry, std::move(sib))
                            .has_value());
            }
            spark_engine->start();
        }
        engine = std::make_unique<GuardianEngine>(kv.get(), "agent-test", prefer_spark);
        if (with_spark)
            engine->set_spark_backend_op_deadline_for_test(std::chrono::milliseconds{60'000});
    }

    /// Spark wiring; a caller wanting production order calls this BEFORE start_local().
    void wire() {
        REQUIRE(spark_engine != nullptr);
        engine->wire_spark_engine(spark_engine.get(), /*spark_disabled_by_config=*/false,
                                  [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine->spark_availability() == GuardianEngine::SparkAvailability::Available);
    }

    void release_gates() {
        for (FakeServiceMechanism* m : {mechanism, sibling_mechanism}) {
            if (m)
                m->release_all_gates();
        }
    }

    /// Releases every gate FIRST (a parked worker would otherwise outlive the engine that owns
    /// its claim), waits (bounded) for the released worker to finish, then tears down in the
    /// fixture's order: engine, then SparkEngine, then KV. The wait is an event-driven poll with
    /// no REQUIRE/CHECK (REQUIRE throws, and shutdown() also runs from the destructor, possibly
    /// during unwind); a timeout is reported on stderr, then teardown proceeds.
    void shutdown() {
        release_gates();
        if (engine &&
            !yuzu::test::spin_until([&] { return engine->active_io_workers() == 0; },
                                    std::chrono::seconds{10})) {
            std::fprintf(stderr,
                         "BootRig5513::shutdown: workers still alive after the bounded wait; "
                         "proceeding with teardown anyway\n");
        }
        engine.reset();
        if (spark_engine)
            spark_engine->stop();
        spark_engine.reset();
        mechanism = nullptr;
        sibling_mechanism = nullptr;
        kv.reset();
    }

    yuzu::agent::GuardianDispatchResult push(const std::vector<gpb::GuaranteedStateRule>& rules,
                                             std::uint64_t generation, bool full_sync = true) {
        return yuzu::agent::guardian_dispatch_push_bytes_for_test(
            *engine, push_bytes_5513(rules, generation, full_sync));
    }
    void push_ok(const std::vector<gpb::GuaranteedStateRule>& rules, std::uint64_t generation,
                 bool full_sync = true) {
        REQUIRE(push(rules, generation, full_sync).exit_code == 0);
    }

    /// Drives the heartbeat tick until `pred` holds or the (sanitizer-scaled) bound elapses.
    template <typename Pred>
    [[nodiscard]] bool tick_until(Pred pred,
                                  std::chrono::milliseconds timeout = std::chrono::seconds{10}) {
        return yuzu::test::spin_until(
            [&] {
                engine->journal_maintenance_tick();
                return pred();
            },
            timeout);
    }
    void tick_n(int n) {
        for (int i = 0; i < n; ++i)
            engine->journal_maintenance_tick();
    }

    /// QUIESCENT: nothing pending in the ack ledger and no backend arm/disarm still running (the
    /// shape this file's set_fail_next_watch loop uses), then a bounded COUNT of extra ticks so a
    /// tick that observed the quiescent state has certainly run. Never call while a gate is held.
    void quiesce() {
        REQUIRE(tick_until([&] {
            return engine->ack_pending_count_for_test() == 0 && engine->active_io_workers() == 0;
        }));
        tick_n(3);
    }

    /// Phase 1: a throwaway incarnation that persists `rules` at `generation`, settles, and shuts
    /// down. Leaves the KV holding the rules and the acknowledged generation.
    void seed(bool prefer_spark, bool with_spark,
              const std::vector<gpb::GuaranteedStateRule>& rules, std::uint64_t generation,
              bool with_registry_sibling = false) {
        construct(prefer_spark, with_spark, with_registry_sibling);
        if (with_spark)
            wire();
        REQUIRE(engine->start_local().has_value());
        push_ok(rules, generation);
        if (prefer_spark && with_spark) {
            REQUIRE(tick_until([&] { return engine->spark_armed_rule_count() == rules.size(); }));
        }
        quiesce();
        REQUIRE(engine->policy_generation() == generation);
        REQUIRE_FALSE(engine->boot_rearm_unresolved());
        shutdown();
    }
};

} // namespace

TEST_CASE("#5513 live (prefer_spark=false, spark wired, production order): a boot re-arm throw "
          "reports generation 0, and the same-generation catch-up push clears it",
          "[spark][guardian][reconcile][boot][5513]") {
    // The production configuration: prefer_spark is const false, spark_runtime_ is wired before
    // start_local() (so decide_retry() runs on the catch-up with a non-null runtime), and the
    // heartbeat tick returns at its prefer_spark guard, so the apply_rules() tail is the ONLY
    // clearer. Mutation: deleting the tail clear leaves the agent reporting 0 forever; deleting
    // the synchronous set leaves it reporting kGen5513 after the failed boot.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/true, {make_file_rule("r1")}, kGen5513);

    r.construct(false, true);
    r.wire();
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    const auto failures_before = r.engine->arm_failure_count();
    REQUIRE(r.engine->start_local().has_value()); // degrade contract: the throw does not escape

    CHECK(r.engine->policy_generation() == 0); // reported, not the persisted kGen5513
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->arm_failure_count() == failures_before + 1);
    CHECK(r.engine->ack_pending_count_for_test() == 0);
    const auto report = r.engine->generation_report();
    CHECK(report.reported == 0);
    CHECK(report.boot_rearm_unresolved);

    // The tick is not a clearer at prefer_spark=false: it returns before the ack drain.
    r.tick_n(3);
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->boot_rearm_unresolved());

    // The server's reconcile push at its current generation (the agent's reported 0 is behind).
    r.push_ok({make_file_rule("r1")}, kGen5513);
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->ack_pending_count_for_test() == 0);
    const auto cleared = r.engine->generation_report();
    CHECK(cleared.reported == kGen5513);
    CHECK_FALSE(cleared.boot_rearm_unresolved);
}

TEST_CASE("#5513 live (prefer_spark=false): a healthy boot re-arm never holds the reported "
          "generation",
          "[spark][guardian][reconcile][boot][5513]") {
    // Control for the legacy path: no throw, so the reported generation is the persisted one and
    // the flag never rises. Mutation: a set keyed on anything but a failed re-arm reports 0 here.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);

    r.construct(false, false);
    const auto failures_before = r.engine->arm_failure_count();
    REQUIRE(r.engine->start_local().has_value());
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->arm_failure_count() == failures_before);
    r.tick_n(3);
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
}

TEST_CASE("#5513 live (prefer_spark=false): a catch-up push the KV refuses leaves the flag set and "
          "the reported generation 0, until a push applies",
          "[spark][guardian][reconcile][boot][5513]") {
    // The persistent-failure shape on the production (legacy) path. A legacy re-arm failure at
    // APPLY time has no deterministic seam (reconcile_rule_locked's legacy branch never returns
    // Failed; the fault hook fires only in start_local()), so the catch-up is made to fail by a
    // real KV write failure instead: the rule persist is refused, apply_rules() returns the
    // error, and the flag must stay set on every refused attempt. Mutation: clearing the flag
    // before the persist reports kGen5513 here.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);

    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == 0);

    drop_kv_store_table_for_test(r.db_.path);
    for (int i = 0; i < 2; ++i) {
        const auto refused = r.push({make_file_rule("r1")}, kGen5513);
        CHECK(refused.exit_code != 0);
        CHECK(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->policy_generation() == 0);
    }

    recreate_kv_store_table_for_test(r.db_.path);
    r.push_ok({make_file_rule("r1")}, kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513);
}

TEST_CASE("#5513 live (prefer_spark=false): a catch-up whose generation persist fails clears the "
          "flag but reports the HELD generation, never a newer one",
          "[spark][guardian][reconcile][boot][5513][5547]") {
    // The flag clears on a clean APPLICATION; advancing the internal generation is a separate step
    // that needs the generation write to succeed. An empty delta push writes no rule, so the only
    // KV write is that generation persist: dropping the table makes exactly it fail. The agent
    // then reports the generation it really holds (kGen5513), which is BEHIND the pushed
    // kGen5513 + 1, so the server's reconcile keeps pushing; reporting the pushed value here
    // would be a false acknowledgment. Once the store is back, the same push persists and
    // advances, and a restart reads it from disk.
    //
    // #5547: this case used to clear the boot flag with an EMPTY DELTA, which now carries the boot
    // debt (an unattributed latch is inherited by every replacing application and discharged only
    // by a clean full_sync). So the flag is cleared first by a clean full_sync at the held
    // generation, with the KV intact; only then is the table dropped for the empty delta, which has
    // nothing left to carry. The next case pins that the delta alone cannot clear the debt.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);

    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());

    r.push_ok({make_file_rule("r1")}, kGen5513); // a clean full_sync discharges the boot debt
    REQUIRE_FALSE(r.engine->boot_rearm_unresolved());
    REQUIRE(r.engine->policy_generation() == kGen5513);

    drop_kv_store_table_for_test(r.db_.path);
    r.push_ok({}, kGen5513 + 1, /*full_sync=*/false); // nothing carried, tail clean, persist fails
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513); // held, below the server's current

    recreate_kv_store_table_for_test(r.db_.path);
    r.push_ok({}, kGen5513 + 1, /*full_sync=*/false);
    CHECK(r.engine->policy_generation() == kGen5513 + 1);

    r.shutdown();
    r.construct(false, false);
    REQUIRE(r.engine->start_local().has_value());
    CHECK(r.engine->policy_generation() == kGen5513 + 1); // durable
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
}

TEST_CASE("#5547 live (prefer_spark=false): boot debt is not cleared by an unrelated empty delta, "
          "only by a clean full_sync",
          "[spark][guardian][reconcile][boot][5513][5547]") {
    // AC-13 (flip gate): an unrelated delta must not clear boot_unresolved_. The boot re-arm
    // failure is recorded against r1 (tagged boot-origin; the application-wide latch is only the
    // allocation-failure fallback), and the omitting empty delta carries that record, so the
    // delta's application is not clean and the flag, and the reported generation 0, stay. A
    // full_sync at the next generation is the authoritative repair (it carries no per-rule
    // outcome). Mutation: the carry of sync_failed_ids in begin_delta_application deleted (the
    // delta clears the flag and reports kGen5513 + 1).
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);

    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());

    r.push_ok({}, kGen5513 + 1, /*full_sync=*/false);
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == 0); // reported, not the persisted kGen5513

    r.push_ok({make_file_rule("r1")}, kGen5513 + 1); // the authoritative full_sync
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513 + 1);
}

TEST_CASE("#5547 live (prefer_spark=false): a delta that names the failed boot rule as DISABLED "
          "drops its carried boot failure",
          "[spark][guardian][reconcile][boot][5513][5547]") {
    // A rule a push names is covered by it whatever its enabled flag: a disabled rule is disarmed,
    // not armed, and that is clean, so the record the boot failure left against r1 is dropped with
    // it (the omitting delta in the case above is the one that carries it). Mutation: the named
    // set narrowed to enabled rules (the boot record stays carried and the flag stays).
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());
    REQUIRE(r.engine->ack_boot_origin_for_test("r1"));

    r.push_ok({make_file_rule("r1", /*enabled=*/false)}, kGen5513 + 1, /*full_sync=*/false);
    CHECK_FALSE(r.engine->ack_boot_origin_for_test("r1"));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513 + 1);
}

TEST_CASE("#5547 live (prefer_spark=false): a failed full_sync's latch is carried through deltas, "
          "including one naming a rule, and a clean full_sync recovers",
          "[spark][guardian][reconcile][5547]") {
    // The production configuration has no tick-based advance, so every outcome here is decided in
    // apply_rules(). The latch is a real KV failure: with the table dropped, a full_sync's rule-key
    // sweep fails (list_entries), an unattributed failure that latches the application. Before
    // #5547 the next delta opened a fresh application, forgot the latch and acknowledged
    // kGen5513 + 1. Mutations: begin_delta_application not inheriting the latch; the discharge
    // deleted.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE_FALSE(r.engine->boot_rearm_unresolved());

    drop_kv_store_table_for_test(r.db_.path);
    r.push_ok({}, kGen5513 + 1); // full_sync: the sweep fails, the application latches
    recreate_kv_store_table_for_test(r.db_.path);
    CHECK(r.engine->policy_generation() == kGen5513);

    const auto delta = make_file_rule("r1");
    r.push_ok({delta}, kGen5513 + 1, /*full_sync=*/false);
    CHECK(r.engine->policy_generation() == kGen5513);
    r.push_ok({delta}, kGen5513 + 1, /*full_sync=*/false); // identical: a Reapply, still held
    CHECK(r.engine->policy_generation() == kGen5513);
    r.push_ok({}, kGen5513 + 1, /*full_sync=*/false);
    CHECK(r.engine->policy_generation() == kGen5513);

    r.push_ok({make_file_rule("r1")}, kGen5513 + 1); // a clean full_sync recovers
    CHECK(r.engine->policy_generation() == kGen5513 + 1);
    r.shutdown();
    r.construct(false, false);
    REQUIRE(r.engine->start_local().has_value());
    CHECK(r.engine->policy_generation() == kGen5513 + 1); // durable
}

TEST_CASE("#5547 live (prefer_spark=false): a clean full_sync after a latched one at the same "
          "generation clears the boot flag and acknowledges in that very call",
          "[spark][guardian][reconcile][boot][5513][5547]") {
    // Plan F5. The inherited latch must be discharged BEFORE the tail computes `clean`; discharged
    // after it, the repairing full_sync is judged unclean, leaves the flag set and does not
    // advance, and at prefer_spark=false nothing else (no tick) would advance until the next
    // identical re-push. Mutation: the discharge moved below `const bool clean`.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());

    drop_kv_store_table_for_test(r.db_.path);
    r.push_ok({}, kGen5513 + 1); // a latched full_sync
    recreate_kv_store_table_for_test(r.db_.path);
    REQUIRE(r.engine->boot_rearm_unresolved());
    REQUIRE(r.engine->policy_generation() == 0);

    r.push_ok({make_file_rule("r1")}, kGen5513 + 1); // clean, same generation as the latched one
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513 + 1);
}

TEST_CASE("#5547: a push naming a rule id twice is rejected with no state change",
          "[spark][guardian][reconcile][5547]") {
    // Duplicate ids are rejected beside the id-validity check, before the ack application is
    // replaced, before anything is hashed or written. The server cannot emit one (rule_id is the
    // primary key and pushes are built from the deployed set), so this is defensive against
    // hand-built pushes. Mutation: the uniqueness check deleted.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());
    const auto rules_before = r.engine->rule_count();
    const auto failures_before = r.engine->arm_failure_count();
    const auto holdoff_failures_before = r.engine->boot_catchup_failures_for_test();

    for (const bool full_sync : {true, false}) {
        const auto dup = r.push({make_file_rule("r1"), make_file_rule("r2"), make_file_rule("r1")},
                                kGen5513 + 1, full_sync);
        CHECK(dup.exit_code != 0);
        CHECK(dup.output.find("more than once") != std::string::npos);
        CHECK(r.engine->rule_count() == rules_before); // r1 was neither torn down nor re-persisted
        CHECK(r.engine->policy_generation() == 0);
        CHECK(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->arm_failure_count() == failures_before);
        CHECK(r.engine->boot_catchup_failures_for_test() == holdoff_failures_before);
        // The rejection precedes the ack application: the ledger still holds the boot record.
        CHECK(r.engine->ack_boot_origin_for_test("r1"));
    }
    // r2 was not persisted by the rejected pushes: a later valid full_sync still applies cleanly.
    r.push_ok({make_file_rule("r1")}, kGen5513 + 1);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513 + 1);
    CHECK(r.engine->rule_count() == rules_before);
}

TEST_CASE("#5547 live (prefer_spark=false): a synchronous boot failure keeps its rule identity "
          "across unrelated deltas, and only a push naming the rule that arms it cleanly clears it",
          "[spark][guardian][reconcile][boot][5513][5547]") {
    // AC-13 (flip gate). The boot failure is recorded against r1 (tagged boot-origin), not as an
    // application-wide latch. Unrelated deltas carry it (the flag, the reported 0 and the #5513
    // back-off counters all stay), and a delta naming r1 that arms it cleanly drops exactly that
    // entry: the gap is closed, so the flag clears in that call. Under the previous rule-less
    // latch the last step could not clear (the latch is inherited by every later application).
    // Mutations: note_boot_rearm_failure_locked() calling latch_failure() only (the last step
    // fails); passing boot_origin=false (the tag assertions fail).
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->ack_boot_origin_for_test("r1"));
    CHECK_FALSE(r.engine->ack_latched_for_test()); // identity, not the rule-less latch

    for (int i = 0; i < 3; ++i) {
        r.push_ok({make_file_rule("r2")}, kGen5513, /*full_sync=*/false); // unrelated, omits r1
        CHECK(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->policy_generation() == 0);
        CHECK(r.engine->boot_catchup_failures_for_test() == 0);
        CHECK(r.engine->boot_report_holdoff_for_test() == 0);
        CHECK(r.engine->ack_boot_origin_for_test("r1")); // carried
    }

    r.push_ok({make_file_rule("r1")}, kGen5513, /*full_sync=*/false); // names r1, arms cleanly
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->ack_boot_origin_for_test("r1"));
}

TEST_CASE("#5547 live (prefer_spark=false): repeated unrelated deltas neither extend nor "
          "replenish the #5513 holdoff",
          "[spark][guardian][reconcile][boot][5513][5547]") {
    // A failed full_sync catch-up earns the back-off (failure 1, holdoff 1). A delta is never the
    // catch-up (the server re-pushes full_sync=true), and an unrelated delta now carries the
    // inherited debt so it is always unclean: without the full_sync gate on the whole holdoff
    // branch a stream of operator deltas would keep raising the counter and the holdoff.
    // Mutation: the `&& push.full_sync()` gate removed.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());

    drop_kv_store_table_for_test(r.db_.path);
    r.push_ok({}, kGen5513); // full_sync whose KV sweep fails: unclean, counts
    recreate_kv_store_table_for_test(r.db_.path);
    REQUIRE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->boot_catchup_failures_for_test() == 1);
    CHECK(r.engine->boot_report_holdoff_for_test() == 1);

    for (int i = 0; i < 3; ++i) {
        r.push_ok({make_file_rule("r2")}, kGen5513, /*full_sync=*/false);
        CHECK(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->boot_catchup_failures_for_test() == 1);
        CHECK(r.engine->boot_report_holdoff_for_test() == 1);
    }
    CHECK(r.engine->generation_report().reported == kGen5513); // consumes the one holdoff beat
    for (int i = 0; i < 3; ++i) {
        r.push_ok({make_file_rule("r2")}, kGen5513, /*full_sync=*/false);
        CHECK(r.engine->boot_catchup_failures_for_test() == 1);
        CHECK(r.engine->boot_report_holdoff_for_test() == 0); // not replenished
    }

    r.push_ok({make_file_rule("r1")}, kGen5513); // the real catch-up (full_sync) clears it
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->boot_catchup_failures_for_test() == 0);
}

namespace {

/// Boots r1 (a Spark arm parked in watch()), then pushes a DELTA naming only `other` so the
/// replacing application no longer names r1. Leaves the boot receipt carried and pending.
void boot_hang_then_omitting_delta_5547(BootRig5513& r, const gpb::GuaranteedStateRule& named) {
    using namespace std::chrono_literals;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);
    r.construct(true, true);
    r.wire(); // production order
    r.mechanism->hang_next_watch();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s)); // the boot arm is IN watch()
    REQUIRE(r.engine->ack_pending_count_for_test() == 1);
    REQUIRE(r.engine->ack_boot_origin_for_test("r1"));
    REQUIRE_FALSE(r.engine->boot_rearm_unresolved());

    r.push_ok({named}, kGen5513, /*full_sync=*/false);
}

} // namespace

TEST_CASE("#5547 dormant (prefer_spark=true): a boot arm that fails late AFTER an omitting delta "
          "still sets the boot flag, through the carried origin",
          "[spark][guardian][reconcile][boot][5513][5547][dormant]") {
    // The delta replaced the boot application, so boot_app_open_ is false when the carried
    // receipt drains as a failure; only the entry's boot-origin tag can set the flag. Mutation:
    // the tick's set side reverted to `if (boot_app_open_)` (the flag never sets).
    BootRig5513 r;
    boot_hang_then_omitting_delta_5547(r, make_file_rule("r2"));
    CHECK(r.engine->ack_pending_count_for_test() == 1); // carried, not dropped
    CHECK(r.engine->ack_boot_origin_for_test("r1"));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());

    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    CHECK(r.engine->policy_generation() == 0);

    // A full_sync naming r1 repairs it: the arm commits and the tick clears the flag.
    r.push_ok({make_service_rule("r1")}, kGen5513);
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
}

TEST_CASE("#5547 dormant (prefer_spark=true): a delta that names a still-pending boot rule keeps "
          "the boot tag on the same claim, and the flag sets when it then fails",
          "[spark][guardian][reconcile][boot][5513][5547][dormant]") {
    // PR-A returns the existing in-flight claim for an identical re-push, so the replacing
    // application's add_pending() sees the SAME claim the boot application registered and the
    // ledger keeps the boot tag (boot_claims). Mutation: add_pending() not given the engine's
    // boot flag AND the boot_claims identity ignored (the tag assertion and the flag fail).
    BootRig5513 r;
    boot_hang_then_omitting_delta_5547(r, make_service_rule("r1")); // names r1 (identical)
    CHECK(r.engine->ack_pending_count_for_test() == 1);
    CHECK(r.engine->ack_boot_origin_for_test("r1")); // same claim: tag kept

    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    CHECK(r.engine->policy_generation() == 0);
}

TEST_CASE("#5547 dormant (prefer_spark=true): a drain that throws after committing a boot-origin "
          "failure still publishes it",
          "[spark][guardian][reconcile][boot][5513][5547][dormant]") {
    // The drain commits the failure (counters, boot out-flag) and a later step in the same
    // receipt throws before the erase from `pending`. The next drain finds the receipt already
    // counted and reports nothing new, so the engine must consume the outputs the throwing drain
    // had already produced. Mutation: the tick consuming them only on a normal return (the flag
    // never sets and the failure is never counted).
    BootRig5513 r;
    boot_hang_then_omitting_delta_5547(r, make_file_rule("r2"));
    const auto failures_before = r.engine->arm_failure_count();
    const auto maint_before = r.engine->ack_maint_exceptions();
    int calls = 0;
    int throws = 0;
    r.engine->set_ack_drain_after_accounting_hook_for_test([&](std::string_view rule_id) {
        if (rule_id != "r1")
            return;
        ++calls;
        if (throws == 0) {
            ++throws;
            throw std::runtime_error("injected drain fault");
        }
    });

    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    r.tick_n(3); // re-drain: the receipt is already counted and must not be counted again
    CHECK(r.engine->policy_generation() == 0);
    CHECK(throws == 1);
    CHECK(calls >= 2); // the re-drain reached the same receipt again
    CHECK(r.engine->ack_maint_exceptions() == maint_before + 1);
    CHECK(r.engine->arm_failure_count() == failures_before + 1);
    CHECK(r.engine->boot_rearm_unresolved());
}

namespace {

/// C3 body. An allocation failure after begin_*_application() has published the new ack
/// application unwinds out of apply_rules() (dispatch() has no try around it). `full_sync`
/// selects the push shape. The meaningful assertions are that the heartbeat tick, which
/// acknowledges any application whose pending set is empty and that holds no failure, does NOT
/// acknowledge the generation of the application the unwind left behind, and that the ledger holds
/// a latched failure. (An empty unlatched application already returns Reapply from decide_retry, so
/// a "next identical push is a Reapply" assertion would pass without the guard.)
void run_unwind_after_publication_5547(bool full_sync) {
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);
    r.construct(true, true);
    r.wire();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.tick_until([&] { return r.engine->spark_armed_rule_count() == 1; }));
    r.quiesce();
    REQUIRE(r.engine->policy_generation() == kGen5513);
    REQUIRE_FALSE(r.engine->ack_latched_for_test());

    r.engine->set_apply_post_drain_hook_for_test([] { throw std::bad_alloc{}; });
    CHECK_THROWS_AS(r.push({make_service_rule("r1")}, kGen5513 + 1, full_sync), std::bad_alloc);
    r.engine->set_apply_post_drain_hook_for_test(nullptr);

    CHECK(r.engine->ack_latched_for_test());
    r.tick_n(5); // a published, empty, unlatched application would be acknowledged here
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK(r.engine->ack_latched_for_test());

    // An authoritative full_sync repairs it and the generation then advances.
    r.push_ok({make_service_rule("r1")}, kGen5513 + 1);
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513 + 1; }));
    CHECK_FALSE(r.engine->ack_latched_for_test());
}

} // namespace

TEST_CASE("#5547 unwind guard: a throw after the ack application is published latches it, so the "
          "tick never acknowledges the generation (full_sync)",
          "[spark][guardian][reconcile][5547][unwind]") {
    // Mutations: the guard's fn never assigned; the guard never armed (committed left true); the
    // guard disarmed immediately after arming.
    run_unwind_after_publication_5547(/*full_sync=*/true);
}

TEST_CASE("#5547 unwind guard: a throw after the ack application is published latches it, so the "
          "tick never acknowledges the generation (delta)",
          "[spark][guardian][reconcile][5547][unwind]") {
    run_unwind_after_publication_5547(/*full_sync=*/false);
}

TEST_CASE("#5547 unwind guard: a throw between the guard's assignment and the application's "
          "publication is a clean abort that leaves the open application untouched and the guard "
          "disarmed",
          "[spark][guardian][reconcile][5547][unwind]") {
    // Plan F7. The hook fires after fn is assigned (step 2) and before begin_*_application()
    // (step 3). The push returns std::unexpected and never escapes dispatch(), and the
    // application that is still current (clean here) must not be latched: a guard armed at the
    // fn assignment would fire during this return. Mutation: `committed = false` moved to
    // immediately after the fn assignment.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);
    r.construct(false, false);
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE_FALSE(r.engine->ack_latched_for_test());
    const auto failures_before = r.engine->arm_failure_count();
    const auto rules_before = r.engine->rule_count();

    for (const bool full_sync : {true, false}) {
        r.engine->set_apply_pre_begin_hook_for_test([] { throw std::bad_alloc{}; });
        const auto reply = r.push({make_file_rule("r1")}, kGen5513 + 1, full_sync);
        r.engine->set_apply_pre_begin_hook_for_test(nullptr);
        CHECK(reply.exit_code != 0);
        CHECK_FALSE(r.engine->ack_latched_for_test());
        CHECK(r.engine->policy_generation() == kGen5513);
        CHECK(r.engine->arm_failure_count() == failures_before);
        CHECK(r.engine->rule_count() == rules_before);
    }

    // Nothing was published, so the next clean push applies and advances normally.
    r.push_ok({make_file_rule("r1")}, kGen5513 + 1);
    CHECK(r.engine->policy_generation() == kGen5513 + 1);
    CHECK_FALSE(r.engine->ack_latched_for_test());
}

TEST_CASE("#5513 dormant (prefer_spark=true): a boot arm that drains as a failure reports 0, and "
          "only the tick clears it once the catch-up arm commits",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Boot arm parked in watch() (Accepted, pending), then released with a late refusal: the drain
    // folds it as a failure on the BOOT application, which sets the flag (the tick-side set). The
    // catch-up push re-arms through apply_rules() but its arm is parked too, so the tail cannot
    // clear (pending), and the tick must not clear while the receipt is Pending; the clear comes
    // from the tick once the arm commits. Mutations: deleting the tick-side set never reaches 0;
    // deleting the tick-side clear (or leaving only the tail clear) never returns to kGen5513.
    using namespace std::chrono_literals;
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire(); // production order
    r.mechanism->hang_next_watch();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s)); // the boot arm is IN watch()

    // Accepted alone never holds: the receipt is pending, not failed.
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->ack_pending_count_for_test() == 1);

    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    CHECK(r.engine->policy_generation() == 0);

    // The catch-up arm is held in watch() by the park-all gate (the hang gate is latched open).
    r.mechanism->set_park_all_watches();
    const auto pending_reply = r.push({make_service_rule("r1")}, kGen5513);
    REQUIRE(pending_reply.exit_code == 0);
    // The push_rules reply text reads the REPORTED generation, so while the flag is set it says 0
    // (not the persisted kGen5513) even though the push itself was accepted.
    CHECK(pending_reply.output.find(" generation=0 ") != std::string::npos);
    REQUIRE(yuzu::test::spin_until([&] { return r.mechanism->parked_watch_count() == 1; }));
    CHECK(r.engine->policy_generation() == 0); // the tail cannot clear: the receipt is pending
    CHECK(r.engine->boot_rearm_unresolved());
    for (int i = 0; i < 3; ++i) {
        r.engine->journal_maintenance_tick(); // a pending receipt must not clear it either
        CHECK(r.engine->policy_generation() == 0);
        CHECK(r.engine->boot_rearm_unresolved());
    }

    r.mechanism->release_park_all();
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
}

namespace {

/// T4 body. `singleton` seeds only the throwing rule (an empty ledger after boot: nothing for any
/// sibling receipt to drain); otherwise two siblings arm and commit beside it.
void run_boot_throw_drained_before_push_5513(bool singleton) {
    constexpr std::uint64_t kGen = 9;
    BootRig5513 r;
    const std::vector<gpb::GuaranteedStateRule> all =
        singleton ? std::vector<gpb::GuaranteedStateRule>{make_service_rule("r2", true, "SvcB")}
                  : std::vector<gpb::GuaranteedStateRule>{make_service_rule("r1", true, "SvcA"),
                                                         make_service_rule("r2", true, "SvcB"),
                                                         make_service_rule("r3", true, "SvcC")};
    r.seed(true, true, all, kGen);

    r.construct(true, true);
    r.wire(); // production order
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r2"));
    const auto failures_before = r.engine->arm_failure_count();
    REQUIRE(r.engine->start_local().has_value());

    // Set synchronously by the walk's catch, before any tick has run.
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == 0);
    const auto report = r.engine->generation_report();
    CHECK(report.reported == 0);
    CHECK(report.boot_rearm_unresolved);

    if (!singleton)
        REQUIRE(r.tick_until([&] { return r.engine->spark_armed_rule_count() == 2; }));
    // Drain to QUIESCENT before asserting the flag HOLDS: the sibling receipts have committed and
    // the boot application has nothing pending and no counted failure, so the tick's can_advance()
    // is true. Only the failure latch keeps it false.
    r.quiesce();
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->arm_failure_count() == failures_before + 1);
    CHECK(r.engine->spark_armed_rule_count() == (singleton ? 0u : 2u));

    // The catch-up push at the server's generation arms the rule and the tick clears the flag.
    r.push_ok(all, kGen);
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->spark_armed_rule_count() == all.size());
}

} // namespace

TEST_CASE("#5513 dormant (prefer_spark=true): a boot throw beside committed siblings stays "
          "unresolved after the tick drains to quiescence (the ledger latch)",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // The tripwire for the tick-side clear. The two sibling arms commit and drain clean, so the
    // boot application has pending 0, no counted failure and (without the latch) can_advance() is
    // TRUE: the first maintenance tick would erase the flag before the first heartbeat ever read
    // it. Mutation: delete the latch_failure() in the synchronous set helper and the
    // post-quiescence CHECKs fail (flag false, reported kGen).
    run_boot_throw_drained_before_push_5513(/*singleton=*/false);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a boot throw as the ONLY cached rule stays "
          "unresolved across ticks (empty ledger, the ledger latch)",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Singleton variant of the case above: no sibling receipt at all, so can_advance() is true on
    // the very first tick unless the latch holds it. Same mutation, red on the first tick.
    run_boot_throw_drained_before_push_5513(/*singleton=*/true);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a boot arm the runtime refuses SYNCHRONOUSLY "
          "(ReconcileOutcome::Failed) reports 0, holds across ticks and refused pushes, and a "
          "clean catch-up clears it",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // The only test that reaches start_local()'s `case ReconcileOutcome::Failed:` arm (every
    // sibling goes through the throw catches or the async drain). The refusal is REAL and needs
    // no timing: GuardianSparkRuntime::begin_stop() before start_local() makes attach_core()
    // return Failed("stopping") at its first locked check, which attach_rule() returns as
    // unexpected and reconcile_rule_locked() maps to Failed with no receipt registered.
    // (apply_rules() can never observe this under mtx_, because stop() holds it across
    // begin_stop(); calling it directly on the runtime ahead of the boot walk is the test-only
    // reach.) Because the runtime stays stopped, a push of the same rule is refused too, so the
    // clearing push is the operator removing the rule: an application with nothing to arm is
    // clean. Mutation: deleting note_boot_rearm_failure_locked() from the Failed arm reports
    // kGen5513 and no unresolved flag right after start_local().
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire(); // production order
    auto* rt = r.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    rt->begin_stop();
    const auto failures_before = r.engine->arm_failure_count();
    REQUIRE(r.engine->start_local().has_value());

    // Set synchronously by the walk, before any tick has run.
    CHECK(r.engine->policy_generation() == 0); // reported, not the persisted kGen5513
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->arm_failure_count() == failures_before + 1);
    CHECK(r.engine->ack_pending_count_for_test() == 0); // a refusal registers no receipt
    CHECK(r.engine->spark_armed_rule_count() == 0);
    const auto report = r.engine->generation_report();
    CHECK(report.reported == 0);
    CHECK(report.boot_rearm_unresolved);

    // Nothing is pending, so only the failure latch keeps the tick from clearing it.
    r.tick_n(3);
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->boot_rearm_unresolved());

    // The catch-up push at the server's generation re-attempts the arm and is refused again.
    r.push_ok({make_service_rule("r1")}, kGen5513);
    r.tick_n(3);
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->arm_failure_count() == failures_before + 2);

    // A clean catch-up: the server's rule set no longer carries the refused rule.
    r.push_ok({}, kGen5513);
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->arm_failure_count() == failures_before + 2);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a healthy but SLOW boot arm never holds the "
          "reported generation at any step",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // The boot arm is parked in watch() (Accepted, pending) while ticks run, then released and
    // committed. Mutations: a set on Accepted alone, or one keyed on !can_advance(), reports 0 at
    // the first or the mid-hang check.
    using namespace std::chrono_literals;
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire();
    r.mechanism->hang_next_watch();
    const auto failures_before = r.engine->arm_failure_count();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s));

    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->ack_pending_count_for_test() == 1);
    for (int i = 0; i < 3; ++i) {
        r.engine->journal_maintenance_tick(); // drains: the receipt is still Pending
        CHECK(r.engine->policy_generation() == kGen5513);
        CHECK_FALSE(r.engine->boot_rearm_unresolved());
    }

    r.mechanism->release_hang(); // the late outcome is the default: the arm succeeds
    REQUIRE(r.tick_until([&] { return r.engine->spark_armed_rule_count() == 1; }));
    r.quiesce();
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->arm_failure_count() == failures_before);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a persistently failing rule holds the reported "
          "generation at 0 across every catch-up, and the first clean push clears it",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Boot failure as in the drained-failure case above, then three catch-up pushes each preceded
    // by a single-shot set_fail_next_watch(). A refusal may resolve synchronously (Failed) or
    // asynchronously (drained), and BOTH hold, so the case never depends on which. Each iteration
    // drains to quiescence BEFORE re-arming the single-shot (an arm still in flight would consume
    // it, the flake the boot_inert refusal loop in this file documents). Mutation: a clear fired
    // by begin_*_application or by a Reapply flips the reported value to kGen5513 mid-loop.
    using namespace std::chrono_literals;
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire();
    r.mechanism->hang_next_watch();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s));
    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    r.quiesce();
    REQUIRE(r.engine->policy_generation() == 0);

    auto last_failures = r.engine->arm_failure_count();
    for (int i = 0; i < 3; ++i) {
        r.mechanism->set_fail_next_watch();
        r.push_ok({make_service_rule("r1")}, kGen5513);
        CHECK(r.engine->policy_generation() == 0); // right after the push, before any drain
        CHECK(r.engine->boot_rearm_unresolved());
        r.quiesce();
        CHECK(r.engine->policy_generation() == 0);
        CHECK(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->spark_armed_rule_count() == 0);
        const auto failures = r.engine->arm_failure_count();
        CHECK(failures > last_failures); // each refused attempt is counted
        last_failures = failures;
    }

    r.push_ok({make_service_rule("r1")}, kGen5513); // no injected fault: the arm commits
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->spark_armed_rule_count() == 1);
}

namespace {

/// #5513 back-off rig: the boot arm is refused SYNCHRONOUSLY (the runtime is stopped before the
/// boot walk, exactly as the "refuses SYNCHRONOUSLY" case above), and it stays stopped, so every
/// later push of the rule is refused too and reaches apply_rules()' tail with the flag still set.
/// That is the only deterministic way to produce several FAILED catch-ups in a row, hence
/// [dormant] (prefer_spark=true).
void stage_refused_boot_5513(BootRig5513& r) {
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);
    r.construct(true, true);
    r.wire(); // production order
    auto* rt = r.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    rt->begin_stop();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());
}

/// Consumes exactly `real` heartbeat reports and asserts each is the REAL persisted generation
/// with the companion still set, then ONE more asserting the holdoff is spent (reported 0,
/// companion set). Calls generation_report() exactly real + 1 times.
void expect_backoff_reports_5513(GuardianEngine& e, std::uint32_t real) {
    for (std::uint32_t i = 0; i < real; ++i) {
        const auto rep = e.generation_report();
        CHECK(rep.reported == kGen5513);
        CHECK(rep.boot_rearm_unresolved);
    }
    const auto spent = e.generation_report();
    CHECK(spent.reported == 0);
    CHECK(spent.boot_rearm_unresolved);
    CHECK(e.boot_report_holdoff_for_test() == 0);
}

} // namespace

TEST_CASE("#5513 back-off dormant (prefer_spark=true): each failed catch-up earns the next "
          "heartbeats' real report, escalating 1, 2, 4, 8, 10, 10, and a re-push replaces it",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Reported-value sequence asserted (R = the real persisted kGen5513 with the companion set,
    // Z = 0 with the companion set): after the boot failure alone Z (no failed catch-up yet);
    // after catch-up #1: R Z; #2: R R Z; #3 (only ONE of its 4 consumed, so a re-push replaces
    // the remainder): R; #4: exactly 8 R then Z; #5 and #6: 10 R then Z each. policy_generation()
    // (the const accessor __guard__ replies use) is 0 throughout, and the internal generation is
    // never touched. Mutations: dropping the holdoff set leaves Z at #1; dropping the cap
    // reports 16 R at #5/#6; `holdoff +=` instead of `=` reports 11 R at #4; consuming nothing
    // in generation_report() never reaches Z.
    BootRig5513 r;
    stage_refused_boot_5513(r);

    // The boot failure alone is not a failed catch-up: no holdoff, so the report is 0 and it
    // does not decay across repeated reads.
    CHECK(r.engine->boot_catchup_failures_for_test() == 0);
    CHECK(r.engine->boot_report_holdoff_for_test() == 0);
    for (int i = 0; i < 3; ++i) {
        const auto rep = r.engine->generation_report();
        CHECK(rep.reported == 0);
        CHECK(rep.boot_rearm_unresolved);
    }

    const std::uint32_t expected[] = {1, 2, 4, 8, 10, 10};
    for (std::uint32_t i = 0; i < 6; ++i) {
        r.push_ok({make_service_rule("r1")}, kGen5513); // refused again: the tail sees !clean
        CHECK(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->policy_generation() == 0);
        CHECK(r.engine->boot_catchup_failures_for_test() == i + 1);
        CHECK(r.engine->boot_report_holdoff_for_test() == expected[i]);
        if (i == 2) {
            // Consume ONE of the 4: the next push must REPLACE the remaining 3, not add to it.
            const auto rep = r.engine->generation_report();
            CHECK(rep.reported == kGen5513);
            CHECK(rep.boot_rearm_unresolved);
            CHECK(r.engine->boot_report_holdoff_for_test() == 3);
            continue;
        }
        expect_backoff_reports_5513(*r.engine, expected[i]);
        CHECK(r.engine->policy_generation() == 0); // reads never leak the holdoff
    }
    // The internal value is untouched by any of it: a clean push at the same generation clears
    // the flag and the reported value returns to it.
    r.push_ok({}, kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513);
}

TEST_CASE("#5513 back-off dormant (prefer_spark=true): the failure counter saturates, the holdoff "
          "holds at the cap, and a clean push clears the back-off",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // 40 failed catch-ups: past the counter's 16 cap and past 32, where an uncapped counter
    // would shift by >= 32 (undefined; on x86 it wraps and the holdoff collapses to 1). The
    // holdoff must still be exactly the 10-heartbeat ceiling. Then a clean push with holdoff
    // still unspent: the flag clears, the back-off state is reset, and the report is the real
    // value with no companion. Mutations: no counter cap (holdoff 1 or UBSan at failure 33);
    // no reset of the two members on the tail clear (accessors stay 16 / 10 after the clear).
    BootRig5513 r;
    stage_refused_boot_5513(r);

    for (std::uint32_t i = 1; i <= 40; ++i) {
        r.push_ok({make_service_rule("r1")}, kGen5513);
        REQUIRE(r.engine->boot_catchup_failures_for_test() == std::min<std::uint32_t>(i, 16));
        if (i >= 5)
            REQUIRE(r.engine->boot_report_holdoff_for_test() ==
                    GuardianEngine::kBootReportBackoffMaxHeartbeats);
    }
    CHECK(r.engine->boot_report_holdoff_for_test() == 10);
    CHECK(r.engine->policy_generation() == 0);

    r.push_ok({}, kGen5513); // clean: the operator removed the refused rule
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->boot_catchup_failures_for_test() == 0);
    CHECK(r.engine->boot_report_holdoff_for_test() == 0);
    for (int i = 0; i < 3; ++i) {
        const auto rep = r.engine->generation_report();
        CHECK(rep.reported == kGen5513);
        CHECK_FALSE(rep.boot_rearm_unresolved);
    }
    CHECK(r.engine->policy_generation() == kGen5513);
}

TEST_CASE("#5513 back-off dormant (prefer_spark=true): a failed push with NO unresolved boot "
          "re-arm neither counts nor holds off, and a healthy boot always reports the real "
          "generation",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Healthy boot (flag never set), then a later push of the rule is refused once: that is an
    // ordinary held push, not a boot catch-up. Mutations: dropping the
    // `boot_unresolved_` term of the tail's else-if counts it (accessors 1 / 1); applying or
    // consuming holdoff without the flag would show here only through those accessors, since
    // the report would read {G, false} either way.
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);
    r.construct(true, true);
    r.wire();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.tick_until([&] { return r.engine->spark_armed_rule_count() == 1; }));
    r.quiesce();
    for (int i = 0; i < 3; ++i) {
        const auto rep = r.engine->generation_report();
        CHECK(rep.reported == kGen5513);
        CHECK_FALSE(rep.boot_rearm_unresolved);
    }

    // A single-shot refusal (resolved synchronously or drained, the case does not depend on
    // which): the push reaches the tail !clean, but the flag was never set. The rule is pushed
    // with changed content so it is rebuilt: an identical push of the healthy rule is a skip
    // (#4415) and would never reach the mechanism.
    const auto failures_before = r.engine->arm_failure_count();
    r.mechanism->set_fail_next_watch();
    r.push_ok({renamed_rule(make_service_rule("r1"), "r1-v2")}, kGen5513);
    r.quiesce();
    CHECK(r.engine->arm_failure_count() > failures_before); // the push did fail to arm
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->boot_catchup_failures_for_test() == 0);
    CHECK(r.engine->boot_report_holdoff_for_test() == 0);
    const auto rep = r.engine->generation_report();
    CHECK(rep.reported == kGen5513);
    CHECK_FALSE(rep.boot_rearm_unresolved);
}

TEST_CASE("#5513 back-off live (prefer_spark=false): pushes that return before the tail (invalid "
          "rule id, KV refusal) are not failed catch-ups and earn no holdoff",
          "[spark][guardian][reconcile][boot][5513]") {
    // The #4665 reject and the put_rule early return both leave the boot application's flag
    // owned by it and must not count. Mutation: moving the count to the top of apply_rules (or
    // counting any non-ok return) reports the real generation after the first refused push.
    BootRig5513 r;
    r.seed(/*prefer_spark=*/false, /*with_spark=*/false, {make_file_rule("r1")}, kGen5513);

    r.construct(false, false);
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r1"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());

    CHECK(r.push({make_file_rule("")}, kGen5513).exit_code != 0); // invalid rule_id: rejected
    CHECK(r.engine->boot_catchup_failures_for_test() == 0);
    CHECK(r.engine->boot_report_holdoff_for_test() == 0);

    drop_kv_store_table_for_test(r.db_.path);
    for (int i = 0; i < 2; ++i) {
        CHECK(r.push({make_file_rule("r1")}, kGen5513).exit_code != 0); // put_rule refused
        CHECK(r.engine->boot_catchup_failures_for_test() == 0);
        CHECK(r.engine->boot_report_holdoff_for_test() == 0);
        const auto rep = r.engine->generation_report();
        CHECK(rep.reported == 0);
        CHECK(rep.boot_rearm_unresolved);
    }

    recreate_kv_store_table_for_test(r.db_.path);
    r.push_ok({make_file_rule("r1")}, kGen5513);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    const auto cleared = r.engine->generation_report();
    CHECK(cleared.reported == kGen5513);
    CHECK_FALSE(cleared.boot_rearm_unresolved);
}

TEST_CASE("#5513 back-off dormant (prefer_spark=true): the tick's can_advance() clear resets the "
          "back-off",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Boot arm drained as a failure (flag set by the tick), then a catch-up whose arm is parked
    // (Accepted, pending): the tail sees !clean and starts the back-off (failure 1, holdoff 1);
    // ticks while it is pending neither clear nor consume it. Releasing the arm lets the TICK
    // clear the flag, and that clear (not the tail's) must reset both members. Mutation:
    // deleting the two resets from the tick's clear leaves 1 / 1 after the flag is gone.
    using namespace std::chrono_literals;
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire();
    r.mechanism->hang_next_watch();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s));
    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    CHECK(r.engine->boot_catchup_failures_for_test() == 0); // the boot failure is not a catch-up
    CHECK(r.engine->boot_report_holdoff_for_test() == 0);

    r.mechanism->set_park_all_watches();
    REQUIRE(r.push({make_service_rule("r1")}, kGen5513).exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] { return r.mechanism->parked_watch_count() == 1; }));
    CHECK(r.engine->boot_catchup_failures_for_test() == 1);
    CHECK(r.engine->boot_report_holdoff_for_test() == 1);
    for (int i = 0; i < 3; ++i) {
        r.engine->journal_maintenance_tick();
        CHECK(r.engine->boot_catchup_failures_for_test() == 1);
        CHECK(r.engine->boot_report_holdoff_for_test() == 1);
    }

    r.mechanism->release_park_all();
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->boot_catchup_failures_for_test() == 0);
    CHECK(r.engine->boot_report_holdoff_for_test() == 0);
    const auto rep = r.engine->generation_report();
    CHECK(rep.reported == kGen5513);
    CHECK_FALSE(rep.boot_rearm_unresolved);
}

TEST_CASE("#5513 dormant (prefer_spark=true): one rule fixed and one still failing keeps the "
          "reported generation at 0 until a fully clean application",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // r1 (Registry, its own mechanism) arms cleanly every time; r2 (Service) fails at boot (late
    // refusal) and on the first catch-up (single-shot refusal on the Service mechanism only). After
    // the first catch-up a rule IS armed, yet the application is not clean. Mutation: a clear keyed
    // on "any rule armed" instead of "every rule clean" reports kGen5513 after the first catch-up.
    using namespace std::chrono_literals;
    const std::vector<gpb::GuaranteedStateRule> rules = {make_registry_rule("r1"),
                                                         make_service_rule("r2", true, "SvcB")};
    BootRig5513 r;
    r.seed(true, true, rules, kGen5513, /*with_registry_sibling=*/true);

    r.construct(true, true, /*with_registry_sibling=*/true);
    r.wire();
    r.mechanism->hang_next_watch(); // only r2 uses the Service mechanism
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s));
    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    r.quiesce();
    REQUIRE(r.engine->policy_generation() == 0);
    REQUIRE(r.engine->spark_armed_rule_count() == 1); // r1 armed at boot, r2 did not

    r.mechanism->set_fail_next_watch(); // Service mechanism only
    r.push_ok(rules, kGen5513);
    r.quiesce();
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->spark_armed_rule_count() == 1); // r1 re-armed, r2 still not

    r.push_ok(rules, kGen5513); // clean
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->spark_armed_rule_count() == 2);
}

namespace {

enum class LateOutcome5513 { RefuseAfterPushes, SuccessAfterPushes, SuccessNoPush };

/// T11 body: a boot arm wedged by a (synthetic) expired claim, so the drain retains it.
void run_wedged_boot_arm_5513(LateOutcome5513 outcome) {
    using namespace std::chrono_literals;
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire();
    r.mechanism->hang_next_watch();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s));
    const std::string key = r.mechanism->first_watch_key();
    REQUIRE_FALSE(key.empty());
    auto* rt = r.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    REQUIRE(yuzu::test::spin_until([&] { return rt->active_backend_op_workers() == 1; }, 10s));
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    const auto await_late_result_landed = [&] {
        REQUIRE(yuzu::test::spin_until(
            [&] {
                return rt->active_backend_op_workers() == 0 &&
                       rt->claim_queue_depth_for_test(key) == 0;
            },
            10s));
    };

    // Expire the claim with the runtime's synthetic clock (never a sleep): the drain reads the
    // receipt as an outstanding Wedged one, which sets the flag AND is retained in the ledger.
    REQUIRE(rt->expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 600s) == 1);
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    CHECK(r.engine->policy_generation() == 0);
    // Retained BEFORE any late outcome is released. Releasing first turns the retained wedge into
    // an ordinary failure and the identical retry below into an avoidable Reapply.
    CHECK(r.engine->ack_failed_receipt_count_for_test() == 1);

    if (outcome == LateOutcome5513::SuccessNoPush) {
        // No push at all: the late success is adopted while the BOOT application is current. The
        // recovery scan retires the counted failure, can_advance() turns true, and the tick clears
        // the flag. A tick clear guarded on "the boot application is not open" would never fire.
        r.mechanism->release_hang(); // late outcome None: success
        await_late_result_landed();
        REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
        CHECK_FALSE(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->spark_armed_rule_count() == 1);
        CHECK(r.mechanism->watch_call_count() == 1); // recovered, never re-armed
        return;
    }

    // First same-generation push: a Reapply (the boot application's content id is a sentinel).
    // The attach re-observes the retained claim and constructs no new one, so no new watch().
    r.push_ok({make_service_rule("r1")}, kGen5513);
    CHECK(r.mechanism->watch_call_count() == 1);
    CHECK(r.engine->policy_generation() == 0); // the tail cannot clear: the receipt is pending
    CHECK(r.engine->boot_rearm_unresolved());
    REQUIRE(r.tick_until([&] {
        return r.engine->ack_failed_receipt_count_for_test() == 1 &&
               r.engine->ack_pending_count_for_test() == 0;
    }));
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->boot_rearm_unresolved());

    // Second identical push: SUPPRESSED while the retained wedge is outstanding (the open
    // application survives: pending 0, failed 1; nothing reaches the mechanism).
    r.push_ok({make_service_rule("r1")}, kGen5513);
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1);
    }
    CHECK(r.mechanism->watch_call_count() == 1);
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->boot_rearm_unresolved());

    if (outcome == LateOutcome5513::RefuseAfterPushes) {
        // The late refusal pops the claim; the retained entry reads Blocking, so the next push is
        // a real Reapply with ONE fresh watch(), and the clean application clears the flag.
        r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
        r.mechanism->release_hang();
        await_late_result_landed();
        r.push_ok({make_service_rule("r1")}, kGen5513);
        REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
        CHECK_FALSE(r.engine->boot_rearm_unresolved());
        CHECK(r.mechanism->watch_call_count() == 2);
        CHECK(r.engine->spark_armed_rule_count() == 1);
    } else {
        // The late success is ADOPTED: the recovery scan on the post-push application retires the
        // counted failure with NO further push, and the tick clears the flag.
        r.mechanism->release_hang(); // late outcome None: success
        await_late_result_landed();
        REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
        CHECK_FALSE(r.engine->boot_rearm_unresolved());
        CHECK(r.engine->spark_armed_rule_count() == 1);
        CHECK(r.mechanism->watch_call_count() == 1);
    }
}

} // namespace

TEST_CASE("#5513 dormant (prefer_spark=true): a wedged boot arm is retained, held through "
          "suppressed retries, and a late REFUSAL is repaired by one Reapply",
          "[spark][guardian][reconcile][boot][5513][dormant][liveness]") {
    // Mutations: no set on a drained Wedged receipt (never reaches 0); releasing the late outcome
    // before the retain step; a clear that fires on the Reapply or the Suppress.
    run_wedged_boot_arm_5513(LateOutcome5513::RefuseAfterPushes);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a wedged boot arm whose late SUCCESS is adopted "
          "after the retries clears with no further push",
          "[spark][guardian][reconcile][boot][5513][dormant][liveness]") {
    // Mutation: a missing tick-side clear never reaches kGen5513 once the recovery scan has
    // retired the counted failure.
    run_wedged_boot_arm_5513(LateOutcome5513::SuccessAfterPushes);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a wedged boot arm whose late SUCCESS lands while "
          "the BOOT application is still current clears with no push at all",
          "[spark][guardian][reconcile][boot][5513][dormant][liveness]") {
    // Mutation: a tick clear guarded by "the boot application is not open" never fires here, and
    // a missing tick clear is red as above.
    run_wedged_boot_arm_5513(LateOutcome5513::SuccessNoPush);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a rejected push leaves a set flag and the boot "
          "application untouched, and the next clean push clears it",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Flag already set by the synchronous boot throw. The #4665 reject returns before
    // begin_*_application(), so nothing about the boot state may change. Mutation: clearing the
    // flag (or the boot application's ledger state) on a rejected push.
    BootRig5513 r;
    const std::vector<gpb::GuaranteedStateRule> rules = {make_service_rule("r2", true, "SvcB")};
    r.seed(true, true, rules, kGen5513);

    r.construct(true, true);
    r.wire();
    r.engine->set_rearm_fault_hook_for_test(rearm_throw_hook_5513("r2"));
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == 0);
    const auto pending_before = r.engine->ack_pending_count_for_test();

    // An empty rule_id is rejected for the WHOLE push before any state is touched.
    const auto rejected = r.push({make_service_rule("r2", true, "SvcB"), make_service_rule("")},
                                 kGen5513 + 1);
    CHECK(rejected.exit_code != 0);
    CHECK(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == 0);
    CHECK(r.engine->ack_pending_count_for_test() == pending_before);

    r.push_ok(rules, kGen5513);
    REQUIRE(r.tick_until([&] { return r.engine->policy_generation() == kGen5513; }));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->spark_armed_rule_count() == 1);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a rejected push does not close the boot "
          "application, so a later drained boot failure still sets the flag",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Flag NOT yet set: the boot arm is parked (Accepted). The rejected push must leave the boot
    // application current, which is observable only afterwards: the late refusal is drained against
    // the boot application and must still set the flag. Mutation: clearing the "boot application
    // open" marker at the top of apply_rules() (before the reject) leaves the flag false forever.
    using namespace std::chrono_literals;
    BootRig5513 r;
    r.seed(true, true, {make_service_rule("r1")}, kGen5513);

    r.construct(true, true);
    r.wire();
    r.mechanism->hang_next_watch();
    REQUIRE(r.engine->start_local().has_value());
    REQUIRE(r.mechanism->wait_entered_hang(30s));
    const auto pending_before = r.engine->ack_pending_count_for_test();
    REQUIRE(pending_before == 1);

    const auto rejected = r.push({make_service_rule("")}, kGen5513 + 1);
    CHECK(rejected.exit_code != 0);
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
    CHECK(r.engine->policy_generation() == kGen5513);
    CHECK(r.engine->ack_pending_count_for_test() == pending_before);

    r.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.mechanism->release_hang();
    REQUIRE(r.tick_until([&] { return r.engine->boot_rearm_unresolved(); }));
    CHECK(r.engine->policy_generation() == 0);
}

TEST_CASE("#5513 dormant (prefer_spark=true): a post-boot held push never reports generation 0 "
          "or raises the boot flag",
          "[spark][guardian][reconcile][boot][5513][dormant]") {
    // Healthy boot (flag false), one clean push to kGen5513, then a push at the next generation
    // whose arm is parked and then refused: the drained failure belongs to an ordinary
    // application, not the boot one, so the reported value is HELD at kGen5513 (never 0) and the
    // flag stays false. Mutation: a tick-side set not guarded by "the boot application is open"
    // reports 0 on an ordinary held push.
    using namespace std::chrono_literals;
    SparkReconcileFixture f{/*periodic_bound_ms=*/0,
                            /*backend_op_deadline=*/std::chrono::milliseconds{60'000},
                            SparkType::Service, /*with_registry_sibling=*/false,
                            /*wire_first=*/true};
    // Release the park gate on EVERY exit path, before the fixture tears down the engine.
    struct ReleaseOnExit {
        SparkReconcileFixture& fx;
        ~ReleaseOnExit() {
            fx.mechanism->release_park_all();
            fx.mechanism->release_hang();
        }
    } release_parked{f};
    const std::vector<gpb::GuaranteedStateRule> rules = {make_service_rule("r1")};
    // The held push carries the rule with changed content so it is rebuilt (and its arm parked):
    // an identical push of the healthy rule is a skip (#4415) and arms nothing.
    const std::vector<gpb::GuaranteedStateRule> rules_v2 = {
        renamed_rule(make_service_rule("r1"), "r1-v2")};
    const auto dispatch = [&](std::uint64_t generation) {
        return yuzu::agent::guardian_dispatch_push_bytes_for_test(
            *f.engine, push_bytes_5513(generation == kGen5513 ? rules : rules_v2, generation));
    };

    CHECK_FALSE(f.engine->boot_rearm_unresolved());
    REQUIRE(dispatch(kGen5513).exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        f.engine->journal_maintenance_tick();
        return f.engine->policy_generation() == kGen5513;
    }));
    CHECK_FALSE(f.engine->boot_rearm_unresolved());

    f.mechanism->set_park_all_watches();
    REQUIRE(dispatch(kGen5513 + 1).exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] { return f.mechanism->parked_watch_count() == 1; }));
    // held: the next generation is not acknowledged
    CHECK(f.engine->policy_generation() == kGen5513);
    f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    f.mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] {
        f.engine->journal_maintenance_tick();
        return f.engine->ack_pending_count_for_test() == 0 && f.engine->active_io_workers() == 0;
    }));
    for (int i = 0; i < 3; ++i)
        f.engine->journal_maintenance_tick();

    CHECK(f.engine->arm_failure_count() >= 1); // the refusal was drained and counted
    CHECK(f.engine->policy_generation() == kGen5513); // held, not 0
    CHECK_FALSE(f.engine->boot_rearm_unresolved());
}

TEST_CASE("prefer_spark=false never populates unsupported_rules_, even for a type "
          "with no mechanism",
          "[spark][guardian][reconcile]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine; // no mechanism registered - file-change would be
                              // unsupported IF spark were consulted at all
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false}; // the production default
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_file_rule("r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    // try_spark is false unconditionally when prefer_spark_ is false - classify()
    // is never even called, so this can never be "Unsupported" (a per-rule spark
    // classification outcome), it goes straight to the legacy-selected path.
    CHECK(engine.unsupported_counts_by_type().empty());

    engine.stop();
    spark_engine.stop();
}

#if defined(__APPLE__)
TEST_CASE("macOS: every mechanism is unsupported under spark preference - the real "
          "platform posture, not a fixture artifact",
          "[spark][guardian][reconcile][darwin]") {
    // Built WITHOUT SparkReconcileFixture (which always injects a FakeServiceMechanism
    // regardless of platform) - the whole point here is to prove the REAL platform
    // factories, exactly as agent.cpp's production try_register does at boot, all
    // three of which return nullptr on macOS (design doc §R2 consequence 3 / #2298).
    yuzu::test::TempDbFile db{unique_kv_path()};
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};

    SparkEngine spark_engine;
    const auto try_register = [&](SparkType type, std::unique_ptr<ISparkMechanism> mech) {
        if (mech)
            REQUIRE(spark_engine.register_mechanism(type, std::move(mech)).has_value());
    };
    try_register(SparkType::File, make_file_mechanism());
    try_register(SparkType::Registry, make_registry_mechanism());
    try_register(SparkType::Service, make_service_mechanism());
    spark_engine.start(); // all three factories return nullptr on macOS, so nothing
                          // actually got registered above - that IS the thing under test

    GuardianEngine engine{&kv, "agent-test-macos", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_file_rule("f1");
    *p.add_rules() = make_service_rule("s1");
    *p.add_rules() = make_registry_rule("r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    CHECK(engine.spark_armed_rule_count() == 0);
    CHECK(engine.armed_guard_count() == 0);
    const auto counts = engine.unsupported_counts_by_type();
    CHECK(counts.at(SparkType::File) == 1);
    CHECK(counts.at(SparkType::Registry) == 1);
    CHECK(counts.at(SparkType::Service) == 1);
    // No explicit stop() calls: engine/spark_engine are plain stack locals declared
    // spark_engine-then-engine, so scope-exit destroys engine first, spark_engine
    // second - the exact order SparkReconcileFixture's own dtor comment documents as
    // required (Guardian's spark teardown must finish before the SparkEngine it
    // borrowed from is torn down), for free via normal RAII reverse-order destruction.
}
#endif // defined(__APPLE__)

TEST_CASE("SparkDisabled never populates unsupported_rules_ either",
          "[spark][guardian][reconcile]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/true,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkDisabled);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_file_rule("r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    // try_spark requires spark_availability_ == Available; SparkDisabled is not
    // Available regardless of prefer_spark_, so classify() is never reached here
    // either - the same code path as prefer_spark=false above.
    CHECK(engine.unsupported_counts_by_type().empty());

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("an invalid rule (unrecognized spark type) arms nowhere",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_invalid_rule("r1"));

    CHECK(f.engine->rule_count() == 1);       // still persisted
    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.engine->armed_guard_count() == 0);
}

TEST_CASE("a spark arm failure is errored, NEVER a silent legacy fallback",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.mechanism->set_fail_next_watch();
    f.apply(make_service_rule("r1"));

    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.engine->armed_guard_count() == 0); // NOT armed via legacy either
    CHECK(f.engine->rule_count() == 1);        // still persisted (errored, not deleted)
}

TEST_CASE("disable withdraws from spark; re-enable re-arms via spark",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1"));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);

    f.apply(make_service_rule("r1", /*enabled=*/false), /*full_sync=*/false);
    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.mechanism->watching_count() == 0);

    f.apply(make_service_rule("r1", /*enabled=*/true), /*full_sync=*/false);
    CHECK(f.engine->spark_armed_rule_count() == 1);
    CHECK(f.mechanism->watching_count() == 1);
}

TEST_CASE("a same-id replace while spark-armed swaps generations, never double-arms",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1"));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);

    f.apply(make_service_rule("r1"), /*full_sync=*/false); // re-push, unchanged content
    CHECK(f.engine->spark_armed_rule_count() == 1); // still 1, not 2
}

TEST_CASE("a same-id replace from spark-armed to unsupported withdraws spark, "
          "lands in neither backend",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1")); // spark-armed (service mechanism registered)
    REQUIRE(f.engine->spark_armed_rule_count() == 1);
    REQUIRE(f.engine->armed_guard_count() == 0);

    // Same rule_id, now a type with no mechanism registered - F7/#2298 rung 2:
    // a distinct terminal state, enforced by NEITHER backend, with the prior
    // spark attachment fully withdrawn. (Previously this test's name/premise
    // said "must land ONLY in legacy" and its assertions passed vacuously -
    // neither checked armed_guard_count(), so "neither" and "legacy" were
    // indistinguishable to it.)
    f.apply(make_file_rule("r1"), /*full_sync=*/false);
    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.engine->armed_guard_count() == 0); // proves "neither", not "legacy"
    CHECK(f.mechanism->watching_count() == 0);
    CHECK(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);
}

TEST_CASE("a same-id replace from unsupported to spark-armed arms cleanly, no "
          "stale state",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_file_rule("r1")); // unsupported (no mechanism for file-change);
                                   // this fixture is permanently prefer_spark_=true
                                   // + Available, so a file rule here can only ever
                                   // land Unsupported post-F7, never legacy-armed -
                                   // the scenario this test used to exercise no
                                   // longer occurs on this fixture.
    REQUIRE(f.engine->spark_armed_rule_count() == 0);
    REQUIRE(f.engine->armed_guard_count() == 0);
    REQUIRE(f.engine->unsupported_counts_by_type().at(SparkType::File) == 1);

    // Same rule_id, now a spark-supported type - must land ONLY in spark, with
    // the prior unsupported bookkeeping cleared too.
    f.apply(make_service_rule("r1"), /*full_sync=*/false);
    CHECK(f.engine->spark_armed_rule_count() == 1);
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.mechanism->watching_count() == 1);
    CHECK(f.engine->unsupported_counts_by_type().count(SparkType::File) == 0);
}

TEST_CASE("full_sync withdraws a spark-armed rule the new push omits",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1"));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);

    // A full_sync naming only a DIFFERENT rule must withdraw r1's spark
    // attachment too, not just leave it dangling (Sol's rev-2 review).
    f.apply(make_service_rule("r2"), /*full_sync=*/true);
    CHECK(f.engine->rule_count() == 1);              // only r2 persisted; r1 is gone
    CHECK(f.engine->spark_armed_rule_count() == 1);  // still exactly 1 (r2), not 2
}

TEST_CASE("mutual exclusion holds across a full transition matrix (never both, "
          "exactly one for an armed rule)",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f;
    auto unsupported_count = [&] {
        std::uint64_t n = 0;
        for (const auto& [type, c] : f.engine->unsupported_counts_by_type()) n += c;
        return n;
    };
    auto invariant_holds = [&] {
        // Never more than one of {legacy-armed, spark-armed, unsupported} (F7 adds
        // the third state to the pre-existing mutual-exclusion invariant). Aggregate
        // counts - per-rule cross-checking isn't exposed, but with exactly one
        // rule_id active at a time in this test the aggregate sum bounds it directly.
        return (f.engine->armed_guard_count() + f.engine->spark_armed_rule_count() +
                unsupported_count()) <= 1;
    };

    f.apply(make_service_rule("r1"));                                   // -> spark
    CHECK(invariant_holds());
    CHECK(f.engine->spark_armed_rule_count() == 1);

    f.apply(make_service_rule("r1", false), /*full_sync=*/false);       // -> disabled
    CHECK(invariant_holds());

    f.apply(make_invalid_rule("r1"), /*full_sync=*/false);              // -> invalid
    CHECK(invariant_holds());
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.engine->spark_armed_rule_count() == 0);

    f.mechanism->set_fail_next_watch();
    f.apply(make_service_rule("r1"), /*full_sync=*/false);              // -> arm-failure
    CHECK(invariant_holds());
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.engine->spark_armed_rule_count() == 0);

    f.apply(make_file_rule("r1"), /*full_sync=*/false);                 // -> unsupported (F7)
    CHECK(invariant_holds());
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(unsupported_count() == 1);

    f.apply(make_service_rule("r1"), /*full_sync=*/false);              // -> re-armed OK
    CHECK(invariant_holds());
    CHECK(f.engine->spark_armed_rule_count() == 1);
    CHECK(unsupported_count() == 0);
}

TEST_CASE("wire_spark_engine reports Available; --spark-disable reports SparkDisabled; "
          "a failed boot reports SparkFailed",
          "[spark][guardian][reconcile]") {
    {
        SparkReconcileFixture f; // Available - proven by the fixture's own REQUIRE
        CHECK(f.engine->spark_availability() == GuardianEngine::SparkAvailability::Available);
    }
    {
        yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
        auto opened = KvStore::open(kv_file.path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/true,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkDisabled);
    }
    {
        yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
        auto opened = KvStore::open(kv_file.path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/false, // boot failed
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
    }
}

// ---------------------------------------------------------------------------
// rung 9c PR-3, Check A, governance fix (adversarial review CODEX-1/K1, both
// independently reproduced empirically before either reviewer saw the other's
// findings): the ORIGINAL shipped GuardianEngine::arm_stats() gated only on
// `prefer_spark_`, so a prefer_spark_=true agent whose Spark path is Unwired,
// SparkFailed, SparkDisabled, or stopped still emitted a false-present-healthy
// {0,0} pair - the exact inverted-Check-A trap this PR exists to prevent, one
// state further in than the original test above covered. These pin the fix:
// arm_stats() must return nullopt in EVERY one of these states, and remain
// present ONLY when prefer_spark_=true, not stopped, AND Available.
// ---------------------------------------------------------------------------

TEST_CASE("GuardianEngine::arm_stats(): prefer_spark_=true but Unwired (wire_spark_engine "
          "never called) stays ABSENT, not a false-present {0,0}",
          "[spark][guardian][arm_stats]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Unwired);

    // apply_rules() still opens an Application unconditionally (Check A's original
    // trap) even though Spark was never wired - the naive `current_ != nullptr` read
    // and the naive `prefer_spark_` read would BOTH wrongly call this "present".
    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_service_rule("r1");
    REQUIRE(engine.apply_rules(p).has_value());
    CHECK_FALSE(engine.arm_stats().has_value());
}

TEST_CASE("GuardianEngine::arm_stats(): prefer_spark_=true but SparkFailed (boot failed) "
          "stays ABSENT",
          "[spark][guardian][arm_stats]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/false, // boot failed
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_service_rule("r1");
    REQUIRE(engine.apply_rules(p).has_value());
    CHECK_FALSE(engine.arm_stats().has_value());
}

TEST_CASE("GuardianEngine::arm_stats(): prefer_spark_=true but SparkDisabled "
          "(--spark-disable) stays ABSENT",
          "[spark][guardian][arm_stats]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/true,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkDisabled);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_service_rule("r1");
    REQUIRE(engine.apply_rules(p).has_value());
    CHECK_FALSE(engine.arm_stats().has_value());
}

TEST_CASE("GuardianEngine::arm_stats(): a stopped engine stays ABSENT even though "
          "prefer_spark_ is immutable and stays true past stop()",
          "[spark][guardian][arm_stats]") {
    SparkReconcileFixture f; // Available - proven by the fixture's own REQUIRE
    f.apply(make_service_rule("r1"));
    REQUIRE(f.engine->arm_stats().has_value()); // present while genuinely live

    f.engine->stop();
    CHECK_FALSE(f.engine->arm_stats().has_value());
}

TEST_CASE("GuardianEngine::arm_stats(): prefer_spark_=true, Available, not stopped - a "
          "live application that has fully settled reads a REAL present {0, 0}, not "
          "absent - this is the healthy case Check A must not collapse into dormancy",
          "[spark][guardian][arm_stats]") {
    SparkReconcileFixture f; // Available - proven by the fixture's own REQUIRE
    f.apply(make_service_rule("r1")); // settles: waits for the drain to reach 0 pending
    const auto s = f.engine->arm_stats();
    REQUIRE(s.has_value());
    CHECK(s->pending == 0);
    CHECK(s->failed == 0);
}

TEST_CASE("GuardianEngine::arm_stats(): prefer_spark_=true, Available, not stopped, "
          "but start_local() never called - the ledger's OWN 'no current application' "
          "absence case, proven through the ENGINE's forwarding path, not just the "
          "ledger's own direct unit test (test_guardian_arm_ack.cpp)",
          "[spark][guardian][arm_stats]") {
    // Governance Gate 3 (quality-engineer) fix: the fourth, orthogonal absence
    // condition arm_stats()'s own doc comment calls out - "supplied by the ledger" -
    // was previously proven only at GuardianArmAckLedger::arm_stats()'s own call
    // site, never through GuardianEngine::arm_stats()'s forwarding.
    //
    // NOT SparkReconcileFixture: that fixture's constructor calls start_local() (which
    // unconditionally opens a boot-bookkeeping application, in GuardianEngine::start_local()'s
    // begin_full_application() call) BEFORE wire_spark_engine() - so by the time the fixture's own
    // constructor returns, ack_ledger_ already has a live application and this state is unreachable
    // through it. Uses the file's own documented PRODUCTION wire order instead (wire_spark_engine()
    // before start_local() - see "a production-order restart..." above) and stops BEFORE calling
    // start_local(), so ack_ledger_ has never had begin_*_application() called on it at all.
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    CHECK_FALSE(engine.arm_stats().has_value());

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("prefer_spark=false (the rung 7 production default) never attempts spark, "
          "even when Available",
          "[spark][guardian][reconcile]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    auto* mechanism = mech.get();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false}; // the production default
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false, [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_service_rule("r1");
    // Serialize-then-dispatch, not apply_rules(p) directly - see the fixture's
    // apply() helper above for the #501 cross-image Map rationale. This
    // test's own assertions happen to pass either way (spark stays untouched
    // whether prefer_spark_ correctly gates it or the #501 bug invalidly
    // rejects the rule before that gate is even reached), but a wrong-reason
    // pass defeats the point of the test - fixed for correctness even though
    // it wasn't in DGRHP's failure list.
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    CHECK(engine.spark_armed_rule_count() == 0); // spark never even consulted
    CHECK(mechanism->watching_count() == 0);
    // Legacy DID attempt to arm (whether it succeeds depends on the platform's
    // real ServiceGuard/SystemdServiceGuard - not this test's concern; only
    // that spark was never touched).

    engine.stop();
    spark_engine.stop();
}

// ── Journal AGE gauges: dormancy is an ABSENCE (item 6 + #2364) ───────────────

TEST_CASE("journal_age_stats: present on a live prefer_spark worker, nullopt when dormant",
          "[spark][guardian][reconcile][journal]") {
    // prefer_spark=true + wired: the drain worker STARTED, its stamps are seeded, so the
    // age stats are PRESENT - including all-zero ages on a fresh worker (0 is a real
    // reading here; the emit layer ships the staleness pair including 0).
    {
        SparkReconcileFixture f;
        const auto ages = f.engine->journal_age_stats();
        REQUIRE(ages.has_value());
        // Fresh worker: ages in seconds must be tiny (the stamps were just seeded), and
        // no headroom episode exists.
        CHECK(ages->page_stale_seconds < 60);
        CHECK(ages->prune_stale_seconds < 60);
        CHECK(ages->headroom_blocked_seconds == 0);
        // COMPOSED with the real emitter (governance Gate 3 QE - the same
        // engine->emitter composition the counter family's aggregate-inertness test
        // pins): a live fresh worker ships EXACTLY the two staleness tags, including
        // their zero values, and no blocked tag.
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_guardian_journal_age_tags(tags, ages);
        REQUIRE(tags.size() == 2);
        CHECK(tags.count("yuzu.guardian_journal_page_stale_seconds") == 1);
        CHECK(tags.count("yuzu.guardian_journal_prune_stale_seconds") == 1);
        CHECK(tags.count("yuzu.guardian_journal_headroom_blocked_seconds") == 0);
    }
    // prefer_spark=false + wired: the worker is CONSTRUCTED but never started (the flag
    // gates start()), and the ages must be ABSENT - not zero. This is the dormancy
    // posture that keeps a pre-flip fleet from paging on a "stale" inert journal: a
    // fabricated 0 would be wrong the other way (it claims a live fresh worker).
    {
        yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
        auto opened = KvStore::open(kv_file.path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        auto mech = std::make_unique<FakeServiceMechanism>();
        REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
        const auto ages = engine.journal_age_stats();
        CHECK_FALSE(ages.has_value());
        // Composed: nullopt through the real emitter ships NOTHING - the dormancy
        // contract at the exact seam agent.cpp uses.
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_guardian_journal_age_tags(tags, ages);
        CHECK(tags.empty());
        engine.stop();
        spark_engine.stop();
    }
}

TEST_CASE("wire_spark_engine constructs the spark workers unconditionally but starts them "
          "ONLY under prefer_spark",
          "[spark][guardian][reconcile]") {
    // #2238 item 2 (fixes BLOCKING-2b): the convergence scheduler + drain worker are
    // CONSTRUCTED in wire_spark_engine() regardless of prefer_spark_, but only START()ed
    // under the flag (guardian_engine.cpp's `if (prefer_spark_) { ...->start(); ...
    // ->start(); }`). Reverting that gate to always-start fails no other existing test
    // (journal_age_stats() short-circuits on !prefer_spark_ before it would ever see a
    // started-but-dormant worker). This drives both classes' started_for_test() directly.
    {
        // prefer_spark=false + wired: both constructed, neither started.
        yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
        auto opened = KvStore::open(kv_file.path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        auto mech = std::make_unique<FakeServiceMechanism>();
        REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

        REQUIRE(engine.drain_worker_for_test() != nullptr);
        REQUIRE(engine.convergence_scheduler_for_test() != nullptr);
        CHECK_FALSE(engine.drain_worker_for_test()->started_for_test());
        CHECK_FALSE(engine.convergence_scheduler_for_test()->started_for_test());

        engine.stop();
        spark_engine.stop();
    }
    {
        // prefer_spark=true (SparkReconcileFixture): both constructed AND started.
        SparkReconcileFixture f;
        REQUIRE(f.engine->drain_worker_for_test() != nullptr);
        REQUIRE(f.engine->convergence_scheduler_for_test() != nullptr);
        CHECK(f.engine->drain_worker_for_test()->started_for_test());
        CHECK(f.engine->convergence_scheduler_for_test()->started_for_test());
    }
}

// ── Durable-journal persist boundary + inertness (item 7 PR-Ag C2) ───────────

TEST_CASE("prefer_spark=true: an armed rule's record is persisted to the durable journal",
          "[spark][guardian][reconcile][journal]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1")); // arms via spark → stages "armed" → apply_rules flush persists

    // The journal namespace is distinct from the rule namespace and survives full_sync.
    auto rows = f.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty()); // a batch was durably written by the flush guard

    bool found_armed_r1 = false;
    for (const auto& row : *rows) {
        auto b = yuzu::agent::parse_journal_batch(row.value);
        REQUIRE(b.has_value());
        for (const auto& e : b->entries)
            if (e.rule_id == "r1" && e.kind == "armed")
                found_armed_r1 = true;
    }
    CHECK(found_armed_r1);
}

TEST_CASE("prefer_spark=true: journaled event_ids embed the real agent_id (#2237)",
          "[spark][guardian][reconcile][journal]") {
    SparkReconcileFixture f; // constructed with agent_id "agent-test"
    f.apply(make_service_rule("r1"));

    auto rows = f.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty());

    bool found = false;
    for (const auto& row : *rows) {
        auto b = yuzu::agent::parse_journal_batch(row.value);
        REQUIRE(b.has_value());
        for (const auto& e : b->entries) {
            if (e.rule_id == "r1" && e.kind == "armed") {
                // make_event_id: "<agent_id>-<nonce>-<rule_id>-<wall_ms>-<seq>" - an
                // unwired provider (the pre-#2237 state) mints an empty-prefixed id
                // instead ("-<nonce>-r1-...").
                CHECK(e.event_id.starts_with("agent-test-"));
                found = true;
            }
        }
    }
    CHECK(found);
}

TEST_CASE("prefer_spark=false: no lifecycle record is journaled (inert)",
          "[spark][guardian][reconcile][journal]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false}; // production default
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_service_rule("r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    // Inert: persist_lifecycle_journal_locked is prefer_spark_-gated AND no spark staging
    // happened (the rule armed on the legacy backend). The maintenance tick is inert too.
    engine.journal_maintenance_tick();
    auto rows = kv.list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("prefer_spark=true: the maintenance tick retries a persist a write failure left pending",
          "[spark][guardian][reconcile][journal]") {
    SparkReconcileFixture f;
    f.engine->lifecycle_journal_for_test()->inject_write_failures_for_test(1);
    // rung 9c PR-2 Unit 6: apply_rules() no longer stages "armed" synchronously - the
    // arm is Accepted and resolves later on a detached worker, asynchronously and with
    // NO ordering guarantee relative to apply_rules() itself finishing its own exit
    // flush. A FAST backend (this fixture's fake mechanism has no artificial latency)
    // can commit and stage the record BEFORE dispatch_raw() even returns - a race an
    // earlier version of this test got backwards under TSan + full-suite load (it
    // assumed the exit flush ALWAYS predates staging, so the explicit tick below was
    // "the first real attempt" - false when the worker wins the race, which makes the
    // EXIT FLUSH the first attempt instead, consuming the injected failure earlier than
    // expected and leaving the explicit tick below to observe the record as durable
    // already). Force the ordering with a hang gate instead of assuming it: the watch()
    // stays parked across dispatch_raw()'s ENTIRE execution (including its exit flush),
    // so that flush is GUARANTEED to see nothing staged yet.
    f.mechanism->hang_next_watch();
    REQUIRE(f.dispatch_raw(make_service_rule("r1")).exit_code == 0);
    // dispatch_raw() has ALREADY returned here - its own exit flush already ran, and
    // the arm cannot possibly have committed yet (the worker has not even returned
    // from watch(), confirmed next) - so that flush provably saw nothing pending,
    // regardless of how it's scheduled relative to the worker.
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(5)));
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));

    // NOW pending_journal_ genuinely has something staged for the first time - this
    // tick is the FIRST real persist attempt, and the injected failure lands HERE, not
    // on the "retry" tick below.
    f.engine->journal_maintenance_tick();

    auto before = f.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(before.has_value());
    CHECK(before->empty()); // nothing durable yet - that first attempt failed

    f.engine->journal_maintenance_tick(); // NO new push/reconnect - the tick alone retries

    auto after = f.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(after.has_value());
    bool found = false;
    for (const auto& row : *after) {
        auto b = yuzu::agent::parse_journal_batch(row.value);
        REQUIRE(b.has_value());
        for (const auto& e : b->entries)
            if (e.rule_id == "r1" && e.kind == "armed")
                found = true;
    }
    CHECK(found); // BLOCKER-4: the failed write self-healed via the heartbeat tick
}

TEST_CASE("prefer_spark=true: stop() final-flushes records a write failure left pending",
          "[spark][guardian][reconcile][journal]") {
    SparkReconcileFixture f;
    f.engine->lifecycle_journal_for_test()->inject_write_failures_for_test(1);
    // Hang the watch so apply_rules()'s own exit flush is guaranteed to run before
    // anything is staged - see the sibling "maintenance tick retries" test just above
    // for why this determinism can't be assumed from timing alone.
    f.mechanism->hang_next_watch();
    REQUIRE(f.dispatch_raw(make_service_rule("r1")).exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(5)));
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));
    f.engine->journal_maintenance_tick(); // first real persist attempt - fails, stays pending
    CHECK(f.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix)->empty());

    f.engine->stop(); // the final flush persists the leftover pending record

    auto rows = f.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(rows.has_value());
    CHECK_FALSE(rows->empty()); // durable after stop's final flush
}

TEST_CASE("prefer_spark=true: page_journal kicks the drain worker into a paging pass",
          "[spark][guardian][reconcile][journal]") {
    // C0 (#2298 gate 1): page_journal no longer pages INLINE on the caller's (reconnect)
    // thread - it wakes the drain worker, which runs the pass. Same observable replay, minus
    // a full KvStore scan on the thread that has just re-established the stream.
    //
    // The worker's backstop is pinned to an hour BEFORE it is constructed, and the page
    // cadence defaults to 30 s, so within this test's window the ONLY thing that can cause a
    // paging pass is the kick. Without that pin the production 5 s backstop is already
    // ticking through fixture setup and could fire inside the assertion window, letting this
    // pass for the wrong reason (Gate 3 quality-engineer BLOCKING-1).
    SparkReconcileFixture f{/*periodic_bound_ms=*/3'600'000};
    auto* journal = f.engine->lifecycle_journal_for_test();

    // The worker forces one page on its first cycle (boot replay); wait that out first so the
    // assertion below is attributable solely to the kick.
    const auto deadline0 = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (journal->pages() == 0 && std::chrono::steady_clock::now() < deadline0)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    REQUIRE(journal->pages() >= 1);

    const auto before = journal->pages();
    f.engine->page_journal();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (journal->pages() == before && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(journal->pages() > before); // only the kick could have caused this
}

TEST_CASE("prefer_spark=false: page_journal + tick are inert (no pass, journal untouched)",
          "[spark][guardian][reconcile][journal]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    // Seed the journal namespace with a batch that must be left untouched.
    const auto seed_key = yuzu::agent::journal_batch_key(1'700'000'000'000LL, "seed", 0);
    REQUIRE(kv.set(yuzu::agent::kJournalNamespace, seed_key,
                   R"({"v":4,"ts_ms":1700000000000,"entries":[{"rule_id":"r","generation":1,)"
                   R"("event_id":"e","enqueued_ns":1700000000000000000,"kind":"armed",)"
                   R"("guard_type":"file","rule_name":"n"}]})"));

    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });

    engine.page_journal();
    engine.journal_maintenance_tick();
    CHECK(engine.lifecycle_journal_for_test()->pages() == 0);            // no paging pass ran
    CHECK(kv.exists(yuzu::agent::kJournalNamespace, seed_key)); // seed untouched
    // A WELL-FORMED key on purpose: seeded with the retired pre-ts format this would
    // prove only "a row that prune would quarantine anyway is untouched", which is true
    // of a dormant journal for the wrong reason (governance Gate 3 architect/QE).

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("prefer_spark=false: journal telemetry is all-zero (aggregate inertness)",
          "[spark][guardian][reconcile][journal]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });

    // Apply a rule + drive BOTH maintenance paths - none of it touches the journal.
    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_service_rule("r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);
    engine.journal_maintenance_tick();
    engine.page_journal();

    // Every journal counter is zero, so the sparse emitter ships NO tags (design §7/§8).
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_journal_heartbeat_tags(tags, engine.journal_stats());
    CHECK(tags.empty());

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("journal_stats() surfaces evicted_unclassified from the engine's real journal",
          "[spark][guardian][reconcile][journal]") {
    // The one plumbing seam the fleet-tags sizeof static_assert cannot cover: the
    // GuardianEngine::journal_stats() assignment that copies the journal's counter into the
    // struct. Every other test reads the journal accessor or builds GuardianJournalStats
    // directly, so a dropped assignment there leaves them all green while the sparse emitter
    // ships field 0 -> the fleet gauge is permanently ABSENT, reading as "nothing to report".
    // This drives the engine's OWN journal to one unclassified eviction and asserts it arrives
    // through journal_stats(). Deleting the assignment turns this red (item 3, consult gap 1).
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                            std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
    REQUIRE(engine.start_local().has_value());
    // Wiring the spark path is what constructs the lifecycle journal (prefer_spark=false only
    // gates the drain worker's start, not the journal), so journal_stats() has a real source.
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });

    auto* journal = engine.lifecycle_journal_for_test();
    REQUIRE(journal != nullptr);
    journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/0,
                                           /*max_bytes=*/std::numeric_limits<std::size_t>::max(),
                                           /*max_quarantine=*/100); // count cap 0 -> evict all
    const std::vector<std::shared_ptr<const yuzu::agent::JournalRecord>> pending{
        std::make_shared<const yuzu::agent::JournalRecord>(yuzu::agent::JournalRecord{
            .rule_id = "r1", .generation = 1, .event_id = "e1", .enqueued_ns = 1,
            .kind = "armed", .guard_type = "file", .rule_name = "n"})};
    REQUIRE(journal->persist(pending, nullptr, yuzu::agent::kJournalPersistUnbounded,
                             yuzu::agent::kJournalPersistUnbounded) == 1);
    // A correlated scan+read failure makes the single evicted batch land in unclassified. This
    // seam drives only the READ-FAILURE cause of unclassified; the shutdown-mid-pass and
    // throw-mid-classification causes are pinned at the component level in
    // test_guardian_lifecycle_journal.cpp. That is sufficient here because the plumbing line
    // under test (journal_stats()'s assignment) is cause-agnostic - it copies one atomic.
    journal->inject_prune_sent_scan_failures_for_test(1);
    journal->inject_prune_sent_read_failures_for_test(5);
    REQUIRE(journal->prune(0).evicted == 1);
    REQUIRE(journal->evicted_unclassified() == 1);

    CHECK(engine.journal_stats().evicted_unclassified == 1); // the assignment under test

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("journal_stats() forwards the drain worker's cross-lane hold release count (#3972)",
          "[spark][guardian][reconcile][journal][order]") {
    using namespace std::chrono_literals;
    // The plumbing seam the fleet-tags sizeof static_assert cannot cover: the
    // GuardianEngine::journal_stats() assignment of send_order_hold_releases. Deleting the
    // forward leaves every worker-level test green while the heartbeat tag is permanently
    // ABSENT, reading as "no reordering window ever opened". prefer_spark=false constructs the
    // drain worker without starting it, so hand-fed entries drive wrapped_send_for_test() on this
    // thread, at the production default H = 1 s (the knob is not reachable through the engine).
    struct Gate {
        std::mutex mu;
        std::condition_variable cv;
        bool open{false};
    };
    auto gate = std::make_shared<Gate>(); // shared: the parked detached send keeps it alive

    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes

    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                            std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [gate](const OutboxEntry& e) {
                                 if (e.domain == yuzu::agent::OutboxDomain::Compliance) {
                                     std::unique_lock<std::mutex> lk{gate->mu};
                                     gate->cv.wait(lk, [&] { return gate->open; });
                                 }
                                 return SendResult::Sent;
                             });
    auto* worker = engine.drain_worker_for_test();
    REQUIRE(worker != nullptr);
    const auto release_gate = [&] {
        {
            std::lock_guard<std::mutex> lk{gate->mu};
            gate->open = true;
        }
        gate->cv.notify_all();
        CHECK(yuzu::test::spin_until([&] { return worker->active_send_workers() == 0; }));
    };
    bool released = false;
    yuzu::test::ScopeExit unwind{[&] {
        if (!released)
            release_gate();
    }};

    CHECK(engine.journal_stats().send_order_hold_releases == 0);

    // An OLDER compliance send parks in its executor (past the 200 ms offer wait) ...
    OutboxEntry older;
    older.domain = yuzu::agent::OutboxDomain::Compliance;
    older.seq = 5;
    older.event_id = older.rule_id = "c-5";
    CHECK(worker->wrapped_send_for_test(older) == SendResult::Retain);

    // ... so a YOUNGER lifecycle entry is denied until the 1 s hold expires, then released.
    OutboxEntry younger;
    younger.domain = yuzu::agent::OutboxDomain::Lifecycle;
    younger.seq = 7;
    younger.event_id = younger.rule_id = "l-7";
    younger.lifecycle_kind = "armed";
    REQUIRE(yuzu::test::spin_until(
        [&] { return worker->wrapped_send_for_test(younger) == SendResult::Sent; }, 10s));
    REQUIRE(worker->cross_lane_order_release_count() == 1);

    CHECK(engine.journal_stats().send_order_hold_releases == 1); // the forward under test

    released = true;
    release_gate();
    engine.stop();
    spark_engine.stop();
}

// ---------------------------------------------------------------------------
// #5766: the two send-lane forwards in journal_stats() (send_orphan_exceptions, send_stalls).
// Same plumbing seam as the cross-lane release forward above: deleting a forward leaves every
// worker-level test green while the heartbeat tag reads as "never happened". Built by hand at
// prefer_spark=false (the worker is constructed, not started), so the entries are hand-fed on this
// thread; hand-fed entries are unstamped (seq 0), so wrapped_send() skips the blocker read (fail
// open), which is all these cases need. Tagged [drain] like the [tsan] case below so they run in
// agent shard A with the rest of the drain-worker suite.
// ---------------------------------------------------------------------------

namespace {

/// The production send-stall threshold, restated locally so the CHECKs below compare against a
/// plain constant instead of odr-using `GuardianOutboxSendExecutor::kGuardianSendStallThreshold`
/// (a static constexpr member of an exported class: under dllimport an odr-use is a possible
/// LNK2001 on MSVC). The static_assert only compares the two values at compile time, so no
/// runtime reference to the exported member is emitted or linked, and it fails the build if the
/// production default ever moves.
constexpr std::chrono::milliseconds kProductionStallThreshold{5000};
static_assert(yuzu::agent::GuardianOutboxSendExecutor::kGuardianSendStallThreshold == kProductionStallThreshold,
              "the F-case bounds assume the production send-stall threshold is 5 s; update both together");

/// A never-started engine whose drain worker is driven by hand. Owns a gate that the detached send
/// for event "c-5" parks on; the destructor opens it and waits the detached workers out BEFORE the
/// engine goes away, so a REQUIRE unwind can never leave a parked send running against a dead
/// engine. Declared state is ordered so the engine and spark engine die after the gate is open,
/// and `db` is declared first so it is destroyed last: the KvStore closes before the file (and its
/// -wal/-shm siblings) is removed, so the rig leaves no temp file behind.
struct SendForwardRig {
    yuzu::test::TempDbFile db{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    struct Gate {
        std::mutex mu;
        std::condition_variable cv;
        bool open{false};
        bool throw_after_open{false}; ///< c-5 throws once released (F1's orphan exception)
    };
    std::shared_ptr<Gate> gate{std::make_shared<Gate>()}; ///< shared: a parked detached send keeps it alive
    std::optional<KvStore> kv;
    SparkEngine spark_engine;
    std::unique_ptr<GuardianEngine> engine;
    yuzu::agent::GuardianOutboxDrainWorker* worker{nullptr};

    /// `stall_threshold`, when set, is handed to the engine seam only if positive, matching what a
    /// caller that has a value to apply would do. `pre_wire` runs after start_local() and before
    /// wire_spark_engine() (the only window in which the engine seams are read), so a case can call
    /// the setters directly, with any value and in any order. `post_wire` runs right after
    /// wire_spark_engine() returns, so a case can call a setter AFTER the worker was built.
    explicit SendForwardRig(std::chrono::milliseconds stall_threshold = {}, bool throw_after_open = false,
                            const std::function<void(GuardianEngine&)>& pre_wire = {},
                            const std::function<void(GuardianEngine&)>& post_wire = {}) {
        gate->throw_after_open = throw_after_open;
        auto opened = KvStore::open(db.path);
        REQUIRE(opened.has_value());
        kv.emplace(std::move(*opened));
        REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::make_unique<FakeServiceMechanism>())
                    .has_value());
        spark_engine.start();
        engine = std::make_unique<GuardianEngine>(&*kv, "agent-test", /*prefer_spark=*/false);
        REQUIRE(engine->start_local().has_value());
        if (stall_threshold.count() > 0)
            engine->set_drain_worker_send_stall_threshold_for_test(stall_threshold);
        if (pre_wire)
            pre_wire(*engine);
        engine->wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                                  [g = gate](const OutboxEntry& e) {
                                      if (e.event_id == "c-5") {
                                          std::unique_lock<std::mutex> lk{g->mu};
                                          g->cv.wait(lk, [&] { return g->open; });
                                          if (g->throw_after_open)
                                              throw std::runtime_error("#5766 F1: injected orphan send throw");
                                      }
                                      return SendResult::Sent;
                                  });
        worker = engine->drain_worker_for_test();
        REQUIRE(worker != nullptr);
        if (post_wire)
            post_wire(*engine);
    }
    /// The send executor that owns `d`'s lane. Both lanes carry their own executor, and the engine
    /// forwards (and the threshold seam) must reach both, so the F cases run over both domains.
    [[nodiscard]] const yuzu::agent::GuardianOutboxSendExecutor& exec(yuzu::agent::OutboxDomain d) const {
        return d == yuzu::agent::OutboxDomain::Lifecycle ? worker->lifecycle_send_exec_for_test()
                                                         : worker->compliance_send_exec_for_test();
    }
    void release() {
        {
            std::lock_guard<std::mutex> lk{gate->mu};
            gate->open = true;
        }
        gate->cv.notify_all();
    }
    ~SendForwardRig() {
        release();
        CHECK(yuzu::test::spin_until([&] { return worker->active_send_workers() == 0; }));
        engine->stop();
        spark_engine.stop();
    }
    SendForwardRig(const SendForwardRig&) = delete;
    SendForwardRig& operator=(const SendForwardRig&) = delete;
};

OutboxEntry send_forward_entry(const std::string& id,
                               yuzu::agent::OutboxDomain domain = yuzu::agent::OutboxDomain::Compliance) {
    OutboxEntry e;
    e.domain = domain;
    e.event_id = e.rule_id = id; // seq stays 0: unstamped, so the cross-lane blocker read is skipped
    return e;
}

} // namespace

TEST_CASE("#5766 F1: journal_stats() forwards the send orphan-exception count",
          "[spark][guardian][reconcile][journal][drain][5766][5766f1]") {
    // Both lanes: each owns its own send executor, and a lifecycle-only miswiring (the executor's
    // threshold, or a lane missing from the fleet sums) would pass a compliance-only case.
    const auto domain = GENERATE(yuzu::agent::OutboxDomain::Compliance, yuzu::agent::OutboxDomain::Lifecycle);
    SendForwardRig rig{{}, /*throw_after_open=*/true};
    CHECK(rig.worker->send_orphan_exception_count() == 0);
    CHECK(rig.engine->journal_stats().send_orphan_exceptions == 0);

    // c-5 parks in the domain's own executor (past the 200 ms offer wait), then throws once released.
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain)) == SendResult::Retain);
    REQUIRE(rig.exec(domain).in_flight_snapshot().running);
    rig.release();
    // Wait for "done, not running": a different entry offered while the send still runs takes the
    // mismatch_still_running path, which reclaims nothing and so discards no exception.
    REQUIRE(yuzu::test::spin_until([&] {
        const auto s = rig.exec(domain).in_flight_snapshot();
        return s.in_flight && !s.running;
    }));

    // A different entry reclaims the finished orphan (discarding its exception) and launches.
    // Re-offer the SAME id until consumed: the 200 ms offer wait is a fixed constant, so a
    // launching offer can come back Retain on a slow box.
    bool sent = false;
    for (int i = 0; i < 100 && !sent; ++i)
        sent = rig.worker->wrapped_send_for_test(send_forward_entry("c-6", domain)) == SendResult::Sent;
    REQUIRE(sent);

    // The site first, so a forward that reads 1 cannot come from anywhere else, then the forward.
    REQUIRE(rig.worker->send_orphan_exception_count() == 1);
    CHECK(rig.engine->journal_stats().send_orphan_exceptions == 1); // the assignment under test
    CHECK_FALSE(rig.exec(domain).in_flight_snapshot().in_flight);
}

TEST_CASE("#5766 F2: journal_stats() forwards send stalls (a short threshold through the engine seam)",
          "[spark][guardian][reconcile][journal][drain][5766][5766f2]") {
    // Both lanes: each owns its own send executor, and a lifecycle-only miswiring (the executor's
    // threshold, or a lane missing from the fleet sums) would pass a compliance-only case.
    const auto domain = GENERATE(yuzu::agent::OutboxDomain::Compliance, yuzu::agent::OutboxDomain::Lifecycle);
    using namespace std::chrono_literals;
    // Hook B: without it the threshold is the production 5 s and this case would wait that out.
    SendForwardRig rig{300ms};
    CHECK(rig.engine->journal_stats().send_stalls == 0);
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain)) == SendResult::Retain);

    // Hook-site assertion: remaining_to_stall reads 0 when nothing is in flight, so require the
    // send to be running first. With the production threshold it reads about 4.8 s, so this one-
    // sided bound proves the threshold reached the executor (and a slow box cannot fail it).
    const auto snap = rig.exec(domain).in_flight_snapshot();
    REQUIRE(snap.running);
    CHECK(snap.remaining_to_stall <= 300ms);

    // Re-offer the parked entry: every offer checks the stall clock. No "not yet counted"
    // assertion: that would be an upper bound on scheduling.
    REQUIRE(yuzu::test::spin_until([&] {
        (void)rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain));
        return rig.worker->send_stall_count() == 1;
    }));
    CHECK(rig.engine->journal_stats().send_stalls == 1); // the assignment under test
}

TEST_CASE("#5766 F2 control: the engine seam installs the threshold the executor reads",
          "[spark][guardian][reconcile][journal][drain][5766][5766f2][5766f2ctl]") {
    // Both lanes: each owns its own send executor, and a lifecycle-only miswiring (the executor's
    // threshold, or a lane missing from the fleet sums) would pass a compliance-only case.
    const auto domain = GENERATE(yuzu::agent::OutboxDomain::Compliance, yuzu::agent::OutboxDomain::Lifecycle);
    using namespace std::chrono_literals;
    // A deliberately LONG threshold: it exceeds the 5 s production default, so
    // remaining_to_stall > the production constant cannot hold on a path that ignores the seam,
    // whatever the scheduler does. This is the scheduling-proof kill for a missing wiring `if`.
    SendForwardRig rig{60s};
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain)) == SendResult::Retain);
    const auto snap = rig.exec(domain).in_flight_snapshot();
    REQUIRE(snap.running);
    CHECK(snap.remaining_to_stall > kProductionStallThreshold);
}

TEST_CASE("#5766 F2 setter contract: zero and negative keep the production threshold",
          "[spark][guardian][reconcile][journal][drain][5766][5766f2][5766f2setter]") {
    using namespace std::chrono_literals;
    // SendForwardRig filters its own `stall_threshold` argument to positive values, so the engine's
    // own `> 0` guard is never reached through it. Call the setter DIRECTLY with the two values the
    // contract names. A guard weakened to `!= 0` hands -1 ms to the executor, which then counts
    // every in-flight send as stalled at once: remaining_to_stall reads 0, not about 5 s.
    const auto bad = GENERATE(0ms, -1ms);
    // Both lanes: the engine hands the threshold to each lane's own executor.
    const auto domain = GENERATE(yuzu::agent::OutboxDomain::Compliance, yuzu::agent::OutboxDomain::Lifecycle);
    SendForwardRig rig{{}, false, [&](GuardianEngine& e) { e.set_drain_worker_send_stall_threshold_for_test(bad); }};
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain)) == SendResult::Retain);
    const auto snap = rig.exec(domain).in_flight_snapshot();
    REQUIRE(snap.running);
    // One-sided on each side: strictly positive distinguishes the correctly installed threshold
    // (about 5 s remaining) from the 0 a stalled-at-once (negative threshold) reading gives; at most
    // the production constant proves nothing longer was installed.
    CHECK(snap.remaining_to_stall > 0ms);
    CHECK(snap.remaining_to_stall <= kProductionStallThreshold);
    CHECK(rig.engine->journal_stats().send_stalls == 0);
}

TEST_CASE("#5766 F2 setter contract: the timing setter cannot reset the stall threshold",
          "[spark][guardian][reconcile][journal][drain][5766][5766f2][5766f2setter]") {
    using namespace std::chrono_literals;
    // set_drain_worker_timing_for_test assigns each of its own members unconditionally, which is
    // why the threshold is a separate setter. Prove it in both call orders with a threshold longer
    // than the production constant, so a reset to the default cannot satisfy the bound.
    const bool timing_first = GENERATE(false, true);
    SendForwardRig rig{{}, false, [&](GuardianEngine& e) {
                           if (timing_first)
                               e.set_drain_worker_timing_for_test(0);
                           e.set_drain_worker_send_stall_threshold_for_test(60s);
                           if (!timing_first)
                               e.set_drain_worker_timing_for_test(0);
                       }};
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5")) == SendResult::Retain);
    const auto snap = rig.worker->compliance_send_exec_for_test().in_flight_snapshot();
    REQUIRE(snap.running);
    CHECK(snap.remaining_to_stall > kProductionStallThreshold);
}

TEST_CASE("#5766 F2 setter contract: a call after wire_spark_engine() is silently inert",
          "[spark][guardian][reconcile][journal][drain][5766][5766f2][5766f2setter]") {
    using namespace std::chrono_literals;
    // The setter's comment says the threshold is read ONCE, when wire_spark_engine() builds the
    // worker, and that a later call is silently inert. Two observable consequences, both with a
    // bound that a re-read or a late install cannot satisfy:
    //   late_only:  no value before the wire, 60 s after it. The executors keep the production
    //               5 s, so the remaining time stays AT MOST the production constant (a late
    //               install would read about 60 s).
    //   reread:     60 s before the wire, 1 ms after it. The executors keep the 60 s read at
    //               wiring, so the remaining time stays ABOVE the production constant (a re-read
    //               would read at most 1 ms, i.e. the send would be counted as stalled at once).
    const bool reread = GENERATE(false, true);
    const auto domain = GENERATE(yuzu::agent::OutboxDomain::Compliance, yuzu::agent::OutboxDomain::Lifecycle);
    CAPTURE(reread);
    SendForwardRig rig{{},
                       false,
                       [&](GuardianEngine& e) {
                           if (reread)
                               e.set_drain_worker_send_stall_threshold_for_test(60s);
                       },
                       [&](GuardianEngine& e) {
                           e.set_drain_worker_send_stall_threshold_for_test(reread ? 1ms : 60s);
                       }};
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain)) == SendResult::Retain);
    const auto snap = rig.exec(domain).in_flight_snapshot();
    REQUIRE(snap.running);
    if (reread) {
        CHECK(snap.remaining_to_stall > kProductionStallThreshold);
        CHECK(rig.engine->journal_stats().send_stalls == 0);
    } else {
        CHECK(snap.remaining_to_stall > 0ms);
        CHECK(snap.remaining_to_stall <= kProductionStallThreshold);
    }
}

TEST_CASE("#5766 F2 exact threshold: the installed value is the configured one to the millisecond",
          "[spark][guardian][reconcile][journal][drain][5766][5766f2][5766f2exact]") {
    using namespace std::chrono_literals;
    using clock = std::chrono::steady_clock;
    // 1999 ms is chosen for its sub-second part: a whole-second truncation of the setter's value
    // (the seconds-cast mutant, 1999 ms -> 1 s) installs 1000 ms, which no whole-second or
    // sub-second-only threshold (300 ms, 60 s) can tell from the real value.
    //
    // Both checks below are one-sided against the test's OWN clock, so they hold on a correct tree
    // however slow the box is, and only a mutant needs a quiet box to be caught:
    //   (1) the executor launched the send at some instant >= t0, so its age at the snapshot is at
    //       most t_snap - t0, and remaining_to_stall = ceil(T - age) >= T - age gives
    //       remaining + (t_snap - t0) >= T. An installed threshold shorter than T fails this by
    //       (T - installed) minus the gap between t0 and the real launch/snapshot instants.
    //   (2) a stall is counted only once the send's age reaches T, and that age is at most
    //       t_counted - t0, so the count cannot be observed before T has elapsed on this clock.
    // No assertion bounds the time the count takes to appear from above (that would be an upper
    // bound on scheduling); the wait is bounded for liveness only.
    constexpr auto kT = 1999ms;
    const auto domain = GENERATE(yuzu::agent::OutboxDomain::Compliance, yuzu::agent::OutboxDomain::Lifecycle);
    SendForwardRig rig{kT};
    const auto t0 = clock::now();
    CHECK(rig.worker->wrapped_send_for_test(send_forward_entry("c-5", domain)) == SendResult::Retain);
    const auto snap = rig.exec(domain).in_flight_snapshot();
    const auto t_snap = clock::now();
    REQUIRE(snap.running);
    CHECK(snap.remaining_to_stall + (t_snap - t0) >= kT);

    clock::time_point t_counted{};
    bool counted = false;
    yuzu::test::must_return_within(std::chrono::seconds{60 * yuzu::test::kSpinScale},
                                   "#5766 F2 exact threshold: wait for the stall count", [&] {
                                       counted = yuzu::test::spin_until(
                                           [&] {
                                               (void)rig.worker->wrapped_send_for_test(
                                                   send_forward_entry("c-5", domain));
                                               t_counted = clock::now();
                                               return rig.worker->send_stall_count() == 1;
                                           },
                                           30s);
                                   });
    REQUIRE(counted);
    CHECK(t_counted - t0 >= kT); // not stalled before the configured threshold had elapsed
    CHECK(rig.engine->journal_stats().send_stalls == 1);
}

// ---------------------------------------------------------------------------
// Death test: the drain worker taking GuardianEngine::mtx_ must ABORT, not hang.
// ---------------------------------------------------------------------------
#ifndef _WIN32

TEST_CASE("a worker-thread mtx_ acquisition aborts the process (death test)",
          "[spark][guardian][reconcile][journal][death]") {
    // The invariant under test is the one that hangs a fleet: GuardianEngine::stop() holds
    // mtx_ across its whole body AND joins the drain worker inside it, so an mtx_ acquisition
    // on that worker deadlocks agent shutdown. WorkerHostileMutex is supposed to turn that
    // into a loud crash. Until now that abort was wired and its predicate was tested, but the
    // abort itself never executed - so this proves the actual failure mode, in a subprocess,
    // because a passing run necessarily kills the process it happens in.
    //
    // The hostile call used to be placed in the INJECTED SEND (an arbitrary std::function
    // supplied from agent.cpp) - but #2233 item 4 moved `send` onto GuardianOutboxSendExecutor's
    // detached worker (guardian_outbox_send_executor.hpp), which stop() does NOT join, so a
    // send taking mtx_ can no longer produce this deadlock and is no longer the exposure this
    // test needs. This drives the hostile call directly from a thread wearing
    // GuardianJoinedThreadRole instead - the same marker the REAL worker loop wears
    // (guardian_outbox_drain_worker.cpp) - which proves the abort mechanism itself independent
    // of which production call graph currently reaches the joined thread.
    if constexpr (!yuzu::agent::worker_mutex_guard_enabled()) {
        SUCCEED("WorkerHostileMutex is compiled out in this build; nothing to prove");
        return;
    }

    // fork() WITHOUT exec. Catch2 runs test cases sequentially and this one starts no threads
    // before forking - but an EARLIER case's detached executor worker can still be in its
    // exit tail here (its active_worker_count()==0 is the last self-observable point, not
    // OS-thread exit), and under TSan that makes the child die at its first thread start
    // (die_after_fork; seen 2 of 6 runs on rung 9c PR-1). Wait for quiescence first, loudly.
    // The child is short-lived and aborts; it never returns to the harness.
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // the child opens it; the parent removes it
    REQUIRE(yuzu::test::wait_until_quiescent());
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);

    if (pid == 0) {
        // ---- child ----
        // Hand SIGABRT back to the default handler first. Catch2 installs its own fatal-signal
        // handler, which would intercept the abort, print a spurious "FAILED ... SIGABRT" from
        // the child into the parent's output, and make a PASSING run look like a failure.
        // With SIG_DFL the child dies silently and the parent observes the signal, which is
        // the whole assertion.
        ::signal(SIGABRT, SIG_DFL);

        // kv_file is the PARENT's, declared before fork(): this child aborts or _exit()s, so a
        // TempDbFile owned here would never run its destructor.
        auto opened = KvStore::open(kv_file.path);
        if (!opened)
            ::_exit(90); // distinct codes so the parent can tell setup failure from no-abort
        KvStore kv{std::move(*opened)};

        // No SparkEngine/wire_spark_engine needed - the hostile call below is driven directly,
        // not through the drain worker's own call graph (see the comment above).
        GuardianEngine engine{&kv, "agent-death", /*prefer_spark=*/true};
        if (!engine.start_local())
            ::_exit(92);

        // A thread wearing the SAME marker the real drain worker's loop() wears, taking mtx_
        // via journal_stats() - must abort. GuardianJoinedThreadRole's ctor runs on entry to
        // the thread body, so this thread is "joined" for its entire lifetime, matching how
        // loop() wears it for the worker's entire lifetime (guardian_outbox_drain_worker.cpp).
        std::thread hostile([&engine] {
            yuzu::agent::GuardianJoinedThreadRole role_marker;
            (void)engine.journal_stats(); // takes mtx_ -> must abort
        });
        hostile.join(); // unreachable if the guard fires - the process aborts inside the thread

        // If the guard works we never get here - the process aborts. Give it a bounded window,
        // then report "no abort" with a distinct code.
        std::this_thread::sleep_for(std::chrono::seconds(5));
        ::_exit(94);
    }

    // ---- parent ----
    // Poll rather than blocking in waitpid: if the guard has regressed, the child DEADLOCKS
    // (that being the bug) and a blocking wait would hang the whole suite instead of failing.
    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (std::chrono::steady_clock::now() < deadline) {
        const pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            reaped = true;
            break;
        }
        REQUIRE(r == 0); // -1 would be a wait error, not a still-running child
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        FAIL("child never exited: the worker took mtx_ and DEADLOCKED instead of aborting - "
             "exactly the fleet-wide shutdown hang WorkerHostileMutex exists to prevent");
    }

    INFO("child exit code (if it exited normally): " << (WIFEXITED(status) ? WEXITSTATUS(status)
                                                                          : -1));
    REQUIRE(WIFSIGNALED(status));            // died by signal, not a clean exit
    CHECK(WTERMSIG(status) == SIGABRT);      // and specifically via std::abort()
}

TEST_CASE("a GuardianIoExecutor::submit() completion callback taking mtx_ aborts the process "
          "(death test, rung 9c R5.1)",
          "[spark][guardian][reconcile][death]") {
    // The SECOND WorkerHostileMutex role (guardian_detached_worker_role.hpp): a detached
    // executor worker can never be joined and may outlive stop() or the F3 orphan grace,
    // so an mtx_ acquisition from its body or its completion callback is a
    // lock-vs-lifetime fault the tripwire must turn into a loud abort. Drives the hostile
    // call through the REAL dispatch form (submit() + on_complete on the worker), not a
    // hand-marked thread - the marker is applied by the executor's own worker lambda,
    // which is exactly the wiring under test. Mutation: revert abort_if_worker_thread()'s
    // predicate to the joined-thread role alone -> the child exits 94 (no abort).
    if constexpr (!yuzu::agent::worker_mutex_guard_enabled()) {
        SUCCEED("WorkerHostileMutex is compiled out in this build; nothing to prove");
        return;
    }

    // fork() WITHOUT exec, same posture as the case above. NOTE the enlarged suite: an
    // earlier case's detached executor worker can, in principle, still be alive at this
    // fork (every such case spins for active_worker_count()==0 before returning, which
    // bounds but does not prove it). Only the forking thread is duplicated, and the
    // child does nothing but open a KvStore, start an engine, spawn ONE worker and touch
    // mtx_, so a libc lock held by a stray thread at fork time is the residual risk;
    // an isolated child executable would remove it and is noted as the follow-up. Until
    // then, wait for thread quiescence (governance pass-3 qe-2/cp-1/cs-4) so the fork is
    // never taken with a stray worker alive - TSan kills such a child at its first thread.
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // the child opens it; the parent removes it
    REQUIRE(yuzu::test::wait_until_quiescent());
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);

    if (pid == 0) {
        // ---- child ----
        ::signal(SIGABRT, SIG_DFL);

        // kv_file is the PARENT's, declared before fork(): this child aborts or _exit()s, so a
        // TempDbFile owned here would never run its destructor.
        auto opened = KvStore::open(kv_file.path);
        if (!opened)
            ::_exit(90);
        KvStore kv{std::move(*opened)};
        GuardianEngine engine{&kv, "agent-death-submit", /*prefer_spark=*/true};
        if (!engine.start_local())
            ::_exit(92);

        yuzu::agent::GuardianIoExecutor ex;
        const auto adm = ex.submit(yuzu::agent::IoClass::File, "death", [] { return 1; },
                                   [&engine](yuzu::agent::IoResult<int>&&) {
                                       (void)engine.journal_stats(); // takes mtx_ on the
                                                                     // detached worker -> abort
                                   });
        if (!adm)
            ::_exit(91); // admission refused: setup failure, not a verdict

        // If the guard works we never get here - the process aborts inside the worker.
        // Give it a bounded window, then report "no abort" with a distinct code.
        std::this_thread::sleep_for(std::chrono::seconds(5));
        ::_exit(94);
    }

    // ---- parent ---- (poll, never block: a regressed guard leaves the child alive)
    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (std::chrono::steady_clock::now() < deadline) {
        const pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            reaped = true;
            break;
        }
        REQUIRE(r == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        FAIL("child never exited: the submit() worker took mtx_ and neither aborted nor "
             "returned - the lock-vs-lifetime wedge WorkerHostileMutex's second role exists "
             "to prevent");
    }

    INFO("child exit code (if it exited normally): " << (WIFEXITED(status) ? WEXITSTATUS(status)
                                                                          : -1));
    REQUIRE(WIFSIGNALED(status));            // died by signal, not a clean exit (94 = no abort)
    CHECK(WTERMSIG(status) == SIGABRT);      // and specifically via std::abort()
}

#endif // !_WIN32

TEST_CASE("PRODUCTION boot order: wire_spark_engine before start_local",
          "[spark][guardian][reconcile][journal][boot]") {
    // Every other test here (and SparkReconcileFixture itself) calls start_local() BEFORE
    // wire_spark_engine(). Production does the reverse - agent.cpp:969-1001 wires first and
    // documents it as a header contract - so the order that actually ships was untested
    // (#2298 Sol review).
    //
    // It matters because of C0: wire_spark_engine() start()s the drain worker, whose first
    // cycle runs IMMEDIATELY and does journal maintenance against the KvStore. start_local()
    // then loads cached rules and re-arms them from the SAME single-mutex KvStore. If that
    // contention delayed or broke the pre-network re-arm, it would mean enforcement gaps at
    // boot on every endpoint after the prefer_spark flip.
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};

    // Phase 1: an engine that persists cached rules AND a durable journal, then goes away.
    {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                                std::make_unique<FakeServiceMechanism>())
                    .has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Retain; });
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        // Distinct service names: the "Spooler" default collapses all five rules
        // onto ONE spark key, and phase 2 needs to prove five DISTINCT re-watches
        // survived the restart, not merely that some watch reappeared (#2298 F13).
        for (int i = 0; i < 5; ++i)
            *p.add_rules() = make_service_rule("r" + std::to_string(i), true,
                                               "Svc" + std::to_string(i));
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        // rung 9c PR-2 Unit 6: the arms are Accepted, not yet resolved, when dispatch
        // returns - settle (each tick also retries any pending journal persist, so
        // this doubles as "force the pending records durable" once armed). Generous
        // bound: 5 rules each dispatch to a detached worker thread, and under the FULL
        // agent suite's accumulated thread/scheduling load (thousands of prior test
        // cases) the default 5s spin_until bound was observed to be too tight for this
        // one - not a logic race (isolated and [spark][guardian]-only runs never miss).
        REQUIRE(yuzu::test::spin_until(
            [&] {
                engine.journal_maintenance_tick();
                return engine.spark_armed_rule_count() == 5; // armed via spark BEFORE the restart
            },
            std::chrono::seconds(30)));
        engine.stop();
        spark_engine.stop();
    }

    // Phase 2: a fresh boot in PRODUCTION order over that same store.
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};

    // The durable journal must SURVIVE the restart (#2298 F13 goal 2). Read it from
    // raw KV BEFORE constructing anything else: the phase-2 drain worker's first
    // maintenance cycle pages/prunes immediately on wire, so reading after any
    // engine exists would race that cycle instead of proving pre-restart durability.
    {
        auto surviving =
            kv.list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
        REQUIRE(surviving.has_value());
        REQUIRE_FALSE(surviving->empty());
        bool survived_armed_r0 = false;
        for (const auto& row : *surviving) {
            auto b = yuzu::agent::parse_journal_batch(row.value);
            REQUIRE(b.has_value());
            for (const auto& e : b->entries)
                if (e.rule_id == "r0" && e.kind == "armed") survived_armed_r0 = true;
        }
        CHECK(survived_armed_r0);
    }

    SparkEngine spark_engine;
    auto mech2 = std::make_unique<FakeServiceMechanism>();
    auto* mechanism2 = mech2.get(); // borrowed; owned by spark_engine
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech2)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    // WIRE FIRST - the worker starts here and immediately begins journal maintenance.
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    // Spark machinery is running in the exact production window (post-wire,
    // pre-start_local) - the direct observable that re-arm below runs against a
    // LIVE spark backend, not one still spinning up.
    REQUIRE(engine.drain_worker_for_test() != nullptr);
    REQUIRE(engine.convergence_scheduler_for_test() != nullptr);
    CHECK(engine.drain_worker_for_test()->started_for_test());
    CHECK(engine.convergence_scheduler_for_test()->started_for_test());

    // ...and only THEN the pre-network re-arm, racing that maintenance on one KvStore.
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(engine.start_local().has_value());
    const auto elapsed = std::chrono::steady_clock::now() - start;

    // The re-arm must not have been starved by the boot maintenance scan. The KvStore busy
    // timeout is 5 s, so anything approaching it means the two are serialising badly.
    CHECK(elapsed < std::chrono::seconds(2));
    CHECK(engine.rule_count() == 5); // every cached rule came back

    // And the journal side still did its work rather than being crowded out.
    auto* journal = engine.lifecycle_journal_for_test();
    REQUIRE(journal != nullptr);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (journal->pages() == 0 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    CHECK(journal->pages() >= 1);

    // The core F13 gap: rule_count() only proves the rules were RE-DISCOVERED. Prove
    // they RE-ARMED VIA SPARK - mutual exclusion held, and each of the five distinct
    // services is actually re-watched by the (new, phase-2) mechanism.
    //
    // rung 9c PR-2 Unit 6: start_local()'s boot re-arm is Accepted, not yet resolved,
    // when it returns - settle (generous bound, see the Phase 1 seeding block's own
    // comment on this same class of full-agent-suite load sensitivity).
    REQUIRE(yuzu::test::spin_until([&] { return engine.spark_armed_rule_count() == 5; },
                                   std::chrono::seconds(30)));
    CHECK(engine.spark_armed_rule_count() == 5);
    CHECK(engine.armed_guard_count() == 0);
    CHECK(engine.unsupported_counts_by_type().empty());
    const auto watched = mechanism2->watched_snapshot();
    CHECK(mechanism2->watching_count() == 5);
    for (int i = 0; i < 5; ++i) {
        const std::string svc = "Svc" + std::to_string(i);
        CHECK(std::any_of(watched.begin(), watched.end(),
                          [&](const std::string& key) { return key.find(svc) != std::string::npos; }));
    }
    CHECK(std::string_view{yuzu::agent::guardian_backend_label(yuzu::agent::guardian_backend_from_state(
              /*prefer_spark=*/true, engine.spark_availability()))} == "spark");

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#5168: boot re-arm of more Service rules than the compensating-disarm reservation "
          "holds arms every rule - the surplus is parked and redriven and never left unenforced",
          "[spark][guardian][reconcile][boot]") {
    // Service reservation capacity == GuardianIoExecutor::Config{}.service_quota == 3.
    // Before #5168 the 4th+ rule of a cached policy was REFUSED synchronously at boot
    // ("compensating-disarm reservation exhausted") and stayed unenforced until the
    // next policy push. The park-all gate holds the first three arms in watch(), so
    // the pool is deterministically exhausted while the remaining three are attached.
    constexpr int kRules = 6;
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};
    {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                                std::make_unique<FakeServiceMechanism>())
                    .has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Retain; });
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        for (int i = 0; i < kRules; ++i)
            *p.add_rules() = make_service_rule("r" + std::to_string(i), true,
                                               "Svc" + std::to_string(i));
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        REQUIRE(yuzu::test::spin_until(
            [&] {
                engine.journal_maintenance_tick();
                return engine.spark_armed_rule_count() == kRules;
            },
            std::chrono::seconds(30)));
        engine.stop();
        spark_engine.stop();
    }

    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    auto* mechanism = mech.get(); // borrowed; owned by spark_engine
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();
    mechanism->set_park_all_watches();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    // Declared AFTER engine so it runs BEFORE engine's destructor: a failed REQUIRE below
    // must not leave watch() parked while engine.stop() waits on the workers.
    struct Release {
        FakeServiceMechanism* m;
        ~Release() { m->release_park_all(); }
    } release_guard{mechanism};
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.start_local().has_value());
    REQUIRE(engine.rule_count() == kRules);

    auto* rt = engine.spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    // Three arms hold the whole Service quota and reservation; the other three are
    // parked (not failed): nothing armed yet, nothing left unenforced-for-good.
    // watch() is per-type-serialised (spark_mechanism.hpp), so only ONE of the three
    // admitted arms is inside the fake at a time; the other two wait on that lock
    // while still holding their quota slot and reservation permit.
    REQUIRE(yuzu::test::spin_until([&] { return mechanism->parked_watch_count() == 1; }));
    REQUIRE(yuzu::test::spin_until([&] { return rt->arms_parked() == 3; }));
    CHECK(mechanism->watch_call_count() == 1);
    CHECK(rt->compensation_reservation_refused() == 3);
    CHECK(rt->arms_parked_total() == 3);
    CHECK(engine.spark_armed_rule_count() == 0);

    mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] { return engine.spark_armed_rule_count() == kRules; }));
    CHECK(mechanism->watch_call_count() == kRules);
    CHECK(mechanism->watching_count() == kRules);
    CHECK(rt->arms_parked() == 0);
    CHECK(engine.armed_guard_count() == 0);
    // The rules stay armed: a maintenance tick (which also runs the claim-deadline
    // expiry pass) must not re-expire or tear down anything.
    engine.journal_maintenance_tick();
    CHECK(engine.spark_armed_rule_count() == kRules);
    CHECK(mechanism->watching_count() == kRules);

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#5168: with the production default (prefer_spark false) no rule reaches the spark "
          "runtime, so nothing is ever parked",
          "[spark][guardian][reconcile][boot]") {
    // The parked-arm path lives in the spark arm path, which production leaves off (the
    // two-argument GuardianEngine constructor, agent.cpp). This pins that the change is
    // dormant there: the changelog and design docs scope the fix to the spark backend.
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    auto* mechanism = mech.get(); // borrowed; owned by spark_engine
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test"};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Retain; });
    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    for (int i = 0; i < 6; ++i)
        *p.add_rules() = make_service_rule("d" + std::to_string(i), true, "Svc" + std::to_string(i));
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                .exit_code == 0);
    auto* rt = engine.spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    // Spark arms are asynchronous, so an immediate read proves nothing: give a spark arm
    // (which would reach the mechanism within milliseconds) time to show itself. A
    // negative assertion, so a bounded sleep is the honest tool here.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    engine.journal_maintenance_tick();
    CHECK(mechanism->watch_call_count() == 0); // nothing reached the spark mechanism
    CHECK(rt->arms_parked_total() == 0);
    CHECK(rt->arms_parked() == 0);
    CHECK(engine.spark_armed_rule_count() == 0);
    engine.stop();
    spark_engine.stop();
}

TEST_CASE("source tripwire: Agent::run() calls guardian start_local() before opening "
          "the Subscribe stream (#2233 item 1, the pre-network property)",
          "[spark][guardian][reconcile][boot][source_tripwire]") {
    // The PRODUCTION boot order test above proves WHAT start_local() does with a
    // non-empty cached policy in the real production CALL order (wire_spark_engine then
    // start_local) - #2233 item 1's checklist wording verbatim ("test a non-empty
    // cached KV policy armed during pre-network startup"). What it cannot prove is WHEN
    // Agent::run() calls start_local() relative to the network-dependent Subscribe
    // stream: that ordering lives in agent.cpp, and this repo has no Agent-level test
    // harness (a mocked gRPC stub/channel) to exercise it behaviourally. This closes
    // the "pre-network" half as a textual ordering guarantee instead: if a future edit
    // moves start_local() to after the Subscribe stream opens, this fails loudly rather
    // than silently reopening the boot-ordering defect #2233 originally found.
    std::ifstream input(std::filesystem::path(YUZU_AGENT_SRC_DIR) / "agent.cpp");
    REQUIRE(input.is_open());
    const std::string source((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());

    const auto start_local_pos = source.find("guardian_->start_local()");
    REQUIRE(start_local_pos != std::string::npos);
    const auto subscribe_pos = source.find("stub->Subscribe(&sub_ctx)");
    REQUIRE(subscribe_pos != std::string::npos);
    CHECK(start_local_pos < subscribe_pos);
}

TEST_CASE("source tripwire: the legacy file-hash-equals arm path applies the #2233 "
          "item 6 ceiling",
          "[guardian][source_tripwire]") {
    // clamp_max_hash_bytes itself is directly unit-tested (test_guardian_rule_eval.cpp)
    // and the spark path's use of it is proven end to end
    // (test_guardian_spark_bridge.cpp's rule_assertion_from_rule tests). GuardianEngine's
    // legacy file-hash-equals parsing lives in a private member function
    // (start_guard_for_rule_locked) with no existing test seam to observe the resulting
    // FileGuard::Config::max_hash_bytes directly - this pins that the legacy call site
    // actually routes through the SAME shared function, rather than trusting the two
    // paths not to drift apart silently.
    std::ifstream input(std::filesystem::path(YUZU_AGENT_SRC_DIR) / "guardian_engine.cpp");
    REQUIRE(input.is_open());
    const std::string source((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());
    CHECK(source.find("clamp_max_hash_bytes(fcfg.max_hash_bytes)") != std::string::npos);
}

TEST_CASE("a production-order restart into each degraded spark posture: cached rules "
          "survive but spark NEVER half-arms",
          "[spark][guardian][reconcile][boot]") {
    // #2298 F13. The Available posture across a restart is covered above ("PRODUCTION
    // boot order") and by "start_local degrades per-rule when a re-arm throws" (partial
    // re-arm). This covers the other three SparkAvailability postures - SparkDisabled,
    // SparkFailed, and BOTH shapes of Unwired - proving each is not just reported
    // correctly on a single boot (see "wire_spark_engine reports Available; ..." above)
    // but survives a restart with the mutual-exclusion invariant intact: a degraded
    // posture NEVER silently falls back to legacy, and it never half-arms on spark
    // either.
    //
    // Every leg re-checks spark_availability() AFTER start_local() too, not just after
    // wire - stop()/start_local() never write spark_availability_, so pinning it twice
    // is what "correct ACROSS a restart" means literally, not just "correct at wire time".
    const auto seed_armed_rules = [](const fs::path& kv_path) {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                                std::make_unique<FakeServiceMechanism>())
                    .has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        *p.add_rules() = make_service_rule("r1", true, "SvcA");
        *p.add_rules() = make_service_rule("r2", true, "SvcB");
        *p.add_rules() = make_service_rule("r3", true, "SvcC");
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        // rung 9c PR-2 Unit 6: the arms are Accepted, not yet resolved, when dispatch
        // returns - settle before asserting the seeded state a later phase depends on.
        REQUIRE(yuzu::test::spin_until(
            [&] { return engine.spark_armed_rule_count() == 3; })); // armed BEFORE the restart
        engine.stop();
        spark_engine.stop();
    };

    { // SparkDisabled: --spark-disable at boot. Legacy is the CORRECT path here, not a
      // fallback (guardian_engine.hpp's SparkDisabled doc), so armed_guard_count() is
      // deliberately NOT asserted - Linux's legacy guard start() stubs return false
      // regardless of correctness (the same trap documented at lines ~511 and
      // ~889-891, in different test contexts), so the only portable assertion is
      // that spark itself was never touched.
        const auto kv_path = unique_kv_path();
        yuzu::test::TempDbFile db{kv_path};
        seed_armed_rules(kv_path);

        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/true,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkDisabled);
        REQUIRE(engine.start_local().has_value());

        CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkDisabled);
        CHECK(engine.rule_count() == 3); // cache intact
        CHECK(engine.spark_armed_rule_count() == 0);
        CHECK(engine.unsupported_counts_by_type().empty()); // legacy-selected, not Unsupported
        CHECK(engine.drain_worker_for_test() == nullptr);
        CHECK(engine.convergence_scheduler_for_test() == nullptr);
        CHECK(engine.lifecycle_journal_for_test() == nullptr); // wire returns before construction
        CHECK_FALSE(engine.journal_age_stats().has_value());
        CHECK(std::string_view{yuzu::agent::guardian_backend_label(
                  yuzu::agent::guardian_backend_from_state(true, engine.spark_availability()))} ==
              "legacy");
        engine.stop();
    }

    { // SparkFailed (null-engine path): the boot machinery itself failed to construct.
      // Errored, NEVER a silent fallback to legacy - the reconcile mutual-exclusion
      // guard withdraws from BOTH backends.
        const auto kv_path = unique_kv_path();
        yuzu::test::TempDbFile db{kv_path};
        seed_armed_rules(kv_path);

        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/false, // boot failed
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
        REQUIRE(engine.start_local().has_value());

        CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
        CHECK(engine.rule_count() == 3); // cache intact
        CHECK(engine.spark_armed_rule_count() == 0);
        // 0 today because reconcile_rule_locked's mutual-exclusion guard withdraws
        // BEFORE ever calling start_guard_for_rule_locked - never a legacy fallback,
        // and that holds on any host. Whether a HYPOTHETICAL regression here (the
        // guard deleted) would still be caught is host-dependent, though: it hinges
        // on whether SystemdServiceGuard::start() (the class make_service_guard
        // dispatches to on Linux) can reach a system bus. Where it can (a live
        // dbus.service - true on this box: the SparkDisabled leg's own log shows
        // real "watching unit" entries, not "system bus unavailable"), a deleted
        // guard would arm for real and armed_guard_count() would go nonzero,
        // catching the regression. On a D-Bus-less CI sandbox, start() fails
        // regardless of the guard's correctness (the SparkDisabled leg's own
        // documented trap), and a deleted guard would stay silently masked. This
        // assertion is deterministic proof against TODAY's code on any host; its
        // power to catch a future regression varies by host D-Bus reachability.
        CHECK(engine.armed_guard_count() == 0);
        CHECK(engine.unsupported_counts_by_type().empty());
        CHECK(engine.drain_worker_for_test() == nullptr);
        CHECK(engine.convergence_scheduler_for_test() == nullptr);
        CHECK(engine.lifecycle_journal_for_test() == nullptr); // null-engine branch returns first
        CHECK_FALSE(engine.journal_age_stats().has_value());
        CHECK(std::string_view{yuzu::agent::guardian_backend_label(
                  yuzu::agent::guardian_backend_from_state(true, engine.spark_availability()))} ==
              "spark_failed");
        // Phase 1 DID wire spark (seed_armed_rules), so a durable journal was written -
        // but this leg's phase-2 engine never constructs its own lifecycle_journal_ (the
        // null-engine branch returns first, see the CHECK above), so there is nothing to
        // page here. The raw-KV durability-survives-restart assertion lives in the
        // extended "PRODUCTION boot order" test above.
        engine.stop();
    }

    { // Unwired shape (a): never wired at all - the reconcile walk RUNS (rule_count()
      // loads from cache) but the mutual-exclusion guard withdraws every rule from both
      // backends, because SparkFailed/Unwired are NEVER a fallback path.
        const auto kv_path = unique_kv_path();
        yuzu::test::TempDbFile db{kv_path};
        seed_armed_rules(kv_path);

        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Unwired);
        REQUIRE(engine.start_local().has_value());

        CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::Unwired);
        CHECK(engine.rule_count() == 3); // the walk ran and loaded the cache
        CHECK(engine.spark_armed_rule_count() == 0);
        CHECK(engine.armed_guard_count() == 0); // see the SparkFailed leg's comment above -
                                                 // same mutual-exclusion-guard-vs-D-Bus-stub caveat
        CHECK(engine.unsupported_counts_by_type().empty());
        CHECK(engine.drain_worker_for_test() == nullptr);
        CHECK(engine.convergence_scheduler_for_test() == nullptr);
        CHECK(engine.lifecycle_journal_for_test() == nullptr);
        CHECK_FALSE(engine.journal_age_stats().has_value());
        CHECK(std::string_view{yuzu::agent::guardian_backend_label(
                  yuzu::agent::guardian_backend_from_state(true, engine.spark_availability()))} ==
              "unwired");
        engine.stop();
    }

    { // Unwired shape (b): the SIGTERM-beats-boot race - stop() lands before
      // wire_spark_engine(), which is sticky and no-ops. A real concurrent stop() would
      // simply block on the same mutex until start_local()'s walk finished, so a
      // sequential stop() before wire reproduces the race's only observable effect
      // faithfully (see stopped_'s two guard sites in guardian_engine.cpp).
        const auto kv_path = unique_kv_path();
        yuzu::test::TempDbFile db{kv_path};
        seed_armed_rules(kv_path);

        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine; // a healthy engine, offered but never touched
        auto mech = std::make_unique<FakeServiceMechanism>();
        auto* mechanism = mech.get();
        REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};

        engine.stop(); // SIGTERM beat boot; sets the sticky stopped_ flag
        engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        // no-oped
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Unwired);

        REQUIRE(engine.start_local().has_value()); // sticky-stop early return: SUCCESS, not an error

        CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::Unwired);
        CHECK(engine.rule_count() == 0); // the walk never ran - refresh_count_locked() never fired
        CHECK(engine.spark_armed_rule_count() == 0);
        CHECK(engine.armed_guard_count() == 0);
        CHECK(engine.unsupported_counts_by_type().empty());
        CHECK(engine.drain_worker_for_test() == nullptr);
        CHECK(engine.convergence_scheduler_for_test() == nullptr);
        CHECK(engine.lifecycle_journal_for_test() == nullptr);
        CHECK_FALSE(engine.journal_age_stats().has_value());
        CHECK(mechanism->watching_count() == 0); // offered, but the sticky stop kept it untouched
        CHECK(std::string_view{yuzu::agent::guardian_backend_label(
                  yuzu::agent::guardian_backend_from_state(true, engine.spark_availability()))} ==
              "unwired");
        spark_engine.stop();
    }
}

TEST_CASE("prefer_spark=true: pending records are durable BEFORE stop() joins the drain worker",
          "[spark][guardian][reconcile][journal][chaos]") {
    // stop() joins the drain worker. Before #2233 item 4, that join was an unbounded blocking
    // wait on whatever thread the injected send happened to be running on; since item 4
    // (guardian_outbox_send_executor.hpp) the worker's own wait on a stalled send is bounded to
    // kGuardianSendOfferWait, so the join this test parks against is now bounded too - but a
    // bound is not zero, and a persist placed only AFTER the join still never runs if a
    // supervisor's stop timeout or an operator kill lands in that (now much shorter) window,
    // destroying the staged records - real loss of an audit record, not the at-least-once
    // redelivery the design guarantees. The property under test - persist-before-join, not
    // persist-only-after - is unchanged by item 4; only how long "still blocked" stays
    // observable changed (bounded ~200ms now, not indefinite).
    //
    // The observable has to be taken WHILE the join is still blocked; asserting after stop()
    // returns cannot tell the two orderings apart, because the post-join flush persists the
    // same record either way. RED with the pre-join persist removed: the journal is still
    // empty on disk at the moment the join is stuck.
    yuzu::test::TempDbFile db{unique_kv_path()};
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};

    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    FakeServiceMechanism* mechanism = mech.get(); // borrowed; owned by spark_engine
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();

    std::mutex send_mu;
    std::condition_variable send_cv;
    bool in_send = false;   ///< the worker is parked inside a send
    bool release = false;   ///< test lets it finish
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [&](const OutboxEntry&) {
                                 std::unique_lock<std::mutex> lk{send_mu};
                                 in_send = true;
                                 send_cv.notify_all();
                                 send_cv.wait(lk, [&] { return release; });
                                 return SendResult::Sent;
                             });

    // A fatal assertion at the wait boundary can unwind while the worker is racing into
    // the parked callback. Declared after engine so this releases the worker before
    // ~GuardianEngine joins it, while send_mu/send_cv/release are still alive.
    struct ReleaseParkedWorker {
        std::mutex& mu;
        std::condition_variable& cv;
        bool& release_flag;
        ~ReleaseParkedWorker() {
            {
                std::lock_guard<std::mutex> lk{mu};
                release_flag = true;
            }
            cv.notify_all();
        }
    } release_parked_worker{send_mu, send_cv, release};

    // rung 9c PR-2 Unit 6: no injected write failure needed any more (this test
    // pre-dates the cutover, where one was required - see below). apply_rules() no
    // longer stages "armed" synchronously: it returns as soon as the arm is
    // Accepted - but the detached worker's commit can still land BEFORE apply_
    // rules()'s own exit flush runs (a FAST fake backend can outrace the calling
    // thread; earlier revisions of this test assumed otherwise and were flaky
    // under TSan + full-suite load, sometimes finding the record already durable
    // right after dispatch). Hang the watch to force the ordering instead of
    // assuming it: apply_rules() returns immediately regardless (Unit 6's whole
    // point), so the exit flush runs and is provably a no-op while the worker is
    // still parked, well before it can commit or stage anything.
    mechanism->hang_next_watch();
    gpb::GuaranteedStatePush push;
    push.set_full_sync(true);
    *push.add_rules() = make_service_rule("r1");
    // Serialize-then-dispatch because the rule carries a protobuf Map; see the fixture's
    // apply() helper above for the Windows EXE/DLL abseil hash-seed boundary.
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, push.SerializeAsString())
                .exit_code == 0);
    REQUIRE(mechanism->wait_entered_hang(std::chrono::seconds(5)));
    REQUIRE(kv.list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix)->empty());
    mechanism->release_hang();

    {   // Park the worker inside a send, so the join below cannot complete.
        // Generous deadline: on a saturated Windows CI runner the drain worker can
        // be starved well past its ~5 s periodic backstop before it reaches the
        // send callback (box-contention flake, not a logic bug - see the WeeTam
        // agent-suite timeouts). The deadline is NOT shrunk by pinning the
        // backstop cadence: a short backstop would let the worker persist the
        // pending record on its own timer BEFORE the stop()-path persist, which
        // would defeat this test's whole attribution. If the worker still misses
        // this window, ReleaseParkedWorker above makes the failure exit cleanly.
        std::unique_lock<std::mutex> lk{send_mu};
        REQUIRE(send_cv.wait_for(lk, std::chrono::seconds(30), [&] { return in_send; }));
    }

    std::atomic<bool> stop_returned{false};
    std::thread stopper{[&] {
        engine.stop();
        stop_returned.store(true, std::memory_order_release);
    }};

    // The assertion: the record reaches disk while stop() is still stuck in the join.
    bool durable_during_join = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        auto rows = kv.list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
        if (rows.has_value() && !rows->empty()) {
            // Confirm the join really is still outstanding, so this cannot pass by observing
            // the POST-join flush of a stop() that had already returned.
            durable_during_join = !stop_returned.load(std::memory_order_acquire);
            break;
        }
        if (stop_returned.load(std::memory_order_acquire))
            break; // stop() finished with nothing on disk: the pre-join persist did not happen
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK(durable_during_join);

    {
        std::lock_guard<std::mutex> lk{send_mu};
        release = true;
    }
    send_cv.notify_all();
    stopper.join();
    spark_engine.stop();
}

TEST_CASE("start-drain-then-stop: the this-capturing send races stop()'s join (TSan "
          "checkpoint)",
          "[spark][guardian][reconcile][drain][tsan]") {
    // #2238 item 3: no test started the drain worker with a REAL this-capturing send and
    // raced a stop()/teardown against an in-flight send. The literal production callback
    // (AgentImpl::send_guardian_outbox_entry, agent.cpp) is unlinkable from unit tests -
    // AgentImpl is file-local to agent.cpp with zero test references - so this drives the
    // fixture-level this-capturing send instead: SparkReconcileFixture's send lambda
    // captures `this` and writes through a mutex-guarded vector, the same shape as
    // production's stream_write_mu_-guarded write (agent.cpp's send_guardian_outbox_entry).
    // Licensed by the drain contract (guardian_outbox_drain_worker.hpp): send MAY capture
    // `this` because stop() always synchronously joins the worker before the callback's
    // captures can dangle.
    //
    // Asserts liveness only - no timing upper bound, no exact send count (standing flake
    // doctrine; see the drain-worker file's jitter-race test). This exists so nightly TSan
    // actually DRIVES the start-drain-then-stop race, "safe by inspection" being the same
    // posture the drain-worker file's own [tsan] checkpoints take for worker-vs-reader and
    // worker-vs-persister races.
    SparkReconcileFixture f{/*periodic_bound_ms=*/1};

    // Two independent dispatch threads contend against the live drain worker + 4
    // convergence-scheduler lanes. The pusher thread must NOT use Catch2 assertion
    // macros (REQUIRE/CHECK) - those are main-thread-only - so it records raw exit codes
    // for the main thread to assert after joining it.
    std::mutex pusher_mu;
    std::vector<int> pusher_exit_codes;
    std::thread pusher{[&] {
        for (int i = 0; i < 6; ++i) {
            gpb::GuaranteedStatePush p;
            p.set_full_sync(false);
            *p.add_rules() = make_service_rule("p" + std::to_string(i), true,
                                               "SvcP" + std::to_string(i));
            auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine,
                                                                         p.SerializeAsString());
            std::lock_guard<std::mutex> lk{pusher_mu};
            pusher_exit_codes.push_back(dr.exit_code);
        }
    }};
    // A fatal assertion in the main-thread loop below (f.apply()'s REQUIRE) can unwind
    // while pusher is still running. Join on scope exit so an unwind cannot destroy a
    // joinable std::thread (std::terminate) and mask the real assertion failure behind
    // a raw abort - same shape as ReleaseParkedWorker earlier in this file.
    struct JoinOnExit {
        std::thread& t;
        ~JoinOnExit() {
            if (t.joinable())
                t.join();
        }
    } join_pusher_on_exit{pusher};
    for (int i = 0; i < 6; ++i)
        f.apply(make_service_rule("m" + std::to_string(i), true, "SvcM" + std::to_string(i)),
                /*full_sync=*/false);

    // Test-side lifetime only: the pusher thread dereferences f.engine, so it must finish
    // before anything tears that down - not a production ordering constraint. Redundant
    // with JoinOnExit's destructor on the non-throwing path (join() on an already-joined
    // thread throws std::system_error, but joinable() is false by then, so the guard's
    // join is skipped).
    pusher.join();
    {
        std::lock_guard<std::mutex> lk{pusher_mu};
        for (int code : pusher_exit_codes)
            CHECK(code == 0);
    }

    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{f.sent_mu};
        return !f.sent.empty();
    }));

    // Immediately tear down while sends may be in flight: ~GuardianEngine's stop() holds
    // mtx_ across scheduler stop + the drain worker's join, racing whatever send is
    // mid-callback right now. This is the race under test.
    f.engine.reset();

    std::lock_guard<std::mutex> lk{f.sent_mu};
    CHECK(!f.sent.empty());
    for (const auto& e : f.sent)
        CHECK(!e.event_id.empty());
}

// ---------------------------------------------------------------------------
// #2233 item 3 - arm/disarm liveness. The first case below ("S+") proves
// ShutdownDeadlineGuard fires while a REAL GuardianEngine::stop() is genuinely
// blocked (the confirmed #2233 hazard - the same lock chain
// GuardianEngine::apply_rules -> GuardianSparkRuntime::attach_rule ->
// SparkEngine::arm_impl -> a mechanism's watch()). Its watchdog action is an
// injected recorder, never the real hard_exit() - proving the watchdog FIRES
// under a real wedge, not that it terminates the test process. The real
// hard_exit() / production exit-code path is proven separately, in a
// subprocess, by test_shutdown_deadline_guard.cpp's own death test.
//
// The three cases after it are CHARACTERISATION, not a regression test for a
// fix: they assert CURRENT behaviour (a hung backend watch()/unwatch() wedges
// mtx_-holding operations, including stop() and an unrelated concurrent push)
// as the evidence backing #2233 item 3, ahead of any liveness fix. A future
// fix PR inverts case A into a strong regression assertion (stop() returns
// within N s WHILE watch() is still parked) rather than reusing this file's
// wedge-asserting form verbatim.
//
// FakeServiceMechanism's watch()/unwatch() are structurally identical to every
// other SparkType's call sites (SparkEngine::arm_impl/disarm key off
// mech_ops_mu_by_type_.at(spec.type) and backend_->arm(spec) generically) - the
// proof that a hang here wedges Guardian is not specific to Service. The
// "real watch() can actually hang this long" premise is File's own documented
// contract (spark_file.cpp's arm_ancestor: a hung fs::is_directory probe on a
// dead UNC path holds the mechanism lock for the full OS network timeout) -
// this fixture only has a Service mechanism registered, so Service carries the
// injected hang; the wedge shape downstream of the mechanism call is identical
// either way.
//
// Two Catch2 constraints threaded through the characterisation cases:
//   - No REQUIRE/CHECK off the main thread (see the "pusher" test above this
//     one for the established idiom) - a pusher/stopper thread stashes a raw
//     result in an atomic; the main thread asserts after join().
//   - During the parked window the main thread may only read atomics/gate
//     state - every GuardianEngine accessor (rule_count(),
//     spark_armed_rule_count(), ...) takes mtx_ and would wedge alongside the
//     parked thread.
// ---------------------------------------------------------------------------

TEST_CASE("rung 9c PR-2 Unit 6: ShutdownDeadlineGuard stays quiet - stop() is no longer "
          "blocked by a hung watch()",
          "[spark][guardian][reconcile][shutdown_deadline_guard]") {
    // Supersedes "#2233 item 3 (S+): the watchdog fires while GuardianEngine::stop() is
    // genuinely blocked" (this test's name and premise, pre rung 9c PR-2 Unit 6). That
    // wedge was apply_rules() (the push thread) holding mtx_ synchronously inside
    // attach_rule()'s blocking wait, so stop() (needing mtx_ too) queued behind it long
    // enough for a 200ms watchdog to fire. Unit 6's non-waiting cutover means
    // apply_rules() returns as soon as the arm is ACCEPTED - stop() is never blocked on
    // a hung watch() any more, so the watchdog it exists to catch here never has
    // anything to catch. ShutdownDeadlineGuard's own fire-on-deadline behavior is
    // independently covered against a synthetic seam in test_shutdown_deadline_guard.cpp
    // ("an un-cancelled guard fires the action exactly once after the grace period") -
    // this test only needs to prove the REAL wedge it used to catch here is gone, not
    // re-prove the guard fires at all.
    SparkReconcileFixture f;
    f.mechanism->hang_next_watch();

    std::atomic<int> push_exit_code{-1};
    std::atomic<bool> push_done{false};
    // watchdog_fired is declared here, BEFORE Cleanup, so it outlives every thread that
    // could reference it - same reverse-declaration-order reasoning as Cleanup's own
    // members below.
    auto watchdog_fired = std::make_shared<std::atomic<bool>>(false);
    std::atomic<bool> stop_returned{false};

    // Cleanup OWNS both worker threads as members (never a pointer to a separately-
    // declared local): on ANY unwind (a fatal REQUIRE below), the destructor releases the
    // mechanism's hang gate FIRST - so the thread parked in watch() can actually finish -
    // THEN joins both. Joining before releasing would deadlock the test's own cleanup.
    struct Cleanup {
        FakeServiceMechanism* mech;
        std::thread pusher_thread;
        std::optional<std::thread> stopper_thread;
        ~Cleanup() {
            mech->release_hang();
            if (pusher_thread.joinable())
                pusher_thread.join();
            if (stopper_thread && stopper_thread->joinable())
                stopper_thread->join();
        }
    } cleanup{f.mechanism, std::thread{[&] {
                  gpb::GuaranteedStatePush p;
                  p.set_full_sync(true);
                  *p.add_rules() = make_service_rule("r1");
                  auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
                      *f.engine, p.SerializeAsString());
                  push_exit_code.store(dr.exit_code, std::memory_order_release);
                  push_done.store(true, std::memory_order_release);
              }}};

    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));

    // The push itself must already have returned - proving apply_rules() does NOT wait
    // for the hung watch() to release.
    REQUIRE(yuzu::test::spin_until([&] { return push_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(push_exit_code.load(std::memory_order_acquire) == 0);

    // mtx_ is free the moment apply_rules() returned above - stop() proves it by also
    // returning promptly, with the watch() STILL hung. The grace is deliberately WIDE
    // (120s, comfortably past this test's own 10s spin bound even at TSan's 6x scale) -
    // standing flake doctrine (this file, throughout): a real-wall-clock upper bound on
    // stop() itself would make this a timing assertion in disguise, racing CI-runner
    // scheduling noise rather than proving the wedge is gone. A short grace was the
    // OLD test's whole point (catching a genuine multi-second wedge quickly); this one
    // only needs to prove the watchdog never fires at all, so wider is strictly safer.
    cleanup.stopper_thread.emplace([&] {
        yuzu::agent::ShutdownDeadlineGuard watchdog{
            std::chrono::seconds(120),
            [watchdog_fired] { watchdog_fired->store(true, std::memory_order_release); }};
        f.engine->stop();
        stop_returned.store(true, std::memory_order_release);
    });
    REQUIRE(yuzu::test::spin_until(
        [&] { return stop_returned.load(std::memory_order_acquire); },
        std::chrono::seconds(10)));
    CHECK_FALSE(watchdog_fired->load(std::memory_order_acquire)); // never had anything to fire on

    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.mechanism->watching_count() == 0; },
                                   std::chrono::seconds(10)));

    cleanup.stopper_thread->join();
    cleanup.pusher_thread.join();
}

TEST_CASE("rung 9c PR-2 Unit 6: a hung watch() no longer wedges apply_rules() or "
          "stop() - the arm is dispatched off-lock, not waited for",
          "[spark][guardian][reconcile][liveness]") {
    // Supersedes "#2233 item 3: a hung watch() wedges stop() until released" (this
    // test's name and premise, pre rung 9c PR-2 Unit 6). That test's wedge was never
    // stop() making a direct blocking arm call - it was apply_rules() (the push
    // thread) holding GuardianEngine::mtx_ synchronously inside attach_rule()'s
    // (then blocking) bounded wait, so stop() (which also needs mtx_) queued behind
    // it. Unit 6 cut reconcile_rule_locked() over to attach_rule(NonWaiting{}, ...):
    // apply_rules() now returns as soon as the arm is ACCEPTED, holding mtx_ for
    // nowhere near the duration of a hung watch() - so neither the push nor a later
    // stop() wedges on it any more. This is the arm-side half of this PR's own title
    // ("wire apply_rules()/detach_all() onto the non-waiting executor path") landing
    // in production, matching Unit 3's disarm-side transformation of the unwatch
    // analogue of this same test (above, in this file).
    SparkReconcileFixture f;
    f.mechanism->hang_next_watch();

    std::atomic<int> push_exit_code{-1};
    std::atomic<bool> push_done{false};
    std::atomic<bool> stop_returned{false};

    // Cleanup OWNS both worker threads as members (never a pointer to a separately-
    // declared local) - see the analogous unwatch test's own comment (Unit 3, above)
    // for the reverse-declaration-order reasoning this guards against. On ANY unwind
    // (a fatal REQUIRE below), the destructor releases the mechanism's hang gate
    // FIRST - so whichever thread is parked in watch() can actually finish - THEN
    // joins both.
    struct Cleanup {
        FakeServiceMechanism* mech;
        std::thread pusher_thread;
        std::optional<std::thread> stopper_thread;
        ~Cleanup() {
            mech->release_hang();
            if (pusher_thread.joinable())
                pusher_thread.join();
            if (stopper_thread && stopper_thread->joinable())
                stopper_thread->join();
        }
    } cleanup{f.mechanism, std::thread{[&] {
                  gpb::GuaranteedStatePush p;
                  p.set_full_sync(true);
                  *p.add_rules() = make_service_rule("r1");
                  auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
                      *f.engine, p.SerializeAsString());
                  push_exit_code.store(dr.exit_code, std::memory_order_release);
                  push_done.store(true, std::memory_order_release);
              }}};

    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));

    // The push itself must already have returned - proving apply_rules() does NOT
    // wait for the hung watch() to release. A regression back to a blocking arm wait
    // makes this REQUIRE time out rather than silently pass (the mechanism is still
    // hung at this point - release_hang() is not called until after this).
    REQUIRE(yuzu::test::spin_until([&] { return push_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(push_exit_code.load(std::memory_order_acquire) == 0);

    // mtx_ is free the moment apply_rules() returned above - stop() proves it by
    // also returning promptly, with the watch() STILL hung (relies on the same
    // implicitly-noexcept treatment ~GuardianEngine() itself gives stop(), governance
    // Gate 4 unhappy-path UP-1 - not a new risk, just exercised off the main thread).
    cleanup.stopper_thread.emplace([&] {
        f.engine->stop();
        stop_returned.store(true, std::memory_order_release);
    });
    REQUIRE(yuzu::test::spin_until([&] { return stop_returned.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));

    // The arm claim is still a real, owned attempt (Unit 6's whole point is
    // non-blocking, not abandoned) - releasing the hang lets it actually resolve.
    // Post-stop, a late-arriving success is disarmed rather than left live (§R5.5),
    // so this settles at 0 either way - waiting for it also gives the detached
    // worker a safe join point before the fixture tears down f.mechanism.
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.mechanism->watching_count() == 0; },
                                   std::chrono::seconds(10)));

    cleanup.stopper_thread->join();
    cleanup.pusher_thread.join();
}

TEST_CASE("rung 9c PR-2 Unit 6: a hung watch() on one rule no longer blocks an "
          "unrelated concurrent push",
          "[spark][guardian][reconcile][liveness]") {
    // Supersedes "#2233 item 3: a hung watch() on one rule blocks an unrelated
    // concurrent push" (this test's name and premise, pre rung 9c PR-2 Unit 6): push
    // A used to hold mtx_ synchronously inside attach_rule()'s blocking wait, so push
    // B queued behind it. Unit 6's non-waiting cutover means push A returns as soon
    // as its arm is ACCEPTED - push B is never blocked by it at all any more.
    SparkReconcileFixture f;
    f.mechanism->hang_next_watch();

    std::atomic<int> push_a_exit_code{-1};
    std::atomic<bool> push_a_done{false};
    std::atomic<int> push_b_exit_code{-1};
    std::atomic<bool> push_b_done{false};

    // See the analogous wedge test above for why Cleanup must OWN both threads as
    // members rather than point to separately-declared locals.
    struct Cleanup {
        FakeServiceMechanism* mech;
        std::thread pusher_a_thread;
        std::optional<std::thread> pusher_b_thread;
        ~Cleanup() {
            mech->release_hang();
            if (pusher_a_thread.joinable())
                pusher_a_thread.join();
            if (pusher_b_thread && pusher_b_thread->joinable())
                pusher_b_thread->join();
        }
    } cleanup{f.mechanism, std::thread{[&] {
                  gpb::GuaranteedStatePush p;
                  p.set_full_sync(true);
                  *p.add_rules() = make_service_rule("r1");
                  auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
                      *f.engine, p.SerializeAsString());
                  push_a_exit_code.store(dr.exit_code, std::memory_order_release);
                  push_a_done.store(true, std::memory_order_release);
              }}};

    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));

    // Push A must already have returned - proving apply_rules() does not hold mtx_
    // for the hung watch()'s duration.
    REQUIRE(yuzu::test::spin_until([&] { return push_a_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(push_a_exit_code.load(std::memory_order_acquire) == 0);

    // Push B (a distinct spark key, full_sync=false, so it doesn't also try to
    // detach r1) proves mtx_ is free: it returns promptly too, with r1's watch()
    // STILL hung.
    cleanup.pusher_b_thread.emplace([&] {
        gpb::GuaranteedStatePush p;
        p.set_full_sync(false);
        *p.add_rules() = make_service_rule("r2", true, "OtherSvc");
        auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine,
                                                                     p.SerializeAsString());
        push_b_exit_code.store(dr.exit_code, std::memory_order_release);
        push_b_done.store(true, std::memory_order_release);
    });
    REQUIRE(yuzu::test::spin_until([&] { return push_b_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(push_b_exit_code.load(std::memory_order_acquire) == 0);

    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.mechanism->watching_count() == 2; },
                                   std::chrono::seconds(10)));

    cleanup.pusher_a_thread.join();
    cleanup.pusher_b_thread->join();
}

TEST_CASE("rung 9c PR-2 Unit 3: a hung unwatch() no longer wedges apply_rules() or "
          "stop() - detach_all()'s disarm is dispatched off-lock, not waited for",
          "[spark][guardian][reconcile][liveness]") {
    // Supersedes "#2233 item 3: a hung unwatch() wedges stop() until released" (this
    // test's name and premise, pre rung 9c PR-2 Unit 3). That test's wedge was never
    // stop() making a direct blocking disarm call - it was apply_rules() (the PUSH
    // thread) holding GuardianEngine::mtx_ synchronously inside detach_all()'s (then
    // run()-based) disarm, so stop() (which also needs mtx_) queued behind it. Unit
    // 3 made submit_disarm_off_lock() genuinely non-blocking (submit(), not run()):
    // apply_rules() now returns as soon as the disarm is ADMITTED, holding mtx_ for
    // nowhere near the duration of a hung unwatch() - so neither the push nor a
    // later stop() wedges on it any more. This is the disarm-side half of this PR's
    // own title ("wire apply_rules()/detach_all() onto the non-waiting executor
    // path") already landing in production, ahead of Unit 6's arm-side cutover -
    // detach_rule()/detach_all() are called by GuardianEngine unconditionally,
    // regardless of prefer_spark_.
    //
    // Arm r1 normally first (no hang yet), so the hang below is specifically on the
    // detach path. The second push below is full_sync=true, so the hang is entered
    // via apply_rules()'s UNCONDITIONAL detach_all() sweep (guardian_engine.cpp,
    // before the per-rule loop) -> detach_rule_locked -> backend_->disarm ->
    // SparkEngine::disarm -> mech->unwatch.
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1"));
    REQUIRE(f.mechanism->watching_count() == 1);

    f.mechanism->hang_next_unwatch();

    std::atomic<int> push_exit_code{-1};
    std::atomic<bool> push_done{false};
    // stop_returned is declared here, BEFORE Cleanup - see the "hung watch() wedges
    // stop()" test above for why (governance Gate 3 - cpp-expert and cpp-safety
    // independently found this class of gap for the second thread's result atomics).
    std::atomic<bool> stop_returned{false};

    struct Cleanup {
        FakeServiceMechanism* mech;
        std::thread pusher_thread;
        std::optional<std::thread> stopper_thread;
        ~Cleanup() {
            mech->release_hang();
            if (pusher_thread.joinable())
                pusher_thread.join();
            if (stopper_thread && stopper_thread->joinable())
                stopper_thread->join();
        }
    } cleanup{f.mechanism, std::thread{[&] {
                  gpb::GuaranteedStatePush p;
                  p.set_full_sync(true);
                  *p.add_rules() = make_service_rule("r1", /*enabled=*/false);
                  auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
                      *f.engine, p.SerializeAsString());
                  push_exit_code.store(dr.exit_code, std::memory_order_release);
                  push_done.store(true, std::memory_order_release);
              }}};

    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));

    // The push itself must return promptly - proving apply_rules() does NOT wait for
    // the hung unwatch() to release. A regression back to a blocking disarm wait
    // makes this REQUIRE time out rather than silently pass (the mechanism is still
    // hung at this point - release_hang() is not called until after this).
    REQUIRE(yuzu::test::spin_until([&] { return push_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(push_exit_code.load(std::memory_order_acquire) == 0);

    // mtx_ is free the moment apply_rules() returned above - stop() proves it by
    // also returning promptly, with the unwatch() STILL hung (relies on the same
    // implicitly-noexcept treatment ~GuardianEngine() itself gives stop(), governance
    // Gate 4 unhappy-path UP-1 - not a new risk, just exercised off the main thread).
    cleanup.stopper_thread.emplace([&] {
        f.engine->stop();
        stop_returned.store(true, std::memory_order_release);
    });
    REQUIRE(yuzu::test::spin_until([&] { return stop_returned.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));

    // The disarm claim is still a real, owned attempt (Unit 3's whole point is
    // non-blocking, not abandoned) - releasing the hang lets it actually finish.
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.mechanism->watching_count() == 0; },
                                   std::chrono::seconds(10)));
}

// #5403 export half, through the REAL GuardianEngine + SparkEngine + runtime: a Disarm whose
// mechanism unwatch() is parked is reported by the engine's heartbeat accessors, aged with a
// synthetic `now` (never a sleep), latched once past the observation threshold, and gone from
// the age export when the call completes. The runtime-level semantics have their own tests in
// test_guardian_spark_runtime.cpp; this one proves the engine forwards them and that the
// agent's real emitters turn them into the pinned tags.
TEST_CASE("#5403: the engine exports a hung Disarm's age and deadline count as heartbeat tags, "
          "and the age disappears on completion",
          "[spark][guardian][reconcile][liveness][disarm]") {
    SparkReconcileFixture f;
    // Release the parked mechanism on EVERY exit path, declared after `f` so it runs BEFORE
    // the fixture tears down SparkEngine/GuardianEngine (same rationale as the #2233 test).
    struct ReleaseHangOnExit {
        SparkReconcileFixture& fx;
        ~ReleaseHangOnExit() { fx.mechanism->release_hang(); }
    };
    ReleaseHangOnExit release_parked{f};

    f.apply(make_service_rule("r1"));
    REQUIRE(f.mechanism->watching_count() == 1);

    // Quiet agent: no Disarm pending, so BOTH exports are silent (the age is absent, not 0).
    CHECK_FALSE(f.engine->oldest_pending_disarm_age_seconds().has_value());
    CHECK(f.engine->disarm_deadline_elapsed() == 0);
    {
        // Through the SAME helper agent.cpp's heartbeat calls (not a hand-assembled copy).
        std::map<std::string, std::string> tags;
        yuzu::agent::collect_guardian_spark_health_tags(*f.engine, tags,
                                                         std::chrono::steady_clock::now());
        CHECK(tags.empty());
    }

    f.mechanism->hang_next_unwatch();
    // full_sync with the rule disabled: detach_all() -> off-lock Disarm -> parked unwatch().
    auto dr = f.dispatch_raw(make_service_rule("r1", /*enabled=*/false));
    REQUIRE(dr.exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));

    // Pending: the age is present (young, so it floors to a small whole number of seconds).
    REQUIRE(f.engine->oldest_pending_disarm_age_seconds().has_value());
    // Synthetic clock, no sleep: 95 s after now the same claim reads at least 95 whole seconds.
    const auto later = std::chrono::steady_clock::now() + std::chrono::seconds(95);
    const auto aged = f.engine->oldest_pending_disarm_age_seconds(later);
    REQUIRE(aged.has_value());
    CHECK(*aged >= 95);
    // A `now` that predates the claim clamps to zero rather than wrapping.
    const auto before = f.engine->oldest_pending_disarm_age_seconds(
        std::chrono::steady_clock::time_point{});
    REQUIRE(before.has_value());
    CHECK(*before == 0);

    // Latch: a pass 31 s on observes the Disarm pending past the threshold, once.
    REQUIRE(f.engine->spark_runtime_for_test() != nullptr);
    const auto thirty_one = std::chrono::steady_clock::now() + std::chrono::seconds(31);
    f.engine->spark_runtime_for_test()->expire_overdue_claims_at_for_test(thirty_one);
    f.engine->spark_runtime_for_test()->expire_overdue_claims_at_for_test(thirty_one + std::chrono::seconds(5));
    CHECK(f.engine->disarm_deadline_elapsed() == 1);

    {
        std::map<std::string, std::string> tags;
        yuzu::agent::collect_guardian_spark_health_tags(*f.engine, tags, later);
        REQUIRE(tags.count("yuzu.guardian_disarm_pending_age_seconds") == 1);
        CHECK(std::stoull(tags.at("yuzu.guardian_disarm_pending_age_seconds")) >= 95);
        CHECK(tags.at("yuzu.guardian_disarm_deadline_elapsed") == "1");
    }

    // Completion: the call returns, the claim pops, the age export disappears. The
    // cumulative count is not undone.
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return !f.engine->oldest_pending_disarm_age_seconds(later).has_value(); },
        std::chrono::seconds(10)));
    CHECK(f.engine->disarm_deadline_elapsed() == 1);
    // The age is gone; the cumulative count is not, so exactly that one tag remains.
    std::map<std::string, std::string> after;
    yuzu::agent::collect_guardian_spark_health_tags(*f.engine, after,
                                                     std::chrono::steady_clock::now());
    CHECK(after.count("yuzu.guardian_disarm_pending_age_seconds") == 0);
    CHECK(after.size() == 1);
    CHECK(after.at("yuzu.guardian_disarm_deadline_elapsed") == "1");
}

// #5404 export half, through the REAL GuardianEngine + runtime: the engine's claim-lifecycle
// snapshot is all-zero on a healthy engine (so the sparse emitter ships NO tag), and a counter
// the runtime bumps through its own production path reaches the snapshot and the pinned tag.
// The accessor -> field mapping itself is pinned in test_guardian_health_heartbeat.cpp; this
// proves the engine reads the wired runtime and forwards it.
TEST_CASE("#5404: the engine's claim-lifecycle snapshot is silent when healthy and carries a "
          "runtime counter bumped through the ack-drain tick",
          "[spark][guardian][reconcile][claim]") {
    SparkReconcileFixture f;
    f.apply(make_service_rule("r1")); // a live armed rule: the healthy steady state
    REQUIRE(f.mechanism->watching_count() == 1);

    {
        const auto quiet = f.engine->spark_claim_health_stats();
        CHECK(quiet.orphan_disarms_started == 0);
        CHECK(quiet.dead_watchers_erased_on_lost == 0);
        CHECK(quiet.tombstones_released_by_reaper == 0);
        CHECK(quiet.claim_index_release_failures == 0);
        CHECK(quiet.claim_drain_failures == 0);
        CHECK(quiet.retained_tombstones == 0);
        CHECK(quiet.detach_sweep_left_residue == 0);
        CHECK(quiet.detach_claim_failures == 0);
        CHECK(quiet.detach_post_commit_failures == 0);
        CHECK(quiet.claims_dropped_at_stop == 0);
        CHECK(quiet.ack_maint_exceptions == 0);
        CHECK(f.engine->ack_maint_exceptions() == 0);
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_guardian_health_heartbeat_tags(tags, quiet);
        CHECK(tags.empty()); // sparse: a healthy engine reports nothing
    }

    // The runtime's orphan pass (inside the ack-drain tick's expiry call) throws once at its
    // top; the runtime contains it and counts it in claim_drain_failures. Nothing else moves.
    REQUIRE(f.engine->spark_runtime_for_test() != nullptr);
    f.engine->spark_runtime_for_test()->set_drain_fault_point_for_test(15);
    f.engine->journal_maintenance_tick();
    CHECK(f.engine->spark_runtime_for_test()->claim_drain_failures() == 1);

    const auto stats = f.engine->spark_claim_health_stats();
    CHECK(stats.claim_drain_failures == 1);
    CHECK(stats.orphan_disarms_started == 0);
    CHECK(stats.claim_index_release_failures == 0);
    CHECK(stats.detach_claim_failures == 0);
    CHECK(stats.ack_maint_exceptions == 0); // the runtime contained it; the ack firewall did not
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_health_heartbeat_tags(tags, stats);
    REQUIRE(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_claim_drain_failures") == "1");
}

TEST_CASE("#5404: an engine with no Spark runtime wired reports an all-zero claim-lifecycle "
          "snapshot",
          "[spark][guardian][reconcile][claim]") {
    yuzu::test::TempDbFile db{unique_kv_path()};
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
    REQUIRE(engine.start_local().has_value()); // never wire_spark_engine()'d: no runtime
    CHECK(engine.spark_runtime_for_test() == nullptr);
    const auto s = engine.spark_claim_health_stats();
    CHECK(s.claim_drain_failures == 0);
    CHECK(s.retained_tombstones == 0);
    CHECK(s.ack_maint_exceptions == 0);
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_health_heartbeat_tags(tags, s);
    CHECK(tags.empty());
    engine.stop();
}

// ---------------------------------------------------------------------------
// #2233 item 3: the OTHER half of the liveness fix - a genuinely failed (timed
// out) arm must be COUNTED, so apply_rules' policy_generation hold-on-failure
// gate sees it and the server retries, rather than the push being silently
// treated as fully applied. This is the fix for the reconcile_failures
// asymmetry Fable's review of the bounded-wait design flagged: attach_rule's
// new timeout error flows through the exact call site that used to discard a
// returned (non-thrown) arm failure entirely. Real time: this rides out the
// PRODUCTION backend_op_deadline (5s, GuardianSparkRuntime::Config's default -
// this fixture wires GuardianEngine's own spark_runtime_, which has no test
// seam to shrink it), same order of magnitude as this file's other liveness
// tests' REQUIRE(..., seconds(30)) waits.
// ---------------------------------------------------------------------------

TEST_CASE("#2233 item 3: a timed-out arm holds policy_generation for retry, not "
          "silently applied",
          "[spark][guardian][reconcile][liveness]") {
    SparkReconcileFixture f;
    f.mechanism->hang_next_watch();
    // Release the parked mechanism on EVERY exit path, declared after `f` so it runs
    // BEFORE the fixture tears down SparkEngine/GuardianEngine: a failing REQUIRE
    // below used to skip the end-of-body release and destroy spark_engine while the
    // detached worker was still parked inside a mechanism it owns (governance cs-202).
    struct ReleaseHangOnExit {
        SparkReconcileFixture& fx;
        ~ReleaseHangOnExit() { fx.mechanism->release_hang(); }
    };
    ReleaseHangOnExit release_parked{f};
    REQUIRE(f.engine->policy_generation() == 0);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(5);
    *p.add_rules() = make_service_rule("r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString());

    REQUIRE(dr.exit_code == 0); // the push ITSELF still dispatches cleanly - no crash, no hang
    // The rule's arm timed out (never released - see below): NOT armed, held for
    // retry, unlike an Unsupported/disabled rule (see the sibling
    // "an all-unsupported push still advances policy_generation" test above,
    // whose whole point is the opposite outcome for a routine, non-failure gap).
    CHECK(f.engine->policy_generation() == 0); // held, NOT advanced to 5
    CHECK(f.engine->rule_count() == 1);        // persisted (put_rule_locked ran)
    CHECK(f.engine->spark_armed_rule_count() == 0);
    // (the parked mechanism is released by `release_parked` above on every exit path)
}

// ---------------------------------------------------------------------------
// #4472 compensation hold, engine level (re-based on #5459 option D). An operator withdraws a
// rule whose arm is hung and re-adds the identical rule while the arm's late success is
// compensated: the late success lands after the withdrawal (so it is disarmed, not adopted) and
// its compensating disarm is parked inside unwatch(). The re-add re-observes the same retained
// Wedged claim and the generation is held. The server's identical re-pushes then arrive while the
// compensating teardown is outstanding: each is SUPPRESSED (the ledger retains the claim as
// compensation-pending), so none pays a teardown or a new watch(), and none acknowledges. The
// disarm then finishes and pops the claim with no replacement arm; the next push is a Reapply.
// Pass condition: the generation is NOT acknowledged while the disarm is outstanding, the held
// pushes cost the mechanism nothing, AND the rule ends armed on the mechanism. The runtime-level
// twin (test_guardian_spark_runtime.cpp, "#4472: ...") drives the same ledger decision with the
// late success landing inside a single full_sync's detach_all / re-attach window, which an
// engine test cannot park.
// ---------------------------------------------------------------------------
namespace {
// These two mirror guardian_engine.cpp's file-local kKvNamespace / kKeyGen (the on-disk
// layout of the persisted generation); a rename there must be mirrored here.
constexpr std::string_view kGuardianKvNamespace5459 = "__guardian__";
constexpr std::string_view kGuardianGenerationKey5459 = "meta:policy_generation";

/// `finish_disarm_before_drain` false: the compensating disarm is still parked when the fourth
/// identical application's heartbeat drain runs (the repro). True: it is released after that
/// application's re-attach but before the drain (the control).
void run_post_k_4472_scenario(bool finish_disarm_before_drain) {
    using namespace std::chrono_literals;
    SparkReconcileFixture f;
    struct ReleaseOnExit {
        SparkReconcileFixture& fx;
        ~ReleaseOnExit() {
            fx.mechanism->release_isolated_unwatch_hang();
            fx.mechanism->release_hang();
        }
    };
    ReleaseOnExit release_parked{f};

    const auto push = [&](std::uint64_t generation, bool with_rule) {
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        p.set_policy_generation(generation);
        if (with_rule)
            *p.add_rules() = make_service_rule("r1");
        auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString());
        REQUIRE(dr.exit_code == 0);
    };
    const auto drain_pending = [&] {
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->ack_pending_count_for_test() == 0;
            },
            10s));
    };

    // The arm hangs inside the mechanism; the synthetic clock expires its claim to a retained
    // Wedged head without any wait. Generation 5 is held.
    f.mechanism->hang_next_watch();
    push(5, true);
    REQUIRE(f.mechanism->wait_entered_hang(30s));
    REQUIRE(f.engine->spark_runtime_for_test() != nullptr);
    REQUIRE(f.engine->spark_runtime_for_test()->expire_overdue_claims_at_for_test(
                std::chrono::steady_clock::now() + 600s) == 1);
    drain_pending();
    REQUIRE(f.engine->policy_generation() == 0);

    // Withdrawal (full_sync omitting r1): the wedge is deactivated. Then the hung arm returns its
    // subscription; with the rule no longer wanted it is compensated, and that disarm parks.
    push(6, false);
    drain_pending();
    f.mechanism->hang_next_unwatch_isolated();
    f.mechanism->release_hang();
    REQUIRE(f.mechanism->wait_entered_isolated_unwatch(30s));

    // The identical re-add (the one real application: it re-observes the retained claim), then
    // three more identical pushes, each followed by the heartbeat drain. While the compensating
    // teardown is outstanding each of those three is SUPPRESSED by decide_retry(): the open
    // application survives (pending 0 / failed 1), and the mechanism sees no new watch() and no
    // unwatch() completing. In the control the teardown is released AFTER the fourth push is
    // decided, so that push is suppressed too.
    int watches_after_readd = 0;
    int unwatches_after_readd = 0;
    for (int i = 0; i < 4; ++i) {
        push(7, true);
        if (i > 0) {
            const auto s = f.engine->arm_stats();
            REQUIRE(s.has_value());
            CHECK(s->pending == 0); // no new application was opened: the push was suppressed
            CHECK(s->failed == 1);  // the compensating wedge is still the open failure
            CHECK(f.mechanism->watch_call_count() == watches_after_readd);
            CHECK(f.mechanism->unwatch_completed_count() == unwatches_after_readd);
        }
        if (i == 3 && finish_disarm_before_drain) {
            f.mechanism->release_isolated_unwatch_hang();
            REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; }, 10s));
        }
        drain_pending();
        if (i == 0) {
            watches_after_readd = f.mechanism->watch_call_count();
            unwatches_after_readd = f.mechanism->unwatch_completed_count();
        }
        if (i < 3)
            REQUIRE(f.engine->policy_generation() < 7);
    }

    // (a) With the disarm outstanding the generation must not have been acknowledged, or the
    // server stops re-sending (agent_gen >= current). In the control it is held too: the claim
    // is popped, the wedge is no longer outstanding, and the counted failure still holds the
    // generation (nothing acknowledges it; only a later successful application can).
    const bool acknowledged = f.engine->policy_generation() >= 7;
    CHECK_FALSE(acknowledged);
    if (finish_disarm_before_drain)
        REQUIRE_FALSE(acknowledged); // the retry below is only owed (and modelled) in this case

    // The disarm completes; the compensated claim is popped.
    f.mechanism->release_isolated_unwatch_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; }, 10s));

    // (b) With an acknowledged generation nothing re-sends the rule; with a held one the server's
    // identical retry arrives. Either way the rule must end armed on the mechanism.
    if (!acknowledged) {
        push(7, true);
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->ack_pending_count_for_test() == 0 &&
                       f.engine->active_io_workers() == 0;
            },
            10s));
    }
    CHECK(f.engine->rule_count() == 1);
    CHECK(f.engine->spark_armed_rule_count() == 1);
    CHECK(f.mechanism->watching_count() == 1);
    // The heal is exactly ONE fresh arm after the pop (the original hung arm's watch() plus the
    // replacement), never a leaked second dispatch while the compensation was outstanding.
    CHECK(f.mechanism->watch_call_count() == 2);
    // The scenario's end state: the rule is armed, so the held generation is finally
    // acknowledged by the heartbeat tick AND durably stored (the same final check the [5459]
    // rig tests make).
    REQUIRE(yuzu::test::spin_until(
        [&] {
            f.engine->journal_maintenance_tick();
            return f.engine->policy_generation() == 7;
        },
        10s));
    const auto stored = f.kv->get(kGuardianKvNamespace5459, kGuardianGenerationKey5459);
    REQUIRE(stored.has_value());
    CHECK(std::stoull(*stored) == 7);
}
} // namespace

TEST_CASE("#4472: a compensating disarm still outstanding at the heartbeat drain is never "
          "acknowledged, the held pushes are suppressed, and the rule must end armed",
          "[spark][guardian][reconcile][liveness][4472]") {
    run_post_k_4472_scenario(/*finish_disarm_before_drain=*/false);
}

TEST_CASE("#4472 control: a compensating disarm that finished before the heartbeat drain holds "
          "the generation, and the retry arms the rule",
          "[spark][guardian][reconcile][liveness][4472]") {
    run_post_k_4472_scenario(/*finish_disarm_before_drain=*/true);
}

// #4472 export half, through the REAL GuardianEngine + SparkEngine + runtime: a compensating
// teardown whose mechanism unwatch() is parked is reported by the engine's heartbeat accessors
// (an age from the instant the compensation became owed, never a plain-Disarm age), aged with a
// synthetic `now` (never a sleep), latched once past its deadline, and gone from the age export
// when the teardown completes. The agent's real emitters turn them into the pinned tags.
TEST_CASE("#4472: the engine exports an outstanding compensating teardown's age and deadline "
          "count as heartbeat tags, and the age disappears on completion",
          "[spark][guardian][reconcile][liveness][4472]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f;
    struct ReleaseOnExit {
        SparkReconcileFixture& fx;
        ~ReleaseOnExit() {
            fx.mechanism->release_isolated_unwatch_hang();
            fx.mechanism->release_hang();
        }
    };
    ReleaseOnExit release_parked{f};

    const auto push = [&](std::uint64_t generation, bool with_rule) {
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        p.set_policy_generation(generation);
        if (with_rule)
            *p.add_rules() = make_service_rule("r1");
        auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString());
        REQUIRE(dr.exit_code == 0);
    };
    const auto drain_pending = [&] {
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->ack_pending_count_for_test() == 0;
            },
            10s));
    };
    const auto emit_tags = [&](std::chrono::steady_clock::time_point now) {
        // The SAME helper agent.cpp's heartbeat calls, not a hand-assembled copy.
        std::map<std::string, std::string> tags;
        yuzu::agent::collect_guardian_spark_health_tags(*f.engine, tags, now);
        return tags;
    };

    // Quiet agent: both exports are silent (the age is absent, not 0).
    CHECK_FALSE(f.engine->oldest_outstanding_compensation_age_seconds().has_value());
    CHECK(emit_tags(std::chrono::steady_clock::now()).empty());

    // A hung arm that wedges, a withdrawal, then the arm's late success: compensated, and that
    // disarm parks inside unwatch().
    f.mechanism->hang_next_watch();
    push(5, true);
    REQUIRE(f.mechanism->wait_entered_hang(30s));
    REQUIRE(f.engine->spark_runtime_for_test() != nullptr);
    REQUIRE(f.engine->spark_runtime_for_test()->expire_overdue_claims_at_for_test(
                std::chrono::steady_clock::now() + 600s) == 1);
    drain_pending();
    // A hung arm is not a compensation: still nothing to export.
    CHECK_FALSE(f.engine->oldest_outstanding_compensation_age_seconds().has_value());
    push(6, false);
    drain_pending();
    f.mechanism->hang_next_unwatch_isolated();
    f.mechanism->release_hang();
    REQUIRE(f.mechanism->wait_entered_isolated_unwatch(30s));

    // Pending: present, young; a plain-Disarm age is absent (this is an Arm claim's teardown).
    REQUIRE(f.engine->oldest_outstanding_compensation_age_seconds().has_value());
    CHECK_FALSE(f.engine->oldest_pending_disarm_age_seconds().has_value());
    const auto later = std::chrono::steady_clock::now() + 95s;
    const auto aged = f.engine->oldest_outstanding_compensation_age_seconds(later);
    REQUIRE(aged.has_value());
    CHECK(*aged >= 95);
    const auto before =
        f.engine->oldest_outstanding_compensation_age_seconds(std::chrono::steady_clock::time_point{});
    REQUIRE(before.has_value());
    CHECK(*before == 0);

    // Latch: two passes well past the deadline observe it once.
    const auto far_future = std::chrono::steady_clock::now() + 3600s;
    f.engine->spark_runtime_for_test()->expire_overdue_claims_at_for_test(far_future);
    f.engine->spark_runtime_for_test()->expire_overdue_claims_at_for_test(far_future + 5s);
    {
        const auto tags = emit_tags(later);
        REQUIRE(tags.count("yuzu.guardian_compensation_pending_age_seconds") == 1);
        CHECK(std::stoull(tags.at("yuzu.guardian_compensation_pending_age_seconds")) >= 95);
        REQUIRE(tags.count("yuzu.guardian_compensation_deadline_elapsed") == 1);
        CHECK(tags.at("yuzu.guardian_compensation_deadline_elapsed") == "1");
        CHECK(tags.count("yuzu.guardian_disarm_pending_age_seconds") == 0);
    }

    // Completion: the teardown returns, the claim pops, the age export disappears; the
    // cumulative count is not undone.
    f.mechanism->release_isolated_unwatch_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return !f.engine->oldest_outstanding_compensation_age_seconds(later).has_value(); },
        10s));
    const auto after = emit_tags(later);
    CHECK(after.count("yuzu.guardian_compensation_pending_age_seconds") == 0);
    CHECK(after.at("yuzu.guardian_compensation_deadline_elapsed") == "1");
}

#ifndef _WIN32
// The quiescence gate the fork()-without-exec death tests above rely on. Mutation: make
// wait_until_quiescent return true unconditionally -> the "false while a thread lives"
// branch fails; make it never return true -> the "true once it exits" branch times out.
TEST_CASE("test helper: wait_until_quiescent returns false while another thread lives and true once "
          "it has exited (fork death-test gate; governance pass-3 qe-2/cp-1/cs-4)",
          "[spark][guardian][reconcile][helpers]") {
#if !defined(__linux__)
    SUCCEED("wait_until_quiescent is a no-op off Linux; nothing to prove");
    return;
#else
    // Governance pass-4 cs-101: the second thread is joined on scope exit by construction,
    // never by a trailing manual join a throw could skip. std::jthread where the library
    // has it (loops on its own stop_token: a jthread destructor calls request_stop() and
    // would never set a hand-rolled release flag, so looping on such a flag would hang the
    // unwind path); a scope-exit join guard over std::thread on any toolchain that does not
    // define __cpp_lib_jthread. Not a hypothetical fallback: Apple Clang's libc++ does NOT
    // provide std::jthread (this project's own compiler floor, README.md:168 and
    // docs/build-guide.md:17, includes "Apple Clang 15+"; that exact substitution already
    // broke Apple Clang's libc++ once in this codebase on #2580 -
    // docs/governance-skill-tuning-2026-07.md:86, .claude/skills/governance/SKILL.md:1422,
    // and the same guard convention at tests/unit/server/test_secret_codec.cpp:1104 and
    // tests/unit/server/test_license_store.cpp:459). No CI leg compiles this arm today (see
    // the structural note below), so nothing here has been exercised against a real macOS
    // toolchain by this PR - the guard exists because the fact is established elsewhere in
    // this tree, not because this test proves it.
    // NOTE (governance pass-6 xp-201/dw-304): no CI leg compiles the fallback arm today for a
    // STRUCTURAL reason, not toolchain ubiquity - this whole test is `#ifndef _WIN32` (Windows
    // excluded above) and returns via SUCCEED() before reaching this #if on any non-Linux
    // platform (see the `#if !defined(__linux__)` branch just above), so only Linux ever
    // reaches this selection, and every Linux CI leg builds against libstdc++, which does
    // define __cpp_lib_jthread. Treat this fallback as review-only code (no CI leg compiles
    // it today) and keep it trivially simple regardless.
#if defined(__cpp_lib_jthread)
    std::jthread t([](std::stop_token st) {
        while (!st.stop_requested())
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
    });
    // A live second thread: the gate must NOT open (bounded: 150 ms, scaled).
    CHECK_FALSE(yuzu::test::wait_until_quiescent(std::chrono::milliseconds(150)));
    t.request_stop();
    t.join(); // explicit here so the next CHECK observes the exited thread; the
              // destructor's join is the exception-path guarantee, not the happy path
#else
    std::atomic<bool> release{false};
    std::thread t([&] {
        while (!release.load(std::memory_order_acquire))
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
    });
    struct JoinOnExit {
        std::atomic<bool>& release;
        std::thread& t;
        JoinOnExit(std::atomic<bool>& r, std::thread& th) : release(r), t(th) {}
        JoinOnExit(const JoinOnExit&) = delete;            // qe-204: one owner, one join
        JoinOnExit& operator=(const JoinOnExit&) = delete;
        ~JoinOnExit() {
            release.store(true, std::memory_order_release);
            if (t.joinable())
                t.join();
        }
    } join_guard{release, t};
    // A live second thread: the gate must NOT open (bounded: 150 ms, scaled).
    CHECK_FALSE(yuzu::test::wait_until_quiescent(std::chrono::milliseconds(150)));
    release.store(true, std::memory_order_release);
    t.join(); // explicit for the next CHECK; the guard is the exception-path join
#endif
    // Exited -> quiescent (TSan's background thread is excluded by the helper's threshold).
    CHECK(yuzu::test::wait_until_quiescent(std::chrono::seconds(5)));
#endif
}
#endif // !_WIN32 - wait_until_quiescent is the fork-death-test gate, Linux/macOS only

// ---------------------------------------------------------------------------
// rung 9c PR-2 (non-waiting cutover) - RED, target-behaviour regression net
// ---------------------------------------------------------------------------
//
// This test asserts docs/spark-stage2-guardian-consumer-design.md R5's rules for
// GuardianEngine::apply_rules() under the rung 9c PR-2 cutover. It was checked in
// RED (tagged `[!shouldfail]`) before Unit 6 implemented the cutover - apply_rules()
// used to hold mtx_ across GuardianSparkRuntime::attach_rule()'s bounded
// wait_for_claim() (rung 9c PR-1). Unit 6 flipped it to a real, unexpected pass
// against the untagged assertions, exactly as this comment block originally said
// whoever implemented the cutover should do; the tag is removed and this is now an
// ordinary enforced regression test.
TEST_CASE("rung 9c PR-2: apply_rules returns before a slow-arming rule resolves, "
          "and holds the policy generation until it does",
          "[spark][guardian][reconcile]") {
    // Shrink backend_op_deadline (production 5s), but keep a WIDE margin over the poll
    // window below even after sanitizer scaling (Astra opine review, 2026-09-12: the
    // original 300ms deadline / 60ms poll window was scheduling-sensitive, not
    // deterministic - test_helpers.hpp's spin_until scales ITS OWN timeout by
    // kSpinScale, 6x under TSan/ASan, but never scales this deadline, which is real
    // wall-clock time enforced inside production code. A 60ms request becomes an
    // effective 360ms wait under a sanitizer build - LARGER than the original 300ms
    // deadline - so on those legs alone, today's genuinely-blocking code could complete
    // and return within the scaled window purely from that scale factor, flipping this
    // `[!shouldfail]` case to an unexpected, environment-dependent pass having proven
    // nothing). 2000ms deadline / 100ms request (600ms scaled) keeps over 3x headroom
    // either way.
    SparkReconcileFixture f{/*periodic_bound_ms=*/0,
                            /*backend_op_deadline=*/std::chrono::milliseconds{2000}};

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(1);
    *p.add_rules() = make_service_rule("r1");
    const std::string push_bytes = p.SerializeAsString();

    REQUIRE(f.engine->policy_generation() == 0);
    f.mechanism->hang_next_watch(); // park mid-arm: the backend call never returns
                                    // until release_hang() below

    std::atomic<bool> dispatch_returned{false};
    yuzu::agent::GuardianDispatchResult dr{};
    std::thread pusher([&] {
        dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, push_bytes);
        dispatch_returned.store(true, std::memory_order_release);
    });
    // cpp-safety Gate 3 shape (matching the #2818 test above): release the hang and join
    // on ANY exit path, so a failed REQUIRE between spawn and join can never unwind past
    // a still-joinable std::thread. A non-waiting `pusher.join()` below only proves the
    // dispatch call itself returned, NOT that every detached runtime callback has
    // finished (Astra opine review) - this test additionally spins on
    // spark_armed_rule_count() before the fixture tears down, so by the time
    // SparkReconcileFixture's destructor runs (engine.reset() then spark_engine.stop()),
    // the one callback this test drives has already committed; it does not generalise to
    // a test that returns without observing that.
    struct PusherGuard {
        FakeServiceMechanism* mech;
        std::thread* t;
        ~PusherGuard() {
            mech->release_hang();
            if (t->joinable())
                t->join();
        }
    } pusher_guard{f.mechanism, &pusher};

    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds{5}));

    // TARGET (rung 9c PR-2): apply_rules() must already have returned here, while the
    // backend call is still parked - it must not still be blocked inside attach_rule's
    // bounded wait. spin_until is liveness-only (never a bare sleep-based timing
    // assertion, per its own doc); the margin between this 100ms request (600ms worst-
    // case scaled) and the 2000ms deadline above is what made this fail, before Unit 6,
    // for the intended reason (apply_rules was still blocked, having not reached
    // anywhere near its own deadline) rather than by scheduling accident.
    REQUIRE(yuzu::test::spin_until([&] { return dispatch_returned.load(std::memory_order_acquire); },
                                   std::chrono::milliseconds{100}));

    // TARGET: the push was accepted (dispatch succeeded) but the rule's arm has not yet
    // resolved - the generation must NOT have advanced while it's still parked.
    CHECK(dr.exit_code == 0);
    CHECK(f.engine->policy_generation() == 0);

    // Release the parked backend call: NOW the arm resolves.
    f.mechanism->release_hang();

    // Prove the runtime's OWN commit is observable before asserting anything about the
    // generation (Astra opine review, 2026-09-12) - spark_armed_rule_count() reflects
    // commit_new_generation_locked()'s write, independent of any acknowledgment
    // bookkeeping, so this synchronizes on "the arm actually resolved" without racing
    // whatever advances (or wrongly fails to advance) the generation.
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));

    // TARGET (R5.3/R5.4): acknowledgment is TICK-DRIVEN (the heartbeat-bounded drain),
    // never automatic on resolution - and an executor completion callback may never
    // take mtx_ (the routed-concern chokepoint this file's own fixture exercises), so
    // the generation must still be UNCHANGED here, strictly BEFORE any tick runs.
    // Without this assertion, an implementation that (wrongly) advances the generation
    // directly from the completion callback - skipping the tick-driven drain R5.3/R5.4
    // require - would also satisfy the tick-driven check below, since nothing yet
    // distinguishes "advanced by the tick" from "already advanced before it".
    CHECK(f.engine->policy_generation() == 0);

    // NOW drive the tick explicitly (rather than spinning on wall-clock alone, which
    // could not distinguish "hasn't ticked yet" from a genuine cutover bug where the
    // generation never advances at all) and observe the acknowledgment it produces.
    // The fixture's prefer_spark=true means the tick's own !prefer_spark_ early return
    // doesn't apply here.
    REQUIRE(yuzu::test::spin_until([&] {
        f.engine->journal_maintenance_tick();
        return f.engine->policy_generation() == 1;
    }));

    pusher.join();
}

// ---------------------------------------------------------------------------
// rung 9c PR-2 Unit 6 - additional advisor-required coverage
// ---------------------------------------------------------------------------

// Advisor round (a): §R5.3's duplicate-retry suppression, at the engine level (the
// ledger's own decide_retry() unit tests already cover the decision in isolation -
// see test_guardian_arm_ack.cpp - this proves apply_rules() actually WIRES it, so a
// same-generation full_sync heartbeat retry while r1 is still parked never reaches
// the mechanism a second time).
TEST_CASE("rung 9c PR-2 Unit 6: a same-generation retry while the prior push's arm is still "
          "parked is suppressed before it ever reaches the mechanism",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0,
                            /*backend_op_deadline=*/std::chrono::milliseconds{2000}};

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(1);
    *p.add_rules() = make_service_rule("r1");
    const std::string push_bytes = p.SerializeAsString();

    f.mechanism->hang_next_watch();

    std::atomic<bool> first_returned{false};
    yuzu::agent::GuardianDispatchResult dr1{};
    std::thread pusher([&] {
        dr1 = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, push_bytes);
        first_returned.store(true, std::memory_order_release);
    });
    // Same exception-safety shape as the target cutover test above: release + join on
    // ANY exit path, so a failed REQUIRE between spawn and join can never unwind past
    // a still-joinable std::thread.
    struct PusherGuard {
        FakeServiceMechanism* mech;
        std::thread* t;
        ~PusherGuard() {
            mech->release_hang();
            if (t->joinable())
                t->join();
        }
    } pusher_guard{f.mechanism, &pusher};

    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds{5}));
    REQUIRE(yuzu::test::spin_until([&] { return first_returned.load(std::memory_order_acquire); },
                                   std::chrono::milliseconds{100}));
    CHECK(dr1.exit_code == 0);
    CHECK(f.mechanism->watch_call_count() == 1);
    CHECK(f.mechanism->watching_count() == 0); // still parked mid-watch, not yet committed

    // Same generation, identical content, sent again while r1 is still parked. This
    // call runs on THIS (the test) thread, not a spawned one - decide_retry()'s
    // Suppress means apply_rules() returns without ever reaching the full_sync
    // teardown or the per-rule reconcile loop a second time, so unlike the first
    // push it needs no hang-gate/thread pair of its own to prove it doesn't block.
    const auto dr2 =
        yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, push_bytes);
    CHECK(dr2.exit_code == 0);
    CHECK(f.mechanism->watch_call_count() == 1); // no second watch() - suppressed upstream of it
    CHECK(f.engine->policy_generation() == 0);   // still held: r1 is still unresolved

    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));
    REQUIRE(yuzu::test::spin_until([&] {
        f.engine->journal_maintenance_tick();
        return f.engine->policy_generation() == 1;
    }));
    pusher.join();
}

// Advisor round (b): at the time this was written, the one synchronous Failed path
// GuardianSparkRuntime::attach_core() could take post-cutover was the stopping_ race,
// which apply_rules() can never observe under mtx_ (stop() holds it across
// begin_stop()) - so a genuine per-rule synchronous ReconcileOutcome::Failed was not
// exercisable here at the time. STALE as of rung 9c PR-5c (#4221 up-2): the
// wedged-key refusal added a second synchronous Failed path, reachable through an
// ordinary attach_rule(NonWaiting, ...) call - see the "governance UP-1 residual
// round 2" test below, which drives exactly that outcome through apply_rules().
// What was ALSO still reachable, and still had no test, is apply_rules()'s OWN
// full_sync-teardown throw
// (guardian_spark_runtime.cpp's detach_all()/detach_rule_locked() "the claim allocation
// threw" seam, the same one that file's own rung 9c R5.2 adversarial-review-r2-C1 test
// exercises directly against the runtime) - reconcile_failures > 0 latches the
// application even though every rule THIS push actually reconciles goes on to commit.
TEST_CASE("rung 9c PR-2 Unit 6: a full_sync teardown throw holds the generation even though "
          "the same push's own rule commits fine",
          "[spark][guardian][reconcile]") {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0,
                            /*backend_op_deadline=*/std::chrono::milliseconds{2000}};

    // r1 commits via an ordinary push first, so it is a genuine armed rules_ entry -
    // the "known, last-on-key, queued-tier" condition detach_rule_locked's
    // detach_fault_here_for_test() seam requires.
    f.apply(make_service_rule("r1", true, "SvcA"));
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));
    REQUIRE(f.engine->policy_generation() == 0); // f.apply()'s push never sets a generation

    // Consumed once (GuardianSparkRuntime::detach_fault_here_for_test's exchange(false)):
    // fires on r1, the only currently-armed rule, inside the incoming full_sync's
    // detach_all().
    f.engine->spark_runtime_for_test()->set_detach_fault_for_test(true);

    gpb::GuaranteedStatePush p2;
    p2.set_full_sync(true);
    p2.set_policy_generation(1); // > policy_generation_ (0) - would advance without the latch
    *p2.add_rules() = make_service_rule("r2", true, "SvcB");
    const auto dr =
        yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p2.SerializeAsString());
    // apply_rules() itself does not fail on this - the teardown throw is caught and
    // counted by guardian_engine.cpp's own full_sync-teardown try/catch, never
    // propagated to the dispatch caller.
    CHECK(dr.exit_code == 0);

    // r2 gets a fair shot: the caught throw doesn't abort the rest of the push - it
    // still reconciles, arms and commits normally. r1 is left exactly as it was (the
    // seam fires before any durable mutation, per detach_rule_locked's own comment),
    // so both end up armed.
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 2; }));

    // TARGET: the teardown throw latched this application's failure - the generation
    // must stay held even after r2's own arm resolves cleanly and repeated ticks run.
    for (int i = 0; i < 5; ++i)
        f.engine->journal_maintenance_tick();
    CHECK(f.engine->policy_generation() == 0);
}

// ---------------------------------------------------------------------------
// rung 9c PR-2 Unit 6 gate (coordinator finding) - persist_generation_locked()'s
// publish-before-persist ordering
// ---------------------------------------------------------------------------

TEST_CASE("rung 9c PR-2 Unit 6 gate: journal_maintenance_tick() does not advance "
          "policy_generation() when persisting it fails, and retries cleanly once "
          "the KV write succeeds",
          "[spark][guardian][reconcile]") {
    // Was RED before the fix: persist_generation_locked() published policy_generation_
    // to the candidate value BEFORE attempting (and discarding the result of) the KV
    // write - a failed write left policy_generation_ already advanced with nothing
    // durable behind it, and the tick's own gen > policy_generation_ recheck was
    // therefore false on every later tick, permanently (the server's heartbeat
    // reconcile only re-pushes while the agent reports a generation BEHIND its own -
    // this would silently and permanently stop that retry).
    //
    // The arm is PARKED in the mechanism across the push, not left to race it (nightly
    // TSan, #4019). attach_rule(NonWaiting) reports Armed - not Accepted - whenever the
    // detached arm worker commits before the push re-checks the claim
    // (guardian_spark_runtime.cpp, "completion can precede this function's own
    // resumption"); an Armed rule leaves nothing pending, so apply_rules() itself
    // persists and advances the generation and the tick under test never gets to. Both
    // orders are correct production behaviour. This test needs the Accepted one, so it
    // makes the commit happen-after the push returns: watch() cannot return until
    // release_hang(), which runs only once the push has. Without that edge the order was
    // scheduler luck - TSan's slowdown lost it most nights (`1 == 0` below).
    SparkReconcileFixture f;
    f.mechanism->hang_next_watch();
    // Every exit path, declared after `f` so it runs first (governance cs-202).
    yuzu::test::ScopeExit release_parked{[&] { f.mechanism->release_hang(); }};

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(1);
    *p.add_rules() = make_service_rule("r1");
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString())
                .exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds{30}));
    REQUIRE(f.engine->ack_pending_count_for_test() == 1); // Accepted, not Armed
    REQUIRE(f.engine->policy_generation() == 0); // not yet acknowledged - no tick has run

    // Let the arm commit, and wait for the worker's completion (which records the
    // outcome) to finish - so the next tick's drain finds the receipt terminal.
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; }));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);

    // A real KV-write failure (not a fault-injection stand-in): drop the table through
    // a second connection to the SAME on-disk file, so persist_generation_locked()'s
    // kv_->set() call genuinely fails ("no such table") on THIS tick.
    drop_kv_store_table_for_test(f.db_.path);
    f.engine->journal_maintenance_tick();
    // Non-vacuity: this tick drained the receipt, so it really attempted the persist.
    REQUIRE(f.engine->ack_pending_count_for_test() == 0);
    // TARGET: the failed persist must NOT have published policy_generation_. Before the
    // fix, this was already 1 here - the exact bug the coordinator's gate caught.
    CHECK(f.engine->policy_generation() == 0);

    // KV healthy again: the SAME condition (gen > policy_generation_) that failed to
    // persist above is still true, so the very next tick retries it with no separate
    // retry bookkeeping - and this time it durably succeeds.
    recreate_kv_store_table_for_test(f.db_.path);
    f.engine->journal_maintenance_tick();
    CHECK(f.engine->policy_generation() == 1);
}

// ---------------------------------------------------------------------------
// Governance hardening round (Gates 2-6, rung 9c PR-2): sec-1/arch-1's
// production-live repeat-push regression. The test above exercises RECOVERY
// via journal_maintenance_tick()'s own drain, at prefer_spark=true. sre's and
// enterprise-readiness's independent Gate 6 traces proved the wedge is
// reachable TODAY at prefer_spark=false too - the production default - because
// spark_runtime_ is wired unconditionally at boot regardless of prefer_spark_,
// and apply_rules()'s decide_retry() gate checks only spark_runtime_, never
// prefer_spark_. At prefer_spark_=false, Accepted (and therefore any pending
// ledger entry) is unreachable, so decide_retry() used to vacuously Suppress
// EVERY identical retry - including the one that would have retried a failed
// persist_generation_locked() write - permanently wedging the reported
// generation until restart. This test drives that exact path: a real repeat
// push through apply_rules() (not journal_maintenance_tick()'s drain), at
// prefer_spark=false, with a genuinely failed-then-recovered KV write.
// ---------------------------------------------------------------------------

TEST_CASE("rung 9c PR-2 governance hardening: an IDENTICAL repeat push recovers "
          "a policy_generation() held by a failed persist, at prefer_spark=false "
          "(the production default) - sec-1/arch-1 regression",
          "[spark][guardian][reconcile]") {
    // Was RED before the fix: decide_retry() vacuously Suppressed the second,
    // identical dispatch below (pending was empty - Accepted never occurs at
    // prefer_spark=false), so apply_rules() returned before ever re-attempting
    // persist_generation_locked() - policy_generation() stayed wedged at 0
    // forever, exactly the production-live defect governance found.
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile kv_file{kv_path}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    REQUIRE(spark_engine.register_mechanism(SparkType::Service, std::move(mech)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false}; // the production default
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    // Matches production: spark_runtime_ is wired (non-null) even though prefer_spark_
    // stays false - this is exactly what makes decide_retry() live today.
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    // A zero-rule push isolates the persist-retry-suppression mechanism from any
    // platform-dependent legacy guard arm behaviour (ServiceGuard/SystemdServiceGuard) -
    // reconcile_failures stays 0 by construction, so the only thing gating the
    // generation advance is ack_ledger_->can_advance() (trivially true, nothing ever
    // Accepted at prefer_spark=false) and the persist itself.
    //
    // Scope note (Gate 8, unhappy-path UP-9): a REAL push whose rules also live in
    // the dropped kv_store table would fail at put_rule_locked() first (the
    // pre-existing, already-correct latch_failure()->Reapply path) before ever
    // reaching the tail-gate persist this test targets - this whole-table-drop
    // fault can't isolate "rules durably stored, only the generation marker's own
    // write fails" from "everything in the table fails together". decide_retry()'s
    // nothing-outstanding fix does not itself depend on rule count or content (proven
    // independently, rule-content-free, by the ledger-level "decide_retry(): no pending
    // receipts and no retained outstanding work is Reapply" unit test in
    // test_guardian_arm_ack.cpp) - but a selective-KV-fault test
    // exercising this exact tail-gate failure with real, already-armed rules
    // present is tracked as a follow-up, not fixed here.
    gpb::GuaranteedStatePush p;
    p.set_full_sync(false);
    p.set_policy_generation(1);
    const std::string push_bytes = p.SerializeAsString();

    drop_kv_store_table_for_test(kv_path);
    auto dr1 = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, push_bytes);
    CHECK(dr1.exit_code == 0); // the push itself is not an error - the persist just held
    CHECK(engine.policy_generation() == 0); // failed write must not have published it

    recreate_kv_store_table_for_test(kv_path);
    // Identical (generation, content, full_sync) as the first dispatch - the server's
    // own retry shape. TARGET: this must NOT be vacuously Suppressed just because
    // nothing was ever pending (Accepted is unreachable at prefer_spark=false) - it
    // must Reapply, re-run the (empty) reconcile loop, and retry the persist, which
    // now succeeds.
    auto dr2 = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, push_bytes);
    CHECK(dr2.exit_code == 0);
    CHECK(engine.policy_generation() == 1);

    engine.stop();
    spark_engine.stop();
}

// ═══════════════════════════════════════════════════════════════════════════
// Governance UP-1 residual, round 2 (#4221, rung 9c PR-5c follow-up governance
// round 2): round 1 fixed GuardianSparkRuntime::attach_core() itself (see the
// raw-API-level "governance UP-1" test in test_guardian_spark_runtime.cpp) so a
// retarget refused onto a wedged key leaves the calling rule's PRIOR generation
// untouched. But the PRODUCTION CALLER, GuardianEngine::reconcile_rule_locked(),
// undid that fix one call later: its own defensive `spark_runtime_->
// detach_rule(rule.rule_id())` used to run UNCONDITIONALLY on every Failed
// result, on the (round-1-stale) premise "attach_rule leaves nothing on
// failure" - true for every OTHER Failed path, but false for exactly the one
// round 1 introduced. detach_rule() looks up rule_id's CURRENT key via the
// index - which, after a round-1-only refusal, still resolves to the calling
// rule's real, committed, untouched arm on its OWN key - and tears it down for
// real, reproducing UP-1's "zero live arms, no recovery" defect one function
// call downstream of where round 1 closed it. The raw GuardianSparkRuntime-level
// test never catches this because it calls attach_rule() directly, never
// through reconcile_rule_locked() - this test closes that coverage gap by
// driving the identical scenario through the real GuardianEngine::apply_rules()
// production entry point instead of the raw runtime API.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("governance UP-1 residual, round 2 (#4221): retargeting a rule onto an "
          "already-Wedged key held by a DIFFERENT rule, driven through "
          "GuardianEngine::apply_rules()/reconcile_rule_locked() rather than the "
          "raw GuardianSparkRuntime API, must not let the CALLER's own defensive "
          "cleanup tear down the calling rule's real, still-live arm",
          "[spark][guardian][reconcile][liveness]") {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0,
                            /*backend_op_deadline=*/std::chrono::milliseconds(50)};

    // (1) R arms normally on K1 ("Spooler") through an ordinary push - a real,
    // committed, working arm.
    f.apply(make_service_rule("R", true, "Spooler"));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);
    REQUIRE(f.engine->spark_runtime_for_test()->armed_key_count() == 1);
    REQUIRE(f.mechanism->watching_count() == 1);

    // (2) Hang the next watch(), then push R2 - a genuinely DIFFERENT rule_id -
    // onto K2 ("Notepad") as an ordinary incremental push. rung 9c PR-2 Unit 6:
    // apply_rules() -> attach_rule(NonWaiting, ...) dispatches the backend arm()
    // call off-lock and returns as soon as it is ACCEPTED, so this push (and the
    // watch() call it kicks off on a detached executor worker) returns without
    // ever blocking THIS thread - no separate pusher thread is needed, unlike the
    // concurrent-stop() characterisation tests above. Uses dispatch_raw(), not
    // apply() - apply()'s own settle loop waits for active_io_workers() == 0,
    // which this hung watch() deliberately keeps above zero until release_hang()
    // below, well after the assertions this test cares about.
    f.mechanism->hang_next_watch();
    const auto dr2 = f.dispatch_raw(make_service_rule("R2", true, "Notepad"), /*full_sync=*/false);
    REQUIRE(dr2.exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));
    // Safety net for any REQUIRE/CHECK failure below unwinding past a still-parked
    // worker - matches this file's own established idiom (e.g. ArmerGuard above).
    // release_hang() is idempotent (see its own doc comment), so the explicit
    // release_hang() call near the end of the happy path below and this
    // destructor's own call never conflict.
    struct Cleanup {
        FakeServiceMechanism* mech;
        ~Cleanup() { mech->release_hang(); }
    } cleanup{f.mechanism};

    // (3) K2's head goes Wedged - claimed by R2, not R. expire_overdue_claims() is
    // the same test-only seam the raw GuardianSparkRuntime-level UP-1 test uses,
    // reached here through GuardianEngine's own borrowed runtime
    // (spark_runtime_for_test()), not a separate fixture.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(f.engine->spark_runtime_for_test()->expire_overdue_claims() == 1);

    // (4) R retargets from K1 onto the now-Wedged K2 (owned by R2, a genuinely
    // different rule_id) - through the REAL apply_rules()/reconcile_rule_locked()
    // production path, never GuardianSparkRuntime::attach_rule() directly. Must be
    // refused synchronously; the push itself is not an error (only R's own
    // reconcile fails) - same "not an error at the push level" contract the
    // "a spark arm failure is errored" test above already establishes.
    const auto dr3 = f.dispatch_raw(make_service_rule("R", true, "Notepad"), /*full_sync=*/false);
    CHECK(dr3.exit_code == 0);
    CHECK(f.engine->spark_runtime_for_test()->wedged_refusals() == 1);

    // THE FIX (round 2): R's ORIGINAL arm on K1 is still live all the way through
    // reconcile_rule_locked()'s OWN defensive-cleanup branch, not merely inside
    // attach_core() itself. Before the round-2 fix, reconcile_rule_locked()'s
    // unconditional spark_runtime_->detach_rule("R") on this exact Failed result
    // found R's real, round-1-preserved arm on K1 and tore it down for real - both
    // counts below would already read 0 here, and R's real subscription would
    // already have been handed to a disarm.
    CHECK(f.engine->spark_armed_rule_count() == 1);                    // still just R
    CHECK(f.engine->spark_runtime_for_test()->armed_key_count() == 1); // still K1
    CHECK(f.mechanism->watching_count() == 1);                         // K1's real watch untouched

    // Once released, R2's wedged claim is ADOPTED (#4508, CommitPath::CallbackAdopt):
    // R2 is still the desired rule for K2 and nothing superseded it, so the late
    // watch() success commits as R2's real arm rather than being unwatched. The
    // terminal state is therefore TWO watches and TWO armed rules - R on K1, R2 on
    // K2. This test predates #4508 and used to wait for watching_count() == 1,
    // which was already true BEFORE the worker committed, so it passed vacuously
    // whenever the test thread won the race and timed out whenever the worker
    // inserted first (#4863). Wait for the real terminal state instead.
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return f.mechanism->watching_count() == 2 && f.engine->spark_armed_rule_count() == 2;
        },
        std::chrono::seconds(10)));
    const auto watched = f.mechanism->watched_snapshot();
    const auto watches = [&](std::string_view svc) {
        return std::any_of(watched.begin(), watched.end(),
                           [&](const std::string& k) { return k.find(svc) != std::string::npos; });
    };
    CHECK(watches("Spooler")); // R's K1 arm survived the whole scenario (the UP-1 invariant)
    CHECK(watches("Notepad")); // R2's adopted arm on K2
    CHECK(f.engine->spark_runtime_for_test()->armed_key_count() == 2);
}

// ═══════════════════════════════════════════════════════════════════════════
// #5459 (option D) - a still-hung arm HOLDS its generation; it is never acknowledged.
//
// History: rung 9c PR-5e (#4221, K-bound closeout) acknowledged a persistently Wedged-only
// rule after three identical server retries. The server then stopped re-pushing
// (agent_gen >= current), so if the parked call later FAILED, its completion callback popped
// the claim with no replacement arm and the rule was desired, acknowledged and unarmed
// (#5459). The waiver is DELETED: the generation stays honestly HELD, the server's re-push
// keeps arriving, and GuardianArmAckLedger::decide_retry() Suppresses each identical held push
// (no teardown, no re-arm, no new watch()) for as long as the wedge (or its compensating
// teardown) is outstanding, up to kWedgeSuppressMaxDecisions, then forces ONE Reapply.
// When the wedged claim pops, the next push is a Reapply and the rule re-arms.
//
// These cases live in the engine fixture because the ownership question is the ENGINE's:
// nothing at the runtime or ledger level can say whether the rule ends armed once the held
// generation is finally acknowledged, only the real GuardianEngine + SparkEngine + mechanism
// can. Every end-state assertion is about the rule's LIVE subscription (right key, once, on a
// fresh incarnation), never about a counter.
//
// What "live subscription for the correct rule and incarnation" means in this fixture: the
// runtime holds r1 (spark_armed_rule_count), the mechanism is watching exactly the key the
// first arm was for (not a sibling's, not a second key), the runtime's own status accessor
// knows r1, and the replacement arm is exactly one MORE watch() call than the failed one.
// FakeServiceMechanism ignores the incarnation argument, so that last count is the closest
// this fixture gets to "the correct incarnation".
// ═══════════════════════════════════════════════════════════════════════════

namespace {

/// How long the maintenance-driven recovery wait may take. The recovery is tick-driven, so a
/// working fix needs a few ticks, not wall time and a passing run exits the poll at once; this
/// bound only caps a failing run, and is the file's usual 10 s so a loaded runner (or the
/// sanitizer scale applied by spin_until) cannot turn a slow worker re-arm into a false red.
constexpr std::chrono::seconds kRecoveryWindow5459{10};

/// The generation every rig push carries (the held one).
constexpr std::uint64_t kHeldGeneration5459 = 5;

struct LateFailureRig5459 {
    SparkReconcileFixture f;
    // Declared AFTER `f` so it destructs FIRST (before the engine is torn down) on every
    // exit path, including a failed REQUIRE: both gates are released, so no parked worker
    // outlives the fixture and engine.reset() cannot wait on a gate nobody will open.
    struct ReleaseGatesOnExit {
        SparkReconcileFixture& fx;
        ~ReleaseGatesOnExit() {
            fx.mechanism->release_isolated_unwatch_hang();
            fx.mechanism->release_hang();
            // A worker still alive after both gates are open is a leak that must not read
            // green. FAIL_CHECK records a failure without throwing (safe in a destructor,
            // including during a failing REQUIRE's unwind) unless the binary runs with
            // Catch2's --abort/-x, which makes it throw (then a real leak terminates the
            // process instead of reporting a red assertion; nothing here uses -x).
            if (auto* rt = fx.engine->spark_runtime_for_test()) {
                const bool drained = yuzu::test::spin_until(
                    [&] { return rt->active_backend_op_workers() == 0; }, std::chrono::seconds(10));
                if (!drained)
                    FAIL_CHECK("LateFailureRig5459: a backend worker was still alive after both "
                               "gates were released (leaked parked worker)");
            }
        }
    } release_gates{f};

    std::string push_bytes;
    std::string key; // the key the hung first arm was for
    /// 1 when the push also carries a healthy sibling "r2", a REGISTRY rule on its own mechanism
    /// (`f.sibling_mechanism`). Mechanism calls are serialised per type, so a Service-type sibling
    /// could not arm while r1's watch() is parked; a Registry one can. r2 arms and commits normally
    /// and is the observable victim of an unwanted teardown + re-arm of the whole push.
    int siblings{0};
    /// #5459 FU-10: 1 when the push also carries a healthy SAME-TYPE sibling "r3" (a second Service
    /// rule, distinct service name so a distinct key, on the SAME mechanism and so under the same
    /// per-type lock as r1). Which of r1/r3 hangs is not fixed: park_and_wedge() hangs the SECOND
    /// watch() to enter the mechanism, so the first commits and is the sibling, whichever rule the
    /// engine's two arm workers reach the type lock with first. `key` is the hung rule's key and
    /// `sibling_key` the committed one.
    bool same_type{false};
    std::string sibling_key;

    explicit LateFailureRig5459(std::uint64_t generation = kHeldGeneration5459,
                                bool with_sibling = false, bool same_type_sibling = false)
        : f(/*periodic_bound_ms=*/0, /*backend_op_deadline=*/std::nullopt, SparkType::Service,
            with_sibling),
          siblings(with_sibling ? 1 : 0), same_type(same_type_sibling) {
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        p.set_policy_generation(generation);
        *p.add_rules() = make_service_rule("r1");
        if (with_sibling)
            *p.add_rules() = make_registry_rule("r2");
        if (same_type_sibling)
            *p.add_rules() = make_service_rule("r3", true, "Notepad");
        push_bytes = p.SerializeAsString(); // identical bytes on every re-application
    }

    yuzu::agent::GuardianSparkRuntime& runtime() {
        auto* rt = f.engine->spark_runtime_for_test();
        REQUIRE(rt != nullptr);
        return *rt;
    }
    void push() {
        const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, push_bytes);
        REQUIRE(dr.exit_code == 0);
    }
    /// The generation as DURABLY stored (what a restart would read), not the in-memory value.
    std::optional<std::uint64_t> persisted_generation() {
        const auto v = f.kv->get(kGuardianKvNamespace5459, kGuardianGenerationKey5459);
        if (!v)
            return std::nullopt;
        return static_cast<std::uint64_t>(std::stoull(*v));
    }
    /// The generation is HELD: neither the in-memory nor the durable value has moved.
    void require_generation_held() {
        REQUIRE(f.engine->policy_generation() == 0);
        REQUIRE(persisted_generation().value_or(0) == 0);
    }

    /// Step 1. The first arm ENTERS its real backend call and parks there; its claim is
    /// then expired with a synthetic clock (never a sleep), so the heartbeat drain sees a
    /// retained outstanding Wedged receipt, and generation 5 is held.
    void park_and_wedge() {
        using namespace std::chrono_literals;
        if (same_type)
            f.mechanism->hang_watch_ordinal(2); // the first watch() commits, the second hangs
        else
            f.mechanism->hang_next_watch();
        push();
        REQUIRE(f.mechanism->wait_entered_hang(30s)); // event-driven: the arm is IN watch()
        if (same_type) {
            key = f.mechanism->hung_watch_key();
            sibling_key = f.mechanism->first_watch_key();
            REQUIRE_FALSE(key.empty());
            REQUIRE_FALSE(sibling_key.empty());
            REQUIRE(key != sibling_key);
        } else {
            key = f.mechanism->first_watch_key();
            REQUIRE_FALSE(key.empty());
        }
        if (siblings > 0) {
            // r1's Service arm is the parked one; the Registry sibling's arm commits on its own
            // mechanism and key, independently.
            REQUIRE(yuzu::test::spin_until(
                [&] {
                    return f.sibling_mechanism->watching_count() == 1 &&
                           f.engine->spark_armed_rule_count() == 1;
                },
                10s));
        }
        if (same_type) {
            // The first watch() returned before the second entered, so the sibling's subscription
            // is physically registered; its commit into the runtime is the worker's next step.
            REQUIRE(yuzu::test::spin_until(
                [&] { return f.engine->spark_armed_rule_count() == 1; }, 10s));
            REQUIRE(f.mechanism->watched_snapshot() == std::set<std::string>{sibling_key});
        }
        // Outstanding, and this key really is the claim's key (a wrong key would read 0).
        REQUIRE(f.mechanism->watch_call_count() == (same_type ? 2 : 1));
        REQUIRE(f.mechanism->watching_count() == (same_type ? 1u : 0u));
        // Only r1's hung worker is left alive (a sibling's worker may still be unwinding).
        // Resolved ONCE, outside every poll: runtime() contains a REQUIRE, and a REQUIRE
        // inside a spin_until predicate runs once per poll and inflates the assertion count
        // by a timing-dependent amount.
        auto& rt = runtime();
        REQUIRE(yuzu::test::spin_until([&] { return rt.active_backend_op_workers() == 1; }, 10s));
        REQUIRE(rt.claim_queue_depth_for_test(key) == 1);
        REQUIRE(f.engine->spark_armed_rule_count() ==
                static_cast<std::size_t>(siblings + (same_type ? 1 : 0)));
        REQUIRE(rt.expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 600s) == 1);
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->ack_pending_count_for_test() == 0;
            },
            10s));
        require_generation_held();
        // The wedge is the one retained failure the ledger's retry suppression keys on.
        const auto s = f.engine->arm_stats();
        REQUIRE(s.has_value());
        REQUIRE(s->failed == 1);
        REQUIRE(s->pending == 0);
    }

    /// One identical server re-push while the generation is still behind, expected to be
    /// SUPPRESSED: the open Application survives (a Reapply would begin a fresh one, whose
    /// arm_stats read pending 1 / failed 0 until its drain), nothing reaches the mechanism
    /// (no new watch(), no unwatch() beyond `unwatch_baseline`), and nothing is acknowledged.
    void suppressed_repush(int unwatch_baseline = 0) {
        REQUIRE(f.engine->policy_generation() < kHeldGeneration5459); // server-like: only while behind
        const int watches_before = f.mechanism->watch_call_count();
        push();
        const auto s = f.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0); // no new application: nothing was re-armed
        CHECK(s->failed == 1);  // the wedge's failure is still on the open application
        CHECK(f.mechanism->watch_call_count() == watches_before);
        CHECK(f.mechanism->unwatch_completed_count() == unwatch_baseline);
        CHECK(runtime().claim_queue_depth_for_test(key) == 1); // the same claim, still outstanding
        f.engine->journal_maintenance_tick();
        require_generation_held();
    }
    void suppressed_repushes(int n) {
        for (int i = 0; i < n; ++i)
            suppressed_repush();
    }

    /// Wait until the released call's completion callback has FINISHED: the worker has
    /// returned and the claim is gone from its key's FIFO. Event-driven; no tick involved.
    void await_late_result_landed() {
        using namespace std::chrono_literals;
        auto& rt = runtime(); // once, outside the poll (runtime() holds a REQUIRE)
        REQUIRE(yuzu::test::spin_until(
            [&] {
                return rt.active_backend_op_workers() == 0 && rt.claim_queue_depth_for_test(key) == 0;
            },
            10s));
    }

    /// After the late FAILURE has popped the claim: a bounded number of maintenance ticks (a
    /// count, not a wait) neither arm the rule nor acknowledge the generation. The recovery
    /// owner is the server's next re-push, and it is owed precisely because the generation
    /// is still held.
    void require_unarmed_and_still_held_after_failure() {
        for (int i = 0; i < 20; ++i)
            f.engine->journal_maintenance_tick();
        REQUIRE(f.engine->spark_armed_rule_count() == 0);
        REQUIRE(f.mechanism->watching_count() == 0);
        require_generation_held();
    }

    [[nodiscard]] bool has_live_subscription() {
        return f.engine->spark_armed_rule_count() == 1 && f.mechanism->watching_count() == 1;
    }
    /// #4415: the skip is for HEALTHY rules, and a rule in an Unknown-eval episode is deliberately
    /// rebuilt. These Service rules are read through the real reader, so on a host with no system
    /// bus (a bare container) they read Unknown, and whether the next push skips them would then
    /// race the first evaluation. Waits for `rule_id`'s first verdict and SKIPs the case on such a
    /// host; the skip-versus-Unknown boundary itself is pinned deterministically (File rules) in
    /// test_guardian_spark_reapply_skip_engine.cpp, case 5a.
    void require_rule_has_known_verdict(const std::string& rule_id) {
        using namespace std::chrono_literals;
        auto& rt = runtime(); // once, outside the poll
        REQUIRE(yuzu::test::spin_until(
            [&] {
                const auto st = rt.status_for_rule(rule_id);
                return st.has_value() && (st->last_compliant.has_value() || st->in_unknown);
            },
            30s));
        if (rt.status_for_rule(rule_id)->in_unknown)
            SKIP("this host reads the Service rule Unknown (no system bus), so it is never skipped");
    }
    /// Drive ONLY the heartbeat maintenance tick until the rule has a live subscription or
    /// the window closes. Returns whether it got there; the caller asserts the individual
    /// signals so a failure names the one that is missing.
    bool recovers_by_maintenance_only() {
        return yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return has_live_subscription();
            },
            kRecoveryWindow5459);
    }
    /// The end state: r1 is armed for the right key, once, and on a fresh incarnation
    /// (`expected_watch_calls` counts every watch() including the failed first one).
    void check_live_correct_subscription(int expected_watch_calls) {
        REQUIRE(f.engine->spark_armed_rule_count() == 1); // the runtime holds r1 (not just rule_count())
        CHECK(f.mechanism->watching_count() == 1);
        CHECK(f.mechanism->watched_snapshot() == std::set<std::string>{key}); // THIS rule's key
        CHECK(runtime().status_for_rule("r1").has_value());
        CHECK(runtime().armed_key_count() == 1);
        CHECK(f.mechanism->watch_call_count() == expected_watch_calls);
        // A stale or doubled subscription would leave the failed arm's key still registered
        // elsewhere or more watchers than keys; one key, one watcher is the whole picture.
    }
    /// The held generation is acknowledged AND durably stored - and only after the rule is
    /// live (the callers assert the subscription first).
    void require_acknowledged_after_arm(std::uint64_t generation = kHeldGeneration5459) {
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->policy_generation() == generation;
            },
            std::chrono::seconds(10)));
        REQUIRE(persisted_generation().has_value());
        CHECK(*persisted_generation() == generation);
    }
    /// The server's next re-push after a late failure, sent because the agent still reports a
    /// generation behind its own: the rule re-arms through the normal path, and only THEN is
    /// the generation acknowledged and persisted.
    void repush_rearms_then_acknowledges(int expected_watch_calls) {
        REQUIRE(f.engine->policy_generation() < kHeldGeneration5459);
        push();
        REQUIRE(recovers_by_maintenance_only());
        check_live_correct_subscription(expected_watch_calls);
        require_acknowledged_after_arm();
    }
};

} // namespace

TEST_CASE("#5459 held generation: identical pushes while a hung arm is outstanding are "
          "SUPPRESSED (no teardown, no new watch(), a healthy sibling untouched), never "
          "acknowledged; the safety valve forces one Reapply that re-observes the SAME claim, "
          "then suppression resumes",
          "[spark][guardian][reconcile][liveness][5459][5459held]") {
    using namespace std::chrono_literals;
    // r1 (Service) hangs; r2 is a healthy sibling (Registry, its own mechanism and key). A
    // teardown + re-arm of the whole push is the cost suppression avoids, and r2 is where that cost
    // is observable: a suppressed push leaves its watch/unwatch counts and its live subscription
    // exactly as they were, while a real Reapply moves both.
    LateFailureRig5459 r{kHeldGeneration5459, /*with_sibling=*/true};
    r.park_and_wedge();
    auto& sib = *r.f.sibling_mechanism;
    const auto sibling_watched = sib.watched_snapshot();
    REQUIRE(sibling_watched.size() == 1);
    REQUIRE(sib.watch_call_count() == 1);
    REQUIRE(sib.unwatch_completed_count() == 0);
    // #4415: the forced Reapply below moves the sibling ONLY if the sibling is rebuilt, and the
    // skip leaves a healthy, unchanged rule alone. r2 is a REGISTRY rule: on a host with no
    // registry (Linux, macOS) it reads Unknown and is always rebuilt; on Windows it reads a verdict
    // and is skipped. Wait for its first verdict, then expect the matching outcome on this host.
    auto& rt5459 = r.runtime();
    decltype(rt5459.status_for_rule("r2")) first_verdict; // the snapshot that satisfied the poll
    REQUIRE(yuzu::test::spin_until(
        [&] {
            first_verdict = rt5459.status_for_rule("r2");
            return first_verdict.has_value() &&
                   (first_verdict->last_compliant.has_value() || first_verdict->in_unknown);
        },
        30s));
    const int sibling_rebuilds = first_verdict->in_unknown ? 1 : 0;

    // Held: every identical push up to the budget is Suppressed. The Application survives
    // each one (pending 0 / failed 1), the mechanisms see nothing, nothing is acknowledged.
    r.suppressed_repushes(static_cast<int>(yuzu::agent::kWedgeSuppressMaxDecisions));
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
    CHECK(sib.watch_call_count() == 1);
    CHECK(sib.unwatch_completed_count() == 0);
    CHECK(sib.watched_snapshot() == sibling_watched); // the sibling's subscription untouched
    CHECK(r.f.engine->spark_armed_rule_count() == 1);

    // Budget exhausted: the NEXT identical push is a forced Reapply - a fresh Application whose
    // re-attach re-observes the SAME retained claim (no new watch(): a forced Reapply does not
    // unstick the worker, it only bounds the dependence on the suppress classification).
    r.push();
    {
        const auto s = r.f.engine->arm_stats();
        REQUIRE(s.has_value());
        // A new Application: r1's re-observed (hung) claim is registered in this application's
        // pending set (its Wedged receipt is already terminal when registered, and it only moves
        // to failed_receipts at the next drain tick, which has not run yet), so r1 contributes
        // pending 1 deterministically. r2's re-arm is a separate worker that may or may not have
        // resolved by now (it did under load: pending 1), so only r1's contribution is asserted
        // here; r2's re-arm is awaited event-driven just below.
        CHECK(s->pending >= 1);
        CHECK(s->failed == 0);
    }
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
    CHECK(r.runtime().claim_queue_depth_for_test(r.key) == 1); // the very same claim
    // The real Reapply moves the sibling only when it is rebuilt (an Unknown sibling, see above):
    // its teardown unwatches r2 and the re-arm watches it again (+1 each). A healthy sibling is
    // skipped and stays exactly as it was.
    // With sibling_rebuilds == 0 (Windows) this wait is already true on entry and proves nothing
    // about the Reapply; the untouched-sibling property is pinned by the same counts re-checked
    // after the valve drains and after the late-recovery tail below.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return sib.unwatch_completed_count() == sibling_rebuilds &&
                   sib.watch_call_count() == 1 + sibling_rebuilds && sib.watching_count() == 1;
        },
        10s));
    CHECK(sib.watched_snapshot() == sibling_watched); // r2 re-armed on its own key
    // Wedge ownership survived the valve: the next drain retains it again, and the generation
    // is STILL held (the valve acknowledges nothing).
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->ack_pending_count_for_test() == 0;
        },
        std::chrono::seconds(10)));
    {
        const auto s = r.f.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
        CHECK(s->pending == 0);
    }
    r.require_generation_held();

    // The budget is back to zero: the following push is Suppressed again, not another Reapply
    // (suppressed_repush asserts no new Service watch() and no Service unwatch; the sibling is
    // checked here).
    r.suppressed_repush();
    CHECK(sib.watch_call_count() == 1 + sibling_rebuilds);
    CHECK(sib.unwatch_completed_count() == sibling_rebuilds);
    CHECK(sib.watched_snapshot() == sibling_watched);

    // The claim was re-owned by the new Application (the rule is active again), so the hung
    // arm's late SUCCESS is still adopted, and only then is the generation acknowledged.
    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->spark_armed_rule_count() == 2 && r.f.mechanism->watching_count() == 1;
        },
        kRecoveryWindow5459));
    CHECK(r.f.mechanism->watch_call_count() == 1); // r1 adopted its ORIGINAL arm, no replacement
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(sib.watch_call_count() == 1 + sibling_rebuilds);
    CHECK(sib.unwatch_completed_count() == sibling_rebuilds);
    r.require_acknowledged_after_arm();
}

TEST_CASE("#5459 (a): a hung arm that later REFUSES holds its generation, ends armed on the "
          "server's next re-push, and only then is acknowledged",
          "[spark][guardian][reconcile][5459][5459a]") {
    LateFailureRig5459 r;
    r.park_and_wedge();
    r.suppressed_repushes(3); // the held re-pushes while the arm is still hung cost nothing

    // Only now does the parked call return, as a refusal.
    r.f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.f.mechanism->release_hang();
    r.await_late_result_landed();

    // The failure has landed; NOTHING was acknowledged (that is the whole fix) and nothing
    // re-arms by maintenance alone - the owed recovery event is the held generation's re-push.
    r.require_unarmed_and_still_held_after_failure();
    r.repush_rearms_then_acknowledges(/*expected_watch_calls=*/2);
}

TEST_CASE("#5459 (a): a hung arm that later THROWS holds its generation, ends armed on the "
          "server's next re-push, and only then is acknowledged",
          "[spark][guardian][reconcile][5459][5459a]") {
    // A mechanism throw is contained by SparkEngine's watch_guarded() and arrives at the
    // runtime as the same refusal-shaped failure as the case above, NOT as the executor's
    // IoFailure::WorkerThrew (no seam produces that AFTER a parked mechanism call). This case
    // still earns its place: it is the other way a real mechanism fails.
    LateFailureRig5459 r;
    r.park_and_wedge();
    r.suppressed_repushes(3);

    r.f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Throw);
    r.f.mechanism->release_hang();
    r.await_late_result_landed();

    r.require_unarmed_and_still_held_after_failure();
    r.repush_rearms_then_acknowledges(/*expected_watch_calls=*/2);
}

TEST_CASE("#5459 (b): a hung arm whose late SUCCESS fails to be adopted holds its generation "
          "through the compensating disarm (pushes suppressed), ends armed on the next re-push, "
          "and only then is acknowledged",
          "[spark][guardian][reconcile][5459][5459b]") {
    using namespace std::chrono_literals;
    LateFailureRig5459 r;
    r.park_and_wedge();
    r.suppressed_repushes(2); // pre-compensation: the plain hung-wedge flavour
    REQUIRE_FALSE(r.f.engine->oldest_outstanding_compensation_age_seconds().has_value());

    // The late arm will SUCCEED, but its adoption fails (fault point 12: after index_->add
    // moved the mapping), so on_arm_complete falls to the compensating-disarm path; that
    // disarm is parked on its own isolated gate so the window can be held open.
    r.runtime().set_drain_fault_point_for_test(12); // one-shot, self-clearing
    r.f.mechanism->hang_next_unwatch_isolated();
    r.f.mechanism->release_hang();
    REQUIRE(r.f.mechanism->wait_entered_isolated_unwatch(30s)); // compensation is outstanding

    // The claim is a compensating head now (CompensationPending, not a hung arm). The
    // generation is still held, and the compensating-teardown flavour of the wedge is still
    // tracked by the ledger, so held pushes stay Suppressed across it as well.
    REQUIRE(r.f.engine->oldest_outstanding_compensation_age_seconds().has_value());
    r.require_generation_held();

    // No premature replacement arm while the compensation is outstanding: a bounded number of
    // ticks (a count, not a wait) must not start a second watch(), and the claim is still the
    // key's marker. The held re-pushes meanwhile are suppressed (no teardown, no re-arm).
    for (int i = 0; i < 20; ++i)
        r.f.engine->journal_maintenance_tick();
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.runtime().claim_queue_depth_for_test(r.key) == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
    r.suppressed_repushes(3);
    r.require_generation_held();

    // The compensation finishes; the stale subscription is torn down and the claim popped.
    r.f.mechanism->release_isolated_unwatch_hang();
    r.await_late_result_landed();
    CHECK(r.f.mechanism->unwatch_completed_count() == 1);

    r.require_unarmed_and_still_held_after_failure();
    r.repush_rearms_then_acknowledges(/*expected_watch_calls=*/2);
}

TEST_CASE("#5459 control: a hung arm whose late SUCCESS is adopted ends armed with no re-push "
          "and only then acknowledges the held generation (the harness CAN observe a live "
          "subscription)",
          "[spark][guardian][reconcile][5459][5459control]") {
    LateFailureRig5459 r;
    r.park_and_wedge();
    r.suppressed_repushes(2);

    // The same scenario, released into SUCCESS instead of failure. #4508's late-adoption
    // path commits the original subscription, so the recovery drain decrements the failure and
    // the held generation is acknowledged by the maintenance tick alone. No replacement arm:
    // the original watch() is the only one.
    r.require_generation_held(); // still held right up to the release
    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    REQUIRE(r.recovers_by_maintenance_only());
    r.check_live_correct_subscription(/*expected_watch_calls=*/1);
    r.require_acknowledged_after_arm();
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
}

TEST_CASE("#5459 valve spent, then the late success is adopted: the next identical push is a "
          "Reapply that tears the just-armed rule down NOWHERE (#4415 skip) and acknowledges the "
          "held generation inline",
          "[spark][guardian][reconcile][5459][5459valve]") {
    // Rewritten for #4415. Before the skip, this forced Reapply tore the just-armed rule down
    // and re-armed it (one teardown, one replacement watch) and could never acknowledge on the
    // push itself. The rule is healthy, committed and unchanged, so the fresh application now
    // skips it: no receipt, nothing failed, and apply_rules acknowledges inline.
    LateFailureRig5459 r;
    r.park_and_wedge();
    r.suppressed_repushes(static_cast<int>(yuzu::agent::kWedgeSuppressMaxDecisions)); // budget spent

    // The hung arm succeeds and nobody withdrew the rule: adopted. NO tick runs between the
    // adoption and the next push, so the ledger still holds the entry as Recovered-but-uncleared.
    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    REQUIRE(r.f.engine->spark_armed_rule_count() == 1);
    REQUIRE(r.f.mechanism->watch_call_count() == 1);
    REQUIRE(r.f.mechanism->unwatch_completed_count() == 0);
    r.require_generation_held();

    // The valve is spent, so this identical push is a forced Reapply: a fresh application.
    r.require_rule_has_known_verdict("r1"); // a healthy rule is the one that is skipped
    const auto epoch_before = r.runtime().application_fence_for_test();
    r.push();
    CHECK(r.runtime().application_fence_for_test().first == epoch_before.first + 1); // a real Reapply
    CHECK(r.runtime().application_fence_for_test().second == epoch_before.second);   // no new incarnation
    {
        const auto s = r.f.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0); // a NEW application (a Suppress would have kept failed == 1)
        CHECK(s->pending == 0);
    }
    // Acknowledged on the push itself: the skip registers no receipt, so nothing is pending.
    CHECK(r.f.engine->policy_generation() == kHeldGeneration5459);
    r.check_live_correct_subscription(/*expected_watch_calls=*/1); // the ORIGINAL arm, never replaced
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);          // the just-armed rule was not torn down
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kHeldGeneration5459);
}

TEST_CASE("#10432/#10476/#10475 valve spent by AGE through the engine: the push 270 s after the "
          "application opened is a Reapply (a fresh application) and is counted as an age force",
          "[spark][guardian][reconcile][5459][5459valve][10475]") {
    using namespace std::chrono;
    // Declared BEFORE `r` so they outlive the engine's own threads, which read the clock.
    steady_clock::time_point now{hours{1}};
    std::mutex now_mu;
    LateFailureRig5459 r;
    r.f.engine->set_ack_clock_for_test([&] {
        std::lock_guard lk(now_mu);
        return now;
    });
    auto advance = [&](seconds d) {
        std::lock_guard lk(now_mu);
        now += d;
    };
    r.park_and_wedge();
    r.suppressed_repushes(2); // a few Suppresses, nowhere near the count bound
    CHECK(r.f.engine->valve_forced_reapplies() == 0); // Suppresses are not counted

    advance(yuzu::agent::kWedgeSuppressMaxAge - seconds{1});
    r.suppressed_repush(); // one second young: still a Suppress
    const auto epoch_before = r.runtime().application_fence_for_test();

    advance(seconds{1});
    r.push(); // at the bound: a forced Reapply
    CHECK(r.runtime().application_fence_for_test().first == epoch_before.first + 1);
    r.require_generation_held(); // forced, never acknowledged
    CHECK(r.f.engine->valve_forced_reapplies() == 1); // the heartbeat-tag source (#10475)
    // ... and it reaches the heartbeat stats the agent actually emits from.
    CHECK(r.f.engine->spark_claim_health_stats().valve_forced_reapplies == 1);
    // ... and the tag the heartbeat writes from the REAL engine carries it on the wire.
    std::map<std::string, std::string> wire;
    yuzu::agent::collect_guardian_spark_health_tags(*r.f.engine, wire, std::chrono::steady_clock::now());
    REQUIRE(wire.count("yuzu.guardian_valve_forced_reapplies") == 1);
    CHECK(wire.at("yuzu.guardian_valve_forced_reapplies") == "1");
}

// #10476: the same age bound through the engine in the two other held states the ledger tests
// name - a compensating wedge and a Recovered entry. (The retained hung wedge is the `[10475]`
// test above.)
TEST_CASE("#10476 valve spent by AGE through the engine while a compensating teardown is "
          "outstanding: a push 300 s after the application opened (the server's capped cadence, "
          "strictly past the bound) is a Reapply and an age force; the generation stays held",
          "[spark][guardian][reconcile][5459][5459valve][10476]") {
    using namespace std::chrono_literals;
    using std::chrono::seconds;
    // Declared BEFORE `r` so they outlive the engine's own threads, which read the clock.
    std::chrono::steady_clock::time_point now{std::chrono::hours{1}};
    std::mutex now_mu;
    LateFailureRig5459 r;
    r.f.engine->set_ack_clock_for_test([&] {
        std::lock_guard lk(now_mu);
        return now;
    });
    auto advance = [&](seconds d) {
        std::lock_guard lk(now_mu);
        now += d;
    };
    r.park_and_wedge();
    r.suppressed_repushes(2); // nowhere near the count bound

    // The late arm will SUCCEED but its adoption fails: the compensating disarm is parked.
    r.runtime().set_drain_fault_point_for_test(12); // one-shot, self-clearing
    r.f.mechanism->hang_next_unwatch_isolated();
    r.f.mechanism->release_hang();
    REQUIRE(r.f.mechanism->wait_entered_isolated_unwatch(30s));
    REQUIRE(r.f.engine->oldest_outstanding_compensation_age_seconds().has_value());
    r.require_generation_held();
    CHECK(r.f.engine->valve_forced_reapplies() == 0);

    advance(yuzu::agent::kWedgeSuppressMaxAge - seconds{1});
    r.suppressed_repush(); // one second young: still a Suppress
    CHECK(r.f.engine->valve_forced_reapplies() == 0);
    const auto epoch_before = r.runtime().application_fence_for_test();

    // STRICTLY past the bound (300 s is the server's capped push cadence): an age check narrowed
    // to equality would Suppress here while still passing every exact-bound probe (#10476 review).
    advance(seconds{31});
    r.push(); // 300 s old: a forced Reapply
    CHECK(r.runtime().application_fence_for_test().first == epoch_before.first + 1);
    r.require_generation_held(); // forced, never acknowledged
    CHECK(r.f.engine->valve_forced_reapplies() == 1);

    r.f.mechanism->release_isolated_unwatch_hang(); // let the rig shut down cleanly
}

TEST_CASE("#10476 valve spent by AGE through the engine while a late success is Recovered "
          "(adopted, no tick since): the push at and the push past the 270 s bound is a Reapply "
          "and an age force (and acknowledges inline, #4415 skip, when the Service verdict is "
          "known)",
          "[spark][guardian][reconcile][5459][5459valve][10476]") {
    using std::chrono::seconds;
    // 0 s: the decisive push lands ON the bound. 30 s: strictly past it (300 s, the server's
    // capped cadence). Each value re-runs the whole case with a fresh rig.
    const auto over = GENERATE(seconds{0}, seconds{30});
    std::chrono::steady_clock::time_point now{std::chrono::hours{1}};
    std::mutex now_mu;
    LateFailureRig5459 r;
    r.f.engine->set_ack_clock_for_test([&] {
        std::lock_guard lk(now_mu);
        return now;
    });
    auto advance = [&](seconds d) {
        std::lock_guard lk(now_mu);
        now += d;
    };
    r.park_and_wedge();
    r.suppressed_repushes(2); // the count budget is NOT spent: age is the binding bound

    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    REQUIRE(r.f.engine->spark_armed_rule_count() == 1);
    r.require_generation_held();
    CHECK(r.f.engine->valve_forced_reapplies() == 0);

    advance(yuzu::agent::kWedgeSuppressMaxAge - seconds{1});
    const auto epoch_before = r.runtime().application_fence_for_test();
    // Recovered, one second young: still a Suppress. Not suppressed_repush(): that helper
    // expects the hung claim and runs a tick, and a tick would record the recovery and ack.
    r.push();
    CHECK(r.runtime().application_fence_for_test() == epoch_before); // no new application
    CHECK(r.f.engine->valve_forced_reapplies() == 0);
    r.require_generation_held();

    advance(seconds{1} + over);
    // The age force itself does not depend on the host; only the inline acknowledgement does
    // (#4415 skips a HEALTHY rule, and this Service rule reads Unknown on a host with no system
    // bus, where it is rebuilt instead). So the host-independent assertions always run and the
    // skip-dependent ones run only when the verdict is known. Never SKIP the whole case.
    auto& rt = r.runtime();     // once, outside the poll
    bool verdict_known = false; // read ONCE, from the status the poll accepted
    REQUIRE(yuzu::test::spin_until(
        [&] {
            const auto st = rt.status_for_rule("r1");
            if (!st.has_value() || !(st->last_compliant.has_value() || st->in_unknown))
                return false;
            verdict_known = !st->in_unknown;
            return true;
        },
        std::chrono::seconds(30)));
    r.push(); // at (or past) the bound: a forced Reapply, a fresh application
    CHECK(r.runtime().application_fence_for_test().first == epoch_before.first + 1);
    CHECK(r.f.engine->valve_forced_reapplies() == 1);
    if (verdict_known) {
        const auto s = r.f.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0);
        CHECK(s->pending == 0);
        CHECK(r.f.engine->policy_generation() == kHeldGeneration5459); // acknowledged on the push
        r.check_live_correct_subscription(/*expected_watch_calls=*/1); // the ORIGINAL arm, kept
    }
}

// FU-10 (AC-16, a flip precondition). The per-type mechanism lock is why a Service-type sibling
// cannot arm while one Service watch() is parked, and it is why the forced Reapply the safety
// valve buys used to cost a healthy same-type sibling: its teardown and its re-arm queued behind
// the hung call, the re-arm expired CongestionExpired, and every later push was a Reapply for the
// length of the hang. Rewritten for #4415: the Reapply skips the healthy sibling, so none of that
// happens. The Registry sibling in [5459held] is on its OWN mechanism; this test keeps the sibling
// on the SAME one, which is where the old cost was visible.
TEST_CASE("#5459 FU-10 (AC-16): the forced Reapply during a hung same-type watch() leaves a "
          "healthy same-type sibling alone (#4415 skip): nothing queues behind the hung call, "
          "nothing expires, the generation stays held, and the late success alone acknowledges it",
          "[spark][guardian][reconcile][liveness][5459][5459fu10]") {
    using namespace std::chrono_literals;
    LateFailureRig5459 r{kHeldGeneration5459, /*with_sibling=*/false, /*same_type_sibling=*/true};
    // Declared after `r` so it destructs first: the re-armable park gate is open on every exit path.
    struct ReleaseParkOnExit {
        FakeServiceMechanism& m;
        ~ReleaseParkOnExit() { m.release_park_all(); }
    } release_park{*r.f.mechanism};

    r.park_and_wedge(); // `key` = the hung rule's key, `sibling_key` = the committed same-type one
    auto& m = *r.f.mechanism;
    auto& rt = r.runtime(); // once, outside every poll (runtime() holds a REQUIRE)
    const std::string hung_key = r.key;
    const std::string sib_key = r.sibling_key;
    REQUIRE(r.f.engine->spark_armed_rule_count() == 1); // the sibling is live: the premise
    REQUIRE(m.watch_call_count() == 2);

    // The valve's budget is spent by identical retained-wedge pushes, none of which touches the
    // healthy sibling.
    r.suppressed_repushes(static_cast<int>(yuzu::agent::kWedgeSuppressMaxDecisions));
    CHECK(m.watch_call_count() == 2);
    CHECK(m.unwatch_completed_count() == 0);
    CHECK(r.f.engine->spark_armed_rule_count() == 1);

    // The forced Reapply: a fresh application (the detach epoch moves) whose full_sync detach
    // is scoped to rules the push omits, so the healthy sibling is neither withdrawn nor rebuilt.
    // The sibling is whichever of r1/r3 is committed (the other is the hung one).
    r.require_rule_has_known_verdict(rt.status_for_rule("r1").has_value() ? "r1" : "r3");
    const auto epoch_before = rt.application_fence_for_test().first;
    r.push();
    CHECK(rt.application_fence_for_test().first == epoch_before + 1);
    CHECK(r.f.engine->spark_armed_rule_count() == 1); // the sibling's detection never goes off
    CHECK(rt.claim_queue_depth_for_test(sib_key) == 0); // no pending disarm, no queued re-arm
    CHECK(rt.claim_queue_depth_for_test(hung_key) == 1); // the very same hung claim, re-observed
    CHECK(rt.active_backend_op_workers() == 1);          // only the hung call: no disarm worker blocked behind it
    // A bounded number of maintenance ticks (a count, not a wait) changes nothing: no teardown
    // reaches the mechanism and no replacement watch() starts.
    for (int i = 0; i < 20; ++i)
        r.f.engine->journal_maintenance_tick();
    CHECK(m.unwatch_completed_count() == 0);
    CHECK(m.watch_call_count() == 2);
    CHECK(m.watched_snapshot() == std::set<std::string>{sib_key});
    CHECK(r.f.engine->spark_armed_rule_count() == 1);
    // Nothing is queued to age out, so no claim can expire CongestionExpired (a synthetic clock,
    // never a sleep).
    CHECK(rt.expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 600s) == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->ack_pending_count_for_test() == 0;
        },
        10s));
    {
        const auto s = r.f.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1); // the wedge alone (it was 2 with the sibling's expired re-arm)
    }
    r.require_generation_held(); // in memory and on disk

    // The next push is a Suppress again (the valve's budget is back to zero), not the Reapply
    // every later push used to be while the sibling's expired re-arm kept the application
    // counting two failures against one retained wedge.
    r.suppressed_repush();
    CHECK(m.watch_call_count() == 2);
    CHECK(m.unwatch_completed_count() == 0);

    // Release the hang. The hung arm's late success is adopted, the sibling was never withdrawn,
    // so the held generation is acknowledged by maintenance alone: no re-push is owed.
    m.release_hang();
    r.await_late_result_landed();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->spark_armed_rule_count() == 2 && m.watching_count() == 2;
        },
        kRecoveryWindow5459));
    CHECK(m.watch_call_count() == 2); // the hung rule adopted its ORIGINAL arm; no replacement
    CHECK(m.unwatch_completed_count() == 0);
    CHECK(m.watched_snapshot() == std::set<std::string>{hung_key, sib_key});
    r.require_acknowledged_after_arm();
}

// FU-11 (a flip precondition). A subscription armed LATE (a wedged arm whose late success is
// adopted) must stay live across the next identical push and the following acknowledgment.
// [5459control] and the last phase of [5459held] pin adoption followed by the acknowledgment with
// no push in between, and [5459valve] pins the push when the valve budget is already spent. What
// they leave open, and this test pins: (1) the identical push that lands in the window between the
// adoption and the next heartbeat tick, with the valve budget UNSPENT; (2) the identical push
// that arrives AFTER the acknowledgment (the server may still send one).
TEST_CASE("#5459 FU-11: a subscription armed late stays live across the next identical push and "
          "the following acknowledgment; a re-push after the acknowledgment leaves it alone "
          "(#4415 skip): still exactly one live subscription, generation still acknowledged",
          "[spark][guardian][reconcile][liveness][5459][5459fu11]") {
    using namespace std::chrono_literals;
    LateFailureRig5459 r;
    r.park_and_wedge();
    r.suppressed_repushes(2); // budget NOT spent: a handful of the kWedgeSuppressMaxDecisions
    auto& m = *r.f.mechanism;
    auto& rt = r.runtime(); // once, outside every poll

    // The hung arm's late success is adopted. NO maintenance tick runs after it, so the ledger
    // still holds the entry as adopted-but-uncleared (the generation is not yet acknowledged).
    m.release_hang();
    r.await_late_result_landed();
    REQUIRE(r.f.engine->spark_armed_rule_count() == 1);
    REQUIRE(m.watch_call_count() == 1);
    REQUIRE(m.unwatch_completed_count() == 0);
    r.require_generation_held();

    // The next identical push: adopted-but-uncleared is outstanding work, so with budget left it
    // is SUPPRESSED, not a teardown. The same application survives (failed 1, nothing pending),
    // the subscription is never withdrawn and no second watch() is made.
    r.push();
    {
        const auto s = r.f.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1); // a Reapply would have begun a new application (failed 0)
    }
    CHECK(m.watch_call_count() == 1);
    CHECK(m.unwatch_completed_count() == 0);
    CHECK(r.f.engine->spark_armed_rule_count() == 1);
    CHECK(m.watched_snapshot() == std::set<std::string>{r.key});
    r.require_generation_held();

    // The following ticks clear the adopted entry and acknowledge, on the ORIGINAL subscription.
    REQUIRE(r.recovers_by_maintenance_only());
    r.check_live_correct_subscription(/*expected_watch_calls=*/1);
    r.require_acknowledged_after_arm();
    CHECK(m.unwatch_completed_count() == 0);

    // After the acknowledgment an identical push can still arrive. Nothing is outstanding, so it
    // is a real Reapply (decide_retry's empty-pending case), but the rule is healthy, committed
    // and unchanged, so #4415's skip leaves it alone: it used to be torn down and re-armed once.
    // The end state is the invariant: one live subscription for the right key (not two), the
    // ORIGINAL watch() still the only one, and the generation still acknowledged and durably stored.
    r.require_rule_has_known_verdict("r1");
    const auto epoch_before = rt.application_fence_for_test().first;
    r.push();
    CHECK(rt.application_fence_for_test().first == epoch_before + 1); // a real Reapply, not a Suppress
    CHECK(r.f.engine->policy_generation() == kHeldGeneration5459); // the push itself never regresses it
    for (int i = 0; i < 20; ++i)
        r.f.engine->journal_maintenance_tick(); // a count, not a wait: nothing is left to settle
    r.check_live_correct_subscription(/*expected_watch_calls=*/1);
    CHECK(m.unwatch_completed_count() == 0);
    CHECK(rt.active_backend_op_workers() == 0);
    CHECK(r.f.engine->spark_armed_rule_count() == 1);
    CHECK(m.watching_count() == 1);
    CHECK(r.f.engine->policy_generation() == kHeldGeneration5459);
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kHeldGeneration5459);
}

TEST_CASE("#5459 valve spent, then the KV store fails mid-push: every push is a real Reapply "
          "that is refused while the fault lasts (the sibling stays armed and untouched, the "
          "generation stays held in memory, and on disk up to the fault), and once the store is "
          "back the next push applies and only then acknowledges",
          "[spark][guardian][reconcile][5459][5459kv]") {
    using namespace std::chrono_literals;
    // Rewritten for #4415. Before it, the forced Reapply's full_sync tore every spark rule down
    // BEFORE its first rule persist failed, so a refused push left the whole set unarmed until
    // the store came back. The detach is now scoped to rules the push omits, and the persist
    // refusal returns before any per-rule reconcile, so the armed set simply stays as it was.
    //
    // r1 hangs (Service); r2 is a sibling on its own mechanism, so a teardown is observable as an
    // armed count that drops.
    LateFailureRig5459 r{kHeldGeneration5459, /*with_sibling=*/true};
    r.park_and_wedge();
    auto& sib = *r.f.sibling_mechanism;
    REQUIRE(r.f.engine->spark_armed_rule_count() == 1); // r2 only; r1 is the hung arm
    r.suppressed_repushes(static_cast<int>(yuzu::agent::kWedgeSuppressMaxDecisions)); // budget spent

    // Before the fault the generation is held both in memory and on disk (a real, readable
    // store: this is the only point at which the on-disk half is meaningful).
    r.require_generation_held();

    // The store fails. The next identical push is the valve's forced Reapply: its rule persist
    // fails and the push is refused.
    drop_kv_store_table_for_test(r.f.db_.path);
    const auto fault_push = [&] {
        return yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine, r.push_bytes);
    };
    for (int i = 0; i < 3; ++i) {
        // i == 0 is the forced Reapply; i > 0 is a Reapply because the failed application
        // latched a failure. Either way the push is NOT suppressed, and either way it is refused
        // before it reconciles anything: the sibling is neither withdrawn nor rebuilt.
        const auto dr = fault_push();
        CHECK(dr.exit_code != 0);
        CHECK(r.f.engine->spark_armed_rule_count() == 1);
        CHECK(sib.watching_count() == 1);
        CHECK(sib.unwatch_completed_count() == 0);
        CHECK(sib.watch_call_count() == 1);
        r.f.engine->journal_maintenance_tick();
        CHECK(r.f.engine->policy_generation() == 0); // held in memory (never published)
    }
    // The recreated table is empty, so nothing about the durable value can be read back here;
    // the on-disk half was asserted before the fault, and the acknowledged-and-persisted
    // generation is asserted after recovery below.
    recreate_kv_store_table_for_test(r.f.db_.path);

    // The store is healthy: the next push is applied in full. r1 re-observes its still-hung
    // claim. r2 is deliberately not asserted on from here: off Windows its Registry read is
    // Unknown, which the skip never treats as healthy, so whether it is rebuilt is a property of
    // the host, not of this case. Nothing is acknowledged until every rule is live.
    r.push();
    // Drain BEFORE the hung arm returns, so the ledger retains the re-observed wedge (a wedge
    // first drained after its late success was adopted is the documented one-avoidable-Reapply
    // limit, not what this case is about).
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->ack_pending_count_for_test() == 0 && sib.watching_count() == 1;
        },
        10s));
    r.require_generation_held();
    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->spark_armed_rule_count() == 2 && r.f.mechanism->watching_count() == 1;
        },
        kRecoveryWindow5459));
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(sib.watching_count() == 1);
    r.require_acknowledged_after_arm();
}

// Sub-class 3 of #5459 (the drain-to-persist gap), restated for option D. Under the waiver, a
// drain observed the wedge "eligible", acknowledged the generation, and a completion that landed
// between that observation and the persist stranded the rule. There is no waiver now: once a
// drain has retained a wedge, can_advance() is false whether or not the claim has since popped,
// so a pop between the retaining drain and the next tick changes nothing about acknowledgement.
// Closed by construction, not by timing.
TEST_CASE("#5459 sub-class 3: a pop between the drain that retained a wedge and the next tick "
          "changes nothing, because can_advance() is false either way",
          "[spark][guardian][reconcile][5459][5459subclass3]") {
    LateFailureRig5459 r;
    r.park_and_wedge(); // the drain retained the wedge; the generation is held
    // Land the late failure with NO tick in between (the exact window the waiver lost).
    r.f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    r.require_generation_held();      // checked before ANY further tick has observed the pop
    r.require_unarmed_and_still_held_after_failure(); // and after a bounded run of them
    r.repush_rearms_then_acknowledges(/*expected_watch_calls=*/2);
}

// OPTION D PROBE, NOT PART OF THE REGRESSION SET (hence no [5459] tag). Q1: after the late
// failure has popped the claim, does a FRESH re-attach - a server re-push, which is the one
// event a held generation keeps producing - take the normal arm path and arm the rule? Under D
// it is the recovery owner, so this stays as the minimal statement of that fact, for both a
// same-generation re-push and a distinct next generation.
TEST_CASE("#5459 option D probe (NOT part of the regression set): after the late failure, a "
          "server re-push re-arms the rule",
          "[spark][guardian][reconcile][5459probe]") {
    SECTION("the same generation (what a still-held generation re-pushes)") {
        LateFailureRig5459 r;
        r.park_and_wedge();
        r.f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
        r.f.mechanism->release_hang();
        r.await_late_result_landed();
        r.require_unarmed_and_still_held_after_failure(); // nothing re-arms by itself

        r.push();
        REQUIRE(r.recovers_by_maintenance_only());
        r.check_live_correct_subscription(/*expected_watch_calls=*/2);
        r.require_acknowledged_after_arm();
    }
    SECTION("the next generation (a distinct generation arriving)") {
        LateFailureRig5459 r;
        r.park_and_wedge();
        r.f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
        r.f.mechanism->release_hang();
        r.await_late_result_landed();
        r.require_unarmed_and_still_held_after_failure();

        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        p.set_policy_generation(6);
        *p.add_rules() = make_service_rule("r1");
        const auto dr =
            yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine, p.SerializeAsString());
        REQUIRE(dr.exit_code == 0);
        REQUIRE(r.recovers_by_maintenance_only());
        r.check_live_correct_subscription(/*expected_watch_calls=*/2);
        // The new generation is acknowledged by the NEXT drain after its arm commits.
        r.require_acknowledged_after_arm(6);
    }
}

// #5551 gap 1: stop() while a wedge is retained and its parked arm has NOT been released.
// The sibling above (#2233 item 3, "a hung watch() no longer wedges apply_rules() or stop()")
// stops with an arm that is parked but not yet expired, so no wedge is ever retained and nothing
// is asserted about the ledger, the generation, a tick or a push after stop. Here the ledger holds
// a retained, outstanding Wedged receipt when stop() runs, so what is pinned is: stop() RETURNS
// with the arm still parked; the ledger is retired (nothing left to acknowledge); the generation
// stays held in memory and on disk; a tick and a push are refused (a push with exit code 3); and
// the late success, once released, is torn down and never adopted. Both stop() calls go through
// must_return_within, which ends the process with a named message on a hang instead of unwinding
// into the owner's destructor, which blocks in the same call. The parked arm is deliberately NOT
// released on a timeout: the property is that stop() returns while it is still parked.
TEST_CASE("#5551 stop() with a retained, unreleased wedge: the ledger is retired, the generation "
          "stays held, a tick and a push are refused, and the late success is torn down, not "
          "adopted",
          "[spark][guardian][reconcile][ack][5459][5551][5551stop]") {
    // A red here means a stop wedge: must_return_within calls hard_exit(3) on a timeout, which
    // ends the whole shard process, not just this case.
    using namespace std::chrono_literals;
    // The bound is the property under test, not a tuned figure: stop() must come back at all.
    // must_return_within applies no scaling, so the sanitizer stretch is applied here.
    const std::chrono::seconds stop_bound{30 * yuzu::test::kSpinScale};

    LateFailureRig5459 r;
    r.park_and_wedge();
    auto& rt = r.runtime(); // once, on the case thread (runtime() holds a REQUIRE)
    auto& engine = *r.f.engine;
    auto& mech = *r.f.mechanism;

    // The pre-state that makes the post-stop assertions non-vacuous: the wedge is a retained,
    // outstanding failure and its claim is still queued behind the parked watch().
    REQUIRE(engine.ack_failed_receipt_count_for_test() == 1);
    REQUIRE(rt.claim_queue_depth_for_test(r.key) == 1);
    REQUIRE(mech.watch_call_count() == 1);
    REQUIRE(mech.unwatch_completed_count() == 0);
    r.require_generation_held();

    yuzu::test::must_return_within(stop_bound, "#5551 GuardianEngine::stop() with a retained wedge",
                                   [&] { engine.stop(); });

    // The arm is STILL parked: stop() did not wait for it and did not release it.
    const auto require_stopped_state = [&] {
        CHECK(engine.ack_failed_receipt_count_for_test() == 0); // retired, not merely drained
        CHECK(engine.ack_pending_count_for_test() == 0);
        r.require_generation_held();
        // A tick after stop leaves the retired ledger empty and the generation held. This does
        // NOT pin the stopped_ guard in journal_maintenance_tick: retire() already emptied the
        // ledger, so the tick has nothing to acknowledge with or without that guard. The stopped
        // check is pinned for apply_rules only (the refused push below).
        engine.journal_maintenance_tick();
        r.require_generation_held();
        // A push after stop is refused, and refused as exit code 3 (not merely nonzero).
        const auto dr =
            yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, r.push_bytes);
        CHECK(dr.exit_code == 3);
        CHECK(mech.watch_call_count() == 1); // nothing reached the backend
        CHECK(engine.spark_armed_rule_count() == 0);
    };
    require_stopped_state();
    // Still parked: the late success has not landed.
    REQUIRE(rt.claim_queue_depth_for_test(r.key) == 1);

    // stop() has no early return on an already-stopped engine; a second call also returns and
    // the same state holds. Never bare on the case thread.
    yuzu::test::must_return_within(stop_bound,
                                   "#5551 second GuardianEngine::stop() with a retained wedge",
                                   [&] { engine.stop(); });
    require_stopped_state();
    REQUIRE(rt.claim_queue_depth_for_test(r.key) == 1);

    // Release the parked arm. The late success lands after stop: it is torn down by the
    // compensating disarm, never adopted into a live subscription. The order matters: wait for
    // the worker and the claim to finish BEFORE the zero-watcher check, otherwise a zero that was
    // already true while the arm was parked passes vacuously.
    mech.release_hang();
    r.await_late_result_landed();
    REQUIRE(yuzu::test::spin_until([&] { return mech.watching_count() == 0; }, 10s));
    CHECK(engine.spark_armed_rule_count() == 0);
    CHECK(mech.watching_count() == 0);
    CHECK(mech.watch_call_count() == 1);
    CHECK(mech.unwatch_completed_count() == 1); // the late subscription WAS made, then disarmed
    CHECK(rt.claim_queue_depth_for_test(r.key) == 0);
    r.require_generation_held();
}

namespace {

// Deliberate local copy (a second user exists in test_device_ci_sync.cpp); promote to
// test_helpers.hpp when a third appears.
std::size_t count_of(const std::string& haystack, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = haystack.find(needle); at != std::string::npos;
         at = haystack.find(needle, at + needle.size()))
        ++n;
    return n;
}

/// #5551 gap 2, the shared setup: a wedge is parked, expired and retained; the late success lands
/// and is ADOPTED (a live subscription), and NO tick has run, so the ledger still holds the
/// retained receipt and the generation is held at 0.
void land_adopted_success_before_any_tick_5551(LateFailureRig5459& r) {
    r.park_and_wedge();
    r.f.mechanism->release_hang();
    r.await_late_result_landed();
    REQUIRE(r.f.engine->ack_failed_receipt_count_for_test() == 1);
    REQUIRE(r.has_live_subscription());
}

/// The veto proof: the one generation key refuses a write, an unrelated key (a different plugin
/// namespace, so the guardian namespace gains no stray key) does not. Neither is the tick's own
/// persist; together they show the veto is scoped to the generation key.
void install_generation_veto_5551(LateFailureRig5459& r) {
    veto_generation_writes_for_test(r.f.db_.path);
    REQUIRE_FALSE(r.f.kv->set("__guardian__", "meta:policy_generation", "999"));
    REQUIRE(r.f.kv->set("yuzu_test_probe", "k", "1"));
}

/// ONE tick under the veto, then the state the failed persist must leave: the recovery scan ran
/// (retained receipt gone, nothing pending, no failed arm), so the tick reached the persist; the
/// generation is held in memory and on disk (the durable value is compared with the one recorded
/// before the veto), and the rule stays armed with no teardown.
void require_held_after_failed_persist_5551(LateFailureRig5459& r,
                                            const std::optional<std::uint64_t>& durable_before) {
    r.f.engine->journal_maintenance_tick();
    REQUIRE(r.f.engine->ack_failed_receipt_count_for_test() == 0);
    REQUIRE(r.f.engine->ack_pending_count_for_test() == 0);
    const auto stats = r.f.engine->arm_stats();
    REQUIRE(stats.has_value());
    REQUIRE(stats->failed == 0);
    CHECK(r.f.engine->policy_generation() == 0);
    CHECK(r.persisted_generation() == durable_before);
    CHECK(r.has_live_subscription());
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
    CHECK(r.f.mechanism->watched_snapshot() == std::set<std::string>{r.key});
}

} // namespace

// #5551 gap 2: the tick's persist FAILS at the Recovered-to-ack step. A wedged arm is retained,
// its late success lands and is adopted, and the next tick's recovery scan resolves the receipt
// (so can_advance() is true) and then tries to persist generation 5. A vetoed write must leave the
// generation HELD at 0 (memory and disk), must not tear the adopted rule down, must keep retrying
// on every tick, and must acknowledge on the FIRST tick after the store heals, then stay put. A
// delete-the-table fault cannot stand in: it would fail the journal persist first. The veto is a
// pair of triggers scoped to the one generation key. The tick-after-heal assertion is "the first
// tick acknowledges and nothing changes afterwards", not "exactly one physical write": a stable
// generation does not prove the write count.
TEST_CASE("#5551 a persist failure at the Recovered-to-ack tick holds the generation without a "
          "teardown, and the first tick after the store heals acknowledges",
          "[spark][guardian][reconcile][ack][5459][5551][5551persist]") {
    LateFailureRig5459 r;
    land_adopted_success_before_any_tick_5551(r);
    const auto durable_before = r.persisted_generation();
    install_generation_veto_5551(r);

    require_held_after_failed_persist_5551(r, durable_before); // ONE tick, then the held state
    for (int i = 0; i < 5; ++i) { // still failing, still held
        INFO("tick under the veto " << i);
        require_held_after_failed_persist_5551(r, durable_before);
    }

    allow_generation_writes_for_test(r.f.db_.path);
    r.f.engine->journal_maintenance_tick(); // the FIRST tick after the heal acknowledges
    CHECK(r.f.engine->policy_generation() == kHeldGeneration5459);
    CHECK(r.persisted_generation() == std::optional<std::uint64_t>{kHeldGeneration5459});
    for (int i = 0; i < 5; ++i) {
        INFO("tick after the heal " << i);
        r.f.engine->journal_maintenance_tick();
        CHECK(r.f.engine->policy_generation() == kHeldGeneration5459);
        CHECK(r.persisted_generation() == std::optional<std::uint64_t>{kHeldGeneration5459});
    }
    CHECK(r.has_live_subscription());
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
}

// #5551 gap 2, supplemental: an identical server re-push BETWEEN the failed persist and the retry.
// This case RECORDS what the code does; it does not presuppose it. The push is a real Reapply (the
// application fence's detach epoch advances), the healthy rule is skipped rather than torn down
// and re-armed (#4415: one watch, no unwatch), the held generation does not move in memory or on
// disk while the veto stands, and once the veto lifts a further push acknowledges and persists it.
// This case SKIPs in exactly one condition: require_rule_has_known_verdict() finds the rule's
// status in_unknown (a host with no system bus reads the Service rule Unknown), where the rule is
// deliberately rebuilt and the recorded behaviour would not apply. On every other host it runs.
TEST_CASE("#5551 an identical push between the failed persist and the retry: recorded behaviour",
          "[spark][guardian][reconcile][ack][5459][5551][5551persist2]") {
    LateFailureRig5459 r;
    land_adopted_success_before_any_tick_5551(r);
    r.require_rule_has_known_verdict("r1"); // SKIPs on a host with no system bus
    const auto durable_before = r.persisted_generation();
    install_generation_veto_5551(r);
    require_held_after_failed_persist_5551(r, durable_before);

    const auto fence_before = r.runtime().application_fence_for_test();
    r.push();
    // A real Reapply: the full_sync detach bumped the detach epoch exactly once.
    CHECK(r.runtime().application_fence_for_test().first == fence_before.first + 1);
    // The healthy rule is skipped, not torn down and re-armed.
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
    CHECK(r.has_live_subscription());
    // The held generation did not move, in memory or durably, while the store refuses it.
    CHECK(r.f.engine->policy_generation() == 0);
    CHECK(r.persisted_generation() == durable_before);

    allow_generation_writes_for_test(r.f.db_.path);
    r.push();
    CHECK(r.f.engine->policy_generation() == kHeldGeneration5459);
    CHECK(r.persisted_generation() == std::optional<std::uint64_t>{kHeldGeneration5459});
    CHECK(r.f.mechanism->watch_call_count() == 1);
    CHECK(r.f.mechanism->unwatch_completed_count() == 0);
}

// #5551 gap 2: the warning the tick logs when the persist fails. Every assertion above reads
// engine state, which a deleted spdlog::warn leaves untouched. A LogCapture swap does not reach
// code in a separate shared library on every toolchain (test_log_capture.hpp, #3355), so the
// assertion is guarded by an in-band probe: the proof-of-veto write inside the engine's own
// KvStore logs `KvStore::set step failed` through the same library, and if that is absent from the
// capture the capture cannot see the agent library and the case SKIPs rather than passing
// vacuously. This case SKIPs in exactly one condition: the capture holds no `KvStore::set step
// failed` line after the tick under the veto. Where the probe is present, the tick's own wording
// must be there exactly once.
// The rig is destroyed before the capture stops, so no worker logs through it afterwards.
TEST_CASE("#5551 the tick's persist-failure warning is logged once",
          "[spark][guardian][reconcile][ack][5459][5551][5551persistlog]") {
    yuzu::test::LogCapture cap;
    {
        LateFailureRig5459 r;
        land_adopted_success_before_any_tick_5551(r);
        const auto durable_before = r.persisted_generation();
        install_generation_veto_5551(r);
        require_held_after_failed_persist_5551(r, durable_before); // exactly ONE tick under the veto
    }
    cap.stop();
    const std::string logged = cap.text();
    if (count_of(logged, "KvStore::set step failed") == 0)
        SKIP("the log capture does not reach the agent library's spdlog registry on this toolchain "
             "(#3355): the KvStore::set failure probe is absent");
    CHECK(count_of(logged, "from the ack-drain tick (kv write returned false)") == 1);
}

// #5550 [5550engineseam] (engine level): the same instant as the ledger-level [5550seam] cases, through the real tick. The
// runtime's one-shot receipt-read hook (set_receipt_read_hook_for_test) fires after the FIRST
// receipt read of the tick's ledger drain (the recovery scan's receipt_recovery_status) and
// before whatever the drain does next; the hook lands the parked arm's late SUCCESS there (it
// releases the hang and waits until the worker has adopted the rule and popped the claim). The
// tick therefore decided on the PRE-landing state: the generation did not advance, the retained
// receipt is stale by design, and the rule is live. A ledger that split the classification into two
// reads would see "not recovered" and then "not wedged" and record a failure for a healthy adopted
// rule; the next tick would never acknowledge. Here the next tick reads Recovered and acknowledges
// generation 5, in memory and on disk.
//
// The hook runs on the case thread, INSIDE the tick, so it runs under the engine's mtx_ with
// registry_mu_ already released. It calls only the mechanism's release and non-receipt runtime
// accessors (active_backend_op_workers, claim_queue_depth_for_test), never the ledger, the engine or
// a receipt accessor. That is safe only if no runtime worker takes mtx_ (the Spark row's clause (4):
// a worker mtx_ take aborts a debug or sanitizer build), which this case therefore also exercises.
// It depends on neither the #4415 skip nor a system bus (nothing is pushed). It proves the engine
// tolerates a landing at this instant, not how often production lands there.
namespace {

/// State the engine-level receipt-read hook writes. Declared BEFORE the rig so it outlives every
/// callback (the hook is stored in the runtime, which the rig owns).
struct EngineSeamProbe5550 {
    std::atomic<bool> fired{false};
    std::atomic<bool> landed_ok{false};
    std::atomic<int> site{-1};
};

const char* engine_seam_site_name_5550(int site) {
    using Site = yuzu::agent::GuardianSparkRuntime::ReceiptReadSite;
    switch (site) {
    case static_cast<int>(Site::RecoveryStatus): return "RecoveryStatus";
    case static_cast<int>(Site::Recovered): return "Recovered";
    case static_cast<int>(Site::Status): return "Status";
    case static_cast<int>(Site::StatusWedgeAware): return "StatusWedgeAware";
    default: return "none";
    }
}

} // namespace

TEST_CASE("#5550 the tick reads a retained wedge once: a late success adopted right after the "
          "tick's first receipt read is acknowledged by the NEXT tick, not recorded as a failure",
          "[spark][guardian][reconcile][ack][5459][5550][5550engineseam]") {
    using namespace std::chrono_literals;
    using Site = yuzu::agent::GuardianSparkRuntime::ReceiptReadSite;
    EngineSeamProbe5550 probe;

    LateFailureRig5459 r;
    r.park_and_wedge();
    auto& rt = r.runtime(); // once, on the case thread (runtime() holds a REQUIRE)
    auto& engine = *r.f.engine;
    auto& mech = *r.f.mechanism;
    // Declared after the rig, so it runs first on every exit path: an unfired hook must never run
    // against dead locals. It uses the pointer taken above, never r.runtime() (a REQUIRE must not
    // throw from a destructor during unwind).
    auto* const rt_ptr = &rt;
    const yuzu::test::ScopeExit clear_hook{[rt_ptr] { rt_ptr->set_receipt_read_hook_for_test({}); }};

    // Pre-state, every line true BEFORE the landing (this is what makes the snapshot below
    // non-vacuous): one retained outstanding failure, no live subscription yet, the generation held.
    REQUIRE(engine.ack_failed_receipt_count_for_test() == 1);
    REQUIRE_FALSE(r.has_live_subscription());
    REQUIRE(mech.watch_call_count() == 1);
    REQUIRE(mech.unwatch_completed_count() == 0);
    r.require_generation_held();
    const auto durable_before = r.persisted_generation();

    // ARM LAST: after every setup line, so nothing between here and the tick can consume the hook.
    rt.set_receipt_read_hook_for_test([&probe, rt_ptr, &mech, &key = r.key](Site s) {
        probe.site.store(static_cast<int>(s));
        probe.fired.store(true);
        mech.release_hang();
        probe.landed_ok.store(yuzu::test::spin_until(
            [&] {
                return rt_ptr->active_backend_op_workers() == 0 &&
                       rt_ptr->claim_queue_depth_for_test(key) == 0;
            },
            10s));
    });
    yuzu::test::must_return_within(30s * yuzu::test::kSpinScale,
                                   "#5550 engine seam: journal_maintenance_tick() with a landing under the hook",
                                   [&] { engine.journal_maintenance_tick(); });
    std::fprintf(stderr, "[5550engineseam] fired=%d landed_ok=%d site=%s\n",
                 probe.fired.load() ? 1 : 0, probe.landed_ok.load() ? 1 : 0,
                 engine_seam_site_name_5550(probe.site.load()));
    REQUIRE(probe.fired.load());
    REQUIRE(probe.landed_ok.load());

    // The snapshot BEFORE any repair: the tick decided on the pre-landing state.
    CHECK(probe.site.load() == static_cast<int>(Site::RecoveryStatus));
    CHECK(engine.policy_generation() == 0);                // did not advance
    CHECK(r.persisted_generation() == durable_before);     // nor on disk
    CHECK(engine.ack_failed_receipt_count_for_test() == 1); // stale by design
    CHECK(r.has_live_subscription());                      // the late success IS adopted
    CHECK(mech.watch_call_count() == 1);
    CHECK(mech.unwatch_completed_count() == 0);

    // One more tick, no hook: the receipt now reads Recovered and the held generation is acknowledged
    // and durably stored, with the one original subscription still live.
    engine.journal_maintenance_tick();
    CHECK(engine.policy_generation() == kHeldGeneration5459);
    CHECK(r.persisted_generation() == std::optional<std::uint64_t>{kHeldGeneration5459});
    CHECK(engine.ack_failed_receipt_count_for_test() == 0);
    CHECK(r.has_live_subscription());
    CHECK(mech.watch_call_count() == 1);
    CHECK(mech.unwatch_completed_count() == 0);

    // And it stays put.
    for (int i = 0; i < 5; ++i) {
        INFO("tick after the acknowledgement " << i);
        engine.journal_maintenance_tick();
    }
    CHECK(engine.policy_generation() == kHeldGeneration5459);
    CHECK(r.persisted_generation() == std::optional<std::uint64_t>{kHeldGeneration5459});
    CHECK(engine.ack_failed_receipt_count_for_test() == 0);
    CHECK(r.has_live_subscription());
    CHECK(mech.watch_call_count() == 1);
    CHECK(mech.unwatch_completed_count() == 0);
}

// #5550 [5550engine] (engine level, real threads): the issue's AC1 at engine level. A heartbeat
// actor drives journal_maintenance_tick() (and, for an adopted success, identical pushes) while a
// releaser actor lands the parked arm's late outcome through the real completion worker. Only the
// heartbeat touches the engine while the actors run; the case thread builds the pre-state before
// any thread starts and reads the actors' records after both joins. No Catch2 macro runs on an
// actor, and the only waits are condition polls (yuzu::test::spin_until, which sleeps 1 ms per
// poll). This is the real lock topology (the heartbeat takes mtx_ then registry_mu_, the
// releaser and the completion worker take registry_mu_ only; a worker that took mtx_ would abort a
// debug or sanitizer build) and a body for the ThreadSanitizer run.
//
// PACING. The landing is paced against the heartbeat by a handshake, not by chance. The heartbeat
// runs kWarmupRounds ordinary rounds (tick, and for an adopted success an identical push, all
// Suppressed or settled, so the actors really run concurrently against the parked outcome), then
// ARMS the runtime's one-shot receipt-read hook as the last thing before the operation that must
// land and calls that operation: a tick ((a) tick, (b)) or an identical push ((a) push). The first
// receipt read of that operation consumes the hook. The hook body runs on the heartbeat thread,
// under the engine's mtx_, with registry_mu_ already released; it only publishes `hook_reached`
// and spins until the RELEASER thread has landed the outcome (release the hang, wait for the
// completion worker to adopt it and pop the claim). So the outcome lands after the operation's
// first receipt read and before its second, in every run, through real threads. The hook body
// calls no receipt accessor, the ledger or the engine, and takes no lock of its own. After the
// landing round the heartbeat runs two more rounds, then takes the pre-repair snapshot.
//
// What it states, exactly. The per-observation invariant after every operation is checked in
// the heartbeat: (a) a generation is never acknowledged without a live subscription, and a
// retained wedge receipt never leaves the ledger without the generation being acknowledged (the
// stale-by-design state between the landing and the next tick); (b) the generation never moves
// and nothing goes live. It proves the engine tolerates a landing at that instant under real
// threads, not how often production lands there ([5550engineseam] states the same instant
// without threads; the ledger-level [5550seam] cases state it per accessor). Scenario (b) is
// followed by ONE serial recovery push from the case thread (the heartbeat never pushes in (b):
// after the pop an identical push is a real Reapply whose outcome depends on timing and on the
// host).
namespace {

struct EngineRaceShared5550 {
    std::atomic<bool> abort{false};
    std::atomic<bool> heart_done{false};
    std::atomic<bool> hook_reached{false};
    std::atomic<bool> hook_timed_out{false};
    std::atomic<bool> landed{false};
    std::atomic<bool> land_timed_out{false};
    std::atomic<int> site{-1};
};

/// Owned by the heartbeat while it runs; read by the case thread only after the join.
struct EngineRaceRecord5550 {
    std::uint64_t rounds = 0;
    std::uint64_t landing_round = 0; // the round whose operation carried the landing
    // What the landing operation itself left behind, read immediately after it returned (before
    // any further operation): it decided on the PRE-landing state, so it did not advance.
    bool landing_obs_taken = false;
    std::uint64_t landing_generation = ~std::uint64_t{0};
    std::size_t landing_retained = ~std::size_t{0};
    bool landing_live = false;
    std::uint64_t violations = 0;
    std::vector<int> exit_codes; // every identical push the heartbeat made ((a) only)
    // The pre-repair snapshot: taken after two post-landing rounds, before any helper.
    bool snapshot_taken = false;
    std::uint64_t snap_generation = ~std::uint64_t{0};
    std::size_t snap_armed = ~std::size_t{0};
    std::size_t snap_watching = ~std::size_t{0};
    std::vector<std::string> notes; // capped: the first few violations, for the failure report
};

void engine_race_note_5550(EngineRaceRecord5550& rec, const char* what) {
    ++rec.violations;
    if (rec.notes.size() < 4)
        rec.notes.emplace_back(std::string{what} + " (round " + std::to_string(rec.rounds) + ")");
}

/// The heartbeat's loop. No Catch2 macro, never throws out (the caller wraps it); its only waits
/// are condition polls (spin_until, which sleeps 1 ms per poll). A
/// fixed round budget, never a wall-clock or count cap that could end it before the landing.
void engine_race_heartbeat_5550(GuardianEngine& engine, FakeServiceMechanism& mech,
                                yuzu::agent::GuardianSparkRuntime& rt, const std::string& push_bytes,
                                bool adopted_success, bool push_lands, EngineRaceShared5550& sh,
                                EngineRaceRecord5550& rec) {
    using Site = yuzu::agent::GuardianSparkRuntime::ReceiptReadSite;
    constexpr int kWarmupRounds = 2;
    constexpr int kPostRounds = 2;

    const auto observe = [&] {
        // Read in this order: the generation first, then the live subscription. A generation of 5
        // was acknowledged only after the rule was adopted, so it must read live afterwards.
        const std::uint64_t g = engine.policy_generation();
        const bool live = engine.spark_armed_rule_count() == 1 && mech.watching_count() == 1;
        const std::size_t retained = engine.ack_failed_receipt_count_for_test();
        if (adopted_success) {
            if (g == kHeldGeneration5459 && !live)
                engine_race_note_5550(rec, "(a): generation acknowledged without a live subscription");
            if (retained == 0 && g != kHeldGeneration5459)
                engine_race_note_5550(rec, "(a): the retained wedge receipt left the ledger without the "
                                           "generation being acknowledged");
        } else {
            if (g != 0)
                engine_race_note_5550(rec, "(b): the generation moved after a late failure");
            if (live)
                engine_race_note_5550(rec, "(b): a live subscription after a late failure");
        }
    };
    const auto tick = [&] {
        engine.journal_maintenance_tick();
        observe();
    };
    const auto push = [&] {
        // At most 5 pushes per run (2 warm-up rounds, the landing round, 2 post rounds), far below
        // kWedgeSuppressMaxDecisions, so the safety valve stays unspent.
        if (!adopted_success || engine.policy_generation() >= kHeldGeneration5459)
            return;
        const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, push_bytes);
        rec.exit_codes.push_back(dr.exit_code);
        observe();
    };

    for (int i = 0; i < kWarmupRounds; ++i) {
        if (sh.abort.load())
            return;
        ++rec.rounds;
        tick();
        push();
    }
    if (sh.abort.load())
        return;

    // The landing round. ARM LAST: nothing between this call and the operation reads a receipt.
    ++rec.rounds;
    rec.landing_round = rec.rounds;
    rt.set_receipt_read_hook_for_test([&sh](Site s) {
        sh.site.store(static_cast<int>(s));
        sh.hook_reached.store(true);
        // Only an atomic is read here. No receipt accessor, no ledger, no engine, no lock.
        if (!yuzu::test::spin_until([&] { return sh.landed.load() || sh.abort.load(); },
                                    std::chrono::seconds{10}))
            sh.hook_timed_out.store(true);
    });
    const auto landing_obs = [&] {
        rec.landing_generation = engine.policy_generation();
        rec.landing_retained = engine.ack_failed_receipt_count_for_test();
        rec.landing_live = engine.spark_armed_rule_count() == 1 && mech.watching_count() == 1;
        rec.landing_obs_taken = true;
    };
    if (push_lands) {
        push();
        landing_obs();
        tick();
    } else {
        tick();
        landing_obs();
        push();
    }

    for (int i = 0; i < kPostRounds; ++i) {
        if (sh.abort.load())
            return;
        ++rec.rounds;
        tick();
        push();
    }
    rec.snap_generation = engine.policy_generation();
    rec.snap_armed = engine.spark_armed_rule_count();
    rec.snap_watching = mech.watching_count();
    rec.snapshot_taken = true;
}

struct EngineRaceResult5550 {
    EngineRaceRecord5550 rec;
    int site = -1;
};

/// One iteration of one scenario. Returns the heartbeat record so the caller can report.
EngineRaceResult5550 engine_race_iteration_5550(bool adopted_success, bool push_lands) {
    using namespace std::chrono_literals;
    EngineRaceShared5550 sh; // declared before the rig: the hook stored in the runtime reads it
    EngineRaceRecord5550 rec;
    std::exception_ptr heart_ex, release_ex;

    LateFailureRig5459 r;
    r.park_and_wedge();
    if (!adopted_success)
        r.f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
    auto& rt = r.runtime(); // once, on the case thread (runtime() holds a REQUIRE)
    auto* const rt_ptr = &rt;
    auto* const engine_ptr = r.f.engine.get();
    auto* const mech_ptr = r.f.mechanism;
    const std::string key = r.key;
    const std::string push_bytes = r.push_bytes;

    // Ownership protocol: thread storage first; the guard that joins it lives INSIDE the bounded
    // call, so the joins on every exit path are bounded too.
    std::thread heart, release;
    struct Guard {
        EngineRaceShared5550& sh;
        FakeServiceMechanism* mech;
        yuzu::agent::GuardianSparkRuntime* rt;
        std::thread& a;
        std::thread& b;
        ~Guard() {
            sh.abort.store(true);
            mech->release_hang();
            mech->release_isolated_unwatch_hang();
            if (a.joinable())
                a.join();
            if (b.joinable())
                b.join();
            // An unfired hook must never run against dead locals during the rig's teardown. Uses
            // the pointer taken once above, never r.runtime() (a REQUIRE in a destructor).
            rt->set_receipt_read_hook_for_test({});
        }
    };

    yuzu::test::must_return_within(
        60s * yuzu::test::kSpinScale, "#5550 engine race (launch through both joins)", [&] {
            Guard guard{sh, mech_ptr, rt_ptr, heart, release};
            heart = std::thread([&] {
                try {
                    engine_race_heartbeat_5550(*engine_ptr, *mech_ptr, *rt_ptr, push_bytes,
                                               adopted_success, push_lands, sh, rec);
                } catch (...) {
                    heart_ex = std::current_exception();
                }
                sh.heart_done.store(true);
            });
            release = std::thread([&] {
                try {
                    // Wait for the heartbeat to be INSIDE the operation's first receipt read.
                    if (!yuzu::test::spin_until(
                            [&] {
                                return sh.hook_reached.load() || sh.abort.load() || sh.heart_done.load();
                            },
                            10s)) {
                        sh.land_timed_out.store(true);
                        return;
                    }
                    if (!sh.hook_reached.load())
                        return; // the heartbeat ended or aborted first: the case thread reports it
                    mech_ptr->release_hang();
                    if (!yuzu::test::spin_until(
                            [&] {
                                return rt_ptr->active_backend_op_workers() == 0 &&
                                       rt_ptr->claim_queue_depth_for_test(key) == 0;
                            },
                            10s)) {
                        sh.land_timed_out.store(true);
                        return;
                    }
                    sh.landed.store(true);
                } catch (...) {
                    release_ex = std::current_exception();
                }
            });
            heart.join();
            release.join();
        });

    // A harness failure is never counted as a detector observation.
    REQUIRE(heart_ex == nullptr);
    REQUIRE(release_ex == nullptr);
    REQUIRE(sh.hook_reached.load()); // the landing operation did read a receipt
    REQUIRE_FALSE(sh.hook_timed_out.load());
    REQUIRE_FALSE(sh.land_timed_out.load());
    REQUIRE(sh.landed.load());
    REQUIRE(rec.snapshot_taken);
    // The landing operation read the receipt BEFORE the outcome landed, so it decided on the
    // pre-landing state: a tick left the retained receipt stale by design, an identical push was
    // Suppressed (a Reapply would have started a new application and acknowledged at once). Either
    // way nothing was acknowledged and the late outcome is already in effect.
    REQUIRE(rec.landing_obs_taken);
    CHECK(rec.landing_generation == 0);
    CHECK(rec.landing_retained == 1);
    CHECK(rec.landing_live == adopted_success);

    std::string notes;
    for (const auto& n : rec.notes)
        notes += n + "; ";
    INFO("violations: " << notes);
    CHECK(rec.violations == 0);

    // The pre-repair snapshot: what the loop itself reached, asserted before any helper below.
    if (adopted_success) {
        CHECK(rec.snap_generation == kHeldGeneration5459);
        CHECK(rec.snap_armed == 1);
        CHECK(rec.snap_watching == 1);
        // At least one push ran (so "every exit code is 0" is not vacuous), and every one was 0.
        CHECK(rec.exit_codes.size() >= 1);
        for (const int code : rec.exit_codes)
            CHECK(code == 0);
        r.require_acknowledged_after_arm(); // only confirms
        r.check_live_correct_subscription(/*expected_watch_calls=*/1);
        CHECK(mech_ptr->unwatch_completed_count() == 0);
    } else {
        CHECK(rec.snap_generation == 0);
        CHECK(rec.snap_armed == 0);
        CHECK(rec.snap_watching == 0);
        CHECK(rec.exit_codes.empty()); // the heartbeat never pushes in (b)
        CHECK(rt.claim_queue_depth_for_test(key) == 0);
        r.require_unarmed_and_still_held_after_failure();
        // The one deliberate recovery push, from the case thread, no actor alive: the failure left
        // the generation held, so the server's next identical push re-arms on a fresh watch().
        r.repush_rearms_then_acknowledges(/*expected_watch_calls=*/2);
    }
    return EngineRaceResult5550{std::move(rec), sh.site.load()};
}

} // namespace

TEST_CASE("#5550 the tick and an identical push raced against a real late outcome: an adopted "
          "success is never acknowledged without a live subscription, a late failure never moves "
          "the generation",
          "[spark][guardian][reconcile][ack][5459][5550][5550engine]") {
    constexpr int kIterations = 3;
    using Site = yuzu::agent::GuardianSparkRuntime::ReceiptReadSite;
    const auto run = [&](bool adopted_success, bool push_lands, const char* name) {
        std::uint64_t violations = 0;
        std::size_t pushes = 0;
        int at_first_read = 0; // the landing hook fired at the operation's FIRST read
        for (int i = 0; i < kIterations; ++i) {
            INFO("scenario " << name << " iteration " << i);
            const auto res = engine_race_iteration_5550(adopted_success, push_lands);
            violations += res.rec.violations;
            pushes += res.rec.exit_codes.size();
            if (res.site == static_cast<int>(Site::RecoveryStatus))
                ++at_first_read;
        }
        std::fprintf(stderr,
                     "[5550engine] scenario=%s iterations=%d first_read_site_RecoveryStatus=%d "
                     "pushes=%zu violations=%llu\n",
                     name, kIterations, at_first_read, pushes,
                     static_cast<unsigned long long>(violations));
        CHECK(violations == 0);
        // The landing hook fires at the operation's FIRST receipt read, the recovery scan's
        // receipt_recovery_status, in every iteration.
        CHECK(at_first_read == kIterations);
    };
    SECTION("(a) adopted success: landing inside the tick") { run(true, false, "a_tick"); }
    SECTION("(a) adopted success: landing inside the identical push") { run(true, true, "a_push"); }
    SECTION("(b) late failure: tick race, then one serial recovery push") { run(false, false, "b"); }
}


// ═══════════════════════════════════════════════════════════════════════════
// #4685 — Guardian's capability filter must key off `boot_inert` alone
// (registered, but start() refused to bind the OS facility) rather than the
// UNION `inert` (which also includes a mechanism's TRANSIENT runtime-degraded
// episode - Registry's sweeper / File's worker, three consecutive failed
// passes, cleared on the next success). Before this fix, a reconcile that ran
// during such an episode misclassified every rule of that type Unsupported,
// withdrew it from both backends, and left it stranded there with nothing to
// proactively re-reconcile once the mechanism recovered. `inert` itself is
// UNCHANGED - still the union the heartbeat CSV (spark_heartbeat.hpp) and the
// subscription_establishment() coverage overlay (spark_engine.cpp) read; only
// Guardian's OWN capability filter (guardian_engine.cpp's
// reconcile_rule_locked) narrows to `!boot_inert`.
//
// FakeServiceMechanism is entirely type-agnostic (its watch()/unwatch() never
// look at which SparkType they were registered under), so Registry parity for
// every fake-based case below is a second TEST_CASE registering the SAME kind
// of fake under SparkType::Registry via SparkReconcileFixture's
// `mechanism_type` parameter and building rules with make_registry_rule()
// instead of make_service_rule() - never a second, hand-duplicated
// engine/mechanism wiring block. File's real-mechanism coverage (AC2/AC3) is
// the Windows-only section at the end of this file.
// ═══════════════════════════════════════════════════════════════════════════

namespace {

gpb::GuaranteedStateRule make_rule_for_type(SparkType type, const std::string& id,
                                            bool enabled = true) {
    switch (type) {
    case SparkType::Registry: return make_registry_rule(id, enabled);
    case SparkType::File: return make_file_rule(id, enabled);
    default: return make_service_rule(id, enabled);
    }
}

/// AC8 (scoped per plan §9 must-fix 2 - no rule -> SubscriptionId / establishment-sink
/// test seam exists on FakeServiceMechanism or GuardianEngine, so this stays at what IS
/// testable without inventing one): a runtime-degraded (not boot-inert) mechanism
/// drops out of the heartbeat CSV (the UNION `inert` spark_heartbeat.hpp reads,
/// unchanged by this fix) but stays Guardian-armable (the narrower `!boot_inert`
/// guardian_engine.cpp's capability filter reads, #4685). The union-overlay's own
/// coverage behavior (seed a cached Notification report -> None while inert ->
/// restored Notification on clear, with no new report in between) is ALREADY pinned
/// by "Establishment: an inert mechanism overlays coverage to None..." in
/// test_spark_mechanism.cpp - untouched by this fix, not re-tested here. Also doubles
/// as AC4's "degraded alone (no hang) -> Committed" case via the arm_stats() check
/// below (the hanging variant is the separate Wedged-parity case further down).
void check_runtime_degraded_stays_armable(SparkType type) {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0, std::nullopt, type};
    f.mechanism->set_inert(true); // runtime-degraded (union `inert`); boot_inert stays false

    std::map<std::string, std::string> tags;
    emit_spark_heartbeat_tags(tags, f.spark_engine.is_running(), f.spark_engine.stats(),
                              f.spark_engine.stats_by_type());
    CAPTURE(tags["yuzu.spark_mechs"]);
    CHECK(tags["yuzu.spark_mechs"].find(spark_type_token(type)) == std::string::npos);

    f.apply(make_rule_for_type(type, "r1"));
    CHECK(f.engine->spark_armed_rule_count() == 1); // Arm, not Unsupported
    CHECK(f.engine->unsupported_counts_by_type().count(type) == 0);
    CHECK(f.mechanism->watch_call_count() == 1); // a real watch() was made - never filtered out
    CHECK(f.engine->last_unsupported_log_for_test().edge_count == 0); // never Unsupported

    const auto s = f.engine->arm_stats(); // AC4: Committed, never Wedged/Failed
    REQUIRE(s.has_value());
    CHECK(s->failed == 0);
}

/// AC6: a mechanism that IS registered but BOOT-INERT (start() refused to bind its OS
/// facility) still classifies Unsupported - but the log now distinguishes this from
/// "no mechanism at all" (never emitted for a runtime-only episode, which stays
/// armable and never reaches this branch at all - see
/// check_runtime_degraded_stays_armable above). boot_inert and (union) inert are
/// correlated, not independent, in this case (plan §8) - both are set together. The
/// pre-existing "no mechanism at all -> info" case is already pinned by "an
/// unsupported type arms neither backend..." above - untouched by this fix.
void check_boot_inert_registered_warns(SparkType type) {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0, std::nullopt, type};
    f.mechanism->set_boot_inert(true);
    f.mechanism->set_inert(true);

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(7);
    *p.add_rules() = make_rule_for_type(type, "r1");
    auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString());
    REQUIRE(dr.exit_code == 0);

    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.engine->armed_guard_count() == 0);
    CHECK(f.mechanism->watch_call_count() == 0); // never reached watch() at all
    CHECK(f.engine->unsupported_counts_by_type().at(type) == 1);
    CHECK(f.engine->policy_generation() == 7); // Unsupported/Inert still advances generation

    const auto log = f.engine->last_unsupported_log_for_test();
    CHECK(log.level == GuardianEngine::UnsupportedLogLevel::Warn);
    CHECK(log.rule_id == "r1");
    CHECK(log.type == type);
    CHECK(log.edge_count == 1);
}

/// AC7: a runtime-degraded (not boot-inert) mechanism, degraded BEFORE
/// wire_spark_engine()/start_local() run, still Arms a rule cached from a prior boot's
/// KV, in PRODUCTION wiring order (agent.cpp: register_mechanism -> start() ->
/// wire_spark_engine -> start_local(), NOT the fixture's reversed order). Mirrors "a
/// production-order restart reconstructs unsupported_rules_ from cached KV" above,
/// which pins the analogous NO-mechanism-at-all case.
void check_production_order_degraded_still_arms(SparkType type) {
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};

    // Phase 1: persist the rule definition while the mechanism is healthy - only the
    // durable KV row matters here; how phase 1 itself classified the rule is not under
    // test.
    {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        auto mech = std::make_unique<FakeServiceMechanism>();
        REQUIRE(spark_engine.register_mechanism(type, std::move(mech)).has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        *p.add_rules() = make_rule_for_type(type, "r1");
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        // Settle before stop(): the dispatch's attach is NonWaiting (rung 9c PR-2 Unit
        // 6) - calling stop() while that attempt is still in flight raced a SIGSEGV
        // under repeated seeded reruns (#4685 PR #5021, external adversarial review).
        // Every test whose push actually arms something settles before tearing down
        // (a push that only classifies Unsupported, e.g. :769, never add_pending()s
        // anything, so there's nothing to settle); this Phase-1 block's push arms a
        // rule (its own classification isn't under test) and had skipped it.
        REQUIRE(yuzu::test::spin_until([&] {
            engine.journal_maintenance_tick();
            return engine.ack_pending_count_for_test() == 0 && engine.active_io_workers() == 0;
        }));
        engine.stop();
        spark_engine.stop();
    }

    // Phase 2: fresh boot, PRODUCTION order - the mechanism is runtime-degraded BEFORE
    // wire_spark_engine()/start_local() run over the cached rule (#4685 AC7).
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    auto mech = std::make_unique<FakeServiceMechanism>();
    FakeServiceMechanism* mechanism = mech.get();
    REQUIRE(spark_engine.register_mechanism(type, std::move(mech)).has_value());
    spark_engine.start();
    mechanism->set_inert(true);

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
    REQUIRE(engine.start_local().has_value());

    // start_local()'s re-arm walk dispatches the arm the same NonWaiting way apply_rules()
    // does (rung 9c PR-2 Unit 6) - it does not settle before returning, so wait for the
    // commit rather than asserting immediately (mirrors "start_local degrades per-rule..."
    // above: REQUIRE(spin_until([&] { return engine.spark_armed_rule_count() == 2; })).
    // Also wait for full quiescence (ack_pending_count_for_test()==0 &&
    // active_io_workers()==0), not just the count becoming visible, before this
    // function's own stop() calls below - same class of gap as the AC7 Phase-1
    // SIGSEGV this file's other settle-waits were added to fix (cpp-safety Gate 3,
    // this scoped review round).
    REQUIRE(yuzu::test::spin_until([&] {
        engine.journal_maintenance_tick();
        return engine.spark_armed_rule_count() == 1 && engine.ack_pending_count_for_test() == 0 &&
               engine.active_io_workers() == 0;
    }));

    CHECK(engine.rule_count() == 1);
    CHECK(engine.armed_guard_count() == 0);
    CHECK(engine.unsupported_counts_by_type().count(type) == 0);

    engine.stop();
    spark_engine.stop();
}

/// Direct regression for option (b)'s own failure-mode rationale (plan §8): boot_inert
/// stays false, but the mechanism SYNCHRONOUSLY refuses the watch() call - a genuine
/// arm ATTEMPT that failed, never a misclassification into Unsupported (which would
/// require boot_inert) and never a silent legacy fallback. Distinct from the
/// hanging-watch Wedged case pinned elsewhere in this file: a synchronous refusal
/// resolves Failed immediately, never an outstanding wedge (so never suppressed by
/// decide_retry() and never acknowledged), so the generation stays held across every
/// identical retry, each of which is a real Reapply.
void check_boot_inert_false_but_watch_refused_stays_failed(SparkType type) {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0, std::nullopt, type};

    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    p.set_policy_generation(11);
    *p.add_rules() = make_rule_for_type(type, "r1");
    const auto push_bytes = p.SerializeAsString();

    for (int i = 0; i < 3; ++i) {
        f.mechanism->set_fail_next_watch(); // single-shot - re-arm before every retry
        auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, push_bytes);
        REQUIRE(dr.exit_code == 0);
        // Drain to full quiescence before asserting or re-arming the fail flag for the
        // next iteration - guardian_dispatch_push_bytes_for_test's own attach is
        // NonWaiting (rung 9c PR-2 Unit 6): without this wait, a still-in-flight
        // resolution from THIS iteration can consume the NEXT iteration's single-shot
        // set_fail_next_watch() instead of a fresh watch() call, so a genuine refusal
        // gets silently skipped and the retry arms for real - observed as a CI flake
        // (spark_armed_rule_count()==1 on an intermediate retry, #4685 PR #5021).
        REQUIRE(yuzu::test::spin_until([&] {
            f.engine->journal_maintenance_tick();
            return f.engine->ack_pending_count_for_test() == 0 && f.engine->active_io_workers() == 0;
        }));
        CHECK(f.engine->policy_generation() == 0); // held, every retry - a Failed arm is never acknowledged
        CHECK(f.engine->armed_guard_count() == 0); // no legacy fallback
        CHECK(f.engine->spark_armed_rule_count() == 0);
        CHECK(f.engine->unsupported_counts_by_type().count(type) == 0); // Failed, not Unsupported
    }
}

/// AC5(i) (plan §8 split): a COMMITTED rule going away (disabled here, to sidestep the
/// "a replacement may legitimately leave a NEW generation armed" ambiguity a
/// superseding-push variant would carry - see §8) during an OPEN runtime-degraded
/// episode still withdraws exactly as it would with a healthy mechanism - the episode
/// never changes disarm semantics. Mirrors "disable withdraws from spark; re-enable
/// re-arms via spark" above, adding the degraded episode and the "disarmed" journal
/// assertion.
void check_committed_rule_disable_during_degraded_episode_disarms(SparkType type) {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0, std::nullopt, type};
    f.apply(make_rule_for_type(type, "r1"));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);

    f.mechanism->set_inert(true); // episode open at disable time

    f.apply(make_rule_for_type(type, "r1", /*enabled=*/false), /*full_sync=*/false);

    CHECK(f.engine->spark_armed_rule_count() == 0);
    CHECK(f.mechanism->watching_count() == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{f.sent_mu};
        return std::any_of(f.sent.begin(), f.sent.end(), [](const OutboxEntry& e) {
            return e.rule_id == "r1" && e.lifecycle_kind == "disarmed";
        });
    }));
}

/// AC5(ii) (plan §8 split): an arm that never committed (still parked mid watch()) is
/// withdrawn (disabled) WHILE pending - cancellation/cleanup only, no "disarmed" audit
/// (the rule was never actually armed -
/// GuardianSparkRuntime::withdraw_rule_after_wedge_sweep_locked's own "pending arm
/// withdrawn -> no lifecycle entry" contract, guardian_spark_runtime.cpp:2621). The
/// episode being open at the time changes nothing about this contract.
void check_pending_arm_withdrawal_no_disarmed_record(SparkType type) {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0, std::nullopt, type};
    f.mechanism->set_inert(true); // episode open - still armable, still reaches watch()
    f.mechanism->hang_next_watch();
    struct ReleaseOnExit {
        FakeServiceMechanism* mech;
        ~ReleaseOnExit() { mech->release_hang(); }
    } release_guard{f.mechanism};

    auto dr1 = f.dispatch_raw(make_rule_for_type(type, "r1"));
    REQUIRE(dr1.exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(30)));
    CHECK(f.engine->spark_armed_rule_count() == 0); // still pending, never committed

    auto dr2 = f.dispatch_raw(make_rule_for_type(type, "r1", /*enabled=*/false));
    REQUIRE(dr2.exit_code == 0);

    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; },
                                   std::chrono::seconds(15)));
    CHECK(f.engine->spark_armed_rule_count() == 0);
    {
        std::lock_guard<std::mutex> lk{f.sent_mu};
        CHECK_FALSE(std::any_of(f.sent.begin(), f.sent.end(), [](const OutboxEntry& e) {
            return e.rule_id == "r1" && e.lifecycle_kind == "disarmed";
        }));
    }
}

/// AC5(iii) (plan §8 split): stop() during an OPEN episode is sticky, exactly as during
/// a healthy shutdown - GuardianEngine::stop() does not call detach_all() (§8), and
/// journal_maintenance_tick() is a documented no-op once stopped_ is set
/// (guardian_engine.cpp's own stop() comment), so nothing commits and nothing crashes
/// post-shutdown. Cleanup runs via the real owner shutdown sequence (stop(), not a
/// test-only teardown shortcut).
void check_shutdown_during_degraded_episode_is_sticky(SparkType type) {
    SparkReconcileFixture f{/*periodic_bound_ms=*/0, std::nullopt, type};
    f.apply(make_rule_for_type(type, "r1"));
    REQUIRE(f.engine->spark_armed_rule_count() == 1);
    const auto gen_before = f.engine->policy_generation();

    f.mechanism->set_inert(true); // episode still open at shutdown

    f.engine->stop(); // real owner shutdown sequence - matches the fixture's own dtor order

    CHECK(f.engine->spark_armed_rule_count() == 1); // sticky - stop() never erases it (R4)
    f.engine->journal_maintenance_tick(); // documented no-op post-stop; must not crash
    CHECK(f.engine->policy_generation() == gen_before); // no new commit post-shutdown
}

} // namespace

TEST_CASE("#4685 AC4/AC8: a runtime-degraded (not boot-inert) mechanism stays "
          "Guardian-armable though the heartbeat CSV drops it - Service",
          "[spark][guardian][reconcile][boot_inert]") {
    check_runtime_degraded_stays_armable(SparkType::Service);
}
TEST_CASE("#4685 AC4/AC8: a runtime-degraded (not boot-inert) mechanism stays "
          "Guardian-armable though the heartbeat CSV drops it - Registry parity",
          "[spark][guardian][reconcile][boot_inert]") {
    check_runtime_degraded_stays_armable(SparkType::Registry);
}

TEST_CASE("#4685 AC6: a registered but boot-inert mechanism still classifies "
          "Unsupported, warn-level and distinguished from the no-mechanism-at-all "
          "case - Service",
          "[spark][guardian][reconcile][boot_inert]") {
    check_boot_inert_registered_warns(SparkType::Service);
}
TEST_CASE("#4685 AC6: a registered but boot-inert mechanism still classifies "
          "Unsupported, warn-level and distinguished from the no-mechanism-at-all "
          "case - Registry parity",
          "[spark][guardian][reconcile][boot_inert]") {
    check_boot_inert_registered_warns(SparkType::Registry);
}
TEST_CASE("#4685 AC6: a registered but boot-inert mechanism still classifies "
          "Unsupported, warn-level and distinguished from the no-mechanism-at-all "
          "case - File parity (the issue's own AC6 names File, Registry AND Service)",
          "[spark][guardian][reconcile][boot_inert]") {
    check_boot_inert_registered_warns(SparkType::File);
}

TEST_CASE("#4685 AC7: production-order restart - a runtime-degraded mechanism still "
          "Arms the cached rule via start_local()'s re-arm walk - Service",
          "[spark][guardian][reconcile][boot][boot_inert]") {
    check_production_order_degraded_still_arms(SparkType::Service);
}
TEST_CASE("#4685 AC7: production-order restart - a runtime-degraded mechanism still "
          "Arms the cached rule via start_local()'s re-arm walk - Registry parity",
          "[spark][guardian][reconcile][boot][boot_inert]") {
    check_production_order_degraded_still_arms(SparkType::Registry);
}

TEST_CASE("#4685 option-(b) regression: boot_inert=false but watch() is synchronously "
          "refused - Failed, held generation across repeated retries, never "
          "Unsupported, never a legacy fallback - Service",
          "[spark][guardian][reconcile][boot_inert]") {
    check_boot_inert_false_but_watch_refused_stays_failed(SparkType::Service);
}
TEST_CASE("#4685 option-(b) regression: boot_inert=false but watch() is synchronously "
          "refused - Failed, held generation across repeated retries, never "
          "Unsupported, never a legacy fallback - Registry parity",
          "[spark][guardian][reconcile][boot_inert]") {
    check_boot_inert_false_but_watch_refused_stays_failed(SparkType::Registry);
}

TEST_CASE("#4685 AC5(i): a committed rule's disable during an open runtime-degraded "
          "episode still withdraws and journals \"disarmed\" - Service",
          "[spark][guardian][reconcile][boot_inert]") {
    check_committed_rule_disable_during_degraded_episode_disarms(SparkType::Service);
}
TEST_CASE("#4685 AC5(i): a committed rule's disable during an open runtime-degraded "
          "episode still withdraws and journals \"disarmed\" - Registry parity",
          "[spark][guardian][reconcile][boot_inert]") {
    check_committed_rule_disable_during_degraded_episode_disarms(SparkType::Registry);
}

TEST_CASE("#4685 AC5(ii): a pending (never-committed) arm withdrawn during an open "
          "episode is cancelled with no \"disarmed\" audit - Service",
          "[spark][guardian][reconcile][boot_inert]") {
    check_pending_arm_withdrawal_no_disarmed_record(SparkType::Service);
}
TEST_CASE("#4685 AC5(ii): a pending (never-committed) arm withdrawn during an open "
          "episode is cancelled with no \"disarmed\" audit - Registry parity",
          "[spark][guardian][reconcile][boot_inert]") {
    check_pending_arm_withdrawal_no_disarmed_record(SparkType::Registry);
}

TEST_CASE("#4685 AC5(iii): stop() during an open runtime-degraded episode is sticky - "
          "no new committed generation, no active processing post-shutdown - Service",
          "[spark][guardian][reconcile][boot_inert]") {
    check_shutdown_during_degraded_episode_is_sticky(SparkType::Service);
}
TEST_CASE("#4685 AC5(iii): stop() during an open runtime-degraded episode is sticky - "
          "no new committed generation, no active processing post-shutdown - Registry "
          "parity",
          "[spark][guardian][reconcile][boot_inert]") {
    check_shutdown_during_degraded_episode_is_sticky(SparkType::Registry);
}

// ── #4685 AC2/AC3 — Windows-only, REAL File/Registry mechanisms ─────────────────────
// The fake-mechanism coverage above proves Guardian's OWN classifier change; these
// prove the real mechanisms' stats() split (spark_file.cpp/spark_registry.cpp) feeds
// it correctly end to end, mirroring the "direct" pass-failure tests in
// test_spark_mechanism.cpp (File: pass_fail_hook, ~:7005; Registry: sweep_hook,
// ~:10957) but through GuardianEngine::reconcile_rule_locked rather than the raw
// mechanism, and covering the SAME already-armed-rule-mid-episode shape §8 asks for.
#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace {

// Mirrors test_spark_mechanism.cpp's ScratchDir exactly (own copy: that struct is
// file-local to test_spark_mechanism.cpp, not exported).
struct Guardian4685ScratchDir {
    std::filesystem::path dir;
    std::filesystem::path file;
    explicit Guardian4685ScratchDir(const char* tag) {
        dir = yuzu::test::unique_temp_path("yuzu_test_guardian_4685_" + std::string(tag) + "_");
        std::filesystem::create_directories(dir);
        file = dir / "watched.txt";
        { std::ofstream(file) << "seed"; }
    }
    ~Guardian4685ScratchDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    Guardian4685ScratchDir(const Guardian4685ScratchDir&) = delete;
    Guardian4685ScratchDir& operator=(const Guardian4685ScratchDir&) = delete;
};

// Mirrors test_spark_mechanism.cpp's ScratchRegKey exactly (own copy, same reason).
struct Guardian4685ScratchRegKey {
    std::string sub;
    HKEY h{nullptr};
    explicit Guardian4685ScratchRegKey(const char* tag) {
        static std::atomic<int> n{0};
        sub = std::string("Software\\Yuzu\\Guardian4685_") + tag + "_" +
              std::to_string(::GetCurrentProcessId()) + "_" +
              std::to_string(yuzu::test::process_random_salt() % 1000000000) + "_" +
              std::to_string(n.fetch_add(1));
        ::RegCreateKeyExA(HKEY_CURRENT_USER, sub.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h,
                          nullptr);
    }
    ~Guardian4685ScratchRegKey() {
        if (h)
            ::RegCloseKey(h);
        ::RegDeleteKeyA(HKEY_CURRENT_USER, sub.c_str());
    }
    Guardian4685ScratchRegKey(const Guardian4685ScratchRegKey&) = delete;
    Guardian4685ScratchRegKey& operator=(const Guardian4685ScratchRegKey&) = delete;
};

} // namespace

TEST_CASE("#4685 AC2 (File, real mechanism): an already-armed rule undergoing a full "
          "sync mid runtime-degraded episode stays Arm/Committed, coverage stays None "
          "and recovers with no second push",
          "[spark][guardian][reconcile][windows][boot_inert]") {
    Guardian4685ScratchDir a("file");
    auto mech_owned = make_file_mechanism();
    REQUIRE(mech_owned != nullptr);
    ISparkMechanism* mech = mech_owned.get(); // borrowed - the engine takes ownership below

    std::atomic<bool> failing{false};
    std::atomic<int> throws{0};
    {
        FileMechanismTestControls ctl;
        ctl.sweep_cadence = std::chrono::milliseconds(50); // fast retry, bounded test runtime
        ctl.pass_fail_hook = [&] {
            if (failing.load(std::memory_order_acquire)) {
                throws.fetch_add(1, std::memory_order_relaxed);
                throw std::bad_alloc{};
            }
        };
        REQUIRE(set_file_test_controls_for_test(*mech, std::move(ctl)));
    }

    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes

    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::File, std::move(mech_owned)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test-4685-file", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    // First push, mechanism healthy: the rule arms for real.
    gpb::GuaranteedStatePush p1;
    p1.set_full_sync(true);
    *p1.add_rules() = make_file_rule("r1", true, a.file.string());
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p1.SerializeAsString())
                .exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        engine.journal_maintenance_tick();
        return engine.ack_pending_count_for_test() == 0 && engine.active_io_workers() == 0;
    }));
    REQUIRE(engine.spark_armed_rule_count() == 1);

    // A raw consumer arms the IDENTICAL spec (same spark key) purely to obtain a
    // SubscriptionId this test can query directly: Guardian itself exposes no
    // rule_id -> SubscriptionId accessor (the same gap plan §9 must-fix 2 names for
    // AC8). arm_impl() DEDUPS an identical key onto the SAME armed_[key] entry rather
    // than dispatching a second backend watch (spark_engine.cpp's own comment on the
    // "fresh key on a running engine" vs "dedup" split), so this SubscriptionId's
    // subscription_establishment() reads the IDENTICAL coverage Guardian's own arm
    // produced - the same technique the "#2818" sibling-consumer test earlier in this
    // file already uses for an unrelated purpose, not a new seam.
    auto raw = spark_engine.register_consumer("raw-4685-file", [](const SparkEvent&) {});
    REQUIRE(raw.has_value());
    const SparkSpec spec{SparkType::File, FileSparkParams{a.file.string()}};
    auto raw_sub = spark_engine.arm(*raw, spec);
    REQUIRE(raw_sub.has_value());

    // Open the runtime-degraded episode and wait for the mechanism to genuinely report
    // it (three consecutive failed passes, #4658) BEFORE the mid-episode full sync.
    // A real, established, Idle File watch has NOTHING due - wait_timeout_locked()'s
    // default is a 1h ceiling, and nothing else re-invokes run_pass_hook_locked() on
    // its own once the initial arm's own control-wake pass already happened (before
    // `failing` flipped true, so it didn't throw). Force exactly ONE more pass via
    // apply_test_controls()'s own existing "nudge" (it unconditionally posts a control
    // wake - see its own comment at the end of apply_test_controls()); that single
    // hook throw alone starts note_pass_outcome_locked's backoff episode, which is then
    // self-sustaining (every failed pass reschedules its own retry via
    // wait_timeout_locked's pass-failure-backoff clause) all the way to the 3rd
    // consecutive failure with no further nudging needed.
    failing.store(true, std::memory_order_release);
    {
        FileMechanismTestControls nudge;
        nudge.sweep_cadence = std::chrono::milliseconds(50);
        nudge.pass_fail_hook = [&] {
            if (failing.load(std::memory_order_acquire)) {
                throws.fetch_add(1, std::memory_order_relaxed);
                throw std::bad_alloc{};
            }
        };
        REQUIRE(set_file_test_controls_for_test(*mech, std::move(nudge)));
    }
    REQUIRE(yuzu::test::spin_until([&] { return mech->stats().inert; }, std::chrono::seconds(10)));
    CHECK_FALSE(mech->stats().boot_inert); // runtime, never boot-time

    // A full sync mid-episode - the real destructive detach-and-reconcile path
    // (#4685 AC2): the rule stays Arm/Committed, never Unsupported.
    gpb::GuaranteedStatePush p2;
    p2.set_full_sync(true);
    p2.set_policy_generation(3);
    *p2.add_rules() = make_file_rule("r1", true, a.file.string());
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p2.SerializeAsString())
                .exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        engine.journal_maintenance_tick();
        return engine.ack_pending_count_for_test() == 0 && engine.active_io_workers() == 0;
    }));

    CHECK(engine.spark_armed_rule_count() == 1); // still Arm/Committed
    CHECK(engine.policy_generation() == 3);      // advanced - never held for an Unsupported push
    CHECK(engine.unsupported_counts_by_type().count(SparkType::File) == 0);
    CHECK(engine.last_unsupported_log_for_test().edge_count == 0); // no "gap" line, either level

    const auto mid_est = spark_engine.subscription_establishment(*raw_sub);
    REQUIRE(mid_est.has_value());
    CHECK(mid_est->coverage == yuzu::agent::SparkCoverage::None); // overlaid while degraded

    // Recovery: no second push, no restart - just the mechanism's next successful pass.
    failing.store(false, std::memory_order_release);
    REQUIRE(yuzu::test::spin_until([&] { return !mech->stats().inert; }, std::chrono::seconds(15)));
    REQUIRE(yuzu::test::spin_until(
        [&] {
            const auto est = spark_engine.subscription_establishment(*raw_sub);
            return est.has_value() && est->coverage != yuzu::agent::SparkCoverage::None;
        },
        std::chrono::seconds(15)));

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#4685 AC3 (Registry, real mechanism): an already-armed rule undergoing a "
          "full sync mid runtime-degraded episode stays Arm/Committed, coverage stays "
          "None and recovers with no second push",
          "[spark][guardian][reconcile][windows][boot_inert]") {
    Guardian4685ScratchRegKey a("registry");
    auto mech_owned = make_registry_mechanism();
    REQUIRE(mech_owned != nullptr);
    ISparkMechanism* mech = mech_owned.get();

    std::atomic<bool> failing{false};
    std::atomic<int> throws{0};
    {
        RegistryMechanismTestControls ctl;
        ctl.sweep_cadence = std::chrono::milliseconds(5);
        ctl.sweep_hook = [&] {
            if (failing.load(std::memory_order_acquire)) {
                throws.fetch_add(1, std::memory_order_relaxed);
                throw std::bad_alloc{};
            }
        };
        REQUIRE(set_registry_test_controls_for_test(*mech, std::move(ctl)));
    }

    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes

    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    REQUIRE(
        spark_engine.register_mechanism(SparkType::Registry, std::move(mech_owned)).has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test-4685-registry", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    gpb::GuaranteedStatePush p1;
    p1.set_full_sync(true);
    *p1.add_rules() = make_registry_rule("r1", true, a.sub);
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p1.SerializeAsString())
                .exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        engine.journal_maintenance_tick();
        return engine.ack_pending_count_for_test() == 0 && engine.active_io_workers() == 0;
    }));
    REQUIRE(engine.spark_armed_rule_count() == 1);

    auto raw = spark_engine.register_consumer("raw-4685-registry", [](const SparkEvent&) {});
    REQUIRE(raw.has_value());
    const SparkSpec spec{SparkType::Registry, RegistrySparkParams{"HKCU", a.sub}};
    auto raw_sub = spark_engine.arm(*raw, spec);
    REQUIRE(raw_sub.has_value());

    // Unlike File's wait_timeout_locked (which has an explicit "an open failure
    // episode always has a retry scheduled" clause, #4658), spark_registry.cpp's
    // next_wake_locked() has NO failure-backoff clause at all: sweeper_main()'s own
    // post-failure cv_.wait_until(delay) (the "retrying in N ms" log line) elapses,
    // but the very next loop iteration recomputes next_wake_locked() from scratch,
    // which for an Idle/armed/no-resync-debt watch returns its ~1h default ceiling -
    // so a single nudge opens the episode (confirmed: exactly one "consecutive #1"
    // log line, then nothing for the rest of a 10s window) but does not keep it
    // self-sustaining. Real production traffic (another Pending probe, a resync,
    // etc.) would normally supply that wake; this test's single Idle watch has none,
    // so it supplies its own repeated nudge instead - same primitive as the File
    // twin above, just applied throughout the wait rather than once.
    auto nudge_registry = [&] {
        RegistryMechanismTestControls c;
        c.sweep_cadence = std::chrono::milliseconds(5);
        c.sweep_hook = [&] {
            if (failing.load(std::memory_order_acquire)) {
                throws.fetch_add(1, std::memory_order_relaxed);
                throw std::bad_alloc{};
            }
        };
        REQUIRE(set_registry_test_controls_for_test(*mech, std::move(c)));
    };

    failing.store(true, std::memory_order_release);
    bool became_degraded = false;
    for (int i = 0; i < 2000 && !became_degraded; ++i) {
        nudge_registry();
        became_degraded = mech->stats().inert;
        if (!became_degraded)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    REQUIRE(became_degraded);
    CHECK_FALSE(mech->stats().boot_inert);

    gpb::GuaranteedStatePush p2;
    p2.set_full_sync(true);
    p2.set_policy_generation(3);
    *p2.add_rules() = make_registry_rule("r1", true, a.sub);
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p2.SerializeAsString())
                .exit_code == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        engine.journal_maintenance_tick();
        return engine.ack_pending_count_for_test() == 0 && engine.active_io_workers() == 0;
    }));

    CHECK(engine.spark_armed_rule_count() == 1);
    CHECK(engine.policy_generation() == 3);
    CHECK(engine.unsupported_counts_by_type().count(SparkType::Registry) == 0);
    CHECK(engine.last_unsupported_log_for_test().edge_count == 0);

    const auto mid_est = spark_engine.subscription_establishment(*raw_sub);
    REQUIRE(mid_est.has_value());
    CHECK(mid_est->coverage == yuzu::agent::SparkCoverage::None);

    // Recovery: same gap as above - a successful pass needs the sweeper to actually
    // run one, which next_wake_locked() alone will not schedule promptly for this
    // test's single Idle watch. Keep supplying the nudge (now non-throwing, since
    // `failing` is false) until the mechanism and the coverage overlay both observe
    // the recovery - no second push, no restart, matching AC3's own acceptance
    // criterion, just not a bare wall-clock wait.
    failing.store(false, std::memory_order_release);
    bool recovered = false;
    for (int i = 0; i < 3000 && !recovered; ++i) {
        nudge_registry();
        recovered = !mech->stats().inert;
        if (!recovered)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    REQUIRE(recovered);

    bool coverage_restored = false;
    for (int i = 0; i < 3000 && !coverage_restored; ++i) {
        nudge_registry();
        const auto est = spark_engine.subscription_establishment(*raw_sub);
        coverage_restored = est.has_value() && est->coverage != yuzu::agent::SparkCoverage::None;
        if (!coverage_restored)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    REQUIRE(coverage_restored);

    engine.stop();
    spark_engine.stop();
}

#endif // _WIN32

// ── #4045 ─────────────────────────────────────────────────────────────────────────────────
// Spark's baseline-on-arm capture must reach the #4021 KV record. The runtime STAGES the
// capture edge (test_guardian_spark_runtime.cpp, "#4045 R1-R7"); an engine-owned persister
// drains it from apply_rules (before any re-arm seeds), stop(), and the drain worker. These
// drive the real engine + a REAL temp file through the fixture's File-typed fake mechanism
// (the real File mechanism is Windows-only; GuardianStateReader::read_file is not).
//
// ARM-TIME EVAL: an accepted arm's commit marks the key pending-initial and wakes the
// convergence scheduler's priority lane, which evaluates the key once ON ITS OWN THREAD.
// apply() waits for the commit, not for that evaluation, so the evaluation can run after
// apply() returns, concurrently with whatever the test does next (#9105). A target that
// EXISTS when apply() runs is therefore captured without the test doing anything. The
// failure-path cases (E2/E3/E5/E8, E10, #5605 T7) apply against an ABSENT target, break the
// KV, and only then create the file and evaluate: the capture lands with the store already
// failing.
// Because the lane can read the target at any moment, Spark4045Target::write replaces the
// file atomically (see its comment). The explicit evaluate_key calls elsewhere are
// redundant but harmless.
//
// Waiting discipline: a FORCED persist pass (persist_now_4045) and evaluate_key make the flow
// synchronous. The background drain worker may ALSO persist after an enqueue wake (its backstop
// is pinned to one hour, so only the wake can run it), and after a FAILED worker pass it backs
// off for 5 s, so tests that need a deterministic pass park the worker first
// (drain_worker_for_test()->stop()) and every assertion is on END STATE; failure counts are
// ">=" wherever the worker can still run.
namespace {

struct Spark4045Target {
    yuzu::test::TempDir dir{"yuzu_test_4045_"};
    Spark4045Target() { fs::create_directories(dir.path); }
    [[nodiscard]] fs::path file(const std::string& name = "target.txt") const {
        return dir.path / name;
    }
    // Atomic replace (#9105). Writing the target in place lets a concurrent read (the priority
    // lane's arm-time evaluation, see the ARM-TIME EVAL note) see the EMPTY file std::ofstream
    // creates before it flushes, and baseline-on-arm then captures the empty file's hash: E8
    // failed on exactly that in the 2026-11-30 nightly. Writing a sibling and renaming it over
    // the target means a read sees no file, the previous content, or the whole new content.
    // POSIX rename never minds an open reader. On Windows a replacing rename can be refused
    // while a reader has the target open (the reader's FILE_SHARE_DELETE is necessary but not
    // sufficient under classic NTFS rename semantics), so the rename is retried, bounded: a
    // reader holds the target only for the length of one read.
    static void write(const fs::path& p, const std::string& content) {
        fs::path staged = p;
        staged += ".yuzu_test_staged";
        {
            std::ofstream o(staged, std::ios::binary | std::ios::trunc);
            o << content;
            o.close();
            REQUIRE_FALSE(o.fail());
        }
        std::error_code ec;
        const bool renamed = yuzu::test::spin_until([&] {
            fs::rename(staged, p, ec);
            return !ec;
        });
        INFO("rename " << staged.string() << " -> " << p.string() << ": " << ec.message());
        REQUIRE(renamed);
    }
};

std::string spark_file_key_4045(const fs::path& p) {
    return yuzu::agent::spark_key(SparkSpec{SparkType::File, FileSparkParams{p.string()}});
}
std::string baseline_fingerprint_4045(const fs::path& p) {
    return "file-hash-equals|" + p.string(); // guardian_baseline_fingerprint's layout
}
void eval_initial_4045(GuardianEngine& e, const fs::path& p) {
    auto* rt = e.spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    rt->evaluate_key(spark_file_key_4045(p), yuzu::agent::EvalReason::Initial);
}
/// One FORCED persist pass (the apply_rules/stop() trigger: it ignores the worker's retry
/// backoff, which a failed worker pass has set for 5 s).
GuardianBaselinePersister::Outcome persist_now_4045(GuardianEngine& e) {
    auto* persister = e.baseline_persister_for_test();
    auto* rt = e.spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    return persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
}
/// Run `sql` on a SECOND connection to the engine's KV file (real SQLite fault injection).
void exec_sql_4045(const fs::path& db_path, const std::string& sql) {
    ScopedTestSqlite3 db;
    REQUIRE(sqlite3_open(db_path.string().c_str(), &db.raw) == SQLITE_OK);
    sqlite3_busy_timeout(db.raw, 5000);
    char* err = nullptr;
    const int rc = sqlite3_exec(db.raw, sql.c_str(), nullptr, nullptr, &err);
    if (err)
        sqlite3_free(err);
    REQUIRE(rc == SQLITE_OK);
}
/// Make every baseline write whose key matches `key_like` (a SQL LIKE pattern) fail for real,
/// while rule and journal writes keep succeeding. BEFORE INSERT fires for the upsert too.
void fail_baseline_writes_4045(const fs::path& db_path, const std::string& key_like = "baseline:%") {
    exec_sql_4045(db_path, "CREATE TRIGGER yuzu_test_4045_fail BEFORE INSERT ON kv_store WHEN "
                           "NEW.key LIKE '" + key_like +
                               "' BEGIN SELECT RAISE(ABORT,'injected baseline write failure'); END;");
}
void heal_baseline_writes_4045(const fs::path& db_path) {
    exec_sql_4045(db_path, "DROP TRIGGER yuzu_test_4045_fail;");
}
/// Joins on scope exit, so a REQUIRE that throws cannot unwind past a joinable std::thread.
struct Join4045 {
    explicit Join4045(std::thread& thread) : t(thread) {}
    Join4045(const Join4045&) = delete;
    Join4045& operator=(const Join4045&) = delete;
    std::thread& t;
    ~Join4045() {
        if (t.joinable())
            t.join();
    }
};
/// Clears every engine and persister test hook on ANY exit, including a failing REQUIRE. The
/// hooks capture test locals by reference, so one left installed would let the fixture's own
/// stop() pass (or the drain worker) invoke a dangling hook while the failure unwinds. Declare
/// it AFTER the locals the hooks capture so it destructs BEFORE them.
struct HookGuard4045 {
    explicit HookGuard4045(GuardianEngine& engine) : e(engine) {}
    HookGuard4045(const HookGuard4045&) = delete;
    HookGuard4045& operator=(const HookGuard4045&) = delete;
    GuardianEngine& e;
    ~HookGuard4045() {
        e.set_apply_post_drain_hook_for_test(nullptr);
        e.set_seed_read_hook_for_test(nullptr);
        e.set_post_attach_hook_for_test(nullptr);
        e.set_stop_stage_hook_for_test(nullptr);
        if (auto* p = e.baseline_persister_for_test()) {
            p->set_post_snapshot_hook_for_test(nullptr);
            p->set_post_write_hook_for_test(nullptr);
        }
    }
};
std::vector<OutboxEntry> compliance_4045(SparkReconcileFixture& f, const std::string& rule_id) {
    std::lock_guard<std::mutex> lk{f.sent_mu};
    std::vector<OutboxEntry> out;
    for (const auto& e : f.sent)
        if (e.domain == yuzu::agent::OutboxDomain::Compliance && e.rule_id == rule_id)
            out.push_back(e);
    return out;
}
bool has_compliant_4045(SparkReconcileFixture& f, const std::string& rule_id) {
    for (const auto& e : compliance_4045(f, rule_id))
        if (e.drift.compliant)
            return true;
    return false;
}
/// The first NON-compliant (drift) entry for `rule_id`, if one has been sent.
std::optional<OutboxEntry> first_drift_4045(SparkReconcileFixture& f, const std::string& rule_id) {
    for (const auto& e : compliance_4045(f, rule_id))
        if (!e.drift.compliant)
            return e;
    return std::nullopt;
}
std::optional<nlohmann::json> baseline_record_4045(KvStore& kv, const std::string& rule_id) {
    auto v = kv.get(GuardianEngine::kv_namespace(), "baseline:" + rule_id);
    if (!v)
        return std::nullopt;
    return nlohmann::json::parse(*v);
}
std::string hash_of_4045(const fs::path& p) { return yuzu::agent::sha256_file(p); }
/// A production budget with ONLY its wall replaced, so a test of the tuple or failure limits
/// keeps the production values for those and a host stall cannot end a pass early.
yuzu::agent::GuardianBaselinePassBudget with_wall_4045(yuzu::agent::GuardianBaselinePassBudget b,
                                                       std::chrono::milliseconds wall) {
    b.max_wall = wall;
    return b;
}

} // namespace

TEST_CASE("#4045 E1: Spark's first capture is persisted and a full_sync re-arm keeps it "
          "(headline: no laundered compliant)",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t; // declared first: outlives the fixture's engine
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file();
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);

    f.apply(make_file_hash_rule("r1", target.string()));
    eval_initial_4045(*f.engine, target);
    REQUIRE(yuzu::test::spin_until([&] { return has_compliant_4045(f, "r1"); }));
    CHECK(compliance_4045(f, "r1").front().drift.expected_value == h_a);

    persist_now_4045(*f.engine);
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value()); // the capture was persisted
    CHECK(rec->value("schema", -1) == 1);
    CHECK(rec->value("fingerprint", std::string{}) == baseline_fingerprint_4045(target));
    CHECK(rec->value("hash", std::string{}) == h_a);

    // The file drifts, then a fleet push that CHANGES the rule re-arms it (full_sync detach +
    // attach). Changed content is needed since #4415: an identical push of a healthy rule whose
    // persisted baseline equals the live one is a skip and keeps the live baseline instead (that
    // path is pinned in test_guardian_spark_reapply_skip_engine.cpp, case 4a).
    Spark4045Target::write(target, "content B, longer");
    const std::string h_b = hash_of_4045(target);
    REQUIRE(h_b != h_a);
    f.apply(renamed_rule(make_file_hash_rule("r1", target.string()), "r1-v2"), /*full_sync=*/true);
    eval_initial_4045(*f.engine, target);

    // The re-armed generation is seeded with A, so B is DRIFT, not a re-baselined compliant.
    REQUIRE(yuzu::test::spin_until([&] { return first_drift_4045(f, "r1").has_value(); }));
    const auto drift = first_drift_4045(f, "r1");
    CHECK(drift->drift.expected_value == h_a);
    CHECK(drift->drift.detected_value == h_b);
    const auto after = baseline_record_4045(*f.kv, "r1");
    REQUIRE(after.has_value());
    CHECK(after->value("hash", std::string{}) == h_a); // the guard never lets drift replace it
}

TEST_CASE("#4045 E2: the apply_rules drain persists a failed-then-recovered capture BEFORE the "
          "re-arm seeds",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at apply(): see the ARM-TIME EVAL note above
    const auto rule = make_file_hash_rule("r1", target.string());

    f.apply(rule); // apply()'s own rule write needs the table, so break it AFTER
    drop_kv_store_table_for_test(f.db_.path);
    Spark4045Target::write(target, "content A"); // the first good read: the capture's persist
    const std::string h_a = hash_of_4045(target); // attempt must fail and stay staged
    eval_initial_4045(*f.engine, target);
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // The enqueue-triggered worker attempt has provably run and failed...
    REQUIRE(yuzu::test::spin_until([&] { return persister->persist_failures() >= 1; }));
    // ...and the worker is now parked for good. Without this the worker, woken by the re-arm's
    // own teardown enqueues, could persist the still-staged capture before apply_rules reaches its
    // seed read and the test would pass without apply_rules' drain. From here ONLY that drain
    // can persist A, and entries are read straight off the runtime (no worker to send them).
    f.engine->drain_worker_for_test()->stop();

    Spark4045Target::write(target, "content B, longer");
    const std::string h_b = hash_of_4045(target);
    recreate_kv_store_table_for_test(f.db_.path);
    // Changed content, so the push re-arms the rule and reads the seed: an identical push whose
    // seed equals the live baseline is a skip (#4415) and would never reach the seed read.
    f.apply(renamed_rule(rule, "r1-v2"), /*full_sync=*/true); // no seam call
    eval_initial_4045(*f.engine, target);

    std::vector<OutboxEntry> drained;
    REQUIRE(yuzu::test::spin_until([&] {
        rt->drain([&](const OutboxEntry& e) {
            drained.push_back(e);
            return SendResult::Sent;
        });
        for (const auto& e : drained)
            if (e.domain == yuzu::agent::OutboxDomain::Compliance && !e.drift.compliant &&
                e.drift.expected_value == h_a && e.drift.detected_value == h_b)
                return true;
        return false;
    }));
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
}

TEST_CASE("#4045 E3: a failed persist is counted, stays staged and is retried; success clears it",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at apply(): see the ARM-TIME EVAL note above

    f.apply(make_file_hash_rule("r1", target.string()));
    drop_kv_store_table_for_test(f.db_.path);
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);
    eval_initial_4045(*f.engine, target);
    const auto failed_pass = persist_now_4045(*f.engine);
    CHECK(failed_pass.failed == 1);

    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(yuzu::test::spin_until([&] { return persister->persist_failures() >= 1; }));
    // Never dropped: a failed tuple was never out of staging (snapshot-and-erase-by-identity).
    CHECK(rt->staged_baseline_count_for_test() == 1);

    recreate_kv_store_table_for_test(f.db_.path);
    persist_now_4045(*f.engine);
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
    CHECK(yuzu::test::spin_until([&] { return rt->staged_baseline_count_for_test() == 0; }));
}

TEST_CASE("#4045 E4: a retarget persists the new target's capture over the old record",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path p1 = t.file("one.txt");
    const fs::path p2 = t.file("two.txt");
    Spark4045Target::write(p1, "content A");
    Spark4045Target::write(p2, "content C, a different target");
    const std::string h_c = hash_of_4045(p2);

    f.apply(make_file_hash_rule("r1", p1.string()));
    eval_initial_4045(*f.engine, p1);
    REQUIRE(yuzu::test::spin_until([&] { return has_compliant_4045(f, "r1"); }));
    persist_now_4045(*f.engine);
    const auto first = baseline_record_4045(*f.kv, "r1");
    REQUIRE(first.has_value()); // the capture was persisted
    CHECK(first->value("fingerprint", std::string{}) == baseline_fingerprint_4045(p1));

    // Same rule_id re-authored against a different path (non-full_sync replace): the seed's
    // fingerprint mismatch means "capture fresh", and that capture replaces the record.
    f.apply(make_file_hash_rule("r1", p2.string()), /*full_sync=*/false);
    eval_initial_4045(*f.engine, p2);
    persist_now_4045(*f.engine);

    REQUIRE(yuzu::test::spin_until([&] {
        const auto rec = baseline_record_4045(*f.kv, "r1");
        return rec && rec->value("fingerprint", std::string{}) == baseline_fingerprint_4045(p2);
    }));
    const auto rec = baseline_record_4045(*f.kv, "r1");
    CHECK(rec->value("hash", std::string{}) == h_c);
    // A fresh capture on the new target is compliant: never a drift against the OLD target.
    CHECK_FALSE(first_drift_4045(f, "r1").has_value());
}

TEST_CASE("#4045 E5: the overwrite guard holds on the Spark path (a refusal is counted apart, "
          "not a failure)",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at apply(): see the ARM-TIME EVAL note above

    f.apply(make_file_hash_rule("r1", target.string())); // Absent record: the capture path
    drop_kv_store_table_for_test(f.db_.path);
    Spark4045Target::write(target, "content A");
    eval_initial_4045(*f.engine, target); // capture staged; the worker's attempt fails, stays staged
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(yuzu::test::spin_until([&] { return persister->persist_failures() >= 1; }));
    // Parked for good: a late worker cycle must not run the guard between the table coming
    // back and the direct write below: it could read the recreated empty table as Absent and
    // write and consume the staged capture, or read the record set below and refuse it. (A failed
    // read, Failed since #9077, writes and consumes nothing, so it would not race.)
    f.engine->drain_worker_for_test()->stop();

    // The table returns holding a DIFFERENT well-formed baseline for the same target (as if
    // the arm-time seed read had failed while a good record existed). Written directly, not
    // via the guard, so a late worker cycle cannot make this setup itself refuse.
    recreate_kv_store_table_for_test(f.db_.path);
    const std::string h_x(64, 'a');
    nlohmann::json existing;
    existing["schema"] = 1;
    existing["fingerprint"] = baseline_fingerprint_4045(target);
    existing["hash"] = h_x;
    REQUIRE(f.kv->set(GuardianEngine::kv_namespace(), "baseline:r1", existing.dump()));

    const auto failures_before = f.engine->baseline_persist_failures();
    const auto outcome = persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    CHECK(outcome.written == 0); // the guard refused: first capture on record wins
    CHECK(outcome.refused == 1);
    CHECK(outcome.failed == 0);  // ...and a refusal is not a failure (erased, never retried)
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_x);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    // Counted on its own accessor, NOT in the failure aggregate (the guard worked).
    CHECK(f.engine->baseline_persist_refusals() == 1);
    CHECK(f.engine->baseline_persist_failures() == failures_before);
}

TEST_CASE("#4045 E6: a production-order restart re-seeds Spark's persisted capture",
          "[spark][guardian][baseline][reconcile][boot]") {
    // Two-phase production-order pattern (wire_spark_engine BEFORE start_local) of "a
    // production-order restart reconstructs unsupported_rules_ from cached KV", inlined on
    // purpose: no shared production-order fixture is added here.
    Spark4045Target t;
    const auto kv_path = unique_kv_path();
    yuzu::test::TempDbFile db{kv_path};
    const fs::path target = t.file();
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);
    const auto rule = make_file_hash_rule("r1", target.string());

    // Phase 1: arm, capture, persist, shut down.
    {
        auto opened = KvStore::open(kv_path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark_engine;
        REQUIRE(spark_engine.register_mechanism(SparkType::File,
                                                std::make_unique<FakeServiceMechanism>())
                    .has_value());
        spark_engine.start();
        GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
        REQUIRE(engine.start_local().has_value());
        engine.wire_spark_engine(&spark_engine, false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

        gpb::GuaranteedStatePush p;
        p.set_full_sync(true);
        *p.add_rules() = rule;
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                    .exit_code == 0);
        REQUIRE(yuzu::test::spin_until([&] {
            engine.journal_maintenance_tick();
            return engine.spark_armed_rule_count() == 1 && engine.ack_pending_count_for_test() == 0 &&
                   engine.active_io_workers() == 0;
        }));
        eval_initial_4045(engine, target);
        persist_now_4045(engine);
        engine.stop();
        spark_engine.stop();
    }

    // The target drifts while the agent is down.
    Spark4045Target::write(target, "content B, longer");
    const std::string h_b = hash_of_4045(target);
    REQUIRE(h_b != h_a);

    // Phase 2: a fresh boot over the same store, in PRODUCTION order, with no push.
    std::mutex sent_mu;
    std::vector<OutboxEntry> sent;
    auto opened = KvStore::open(kv_path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::File, std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    engine.wire_spark_engine(&spark_engine, false, [&](const OutboxEntry& e) {
        std::lock_guard<std::mutex> lk{sent_mu};
        sent.push_back(e);
        return SendResult::Sent;
    });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
    REQUIRE(engine.start_local().has_value());
    // The boot arm settles OFF-lock; evaluate_key returns early while the key is not yet armed.
    REQUIRE(yuzu::test::spin_until([&] {
        engine.journal_maintenance_tick();
        return engine.spark_armed_rule_count() == 1 && engine.ack_pending_count_for_test() == 0 &&
               engine.active_io_workers() == 0;
    }));
    eval_initial_4045(engine, target);

    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{sent_mu};
        for (const auto& e : sent)
            if (e.domain == yuzu::agent::OutboxDomain::Compliance && e.rule_id == "r1" &&
                !e.drift.compliant)
                return e.drift.expected_value == h_a && e.drift.detected_value == h_b;
        return false;
    }));
    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#4045 E7: prefer_spark=false is inert (nothing staged, no record)",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    yuzu::test::TempDbFile db{unique_kv_path()};
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::File, std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false}; // the production default
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);

    const fs::path target = t.file();
    Spark4045Target::write(target, "content A");
    gpb::GuaranteedStatePush p;
    p.set_full_sync(true);
    *p.add_rules() = make_file_hash_rule("r1", target.string());
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, p.SerializeAsString())
                .exit_code == 0);

    auto* rt = engine.spark_runtime_for_test();
    REQUIRE(rt != nullptr); // the runtime exists even under prefer_spark=false...
    eval_initial_4045(engine, target); // ...but no key is armed on it, so this is a no-op
    CHECK(engine.spark_armed_rule_count() == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK_FALSE(kv.get(GuardianEngine::kv_namespace(), "baseline:r1").has_value());

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#4045 E8: stop() flushes a still-staged capture",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at apply(): see the ARM-TIME EVAL note above

    f.apply(make_file_hash_rule("r1", target.string()));
    drop_kv_store_table_for_test(f.db_.path);
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);
    eval_initial_4045(*f.engine, target); // staged; the worker's attempt fails, stays staged
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(yuzu::test::spin_until([&] { return persister->persist_failures() >= 1; }));

    recreate_kv_store_table_for_test(f.db_.path);
    f.engine->stop(); // the final drain runs after the worker is joined and begin_stop()

    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#4045 E9: the drain worker alone persists a capture (no seam, no apply_rules, no stop)",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file();
    // PRESENT at apply(): the arm-time evaluation captures it.
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);

    f.apply(make_file_hash_rule("r1", target.string()));

    // The periodic backstop is pinned at one hour, so only the capture's compliant-edge enqueue
    // can wake the worker: nothing here calls the persist seam, re-enters apply_rules, or stops
    // the engine, so this fails if the worker loop does not run the persist step.
    REQUIRE(yuzu::test::spin_until(
        [&] { return baseline_record_4045(*f.kv, "r1").has_value(); }));
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
    // The worker erases the entry from staging just AFTER its write returns, so the record can
    // be visible a moment before staging is empty: wait for the end state.
    CHECK(yuzu::test::spin_until(
        [&] { return f.engine->spark_runtime_for_test()->staged_baseline_count_for_test() == 0; }));

    // A healthy persist is a zero count, and a zero count ships no heartbeat tag.
    CHECK(f.engine->baseline_persist_failures() == 0);
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_baseline_persist_heartbeat_tags(tags, f.engine->baseline_persist_failures());
    CHECK(tags.empty());
}

TEST_CASE("#4045 E10: a failing baseline persist surfaces on the heartbeat tag",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at apply(): see the ARM-TIME EVAL note above

    f.apply(make_file_hash_rule("r1", target.string()));
    drop_kv_store_table_for_test(f.db_.path);
    Spark4045Target::write(target, "content A");
    eval_initial_4045(*f.engine, target); // staged; the persist attempt fails and stays staged
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(yuzu::test::spin_until([&] { return persister->persist_failures() >= 1; }));

    // The heartbeat reads the engine accessor; it must carry the persister's failure count.
    CHECK(f.engine->baseline_persist_failures() >= 1);
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_baseline_persist_heartbeat_tags(tags, f.engine->baseline_persist_failures());
    REQUIRE(tags.count("yuzu.guardian_baseline_persist_failures") == 1);
    CHECK(std::stoull(tags.at("yuzu.guardian_baseline_persist_failures")) >= 1);
    recreate_kv_store_table_for_test(f.db_.path); // let the stop() flush succeed quietly
}

// ── #4045 adversarial-review fixes ───────────────────────────────────────────────────────
// C4045-1: persist-before-seed must hold even when an in-flight evaluation of the OLD
// generation stages its first-ever capture AFTER apply_rules' drain. The two engine seams fire
// at the exact windows (post-drain; post-seed-read) so the interleaving is deterministic: the
// hook body runs the old generation's evaluation inline (it is still live), and the file then
// changes A -> B. Without the fence the replacement finds no record, captures B as compliant
// and never reports drift; with it the replacement is seeded from the staged A.
//
// The drain worker is stopped first so it cannot persist A on its own wake (that would make the
// KV seed find A and the test pass without the fence).
namespace {

enum class HookPoint4045 { PostDrain, PostSeedRead };

void run_old_gen_stages_late_4045(bool full_sync, HookPoint4045 where) {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at the first apply: no capture yet
    const auto rule = make_file_hash_rule("r1", target.string());
    f.apply(rule);
    // The arm-time evaluation (it reads the ABSENT target and reports it) runs asynchronously
    // after apply() settles. Wait until it is observed, BEFORE the target is written, so it can
    // never read A early, stage it ahead of the hook and make this exercise the drain instead
    // of the fence. Only then park the worker.
    REQUIRE(yuzu::test::spin_until([&] { return !compliance_4045(f, "r1").empty(); }));
    f.engine->drain_worker_for_test()->stop();

    auto* rt = f.engine->spark_runtime_for_test();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(rt != nullptr);
    REQUIRE(persister != nullptr);
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);
    std::string h_b;

    auto old_generation_stages_then_file_drifts = [&] {
        eval_initial_4045(*f.engine, target); // the still-live OLD generation reads A and stages it
        CHECK(rt->staged_baseline_count_for_test() == 1);
        Spark4045Target::write(target, "content B, longer");
        h_b = hash_of_4045(target);
    };
    HookGuard4045 hooks{*f.engine};
    if (where == HookPoint4045::PostDrain)
        f.engine->set_apply_post_drain_hook_for_test(old_generation_stages_then_file_drifts);
    else
        f.engine->set_seed_read_hook_for_test(
            [&](const std::string&) { old_generation_stages_then_file_drifts(); });

    f.apply(rule, full_sync);
    f.engine->set_apply_post_drain_hook_for_test(nullptr);
    f.engine->set_seed_read_hook_for_test(nullptr);
    REQUIRE_FALSE(h_b.empty()); // the hook ran
    REQUIRE(h_b != h_a);
    eval_initial_4045(*f.engine, target);

    // The replacement generation must be seeded with A, so B is DRIFT against A.
    std::vector<OutboxEntry> drained;
    const bool drifted = yuzu::test::spin_until([&] {
        rt->drain([&](const OutboxEntry& e) {
            drained.push_back(e);
            return SendResult::Sent;
        });
        for (const auto& e : drained)
            if (e.domain == yuzu::agent::OutboxDomain::Compliance && !e.drift.compliant &&
                e.drift.expected_value == h_a && e.drift.detected_value == h_b)
                return true;
        return false;
    });
    CHECK(drifted); // RED without the fence: the replacement captured B as compliant
    for (const auto& e : drained) // and never a compliant edge on B
        CHECK_FALSE((e.domain == yuzu::agent::OutboxDomain::Compliance && e.drift.compliant &&
                     e.drift.expected_value == h_b));

    // The durable record is the first capture, A.
    (void)persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
}

} // namespace

TEST_CASE("#4045 E11: a capture the old generation stages after the apply drain still seeds a "
          "full_sync re-arm",
          "[spark][guardian][baseline][reconcile]") {
    run_old_gen_stages_late_4045(/*full_sync=*/true, HookPoint4045::PostDrain);
}

TEST_CASE("#4045 E12: a capture the old generation stages after the apply drain still seeds a "
          "same-id replace",
          "[spark][guardian][baseline][reconcile]") {
    run_old_gen_stages_late_4045(/*full_sync=*/false, HookPoint4045::PostDrain);
}

TEST_CASE("#4045 E13: a capture staged between the seed read and the attach still seeds the "
          "replacement (the old generation is live until attach_core detaches it)",
          "[spark][guardian][baseline][reconcile]") {
    run_old_gen_stages_late_4045(/*full_sync=*/false, HookPoint4045::PostSeedRead);
}

TEST_CASE("#4045 E14a: the persister's seed fence is held from a baseline-on-arm seed read "
          "THROUGH attach_rule (past attach_core's staged read) and released when the reconcile "
          "returns",
          "[spark][guardian][baseline][reconcile]") {
    // The fence is REQUIRED (not an optimisation) now that an entry leaves staging after its
    // write: without it a worker pass could write and erase a capture between the engine's KV
    // seed read and attach_core's staged read, and neither read would see it (E17 drives that
    // schedule end to end). persist_mu_ is the pass lock; the engine holds it from the seed
    // read through attach_rule. Probed from another thread (try_lock on the owning thread
    // would be undefined) at the post-seed-read hook AND at the post-attach hook (which fires
    // after attach_rule has returned, so after attach_core's staged read): releasing the fence
    // anywhere earlier turns the second probe red. The worker is parked first so it
    // cannot hold persist_mu_ itself at any probe (every wake takes it for one pass), which
    // would satisfy a "held" probe without the fence and fail the "released" one.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    const fs::path target = t.file();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    std::atomic<int> fires{0};
    std::atomic<int> attach_fires{0};
    std::atomic<bool> held_in_hook{false};
    std::atomic<bool> held_post_attach{false};
    HookGuard4045 hooks{*f.engine};
    f.engine->set_seed_read_hook_for_test([&](const std::string&) {
        fires.fetch_add(1);
        std::thread probe([&] { held_in_hook.store(persister->seed_fence_held_for_test()); });
        probe.join();
    });
    f.engine->set_post_attach_hook_for_test([&](const std::string&) {
        attach_fires.fetch_add(1);
        std::thread probe([&] { held_post_attach.store(persister->seed_fence_held_for_test()); });
        probe.join();
    });
    f.apply(make_file_hash_rule("r1", target.string()));
    f.engine->set_seed_read_hook_for_test(nullptr);
    f.engine->set_post_attach_hook_for_test(nullptr);
    REQUIRE(fires.load() >= 1);
    REQUIRE(attach_fires.load() >= 1);
    CHECK(held_in_hook.load());     // RED without the fence: persist_mu_ is free at the seed read
    CHECK(held_post_attach.load()); // RED if released before the attach returns
    bool held_after = true;
    std::thread probe([&] { held_after = persister->seed_fence_held_for_test(); });
    probe.join();
    CHECK_FALSE(held_after); // released when reconcile returns
}

TEST_CASE("#4045 E14b: a drain waiting on an in-flight worker pass makes that pass yield, and its "
          "own pass is bounded by its BUDGET: a failing KV costs at most max_failures failed "
          "writes, never one per staged capture",
          "[spark][guardian][baseline][reconcile]") {
    // A worker pass is parked mid-flight (post-snapshot hook, persist_mu_ held) while
    // apply_rules' own drain arrives and waits behind it. The worker pass yields to the waiter
    // before its first write, and the apply's pass attempts at most max_failures (3) writes
    // (an unbudgeted loop would make 6 for the 6 staged captures, one that stops at the first
    // failure would make 1), and the staged captures stay visible to attach_core (still in staging) the whole time.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file();
    const auto rule = make_file_hash_rule("r1", target.string());
    f.apply(rule);
    REQUIRE(yuzu::test::spin_until([&] { return !compliance_4045(f, "r1").empty(); }));
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);

    fail_baseline_writes_4045(f.db_.path); // rule/journal writes keep working; baseline ones fail
    constexpr int kN = 6;
    for (int i = 0; i < kN; ++i)
        rt->stage_baseline_for_test("s" + std::to_string(i), "/yuzu_test_4045_b/" + std::to_string(i),
                                    std::string(64, 'a'));
    const auto failures_before = persister->persist_failures();

    std::atomic<bool> in_pass{false};
    std::atomic<bool> release{false};
    std::atomic<std::size_t> staged_in_pass{0};
    std::atomic<bool> hook_armed{true};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_snapshot_hook_for_test([&] {
        if (!hook_armed.exchange(false))
            return; // only the first pass parks
        staged_in_pass.store(rt->staged_baseline_count_for_test());
        in_pass.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    GuardianBaselinePersister::Outcome worker_pass;
    std::thread p1([&] {
        worker_pass = persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Worker);
    });
    Join4045 join_p1{p1};
    REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));

    int apply_exit = -1;
    std::atomic<bool> apply_done{false};
    std::thread a([&] {
        apply_exit = f.dispatch_raw(rule, /*full_sync=*/false).exit_code;
        apply_done.store(true);
    });
    Join4045 join_a{a};
    // apply_rules' forced drain is now blocked behind the parked pass: observed, not slept.
    REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
    CHECK_FALSE(apply_done.load());
    CHECK(staged_in_pass.load() == static_cast<std::size_t>(kN)); // visible while the pass runs

    release.store(true);
    p1.join();
    a.join();
    persister->set_post_snapshot_hook_for_test(nullptr);
    CHECK(worker_pass.yielded); // the waiting apply drain goes first
    CHECK(worker_pass.failed == 0);
    CHECK(worker_pass.written == 0);
    CHECK_FALSE(worker_pass.budget_exhausted);
    CHECK(apply_exit == 0);
    // One failed PASS: the apply drain's, 3 writes (max_failures), not one per staged capture.
    CHECK(persister->persist_failures() == failures_before + 1);
    CHECK(rt->staged_baseline_count_for_test() == static_cast<std::size_t>(kN)); // none lost
    heal_baseline_writes_4045(f.db_.path);
}

TEST_CASE("#4045 E17: a pass launched between the seed read and the attach cannot hide "
          "the capture: the replacement still drifts against it (the fence keeps the race closed)",
          "[spark][guardian][baseline][reconcile]") {
    // The schedule that makes the fence REQUIRED: T_s (engine KV seed read: empty, the capture
    // is only staged) < W (a pass writes the capture) < E (the pass erases it from staging) <
    // T_a (attach_core's staged read). Without the fence neither read sees the capture, the
    // replacement captures the drifted content as compliant, and no drift is ever reported.
    // Here the seed-read hook launches a racing pass and waits until it has either FINISHED
    // (no fence: it ran in the gap) or is observed BLOCKED on persist_mu_ (fence: lock_waiters
    // is only incremented when the try_lock found the mutex held). Both outcomes are observed,
    // never slept for, so the unmutated run and the mutated run are both deterministic.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at the first apply: no capture yet
    const auto rule = make_file_hash_rule("r1", target.string());
    f.apply(rule);
    REQUIRE(yuzu::test::spin_until([&] { return !compliance_4045(f, "r1").empty(); }));
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(rt != nullptr);
    REQUIRE(persister != nullptr);

    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);
    std::string h_b;
    // After apply_rules' drain: the still-live OLD generation reads A and stages it.
    f.engine->set_apply_post_drain_hook_for_test([&] { eval_initial_4045(*f.engine, target); });

    std::atomic<bool> w_done{false};
    GuardianBaselinePersister::Outcome w_out;
    std::atomic<bool> held_past_attach{false};
    HookGuard4045 hooks{*f.engine};
    // Declared AFTER the guard: on a failing REQUIRE the thread is joined before the hooks it
    // may still be reading are cleared.
    std::thread w;
    Join4045 join_w{w};
    // The fence must span the ATTACH too: the racing pass launched at the seed read is
    // still blocked, not finished, when attach_rule has returned.
    f.engine->set_post_attach_hook_for_test([&](const std::string&) {
        held_past_attach.store(!w_done.load() && persister->lock_waiters_for_test() >= 1);
    });
    f.engine->set_seed_read_hook_for_test([&](const std::string&) {
        // The seed read just found the KV empty. Launch the pass, then drift the file.
        // A Forced pass, not a Worker one: a Worker pass DEFERS for the whole apply_rules (E37,
        // E38), so it would never reach the lock here. The fence must still hold against any
        // pass that does, and the boot re-arm (start_local), which has no ApplyScope, can be
        // raced by a real worker pass.
        w = std::thread([&] {
            w_out = persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
            w_done.store(true);
        });
        CHECK(yuzu::test::spin_until(
            [&] { return w_done.load() || persister->lock_waiters_for_test() >= 1; }));
        Spark4045Target::write(target, "content B, longer");
        h_b = hash_of_4045(target);
    });
    f.apply(rule, /*full_sync=*/false);
    f.engine->set_apply_post_drain_hook_for_test(nullptr);
    f.engine->set_seed_read_hook_for_test(nullptr);
    if (w.joinable())
        w.join();
    REQUIRE_FALSE(h_b.empty()); // the hook ran
    REQUIRE(h_b != h_a);
    CHECK(held_past_attach.load()); // RED if the fence is released before attach_rule returns
    CHECK(w_out.written == 1); // the pass did run, after the reconcile released the fence

    eval_initial_4045(*f.engine, target);
    std::vector<OutboxEntry> drained;
    const bool drifted = yuzu::test::spin_until([&] {
        rt->drain([&](const OutboxEntry& e) {
            drained.push_back(e);
            return SendResult::Sent;
        });
        for (const auto& e : drained)
            if (e.domain == yuzu::agent::OutboxDomain::Compliance && !e.drift.compliant &&
                e.drift.expected_value == h_a && e.drift.detected_value == h_b)
                return true;
        return false;
    });
    CHECK(drifted); // RED without the fence: the replacement captured B as compliant
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
}

// C4045-2: every staging-loss channel must reach the heartbeat aggregate.
TEST_CASE("#4045 E15: failed staging attempts and displaced captures surface on the heartbeat tag",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    // Parked first: a worker pass between the inserts would persist and erase them.
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    CHECK(f.engine->baseline_persist_failures() == 0);

    // A retarget over a still-unpersisted capture loses the first capture (A -> B)...
    rt->stage_baseline_for_test("cap-rule", "/yuzu_test_4045_cap/a", std::string(64, 'a'));
    rt->stage_baseline_for_test("cap-rule", "/yuzu_test_4045_cap/b", std::string(64, 'b'));
    CHECK(rt->staged_baseline_drops() == 1);
    CHECK(f.engine->baseline_persist_failures() == 1);
    // ...and an allocation failure while staging drops the new capture.
    rt->fail_next_stage_baseline_for_test();
    rt->stage_baseline_for_test("alloc-rule", "/yuzu_test_4045_cap/c", std::string(64, 'c'));
    CHECK(rt->staged_baseline_drops() == 2);

    // No KV write failed and nothing threw: the ONLY signal is the drops, and it is exported.
    CHECK(f.engine->baseline_persist_failures() == 2);
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_baseline_persist_heartbeat_tags(tags, f.engine->baseline_persist_failures());
    REQUIRE(tags.count("yuzu.guardian_baseline_persist_failures") == 1);
    CHECK(tags.at("yuzu.guardian_baseline_persist_failures") == "2");
    CHECK(std::string{yuzu::agent::kGuardianBaselinePersistFailuresTag} ==
          "yuzu.guardian_baseline_persist_failures");
}

TEST_CASE("#4045 E16: a capture staged with no KV store is counted, logged once and kept",
          "[spark][guardian][baseline][reconcile]") {
    // A standalone persister over a null store and the fixture's runtime (the engine itself
    // refuses apply_rules without a store, so the engine-level path cannot stage this).
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    rt->stage_baseline_for_test("r1", "/yuzu_test_4045_nostore", std::string(64, 'b'));
    REQUIRE(rt->staged_baseline_count_for_test() == 1);

    yuzu::agent::GuardianBaselinePersister no_store{nullptr};
    CHECK(no_store.no_store_pending() == 0);
    (void)no_store.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    (void)no_store.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    (void)no_store.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    CHECK(no_store.no_store_pending() == 3);       // counted per pass that finds a capture
    CHECK(no_store.no_store_logs_for_test() == 1); // ...but logged ONCE
    CHECK(no_store.persist_failures() == 0);
    CHECK(rt->staged_baseline_count_for_test() == 1); // never discarded

    // Nothing staged -> nothing counted (a quiescent no-store engine is not an incident).
    rt->erase_staged_baselines_if_unchanged(rt->snapshot_staged_baselines());
    (void)no_store.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    CHECK(no_store.no_store_pending() == 3);
}

// ── #4045: budgeted passes, rotation, backoff, stop flush ─────────────────────────────────
TEST_CASE("#4045 E18: a failing tuple does NOT block the ones behind it (no head-of-line "
          "starvation), and a pass gives up after max_failures failed writes",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // Only the tuple and failure budgets are under test: a 1 h wall keeps a host stall from
    // ending a pass early (the wall budget has its own injected-clock cases, E25 and E26).
    // The tuple and failure limits are the production ones (kBaselinePassBudget): only the wall
    // is replaced, so this case still goes RED if a production limit changes.
    persister->set_budgets_for_test(
        with_wall_4045(yuzu::agent::kBaselinePassBudget, std::chrono::hours{1}),
        with_wall_4045(yuzu::agent::kBaselineStopBudget, std::chrono::hours{1}));
    for (int i = 0; i < 5; ++i)
        rt->stage_baseline_for_test("r" + std::to_string(i), "/yuzu_test_4045_e18/" + std::to_string(i),
                                    std::string(64, 'a'));
    // r0, the FIRST tuple in rule_id order, fails for real on every pass (a per-key fault). A
    // pass that stopped at the first failure would persist none of the five behind it.
    fail_baseline_writes_4045(f.db_.path, "baseline:r0");

    const auto out = persist_now_4045(*f.engine);
    CHECK(out.written == 4);
    CHECK(out.failed == 1);
    CHECK_FALSE(out.budget_exhausted);
    CHECK(persister->persist_failures() == 1); // one failed PASS
    CHECK(rt->staged_baseline_count_for_test() == 1); // only r0 stays staged
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
    CHECK(baseline_record_4045(*f.kv, "r1").has_value());
    CHECK(baseline_record_4045(*f.kv, "r4").has_value());

    // A GLOBAL fault: every write fails. The pass attempts max_failures (3) of the 5 and stops;
    // it is still ONE failed pass, and nothing is lost.
    heal_baseline_writes_4045(f.db_.path);
    rt->erase_staged_baselines_if_unchanged(rt->snapshot_staged_baselines());
    for (int i = 0; i < 5; ++i)
        rt->stage_baseline_for_test("g" + std::to_string(i), "/yuzu_test_4045_e18g/" + std::to_string(i),
                                    std::string(64, 'b'));
    fail_baseline_writes_4045(f.db_.path);
    const auto before = persister->persist_failures();
    const auto global = persist_now_4045(*f.engine);
    CHECK(global.written == 0);
    CHECK(global.failed == 3); // max_failures
    CHECK(persister->persist_failures() == before + 1);
    CHECK(rt->staged_baseline_count_for_test() == 5); // none lost, two never attempted
    CHECK_FALSE(baseline_record_4045(*f.kv, "g4").has_value());

    heal_baseline_writes_4045(f.db_.path);
    const auto healed = persist_now_4045(*f.engine);
    CHECK(healed.written == 5);
    CHECK(healed.failed == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(baseline_record_4045(*f.kv, "g4").has_value());
}

TEST_CASE("#4045 E19: staging has no cap and a pass has a tuple budget: 300 captures all persist "
          "over back-to-back budget-exhausted passes, none dropped",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(rt != nullptr);
    REQUIRE(persister != nullptr);
    constexpr int kN = 300; // more than a fixed staging cap of 256 would hold
    // Only the tuple budget is under test; a 1 h wall keeps a host stall from ending a pass early.
    // The limits are the production ones, so a changed kBaselinePassBudget goes RED here.
    persister->set_budgets_for_test(
        with_wall_4045(yuzu::agent::kBaselinePassBudget, std::chrono::hours{1}),
        with_wall_4045(yuzu::agent::kBaselineStopBudget, std::chrono::hours{1}));
    for (int i = 0; i < kN; ++i)
        rt->stage_baseline_for_test("r" + std::to_string(i), "/yuzu_test_4045_e19/" + std::to_string(i),
                                    std::string(64, 'a'));
    CHECK(rt->staged_baseline_count_for_test() == static_cast<std::size_t>(kN));
    CHECK(f.engine->baseline_persist_failures() == 0); // nothing dropped

    // 64 tuples per pass (kBaselinePassBudget): 4 full passes report budget_exhausted, the
    // 5th drains the last 44. A budget-exhausted pass is NOT a failure and sets no backoff.
    std::size_t written = 0;
    int passes = 0;
    int exhausted = 0;
    while (rt->staged_baseline_count_for_test() != 0 && passes < 20) {
        const auto out = persist_now_4045(*f.engine);
        ++passes;
        written += out.written;
        CHECK(out.failed == 0);
        if (out.budget_exhausted)
            ++exhausted;
    }
    CHECK(written == static_cast<std::size_t>(kN));
    CHECK(passes == 5);
    CHECK(exhausted == 4);
    CHECK(persister->persist_failures() == 0);
    CHECK(persister->backoff_for_test() == std::chrono::seconds{0});
    CHECK(baseline_record_4045(*f.kv, "r0").has_value());
    CHECK(baseline_record_4045(*f.kv, "r299").has_value());
}

TEST_CASE("#4045 E20: the worker retry backoff doubles 5 s -> 60 s, forced drains ignore it, "
          "success resets it (injected clock, no sleeps)",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    using Trig = GuardianBaselinePersister::Trigger;
    using namespace std::chrono_literals;

    auto now_s = std::make_shared<std::atomic<std::int64_t>>(1000);
    const auto base = std::chrono::steady_clock::time_point{};
    persister->set_clock_for_test(
        [now_s, base] { return base + std::chrono::seconds{now_s->load()}; });
    rt->stage_baseline_for_test("r1", "/yuzu_test_4045_e20", std::string(64, 'a'));
    fail_baseline_writes_4045(f.db_.path);

    auto w1 = persister->persist_staged(*rt, Trig::Worker);
    CHECK(w1.failed == 1);
    CHECK(persister->backoff_for_test() == 5s);
    now_s->store(1004); // 4 s later: the retry is not due
    auto w2 = persister->persist_staged(*rt, Trig::Worker);
    CHECK(w2.backoff_deferred);
    CHECK(w2.failed == 0);
    CHECK(persister->persist_failures() == 1); // nothing was attempted
    now_s->store(1005); // due
    auto w3 = persister->persist_staged(*rt, Trig::Worker);
    CHECK(w3.failed == 1);
    CHECK(persister->backoff_for_test() == 10s);
    // A forced drain (apply_rules / stop) attempts regardless of the backoff...
    auto f1 = persister->persist_staged(*rt, Trig::Forced);
    CHECK_FALSE(f1.backoff_deferred);
    CHECK(f1.failed == 1);
    CHECK(persister->backoff_for_test() == 20s); // ...and a failed pass widens it
    // The width doubles up to the 60 s cap.
    for (int i = 0; i < 3; ++i) {
        now_s->fetch_add(1000);
        (void)persister->persist_staged(*rt, Trig::Worker);
    }
    CHECK(persister->backoff_for_test() == 60s);
    CHECK(persister->persist_failures() == 6);

    // Healing: once the backoff has elapsed the worker pass writes, and the width resets.
    heal_baseline_writes_4045(f.db_.path);
    now_s->fetch_add(1000);
    auto w4 = persister->persist_staged(*rt, Trig::Worker);
    CHECK(w4.written == 1);
    CHECK(persister->backoff_for_test() == 0s);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    persister->set_clock_for_test({});
}

TEST_CASE("#4045 E21: the heartbeat getter never waits on mtx_ or on a persist pass",
          "[spark][guardian][baseline][reconcile]") {
    // baseline_persist_failures() is lock-free: it must return while apply_rules holds mtx_
    // (the post-drain hook runs with mtx_ held) AND while a persist pass is parked holding
    // persist_mu_. Probed from another thread, bounded by spin_until, so a regression to a
    // mtx_-taking getter fails the CHECK instead of hanging the binary.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);

    std::atomic<bool> got{false};
    std::atomic<std::uint64_t> seen{99};
    std::thread probe;
    Join4045 join_probe{probe};
    std::atomic<bool> hook_ok{false};
    HookGuard4045 hooks{*f.engine};
    f.engine->set_apply_post_drain_hook_for_test([&] {
        probe = std::thread([&] {
            seen.store(f.engine->baseline_persist_failures());
            got.store(true);
        });
        hook_ok.store(yuzu::test::spin_until([&] { return got.load(); }));
    });
    f.apply(make_file_hash_rule("r1", t.file().string()));
    f.engine->set_apply_post_drain_hook_for_test(nullptr);
    CHECK(hook_ok.load()); // RED if the getter takes mtx_ (it would wait for apply_rules)
    CHECK(seen.load() == 0);
    if (probe.joinable())
        probe.join();

    // And while a pass is parked mid-flight holding persist_mu_.
    rt->stage_baseline_for_test("r9", "/yuzu_test_4045_e21", std::string(64, 'a'));
    std::atomic<bool> in_pass{false};
    std::atomic<bool> release{false};
    // Declared AFTER the locals the hook below captures, so it clears the hook before they die.
    HookGuard4045 pass_hooks{*f.engine};
    persister->set_post_snapshot_hook_for_test([&] {
        in_pass.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    std::thread pass([&] { (void)persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced); });
    Join4045 join_pass{pass};
    REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
    std::atomic<bool> got2{false};
    std::thread probe2([&] {
        (void)f.engine->baseline_persist_failures();
        got2.store(true);
    });
    Join4045 join_probe2{probe2};
    CHECK(yuzu::test::spin_until([&] { return got2.load(); }, std::chrono::milliseconds{500}));
    release.store(true);
    pass.join();
    probe2.join();
    persister->set_post_snapshot_hook_for_test(nullptr);
}

TEST_CASE("#4045 E22: a throw out of the snapshot is firewalled and counted on the engine "
          "aggregate, and loses no capture (engine and worker firewalls)",
          "[spark][guardian][baseline][reconcile]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    CHECK(f.engine->baseline_persist_failures() == 0);

    // Worker firewall: park-free, the worker is live; wake it with the seam armed.
    persister->set_backoff_for_test(std::chrono::milliseconds{1}, std::chrono::milliseconds{1});
    rt->stage_baseline_for_test("r1", "/yuzu_test_4045_e22", std::string(64, 'a'));
    rt->fail_next_snapshot_for_test();
    f.engine->drain_worker_for_test()->notify();
    REQUIRE(yuzu::test::spin_until([&] { return persister->firewalled_exceptions() >= 1; }));
    // ...nothing was lost to the throw: the worker's next pass persists it once the backoff the
    // throw set (shortened here to 1 ms so the test does not wait out 5 s) has elapsed. The
    // throw consumed the wake that triggered it and the backstop is pinned to an hour, so each
    // poll wakes it again.
    REQUIRE(yuzu::test::spin_until([&] {
        f.engine->drain_worker_for_test()->notify();
        return baseline_record_4045(*f.kv, "r1").has_value();
    }));

    // Engine firewall (apply_rules' drain): park the worker so only apply_rules runs a pass.
    f.engine->drain_worker_for_test()->stop();
    const auto before = persister->firewalled_exceptions();
    rt->stage_baseline_for_test("r2", "/yuzu_test_4045_e22b", std::string(64, 'b'));
    rt->fail_next_snapshot_for_test();
    f.apply(make_file_hash_rule("r1", t.file().string()));
    CHECK(persister->firewalled_exceptions() == before + 1);
    // Only a STOP-time throw is a loss with a log line: a Forced pass leaves staging untouched.
    CHECK(f.engine->baseline_stop_flush_threw_logs_for_test() == 0);
    CHECK(rt->staged_baseline_count_for_test() >= 1); // r2 is still staged, never lost
    CHECK(f.engine->baseline_persist_failures() >= before + 1);
    // The aggregate is the sum of the persister's terms (E23 pins each term).
    CHECK(f.engine->baseline_persist_failures() == persister->failure_signals());
}

TEST_CASE("#4045 E23: every term of the heartbeat aggregate is pinned",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);

    auto drops = std::make_shared<std::atomic<std::uint64_t>>(0);
    yuzu::agent::GuardianBaselinePersister no_store{nullptr, drops};
    CHECK(no_store.failure_signals() == 0);
    drops->store(3); // runtime drops
    CHECK(no_store.failure_signals() == 3);
    rt->stage_baseline_for_test("r1", "/yuzu_test_4045_e23", std::string(64, 'a'));
    (void)no_store.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced); // one pass that found a capture and no store
    CHECK(no_store.failure_signals() == 4);
    no_store.note_firewalled_exception(); // a firewalled throw
    CHECK(no_store.failure_signals() == 5);

    // The failed-pass term, on a persister over the real store with every write failing.
    yuzu::agent::GuardianBaselinePersister real{f.kv.get(), drops};
    fail_baseline_writes_4045(f.db_.path);
    (void)real.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    CHECK(real.persist_failures() == 1);
    CHECK(real.failure_signals() == 4); // 3 drops + 1 failed pass
    heal_baseline_writes_4045(f.db_.path);
    // A refusal is NOT a term: the guard working must not read as a failure.
    nlohmann::json existing;
    existing["schema"] = 1;
    existing["fingerprint"] = "file-hash-equals|/yuzu_test_4045_e23";
    existing["hash"] = std::string(64, 'c');
    REQUIRE(f.kv->set(GuardianEngine::kv_namespace(), "baseline:r1", existing.dump()));
    (void)real.persist_staged(*rt, GuardianBaselinePersister::Trigger::Forced);
    CHECK(real.persist_refusals() == 1);
    CHECK(real.failure_signals() == 4);
}

// ── #4045: staging failure, wall/tuple budgets, stop skip ─────────────────────────────────
TEST_CASE("#4045 E24: a capture that could not be staged keeps its baseline: a later change is "
          "DRIFT against the original, the next evaluation stages the ORIGINAL hash and it persists",
          "[spark][guardian][baseline][reconcile]") {
    // An allocation failure while staging is counted, but the capture must neither be forgotten
    // (the baseline would be neither staged nor durable, so a full_sync or restart would
    // re-baseline drifted content) nor be dropped from the live state (the next evaluation, often
    // the change event itself, would then capture the drifted content as the baseline and
    // report it compliant). The baseline stays committed and staging is retried.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    const fs::path target = t.file();
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);

    // Consumed by the arm-time evaluation (see the ARM-TIME EVAL note).
    rt->fail_next_stage_baseline_for_test();
    f.apply(make_file_hash_rule("r1", target.string()));
    REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_drops() == 1; }));
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(f.engine->baseline_persist_failures() == 1); // counted on the heartbeat aggregate
    std::vector<OutboxEntry> drained; // the worker is parked, so drain the outbox by hand
    const auto drain_now = [&] {
        rt->drain([&](const OutboxEntry& e) {
            drained.push_back(e);
            return SendResult::Sent;
        });
    };
    const auto drift_vs = [&](const std::string& expected, const std::string& detected) {
        for (const auto& e : drained)
            if (e.domain == yuzu::agent::OutboxDomain::Compliance && !e.drift.compliant &&
                e.drift.expected_value == expected && e.drift.detected_value == detected)
                return true;
        return false;
    };
    drain_now();
    int compliant_edges = 0;
    for (const auto& e : drained)
        if (e.domain == yuzu::agent::OutboxDomain::Compliance && e.drift.compliant)
            ++compliant_edges;
    CHECK(compliant_edges == 1); // the verdict committed even though the capture was not staged

    // The file changes before anything is staged. The live baseline is still A, so this is drift
    // against A (RED if the failed stage cleared the baseline: B would be captured and reported
    // compliant, with no drift event at all).
    Spark4045Target::write(target, "content B, longer");
    const std::string h_b = hash_of_4045(target);
    REQUIRE(h_b != h_a);
    eval_initial_4045(*f.engine, target);
    drain_now();
    CHECK(drift_vs(h_a, h_b));

    // The same evaluation retried staging with the ORIGINAL hash, and it persists as such.
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK(rt->staged_baseline_drops() == 1); // the retry staged cleanly: no second drop
    const auto out = persist_now_4045(*f.engine);
    CHECK(out.written == 1);
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);

    // A full_sync re-arm seeds from the record: still drift against A, record untouched. The
    // rule is renamed so it is re-armed at all: an identical push of a healthy rule whose
    // persisted baseline equals the live one is a skip (#4415).
    drained.clear();
    f.apply(renamed_rule(make_file_hash_rule("r1", target.string()), "r1-v2"), /*full_sync=*/true);
    eval_initial_4045(*f.engine, target);
    const bool drifted_again = yuzu::test::spin_until([&] {
        drain_now();
        return drift_vs(h_a, h_b);
    });
    CHECK(drifted_again);
    CHECK(baseline_record_4045(*f.kv, "r1")->value("hash", std::string{}) == h_a);
}

namespace {
/// An injected steady clock the test advances by hand; the persister reads it for the backoff
/// and the pass wall budget. Restores the real clock on any exit.
struct FakeClock4045 {
    std::shared_ptr<std::atomic<std::int64_t>> ms = std::make_shared<std::atomic<std::int64_t>>(1'000'000);
    GuardianBaselinePersister& p;
    explicit FakeClock4045(GuardianBaselinePersister& persister) : p(persister) {
        auto m = ms;
        p.set_clock_for_test([m] {
            return std::chrono::steady_clock::time_point{} + std::chrono::milliseconds{m->load()};
        });
    }
    ~FakeClock4045() { p.set_clock_for_test({}); }
    void advance(std::int64_t d) { ms->fetch_add(d); }
};
void stage_n_4045(yuzu::agent::GuardianSparkRuntime& rt, int n, const char* tag, char fill = 'a') {
    for (int i = 0; i < n; ++i)
        rt.stage_baseline_for_test("r" + std::to_string(i), std::string{"/yuzu_test_4045_"} + tag + "/" + std::to_string(i),
                                   std::string(64, fill));
}
} // namespace

TEST_CASE("#4045 E25: the pass wall budget stops a run of SLOW but successful writes, and a "
          "budget-exhausted pass is not a failure (no backoff)",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    // Every write "takes" 600 ms on the injected clock: the 2 s wall budget is reached after the
    // 4th write (elapsed 2400 ms at the next between-tuples check), whatever the 10 captures.
    persister->set_post_write_hook_for_test([&] { clock.advance(600); });
    stage_n_4045(*rt, 10, "e25");

    using Trig = GuardianBaselinePersister::Trigger;
    const auto first = persister->persist_staged(*rt, Trig::Worker);
    CHECK(first.written == 4);
    CHECK(first.failed == 0);
    CHECK(first.budget_exhausted);
    CHECK(rt->staged_baseline_count_for_test() == 6);
    CHECK(persister->persist_failures() == 0);
    CHECK(persister->backoff_for_test() == 0ms); // exhausted is NOT a failure: no backoff
    // ...so the very next worker pass is not deferred and carries on from where it stopped.
    const auto second = persister->persist_staged(*rt, Trig::Worker);
    CHECK_FALSE(second.backoff_deferred);
    CHECK(second.written == 4);
    const auto third = persister->persist_staged(*rt, Trig::Worker);
    CHECK(third.written == 2);
    CHECK_FALSE(third.budget_exhausted);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(persister->backoff_deferrals_for_test() == 0);

    // A budget-exhausted pass that follows a FAILED one clears the backoff the failure set: it
    // made progress with no failure, exactly like a pass that drained everything.
    persister->set_post_write_hook_for_test(nullptr);
    stage_n_4045(*rt, 6, "e25b", 'b');
    fail_baseline_writes_4045(f.db_.path);
    CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 3);
    CHECK(persister->backoff_for_test() == 5000ms);
    heal_baseline_writes_4045(f.db_.path);
    persister->set_budgets_for_test({2, 3, 1h}, {2, 1, 1h});
    clock.advance(5000); // the backoff has elapsed: a Worker pass is due
    const auto recovered = persister->persist_staged(*rt, Trig::Worker);
    CHECK(recovered.written == 2);
    CHECK(recovered.budget_exhausted);
    CHECK(persister->backoff_for_test() == 0ms); // RED if an exhausted pass left the backoff set
}

TEST_CASE("#4045 E26: the tuple budget caps a pass, and the wall budget is wall-time not "
          "wall-count (a stalled FAILING write ends the pass at once)",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    using Trig = GuardianBaselinePersister::Trigger;
    stage_n_4045(*rt, 7, "e26");

    persister->set_budgets_for_test({3, 3, 1h}, {3, 1, 1h}); // 3 tuples per pass, effectively no wall
    CHECK(persister->persist_staged(*rt, Trig::Forced).written == 3);
    CHECK(persister->persist_staged(*rt, Trig::Forced).written == 3);
    const auto last = persister->persist_staged(*rt, Trig::Forced);
    CHECK(last.written == 1);
    CHECK_FALSE(last.budget_exhausted);

    // A BUSY store: every write fails after a 5 s busy timeout. After the FIRST failure the wall
    // budget (2 s) is spent, so the pass stops with 1 failed write although max_failures is 3.
    persister->set_budgets_for_test(yuzu::agent::kBaselinePassBudget, yuzu::agent::kBaselineStopBudget);
    stage_n_4045(*rt, 5, "e26b", 'b');
    fail_baseline_writes_4045(f.db_.path);
    persister->set_post_write_hook_for_test([&] { clock.advance(5000); });
    const auto busy = persister->persist_staged(*rt, Trig::Forced);
    CHECK(busy.failed == 1);
    CHECK(busy.written == 0);
    CHECK_FALSE(busy.budget_exhausted); // it failed: the failure backoff governs, not a re-run
    CHECK(rt->staged_baseline_count_for_test() == 5);
    heal_baseline_writes_4045(f.db_.path);
}

TEST_CASE("#4045 E27: the rotating cursor stops a tuple that fails every time from starving the "
          "ones sorted behind it, across passes",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    using Trig = GuardianBaselinePersister::Trigger;
    // ONE failure ends a pass (the stop-style budget on every pass), so without rotation the
    // deterministic failer r0 would end every pass before any later tuple was tried.
    persister->set_budgets_for_test({64, 1, 1h}, {64, 1, 1h});
    stage_n_4045(*rt, 5, "e27");
    fail_baseline_writes_4045(f.db_.path, "baseline:r0");

    const auto p1 = persister->persist_staged(*rt, Trig::Forced);
    CHECK(p1.failed == 1);
    CHECK(p1.written == 0); // r0 first, then the pass gave up
    CHECK(rt->staged_baseline_count_for_test() == 5);
    const auto p2 = persister->persist_staged(*rt, Trig::Forced);
    // Starts AFTER r0: r1..r4 persist, then the lap wraps to r0 and fails.
    CHECK(p2.written == 4);
    CHECK(p2.failed == 1);
    CHECK(rt->staged_baseline_count_for_test() == 1); // only the poisoned r0
    CHECK(baseline_record_4045(*f.kv, "r1").has_value());
    CHECK(baseline_record_4045(*f.kv, "r4").has_value());
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
    heal_baseline_writes_4045(f.db_.path);
    CHECK(persister->persist_staged(*rt, Trig::Forced).written == 1);
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#4045 E28: stop() runs under the tighter stop budget and SKIPS its pass only when it "
          "starts late after a pass DURING this stop failed slowly",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    using Trig = GuardianBaselinePersister::Trigger;
    stage_n_4045(*rt, 5, "e28");
    fail_baseline_writes_4045(f.db_.path);

    // Stop budget: ONE failure ends the pass, even though the (fast) failure spent no wall.
    const auto stop1 = persister->persist_staged(*rt, Trig::Stop);
    CHECK(stop1.failed == 1);
    CHECK_FALSE(stop1.skipped_after_stall);
    // A FAST failure is not a stall: stop still tries (nothing slow to repeat).
    const auto stop2 = persister->persist_staged(*rt, Trig::Stop);
    CHECK_FALSE(stop2.skipped_after_stall);
    CHECK(stop2.failed == 1);

    // stop() has begun and a pass in flight fails SLOWLY (a BUSY store: each write burns a busy
    // timeout of stop()'s shared shutdown deadline). A stall alone does not skip an EARLY Stop
    // pass (#5604: the store may have healed, and one more attempt fits the grace)...
    persister->begin_stop();
    persister->set_post_write_hook_for_test([&] { clock.advance(5000); });
    const auto slow = persister->persist_staged(*rt, Trig::Forced);
    CHECK(slow.failed == 1);
    const auto early = persister->persist_staged(*rt, Trig::Stop);
    CHECK_FALSE(early.skipped_after_stall);
    CHECK(early.failed == 1); // it tried, and failed slowly again
    // ... but one that would start LATE after the stall is skipped without touching the store.
    clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
    const auto failures = persister->persist_failures();
    const auto stop3 = persister->persist_staged(*rt, Trig::Stop);
    CHECK(stop3.skipped_after_stall);
    CHECK(stop3.failed == 0);
    CHECK(stop3.written == 0);
    CHECK(persister->persist_failures() == failures); // nothing was attempted
    CHECK(rt->staged_baseline_count_for_test() == 5);  // and nothing was lost

    // A pass that gets through without a slow failure clears the stall, so a later stop tries.
    heal_baseline_writes_4045(f.db_.path);
    persister->set_post_write_hook_for_test(nullptr);
    CHECK(persister->persist_staged(*rt, Trig::Forced).written == 5);
    stage_n_4045(*rt, 2, "e28b", 'c');
    const auto stop4 = persister->persist_staged(*rt, Trig::Stop);
    CHECK_FALSE(stop4.skipped_after_stall);
    CHECK(stop4.written == 2);
}

TEST_CASE("#4045 E28b: the stop skip is bounded to a stall observed during THIS stop: an older "
          "one is stale, a slow failure after an earlier success still counts, and the mark is "
          "first-call-wins",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    int writes = 0; // captured by a hook below: declared before the guard that clears it
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    using Trig = GuardianBaselinePersister::Trigger;
    stage_n_4045(*rt, 3, "e28s");
    fail_baseline_writes_4045(f.db_.path);
    persister->set_post_write_hook_for_test([&] { clock.advance(5000); });

    SECTION("a stall that ended before stop began is stale: the store healed, so stop writes") {
        // RED before the mark existed: the flag outlived the stall, so a heal followed by
        // stop() skipped the flush and lost the staged captures on a healthy store.
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1); // slow, at T
        heal_baseline_writes_4045(f.db_.path);
        persister->set_post_write_hook_for_test(nullptr); // healthy writes take no time
        clock.advance(30'000);
        persister->begin_stop();
        // late: only staleness saves it
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK_FALSE(stop.skipped_after_stall);
        CHECK(stop.written == 3);
        CHECK(rt->staged_baseline_count_for_test() == 0);
    }
    SECTION("a stale stall with the store STILL failing: stop makes its one attempt") {
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1);
        clock.advance(30'000);
        persister->begin_stop();
        // late: only staleness saves it
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK_FALSE(stop.skipped_after_stall);
        CHECK(stop.failed == 1); // the stop budget's single failure
        CHECK(rt->staged_baseline_count_for_test() == 3);
    }
    SECTION("a slow failure AFTER an earlier success in the same pass is a stall") {
        // RED while a pass had to persist nothing to count: one tuple written, then the BUSY
        // timeout, and stop() added its own timeout on top of the worker's.
        heal_baseline_writes_4045(f.db_.path);
        exec_sql_4045(f.db_.path, "CREATE TRIGGER yuzu_test_4045_fail BEFORE INSERT ON kv_store "
                                  "WHEN NEW.key IN ('baseline:r1','baseline:r2') BEGIN "
                                  "SELECT RAISE(ABORT,'x'); END;");
        persister->set_post_write_hook_for_test([&] {
            if (++writes > 1)
                clock.advance(5000); // r0 is fast; the failing r1 is slow
        });
        persister->begin_stop();
        const auto pass = persister->persist_staged(*rt, Trig::Worker);
        CHECK(pass.written == 1);
        CHECK(pass.failed == 1);
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count()); // a late start
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK(stop.skipped_after_stall);
    }
    SECTION("a second begin_stop() (the destructor's stop()) does not move the mark") {
        persister->begin_stop();
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1); // slow, after the mark
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count()); // a late start
        persister->begin_stop(); // would make the stall stale if it moved the mark
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK(stop.skipped_after_stall);
    }
    SECTION("without begin_stop() a Stop pass never skips") {
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1);
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK_FALSE(stop.skipped_after_stall);
        CHECK(stop.failed == 1);
    }
}

TEST_CASE("#4045 E29: the REAL worker honours the retry backoff: wakes while a failed pass's "
          "backoff is pending are deferred, not retried (a Forced worker pass would retry at once)",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    auto* worker = f.engine->drain_worker_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(worker != nullptr);
    // A one-hour backoff makes the REAL clock irrelevant: once a pass has failed, no wall time
    // this test can take makes the next worker pass due. (The setter is locked, so it is safe
    // against the live worker; the hour-long periodic backstop means only notify() wakes it.)
    persister->set_backoff_for_test(1h, 1h);
    // The failing trigger goes in BEFORE the capture is staged: the worker's boot cycle or an
    // unrelated wake could otherwise persist the capture between the two and the failed pass
    // this test waits for would never happen.
    fail_baseline_writes_4045(f.db_.path);
    stage_n_4045(*rt, 1, "e29");
    worker->notify();
    REQUIRE(yuzu::test::spin_until([&] { return persister->persist_failures() == 1; }));
    for (std::uint64_t i = 1; i <= 5; ++i) {
        worker->notify();
        REQUIRE(yuzu::test::spin_until([&] { return persister->backoff_deferrals_for_test() >= i; }));
    }
    CHECK(persister->persist_failures() == 1); // RED if the worker passed Forced: one per wake
    CHECK(persister->backoff_for_test() == 1h);
    heal_baseline_writes_4045(f.db_.path);
}

TEST_CASE("#4045 E30: a Worker pass that was waiting on the lock re-checks the backoff after it "
          "gets the lock (another drainer failed while it waited)",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    using Trig = GuardianBaselinePersister::Trigger;
    stage_n_4045(*rt, 1, "e30");
    fail_baseline_writes_4045(f.db_.path);

    std::atomic<bool> in_pass{false};
    std::atomic<bool> release{false};
    std::atomic<bool> hook_armed{true};
    persister->set_post_snapshot_hook_for_test([&] {
        if (!hook_armed.exchange(false))
            return;
        in_pass.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    GuardianBaselinePersister::Outcome forced;
    std::thread a([&] { forced = persister->persist_staged(*rt, Trig::Forced); });
    Join4045 join_a{a};
    REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
    // The Worker pass sees no backoff yet (nothing has failed), so it queues on the lock...
    GuardianBaselinePersister::Outcome worker;
    std::thread b([&] { worker = persister->persist_staged(*rt, Trig::Worker); });
    Join4045 join_b{b};
    REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
    release.store(true);
    a.join();
    b.join();
    // ...the Forced pass fails and sets the backoff, and the waiter must NOT write again.
    CHECK(forced.failed == 1);
    CHECK(worker.backoff_deferred); // RED without the post-lock due() re-check
    CHECK(worker.failed == 0);
    CHECK(persister->persist_failures() == 1);
    CHECK(persister->lock_waiters_for_test() == 0);
    heal_baseline_writes_4045(f.db_.path);
}

TEST_CASE("#4045 E31: the INFO line for a persisted capture carries the rule id through "
          "log_id_token only, and is emitted once per Written capture",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // The line is a pure function of the rule id (no path and no hash can be passed in), and a
    // hostile id cannot forge a log line.
    const std::string line = GuardianBaselinePersister::persisted_log_line("evil\nrule id=x");
    CHECK(line.find('\n') == std::string::npos);
    CHECK(line.find(' ' + std::string{"id=x"}) == std::string::npos);
    CHECK(line == "Guardian: persisted Spark baseline capture for rule 'evil_rule_id_x' (#4045)");

    stage_n_4045(*rt, 3, "e31");
    CHECK(persister->info_logs_for_test() == 0);
    CHECK(persist_now_4045(*f.engine).written == 3);
    CHECK(persister->info_logs_for_test() == 3);
    // A refusal is not a persisted capture: no line.
    rt->stage_baseline_for_test("r0", "/yuzu_test_4045_e31/0", std::string(64, 'z'));
    (void)persist_now_4045(*f.engine);
    CHECK(persister->persist_refusals() == 1);
    CHECK(persister->info_logs_for_test() == 3);
}

TEST_CASE("#4045 E32: the LIVE worker re-runs at once while a budget-exhausted pass leaves "
          "captures staged (no failure, no wait for the next wake or the backstop)",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // The periodic backstop is pinned to one hour, so only a wake or the immediate re-run can
    // start another pass. 2 tuples per pass, 9 captures: one wake must drain all of them.
    persister->set_budgets_for_test({2, 3, 1h}, {2, 1, 1h}); // locked: safe against the live worker
    stage_n_4045(*rt, 9, "e32");
    f.engine->drain_worker_for_test()->notify(); // ONE wake
    REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_count_for_test() == 0; }));
    CHECK(baseline_record_4045(*f.kv, "r0").has_value());
    CHECK(baseline_record_4045(*f.kv, "r8").has_value());
    CHECK(persister->persist_failures() == 0);
    CHECK(persister->backoff_deferrals_for_test() == 0);
}

TEST_CASE("#4045 E33: a throw out of the snapshot widens the worker backoff, so a persistent "
          "allocation failure cannot re-run on every wake",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    using Trig = GuardianBaselinePersister::Trigger;
    stage_n_4045(*rt, 1, "e33");
    rt->fail_next_snapshot_for_test();
    CHECK_THROWS_AS(persister->persist_staged(*rt, Trig::Worker), std::bad_alloc);
    CHECK(persister->backoff_for_test() == 5s);
    const auto deferred = persister->persist_staged(*rt, Trig::Worker);
    CHECK(deferred.backoff_deferred);
    CHECK(rt->staged_baseline_count_for_test() == 1); // nothing lost
    clock.advance(5000);
    CHECK(persister->persist_staged(*rt, Trig::Worker).written == 1); // due again: it persists
}

TEST_CASE("#4045 E34: a pass polls its stop predicate before every tuple: a stop request ends it "
          "with nothing written, nothing lost and no re-run request",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    using Trig = GuardianBaselinePersister::Trigger;
    stage_n_4045(*rt, 3, "e34");

    int polls = 0;
    const auto out = persister->persist_staged(*rt, Trig::Worker, [&polls] {
        ++polls;
        return true; // stop() is already joining this worker
    });
    CHECK(polls == 1);
    CHECK(out.written == 0);
    CHECK(out.failed == 0);
    CHECK_FALSE(out.budget_exhausted); // a stop is neither a failure nor a request to re-run
    CHECK(rt->staged_baseline_count_for_test() == 3);
    CHECK(persister->backoff_for_test() == std::chrono::seconds{0});

    // Stop requested only AFTER the first tuple: that one is persisted, the rest stay staged.
    int calls = 0;
    const auto partial = persister->persist_staged(*rt, Trig::Worker, [&calls] { return ++calls > 1; });
    CHECK(partial.written == 1);
    CHECK(rt->staged_baseline_count_for_test() == 2);
}

// ── #4045: stop flush, yielding, zero-attempt passes ──────────────────────────────────────
TEST_CASE("#4045 E35: stop() persists EVERY staged capture on a healthy store (the stop budget "
          "has no tuple cap), at the persister and through the engine",
          "[spark][guardian][baseline][reconcile]") {
    // A tuple cap on the stop budget would abandon the rest on a healthy store: at a cap of 64,
    // 200 staged would persist 64 and lose 136 in a few milliseconds (a 1 s wall and ONE failure
    // already bound the pass).
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister}; // frozen: the 1 s stop wall can never end the pass early
    using Trig = GuardianBaselinePersister::Trigger;

    constexpr int kN = 200;
    stage_n_4045(*rt, kN, "e35");
    const auto out = persister->persist_staged(*rt, Trig::Stop);
    CHECK(out.written == static_cast<std::size_t>(kN));
    CHECK_FALSE(out.budget_exhausted);
    CHECK(rt->staged_baseline_count_for_test() == 0);

    // The same through GuardianEngine::stop().
    stage_n_4045(*rt, kN, "e35b", 'b');
    f.engine->stop();
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(baseline_record_4045(*f.kv, "r0").has_value());
    CHECK(baseline_record_4045(*f.kv, "r199").has_value());

    // A further stop() runs a pass again, over empty staging: no write is attempted (#5641).
    std::atomic<int> again{0};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_write_hook_for_test([&] { ++again; });
    const auto infos = persister->info_logs_for_test();
    f.engine->stop();
    CHECK(again.load() == 0);
    CHECK(persister->info_logs_for_test() == infos);
    CHECK(persister->persist_refusals() == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#4045 E36: a pass that attempted nothing (stop predicate true at the first tuple) "
          "changes no bookkeeping: not the rotation cursor, not the backoff, not the stall",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};

    SECTION("the rotation cursor does not move onto a tuple that was never tried") {
        // RED before the guard: the cursor landed on r0, so the next pass started after it and,
        // with one failure ending it, never reached r0 before stop() exited.
        persister->set_budgets_for_test({64, 1, 1h}, {64, 1, 1h});
        stage_n_4045(*rt, 3, "e36");
        exec_sql_4045(f.db_.path, "CREATE TRIGGER yuzu_test_4045_fail BEFORE INSERT ON kv_store "
                                  "WHEN NEW.key = 'baseline:r1' BEGIN SELECT RAISE(ABORT,'x'); END;");
        const auto interrupted = persister->persist_staged(*rt, Trig::Worker, [] { return true; });
        CHECK(interrupted.written == 0);
        const auto next = persister->persist_staged(*rt, Trig::Stop);
        CHECK(next.written >= 1);
        CHECK(baseline_record_4045(*f.kv, "r0").has_value());
    }
    SECTION("the backoff and the stall survive an interrupted pass") {
        // RED before the guard: the interrupted pass took the "no failure" branch, so it cleared
        // the backoff a real failure had set and the stall flag a Stop pass reads.
        stage_n_4045(*rt, 3, "e36b");
        fail_baseline_writes_4045(f.db_.path);
        persister->begin_stop();
        persister->set_post_write_hook_for_test([&] { clock.advance(5000); });
        const auto slow = persister->persist_staged(*rt, Trig::Worker);
        CHECK(slow.failed == 1);
        CHECK(persister->backoff_for_test() == 5000ms);
        clock.advance(10'000); // the backoff has elapsed: the next Worker pass is due
        const auto interrupted = persister->persist_staged(*rt, Trig::Worker, [] { return true; });
        CHECK(interrupted.written == 0);
        CHECK(interrupted.failed == 0);
        CHECK(persister->backoff_for_test() == 5000ms); // untouched
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count()); // a late start
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK(stop.skipped_after_stall); // still stalled
    }
}

TEST_CASE("#4045 E37: a Worker pass yields to a seed-fence or Forced waiter after its current "
          "tuple, and defers outright while an apply_rules is in flight",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    using Trig = GuardianBaselinePersister::Trigger;

    SECTION("yields to the seed fence between tuples") {
        stage_n_4045(*rt, 5, "e37a");
        std::atomic<bool> in_pass{false};
        std::atomic<bool> release{false};
        std::atomic<bool> armed{true};
        std::atomic<bool> got_fence{false};
        HookGuard4045 hooks{*f.engine};
        persister->set_post_write_hook_for_test([&] { // after tuple 1, persist_mu_ held
            if (!armed.exchange(false))
                return;
            in_pass.store(true);
            (void)yuzu::test::spin_until([&] { return release.load(); });
        });
        GuardianBaselinePersister::Outcome worker;
        std::thread a([&] { worker = persister->persist_staged(*rt, Trig::Worker); });
        Join4045 join_a{a};
        REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
        std::thread b([&] {
            auto fence = persister->hold_seed_fence();
            got_fence.store(true);
        });
        Join4045 join_b{b};
        REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
        release.store(true);
        a.join();
        b.join();
        // RED while a pass ignored waiters: all five were written before the fence got in.
        CHECK(worker.written == 1);
        CHECK(worker.yielded);
        CHECK_FALSE(worker.budget_exhausted);
        CHECK(worker.failed == 0);
        CHECK(rt->staged_baseline_count_for_test() == 4); // the leftovers stay staged
        CHECK(got_fence.load());
        CHECK(persister->yields_for_test() == 1);
        CHECK(persister->lock_waiters_for_test() == 0);
    }
    SECTION("yields to a Forced (apply_rules) pass waiting on the lock") {
        stage_n_4045(*rt, 5, "e37b");
        std::atomic<bool> in_pass{false};
        std::atomic<bool> release{false};
        std::atomic<bool> armed{true};
        HookGuard4045 hooks{*f.engine};
        persister->set_post_write_hook_for_test([&] {
            if (!armed.exchange(false))
                return;
            in_pass.store(true);
            (void)yuzu::test::spin_until([&] { return release.load(); });
        });
        GuardianBaselinePersister::Outcome worker;
        GuardianBaselinePersister::Outcome forced;
        std::thread a([&] { worker = persister->persist_staged(*rt, Trig::Worker); });
        Join4045 join_a{a};
        REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
        std::thread b([&] { forced = persister->persist_staged(*rt, Trig::Forced); });
        Join4045 join_b{b};
        REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
        release.store(true);
        a.join();
        b.join();
        CHECK(worker.written == 1);
        CHECK(worker.yielded);
        CHECK(forced.written == 4); // the Forced pass then drains the rest
        CHECK(rt->staged_baseline_count_for_test() == 0);
    }
    SECTION("a deferring Worker pass does not wait behind the seed fence (its thread stays free)") {
        stage_n_4045(*rt, 2, "e37f");
        GuardianBaselinePersister::ApplyScope scope{persister};
        auto fence = persister->hold_seed_fence(); // what reconcile_rule_locked holds per rule
        std::atomic<bool> done{false};
        GuardianBaselinePersister::Outcome worker;
        std::thread a([&] {
            worker = persister->persist_staged(*rt, Trig::Worker);
            done.store(true);
        });
        Join4045 join_a{a};
        const bool returned = yuzu::test::spin_until([&] { return done.load(); });
        if (!returned)
            fence.unlock(); // unblock a regressed pass so the join below cannot hang
        a.join();
        CHECK(returned); // RED if the Worker pass queued on the lock the apply holds
        CHECK(worker.yielded);
        CHECK(worker.written == 0);
    }
    SECTION("a Worker pass defers while an ApplyScope is alive; Forced and Stop passes do not") {
        stage_n_4045(*rt, 3, "e37c");
        {
            GuardianBaselinePersister::ApplyScope scope{persister};
            CHECK(persister->apply_active_for_test() == 1);
            const auto worker = persister->persist_staged(*rt, Trig::Worker);
            CHECK(worker.yielded);
            CHECK(worker.written == 0);
            CHECK_FALSE(worker.budget_exhausted);
            CHECK(rt->staged_baseline_count_for_test() == 3);
            CHECK(persister->persist_failures() == 0);
            CHECK(persister->backoff_for_test() == std::chrono::seconds{0});
            const auto forced = persister->persist_staged(*rt, Trig::Forced);
            CHECK(forced.written == 3);
            CHECK_FALSE(forced.yielded);
        }
        CHECK(persister->apply_active_for_test() == 0);
        stage_n_4045(*rt, 2, "e37d", 'b');
        const auto after = persister->persist_staged(*rt, Trig::Worker);
        CHECK_FALSE(after.yielded);
        CHECK(after.written == 2);
    }
}

TEST_CASE("#4045 E38: apply_rules holds the ApplyScope for its whole run, and a LIVE worker that "
          "deferred re-checks soon without any further wake",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File}; // worker live, 1 h backstop
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    auto* worker = f.engine->drain_worker_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(worker != nullptr);
    HookGuard4045 hooks{*f.engine};

    std::uint32_t during = 99;
    bool worker_yielded_inline = false;
    bool deferred_seen = false;
    bool still_staged_during = false;
    f.engine->set_apply_post_drain_hook_for_test([&] { // runs inside apply_rules, mtx_ held
        during = persister->apply_active_for_test();
        // A capture staged mid-apply: an inline Worker pass, and then the live worker once
        // woken, must defer rather than persist.
        rt->stage_baseline_for_test("r9", "/yuzu_test_4045_e38", std::string(64, 'a'));
        worker_yielded_inline =
            persister->persist_staged(*rt, GuardianBaselinePersister::Trigger::Worker).yielded;
        const auto before = persister->yields_for_test();
        worker->notify();
        deferred_seen =
            yuzu::test::spin_until([&] { return persister->yields_for_test() > before; });
        still_staged_during = rt->staged_baseline_count_for_test() == 1;
    });
    // A DISABLED rule: arming one would enqueue (lifecycle / compliance entries) and so wake the
    // worker after the apply, which would hide whether the deferral arms a re-check of its own.
    REQUIRE(f.dispatch_raw(make_service_rule("r1", /*enabled=*/false), /*full_sync=*/false)
                .exit_code == 0);
    f.engine->set_apply_post_drain_hook_for_test(nullptr);
    CHECK(during == 1);
    CHECK(worker_yielded_inline);
    CHECK(deferred_seen);       // RED while the worker did not defer during an apply
    CHECK(still_staged_during);
    CHECK(persister->apply_active_for_test() == 0); // released on return
    // Nothing woke the worker after the apply (its backstop is an hour): only the short
    // re-check the deferral arms can bring it back.
    CHECK(yuzu::test::spin_until([&] { return rt->staged_baseline_count_for_test() == 0; }));
    CHECK(baseline_record_4045(*f.kv, "r9").has_value());
}

TEST_CASE("#4045 E39: engine stop() runs the Stop pass, apply_rules runs a Forced pass, and each "
          "further stop() makes exactly one more attempt",
          "[spark][guardian][baseline][reconcile]") {
    // Write attempts tell the triggers apart on a failing (fast) store: Forced stops after 3
    // failures, Stop after 1 and a worker pass would be deferred by its backoff.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister}; // frozen: no real delay can make a later stop() late
    std::atomic<int> writes{0};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_write_hook_for_test([&] { ++writes; });
    stage_n_4045(*rt, 5, "e39");
    fail_baseline_writes_4045(f.db_.path);

    f.apply(make_file_hash_rule("r1", t.file().string()));
    CHECK(writes.load() == 3); // apply_rules: Forced (RED if it used the Stop trigger: 1)
    writes.store(0);
    f.engine->stop();
    CHECK(writes.load() == 1); // stop(): Stop (RED if it used Forced: 3)
    writes.store(0);
    f.engine->stop(); // what ~GuardianEngine does after an explicit stop()
    CHECK(writes.load() == 1);
    writes.store(0);
    f.engine->stop();
    CHECK(writes.load() == 1);
    CHECK(persister->persist_failures() == 4); // apply_rules' pass and one per stop()
    CHECK(rt->staged_baseline_count_for_test() == 5);
}

TEST_CASE("#4045 E40: the rotating cursor is the LAST attempted tuple, so four deterministic "
          "failers at the head cannot starve a healthy tail",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    using Trig = GuardianBaselinePersister::Trigger;
    persister->set_budgets_for_test(
        with_wall_4045(yuzu::agent::kBaselinePassBudget, std::chrono::hours{1}),
        with_wall_4045(yuzu::agent::kBaselineStopBudget, std::chrono::hours{1}));
    stage_n_4045(*rt, 5, "e40");
    // r0..r3 fail every time (4 failers >= max_failures 3); r4 is healthy.
    exec_sql_4045(f.db_.path, "CREATE TRIGGER yuzu_test_4045_fail BEFORE INSERT ON kv_store WHEN "
                              "NEW.key IN ('baseline:r0','baseline:r1','baseline:r2','baseline:r3') "
                              "BEGIN SELECT RAISE(ABORT,'x'); END;");
    (void)persister->persist_staged(*rt, Trig::Forced); // r0, r1, r2 fail (3 failures)
    (void)persister->persist_staged(*rt, Trig::Forced); // must START AFTER r2: r3 fails, r4 persists
    // RED with the cursor on the FIRST attempted tuple: every pass restarts at r0 and r4 starves.
    CHECK(baseline_record_4045(*f.kv, "r4").has_value());
}

TEST_CASE("#4045 E41: the worker passes ITS stop flag to the pass: a pass in flight when stop() "
          "joins the worker ends before writing anything",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File}; // worker live
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    auto* worker = f.engine->drain_worker_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(worker != nullptr);
    std::atomic<bool> in_pass{false};
    std::atomic<bool> armed{true};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_snapshot_hook_for_test([&] { // runs on the worker thread
        if (!armed.exchange(false))
            return;
        in_pass.store(true);
        (void)yuzu::test::spin_until([&] { return worker->stop_requested_for_test(); });
    });
    stage_n_4045(*rt, 3, "e41");
    worker->notify();
    REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
    worker->stop(); // sets the flag the parked hook is waiting for, then joins
    // RED if the worker passed no stop predicate: the pass would then write all three.
    CHECK(rt->staged_baseline_count_for_test() == 3);
    CHECK(persister->persist_failures() == 0);
}

TEST_CASE("#4045 E42: engine stop() marks its start before joining the worker, so a worker pass "
          "that fails slowly DURING the stop and leaves the stop late makes the stop flush skip",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File}; // worker live
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    auto* worker = f.engine->drain_worker_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(worker != nullptr);
    std::atomic<int> attempts{0};
    std::atomic<bool> in_hook{false};
    // An injected clock makes the failed write count as slow (it must take at least
    // kBaselineStopTroubleThreshold) and the stop late (kBaselineStopLatestStart past its mark)
    // without burning that long on the real clock. Only the worker's hook below advances it, so
    // the live worker cannot race it.
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    fail_baseline_writes_4045(f.db_.path);
    // The worker's first write parks until stop() has been requested, which is after
    // GuardianEngine::stop() marked its start, then "takes" the latest start on the injected
    // clock (which is also far above the trouble threshold). Installed BEFORE anything is
    // staged, so whichever wake runs the first pass sees it.
    persister->set_post_write_hook_for_test([&] {
        if (++attempts != 1)
            return;
        in_hook.store(true);
        (void)yuzu::test::spin_until([&] { return worker->stop_requested_for_test(); });
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
    });
    stage_n_4045(*rt, 3, "e42");
    worker->notify();
    REQUIRE(yuzu::test::spin_until([&] { return in_hook.load(); }));
    // The write began at the clock's current reading and has not ended: moving the clock now
    // puts stop()'s mark strictly BETWEEN the write's start and its end, so a stall stamped
    // with the write's START (before the mark) would not count as this stop's.
    clock.advance(1);
    f.engine->stop();
    // RED if stop() did not mark its start: the flush would then not skip and make a second
    // attempt, spending another busy timeout of the shared shutdown deadline.
    CHECK(attempts.load() == 1);
    CHECK(rt->staged_baseline_count_for_test() == 3);
    // The operator-visible ERROR line was emitted from the real stop(), once.
    CHECK(persister->stop_skip_logs_for_test(GuardianBaselinePersister::StopSkip::Stalled) == 1);
    f.engine->stop(); // the later pass is late too: no write and no second line
    CHECK(attempts.load() == 1);
    CHECK(persister->stop_skip_logs_for_test(GuardianBaselinePersister::StopSkip::Stalled) == 1);
}

TEST_CASE("#4045 E43: a full_sync push inside the staging-failure window still reports drift "
          "against the ORIGINAL capture (the withdrawal stages it before the re-arm)",
          "[spark][guardian][baseline][reconcile]") {
    // apply_rules(full_sync) withdraws every generation before it re-arms, so attach_core finds
    // no prior generation to retry from; the withdrawal itself must stage the committed hash.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    const fs::path target = t.file();
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);

    rt->fail_next_stage_baseline_for_test(); // the arm-time capture is not staged
    f.apply(make_file_hash_rule("r1", target.string()));
    REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_drops() == 1; }));
    CHECK(rt->staged_baseline_count_for_test() == 0);

    Spark4045Target::write(target, "content B, longer");
    const std::string h_b = hash_of_4045(target);
    REQUIRE(h_b != h_a);
    std::vector<OutboxEntry> drained;
    rt->drain([&](const OutboxEntry& e) { // discard what the arm produced
        return SendResult::Sent;
    });
    f.apply(make_file_hash_rule("r1", target.string()), /*full_sync=*/true);
    eval_initial_4045(*f.engine, target);
    const bool drifted = yuzu::test::spin_until([&] {
        rt->drain([&](const OutboxEntry& e) {
            drained.push_back(e);
            return SendResult::Sent;
        });
        for (const auto& e : drained)
            if (e.domain == yuzu::agent::OutboxDomain::Compliance && !e.drift.compliant &&
                e.drift.expected_value == h_a && e.drift.detected_value == h_b)
                return true;
        return false;
    });
    CHECK(drifted); // RED: the re-armed rule captured B as its baseline and reported compliant
    const auto out = persist_now_4045(*f.engine);
    (void)out;
    const auto rec = baseline_record_4045(*f.kv, "r1");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == h_a);
}

TEST_CASE("#4045 E44: a clean stop() stages a capture whose staging failed, so the ORIGINAL "
          "hash is the one persisted",
          "[spark][guardian][baseline][reconcile]") {
    // stop() withdraws no rule, so the withdrawal staging of E43 never runs at a stop: without
    // a stop-time stage the committed capture dies with the process and the next boot
    // re-captures whatever the file holds then.
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    const fs::path target = t.file();
    Spark4045Target::write(target, "content A");
    const std::string h_a = hash_of_4045(target);

    SECTION("one staging failure: stop stages the committed hash and flushes it") {
        rt->fail_next_stage_baseline_for_test(); // the arm-time capture is not staged
        f.apply(make_file_hash_rule("r1", target.string()));
        REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_drops() == 1; }));
        CHECK(rt->staged_baseline_count_for_test() == 0);
        Spark4045Target::write(target, "content B, longer"); // the file changes before the stop
        f.engine->stop();
        // RED if the sweep ran before the runtime began stopping: a commit could then still
        // stage between the sweep and the Stop pass and be lost.
        CHECK(rt->unstaged_sweep_stopping_for_test() == 1);
        CHECK(f.engine->baseline_stop_unstaged_logs_for_test() == 0);
        const auto rec = baseline_record_4045(*f.kv, "r1");
        REQUIRE(rec.has_value()); // RED: absent, the capture was never staged at stop
        CHECK(rec->value("hash", std::string{}) == h_a);
        CHECK(rt->staged_baseline_count_for_test() == 0);
        CHECK(rt->staged_baseline_drops() == 1); // the stop-time stage succeeded: no new drop
    }
    SECTION("a second staging failure at stop is counted, not thrown, and the next stop() stages "
            "and saves the capture") {
        auto* persister = f.engine->baseline_persister_for_test();
        REQUIRE(persister != nullptr);
        FakeClock4045 clock{*persister};          // frozen: the second stop() cannot be late
        rt->fail_next_stage_baseline_for_test(2); // the arm-time stage and the stop-time one
        f.apply(make_file_hash_rule("r1", target.string()));
        REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_drops() == 1; }));
        f.engine->stop();
        CHECK(rt->staged_baseline_drops() == 2);
        CHECK_FALSE(baseline_record_4045(*f.kv, "r1").has_value());
        // The failure has a log line (the drop counter dies with the process).
        CHECK(f.engine->baseline_stop_unstaged_logs_for_test() == 1);
        // The next stop() sweeps again and saves the hash committed at arm, not the content the
        // file holds now. The line is not repeated.
        Spark4045Target::write(target, "content B, longer");
        f.engine->stop();
        CHECK(f.engine->baseline_stop_unstaged_logs_for_test() == 1);
        CHECK(rt->staged_baseline_drops() == 2);
        CHECK(rt->staged_baseline_count_for_test() == 0);
        const auto rec = baseline_record_4045(*f.kv, "r1");
        REQUIRE(rec.has_value());
        CHECK(rec->value("hash", std::string{}) == h_a);
    }
    SECTION("a staging failure at every stop() counts each attempt and logs the line once") {
        rt->fail_next_stage_baseline_for_test(3); // the arm-time stage and two stop-time ones
        f.apply(make_file_hash_rule("r1", target.string()));
        REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_drops() == 1; }));
        f.engine->stop();
        f.engine->stop();
        CHECK(rt->staged_baseline_drops() == 3);
        CHECK(f.engine->baseline_stop_unstaged_logs_for_test() == 1);
        CHECK_FALSE(baseline_record_4045(*f.kv, "r1").has_value());
    }
    SECTION("a capture that did stage normally is not staged again (no extra drop, one record)") {
        f.apply(make_file_hash_rule("r1", target.string()));
        REQUIRE(yuzu::test::spin_until([&] { return rt->staged_baseline_count_for_test() == 1; }));
        f.engine->stop();
        CHECK(rt->staged_baseline_drops() == 0);
        const auto rec = baseline_record_4045(*f.kv, "r1");
        REQUIRE(rec.has_value());
        CHECK(rec->value("hash", std::string{}) == h_a);
    }
}

// ── #4045: shared stop deadline ───────────────────────────────────────────────────────────
TEST_CASE("#4045 E45: stop() marks its start BEFORE it waits for the engine mutex, so a stall "
          "that ends while it is queued behind an apply_rules is this stop's",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    std::atomic<int> writes{0};
    std::atomic<bool> in_apply{false};
    std::atomic<bool> release{false};
    int apply_rc = -1;
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};

    f.engine->set_apply_post_drain_hook_for_test([&] { // runs inside apply_rules, mtx_ held
        in_apply.store(true);
        // Bounded far above the main thread's 5 s wait below, so that wait is the one that times
        // out first when stop() never marks, and the hook cannot release stop() by timing out.
        (void)yuzu::test::spin_until([&] { return release.load(); }, std::chrono::seconds{30});
    });
    std::thread apply_thread([&] {
        apply_rc = f.dispatch_raw(make_service_rule("r1", /*enabled=*/false), false).exit_code;
    });
    Join4045 join_apply{apply_thread};
    yuzu::test::ScopeExit unpark_apply{[&] { release.store(true); }}; // before join_apply joins
    REQUIRE(yuzu::test::spin_until([&] { return in_apply.load(); }));

    // apply_rules holds mtx_. Captures staged now, and a store that fails SLOWLY.
    stage_n_4045(*rt, 3, "e45");
    fail_baseline_writes_4045(f.db_.path);
    std::atomic<bool> in_write{false};
    persister->set_post_write_hook_for_test([&] {
        ++writes;
        in_write.store(true);
        // The failed write has run but has not ended: hold it here until stop() has taken its
        // mark, then make it slow AND leave the stop late.
        (void)yuzu::test::spin_until([&] { return persister->stop_begun_for_test(); },
                                     std::chrono::seconds{30});
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
    });
    GuardianBaselinePersister::Outcome forced;
    std::thread pass_thread([&] { forced = persister->persist_staged(*rt, Trig::Forced); });
    Join4045 join_pass{pass_thread};
    REQUIRE(yuzu::test::spin_until([&] { return in_write.load(); }));
    // stop() begins while the write is in flight: its mark lies strictly between the write's
    // start and its end, so a stall stamped with the write's START would predate it.
    clock.advance(1);
    std::thread stop_thread([&] { f.engine->stop(); });
    Join4045 join_stop{stop_thread};
    yuzu::test::ScopeExit unpark_stop{[&] { release.store(true); }}; // before join_stop joins
    // stop() cannot have the mutex, yet its mark is already taken. RED if the mark is taken
    // after the lock: it would only appear once the apply_rules below returns.
    REQUIRE(yuzu::test::spin_until([&] { return persister->stop_begun_for_test(); }));

    // The slow failure ends after the mark, while stop() is still queued for the mutex.
    pass_thread.join();
    CHECK(forced.failed == 1);
    const int before = writes.load();
    release.store(true);
    apply_thread.join();
    stop_thread.join();
    CHECK(apply_rc == 0);
    // RED if the mark were taken after stop() got the mutex: the stall would then predate it,
    // and the late Stop pass would spend another busy timeout of the shutdown deadline.
    CHECK(writes.load() == before);
    CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 1);
    CHECK(rt->staged_baseline_count_for_test() == 3);
}

TEST_CASE("#4045 E46: a Stop pass that cannot start inside kBaselineStopLatestStart of the stop "
          "mark, after this stop ran a slow stage, is skipped and logged, one that can is not",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    using Trig = GuardianBaselinePersister::Trigger;
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};

    // The constants behind the rule: the grace stop() shares and the one write that must still
    // fit inside it. A drift in either (agent.cpp's kShutdownDeadlineGrace, KvStore's stop busy
    // timeout) must be a conscious edit here.
    CHECK(yuzu::agent::kBaselineShutdownGrace == 20'000ms);
    CHECK(yuzu::agent::kKvStoreBusyTimeout == 5'000ms);
    CHECK(yuzu::agent::kKvStoreStopBusyTimeout == 1'000ms); // the unit the 18 s is derived in
    CHECK(yuzu::agent::kBaselineStopLatestStart == 18'000ms);

    stage_n_4045(*rt, 3, "e46");
    persister->begin_stop();
    persister->note_stop_store_trouble(); // the evidence rule is E53's; this case pins the bound

    SECTION("one millisecond before the latest start: the pass runs") {
        clock.advance(17'999);
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK_FALSE(out.skipped_late_start);
        CHECK(out.written == 3);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    }
    SECTION("at the latest start: skipped, nothing attempted, nothing lost, logged once") {
        clock.advance(18'000);
        std::atomic<int> writes{0};
        persister->set_post_write_hook_for_test([&] { ++writes; });
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK(out.skipped_late_start);
        CHECK_FALSE(out.skipped_after_stall); // a different reason from the stall skip
        CHECK(out.written == 0);
        CHECK(out.failed == 0);
        CHECK(writes.load() == 0);
        CHECK(rt->staged_baseline_count_for_test() == 3);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 1);
        CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 0);
        // A second Stop pass is judged from the same mark: skipped again, and no second line.
        CHECK(persister->persist_staged(*rt, Trig::Stop).skipped_late_start);
        CHECK(writes.load() == 0);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 1);
        CHECK(persister->persist_staged(*rt, Trig::Forced).written == 3);
    }
    SECTION("a skipped pass with nothing staged is silent") {
        clock.advance(20'000);
        CHECK(persister->persist_staged(*rt, Trig::Forced).written == 3);
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK(out.skipped_late_start);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    }
    SECTION("only a Stop pass is bounded by the mark") {
        clock.advance(60'000);
        CHECK(persister->persist_staged(*rt, Trig::Worker).written == 3);
    }
}

TEST_CASE("#4045 E47: the stop mark does not depend on the clock reading a non-zero value",
          "[spark][guardian][baseline][reconcile]") {
    // A clock whose epoch reads 0 must still produce a valid mark: the mark's validity is its
    // own state, not a sentinel value of the timestamp.
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    auto ms = std::make_shared<std::atomic<std::int64_t>>(0);
    persister->set_clock_for_test([ms] {
        return std::chrono::steady_clock::time_point{} + std::chrono::milliseconds{ms->load()};
    });
    yuzu::test::ScopeExit restore{[&] { persister->set_clock_for_test({}); }};
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 3, "e47");
    fail_baseline_writes_4045(f.db_.path);
    persister->begin_stop(); // the mark reads rep 0
    CHECK(persister->stop_begun_for_test());
    persister->set_post_write_hook_for_test([&] { ms->fetch_add(18'000); });
    CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1); // slow, ends at 18 s
    ms->fetch_add(1);
    persister->begin_stop(); // a second call must not move the mark either
    const auto stop = persister->persist_staged(*rt, Trig::Stop);
    CHECK(stop.skipped_after_stall); // RED if a rep-0 mark were read as "no stop begun"
}

TEST_CASE("#4045 E48: the operator-visible stop-time lines are emitted at their call sites and "
          "carry the wording metrics.md tells operators to search for",
          "[spark][guardian][baseline][reconcile]") {
    // What is pinned, honestly: the line text (pure functions, scraped against metrics.md) and
    // that each CALL SITE is reached exactly when it should be (a counter beside the log call).
    // spdlog output itself cannot be captured across the agent-core / test-binary image
    // boundary (the same reason as info_logs_for_test), so deleting only the spdlog::error call
    // inside a site, keeping its counter, is not detected. The counters of the six stop-time loss
    // lines are also their once-only latches, so each reads 0 or 1.
    using Skip = GuardianBaselinePersister::StopSkip;
    using Trig = GuardianBaselinePersister::Trigger;
    const auto skip_stalled = GuardianBaselinePersister::stop_skip_log_line(Skip::Stalled);
    const auto skip_late = GuardianBaselinePersister::stop_skip_log_line(Skip::LateStart);
    const auto incomplete = GuardianBaselinePersister::stop_incomplete_log_line(2, true);
    CHECK(skip_stalled != skip_late);
    CHECK(incomplete ==
          "Guardian: the final Spark baseline flush at stop was incomplete (failed=2, "
          "budget_exhausted=true); staged captures are still unpersisted and are lost if no later "
          "stop pass saves them (#4045)");
    for (const auto& line : {skip_stalled, skip_late, incomplete})
        CHECK(line.find('\n') == std::string::npos);
    // A later stop() tries again, so these four do not state a loss as done.
    for (const auto& line : {incomplete, GuardianBaselinePersister::stop_unstaged_log_line(1),
                             GuardianBaselinePersister::stop_flush_threw_log_line(),
                             GuardianBaselinePersister::stop_sweep_threw_log_line()})
        CHECK(line.find("lost if no later stop pass") != std::string::npos);
    // A pass skipped as late is skipped again by every later stop(), so the two skip lines do.
    for (const auto& line : {skip_stalled, skip_late})
        CHECK(line.find("captures not already saved are lost to this process") !=
              std::string::npos);

    CHECK(skip_stalled.find("skipped the final Spark baseline flush at stop") != std::string::npos);
    CHECK(skip_late.find("skipped the final Spark baseline flush at stop") != std::string::npos);
    CHECK(incomplete.find("the final Spark baseline flush at stop was incomplete") !=
          std::string::npos);
    CHECK(GuardianBaselinePersister::stop_unstaged_log_line(2) ==
          "Guardian: 2 committed Spark baseline capture(s) could not be staged for the final "
          "flush at stop; they are still unpersisted and are lost if no later stop pass stages and "
          "saves them (#4045)");
    CHECK(GuardianBaselinePersister::stop_unstaged_log_line(1).find('\n') == std::string::npos);
    const auto flush_threw = GuardianBaselinePersister::stop_flush_threw_log_line();
    const auto sweep_threw = GuardianBaselinePersister::stop_sweep_threw_log_line();
    CHECK(flush_threw ==
          "Guardian: the final Spark baseline flush at stop was cut short by an allocation or "
          "lock failure; captures it had not written are still unpersisted and are lost if no "
          "later stop pass saves them (#4045)");
    CHECK(sweep_threw ==
          "Guardian: staging the committed Spark baseline captures for the final flush at stop "
          "failed (an allocation or lock failure); captures that were never staged are still "
          "unpersisted and are lost if no later stop pass stages and saves them (#4045)");
    for (const auto& line : {flush_threw, sweep_threw})
        CHECK(line.find('\n') == std::string::npos);

    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);

    SECTION("a healthy stop logs none of the ERROR lines and one INFO line per capture") {
        stage_n_4045(*rt, 2, "e48h");
        f.engine->stop();
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 0);
        CHECK(f.engine->baseline_stop_flush_threw_logs_for_test() == 0);
        CHECK(f.engine->baseline_stop_sweep_threw_logs_for_test() == 0);
        CHECK(f.engine->baseline_stop_unstaged_logs_for_test() == 0);
        CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 0);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
        CHECK(persister->info_logs_for_test() == 2);
    }
    SECTION("a stop whose pass fails logs the incomplete line once, although a second stop() runs "
            "the pass and fails again") {
        FakeClock4045 clock{*persister}; // frozen: the second stop() cannot be late
        stage_n_4045(*rt, 2, "e48i");
        fail_baseline_writes_4045(f.db_.path);
        f.engine->stop();
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
        CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 0);
        f.engine->stop();
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
        CHECK(persister->persist_failures() == 2);
    }
    SECTION("a Stop pass cut short by a throw logs the flush-threw line once, and the next stop() "
            "saves the captures") {
        FakeClock4045 clock{*persister};
        stage_n_4045(*rt, 2, "e48t");
        const auto before = persister->firewalled_exceptions();
        rt->fail_next_snapshot_for_test();
        f.engine->stop();
        CHECK(f.engine->baseline_stop_flush_threw_logs_for_test() == 1);
        CHECK(f.engine->baseline_stop_sweep_threw_logs_for_test() == 0);
        CHECK(persister->firewalled_exceptions() == before + 1);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 0);
        f.engine->stop();
        CHECK(f.engine->baseline_stop_flush_threw_logs_for_test() == 1);
        CHECK(persister->firewalled_exceptions() == before + 1);
        CHECK(rt->staged_baseline_count_for_test() == 0);
        CHECK(baseline_record_4045(*f.kv, "r0").has_value());
        CHECK(baseline_record_4045(*f.kv, "r1").has_value());
    }
    SECTION("a Stop pass that throws at every stop() counts each throw and logs the flush-threw "
            "line once") {
        FakeClock4045 clock{*persister};
        stage_n_4045(*rt, 2, "e48t2");
        const auto before = persister->firewalled_exceptions();
        rt->fail_next_snapshot_for_test();
        f.engine->stop();
        rt->fail_next_snapshot_for_test();
        f.engine->stop();
        CHECK(f.engine->baseline_stop_flush_threw_logs_for_test() == 1);
        CHECK(persister->firewalled_exceptions() == before + 2);
        CHECK(rt->staged_baseline_count_for_test() == 2);
    }
    SECTION("a staging sweep that throws at every stop() counts each throw and logs the "
            "sweep-threw line once") {
        FakeClock4045 clock{*persister};
        const auto before = persister->firewalled_exceptions();
        rt->fail_next_unstaged_sweep_for_test();
        f.engine->stop();
        rt->fail_next_unstaged_sweep_for_test();
        f.engine->stop();
        CHECK(f.engine->baseline_stop_sweep_threw_logs_for_test() == 1);
        CHECK(persister->firewalled_exceptions() == before + 2);
    }
    SECTION("a staging sweep that throws from its lock logs the sweep-threw line once and the "
            "Stop pass still runs") {
        stage_n_4045(*rt, 2, "e48w");
        const auto before = persister->firewalled_exceptions();
        rt->fail_next_unstaged_sweep_for_test();
        f.engine->stop();
        CHECK(f.engine->baseline_stop_sweep_threw_logs_for_test() == 1);
        CHECK(f.engine->baseline_stop_flush_threw_logs_for_test() == 0);
        CHECK(persister->firewalled_exceptions() == before + 1);
        CHECK(rt->staged_baseline_count_for_test() == 0); // the pass after the sweep persisted
        CHECK(baseline_record_4045(*f.kv, "r0").has_value());
    }
    SECTION("a late Stop pass skipped by a stall logs the stall line, not the incomplete one") {
        FakeClock4045 clock{*persister};
        stage_n_4045(*rt, 2, "e48s");
        fail_baseline_writes_4045(f.db_.path);
        HookGuard4045 hooks{*f.engine};
        persister->begin_stop();
        persister->set_post_write_hook_for_test(
            [&] { clock.advance(yuzu::agent::kBaselineStopLatestStart.count()); });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1);
        CHECK(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
        CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 1);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 0);
    }
}

// ── #4045: stall timing, waiter accounting, production budgets, setter locks ──────────────
TEST_CASE("#4045 E49: the stall mark is the END of the SLOW write, timed per write, and any slow "
          "failure in a pass counts",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    // The trouble threshold (750 ms, kBaselineStopTroubleThreshold) decides what is slow; the
    // pass wall is a 1 h one so these passes always run to their failure budget.
    persister->set_budgets_for_test(
        with_wall_4045(yuzu::agent::kBaselinePassBudget, std::chrono::hours{1}),
        {64, 1, std::chrono::milliseconds{1000}});
    stage_n_4045(*rt, 3, "e49");

    SECTION("the mark is when the slow write ENDED, not when the pass ended") {
        // RED if stalled_at_ were the pass's end time: the stall would then look newer than
        // the stop that began between the slow write and the end of the pass.
        fail_baseline_writes_4045(f.db_.path);
        int n = 0;
        persister->set_post_write_hook_for_test([&] {
            ++n;
            if (n == 1) {
                clock.advance(5000); // the slow failure, over BEFORE the mark
                return;
            }
            clock.advance(1);
            if (n == 2)
                persister->begin_stop(); // stop begins mid-pass, after the slow write
        });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 3);
        persister->set_post_write_hook_for_test(nullptr);
        // late: only staleness saves it
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        CHECK_FALSE(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
    }
    SECTION("slowness is timed per failing write, not from the start of the pass") {
        // r0 and r1 succeed slowly (2 s each), r2 fails FAST. RED if slowness were measured from
        // the pass start: the fast failure would then look slow and skip a flush that costs
        // nothing, losing the captures on a store that merely has one bad key.
        exec_sql_4045(f.db_.path, "CREATE TRIGGER yuzu_test_4045_fail BEFORE INSERT ON kv_store "
                                  "WHEN NEW.key = 'baseline:r2' BEGIN SELECT RAISE(ABORT,'x'); END;");
        int n = 0;
        persister->set_post_write_hook_for_test([&] {
            if (++n <= 2)
                clock.advance(2000);
        });
        persister->begin_stop();
        const auto pass = persister->persist_staged(*rt, Trig::Worker);
        CHECK(pass.written == 2);
        CHECK(pass.failed == 1);
        persister->set_post_write_hook_for_test(nullptr);
        // late: only the evidence matters
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        const auto stop = persister->persist_staged(*rt, Trig::Stop);
        CHECK_FALSE(stop.skipped_after_stall);
        CHECK(stop.failed == 1); // it tried the one remaining capture
    }
    SECTION("a slow failure followed by a fast one in the same pass is still a stall") {
        // RED if only the LAST failure's speed counted.
        fail_baseline_writes_4045(f.db_.path);
        int n = 0;
        // The stop's mark is taken right after the slow write ends, so it lies between that
        // write's start and its end (a stall stamped with the write's START would predate it).
        persister->set_post_write_hook_for_test([&] {
            if (++n == 1) {
                clock.advance(5000);
                persister->begin_stop();
            } else {
                clock.advance(1);
            }
        });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 3);
        persister->set_post_write_hook_for_test(nullptr);
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count()); // a late start
        CHECK(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
    }
}

TEST_CASE("#4045 E50: a waiter that has come and gone leaves no yield behind: the next Worker "
          "pass runs normally",
          "[spark][guardian][baseline][reconcile]") {
    // The Worker pass yields to a counted waiter; if the count leaked, every later Worker pass
    // would yield before its first tuple forever and only apply_rules and stop() would persist.
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    stage_n_4045(*rt, 5, "e50");
    std::atomic<bool> in_pass{false};
    std::atomic<bool> release{false};
    std::atomic<bool> armed{true};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_write_hook_for_test([&] {
        if (!armed.exchange(false))
            return;
        in_pass.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    GuardianBaselinePersister::Outcome worker;
    std::thread a([&] { worker = persister->persist_staged(*rt, Trig::Worker); });
    Join4045 join_a{a};
    // Declared after the join guards, so a failing REQUIRE releases the parked pass BEFORE any
    // of them tries to join it.
    yuzu::test::ScopeExit unpark{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));

    SECTION("a seed-fence waiter") {
        std::thread b([&] { auto fence = persister->hold_seed_fence(); });
        Join4045 join_b{b};
        yuzu::test::ScopeExit unpark_b{[&] { release.store(true); }};
        REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
        release.store(true);
        a.join();
        b.join();
        CHECK(worker.yielded);
        persister->set_post_write_hook_for_test(nullptr);
        const auto next = persister->persist_staged(*rt, Trig::Worker);
        CHECK_FALSE(next.yielded); // RED if the waiter count leaked
        CHECK(next.written == 4);
    }
    SECTION("a Forced pass") {
        GuardianBaselinePersister::Outcome forced;
        std::thread b([&] { forced = persister->persist_staged(*rt, Trig::Forced); });
        Join4045 join_b{b};
        yuzu::test::ScopeExit unpark_b{[&] { release.store(true); }};
        REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
        release.store(true);
        a.join();
        b.join();
        CHECK(worker.yielded);
        CHECK(forced.written == 4); // it persisted what the yielding worker left
        persister->set_post_write_hook_for_test(nullptr);
        stage_n_4045(*rt, 2, "e50b", 'b');
        const auto next = persister->persist_staged(*rt, Trig::Worker);
        CHECK_FALSE(next.yielded); // RED if the waiter count leaked
        CHECK(next.written == 2);
    }
}

TEST_CASE("#4045 E51: the production pass budgets are pinned, and the stop wall bounds a stop "
          "pass on the persister's own defaults",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    using Trig = GuardianBaselinePersister::Trigger;
    // The user manual and design s24 quote these numbers: a change is a conscious edit here.
    CHECK(yuzu::agent::kBaselinePassBudget.max_tuples == 64);
    CHECK(yuzu::agent::kBaselinePassBudget.max_failures == 3);
    CHECK(yuzu::agent::kBaselinePassBudget.max_wall == 2000ms);
    CHECK(yuzu::agent::kBaselineStopBudget.max_tuples == (std::numeric_limits<std::size_t>::max)());
    CHECK(yuzu::agent::kBaselineStopBudget.max_failures == 1);
    CHECK(yuzu::agent::kBaselineStopBudget.max_wall == 1000ms);

    // And the persister really runs on them (no set_budgets_for_test here): each write takes
    // 600 ms of injected time, so a 1000 ms stop wall ends the pass after the SECOND write.
    // RED for a stop wall of 1 ms (one write) and for 2 s or more (all three).
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 3, "e51");
    persister->set_post_write_hook_for_test([&] { clock.advance(600); });
    const auto out = persister->persist_staged(*rt, Trig::Stop);
    CHECK(out.written == 2);
    CHECK(out.budget_exhausted);
    CHECK(rt->staged_baseline_count_for_test() == 1);
}

TEST_CASE("#4045 E52: the test-hook and budget setters wait for a pass in flight (they take "
          "persist_mu_), so they are safe against the live worker",
          "[spark][guardian][baseline][reconcile]") {
    // Negative pin: while a pass is parked holding persist_mu_, a setter must NOT return. The
    // probe waits a short bounded time and expects no return; with the lock present it can never
    // return early (no flake), and with the lock removed it returns at once and fails the case.
    // (set_backoff_for_test's lock is pinned by E29 under TSan.)
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    std::atomic<bool> in_pass{false};
    std::atomic<bool> release{false};
    std::atomic<int> returned{0};
    HookGuard4045 hooks{*f.engine};
    const auto parked = [&] {
        in_pass.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    };
    const auto quiet_for_a_moment = [&] {
        return !yuzu::test::spin_until([&] { return returned.load() > 0; },
                                       std::chrono::milliseconds{50});
    };

    SECTION("a pass parked after its snapshot: the write-hook and budget setters wait") {
        stage_n_4045(*rt, 1, "e52a");
        persister->set_post_snapshot_hook_for_test(parked);
        std::thread pass([&] { (void)persister->persist_staged(*rt, Trig::Forced); });
        Join4045 join_pass{pass};
        yuzu::test::ScopeExit unpark_pass{[&] { release.store(true); }};
        REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
        std::thread s1([&] {
            persister->set_post_write_hook_for_test(nullptr);
            ++returned;
        });
        Join4045 join_s1{s1};
        std::thread s2([&] {
            persister->set_budgets_for_test(yuzu::agent::kBaselinePassBudget,
                                            yuzu::agent::kBaselineStopBudget);
            ++returned;
        });
        Join4045 join_s2{s2};
        CHECK(quiet_for_a_moment()); // RED if either setter skipped the lock
        release.store(true);
        s1.join();
        s2.join();
        pass.join();
        CHECK(returned.load() == 2);
    }
    SECTION("a pass parked after a write: the snapshot-hook setter waits") {
        stage_n_4045(*rt, 1, "e52b");
        persister->set_post_write_hook_for_test(parked);
        std::thread pass([&] { (void)persister->persist_staged(*rt, Trig::Forced); });
        Join4045 join_pass{pass};
        yuzu::test::ScopeExit unpark_pass{[&] { release.store(true); }};
        REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
        std::thread s([&] {
            persister->set_post_snapshot_hook_for_test(nullptr);
            ++returned;
        });
        Join4045 join_s{s};
        CHECK(quiet_for_a_moment()); // RED if the setter skipped the lock
        release.store(true);
        s.join();
        pass.join();
        CHECK(returned.load() == 1);
    }
}

// ── #4045: the late-start skip is health-gated ─────────────────────────────────────────────
TEST_CASE("#4045 E48b: metrics.md names the stop-time lines an operator is told to search for",
          "[spark][guardian][baseline][reconcile]") {
    namespace fs = std::filesystem;
    // Locate the doc without a build-injected root: $MESON_SOURCE_ROOT, then walking up from the
    // working directory, then from this source file. A binary run from outside the tree finds
    // none of them and SKIPS (a loud message, not a failure of the code under test).
    const fs::path rel{"docs/user-manual/metrics.md"};
    std::vector<fs::path> starts;
    if (const char* root = yuzu::test::get_env("MESON_SOURCE_ROOT"))
        starts.emplace_back(root);
    std::error_code ec;
    starts.emplace_back(fs::current_path(ec));
    starts.emplace_back(fs::absolute(fs::path(__FILE__), ec).parent_path());
    fs::path doc;
    for (auto base : starts) {
        for (int up = 0; up < 8 && doc.empty(); ++up) {
            if (fs::exists(base / rel, ec))
                doc = base / rel;
            if (!base.has_parent_path() || base.parent_path() == base)
                break;
            base = base.parent_path();
        }
        if (!doc.empty())
            break;
    }
    if (doc.empty())
        SKIP("docs/user-manual/metrics.md not found from $MESON_SOURCE_ROOT, the working "
             "directory or this source file: run the binary from inside the source tree");
    std::ifstream in(doc);
    const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    REQUIRE_FALSE(text.empty());
    for (const char* phrase : {"the final Spark baseline flush at stop was incomplete",
                               "skipped the final Spark baseline flush at stop",
                               "could not be staged for the final flush at stop",
                               "flush at stop was cut short by an allocation or lock failure",
                               "captures for the final flush at stop failed"}) {
        INFO("metrics.md must name: " << phrase);
        CHECK(text.find(phrase) != std::string::npos);
    }
}

TEST_CASE("#4045 E53: store trouble is a stage that took 750 ms or more, and only with it "
          "does a late start skip the Stop pass",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};

    SECTION("the threshold is the stop busy budget less a 250 ms measurement slack") {
        using namespace std::chrono_literals;
        static_assert(yuzu::agent::kBaselineStopTroubleSlack == 250ms);
        CHECK(yuzu::agent::kBaselineStopTroubleThreshold == 750ms);
        CHECK(yuzu::agent::kBaselineStopTroubleThreshold ==
              yuzu::agent::kKvStoreStopBusyTimeout - yuzu::agent::kBaselineStopTroubleSlack);
    }
    SECTION("stop_stage_end: a stage under the threshold is not trouble, one at it is") {
        auto began = persister->stop_stage_begin();
        clock.advance(749);
        persister->stop_stage_end(began);
        CHECK_FALSE(persister->stop_store_trouble_for_test());
        began = persister->stop_stage_begin();
        clock.advance(750);
        persister->stop_stage_end(began);
        CHECK(persister->stop_store_trouble_for_test());
    }
    SECTION("a stage of a whole stop busy budget (what a BUSY store costs) is trouble") {
        const auto began = persister->stop_stage_begin();
        clock.advance(1'000);
        persister->stop_stage_end(began);
        CHECK(persister->stop_store_trouble_for_test());
    }
    SECTION("a BUSY stage that measures a little under the budget is still trouble") {
        const auto began = persister->stop_stage_begin();
        // The stage is timed by a different clock reading than the handler's own deadline check,
        // so a BUSY stage can measure a little under the 1 s budget: 985 ms is still over the
        // 750 ms threshold, which is why the threshold sits below the budget.
        clock.advance(985);
        persister->stop_stage_end(began);
        CHECK(persister->stop_store_trouble_for_test());
    }
    SECTION("a stage that ends at once (a fast failure looks like this) is not trouble") {
        persister->stop_stage_end(persister->stop_stage_begin());
        CHECK_FALSE(persister->stop_store_trouble_for_test());
    }
    SECTION("a late start with NO trouble runs: a healthy pass is not cut for being late") {
        stage_n_4045(*rt, 3, "e53a");
        persister->begin_stop();
        clock.advance(19'000);
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK_FALSE(out.skipped_late_start);
        CHECK(out.written == 3);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    }
    SECTION("a late start WITH trouble skips") {
        stage_n_4045(*rt, 3, "e53b");
        persister->begin_stop();
        persister->note_stop_store_trouble();
        clock.advance(18'000);
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK(out.skipped_late_start);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 1);
    }
    SECTION("trouble with an early start does not skip") {
        stage_n_4045(*rt, 3, "e53c");
        persister->begin_stop();
        persister->note_stop_store_trouble();
        clock.advance(17'999);
        CHECK(persister->persist_staged(*rt, Trig::Stop).written == 3);
    }
    SECTION("a stall that ended after the mark and a late start: the stall reason wins") {
        stage_n_4045(*rt, 2, "e53d");
        fail_baseline_writes_4045(f.db_.path);
        persister->begin_stop();
        persister->set_post_write_hook_for_test([&] { clock.advance(19'000); });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 1);
        persister->set_post_write_hook_for_test(nullptr);
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK(out.skipped_after_stall);
        CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 1);
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    }
    SECTION("the late-start clock is read when the Stop pass HAS the lock, not at its entry") {
        // A Stop pass queued behind a parked pass for 19 s of injected time is late once it
        // gets the lock.
        stage_n_4045(*rt, 2, "e53e");
        persister->begin_stop();
        persister->note_stop_store_trouble();
        std::atomic<bool> in_pass{false}, release{false};
        persister->set_post_snapshot_hook_for_test([&] {
            in_pass.store(true);
            (void)yuzu::test::spin_until([&] { return release.load(); });
        });
        std::thread a([&] { (void)persister->persist_staged(*rt, Trig::Forced); });
        Join4045 ja{a};
        REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));
        GuardianBaselinePersister::Outcome stop;
        std::thread t([&] { stop = persister->persist_staged(*rt, Trig::Stop); });
        Join4045 jt{t};
        // Declared after BOTH joins so, on a failing REQUIRE, the release runs before they
        // join (destruction is in reverse order) and the parked pass can finish.
        yuzu::test::ScopeExit up{[&] { release.store(true); }};
        REQUIRE(yuzu::test::spin_until([&] { return persister->lock_waiters_for_test() == 1; }));
        clock.advance(19'000);
        release.store(true);
        a.join();
        t.join();
        CHECK(stop.skipped_late_start);
    }
}

TEST_CASE("#4045 E54: engine stop() on a HEALTHY store persists the captures although its mutex "
          "wait ate 19 s, and skips only when one of its own store stages ran slow",
          "[spark][guardian][baseline][reconcile]") {
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};

    // Per case: how long stop() waited for the engine mutex (injected clock), whether the
    // loss-ledger write really fails (fast, baseline writes stay healthy), and which stage the
    // hook makes slow by how much. The hook fires at the START of the stage, so the injected
    // time lands inside the stage's own measured span.
    std::int64_t hold_ms = 19'000;
    bool fail_ledger = false;
    std::string slow_stage;
    std::int64_t slow_ms = 0;
    bool expect_skip = false;

    SECTION("healthy store, apply_rules held the mutex for 19 s: the pass runs") {
        expect_skip = false;
    }
    SECTION("the loss-ledger write fails FAST (a non-BUSY error): not evidence, the pass runs") {
        fail_ledger = true;
        expect_skip = false; // RED if a failed stage counted as trouble whatever its duration
    }
    SECTION("the loss-ledger write SUCCEEDS but takes a stop busy budget (1 s): skipped") {
        hold_ms = 17'000;
        slow_stage = "ledger";
        slow_ms = 1'000;
        expect_skip = true;
    }
    SECTION("the loss-ledger write fails AND takes a stop busy budget (a BUSY store): skipped") {
        fail_ledger = true;
        hold_ms = 17'000;
        slow_stage = "ledger";
        slow_ms = 1'000;
        expect_skip = true;
    }
    SECTION("the second journal flush takes a stop busy budget (1 s): skipped") {
        hold_ms = 17'000;
        slow_stage = "journal_flush_2";
        slow_ms = 1'000;
        expect_skip = true;
    }
    SECTION("the second journal flush takes exactly the 750 ms threshold: skipped") {
        hold_ms = 17'250;
        slow_stage = "journal_flush_2";
        slow_ms = 750;
        expect_skip = true;
    }
    SECTION("the second journal flush takes just under the threshold: not trouble, runs") {
        // 17'251 + 749 = 18 s: the pass is late, so only the missing evidence lets it run.
        hold_ms = 17'251;
        slow_stage = "journal_flush_2";
        slow_ms = 749;
        expect_skip = false;
    }
    SECTION("the first journal flush takes a stop busy budget (1 s): skipped") {
        hold_ms = 17'000;
        slow_stage = "journal_flush_1";
        slow_ms = 1'000;
        expect_skip = true;
    }
    SECTION("the worker join takes a stop busy budget (1 s): a thread join is not a store stage, "
            "so it is not trouble and the pass runs") {
        // The join is not timed as store-trouble evidence; the worker's own slow baseline
        // write is the evidence, and it reaches the persister through its stall instead.
        hold_ms = 17'000;
        slow_stage = "worker_join";
        slow_ms = 1'000;
        expect_skip = false;
    }

    f.engine->set_stop_stage_hook_for_test([&](const char* stage) {
        if (slow_stage == stage)
            clock.advance(slow_ms);
    });

    // stop() queued behind a parked apply_rules, as in E45.
    std::atomic<bool> in_apply{false};
    std::atomic<bool> release{false};
    int apply_rc = -1;
    f.engine->set_apply_post_drain_hook_for_test([&] {
        in_apply.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    std::thread apply_thread([&] {
        apply_rc = f.dispatch_raw(make_service_rule("r1", /*enabled=*/false), false).exit_code;
    });
    Join4045 join_apply{apply_thread};
    yuzu::test::ScopeExit unpark_apply{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] { return in_apply.load(); }));
    // apply_rules ran its one Forced pass at its start; what is staged now stays staged.
    stage_n_4045(*rt, 3, "e54");
    if (fail_ledger)
        fail_baseline_writes_4045(f.db_.path, "legacy_sink_loss_ledger");
    std::thread stop_thread([&] { f.engine->stop(); });
    Join4045 join_stop{stop_thread};
    yuzu::test::ScopeExit unpark_stop{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] { return persister->stop_begun_for_test(); }));
    clock.advance(hold_ms);
    release.store(true);
    apply_thread.join();
    stop_thread.join();
    CHECK(apply_rc == 0);

    if (expect_skip) {
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 1);
        CHECK(rt->staged_baseline_count_for_test() == 3);
        CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
    } else {
        // RED if the late start were judged on elapsed time alone (a healthy store forfeiting its
        // captures after a long mutex wait).
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
        CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 0);
        CHECK(rt->staged_baseline_count_for_test() == 0);
        for (const char* id : {"r0", "r1", "r2"})
            CHECK(baseline_record_4045(*f.kv, id).has_value());
    }
}

TEST_CASE("#4045 E55: a stop() that read the persister pointer before wire published it still "
          "gets its mark once it holds the engine mutex",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    // The top-of-stop() read finds null, exactly as if wire_spark_engine had not yet published.
    f.engine->unpublish_baseline_persister_for_test();
    REQUIRE_FALSE(persister->stop_begun_for_test());
    f.engine->stop();
    CHECK(persister->stop_begun_for_test()); // RED without the post-lock begin_stop()
}

TEST_CASE("#4045 E56: a lifecycle-journal flush that FAILS FAST at stop() is no store trouble, "
          "whether it wrote nothing or only part of its records",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f;
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    // Leave journal records pending: the arm resolves on a worker after apply_rules' own exit
    // flush, so nothing but stop() flushes them (the same ordering gate as the tick-retry case).
    // The two-batch section needs more records than one 256 KiB batch carries: the journal
    // estimates each at its worst-case JSON-escaped size, and a 4096-byte field of control
    // characters (the field cap, escaped to six bytes each) costs about 24.6 KB, so twelve of
    // them overflow the first batch (ten fit) with the rest in a second.
    constexpr int kRules = 12;
    const std::string big_name(yuzu::agent::kMaxJournalFieldBytes, '\x01');
    gpb::GuaranteedStatePush push;
    push.set_full_sync(true);
    f.mechanism->hang_next_watch();
    for (int i = 0; i < kRules; ++i) {
        auto r = make_service_rule("r" + std::to_string(i), true, "Svc" + std::to_string(i));
        r.set_name(big_name);
        *push.add_rules() = std::move(r);
    }
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, push.SerializeAsString())
                .exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(5)));
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.engine->spark_armed_rule_count() == static_cast<std::size_t>(kRules); }));
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    REQUIRE(yuzu::test::spin_until([&] {
        return rt->snapshot_pending().records.size() == static_cast<std::size_t>(kRules);
    }));
    REQUIRE_FALSE(persister->stop_store_trouble_for_test());

    SECTION("both flushes write nothing (injected write failures): not trouble") {
        f.engine->lifecycle_journal_for_test()->inject_write_failures_for_test(2);
        f.engine->stop();
        CHECK(f.engine->lifecycle_journal_for_test()->batches_written() == 0);
        CHECK(f.engine->lifecycle_journal_for_test()->write_failures() == 2);
        CHECK(rt->snapshot_pending().records.size() == static_cast<std::size_t>(kRules));
        CHECK_FALSE(persister->stop_store_trouble_for_test());
        // #5604: records left pending after the last flush are logged once. (The second
        // stop() here would persist them, so the once-only latch is pinned by the next section.)
        CHECK(f.engine->journal_stop_pending_logs_for_test() == 1);
    }
    SECTION("records still pending at a second stop() are not logged again") {
        // A persistent write ceiling keeps every record pending across both stop() calls, so the
        // second stop() reaches the once-only latch with records still unpersisted.
        f.engine->lifecycle_journal_for_test()->set_write_ceiling_for_test(0, 0);
        f.engine->stop();
        CHECK(rt->pending_journal_depth() > 0);
        CHECK(f.engine->journal_stop_pending_logs_for_test() == 1);
        f.engine->stop(); // the destructor's second stop(): same records still pending
        CHECK(rt->pending_journal_depth() > 0);
        CHECK(f.engine->journal_stop_pending_logs_for_test() == 1); // RED without the latch: 2
    }
    SECTION("flush 1 fails but the final flush persists everything: nothing is logged") {
        // Only the FINAL flush may log: a record that flush 1 could not write and flush 2 did is
        // not lost.
        f.engine->lifecycle_journal_for_test()->inject_write_failures_for_test(1);
        f.engine->stop();
        CHECK(f.engine->lifecycle_journal_for_test()->write_failures() == 1);
        CHECK(rt->snapshot_pending().records.empty());
        CHECK(f.engine->journal_stop_pending_logs_for_test() == 0); // RED if flush 1 logged
    }
    SECTION("two batches, the second fails in both flushes: a PARTIAL persist, fast, is not "
            "trouble") {
        // Flush 1 makes batch 1 durable and fails batch 2; flush 2 fails batch 2 again. Each
        // returns the committed prefix (nothing, for flush 2) with records still pending.
        f.engine->lifecycle_journal_for_test()->inject_write_failures_for_test(2, 1);
        f.engine->stop();
        CHECK(f.engine->lifecycle_journal_for_test()->batches_written() == 1);
        CHECK(f.engine->lifecycle_journal_for_test()->write_failures() == 2);
        const auto left = rt->snapshot_pending().records.size();
        CHECK(left > 0); // the second batch stays staged for the next retry
        CHECK(left < static_cast<std::size_t>(kRules)); // and the first batch is durable and erased
        CHECK_FALSE(persister->stop_store_trouble_for_test());
    }
    SECTION("nothing fails: no trouble recorded") {
        f.engine->stop();
        CHECK(f.engine->lifecycle_journal_for_test()->batches_written() == 2);
        CHECK(rt->snapshot_pending().records.empty());
        CHECK_FALSE(persister->stop_store_trouble_for_test());
        CHECK(f.engine->journal_stop_pending_logs_for_test() == 0); // nothing left, nothing logged
    }
}

TEST_CASE("#4045 E57: a journal flush that fails FAST (the write ceiling) is no evidence of a "
          "slow baseline write: a stop queued 19 s still persists the captures",
          "[spark][guardian][baseline][reconcile]") {
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f;
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // One journal record stays pending (the arm resolves on a worker after apply_rules' own
    // exit flush, so only stop() flushes it, as in E56).
    f.mechanism->hang_next_watch();
    REQUIRE(f.dispatch_raw(make_service_rule("r1")).exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(5)));
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));
    f.engine->drain_worker_for_test()->stop();
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    // The journal's hard write ceiling rejects every batch without touching the store: the
    // flush fails in microseconds while the baseline table stays writable (the production
    // route is GuardianLifecycleJournal::seed_size_gauges_ failing closed at boot).
    f.engine->lifecycle_journal_for_test()->set_write_ceiling_for_test(0, 0);

    // stop() queued behind a parked apply_rules, as in E54.
    std::atomic<bool> in_apply{false};
    std::atomic<bool> release{false};
    int apply_rc = -1;
    f.engine->set_apply_post_drain_hook_for_test([&] {
        in_apply.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    std::thread apply_thread([&] {
        apply_rc = f.dispatch_raw(make_service_rule("r1", /*enabled=*/false), false).exit_code;
    });
    Join4045 join_apply{apply_thread};
    yuzu::test::ScopeExit unpark_apply{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] { return in_apply.load(); }));
    stage_n_4045(*rt, 3, "e57");
    std::thread stop_thread([&] { f.engine->stop(); });
    Join4045 join_stop{stop_thread};
    yuzu::test::ScopeExit unpark_stop{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] { return persister->stop_begun_for_test(); }));
    clock.advance(19'000);
    release.store(true);
    apply_thread.join();
    stop_thread.join();
    CHECK(apply_rc == 0);
    CHECK_FALSE(persister->stop_store_trouble_for_test());
    CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    for (const char* id : {"r0", "r1", "r2"})
        CHECK(baseline_record_4045(*f.kv, id).has_value());
}

// ---------------------------------------------------------------------------------------------
// #5604: stop() runs its KV stages at a terminal, shorter busy budget
// ---------------------------------------------------------------------------------------------

TEST_CASE("#5604 stop(): under real SQLITE_BUSY every KV stage is cut at the stop budget, and the "
          "budget stays lowered afterwards",
          "[spark][guardian][baseline][reconcile][busy]") {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    HookGuard4045 hooks{*f.engine};

    // Production values are 5 s and 1 s; scaled to 2 s and 100 ms so the case stays under a
    // second while keeping the ratio: a stage that ran at the NORMAL budget would take 2 s,
    // which the per-stage upper bounds below (1 s) reject by a wide margin.
    f.kv->set_busy_timeout(2000ms);
    f.engine->set_stop_busy_timeout_for_test(100ms);
    stage_n_4045(*rt, 1, "5604");

    std::vector<std::pair<std::string, Clock::time_point>> marks;
    f.engine->set_stop_stage_hook_for_test(
        [&](const char* stage) { marks.emplace_back(stage, Clock::now()); });

    // A second connection holds the write lock for the whole stop(): every KV write inside
    // stop() (the loss-ledger write and the Stop pass's baseline write) really waits on a
    // locked database and fails with SQLITE_BUSY.
    ScopedTestSqlite3 holder;
    REQUIRE(sqlite3_open(f.db_.path.string().c_str(), &holder.raw) == SQLITE_OK);
    REQUIRE(sqlite3_exec(holder.raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);

    const auto t0 = Clock::now();
    f.engine->stop();
    const auto t1 = Clock::now();
    sqlite3_exec(holder.raw, "ROLLBACK", nullptr, nullptr, nullptr);

    const auto ms = [](Clock::time_point a, Clock::time_point b) {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };
    REQUIRE(marks.size() == 4);
    CHECK(marks[0].first == "journal_flush_1");
    CHECK(marks[1].first == "worker_join");
    CHECK(marks[2].first == "ledger");
    CHECK(marks[3].first == "journal_flush_2");
    // Stages that write nothing are instant; the ledger stage is one BUSY write at the stop
    // budget (100 ms), not the 2000 ms the store started with. The lower bound is the assertion
    // that the budget really cuts the wait; the upper bound only has to stay clear of the 2000 ms
    // starting budget, with room for scheduler delay on a loaded shared runner (Windows rounds
    // the handler's sleeps up to its ~15.6 ms tick).
    CHECK(ms(marks[0].second, marks[1].second) < 1500.0);
    CHECK(ms(marks[1].second, marks[2].second) < 1500.0);
    const double ledger = ms(marks[2].second, marks[3].second);
    CHECK(ledger >= 100.0);
    CHECK(ledger < 1000.0);
    // The Stop pass: one baseline write, also BUSY at the stop budget.
    const double stop_pass = ms(marks[3].second, t1);
    CHECK(stop_pass >= 100.0);
    CHECK(stop_pass < 1000.0);
    CHECK(ms(t0, t1) < 3000.0);

    // The pass ran and failed (the wait was shorter than the trouble threshold, so it is not a
    // stall), and the capture stays staged: a lost-to-this-process capture, recaptured next boot.
    CHECK(persister->persist_failures() == 1);
    CHECK(persister->stop_skip_logs_for_test(GuardianBaselinePersister::StopSkip::Stalled) == 0);
    CHECK(persister->stop_skip_logs_for_test(GuardianBaselinePersister::StopSkip::LateStart) == 0);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    // Terminal: stop() never raises the budget again.
    CHECK(f.kv->busy_timeout_for_test() == 100ms);
}

TEST_CASE("#5604 stop(): the budget is lowered BEFORE stop() waits for the engine mutex (ordering "
          "only: no write is in flight here; the cut of an in-flight wait is the KvStore case's)",
          "[spark][guardian][baseline][reconcile][busy]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    HookGuard4045 hooks{*f.engine};
    CHECK(f.kv->busy_timeout_for_test() == yuzu::agent::kKvStoreBusyTimeout);

    std::atomic<bool> in_apply{false};
    std::atomic<bool> release{false};
    int apply_rc = -1;
    f.engine->set_apply_post_drain_hook_for_test([&] {
        in_apply.store(true);
        (void)yuzu::test::spin_until([&] { return release.load(); });
    });
    std::thread apply_thread([&] {
        apply_rc = f.dispatch_raw(make_service_rule("r1", /*enabled=*/false), false).exit_code;
    });
    Join4045 join_apply{apply_thread};
    yuzu::test::ScopeExit unpark_apply{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] { return in_apply.load(); }));
    // apply_rules holds mtx_ and is parked. stop() queues behind it: it has begun and lowered
    // the budget while apply_rules still holds the mutex.
    std::thread stop_thread([&] { f.engine->stop(); });
    Join4045 join_stop{stop_thread};
    yuzu::test::ScopeExit unpark_stop{[&] { release.store(true); }};
    REQUIRE(yuzu::test::spin_until([&] {
        return f.kv->busy_timeout_for_test() == yuzu::agent::kKvStoreStopBusyTimeout;
    }));
    CHECK(in_apply.load()); // apply_rules is still parked inside the engine mutex
    release.store(true);
    apply_thread.join();
    stop_thread.join();
    CHECK(apply_rc == 0);
}

TEST_CASE("#5604 the Stop pass's stall rule compares a failed write against the trouble "
          "threshold, not against the pass's own 1 s wall",
          "[spark][guardian][baseline][reconcile][busy]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 2, "5604s");
    fail_baseline_writes_4045(f.db_.path);
    persister->begin_stop();
    const auto threshold = yuzu::agent::kBaselineStopTroubleThreshold.count();

    SECTION("a failed write one millisecond under the threshold is not a stall (checked with a "
            "LATE Stop pass, where a stall would skip it)") {
        persister->set_post_write_hook_for_test([&] { clock.advance(threshold - 1); });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 2);
        persister->set_post_write_hook_for_test(nullptr);
        // late: only the evidence matters
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        CHECK_FALSE(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
    }
    SECTION("a failed write that took the threshold is a stall, although it is under the 1 s "
            "wall (a BUSY write at the stop busy budget measures a little short of it): a late "
            "Stop pass skips") {
        persister->set_post_write_hook_for_test([&] { clock.advance(threshold); });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 2);
        persister->set_post_write_hook_for_test(nullptr);
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count()); // a late start
        CHECK(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
        CHECK(threshold < yuzu::agent::kBaselineStopBudget.max_wall.count());
    }
}

// ---------------------------------------------------------------------------------------------
// #5604: the Stop pass is skipped only when it starts LATE with slow
// evidence (a slow failed worker write alone no longer discards an early pass), the worker join
// is not store-trouble evidence, and journal records lost at stop are logged.
// ---------------------------------------------------------------------------------------------

TEST_CASE("#5604 A1: a worker baseline write cut by stop()'s lowered budget does not by itself "
          "discard the Stop pass; only a LATE start after that stall does",
          "[spark][guardian][baseline][reconcile][busy]") {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    using Trig = GuardianBaselinePersister::Trigger;
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop(); // the "worker" pass below is driven by this test
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    // Production values are 5 s and 1 s; scaled to 2 s and 100 ms (the stall itself is declared
    // on the injected persister clock below, because the 750 ms trouble threshold is a
    // constant). Everything else is real: a second connection holds the write lock, so the
    // worker's baseline write really waits in the busy handler and really fails SQLITE_BUSY.
    f.kv->set_busy_timeout(2000ms);
    f.engine->set_stop_busy_timeout_for_test(100ms);
    stage_n_4045(*rt, 1, "5604a1");

    enum class Heal { AfterWorkerWriteFails, BeforeWorkerWrites, Never };
    Heal heal = Heal::AfterWorkerWriteFails;
    std::int64_t stall_ms = 1000; // what the failed worker write "took" on the persister's clock
    bool expect_stall_skip = false;
    SECTION("the holder releases right after the cut worker write fails: the Stop pass writes "
            "(red before the lateness gate)") {}
    SECTION("control: the store is healthy, the worker's write succeeds") {
        heal = Heal::BeforeWorkerWrites;
    }
    SECTION("the store never heals: the early Stop pass makes its one attempt, fails, and the "
            "capture stays staged with the incomplete ERROR line") {
        heal = Heal::Never;
    }
    SECTION("the same stall followed by a LATE start is skipped "
            "(the late-start rule, implementer decision)") {
        stall_ms = yuzu::agent::kBaselineStopLatestStart.count();
        expect_stall_skip = true;
    }

    ScopedTestSqlite3 holder;
    REQUIRE(sqlite3_open(f.db_.path.string().c_str(), &holder.raw) == SQLITE_OK);
    REQUIRE(sqlite3_exec(holder.raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);
    const auto release_holder = [&] {
        sqlite3_exec(holder.raw, "ROLLBACK", nullptr, nullptr, nullptr);
    };

    std::atomic<bool> in_pass{false};
    std::atomic<bool> first_write_done{false};
    persister->set_post_snapshot_hook_for_test([&] {
        if (heal == Heal::BeforeWorkerWrites)
            release_holder();
        in_pass.store(true);
    });
    persister->set_post_write_hook_for_test([&] {
        if (first_write_done.exchange(true))
            return; // only the worker's write is declared slow
        clock.advance(stall_ms);
        if (heal == Heal::AfterWorkerWriteFails)
            release_holder();
    });
    GuardianBaselinePersister::Outcome worker_out{};
    std::thread worker([&] { worker_out = persister->persist_staged(*rt, Trig::Worker); });
    Join4045 join_worker{worker};
    yuzu::test::ScopeExit release_at_exit{[&] { release_holder(); }};
    REQUIRE(yuzu::test::spin_until([&] { return in_pass.load(); }));

    const auto t0 = Clock::now();
    f.engine->stop();
    worker.join();
    const double total_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

    // The worker's write was cut by the LOWERED budget (100 ms), not the 2000 ms it started under.
    CHECK(total_ms < 1500.0);
    CHECK(f.kv->busy_timeout_for_test() == 100ms);
    const bool record = baseline_record_4045(*f.kv, "r0").has_value();
    const auto stalled_skips = persister->stop_skip_logs_for_test(Skip::Stalled);
    CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    if (heal == Heal::BeforeWorkerWrites) {
        CHECK(worker_out.written == 1);
        CHECK(stalled_skips == 0);
        CHECK(record);
        CHECK(rt->staged_baseline_count_for_test() == 0);
    } else if (expect_stall_skip) {
        CHECK(worker_out.failed == 1);
        CHECK(stalled_skips == 1);
        CHECK_FALSE(record);
        CHECK(rt->staged_baseline_count_for_test() == 1);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 0); // skipped, not attempted
    } else if (heal == Heal::AfterWorkerWriteFails) {
        CHECK(worker_out.failed == 1);
        CHECK(stalled_skips == 0); // RED on cd1e2ad87: the stall alone skipped the pass
        CHECK(record);
        CHECK(rt->staged_baseline_count_for_test() == 0);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 0);
    } else { // Never
        CHECK(worker_out.failed == 1);
        CHECK(stalled_skips == 0);
        CHECK_FALSE(record);
        CHECK(rt->staged_baseline_count_for_test() == 1);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
        CHECK(persister->persist_failures() == 2); // the worker's pass and the Stop pass
    }
}

TEST_CASE("#5604 the worker join is a thread join, not a store stage: a slow join alone is not "
          "store-trouble evidence, a slow loss-ledger write is",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    std::string slow_stage;
    SECTION("a join that takes 2 s of the persister's clock") { slow_stage = "worker_join"; }
    SECTION("contrast: a loss-ledger write that takes 2 s") { slow_stage = "ledger"; }
    f.engine->set_stop_stage_hook_for_test([&](const char* stage) {
        if (slow_stage == stage)
            clock.advance(2000);
    });
    f.engine->stop();
    CHECK(persister->stop_store_trouble_for_test() == (slow_stage == "ledger"));
}

TEST_CASE("#5604 stop(): a lifecycle-journal record that real SQLITE_BUSY keeps unpersisted costs "
          "one stop budget per flush, is logged once, and the Stop pass still runs (both journal "
          "flushes, the loss ledger and the Stop pass in series, worker stopped)",
          "[spark][guardian][baseline][reconcile][busy]") {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    SparkReconcileFixture f;
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // One journal record stays pending (the arm resolves on a worker after apply_rules' own
    // exit flush, so only stop() flushes it, as in E56).
    f.mechanism->hang_next_watch();
    REQUIRE(f.dispatch_raw(make_service_rule("r1")).exit_code == 0);
    REQUIRE(f.mechanism->wait_entered_hang(std::chrono::seconds(5)));
    f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->spark_armed_rule_count() == 1; }));
    REQUIRE(yuzu::test::spin_until([&] { return !rt->snapshot_pending().records.empty(); }));
    f.engine->drain_worker_for_test()->stop();
    FakeClock4045 clock{*persister}; // frozen: the second stop() cannot be late
    HookGuard4045 hooks{*f.engine};
    f.kv->set_busy_timeout(2000ms);
    f.engine->set_stop_busy_timeout_for_test(100ms);
    stage_n_4045(*rt, 1, "5604j");

    std::vector<std::pair<std::string, Clock::time_point>> marks;
    f.engine->set_stop_stage_hook_for_test(
        [&](const char* stage) { marks.emplace_back(stage, Clock::now()); });
    Clock::time_point pass_start{};
    persister->set_post_snapshot_hook_for_test([&] { pass_start = Clock::now(); });

    ScopedTestSqlite3 holder;
    REQUIRE(sqlite3_open(f.db_.path.string().c_str(), &holder.raw) == SQLITE_OK);
    REQUIRE(sqlite3_exec(holder.raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);

    const auto t0 = Clock::now();
    f.engine->stop();
    const auto t1 = Clock::now();
    const auto ms = [](Clock::time_point a, Clock::time_point b) {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };
    REQUIRE(marks.size() == 4);
    CHECK(marks[0].first == "journal_flush_1");
    CHECK(marks[3].first == "journal_flush_2");
    // Four serial BUSY waits at the stop budget: journal flush 1, the loss ledger, journal flush
    // 2 and the Stop pass's baseline write. The lower bounds are the assertion that each wait is
    // really spent and really cut at 100 ms; the upper bounds only have to clear the 2000 ms
    // starting budget.
    const double flush1 = ms(marks[0].second, marks[1].second);
    const double ledger = ms(marks[2].second, marks[3].second);
    REQUIRE(pass_start != Clock::time_point{});
    const double flush2 = ms(marks[3].second, pass_start);
    const double pass = ms(pass_start, t1);
    for (const double stage : {flush1, ledger, flush2, pass}) {
        CHECK(stage >= 100.0);
        CHECK(stage < 1000.0);
    }
    CHECK(ms(t0, t1) < 3000.0);

    // Both are visible: one ERROR line for the pending record(s) and the incomplete-flush line
    // for the capture still unpersisted. A second stop() adds no second journal line.
    CHECK(f.engine->journal_stop_pending_logs_for_test() == 1);
    CHECK(rt->pending_journal_depth() >= 1);
    CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    // Released first, so the second stop() does not wait on the lock again. Its Stop pass saves
    // the capture the first one could not (#5641).
    REQUIRE(sqlite3_exec(holder.raw, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK);
    f.engine->stop();
    CHECK(f.engine->journal_stop_pending_logs_for_test() == 1);
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#5604 the stop-time journal-loss ERROR line names the count and the stage, nothing else",
          "[spark][guardian][baseline][reconcile]") {
    const auto line = GuardianEngine::stop_journal_pending_log_line(3, "journal_flush_2");
    CHECK(line.find("3 lifecycle-journal record(s)") != std::string::npos);
    CHECK(line.find("journal_flush_2") != std::string::npos);
    CHECK(line.find("lost when this process exits") != std::string::npos);
}

TEST_CASE("#5641 stop(): a later stop() retries the Stop pass: it saves what an early pass failed "
          "to write once the store has healed, and a late pass stays skipped (judged from the "
          "first call's mark)",
          "[spark][guardian][baseline][reconcile][busy]") {
    // run()'s exit ScopeExit calls guardian_->stop() again after AgentImpl::stop() did, and so
    // does the destructor. Every call runs the stop-time sweep and a Stop pass. begin_stop() is
    // first-call-wins, so each later pass is judged for lateness from the FIRST call's mark: a
    // pass that is late with slow-store evidence makes no write, even on a store that has healed
    // since.
    using namespace std::chrono_literals;
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    f.engine->set_stop_busy_timeout_for_test(100ms); // scaled from 1 s: the lock is real
    stage_n_4045(*rt, 1, "5604b");

    // The first stop(): the loss-ledger stage is a real BUSY write that the injected clock
    // counts as one stop busy budget (store trouble), and for the late section the second
    // journal flush moves the clock to the 18 s latest start. The retry_late section moves it
    // there between the two calls instead.
    bool late_first_stop = false;
    bool retry_late = false;
    std::atomic<bool> first_stop_running{true};
    HookGuard4045 hooks{*f.engine}; // after the locals the stage hook captures
    f.engine->set_stop_stage_hook_for_test([&](const char* stage) {
        if (!first_stop_running.load())
            return;
        if (std::string_view{stage} == "ledger")
            clock.advance(1'000);
        if (late_first_stop && std::string_view{stage} == "journal_flush_2")
            clock.advance(yuzu::agent::kBaselineStopLatestStart.count() - 1'000);
    });
    SECTION("the first Stop pass was skipped as late with trouble evidence") {
        late_first_stop = true;
    }
    SECTION("the first Stop pass started early and failed, and the second stop() is late") {
        retry_late = true;
    }
    SECTION("control: the first Stop pass started early, ran and failed on the locked store") {
        late_first_stop = false;
    }

    ScopedTestSqlite3 holder;
    REQUIRE(sqlite3_open(f.db_.path.string().c_str(), &holder.raw) == SQLITE_OK);
    REQUIRE(sqlite3_exec(holder.raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);

    f.engine->stop();
    first_stop_running.store(false);
    CHECK(persister->stop_store_trouble_for_test());
    if (late_first_stop) {
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 1);
        CHECK(persister->persist_failures() == 0); // skipped, never attempted
    } else {
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
        CHECK(persister->persist_failures() == 1); // ran and failed on the locked store
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    }
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());

    // The store heals, and a second stop() runs (in production: run()'s ScopeExit or the destructor).
    REQUIRE(sqlite3_exec(holder.raw, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK);
    const auto failures = persister->persist_failures();
    if (retry_late) // the first call left the clock 1 s past its mark: this reaches 18 s
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count() - 1'000);
    f.engine->stop();

    CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 0);
    CHECK(persister->persist_failures() == failures); // no new failed pass in any section
    if (late_first_stop || retry_late) {
        // Skipped as late. The line is logged once: by the first call in the late section (the
        // second adds none), by the second call in the retry_late section.
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 1);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == (retry_late ? 1 : 0));
        CHECK(rt->staged_baseline_count_for_test() == 1);
        CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
    } else {
        CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
        CHECK(rt->staged_baseline_count_for_test() == 0);
        const auto saved = baseline_record_4045(*f.kv, "r0");
        REQUIRE(saved.has_value());
        CHECK(saved->value("hash", std::string{}) == std::string(64, 'a'));
        CHECK(persister->info_logs_for_test() == 1);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    }
}

// ── #5641: every stop() call runs the stop-time sweep and a Stop pass ─────────────────────
TEST_CASE("#5641 stop(): on a store that stays locked each stop() makes one more write attempt, "
          "keeps the captures staged and logs the incomplete line once",
          "[spark][guardian][baseline][reconcile][busy]") {
    using namespace std::chrono_literals;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister}; // frozen: no later stop() can be late
    std::atomic<int> writes{0};
    HookGuard4045 hooks{*f.engine};
    f.engine->set_stop_busy_timeout_for_test(100ms); // scaled from 1 s: the lock is real
    persister->set_post_write_hook_for_test([&] { ++writes; });
    stage_n_4045(*rt, 3, "5641n1");

    // Declared after the fixture, so a failing REQUIRE releases the lock before the fixture's
    // teardown calls stop() again.
    ScopedTestSqlite3 holder;
    REQUIRE(sqlite3_open(f.db_.path.string().c_str(), &holder.raw) == SQLITE_OK);
    REQUIRE(sqlite3_exec(holder.raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);

    for (int call = 1; call <= 3; ++call) {
        INFO("stop() call " << call);
        f.engine->stop();
        CHECK(writes.load() == call);
        CHECK(persister->persist_failures() == static_cast<std::uint64_t>(call));
        CHECK(rt->staged_baseline_count_for_test() == 3);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    }
    REQUIRE(sqlite3_exec(holder.raw, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK);
}

TEST_CASE("#5641 stop(): an early Stop pass's own slow failed write makes later late stop() "
          "calls skip as stalled",
          "[spark][guardian][baseline][reconcile]") {
    // The only slow-store evidence here is the Stop pass's own failed write: the clock moves in
    // the write hook and by the jump below, so no stop stage is ever slow.
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    std::atomic<int> writes{0};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_write_hook_for_test([&] {
        ++writes;
        clock.advance(1'000); // the failed write "took" 1 s, over the 750 ms trouble threshold
    });
    fail_baseline_writes_4045(f.db_.path);
    stage_n_4045(*rt, 1, "5641n8");

    f.engine->stop();
    f.engine->stop(); // still early: 1 s after the first call's mark
    CHECK(writes.load() == 2);

    clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
    heal_baseline_writes_4045(f.db_.path); // a pass that ran now would save the capture
    f.engine->stop();
    f.engine->stop();

    CHECK(writes.load() == 2);
    CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 1);
    CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    CHECK_FALSE(persister->stop_store_trouble_for_test());
    CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    CHECK(persister->persist_failures() == 2);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
}

TEST_CASE("#5641 stop(): captures a Stop pass left over its wall budget are written by later "
          "stop() calls",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    // Each write takes 600 ms of the injected clock, so the 1 s stop wall ends a pass after two.
    persister->set_post_write_hook_for_test([&] { clock.advance(600); });
    stage_n_4045(*rt, 5, "5641n2");
    const auto saved = [&] {
        std::string ids;
        for (int i = 0; i < 5; ++i) {
            const std::string id = "r" + std::to_string(i);
            if (baseline_record_4045(*f.kv, id))
                ids += id + " ";
        }
        return ids;
    };

    f.engine->stop();
    CHECK(saved() == "r0 r1 ");
    CHECK(rt->staged_baseline_count_for_test() == 3);
    CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    f.engine->stop();
    CHECK(saved() == "r0 r1 r2 r3 ");
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    f.engine->stop();
    CHECK(saved() == "r0 r1 r2 r3 r4 ");
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
    CHECK(persister->persist_failures() == 0);
}

TEST_CASE("#5641 stop(): a capture that fails every time does not starve the others across stop() "
          "calls",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    fail_baseline_writes_4045(f.db_.path, "baseline:r0");
    stage_n_4045(*rt, 3, "5641n3");

    f.engine->stop(); // r0 fails and the pass ends on its one failure
    CHECK(rt->staged_baseline_count_for_test() == 3);
    CHECK(persister->persist_failures() == 1);
    f.engine->stop(); // the rotating cursor starts after r0: r1, r2, then r0 again
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
    CHECK(baseline_record_4045(*f.kv, "r1").has_value());
    CHECK(baseline_record_4045(*f.kv, "r2").has_value());
    CHECK(persister->persist_failures() == 2);
    heal_baseline_writes_4045(f.db_.path);
}

// ---------------------------------------------------------------------------------------------
// #10553: a refused re-check read (#9077: the guard reads the existing record before it writes
// and, when that read fails, writes nothing and returns a failed outcome) has its own budget in
// a pass (max_read_refusals) and no longer spends the Stop pass's single write-failure budget.
// The key-specific read refusal needs no production seam: the kv_store table is dropped, so the
// first tuple's re-check read fails, and recreated from the post-write hook (which runs after
// each tuple, persist_mu_ held), so the tuples behind it read Absent and write.
// ---------------------------------------------------------------------------------------------

namespace {
/// Drop the KV table now and recreate it after the FIRST tuple of the pass, so exactly one
/// re-check read is refused and the rest of the pass finds a working store.
void refuse_first_recheck_read_10553(SparkReconcileFixture& f, GuardianBaselinePersister& persister,
                                     bool& healed) {
    healed = false;
    drop_kv_store_table_for_test(f.db_.path);
    persister.set_post_write_hook_for_test([&f, &healed] {
        if (healed)
            return;
        healed = true;
        recreate_kv_store_table_for_test(f.db_.path);
    });
}
} // namespace

TEST_CASE("#10553 T1: a refused re-check read does not end the Stop pass: the healthy captures "
          "behind it are written in ONE pass",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    bool healed = false; // declared BEFORE hooks: the hook captures it, so hooks must die first
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 4, "10553t1");
    refuse_first_recheck_read_10553(f, *persister, healed);

    const auto out = persister->persist_staged(*rt, Trig::Stop);
    CHECK(healed);
    CHECK(out.written == 3);
    CHECK(out.failed == 1);
    CHECK(rt->staged_baseline_count_for_test() == 1); // only the refused r0 stays staged
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());
    for (const char* id : {"r1", "r2", "r3"})
        CHECK(baseline_record_4045(*f.kv, id).has_value());
    CHECK(persister->persist_failures() == 1); // still a failed pass, counted once
}

TEST_CASE("#10553 T2: a store-wide read fault ends a pass after max_read_refusals attempts, not "
          "after every staged capture",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 5, "10553t2");
    drop_kv_store_table_for_test(f.db_.path); // never recreated: every read is refused

    CHECK(yuzu::agent::kBaselineStopBudget.max_read_refusals == 3);
    CHECK(yuzu::agent::kBaselinePassBudget.max_read_refusals == 3);
    const auto stop = persister->persist_staged(*rt, Trig::Stop);
    CHECK(stop.written == 0);
    CHECK(stop.failed == 3); // the cap, not 1 (the old Stop budget) and not 5 (every tuple)
    CHECK(rt->staged_baseline_count_for_test() == 5);
    CHECK(persister->persist_failures() == 1);
    // A Forced pass (same pass budget as the Worker) ends on its third refused read too.
    const auto forced = persister->persist_staged(*rt, Trig::Forced);
    CHECK(forced.failed == 3);
    CHECK(persister->persist_failures() == 2);
    recreate_kv_store_table_for_test(f.db_.path);
}

TEST_CASE("#10553 T3: a pass that skipped a refused read is still a FAILED pass (back-off, "
          "failure count, the stop incomplete line)",
          "[spark][guardian][baseline][reconcile]") {
    using namespace std::chrono_literals;
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    bool healed = false; // declared BEFORE hooks: the hook captures it, so hooks must die first
    HookGuard4045 hooks{*f.engine};

    SECTION("the worker back-off and the failure count") {
        stage_n_4045(*rt, 3, "10553t3a");
        refuse_first_recheck_read_10553(f, *persister, healed);
        const auto out = persister->persist_staged(*rt, Trig::Stop);
        CHECK(out.written == 2);
        CHECK(out.failed == 1);
        CHECK(persister->persist_failures() == 1);
        CHECK(persister->backoff_for_test() == 5s);
        const auto worker = persister->persist_staged(*rt, Trig::Worker);
        CHECK(worker.backoff_deferred); // the worker waits out the back-off the refusal set
    }
    SECTION("the engine's stop() logs the incomplete line once") {
        stage_n_4045(*rt, 3, "10553t3b");
        refuse_first_recheck_read_10553(f, *persister, healed);
        REQUIRE(f.engine->baseline_stop_incomplete_logs_for_test() == 0);
        f.engine->stop();
        CHECK(healed);
        CHECK(f.engine->baseline_stop_incomplete_logs_for_test() == 1);
        CHECK(persister->persist_failures() >= 1);
    }
}

TEST_CASE("#10553 T4: the refused tuple stays staged and the next Stop pass writes it once the "
          "store reads again",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    bool healed = false; // declared BEFORE hooks: the hook captures it, so hooks must die first
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 3, "10553t4");
    refuse_first_recheck_read_10553(f, *persister, healed);

    const auto first = persister->persist_staged(*rt, Trig::Stop);
    CHECK(first.written == 2);
    CHECK(first.failed == 1);
    REQUIRE(rt->staged_baseline_count_for_test() == 1);
    const auto second = persister->persist_staged(*rt, Trig::Stop); // the table reads now
    CHECK(second.written == 1);
    CHECK(second.failed == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(baseline_record_4045(*f.kv, "r0").has_value());
}

TEST_CASE("#10553 T5: the wall still ends a Stop pass whose refused read was slow",
          "[spark][guardian][baseline][reconcile][busy]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 5, "10553t5");
    drop_kv_store_table_for_test(f.db_.path);
    // A BUSY read burns the whole stop busy budget (1 s), which is the whole pass wall.
    persister->set_post_write_hook_for_test(
        [&] { clock.advance(yuzu::agent::kBaselineStopBudget.max_wall.count()); });

    const auto stop = persister->persist_staged(*rt, Trig::Stop);
    CHECK(stop.failed == 1); // ended by the wall after ONE refusal, although the cap is 3
    CHECK(rt->staged_baseline_count_for_test() == 5);
    recreate_kv_store_table_for_test(f.db_.path);
}

TEST_CASE("#10553 T6: a slow refused read is still stall evidence for a late Stop pass",
          "[spark][guardian][baseline][reconcile][busy]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    const auto threshold = yuzu::agent::kBaselineStopTroubleThreshold.count();
    HookGuard4045 hooks{*f.engine}; // after the locals its hooks capture
    stage_n_4045(*rt, 2, "10553t6");
    drop_kv_store_table_for_test(f.db_.path);
    persister->begin_stop();

    SECTION("one millisecond under the threshold is not a stall") {
        persister->set_post_write_hook_for_test([&] { clock.advance(threshold - 1); });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 2);
        persister->set_post_write_hook_for_test(nullptr);
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        CHECK_FALSE(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
    }
    SECTION("a refused read that took the threshold is a stall: a late Stop pass skips") {
        persister->set_post_write_hook_for_test([&] { clock.advance(threshold); });
        CHECK(persister->persist_staged(*rt, Trig::Forced).failed == 2);
        persister->set_post_write_hook_for_test(nullptr);
        clock.advance(yuzu::agent::kBaselineStopLatestStart.count());
        CHECK(persister->persist_staged(*rt, Trig::Stop).skipped_after_stall);
    }
    recreate_kv_store_table_for_test(f.db_.path);
}

// (There is no T7: the kickoff's T7 is the existing write-fault cases E28, E39 and #5641, unchanged.)
TEST_CASE("#10553 T8: a refused read and a failed write have SEPARATE budgets: the Stop pass "
          "skips the read and ends on the write",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    bool healed = false; // declared BEFORE hooks: the hook captures it, so hooks must die first
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 5, "10553t8");
    drop_kv_store_table_for_test(f.db_.path);
    // r0's re-check read is refused; the table then returns with r1's write failing for real.
    persister->set_post_write_hook_for_test([&] {
        if (healed)
            return;
        healed = true;
        recreate_kv_store_table_for_test(f.db_.path);
        fail_baseline_writes_4045(f.db_.path, "baseline:r1");
    });

    const auto out = persister->persist_staged(*rt, Trig::Stop);
    CHECK(out.written == 0);
    CHECK(out.failed == 2); // r0 (read, skipped) then r1 (write: the Stop budget's ONE failure)
    CHECK(rt->staged_baseline_count_for_test() == 5);
    heal_baseline_writes_4045(f.db_.path);
}

TEST_CASE("#10553 T9: a normal pass keeps the two ceilings separate: two refused reads plus two "
          "failed writes do not end it before the healthy capture behind them",
          "[spark][guardian][baseline][reconcile]") {
    using Trig = GuardianBaselinePersister::Trigger;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister};
    int tuples_done = 0; // declared BEFORE hooks: the hook captures it, so hooks must die first
    HookGuard4045 hooks{*f.engine};
    stage_n_4045(*rt, 5, "10553t9");
    drop_kv_store_table_for_test(f.db_.path);
    // r0 and r1 find no table (two refused reads); it returns after r1 with r2 and r3 failing
    // for real (two failed writes); r4 is healthy. Each ceiling (3) is reached by neither kind.
    persister->set_post_write_hook_for_test([&] {
        if (++tuples_done != 2)
            return;
        recreate_kv_store_table_for_test(f.db_.path);
        exec_sql_4045(f.db_.path,
                      "CREATE TRIGGER yuzu_test_4045_fail BEFORE INSERT ON kv_store WHEN NEW.key IN "
                      "('baseline:r2','baseline:r3') BEGIN SELECT RAISE(ABORT,'injected baseline "
                      "write failure'); END;");
    });

    // A single failed-error ceiling of 3 over both kinds would stop this pass at r2 and leave r4.
    const auto out = persister->persist_staged(*rt, Trig::Forced);
    CHECK(tuples_done == 5);
    CHECK(out.written == 1);
    CHECK(out.failed == 4);
    CHECK(rt->staged_baseline_count_for_test() == 4); // r0..r3 stay staged
    CHECK(baseline_record_4045(*f.kv, "r4").has_value());
    for (const char* id : {"r0", "r1", "r2", "r3"})
        CHECK_FALSE(baseline_record_4045(*f.kv, id).has_value());
    CHECK(persister->persist_failures() == 1); // four failed tuples, ONE failed pass
    heal_baseline_writes_4045(f.db_.path);
}

TEST_CASE("#5641 ~GuardianEngine: the destructor's stop() saves a capture an earlier stop() could "
          "not write",
          "[spark][guardian][baseline][reconcile]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    // Parked first: a live worker would save the staged capture on its own.
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    // A frozen clock that owns its state and has no cleanup object: the persister is destroyed
    // with the engine below, so nothing may touch it afterwards (FakeClock4045 would).
    persister->set_clock_for_test(
        [] { return std::chrono::steady_clock::time_point{} + std::chrono::seconds{1'000}; });
    fail_baseline_writes_4045(f.db_.path);
    stage_n_4045(*rt, 1, "5641n4");

    f.engine->stop();
    heal_baseline_writes_4045(f.db_.path);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK_FALSE(baseline_record_4045(*f.kv, "r0").has_value());

    // A test that resets the engine itself skips the fixture destructor's wait for workers.
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; },
                                   std::chrono::seconds{10}));
    f.engine.reset(); // ~GuardianEngine calls stop(); the fixture's store outlives the engine
    CHECK(baseline_record_4045(*f.kv, "r0").has_value());
}

TEST_CASE("#5641 stop(): two concurrent stop() calls write each staged capture once",
          "[spark][guardian][baseline][reconcile]") {
    // A safety case, not a retry check: it also passes when only the first stop() runs the pass.
    // The threads share only a start flag, so one stop() may finish before the other begins; it
    // does not prove the two calls overlapped, only that two threads calling stop() write each
    // capture once and leave nothing staged.
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    std::atomic<int> writes{0};
    HookGuard4045 hooks{*f.engine};
    persister->set_post_write_hook_for_test([&] { ++writes; });
    stage_n_4045(*rt, 3, "5641n5");

    std::atomic<bool> go{false};
    const auto body = [&] {
        while (!go.load())
            std::this_thread::yield();
        f.engine->stop();
    };
    {
        // Leaving this block releases both threads, then joins them. The order of the
        // declarations also releases and joins the first one if the second cannot be started.
        std::thread a;
        std::thread b;
        Join4045 join_a{a};
        Join4045 join_b{b};
        yuzu::test::ScopeExit start{[&] { go.store(true); }};
        a = std::thread{body};
        b = std::thread{body};
    }

    CHECK(writes.load() == 3);
    CHECK(persister->info_logs_for_test() == 3);
    CHECK(persister->persist_refusals() == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#5641 stop(): after a fast failure and no slow-store evidence, a stop() long past the "
          "latest start still saves the capture",
          "[spark][guardian][baseline][reconcile]") {
    // Elapsed time alone does not skip a later pass: the lateness rule needs evidence too.
    using Skip = GuardianBaselinePersister::StopSkip;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister}; // frozen: the failing write takes no time
    fail_baseline_writes_4045(f.db_.path);
    stage_n_4045(*rt, 1, "5641n6");

    f.engine->stop();
    CHECK(persister->persist_failures() == 1);
    heal_baseline_writes_4045(f.db_.path);
    clock.advance(60'000);
    f.engine->stop();

    CHECK_FALSE(persister->stop_store_trouble_for_test());
    CHECK(persister->stop_skip_logs_for_test(Skip::LateStart) == 0);
    CHECK(persister->stop_skip_logs_for_test(Skip::Stalled) == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(baseline_record_4045(*f.kv, "r0").has_value());
}

TEST_CASE("#5641 stop(): a staged capture whose record is already on file is refused, not "
          "rewritten",
          "[spark][guardian][baseline][reconcile]") {
    // A capture can be saved and still staged (the erase can throw after the write), and a later
    // stop() pass then meets it. There is no seam for that throw, so this stages the same rule
    // and path again after the first stop() saved them. The hash differs, so a rewrite would show
    // in the record.
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    const std::string path = "/yuzu_test_4045_5641n7/0";
    rt->stage_baseline_for_test("r0", path, std::string(64, 'a'));
    f.engine->stop();
    REQUIRE(baseline_record_4045(*f.kv, "r0").has_value());
    REQUIRE(rt->staged_baseline_count_for_test() == 0);
    const auto refusals = persister->persist_refusals();
    rt->stage_baseline_for_test("r0", path, std::string(64, 'b'));

    f.engine->stop();

    CHECK(persister->persist_refusals() == refusals + 1);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    const auto rec = baseline_record_4045(*f.kv, "r0");
    REQUIRE(rec.has_value());
    CHECK(rec->value("hash", std::string{}) == std::string(64, 'a'));
}

// ---------------------------------------------------------------------------
// UP-14: ONE (boot_epoch, emit_seq) sequence across the legacy executor and the Spark
// runtime. wire_spark_engine() hands the runtime the engine's source; a runtime left on its
// private epoch-0 source would send Spark lifecycle entries 0/0 and restart the ordinal.
// ---------------------------------------------------------------------------

namespace {

constexpr std::uint64_t kUp14Epoch = 1'790'000'789ULL;

/// Recording legacy EventSink. Captures `this`: declare it BEFORE the fixture it is wired
/// into and retire the engine's executor workers (retire_up14_workers) before it destructs.
struct Up14LegacyCapture {
    std::mutex mu;
    std::vector<gpb::GuaranteedStateEvent> events;
    GuardianEngine::EventSink sink() {
        return [this](const gpb::GuaranteedStateEvent& ev) {
            std::lock_guard<std::mutex> lk{mu};
            events.push_back(ev);
            return yuzu::agent::LegacySendOutcome::Sent;
        };
    }
    std::vector<gpb::GuaranteedStateEvent> snapshot() {
        std::lock_guard<std::mutex> lk{mu};
        return events;
    }
};

yuzu::agent::GuardDrift up14_drift(const std::string& rule_id) {
    yuzu::agent::GuardDrift d;
    d.guard_type = "service";
    d.rule_id = rule_id;
    d.rule_name = rule_id;
    return d;
}

/// First sent Spark entry for `rule_id` with lifecycle_kind "armed"; waits for the drain
/// worker to deliver it.
OutboxEntry wait_for_sent_armed(SparkReconcileFixture& f, const std::string& rule_id) {
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{f.sent_mu};
        return std::any_of(f.sent.begin(), f.sent.end(), [&](const OutboxEntry& e) {
            return e.rule_id == rule_id && e.lifecycle_kind == "armed";
        });
    }));
    std::lock_guard<std::mutex> lk{f.sent_mu};
    for (const auto& e : f.sent)
        if (e.rule_id == rule_id && e.lifecycle_kind == "armed")
            return e;
    FAIL("armed entry vanished");
    return {};
}

/// Every top-level varint field of a serialized event, by FIELD NUMBER, read straight off the
/// wire - independent of the generated accessor names, so it pins the numbers a server reader
/// binds to rather than what this build calls them.
std::map<std::uint32_t, std::uint64_t> wire_varint_fields(const std::string& bytes) {
    std::map<std::uint32_t, std::uint64_t> out;
    google::protobuf::io::CodedInputStream in(reinterpret_cast<const std::uint8_t*>(bytes.data()),
                                              static_cast<int>(bytes.size()));
    while (true) {
        const std::uint32_t tag = in.ReadTag();
        if (tag == 0)
            break;
        if (google::protobuf::internal::WireFormatLite::GetTagWireType(tag) ==
            google::protobuf::internal::WireFormatLite::WIRETYPE_VARINT) {
            std::uint64_t v = 0;
            REQUIRE(in.ReadVarint64(&v));
            out[google::protobuf::internal::WireFormatLite::GetTagFieldNumber(tag)] = v;
        } else {
            REQUIRE(google::protobuf::internal::WireFormatLite::SkipField(&in, tag));
        }
    }
    return out;
}

} // namespace

TEST_CASE("UP-14: legacy a, then a Spark lifecycle entry b, then legacy c draw ONE strictly "
          "increasing emit_seq under the engine's epoch",
          "[spark][guardian][reconcile][emit_seq]") {
    Up14LegacyCapture legacy; // outlives the fixture: its executor worker may still call it
    SparkReconcileFixture f{0,     std::nullopt,        SparkType::Service,
                            false, /*wire_first=*/true, kUp14Epoch};
    yuzu::test::ScopeExit retire([&] {
        if (f.engine && !f.engine->retire_legacy_sink_workers_for_test(std::chrono::seconds{30}))
            std::abort(); // a worker still holding `legacy` must not outlive it
    });
    f.engine->set_event_sink(legacy.sink());

    yuzu::agent::guardian_emit_drift_for_test(*f.engine, up14_drift("legacy-rule"));
    REQUIRE(f.engine->flush_legacy_sink_for_test(std::chrono::seconds{5}));
    f.apply(make_service_rule("r1"));
    const OutboxEntry b = wait_for_sent_armed(f, "r1");
    yuzu::agent::guardian_emit_drift_for_test(*f.engine, up14_drift("legacy-rule"));
    REQUIRE(f.engine->flush_legacy_sink_for_test(std::chrono::seconds{5}));

    const auto evs = legacy.snapshot();
    REQUIRE(evs.size() == 2);
    const auto& a = evs[0];
    const auto& c = evs[1];
    CHECK(a.boot_epoch() == kUp14Epoch);
    CHECK(c.boot_epoch() == kUp14Epoch);
    CHECK(b.boot_epoch == kUp14Epoch); // the runtime drew from the engine's source, not its own
    REQUIRE(a.emit_seq() > 0);
    CHECK(b.seq > a.emit_seq());
    CHECK(c.emit_seq() > b.seq);
}

TEST_CASE("UP-14: the legacy executor's wire event and a real drained Spark entry carry the "
          "same emit-pair field numbers (24/25) with the engine's values",
          "[spark][guardian][reconcile][emit_seq]") {
    Up14LegacyCapture legacy;
    SparkReconcileFixture f{0,     std::nullopt,        SparkType::Service,
                            false, /*wire_first=*/true, kUp14Epoch};
    yuzu::test::ScopeExit retire([&] {
        if (f.engine && !f.engine->retire_legacy_sink_workers_for_test(std::chrono::seconds{30}))
            std::abort();
    });
    f.engine->set_event_sink(legacy.sink());

    // Legacy: GuardianEngine::emit_guard_event -> executor offer() -> the captured sink.
    yuzu::agent::guardian_emit_drift_for_test(*f.engine, up14_drift("legacy-rule"));
    REQUIRE(f.engine->flush_legacy_sink_for_test(std::chrono::seconds{5}));
    // Spark: a real runtime entry, drained by the engine's drain worker, mapped by the
    // production send mapping.
    f.apply(make_service_rule("r1"));
    const OutboxEntry entry = wait_for_sent_armed(f, "r1");
    const auto spark_ev = yuzu::agent::guardian_outbox_entry_to_event(entry, "linux");

    const auto evs = legacy.snapshot();
    REQUIRE(evs.size() == 1);
    const auto legacy_fields = wire_varint_fields(evs[0].SerializeAsString());
    const auto spark_fields = wire_varint_fields(spark_ev.SerializeAsString());

    // Field numbers 24 (boot_epoch) and 25 (emit_seq) on BOTH wire encodings.
    REQUIRE(legacy_fields.contains(24));
    REQUIRE(legacy_fields.contains(25));
    REQUIRE(spark_fields.contains(24));
    REQUIRE(spark_fields.contains(25));
    CHECK(legacy_fields.at(24) == kUp14Epoch);
    CHECK(spark_fields.at(24) == kUp14Epoch);
    CHECK(legacy_fields.at(25) == evs[0].emit_seq());
    CHECK(spark_fields.at(25) == entry.seq);
    CHECK(spark_fields.at(25) > legacy_fields.at(25)); // one sequence: Spark drew second
}

TEST_CASE("UP-14: the Spark runtime co-owns the engine's emit source and keeps it valid "
          "after the engine is gone; it is released with the runtime",
          "[spark][guardian][reconcile][emit_seq]") {
    std::weak_ptr<yuzu::agent::GuardianEmitSeqSource> weak;
    {
        SparkReconcileFixture f{0,     std::nullopt,        SparkType::Service,
                                false, /*wire_first=*/true, kUp14Epoch};
        f.apply(make_service_rule("r1")); // runtime present and has drawn at least once
        std::uint64_t drawn_before = 0;
        {
            auto src = f.engine->emit_seq_source_for_test();
            REQUIRE(src);
            weak = src;
            drawn_before = src->last.load();
            REQUIRE(drawn_before > 0);
        } // the test keeps no strong reference past here

        // The registered SparkEngine handler owns the runtime (make_handler), so the runtime
        // outlives the engine - the "detached handler" case the shared_ptr exists for.
        REQUIRE(f.engine->retire_legacy_sink_workers_for_test(std::chrono::seconds{30}));
        f.engine.reset();
        auto still = weak.lock();
        REQUIRE(still); // alive: only the runtime can be holding it now
        CHECK(still->boot_epoch == kUp14Epoch);
        CHECK(still->draw() > drawn_before); // valid memory, still strictly increasing
        still.reset();

        f.spark_engine.stop(); // drops the registered handler -> the last runtime owner
        CHECK(weak.expired());
    }
    CHECK(weak.expired());
}

// ── #5605: GuardianEngine::baseline_unpersisted() ─────────────────────────────────────────────
// The CURRENT staging-map size, read lock-free through the published persister. It is nullopt
// whenever no persister is published or prefer_spark_ is off (the tag is then omitted), and a
// present 0 only ever means "no capture waiting at this persister". See the accessor's doc.
namespace {
const std::string kHash5605(64, 'a');
} // namespace

TEST_CASE("#5605 T6: a pass that throws before its first write leaves the backlog visible "
          "(a pass-end count would read a false 0)",
          "[spark][guardian][baseline][5605]") {
    Spark4045Target t; // declared first: outlives the fixture's engine
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop(); // parked: only apply_rules runs a pass
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    REQUIRE(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{0});

    rt->stage_baseline_for_test("r1", "/yuzu_test_5605_t6", kHash5605);
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});

    // One thrown Forced pass through the engine firewall (apply_rules' drain): the snapshot
    // throws before any write and staging is untouched.
    const auto firewalled_before = persister->firewalled_exceptions();
    rt->fail_next_snapshot_for_test();
    f.apply(make_file_hash_rule("r2", t.file().string())); // absent target: stages nothing
    REQUIRE(persister->firewalled_exceptions() == firewalled_before + 1);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});
}

TEST_CASE("#5605 T7: a failing store holds the gauge at the backlog and a recovered store "
          "returns it to a present 0",
          "[spark][guardian][baseline][5605]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file(); // ABSENT at apply(): see the ARM-TIME EVAL note
    f.engine->drain_worker_for_test()->stop();

    f.apply(make_file_hash_rule("r1", target.string()));
    fail_baseline_writes_4045(f.db_.path);
    Spark4045Target::write(target, "content A");
    eval_initial_4045(*f.engine, target); // staged
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});
    const auto failed_pass = persist_now_4045(*f.engine);
    CHECK(failed_pass.failed == 1);
    CHECK(f.engine->baseline_persist_failures() >= 1);
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1}); // still waiting

    heal_baseline_writes_4045(f.db_.path);
    const auto ok_pass = persist_now_4045(*f.engine);
    CHECK(ok_pass.written == 1);
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{0}); // present, not nullopt
}

TEST_CASE("#5605 T8: a refused capture leaves the backlog without counting a failure",
          "[spark][guardian][baseline][5605]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file();
    f.engine->drain_worker_for_test()->stop();
    f.apply(make_file_hash_rule("r1", target.string()));

    // A same-fingerprint record already exists: the #4021 overwrite guard refuses the capture.
    nlohmann::json existing;
    existing["schema"] = 1;
    existing["fingerprint"] = baseline_fingerprint_4045(target);
    existing["hash"] = kHash5605;
    REQUIRE(f.kv->set(GuardianEngine::kv_namespace(), "baseline:r1", existing.dump()));
    f.engine->spark_runtime_for_test()->stage_baseline_for_test("r1", target.string(),
                                                                 std::string(64, 'b'));
    REQUIRE(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});

    const auto failures_before = f.engine->baseline_persist_failures();
    const auto out = persist_now_4045(*f.engine);
    CHECK(out.refused == 1);
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{0});
    CHECK(f.engine->baseline_persist_refusals() == 1);
    CHECK(f.engine->baseline_persist_failures() == failures_before); // cumulative tag unchanged
}

TEST_CASE("#5605 T9: a re-push that inherits a staged capture does not double-count it",
          "[spark][guardian][baseline][5605]") {
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    const fs::path target = t.file();
    f.engine->drain_worker_for_test()->stop();
    fail_baseline_writes_4045(f.db_.path); // rule and journal writes keep succeeding
    Spark4045Target::write(target, "content A");

    f.apply(make_file_hash_rule("r1", target.string())); // arm-time eval stages the capture
    // The arm-time evaluation runs on a convergence lane, so the staging is asynchronous to
    // apply(): bound the wait instead of reading the count once (a 3-in-560 flake otherwise).
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1}; }));
    f.apply(make_file_hash_rule("r1", target.string())); // same id again: attach_core inherits
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1}); // not 2

    heal_baseline_writes_4045(f.db_.path);
    (void)persist_now_4045(*f.engine);
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{0});
}

TEST_CASE("#5605 T10: prefer_spark=false reports nullopt even with a wired, published persister",
          "[spark][guardian][baseline][5605]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    yuzu::agent::SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                            std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/false};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
    REQUIRE(engine.baseline_persister_for_test() != nullptr); // the persister IS wired...
    engine.spark_runtime_for_test()->stage_baseline_for_test("r1", "/yuzu_test_5605_t10", kHash5605);
    CHECK_FALSE(engine.baseline_unpersisted().has_value()); // ...and the gauge is still dormant
    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#5605 T11: prefer_spark=true reports nullopt before wiring and a present 0 after",
          "[spark][guardian][baseline][5605]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    yuzu::agent::SparkEngine spark_engine;
    REQUIRE(spark_engine.register_mechanism(SparkType::Service,
                                            std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Unwired);
    CHECK_FALSE(engine.baseline_unpersisted().has_value());

    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::Available);
    CHECK(engine.baseline_unpersisted() == std::optional<std::uint64_t>{0});
    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#5605 T12: a wiring that fails AFTER the persister was published reads nullopt, "
          "not a live 0 (Dave's ruling Q1: rollback unpublishes)",
          "[spark][guardian][baseline][5605]") {
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    // A stopped SparkEngine refuses register_consumer ("engine is stopped"), which is the
    // failure point AFTER the persister is constructed and published and BEFORE the scheduler
    // and worker exist: the rollback path runs with the persister published.
    yuzu::agent::SparkEngine spark_engine;
    spark_engine.start();
    spark_engine.stop();
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
    // The persister object was constructed (the failure really was after the publish point)
    // and is still alive for a reader that loaded the pointer before the clear...
    CHECK(engine.baseline_persister_for_test() != nullptr);
    // ...but it is no longer published: the gauge is dormant, and the cumulative reader too.
    CHECK_FALSE(engine.baseline_unpersisted().has_value());
    CHECK(engine.baseline_persist_failures() == 0);
}

TEST_CASE("#5605 T12b: a poller reading the heartbeat getters while a wiring fails after the "
          "publish never sees a value other than nullopt or a present 0",
          "[spark][guardian][baseline][5605]") {
    // Written for ThreadSanitizer as much as for the assertions: the getters are lock-free and
    // read the published persister pointer while wire_spark_engine's rollback clears it.
    yuzu::test::TempDbFile kv_file{unique_kv_path()}; // declared first: destroyed last, after `kv` closes
    auto opened = KvStore::open(kv_file.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    yuzu::agent::SparkEngine spark_engine;
    spark_engine.start();
    spark_engine.stop(); // register_consumer will refuse: a failure AFTER the publish point
    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    REQUIRE(engine.start_local().has_value());

    std::atomic<bool> stop_poller{false};
    std::atomic<bool> bad_value{false};
    std::atomic<std::uint64_t> reads{0};
    std::thread poller([&] {
        while (!stop_poller.load(std::memory_order_acquire)) {
            const auto v = engine.baseline_unpersisted();
            if (v && *v != 0) // nothing was ever staged: only nullopt or a present 0 is truthful
                bad_value.store(true);
            if (engine.baseline_persist_failures() != 0)
                bad_value.store(true);
            reads.fetch_add(1, std::memory_order_relaxed);
        }
    });
    Join4045 join{poller};
    // Declared after the join guard so it runs FIRST on any exit, including a REQUIRE that
    // throws: the poller loops until stop_poller is set, so without this the join would wait
    // forever. The normal path also stores it (idempotent) before its explicit join below.
    yuzu::test::ScopeExit stop_on_unwind{
        [&] { stop_poller.store(true, std::memory_order_release); }};
    REQUIRE(yuzu::test::spin_until([&] { return reads.load() > 0; })); // the poller is running
    engine.wire_spark_engine(&spark_engine, /*spark_disabled_by_config=*/false,
                             [](const OutboxEntry&) { return SendResult::Sent; });
    const auto reads_at_wire_end = reads.load();
    REQUIRE(yuzu::test::spin_until([&] { return reads.load() > reads_at_wire_end + 100; }));
    stop_poller.store(true, std::memory_order_release);
    poller.join();

    CHECK(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
    CHECK_FALSE(bad_value.load());
    CHECK_FALSE(engine.baseline_unpersisted().has_value()); // rolled back: dormant, not a live 0
}

TEST_CASE("#5605 T13: after stop() the residual a failed Stop pass left is still reported, until a "
          "later stop() saves it",
          "[spark][guardian][baseline][5605]") {
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    auto* persister = f.engine->baseline_persister_for_test();
    auto* rt = f.engine->spark_runtime_for_test();
    REQUIRE(persister != nullptr);
    REQUIRE(rt != nullptr);
    FakeClock4045 clock{*persister}; // frozen: the second stop() cannot be late
    fail_baseline_writes_4045(f.db_.path);
    rt->stage_baseline_for_test("r1", "/yuzu_test_5605_t13", kHash5605);
    REQUIRE(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});

    f.engine->stop(); // the Stop pass fails to write it
    // The persister stays published past stop(), so a heartbeat tick before the thread joins
    // reports what is still unpersisted.
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});
    heal_baseline_writes_4045(f.db_.path);
    f.engine->stop(); // the later Stop pass saves it (#5641)
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{0});
}

TEST_CASE("#5605 T13b: baseline_unpersisted() never waits on mtx_",
          "[spark][guardian][baseline][5605]") {
    // Probed from another thread while apply_rules holds mtx_ (the post-drain hook runs with
    // mtx_ held), bounded by spin_until, so a regression to an mtx_-taking getter fails the
    // CHECK instead of hanging the binary (the E21 shape).
    Spark4045Target t;
    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop();
    f.engine->spark_runtime_for_test()->stage_baseline_for_test("r9", "/yuzu_test_5605_t13b",
                                                                 kHash5605);

    std::atomic<bool> got{false};
    std::atomic<std::uint64_t> seen{99};
    std::thread probe;
    Join4045 join_probe{probe};
    std::atomic<bool> hook_ok{false};
    HookGuard4045 hooks{*f.engine};
    f.engine->set_apply_post_drain_hook_for_test([&] {
        probe = std::thread([&] {
            const auto v = f.engine->baseline_unpersisted();
            seen.store(v ? *v : 1000);
            got.store(true);
        });
        hook_ok.store(yuzu::test::spin_until([&] { return got.load(); }));
    });
    f.apply(make_file_hash_rule("r1", t.file().string()));
    f.engine->set_apply_post_drain_hook_for_test(nullptr);
    CHECK(hook_ok.load()); // RED if the getter takes mtx_ (it would wait for apply_rules)
    CHECK(seen.load() <= 1); // r9 may or may not have been drained by apply_rules' own pass
    if (probe.joinable())
        probe.join();
}

// ── #5605: the boot re-arm "no persisted baseline" counter ────────────────────────────────────
// baseline_rebaselined_at_boot() counts, once per rule per boot, a `file-hash-equals` rule with
// no authored expected_hash whose boot seed lookup (start_local's walk) found NO record. These
// pin which read outcomes count, that both backends count once, and that nothing after the
// walk (apply_rules) does.
namespace {

/// One restartable incarnation over an existing KV file, with a File mechanism so a
/// prefer_spark=true engine arms the rule through the real Spark backend. Construction does NOT
/// wire or start: the test chooses the order.
struct Boot5605 {
    std::unique_ptr<KvStore> kv;
    std::unique_ptr<SparkEngine> spark_engine;
    FakeServiceMechanism* mechanism{nullptr};
    std::unique_ptr<GuardianEngine> engine;

    Boot5605(const fs::path& db_path, bool prefer_spark) {
        auto opened = KvStore::open(db_path);
        REQUIRE(opened.has_value());
        kv = std::make_unique<KvStore>(std::move(*opened));
        spark_engine = std::make_unique<SparkEngine>();
        auto mech = std::make_unique<FakeServiceMechanism>();
        mechanism = mech.get();
        REQUIRE(spark_engine->register_mechanism(SparkType::File, std::move(mech)).has_value());
        spark_engine->start();
        engine = std::make_unique<GuardianEngine>(kv.get(), "agent-test", prefer_spark);
    }
    Boot5605(const Boot5605&) = delete;
    Boot5605& operator=(const Boot5605&) = delete;
    ~Boot5605() {
        if (mechanism)
            mechanism->release_all_gates();
        if (engine &&
            !yuzu::test::spin_until([this] { return engine->active_io_workers() == 0; },
                                    std::chrono::seconds{10})) {
            std::fprintf(stderr, "Boot5605: workers still alive after the bounded wait\n");
        }
        engine.reset();
        spark_engine->stop();
    }
    void wire() {
        engine->wire_spark_engine(spark_engine.get(), /*spark_disabled_by_config=*/false,
                                  [](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(engine->spark_availability() == GuardianEngine::SparkAvailability::Available);
    }
    void put_record(const std::string& rule_id, const std::string& payload) {
        REQUIRE(kv->set(GuardianEngine::kv_namespace(), "baseline:" + rule_id, payload));
    }
    void push(const std::vector<gpb::GuaranteedStateRule>& rules, std::uint64_t generation) {
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(
                    *engine, push_bytes_5513(rules, generation))
                    .exit_code == 0);
    }
};

/// Phase 1: persist `rules` (full_sync, generation 1) in a throwaway legacy incarnation whose
/// target is ABSENT, so no baseline is ever captured. Returns the KV path (owned by `rig`).
fs::path seed_rules_5605(BootRig5513& rig, const std::vector<gpb::GuaranteedStateRule>& rules) {
    rig.seed(/*prefer_spark=*/false, /*with_spark=*/false, rules, /*generation=*/1);
    return rig.db_.path;
}

std::string baseline_json_5605(const std::string& fingerprint, const std::string& hash) {
    nlohmann::json j;
    j["schema"] = 1;
    j["fingerprint"] = fingerprint;
    j["hash"] = hash;
    return j.dump();
}

} // namespace

TEST_CASE("#5605 T14: an Absent record counts exactly once per rule, on the Spark backend and "
          "on the legacy backend (whose arm seeds a second time)",
          "[spark][guardian][baseline][boot][5605]") {
    Spark4045Target t;
    const fs::path target = t.file(); // never created: nothing can have been captured
    const auto rule = make_file_hash_rule("r1", target.string());
    for (const bool prefer_spark : {true, false}) {
        CAPTURE(prefer_spark);
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {rule});
        {
            // The seed incarnation really left no record, so Absent is what the boot reads.
            Boot5605 probe{db, false};
            auto raw = probe.kv->get_entry(GuardianEngine::kv_namespace(), "baseline:r1");
            REQUIRE(raw.has_value());
            REQUIRE_FALSE(raw->has_value());
        }
        Boot5605 b{db, prefer_spark};
        CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
        if (prefer_spark)
            b.wire(); // the production order: wire BEFORE start_local
        REQUIRE(b.engine->start_local().has_value());
        CHECK(b.engine->baseline_rebaselined_at_boot() == 1); // exactly 1, never 2
    }
}

TEST_CASE("#5605 T15: a matching persisted record does not count",
          "[spark][guardian][baseline][boot][5605]") {
    Spark4045Target t;
    const fs::path target = t.file();
    BootRig5513 rig;
    const fs::path db = seed_rules_5605(rig, {make_file_hash_rule("r1", target.string())});
    Boot5605 b{db, /*prefer_spark=*/true};
    b.put_record("r1", baseline_json_5605(baseline_fingerprint_4045(target), kHash5605));
    b.wire();
    REQUIRE(b.engine->start_local().has_value());
    CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
}

TEST_CASE("#5605 T16: a record for a different target (a retarget) does not count",
          "[spark][guardian][baseline][boot][5605]") {
    Spark4045Target t;
    const fs::path target = t.file();
    BootRig5513 rig;
    const fs::path db = seed_rules_5605(rig, {make_file_hash_rule("r1", target.string())});
    Boot5605 b{db, /*prefer_spark=*/true};
    b.put_record("r1", baseline_json_5605(baseline_fingerprint_4045(t.file("other.txt")), kHash5605));
    b.wire();
    REQUIRE(b.engine->start_local().has_value());
    CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
}

namespace {

/// #8019: one boot over a malformed baseline record on BOTH backends (the seed block runs before
/// the backend fork, so one rule counts exactly once on each). The malformed tally moves, the
/// Absent tally does not.
void check_malformed_boot_counts_8019(const std::string& payload) {
    Spark4045Target t;
    const fs::path target = t.file();
    CAPTURE(payload);
    for (const bool prefer_spark : {true, false}) {
        CAPTURE(prefer_spark);
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {make_file_hash_rule("r1", target.string())});
        Boot5605 b{db, prefer_spark};
        b.put_record("r1", payload);
        CHECK(b.engine->baseline_malformed_at_boot() == 0);
        if (prefer_spark)
            b.wire(); // the production order: wire BEFORE start_local
        REQUIRE(b.engine->start_local().has_value());
        CHECK(b.engine->baseline_malformed_at_boot() == 1); // exactly 1, never 2
        CHECK(b.engine->baseline_rebaselined_at_boot() == 0); // the Absent tally is untouched
        CHECK(b.engine->baseline_unreadable_at_boot() == 0);  // #5718: bad data is not a read error
    }
}

/// #5718: arm a boot-walk-only READ ERROR for ONE rule's seed lookup. The walk lists the rule
/// keys up front and reads each rule row just before it re-arms that rule, so dropping the
/// kv_store table in the re-arm fault hook (after the rule row was read, before the seed read)
/// makes exactly that seed lookup fail for real ("no such table", KvStore::get_entry returns an
/// error), and recreating it in the seed-read hook (right after the seed read) lets the rest of
/// the arm proceed. The hooks capture the path BY VALUE, so no later engine call can reach a
/// dangling reference. Rules later in key order lose their row with the table, so the ReadError
/// rule must sort last.
void arm_seed_read_error_5718(Boot5605& b, const fs::path& db, const std::string& rule_id,
                              std::shared_ptr<std::atomic<int>> fired) {
    b.engine->set_rearm_fault_hook_for_test([db, rule_id, fired](const std::string& id) {
        if (id == rule_id) {
            drop_kv_store_table_for_test(db);
            fired->fetch_add(1);
        }
    });
    b.engine->set_seed_read_hook_for_test([db, rule_id, fired](const std::string& id) {
        if (id == rule_id)
            recreate_kv_store_table_for_test(db);
    });
}

} // namespace

TEST_CASE("#5718: a boot seed READ ERROR counts in the unreadable tally only, once per rule, on "
          "both backends",
          "[spark][guardian][baseline][boot][5718]") {
    Spark4045Target t;
    const fs::path target = t.file();
    for (const bool prefer_spark : {true, false}) {
        CAPTURE(prefer_spark);
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {make_file_hash_rule("r1", target.string())});
        Boot5605 b{db, prefer_spark};
        auto fired = std::make_shared<std::atomic<int>>(0);
        arm_seed_read_error_5718(b, db, "r1", fired);
        CHECK(b.engine->baseline_unreadable_at_boot() == 0);
        if (prefer_spark)
            b.wire(); // the production order: wire BEFORE start_local
        REQUIRE(b.engine->start_local().has_value());
        REQUIRE(fired->load() == 1); // the seam really ran
        CHECK(b.engine->baseline_unreadable_at_boot() == 1); // exactly 1, never 2
        CHECK(b.engine->baseline_malformed_at_boot() == 0);   // never double counted
        CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
    }
}

TEST_CASE("#5718: Absent, Malformed and ReadError seed lookups in one boot land in three "
          "disjoint tallies",
          "[spark][guardian][baseline][boot][5718]") {
    Spark4045Target t;
    for (const bool prefer_spark : {true, false}) {
        CAPTURE(prefer_spark);
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(
            rig, {make_file_hash_rule("r1", t.file("a.txt").string()),
                  make_file_hash_rule("r2", t.file("b.txt").string()),
                  make_file_hash_rule("r3", t.file("c.txt").string())});
        Boot5605 b{db, prefer_spark};
        b.put_record("r2", "{this is not json"); // r1 stays Absent
        auto fired = std::make_shared<std::atomic<int>>(0);
        arm_seed_read_error_5718(b, db, "r3", fired); // r3 sorts last: the only read error
        if (prefer_spark)
            b.wire();
        REQUIRE(b.engine->start_local().has_value());
        REQUIRE(fired->load() == 1);
        CHECK(b.engine->baseline_rebaselined_at_boot() == 1);
        CHECK(b.engine->baseline_malformed_at_boot() == 1);
        CHECK(b.engine->baseline_unreadable_at_boot() == 1);
    }
}

TEST_CASE("#5718: a store-wide KV failure at boot leaves the malformed and unreadable tallies "
          "at 0 (documented limit)",
          "[spark][guardian][baseline][boot][5718]") {
    // The boot walk lists the cached rules through KvStore::list(), which returns an empty list
    // on an error, so a store that is unreadable as a whole presents the walk with ZERO rules and
    // no seed lookup ever runs: nothing is counted as unreadable. Only a read error for a rule
    // whose row WAS read in the same walk is counted (the test above). This pins that limit so
    // a change to it is a deliberate one; the docs say the same.
    Spark4045Target t;
    const fs::path target = t.file();
    for (const bool prefer_spark : {true, false}) {
        CAPTURE(prefer_spark);
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {make_file_hash_rule("r1", target.string())});
        Boot5605 b{db, prefer_spark};
        if (prefer_spark)
            b.wire(); // the production order: wire BEFORE start_local
        drop_kv_store_table_for_test(db); // the whole store fails, before any rule row is read
        const bool started = b.engine->start_local().has_value();
        recreate_kv_store_table_for_test(db); // let the teardown flush succeed quietly
        REQUIRE(started);
        CHECK(b.engine->baseline_unreadable_at_boot() == 0);
        CHECK(b.engine->baseline_malformed_at_boot() == 0);
        CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
    }
}

TEST_CASE("#5605 T17a / #8019: a malformed record (bad JSON) counts in the malformed tally, "
          "not the Absent one, on both backends",
          "[spark][guardian][baseline][boot][5605][8019]") {
    check_malformed_boot_counts_8019("{this is not json");
}

TEST_CASE("#5605 T17b / #8019: a malformed record (wrong schema) counts in the malformed "
          "tally, not the Absent one, on both backends",
          "[spark][guardian][baseline][boot][5605][8019]") {
    Spark4045Target t;
    nlohmann::json wrong_schema = nlohmann::json::parse(
        baseline_json_5605(baseline_fingerprint_4045(t.file()), kHash5605));
    wrong_schema["schema"] = 999;
    check_malformed_boot_counts_8019(wrong_schema.dump());
}

TEST_CASE("#8019: an Absent record counts in the Absent tally only, and a matching record or a "
          "retarget counts in neither",
          "[spark][guardian][baseline][boot][5605][8019]") {
    Spark4045Target t;
    const fs::path target = t.file();
    for (const bool prefer_spark : {true, false}) {
        CAPTURE(prefer_spark);
        { // Absent: the reverse of the malformed cases
            BootRig5513 rig;
            const fs::path db = seed_rules_5605(rig, {make_file_hash_rule("r1", target.string())});
            Boot5605 b{db, prefer_spark};
            if (prefer_spark)
                b.wire();
            REQUIRE(b.engine->start_local().has_value());
            CHECK(b.engine->baseline_rebaselined_at_boot() == 1);
            CHECK(b.engine->baseline_malformed_at_boot() == 0);
            CHECK(b.engine->baseline_unreadable_at_boot() == 0);
        }
        { // a matching record (r1) and a retarget, i.e. a fingerprint mismatch (r2)
            BootRig5513 rig;
            const fs::path db = seed_rules_5605(
                rig, {make_file_hash_rule("r1", target.string()),
                      make_file_hash_rule("r2", t.file("second.txt").string())});
            Boot5605 b{db, prefer_spark};
            b.put_record("r1", baseline_json_5605(baseline_fingerprint_4045(target), kHash5605));
            b.put_record("r2", baseline_json_5605(baseline_fingerprint_4045(t.file("other.txt")),
                                                  kHash5605));
            if (prefer_spark)
                b.wire();
            REQUIRE(b.engine->start_local().has_value());
            CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
            CHECK(b.engine->baseline_malformed_at_boot() == 0);
            CHECK(b.engine->baseline_unreadable_at_boot() == 0);
        }
    }
}

TEST_CASE("#8019: a malformed record read by an apply_rules push after boot does not count",
          "[spark][guardian][baseline][boot][5605][8019]") {
    Spark4045Target t;
    const auto r1 = make_file_hash_rule("r1", t.file().string());
    const auto r2 = make_file_hash_rule("r2", t.file("second.txt").string());
    BootRig5513 rig;
    const fs::path db = seed_rules_5605(rig, {r1});
    Boot5605 b{db, /*prefer_spark=*/true};
    b.wire();
    REQUIRE(b.engine->start_local().has_value());
    REQUIRE(b.engine->baseline_malformed_at_boot() == 0);
    REQUIRE(b.engine->baseline_rebaselined_at_boot() == 1); // r1 was Absent at boot
    // r2 is new and carries a malformed record: the push reads Malformed in
    // reconcile_rule_locked, but the boot walk is over, so neither tally moves.
    b.put_record("r2", "{this is not json");
    b.push({r1, r2}, 2);
    CHECK(b.engine->baseline_malformed_at_boot() == 0);
    CHECK(b.engine->baseline_rebaselined_at_boot() == 1);
}

TEST_CASE("#5605 T18: an apply_rules push after boot does not count",
          "[spark][guardian][baseline][boot][5605]") {
    Spark4045Target t;
    const auto rule = make_file_hash_rule("r1", t.file().string());
    BootRig5513 rig;
    const fs::path db = seed_rules_5605(rig, {rule});
    Boot5605 b{db, /*prefer_spark=*/true};
    b.wire();
    REQUIRE(b.engine->start_local().has_value());
    REQUIRE(b.engine->baseline_rebaselined_at_boot() == 1);
    // The same rule again, and a brand-new rule with no record: both read Absent in
    // reconcile_rule_locked, but the boot walk is over, so neither counts.
    b.push({rule, make_file_hash_rule("r2", t.file("second.txt").string())}, 2);
    CHECK(b.engine->baseline_rebaselined_at_boot() == 1);
}

TEST_CASE("#5605 T19: the count survives an Unwired agent and a throw after the seed read, a "
          "disabled rule is not counted, and the boot flag is cleared on every exit",
          "[spark][guardian][baseline][boot][5605]") {
    Spark4045Target t;
    const auto rule = make_file_hash_rule("r1", t.file().string());

    SECTION("reversed wiring order: start_local before wire_spark_engine still counts") {
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {rule});
        Boot5605 b{db, /*prefer_spark=*/true};
        REQUIRE(b.engine->start_local().has_value()); // Unwired: the seed read precedes Inert
        CHECK(b.engine->spark_availability() == GuardianEngine::SparkAvailability::Unwired);
        CHECK(b.engine->baseline_rebaselined_at_boot() == 1);
    }
    SECTION("a disabled rule is never re-armed, so it is not counted") {
        auto disabled = rule;
        disabled.set_enabled(false);
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {disabled});
        Boot5605 b{db, /*prefer_spark=*/true};
        b.wire();
        REQUIRE(b.engine->start_local().has_value());
        CHECK(b.engine->baseline_rebaselined_at_boot() == 0);
    }
    SECTION("a throw AFTER the seed read keeps the count, and the flag is cleared") {
        BootRig5513 rig;
        const fs::path db = seed_rules_5605(rig, {rule});
        Boot5605 b{db, /*prefer_spark=*/true};
        b.wire();
        std::atomic<int> thrown{0};
        b.engine->set_seed_read_hook_for_test([&](const std::string& rule_id) {
            if (rule_id == "r1" && thrown.fetch_add(1) == 0)
                throw std::runtime_error("injected after the seed read"); // boot arm only
        });
        REQUIRE(b.engine->start_local().has_value()); // the walk degrades the rule, survives
        REQUIRE(thrown.load() == 1);
        CHECK(b.engine->baseline_rebaselined_at_boot() == 1); // counted before the throw
        // A later push re-reads Absent records for a NEW rule: not counted (the flag is clear).
        b.push({rule, make_file_hash_rule("r2", t.file("second.txt").string())}, 2);
        CHECK(b.engine->baseline_rebaselined_at_boot() == 1);
        b.engine->set_seed_read_hook_for_test(nullptr);
    }
}

TEST_CASE("#5605 CH-2 characterisation pin: a retarget followed by a crash moves no boot-scan "
          "signal, and the next boot silently adopts the target's current content",
          "[spark][guardian][baseline][boot][5605]") {
    // This PINS A DOCUMENTED GAP, it does not endorse it. yuzu.guardian_baseline_rebaselined_at_
    // boot counts only a genuinely ABSENT record. A retarget leaves the OLD target's record in
    // place (fingerprint mismatch reads as Ok, not counted); if the agent dies before the new
    // target's capture is persisted, the next boot sees that mismatch and re-baselines from
    // whatever the new target holds then, with no counter moving. A change that starts counting
    // the mismatch (or persists the capture earlier) must update this case and the operator
    // docs together.
    //
    // Fault injection: the SQLite trigger the #4045 cases use (baseline writes fail, rule and
    // journal writes keep succeeding), NOT drop_kv_store_table_for_test: dropping the table
    // would also drop the cached rules, and the boot would have nothing to re-arm (see T17).
    // The "crash" is the fixture engine's destruction while the store is still failing: its
    // stop()-time flush uses the same store and fails, so the staged capture is lost exactly as
    // it is in a kill (the same outcome as a crash for this store state).
    Spark4045Target t;
    const fs::path a = t.file("a.txt");
    const fs::path b = t.file("b.txt");
    Spark4045Target::write(a, "content A");
    Spark4045Target::write(b, "content B as retargeted");
    const std::string h_b_retargeted = hash_of_4045(b);

    SparkReconcileFixture f{3'600'000, std::nullopt, SparkType::File};
    f.engine->drain_worker_for_test()->stop(); // the worker cannot persist behind the test's back

    // Incarnation 1: r1 on A, its capture persisted.
    f.apply(make_file_hash_rule("r1", a.string()));
    eval_initial_4045(*f.engine, a);
    // With the drain worker parked the compliant edge is never sent; the capture is awaited
    // through the staging count instead.
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1}; }));
    (void)persist_now_4045(*f.engine);
    REQUIRE(baseline_record_4045(*f.kv, "r1").has_value());
    REQUIRE(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{0});

    // The store starts refusing baseline writes; r1 is retargeted to B (the rule write itself
    // succeeds, so the cached rule now names B). B's capture is staged and cannot be persisted.
    fail_baseline_writes_4045(f.db_.path);
    f.apply(make_file_hash_rule("r1", b.string()), /*full_sync=*/false);
    eval_initial_4045(*f.engine, b);
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1}; }));
    (void)persist_now_4045(*f.engine); // fails against the injected fault
    CHECK(f.engine->baseline_unpersisted() == std::optional<std::uint64_t>{1});
    const auto stale = baseline_record_4045(*f.kv, "r1");
    REQUIRE(stale.has_value());
    CHECK(stale->value("fingerprint", std::string{}) == baseline_fingerprint_4045(a)); // OLD target

    // The crash: quiesce the workers (so destruction is orderly), then destroy the engine with
    // the store still failing. The staged capture for B dies with it.
    REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; },
                                   std::chrono::seconds{10}));
    f.engine.reset();
    heal_baseline_writes_4045(f.db_.path); // the store is healthy again for the next boot
    const auto after_crash = baseline_record_4045(*f.kv, "r1");
    REQUIRE(after_crash.has_value());
    CHECK(after_crash->value("fingerprint", std::string{}) == baseline_fingerprint_4045(a));

    // While the agent was down, the retargeted file changed. Nothing observed it.
    Spark4045Target::write(b, "content B as tampered while the agent was down");
    const std::string h_b_now = hash_of_4045(b);
    REQUIRE(h_b_now != h_b_retargeted);

    // Incarnation 2 on the same KV file.
    Boot5605 boot{f.db_.path, /*prefer_spark=*/true};
    boot.wire();
    REQUIRE(boot.engine->start_local().has_value());
    CHECK(boot.engine->baseline_rebaselined_at_boot() == 0); // THE PIN: no signal moved

    // The next baseline is B's CURRENT content, not the capture the agent lost.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            (void)persist_now_4045(*boot.engine);
            const auto rec = baseline_record_4045(*boot.kv, "r1");
            return rec && rec->value("fingerprint", std::string{}) == baseline_fingerprint_4045(b);
        },
        std::chrono::seconds{10}));
    const auto adopted = baseline_record_4045(*boot.kv, "r1");
    REQUIRE(adopted.has_value());
    CHECK(adopted->value("hash", std::string{}) == h_b_now);
    CHECK(adopted->value("hash", std::string{}) != h_b_retargeted);
    CHECK(boot.engine->baseline_rebaselined_at_boot() == 0); // still no signal
}

// ---------------------------------------------------------------------------
// #5766 E1: the PRODUCTION `journaled_send` wrapper, its role marker and the sent label.
//
// Every other case in this file hands `wire_spark_engine` a send callback and observes the
// entries it receives, which proves the wiring but not what the production wrapper does
// around the callback. `GuardianEngine::journaled_send` (the lambda handed to the drain
// worker) calls the consumer's send inside a detached send-executor worker, and only AFTER the
// send returns Sent does it call `mark_batch_sent`, the sole place a durable batch gets its
// `sent` label (`sent_labels_written`). Two properties of that wrapper had no test:
//   1. the send runs on a thread carrying the `GuardianDetachedWorkerRole` marker (the marker
//      is what makes a send callback that takes `GuardianEngine::mtx_` abort in debug and
//      sanitizer builds instead of wedging stop(); the existing death tests cover the
//      `GuardianIoExecutor` marker, NOT the send executor's, so deleting the send executor's
//      `GuardianDetachedWorkerRole` left every existing test green);
//   2. a Sent verdict for a journal-stamped lifecycle entry writes the sent label.
//
// Stated limit, deliberately not closed here (#2041): the production send is
// `AgentImpl::send_guardian_outbox_entry` with its real `stream_write_mu_`; neither is
// reachable from a unit test. This case pins the wrapper UP TO the callback, not the callback.
//
// The case needs no production hook. The marker is read inside the callback, so it is
// unconditional (no `YUZU_FORCE_WORKER_MUTEX_GUARD` dependency): a spike prototype showed
// that deleting the role in a release build fails it too (not re-run on this committed case).
// ---------------------------------------------------------------------------
namespace {

/// What the E1 send callback saw. Heap-owned and captured BY VALUE (as a shared_ptr) by the
/// callback: the executor copies the callback into a detached worker that can outlive a
/// failed assertion's unwind, so it must not borrow a stack frame.
struct E1SendState5766 {
    /// One entry the callback was called with (a copy of the fields the assertions read).
    struct Seen {
        yuzu::agent::OutboxDomain domain;
        std::string kind;
        std::string key;
        bool last_in_batch;
        bool link_was_up; ///< the link flag as it read when this call began
    };
    std::mutex mu; ///< guards `seen`
    std::vector<Seen> seen;
    std::atomic<bool> link_up{false};
    /// Calls that returned Retain for a STAMPED lifecycle entry (`journal_last_in_batch` and a
    /// non-empty key): the barrier the test waits on before flipping the link.
    std::atomic<int> stamped_retains{0};
    /// -1 unset, else the marker as read inside the call that returned Sent for a stamped
    /// lifecycle entry (not for whichever entry happens to be sent first).
    std::atomic<int> marker_on_stamped_sent{-1};
    /// -1 unset, else 1 if the FIRST Sent lifecycle entry was stamped, 0 if not.
    std::atomic<int> first_sent_stamped{-1};
    /// Lifecycle entries the callback has returned Sent for. Incremented INSIDE the callback,
    /// i.e. before the production wrapper has had a chance to write the label.
    std::atomic<int> sent_lifecycle{0};
};

} // namespace

TEST_CASE("#5766 E1: the production journaled_send runs on the role-marked worker and writes "
          "the sent label",
          "[spark][guardian][reconcile][drain][5766][5766e1]") {
    using namespace std::chrono_literals;
    yuzu::test::TempDbFile db{unique_kv_path()};
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};

    SparkEngine spark_engine;
    REQUIRE(spark_engine
                .register_mechanism(SparkType::Service, std::make_unique<FakeServiceMechanism>())
                .has_value());
    spark_engine.start();

    GuardianEngine engine{&kv, "agent-test", /*prefer_spark=*/true};
    // A short periodic bound, so a drain pass runs without waiting for the 5 s backstop
    // (set before wiring, which is when the worker is built).
    engine.set_drain_worker_timing_for_test(50);
    REQUIRE(engine.start_local().has_value());

    auto state = std::make_shared<E1SendState5766>();
    engine.wire_spark_engine(
        &spark_engine, /*spark_disabled_by_config=*/false, [state](const OutboxEntry& e) {
            const bool up = state->link_up.load();
            const bool lifecycle = e.domain == yuzu::agent::OutboxDomain::Lifecycle;
            const bool stamped = lifecycle && e.journal_last_in_batch && !e.journal_batch_key.empty();
            if (up && stamped) {
                // The marker is true only on a detached send-executor worker. Read it here,
                // inside the production wrapper's call, on the thread that runs the callback.
                state->marker_on_stamped_sent.store(
                    yuzu::agent::on_guardian_detached_worker_thread() ? 1 : 0);
            }
            {
                std::lock_guard<std::mutex> lk{state->mu};
                state->seen.push_back(
                    {e.domain, e.lifecycle_kind, e.journal_batch_key, e.journal_last_in_batch, up});
            }
            if (!up) {
                if (stamped)
                    state->stamped_retains.fetch_add(1);
                return SendResult::Retain;
            }
            if (lifecycle) {
                int unset = -1;
                state->first_sent_stamped.compare_exchange_strong(unset, stamped ? 1 : 0);
                state->sent_lifecycle.fetch_add(1);
            }
            return SendResult::Sent;
        });
    auto* worker = engine.drain_worker_for_test();
    REQUIRE(worker != nullptr);

    // One rule through the real push path. No emit_verdicts: the only outbox traffic is the
    // lifecycle `armed` entry, which is all this case needs.
    gpb::GuaranteedStatePush push;
    push.set_full_sync(true);
    *push.add_rules() = make_service_rule("r1");
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, push.SerializeAsString())
                .exit_code == 0);

    // The maintenance tick is part of the predicate, not decoration: an io-class arm commits on
    // a worker and can stage its `armed` record after apply_rules' exit flush has already run,
    // and from then on only journal_maintenance_tick() persists it (the reconcile fixture's
    // settle loop ticks for the same reason). The drain worker itself never persists.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            engine.journal_maintenance_tick();
            return engine.journal_stats().batches_written >= 1 &&
                   engine.ack_pending_count_for_test() == 0;
        },
        10s));

    // Wait until the send has been called with a lifecycle entry that ALREADY carries its batch
    // stamp (a stamped Retain). The executor copies the entry at launch; a launch taken before
    // stamp_provenance ran carries an unstamped copy, and if the link came up during that call
    // it would return Sent with no label ever written. Flipping before this barrier makes the
    // case red (or green only by luck) for a timing reason.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            engine.journal_maintenance_tick();
            return state->stamped_retains.load() >= 1;
        },
        10s));

    const std::uint64_t labels_before = engine.journal_stats().sent_labels_written;
    state->link_up.store(true);
    worker->notify();

    REQUIRE(yuzu::test::spin_until([&] { return state->sent_lifecycle.load() >= 1; }, 10s));
    // The sink records Sent from INSIDE the callback, before the wrapper's mark_batch_sent has
    // run, so reading the label counter at this point races it (observed: the stale value in
    // 100 of 100 plain runs). The send executor reports `running` until the wrapper returns,
    // i.e. through the label write, so waiting for it to go idle is the barrier. Keep
    // ticking: the stamped Sent entry is persisted on the same cadence as the armed record.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            engine.journal_maintenance_tick();
            return !worker->lifecycle_send_exec_for_test().in_flight_snapshot().running &&
                   state->sent_lifecycle.load() >= 1;
        },
        10s));

    // The calls the callback saw, as one INFO so a failure below prints them (a per-line INFO
    // inside a loop would go out of scope before the assertions run).
    std::string diagnostics;
    {
        std::lock_guard<std::mutex> lk{state->mu};
        for (const auto& s : state->seen) {
            diagnostics += "  lifecycle=" +
                           std::to_string(s.domain == yuzu::agent::OutboxDomain::Lifecycle) +
                           " kind=" + s.kind + " key=" + s.key +
                           " last=" + std::to_string(s.last_in_batch) +
                           " up=" + std::to_string(s.link_was_up) + "\n";
        }
    }
    INFO("send callback calls, in order:\n" << diagnostics);
    // ENTRY: the entry the wrapper sent is the journal-stamped one.
    CHECK(state->first_sent_stamped.load() == 1);
    // EFFECT: the wrapper wrote the sent label. `>=`, not `==`: mark_batch_sent counts every
    // successful kv write, including a re-sent entry with the same key.
    CHECK(engine.journal_stats().sent_labels_written >= labels_before + 1);
    // MARKER: the send ran on a thread carrying GuardianDetachedWorkerRole.
    CHECK(state->marker_on_stamped_sent.load() == 1);

    engine.stop();
    spark_engine.stop();
}

TEST_CASE("#10874 live (prefer_spark=false, spark wired): a legacy apply ships none of the "
          "disarm or capacity-refusal tags",
          "[spark][guardian][reconcile][claim][10874]") {
    BootRig5513 r;
    r.construct(/*prefer_spark=*/false, /*with_spark=*/true);
    r.wire();
    REQUIRE(r.engine->start_local().has_value());
    r.push_ok({make_service_rule("r1")}, 1);
    r.push_ok({make_service_rule("r2")}, 2); // a full_sync that drops r1 (a disarm, in legacy)
    r.quiesce(); // a spark arm would be admitted, watched and committed by now
    CHECK(r.mechanism->watch_call_count() == 0); // spark never claimed either rule
    CHECK(r.engine->spark_armed_rule_count() == 0);
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_health_heartbeat_tags(tags, r.engine->spark_claim_health_stats());
    yuzu::agent::emit_guardian_io_ceiling_heartbeat_tags(
        tags, r.engine->io_ceiling_rejections(), r.engine->io_arm_capacity_refusals(),
        r.engine->io_disarm_capacity_refusals());
    CHECK(tags.count("yuzu.guardian_disarms_retained") == 0);
    CHECK(tags.count("yuzu.guardian_arms_expired_behind_retained_disarm") == 0);
    for (const auto& [key, value] : tags)
        CHECK(key.find("_rejected_capacity") == std::string::npos);
}

// ---------------------------------------------------------------------------
// #10874 Part B: a rule whose arm EXPIRED BEHIND CONGESTION at an already-held policy
// generation must be re-armed by the agent itself, from the maintenance tick, with no
// further push. Nothing else repairs it: the server sends nothing to an agent that is at
// or above the current generation.
namespace {

std::size_t count_of_10874(const std::string& text, std::string_view needle) {
    std::size_t n = 0;
    for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
        ++n;
    return n;
}

// A LogCapture swap does not reach code in a separate shared library on every toolchain
// (test_log_capture.hpp, #3355). KvStore::open logs from the same library as the lines under
// test: false means the capture cannot see them.
bool sees_agent_core_logs_10874(const yuzu::test::LogCapture& cap) {
    yuzu::test::TempDbFile probe;
    REQUIRE(KvStore::open(probe.path).has_value());
    return cap.text().find("KvStore opened") != std::string::npos;
}

/// Holds generation 5 with a clean seed rule, then pushes two rules on ONE watch key whose
/// first watch() hangs, and expires both claims on a synthetic deadline: the head ends
/// Wedged (retained, its backend call still running) and the follower, which never left
/// the key's queue, ends CongestionExpired.
struct CongestedFollowerRig10874 {
    static constexpr std::uint64_t kHeld = 5;
    std::shared_ptr<std::chrono::steady_clock::time_point> ack_now =
        std::make_shared<std::chrono::steady_clock::time_point>(std::chrono::steady_clock::now());
    SparkReconcileFixture f; // its destructor opens every gate before tearing down
    std::string key;         // the key shared by r1 and r2
    int hung_workers = 0;    // backend calls a test is deliberately holding
    int followers = 1;       // rules r2.. queued behind r1 on its key
    // Set for a file-hash rig: r0 watches seed_path, every other rule watches pair_path.
    std::string seed_path;
    std::string pair_path;

    // A long claim deadline by default: a case that parks an arm must not depend on the
    // production 5 s. congest() expires claims on a synthetic deadline far past it.
    explicit CongestedFollowerRig10874(
        std::optional<std::chrono::milliseconds> backend_op_deadline =
            std::chrono::milliseconds{60'000},
        SparkType mechanism_type = SparkType::Service)
        : f(0, backend_op_deadline, mechanism_type) {}

    gpb::GuaranteedStateRule rule(const std::string& id, const char* service = "Spooler") const {
        if (pair_path.empty())
            return make_service_rule(id, true, service);
        return make_file_hash_rule(id, id == "r0" ? seed_path : pair_path);
    }

    /// Freezes the ack clock (the retry time floor reads it) until a step moves it.
    void use_fake_clock() {
        f.engine->set_ack_clock_for_test([now = ack_now] { return *now; });
    }
    /// `n` ticks, each past the retry time floor, settling backend calls after each.
    void step(int n) {
        for (int i = 0; i < n; ++i) {
            *ack_now += std::chrono::seconds{60};
            tick_and_settle();
        }
    }
    std::optional<std::size_t> attempts(const std::string& id) const {
        return f.engine->ack_retry_attempts_for_test(id);
    }
    /// The hung head is refused late: its key is free again and its failure stays.
    void refuse_head() {
        hung_workers = 0;
        f.mechanism->set_late_watch_outcome(FakeServiceMechanism::LateWatchOutcome::Refuse);
        f.mechanism->release_hang();
        auto& rt = runtime();
        REQUIRE(yuzu::test::spin_until(
            [&] {
                return f.engine->active_io_workers() == 0 && rt.claim_queue_depth_for_test(key) == 0;
            },
            std::chrono::seconds{10}));
    }

    yuzu::agent::GuardianSparkRuntime& runtime() {
        auto* rt = f.engine->spark_runtime_for_test();
        REQUIRE(rt != nullptr);
        return *rt;
    }
    void push(std::uint64_t generation, bool with_pair, bool full_sync = true) {
        gpb::GuaranteedStatePush p;
        p.set_full_sync(full_sync);
        p.set_policy_generation(generation);
        if (full_sync)
            *p.add_rules() = rule("r0", "SvcSeed");
        if (with_pair) {
            for (int i = 1; i <= followers + 1; ++i)
                *p.add_rules() = rule("r" + std::to_string(i));
        }
        const auto dr =
            yuzu::agent::guardian_dispatch_push_bytes_for_test(*f.engine, p.SerializeAsString());
        REQUIRE(dr.exit_code == 0);
    }
    /// One maintenance tick, then wait for any backend call it started to finish.
    void tick_and_settle() {
        f.engine->journal_maintenance_tick();
        REQUIRE(yuzu::test::spin_until(
            [&] { return f.engine->active_io_workers() <= hung_workers; },
            std::chrono::seconds{10}));
    }
    std::size_t failed() const {
        const auto s = f.engine->arm_stats();
        REQUIRE(s.has_value());
        return s->failed;
    }

    /// `second_generation` is the label of the push that carries r1 and r2.
    void congest(std::uint64_t second_generation) {
        using namespace std::chrono_literals;
        push(kHeld, /*with_pair=*/false);
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->policy_generation() == kHeld;
            },
            10s));
        REQUIRE(yuzu::test::spin_until([&] { return f.engine->active_io_workers() == 0; }, 10s));
        REQUIRE(f.engine->spark_armed_rule_count() == 1);

        // A delta, so the seed is not armed again: the hang must fall on the pair's key, and
        // a re-carried seed can reach watch() again (seen on a host with no system D-Bus).
        f.mechanism->hang_next_watch();
        push(second_generation, /*with_pair=*/true, /*full_sync=*/false);
        REQUIRE(f.mechanism->wait_entered_hang(30s));
        key = f.mechanism->hung_watch_key();
        hung_workers = 1;
        auto& rt = runtime();
        REQUIRE(rt.claim_queue_depth_for_test(key) ==
                static_cast<std::size_t>(followers) + 1); // head dispatched, the rest queued
        REQUIRE(f.mechanism->watch_call_count() == 2);    // r0 and the head, never the follower

        REQUIRE(rt.expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 600s) ==
                static_cast<std::size_t>(followers) + 1);
        // Only a never-dispatched claim is erased at its deadline, and that end is
        // CongestionExpired; the dispatched head stays, retained.
        REQUIRE(rt.claim_queue_depth_for_test(key) == 1);
        REQUIRE(yuzu::test::spin_until(
            [&] {
                f.engine->journal_maintenance_tick();
                return f.engine->ack_pending_count_for_test() == 0;
            },
            10s));
        REQUIRE(failed() == static_cast<std::size_t>(followers) + 1);
        REQUIRE(f.engine->ack_failed_receipt_count_for_test() == 1); // the head's wedge only
        REQUIRE(f.engine->policy_generation() == kHeld);
        REQUIRE(f.engine->generation_report().reported == kHeld);
    }

    /// Bounded number of ticks, each with the ack clock stepped past any retry time floor.
    void run_ticks() {
        use_fake_clock();
        step(40);
        tick_and_settle(); // drain anything the last iteration started
    }
};

} // namespace

TEST_CASE("#10874 dormant (prefer_spark=true): a rule whose arm expired behind congestion at a "
          "held generation is "
          "re-armed by the maintenance tick, and the refused head is not",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld); // the same generation the agent already holds

    r.refuse_head();
    // Read before the next tick, which is free to retry the follower.
    REQUIRE(r.f.engine->spark_armed_rule_count() == 1); // only the seed
    REQUIRE(r.f.mechanism->watch_call_count() == 2);
    r.tick_and_settle();
    REQUIRE(r.failed() == 2);
    REQUIRE(r.f.engine->ack_failed_receipt_count_for_test() == 0);
    REQUIRE(r.f.engine->policy_generation() == CongestedFollowerRig10874::kHeld);

    r.run_ticks();

    // Exactly one new watch(): the follower's. The wedged rule gets none.
    CHECK(r.f.mechanism->watch_call_count() == 3);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(r.f.engine->spark_armed_rule_count() == 2);
    CHECK(r.failed() == 1); // the refused head only
}

TEST_CASE("#10874 dormant (prefer_spark=true): a generation held only by an arm that expired "
          "behind congestion advances "
          "once the agent re-arms it",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    constexpr auto kHeld = CongestedFollowerRig10874::kHeld;
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(kHeld + 1); // held: two failures

    // The hung head succeeds late and is adopted, so only the follower holds the generation.
    // Adoption is awaited WITHOUT ticking: a tick before it would be free to retry the
    // follower behind the still-wedged head.
    r.f.mechanism->release_hang();
    r.hung_workers = 0;
    auto& rt = r.runtime();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return r.f.engine->active_io_workers() == 0 &&
                   rt.claim_queue_depth_for_test(r.key) == 0;
        },
        10s));
    r.tick_and_settle(); // the recovery scan clears the adopted head's failure
    REQUIRE(r.failed() == 1);
    REQUIRE(r.f.engine->ack_failed_receipt_count_for_test() == 0);
    REQUIRE(r.f.engine->spark_armed_rule_count() == 2); // the seed and the adopted head

    r.run_ticks();

    CHECK(r.failed() == 0);
    CHECK(r.f.engine->spark_armed_rule_count() == 3);
    CHECK(r.f.engine->policy_generation() == kHeld + 1);
    CHECK(r.f.engine->generation_report().reported == kHeld + 1);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retry behind another rule's retained wedge is "
          "refused without a watch(), consumes an attempt and recovers once the key is free",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    REQUIRE(r.attempts("r2") == std::size_t{0});
    REQUIRE_FALSE(r.attempts("r1").has_value()); // the retained wedge is out of scope
    auto& rt = r.runtime();
    const auto refused_before = rt.wedged_refusals();
    const auto failures_before = r.f.engine->arm_failure_count();
    const auto marks_before = r.f.engine->last_fix_repush_marks_for_test();
    const auto skipped_before = r.f.engine->rules_skipped();
    const auto unhealthy_before = r.f.engine->rules_rebuilt_unhealthy();

    r.step(2); // the attempts due one and two ticks after the observation
    CHECK(r.attempts("r2") == std::size_t{2});
    CHECK(rt.wedged_refusals() == refused_before + 2);
    CHECK(r.f.engine->arm_retries() == 2);
    CHECK(r.f.mechanism->watch_call_count() == 2);
    CHECK(r.failed() == 2);
    CHECK(r.f.engine->ack_sync_failed_count_for_test() == 0);
    CHECK(r.f.engine->arm_failure_count() == failures_before);

    r.refuse_head();
    r.step(6);
    CHECK(r.f.mechanism->watch_call_count() == 3);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(r.failed() == 1); // the refused head only
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.f.engine->last_fix_repush_marks_for_test() == marks_before);
    CHECK(r.f.engine->rules_skipped() == skipped_before);
    CHECK(r.f.engine->rules_rebuilt_unhealthy() == unhealthy_before);
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_guardian_health_heartbeat_tags(tags,
                                                     r.f.engine->spark_claim_health_stats());
    CHECK(tags.at("yuzu.guardian_arm_retries") == std::to_string(r.f.engine->arm_retries()));
}

TEST_CASE("#10874 dormant (prefer_spark=true): five attempts, then none",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    auto& rt = r.runtime();
    const auto refused_before = rt.wedged_refusals();
    r.step(40); // the wedge is retained throughout
    CHECK(r.attempts("r2") == std::size_t{5});
    CHECK(r.f.engine->arm_retries() == 5);
    CHECK(rt.wedged_refusals() == refused_before + 5);
    r.refuse_head();
    r.step(40);
    CHECK(r.f.engine->arm_retries() == 5);
    CHECK(r.f.mechanism->watch_call_count() == 2);
    CHECK(r.failed() == 2);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a rule that is not stored, or is stored "
          "disabled, is not retried",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    SECTION("deleted") {
        r.f.kv->del("__guardian__", "rule:r2");
    }
    SECTION("disabled") {
        const auto raw = r.f.kv->get("__guardian__", "rule:r2");
        REQUIRE(raw.has_value());
        auto j = nlohmann::json::parse(*raw);
        j["enabled"] = false;
        REQUIRE(r.f.kv->set("__guardian__", "rule:r2", j.dump()));
    }
    r.step(10);
    CHECK(r.f.mechanism->watch_call_count() == 2);
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.f.engine->arm_retries() == 0);
    CHECK(r.failed() == 2); // still counted
}

TEST_CASE("#10874 dormant (prefer_spark=true): a rule store that cannot be read does not end "
          "retrying",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    // The read now fails for real; the row itself is kept.
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store RENAME TO kv_store_away");
    r.step(1);
    CHECK(r.attempts("r2") == std::size_t{1}); // the attempt is used, the rule stays eligible
    CHECK(r.f.engine->arm_retries() == 0);     // no arm was attempted
    CHECK(r.failed() == 2);
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store_away RENAME TO kv_store");
    r.step(4);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(r.failed() == 1); // the refused head only
}

TEST_CASE("#10874 dormant (prefer_spark=true): no retry while the retried arm is outstanding",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    r.f.mechanism->set_park_all_watches();
    for (int i = 0; i < 6; ++i) { // no settling: the retried arm stays parked in watch()
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    REQUIRE(yuzu::test::spin_until([&] { return r.f.mechanism->parked_watch_count() == 1; },
                                   std::chrono::seconds{10}));
    CHECK(r.f.mechanism->watch_call_count() == 3);
    CHECK(r.attempts("r2") == std::size_t{1});
    CHECK(r.f.engine->ack_pending_count_for_test() == 1);
    r.f.mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] { return r.f.engine->active_io_workers() == 0; },
                                   std::chrono::seconds{10}));
    r.step(2);
    CHECK(r.failed() == 1);
    CHECK_FALSE(r.attempts("r2").has_value());
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retried arm that the backend refuses stops "
          "being retried",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    const auto failures_before = r.f.engine->arm_failure_count();
    r.f.mechanism->set_fail_next_watch();
    r.step(10);
    CHECK(r.f.mechanism->watch_call_count() == 3);
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.f.engine->arm_retries() == 1);
    CHECK(r.failed() == 2);
    CHECK(r.f.engine->arm_failure_count() == failures_before);
    CHECK(r.f.engine->ack_sync_failed_count_for_test() == 0);
}

TEST_CASE("#10874 dormant (prefer_spark=true): an arm that failed outright is never retried",
          "[spark][guardian][reconcile][claim][10874]") {
    SparkReconcileFixture f;
    auto now = std::make_shared<std::chrono::steady_clock::time_point>(
        std::chrono::steady_clock::now());
    f.engine->set_ack_clock_for_test([now] { return *now; });
    f.mechanism->set_fail_next_watch();
    REQUIRE(f.dispatch_raw(make_service_rule("r1")).exit_code == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] {
            f.engine->journal_maintenance_tick();
            return f.engine->ack_pending_count_for_test() == 0 &&
                   f.engine->active_io_workers() == 0;
        },
        std::chrono::seconds{10}));
    for (int i = 0; i < 20; ++i) {
        *now += std::chrono::seconds{60};
        f.engine->journal_maintenance_tick();
    }
    CHECK_FALSE(f.engine->ack_retry_attempts_for_test("r1").has_value());
    CHECK(f.engine->arm_retries() == 0);
    CHECK(f.mechanism->watch_call_count() == 1);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retry carries no forced rebuild cause of an "
          "earlier push",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    const auto before = r.f.engine->rules_rebuilt_unhealthy();
    r.f.engine->force_rebuild_reason_unlocked_for_test(
        "r2", yuzu::agent::GuardianRebuildReason::KeyFaulted, r.key);
    r.step(3);
    REQUIRE(r.failed() == 1);
    CHECK(r.f.engine->rules_rebuilt_unhealthy() == before);
}

TEST_CASE("#10874 dormant (prefer_spark=true): stop() with a retried arm parked returns and "
          "leaves no worker",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    r.f.mechanism->set_park_all_watches();
    for (int i = 0; i < 3; ++i) {
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    REQUIRE(yuzu::test::spin_until([&] { return r.f.mechanism->parked_watch_count() == 1; },
                                   std::chrono::seconds{10}));
    r.f.engine->stop();
    r.f.engine->journal_maintenance_tick(); // a tick after stop() is a no-op
    CHECK(r.f.engine->arm_retries() == 1);
    r.f.mechanism->release_park_all();
    CHECK(yuzu::test::spin_until([&] { return r.f.engine->active_io_workers() == 0; },
                                 std::chrono::seconds{10}));
}

TEST_CASE("#10874 dormant (prefer_spark=true): ticks racing pushes",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    constexpr auto kHeld = CongestedFollowerRig10874::kHeld;
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(kHeld);
    // A clock the ticker can move while the engine reads it: an offset in seconds.
    const auto base = *r.ack_now;
    auto offset = std::make_shared<std::atomic<std::int64_t>>(0);
    r.f.engine->set_ack_clock_for_test(
        [base, offset] { return base + std::chrono::seconds{offset->load()}; });
    REQUIRE(r.f.engine->arm_retries() == 0); // every retry below runs beside the pushes
    std::atomic<bool> done{false};
    std::thread ticker([&] {
        // Each tick is past the retry time floor, so retries run while the pushes do.
        while (!done.load()) {
            offset->fetch_add(11);
            r.f.engine->journal_maintenance_tick();
        }
    });
    yuzu::test::ScopeExit join_ticker{[&] {
        done.store(true);
        if (ticker.joinable())
            ticker.join();
    }};
    std::uint64_t generation = kHeld;
    // First, deltas that omit both rules, so their failures and retry state are carried: the
    // head stays wedged, so each attempt is refused. Pushed until the attempts are spent.
    for (int i = 0; i < 2000 && (i < 25 || r.attempts("r2") < std::size_t{5}); ++i)
        r.push(++generation, /*with_pair=*/false, /*full_sync=*/false);
    CHECK(r.attempts("r2") == std::size_t{5});
    CHECK(r.f.engine->arm_retries() == 5);
    // Then full pushes that replace the application under the running ticks.
    r.refuse_head();
    for (int i = 0; i < 25; ++i)
        r.push(++generation, /*with_pair=*/true);
    done.store(true);
    ticker.join();
    *r.ack_now = base + std::chrono::seconds{offset->load()};
    r.use_fake_clock();
    r.step(3);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(r.f.engine->spark_armed_rule_count() == 3);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retry onto a key whose disarm is retained "
          "queues behind it and arms once",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    CongestedFollowerRig10874 r{std::chrono::milliseconds{60'000}};
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.f.mechanism->release_hang(); // the head is adopted: r1 holds the key
    r.hung_workers = 0;
    auto& rt = r.runtime();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return r.f.engine->active_io_workers() == 0 &&
                   rt.claim_queue_depth_for_test(r.key) == 0;
        },
        10s));
    r.tick_and_settle();
    REQUIRE(r.failed() == 1);

    // Fill the Service class's quota (3) with parked arms, then withdraw r1: its disarm is
    // refused and retained at the head of the key.
    r.f.mechanism->set_park_all_watches();
    gpb::GuaranteedStatePush delta;
    delta.set_full_sync(false);
    delta.set_policy_generation(CongestedFollowerRig10874::kHeld);
    for (const char* id : {"x1", "x2", "x3"})
        *delta.add_rules() = make_service_rule(id, true, std::string("Svc-") + id);
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine,
                                                               delta.SerializeAsString())
                .exit_code == 0);
    // The mechanism takes one call of a type at a time, so one parks and two wait; all
    // three hold a worker.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return r.f.mechanism->parked_watch_count() >= 1 &&
                   r.f.engine->active_io_workers() == 3;
        },
        10s));
    gpb::GuaranteedStatePush disable;
    disable.set_full_sync(false);
    disable.set_policy_generation(CongestedFollowerRig10874::kHeld);
    *disable.add_rules() = make_service_rule("r1", false);
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine,
                                                               disable.SerializeAsString())
                .exit_code == 0);
    REQUIRE(r.f.engine->spark_claim_health_stats().disarms_retained == 1);
    const auto watches_before = r.f.mechanism->watch_call_count();

    for (int i = 0; i < 4; ++i) {
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    CHECK(r.f.engine->arm_retries() == 1);
    CHECK(r.f.mechanism->watch_call_count() == watches_before); // queued behind the disarm

    r.f.mechanism->release_park_all(); // the freed slot redrives the disarm, then the arm
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->active_io_workers() == 0 &&
                   r.f.engine->ack_pending_count_for_test() == 0;
        },
        10s));
    // x2 and x3 (they were waiting behind x1 in the mechanism) and r2's one arm.
    CHECK(r.f.mechanism->watch_call_count() == watches_before + 3);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(r.f.engine->spark_claim_health_stats().disarms_retained == 0);
    CHECK(r.failed() == 0);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retry that is refused outright is not recorded "
          "as a new failure and ends retrying",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    const auto failures_before = r.f.engine->arm_failure_count();
    r.runtime().set_io_executor_fail_launch_for_test(true); // refused before attach returns
    r.step(10);
    r.runtime().set_io_executor_fail_launch_for_test(false);
    CHECK(r.f.engine->arm_retries() == 1);
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.f.engine->ack_sync_failed_count_for_test() == 0);
    CHECK(r.f.engine->arm_failure_count() == failures_before);
    CHECK(r.failed() == 2);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a delta while a retried arm is outstanding keeps "
          "watching it: no second attempt, and it commits",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    r.f.mechanism->set_park_all_watches();
    for (int i = 0; i < 2; ++i) {
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    REQUIRE(yuzu::test::spin_until([&] { return r.f.mechanism->parked_watch_count() == 1; },
                                   std::chrono::seconds{10}));
    gpb::GuaranteedStatePush delta; // omits the retried rule
    delta.set_full_sync(false);
    delta.set_policy_generation(CongestedFollowerRig10874::kHeld);
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine,
                                                               delta.SerializeAsString())
                .exit_code == 0);
    for (int i = 0; i < 2; ++i) {
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    CHECK(r.f.engine->arm_retries() == 1);
    CHECK(r.f.engine->ack_pending_count_for_test() == 1);
    r.f.mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] { return r.f.engine->active_io_workers() == 0; },
                                   std::chrono::seconds{10}));
    r.step(2);
    CHECK(r.f.mechanism->watch_call_count() == 3); // one arm, not one per retry
    CHECK(r.failed() == 1);
    CHECK_FALSE(r.attempts("r2").has_value());
}

TEST_CASE("#10874 dormant (prefer_spark=true): a push that replaces the application while any "
          "of the five retried arms is outstanding still sees that arm commit",
          "[spark][guardian][reconcile][claim][10874]") {
    const int k = GENERATE(1, 2, 3, 4, 5); // which attempt is in flight
    const bool full = GENERATE(false, true);
    CAPTURE(k, full);
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    // The first k-1 attempts are refused behind the retained wedge (no watch()).
    for (int i = 0; i < 40 && r.attempts("r2") < static_cast<std::size_t>(k - 1); ++i)
        r.step(1);
    REQUIRE(r.attempts("r2") == static_cast<std::size_t>(k - 1));
    r.refuse_head();
    r.f.mechanism->set_park_all_watches();
    for (int i = 0; i < 40 && r.attempts("r2") < static_cast<std::size_t>(k); ++i) {
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    REQUIRE(r.attempts("r2") == static_cast<std::size_t>(k));
    REQUIRE(yuzu::test::spin_until([&] { return r.f.mechanism->parked_watch_count() == 1; },
                                   std::chrono::seconds{10}));

    if (full) {
        r.push(CongestedFollowerRig10874::kHeld, /*with_pair=*/true);
    } else {
        gpb::GuaranteedStatePush delta;
        delta.set_full_sync(false);
        delta.set_policy_generation(CongestedFollowerRig10874::kHeld);
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine,
                                                                   delta.SerializeAsString())
                    .exit_code == 0);
    }
    r.f.mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] { return r.f.engine->active_io_workers() == 0; },
                                   std::chrono::seconds{10}));
    r.step(20);
    REQUIRE(r.f.mechanism->is_watching(r.key));
    REQUIRE(r.f.engine->spark_armed_rule_count() == (full ? 3u : 2u));
    CHECK(r.failed() == (full ? 0u : 1u)); // the delta still carries the refused head
    CHECK_FALSE(r.attempts("r2").has_value());
}

TEST_CASE("#10874 dormant (prefer_spark=true): one tick retries at most 32 rules",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.followers = 40;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    // The head stays wedged, so each attempt is refused on the spot: no worker, no delay.
    r.step(1);
    CHECK(r.f.engine->arm_retries() == 32);
    r.step(1);
    for (int i = 2; i <= 41; ++i) {
        const auto id = "r" + std::to_string(i);
        CAPTURE(id);
        CHECK(r.attempts(id).value_or(0) >= 1); // the deferred eight had their turn
    }
}

TEST_CASE("#10874 dormant (prefer_spark=true): a tick stops retrying after one unreadable rule",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.followers = 2;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store RENAME TO kv_store_away");
    r.step(1);
    CHECK(r.attempts("r2") == std::size_t{1});
    CHECK(r.attempts("r3") == std::size_t{0}); // not tried, so not charged
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store_away RENAME TO kv_store");
    r.step(4);
    CHECK(r.f.engine->spark_armed_rule_count() == 3); // the seed, r2 and r3
    CHECK(r.failed() == 1);                           // the refused head only
}

TEST_CASE("#10874 dormant (prefer_spark=true): a tick stops retrying after one second and leaves "
          "the rest untried",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.followers = 3;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld); // the head stays wedged
    // Each attempt takes two seconds on the ack clock.
    r.f.engine->set_post_attach_hook_for_test(
        [now = r.ack_now](const std::string&) { *now += std::chrono::seconds{2}; });
    r.step(1);
    CHECK(r.f.engine->arm_retries() == 1);
    CHECK(r.attempts("r3") == std::size_t{0});
    CHECK(r.attempts("r4") == std::size_t{0});
    r.step(1);
    CHECK(r.f.engine->arm_retries() == 2); // the next tick takes the earliest due one
    CHECK(r.attempts("r3") == std::size_t{1});
    r.f.engine->set_post_attach_hook_for_test({});
}

TEST_CASE("#10874 dormant (prefer_spark=true): stop() requested during a batch ends it",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    CongestedFollowerRig10874 r;
    r.followers = 3;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    auto* persister = r.f.engine->baseline_persister_for_test();
    REQUIRE(persister != nullptr);
    std::thread stopper;
    yuzu::test::ScopeExit join_stopper{[&] {
        if (stopper.joinable())
            stopper.join();
    }};
    bool marked = false;
    r.f.engine->set_post_attach_hook_for_test([&](const std::string&) {
        if (stopper.joinable())
            return;
        stopper = std::thread([&] { r.f.engine->stop(); }); // waits for the lock held here
        marked = yuzu::test::spin_until([&] { return persister->stop_begun_for_test(); }, 10s);
    });
    *r.ack_now += std::chrono::seconds{60};
    r.f.engine->journal_maintenance_tick();
    REQUIRE(stopper.joinable());
    stopper.join();
    CHECK(marked);
    CHECK(r.f.engine->arm_retries() == 1);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a stored rule that cannot be parsed is reported "
          "once and not retried",
          "[spark][guardian][reconcile][claim][10874]") {
    std::optional<yuzu::test::LogCapture> cap; // outlives the rig's threads
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    REQUIRE(r.f.kv->set("__guardian__", "rule:r2", "{not json"));
    cap.emplace();
    r.step(10);
    CHECK(r.f.mechanism->watch_call_count() == 2);
    CHECK(r.f.engine->arm_retries() == 0);
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.failed() == 2);
    if (!sees_agent_core_logs_10874(*cap))
        SKIP("the log capture cannot see the agent library");
    cap->stop();
    CHECK(count_of_10874(cap->text(), "cannot be parsed") == 1);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retried arm that fails again, and attempts "
          "running out, are logged once",
          "[spark][guardian][reconcile][claim][10874]") {
    std::optional<yuzu::test::LogCapture> cap; // outlives the rig's threads
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    SECTION("the backend refuses the retried arm") {
        r.refuse_head();
        r.f.mechanism->set_fail_next_watch();
        cap.emplace();
        r.step(10);
        if (!sees_agent_core_logs_10874(*cap))
            SKIP("the log capture cannot see the agent library");
        cap->stop();
        // The refusal can land before the attach returns (a synchronous refusal, logged by
        // the reconcile) or after it (logged by the drain). Exactly one of the two lines.
        CHECK(count_of_10874(cap->text(),
                             "retried spark arm of rule 'r2' failed again (status=Failed)") +
                  count_of_10874(cap->text(), "spark arm failed for rule 'r2': ") ==
              1);
        CHECK(count_of_10874(cap->text(), "no retry attempts left") == 0);
    }
    SECTION("every attempt is refused behind the wedge") {
        cap.emplace();
        r.step(40);
        CHECK(r.attempts("r2") == std::size_t{5});
        if (!sees_agent_core_logs_10874(*cap))
            SKIP("the log capture cannot see the agent library");
        cap->stop();
        CHECK(count_of_10874(cap->text(), "no retry attempts left for rule 'r2'") == 1);
    }
    SECTION("the last attempt cannot read the store") {
        for (int i = 0; i < 40 && r.attempts("r2") < std::size_t{4}; ++i)
            r.step(1);
        REQUIRE(r.attempts("r2") == std::size_t{4});
        exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store RENAME TO kv_store_away");
        cap.emplace();
        r.step(20);
        exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store_away RENAME TO kv_store");
        CHECK(r.attempts("r2") == std::size_t{5});
        if (!sees_agent_core_logs_10874(*cap))
            SKIP("the log capture cannot see the agent library");
        cap->stop();
        CHECK(count_of_10874(cap->text(), "no retry attempts left for rule 'r2'") == 1);
    }
}

TEST_CASE("#10874 dormant (prefer_spark=true): a retry does not arm a file rule whose stored "
          "baseline cannot be read",
          "[spark][guardian][reconcile][claim][baseline][10874]") {
    Spark4045Target t;
    CongestedFollowerRig10874 r{std::chrono::milliseconds{60'000}, SparkType::File};
    r.seed_path = t.file("seed.txt").string();
    r.pair_path = t.file("pair.txt").string();
    r.followers = 2;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    REQUIRE(r.f.kv->set("__guardian__", "baseline:r2", "x"));
    // Every row reads as before except r2's baseline, whose read now fails for real.
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store RENAME TO kv_store_away");
    exec_trigger_ddl_for_test(
        r.f.db_.path,
        "CREATE VIEW IF NOT EXISTS kv_store AS SELECT plugin, key, CASE WHEN key = "
        "'baseline:r2' THEN abs(-9223372036854775807 - 1) ELSE value END AS value, updated_at "
        "FROM kv_store_away");
    REQUIRE(r.f.kv->get_entry("__guardian__", "rule:r2").has_value());
    REQUIRE_FALSE(r.f.kv->get_entry("__guardian__", "baseline:r2").has_value());
    r.step(1);
    CHECK(r.f.mechanism->watch_call_count() == 2);
    CHECK(r.attempts("r2") == std::size_t{1});
    CHECK(r.attempts("r3") == std::size_t{0}); // the batch ended, so r3 was not charged
    CHECK(r.f.engine->arm_retries() == 0);
    CHECK(r.failed() == 3);
    exec_trigger_ddl_for_test(r.f.db_.path, "DROP VIEW IF EXISTS kv_store");
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store_away RENAME TO kv_store");
    r.step(4);
    CHECK(r.f.mechanism->is_watching(r.key));
    CHECK(r.failed() == 1); // the refused head only
}

TEST_CASE("#10874 dormant (prefer_spark=true): a throw from a retry is counted and contained",
          "[spark][guardian][reconcile][claim][10874]") {
    CongestedFollowerRig10874 r;
    r.followers = 2;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld); // the head stays wedged
    const auto before = r.f.engine->ack_maint_exceptions();
    SECTION("one rule's attempt throws: the others are still tried") {
        r.f.engine->set_post_attach_hook_for_test([](const std::string& id) {
            if (id == "r2")
                throw std::runtime_error("injected");
        });
        r.step(1);
        CHECK(r.f.engine->ack_maint_exceptions() == before + 1);
        CHECK(r.attempts("r3") == std::size_t{1});
        CHECK(r.f.engine->arm_retries() == 2);
        r.f.engine->set_post_attach_hook_for_test({});
    }
    SECTION("selecting the due rules throws: nothing is charged") {
        r.f.engine->set_ack_clock_for_test(
            []() -> std::chrono::steady_clock::time_point { throw std::runtime_error("clock"); });
        r.f.engine->journal_maintenance_tick();
        CHECK(r.f.engine->ack_maint_exceptions() == before + 1);
        CHECK(r.attempts("r2") == std::size_t{0});
        r.use_fake_clock();
    }
}

TEST_CASE("#10874 dormant (prefer_spark=true): after a retry tick, a push still arms a file rule "
          "whose stored baseline cannot be read",
          "[spark][guardian][reconcile][claim][baseline][10874]") {
    Spark4045Target t;
    CongestedFollowerRig10874 r{std::chrono::milliseconds{60'000}, SparkType::File};
    r.seed_path = t.file("seed.txt").string();
    r.pair_path = t.file("pair.txt").string();
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    r.refuse_head();
    gpb::GuaranteedStatePush p;
    p.set_full_sync(false);
    p.set_policy_generation(CongestedFollowerRig10874::kHeld);
    *p.add_rules() = make_file_hash_rule("r9", t.file("other.txt").string());
    const auto push_r9 = [&] {
        REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine,
                                                                   p.SerializeAsString())
                    .exit_code == 0);
    };
    push_r9(); // stores the rule, so the same push again writes no rule row
    r.step(1);
    REQUIRE(r.f.engine->arm_retries() == 1); // a tick retry has run
    r.runtime().detach_rule("r9");
    r.tick_and_settle();
    const auto armed = r.f.engine->spark_armed_rule_count();
    REQUIRE(r.f.kv->set("__guardian__", "baseline:r9", "x"));
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store RENAME TO kv_store_away");
    exec_trigger_ddl_for_test(
        r.f.db_.path,
        "CREATE VIEW IF NOT EXISTS kv_store AS SELECT plugin, key, CASE WHEN key = "
        "'baseline:r9' THEN abs(-9223372036854775807 - 1) ELSE value END AS value, updated_at "
        "FROM kv_store_away");
    REQUIRE_FALSE(r.f.kv->get_entry("__guardian__", "baseline:r9").has_value());
    push_r9();
    r.tick_and_settle();
    CHECK(r.f.engine->spark_armed_rule_count() == armed + 1);
    exec_trigger_ddl_for_test(r.f.db_.path, "DROP VIEW IF EXISTS kv_store");
    exec_trigger_ddl_for_test(r.f.db_.path, "ALTER TABLE kv_store_away RENAME TO kv_store");
}

TEST_CASE("#10874 dormant (prefer_spark=true): a last retried arm that expires behind "
          "congestion reports that no attempts are left",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    std::optional<yuzu::test::LogCapture> cap; // outlives the rig's threads
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    for (int i = 0; i < 40 && r.attempts("r2") < std::size_t{4}; ++i)
        r.step(1);
    REQUIRE(r.attempts("r2") == std::size_t{4});
    r.refuse_head();
    // Installed before the workers below start: they log through it when released.
    cap.emplace();
    // Fill the Service class's quota (3) with parked arms, so the fifth arm waits for a slot.
    r.f.mechanism->set_park_all_watches();
    gpb::GuaranteedStatePush delta;
    delta.set_full_sync(false);
    delta.set_policy_generation(CongestedFollowerRig10874::kHeld);
    for (const char* id : {"x1", "x2", "x3"})
        *delta.add_rules() = make_service_rule(id, true, std::string("Svc-") + id);
    REQUIRE(yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.f.engine,
                                                               delta.SerializeAsString())
                .exit_code == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return r.f.mechanism->parked_watch_count() >= 1 &&
                   r.f.engine->active_io_workers() == 3;
        },
        10s));
    // The give-up line is the same when the attempt also throws after its arm was accepted:
    // the drain says it, once.
    SECTION("the attempt returns normally") {}
    SECTION("the attempt throws after its arm was accepted") {
        r.f.engine->set_post_attach_hook_for_test([](const std::string& id) {
            if (id == "r2")
                throw std::runtime_error("injected");
        });
    }
    const auto watches = r.f.mechanism->watch_call_count();
    for (int i = 0; i < 40 && r.attempts("r2") < std::size_t{5}; ++i) {
        *r.ack_now += std::chrono::seconds{60};
        r.f.engine->journal_maintenance_tick();
    }
    REQUIRE(r.attempts("r2") == std::size_t{5});
    REQUIRE(r.f.mechanism->watch_call_count() == watches); // waiting, never dispatched
    r.runtime().expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 600s);
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.f.engine->journal_maintenance_tick();
            return r.f.engine->ack_pending_count_for_test() == 0;
        },
        10s));
    r.f.mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] { return r.f.engine->active_io_workers() == 0; }, 10s));
    if (!sees_agent_core_logs_10874(*cap))
        SKIP("the log capture cannot see the agent library");
    cap->stop();
    CHECK(count_of_10874(cap->text(), "failed again (status=CongestionExpired)") == 1);
    CHECK(count_of_10874(cap->text(), "no retry attempts left for rule 'r2'") == 1);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a throw on the last attempt still reports that "
          "no attempts are left",
          "[spark][guardian][reconcile][claim][10874]") {
    std::optional<yuzu::test::LogCapture> cap; // outlives the rig's threads
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld); // the head stays wedged
    for (int i = 0; i < 40 && r.attempts("r2") < std::size_t{4}; ++i)
        r.step(1);
    REQUIRE(r.attempts("r2") == std::size_t{4});
    r.f.engine->set_post_attach_hook_for_test(
        [](const std::string&) { throw std::runtime_error("injected"); });
    cap.emplace();
    r.step(20);
    r.f.engine->set_post_attach_hook_for_test({});
    REQUIRE(r.attempts("r2") == std::size_t{5});
    if (!sees_agent_core_logs_10874(*cap))
        SKIP("the log capture cannot see the agent library");
    cap->stop();
    CHECK(count_of_10874(cap->text(), "no retry attempts left for rule 'r2'") == 1);
}

// A throw after attach_rule() returned on the LAST attempt: no further attempt exists to
// observe the arm, so what the attach returned must survive the throw.
TEST_CASE("#10874 dormant (prefer_spark=true): a throw after the last retry armed inline "
          "still clears the failure",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    constexpr auto kHeld = CongestedFollowerRig10874::kHeld;
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(kHeld + 1);
    for (int i = 0; i < 40 && r.attempts("r2") != std::size_t{4}; ++i)
        r.step(1);
    REQUIRE(r.attempts("r2") == std::size_t{4});
    // The hung head arms late, so the 5th attempt joins its committed key inline.
    r.hung_workers = 0;
    r.f.mechanism->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return r.f.engine->active_io_workers() == 0 &&
                   r.runtime().claim_queue_depth_for_test(r.key) == 0;
        },
        10s));
    r.f.engine->set_post_attach_hook_for_test([](const std::string& id) {
        if (id == "r2")
            throw std::runtime_error("injected"); // every time, never cleared
    });
    r.step(40);
    REQUIRE(r.f.engine->spark_armed_rule_count() == 3);
    CHECK(r.failed() == 0);
    CHECK(r.f.engine->policy_generation() == kHeld + 1);
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.f.engine->arm_retries() == 5);
    CHECK(r.f.mechanism->watch_call_count() == 2);
}

TEST_CASE("#10874 dormant (prefer_spark=true): a throw after the last retry dispatched its "
          "arm still observes the commit",
          "[spark][guardian][reconcile][claim][10874]") {
    using namespace std::chrono_literals;
    std::optional<yuzu::test::LogCapture> cap; // outlives the rig's threads
    CongestedFollowerRig10874 r;
    r.use_fake_clock();
    r.congest(CongestedFollowerRig10874::kHeld);
    for (int i = 0; i < 40 && r.attempts("r2") != std::size_t{4}; ++i)
        r.step(1);
    REQUIRE(r.attempts("r2") == std::size_t{4});
    r.refuse_head(); // r1's failure stays; the key is free, so r2 needs its own watch()
    r.f.mechanism->set_park_all_watches();
    r.hung_workers = 1;
    r.f.engine->set_post_attach_hook_for_test([](const std::string& id) {
        if (id == "r2")
            throw std::runtime_error("injected");
    });
    cap.emplace();
    r.step(40);
    REQUIRE(yuzu::test::spin_until([&] { return r.f.mechanism->parked_watch_count() == 1; }, 10s));
    CHECK(r.attempts("r2") == std::size_t{5});
    CHECK(r.failed() == 2);
    r.hung_workers = 0;
    r.f.mechanism->release_park_all();
    REQUIRE(yuzu::test::spin_until([&] { return r.f.engine->active_io_workers() == 0; }, 10s));
    r.step(40);
    REQUIRE(r.f.engine->spark_armed_rule_count() == 2);
    CHECK(r.failed() == 1); // r1 only
    CHECK_FALSE(r.attempts("r2").has_value());
    CHECK(r.f.engine->arm_retries() == 5);
    CHECK(r.f.mechanism->watch_call_count() == 3);
    if (!sees_agent_core_logs_10874(*cap))
        SKIP("the log capture cannot see the agent library");
    cap->stop();
    CHECK(count_of_10874(cap->text(), "no retry attempts left for rule 'r2'") == 0);
}
