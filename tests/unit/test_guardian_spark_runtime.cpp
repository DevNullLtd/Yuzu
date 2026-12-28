// test_guardian_spark_runtime.cpp - the GuardianSparkRuntime core (ADR-0021 rung
// 3, hardened rung 4.5). Drives the runtime against fake IStateReader /
// ISparkBackend seams (owned via shared_ptr): arm/disarm edges, shared-watcher
// fan-out, evaluate_key verdict -> outbox -> drain, pending-initial, tri-state
// Unknown -> health, generation purge, cap/backpressure leaving an eval pending,
// detach-safety of a late handler EVEN when the reader ref is dropped, and a
// multi-threaded stress case that is the TSan checkpoint.

#include "guardian_spark_runtime.hpp"

#include "guardian_spark_bridge.hpp" // the File default reaches the runtime through the bridge (ruling 118)
#include "guaranteed_state.pb.h"

#include "guardian_arm_ack.hpp" // rung 9c PR-5e (#4221): ledger-level insertion-gate regression
#include "guardian_convergence_scheduler.hpp" // up-5 (#4221): scheduler integration test
#include "guardian_lifecycle_journal.hpp"
#include "guardian_spark_send.hpp" // guardian_outbox_entry_to_event (UP-14 wire-pair checks)

#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/spark.hpp>
#include <yuzu/log_token.hpp>

#include "fake_journal_store.hpp" // FakeJournalStore (#4153)
#include "test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp> // #4665: shared golden fixture (tests/unit/fixtures/spark/arm_committed_line.json)

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <functional>
#include <latch>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <unordered_map>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#ifndef _WIN32
#  include <csignal>   // SIGABRT (fork-based containment test, rung 9c r3 C2)
#  include <sys/wait.h> // waitpid
#  include <unistd.h>   // fork, _exit
#endif

using namespace yuzu::agent;

namespace {
using clk = std::chrono::steady_clock;

// A reader whose single-key responses tests set directly. Thread-safe for the
// blocking gate tests (one in-flight read; the response fields aren't rewritten
// during it).
struct FakeReader : IStateReader {
    ReadResult<FileSnapshot> file{read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h"})};
    ReadResult<RegistrySnapshot> reg_snap{read_known(RegistrySnapshot{.present = true, .value = "v"})};
    std::unordered_map<std::string, ReadResult<RegistrySnapshot>> reg_values; ///< per value_name override
    ReadResult<ServiceRunState> svc{read_known(ServiceRunState::Running)};
    std::function<void()> on_read; // optional gate
    std::atomic<int> reads{0};
    std::atomic<std::uint64_t> last_hash_cap{0};
    std::atomic<std::size_t> last_reg_plan_size{0};
    ReadResult<FileSnapshot> read_file(const FileSparkParams&, const FileReadPlan& plan) override {
        reads.fetch_add(1);
        last_hash_cap.store(plan.hash_cap);
        if (on_read) on_read();
        return file;
    }
    RegistryRead read_registry(const RegistrySparkParams&, const RegistryReadPlan& plan) override {
        reads.fetch_add(1);
        last_reg_plan_size.store(plan.value_names.size());
        RegistryRead out;
        out.latency_us = 7;
        for (const auto& vn : plan.value_names) {
            const auto it = reg_values.find(vn);
            out.values.emplace(vn, it != reg_values.end() ? it->second : reg_snap);
        }
        return out;
    }
    ReadResult<ServiceRunState> read_service(const ServiceSparkParams&) override {
        reads.fetch_add(1);
        return svc;
    }
    std::atomic<int> stops{0};
    void request_stop() noexcept override { stops.fetch_add(1); }
};

/// An EPOCH/PULSE extension of FakeBackend's hang_next_arm / hang_next_disarm idiom
/// below, for the #3848 blocking-backend checkpoint.
///
/// WHY AN EXTENSION AND NOT A SECOND MECHANISM. hang_next_* is a single-waiter,
/// single-shot park: a test arms it, one call enters, the test releases it. Exactly right
/// for pinning one race, useless for a sustained soak where EVERY backend call must be
/// able to block, repeatedly, on several threads at once, with nobody holding a per-call
/// handle. So this adds the two things that turn that idiom into a soak gate - a
/// repeating admission rule (`park_every`) and a broadcast release (`pulse()`) - and
/// keeps everything else, naming included, the same. Two park styles in one file read as
/// one family; two unrelated mechanisms would not.
///
/// NEVER HANGS THE SUITE. Every wait is a `wait_for` with a generous deadline, and a
/// deadline hit is COUNTED (`watchdog_trips`) rather than silently absorbed - the test
/// asserts that count is zero, so a gate that stopped being released fails loudly
/// instead of wedging the binary the way a bare `wait()` would.
struct BlockingGate {
    // ── configuration: set before any thread starts in the COMMON case; a caller
    // that must mutate it once threads are already live (see the REFILLED-claim
    // Dispatching-window test, governance follow-up 2026-09-16) MUST take `mu`
    // first, matching maybe_park()'s own locked read below ──
    int park_every{0};              ///< 0 disables the gate entirely, so the existing
                                    ///< hang_next_* tests are completely unaffected
    int long_every{0};              ///< every Nth park is a LONG hold; 0 = none
    std::uint64_t long_hold_pulses{200}; ///< a long hold lasts this many releaser pulses

    mutable std::mutex mu;
    std::condition_variable cv;
    bool open_{false};              ///< latched open at shutdown: every park returns at once
    std::uint64_t epoch{0};         ///< ++ per pulse(); a short park waits for the next one
    int calls{0};
    int parks{0};
    int parked{0};
    int peak_parked{0};
    std::uint64_t total_parked{0};
    std::uint64_t long_holds{0};
    std::uint64_t watchdog_trips{0};
    /// At most ONE long hold per lane in flight. Each churner owns one IoClass lane and
    /// submits one op at a time, so this only stops a second long hold being selected for
    /// a lane whose previous one has not finished unwinding.
    std::array<bool, 3> long_in_flight{};

    /// Called from inside a backend call, on whatever thread the executor ran it on.
    /// `lane` is the IoClass index, or -1 for a call with no lane (the send fn).
    void maybe_park(int lane) {
        std::unique_lock lk(mu);
        if (park_every <= 0)
            return;
        if (++calls % park_every != 0)
            return;
        const bool want_long = long_every > 0 && (++parks % long_every == 0) && lane >= 0 &&
                               !long_in_flight[static_cast<std::size_t>(lane)];
        ++total_parked;
        ++parked;
        peak_parked = std::max(peak_parked, parked);
        bool released = false;
        if (want_long) {
            ++long_holds;
            long_in_flight[static_cast<std::size_t>(lane)] = true;
            // A LONG hold deliberately outlives the caller's backend_op_deadline, so the
            // submitter observes IoFailure::Timeout and the late-success path runs. Its
            // length is counted in RELEASER PULSES, not wall-clock, so it scales with how
            // slowly a sanitizer build is actually running rather than racing a fixed clock.
            const auto target = epoch + long_hold_pulses;
            released = cv.wait_for(lk, std::chrono::seconds{30},
                                   [&] { return open_ || epoch >= target; });
            long_in_flight[static_cast<std::size_t>(lane)] = false;
        } else {
            const auto target = epoch + 1;
            released = cv.wait_for(lk, std::chrono::seconds{30},
                                   [&] { return open_ || epoch >= target; });
        }
        if (!released)
            ++watchdog_trips;
        --parked;
    }

    void pulse() {
        {
            std::lock_guard lk(mu);
            ++epoch;
        }
        cv.notify_all();
    }
    /// Latch every current and future park open. Idempotent; REQUIRED before any join.
    void open() {
        {
            std::lock_guard lk(mu);
            open_ = true;
        }
        cv.notify_all();
    }
};

struct FakeBackend : ISparkBackend {
    std::atomic<std::uint64_t> next{1};
    std::atomic<int> arms{0};
    std::atomic<int> disarms{0};
    /// rung 9c R5.2: counted at ENTRY to arm()/disarm(), before any gate or injection
    /// (`arms`/`disarms` count after the gates, so "arms == 0 while parked" cannot prove
    /// that only one backend call ENTERED - a queued sibling that wrongly dispatched
    /// its own arm would be parked too, invisible to `arms`).
    std::atomic<int> arm_entries{0};
    std::atomic<int> disarm_entries{0};
    std::atomic<bool> fail_arm{false};
    std::atomic<bool> throw_arm{false}; ///< arm() throws (a backend that throws, not just fails)
    /// #5322: the NEXT disarm() call throws (consumed once), after it is counted at entry.
    /// SparkEngine::disarm is non-throwing by design; this stands in for a backend that is not.
    std::atomic<bool> throw_next_disarm{false};
    /// #10874: while true, every disarm() call waits (after it is counted at entry) for one
    /// permit, so a test releases exactly one held call at a time.
    std::atomic<bool> hold_disarms{false}; ///< applies to calls entering from now on
    bool disarms_opened_{false};
    std::vector<std::uint64_t> disarm_entry_ids_; ///< permit_mu_; order of entry
    std::vector<std::uint64_t> disarm_entry_ids() {
        std::lock_guard<std::mutex> lk{permit_mu_};
        return disarm_entry_ids_;
    }
    std::mutex permit_mu_;
    std::condition_variable permit_cv_;
    int disarm_permits_{0};
    void release_disarms(int n) {
        {
            std::lock_guard<std::mutex> lk{permit_mu_};
            disarm_permits_ += n;
        }
        permit_cv_.notify_all();
    }
    void open_disarms() {
        {
            std::lock_guard<std::mutex> lk{permit_mu_};
            hold_disarms.store(false);
            disarms_opened_ = true;
        }
        permit_cv_.notify_all();
    }
    // #2233 item 3: park the NEXT arm() call (on whichever thread calls it - the
    // GuardianIoExecutor detached worker in production/these tests) until
    // release_hang() is called. Mirrors FakeServiceMechanism's hang idiom in
    // test_guardian_engine_spark_reconcile.cpp: the gate is a SEPARATE lock from
    // nothing here (FakeBackend has no other lock), so release_hang() never blocks.
    std::atomic<bool> hang_next_arm{false};
    std::mutex gate_mu_;
    std::condition_variable gate_cv_;
    bool entered_hang_{false};
    bool released_{false};
    /// #3848: the soak gates. Disabled (park_every == 0) unless a test configures them,
    /// so every pre-existing case behaves exactly as before.
    BlockingGate arm_park;
    BlockingGate disarm_park;
    // #3848 census: every subscription id this backend HANDED OUT and every id it was
    // asked to release - written from executor worker threads AND (for the abandonment
    // self-disarm) from inside the arm worker's own lambda. Storage (ids_mu_/armed_ids_/
    // disarmed_ids_) and the exact-id accessors live below, after disarm() - #3816's
    // shape, adopted as-is on merge rather than forking a parallel raw-member convention.
    /// The IoClass lane a spec belongs to, as the runtime derives it — the gates key
    /// their per-lane long-hold state on this. -1 for an inline (non-executor) type.
    static int lane_of(SparkType t) {
        switch (t) {
        case SparkType::File: return 0;
        case SparkType::Registry: return 1;
        case SparkType::Service: return 2;
        default: return -1;
        }
    }
    /// The lane of the id we most recently handed out, so disarm() — which receives only
    /// an id — can park on the right lane. Written under ids_mu_ by arm().
    std::unordered_map<std::uint64_t, int> id_lane_;

    std::expected<std::uint64_t, std::string> arm(const SparkSpec& spec) override {
        arm_entries.fetch_add(1);
        if (hang_next_arm.exchange(false)) {
            std::unique_lock<std::mutex> lk{gate_mu_};
            entered_hang_ = true;
            gate_cv_.notify_all();
            gate_cv_.wait(lk, [this] { return released_; });
        }
        std::shared_ptr<ArmGate> keyed_gate;
        {
            std::lock_guard<std::mutex> lk{key_gates_mu_};
            if (const auto it = key_gates_.find(spark_key(spec)); it != key_gates_.end()) {
                keyed_gate = std::move(it->second);
                key_gates_.erase(it);
            }
        }
        if (keyed_gate)
            keyed_gate->wait();
        // #3848: the soak park sits AFTER the single-shot hang (so the two idioms never
        // interleave) and BEFORE the failure injections (so a parked arm still resolves
        // the way an unparked one would).
        const int lane = lane_of(spec.type);
        arm_park.maybe_park(lane);
        if (throw_arm.load()) throw std::runtime_error("arm boom");
        if (fail_arm.load()) return std::unexpected(std::string{"no mechanism"});
        const std::uint64_t id = next.fetch_add(1);
        {
            std::lock_guard<std::mutex> lk{ids_mu_};
            armed_ids_.push_back(id);
            id_lane_[id] = lane;
        }
        arms.fetch_add(1); // after the id is recorded: a reader that saw the count sees the id
        return id;
    }
    void disarm(std::uint64_t sub) override {
        // Read before the entry is published: a test clears the flag once it sees the entry.
        const bool hold = hold_disarms.load();
        {
            std::lock_guard<std::mutex> lk{permit_mu_};
            disarm_entry_ids_.push_back(sub);
        }
        disarm_entries.fetch_add(1);
        if (throw_next_disarm.exchange(false))
            throw std::runtime_error("disarm boom");
        if (hold) {
            std::unique_lock<std::mutex> lk{permit_mu_};
            permit_cv_.wait(lk, [this] { return disarms_opened_ || disarm_permits_ > 0; });
            if (!disarms_opened_)
                --disarm_permits_;
        }
        if (hang_next_disarm.exchange(false)) {
            std::unique_lock<std::mutex> lk{disarm_gate_mu_};
            disarm_entered_hang_ = true;
            disarm_gate_cv_.notify_all();
            disarm_gate_cv_.wait(lk, [this] { return disarm_released_; });
        }
        int lane = -1;
        {
            std::lock_guard<std::mutex> lk{ids_mu_};
            disarmed_ids_.push_back(sub);
            if (const auto it = id_lane_.find(sub); it != id_lane_.end())
                lane = it->second;
        }
        // #3848: recorded BEFORE the park, so a disarm the test then has to wait out is
        // still counted; the census reconciles ids, never call ordering.
        disarm_park.maybe_park(lane);
        disarms.fetch_add(1);
    }
    /// #3816: exact-id recording, not just balanced counts - a wrong-handle disarm
    /// (the right COUNT, the wrong SUBSCRIPTION) would pass a count-only check.
    std::vector<std::uint64_t> armed_ids() const {
        std::lock_guard<std::mutex> lk{ids_mu_};
        return armed_ids_;
    }
    std::vector<std::uint64_t> disarmed_ids() const {
        std::lock_guard<std::mutex> lk{ids_mu_};
        return disarmed_ids_;
    }
    mutable std::mutex ids_mu_;
    std::vector<std::uint64_t> armed_ids_;
    std::vector<std::uint64_t> disarmed_ids_;

    /// #2818 poll backstop test seam: report a specific health for a specific id,
    /// simulating "the engine says this subscription is dead/faulted" independent of
    /// whether any push notification was ever delivered for it - exactly the fact
    /// revalidate_subscriptions() queries. Unset ids report Healthy (the base class
    /// default), matching every pre-existing test that never calls this.
    void set_health_for_test(std::uint64_t id, SubscriptionHealth h) {
        std::lock_guard<std::mutex> lk{ids_mu_};
        health_[id] = h;
    }
    SubscriptionHealth subscription_health(std::uint64_t id) override {
        std::lock_guard<std::mutex> lk{ids_mu_};
        const auto it = health_.find(id);
        return it != health_.end() ? it->second : SubscriptionHealth::Healthy;
    }
    std::unordered_map<std::uint64_t, SubscriptionHealth> health_;

    /// Blocks until a hung arm() has actually entered its wait (avoids a racy
    /// sleep-based poll for "is the worker parked yet").
    bool wait_entered_hang(std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> lk{gate_mu_};
        return gate_cv_.wait_for(lk, timeout, [this] { return entered_hang_; });
    }
    void release_hang() {
        {
            std::lock_guard<std::mutex> lk{gate_mu_};
            released_ = true;
        }
        gate_cv_.notify_all();
    }
    /// Quality-engineer Gate 3 finding: entered_hang_/released_ latch permanently
    /// true after one release_hang() and were never resettable, a silent-no-op trap
    /// for any test needing a SECOND hang on the same FakeBackend (e.g. a
    /// timeout-then-retry sequence). Call between uses, only once release_hang()'s
    /// waiter has actually woken (the caller's own synchronization - typically
    /// after observing the effect of the first hang, e.g. a timeout return).
    void reset_hang() {
        std::lock_guard<std::mutex> lk{gate_mu_};
        entered_hang_ = false;
        released_ = false;
    }

    struct ArmGate {
        std::mutex mu;
        std::condition_variable cv;
        bool entered{false};
        bool released{false};
        void wait() {
            std::unique_lock<std::mutex> lk{mu};
            entered = true;
            cv.notify_all();
            cv.wait(lk, [this] { return released; });
        }
        bool wait_entered(std::chrono::seconds timeout) {
            std::unique_lock<std::mutex> lk{mu};
            return cv.wait_for(lk, timeout, [this] { return entered; });
        }
        void release() {
            std::lock_guard<std::mutex> lk{mu};
            released = true;
            cv.notify_all();
        }
    };
    std::mutex key_gates_mu_;
    std::unordered_map<std::string, std::shared_ptr<ArmGate>> key_gates_;
    std::vector<std::shared_ptr<ArmGate>> all_key_gates_;
    std::shared_ptr<ArmGate> park_next_arm_for_key(const std::string& key) {
        auto gate = std::make_shared<ArmGate>();
        std::lock_guard<std::mutex> lk{key_gates_mu_};
        all_key_gates_.push_back(gate);
        key_gates_.insert_or_assign(key, gate);
        return gate;
    }
    void release_all_key_gates() {
        std::lock_guard<std::mutex> lk{key_gates_mu_};
        for (const auto& gate : all_key_gates_)
            gate->release(); // includes gates already consumed by arm()
    }

    /// Adversarial-review C2/c2 regression coverage: park the NEXT disarm() call
    /// (a SEPARATE gate from arm()'s, so a test can hang a rollback's disarm
    /// specifically without also hanging any arm).
    std::atomic<bool> hang_next_disarm{false};
    std::mutex disarm_gate_mu_;
    std::condition_variable disarm_gate_cv_;
    bool disarm_entered_hang_{false};
    bool disarm_released_{false};
    bool wait_entered_disarm_hang(std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> lk{disarm_gate_mu_};
        return disarm_gate_cv_.wait_for(lk, timeout, [this] { return disarm_entered_hang_; });
    }
    void release_disarm_hang() {
        {
            std::lock_guard<std::mutex> lk{disarm_gate_mu_};
            disarm_released_ = true;
        }
        disarm_gate_cv_.notify_all();
    }
    /// See reset_hang()'s doc - same single-shot-latch fix, disarm side.
    void reset_disarm_hang() {
        std::lock_guard<std::mutex> lk{disarm_gate_mu_};
        disarm_entered_hang_ = false;
        disarm_released_ = false;
    }
};

SparkSpec file_spec(const std::string& path) {
    return SparkSpec{SparkType::File, FileSparkParams{path}};
}
RuleAssertion file_exists_rule(const std::string& rule_id, bool present = true) {
    RuleAssertion a;
    a.kind = AssertionKind::FileExists;
    a.rule_id = rule_id;
    a.expect_present = present;
    return a;
}
// #4415: an identical re-attach of a healthy rule is a skip (see
// test_guardian_spark_reapply_skip_runtime.cpp), so a test that needs a REPLACEMENT of a rule on
// the same key (the Case 0 withdraw-and-requeue, a redeploy, a supersede) must change its content.
// The name is content (RuleAssertion::rule_name) but not part of the spark key.
RuleAssertion file_exists_rule_redeployed(const std::string& rule_id) {
    RuleAssertion a = file_exists_rule(rule_id);
    a.rule_name = "redeployed";
    return a;
}
// #4045: a file-hash-equals rule. Empty `expected_hash` = baseline-on-arm (the capture the
// runtime stages for the engine-owned persister); a non-empty one is an authored hash.
RuleAssertion file_hash_rule(const std::string& rule_id, const std::string& expected_hash = "") {
    RuleAssertion a;
    a.kind = AssertionKind::FileHashEquals;
    a.rule_id = rule_id;
    a.expected_hash = expected_hash;
    return a;
}
SparkSpec svc_spec(const std::string& name) {
    return SparkSpec{SparkType::Service, ServiceSparkParams{name}};
}
RuleAssertion svc_running_rule(const std::string& rule_id) {
    RuleAssertion a;
    a.kind = AssertionKind::ServiceRunning;
    a.rule_id = rule_id;
    return a;
}
SparkSpec reg_spec(const std::string& hive, const std::string& key) {
    return SparkSpec{SparkType::Registry, RegistrySparkParams{hive, key}};
}
RuleAssertion registry_rule(const std::string& rule_id, const std::string& value_name,
                            const std::string& expected) {
    RuleAssertion a;
    a.kind = AssertionKind::RegistryEquals;
    a.rule_id = rule_id;
    a.value_name = value_name;
    a.expected_value = expected;
    return a;
}
// Drains the compliance/health verdicts these tests were written against.
// Filters out Lifecycle (rung 7 audit-on-arm: attach_rule/detach_rule now
// enqueue an armed/disarmed entry on every call) - a SEPARATE helper below
// (drain_lifecycle) is for the tests that specifically exercise that.
std::vector<OutboxEntry> drain_all(GuardianSparkRuntime& rt) {
    std::vector<OutboxEntry> got;
    rt.drain([&](const OutboxEntry& e) {
        if (e.domain != OutboxDomain::Lifecycle)
            got.push_back(e);
        return SendResult::Sent;
    });
    return got;
}
std::vector<OutboxEntry> drain_lifecycle(GuardianSparkRuntime& rt) {
    std::vector<OutboxEntry> got;
    rt.drain([&](const OutboxEntry& e) {
        if (e.domain == OutboxDomain::Lifecycle)
            got.push_back(e);
        return SendResult::Sent;
    });
    return got;
}
std::shared_ptr<GuardianSparkRuntime> make_rt(std::shared_ptr<FakeReader> r,
                                              std::shared_ptr<FakeBackend> b,
                                              GuardianSparkRuntime::Config cfg = {}) {
    // Deterministic clock so debounce is controllable. The lambda captures nothing
    // borrowed (the static satisfies the self-contained-clock contract).
    static std::atomic<std::int64_t> tick{0};
    return std::make_shared<GuardianSparkRuntime>(
        std::move(r), std::move(b), cfg,
        [] { return clk::time_point{} + std::chrono::milliseconds(tick.fetch_add(1000)); });
}

// The up-4 double-fault residue (fault point 1, then fault point 7 in the firewall loop)
// is complete only when finalize_arm_compensation's catch has taken registry_mu_ a second
// time and set the claim's compensation_finished and dispatch = Queued, the two things
// reap_stranded_claims_locked checks before it will touch the claim. That catch runs on the
// io_executor_ worker AFTER the backend's disarm has returned, so `disarms == 1` and a queue
// depth of 1 are both true before it. A maintenance pass that runs in between sees a claim
// still compensating and reaps nothing, and nothing later in the test reaps it (in
// production the next heartbeat's pass does): nightly #10225 (ASan, 2026-12-12 and 12-13).
// Wait instead until no io_executor_ worker is alive, which is after the worker's payload,
// finalize_arm_compensation included, has returned. That holds only while nothing else in the
// test keeps an io_executor_ worker alive (a hung backend call would time this wait out).
void await_double_fault_residue(const GuardianSparkRuntime& rt) {
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt.io_executor_stats_for_test().active_total == 0; },
        std::chrono::seconds(10)));
}

// F5 (6b/6c): a PER-TEST clock the test explicitly advances, unlike make_rt's TU-global
// clock above which auto-advances +1s on every call regardless of which test invoked it.
// The M1 refresh/demotion intervals are minutes-scale - driving them off an uncontrolled
// shared auto-tick would make elapsed-time assertions racy against test execution order.
// Holds its counter in a shared_ptr (not a raw capture) so the runtime's clock stays
// self-contained per its own lifetime contract (guardian_spark_runtime.hpp:186-193,
// the constructor doc block).
struct SettableClock {
    std::shared_ptr<std::atomic<std::int64_t>> ms{std::make_shared<std::atomic<std::int64_t>>(0)};
    void advance(std::int64_t delta_ms) { ms->fetch_add(delta_ms); }
    [[nodiscard]] RuntimeClock as_runtime_clock() const {
        auto m = ms;
        return [m] { return clk::time_point{} + std::chrono::milliseconds(m->load()); };
    }
};
std::shared_ptr<GuardianSparkRuntime> make_rt_with_clock(std::shared_ptr<FakeReader> r,
                                                         std::shared_ptr<FakeBackend> b,
                                                         const SettableClock& sc,
                                                         GuardianSparkRuntime::Config cfg = {}) {
    return std::make_shared<GuardianSparkRuntime>(std::move(r), std::move(b), cfg,
                                                  sc.as_runtime_clock());
}

// A replayable lifecycle entry for try_page_batch tests.
OutboxEntry lc_entry(const std::string& rule, const std::string& eid, const std::string& kind = "armed") {
    return OutboxEntry::lifecycle(rule, 1, eid, 1'700'000'000'000'000'000, kind, "file", "n");
}

// A component + runtime + KvStore rig for page_into_window integration (item 7 PR-Ag C5).
struct PageRig {
    yuzu::test::TempDbFile db{"yuzu_test_page-"};
    std::unique_ptr<KvStore> kv;
    std::shared_ptr<FakeReader> reader{std::make_shared<FakeReader>()};
    std::shared_ptr<FakeBackend> backend{std::make_shared<FakeBackend>()};
    std::shared_ptr<GuardianSparkRuntime> rt;
    std::unique_ptr<GuardianLifecycleJournal> journal;
    explicit PageRig(GuardianSparkRuntime::Config cfg = {}) {
        auto r = KvStore::open(db.path);
        REQUIRE(r.has_value());
        kv = std::make_unique<KvStore>(std::move(*r));
        rt = make_rt(reader, backend, cfg);
        journal = std::make_unique<GuardianLifecycleJournal>(kv.get());
    }
    // Persist one record as its own batch (a distinct persist call → a distinct batch key).
    void persist(const std::string& rule, const std::string& kind = "armed") {
        std::vector<std::shared_ptr<const JournalRecord>> pending{
            std::make_shared<const JournalRecord>(
                JournalRecord{.rule_id = rule, .generation = 1, .event_id = "e-" + rule,
                              .enqueued_ns = 1'700'000'000'000'000'000, .kind = kind,
                              .guard_type = "file", .rule_name = "n"})};
        REQUIRE(journal->persist(pending, nullptr, kJournalPersistUnbounded, kJournalPersistUnbounded) == 1);
    }
};

// A component + runtime + FakeJournalStore rig (#4153) for the two concurrency
// checkpoints that used to run against a real on-disk KvStore. `store` is declared
// FIRST so it is fully constructed before `journal` captures `store.get()`, and it
// outlives `journal` on teardown too (member destruction is reverse-declaration-order,
// so `journal`, a non-owning raw pointer holder, is destroyed before the store it
// points at - though it does nothing in its destructor that would matter either way).
struct FakeStoreRig {
    std::unique_ptr<yuzu::test::FakeJournalStore> store =
        std::make_unique<yuzu::test::FakeJournalStore>();
    std::shared_ptr<GuardianSparkRuntime> rt =
        make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    std::unique_ptr<GuardianLifecycleJournal> journal =
        std::make_unique<GuardianLifecycleJournal>(store.get());

    // Seed one batch DIRECTLY into the store with an EXPLICIT timestamp, bypassing
    // persist() entirely - persist() stamps real wall-clock system_clock::now(), which
    // would make a pruner clock walking a controlled historical range never actually
    // reach the batch's age (the pre-#4153 pagers test's "walks forward to drive the
    // age-cutoff logic" claim was hollow for exactly this reason: it seeded via
    // PageRig::persist() while pruning against a fixed 2023 clock). `ts_ms` doubling
    // as the only source of key uniqueness across a rig's seed calls is deliberate -
    // every caller in this file seeds a distinct ts_ms per batch, so the default
    // nonce/seq never collide.
    void seed_batch(std::int64_t ts_ms, const std::string& rule, std::uint64_t seq = 0,
                    const std::string& nonce = "seed") {
        const std::vector<JournalRecord> entries{
            JournalRecord{.rule_id = rule, .generation = 1, .event_id = "e-" + rule,
                          .enqueued_ns = ts_ms * 1'000'000, .kind = "armed",
                          .guard_type = "file", .rule_name = "n"}};
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(store->insert_if_absent(kJournalNamespace, key,
                                        serialize_journal_batch(ts_ms, entries)) ==
               KvInsert::Inserted);
    }
};

// Portable std::jthread/std::stop_token replacement (adversarial-review finding,
// #4153): Apple Clang's libc++, at Yuzu's declared Apple Clang 15+ floor
// (docs/cpp-conventions.md), does not provide std::jthread or std::stop_token -
// this exact break already took down the macOS leg once (#2530/#2580,
// test_secret_codec.cpp:1103-1121), and every OTHER std::jthread use in the tree
// feature-gates it (`#ifdef __cpp_lib_jthread`, e.g. auth_db.cpp:440-445). Rather
// than duplicate every worker body below behind that macro, this hand-rolled RAII
// thread + shared atomic-flag pair sidesteps the feature-detection question
// entirely: it is unconditionally portable across every supported compiler and
// reproduces exactly the two properties the two checkpoints below actually need -
// stop_requested() as a poll predicate, and an implicit request-then-join on
// destruction so a REQUIRE-throw unwind can never leave a worker joinable (the
// same std::terminate hazard test_secret_codec.cpp's JoinGuard exists for).
class PortableStopToken {
public:
    explicit PortableStopToken(std::shared_ptr<std::atomic<bool>> flag) : flag_(std::move(flag)) {}
    bool stop_requested() const { return flag_->load(std::memory_order_acquire); }

private:
    std::shared_ptr<std::atomic<bool>> flag_;
};

class PortableJThread {
public:
    // Mirrors std::jthread's own overload selection: a callable taking one
    // PortableStopToken gets one constructed from this instance's shared flag;
    // anything else (a plain `[&]{...}` capture) is invoked with no arguments.
    template <typename F>
    explicit PortableJThread(F&& f) : flag_(std::make_shared<std::atomic<bool>>(false)) {
        if constexpr (std::is_invocable_v<std::decay_t<F>, PortableStopToken>) {
            thread_ = std::thread(
                [f = std::forward<F>(f), tok = PortableStopToken(flag_)]() mutable { f(tok); });
        } else {
            thread_ = std::thread(std::forward<F>(f));
        }
    }
    PortableJThread(PortableJThread&&) = default;
    PortableJThread& operator=(PortableJThread&&) = default;
    // Matches std::jthread::join(): joins only, does NOT request_stop() first (that
    // combination is exclusive to the destructor, both here and on the real type).
    void join() { thread_.join(); }
    ~PortableJThread() {
        if (thread_.joinable()) {
            flag_->store(true, std::memory_order_release);
            thread_.join();
        }
    }

private:
    std::shared_ptr<std::atomic<bool>> flag_;
    std::thread thread_;
};
} // namespace

TEST_CASE("attach arms the watcher on the 0->1 edge; a sibling rule shares it", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->arms.load() == 1);
    REQUIRE(rt->armed_key_count() == 1);

    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    REQUIRE(b->arms.load() == 1); // shared watcher, no second arm
    REQUIRE(rt->rule_count() == 2);
    REQUIRE(rt->armed_key_count() == 1);

    // One event fans out to both rules.
    rt->evaluate_key(key, EvalReason::Event);
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 2); // both compliant edges
}

TEST_CASE("detach disarms on the ->0 edge; a sibling detach keeps the watcher", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);

    rt->detach_rule("r1"); // sibling remains -> no disarm
    REQUIRE(b->disarms.load() == 0);
    REQUIRE(rt->armed_key_count() == 1);
    REQUIRE(rt->rule_count() == 1);

    rt->detach_rule("r2"); // ->0 -> disarm
    // rung 9c PR-2 Unit 3: submit_disarm_off_lock() is non-blocking now (submit(), not
    // run()) - detach_rule() returns once the disarm is admitted, not once the backend
    // call physically finishes, so the actual disarm count is observed asynchronously.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    REQUIRE(rt->armed_key_count() == 0);
}

TEST_CASE("#2818 poll backstop: revalidate_subscriptions detects and reports a dead "
          "subscription no push notification ever announced",
          "[spark][runtime]") {
    // The delivery-guarantee backstop for the case where a genuine Lost notification
    // was silently dropped by a full Queued consumer channel: this test never triggers
    // (or relies on) a Lost push at all — b->set_health_for_test reports the exact fact
    // subscription_health() would, independent of how the subscription actually died.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(rt->armed_key_count() == 1);
    REQUIRE(rt->rule_count() == 1);
    REQUIRE(b->armed_ids().size() == 1);

    b->set_health_for_test(b->armed_ids().front(), SubscriptionHealth::Dead);
    rt->revalidate_subscriptions();

    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->rule_count() == 0);
    const auto lc = drain_lifecycle(*rt);
    REQUIRE(!lc.empty());
    CHECK(std::any_of(lc.begin(), lc.end(), [](const OutboxEntry& e) {
        return e.rule_id == "r1" && e.lifecycle_kind == "errored";
    }));
}

namespace {
/// Every entry a full drain would send, in send order (all domains), WITHOUT the
/// compliance/health-only filtering drain_all applies. `drain_all` keeps only the non-lifecycle
/// lanes and `drain_lifecycle` keeps only lifecycle, and each discards the other lane's entries
/// (it acks them as Sent), so a test that must see the lifecycle `armed` / `errored` entries AND
/// the compliance edges, and compare their `seq` across the two lanes, uses this drain. Defined
/// here, ahead of its first user (the #5676 layer A case), and also used by the later #3972 cases in this file.
std::vector<OutboxEntry> drain_everything(GuardianSparkRuntime& rt) {
    std::vector<OutboxEntry> got;
    rt.drain([&](const OutboxEntry& e) {
        got.push_back(e);
        return SendResult::Sent;
    });
    return got;
}

/// The compliant (`drift.compliant == true`) compliance entries for `rule_id` in `entries`.
std::vector<OutboxEntry> compliant_entries_for(const std::vector<OutboxEntry>& entries,
                                               const std::string& rule_id) {
    std::vector<OutboxEntry> out;
    for (const auto& e : entries)
        if (e.domain == OutboxDomain::Compliance && e.rule_id == rule_id && e.drift.compliant)
            out.push_back(e);
    return out;
}
} // namespace

TEST_CASE("#5676 layer A: a rule re-attached after a lost subscription emits its first compliant "
          "verdict again",
          "[spark][runtime][5676][5676a]") {
    // The runtime half of the #5676 recovery chain: after the subscription behind a rule is
    // reported Lost the rule really is erased, so the next attach builds a fresh rule with a
    // fresh evaluation state and its first Known read emits a compliant edge again. This case
    // is hand-driven (every evaluation is a synchronous evaluate_key), so who drives that first
    // evaluation in production (the convergence scheduler) is the subject of the engine-level
    // Layer B case, not of this one.
    //
    // The pre-Lost compliant edge is recorded first so that "a compliant entry exists after the
    // re-attach" cannot be satisfied by the ORIGINAL arm's edge: the new entry must carry a
    // `seq` beyond the errored lifecycle entry and a different incarnation token.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    // A distinctive id (not the file's usual "r1"): the mutation evidence
    // (governance.d/5766-g3-pr2-send-lane-and-recovery.7ac9Pt.mutants.md) keys a process-global
    // "second attach of this id" mutant on it, and a common id would trip on every other case.
    const std::string rid = "g3pr2-5676a";
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);

    // 1. Attach and evaluate once: the bring-up compliant edge, shown working once.
    REQUIRE(rt->attach_rule(rid, spec, file_exists_rule(rid), true));
    const int reads_before_first = r->reads.load();
    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(r->reads.load() > reads_before_first); // positive reach: the evaluation really read
    const auto pre_lost = compliant_entries_for(drain_everything(*rt), rid);
    REQUIRE(pre_lost.size() == 1);

    // 2. The subscription dies; the backstop reports it Lost and the rule is really erased.
    REQUIRE(b->armed_ids().size() == 1);
    b->set_health_for_test(b->armed_ids().front(), SubscriptionHealth::Dead);
    rt->revalidate_subscriptions();
    REQUIRE(rt->rule_count() == 0);
    REQUIRE(rt->armed_key_count() == 0);
    std::vector<OutboxEntry> errored;
    for (const auto& e : drain_everything(*rt))
        if (e.domain == OutboxDomain::Lifecycle && e.rule_id == rid && e.lifecycle_kind == "errored")
            errored.push_back(e);
    REQUIRE(errored.size() == 1);

    // 3. Re-attach the same spec and evaluate once.
    REQUIRE(rt->attach_rule(rid, spec, file_exists_rule(rid), true));
    REQUIRE(rt->rule_count() == 1);
    const int reads_before_second = r->reads.load();
    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(r->reads.load() > reads_before_second);
    const auto after = drain_everything(*rt);

    // 4. Exactly ONE new compliant entry, ordered after the errored entry, with the lifecycle
    //    `armed` of the re-attach between the two.
    const auto fresh = compliant_entries_for(after, rid);
    std::vector<OutboxEntry> armed;
    for (const auto& e : after)
        if (e.domain == OutboxDomain::Lifecycle && e.rule_id == rid && e.lifecycle_kind == "armed")
            armed.push_back(e);
    REQUIRE(fresh.size() == 1);
    REQUIRE(armed.size() == 1);
    CHECK(pre_lost[0].seq < errored[0].seq);
    CHECK(errored[0].seq < armed[0].seq);
    CHECK(armed[0].seq < fresh[0].seq);
    // `generation` is the runtime's own incarnation token for the attach, not the server policy
    // generation: a changed token is what shows the rule was rebuilt rather than reused.
    CHECK(fresh[0].generation != pre_lost[0].generation);

    // 5. Steady compliant is silent: another evaluation, proved to have read, emits nothing
    //    new. This shows step 4 was an edge and not a re-emit on every pass.
    const int reads_before_third = r->reads.load();
    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(r->reads.load() > reads_before_third);
    std::size_t further = 0;
    for (const auto& e : drain_everything(*rt))
        if (e.domain == OutboxDomain::Compliance && e.rule_id == rid)
            ++further;
    CHECK(further == 0);
}

TEST_CASE("#2818 poll backstop: a Healthy/Faulted subscription is left alone",
          "[spark][runtime]") {
    // Scoped to Dead only (Dave's call, 2026-09-06): a Faulted key is still armed at
    // the engine level and may self-heal, so the backstop must not detach it.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->armed_ids().size() == 1);
    b->set_health_for_test(b->armed_ids().front(), SubscriptionHealth::Faulted);

    rt->revalidate_subscriptions();

    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(b->disarms.load() == 0);
}

TEST_CASE("#2818: a stale Lost/Faulted notification (superseded by a fresh re-arm) is a "
          "safe no-op (quality-engineer Gate 3 finding - the staleness guard was untested)",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->armed_ids().size() == 1);
    const auto stale_id = b->armed_ids().front();

    // Detach then re-attach: the key gets a FRESH subscription id, distinct from the
    // one the (now-stale) notification below still names.
    rt->detach_rule("r1");
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->armed_ids().size() == 2);
    REQUIRE(b->armed_ids().back() != stale_id); // ids are monotonic, never reused

    // A Lost naming the STALE id must be a no-op: r1 stays armed under its fresh id.
    rt->on_event(SparkEvent{.key = key, .kind = SparkEventKind::Lost, .subscription_id = stale_id});
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);

    // A Faulted naming the STALE id must also be a no-op: no health entry produced.
    rt->on_event(SparkEvent{.key = key,
                             .kind = SparkEventKind::Faulted,
                             .subscription_id = stale_id,
                             .detail = "stale"});
    const auto got = drain_all(*rt);
    CHECK(got.empty());
    CHECK(rt->armed_key_count() == 1); // still armed - the guard held both times
}

TEST_CASE("evaluate_key re-reads live state each pass (event is a hint)", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_known(FileSnapshot{.exists = true}); // compliant
    rt->evaluate_key(key, EvalReason::Initial);
    auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].drift.compliant);

    r->file = read_known(FileSnapshot{.exists = false}); // now absent
    rt->evaluate_key(key, EvalReason::Event);            // re-reads -> drift
    got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE_FALSE(got[0].drift.compliant);
    REQUIRE(got[0].drift.detected_value == "<absent>");
}

TEST_CASE("#4606 criterion-10: on_event(Fired) stages a timing record with trigger present "
          "(mechanism/handler/seq); a Convergence pass with no event stages trigger absent",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_known(FileSnapshot{.exists = true}); // compliant
    auto steady_ns = [] {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    };
    const auto mono_before_ns = steady_ns();
    const auto before = std::chrono::system_clock::now();
    const SparkEvent ev{.key = key, .seq = 42, .at = std::chrono::system_clock::now(),
                        .kind = SparkEventKind::Fired};
    rt->on_event(ev);
    const auto after = std::chrono::system_clock::now();
    const auto mono_after_ns = steady_ns();
    drain_all(*rt); // clears the buffered edge; not what this test asserts on

    auto timings = rt->last_eval_timings_for_test();
    REQUIRE(timings.size() == 1);
    REQUIRE(timings[0].trigger.has_value());
    CHECK(timings[0].trigger->seq == 42);
    // The three *_mono_ns stamps must be REAL steady_clock reads: the runtime's injected clock
    // (make_rt) is a small synthetic time_point, so a stamp taken from it would fall outside this
    // bracket and fail, and the chain must be non-decreasing in program order.
    REQUIRE(timings[0].accepted);
    CHECK(timings[0].trigger->handler_mono_ns >= mono_before_ns);
    CHECK(timings[0].trigger->handler_mono_ns <= timings[0].detect_mono_ns);
    CHECK(timings[0].detect_mono_ns <= timings[0].fire_mono_ns);
    CHECK(timings[0].fire_mono_ns <= mono_after_ns);
    CHECK(timings[0].trigger->mechanism_wall_ns ==
          std::chrono::duration_cast<std::chrono::nanoseconds>(ev.at.time_since_epoch()).count());
    const auto before_ns =
        std::chrono::duration_cast<std::chrono::nanoseconds>(before.time_since_epoch()).count();
    const auto after_ns =
        std::chrono::duration_cast<std::chrono::nanoseconds>(after.time_since_epoch()).count();
    CHECK(timings[0].trigger->handler_wall_ns >= before_ns);
    CHECK(timings[0].trigger->handler_wall_ns <= after_ns);

    // Convergence-reason pass, no event context. Flip the read so it actually produces a
    // record (a no-op Convergence over unchanged compliant state stages nothing).
    r->file = read_known(FileSnapshot{.exists = false}); // now drifted
    rt->evaluate_key(key, EvalReason::Convergence);
    timings = rt->last_eval_timings_for_test();
    REQUIRE(timings.size() == 1);
    CHECK_FALSE(timings[0].trigger.has_value());
}

TEST_CASE("pending-initial holds until a Known verdict, kept on Unknown", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(rt->pending_initial(key) == std::vector<std::string>{"r1"});

    // Unknown read -> health event, pending-initial RETAINED.
    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(rt->pending_initial(key) == std::vector<std::string>{"r1"});
    auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].domain == OutboxDomain::Health);
    REQUIRE_FALSE(got[0].healthy);

    // Known read -> compliance verdict, pending-initial cleared.
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(rt->pending_initial(key).empty());
}

TEST_CASE("a backend arm failure errors the rule, never a silent legacy fallback",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->fail_arm = true;
    auto rt = make_rt(r, b);
    const auto res = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(res.has_value()); // errored
    REQUIRE(rt->armed_key_count() == 0);
    REQUIRE(rt->rule_count() == 0); // not left half-attached
}

TEST_CASE("drain sends Lifecycle (armed) before Compliance (item 4 / Fable M6)",
          "[spark][runtime]") {
    // The "armed" audit entry must reach the server before the rule's first compliance
    // event, or the trail shows detection preceding arm.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // Lifecycle "armed"
    rt->evaluate_key(key, EvalReason::Initial);                           // Compliance edge
    REQUIRE(rt->outbox_size() == 1);

    // Capture EVERY domain in send order (drain_all/drain_lifecycle filter by domain).
    std::vector<OutboxEntry> got;
    rt->drain([&](const OutboxEntry& e) {
        got.push_back(e);
        return SendResult::Sent;
    });
    REQUIRE(got.size() == 2);
    CHECK(got[0].domain == OutboxDomain::Lifecycle); // armed first
    CHECK(got[0].lifecycle_kind == "armed");
    CHECK(got[1].domain == OutboxDomain::Compliance); // then the edge
}

TEST_CASE("drain does NOT let a stuck lifecycle head block compliance (Gate 4 UP-3)",
          "[spark][runtime]") {
    // Regression for the M6-gate blackout: an earlier version gated compliance on the
    // lifecycle log being empty, so a lifecycle head that could not send blocked ALL
    // compliance/health indefinitely. Both logs must drain every pass (lifecycle first
    // for best-effort ordering, but NO hard gate) so failure isolation holds.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // Lifecycle "armed"
    rt->evaluate_key(key, EvalReason::Initial);                           // Compliance edge
    REQUIRE(rt->outbox_size() == 1);

    // Retain the lifecycle head (as if its send keeps failing); compliance must STILL drain.
    std::vector<OutboxDomain> got;
    rt->drain([&](const OutboxEntry& e) {
        got.push_back(e.domain);
        return e.domain == OutboxDomain::Lifecycle ? SendResult::Retain : SendResult::Sent;
    });
    CHECK(rt->outbox_size() == 0); // compliance drained despite the stuck lifecycle head
    REQUIRE(got.size() == 2);
    CHECK(got[0] == OutboxDomain::Lifecycle);  // attempted first (best-effort ordering)
    CHECK(got[1] == OutboxDomain::Compliance); // then compliance, NOT blocked
}

// ── #3972 C1: per-entry sequence + empty-transition epochs ───────────────────
// seq is stamped under outbox_mu_ at every enqueue site and read by nothing yet except
// these tests; the cross-lane launch hold (a later commit) is its consumer.

TEST_CASE("#3972: seq is monotonic across lanes (armed < verdict < disarmed)",
          "[spark][runtime][outbox]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    CHECK_FALSE(rt->lifecycle_front_seq().has_value());
    CHECK_FALSE(rt->outbox_front_seq().has_value());

    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // Lifecycle "armed"
    rt->evaluate_key(key, EvalReason::Initial);                           // Compliance edge
    const auto armed_seq = rt->lifecycle_front_seq();
    const auto verdict_seq = rt->outbox_front_seq();
    REQUIRE(armed_seq.has_value());
    REQUIRE(verdict_seq.has_value());
    CHECK(*armed_seq > 0);
    CHECK(*armed_seq < *verdict_seq);

    // Both lanes drain empty, then a disarm lands later in enqueue order than the verdict.
    REQUIRE(drain_everything(*rt).size() == 2);
    CHECK_FALSE(rt->lifecycle_front_seq().has_value());
    rt->detach_rule("r1"); // Lifecycle "disarmed"
    const auto disarmed_seq = rt->lifecycle_front_seq();
    REQUIRE(disarmed_seq.has_value());
    CHECK(*disarmed_seq > *verdict_seq);
}

TEST_CASE("#3972: a coalesce re-stamps the entry and keeps its position",
          "[spark][runtime][outbox]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key_a = spark_key(file_spec("/a"));
    const auto key_b = spark_key(file_spec("/b"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2", /*present=*/true), true);
    REQUIRE(drain_lifecycle(*rt).size() == 2); // out of the way: only compliance left

    r->file = read_known(FileSnapshot{.exists = true}); // compliant
    rt->evaluate_key(key_a, EvalReason::Initial);       // r1 verdict, queued first
    rt->evaluate_key(key_b, EvalReason::Initial);       // r2 verdict, queued second
    REQUIRE(rt->outbox_size() == 2);
    const auto first_seq = rt->outbox_front_seq();
    REQUIRE(first_seq.has_value());

    r->file = read_known(FileSnapshot{.exists = false}); // r1 now drifts
    rt->evaluate_key(key_a, EvalReason::Event);          // coalesces over r1's queued verdict
    REQUIRE(rt->outbox_size() == 2);                     // coalesce: no growth

    const auto got = drain_everything(*rt);
    REQUIRE(got.size() == 2);
    CHECK(got[0].rule_id == "r1");        // position kept: still the head
    CHECK_FALSE(got[0].drift.compliant);  // ... but carrying the latest observation
    CHECK(got[1].rule_id == "r2");
    CHECK(got[0].seq > got[1].seq);       // re-stamped: "enqueue order" is the LATEST observation
    CHECK(got[0].seq > *first_seq);
}

TEST_CASE("#3972: a replay page is stamped above any live seq, and stamps overwrite",
          "[spark][runtime][outbox]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->evaluate_key(key, EvalReason::Initial); // live verdict, enqueued BEFORE the page
    const auto live_verdict = rt->outbox_front_seq();
    REQUIRE(live_verdict.has_value());

    auto p1 = lc_entry("old1", "p1");
    auto p2 = lc_entry("old2", "p2");
    p1.seq = 1; // a hand-set seq must not survive paging
    p2.seq = 1;
    p1.boot_epoch = 99; // ... nor a hand-set epoch (a paged entry never carries one, UP-14)
    p2.boot_epoch = 99;
    REQUIRE(rt->try_page_batch({std::move(p1), std::move(p2)}).added == 2);

    const auto got = drain_everything(*rt);
    REQUIRE(got.size() == 4); // armed, p1, p2 (lifecycle first), then the verdict
    std::vector<std::uint64_t> paged;
    for (const auto& e : got)
        if (e.event_id == "p1" || e.event_id == "p2")
            paged.push_back(e.seq);
    REQUIRE(paged.size() == 2);
    CHECK(paged[0] > *live_verdict);
    CHECK(paged[1] > paged[0]); // monotonic within the page
    for (const auto& e : got)
        if (e.event_id == "p1" || e.event_id == "p2")
            CHECK(e.boot_epoch == 0);
}

TEST_CASE("#3972 tripwire: every production enqueue path yields seq > 0",
          "[spark][runtime][outbox]") {
    // seq == 0 is "unstamped" and is FAIL-OPEN for the (later) cross-lane hold: an unstamped
    // entry is never held and never blocks. A production enqueue path that forgets to stamp
    // would silently exempt its entries from the ordering guarantee, so each of the five
    // sites is exercised here and every entry it produces is checked.
    //
    // UP-14: the runtime draws from an injected NONZERO-epoch source, so the same five sites
    // also prove the wire pair: every live site carries boot_epoch == kEpoch and the wire event
    // built from it carries (kEpoch, seq); the replay-page site carries seq > 0 (the hold key
    // is always drawn) but boot_epoch == 0, so its wire event carries NO pair.
    constexpr std::uint64_t kEpoch = 1'790'000'123ULL;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.emit_seq_source = std::make_shared<GuardianEmitSeqSource>(kEpoch);
    auto rt = make_rt(r, b, cfg);
    const auto key = spark_key(file_spec("/a"));
    const auto check_live = [&](const OutboxEntry& e) {
        CHECK(e.seq > 0);
        CHECK(e.boot_epoch == kEpoch);
        const auto ev = guardian_outbox_entry_to_event(e, "linux");
        CHECK(ev.boot_epoch() == kEpoch);
        CHECK(ev.emit_seq() == e.seq);
    };

    SECTION("armed (enqueue_lifecycle_locked, arm branch)") {
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        const auto got = drain_everything(*rt);
        REQUIRE(got.size() == 1);
        CHECK(got[0].lifecycle_kind == "armed");
        check_live(got[0]);
    }
    SECTION("disarmed (enqueue_lifecycle_locked, disarm branch)") {
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        (void)drain_everything(*rt);
        rt->detach_rule("r1");
        const auto got = drain_everything(*rt);
        REQUIRE(got.size() == 1);
        CHECK(got[0].lifecycle_kind == "disarmed");
        check_live(got[0]);
    }
    SECTION("verdict, health and recovery pair (evaluate_key enqueue_all)") {
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
        (void)drain_everything(*rt);
        r->file = read_unknown<FileSnapshot>("io"); // errored -> Health(false)
        rt->evaluate_key(key, EvalReason::Initial);
        auto got = drain_everything(*rt);
        REQUIRE(got.size() == 1);
        CHECK(got[0].domain == OutboxDomain::Health);
        check_live(got[0]);

        r->file = read_known(FileSnapshot{.exists = false}); // recovery to a drift: pair
        rt->evaluate_key(key, EvalReason::Event);
        got = drain_everything(*rt);
        REQUIRE(got.size() == 2);
        for (const auto& e : got)
            check_live(e);
        CHECK(got[0].seq < got[1].seq); // the pair is stamped in vector order
    }
    SECTION("subscription fault health (on_subscription_faulted enqueue_all)") {
        REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
        (void)drain_everything(*rt);
        REQUIRE(b->armed_ids().size() == 1);
        rt->on_event(SparkEvent{.key = key,
                                .kind = SparkEventKind::Faulted,
                                .subscription_id = b->armed_ids().front(),
                                .detail = "boom"});
        const auto got = drain_everything(*rt);
        REQUIRE(got.size() == 1);
        CHECK(got[0].domain == OutboxDomain::Health);
        check_live(got[0]);
    }
    SECTION("errored (on_subscription_lost -> detach -> lifecycle)") {
        REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
        (void)drain_everything(*rt);
        b->set_health_for_test(b->armed_ids().front(), SubscriptionHealth::Dead);
        rt->revalidate_subscriptions();
        const auto got = drain_everything(*rt);
        REQUIRE_FALSE(got.empty());
        for (const auto& e : got)
            check_live(e);
    }
    SECTION("replay page (try_page_batch)") {
        REQUIRE(rt->try_page_batch({lc_entry("old1", "p1"), lc_entry("old2", "p2")}).added == 2);
        const auto got = drain_everything(*rt);
        REQUIRE(got.size() == 2);
        for (const auto& e : got) {
            CHECK(e.seq > 0);         // the hold key is drawn even though nothing goes on the wire
            CHECK(e.boot_epoch == 0); // the page-time seq must not label a prior-boot event
            const auto ev = guardian_outbox_entry_to_event(e, "linux");
            CHECK(ev.emit_seq() == 0);
            CHECK(ev.boot_epoch() == 0);
        }
    }
}

TEST_CASE("#3972: the empty-transition epochs advance only on removal-to-empty",
          "[spark][runtime][outbox]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    CHECK(rt->lifecycle_empty_epoch() == 0);
    CHECK(rt->outbox_empty_epoch() == 0);

    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key, EvalReason::Initial);
    r->file = read_known(FileSnapshot{.exists = false});
    rt->evaluate_key(key, EvalReason::Event); // coalesces over the queued verdict
    REQUIRE(rt->outbox_size() == 1);
    CHECK(rt->lifecycle_empty_epoch() == 0); // enqueue and coalesce never bump
    CHECK(rt->outbox_empty_epoch() == 0);

    REQUIRE(drain_everything(*rt).size() == 2); // each lane popped to empty once
    CHECK(rt->lifecycle_empty_epoch() == 1);
    CHECK(rt->outbox_empty_epoch() == 1);

    // drop_rule emptying the compliance/health list (detach with a verdict still queued)
    // advances only that lane's epoch here; the disarmed lifecycle entry is an enqueue.
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(rt->outbox_size() == 1);
    rt->detach_rule("r1");
    CHECK(rt->outbox_size() == 0);
    CHECK(rt->outbox_empty_epoch() == 2);
    CHECK(rt->lifecycle_empty_epoch() == 1);
}

TEST_CASE("drain counts a send that throws and retains the head (item 4 hardening)",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // Lifecycle "armed"
    REQUIRE(rt->send_exception_count() == 0);

    // A throwing send must not escape drain (that would eventually reach the worker's
    // firewall), must be counted (not silent), and must retain the head.
    rt->drain([](const OutboxEntry&) -> SendResult { throw std::runtime_error("send boom"); });
    CHECK(rt->send_exception_count() == 1);

    const auto lc = drain_lifecycle(*rt); // clean drain: the retained head still sends
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].lifecycle_kind == "armed");
}

TEST_CASE("drain releases outbox_mu_ during send - no head-of-line block (item 4)",
          "[spark][runtime]") {
    // Proof the send (a gRPC Write in production) no longer runs UNDER outbox_mu_: the
    // callback itself takes outbox_mu_ via outbox_size(). Under the old lock-across-send
    // drain this self-deadlocks the drain thread; with item 4 it completes.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // enqueues an "armed"

    // Run the drain on a separate thread with a timeout so a REGRESSION (self-deadlock
    // when the send runs under outbox_mu_) fails FAST here instead of burning the 240s
    // binary-level CI timeout and killing every other test in the run (quality Gate 3).
    // The blocked thread would hold only locks local to this test's rt - safe to abandon.
    std::atomic<bool> callback_ran{false};
    std::atomic<std::size_t> sent{0};
    auto fut = std::async(std::launch::async, [&] {
        sent = rt->drain([&](const OutboxEntry&) {
            (void)rt->outbox_size(); // takes outbox_mu_ - would DEADLOCK if held across send
            callback_ran = true;
            return SendResult::Sent;
        });
    });
    REQUIRE(fut.wait_for(std::chrono::seconds(5)) == std::future_status::ready); // no deadlock
    fut.get();
    CHECK(callback_ran.load());
    CHECK(sent.load() == 1);
}

TEST_CASE("detach purges a rule's buffered (undrained) outbox entries", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->evaluate_key(key, EvalReason::Initial); // buffers a compliant edge (not drained)
    REQUIRE(rt->outbox_size() == 1);

    rt->detach_rule("r1");
    REQUIRE(rt->outbox_size() == 0); // purged, never sent for a withdrawn rule
}

TEST_CASE("re-attach supersedes the old generation and purges its stale entry", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    const auto gen1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 1);

    // Re-attach (same rule, changed content: an identical one is a skip, #4415) -> a new
    // generation; the stale gen-1 entry is purged.
    const auto gen2 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule_redeployed("r1"), true);
    REQUIRE(gen2.value() > gen1.value());
    REQUIRE(rt->outbox_size() == 0);

    rt->evaluate_key(key, EvalReason::Initial);
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].generation == gen2.value());
}

TEST_CASE("at outbox cap the eval stays pending and is delivered after a drain", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor; three drifting keys exceed it
    auto rt = make_rt(r, b, cfg);
    const auto k3 = spark_key(file_spec("/c"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/false), true); // drifts
    rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2", /*present=*/false), true); // drifts
    rt->attach_rule("r3", file_spec("/c"), file_exists_rule("r3", /*present=*/false), true); // drifts
    r->file = read_known(FileSnapshot{.exists = true}); // present -> all rules drift (expect absent)

    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // slot 1
    rt->evaluate_key(spark_key(file_spec("/b")), EvalReason::Initial); // slot 2 (full)
    REQUIRE(rt->outbox_size() == 2);
    rt->evaluate_key(k3, EvalReason::Initial); // rejected at cap -> r3 left pending
    REQUIRE(rt->outbox_size() == 2);
    REQUIRE(rt->outbox_backpressure_drops() == 1);
    REQUIRE(rt->pending_initial(k3) == std::vector<std::string>{"r3"}); // still owes a verdict

    drain_all(*rt);                                // frees the slots
    rt->evaluate_key(k3, EvalReason::Convergence); // now r3's drift lands
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].rule_id == "r3");
    REQUIRE(rt->pending_initial(k3).empty());
}

TEST_CASE("#4606 criterion-10: a rejected enqueue at outbox cap stages accepted=false with "
          "fire_wall_ns/fire_mono_ns at the -1 sentinel while detect_wall_ns is still captured",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor; three drifting keys exceed it
    auto rt = make_rt(r, b, cfg);
    const auto k3 = spark_key(file_spec("/c"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/false), true);
    rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2", /*present=*/false), true);
    rt->attach_rule("r3", file_spec("/c"), file_exists_rule("r3", /*present=*/false), true);
    r->file = read_known(FileSnapshot{.exists = true}); // present -> all rules drift (expect absent)

    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // slot 1
    rt->evaluate_key(spark_key(file_spec("/b")), EvalReason::Initial); // slot 2 (full)
    REQUIRE(rt->outbox_size() == 2);

    rt->evaluate_key(k3, EvalReason::Initial); // rejected at cap
    REQUIRE(rt->outbox_size() == 2);

    const auto timings = rt->last_eval_timings_for_test();
    REQUIRE(timings.size() == 1); // r3's one drift entry, rejected
    CHECK_FALSE(timings[0].accepted);
    // -1 "never fired" sentinel, never a fabricated 0 a parser could read as "fired at the epoch".
    CHECK(timings[0].fire_wall_ns == -1);
    CHECK(timings[0].fire_mono_ns == -1);
    CHECK(timings[0].detect_wall_ns != 0); // still captured even though the enqueue was rejected
    CHECK(timings[0].detect_mono_ns != 0);
}

TEST_CASE("a configured capacity below two is floored so a recovery pair can never be lost",
          "[spark][runtime]") {
    // A recovery emits TWO entries (guard.healthy + verdict). A cap of 1 would reject
    // the pair on every retry forever. The runtime floors the capacity at 2.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // deliberately below the floor
    auto rt = make_rt(r, b, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);

    r->file = read_unknown<FileSnapshot>("io"); // errored -> health(false)
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(drain_all(*rt).size() == 1);

    r->file = read_known(FileSnapshot{.exists = false}); // recovery to a DRIFT -> health(true)+drift
    rt->evaluate_key(key, EvalReason::Event);
    const auto g = drain_all(*rt);
    REQUIRE(g.size() == 2); // the pair landed - not permanently rejected
    REQUIRE(rt->pending_initial(key).empty());
}

TEST_CASE("Unknown flood guard: repeat errored evals emit one health(false), count the rest (M1)",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);

    r->file = read_unknown<FileSnapshot>("io");
    // First errored eval -> exactly one guard.unhealthy on the wire; nothing suppressed yet.
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(drain_all(*rt).size() == 1);
    REQUIRE(rt->unhealthy_suppressed() == 0);

    // The convergence priority lane re-visits a rule still owing a verdict every tick. Three
    // more errored re-evals must produce NO new wire entries - each is counted instead, so a
    // rule stuck errored can't flood the fleet's health-event ingest.
    for (int i = 0; i < 3; ++i)
        rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty());
    REQUIRE(rt->unhealthy_suppressed() == 3);
    REQUIRE_FALSE(rt->pending_initial(key).empty()); // still Unknown -> still owes a verdict

    // Recovery emits guard.healthy (+ the compliant edge) and re-arms the edge: the NEXT
    // Unknown emits a fresh health(false), and the suppression counter is untouched by it.
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key, EvalReason::Event);
    const auto recovered = drain_all(*rt);
    // Precisely: recovery MUST emit a guard.healthy (Health domain, healthy=true), not merely
    // "some entry" - a regression that dropped health(true) on recovery would leave the health
    // stream stuck errored forever (qa Gate-3 SHOULD).
    REQUIRE(std::any_of(recovered.begin(), recovered.end(), [](const OutboxEntry& e) {
        return e.domain == OutboxDomain::Health && e.healthy;
    }));
    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).size() == 1);
    REQUIRE(rt->unhealthy_suppressed() == 3);
}

TEST_CASE("Unknown edge rejected at outbox cap is retried, never counted as suppressed (M1)",
          "[spark][runtime]") {
    // Metrics-honesty invariant: unhealthy_suppressed_ counts only COMMITTED repeat-Unknowns,
    // never an edge the outbox rejected (that edge is re-attempted, not suppressed). Guards the
    // counter's placement AFTER the accept-check + COMMIT against a future refactor that hoists it.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor
    auto rt = make_rt(r, b, cfg);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/false), true); // drifts
    rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2", /*present=*/false), true); // drifts
    const auto kc = spark_key(file_spec("/c"));
    rt->attach_rule("rc", file_spec("/c"), file_exists_rule("rc", /*present=*/true), true);

    // Fill the outbox with two drifts (no slot left).
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    rt->evaluate_key(spark_key(file_spec("/b")), EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 2);

    // Edge Unknown for rc while the outbox is full: its single health(false) entry is rejected
    // (both-or-neither), so nothing commits, rc stays pending, and NOTHING is counted suppressed -
    // the edge was not delivered and will be retried, so counting it would over-report.
    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(kc, EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 2);
    REQUIRE(rt->pending_initial(kc) == std::vector<std::string>{"rc"});
    REQUIRE(rt->unhealthy_suppressed() == 0);

    // Drain frees a slot; the STILL-first Unknown re-attempts as a fresh edge and lands.
    drain_all(*rt);
    rt->evaluate_key(kc, EvalReason::Convergence);
    REQUIRE(drain_all(*rt).size() == 1);      // the edge health(false) finally delivered, not lost
    REQUIRE(rt->unhealthy_suppressed() == 0); // still an edge, never a suppression
}

TEST_CASE("Unknown flood guard: two rules on one key each count suppression independently (M1)",
          "[spark][runtime]") {
    // The counter increments PER RULE inside the per-key eval loop, not once per key. A refactor
    // that hoisted the increment outside the loop would silently under-count a multi-rule key
    // (qa Gate-3 SHOULD). Two rules share one spark_key; both go Unknown together.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2", /*present=*/true), true);

    r->file = read_unknown<FileSnapshot>("io");
    // First pass: both rules edge -> two health(false) on the wire, nothing suppressed.
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(drain_all(*rt).size() == 2);
    REQUIRE(rt->unhealthy_suppressed() == 0);

    // Second pass: both rules repeat -> no wire entries, +2 suppressed (one per rule, not one
    // per key).
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty());
    REQUIRE(rt->unhealthy_suppressed() == 2);
}

// --- F5 6b: errored-refresh backstop -----------------------------------------------

TEST_CASE("M1 refresh: a repeat Unknown before errored_refresh_ms elapses stays suppressed (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc); // default errored_refresh_ms = 300'000
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(1'000); // well short of the 300s default
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty());
    REQUIRE(rt->unhealthy_suppressed() == 1);
    REQUIRE(rt->unhealthy_refreshed() == 0);
}

TEST_CASE("M1 refresh: a repeat Unknown past errored_refresh_ms re-emits with the CURRENT "
          "detail (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("eacces");
    rt->evaluate_key(key, EvalReason::Initial); // edge, detail="eacces"
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(300'000); // exactly errored_refresh_ms - the ">=" boundary
    r->file = read_unknown<FileSnapshot>("enodev"); // the reason CHANGED mid-episode
    rt->evaluate_key(key, EvalReason::Event);
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].domain == OutboxDomain::Health);
    REQUIRE_FALSE(got[0].healthy);
    // The refresh re-surfaces the CURRENT reason - unlike a merely-suppressed tick, this is
    // the retired staleness trade (build_entries doc): a changed error is not silently held
    // back until recovery.
    REQUIRE(got[0].health_detail == "enodev");
    REQUIRE(rt->unhealthy_refreshed() == 1);
    REQUIRE(rt->unhealthy_suppressed() == 0);
}

TEST_CASE("M1 refresh: errored_refresh_ms=0 disables refresh - stays edge-only (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.errored_refresh_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(10'000'000); // arbitrarily far past any real cadence
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty()); // still nothing - refresh is OFF
    REQUIRE(rt->unhealthy_suppressed() == 1);
    REQUIRE(rt->unhealthy_refreshed() == 0);
}

TEST_CASE("M1 refresh: suppressed and refreshed partition every committed repeat-Unknown, "
          "keyed off the LAST emission not the original edge (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge @ t=0
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(100'000); // t=100s: < 300s since the edge
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty());
    REQUIRE(rt->unhealthy_suppressed() == 1);

    sc.advance(100'000); // t=200s: still < 300s since the edge
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty());
    REQUIRE(rt->unhealthy_suppressed() == 2);

    sc.advance(150'000); // t=350s: >= 300s since the edge -> refresh
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).size() == 1);
    REQUIRE(rt->unhealthy_refreshed() == 1);
    REQUIRE(rt->unhealthy_suppressed() == 2); // unchanged by the refresh

    sc.advance(50'000); // t=400s: only 50s since the REFRESH (not 400s since the edge)
    rt->evaluate_key(key, EvalReason::Event);
    REQUIRE(drain_all(*rt).empty()); // too soon since the LAST emission -> suppressed again
    REQUIRE(rt->unhealthy_suppressed() == 3);
    REQUIRE(rt->unhealthy_refreshed() == 1);
}

TEST_CASE("M1 refresh: two rules sharing one key each refresh independently, per-rule not "
          "per-key (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // both edge
    REQUIRE(drain_all(*rt).size() == 2);

    sc.advance(300'000);
    r->file = read_unknown<FileSnapshot>("io2");
    rt->evaluate_key(key, EvalReason::Event);
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 2); // BOTH refresh, not one per key
    for (const auto& e : got) {
        REQUIRE(e.domain == OutboxDomain::Health);
        REQUIRE(e.health_detail == "io2");
    }
    REQUIRE(rt->unhealthy_refreshed() == 2);
}

TEST_CASE("M1 refresh: rejected at outbox cap is retried, never counted (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto kc = spark_key(file_spec("/c"));
    rt->attach_rule("rc", file_spec("/c"), file_exists_rule("rc"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(kc, EvalReason::Initial); // edge @ t=0
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(300'000); // rc's next Unknown is refresh-due

    // Fill the outbox with two unrelated drifts (r->file must read KNOWN for these).
    r->file = read_known(FileSnapshot{.exists = true});
    rt->attach_rule("r1", file_spec("/x"), file_exists_rule("r1", /*present=*/false), true);
    rt->attach_rule("r2", file_spec("/y"), file_exists_rule("r2", /*present=*/false), true);
    rt->evaluate_key(spark_key(file_spec("/x")), EvalReason::Initial);
    rt->evaluate_key(spark_key(file_spec("/y")), EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 2);

    // rc's refresh is due but the outbox is full: rejected, nothing commits, not counted.
    r->file = read_unknown<FileSnapshot>("io2");
    rt->evaluate_key(kc, EvalReason::Convergence);
    REQUIRE(rt->outbox_size() == 2);
    REQUIRE(rt->unhealthy_refreshed() == 0);
    REQUIRE(rt->unhealthy_suppressed() == 0); // not suppressed either - it will retry, not lose

    // Free a slot; the STILL-due refresh re-attempts and lands (last_unhealthy_emit was never
    // advanced by the rejected attempt, so it is STILL past the interval).
    drain_all(*rt);
    rt->evaluate_key(kc, EvalReason::Convergence);
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].health_detail == "io2");
    REQUIRE(rt->unhealthy_refreshed() == 1);
}

TEST_CASE("M1 refresh: recovery after a refresh still emits guard.healthy and re-arms the "
          "edge (F5 6b)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(300'000);
    rt->evaluate_key(key, EvalReason::Event); // refresh
    REQUIRE(drain_all(*rt).size() == 1);
    REQUIRE(rt->unhealthy_refreshed() == 1);

    r->file = read_known(FileSnapshot{.exists = true}); // recovers
    rt->evaluate_key(key, EvalReason::Event);
    const auto recovered = drain_all(*rt);
    REQUIRE(std::any_of(recovered.begin(), recovered.end(), [](const OutboxEntry& e) {
        return e.domain == OutboxDomain::Health && e.healthy;
    }));

    // A FRESH errored episode re-arms the edge immediately (not gated on errored_refresh_ms -
    // the edge is the primary emission and always fires on the false->true transition).
    r->file = read_unknown<FileSnapshot>("io3");
    rt->evaluate_key(key, EvalReason::Event);
    const auto got = drain_all(*rt);
    REQUIRE(got.size() == 1);
    REQUIRE(got[0].health_detail == "io3");
    REQUIRE(rt->unhealthy_refreshed() == 1); // unchanged - that was an edge, not a refresh
    REQUIRE(rt->unhealthy_suppressed() == 0);
}

// --- F5 6c: priority-lane demotion -------------------------------------------------

TEST_CASE("M1 demotion: K consecutive committed Convergence-reason Unknown sweeps demote a "
          "still-pending rule off the priority lane (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 3;
    cfg.pending_demote_ms = 0; // isolate the sweep-count arm
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    r->file = read_unknown<FileSnapshot>("io");

    for (int i = 0; i < 2; ++i)
        rt->evaluate_key(key, EvalReason::Convergence); // sweeps 1 (edge) + 2
    REQUIRE(rt->pending_demoted_for_test(key).empty());
    REQUIRE(rt->priority_demoted() == 0);
    const auto before = rt->keys_with_pending_initial();
    REQUIRE(std::find(before.begin(), before.end(), key) != before.end());

    rt->evaluate_key(key, EvalReason::Convergence); // sweep 3 -> demote
    REQUIRE(rt->pending_demoted_for_test(key) == std::vector<std::string>{"r1"});
    REQUIRE(rt->priority_demoted() == 1);
    REQUIRE(rt->keys_with_pending_initial().empty()); // off the priority worklist
    REQUIRE_FALSE(rt->pending_initial(key).empty());  // still "never Known" - membership unchanged
}

TEST_CASE("M1 demotion: elapsed time demotes even with sparse sweeps (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 0; // isolate the elapsed-time arm
    cfg.pending_demote_ms = 120'000;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // first_seen @ t=0
    r->file = read_unknown<FileSnapshot>("io");

    rt->evaluate_key(key, EvalReason::Convergence); // t=0: not yet
    REQUIRE(rt->priority_demoted() == 0);

    sc.advance(120'000); // t=120s
    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(rt->priority_demoted() == 1);
    REQUIRE(rt->pending_demoted_for_test(key) == std::vector<std::string>{"r1"});
}

TEST_CASE("M1 demotion: Event-reason evals never advance the sweep counter (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 1; // would demote on the very first COUNTED sweep
    cfg.pending_demote_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    r->file = read_unknown<FileSnapshot>("io");

    for (int i = 0; i < 5; ++i)
        rt->evaluate_key(key, EvalReason::Event); // never Convergence
    REQUIRE(rt->priority_demoted() == 0);
    REQUIRE(rt->pending_demoted_for_test(key).empty());

    rt->evaluate_key(key, EvalReason::Convergence); // the FIRST counted sweep
    REQUIRE(rt->priority_demoted() == 1);
}

TEST_CASE("M1 demotion: a Known verdict before K sweeps clears pending_initial normally, "
          "without demoting (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 5;
    cfg.pending_demote_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    r->file = read_unknown<FileSnapshot>("io");

    for (int i = 0; i < 2; ++i)
        rt->evaluate_key(key, EvalReason::Convergence); // sweeps 1+2, well below K=5

    r->file = read_known(FileSnapshot{.exists = true}); // recovers to compliant -> Known
    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(rt->pending_initial(key).empty()); // ordinary erase-on-Known
    REQUIRE(rt->priority_demoted() == 0);
}

TEST_CASE("M1 demotion: a demoted key still converges via its type lane and a later Known "
          "eval erases + emits recovery (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 1;
    cfg.pending_demote_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    r->file = read_unknown<FileSnapshot>("io");

    rt->evaluate_key(key, EvalReason::Convergence); // K=1: demotes on the very first sweep
    REQUIRE(rt->priority_demoted() == 1);
    REQUIRE(rt->keys_with_pending_initial().empty()); // off the priority lane

    // The scheduler's type lane (keys_for_type()) is unfiltered by demotion - drive that
    // same call directly, as guardian_convergence_scheduler.cpp's sweep_lane() would.
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key, EvalReason::Convergence);
    const auto got = drain_all(*rt);
    REQUIRE(std::any_of(got.begin(), got.end(), [](const OutboxEntry& e) {
        return e.domain == OutboxDomain::Health && e.healthy;
    }));
    REQUIRE(rt->pending_initial(key).empty()); // Known -> erased; demotion is moot now
}

TEST_CASE("M1 demotion: re-attaching a rule resets its demotion state (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 1;
    cfg.pending_demote_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    r->file = read_unknown<FileSnapshot>("io");

    rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(rt->priority_demoted() == 1);
    REQUIRE(rt->keys_with_pending_initial().empty());

    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // fresh generation
    const auto after = rt->keys_with_pending_initial();
    REQUIRE(std::find(after.begin(), after.end(), key) != after.end()); // back on the priority lane
    REQUIRE(rt->pending_demoted_for_test(key).empty());
}

TEST_CASE("M1 demotion: pending_demote_sweeps=0 and pending_demote_ms=0 each disable their "
          "arm - never demote-on-first-Unknown (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 0;
    cfg.pending_demote_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    r->file = read_unknown<FileSnapshot>("io");

    for (int i = 0; i < 20; ++i) {
        rt->evaluate_key(key, EvalReason::Convergence);
        sc.advance(1'000'000); // also exercises the elapsed-time arm being off
    }
    REQUIRE(rt->priority_demoted() == 0);
    REQUIRE(rt->pending_demoted_for_test(key).empty());
    const auto still = rt->keys_with_pending_initial();
    REQUIRE(std::find(still.begin(), still.end(), key) != still.end());
}

TEST_CASE("M1 demotion: a mixed demoted/non-demoted pending set on one key keeps the key on "
          "the priority worklist (F5 6c)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 2;
    cfg.pending_demote_ms = 0;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    r->file = read_unknown<FileSnapshot>("io");

    rt->evaluate_key(key, EvalReason::Convergence); // r1 sweep 1
    rt->evaluate_key(key, EvalReason::Convergence); // r1 sweep 2 -> demote
    REQUIRE(rt->pending_demoted_for_test(key) == std::vector<std::string>{"r1"});
    REQUIRE(rt->keys_with_pending_initial().empty()); // sole pending rule demoted -> key off

    // A fresh sibling on the SAME key (the watcher already exists - shared-watcher branch).
    rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    const auto mixed = rt->keys_with_pending_initial();
    REQUIRE(std::find(mixed.begin(), mixed.end(), key) != mixed.end()); // back on the worklist
    REQUIRE(rt->pending_demoted_for_test(key) == std::vector<std::string>{"r1"}); // r2 not demoted
    const auto pend = rt->pending_initial(key);
    REQUIRE(std::find(pend.begin(), pend.end(), "r1") != pend.end()); // still a member
    REQUIRE(std::find(pend.begin(), pend.end(), "r2") != pend.end());

    // Sweeping again advances ONLY r2's counter - r1 is frozen once demoted (guarded by
    // !pit->second.demoted before incrementing).
    rt->evaluate_key(key, EvalReason::Convergence); // r2 sweep 1
    REQUIRE(rt->priority_demoted() == 1);           // still just r1
    rt->evaluate_key(key, EvalReason::Convergence); // r2 sweep 2 -> demote
    REQUIRE(rt->priority_demoted() == 2);
    REQUIRE(rt->keys_with_pending_initial().empty()); // both demoted now -> key fully off
}

// --- #2992: M1 backstops can be permanently starved for the rules they protect ---
//
// Before the fix below, both M1 mitigations (errored-refresh 6b, priority-lane
// demotion 6c) made their commit decisions inside evaluate_key's commit section,
// gated behind the pre-existing `!accepted -> continue` (outbox full) and, for 6c,
// behind `reason == EvalReason::Convergence`. These four cases pin two distinct ways
// that previously left 6c unreachable for exactly the rules it exists to protect:
// (1) a rule whose every pass was rejected at the outbox cap never reached the
// demotion block at all (it sat above the `continue`), so it retried the identical
// read at priority-lane cadence forever; (2) the elapsed-time arm was evaluated only
// inside the Convergence-reason branch, so a key driven by Event-reason evals alone
// never demoted no matter how much time passed. At HEAD, demotion runs on the read
// outcome ahead of the enqueue accept/reject decision (#2992's fix), so both are
// reachable. Each case asserts the STUCK state first (true both before and after the
// fix, proving the scenario is real and that nothing was lost) and the PROGRESS state
// second (red on origin/dev, green after the fix hoists the demotion bookkeeping above
// the accept check and decouples time_due from the Convergence-reason gate).

TEST_CASE("M1 demotion: chronically-full outbox, sweep arm still demotes (#2992 CH-1a)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor
    cfg.pending_demote_sweeps = 3;
    cfg.pending_demote_ms = 0; // isolate the sweep arm under rejection
    auto rt = make_rt_with_clock(r, b, sc, cfg);

    // Fill the outbox with two unrelated drifts so rc's own entries are never NEW keys
    // the cap has room for.
    rt->attach_rule("r1", file_spec("/x"), file_exists_rule("r1", /*present=*/false), true);
    rt->attach_rule("r2", file_spec("/y"), file_exists_rule("r2", /*present=*/false), true);
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(spark_key(file_spec("/x")), EvalReason::Initial);
    rt->evaluate_key(spark_key(file_spec("/y")), EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 2);

    const auto kc = spark_key(file_spec("/c"));
    rt->attach_rule("rc", file_spec("/c"), file_exists_rule("rc", /*present=*/true), true);
    r->file = read_unknown<FileSnapshot>("io");

    const int reads_before = r->reads.load();
    const auto drops_before = rt->outbox_backpressure_drops();

    // Sweeps 1-2: below the sweep_due threshold, still fully stuck.
    for (int i = 0; i < 2; ++i) {
        sc.advance(5'000);
        rt->evaluate_key(kc, EvalReason::Convergence);
    }
    CHECK(rt->outbox_size() == 2);
    CHECK(rt->status_for_rule("rc")->in_unknown == false); // edge still owed - nothing committed
    CHECK(rt->pending_initial(kc) == std::vector<std::string>{"rc"});
    CHECK(rt->unhealthy_suppressed() == 0);
    CHECK(rt->unhealthy_refreshed() == 0);
    CHECK(rt->priority_demoted() == 0); // 2 sweeps < 3, arm not due yet

    // Sweep 3: RED on origin/dev - the rejected-enqueue `continue` sits above the
    // demotion block, so the counter never even advances, let alone crosses 3.
    sc.advance(5'000);
    rt->evaluate_key(kc, EvalReason::Convergence);
    CHECK(rt->priority_demoted() == 1);
    CHECK(rt->pending_demoted_for_test(kc) == std::vector<std::string>{"rc"});
    const auto worklist = rt->keys_with_pending_initial();
    CHECK(std::find(worklist.begin(), worklist.end(), kc) == worklist.end());

    // Sweeps 4-20: no double count, and the outbox/edge state is still untouched.
    for (int i = 0; i < 17; ++i) {
        sc.advance(5'000);
        rt->evaluate_key(kc, EvalReason::Convergence);
    }
    CHECK(rt->priority_demoted() == 1);
    CHECK(rt->outbox_size() == 2);
    CHECK(rt->outbox_backpressure_drops() - drops_before == 20);
    CHECK(r->reads.load() - reads_before == 20);
    CHECK(rt->status_for_rule("rc")->in_unknown == false);
    CHECK(rt->unhealthy_suppressed() == 0);
    CHECK(rt->unhealthy_refreshed() == 0);

    // The edge is not lost: draining frees a slot and the still-first edge lands.
    drain_all(*rt);
    rt->evaluate_key(kc, EvalReason::Convergence);
    const auto edge = drain_all(*rt);
    REQUIRE(edge.size() == 1);
    CHECK(edge[0].domain == OutboxDomain::Health);
    CHECK(edge[0].healthy == false);
    CHECK(edge[0].health_detail == "io");
    CHECK(rt->status_for_rule("rc")->in_unknown == true);
    CHECK(rt->unhealthy_suppressed() == 0);

    // 6b starts post-drain, exactly as it does today.
    sc.advance(300'000);
    rt->evaluate_key(kc, EvalReason::Convergence);
    CHECK(rt->unhealthy_refreshed() == 1);
}

TEST_CASE("M1 demotion: chronically-full outbox, elapsed-time arm still demotes "
          "(#2992 CH-1a-time)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2;       // the floor
    cfg.pending_demote_sweeps = 0; // isolate the elapsed-time arm
    cfg.pending_demote_ms = 120'000;
    auto rt = make_rt_with_clock(r, b, sc, cfg);

    rt->attach_rule("r1", file_spec("/x"), file_exists_rule("r1", /*present=*/false), true);
    rt->attach_rule("r2", file_spec("/y"), file_exists_rule("r2", /*present=*/false), true);
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(spark_key(file_spec("/x")), EvalReason::Initial);
    rt->evaluate_key(spark_key(file_spec("/y")), EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 2);

    const auto kc = spark_key(file_spec("/c"));
    rt->attach_rule("rc", file_spec("/c"), file_exists_rule("rc", /*present=*/true), true);
    r->file = read_unknown<FileSnapshot>("io");

    sc.advance(119'999);
    rt->evaluate_key(kc, EvalReason::Convergence);
    CHECK(rt->outbox_size() == 2);
    CHECK(rt->status_for_rule("rc")->in_unknown == false);
    CHECK(rt->priority_demoted() == 0); // not yet 120s since first_seen

    // now - first_seen == 120'000: RED on origin/dev, same shape as CH-1a - the
    // rejected-enqueue `continue` sits above the demotion block regardless of what
    // gates time_due inside it.
    sc.advance(1);
    rt->evaluate_key(kc, EvalReason::Convergence);
    CHECK(rt->priority_demoted() == 1);
    CHECK(rt->pending_demoted_for_test(kc) == std::vector<std::string>{"rc"});
    const auto worklist = rt->keys_with_pending_initial();
    CHECK(std::find(worklist.begin(), worklist.end(), kc) == worklist.end());

    CHECK(rt->outbox_size() == 2); // still nothing landed on the wire
    CHECK(rt->unhealthy_suppressed() == 0);
    CHECK(rt->unhealthy_refreshed() == 0);
}

TEST_CASE("M1 demotion: Event-only passes still demote on elapsed time (#2992 CH-2)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.pending_demote_sweeps = 0; // isolate the elapsed-time arm
    cfg.pending_demote_ms = 120'000;
    auto rt = make_rt_with_clock(r, b, sc, cfg);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    r->file = read_unknown<FileSnapshot>("io");

    rt->evaluate_key(key, EvalReason::Event); // edge @ t=0, commits normally
    REQUIRE(drain_all(*rt).size() == 1);

    sc.advance(60'000);
    rt->evaluate_key(key, EvalReason::Event); // repeat Unknown, suppressed, commits
    CHECK(rt->unhealthy_suppressed() == 1);
    CHECK(rt->priority_demoted() == 0); // not yet 120s

    // now - first_seen == 120'000: RED on origin/dev - time_due is only ever evaluated
    // inside the `reason == EvalReason::Convergence` branch, so an Event-reason pass
    // never reaches it no matter how much time has elapsed.
    sc.advance(60'000);
    rt->evaluate_key(key, EvalReason::Event);
    CHECK(rt->unhealthy_suppressed() == 2); // Event path's commit semantics unchanged
    CHECK(rt->priority_demoted() == 1);
    CHECK(rt->pending_demoted_for_test(key) == std::vector<std::string>{"r1"});
    CHECK(rt->keys_with_pending_initial().empty());

    // A later Convergence pass does not double-count.
    rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(rt->priority_demoted() == 1);
}

TEST_CASE("M1 demotion: chronically-full outbox + Event-only passes, elapsed-time arm "
          "(#2992 combined)",
          "[spark][runtime]") {
    // Discriminates "moved above the accept check" from "moved out of the Convergence
    // gate": fixing only one half leaves this stuck (the rejected pass never reaches the
    // demotion block at all, so an Event-only reason never even gets a chance to matter).
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2;       // the floor
    cfg.pending_demote_sweeps = 0; // isolate the elapsed-time arm
    cfg.pending_demote_ms = 120'000;
    auto rt = make_rt_with_clock(r, b, sc, cfg);

    rt->attach_rule("r1", file_spec("/x"), file_exists_rule("r1", /*present=*/false), true);
    rt->attach_rule("r2", file_spec("/y"), file_exists_rule("r2", /*present=*/false), true);
    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(spark_key(file_spec("/x")), EvalReason::Initial);
    rt->evaluate_key(spark_key(file_spec("/y")), EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 2);

    const auto kc = spark_key(file_spec("/c"));
    rt->attach_rule("rc", file_spec("/c"), file_exists_rule("rc", /*present=*/true), true);
    r->file = read_unknown<FileSnapshot>("io");

    rt->evaluate_key(kc, EvalReason::Event); // t=0, rejected
    CHECK(rt->outbox_size() == 2);
    CHECK(rt->status_for_rule("rc")->in_unknown == false);
    CHECK(rt->priority_demoted() == 0);

    sc.advance(60'000);
    rt->evaluate_key(kc, EvalReason::Event); // t=60s, rejected
    CHECK(rt->outbox_size() == 2);
    CHECK(rt->status_for_rule("rc")->in_unknown == false);
    CHECK(rt->priority_demoted() == 0);

    // t=120s, rejected: RED on origin/dev under either half of the fix alone.
    sc.advance(60'000);
    rt->evaluate_key(kc, EvalReason::Event);
    CHECK(rt->priority_demoted() == 1);
    CHECK(rt->pending_demoted_for_test(kc) == std::vector<std::string>{"rc"});
    const auto worklist = rt->keys_with_pending_initial();
    CHECK(std::find(worklist.begin(), worklist.end(), kc) == worklist.end());

    CHECK(rt->outbox_size() == 2); // still nothing landed on the wire
    CHECK(rt->status_for_rule("rc")->in_unknown == false);
    CHECK(rt->unhealthy_suppressed() == 0);
    CHECK(rt->unhealthy_refreshed() == 0);
}

// --- F11: flood measurement, production defaults (#2298) --------------------------
//
// These three cases drive the F5 6b/6c mechanisms end-to-end at PRODUCTION DEFAULT
// Config (unlike the 6b/6c tests above, which mostly override pending_demote_sweeps/ms
// to isolate one arm) to establish the wire-flood ceiling the F11 run doc
// (docs/spark-rebuild-baselines/f11-flood-measurement-run.md) reports, replacing the
// stale pre-F5 ~17k/day extrapolation in docs/spark-stage2-guardian-consumer-design.md.
// A test drives cadence by an explicit clock advance per simulated scheduler tick
// (5s priority lane, 60s/600s type lanes) since GuardianConvergenceScheduler itself
// received zero code change from F5 (docs/spark-stage2-guardian-consumer-design.md:283)
// - the real per-lane tick spacing is the scheduler's job, reproduced here by hand.

TEST_CASE("F11 flood: production-default demotion completes in 12 sweeps @ 5s (60s) - "
          "before any refresh could fire (#2298)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc); // production defaults: 12 sweeps, 120s, 300s refresh
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge - never-Known, priority lane
    REQUIRE(drain_all(*rt).size() == 1);

    int sweeps = 0;
    while (rt->priority_demoted() == 0) {
        sc.advance(5'000); // the 5s priority-lane cadence (guardian_convergence_scheduler.hpp:72)
        rt->evaluate_key(key, EvalReason::Convergence);
        REQUIRE(drain_all(*rt).empty()); // pre-demotion: every sweep suppressed, none refresh
        ++sweeps;
    }
    CHECK(sweeps == 12); // pending_demote_sweeps default (guardian_spark_runtime.hpp:178)
    CHECK(rt->unhealthy_suppressed() == 12);
    CHECK(rt->unhealthy_refreshed() == 0); // demotion (60s) completes well inside the 300s floor
}

TEST_CASE("F11 flood: post-demotion 60s-cadence lane (service/registry) refreshes exactly "
          "every errored_refresh_ms, first landing at t=300s (#2298)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge @ t=0
    REQUIRE(drain_all(*rt).size() == 1);

    while (rt->priority_demoted() == 0) { // demote at t=60s, as the prior case establishes
        sc.advance(5'000);
        rt->evaluate_key(key, EvalReason::Convergence);
        drain_all(*rt);
    }
    REQUIRE(rt->priority_demoted() == 1);

    // Now on the 60s type-lane cadence. 14 ticks reaches t=60s+14*60s=900s, spanning
    // three 300s refresh boundaries (t=300s, 600s, 900s) - refreshed is keyed off the
    // LAST emission (the edge at t=0 initially), not re-armed by demotion.
    for (int i = 1; i <= 3; ++i) {
        sc.advance(60'000);
        rt->evaluate_key(key, EvalReason::Convergence);
        drain_all(*rt);
    }
    CHECK(rt->unhealthy_refreshed() == 0); // t=240s: still short of the 300s floor
    sc.advance(60'000); // t=300s: exactly the boundary
    rt->evaluate_key(key, EvalReason::Convergence);
    drain_all(*rt);
    CHECK(rt->unhealthy_refreshed() == 1);
    for (int i = 1; i <= 10; ++i) { // t=360s..900s: two more 300s boundaries at 600s, 900s
        sc.advance(60'000);
        rt->evaluate_key(key, EvalReason::Convergence);
        drain_all(*rt);
    }
    CHECK(rt->unhealthy_refreshed() == 3);
    // Steady-state projection (arithmetic on the measured 300s period, not a fresh
    // 24h loop - 300s divides 86400s evenly): 288 refreshes/day + 1 edge = 289 total
    // guard.unhealthy wire messages/rule/agent/day on this lane - see the F11 run doc.
}

TEST_CASE("F11 flood: post-demotion 600s-cadence lane (file) refreshes on EVERY sweep, "
          "since its cadence already exceeds errored_refresh_ms (#2298)",
          "[spark][runtime]") {
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge @ t=0
    REQUIRE(drain_all(*rt).size() == 1);

    while (rt->priority_demoted() == 0) { // demote at t=60s
        sc.advance(5'000);
        rt->evaluate_key(key, EvalReason::Convergence);
        drain_all(*rt);
    }
    REQUIRE(rt->priority_demoted() == 1);
    REQUIRE(rt->unhealthy_refreshed() == 0);

    // First post-demotion file-lane sweep: t=60s+600s=660s, already >=300s since the
    // t=0 edge - refreshes immediately, no suppression window at all on this lane.
    sc.advance(600'000);
    rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(drain_all(*rt).size() == 1);
    CHECK(rt->unhealthy_refreshed() == 1);
    CHECK(rt->unhealthy_suppressed() == 12); // unchanged since demotion - never suppressed here

    sc.advance(600'000); // t=1260s
    rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(drain_all(*rt).size() == 1);
    CHECK(rt->unhealthy_refreshed() == 2);
    // At EXACT 600s cadence (no scheduler jitter): 144 refreshes/day + 1 edge = 145
    // total wire messages/rule/agent/day on this lane (86400s/600s = 144 sweeps/day,
    // every one refreshes). This is the NOMINAL figure, not the production ceiling -
    // see the next case for the jittered worst-case, and the F11 run doc for both.
}

TEST_CASE("F11 flood: file lane at the scheduler-jitter floor (480s) still refreshes "
          "every sweep - the TRUE production worst-case ceiling is 180/day, not the "
          "144/day no-jitter figure (#2298, adversarial-review finding)",
          "[spark][runtime]") {
    // ConvergenceScheduler::Config defaults file_cadence_ms=600'000, jitter_pct=20
    // (guardian_convergence_scheduler.hpp:69-73); jittered() draws base_ms +
    // uniform(-span, +span) with span = base_ms*jitter_pct/100 = 120'000
    // (guardian_convergence_scheduler.cpp:59-69) - a SYMMETRIC perturbation, not the
    // later-only skew the run doc originally (incorrectly) claimed. The minimum
    // possible single-draw interval is therefore 600'000-120'000=480'000ms: still
    // above the 300s errored_refresh_ms floor, so every such sweep still refreshes,
    // same as the exact-600s case - but at up to 86400/480=180 refreshes/day, not 144.
    // This case proves that boundary empirically rather than asserting the arithmetic.
    SettableClock sc;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt_with_clock(r, b, sc);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_unknown<FileSnapshot>("io");
    rt->evaluate_key(key, EvalReason::Initial); // edge @ t=0
    REQUIRE(drain_all(*rt).size() == 1);

    while (rt->priority_demoted() == 0) { // demote at t=60s
        sc.advance(5'000);
        rt->evaluate_key(key, EvalReason::Convergence);
        drain_all(*rt);
    }
    REQUIRE(rt->priority_demoted() == 1);
    REQUIRE(rt->unhealthy_refreshed() == 0);

    // Three consecutive sweeps at the jitter-floor 480s interval: every one refreshes
    // (480s > 300s), proving jitter cannot suppress a file-lane refresh - it can only
    // make them MORE frequent than the no-jitter 144/day figure, up to 180/day.
    for (std::uint64_t i = 1; i <= 3; ++i) {
        sc.advance(480'000);
        rt->evaluate_key(key, EvalReason::Convergence);
        CHECK(drain_all(*rt).size() == 1);
        CHECK(rt->unhealthy_refreshed() == i);
    }
    CHECK(rt->unhealthy_suppressed() == 12); // unchanged - still never suppressed on this lane
    // Ceiling: 86'400s / 480s = 180 refreshes/day + 1 edge = 181 total wire
    // messages/rule/agent/day - the honest production worst-case, not 144. See the
    // F11 run doc's corrected Claims section.
}

TEST_CASE("on_event after begin_stop commits nothing", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(r->stops.load() == 0);
    rt->begin_stop();
    REQUIRE(rt->stopping());
    CHECK(r->stops.load() == 1); // begin_stop() -> reader_->request_stop(), exactly once
    rt->on_event(SparkEvent{.key = key, .type = SparkType::File});
    REQUIRE(rt->outbox_size() == 0); // stopping -> no commit
}

TEST_CASE("a detached in-flight handler is memory-safe even after the reader ref is dropped",
          "[spark][runtime]") {
    // The runtime OWNS the reader, so keeping the runtime alive (via the handler's
    // captured shared_ptr) keeps the reader alive too. We drop BOTH the test's reader
    // ref and the runtime ref while a handler is mid-read; the detached thread must
    // still finish safely. Under the old borrowed-reference design this destroyed the
    // reader out from under the in-flight read (ASan use-after-free).
    auto reader = std::make_shared<FakeReader>();
    auto backend = std::make_shared<FakeBackend>();
    std::latch reading{1};
    std::latch release{1};
    reader->on_read = [&] {
        reading.count_down();
        release.wait();
    };
    auto rt = std::make_shared<GuardianSparkRuntime>(reader, backend);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    auto handler = GuardianSparkRuntime::make_handler(rt);
    std::thread t([handler, key] { handler(SparkEvent{.key = key, .type = SparkType::File}); });

    reading.wait();  // the pass is inside read(); the runtime (owning the reader) is alive via `handler`
    reader.reset();  // drop the test's reader ref: only the runtime co-owns it now
    rt.reset();      // drop the test's runtime ref: only the detached handler owns it
    release.count_down();
    t.join(); // read finished, verdict committed, reader still alive: no UAF
    SUCCEED();
}

TEST_CASE("two registry rules under one key each read their OWN value_name", "[spark][runtime]") {
    // Rules watching different values under one (hive,key) share ONE spark_key/watcher.
    // The read plan requests both value_names; each rule evaluates against ITS value -
    // reading one snapshot and fanning it to both would give a wrong verdict.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    r->reg_values["A"] = read_known(RegistrySnapshot{.present = true, .value = "1"}); // r1 compliant
    r->reg_values["B"] = read_known(RegistrySnapshot{.present = true, .value = "9"}); // r2 drifts vs "2"
    auto rt = make_rt(r, b);
    const auto key = spark_key(reg_spec("HKLM", "Software\\X"));
    rt->attach_rule("r1", reg_spec("HKLM", "Software\\X"), registry_rule("r1", "A", "1"), true);
    rt->attach_rule("r2", reg_spec("HKLM", "Software\\X"), registry_rule("r2", "B", "2"), true);
    REQUIRE(rt->armed_key_count() == 1); // one shared watcher
    REQUIRE(b->arms.load() == 1);

    rt->evaluate_key(key, EvalReason::Initial);
    auto g = drain_all(*rt);
    REQUIRE(g.size() == 2);
    std::sort(g.begin(), g.end(),
              [](const OutboxEntry& a, const OutboxEntry& c) { return a.rule_id < c.rule_id; });
    REQUIRE(g[0].rule_id == "r1");
    REQUIRE(g[0].drift.compliant); // A == "1"
    REQUIRE(g[1].rule_id == "r2");
    REQUIRE_FALSE(g[1].drift.compliant); // B == "9" != "2"
    REQUIRE(g[1].drift.detected_value == "9");
}

TEST_CASE("two rules watching the SAME registry value dedup the read plan", "[spark][runtime]") {
    // The read plan promises DISTINCT value_names; a rung-5 reader relies on that to
    // avoid redundant OS reads. Two rules on the same value must produce one entry.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    r->reg_values["A"] = read_known(RegistrySnapshot{.present = true, .value = "1"});
    auto rt = make_rt(r, b);
    const auto key = spark_key(reg_spec("HKLM", "Software\\X"));
    rt->attach_rule("r1", reg_spec("HKLM", "Software\\X"), registry_rule("r1", "A", "1"), true);
    rt->attach_rule("r2", reg_spec("HKLM", "Software\\X"), registry_rule("r2", "A", "1"), true);
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(r->last_reg_plan_size.load() == 1); // deduped: value A read once, not twice
    REQUIRE(drain_all(*rt).size() == 2);        // both rules still evaluated
}

TEST_CASE("the file read plan uses the largest hash cap among the key's rules", "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    RuleAssertion small = file_exists_rule("r1"); // file-exists: no hash
    small.kind = AssertionKind::FileHashEquals;
    small.expected_hash = "h";
    small.max_bytes = 100;
    RuleAssertion big = small;
    big.rule_id = "r2";
    big.max_bytes = 5000;
    rt->attach_rule("r1", file_spec("/a"), small, true);
    rt->attach_rule("r2", file_spec("/a"), big, true);
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(r->last_hash_cap.load() == 5000); // hashed once at the largest admitting cap
}

TEST_CASE("a rule that joins mid-read is NOT committed against the stale snapshot",
          "[spark][runtime]") {
    // F2+F4: the pass snapshots its plan+gens before I/O and commits only those. A
    // sibling rule that attaches while the read is in flight is not in the plan, so it
    // is not evaluated against a snapshot that predates it - it stays dirty and the
    // priority lane will run it next. (The old post-read fan-out evaluated it here.)
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    std::latch reading{1};
    std::latch release{1};
    r->on_read = [&] {
        reading.count_down();
        release.wait();
    };
    std::thread t([&] { rt->evaluate_key(key, EvalReason::Initial); });
    reading.wait(); // r1's read is in flight; the plan was snapshotted with only r1

    rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); // joins mid-read
    release.count_down();
    t.join();

    // r1 was in the plan -> committed + cleared; r2 joined after -> still pending.
    REQUIRE(rt->pending_initial(key) == std::vector<std::string>{"r2"});
    const auto g = drain_all(*rt);
    REQUIRE(g.size() == 1); // only r1's verdict, not r2's
    REQUIRE(g[0].rule_id == "r1");
}

TEST_CASE("Unknown->Known recovery emits guard.healthy even when the verdict is Silent",
          "[spark][runtime]") {
    // The systemd worst case: emit_compliant_edge=false, so a recovery to steady
    // compliant is a Silent verdict. Without a health-recovery emit the health stream
    // would stay unhealthy forever. Assert guard.healthy IS emitted on recovery.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(svc_spec("nginx"));
    rt->attach_rule("s1", svc_spec("nginx"), svc_running_rule("s1"), /*emit_compliant_edge=*/false);

    r->svc = read_known(ServiceRunState::Running);
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(rt->outbox_size() == 0); // systemd compliant edge is Silent

    r->svc = read_unknown<ServiceRunState>("scm timeout");
    rt->evaluate_key(key, EvalReason::Event);
    auto g = drain_all(*rt);
    REQUIRE(g.size() == 1);
    REQUIRE(g[0].domain == OutboxDomain::Health);
    REQUIRE_FALSE(g[0].healthy);

    r->svc = read_known(ServiceRunState::Running); // recovery to steady compliant
    rt->evaluate_key(key, EvalReason::Convergence);
    g = drain_all(*rt);
    REQUIRE(g.size() == 1);
    REQUIRE(g[0].domain == OutboxDomain::Health);
    REQUIRE(g[0].healthy); // the recovery signal that was previously never sent
}

TEST_CASE("recovery to a drifted state emits BOTH guard.healthy and the drift verdict",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("f1", file_spec("/a"), file_exists_rule("f1", /*present=*/true), true);

    r->file = read_unknown<FileSnapshot>("io"); // errored
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(drain_all(*rt).size() == 1); // health(false)

    r->file = read_known(FileSnapshot{.exists = false}); // recovery, but now drifted
    rt->evaluate_key(key, EvalReason::Event);
    const auto g = drain_all(*rt);
    REQUIRE(g.size() == 2); // health(true) + the drift, landed atomically
    REQUIRE(g[0].domain == OutboxDomain::Health);
    REQUIRE(g[0].healthy);
    REQUIRE(g[1].domain == OutboxDomain::Compliance);
    REQUIRE_FALSE(g[1].drift.compliant);
}

TEST_CASE("#4606 criterion-10: a two-entry build_entries pass stages two timing records "
          "sharing one detect timestamp with distinct event_ids",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("f1", file_spec("/a"), file_exists_rule("f1", /*present=*/true), true);

    r->file = read_unknown<FileSnapshot>("io"); // errored
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(drain_all(*rt).size() == 1); // health(false)

    r->file = read_known(FileSnapshot{.exists = false}); // recovery, but now drifted
    const auto mono_before_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                    std::chrono::steady_clock::now().time_since_epoch())
                                    .count();
    rt->evaluate_key(key, EvalReason::Event);
    const auto mono_after_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                   std::chrono::steady_clock::now().time_since_epoch())
                                   .count();
    REQUIRE(drain_all(*rt).size() == 2); // health(true) + the drift, landed atomically

    const auto timings = rt->last_eval_timings_for_test();
    REQUIRE(timings.size() == 2);
    // Both stamps are REAL steady_clock reads (the injected make_rt clock is a small synthetic
    // time_point that would fall outside this bracket), taken inside the evaluate_key call.
    for (const auto& t : timings) {
        CHECK(t.detect_mono_ns >= mono_before_ns);
        CHECK(t.detect_mono_ns <= t.fire_mono_ns);
        CHECK(t.fire_mono_ns <= mono_after_ns);
    }
    CHECK(timings[0].detect_wall_ns == timings[1].detect_wall_ns);
    CHECK(timings[0].detect_mono_ns == timings[1].detect_mono_ns);
    CHECK(timings[0].detect_wall_ns != 0);
    CHECK(timings[0].event_id != timings[1].event_id);
    CHECK(timings[0].accepted);
    CHECK(timings[1].accepted);
    CHECK(timings[0].fire_wall_ns == timings[1].fire_wall_ns); // one backfill pass, same instant
    // T_fire is the measurement itself: an ACCEPTED record's fire_* must actually be populated
    // (not left at the -1 "never fired" sentinel) and must not precede its own detect stamp.
    // The mono pair uses steady_clock so the ordering check is immune to a wall-clock step.
    CHECK(timings[0].fire_wall_ns != -1);
    CHECK(timings[0].fire_mono_ns != -1);
    CHECK(timings[1].fire_mono_ns != -1);
    CHECK(timings[0].fire_mono_ns >= timings[0].detect_mono_ns);
    CHECK(timings[1].fire_mono_ns >= timings[1].detect_mono_ns);
    CHECK_FALSE(timings[0].trigger.has_value()); // evaluate_key called directly, no trigger arg
    CHECK_FALSE(timings[1].trigger.has_value());
}

TEST_CASE("#4606 criterion-10: a failure while staging timing records never drops the event",
          "[spark][runtime]") {
    // The timing bookkeeping runs BEFORE the real enqueue inside evaluate_key. It must be
    // best-effort: if it cannot allocate, the pass loses its timing lines, never its outbox entry
    // (and never throws out of evaluate_key, which would also skip the drain-worker wake).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("f1", file_spec("/a"), file_exists_rule("f1", /*present=*/true), true);

    rt->fail_timing_stage_at_for_test(0); // fail on the very first record
    r->file = read_unknown<FileSnapshot>("io"); // errored -> one health entry
    REQUIRE_NOTHROW(rt->evaluate_key(key, EvalReason::Initial));
    CHECK(drain_all(*rt).size() == 1);                // the event was still enqueued
    CHECK(rt->last_eval_timings_for_test().empty());  // only the timing was dropped

    // With the seam off the same pass shape stages its timing again, so the empty result above
    // was the seam, not a broken accessor.
    rt->fail_timing_stage_at_for_test(-1);
    r->file = read_known(FileSnapshot{.exists = false}); // recovery, but now drifted
    rt->evaluate_key(key, EvalReason::Event);
    CHECK(drain_all(*rt).size() == 2);
    CHECK(rt->last_eval_timings_for_test().size() == 2);
}

TEST_CASE("#4606 criterion-10: a failure part-way through a rule's batch drops that whole batch's "
          "timing but never an event",
          "[spark][runtime]") {
    // One rule, two entries in one pass (recovery + drift). Failing on the SECOND record means the
    // first was already staged when the handler runs, so this is the case where the handler's
    // tail erase has something to erase: leaving the half-staged record would report a batch whose
    // second entry has no timing.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("f1", file_spec("/a"), file_exists_rule("f1", /*present=*/true), true);
    r->file = read_unknown<FileSnapshot>("io"); // errored
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(drain_all(*rt).size() == 1);

    rt->fail_timing_stage_at_for_test(1);
    r->file = read_known(FileSnapshot{.exists = false}); // recovery, but now drifted -> 2 entries
    REQUIRE_NOTHROW(rt->evaluate_key(key, EvalReason::Event));
    CHECK(drain_all(*rt).size() == 2);                // both events enqueued
    CHECK(rt->last_eval_timings_for_test().empty());  // the half-staged record was erased too
}

TEST_CASE("#4606 criterion-10: a staging failure for one rule keeps the timing of the rules before "
          "AND after it in the same pass",
          "[spark][runtime]") {
    // Three rules on one key each emit one entry in one pass. The seam is one-shot and fails the
    // second record: that rule's timing is dropped, the earlier rule's already-staged record
    // survives, and the LATER rule stages normally (a seam that re-fired after the erase would leave
    // only one record). All three events are still enqueued.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2", /*present=*/true), true);
    rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3", /*present=*/true), true);

    rt->fail_timing_stage_at_for_test(1);
    r->file = read_unknown<FileSnapshot>("io"); // all rules edge -> three health entries
    REQUIRE_NOTHROW(rt->evaluate_key(key, EvalReason::Initial));
    CHECK(drain_all(*rt).size() == 3);                   // every event enqueued
    CHECK(rt->last_eval_timings_for_test().size() == 2); // exactly the failing rule's timing dropped
}

TEST_CASE("#4606 criterion-10: a failure in the timing reserve() never drops the event",
          "[spark][runtime]") {
    // The reserve() runs before the registry commit. Its guard is a swallowed catch, so a failure
    // there must leave the pass enqueuing and still staging timing (the loop re-allocates on its
    // own); without the guard the exception would escape evaluate_key before any of that.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("f1", file_spec("/a"), file_exists_rule("f1", /*present=*/true), true);

    rt->fail_next_timing_reserve_for_test();
    r->file = read_unknown<FileSnapshot>("io"); // errored -> one health entry
    REQUIRE_NOTHROW(rt->evaluate_key(key, EvalReason::Initial));
    CHECK(drain_all(*rt).size() == 1);                   // the event was enqueued
    CHECK(rt->last_eval_timings_for_test().size() == 1); // and timing still staged (reserve is a hint)
}

TEST_CASE("#4606 criterion-10: format_eval_timing_line field order + absent-trigger sentinel "
          "contract (pure formatter, no runtime)",
          "[spark][runtime]") {
    EvalTimingRecord r;
    r.event_id = "evt-1";
    r.domain = OutboxDomain::Compliance;
    r.detect_wall_ns = 100;
    r.detect_mono_ns = 200;
    r.accepted = true;
    r.fire_wall_ns = 300;
    r.fire_mono_ns = 400;
    // trigger left absent (std::nullopt by default)

    const auto line_absent = format_eval_timing_line(r);
    // The exact line pins FIELD ORDER, which the substring checks below cannot: the header calls
    // it the parseable-log-line contract the benchmark tooling regexes against.
    CHECK(line_absent ==
          "Guardian T_detect event_id=evt-1 domain=compliance detect_wall_ns=100 "
          "detect_mono_ns=200 accepted=1 fire_wall_ns=300 fire_mono_ns=400 trigger_present=0 "
          "mechanism_wall_ns=-1 handler_wall_ns=-1 handler_mono_ns=-1 seq=-1");
    CHECK(line_absent.find("event_id=evt-1") != std::string::npos);
    CHECK(line_absent.find("domain=compliance") != std::string::npos);
    CHECK(line_absent.find("detect_wall_ns=100") != std::string::npos);
    CHECK(line_absent.find("detect_mono_ns=200") != std::string::npos);
    CHECK(line_absent.find("accepted=1") != std::string::npos);
    CHECK(line_absent.find("fire_wall_ns=300") != std::string::npos);
    CHECK(line_absent.find("fire_mono_ns=400") != std::string::npos);
    CHECK(line_absent.find("trigger_present=0") != std::string::npos);
    CHECK(line_absent.find("mechanism_wall_ns=-1") != std::string::npos);
    CHECK(line_absent.find("handler_wall_ns=-1") != std::string::npos);
    CHECK(line_absent.find("handler_mono_ns=-1") != std::string::npos);
    CHECK(line_absent.find("seq=-1") != std::string::npos);
    // "absent" must never render as a fabricated zero a benchmark parser could mistake
    // for "observed, zero-latency".
    CHECK(line_absent.find("mechanism_wall_ns=0") == std::string::npos);
    CHECK(line_absent.find("handler_wall_ns=0") == std::string::npos);
    CHECK(line_absent.find("handler_mono_ns=0") == std::string::npos);
    CHECK(line_absent.find("seq=0") == std::string::npos);

    EvalTrigger trig;
    trig.mechanism_wall_ns = 10;
    trig.handler_wall_ns = 20;
    trig.handler_mono_ns = 30;
    trig.seq = 7;
    r.trigger = trig;
    r.accepted = false;
    r.fire_wall_ns = -1;
    r.fire_mono_ns = -1;

    const auto line_present = format_eval_timing_line(r);
    CHECK(line_present ==
          "Guardian T_detect event_id=evt-1 domain=compliance detect_wall_ns=100 "
          "detect_mono_ns=200 accepted=0 fire_wall_ns=-1 fire_mono_ns=-1 trigger_present=1 "
          "mechanism_wall_ns=10 handler_wall_ns=20 handler_mono_ns=30 seq=7");
    CHECK(line_present.find("accepted=0") != std::string::npos);
    CHECK(line_present.find("fire_wall_ns=-1") != std::string::npos);
    CHECK(line_present.find("fire_mono_ns=-1") != std::string::npos);
    // A record never touched by the backfill (rejected enqueue) must default to the
    // sentinel, not to a fabricated 0.
    CHECK(EvalTimingRecord{}.fire_wall_ns == -1);
    CHECK(EvalTimingRecord{}.fire_mono_ns == -1);
    CHECK(line_present.find("trigger_present=1") != std::string::npos);
    CHECK(line_present.find("mechanism_wall_ns=10") != std::string::npos);
    CHECK(line_present.find("handler_wall_ns=20") != std::string::npos);
    CHECK(line_present.find("handler_mono_ns=30") != std::string::npos);
    CHECK(line_present.find("seq=7") != std::string::npos);
}

TEST_CASE("#4606 criterion-10: format_send_timing_line field order (pure formatter)",
          "[spark][runtime]") {
    SendTimingRecord r;
    r.event_id = "evt-9";
    r.sent = true;
    r.wire_wall_ns = 555;
    // domain left absent: the legacy drift-sink path has no outbox and so no OutboxDomain.
    const auto line = format_send_timing_line(r);
    CHECK(line.find("event_id=evt-9") != std::string::npos);
    CHECK(line.find("domain=legacy") != std::string::npos);
    CHECK(line.find("sent=1") != std::string::npos);
    CHECK(line.find("wire_wall_ns=555") != std::string::npos);
    // event_id stays the first field after the line-name token (correlator parse invariant),
    // and the exact line pins the full field order.
    CHECK(line.find("Guardian T_wire event_id=evt-9") == 0);
    CHECK(line == "Guardian T_wire event_id=evt-9 domain=legacy sent=1 wire_wall_ns=555");

    r.sent = false;
    const auto line2 = format_send_timing_line(r);
    CHECK(line2.find("sent=0") != std::string::npos);

    // Every Spark-outbox domain renders by name, so a Lifecycle journal replay (server answers
    // Redelivered, legitimately no T_server) is distinguishable from a lost Compliance/Health
    // event in the log alone.
    r.domain = OutboxDomain::Lifecycle;
    CHECK(format_send_timing_line(r).find("domain=lifecycle") != std::string::npos);
    r.domain = OutboxDomain::Compliance;
    CHECK(format_send_timing_line(r).find("domain=compliance") != std::string::npos);
    r.domain = OutboxDomain::Health;
    CHECK(format_send_timing_line(r).find("domain=health") != std::string::npos);
    CHECK(format_send_timing_line(r).find("domain=legacy") == std::string::npos);
}

TEST_CASE("#4606 criterion-10: make_outbox_send_timing carries the entry's event_id and domain",
          "[spark][runtime]") {
    // send_guardian_outbox_entry (agent.cpp) builds its T_wire record through this function.
    // AgentImpl is unreachable from a unit test, so this proves the HELPER carries event_id and
    // domain (a hard-coded or dropped domain fails here); that agent.cpp calls it, with the right
    // entry and outcome, is a single call site checked by reading it, not by a test.
    OutboxEntry lifecycle;
    lifecycle.domain = OutboxDomain::Lifecycle;
    lifecycle.event_id = "evt-life";
    const auto rec = make_outbox_send_timing(lifecycle, /*sent=*/true, 777);
    CHECK(rec.event_id == "evt-life");
    REQUIRE(rec.domain.has_value());
    CHECK(*rec.domain == OutboxDomain::Lifecycle);
    CHECK(rec.sent);
    CHECK(rec.wire_wall_ns == 777);
    CHECK(format_send_timing_line(rec) ==
          "Guardian T_wire event_id=evt-life domain=lifecycle sent=1 wire_wall_ns=777");

    OutboxEntry health;
    health.domain = OutboxDomain::Health;
    health.event_id = "evt-health";
    const auto rec2 = make_outbox_send_timing(health, /*sent=*/false, 5);
    REQUIRE(rec2.domain.has_value());
    CHECK(*rec2.domain == OutboxDomain::Health);
    CHECK_FALSE(rec2.sent);
    // A Spark-path record never renders as the legacy marker.
    CHECK(format_send_timing_line(rec2).find("domain=legacy") == std::string::npos);
}

TEST_CASE("#4606 criterion-10: an untrusted event id cannot forge a token or a line in the "
          "agent T_detect/T_wire output",
          "[spark][runtime]") {
    // The event id embeds the operator-authored rule id (any non-empty string is accepted at rule
    // creation), so it reaches these lines unvalidated. A newline would forge a whole physical
    // line and a space or '=' would forge extra key=value tokens that a first-match parser reads.
    const std::string hostile =
        "agent-1-r x=9\nGuardian T_wire event_id=victim domain=health sent=1 wire_wall_ns=1";
    const std::string neutral =
        "agent-1-r_x_9_Guardian_T_wire_event_id_victim_domain_health_sent_1_wire_wall_ns_1";
    auto count = [](const std::string& hay, const std::string& needle) {
        std::size_t n = 0;
        for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1))
            ++n;
        return n;
    };

    EvalTimingRecord e;
    e.event_id = hostile;
    e.domain = OutboxDomain::Compliance;
    const auto detect = format_eval_timing_line(e);
    CHECK(detect.find('\n') == std::string::npos);
    CHECK(detect.rfind("Guardian T_detect event_id=" + neutral + " domain=compliance ", 0) == 0);
    CHECK(count(detect, "event_id=") == 1);
    CHECK(count(detect, " domain=") == 1);
    CHECK(count(detect, "Guardian T_") == 1);

    SendTimingRecord w;
    w.event_id = hostile;
    w.domain = OutboxDomain::Health;
    w.sent = true;
    w.wire_wall_ns = 9;
    const auto wire = format_send_timing_line(w);
    CHECK(wire == "Guardian T_wire event_id=" + neutral + " domain=health sent=1 wire_wall_ns=9");
    CHECK(wire.find('\n') == std::string::npos);
    CHECK(count(wire, "event_id=") == 1);
    CHECK(count(wire, "Guardian T_") == 1);

    // Both lines shorten an over-long id with the SAME function the server's T_server line uses
    // (head, '~', last 24 bytes), so it still joins.
    const std::string longid(yuzu::kGuardianLogIdMaxBytes + 40, 'a');
    e.event_id = longid;
    w.event_id = longid;
    const std::string shortened =
        std::string(yuzu::kGuardianLogIdMaxBytes - yuzu::kGuardianLogIdTailBytes - 1, 'a') + "~" +
        std::string(yuzu::kGuardianLogIdTailBytes, 'a');
    CHECK(shortened.size() == yuzu::kGuardianLogIdMaxBytes);
    CHECK(format_eval_timing_line(e).rfind("Guardian T_detect event_id=" + shortened + " ", 0) == 0);
    CHECK(format_send_timing_line(w).rfind("Guardian T_wire event_id=" + shortened + " ", 0) == 0);

    // The tail (`<wall_ms>-<seq>`) survives, so two events of one very long rule id stay distinct.
    const std::string rule(300, 'r');
    e.event_id = rule + "-1789930557755-101";
    const auto first = format_eval_timing_line(e);
    e.event_id = rule + "-1789930557755-102";
    CHECK(format_eval_timing_line(e) != first);

    // A multi-byte character (here U+2028 LINE SEPARATOR, and a run of lone lead bytes) never
    // reaches the line: every byte outside printable ASCII becomes '_', so the output is ASCII
    // and cannot be split by a Unicode-aware consumer or made invalid UTF-8 by a cut (the exact
    // straddle of the head boundary is pinned in test_log_token.cpp).
    e.event_id = "a\xE2\x80\xA8" "b" + std::string(300, '\xC3');
    for (const char c : format_eval_timing_line(e))
        CHECK(static_cast<unsigned char>(c) < 0x80);
    w.event_id = "a\xE2\x80\xA8" "b";
    CHECK(format_send_timing_line(w) == "Guardian T_wire event_id=a___b domain=health sent=1 wire_wall_ns=9");
}

TEST_CASE("#4606 criterion-10: format_arm_committed_line keeps the #3990 driver's pinned shape and "
          "cannot be forged through the rule id",
          "[spark][runtime]") {
    // Formatter-only: the runtime's own spdlog output is not reliably capturable from a test (it
    // lives in libyuzu_agent_core, see test_log_capture.hpp), so nothing HERE pins that the call
    // sites in guardian_spark_runtime.cpp actually go through log_id_token/log_key_token. That gap
    // is now closed by a real, position-aware lexical scanner instead of "checked by reading" --
    // tests/test_guardian_spark_log_injection_tripwire.py (suite 'docs') fails the moment a NEW
    // spdlog:: call across the Guardian/Spark subsystem prints a rule-id/Spark-key-shaped argument
    // unwrapped, and it also recognises a direct call to format_arm_committed_line() itself as a
    // safe formatter (the wrap happens inside it, confirmed by reading the implementation).
    // A plain id renders byte-for-byte as it did before the id was neutralised: the #3990 driver's
    // T2_RE (docs/spark-rebuild-baselines/fullsync_blackout_diag.py) parses exactly this shape.
    // #4665: fixture-driven (tests/unit/fixtures/spark/arm_committed_line.json) so this assertion
    // and the driver-side lockstep test (tests/test_spark_evidence_format_lockstep.py) share one
    // golden shape instead of two independently hand-spelled literals.
    {
        const std::filesystem::path fixture_path =
            std::filesystem::path{YUZU_TEST_FIXTURE_DIR} / "spark" / "arm_committed_line.json";
        REQUIRE(std::filesystem::exists(fixture_path));
        std::ifstream fixture_file(fixture_path, std::ios::binary);
        const auto fixture = nlohmann::json::parse(fixture_file);
        const auto& in = fixture.at("input");
        const std::string rule_id = in.at("rule_id").get<std::string>();
        const std::string type = in.at("type").get<std::string>();
        const std::string via = in.at("via").get<std::string>();
        CHECK(format_arm_committed_line(rule_id, in.at("epoch").get<std::uint64_t>(),
                                         in.at("incarnation").get<std::uint64_t>(), type.c_str(),
                                         via.c_str(),
                                         in.at("attach_to_commit_ms").get<std::int64_t>()) ==
              fixture.at("expected_line").get<std::string>());
    }

    // The rule id is operator-authored and unvalidated. A newline would forge a whole physical
    // line (here a fake benchmark T_detect line) and a space, '=' or ',' would forge tokens.
    const auto hostile = format_arm_committed_line(
        "x a=b,c\nGuardian T_detect event_id=victim domain=health detect_wall_ns=1", 1, 2, "file",
        "callback-arm", 0);
    CHECK(hostile.find('\n') == std::string::npos);
    CHECK(hostile ==
          "Guardian spark: arm committed for rule "
          "'x_a_b_c_Guardian_T_detect_event_id_victim_domain_health_detect_wall_ns_1' (epoch=1, "
          "incarnation=2, type=file, via=callback-arm, attach_to_commit_ms=0)");

    // Non-ASCII bytes (U+2028, a lone lead byte) never reach the line, and an over-long id is
    // shortened with the same head + '~' + last-24-bytes rule as the T_* lines.
    for (const char c : format_arm_committed_line("a\xE2\x80\xA8" "b\xC3", 1, 2, "file", "x", 0))
        CHECK(static_cast<unsigned char>(c) < 0x80);
    const std::string longid(yuzu::kGuardianLogIdMaxBytes + 40, 'a');
    const std::string shortened =
        std::string(yuzu::kGuardianLogIdMaxBytes - yuzu::kGuardianLogIdTailBytes - 1, 'a') + "~" +
        std::string(yuzu::kGuardianLogIdTailBytes, 'a');
    CHECK(format_arm_committed_line(longid, 1, 2, "file", "x", 0)
              .rfind("Guardian spark: arm committed for rule '" + shortened + "' (epoch=1,",
                     0) == 0);

    // std::format on a null const char* is undefined; a null type or via prints as "unknown",
    // which still fits the driver's T2_RE token class ([\w-]+).
    CHECK(format_arm_committed_line("r1", 1, 2, nullptr, nullptr, 3) ==
          "Guardian spark: arm committed for rule 'r1' (epoch=1, incarnation=2, type=unknown, "
          "via=unknown, attach_to_commit_ms=3)");
}

TEST_CASE("event ids fold in the agent id + are distinct per observation", "[spark][runtime]") {
    // Within one runtime, two observations of the same rule get distinct ids (seq);
    // two agents get distinct id prefixes - so the server's event_id PK never drops a
    // legitimate observation as a duplicate.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->set_agent_id_provider([] { return std::string{"agentA"}; });
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key, EvalReason::Initial); // compliant edge
    const auto e1 = drain_all(*rt);
    r->file = read_known(FileSnapshot{.exists = false});
    rt->evaluate_key(key, EvalReason::Event); // drift
    const auto e2 = drain_all(*rt);
    REQUIRE(e1.size() == 1);
    REQUIRE(e2.size() == 1);
    REQUIRE(e1[0].event_id != e2[0].event_id);        // distinct observations
    REQUIRE(e1[0].event_id.rfind("agentA-", 0) == 0); // agent-id folded in
    REQUIRE(e1[0].enqueued_ns > 0);                   // wall-clock timestamp, not steady epoch

    // A second agent with a different id yields a different prefix for the same rule.
    auto rt2 = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    rt2->set_agent_id_provider([] { return std::string{"agentB"}; });
    rt2->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt2->evaluate_key(key, EvalReason::Initial);
    const auto eB = drain_all(*rt2);
    REQUIRE(eB.size() == 1);
    REQUIRE(eB[0].event_id.rfind("agentB-", 0) == 0);
    REQUIRE(eB[0].event_id != e1[0].event_id); // cross-agent distinct
}

TEST_CASE("the agent-id provider is invoked before the read, not on the detached path",
          "[spark][runtime]") {
    // F3b: clock + agent-id provider are snapshotted at pass start, so neither is
    // called after the (possibly blocking) read - a provider borrowing agent state
    // would UAF if shutdown destroyed it mid-read. Gate the read and assert the
    // provider has already run by the time the read is in flight.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    std::atomic<int> provider_calls{0};
    rt->set_agent_id_provider([&] {
        provider_calls.fetch_add(1);
        return std::string{"a"};
    });
    const auto key = spark_key(file_spec("/a"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    // attach_rule itself calls the provider once too (its Lifecycle "armed"
    // audit entry, rung 7 - synchronous on the caller's thread, never on the
    // detached-post-read path, so this call is fine). Check the DELTA from here
    // rather than an absolute count, so this stays robust to other legitimate
    // synchronous provider calls: the invariant under test is specifically that
    // evaluate_key's read-thread calls it once, before the blocking read.
    const int before_read = provider_calls.load();

    std::latch reading{1};
    std::latch release{1};
    r->on_read = [&] {
        reading.count_down();
        release.wait();
    };
    std::thread t([&] { rt->evaluate_key(key, EvalReason::Initial); });
    reading.wait();
    REQUIRE(provider_calls.load() == before_read + 1); // snapshotted BEFORE the read
    release.count_down();
    t.join();
}

TEST_CASE("a per-boot nonce disambiguates event ids across runtime instances", "[spark][runtime]") {
    // Two runtimes with the SAME agent id (i.e. a restart) still mint different ids
    // for the same rule + observation, because each has its own random boot nonce -
    // so a restart cannot reproduce a prior id and have the server's PK drop it.
    const auto make_id = [] {
        auto r = std::make_shared<FakeReader>();
        auto b = std::make_shared<FakeBackend>();
        auto rt = make_rt(r, b);
        rt->set_agent_id_provider([] { return std::string{"agentA"}; });
        const auto key = spark_key(file_spec("/a"));
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        rt->evaluate_key(key, EvalReason::Initial);
        return drain_all(*rt).at(0).event_id;
    };
    REQUIRE(make_id() != make_id());
}

TEST_CASE("concurrent attach/detach/evaluate/drain do not race (TSan checkpoint)",
          "[spark][runtime][tsan]") {
    auto r = std::make_shared<FakeReader>(); // `file` is not rewritten during this test
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const std::vector<std::string> paths{"/a", "/b", "/c", "/d"};
    std::vector<std::string> keys;
    for (const auto& p : paths) keys.push_back(spark_key(file_spec(p)));

    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    constexpr int kIters = 400;

    // Churners: attach/detach many rules across the shared keys.
    for (int t = 0; t < 3; ++t) {
        threads.emplace_back([&, t] {
            while (!go.load()) {}
            for (int i = 0; i < kIters; ++i) {
                const std::string rid = "r" + std::to_string(t) + "_" + std::to_string(i % 8);
                const auto& p = paths[(t + i) % paths.size()];
                if (i % 3 == 0)
                    rt->detach_rule(rid);
                else
                    (void)rt->attach_rule(rid, file_spec(p), file_exists_rule(rid), true);
            }
        });
    }
    // Evaluators: hammer evaluate_key on every key.
    for (int t = 0; t < 3; ++t) {
        threads.emplace_back([&, t] {
            while (!go.load()) {}
            for (int i = 0; i < kIters; ++i)
                rt->evaluate_key(keys[(t + i) % keys.size()],
                                 i % 2 ? EvalReason::Event : EvalReason::Convergence);
        });
    }
    // Drainer: continuously drains.
    threads.emplace_back([&] {
        while (!go.load()) {}
        for (int i = 0; i < kIters; ++i) drain_all(*rt);
    });
    // Reader: the #4606 test accessor copies the last staged batch under its leaf mutex while the
    // evaluators move-assign into it. It keeps reading until every writer has finished, so it
    // overlaps the writers (a fixed iteration count can finish before the first writer takes the
    // lock); writer-vs-writer is exercised by the evaluators themselves.
    std::atomic<bool> writers_done{false};
    std::thread reader([&] {
        while (!go.load()) {}
        std::size_t seen = 0;
        while (!writers_done.load()) seen += rt->last_eval_timings_for_test().size();
        (void)seen;
    });

    go.store(true);
    for (auto& th : threads) th.join();
    writers_done.store(true);
    reader.join();
    rt->begin_stop();
    SUCCEED(); // no crash / no TSan report is the assertion
}

TEST_CASE("concurrent attach/detach/evaluate/drain do not race when the backend and the "
          "send callback BLOCK (TSan checkpoint, #3848)",
          "[spark][runtime][liveness][tsan][tsan-heavy]") {
    // WHY THIS EXISTS. The three committed TSan checkpoints - including the one directly
    // above - all run against an INSTANTANEOUS FakeBackend: nothing blocks in arm, in
    // disarm, or in the send callback. Race-freedom is therefore proven only for a
    // backend that never blocks, which is the one backend production does not have
    // (a real arm is an OS watch registration behind a mechanism's own lock). This case
    // re-runs the same churn shape with every one of those three call sites able to park.
    //
    // WHAT A FAILURE MEANS, stated precisely because it changed during design. On this
    // tree the census below is a NO-REGRESSION check, not a leak detector: attach_rule's
    // worker already self-disarms a late arm success via its `still_wanted` re-check
    // (guardian_spark_runtime.cpp), so a leaked subscription is not reachable today
    // whatever this test does. What a surplus WOULD mean is that the self-disarm contract
    // has been broken - which is exactly the regression a rewrite of that worker lambda
    // could introduce. Recorded as a finding, never dismissed as a test bug.
    //
    // NOT RUN BY ANY PR OR PUSH CI LEG. `[tsan-heavy]` is filtered out whenever
    // b_sanitize == none (tests/meson.build), and the nightly TSan job runs against main,
    // not dev. Its evidence is a LOCAL TSan build - docs/spark-flip-gate.md says so.
    using yuzu::test::spin_until;

    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();

    GuardianSparkRuntime::Config cfg;
    // Short enough that a long backend hold reliably overruns it (the late-success path
    // is the point), long enough that an ORDINARY one-pulse park never does. The gap
    // between the two is what keeps the rejection assertion below meaningful: a short
    // park that spuriously timed out would leave its executor ticket held and make the
    // NEXT op on that key an AlreadyRunning rejection, which is indistinguishable from a
    // real dropped disarm.
    cfg.backend_op_deadline = std::chrono::milliseconds{60};
    auto rt = make_rt(r, b, cfg);

    // ── the three gates ──
    // Arms park on every call, and every 8th park is a LONG hold (300 releaser pulses,
    // ~300 ms against a 60 ms deadline) so the submitter genuinely observes
    // IoFailure::Timeout and the late-arm-success path runs for real.
    b->arm_park.park_every = 1;
    b->arm_park.long_every = 8;
    b->arm_park.long_hold_pulses = 300;
    // Disarms park SHORT ONLY. A long-held disarm would still hold its (class, key)
    // executor ticket when attach_rule's prior-generation disarm timed out, and the arm
    // that immediately follows it inside the same attach_rule call would be refused
    // AlreadyRunning - a self-inflicted rejection the census cannot tell from a real one.
    b->disarm_park.park_every = 1;
    b->disarm_park.long_every = 0;
    // The send callback runs with outbox_mu_ RELEASED but drain_mu_ HELD, and
    // evaluate_key never takes drain_mu_, so a parked send stalls only the drainer.
    BlockingGate send_park;
    send_park.park_every = 4;

    // ── per-lane fixtures: one IoClass per churner, disjoint keys and rule ids ──
    constexpr int kLanes = 3;
    constexpr int kKeysPerLane = 3;
    constexpr int kRidsPerLane = 8;
    constexpr int kIters = 400;
    const auto spec_for = [](int lane, int k) -> SparkSpec {
        switch (lane) {
        case 0: return file_spec("/p3848_" + std::to_string(k));
        case 1: return reg_spec("HKLM", "K3848_" + std::to_string(k));
        default: return svc_spec("svc3848_" + std::to_string(k));
        }
    };
    const auto rule_for = [](int lane, const std::string& rid) -> RuleAssertion {
        switch (lane) {
        case 0: return file_exists_rule(rid);
        case 1: return registry_rule(rid, "V", "v");
        default: return svc_running_rule(rid);
        }
    };
    std::vector<std::string> all_keys;
    for (int lane = 0; lane < kLanes; ++lane)
        for (int k = 0; k < kKeysPerLane; ++k)
            all_keys.push_back(spark_key(spec_for(lane, k)));

    // ── shared state ──
    std::atomic<bool> go{false};
    std::atomic<bool> churn_done{false};
    std::atomic<bool> releaser_stop{false};
    std::atomic<std::uint64_t> evals{0};
    std::atomic<std::uint64_t> drains{0};
    std::atomic<std::uint64_t> sends{0};
    std::atomic<std::uint64_t> attach_ok{0};
    std::atomic<std::uint64_t> attach_err{0};
    std::atomic<std::uint64_t> lane_spin_trips{0}; ///< harness bug detector, asserted zero
    // Each churner's EXCLUSIVE view of what it left attached. Written only by its owner,
    // read by the main thread after every churner has joined.
    std::array<std::map<std::string, std::string>, kLanes> live; // rid -> key
    // rids whose MOST RECENT op was an attach that returned "arm timed out" (rid -> key). The
    // runtime retains such a claim as a wedge and ADOPTS its late success if the rule is still
    // wanted and no live sibling owns the key (guardian_spark_runtime.cpp, CommitPath::
    // CallbackAdopt), so after quiescence the rid may or may not be attached. Neither answer is
    // a defect, and a churner cannot know which it will get (it depends on whether a sibling
    // claim is live on the key when the late success lands), so these are the ONLY rids the
    // accounting below does not pin to one answer (#5338).
    std::array<std::map<std::string, std::string>, kLanes> maybe_adopted;

    std::vector<std::thread> workers;
    std::thread releaser;

    // ONE idempotent shutdown sequence, used by BOTH the normal path and the RAII guard
    // below - a Catch2 REQUIRE failure mid-test still has to unwind through live, parked
    // threads safely, and two similar-but-drifting sequences is how that stops working.
    std::once_flag stopped_once;
    const auto stop_everything = [&] {
        std::call_once(stopped_once, [&] {
            churn_done.store(true);
            go.store(true); // never leave a worker spinning on a start flag that never sets
            // GATES OPEN BEFORE ANY JOIN. A worker parked in a gate cannot be joined, and
            // the releaser is about to stop pulsing.
            b->arm_park.open();
            b->disarm_park.open();
            send_park.open();
            releaser_stop.store(true);
            if (releaser.joinable())
                releaser.join();
            for (auto& w : workers)
                if (w.joinable())
                    w.join();
            // Executor workers are DETACHED, so joining our own threads says nothing
            // about them. Wait for the last one to exit before anything they touch dies.
            (void)spin_until([&] { return rt->active_backend_op_workers() == 0; },
                             std::chrono::seconds{30});
        });
    };
    struct Cleanup {
        const std::function<void()>& fn;
        ~Cleanup() { fn(); }
    };
    const std::function<void()> cleanup_fn = stop_everything;
    Cleanup cleanup{cleanup_fn}; // declared AFTER workers/releaser/gates -> runs BEFORE them

    // ── releaser: the only thing that ever un-parks a gate during the soak ──
    releaser = std::thread([&] {
        while (!releaser_stop.load()) {
            b->arm_park.pulse();
            b->disarm_park.pulse();
            send_park.pulse();
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
    });

    // ── churners: one IoClass lane each ──
    for (int lane = 0; lane < kLanes; ++lane) {
        workers.emplace_back([&, lane] {
            while (!go.load()) {
            }
            for (int i = 0; i < kIters; ++i) {
                const int j = i % kRidsPerLane;
                const std::string rid =
                    "r" + std::to_string(lane) + "_" + std::to_string(j);
                // A rid MIGRATES across keys over time, so a re-attach hits attach_rule's
                // prior-generation teardown (detach_rule_locked + an off-lock disarm)
                // before its own arm - the path a same-rid re-attach actually takes.
                const int k = ((i / kRidsPerLane) + j) % kKeysPerLane;
                if (i % 3 == 0) {
                    rt->detach_rule(rid);
                    live[static_cast<std::size_t>(lane)].erase(rid);
                    maybe_adopted[static_cast<std::size_t>(lane)].erase(rid);
                } else {
                    const auto spec = spec_for(lane, k);
                    auto res = rt->attach_rule(rid, spec, rule_for(lane, rid), true);
                    if (res) {
                        attach_ok.fetch_add(1);
                        live[static_cast<std::size_t>(lane)][rid] = spark_key(spec);
                        maybe_adopted[static_cast<std::size_t>(lane)].erase(rid);
                    } else {
                        attach_err.fetch_add(1);
                        // attach_rule ALWAYS tears the prior generation down first
                        // (detach_rule_locked runs in its phase 1, before the arm), so a
                        // failed attach leaves this rid NOT attached - never still
                        // attached to whatever it had before. The one exception is a
                        // TIMEOUT: the claim is retained as a wedge and its late success can
                        // still be adopted, so that rid is neither live nor known-absent.
                        live[static_cast<std::size_t>(lane)].erase(rid);
                        if (res.error() == "arm timed out")
                            maybe_adopted[static_cast<std::size_t>(lane)][rid] = spark_key(spec);
                        else
                            maybe_adopted[static_cast<std::size_t>(lane)].erase(rid);
                    }
                }
                // THE INVARIANT THAT MAKES THE REJECTION ASSERTION REAL: never submit a
                // second op for this lane while the previous one's (class, key) executor
                // ticket is still held. One submitter per lane, so this serializes
                // nothing across churners - it only waits for this churner's own work.
                if (!spin_until(
                        [&] {
                            const auto st = rt->io_executor_stats_for_test();
                            return st.active_by_class[static_cast<std::size_t>(lane)] == 0;
                        },
                        std::chrono::seconds{30}))
                    lane_spin_trips.fetch_add(1);
            }
        });
    }

    // ── evaluators: hammer evaluate_key across every lane's keys ──
    for (int t = 0; t < 3; ++t) {
        workers.emplace_back([&, t] {
            while (!go.load()) {
            }
            for (int i = 0; i < kIters; ++i) {
                rt->evaluate_key(all_keys[static_cast<std::size_t>((t + i) % all_keys.size())],
                                 i % 2 ? EvalReason::Event : EvalReason::Convergence);
                evals.fetch_add(1);
            }
        });
    }

    // ── drainer: loops on churn_done, not a fixed count. A fixed-count drainer finishes
    //    before the first arm has even landed once the backend can block. ──
    workers.emplace_back([&] {
        while (!go.load()) {
        }
        while (!churn_done.load()) {
            rt->drain([&](const OutboxEntry&) {
                send_park.maybe_park(-1);
                sends.fetch_add(1);
                return SendResult::Sent;
            });
            drains.fetch_add(1);
        }
    });

    go.store(true);
    // Join the churners specifically, then stop everything through the SAME function the
    // RAII guard uses.
    for (int lane = 0; lane < kLanes; ++lane)
        workers[static_cast<std::size_t>(lane)].join();
    churn_done.store(true);
    stop_everything();

    // One final drain with the gates already open, so nothing is left buffered.
    rt->drain([&](const OutboxEntry&) {
        sends.fetch_add(1);
        return SendResult::Sent;
    });

    // ── (a) harness health: if any of these fires, nothing below means anything ──
    CHECK(b->arm_park.watchdog_trips == 0);
    CHECK(b->disarm_park.watchdog_trips == 0);
    CHECK(send_park.watchdog_trips == 0);
    CHECK(lane_spin_trips.load() == 0);
    CHECK(rt->active_backend_op_workers() == 0);

    // ── (b) the blocking paths were actually exercised ──
    CHECK(attach_ok.load() > 0);
    CHECK(b->arm_park.long_holds > 0);
    CHECK(rt->backend_op_timeouts() > 0); // HARD: a long hold must reach the deadline
    CHECK(b->disarm_park.total_parked > 0);
    CHECK(send_park.total_parked > 0);
    CHECK(evals.load() > 0);
    CHECK(drains.load() > 0);
    CHECK(sends.load() > 0);
    CHECK(rt->outbox_size() == 0);

    // ── (c) census + rejection check, BEFORE begin_stop() ──
    // Taken before begin_stop() deliberately: once the executor is stopping, a disarm
    // routed through it is dropped as Stopped, which would present here as a surplus.
    const auto io = rt->io_executor_stats_for_test();
    // These two are what make the reconciliation a proof rather than a likelihood. An
    // AlreadyRunning or CapacityExhausted refusal is counted nowhere at the runtime's own
    // surface and submit_disarm_off_lock drops it silently, so a non-zero here means a
    // surplus below could be a declined disarm rather than a leak - the assertion could
    // no longer distinguish them.
    for (std::size_t c = 0; c < io.counters.size(); ++c) {
        CHECK(io.counters[c].rejected_key == 0);
        CHECK(io.counters[c].rejected_capacity == 0);
    }
    std::multiset<std::uint64_t> armed;
    std::multiset<std::uint64_t> disarmed;
    {
        const auto armed_snapshot = b->armed_ids();
        const auto disarmed_snapshot = b->disarmed_ids();
        armed.insert(armed_snapshot.begin(), armed_snapshot.end());
        disarmed.insert(disarmed_snapshot.begin(), disarmed_snapshot.end());
    }
    for (const auto id : disarmed) {
        // A disarm for an id that was never armed (or armed fewer times than it is
        // disarmed) is a DOUBLE-DISARM, a different defect from a leak and one that must
        // stop the reconciliation rather than quietly cancel a real surplus out of it.
        REQUIRE(armed.count(id) >= disarmed.count(id));
    }
    std::multiset<std::uint64_t> still_armed;
    for (const auto id : armed)
        if (disarmed.count(id) == 0)
            still_armed.insert(id);
    // Live subscriptions must equal live armed keys: the runtime holds exactly one
    // subscription per key, however many rules share it.
    CHECK(still_armed.size() == rt->armed_key_count());

    // ── (d) the churners' exclusive view ──
    // Every rid the churners can name is pinned EXACTLY: attached iff its last op left it
    // live. The only rids allowed an either/or answer are those whose last op timed out
    // (`maybe_adopted`); a late adopted success is then counted in, and its key with it.
    // Anything else surplus still fails here, and the subscription census above still
    // fails on a leaked arm.
    std::size_t expected_rules = 0;
    std::set<std::string> expected_keys;
    for (const auto& m : live) {
        expected_rules += m.size();
        for (const auto& [rid, key] : m)
            expected_keys.insert(key);
    }
    std::size_t adopted = 0;
    for (int lane = 0; lane < kLanes; ++lane) {
        const auto& lane_live = live[static_cast<std::size_t>(lane)];
        const auto& lane_maybe = maybe_adopted[static_cast<std::size_t>(lane)];
        for (int j = 0; j < kRidsPerLane; ++j) {
            const std::string rid = "r" + std::to_string(lane) + "_" + std::to_string(j);
            const bool attached = rt->status_for_rule(rid).has_value();
            if (const auto m = lane_maybe.find(rid); m != lane_maybe.end()) {
                if (attached) {
                    ++adopted;
                    expected_keys.insert(m->second);
                }
            } else {
                INFO("rid " << rid);
                CHECK(attached == (lane_live.count(rid) != 0));
            }
        }
    }
    CHECK(rt->rule_count() == expected_rules + adopted);
    CHECK(rt->armed_key_count() == expected_keys.size());

    rt->begin_stop();
}

// ── rung 7.4: detach_all, status_for_rule, Lifecycle audit, live-drain waker ─

TEST_CASE("attach_rule enqueues a Lifecycle 'armed' entry; detach_rule enqueues 'disarmed'",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    auto rule = file_exists_rule("r1");
    rule.rule_name = "Hosts integrity";
    rt->attach_rule("r1", file_spec("/a"), rule, true);

    auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].rule_id == "r1");
    CHECK(lc[0].lifecycle_kind == "armed");
    // The entry carries the guard identity so the wire event is not blank (#2237 item 4).
    CHECK(lc[0].guard_type == "file");
    CHECK(lc[0].rule_name == "Hosts integrity");

    rt->detach_rule("r1");
    lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].rule_id == "r1");
    CHECK(lc[0].lifecycle_kind == "disarmed");
    CHECK(lc[0].guard_type == "file"); // disarmed carries the identity too (captured pre-erase)
    CHECK(lc[0].rule_name == "Hosts integrity");
}

TEST_CASE("attach_rule: a THROWING backend arm() rolls back with no ghost index entry / no leak",
          "[spark][runtime]") {
    // Fable rung-7.7b M3: the pre-fix code installed attach_rule's rollback only AFTER
    // arm(), so a THROWING arm() left the rule in the index with no subscription. That
    // ghost then corrupted a LATER successful attach of a sibling rule on the same key
    // (a false 0->1 edge -> double-arm / untracked subscription).
    //
    // #2233 item 3: File/Registry/Service now run backend_->arm() on a detached
    // GuardianIoExecutor worker, off registry_mu_ - a throw there can no longer
    // propagate as a C++ exception across the thread boundary (GuardianIoExecutor
    // contains it by design, converting it to IoFailure::WorkerThrew). attach_rule
    // returns an error instead of throwing; the rollback guarantee below (no ghost
    // index entry, a sibling arms cleanly after) is otherwise unchanged.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    b->throw_arm = true;
    auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "arm worker threw");
    b->throw_arm = false;

    // Rolled back clean: no armed watcher, the throwing arm did not count, nothing to
    // disarm (arm threw before returning a subscription).
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 0);
    CHECK(b->disarms.load() == 0);

    // The decisive check: a fresh attach of a SIBLING on the SAME key sees a real 0->1
    // edge and arms EXACTLY once. A lingering ghost from r1 would make this take the
    // existing-key branch and never arm (armed_key_count would stay 0, or double-count).
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1);
}

TEST_CASE("attach_rule: a throw AFTER arm() (waker copy) disarms and leaves no phantom audit",
          "[spark][runtime]") {
    // The throwing-arm test above only covers a throw BEFORE arm has any side effect.
    // This exercises the armed_here=true rollback path: arm() genuinely succeeds, then a
    // later step throws. A callable whose COPY throws, installed as the pending-initial
    // waker, makes the std::function copy inside attach_rule (after arm() returned a
    // subscription) throw. (Fable rung-7.7b: the seam the shipped test lacked.)
    struct ThrowOnCopy {
        ThrowOnCopy() = default;
        ThrowOnCopy(const ThrowOnCopy&) { throw std::runtime_error("waker copy boom"); }
        ThrowOnCopy(ThrowOnCopy&&) noexcept = default;
        ThrowOnCopy& operator=(ThrowOnCopy&&) noexcept = default;
        void operator()() const {}
    };
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    rt->set_pending_initial_waker(ThrowOnCopy{}); // moved in (noexcept); the COPY inside attach throws
    CHECK_THROWS_AS(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true),
                    std::runtime_error);
    rt->set_pending_initial_waker({}); // clear so the sibling attach below is clean

    // arm() succeeded, then the waker copy threw: the rollback disarmed the just-armed
    // subscription and removed the rule, and (the waker copy now precedes the lifecycle
    // enqueue) NO "armed" audit entry was written for the rolled-back attach.
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 1);    // the arm did happen
    CHECK(b->disarms.load() == 1); // ...and the rollback disarmed it (the armed_here path)
    CHECK(drain_lifecycle(*rt).empty()); // no phantom "armed"

    // Key is clean afterward: a fresh attach arms exactly once.
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 2);
}

TEST_CASE("attach_rule: a throw AFTER joining an ALREADY-armed key leaves no ghost rule",
          "[spark][runtime]") {
    // #2233 item 3: distinct from the "throw AFTER arm()" test above, which only
    // covers the arm_edge==true (this call is the key's pioneer) rollback path.
    // This exercises the arm_edge==false (an existing shared watcher) path's OWN
    // rollback, which the #2233 item 3 restructure initially dropped (no backend
    // call happens here, so it is easy to assume nothing needs undoing - but
    // rules_/pending_initial were still mutated before the throw).
    struct ThrowOnCopy {
        ThrowOnCopy() = default;
        ThrowOnCopy(const ThrowOnCopy&) { throw std::runtime_error("waker copy boom"); }
        ThrowOnCopy(ThrowOnCopy&&) noexcept = default;
        ThrowOnCopy& operator=(ThrowOnCopy&&) noexcept = default;
        void operator()() const {}
    };
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true)); // pioneer, clean
    CHECK(rt->rule_count() == 1);

    rt->set_pending_initial_waker(ThrowOnCopy{});
    CHECK_THROWS_AS(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true),
                    std::runtime_error);
    rt->set_pending_initial_waker({});

    // r2 never committed: no ghost rule, no phantom "armed" audit, and the SHARED
    // watcher (which this call never touched - arm_edge was false) is untouched -
    // still exactly one armed key, one arm() call total, no disarm.
    CHECK(rt->rule_count() == 1); // r1 only
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0);
    auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 1); // r1's own "armed" only - no r2 entry
    CHECK(lc[0].rule_id == "r1");

    // r1 is still healthy: a fresh detach/attach cycle on it works cleanly.
    rt->detach_rule("r1");
    CHECK(rt->armed_key_count() == 0);
}

TEST_CASE("source tripwire: claim_rollback's .fn is assigned before the arm claim is "
          "enqueued, not after (#3831, rung 9c R5.2 shape)",
          "[spark][runtime][liveness][source_tripwire]") {
    // #3831: a bad_alloc during claim_rollback's OWN .fn= assignment (a multi-capture
    // closure exceeding libstdc++'s std::function SBO) is not injectable from this
    // ordinary test binary - it would need allocator fault-injection at a specific
    // call site, which this repo's only such mechanism (test_spark_alloc_budget.cpp)
    // is a SEPARATE executable for precisely because global operator new replacement
    // cannot coexist with normal test infrastructure (see that file's own "WHY THIS IS
    // A SEPARATE EXECUTABLE" doc comment). Absent that, this pins the textual property
    // the fix actually depends on: .fn is assigned before the mutation it protects, so
    // a throw during the assignment has nothing left to roll back.
    //
    // RE-ANCHORED (rung 9c PR-2, Unit 1, Astra opine review 2026-09-12): attach_rule()'s
    // body that does the actual claim enqueue was extracted into a shared
    // attach_core() (attach_rule() alone still owns claim_rollback's declaration and
    // commit point - see attach_core()'s own doc comment for why). The property is
    // now a stronger, two-part one, WITHIN attach_rule(): (a) claim_rollback.fn is
    // assigned in attach_rule() BEFORE it calls attach_core() at all - a hard
    // function-call boundary, not merely an in-function line order, so reordering just
    // those two lines can't reintroduce the defect the way it did pre-extraction; (b)
    // attach_core()'s own locked block still takes registry_mu_ before the enqueue,
    // preserving the original ordering WITHIN the function that now does the mutation.
    //
    // RE-ANCHORED AGAIN (rung 9c PR-2, Unit 2): Unit 2 added exactly the second
    // occurrence this comment previously warned about - attach_rule(NonWaiting, ...)
    // has its own, textually-identical "claim_rollback.fn = [this, key, &arm_claim]"
    // and its own "attach_core(key, std::move(rule_id)" call, sharing attach_core()
    // with the blocking overload by design. An unscoped source.find() would now
    // silently grab whichever copy sorts first in the file - which happens to still
    // be the blocking overload's own (it is declared first), so this test was
    // passing for the right reason purely by file-layout accident. Fixed by bounding
    // the search to the blocking attach_rule(std::string rule_id, ...)'s own
    // definition range: from its own signature up to (but not including) the next
    // attach_rule(...) overload's definition. If a THIRD attach_rule overload or a
    // reordering of these two ever changes that range's content, re-anchor again
    // rather than relaxing this bound.
    std::ifstream input(std::filesystem::path(YUZU_AGENT_SRC_DIR) / "guardian_spark_runtime.cpp");
    REQUIRE(input.is_open());
    const std::string source((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());

    const auto attach_rule_def_pos =
        source.find("GuardianSparkRuntime::attach_rule(std::string rule_id");
    REQUIRE(attach_rule_def_pos != std::string::npos);
    const auto next_overload_pos =
        source.find("GuardianSparkRuntime::attach_rule(NonWaiting", attach_rule_def_pos);
    REQUIRE(next_overload_pos != std::string::npos);
    REQUIRE(attach_rule_def_pos < next_overload_pos);

    const auto fn_assign_pos = source.find("claim_rollback.fn =", attach_rule_def_pos);
    REQUIRE(fn_assign_pos != std::string::npos);
    REQUIRE(fn_assign_pos < next_overload_pos); // still inside the blocking overload
    const auto core_call_pos = source.find("attach_core(key, std::move(rule_id)", fn_assign_pos);
    REQUIRE(core_call_pos != std::string::npos);
    REQUIRE(core_call_pos < next_overload_pos); // ditto
    CHECK(fn_assign_pos < core_call_pos);

    // Within attach_core() (defined after this call site): the lock still precedes the
    // real enqueue, not a mention in prose - the push of the freshly built claim into
    // its key entry is the mutation the guard (now armed before attach_core() is even
    // entered) protects. "entry.fifo.push_back(c);" is the call's own text and appears
    // in no comment.
    const auto lock_pos =
        source.find("std::unique_lock<std::mutex> lk{registry_mu_}", core_call_pos);
    REQUIRE(lock_pos != std::string::npos);
    const auto enqueue_pos = source.find("entry.fifo.push_back(c);", core_call_pos);
    REQUIRE(enqueue_pos != std::string::npos);
    CHECK(lock_pos < enqueue_pos);
}

// ── PR #3821 review (fjarvis): prior_disarm dropped on an early exit ───────────
// attach_rule captures prior_disarm (the OWED backend disarm for whatever
// generation this call supersedes) BEFORE deciding which of three branches this
// push takes, but the ONLY submission site was the function's normal fall-through
// exit. Any earlier return or throw dropped it silently: a permanent, untracked
// live watcher - a real regression vs. pre-#2233's inline disarm, which no later
// step in this same function could skip. Three tests below, one per exit shape
// the review named.

TEST_CASE("attach_rule: a same-key re-push that QUEUES behind an in-flight arm still "
          "disarms the re-pushed rule's OWN prior generation first (rung 9c R5.2)",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    // r2 starts on its own key, fully armed.
    REQUIRE(rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true));
    CHECK(b->arms.load() == 1);

    // r1 parks a hung arm on "/a".
    b->hang_next_arm.store(true);
    std::thread a_thread{[&] { rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // r2 is re-pushed pointing at the SAME key r1 is currently arming ("/a") - a
    // legitimate spec change. detach_rule_locked("r2") queues its old "/b" watcher's
    // disarm claim, attach_rule drives that disarm to completion BEFORE it waits on
    // its own new claim, and the new claim QUEUES behind r1's in-flight arm on "/a"
    // (the old fail-fast "busy" rejection is gone). It runs on its own thread because
    // the wait is bounded by the 30 s deadline, not fail-fast.
    // Mutation: drop the prior_disarm submission before the wait -> disarms stays 0.
    std::expected<std::uint64_t, std::string> gen_r2;
    std::thread r2_thread{[&] {
        gen_r2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
    // r2's OLD "/b" watcher is disarmed by r2's own attach_rule BEFORE it waits on its
    // new claim (the claim is queued under the lock first, then the prior disarm is
    // driven off-lock, then the wait) - unreachable from any Guardian state after
    // detach_rule_locked erased it, so it must go regardless of how the new arm ends.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    CHECK(b->arm_entries.load() == 2); // r2's original "/b" arm + r1's parked "/a" arm; r2's re-push entered nothing

    b->release_hang();
    a_thread.join();
    r2_thread.join();
    REQUIRE(gen_r2.has_value());
    CHECK(b->arms.load() == 2);    // r2's original "/b" arm + r1's "/a" arm; r2 joined "/a"
    CHECK(b->disarms.load() == 1);
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("attach_rule: an inline-type arm() failure still disarms the re-pushed "
          "rule's prior bounded-key generation",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0);

    // Re-push r1 as an inline type (Startup - never routes through io_class_
    // for_spark_type's bounded set) whose arm() then fails.
    b->fail_arm = true;
    auto gen2 = rt->attach_rule("r1", SparkSpec{SparkType::Startup, StartupSparkParams{}},
                                file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen2);
    b->fail_arm = false;

    // r1's OLD file-backed watcher must be disarmed even though the re-push
    // itself failed - it is no longer referenced anywhere in Guardian's state.
    // rung 9c PR-2 Unit 3: the prior-generation disarm is dispatched off-lock
    // through the same non-blocking submit_disarm_off_lock() (attach_core's own
    // off-lock section), so it is observed asynchronously here too.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0); // the failed re-push left nothing behind either
}

TEST_CASE("attach_rule: a commit throw still disarms the re-pushed rule's prior "
          "bounded-key generation",
          "[spark][runtime]") {
    struct ThrowOnCopy {
        ThrowOnCopy() = default;
        ThrowOnCopy(const ThrowOnCopy&) { throw std::runtime_error("waker copy boom"); }
        ThrowOnCopy(ThrowOnCopy&&) noexcept = default;
        ThrowOnCopy& operator=(ThrowOnCopy&&) noexcept = default;
        void operator()() const {}
    };
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0);

    // Re-push r1 as another inline type; commit_new_generation_locked's own waker
    // copy throws AFTER the new arm() succeeds, unwinding out of attach_rule.
    rt->set_pending_initial_waker(ThrowOnCopy{});
    CHECK_THROWS_AS(rt->attach_rule("r1", SparkSpec{SparkType::Startup, StartupSparkParams{}},
                                     file_exists_rule("r1"), true),
                    std::runtime_error);
    rt->set_pending_initial_waker({});

    // Both watchers must be disarmed: the NEW one via the inline branch's own
    // pre-existing rollback (armed_here==true), and r1's OLD file-backed one via
    // the #3821 review fix - the two rollbacks nest (LIFO) and neither replaces
    // the other.
    CHECK(b->arms.load() == 2);    // old File arm + new Startup arm
    // rung 9c PR-2 Unit 3: both rollback disarms dispatch off-lock through the
    // non-blocking submit_disarm_off_lock() - observed asynchronously.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 2; },
                                   std::chrono::seconds(10))); // both rolled back
    CHECK(rt->rule_count() == 0);
}

// ── #2233 item 3: arm/disarm liveness (bounded, off-registry_mu_ backend calls) ──

TEST_CASE("#2233 item 3: a bounded arm that never returns times out, leaves no state, "
          "and is counted",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    // Release the still-parked detached worker on EVERY exit path, so a failing
    // REQUIRE below can never leave a real OS thread parked for the rest of the
    // binary (io_executor_'s shared_ptr<State> keeps it memory-safe regardless, but
    // a parked worker trips every later fork gate and the quiescence self-test;
    // governance cs-202). Declared after `rt` -> runs before it is destroyed.
    const std::function<void()> release_parked_fn = [&] {
        b->wait_entered_hang(std::chrono::seconds(30));
        b->release_hang();
    };
    struct Cleanup {
        const std::function<void()>& fn;
        ~Cleanup() { fn(); }
    };
    Cleanup release_parked{release_parked_fn};

    const auto t0 = clk::now();
    auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    const auto elapsed = clk::now() - t0;

    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "arm timed out");
    // Bounded, not the old unbounded wedge: returns close to the configured
    // deadline, not never and not near-instantly (which would mean the deadline
    // was not actually applied).
    CHECK(elapsed >= std::chrono::milliseconds(50));
    CHECK(elapsed < std::chrono::seconds(10));
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->backend_op_timeouts() == 1);
    CHECK(drain_lifecycle(*rt).empty()); // no phantom "armed" for a rule that never armed
    // (the parked worker is released by `release_parked` above on every exit path)
}

TEST_CASE("rung 9c PR-2 Unit 3: a hung disarm no longer blocks detach_rule() or times "
          "out - it returns promptly and the claim resolves for real once released",
          "[spark][runtime][liveness]") {
    // Supersedes "#2233 item 3: a bounded disarm that never returns is counted too"
    // (pre-Unit-3: detach_rule() blocked up to cfg_.backend_op_deadline via run(),
    // and a disarm timeout was counted in backend_op_timeouts()). Unit 3 converted
    // submit_disarm_off_lock() to submit(), which has NO deadline concept at all
    // (guardian_io_executor.hpp: "there is no waiter to time out") - so detach_rule()
    // returns as soon as the disarm is ADMITTED, regardless of how long the backend
    // call takes, and no disarm can ever be counted as a timeout any more. This is a
    // real behavior improvement, not merely a relocation: the pre-Unit-3 code's own
    // timeout branch popped the claim (and let a rearm proceed) WHILE the backend
    // call was still physically running (Astra opine review Blocker 4) - that hazard
    // is gone by construction now, not worked around.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(rt->backend_op_timeouts() == 0);

    b->hang_next_disarm.store(true);
    // Release the parked disarm worker on every exit path (governance cs-202; same
    // shape as the arm-side liveness tests above).
    const std::function<void()> release_parked_fn = [&] {
        b->wait_entered_disarm_hang(std::chrono::seconds(30));
        b->release_disarm_hang();
    };
    struct Cleanup {
        const std::function<void()>& fn;
        ~Cleanup() { fn(); }
    };
    Cleanup release_parked{release_parked_fn};

    const auto t0 = clk::now();
    rt->detach_rule("r1"); // returns once the disarm is admitted, not once it completes
    const auto elapsed = clk::now() - t0;

    // Well under the 50ms deadline that used to bound this call - proof it did not
    // wait for anything, not just that it happened to be fast.
    CHECK(elapsed < std::chrono::milliseconds(50));
    CHECK(rt->rule_count() == 0);      // the confirmed-state mutation is synchronous, unchanged
    CHECK(rt->armed_key_count() == 0); // ditto
    CHECK(rt->backend_op_timeouts() == 0); // no timeout concept for disarm any more
    CHECK(b->disarms.load() == 0);     // the backend call itself is still parked

    b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->backend_op_timeouts() == 0); // still never counted, even after the late completion
    // (release_parked's own release_disarm_hang() call above is now a harmless no-op
    // repeat - BlockingGate/the hang flag idiom this mirrors elsewhere in this file
    // tolerates a second release)
}

TEST_CASE("#2233 item 3: a parked arm on one key does not block a DIFFERENT key's attach",
          "[spark][runtime][liveness]") {
    // The actual defect this PR fixes: pre-fix, backend_->arm() ran INSIDE
    // registry_mu_, so a parked arm on key A blocked every other registry_mu_
    // operation - including an attach on an entirely unrelated key B - until it
    // returned. Proving key B's attach completes promptly WHILE key A's arm is
    // still parked is the direct proof registry_mu_ is genuinely released during
    // the bounded wait, not just released sooner.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::atomic<bool> a_done{false};
    std::thread a_thread{[&] {
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        a_done.store(true, std::memory_order_release);
    }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};

    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    CHECK_FALSE(a_done.load(std::memory_order_acquire)); // still parked

    // key B is a DIFFERENT spark_key (different path) - must complete promptly,
    // well under key A's 30s deadline, while A is still parked.
    const auto t0 = clk::now();
    auto gen_b = rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true);
    const auto elapsed_b = clk::now() - t0;
    REQUIRE(gen_b);
    CHECK(elapsed_b < std::chrono::seconds(5));
    CHECK(rt->armed_key_count() == 1); // only B so far - A is still parked

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return a_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(rt->armed_key_count() == 2);
}

TEST_CASE("rung 9c R5.2: a same-key attach while another is in flight QUEUES behind it, "
          "joins the one subscription, and never double-arms",
          "[spark][runtime][liveness]") {
    // Replaces #2233 item 3's fail-fast "busy" shape. Mutations: restore the busy
    // rejection (gen_r2 false); dispatch a backend arm per claim (arm_entries == 2).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::expected<std::uint64_t, std::string> gen_r1;
    std::expected<std::uint64_t, std::string> gen_r2;
    std::thread a_thread{[&] { gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    std::thread r2_thread;
    struct Cleanup {
        FakeBackend* backend;
        std::thread* a;
        std::thread* r2;
        ~Cleanup() {
            backend->release_hang();
            if (a->joinable())
                a->join();
            if (r2->joinable())
                r2->join();
        }
    } cleanup{b.get(), &a_thread, &r2_thread};

    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // r2 targets the SAME key ("/a") while r1's arm is still parked: it queues behind
    // r1's claim (bounded wait, on its own thread) and issues NO backend arm of its own.
    r2_thread = std::thread{[&] {
        gen_r2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 2);
    CHECK(rt->rule_count() == 0);       // neither installed yet - the commit is the callback's
    CHECK(b->arm_entries.load() == 1);  // exactly ONE backend arm() ever entered (r1's, parked)
    CHECK(b->arms.load() == 0);

    b->release_hang();
    a_thread.join();
    r2_thread.join();
    REQUIRE(gen_r1.has_value());
    REQUIRE(gen_r2.has_value());
    CHECK(*gen_r1 != *gen_r2);
    CHECK(b->arms.load() == 1);         // r1's single arm(), once it finally resolved
    CHECK(b->arm_entries.load() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 2);       // r2 joined r1's subscription
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
    const auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 2); // one "armed" audit entry per committed claim
    CHECK(lc[0].lifecycle_kind == "armed");
    CHECK(lc[1].lifecycle_kind == "armed");
}

TEST_CASE("#2233 item 3: begin_stop() wakes a parked arm before its deadline elapses",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    // A long deadline - begin_stop() must wake the wait well before this, not by
    // riding it out.
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::atomic<int> outcome_ok{-1};
    const auto t0 = clk::now();
    std::thread a_thread{[&] {
        auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        outcome_ok.store(gen.has_value() ? 1 : 0, std::memory_order_release);
    }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};

    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->begin_stop(); // must wake the parked wait promptly, not after 30s

    a_thread.join(); // Cleanup's dtor no-ops afterward (t->joinable() is false post-join)
    const auto elapsed = clk::now() - t0;
    CHECK(elapsed < std::chrono::seconds(5)); // woken, not ridden out to the 30s deadline
    CHECK(outcome_ok.load(std::memory_order_acquire) == 0); // rejected (stopping)

    b->release_hang(); // the still-parked backend worker itself (io_executor_.stop()
                       // wakes the WAITER, not the underlying OS call - see begin_stop's doc)
}

TEST_CASE("#3816: begin_stop() followed by a late successful arm disarms the exact "
          "subscription id, once",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::atomic<int> outcome_ok{-1};
    std::thread a_thread{[&] {
        auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        outcome_ok.store(gen.has_value() ? 1 : 0, std::memory_order_release);
    }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};

    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->begin_stop(); // wakes the parked caller with Stopped, well before the arm resolves
    a_thread.join();
    CHECK(outcome_ok.load(std::memory_order_acquire) == 0); // rejected (stopping)

    b->release_hang(); // let the parked arm() finally succeed, well after the stop
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 1);
    CHECK(b->armed_ids() == b->disarmed_ids()); // the exact id, not merely a count
    CHECK(rt->backend_op_late_arms() == 1);
}

// ── Adversarial-review fix round: C1/c1 (late-success subscription leak) and
// C2/c2 (rollback disarm still under registry_mu_), both reviewers independently
// HIGH, plus C5/k3 (untested detach-during-in-flight-arm withdrawal path). ──

TEST_CASE("#3816 (was C1/c1): a timeout followed by a LATE successful arm "
          "is ADOPTED (rung 9c PR-5d: nobody withdrew \"r1\" - #3816's own exactly-"
          "once/never-leaked invariant is preserved by adoption, not only by disarm)",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    // cpp-safety Gate 3 finding: without this, a REQUIRE failure below (exactly the
    // regression this test exists to catch) throws past every plain statement,
    // including the release_hang() near the end - leaking the parked detached
    // worker for the rest of the binary's run. release_hang() is idempotent
    // (harmless if it also runs again, non-exceptionally, further down).
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "arm timed out");
    // The worker is STILL parked at this point (only release_hang() unblocks it) -
    // attach_rule has already returned Timeout to its own caller.
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 0);
    CHECK(b->disarms.load() == 0);
    CHECK(rt->backend_op_late_arms() == 0);

    b->release_hang(); // let the parked arm() finally return - successfully, LATE
    // rung 9c PR-5d: nobody withdrew "r1" while it was wedged - #3816's exactly-
    // once/never-leaked contract is satisfied by ADOPTION here, not disarm: the
    // subscription is real, tracked, and enforcing, not torn down and reminted on
    // a future retry.
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0);
    CHECK(rt->backend_op_late_arms() == 0); // this counter is the disarm-path's own signal
    CHECK(rt->armed_key_count() == 1);
    CHECK(drain_lifecycle(*rt).size() == 1); // exactly one "armed" audit entry, not zero

    // Runtime is still healthy: a fresh attach for a DIFFERENT rule on the SAME
    // key joins the already-adopted watcher (no new backend arm needed).
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 2);
    CHECK(b->arms.load() == 1); // r2 joined the existing watcher - no second arm() call
}

TEST_CASE("#3816: a timeout followed by a LATE FAILED arm is not counted as a late "
          "success and attempts no disarm",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "arm timed out");

    b->fail_arm.store(true); // the parked call, once released, fails rather than succeeds
    b->release_hang();
    // No RUNTIME-level counter this failure path touches increments
    // (backend_op_late_arms/arms/disarms all stay put), so there is nothing to
    // spin_until on to prove the worker resumed - give it ample bounded time (same
    // idiom test_guardian_io_executor.cpp uses to prove an erroneous action never
    // happened) before asserting the negative. The EXECUTOR's own T-agnostic
    // Counters::abandoned DOES increment for this case (a late failure is still a
    // normal, non-throwing fn() return, routed to on_abandoned same as a late
    // success) - not testable from this file, since GuardianSparkRuntime exposes
    // no executor-stats accessor; see test_guardian_io_executor.cpp's own coverage.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(b->arms.load() == 0);      // arm() itself failed - no subscription ever minted
    CHECK(b->disarms.load() == 0);   // nothing to disarm
    CHECK(rt->backend_op_late_arms() == 0); // a late FAILURE is not a late SUCCESS
}

TEST_CASE("#2233 item 3 (security-guardian F2 / cpp-safety HIGH): a same-rule_id "
          "RETRY after a timeout arms cleanly, exercising the generation token",
          "[spark][runtime][liveness]") {
    // Matches production's actual retry shape more precisely than the C1 test above
    // (which retries as a DIFFERENT rule_id, "r2"): apply_rules' policy_generation
    // hold-on-failure means a timed-out rule is retried under the SAME rule_id on
    // the next push. This is the scenario InFlightArm::generation exists for - a
    // stale worker's self-disarm check must not match a LATER episode's marker just
    // because it shares the same rule_id. This test proves the END-TO-END outcome
    // (subscription census stays consistent: every arm() is eventually matched by
    // exactly one disarm() or one live tracked watcher) across a full
    // timeout-then-retry-then-late-resolution cycle; it does not pin the exact
    // microsecond interleaving cpp-safety traced (that window is genuinely narrow -
    // both the stale worker's check and a rejected retry's own cleanup race through
    // only a couple of registry_mu_ acquisitions - forcing it deterministically
    // would need a new production-code test hook, out of proportion here; the fix
    // itself (compare generation, not just rule_id) is correct by construction
    // regardless of how precisely this test can pin the race).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    // Episode 1: the WAITER times out (waiter abandonment). rung 9c R5.2: the claim
    // itself stays at the head of its key entry as the dispatched marker until the
    // backend call returns - it is the RETAINED CLAIM, not the executor's single-flight
    // key (released at fn() return under submit()), that now protects this key.
    auto gen1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen1);
    CHECK(gen1.error() == "arm timed out");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->backend_op_timeouts() == 1);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1); // the abandoned head

    // Episode 2: SAME rule_id, SAME spec, retried immediately while episode 1's
    // worker is still parked. rung 9c PR-5c (#4221 up-2): the head is now
    // genuinely Wedged (abandoned while Dispatching) - this identical retry
    // RE-OBSERVES it directly rather than queuing a new claim behind it (the whole
    // point of up-2: a routine same-rule retry onto an already-wedged key must not
    // pile up a fresh, doomed-to-timeout-again claim on every re-apply). It
    // returns the SAME "arm timed out" outcome episode 1's own claim already
    // carries - never a second backend arm, never a second independent timeout.
    // (Pre-up-2 behavior, superseded: it used to queue behind the abandoned head,
    // wait out its own 50ms deadline, and get erased as a second, separate
    // timeout - #2233 item 3's own generation-token fix still matters for THAT
    // shape when the retry is a genuinely different rule_id/spec, exercised by
    // the C1 sibling test above this one.)
    auto gen2 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen2);
    CHECK(gen2.error() == "arm timed out");
    CHECK(rt->wedged_reobservations() == 1);
    CHECK(rt->backend_op_queued() == 0);
    CHECK(rt->backend_op_timeouts() == 1); // episode 2 never independently times out
    CHECK(b->arm_entries.load() == 1); // still only episode 1's parked backend call
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);

    // Release the original hang - whichever episode's worker was actually parked
    // resolves now. rung 9c PR-5d: neither episode ever withdrew "r1" - the real
    // backend subscription that arm() mints is ADOPTED (still desired), never
    // disarmed, and the runtime's own bookkeeping ends up consistent with exactly
    // one live rule, one arm, zero disarms.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->arms.load() >= 1; }, std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0; },
        std::chrono::seconds(10)));
    CHECK(b->arms.load() == 1);              // exactly one backend arm across both episodes
    CHECK(b->disarms.load() == 0);           // adopted, not disarmed
    CHECK(rt->backend_op_late_arms() == 0);
    CHECK(rt->armed_key_count() == 1);
    CHECK(drain_lifecycle(*rt).size() == 1); // one "armed" audit entry for the adopted rule

    // Runtime is still healthy: a fresh, DIFFERENT rule_id attaching onto the SAME
    // now-adopted key joins the existing watcher rather than minting a second arm.
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 2);
    CHECK(b->arms.load() == 1);
}

TEST_CASE("#2233 item 3 (C2/c2): the post-arm commit rollback's disarm runs "
          "off registry_mu_ - a parked disarm does not block a different key",
          "[spark][runtime][liveness]") {
    // Reproduces C2/c2's exact scenario: arm succeeds, then a later commit step
    // throws (a throwing waker copy, same seam as the existing "throw AFTER arm()"
    // test), triggering the rollback's compensating disarm. Proves that disarm now
    // runs OFF registry_mu_: while it is parked, a DIFFERENT key's attach proceeds.
    struct ThrowOnCopy {
        ThrowOnCopy() = default;
        ThrowOnCopy(const ThrowOnCopy&) { throw std::runtime_error("waker copy boom"); }
        ThrowOnCopy(ThrowOnCopy&&) noexcept = default;
        ThrowOnCopy& operator=(ThrowOnCopy&&) noexcept = default;
        void operator()() const {}
    };
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_disarm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    rt->set_pending_initial_waker(ThrowOnCopy{});
    std::atomic<bool> a_threw{false};
    std::thread a_thread{[&] {
        try {
            rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        } catch (const std::runtime_error&) {
            a_threw.store(true, std::memory_order_release);
        }
    }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_disarm_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};

    // The rollback's disarm is now parked - PROOF it is not holding registry_mu_:
    // a different key's attach completes promptly while it is still hung. r1's own
    // throw has already happened by this point (synchronously, before its rollback
    // even reaches the disarm call) - safe to clear the waker now so r2's own
    // commit does not ALSO throw on the same still-installed ThrowOnCopy.
    REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(30)));
    rt->set_pending_initial_waker({});
    const auto t0 = clk::now();
    auto gen_b = rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true);
    const auto elapsed_b = clk::now() - t0;
    REQUIRE(gen_b);
    CHECK(elapsed_b < std::chrono::seconds(5));

    b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return a_threw.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));

    CHECK(b->arms.load() == 2);    // r1's arm (rolled back) + r2's arm
    CHECK(b->disarms.load() == 1); // r1's rollback disarm only
    CHECK(rt->armed_key_count() == 1); // r2 only - r1 never committed
    CHECK(rt->rule_count() == 1);
    CHECK(drain_lifecycle(*rt).size() == 1); // r2's "armed" only, no phantom for r1
}

TEST_CASE("#2233 item 3 (C5/k3): detaching a rule while its own arm is still "
          "parked withdraws it cleanly, with an eventual compensating disarm",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::atomic<bool> a_done{false};
    std::thread a_thread{[&] {
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        a_done.store(true, std::memory_order_release);
    }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};

    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // Detach the SAME rule whose arm is still parked - the withdrawn branch
    // (detach_rule_locked's Case 0, guardian_spark_runtime.cpp) must handle this
    // without touching keys_/rules_ (neither exists yet) and without waiting.
    const auto t0 = clk::now();
    rt->detach_rule("r1");
    const auto elapsed = clk::now() - t0;
    CHECK(elapsed < std::chrono::seconds(1)); // withdrawal itself does not wait
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(drain_lifecycle(*rt).empty()); // never armed - no "armed" or "disarmed" entry

    b->release_hang(); // let the parked (now-withdrawn) arm finally resolve
    REQUIRE(yuzu::test::spin_until([&] { return b->arms.load() == 1; }, std::chrono::seconds(10)));
    // Withdrawn-path completion (attach_rule's stopping_||withdrawn branch) disarms
    // whatever the late arm produced - same self-cleanup shape as C1/c1 above.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until([&] { return a_done.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(drain_lifecycle(*rt).empty());

    // Runtime is still healthy: a fresh attach on the same key/rule arms cleanly.
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 2);
}

TEST_CASE("Lifecycle audit entries are NOT coalesced or purged like compliance/health",
          "[spark][runtime]") {
    // The bug Sol's review caught: GuardianOutbox coalesces by (domain,rule_id)
    // - latest wins - and detach_rule's drop_rule(rule_id) purges every domain
    // for that rule, including (before this fix) Lifecycle. Attach-then-
    // immediately-disable must not lose the "armed" audit evidence.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->detach_rule("r1"); // same-tick disable, before anything ever drained

    auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 2); // BOTH survive: armed, then disarmed
    CHECK(lc[0].lifecycle_kind == "armed");
    CHECK(lc[1].lifecycle_kind == "disarmed");
}

TEST_CASE("a same-id re-attach enqueues disarmed-then-armed, both surviving",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", false), true); // replace

    auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 3); // armed, disarmed (internal replace), armed (new generation)
    CHECK(lc[0].lifecycle_kind == "armed");
    CHECK(lc[1].lifecycle_kind == "disarmed");
    CHECK(lc[2].lifecycle_kind == "armed");
}

TEST_CASE("detach_all withdraws every attached rule and disarms every backend subscription",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->attach_rule("r2", svc_spec("sshd"), svc_running_rule("r2"), true);
    REQUIRE(rt->rule_count() == 2);
    REQUIRE(rt->armed_key_count() == 2);
    REQUIRE(b->arms.load() == 2);

    rt->detach_all();

    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    // rung 9c PR-2 Unit 3: the confirmed-state mutation (and its "disarmed" audit
    // entry, checked below) is synchronous and unchanged; only the actual backend
    // disarm call is now dispatched off-lock through non-blocking submit().
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 2; },
                                   std::chrono::seconds(10)));
    const auto lc = drain_lifecycle(*rt);
    CHECK(lc.size() == 4); // armed x2, disarmed x2
}

TEST_CASE("detach_all also clears pending-initial bookkeeping (no stale scheduler reference)",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(rt->keys_with_pending_initial().size() == 1);

    rt->detach_all();

    CHECK(rt->keys_with_pending_initial().empty());
    // A convergence sweep over a now-nonexistent key must be a safe no-op, not
    // a dangling reference into freed PerKey state.
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Convergence);
    SUCCEED("sweeping a detached key after detach_all did not crash");
}

TEST_CASE("R5.7: application_fence_for_test() - epoch starts at 0, detach_all() bumps it by "
          "exactly 1, and incarnations straddle the reported floor correctly",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    auto [epoch0, floor0] = rt->application_fence_for_test();
    CHECK(epoch0 == 0);

    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    auto [epoch_before, floor_before] = rt->application_fence_for_test();
    CHECK(epoch_before == 0); // no detach_all() yet
    CHECK(floor_before > 0); // r1's own attach already minted an incarnation

    rt->detach_all();
    auto [epoch1, floor1] = rt->application_fence_for_test();
    CHECK(epoch1 == epoch0 + 1);
    CHECK(floor1 == floor_before); // detach_all() reports gen_counter_ as-is, never bumps it

    rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true);
    auto [epoch_after, floor_after] = rt->application_fence_for_test();
    CHECK(epoch_after == epoch1); // only detach_all() bumps the epoch, not an attach
    CHECK(floor_after > floor1); // r2's own attach minted an incarnation strictly above the floor

    rt->detach_all();
    auto [epoch2, floor2] = rt->application_fence_for_test();
    CHECK(epoch2 == epoch1 + 1);
    CHECK(floor2 == floor_after);
}

TEST_CASE("R5.7: commit_path_name() renders every CommitPath value distinctly",
          "[spark][runtime]") {
    using P = GuardianSparkRuntime::CommitPath;
    const std::string inline_arm = commit_path_name(P::InlineArm);
    const std::string inline_shared = commit_path_name(P::InlineShared);
    const std::string callback_arm = commit_path_name(P::CallbackArm);
    const std::string callback_shared = commit_path_name(P::CallbackShared);
    const std::string callback_adopt = commit_path_name(P::CallbackAdopt);

    CHECK(inline_arm == "inline-arm");
    CHECK(inline_shared == "inline-shared");
    CHECK(callback_arm == "callback-arm");
    CHECK(callback_shared == "callback-shared");
    CHECK(callback_adopt == "callback-adopt");

    // Honest scope (werror=false repo-wide): this pins the five known names, it does
    // not make a sixth CommitPath value fail to compile - that is a -Wswitch warning
    // only, per commit_path_name()'s own header comment.
    const std::set<std::string> names = {inline_arm, inline_shared, callback_arm,
                                         callback_shared, callback_adopt};
    CHECK(names.size() == 5);
}

TEST_CASE("R5.7: a redeploy's in-flight arm callback racing detach_all() for registry_mu_ "
          "never leaves a stale live rule or a double epoch bump (TSan checkpoint)",
          "[spark][runtime][tsan]") {
    // Doomgoose review (PR #4614), corrected in a follow-up round after cpp-safety
    // AND quality-engineer independently found the same false-assurance gap: this
    // test's own comment used to claim protection against a regression that moved
    // the epoch bump "to the wrong place inside detach_all()'s locked block". Two
    // separate proofs showed that claim cannot hold. (1) detach_all()'s entire body
    // (guardian_spark_runtime.cpp) runs under ONE unbroken registry_mu_ acquisition
    // - a pure reordering WITHIN that single critical section is unobservable to
    // any other thread by construction, so no concurrency test can ever detect it.
    // (2) Even the more realistic regression - SPLITTING that one lock scope into
    // two separately-locked sections - was reproduced directly (a temporary mutant
    // built and run 3000 iterations, plain AND under a real -Db_sanitize=thread
    // build, both 100% green): the callback landing in the gap still gets cleaned
    // up by the second lock scope's own rules_ walk, so rule_count()/
    // armed_key_count()/the epoch counter all still converge correctly, and TSan
    // does not flag a compositional atomicity violation across two individually
    // well-locked sections the way it flags a raw unsynchronized access. Neither
    // this test nor any runtime test can enforce that invariant - it is enforced by
    // detach_all()'s own single lock_guard scope today, and by code review on any
    // future change to it, not by this file.
    //
    // What THIS test does verify, and does so via a genuine two-OS-thread race for
    // registry_mu_ (not the fully-sequenced "detach_all withdraws a rule that is
    // still only CLAIMED" test below, which always calls detach_all() only after
    // confirming the arm is parked, so detach_all() deterministically wins): that
    // BOTH legal resolutions of that race - the claim being withdrawn before its
    // callback can commit, or the callback committing before detach_all() begins
    // its walk - leave the runtime in a fully-converged, self-consistent state
    // (no double-commit, no stale live rule, exactly one epoch bump). As originally
    // written the timing meant detach_all() won every single time (150/150 and
    // 3000/3000 runs respectively, per cpp-safety's and quality-engineer's own
    // independent sampling) - the "commit wins" branch and its cleanup path were
    // never actually exercised despite the loop. A small deliberate stagger on
    // alternating iterations now biases the race the other way often enough that
    // this test asserts BOTH outcomes were actually observed, not merely legal in
    // theory.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    bool saw_withdrawn = false;
    bool saw_committed = false;
    constexpr int kIters = 30;
    for (int i = 0; i < kIters; ++i) {
        REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
        const auto epoch_before = rt->application_fence_for_test().first;

        // A same-key re-attach disarms the live subscription and queues a fresh arm
        // behind it (confirmed by the "same-id re-attach" test above: armed,
        // disarmed, armed) - park THAT fresh arm, not the initial one. reset_hang()
        // is required before each REUSE of the hang gate on the same FakeBackend
        // (its own doc comment: entered_hang_/released_ latch permanently true
        // after one release_hang() cycle) - without it, wait_entered_hang() below
        // returns immediately-true on iteration 1+ from the STALE prior cycle's
        // flag, before the redeploy's own claim even exists yet, which raced
        // detach_all() against nothing and produced a false failure here.
        b->reset_hang();
        b->hang_next_arm.store(true);
        auto fut = std::async(std::launch::async, [&] {
            return rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", false), true);
        });
        // cpp-safety Gate-3 finding (this review round): a Cleanup guard between
        // `fut`'s declaration and the throwing REQUIRE below, matching the
        // established idiom elsewhere in this file (see the "detach_all withdraws
        // a rule that is still only CLAIMED" test below) - without it, a REQUIRE
        // failure here would unwind straight into fut's destructor, which blocks
        // until the parked worker resolves; nothing on that path ever calls
        // release_hang(), so the worker - and the whole runtime/backend graph its
        // completion closure keeps alive - would leak for the rest of the process.
        // cpp-expert Gate-3 finding (this review round): `releaser` is declared
        // default-constructed HERE, alongside `cleanup`, rather than at its
        // construction point below - `detach_all()` is not noexcept, and a
        // joinable `std::thread` destroyed mid-unwind is std::terminate(), not a
        // catchable exception. `cleanup`'s destructor now joins it too (harmless
        // no-op if never started, or already joined on the normal path), matching
        // this file's own "stop_everything" precedent (declare the thread first,
        // the guard after, so the guard's destructor - which runs first - can
        // safely join a still-live thread before that thread's own destructor
        // would otherwise abort the process).
        std::thread releaser;
        struct Cleanup {
            FakeBackend* backend;
            std::thread* releaser_thread;
            ~Cleanup() {
                backend->release_hang();
                if (releaser_thread->joinable())
                    releaser_thread->join();
            }
        } cleanup{b.get(), &releaser};
        REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

        // Race: release the parked arm (letting its completion callback try to
        // commit) on one thread while detach_all() runs on this one. On odd
        // iterations, give the callback thread a small head start so it sometimes
        // wins registry_mu_ instead of detach_all() always winning by default
        // timing - both orderings are legal (a clean withdraw-then-disarm, or a
        // legitimate commit-then-detach); what must never happen is either thread
        // observing torn/partial state.
        releaser = std::thread([&] { b->release_hang(); });
        if (i % 2 == 1)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        rt->detach_all();
        releaser.join();
        const auto fut_result = fut.get(); // either a real generation or "withdrawn" is valid here
        if (fut_result.has_value()) {
            saw_committed = true;
        } else {
            // cpp-expert Gate-3 finding (this review round): check the SPECIFIC
            // error, matching the precedent this comment cites (the "detach_all
            // withdraws a rule that is still only CLAIMED" test's own
            // CHECK(gen.error() == "withdrawn")) - a bare has_value()==false would
            // silently misclassify a future, different error class (e.g. a
            // deadline timeout, unreachable today per Config::backend_op_deadline's
            // 5s default and this race resolving in milliseconds) as the expected
            // "withdrawn" outcome instead of catching the drift.
            CHECK(fut_result.error() == "withdrawn");
            saw_withdrawn = true;
        }

        const auto epoch_after = rt->application_fence_for_test().first;
        INFO("iteration " << i << " epoch_before=" << epoch_before << " epoch_after=" << epoch_after
                          << " rule_count=" << rt->rule_count()
                          << " armed_key_count=" << rt->armed_key_count());
        CHECK(epoch_after == epoch_before + 1); // detach_all() ran exactly once, bumped exactly once
        // Both race outcomes settle asynchronously off-lock (submit_disarm_off_lock /
        // the executor's own completion dispatch) - spin rather than a bare CHECK
        // immediately after detach_all() returns.
        REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 0 && rt->armed_key_count() == 0; },
                                       std::chrono::seconds(10)));
        REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 0; },
                                       std::chrono::seconds(10)));
    }
    // The claim this test actually makes - both orderings converge safely - is
    // only checked if both orderings actually happened at least once.
    CHECK(saw_withdrawn);
    CHECK(saw_committed);
}

TEST_CASE("status_for_rule reflects the last committed verdict; nullopt for an unattached rule",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    CHECK_FALSE(rt->status_for_rule("ghost").has_value());

    r->file = read_known(FileSnapshot{.exists = true});
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);

    const auto st = rt->status_for_rule("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->in_unknown);
    REQUIRE(st->last_compliant.has_value());
    CHECK(*st->last_compliant); // file exists, expect_present=true -> compliant

    r->file = read_unknown<FileSnapshot>("transient");
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Convergence);
    const auto st2 = rt->status_for_rule("r1");
    REQUIRE(st2.has_value());
    CHECK(st2->in_unknown);
}

TEST_CASE("the outbox-enqueue waker fires on a compliance commit and on attach/detach lifecycle "
          "entries",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    std::atomic<int> wakes{0};
    rt->set_outbox_enqueue_waker([&] { wakes.fetch_add(1); });

    r->file = read_known(FileSnapshot{.exists = true});
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    // The "armed" lifecycle enqueue. Since rung 9c R5.2 the commit (and this waker)
    // runs on the executor worker, whose drain notifies the attach waiter BEFORE it
    // fires the wakers (a pinned ordering: "a parked completion callback keeps ...
    // the waiter returns before the waker parks", below), so attach_rule() can
    // return a scheduler tick ahead of the wake. Liveness, not a synchronous count
    // (governance qe-201 - reproduced under CPU starvation as `0 >= 1`).
    CHECK(yuzu::test::spin_until([&] { return wakes.load() >= 1; }));

    const int before_eval = wakes.load();
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    CHECK(wakes.load() > before_eval); // the compliant-edge commit

    const int before_detach = wakes.load();
    rt->detach_rule("r1");
    CHECK(wakes.load() > before_detach); // the "disarmed" lifecycle enqueue
}

TEST_CASE("a copied outbox-enqueue waker outliving its installer is a harmless no-op",
          "[spark][runtime]") {
    // Mirrors the already-shipped pending_initial_waker_ lifetime test: a
    // waker capturing only shared, still-alive state must be safe to invoke
    // after whatever installed it is gone.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    auto flag = std::make_shared<std::atomic<bool>>(false);
    rt->set_outbox_enqueue_waker([flag] { flag->store(true); });
    auto copied = rt->outbox_enqueue_waker_for_test();
    rt->set_outbox_enqueue_waker({}); // clear the installed one
    REQUIRE(copied);
    copied(); // the copy still runs fine
    CHECK(flag->load());
}

TEST_CASE("lifecycle_backpressure_drops counts a full audit log without blocking the arm",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // clamped up to the one-max-batch floor
    auto rt = make_rt(r, b, cfg);

    // Fill the lifecycle log to capacity, then churn one rule's arm/disarm on top. Paged in
    // directly because the window is floored at a whole maximum-size batch, so filling it via
    // rule churn alone would take hundreds of attaches to say the same thing.
    const std::size_t cap = rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rt->try_page_batch(std::move(fill)).added == cap);
    REQUIRE(rt->lifecycle_headroom() == 0);
    for (int i = 0; i < 5; ++i)
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    CHECK(rt->lifecycle_backpressure_drops() > 0);
    // #2233 item 7: 5 attaches each drop at capacity (5 rejected "armed" entries), but
    // the log-once branch (enqueue_lifecycle_locked's own == 1 gate) must fire exactly
    // ONCE - proving the log-once logic actually gates repeats, not just that it
    // doesn't crash under repetition. Direct proof via the _for_test observable
    // (LogCapture cannot see this: guardian_spark_runtime.cpp is compiled into
    // libyuzu_agent_core.so, and its own doc comment documents the logger-swap not
    // reliably crossing that shared-library boundary).
    CHECK(rt->lifecycle_backpressure_log_fires_for_test() == 1);
    // The arm itself still succeeded throughout - the audit trail never blocks
    // the real detection-capability change. rung 9c R5.2 (governance qe-304): the 5
    // attach_rule() calls above are unchecked and same-key ("r1"), each one
    // superseding the prior generation's claim; under CPU contention a caller can
    // hit its own waiter deadline (waiter_abandoned) and return before the
    // completion callback commits the LAST generation into rules_/keys_ - a
    // transient race between this synchronous check and the async commit, not a
    // permanent retention (unlike qe-303's detach_all - a further same-key event
    // isn't needed here, the in-flight claim's own completion lands on its own).
    // A bounded wait is valid and sufficient.
    CHECK(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }));
    CHECK(b->arms.load() >= 1);
}

// ── Durable-journal staging (item 7 PR-Ag C2) ────────────────────────────────

TEST_CASE("attach_rule stages a durable record; its event_id matches the wire event",
          "[spark][runtime][journal]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    auto staged = rt->snapshot_pending().records;
    REQUIRE(staged.size() == 1);
    CHECK(staged[0]->rule_id == "r1");
    CHECK(staged[0]->kind == "armed");
    CHECK(staged[0]->enqueued_ns > 0);
    CHECK_FALSE(staged[0]->event_id.empty());

    // Mint-once: the durable record and the live wire event carry ONE id (rev-4.1 #4)
    // - a replay must reproduce it byte-for-byte or the server sees a false Conflict.
    auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].event_id == staged[0]->event_id);
    CHECK(lc[0].lifecycle_kind == staged[0]->kind);
    CHECK(lc[0].guard_type == staged[0]->guard_type);
    // The drain pops the send window, NOT the staging vector.
    CHECK(rt->pending_journal_depth() == 1);
}

TEST_CASE("detach_rule stages a disarmed record after the armed one", "[spark][runtime][journal]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true)); // stages "armed"
    rt->detach_rule("r1");                                                         // ->0 edge, stages "disarmed"

    auto staged = rt->snapshot_pending().records;
    REQUIRE(staged.size() == 2);
    CHECK(staged[0]->kind == "armed");
    CHECK(staged[1]->kind == "disarmed");
    CHECK(staged[1]->rule_id == "r1");
}

TEST_CASE("a refused arm stages no durable record (no phantom)", "[spark][runtime][journal]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->fail_arm.store(true);
    auto rt = make_rt(r, b);
    CHECK_FALSE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true).has_value());
    CHECK(rt->snapshot_pending().records.empty()); // arm refused before enqueue → nothing staged
}

TEST_CASE("a throwing arm stages no durable record (no phantom)", "[spark][runtime][journal]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->throw_arm.store(true);
    auto rt = make_rt(r, b);
    // #2233 item 3: File runs off registry_mu_ via GuardianIoExecutor, which contains
    // a worker throw and returns it as an error rather than propagating it - see the
    // "a THROWING backend arm() rolls back..." test above for the full rationale.
    CHECK_FALSE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true).has_value());
    CHECK(rt->snapshot_pending().records.empty()); // rollback undid the arm; nothing staged
}

TEST_CASE("snapshot_pending is FIFO; erase_persisted_prefix drops the oldest N",
          "[spark][runtime][journal]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true));
    REQUIRE(rt->attach_rule("r3", file_spec("/c"), file_exists_rule("r3"), true));
    REQUIRE(rt->pending_journal_depth() == 3);

    auto staged = rt->snapshot_pending().records;
    REQUIRE(staged.size() == 3);
    CHECK(staged[0]->rule_id == "r1");
    CHECK(staged[2]->rule_id == "r3");

    rt->erase_persisted_prefix(2, rt->snapshot_pending().drops_at_snapshot); // drop the two oldest (r1, r2)
    REQUIRE(rt->pending_journal_depth() == 1);
    CHECK(rt->snapshot_pending().records[0]->rule_id == "r3");

    rt->erase_persisted_prefix(99, rt->snapshot_pending().drops_at_snapshot); // clamps to size
    CHECK(rt->pending_journal_depth() == 0);
}

// ── Replay: try_page_batch + page_into_window (item 7 PR-Ag C5) ───────────────

TEST_CASE("try_page_batch pages new entries into the send window", "[spark][runtime][journal]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    CHECK(rt->try_page_batch({lc_entry("r1", "e1"), lc_entry("r2", "e2")}).added == 2);
    auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 2);
    CHECK(lc[0].event_id == "e1");
    CHECK(lc[1].event_id == "e2");
}

TEST_CASE("try_page_batch skips entries already in the window (membership scan)",
          "[spark][runtime][journal]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    CHECK(rt->try_page_batch({lc_entry("r1", "e1")}).added == 1);
    // e1 already present; only e2 is net-new.
    CHECK(rt->try_page_batch({lc_entry("r1", "e1"), lc_entry("r2", "e2")}).added == 1);
}

TEST_CASE("try_page_batch defers a batch that does not fit the headroom", "[spark][runtime][journal]") {
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // clamped up to the one-max-batch floor
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);
    const std::size_t cap = rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill; // fill to exactly ONE free slot
    for (std::size_t i = 0; i + 1 < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rt->try_page_batch(std::move(fill)).added == cap - 1);
    // headroom is 1; a 2-entry batch is deferred WHOLE (never split).
    {   // A 0 return now carries WHY: blocked for headroom, not "already a member". That
        // distinction is what lets the journal tell a waiting backlog from an idle steady
        // state (#2345 Gate 3).
        const auto blocked = rt->try_page_batch({lc_entry("r2", "e2"), lc_entry("r3", "e3")});
        CHECK(blocked.added == 0);
        CHECK(blocked.blocked_for_headroom);
        CHECK(blocked.required == 2);
    }
    CHECK(rt->try_page_batch({lc_entry("r2", "e2")}).added == 1); // a 1-entry batch fits
}

TEST_CASE("page_into_window replays a persisted batch with provenance", "[spark][runtime][journal]") {
    PageRig rig;
    rig.persist("r1");
    auto stats = rig.journal->page_into_window(*rig.rt, /*now_ms=*/1'700'000'100'000);
    CHECK(stats.records_paged == 1);

    auto lc = drain_lifecycle(*rig.rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].event_id == "e-r1");
    CHECK(lc[0].journal_last_in_batch);         // provenance attached for the sent-label
    CHECK_FALSE(lc[0].journal_batch_key.empty());
}

TEST_CASE("page_into_window replays an \"errored\" record without quarantining it (#2818, "
          "enterprise-readiness Gate 6)",
          "[spark][runtime][journal]") {
    // Before this fix, guardian_lifecycle_journal.cpp's replay allowlist only recognized
    // "armed"/"disarmed" - an "errored" record (GuardianSparkRuntime::on_subscription_lost,
    // #2818) surviving a crash/restart before it drained live would have been silently
    // QUARANTINED here as tampered, destroying the exact audit record #2818 exists to
    // produce, in the exact scenario (durability across a restart) it's meant to survive.
    PageRig rig;
    rig.persist("r1", "errored");
    auto stats = rig.journal->page_into_window(*rig.rt, /*now_ms=*/1'700'000'100'000);
    CHECK(stats.records_paged == 1); // replayed, not quarantined
    CHECK(rig.journal->quarantined() == 0);

    auto lc = drain_lifecycle(*rig.rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].lifecycle_kind == "errored");
    CHECK(lc[0].event_id == "e-r1");
}

TEST_CASE("page_into_window quarantines a persisted row with an empty rule_id instead of replaying it",
          "[spark][runtime][journal]") {
    // persist() trusts that mint-time validation ran; a hand-edited or corrupt-but-parseable
    // row can still carry rule_id:"". The server refuses such an event at ingest, so replay
    // quarantines it (counted) rather than putting it on the wire.
    PageRig rig;
    rig.persist("");
    auto stats = rig.journal->page_into_window(*rig.rt, /*now_ms=*/1'700'000'100'000);
    CHECK(stats.records_paged == 0);
    CHECK(rig.journal->quarantined() == 1);
    CHECK(drain_lifecycle(*rig.rt).empty());
}

TEST_CASE("page_into_window does not re-page a windowed entry (skips entries already windowed)",
          "[spark][runtime][journal]") {
    PageRig rig;
    rig.persist("r1");
    const std::int64_t now = 1'700'000'100'000;
    CHECK(rig.journal->page_into_window(*rig.rt, now).records_paged == 1);
    // The window still holds e-r1 (not drained): a second pass re-considers it but membership
    // skips it - 0 net-new.
    CHECK(rig.journal->page_into_window(*rig.rt, now + 60'000).records_paged == 0);
}

TEST_CASE("page_into_window reaches the never-sent tail on a stable connection (fair rotation)",
          "[spark][runtime][journal]") {
    PageRig rig;
    const int N = 12; // > burst; the head keeps re-arriving as it is sent + popped
    for (int i = 0; i < N; ++i)
        rig.persist("r" + std::to_string(i));

    // Model a healthy connected agent: page, then drain (send + pop), each tick; the bucket
    // refills as the clock advances. Oldest-first (the old code) would re-send the head forever
    // and starve the tail; fair rotation must reach EVERY batch. (Design §10 mandated test.)
    std::set<std::string> ever_sent;
    std::int64_t t = 1'700'000'000'000;
    for (int tick = 0; tick < 80 && ever_sent.size() < static_cast<std::size_t>(N); ++tick) {
        rig.journal->page_into_window(*rig.rt, t);
        rig.rt->drain([&](const OutboxEntry& e) {
            if (e.domain == OutboxDomain::Lifecycle)
                ever_sent.insert(e.event_id);
            return SendResult::Sent;
        });
        t += 30'000; // 30 s / tick
    }
    CHECK(ever_sent.size() == static_cast<std::size_t>(N)); // no tail starvation
}

TEST_CASE("page_into_window bounds net-new work per pass (rate limit)", "[spark][runtime][journal]") {
    PageRig rig;
    for (int i = 0; i < 20; ++i)
        rig.persist("r" + std::to_string(i));
    // One pass with a fresh bucket pages at most burst + the single-batch overshoot; the rest
    // are DELAYED (still journaled), never dropped.
    const auto s = rig.journal->page_into_window(*rig.rt, 1'700'000'000'000);
    CHECK(s.batches_paged >= 1);
    CHECK(s.batches_paged <= 6); // burst (5) + 1 overshoot
    CHECK(drain_lifecycle(*rig.rt).size() == s.batches_paged);
}

// ── #2364 headroom-blocked EPISODE state ──────────────────────────────────────
// The regime test: the episode clock must SURVIVE a pass that places small batches
// while the big one stays blocked - that is the exact starvation channel #2364
// documents, and the design this replaced (clear-on-placement) zeroed the clock on
// every such pass, measuring nothing (Sol + Kimi opine, 2026-07-23).

TEST_CASE("#2364 episode: survives small-batch placement while the big batch is blocked",
          "[spark][runtime][journal]") {
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // clamped up to the one-max-batch floor (256)
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    // Fill the window to headroom 3.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i + 3 < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap - 3);

    // ONE 4-record batch (blocked: needs 4 > 3) + one 1-record batch (fits).
    std::vector<std::shared_ptr<const JournalRecord>> big;
    for (int i = 0; i < 4; ++i)
        big.push_back(std::make_shared<const JournalRecord>(
            JournalRecord{.rule_id = "big", .generation = 1, .event_id = "e-big-" + std::to_string(i),
                          .enqueued_ns = 1'700'000'000'000'000'000, .kind = "armed",
                          .guard_type = "file", .rule_name = "n"}));
    REQUIRE(rig.journal->persist(big, nullptr, kJournalPersistUnbounded, kJournalPersistUnbounded) == 4);
    rig.persist("small");

    CHECK(rig.journal->headroom_blocked_since_for_test() == -1); // no episode yet

    const std::int64_t t0 = 1'700'000'000'000;
    const auto s1 = rig.journal->page_into_window(*rig.rt, t0);
    CHECK(s1.headroom_blocked);
    CHECK(s1.records_paged == 1); // the small batch placed IN THE SAME PASS
    const auto since1 = rig.journal->headroom_blocked_since_for_test();
    CHECK(since1 >= 0); // episode started

    // Second blocked pass: set-if-unset must HOLD the original stamp, not re-stamp -
    // re-stamping is the sawtooth that pins the age at ~0 under sustained starvation.
    const auto s2 = rig.journal->page_into_window(*rig.rt, t0 + 60'000);
    CHECK(s2.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since1);

    // The age accessor takes the caller's steady now: exact age, and saturating (a now
    // at-or-before the stamp reads 0, never an unsigned wrap).
    CHECK(rig.journal->headroom_blocked_age_ms(since1 + 5'000) == 5'000);
    CHECK(rig.journal->headroom_blocked_age_ms(since1) == 0);
    CHECK(rig.journal->headroom_blocked_age_ms(since1 - 1) == 0);

    // Recovery: drain the window, then a pass that classifies EVERY candidate with no
    // block observed (a full clean sweep) clears the episode.
    drain_lifecycle(*rig.rt);
    const auto s3 = rig.journal->page_into_window(*rig.rt, t0 + 120'000);
    CHECK_FALSE(s3.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == -1);
    CHECK(rig.journal->headroom_blocked_age_ms(t0) == 0); // no episode -> age 0
}

TEST_CASE("#2364 episode: a clean SLICE of a >128-candidate journal must not clear it",
          "[spark][runtime][journal]") {
    // A pass scans at most kJournalPageMaxBatchesPerPass (128) candidates, so with more
    // candidates than that a clean pass proves nothing about the unscanned tail -
    // clearing on it would sawtooth the gauge in the big-journal regime (both external
    // reviewers, independently). Clearing waits for accumulated block-free coverage of
    // the full candidate set.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // floor 256
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    // 130 journal batches whose records are ALREADY in the window (need==0 candidates:
    // cleanly classified, never a blockage, and - crucially - no token spend), plus one
    // OLDEST 1-record batch that cannot fit (headroom 0) and starts the episode.
    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        // Mint the key through the production helper: the timestamp is IN the key, and the
        // maintenance passes order and expire by it, so a hand-written key would be corruption.
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    const std::int64_t base_ts = 1'700'000'000'000;
    const std::string blocked_key = write_batch("aaa", 0, base_ts - 1'000, "e-blk"); // oldest
    std::vector<OutboxEntry> windowed;
    for (int i = 0; i < 130; ++i) {
        const auto id = std::to_string(i);
        write_batch("bbb", static_cast<std::uint64_t>(i), base_ts + i, "e-r" + id);
        windowed.push_back(lc_entry("r" + id, "e-r" + id));
    }
    // Fill the window COMPLETELY: the 130 candidate ids + filler to capacity.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    for (std::size_t i = 130; i < cap; ++i)
        windowed.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(windowed)).added == cap);

    // Pass 1: headroom 0, the oldest candidate needs a slot -> blocked, episode starts.
    const auto s1 = rig.journal->page_into_window(*rig.rt, base_ts + 50'000);
    CHECK(s1.headroom_blocked);
    const auto since = rig.journal->headroom_blocked_since_for_test();
    REQUIRE(since >= 0);

    // The blocked batch gets a durable sent-label (as if delivered), so ordinary passes
    // now SKIP it - every remaining candidate classifies cleanly (already windowed).
    REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(blocked_key), ""));

    // Pass 2: 131 candidates, slice cap 128 -> a CLEAN pass that covered only a slice.
    // The old clear-on-clean-pass rule would clear here; the episode must survive.
    const auto s2 = rig.journal->page_into_window(*rig.rt, base_ts + 110'000);
    CHECK_FALSE(s2.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since);

    // Pass 3: accumulated block-free coverage (128 + 128) now spans all 131 candidates
    // -> the episode clears.
    const auto s3 = rig.journal->page_into_window(*rig.rt, base_ts + 170'000);
    CHECK_FALSE(s3.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == -1);
}

TEST_CASE("#2364 episode: shrink-churn cannot clear it early (distinct coverage, not a count)",
          "[spark][runtime][journal]") {
    // THE Fable-review regression (2026-07-23). A coverage COUNT compared against the
    // current candidate-set size clears early when prune eviction removes
    // already-counted candidates between passes: the count survives, the bar drops, and
    // the episode clears before the rotation ever re-reaches the still-blocked batch -
    // re-opening the sawtooth in exactly the #2364 shrink-churn regime. Distinct-key
    // coverage must keep the episode alive until every SURVIVING candidate has itself
    // been observed block-free.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // floor 256
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    const std::int64_t base_ts = 1'700'000'000'000;
    // Oldest: the blocked batch (1 net-new record, and the window will be full).
    write_batch("aaa", 0, base_ts - 1'000, "e-blk");
    // 260 newer batches, all sent-labelled: they classify cleanly (skip-sent) without
    // needing window room, and 260 > 2x the 128-per-pass slice so full coverage takes
    // more than two passes.
    std::vector<std::string> clean_keys;
    for (int i = 0; i < 260; ++i) {
        const auto id = std::to_string(i);
        const std::string key =
            write_batch("bbb", static_cast<std::uint64_t>(i), base_ts + i, "e-r" + id);
        REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(key), ""));
        clean_keys.push_back(key);
    }
    // Window completely full -> the blk batch can never place.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap);

    // Pass 1: the oldest candidate blocks at headroom 0 -> episode starts.
    const auto s1 = rig.journal->page_into_window(*rig.rt, base_ts + 50'000);
    REQUIRE(s1.headroom_blocked);
    const auto since = rig.journal->headroom_blocked_since_for_test();
    REQUIRE(since >= 0);

    // Pass 2: a clean 128-candidate slice (cursor sits after blk), coverage 128 of 261.
    const auto s2 = rig.journal->page_into_window(*rig.rt, base_ts + 110'000);
    CHECK_FALSE(s2.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since);

    // Prune-eviction stand-in: delete the 128 candidates pass 2 just classified. A
    // count-based rule now holds 128 counted classifications against a 133-candidate
    // set - pass 3's clean slice would push it to 256 >= 133 and clear spuriously.
    for (int i = 0; i < 128; ++i)
        REQUIRE(rig.kv->del(kJournalNamespace, clean_keys[static_cast<std::size_t>(i)]));

    // Pass 3: another clean slice (128 of the 132 remaining cleans; blk still not
    // reached). The still-blocked batch has NOT been observed block-free, so the
    // episode MUST survive - this is the assertion the count rule fails.
    const auto s3 = rig.journal->page_into_window(*rig.rt, base_ts + 170'000);
    CHECK_FALSE(s3.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since);

    // Pass 4: the rotation finishes the cleans and wraps back to blk - still blocked,
    // and set-if-unset holds the ORIGINAL stamp (the episode was continuous).
    const auto s4 = rig.journal->page_into_window(*rig.rt, base_ts + 230'000);
    CHECK(s4.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since);
}

TEST_CASE("#2364 episode: a stop-truncated pass with FULL coverage still does not clear",
          "[spark][runtime][journal]") {
    // Drives the in-loop stopping_ break (the only writer of stop_truncated) via the
    // test-only per-candidate hook - no external sequence can land a stop between
    // candidates deterministically. DISCRIMINATING setup (governance Gate 3 QE): the
    // truncated pass completes the coverage of EVERY candidate before the stop lands,
    // so if the stop_truncated guard were deleted the footer's covered-check would
    // evaluate TRUE and clear - this test flips on exactly that mutation, unlike a
    // partial-coverage truncation where the missing keys also block the clear.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // floor 256
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    // Same 131-candidate scaffold as the clean-slice test: blk oldest, 130 batches
    // whose records are pre-windowed (need==0 -> clean, token-free classifications).
    const std::int64_t base_ts = 1'700'000'000'000;
    const std::string blocked_key = write_batch("aaa", 0, base_ts - 1'000, "e-blk");
    std::vector<OutboxEntry> windowed;
    for (int i = 0; i < 130; ++i) {
        const auto id = std::to_string(i);
        write_batch("bbb", static_cast<std::uint64_t>(i), base_ts + i, "e-r" + id);
        windowed.push_back(lc_entry("r" + id, "e-r" + id));
    }
    const std::size_t cap = rig.rt->lifecycle_headroom();
    for (std::size_t i = 130; i < cap; ++i)
        windowed.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(windowed)).added == cap);

    // Pass 1: blocked at blk -> episode starts. Then label blk as delivered so every
    // candidate classifies cleanly from here on.
    REQUIRE(rig.journal->page_into_window(*rig.rt, base_ts + 50'000).headroom_blocked);
    const auto since = rig.journal->headroom_blocked_since_for_test();
    REQUIRE(since >= 0);
    REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(blocked_key), ""));

    // Pass 2: ordinary clean 128-slice (covers bbb0..bbb127). Survives - partial.
    (void)rig.journal->page_into_window(*rig.rt, base_ts + 110'000);
    REQUIRE(rig.journal->headroom_blocked_since_for_test() == since);

    // Pass 3: the rotation continues at bbb128, bbb129, then blk - after those THREE
    // classifications coverage of all 131 candidates is complete. Stop on the 4th
    // examined candidate: the pass is truncated AFTER coverage completed, so ONLY the
    // stop_truncated guard stands between this pass and a (wrong) clear.
    int classify_calls = 0;
    rig.journal->set_post_classify_hook_for_test([&] {
        if (++classify_calls == 4)
            rig.journal->request_stop();
    });
    const auto s3 = rig.journal->page_into_window(*rig.rt, base_ts + 170'000);
    CHECK_FALSE(s3.headroom_blocked);
    CHECK(classify_calls == 4); // truncated mid-loop, after the coverage-completing 3rd
    CHECK(rig.journal->headroom_blocked_since_for_test() == since); // NOT cleared
    // #2452 Gate 7: a stop-truncated pass placed nothing and did not verify a clean idle backlog,
    // so it is not "verified idle". This pins the `stop_truncated` tail term - the one governance
    // Gate 8 found unpinned: with records_paged==0 and every other term false, deleting
    // `!stop_truncated` from the tail conjunction would flip this to true.
    CHECK(s3.records_paged == 0);
    CHECK_FALSE(s3.progress_or_verified_idle);
}

TEST_CASE("#2364 episode: restart after clear - a fresh episode stamps and clears cleanly",
          "[spark][runtime][journal]") {
    // Guards the epoch-reset path (governance Gate 3 QE): after block -> clear, a
    // SECOND blocking episode must get its own fresh stamp and must itself be
    // clearable - i.e. the clear really reset the coverage set, and no stale coverage
    // from epoch 1 lets epoch 2 clear early (or blocks it from clearing at all).
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1;
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i + 3 < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap - 3);

    // Episode 1: a 4-record batch blocks against headroom 3.
    std::vector<std::shared_ptr<const JournalRecord>> big;
    for (int i = 0; i < 4; ++i)
        big.push_back(std::make_shared<const JournalRecord>(
            JournalRecord{.rule_id = "big", .generation = 1, .event_id = "e-big-" + std::to_string(i),
                          .enqueued_ns = 1'700'000'000'000'000'000, .kind = "armed",
                          .guard_type = "file", .rule_name = "n"}));
    REQUIRE(rig.journal->persist(big, nullptr, kJournalPersistUnbounded, kJournalPersistUnbounded) == 4);
    const std::int64_t t0 = 1'700'000'000'000;
    REQUIRE(rig.journal->page_into_window(*rig.rt, t0).headroom_blocked);
    REQUIRE(rig.journal->headroom_blocked_since_for_test() >= 0);

    // Clear episode 1: drain frees the window; the next pass places big (full clean
    // coverage of the single candidate).
    drain_lifecycle(*rig.rt);
    (void)rig.journal->page_into_window(*rig.rt, t0 + 60'000);
    REQUIRE(rig.journal->headroom_blocked_since_for_test() == -1);

    // Episode 2: a fresh 2-record batch against a re-filled window (headroom 1).
    const std::size_t headroom_now = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> refill;
    for (std::size_t i = 0; i + 1 < headroom_now; ++i)
        refill.push_back(lc_entry("fill2", "g" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(refill)).added == headroom_now - 1);
    std::vector<std::shared_ptr<const JournalRecord>> big2;
    for (int i = 0; i < 2; ++i)
        big2.push_back(std::make_shared<const JournalRecord>(
            JournalRecord{.rule_id = "big2", .generation = 1, .event_id = "e-b2-" + std::to_string(i),
                          .enqueued_ns = 1'700'000'000'000'000'000, .kind = "armed",
                          .guard_type = "file", .rule_name = "n"}));
    REQUIRE(rig.journal->persist(big2, nullptr, kJournalPersistUnbounded, kJournalPersistUnbounded) == 2);
    const auto s3 = rig.journal->page_into_window(*rig.rt, t0 + 120'000);
    CHECK(s3.headroom_blocked);
    const auto since2 = rig.journal->headroom_blocked_since_for_test();
    CHECK(since2 >= 0); // fresh episode stamped after a genuine -1

    // And episode 2 clears on recovery exactly like episode 1 did.
    drain_lifecycle(*rig.rt);
    (void)rig.journal->page_into_window(*rig.rt, t0 + 180'000);
    CHECK(rig.journal->headroom_blocked_since_for_test() == -1);
}

TEST_CASE("#2364 episode: early returns leave the state untouched",
          "[spark][runtime][journal]") {
    // Every return before the end-of-pass update - stop, no token, scan failure - must
    // neither start nor clear an episode: an examination that never ran refutes nothing.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1;
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap);
    rig.persist("blk"); // 1 net-new record, headroom 0 -> blocks when a pass runs

    const std::int64_t t0 = 1'700'000'000'000;
    // A failed journal scan returns before the update: no episode may start.
    rig.journal->inject_page_read_failures_for_test(1);
    (void)rig.journal->page_into_window(*rig.rt, t0);
    CHECK(rig.journal->headroom_blocked_since_for_test() == -1);

    // A real pass starts it.
    (void)rig.journal->page_into_window(*rig.rt, t0 + 30'000);
    const auto since = rig.journal->headroom_blocked_since_for_test();
    REQUIRE(since >= 0);

    // After request_stop() the pass returns at the entry gate: state untouched.
    rig.journal->request_stop();
    (void)rig.journal->page_into_window(*rig.rt, t0 + 60'000);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since);
}

TEST_CASE("page_into_window prunes an expired batch before replaying (boot barrier)",
          "[spark][runtime][journal]") {
    PageRig rig;
    // Both batches written directly with CONTROLLED ts_ms (persist would stamp real-now).
    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    write_batch("old", 0, 1000, "e-old");             // ancient → older than 7 days
    write_batch("new", 0, 1'700'000'000'000, "e-new"); // recent

    // The barrier prunes before paging: the ts_ms=1000 batch ages out and is never replayed.
    auto stats = rig.journal->page_into_window(*rig.rt, 1'700'000'050'000LL);
    CHECK(stats.records_paged == 1);
    CHECK(rig.journal->batches_pruned() == 1); // the expired batch pruned by the barrier
    auto lc = drain_lifecycle(*rig.rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].event_id == "e-new");
}

TEST_CASE("page_into_window pages NOTHING when the boot prune's scan fails (#2303 C4)",
          "[spark][runtime][journal]") {
    PageRig rig;
    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    // Both recent (neither ages out), so ONLY the count cap can evict - and only a prune whose
    // scan succeeds can apply it.
    write_batch("aaa", 0, 1'700'000'000'000, "e-older");
    write_batch("bbb", 0, 1'700'000'001'000, "e-newer");
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/1,
                                               /*max_bytes=*/std::size_t(-1), 100);

    // The boot barrier's scan fails. Latching only on read_ok (M5) already kept the barrier
    // un-latched, but the pass used to FALL THROUGH and replay anyway - handing the runtime
    // exactly the over-cap candidates a good prune would have evicted, on the one pass the
    // barrier exists to protect.
    rig.journal->inject_read_failures_for_test(1);
    const auto blocked = rig.journal->page_into_window(*rig.rt, 1'700'000'050'000LL);
    CHECK(blocked.records_paged == 0);
    CHECK(blocked.batches_paged == 0);
    CHECK(drain_lifecycle(*rig.rt).empty());
    CHECK(rig.journal->prune_failures() == 1); // counted, not silent

    // Self-correcting: the failure latched nothing. The next pass prunes cleanly, applies the
    // count cap, and replays only the survivor.
    const auto ok = rig.journal->page_into_window(*rig.rt, 1'700'000'110'000LL);
    CHECK(rig.journal->batches_pruned() == 1);
    CHECK(ok.records_paged == 1);
    auto lc2 = drain_lifecycle(*rig.rt);
    REQUIRE(lc2.size() == 1);
    CHECK(lc2[0].event_id == "e-newer"); // the oldest was evicted by the cap, never replayed
}

TEST_CASE("page_into_window stops enqueuing once request_stop is signalled (stop-race gate)",
          "[spark][runtime][journal]") {
    PageRig rig;
    for (int i = 0; i < 4; ++i)
        rig.persist("r" + std::to_string(i));
    rig.journal->request_stop();
    // A page pass after stop began must not mutate the window.
    CHECK(rig.journal->page_into_window(*rig.rt, 1'700'000'100'000).records_paged == 0);
    CHECK(drain_lifecycle(*rig.rt).empty());
}

TEST_CASE("a paged batch's last entry, when sent, gets a sent-label (send-wrap logic)",
          "[spark][runtime][journal]") {
    PageRig rig;
    rig.persist("r1");
    REQUIRE(rig.journal->page_into_window(*rig.rt, 1'700'000'100'000).records_paged == 1);

    // Drain with the same wrap wire_spark_engine installs: on a Sent last-in-batch paged
    // entry, write the sent-label.
    rig.rt->drain([&](const OutboxEntry& e) {
        if (e.domain == OutboxDomain::Lifecycle && e.journal_last_in_batch &&
            !e.journal_batch_key.empty())
            rig.journal->mark_batch_sent(e.journal_batch_key);
        return SendResult::Sent;
    });
    CHECK(rig.journal->sent_labels_written() == 1);
    auto sent = rig.kv->list_entries(kJournalNamespace, kSentKeyPrefix);
    REQUIRE(sent.has_value());
    CHECK(sent->size() == 1);
}

TEST_CASE("concurrent pagers + a drainer do not race (TSan checkpoint)",
          "[spark][runtime][journal][tsan]") {
    // #4153: redesigned off a real on-disk KvStore + unbounded `while(!stop)` worker
    // loops, whose termination depended on the MAIN thread winning lock races against
    // spinning workers - that starved under contention and caused real CI stalls
    // (#2373, #2345, #4018). Every worker below instead runs a FIXED, bounded number
    // of iterations against an in-memory FakeJournalStore, so termination depends on
    // nothing but each worker's own loop counter, never on main's progress. Dependency
    // graph (acyclic, every wait is on finite work, nothing ever waits on main): the 3
    // pagers each count down `first_pass` once, after their OWN first completed
    // page_into_window call; main blocks on `first_pass` before doing its own passes;
    // the drainer polls `pagers_done` (a non-blocking try_wait, real work every
    // iteration) between drain_bounded calls and issues one final drain once it fires.
    // `workers` is declared LAST (after the rig and every latch) so it destructs FIRST
    // on any REQUIRE unwind, joining every thread - each bounded by its own fixed loop,
    // none blocked on anything main provides - before the latches they might still be
    // touching are destroyed.
    FakeStoreRig rig;

    // Seed 20 batches with EXPLICIT 2023 timestamps, never via persist() (which stamps
    // real wall-clock NOW and made the pre-#4153 test's "walks forward to drive the
    // age-cutoff logic" claim hollow: a fixed-2023 prune clock can never age-evict a
    // real-2026-stamped persist() batch).
    constexpr std::int64_t kBaseTs = 1'672'531'200'000; // 2023-01-01T00:00:00Z
    for (int i = 0; i < 20; ++i)
        rig.seed_batch(kBaseTs + i, "r" + std::to_string(i));

    // Retention small enough that the pruner's own forward-walking clock (below)
    // genuinely crosses the age boundary within this test's bounded iteration count -
    // real age eviction, not merely the count/byte caps QE-1 (below) already exercises.
    rig.journal->set_retention_limits_for_test(/*days=*/1, /*max_batches=*/1000,
                                               /*max_bytes=*/static_cast<std::size_t>(-1),
                                               /*max_quarantine=*/100);

    constexpr int kIters = 300;
    constexpr int kMain = 200;
    std::latch first_pass{3};
    std::latch pagers_done{3};
    std::atomic<bool> prune_evicted{false}; // set once the pruner's age eviction has landed
    std::atomic<std::size_t> sends{0};
    // The production journaled_send wrap (guardian_engine.cpp): a paged batch's LAST
    // entry, once sent, gets a durable sent-label - the journal's THIRD store caller,
    // exercised here (not just claimed) alongside the pagers and the pruner.
    const auto send = [&](const OutboxEntry& e) {
        if (e.domain == OutboxDomain::Lifecycle && e.journal_last_in_batch &&
            !e.journal_batch_key.empty())
            rig.journal->mark_batch_sent(e.journal_batch_key);
        sends.fetch_add(1, std::memory_order_relaxed);
        return SendResult::Sent;
    };

    // Governance Gate 8 finding (#4153 round 3, four independent reviewers, one
    // empirically reproduced with a live 285s hang): if `first_pass` never releases
    // because of a counting/latch regression - NOT a genuine deadlock inside
    // page_into_window itself, which no test-side mechanism can un-stick - the pruner
    // below used to sit in an unbounded `first_pass.wait()` even after main's own
    // bounded_wait (further below) already FAILed and started tearing down; `workers`'
    // destructor then hung forever trying to join it. `stoppable_wait` gives the pruner
    // a PortableStopToken (this file's own portable std::jthread/std::stop_token
    // replacement, defined above FakeStoreRig - Apple Clang's libc++ lacks the real
    // ones, see that definition's comment) supplied automatically to a callable that
    // accepts it, so ~PortableJThread's implicit request-then-join actually releases
    // it - false only for a real production hang inside page_into_window, which stays
    // fundamentally untestable this way.
    const auto stoppable_wait = [](auto&& ready, PortableStopToken stoken) {
        while (!ready()) {
            if (stoken.stop_requested())
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
        return true;
    };

    std::vector<PortableJThread> workers;
    for (int p = 0; p < 3; ++p)
        workers.emplace_back([&, p] {
            std::int64_t t = kBaseTs + p * 1000;
            for (int i = 0; i < kIters; ++i) {
                rig.journal->page_into_window(*rig.rt, t);
                if (i == 0)
                    first_pass.count_down();
                t += 10'000; // advance the clock so the paging bucket keeps refilling
            }
            pagers_done.count_down();
        });
    // A RETENTION thread, not only pagers (#2345 Gate 8 cpp-safety): prune_locked_ and
    // page_into_window hand three non-atomic members between them - last_prune_now_ms_,
    // last_age_cutoff_, pruned_cutoff_valid_ - a handoff pagers alone never exercise
    // concurrently. The ~8.3-hour step stays well under the 1-day retention window, so
    // no single pass ever trips the forward-clock-jump guard on step size alone - but by
    // the 4th call the CUMULATIVE walk has already crossed 1 day, ageing all 20 seeded
    // batches out at once: that pass is declined once (the guard's own
    // would-wipe-everything protection - #2360/#2361's "clock-guarded retention"
    // family), and the very next call, seeing the identical fact set, proceeds and
    // evicts. TRIPWIRE (governance Gate 4 finding, #4153 round 3): this decline-then-
    // proceed sequence depends on `already_reported`'s dedup key NOT including now_ms
    // (common/include/yuzu/audit_retention_rules.hpp's Facts, compared in
    // guardian_lifecycle_journal.cpp) - if a future change adds a
    // clock reading to that key, every pass here reads as a NEW anomaly, eviction never
    // proceeds, and `prune_evicted` never fires; the `bounded_wait` below will FAIL this
    // test with an attributed message rather than hang, but a red run on exactly this
    // assertion after such a change should look here first, not assume a fresh
    // concurrency regression. Waits on `first_pass` FIRST - the same gate main waits on - so the pagers
    // get at least one crack at the seeded batches (the paging bucket starts pre-filled
    // to its burst size, so even an unadvanced first pass can place several) before
    // ageing can start; without that gate, a pruner that happened to run ahead of every
    // pager under contention could evict all 20 seeded batches before any of them were
    // ever paged, leaving records_paged()/sends/sent_labels_written() at zero (#4153
    // round 2, measured under load). Once unblocked, the eviction itself must still
    // land within the first handful of iterations, not near the end of this loop's
    // budget: request_stop() (below, from main) makes every subsequent prune() call a
    // no-op. That is not by itself a GUARANTEE the pruner beats main to it either - main
    // additionally blocks on `prune_evicted` before calling request_stop() (also #4153
    // round 2), which is what actually makes this deterministic; the step size here
    // only keeps that wait short.
    workers.emplace_back([&](PortableStopToken stoken) {
        if (!stoppable_wait([&] { return first_pass.try_wait(); }, stoken))
            return; // request_stop() fired before first_pass ever released - nothing to prune
        std::int64_t t = kBaseTs;
        for (int i = 0; i < kIters; ++i) {
            rig.journal->prune(t);
            if (rig.journal->batches_pruned() > 0) {
                prune_evicted.store(true, std::memory_order_release);
                prune_evicted.notify_all();
            }
            t += 30'000'000;
        }
    });
    // Governance follow-up (#4153 round 4, redesigned per external review after an
    // earlier attempt here was found unsafe and reverted): stop_token-aware, but ONLY
    // ever meaningfully cancelled on the FAILURE path below (main's own bounded_wait on
    // pagers_done times out and throws, unwinding through `workers`' destructor, which
    // calls request_stop() on every element). On the SUCCESS path this stop_token is
    // never requested before the join loop, so this loop's own try_wait() condition is
    // what ends it - exactly as before - and it is never cut off while pagers may still
    // have unpaged work in flight.
    workers.emplace_back([&](PortableStopToken stoken) {
        while (!pagers_done.try_wait() && !stoken.stop_requested())
            rig.rt->drain_bounded(send, {.max_entries = 64});
        rig.rt->drain_bounded(send, {}); // final drain: whatever the last pass paged
    });

    // Main interleaves once every pager has completed at least one pass, then blocks
    // until the pruner has ACTUALLY evicted for age at least once - request_stop()
    // (next) turns every subsequent prune() call into a no-op, so calling it before the
    // pruner's own eviction pass would race that pass rather than deterministically
    // letting it land first. Only once both are satisfied does main signal stop (also
    // exercising the stop-race gate) while the fixed-iteration workers above may still
    // be mid-loop - exactly the shape of the production drain-worker/reconnect race
    // this checkpoint exists to prove race-free.
    //
    // All three of main's waits below (two here, plus `pagers_done` further down after
    // request_stop()) are bounded (governance Gate 4/5/6/8 finding, folded #4153
    // round 3): every worker's own loop is fixed-iteration, so under normal operation
    // these release in well under a second - the 30s ceiling only ever fires on a
    // genuine stuck-thread regression, converting what would otherwise be a silent,
    // unattributed ride to Meson's external 240s entry timeout into a named FAIL()
    // pointing at which rendezvous never happened. latch/atomic have no timed wait, so
    // this polls try_wait()/load() against a steady_clock deadline rather than blocking
    // outright - deliberately NOT a wall-clock cap on the test's PASS/FAIL logic itself
    // (that failure mode is what tests/meson.build's own history warns against): a fast
    // run and a run that takes 29s both still pass identically, only a run stuck past
    // 30s fails, and only with an explicit reason. The pruner's own `first_pass` wait
    // above uses `stoppable_wait`, not this, so a FAIL() here also unblocks it during
    // teardown (see that lambda's comment) rather than leaving it to hang - the one
    // exception being a genuine deadlock inside page_into_window itself, which no
    // wait-side mechanism on either thread can un-stick.
    const auto bounded_wait = [](auto&& ready, const char* what) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
        while (!ready()) {
            if (std::chrono::steady_clock::now() >= deadline)
                FAIL("timed out after 30s waiting for " << what);
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    };
    bounded_wait([&] { return first_pass.try_wait(); },
                 "first_pass (no pager completed its first page_into_window call)");
    for (int i = 0; i < kMain; ++i)
        rig.journal->page_into_window(*rig.rt, kBaseTs + 500'000 + i * 1000);
    bounded_wait([&] { return prune_evicted.load(std::memory_order_acquire); },
                 "prune_evicted (the pruner never evicted a batch for age)");

    rig.journal->request_stop();
    // Placed AFTER request_stop(), not before: this still exercises journal shutdown
    // while pagers may be mid-loop (the property the comment above names), and only
    // adds a bound on how long main then waits for them to genuinely finish - it does
    // NOT gate their own completion on anything main does. If this never releases (a
    // future regression dropping a pagers_done.count_down() call), the FAIL() below
    // unwinds through `workers`' destructor, which cancels the drainer before joining
    // (see its own comment) - the pruner's stop_token has nothing left to interrupt by
    // this point, since a pagers_done-stuck scenario implies first_pass/prune_evicted
    // already succeeded, meaning the pruner is long past its own only interruptible
    // point and just finishing its fixed, non-stop-checking loop. On the success path
    // nothing here requests any worker's stop_token.
    bounded_wait([&] { return pagers_done.try_wait(); },
                 "pagers_done (a pager never finished all its iterations)");
    for (auto& w : workers)
        w.join();

    INFO("fake store ops=" << rig.store->ops() << " contended=" << rig.store->contended());
    CHECK(rig.journal->records_paged() > 0);
    CHECK(sends.load(std::memory_order_relaxed) > 0);
    CHECK(rig.journal->batches_pruned() > 0);
    CHECK(rig.journal->sent_labels_written() > 0);

    // Functional stop-gate check, sequential on main: a pass AFTER request_stop() must
    // not enqueue anything - proving the gate actually holds, not merely that nothing
    // raced while it was up. Seeds a BRAND-NEW batch first, far ahead of any timestamp
    // this run's pruner or pagers ever used (#4153 mutation-testing round, second fix:
    // the FIRST fix - seeding near kBaseTs - was still not a clean test, because the
    // concurrent pruner's own clock (now far advanced, ~kBaseTs + 300 * 30'000'000ms)
    // had already pushed page_into_window's replay-skip cutoff (last_age_cutoff_) well
    // past kBaseTs; a batch seeded there reads as "retention will delete this anyway"
    // and is skipped by THAT heuristic, not by the stop gate - so the check passed even
    // with every one of page_into_window's SIX stopping_ gates deleted outright, for the
    // wrong reason (deleting only the two early-return gates leaves the check green too,
    // via the surviving mid-scan gate - "every gate" is the reproduction that actually
    // exercises this fix, not just the first two). A timestamp this far beyond anything
    // the run's clocks ever reached cannot be mistaken for already-expired by any cutoff
    // this run could have computed).
    constexpr std::int64_t kPostStopTs = 9'000'000'000'000;
    rig.seed_batch(kPostStopTs, "poststop", 0, "poststop");
    const auto post_stop = rig.journal->page_into_window(*rig.rt, kPostStopTs + 500'000);
    CHECK(post_stop.records_paged == 0);
}

TEST_CASE("page_into_window quarantines a corrupt batch instead of replaying it (M6)",
          "[spark][runtime][journal]") {
    PageRig rig;
    auto write = [&](const std::string& nonce, std::int64_t ts, const std::string& eid,
                     std::int64_t ns, const std::string& kind) {
        REQUIRE(rig.kv->set(kJournalNamespace, journal_batch_key(ts, nonce, 0),
                            R"({"v":4,"ts_ms":)" + std::to_string(ts) +
                                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                                R"(","enqueued_ns":)" + std::to_string(ns) + R"(,"kind":")" + kind +
                                R"(","guard_type":"file","rule_name":"n"}]})"));
    };
    // enqueued_ns=0 floors to epoch second 0, so the server would stamp receipt-now -> a false
    // Conflict every replay. A kind outside {armed,disarmed} is likewise corrupt/tampered.
    // The KEYS here are well-formed: this is VALUE corruption, which since #2299 is discovered
    // by the replay pass when it reads a candidate it is about to place, not by prune.
    write("bad", 1'700'000'000'000, "e-bad", 0, "armed");
    write("badkind", 1'700'000'000'000, "e-bk", 1'700'000'000'000'000'000, "banana");
    write("good", 1'700'000'000'000, "e-good", 1'700'000'000'000'000'000, "armed");

    auto stats = rig.journal->page_into_window(*rig.rt, 1'700'000'050'000);
    CHECK(stats.records_paged == 1);        // only the good batch replayed
    CHECK(rig.journal->quarantined() >= 2); // both corrupt batches moved aside
    CHECK(rig.kv->list_entries(kJournalNamespace, kQuarantineKeyPrefix)->size() >= 2);

    auto sent = drain_lifecycle(*rig.rt);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].event_id == "e-good"); // the poison batches never reach the wire
}

TEST_CASE("page_into_window reads NO candidate values when every candidate is skipped (#2299)",
          "[spark][runtime][journal]") {
    // THE O(work) assertion. Selection - expiry, ordering, the sent-label skip, rotation - is
    // now a function of the KEY, so a pass that places nothing must read nothing. Before
    // #2299 perf-P-1 the same pass materialized and parsed every row in the namespace before
    // the 128-candidate cap was applied at all (~670 ms and +162 MiB at the byte ceiling).
    PageRig rig;
    const std::int64_t base_ts = 1'700'000'000'000;
    for (int i = 0; i < 40; ++i) {
        const std::string key =
            journal_batch_key(base_ts + i, "aaa", static_cast<std::uint64_t>(i));
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(base_ts + i) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":"e)" + std::to_string(i) +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        // Durable sent-label: an ordinary pass skips a delivered batch.
        REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(key), ""));
    }

    const auto stats = rig.journal->page_into_window(*rig.rt, base_ts + 50'000);
    CHECK(stats.skipped_already_sent == 40);
    CHECK(stats.records_paged == 0);
    CHECK(rig.journal->candidate_value_fetches_for_test() == 0); // not one value read

    // A FORCED pass re-offers the labelled batches, so now the values ARE read - at most one
    // read per candidate considered, and only for candidates considered.
    //
    // Stated honestly, because the bound looks stronger than it is: with the loop as written
    // no candidate is visited twice in a pass anyway (the headroom==0 inner scan is followed
    // by `break`), so this assertion does NOT discriminate the memoization in ensure_batch -
    // that memo is defence-in-depth for a future loop shape that does revisit, not something
    // this test can catch regressing. The `== 0` assertion above is the real pin, and it is
    // the one that fails the moment selection stops being key-only.
    const auto before = rig.journal->candidate_value_fetches_for_test();
    const auto forced = rig.journal->page_into_window(*rig.rt, base_ts + 60'000, true);
    const auto fetched = rig.journal->candidate_value_fetches_for_test() - before;
    CHECK(forced.records_paged >= 1);
    CHECK(forced.batches_paged >= 1); // it really did read and place, not skip cheaply
    CHECK(fetched >= 1);
    CHECK(fetched <= 40); // never more than one read per candidate
}

TEST_CASE("#2364 episode: a failed candidate VALUE read never counts as block-free coverage",
          "[spark][runtime][journal]") {
    // A candidate whose value cannot be READ has an UNKNOWN headroom disposition. Recording it
    // as clean would let a chronically unreadable row complete the coverage set and clear a
    // live episode while the batch that is actually blocking went unread - the same shape as
    // the three clear rules already rejected in review (clear-on-place, clear-on-clean-PASS,
    // count-vs-set-size), reached through the point read #2299 introduced.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // floor 256
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    const std::int64_t base_ts = 1'700'000'000'000;
    const std::string blocked_key = write_batch("aaa", 0, base_ts - 1'000, "e-blk");
    const std::string other_key = write_batch("bbb", 0, base_ts, "e-oth");

    // Fill the window so the oldest candidate cannot place.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap);

    // Pass 1: blocked -> the episode starts.
    REQUIRE(rig.journal->page_into_window(*rig.rt, base_ts + 50'000).headroom_blocked);
    const auto since = rig.journal->headroom_blocked_since_for_test();
    REQUIRE(since >= 0);

    // Label the blocking batch delivered, so from here it is skipped and classified clean.
    // The OTHER candidate is the only one left to prove block-free - and its value read fails.
    REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(blocked_key), ""));
    REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(other_key), ""));
    // Drain the window so nothing is blocked any more: only the unknown disposition remains.
    (void)drain_lifecycle(*rig.rt);

    // Exactly the two candidates this pass considers, so the NEXT pass reads cleanly.
    rig.journal->inject_value_read_failures_for_test(2);
    const auto s2 = rig.journal->page_into_window(*rig.rt, base_ts + 110'000, /*replay_sent=*/true);
    CHECK_FALSE(s2.headroom_blocked);
    // The episode MUST survive: coverage was never proven for the unreadable candidate.
    CHECK(rig.journal->headroom_blocked_since_for_test() == since);
    CHECK(rig.journal->page_read_failures() >= 1); // counted, not silent

    // With the reads working again, the same candidates classify cleanly and the episode ends.
    const auto s3 = rig.journal->page_into_window(*rig.rt, base_ts + 170'000, /*replay_sent=*/true);
    CHECK_FALSE(s3.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == -1);
}

TEST_CASE("persist back-fills provenance onto the live window entry (M3)",
          "[spark][runtime][journal]") {
    PageRig rig;
    // A live entry enters BOTH the send window and staging; persist it, then back-fill.
    REQUIRE(rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    auto pending = rig.rt->snapshot_pending().records;
    REQUIRE(pending.size() == 1);

    std::vector<PersistedBatch> batches;
    CHECK(rig.journal->persist(pending, &batches, kJournalPersistUnbounded, kJournalPersistUnbounded) == 1);
    REQUIRE(batches.size() == 1);
    for (const auto& b : batches)
        rig.rt->backfill_batch_provenance(b.key, b.event_ids, b.event_ids.back());

    // The live entry now carries the batch key + last-in-batch, so its LIVE send writes a
    // sent-label (before this fix a live-sent entry had no key and later false-alerted).
    rig.rt->drain([&](const OutboxEntry& e) {
        if (e.domain == OutboxDomain::Lifecycle && e.journal_last_in_batch &&
            !e.journal_batch_key.empty())
            rig.journal->mark_batch_sent(e.journal_batch_key);
        return SendResult::Sent;
    });
    CHECK(rig.journal->sent_labels_written() == 1);
    auto sent_m3 = rig.kv->list_entries(kJournalNamespace, kSentKeyPrefix);
    REQUIRE(sent_m3.has_value());
    CHECK(sent_m3->size() == 1);
}

// ── UP-14: the wire (boot_epoch, emit_seq) pair on Spark entries ──────────────────────────
// The replay discriminator is the PAGE-TIME stamp (boot_epoch 0), never journal_batch_key:
// backfill_batch_provenance sets the key on LIVE window entries too, so a key-based gate
// would silently send a persisted live verdict with no ordering pair.

namespace {
constexpr std::uint64_t kUp14Epoch = 1'790'000'456ULL;
GuardianSparkRuntime::Config up14_cfg(std::shared_ptr<GuardianEmitSeqSource> src) {
    GuardianSparkRuntime::Config cfg;
    cfg.emit_seq_source = std::move(src);
    return cfg;
}
} // namespace

TEST_CASE("UP-14: a live guard.errored entry keeps its pair after backfill_batch_provenance",
          "[spark][runtime][journal][emit_seq]") {
    PageRig rig{up14_cfg(std::make_shared<GuardianEmitSeqSource>(kUp14Epoch))};
    REQUIRE(rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    (void)drain_lifecycle(*rig.rt); // the armed entry is out of the way
    rig.backend->set_health_for_test(rig.backend->armed_ids().front(), SubscriptionHealth::Dead);
    rig.rt->revalidate_subscriptions(); // live guard.errored (+ disarmed) lifecycle entries

    auto pending = rig.rt->snapshot_pending().records;
    REQUIRE_FALSE(pending.empty());
    std::vector<PersistedBatch> batches;
    REQUIRE(rig.journal->persist(pending, &batches, kJournalPersistUnbounded,
                                 kJournalPersistUnbounded) > 0);
    REQUIRE_FALSE(batches.empty());
    for (const auto& b : batches)
        rig.rt->backfill_batch_provenance(b.key, b.event_ids, b.event_ids.back());

    const auto got = drain_lifecycle(*rig.rt);
    REQUIRE_FALSE(got.empty());
    bool saw_errored = false;
    for (const auto& e : got) {
        // The persisted live entry now carries the batch key: a key-based replay gate would
        // zero its pair here. It is live, so it must keep (kUp14Epoch, seq).
        CHECK_FALSE(e.journal_batch_key.empty());
        CHECK(e.seq > 0);
        CHECK(e.boot_epoch == kUp14Epoch);
        const auto ev = guardian_outbox_entry_to_event(e, "linux");
        CHECK(ev.boot_epoch() == kUp14Epoch);
        CHECK(ev.emit_seq() == e.seq);
        saw_errored = saw_errored || e.lifecycle_kind == "errored";
    }
    CHECK(saw_errored);
}

TEST_CASE("UP-14: Retain, then backfill, then Sent sends an identical nonzero pair both times",
          "[spark][runtime][journal][emit_seq]") {
    PageRig rig{up14_cfg(std::make_shared<GuardianEmitSeqSource>(kUp14Epoch))};
    REQUIRE(rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));

    // Attempt 1: the stream is down, the head is retained.
    std::vector<OutboxEntry> attempts;
    rig.rt->drain([&](const OutboxEntry& e) {
        attempts.push_back(e);
        return SendResult::Retain;
    });
    REQUIRE(attempts.size() == 1);
    CHECK(attempts[0].journal_batch_key.empty());

    // The batch is persisted and back-filled while the entry sits in the window.
    auto pending = rig.rt->snapshot_pending().records;
    REQUIRE(pending.size() == 1);
    std::vector<PersistedBatch> batches;
    REQUIRE(rig.journal->persist(pending, &batches, kJournalPersistUnbounded,
                                 kJournalPersistUnbounded) == 1);
    for (const auto& b : batches)
        rig.rt->backfill_batch_provenance(b.key, b.event_ids, b.event_ids.back());

    // Attempt 2: the stream is back; the same head is re-copied, now carrying the key.
    rig.rt->drain([&](const OutboxEntry& e) {
        attempts.push_back(e);
        return SendResult::Sent;
    });
    REQUIRE(attempts.size() == 2);
    CHECK_FALSE(attempts[1].journal_batch_key.empty());
    for (const auto& e : attempts) {
        CHECK(e.seq > 0);
        CHECK(e.boot_epoch == kUp14Epoch);
    }
    CHECK(attempts[1].seq == attempts[0].seq);
    CHECK(attempts[1].boot_epoch == attempts[0].boot_epoch);
    const auto ev1 = guardian_outbox_entry_to_event(attempts[0], "linux");
    const auto ev2 = guardian_outbox_entry_to_event(attempts[1], "linux");
    CHECK(ev1.boot_epoch() == kUp14Epoch);
    CHECK(ev2.boot_epoch() == kUp14Epoch);
    CHECK(ev1.emit_seq() == attempts[0].seq);
    CHECK(ev2.emit_seq() == ev1.emit_seq());
}

TEST_CASE("UP-14: real journal paging (page_into_window) sends 0/0 even with a claimed epoch",
          "[spark][runtime][journal][emit_seq]") {
    PageRig rig{up14_cfg(std::make_shared<GuardianEmitSeqSource>(kUp14Epoch))};
    rig.persist("r1");
    CHECK(rig.journal->page_into_window(*rig.rt, /*now_ms=*/1'700'000'100'000).records_paged == 1);

    const auto got = drain_lifecycle(*rig.rt);
    REQUIRE(got.size() == 1);
    CHECK_FALSE(got[0].journal_batch_key.empty());
    CHECK(got[0].seq > 0); // the hold key is always drawn
    CHECK(got[0].boot_epoch == 0);
    const auto ev = guardian_outbox_entry_to_event(got[0], "linux");
    CHECK(ev.boot_epoch() == 0);
    CHECK(ev.emit_seq() == 0);
}

TEST_CASE("UP-14: a same-boot replay of an already-sent live record is 0/0",
          "[spark][runtime][journal][emit_seq]") {
    GuardianSparkRuntime::Config cfg =
        up14_cfg(std::make_shared<GuardianEmitSeqSource>(kUp14Epoch));
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    const auto live = drain_lifecycle(*rt);
    REQUIRE(live.size() == 1);
    CHECK(live[0].boot_epoch == kUp14Epoch);

    // The same record is later re-offered from the journal within the SAME boot.
    auto again = OutboxEntry::lifecycle("r1", live[0].generation, live[0].event_id,
                                        live[0].enqueued_ns, "armed", "file", "n");
    REQUIRE(rt->try_page_batch({std::move(again)}).added == 1);
    const auto replayed = drain_lifecycle(*rt);
    REQUIRE(replayed.size() == 1);
    CHECK(replayed[0].event_id == live[0].event_id);
    CHECK(replayed[0].seq > live[0].seq);
    CHECK(replayed[0].boot_epoch == 0);
    const auto ev = guardian_outbox_entry_to_event(replayed[0], "linux");
    CHECK(ev.boot_epoch() == 0);
    CHECK(ev.emit_seq() == 0);
}

TEST_CASE("UP-14: a coalesce keeps list position, takes the newer seq, keeps the epoch",
          "[spark][runtime][outbox][emit_seq]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, up14_cfg(std::make_shared<GuardianEmitSeqSource>(kUp14Epoch)));
    const auto key_a = spark_key(file_spec("/a"));
    const auto key_b = spark_key(file_spec("/b"));
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1", /*present=*/true), true);
    rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2", /*present=*/true), true);
    REQUIRE(drain_lifecycle(*rt).size() == 2);

    r->file = read_known(FileSnapshot{.exists = true});
    rt->evaluate_key(key_a, EvalReason::Initial);
    rt->evaluate_key(key_b, EvalReason::Initial);
    const auto first_seq = rt->outbox_front_seq();
    REQUIRE(first_seq.has_value());

    r->file = read_known(FileSnapshot{.exists = false});
    rt->evaluate_key(key_a, EvalReason::Event); // coalesces over r1's queued verdict
    REQUIRE(rt->outbox_size() == 2);

    const auto got = drain_everything(*rt);
    REQUIRE(got.size() == 2);
    CHECK(got[0].rule_id == "r1"); // position kept
    CHECK(got[0].seq > *first_seq);
    CHECK(got[0].seq > got[1].seq);
    CHECK(got[0].boot_epoch == kUp14Epoch);
    CHECK(got[1].boot_epoch == kUp14Epoch);
}

TEST_CASE("UP-14: two runtimes on one source draw unique increasing values",
          "[spark][runtime][emit_seq]") {
    auto src = std::make_shared<GuardianEmitSeqSource>(kUp14Epoch);
    auto rt1 =
        make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), up14_cfg(src));
    auto rt2 =
        make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), up14_cfg(src));
    std::vector<std::uint64_t> seqs;
    for (int i = 0; i < 3; ++i) {
        const auto rid = "r" + std::to_string(i);
        const auto spec = file_spec("/" + rid);
        REQUIRE(rt1->attach_rule(rid, spec, file_exists_rule(rid), true));
        REQUIRE(rt2->attach_rule(rid, spec, file_exists_rule(rid), true));
    }
    for (auto* rt : {rt1.get(), rt2.get()})
        for (const auto& e : drain_lifecycle(*rt)) {
            CHECK(e.boot_epoch == kUp14Epoch);
            seqs.push_back(e.seq);
        }
    REQUIRE(seqs.size() == 6);
    std::sort(seqs.begin(), seqs.end());
    CHECK(std::adjacent_find(seqs.begin(), seqs.end()) == seqs.end()); // all unique
    CHECK(seqs.front() == 1);
    CHECK(seqs.back() == 6); // exactly the six draws, no gaps: one shared sequence
}

TEST_CASE("UP-14: a runtime with no injected source self-allocates, stamps seq, sends 0/0",
          "[spark][runtime][emit_seq]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    const auto got = drain_everything(*rt);
    REQUIRE(got.size() == 1);
    CHECK(got[0].seq > 0); // the hold key still works
    CHECK(got[0].boot_epoch == 0);
    const auto ev = guardian_outbox_entry_to_event(got[0], "linux");
    CHECK(ev.boot_epoch() == 0);
    CHECK(ev.emit_seq() == 0);
}

TEST_CASE("a hostile rule_name is rejected from the journal but never crashes the arm (QE-2)",
          "[spark][runtime][journal]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());

    // Feed embedded-NUL / invalid-UTF-8 / oversized rule_names through the REAL wired staging
    // path (attach_rule -> enqueue_lifecycle_locked -> build_journal_record -> validate_record),
    // not validate_record in isolation. This is the governance blind-spot #1593 lesson: a
    // "rejected, not thrown" claim for the wired path needs a reproduction. Each must be kept out
    // of the durable journal (journal_field_rejected++) while the arm itself still succeeds.
    const auto arm_with_name = [&](const std::string& rid, const std::string& name) {
        auto rule = file_exists_rule(rid);
        rule.rule_name = name;
        return rt->attach_rule(rid, file_spec("/" + rid), rule, true);
    };

    std::string nul = "bad";
    nul.push_back('\0');
    nul += "name";
    REQUIRE(arm_with_name("r1", nul).has_value());                           // embedded NUL
    REQUIRE(arm_with_name("r2", std::string("bad\xff\xfetail")).has_value()); // invalid UTF-8
    REQUIRE(arm_with_name("r3", std::string(5000, 'x')).has_value());        // > kMaxJournalFieldBytes

    CHECK(rt->journal_field_rejected() == 3); // all three kept OUT of the durable journal
    CHECK(rt->journal_clock_rejected() == 0);
    CHECK(rt->pending_journal_depth() == 0);  // nothing staged (the live audit entry still sent)
}

TEST_CASE("concurrent persist + page + prune + drain do not race (TSan checkpoint, QE-1)",
          "[spark][runtime][journal][tsan]") {
    // #4153: same redesign as the pagers+drainer checkpoint above - see its header
    // comment for the full rationale (real KvStore -> FakeJournalStore, unbounded
    // stop-flag loops -> fixed per-thread iteration counts, PortableJThread (this
    // file's portable std::jthread replacement, defined above FakeStoreRig) for RAII
    // join safety, `workers` declared after the rig/latches/atomics for unwind
    // safety). This test additionally exercises persist() - a REAL write path serialised only by the
    // store's own lock, no paging_mutex_ - racing page/prune's paging_mutex_-guarded
    // path: the FR5 prune-vs-paging serialization under genuinely concurrent I/O.
    FakeStoreRig rig;
    // A small retention cap keeps the pruner trimming the journal so page-passes stay
    // O(small): TSan finds a race from the INTERLEAVING, not from volume, so a short
    // bounded run suffices. `days` is deliberately huge (never age-evicts) - this test
    // exercises COUNT eviction only; the pagers+drainer checkpoint above is the one
    // that exercises AGE eviction.
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/16,
                                               /*max_bytes=*/static_cast<std::size_t>(-1),
                                               /*max_quarantine=*/100);
    constexpr std::int64_t kBaseTs = 1'700'000'000'000;
    for (int i = 0; i < 16; ++i)
        rig.seed_batch(kBaseTs + i, "seed" + std::to_string(i));

    constexpr int kIters = 300;
    constexpr int kPersistTotal = 40;
    std::atomic<int> pruner_passes{0};
    std::atomic<int> persist_successes{0};
    std::latch producers_done{4}; // 2 pagers + pruner + persister (not the drainer)
    std::atomic<std::size_t> sends{0};
    const auto send = [&](const OutboxEntry& e) {
        if (e.domain == OutboxDomain::Lifecycle && e.journal_last_in_batch &&
            !e.journal_batch_key.empty())
            rig.journal->mark_batch_sent(e.journal_batch_key);
        sends.fetch_add(1, std::memory_order_relaxed);
        return SendResult::Sent;
    };

    // Governance follow-up (#4153 round 4, same shape as the pagers+drainer test above -
    // see its comments for the full rationale and the empirical two-sided proof this
    // design is safe: a suppressed producers_done count-down fails fast and attributed
    // instead of hanging, and a genuinely slow-but-healthy producer still completes
    // normally instead of being cut off early). `bounded_wait` gates only MAIN's own
    // wait for producers_done before the join below; `stoppable_wait` lets the persister
    // and drainer be cancelled, but ONLY via the failure path (bounded_wait's FAIL()
    // unwinding through `workers`' destructor) - never on the success path, since
    // nothing here requests any worker's stop_token before producers_done is confirmed.
    const auto bounded_wait = [](auto&& ready, const char* what) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
        while (!ready()) {
            if (std::chrono::steady_clock::now() >= deadline)
                FAIL("timed out after 30s waiting for " << what);
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    };
    // Governance follow-up (#4153 round 4 continued): unlike the pagers test's use of
    // this same helper (a one-shot latch check, coarse interval is fine), the persister
    // below uses this repeatedly as an interleaving GATE - a std::stop_callback bridging
    // request_stop() to pruner_passes.notify_all() was tried and reverted here: it does
    // NOT work, because std::atomic<T>::wait(old) is specified to re-compare against
    // `old` on every wakeup and re-block if the value hasn't actually changed - a notify
    // with no value change is silently absorbed and never returns control to the caller
    // (empirically confirmed: the persister hung past its own bounded_wait's 30s FAIL,
    // needing the external kill). A poll is therefore the only viable stoppable
    // mechanism here; this overload takes an explicit interval so the persister can use
    // one far finer than the pagers test's one-shot 5ms default, since a coarse interval
    // here would blur the persist/prune interleaving this test exists to exercise.
    const auto stoppable_wait = [](auto&& ready, PortableStopToken stoken,
                                   std::chrono::microseconds poll = std::chrono::milliseconds{5}) {
        while (!ready()) {
            if (stoken.stop_requested())
                return false;
            std::this_thread::sleep_for(poll);
        }
        return true;
    };

    std::vector<PortableJThread> workers;
    // Pagers: page_into_window (paging_mutex_ -> the fake store's own mutex).
    for (int p = 0; p < 2; ++p)
        workers.emplace_back([&, p] {
            std::int64_t t = kBaseTs + p * 1000;
            for (int i = 0; i < kIters; ++i) {
                rig.journal->page_into_window(*rig.rt, t);
                t += 10'000;
            }
            producers_done.count_down();
        });
    // Pruner: prune() (paging_mutex_ -> the store) - the FR5 prune-vs-paging
    // serialization this test exists to exercise under TSan. Publishes its own pass
    // count so the persister below can genuinely interleave with it, instead of racing
    // to finish first. NOT a blocking wait/notify pair as of #4153 round 4 - see the
    // persister's own comment for why - so this fetch_add is the only reader that
    // matters; the notify has no waiter to wake and is deliberately not sent.
    workers.emplace_back([&] {
        std::int64_t t = kBaseTs;
        for (int i = 0; i < kIters; ++i) {
            rig.journal->prune(t);
            t += 5'000;
            pruner_passes.fetch_add(1, std::memory_order_release);
        }
        producers_done.count_down();
    });
    // Persister: persist() (the store only, no paging_mutex_) - a single writer, as in
    // production (always under the engine mtx_); it races page/prune only on the
    // shared store + atomics. Three tranches gated on the pruner's OWN pass count via a
    // fine-grained stoppable_wait poll (50us, not this file's usual 5ms), so count-
    // eviction interleaves with writes closely enough to still exercise the property
    // under test, rather than one finishing before the other starts. NOT a blocking
    // atomic::wait()/notify_all() pair: that shape was tried in this exact spot and
    // empirically reverted - std::atomic<T>::wait(old) re-compares against `old` on
    // every wakeup and re-blocks if the value hasn't actually changed, so a stop_token-
    // triggered notify_all() with no real value change is silently absorbed and never
    // returns control to the caller (confirmed: the persister hung past its own 30s
    // bounded_wait FAIL(), needing an external kill). A poll is the only mechanism here
    // that is both genuinely stoppable and doesn't require mutating pruner_passes with
    // an artificial sentinel value.
    workers.emplace_back([&](PortableStopToken stoken) {
        int n = 0;
        const auto persist_one = [&] {
            std::vector<std::shared_ptr<const JournalRecord>> pending{
                std::make_shared<const JournalRecord>(JournalRecord{
                    .rule_id = "w" + std::to_string(n), .generation = 1,
                    .event_id = "we-" + std::to_string(n),
                    .enqueued_ns = 1'700'000'000'000'000'000, .kind = "armed",
                    .guard_type = "file", .rule_name = "n"})};
            if (rig.journal->persist(pending, nullptr, kJournalPersistUnbounded,
                                     kJournalPersistUnbounded) == 1)
                persist_successes.fetch_add(1, std::memory_order_relaxed);
            ++n;
        };
        const auto wait_for_pass = [&](int target) {
            return stoppable_wait(
                [&] { return pruner_passes.load(std::memory_order_acquire) >= target; },
                stoken, std::chrono::microseconds{50});
        };
        for (int i = 0; i < kPersistTotal / 3; ++i)
            persist_one();
        if (!wait_for_pass(1))
            return; // request_stop() fired before the pruner reached pass 1
        for (int i = 0; i < kPersistTotal / 3; ++i)
            persist_one();
        if (!wait_for_pass(2))
            return;
        while (n < kPersistTotal)
            persist_one();
        producers_done.count_down();
    });
    // Drainer. Stoppable for the same reason and under the same success-path guarantee
    // as the pagers test's drainer above.
    workers.emplace_back([&](PortableStopToken stoken) {
        while (!producers_done.try_wait() && !stoken.stop_requested())
            rig.rt->drain(send);
        rig.rt->drain(send); // final drain
    });

    for (int i = 0; i < 60; ++i)
        rig.journal->page_into_window(*rig.rt, kBaseTs + 500'000 + i * 1000);

    // Bounds how long main then waits for all four producers to genuinely finish - it
    // does NOT gate their own completion on anything main does, and nothing here
    // requests any worker's stop_token on this (the success) path. If it never
    // releases (a future regression dropping a producers_done.count_down() call), the
    // FAIL() below unwinds through `workers`' destructor, which cancels the stoppable
    // persister and drainer before joining.
    bounded_wait([&] { return producers_done.try_wait(); },
                 "producers_done (a pager, the pruner, or the persister never completed)");
    for (auto& w : workers)
        w.join();

    INFO("fake store ops=" << rig.store->ops() << " contended=" << rig.store->contended());
    CHECK(persist_successes.load(std::memory_order_relaxed) == kPersistTotal);
    CHECK(rig.journal->batches_pruned() > 0); // BEFORE the settle prune below
    CHECK(rig.journal->records_paged() > 0);
    CHECK(sends.load(std::memory_order_relaxed) > 0);
    CHECK(rig.journal->sent_labels_written() > 0);

    // request_stop() comes AFTER the settle prune below, not before it. Calling it first made
    // that prune return at its shutdown gate without doing anything, so the rebase the
    // assertions depend on never happened and they were checking gauges that had merely
    // survived the concurrent run - passing or flaking on the documented transient
    // double-count interleaving rather than on the property this test is named for
    // (#2345 round 7, Sol). The workers are already joined, so nothing races this.
    //
    // Beyond race-freedom (TSan): the running-counter gauges (#2303) must stay ACCOUNTING-correct
    // under the real concurrent persist/prune interleaving, not just data-race-free. A final
    // settle prune rebases to on-disk truth; the
    // gauges must then exactly equal what namespace_size sees on disk - proving no lost update
    // and no drift accumulated across the concurrent run (deterministic single-threaded pin:
    // test_guardian_lifecycle_journal.cpp's "rebase-as-delta preserves a concurrent persist's
    // increment" case).
    rig.journal->prune(kBaseTs + 900'000);
    rig.journal->request_stop();
    auto sz = rig.store->namespace_size(kJournalNamespace, kBatchKeyPrefix);
    REQUIRE(sz.has_value());
    CHECK(rig.journal->journal_batch_count() == sz->count);
    CHECK(rig.journal->journal_bytes() == sz->bytes);
    CHECK(rig.journal->gauge_underflow() == 0); // never fell into the fail-open underflow window
}

TEST_CASE("erase_persisted_prefix identifies the prefix it wrote, not an index",
          "[spark][runtime][journal][chaos]") {
    // snapshot_pending() releases outbox_mu_, persist() does its KvStore I/O unlocked, and the
    // erase re-takes the lock. If staging overflows in that window it drops from the FRONT, so
    // position 0 is no longer the record it was - and erasing by index deletes records that
    // were never written. Silent, uncounted destruction of audit evidence, worst exactly when
    // staging is full, i.e. when persist is already failing. RED before the fix: r4 and r5,
    // which were never persisted, are erased and lost.
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    for (int i = 0; i < 6; ++i)
        REQUIRE(rt->attach_rule("r" + std::to_string(i), file_spec("/p" + std::to_string(i)),
                                file_exists_rule("r" + std::to_string(i)), true));
    REQUIRE(rt->pending_journal_depth() == 6);

    const auto snap = rt->snapshot_pending();
    const auto drops = snap.drops_at_snapshot;
    REQUIRE(snap.records.size() == 6);

    // ...persist commits the first 4. Meanwhile two overflow drops take r0 and r1 off the front.
    rt->drop_oldest_pending_for_test(2);
    REQUIRE(rt->pending_journal_depth() == 4); // r2..r5

    rt->erase_persisted_prefix(4, drops);
    // r0 and r1 are already gone and r2, r3 were the rest of the persisted prefix, so exactly
    // r4 and r5 - never written - must SURVIVE to be retried.
    REQUIRE(rt->pending_journal_depth() == 2);
    const auto left = rt->snapshot_pending().records;
    CHECK(left[0]->rule_id == "r4");
    CHECK(left[1]->rule_id == "r5");
}

TEST_CASE("erase_persisted_prefix erases nothing when drops already exceeded the prefix",
          "[spark][runtime][journal][chaos]") {
    // The far end of the same seam, and the dangerous one. If MORE records were dropped from
    // the front than persist durably wrote, the whole persisted prefix is already gone and
    // there is nothing left to erase. Without the early return, `n -= dropped_since` wraps a
    // size_t to an enormous value, std::min clamps it to the buffer size, and the erase takes
    // the ENTIRE remaining staging buffer - every record staged but never written. That is
    // silent audit-record destruction, and it is worst exactly when it is most likely: staging
    // only overflows when persist is already failing.
    // RED before the fix: pending_journal_depth() == 0 - everything still waiting is destroyed.
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    for (int i = 0; i < 6; ++i)
        REQUIRE(rt->attach_rule("r" + std::to_string(i), file_spec("/p" + std::to_string(i)),
                                file_exists_rule("r" + std::to_string(i)), true));

    const auto snap = rt->snapshot_pending();
    const auto drops = snap.drops_at_snapshot;
    REQUIRE(snap.records.size() == 6);

    // persist committed 3 (r0..r2). Meanwhile FIVE overflow drops took r0..r4 off the front -
    // strictly more than the prefix that was written.
    rt->drop_oldest_pending_for_test(5);
    REQUIRE(rt->pending_journal_depth() == 1); // only r5 is left, and it was never persisted

    rt->erase_persisted_prefix(3, drops);
    REQUIRE(rt->pending_journal_depth() == 1); // untouched: nothing of the prefix remained
    const auto left = rt->snapshot_pending().records;
    REQUIRE(left.size() == 1);
    CHECK(left[0]->rule_id == "r5"); // the never-persisted record survives to be retried
}

TEST_CASE("#2298: the smallest-blocked scan stops issuing KvStore reads once stop is requested",
          "[spark][runtime][journal]") {
    // The min-blocked-headroom inner scan used to be pure in-memory arithmetic over
    // already-parsed batches. Once the value read became lazy it issues a KvStore point read
    // per remaining candidate - and can issue a quarantine rename - so at the 128-candidate
    // cap it is up to ~127 round trips, each able to block on the 5 s busy timeout, on the
    // very thread GuardianEngine::stop() joins while holding mtx_. That is the bounded-
    // shutdown invariant every other KvStore loop in this file already respects.
    //
    // RED without the gate: the scan reads every remaining candidate after the stop.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // floor 256
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    const std::int64_t base_ts = 1'700'000'000'000;
    for (int i = 0; i < 10; ++i) {
        const std::string key =
            journal_batch_key(base_ts + i, "aaa", static_cast<std::uint64_t>(i));
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(base_ts + i) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":"e)" + std::to_string(i) +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
    }
    // Fill the window completely so the FIRST candidate blocks at headroom 0 and the inner
    // smallest-blocked scan is entered.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap);

    // Land the stop while the pass is between candidates: the outer loop has already passed
    // its own gate for candidate 0, so candidate 0 is processed and the inner scan IS
    // entered - which is exactly the window this gate has to cover.
    rig.journal->set_post_classify_hook_for_test([&] { rig.journal->request_stop(); });

    const auto before = rig.journal->candidate_value_fetches_for_test();
    const auto stats = rig.journal->page_into_window(*rig.rt, base_ts + 50'000);
    const auto fetched = rig.journal->candidate_value_fetches_for_test() - before;

    CHECK(stats.headroom_blocked);   // it did reach the blocked branch...
    CHECK(fetched == 1);             // ...and read ONLY the candidate it was already holding
    // The reported requirement stays conservative (seeded from the blocked candidate's own
    // need), so an early break costs a later re-arm, never a wrong-sized one.
    CHECK(stats.min_blocked_headroom >= 1);
}

TEST_CASE("#2364 episode: a STALE clean-key cannot complete coverage on a failed-read pass",
          "[spark][runtime][journal]") {
    // The DISCRIMINATING form of the read-failure guard (governance Gate 3 QE showed the
    // first attempt was not one). The per-candidate rule - a failed-read candidate is never
    // note_clean'd - is not enough on its own, because the coverage set is CROSS-PASS: a key
    // banked by an earlier pass is still in it. So the shape that matters is a pass where
    // every CURRENT candidate is already covered from before, and the only thing this pass
    // learned is that it could not read one of them. Without the footer's pass-level
    // `!value_read_failed` term that pass clears a live episode on stale evidence.
    //
    // Verified by mutation: deleting `!value_read_failed` from the footer turns this red.
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 1; // floor 256
    PageRig rig;
    rig.rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>(), cfg);

    auto write_batch = [&](const std::string& nonce, std::uint64_t seq, std::int64_t ts_ms,
                           const std::string& eid) {
        const std::string key = journal_batch_key(ts_ms, nonce, seq);
        REQUIRE(rig.kv->set(
            kJournalNamespace, key,
            R"({"v":4,"ts_ms":)" + std::to_string(ts_ms) +
                R"(,"entries":[{"rule_id":"r","generation":1,"event_id":")" + eid +
                R"(","enqueued_ns":1700000000000000000,"kind":"armed","guard_type":"file","rule_name":"n"}]})"));
        return key;
    };
    const std::int64_t base_ts = 1'700'000'000'000;
    const std::string kept = write_batch("aaa", 0, base_ts - 1'000, "e-kept");
    const std::string doomed = write_batch("bbb", 0, base_ts, "e-doomed");

    // Start an episode: fill the window so the oldest candidate cannot place.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i)
        fill.push_back(lc_entry("fill", "f" + std::to_string(i)));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap);
    REQUIRE(rig.journal->page_into_window(*rig.rt, base_ts + 50'000).headroom_blocked);
    const auto since = rig.journal->headroom_blocked_since_for_test();
    REQUIRE(since >= 0);
    (void)drain_lifecycle(*rig.rt); // room again, so nothing blocks from here

    // PASS A - bank a clean key for `kept` while leaving `doomed` uncovered, so the episode
    // survives with a non-empty coverage set. `kept` is sent-labelled, so it is skipped (and
    // banked) without any value read; `doomed` is not, so it IS read - and that read fails.
    REQUIRE(rig.kv->set(kJournalNamespace, journal_sent_key_from_batch_key(kept), ""));
    rig.journal->inject_value_read_failures_for_test(1);
    const auto a = rig.journal->page_into_window(*rig.rt, base_ts + 110'000);
    CHECK_FALSE(a.headroom_blocked);
    CHECK(a.skipped_already_sent == 1);
    REQUIRE(rig.journal->headroom_blocked_since_for_test() == since); // still live

    // Retention removes `doomed`. The coverage set now holds a key for every remaining
    // candidate - but it was banked two passes ago, not by the pass that is about to run.
    REQUIRE(rig.kv->del(kJournalNamespace, doomed));

    // PASS B - forced, so the sent-label is ignored and `kept` is actually READ. That read
    // fails. The pass therefore learned nothing about whether `kept` waits on headroom, and
    // must not clear the episode on the strength of pass A's stale entry.
    rig.journal->inject_value_read_failures_for_test(1);
    const auto b = rig.journal->page_into_window(*rig.rt, base_ts + 170'000, /*replay_sent=*/true);
    CHECK_FALSE(b.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == since); // NOT cleared
    CHECK(rig.journal->page_read_failures() >= 2);

    // With the read working again the same pass shape does clear it, so the guard is
    // withholding the clear rather than breaking it.
    const auto c = rig.journal->page_into_window(*rig.rt, base_ts + 230'000, /*replay_sent=*/true);
    CHECK_FALSE(c.headroom_blocked);
    CHECK(rig.journal->headroom_blocked_since_for_test() == -1);
}

// ── rung 9c R5.2: per-key claim/queue (happy path) ─────────────────────────────
// Each case names the mutation that makes it RED (recorded in the PR's mutation table).

namespace {
/// Park a thread's attach_rule on `key` behind a parked head and prove it queued.
struct QueuedAttach {
    std::thread t;
    std::expected<std::uint64_t, std::string> gen;
    ~QueuedAttach() {
        if (t.joinable())
            t.join();
    }
};
} // namespace

TEST_CASE("rung 9c R5.2: three concurrent same-key attaches produce ONE backend arm and "
          "three distinct generations sharing it",
          "[spark][runtime][liveness]") {
    // Mutation: dispatch a backend arm per claim -> arm_entries == 3.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1, a2, a3;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    a3.t = std::thread{[&] { a3.gen = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 2; },
                                   std::chrono::seconds(10)));
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 3);
    CHECK(b->arm_entries.load() == 1);

    b->release_hang();
    a1.t.join();
    a2.t.join();
    a3.t.join();
    REQUIRE(a1.gen.has_value());
    REQUIRE(a2.gen.has_value());
    REQUIRE(a3.gen.has_value());
    CHECK(*a1.gen != *a2.gen);
    CHECK(*a2.gen != *a3.gen);
    CHECK(b->arm_entries.load() == 1);
    CHECK(b->arms.load() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 3);
    CHECK(drain_lifecycle(*rt).size() == 3);
}

TEST_CASE("rung 9c R5.2: the head's backend REFUSAL fails every queued sibling with it and "
          "leaves the key clean",
          "[spark][runtime][liveness]") {
    // Mutation: forget the siblings' index release on failure -> the fresh attach
    // below never sees the 0->1 edge (arm_entries stays 1).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1, a2;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));

    b->fail_arm = true; // the parked arm returns unexpected("no mechanism") once released
    b->release_hang();
    a1.t.join();
    a2.t.join();
    b->fail_arm = false;
    REQUIRE_FALSE(a1.gen.has_value());
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a1.gen.error() == "no mechanism");
    CHECK(a2.gen.error() == "no mechanism");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
    CHECK(drain_lifecycle(*rt).empty());

    // The key is genuinely clean: a fresh attach under a NEW rule id sees the 0->1
    // edge and arms (a re-push of r1/r2 would clean its own stale mapping through its
    // prior-generation detach and mask a leaked sibling entry).
    REQUIRE(rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true));
    CHECK(b->arm_entries.load() == 2);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("rung 9c R5.2: the head's backend THROW fails every queued sibling with "
          "\"arm worker threw\"",
          "[spark][runtime][liveness]") {
    // Mutation: deliver only the head's failure and leave the sibling queued -> a2 rides
    // out its deadline ("arm timed out") instead.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1, a2;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));

    b->throw_arm = true;
    b->release_hang();
    a1.t.join();
    a2.t.join();
    b->throw_arm = false;
    REQUIRE_FALSE(a1.gen.has_value());
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a1.gen.error() == "arm worker threw");
    CHECK(a2.gen.error() == "arm worker threw");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
}

TEST_CASE("rung 9c R5.2: detaching a QUEUED sibling before the head completes withdraws "
          "it promptly; the others commit",
          "[spark][runtime][liveness]") {
    // Mutation: skip erasing a withdrawn Queued claim -> r2's attach rides out its
    // deadline instead of returning "withdrawn" at once.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1, a2, a3;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    a3.t = std::thread{[&] { a3.gen = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 2; },
                                   std::chrono::seconds(10)));

    const auto t0 = clk::now();
    rt->detach_rule("r2"); // queued, never dispatched: erased outright, waiter woken
    a2.t.join();
    CHECK(clk::now() - t0 < std::chrono::seconds(5));
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a2.gen.error() == "withdrawn");
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 2);

    b->release_hang();
    a1.t.join();
    a3.t.join();
    REQUIRE(a1.gen.has_value());
    REQUIRE(a3.gen.has_value());
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0);
    CHECK(drain_lifecycle(*rt).size() == 2); // r1 + r3 armed; r2 never armed, no entry
}

TEST_CASE("rung 9c R5.2: a withdrawn HEAD with a live sibling: the sibling adopts the "
          "subscription, nothing is disarmed",
          "[spark][runtime][liveness]") {
    // Mutation: always disarm when the head is withdrawn -> disarms == 1 and r2 fails.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1, a2;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));

    rt->detach_rule("r1"); // the dispatched head: withdrawn in place, stays as the marker
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "withdrawn");
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 2); // marker + r2

    b->release_hang();
    a2.t.join();
    REQUIRE(a2.gen.has_value());
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0);   // adopted, not disarmed
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->backend_op_late_arms() == 0);
    const auto lc = drain_lifecycle(*rt);
    REQUIRE(lc.size() == 1);
    CHECK(lc[0].rule_id == "r2");
}

TEST_CASE("rung 9c R5.2: an arm that arrives while the key's DISARM is in flight queues "
          "behind it - the disarm completes before the rearm dispatches",
          "[spark][runtime][liveness]") {
    // Mutation: dispatch the arm without checking the claim entry -> arm_entries == 2
    // while the disarm is still parked.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(b->arm_entries.load() == 1);

    b->hang_next_disarm.store(true);
    std::thread d_thread{[&] { rt->detach_rule("r1"); }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_disarm_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &d_thread};
    REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(30)));

    QueuedAttach a2;
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
    std::this_thread::sleep_for(std::chrono::milliseconds(50)); // before asserting a negative
    CHECK(b->arm_entries.load() == 1); // the rearm has NOT entered the backend

    b->release_disarm_hang();
    d_thread.join();
    a2.t.join();
    REQUIRE(a2.gen.has_value());
    CHECK(b->arm_entries.load() == 2);
    CHECK(b->disarms.load() == 1);
    REQUIRE(b->disarmed_ids().size() == 1);
    REQUIRE(b->armed_ids().size() == 2);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]); // r1's watcher went before r2's came
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("rung 9c R5.2: a same-key REDEPLOY queues its own rearm behind its own disarm, "
          "and a third rule racing that gap queues behind both",
          "[spark][runtime][liveness]") {
    // Astra 7a: the disarm claim is reserved in the SAME critical section that erases
    // keys_[key], so nothing can slip an arm in ahead of the teardown. Mutation: create
    // the disarm claim off-lock (after detach_rule_locked returns) -> r2 can take the
    // 0->1 edge first and arm_entries reaches 2 while the disarm is still parked.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));

    b->hang_next_disarm.store(true);
    QueuedAttach re1; // r1 re-pushed onto the SAME key, with changed content (an identical one is a skip, #4415)
    re1.t = std::thread{[&] { re1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule_redeployed("r1"), true); }};
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_disarm_hang(); }
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(30)));

    QueuedAttach a2;
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 2; },
                                   std::chrono::seconds(10))); // r1's rearm + r2
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 3); // disarm, r1, r2
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    CHECK(b->arm_entries.load() == 1);

    b->release_disarm_hang();
    re1.t.join();
    a2.t.join();
    REQUIRE(re1.gen.has_value());
    REQUIRE(a2.gen.has_value());
    CHECK(b->arm_entries.load() == 2);  // the original + ONE rearm shared by r1 and r2
    CHECK(b->disarms.load() == 1);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("rung 9c R5.2: a disarm the executor refuses at admission is RETAINED at the "
          "head and re-driven by the next same-key attach, before that attach's own arm",
          "[spark][runtime][liveness]") {
    // Closes the #3415 silent-drop gap. Mutation: drop the claim on a non-Timeout,
    // non-Stopped refusal -> disarms stays 0 forever and the rearm goes first.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));

    rt->set_io_executor_fail_launch_for_test(true); // LaunchFailed at admission
    rt->detach_rule("r1");
    rt->set_io_executor_fail_launch_for_test(false);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->disarm_entries.load() == 0);
    CHECK(rt->disarm_retained() == 1);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1); // retained head
    CHECK(rt->io_executor_stats_for_test().counters[0].launch_failures == 1);

    // The next same-key event re-drives it: the retained disarm executes FIRST, then
    // the new arm dispatches.
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(b->disarms.load() == 1);
    CHECK(b->arms.load() == 2);
    REQUIRE(b->disarmed_ids().size() == 1);
    REQUIRE(b->armed_ids().size() == 2);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);
}

TEST_CASE("rung 9c R5.2 (governance Gate 4 hp-1): a rule re-pushed from one key onto ANOTHER "
          "key that holds a RETAINED disarm drives BOTH its prior-key disarm and the target "
          "key's retained disarm before its own arm",
          "[spark][runtime][liveness]") {
    // Mutation: attach_rule drives prior_disarm OR head_to_drive (an else-if) -> the
    // target key's retained disarm is never re-driven by this call, the new arm claim
    // waits behind it until the deadline and the push fails "arm timed out".
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::milliseconds(300)});
    // Key /b: r1 armed, then its disarm refused at admission -> a RETAINED disarm head.
    REQUIRE(rt->attach_rule("r1", file_spec("/b"), file_exists_rule("r1"), true));
    rt->set_io_executor_fail_launch_for_test(true); // LaunchFailed at admission
    rt->detach_rule("r1");
    rt->set_io_executor_fail_launch_for_test(false);
    REQUIRE(rt->disarm_retained() == 1);
    REQUIRE(rt->claim_queue_depth_for_test(spark_key(file_spec("/b"))) == 1);
    // Key /a: r2 armed.
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    REQUIRE(b->arms.load() == 2);
    // r2 re-pushed onto /b: its prior generation on /a owes a disarm (prior_disarm)
    // AND /b's head is the retained disarm (head_to_drive). Both must run before
    // r2's arm on /b dispatches.
    const auto gen = rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true);
    REQUIRE(gen);
    // attach_rule() waits only on r2's own arm claim on /b, which is queued behind /b's
    // retained disarm. The /a prior-generation disarm is submitted off-lock as a separate
    // task and nothing in attach_rule() waits on it, so it can still be in flight here.
    // Wait for both disarms to land and both claim queues to drain before asserting on
    // their effects.
    const bool disarms_landed = yuzu::test::spin_until(
        [&] {
            return b->disarms.load() == 2 &&
                   rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0 &&
                   rt->claim_queue_depth_for_test(spark_key(file_spec("/b"))) == 0;
        },
        std::chrono::seconds(10));
    // Sampled after the wait so a timeout reports where it got stuck.
    INFO("disarms=" << b->disarms.load()
                    << " depth(/a)=" << rt->claim_queue_depth_for_test(spark_key(file_spec("/a")))
                    << " depth(/b)=" << rt->claim_queue_depth_for_test(spark_key(file_spec("/b"))));
    REQUIRE(disarms_landed);
    CHECK(b->disarms.load() == 2);
    CHECK(b->arms.load() == 3);
    REQUIRE(b->armed_ids().size() == 3);
    REQUIRE(b->disarmed_ids().size() == 2);
    const auto disarmed = b->disarmed_ids();
    const auto armed = b->armed_ids();
    // Both stale watchers are gone (r1's on /b, r2's on /a); the new /b watcher is live.
    CHECK(std::find(disarmed.begin(), disarmed.end(), armed[0]) != disarmed.end());
    CHECK(std::find(disarmed.begin(), disarmed.end(), armed[1]) != disarmed.end());
    CHECK(std::find(disarmed.begin(), disarmed.end(), armed[2]) == disarmed.end());
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/b"))) == 0);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);
}

TEST_CASE("rung 9c R5.2: begin_stop() wakes queued siblings promptly with \"stopping\" and "
          "counts them; the dispatched head is left to its callback",
          "[spark][runtime][liveness]") {
    // Mutation: forget claim_cv_.notify_all() in begin_stop -> the siblings ride out
    // their 30 s deadline.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1, a2, a3;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    a3.t = std::thread{[&] { a3.gen = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 2; },
                                   std::chrono::seconds(10)));

    const auto t0 = clk::now();
    rt->begin_stop();
    a1.t.join();
    a2.t.join();
    a3.t.join();
    CHECK(clk::now() - t0 < std::chrono::seconds(5));
    REQUIRE_FALSE(a1.gen.has_value());
    REQUIRE_FALSE(a2.gen.has_value());
    REQUIRE_FALSE(a3.gen.has_value());
    CHECK(a1.gen.error() == "stopping");
    CHECK(a2.gen.error() == "stopping");
    CHECK(a3.gen.error() == "stopping");
    CHECK(rt->claims_dropped_at_stop() == 2); // the two QUEUED ones; the head is dispatched
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1);

    // The head's late success is disarmed by its callback (R5.5), never left live.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0; },
        std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);
}

TEST_CASE("rung 9c R5.2: a commit throw in the drain surfaces on the head's waiter, fails "
          "the sibling, disarms the subscription once, and leaves the key clean",
          "[spark][runtime][liveness]") {
    // The moved C2/c2 shape. Mutation: omit the catch-block publish/erase in
    // on_arm_complete -> the fresh attach below queues behind a dead head and times out.
    struct ThrowOnCopy {
        ThrowOnCopy() = default;
        ThrowOnCopy(const ThrowOnCopy&) { throw std::runtime_error("waker copy boom"); }
        ThrowOnCopy(ThrowOnCopy&&) noexcept = default;
        ThrowOnCopy& operator=(ThrowOnCopy&&) noexcept = default;
        void operator()() const {}
    };
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    std::exception_ptr thrown;
    std::thread a1{[&] {
        try {
            (void)rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        } catch (...) {
            thrown = std::current_exception();
        }
    }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    QueuedAttach a2;
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));

    rt->set_pending_initial_waker(ThrowOnCopy{}); // the FIRST commit's waker copy throws
    b->release_hang();
    a1.join();
    a2.t.join();
    rt->set_pending_initial_waker({});
    REQUIRE(thrown);
    CHECK_THROWS_AS(std::rethrow_exception(thrown), std::runtime_error);
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a2.gen.error() == "arm commit failed");
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 1); // the compensating disarm ran BEFORE the waiter woke
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
    CHECK(drain_lifecycle(*rt).empty()); // no phantom "armed"

    // Runtime is still healthy: a fresh attach arms cleanly.
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("rung 9c R5.2: a rule re-pushed onto ANOTHER key while its old-key claim is in "
          "flight keeps its new mapping when the old claim finishes (index ownership)",
          "[spark][runtime][liveness]") {
    // Astra 7d: index_->remove_rule() removes the CURRENT mapping with no generation
    // check, so a stale claim must never release a replacement's mapping. Mutation:
    // remove the index_held guard (call index_->remove_rule unconditionally in the
    // drain) -> the final detach_rule("r1") finds no key and disarms nothing.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // r1 moves to "/b" (its "/a" claim is withdrawn in place; "/b" arms instantly).
    REQUIRE(rt->attach_rule("r1", file_spec("/b"), file_exists_rule("r1"), true));
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "withdrawn");
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);

    b->release_hang(); // the old "/a" arm lands: nobody wants it -> disarmed
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0; },
        std::chrono::seconds(10)));
    CHECK(b->arms.load() == 2);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);

    // r1's LIVE mapping ("/b") survived the old claim's cleanup: detaching it disarms
    // the "/b" watcher. rung 9c PR-2 Unit 3: observed asynchronously (non-blocking
    // submit_disarm_off_lock()).
    rt->detach_rule("r1");
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 2; },
                                   std::chrono::seconds(10)));
    CHECK(rt->armed_key_count() == 0);
}

TEST_CASE("rung 9c R5.2 / #4147: a parked completion callback keeps the F3 count "
          "(active_backend_op_workers) nonzero after the quota slot has released",
          "[spark][runtime][liveness]") {
    // GuardianEngine::active_io_workers() sums active_backend_op_workers()
    // (guardian_engine.cpp) - this pins the input to that sum across the post-fn()
    // window: the drain fires the wakers with the callback thread still alive and no
    // quota held. Mutation: report quota_held_total from active_worker_count() -> 0.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool release = false;
    std::atomic<bool> parked{false};
    rt->set_pending_initial_waker([&] {
        parked.store(true);
        std::unique_lock<std::mutex> lk{gate_mu};
        gate_cv.wait(lk, [&] { return release; });
    });
    // The waiter returns once the outcome publishes (step 3 of the drain), BEFORE the
    // waker parks (step 4), so this returns while the callback thread is still alive.
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(yuzu::test::spin_until([&] { return parked.load(); }, std::chrono::seconds(10)));
    CHECK(rt->active_backend_op_workers() == 1);
    const auto io = rt->io_executor_stats_for_test();
    CHECK(io.active_total == 1);
    CHECK(io.quota_held_total == 0);
    {
        std::lock_guard<std::mutex> lk{gate_mu};
        release = true;
    }
    gate_cv.notify_all();
    REQUIRE(yuzu::test::spin_until([&] { return rt->active_backend_op_workers() == 0; },
                                   std::chrono::seconds(10)));
    rt->set_pending_initial_waker({});
}

TEST_CASE("rung 9c R5.2: rapid attaches on distinct keys all commit (the callback may run "
          "before submit() returns)",
          "[spark][runtime][liveness]") {
    // Coverage for the dispatcher's "mark Dispatched only if still the Dispatching head"
    // guard under an instant backend, where the completion routinely lands before
    // dispatch_arm_off_lock re-locks. No single mutation isolates the guard (its
    // failure mode is a stale write onto a successor claim); kept as a churn check.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    for (int i = 0; i < 200; ++i) {
        const auto rid = "r" + std::to_string(i);
        REQUIRE(rt->attach_rule(rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true));
    }
    CHECK(rt->rule_count() == 200);
    CHECK(rt->armed_key_count() == 200);
    CHECK(b->arms.load() == 200);
    for (int i = 0; i < 200; ++i)
        CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/k" + std::to_string(i)))) == 0);
    rt->detach_all();
    // detach_all() submits each key's disarm off-lock and returns before they finish. A
    // claim refused for class capacity is retained and resubmitted when a slot of its class
    // frees (#10874); the sweep is the backstop, so drive it while settling. A claim is
    // counted by disarm_retained() until its completion, so a resubmitted one can be in
    // both counters for a moment: the settled state is every disarm run and none retained.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            rt->redrive_retained_disarms();
            return b->disarms.load() == 200 && rt->disarm_retained() == 0;
        },
        std::chrono::seconds(30)));
    CHECK(rt->armed_key_count() == 0);
}

// ---------------------------------------------------------------------------
// rung 9c R5.2 - adversarial-review fix round (C1/K1'): the commit-to-publish gap.
// Both tests install the drain's gap hook and park in it. With the fix an ADOPTED
// commit publishes and pops inside its own critical section and never reaches the
// gap (CHECK_FALSE(park->entered)); the RED mutation (skip the in-step-(1) publish,
// i.e. comment out `if (!compensating) publish_locked(false);`) reopens the window,
// the drain parks, and the racing attach / detach lands inside it.
namespace {
struct DrainPark {
    std::mutex m;
    std::condition_variable cv;
    bool released{false};
    std::atomic<bool> entered{false};
    void wait() {
        entered.store(true);
        std::unique_lock<std::mutex> l{m};
        cv.wait(l, [&] { return released; });
    }
    void release() {
        {
            std::lock_guard<std::mutex> l{m};
            released = true;
        }
        cv.notify_all();
    }
};
} // namespace

TEST_CASE("rung 9c R5.2 (adversarial review C1/K1'): an adopted commit is published inside "
          "its own critical section - a same-key attach arriving right after it JOINS the "
          "watcher instead of queuing behind a committed head and re-arming",
          "[spark][runtime][liveness]") {
    // Mutation: skip the in-step-(1) publish -> the drain parks in the gap with keys_[K]
    // written and the head still claimed; r2 queues, the refill re-arms: arm_entries == 2
    // and a second subscription id that no detach can ever reach.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    auto park = std::make_shared<DrainPark>();
    struct Cleanup {
        FakeBackend* backend;
        DrainPark* park;
        ~Cleanup() {
            backend->release_hang();
            park->release();
        }
    } cleanup{b.get(), park.get()};
    rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    const auto key = spark_key(file_spec("/a"));

    std::atomic<bool> a1_done{false}, a2_done{false};
    std::exception_ptr a2_threw; // RED: r2's redundant re-arm hits the keys_.emplace hard error
    QueuedAttach a1, a2;
    a1.t = std::thread{[&] {
        a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        a1_done.store(true);
    }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    b->release_hang(); // the drain runs: fixed -> publishes in (1b) and a1 returns; RED -> parks
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load() || a1_done.load(); },
                                   std::chrono::seconds(10)));

    a2.t = std::thread{[&] {
        try {
            a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
        } catch (...) {
            a2_threw = std::current_exception();
        }
        a2_done.store(true);
    }};
    // Fixed: r2 joins the committed watcher at once. RED: r2 queues behind the head.
    REQUIRE(yuzu::test::spin_until(
        [&] { return a2_done.load() || rt->claim_queue_depth_for_test(key) >= 2; },
        std::chrono::seconds(10)));
    park->release();
    a1.t.join();
    a2.t.join();
    rt->set_drain_gap_hook_for_test({});

    CHECK_FALSE(park->entered.load()); // an adopted commit never reaches the gap
    CHECK(b->arm_entries.load() == 1);  // RED: 2 - the refill re-armed the committed key
    CHECK_FALSE(a2_threw);              // RED: keys_.emplace hard error surfaced on r2
    REQUIRE(a1.gen.has_value());
    REQUIRE(a2.gen.has_value());
    REQUIRE(b->armed_ids().size() == 1);
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    // Both rules share the ONE subscription: the ->0 edge disarms exactly that id, once.
    rt->detach_rule("r1");
    CHECK(b->disarm_entries.load() == 0); // sibling remains -> no disarm at all; race-free
    rt->detach_rule("r2");
    // rung 9c PR-2 Unit 3: the ->0 edge's disarm dispatches off-lock through
    // non-blocking submit_disarm_off_lock() - observed asynchronously.
    // Spin on the recorded id itself: disarm_entries is bumped on ENTRY, before the id is
    // pushed, so a reader that saw entries == 1 could still find disarmed_ids() empty.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarmed_ids().size() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->armed_key_count() == 0);
}

TEST_CASE("rung 9c R5.2 (adversarial review C1/K1'): a detach arriving right after the commit "
          "disarms the LIVE rule - a committed claim can never be matched as a pending arm",
          "[spark][runtime][liveness]") {
    // Mutation: skip the in-step-(1) publish -> detach_rule_locked's Case-0 matches the
    // still-present committed head, publishes "withdrawn" for a rule that is live in
    // rules_/keys_, and disarms nothing: a1 returns "withdrawn" and disarm_entries == 0.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    auto park = std::make_shared<DrainPark>();
    struct Cleanup {
        FakeBackend* backend;
        DrainPark* park;
        ~Cleanup() {
            backend->release_hang();
            park->release();
        }
    } cleanup{b.get(), park.get()};
    rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    const auto key = spark_key(file_spec("/a"));

    std::atomic<bool> a1_done{false}, d_done{false};
    QueuedAttach a1;
    a1.t = std::thread{[&] {
        a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        a1_done.store(true);
    }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load() || a1_done.load(); },
                                   std::chrono::seconds(10)));

    std::thread dt{[&] {
        rt->detach_rule("r1");
        d_done.store(true);
    }};
    REQUIRE(yuzu::test::spin_until([&] { return d_done.load(); }, std::chrono::seconds(10)));
    park->release();
    a1.t.join();
    dt.join();
    rt->set_drain_gap_hook_for_test({});

    CHECK_FALSE(park->entered.load());
    REQUIRE(a1.gen.has_value()); // RED: "withdrawn" for a rule that was actually armed
    REQUIRE(b->armed_ids().size() == 1);
    // rung 9c PR-2 Unit 3: detach_rule() (dt, above) returns once its disarm is
    // ADMITTED (submit_disarm_off_lock), not once the backend call physically
    // finishes - settle on the disarm's own observable effect before asserting it,
    // rather than assuming d_done implies completion.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarmed_ids().size() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarm_entries.load() == 1);
    REQUIRE(b->disarmed_ids().size() == 1);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
}

// rung 9c R5.2 - adversarial-review fix round (C2/K5): the drain's subscription
// ownership guard must exist before any fallible work, and a throw after the commit
// adopted the subscription must still publish a TRUTHFUL verdict.
TEST_CASE("rung 9c R5.2 (adversarial review C2/K5): a bad_alloc in the drain before the fifo "
          "snapshot never leaks the successful arm - the firewall disarms it and the key stays "
          "usable",
          "[spark][runtime][liveness]") {
    // Mutation: take ownership only inside the success branch (the pre-fix order, after
    // the vectors are built) -> the firewall finds `compensating` empty: disarms == 0 and
    // the subscription is live with no owner.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->set_drain_fault_point_for_test(1); // bad_alloc before finished/live are built
    b->release_hang();
    a1.t.join();

    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "arm drain failed");
    CHECK(rt->claim_drain_failures() == 1);
    CHECK(b->arms.load() == 1);
    REQUIRE(b->armed_ids().size() == 1);
    CHECK(b->disarms.load() == 1); // the firewall's last-resort disarm reclaimed it
    REQUIRE(b->disarmed_ids().size() == 1);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(drain_lifecycle(*rt).empty()); // nothing committed, no phantom "armed"

    // Runtime is still healthy: a fresh attach arms cleanly (index_ was released).
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 2);
}

TEST_CASE("rung 9c R5.2 (adversarial review C2/K5): a throw after the first commit adopted the "
          "subscription publishes the TRUE verdict - the rule is live and its waiter gets its "
          "generation, not a failure",
          "[spark][runtime][liveness]") {
    // Mutation: drop the rules_-carries-this-generation check in the drain's publish
    // (always "arm drain failed") -> the waiter is told the arm failed while the rule
    // sits committed in rules_/keys_, and the engine's defensive detach would tear it
    // down: a1.gen is an error.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->set_drain_fault_point_for_test(2); // throw right after the commit adopted `sub`
    b->release_hang();
    a1.t.join();

    REQUIRE(a1.gen.has_value()); // truthful: the rule IS armed
    CHECK(rt->claim_drain_failures() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1);
    CHECK(b->disarms.load() == 0); // nothing to compensate: the subscription is owned by keys_
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(drain_lifecycle(*rt).size() == 1); // the "armed" record the commit staged

    // The live rule is a normal rule: detaching it disarms exactly that subscription.
    // rung 9c PR-2 Unit 3: observed asynchronously (non-blocking submit_disarm_off_lock()).
    rt->detach_rule("r1");
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    REQUIRE(b->disarmed_ids().size() == 1);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->armed_key_count() == 0);
}

// rung 9c R5.2 - adversarial re-review r2 (C1, found by both reviewers): the DISARM
// claim is built and queued BEFORE the durable detach mutation (index_/rules_/keys_),
// so an allocation failure leaves the rule fully consistent and the subscription still
// owned by keys_ - never stranded with no rule, no index entry and no claim.
TEST_CASE("rung 9c R5.2 (adversarial re-review r2 C1): a bad_alloc building the disarm claim "
          "leaves the rule consistent - a retried detach disarms once and a fresh attach arms "
          "cleanly",
          "[spark][runtime][liveness]") {
    // Mutation (the pre-fix order): build the claim AFTER index_->remove_rule /
    // rules_.erase -> the throw strands the subscription in keys_: rule_count() reads 0
    // right after the throw, the retry finds nothing to disarm (disarms stays 0), and
    // the fresh attach fails on the keys_.emplace hard error.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->armed_ids().size() == 1);
    const auto key = spark_key(file_spec("/a"));

    rt->set_detach_fault_for_test(true);
    REQUIRE_THROWS_AS(rt->detach_rule("r1"), std::bad_alloc);

    // Nothing durable moved: the rule is still confirmed, the key still armed, no
    // half-built claim left behind, and no rollback was needed (the seam fires before
    // the erase).
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(b->disarms.load() == 0);
    CHECK(rt->detach_claim_failures() == 0);

    // The retry succeeds and disarms exactly the armed subscription, once. rung 9c
    // PR-2 Unit 3: the disarm claim is dispatched off-lock through non-blocking
    // submit_disarm_off_lock(), and popped from the fifo by its own completion
    // callback - both disarmed_ids() and the queue depth are observed asynchronously,
    // so both are folded into one predicate to avoid a window where the backend call
    // has completed but the callback has not yet popped the claim.
    rt->detach_rule("r1");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] { return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0; },
        std::chrono::seconds(10)));
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);

    // A fresh attach on the same key arms cleanly (no keys_.emplace hard error).
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    CHECK(b->arms.load() == 2);
    CHECK(rt->armed_key_count() == 1);
}

// rung 9c R5.2 - adversarial re-review r2 (C2, found by both reviewers): a claim's
// index ownership flag is cleared only AFTER index_->remove_rule succeeded, so a throw
// from the removal leaves both the mapping and the flag for the next release to retry.
TEST_CASE("rung 9c R5.2 (adversarial re-review r2 C2): a throw inside the index removal keeps "
          "the claim's index ownership - the drain's retry cleans the mapping and the real "
          "owner's detach is still the ->0 edge",
          "[spark][runtime][liveness]") {
    // Mutation (the pre-fix order): clear index_held BEFORE remove_rule -> the throw
    // leaves a stale (key, r2) mapping nothing retries; the key's refcount never
    // reaches zero again, so detaching r1 (the real owner) is NOT the ->0 edge:
    // disarms stays 0, armed_key_count() stays 1 - a leaked subscription.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    std::expected<std::uint64_t, std::string> gen_r1;
    std::thread a_thread{[&] {
        gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // r2 queues behind r1's parked arm on the same key (a queued sibling with its own
    // index mapping), then is detached while remove_rule "fails to allocate".
    std::expected<std::uint64_t, std::string> gen_r2;
    std::thread r2_thread{[&] {
        gen_r2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
    rt->set_index_remove_fault_for_test(true);
    // Adversarial re-review r3 C2/C3: the release is CONTAINED now (it never propagates,
    // since it also runs on noexcept and destructor paths), so the detach returns
    // normally with the failure counted; the ownership flag is still kept for the retry.
    REQUIRE_NOTHROW(rt->detach_rule("r2"));
    CHECK(rt->claim_index_release_failures() == 1);

    // r1's arm lands: the drain commits r1 and, sweeping the withdrawn sibling, RETRIES
    // r2's index release - which now succeeds because the flag was never cleared.
    b->release_hang();
    a_thread.join();
    r2_thread.join();
    REQUIRE(gen_r1.has_value());
    REQUIRE_FALSE(gen_r2.has_value());
    CHECK(gen_r2.error() == "withdrawn");
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1);

    // The real owner's detach is the ->0 edge ONLY if r2's stale mapping is gone.
    // rung 9c PR-2 Unit 3: observed asynchronously, folded into one predicate (see
    // the bad_alloc-building-the-disarm-claim test above for why).
    rt->detach_rule("r1");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    const auto key_a = spark_key(file_spec("/a"));
    REQUIRE(yuzu::test::spin_until(
        [&] { return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key_a) == 0; },
        std::chrono::seconds(10)));
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
}

// rung 9c R5.2 - adversarial re-review r2 (C3 / Kimi K5): the drain's firewall
// compensation runs OFF registry_mu_, so a wedged backend unwatch on that path can
// never block the runtime's other operations (or begin_stop) behind the lock.
TEST_CASE("rung 9c R5.2 (adversarial re-review r2 C3): the firewall's last-resort disarm runs "
          "off registry_mu_ - a parked unwatch on that path does not block other rule operations",
          "[spark][runtime][liveness]") {
    // Mutation (the pre-fix shape): call backend_->disarm(*compensating) inside step
    // (3)'s lock_guard{registry_mu_} -> the probe below cannot take the lock while the
    // disarm is parked and times out.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() {
            backend->release_hang();
            backend->release_disarm_hang();
        }
    } cleanup{b.get()};
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    // Firewall path: bad_alloc before the fifo snapshot with a SUCCESSFUL arm, and the
    // compensating disarm it owes parks inside the backend.
    rt->set_drain_fault_point_for_test(1);
    b->hang_next_disarm.store(true);
    b->release_hang();
    REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(30)));

    // While the unwatch is parked, an unrelated registry_mu_ acquisition must go through.
    auto probe = std::async(std::launch::async, [&] { return rt->claim_queue_depth_for_test(key); });
    const bool lock_free = probe.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
    CHECK(lock_free);
    b->release_disarm_hang();
    (void)probe.get();
    a1.t.join();

    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "arm drain failed");
    CHECK(rt->claim_drain_failures() == 1);
    REQUIRE(b->armed_ids().size() == 1);
    REQUIRE(b->disarmed_ids().size() == 1); // compensated exactly once, before the verdict
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
}

// rung 9c R5.2 - adversarial re-review r3 (C3): begin_stop() runs from the destructor
// (implicitly noexcept) and from GuardianEngine::stop() ahead of the executor/scheduler/
// worker shutdown, so its queued-claim walk must never propagate a throw from the index
// release. The release is noexcept by construction now (SparkKeyRuleIndex::erase_rule
// has no allocation); the seam throws to prove the containment shape.
TEST_CASE("rung 9c R5.2 (adversarial re-review r3 C3): begin_stop() survives a throwing index "
          "release on a queued claim - counted, the claim dropped, the executor still stopped",
          "[spark][runtime][liveness]") {
    // Mutation (the pre-fix shape): release_claim_index_locked propagates the throw ->
    // begin_stop() throws out of its walk before io_executor_.stop() runs
    // (REQUIRE_NOTHROW fails); from ~GuardianSparkRuntime that is std::terminate.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    QueuedAttach a2; // queues behind r1's parked arm: a Queued claim holding an index mapping
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));

    rt->set_index_remove_fault_for_test(true); // r2's release in the stop walk "throws"
    REQUIRE_NOTHROW(rt->begin_stop());
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claims_dropped_at_stop() == 1);
    CHECK(rt->io_executor_stats_for_test().stopping); // the walk continued to the executor stop

    b->release_hang(); // r1's late success is disarmed by the drain (R5.5)
    a1.t.join();
    a2.t.join();
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a2.gen.error() == "stopping");
    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "stopping");
    REQUIRE(yuzu::test::spin_until([&] { return b->disarmed_ids().size() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);
}

#ifndef _WIN32
// rung 9c R5.2 - adversarial re-review r3 (C2, the real half): a refill whose admission is
// refused is cleaned up INSIDE on_arm_complete() (noexcept). Before this round a throw
// from the index release in that cleanup crossed the noexcept boundary: std::terminate,
// the agent gone. Inverted death test: the child must exit 0, never die by SIGABRT.
// fork() WITHOUT exec, as the reconcile death tests do; Catch2 runs cases sequentially
// and this case starts no threads before forking (every thread below is created in the
// child). A detached executor worker from an EARLIER case may still be alive at fork
// time; the child's only libc-lock-sensitive work is allocation, and the existing death
// tests carry the same exposure - noted, not new.
TEST_CASE("rung 9c R5.2 (adversarial re-review r3 C2): a throwing index release inside the "
          "refill's admission-failure cleanup is contained on the noexcept drain (inverted "
          "death test: the child must not abort)",
          "[spark][runtime][liveness][death]") {
    // Mutation (the pre-fix shape): release_claim_index_locked propagates -> the throw
    // leaves fail_all_claims_locked -> dispatch_arm_off_lock -> on_arm_complete()
    // noexcept -> std::terminate: the child dies by SIGABRT (WIFSIGNALED), exit code
    // never reached.
    REQUIRE(yuzu::test::wait_until_quiescent()); // no stray worker at fork (pass-3 qe-2/cp-1/cs-4)
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        // ---- child ----
        ::signal(SIGABRT, SIG_DFL); // die silently on a regression; the parent reads the signal
        auto r = std::make_shared<FakeReader>();
        auto b = std::make_shared<FakeBackend>();
        b->hang_next_arm.store(true);
        auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
        const auto key = spark_key(file_spec("/a"));

        std::expected<std::uint64_t, std::string> gen_r1;
        std::thread t1{[&] { gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
        if (!b->wait_entered_hang(std::chrono::seconds(30)))
            ::_exit(90);
        rt->detach_rule("r1"); // Case-0 withdraw: the dispatched head stays as the key's marker
        t1.join();
        if (gen_r1.has_value() || gen_r1.error() != "withdrawn")
            ::_exit(91);

        // In the drain's compensating gap (nobody adopts the withdrawn head's result):
        // queue r2 behind the head, then make the REFILL's admission fail and r2's
        // index release throw inside that failure's cleanup.
        std::expected<std::uint64_t, std::string> gen_r2;
        std::thread t2;
        std::atomic<bool> r2_done{false};
        rt->set_drain_gap_hook_for_test([&] {
            t2 = std::thread{[&] {
                gen_r2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
                r2_done.store(true);
            }};
            (void)yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                         std::chrono::seconds(10));
            rt->set_io_executor_fail_launch_for_test(true); // the refill's submit() is refused
            rt->set_index_remove_fault_for_test(true);      // ...and its cleanup's release throws
        });
        b->release_hang(); // r1's arm lands: drain -> gap hook -> compensation -> pop -> refill r2
        if (!yuzu::test::spin_until([&] { return r2_done.load(); }, std::chrono::seconds(30)))
            ::_exit(92);
        t2.join();
        rt->set_io_executor_fail_launch_for_test(false);
        if (gen_r2.has_value())
            ::_exit(93);
        if (gen_r2.error() != "arm worker launch failed")
            ::_exit(94); // the cleanup published its verdict despite the contained throw
        if (rt->claim_index_release_failures() != 1)
            ::_exit(95);
        if (rt->claim_queue_depth_for_test(key) != 1)
            ::_exit(96); // r2 stays as a withdrawn TOMBSTONE: its index mapping is still
                         // held (the release "failed"), parked for the next drain to retry
        // Recovery on the SAME key (the state a later same-key event must be able to
        // recover from): r4 queues behind the tombstone, its dispatch drives the head,
        // the drain adopts the arm for r4 and sweeps the tombstone - retrying and now
        // completing r2's index release. Then r4 is the sole owner: its detach is the
        // ->0 edge and disarms exactly the subscription r4 adopted.
        const auto gen_r4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true);
        if (!gen_r4.has_value())
            ::_exit(97);
        if (rt->claim_queue_depth_for_test(key) != 0 || rt->rule_count() != 1)
            ::_exit(98); // the tombstone was swept, the mapping cleaned
        rt->detach_rule("r4");
        if (rt->rule_count() != 0 || rt->armed_key_count() != 0)
            ::_exit(99);
        // Two disarms overall: r1's compensation (its withdrawn head) and r4's own -
        // both dispatched off-lock through non-blocking submit_disarm_off_lock()
        // (rung 9c PR-2 Unit 3), so detach_rule("r4") returning is not proof either
        // disarm has physically completed yet.
        if (!yuzu::test::spin_until([&] { return b->disarmed_ids().size() == 2; },
                                    std::chrono::seconds(10)))
            ::_exit(101);
        if (b->armed_ids().size() != 2 || b->disarmed_ids()[1] != b->armed_ids()[1])
            ::_exit(100);
        rt->begin_stop();
        ::_exit(0);
    }

    // ---- parent ---- poll, never block: a regression that hangs must fail, not stall the suite.
    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (std::chrono::steady_clock::now() < deadline) {
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        REQUIRE(w == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        FAIL("child never exited within 60 s");
    }
    INFO("child status: exited=" << WIFEXITED(status) << " code=" << (WIFEXITED(status) ? WEXITSTATUS(status) : -1)
                                 << " signaled=" << WIFSIGNALED(status)
                                 << " sig=" << (WIFSIGNALED(status) ? WTERMSIG(status) : 0));
    CHECK_FALSE(WIFSIGNALED(status)); // the pre-fix shape: SIGABRT from std::terminate
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

// rung 9c PR-5a (#4221 ch-102): governance correction (2026-09-14, F3) - the comment
// this test replaces claimed the death test above and the up-101 test below already
// cover ch-102's "refill-inside-catch admission-refusal arm", and this test's own
// first-draft comment then mis-described WHY they don't: both cited tests DO take the
// `compensating` branch (r1 withdrawn while parked, nobody adopts it) same as this
// test, so "on_arm_complete's not-compensating inline path" was wrong. The real
// distinction is which of TWO textually-similar `refill = try_dispatch_head_locked(...)`
// call sites fires: both cited tests arm only set_io_executor_fail_launch_for_test +
// set_index_remove_fault_for_test (no drain fault point), so their compensating
// disarm's own admission is refused, finalize_arm_compensation()'s OUTER try
// SUCCEEDS calling publish_arm_verdicts_locked(), and the refill comes from THAT
// function's own ordinary-completion tail (`else refill = try_dispatch_head_locked(
// key);` near its end - the same tail on_arm_complete's inline, non-compensating path
// also reaches on success). ch-102's actual target is the OTHER site: the
// `else refill = try_dispatch_head_locked(cont->key);` inside finalize_arm_
// compensation()'s own DOUBLE-FAULT catch handler (this file, the
// `if (cont->claim->outcome || cont->claim->commit_exception) { ...; else refill = ...}`
// block) - reached only when publish_arm_verdicts_locked() ITSELF throws
// (set_drain_fault_point_for_test(3), which fires inside that function) WHILE a
// second claim is already queued behind the compensating head. That branch had zero
// coverage; this test targets it directly.
//
// Mutation-verify: change the catch handler's `else refill = try_dispatch_head_locked(
// cont->key);` to a no-op (drop the refill) and this goes RED - r2 is left Queued
// forever behind the popped r1, never dispatched, and its attach_rule() call hangs
// past its own deadline instead of resolving "arm worker launch failed".
TEST_CASE("rung 9c PR-5a (#4221 ch-102): finalize_arm_compensation's double-fault catch "
          "handler refills the next queued claim, and that refill's OWN admission "
          "refusal is handled cleanly",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    // r1 hangs as the dispatched head, then is withdrawn while still parked - the
    // same "nobody wants the late result" setup the compensating-disarm death test
    // above uses, so on_arm_complete takes the `compensating` branch rather than
    // committing the result. Its own claim stays at the fifo's head throughout: the
    // compensating disarm is a separate io_executor_ submission (ArmCompensation),
    // never a queued Disarm claim, until finalize_arm_compensation() actually pops it.
    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->detach_rule("r1");
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "withdrawn");

    // In the drain's compensating gap (r1's own on_arm_complete pass has already
    // collected ITS finished/verdicts sets - queuing r2 here does not join them, it
    // queues fresh behind r1's still-present head, exactly matching the "second
    // queued claim" ch-102 needs): queue r2, then arm BOTH seams together. Governance
    // B2: this hook runs on on_arm_complete's own noexcept, detached-worker call
    // stack - no REQUIRE/CHECK in here, only recording/signalling; every assertion
    // below runs on the main thread after a2.t.join().
    QueuedAttach a2;
    std::atomic<bool> r2_queued{false};
    // Governance F1: spin_until's own result must be RECORDED and asserted on the main
    // thread, not discarded - under a loaded/slow runner the inner wait could time out
    // while the test still happens to pass for an unrelated reason (r2 hitting the same
    // error string via ordinary admission refusal instead of exercising the target
    // catch-handler branch at all). Same pattern as governance B2's own fix: an atomic
    // recorded here, checked after a2.t.join() below.
    std::atomic<bool> r2_queue_wait_ok{false};
    rt->set_drain_gap_hook_for_test([&] {
        a2.t = std::thread{[&] {
            a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
        }};
        r2_queue_wait_ok.store(
            yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 2; },
                                   std::chrono::seconds(10)));
        r2_queued.store(true);
        // Fires inside finalize_arm_compensation's deferred publish_arm_verdicts_locked()
        // call (NOT here, and NOT during this on_arm_complete pass, which never calls
        // it while `compensating` is set) - the double fault ch-102 needs.
        rt->set_drain_fault_point_for_test(3);
        // Persistent (not consumed-once): also refuses the compensating disarm's own
        // submission below, which falls back to direct_disarm_fallback() - a
        // different, already-covered recovery path (up-3/#4221 territory), harmless
        // to this test. Left armed through finalize_arm_compensation's own refill
        // dispatch, which is the actual refusal this test targets.
        rt->set_io_executor_fail_launch_for_test(true);
    });
    b->release_hang(); // r1's arm lands late: drain -> gap hook -> compensation ->
                       // (direct-disarm fallback) -> finalize_arm_compensation ->
                       // fault 3 -> catch -> pop r1 -> refill r2 -> r2's own admission refused
    REQUIRE(yuzu::test::spin_until([&] { return r2_queued.load(); }, std::chrono::seconds(30)));
    a2.t.join();
    rt->set_io_executor_fail_launch_for_test(false);

    REQUIRE(r2_queue_wait_ok.load()); // r2 genuinely reached claim_queue_depth==2 before
                                      // fault 3 armed - not a coincidental pass via a
                                      // timed-out wait plus an unrelated admission refusal
    REQUIRE_FALSE(a2.gen.has_value()); // the refill's OWN admission was refused
    CHECK(a2.gen.error() == "arm worker launch failed");
    CHECK(rt->claim_drain_failures() >= 1); // fault 3's throw was contained and counted
    CHECK(rt->claim_queue_depth_for_test(key) == 0); // r1 popped, r2 failed-and-cleaned -
                                                     // no leftover tombstone from either
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 1); // only r1's real (late) arm - r2 never reached the
                                // backend at all (refused at admission)

    // The key is not wedged: a fresh attach still succeeds cleanly.
    auto gen_r3 = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true);
    REQUIRE(gen_r3);
    CHECK(rt->armed_key_count() == 1);
    rt->detach_rule("r3");
    rt->begin_stop();
}
//
// rung 9c PR-5a (#4221 up-101/ch-101): the death test above proves recovery when a
// DIFFERENT rule (r4) queues behind r2's tombstone. #4221's own up-101 criterion names
// the harder, untested case: the SAME rule_id ("r2") re-attaching behind ITS OWN
// not-yet-released tombstone. Before the incarnation-aware SparkKeyRuleIndex fix, the
// tombstone's retried release (keyed on rule_id alone) would erase the SECOND r2's
// live mapping out from under it the moment the drain swept the tombstone - a leaked
// watcher masquerading as a clean re-arm, and (per #4221) an eventually permanently
// unarmable key. Mutation-verify: pass generation 0 unconditionally from
// release_claim_index_locked() (or drop erase_rule()'s generation check) and this goes
// RED - the retried release destroys r2(second)'s live mapping mid-flight.
TEST_CASE("rung 9c PR-5a (#4221 up-101/ch-101): a same-rule_id re-attach behind its own "
          "not-yet-released tombstone keeps its own mapping and disarms cleanly",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    // QueuedAttach (defined above, "rung 9c R5.2: per-key claim/queue" section) rather
    // than a raw std::thread: its destructor joins if still joinable, so a REQUIRE
    // failure between construction and the explicit .join() below unwinds safely
    // instead of destructing a joinable thread (std::terminate) - governance B1.
    QueuedAttach a1;
    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->detach_rule("r1"); // Case-0 withdraw: the dispatched head stays as the key's marker
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());
    CHECK(a1.gen.error() == "withdrawn");

    // In the drain's compensating gap: queue "r2" behind the withdrawn r1 head, then
    // make its own admission fail AND its index release throw inside that failure's
    // cleanup - producing a genuine tombstone (withdrawn, index_held retained pending
    // retry), exactly the setup the r4-based death test above uses.
    //
    // governance B2: the hook below runs on_arm_complete's own call stack - noexcept,
    // on the detached io_executor_ worker thread (this file's own doc comment on
    // on_arm_complete says so explicitly). A REQUIRE/CHECK in there would be a
    // concurrent call into Catch2's non-thread-safe assertion API from a second
    // thread, and any exception crossing that noexcept boundary is std::terminate
    // regardless. The hook only records/signals here (discards spin_until's return,
    // exactly like the sibling death test above at its own set_drain_gap_hook_for_test
    // call); every assertion runs on the MAIN thread after a2.t.join() instead.
    QueuedAttach a2;
    std::atomic<bool> r2_done{false};
    rt->set_drain_gap_hook_for_test([&] {
        a2.t = std::thread{[&] {
            a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
            r2_done.store(true);
        }};
        (void)yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                     std::chrono::seconds(10));
        rt->set_io_executor_fail_launch_for_test(true); // the refill's submit() is refused
        rt->set_index_remove_fault_for_test(true);      // ...and its cleanup's release throws
    });
    b->release_hang(); // r1's arm lands: drain -> gap hook -> compensation -> pop -> refill r2
    REQUIRE(yuzu::test::spin_until([&] { return r2_done.load(); }, std::chrono::seconds(30)));
    a2.t.join();
    rt->set_io_executor_fail_launch_for_test(false);
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a2.gen.error() == "arm worker launch failed");
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 1); // r2's FIRST attempt is now a
                                                     // tombstone: withdrawn, its index
                                                     // release failed and is retained
    CHECK(b->arms.load() == 1); // only r1's real arm so far - r2's first attempt never
                                // reached the backend at all (admission itself was
                                // refused)

    // THE ACTUAL up-101 SCENARIO: re-attach the SAME rule_id "r2" - not a different one
    // - behind its own tombstone. No hang needed this time: attach_core's own call
    // transfers index ownership to this second incarnation, then sweeps and dispatches
    // past the (now-unfaulted) tombstone synchronously before returning, so the
    // blocking wrapper resolves as soon as the real backend arm (FakeBackend's default,
    // non-hanging) completes.
    auto gen_r2b = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    REQUIRE(gen_r2b); // succeeds cleanly - not stuck behind its own stale tombstone
    CHECK(rt->claim_queue_depth_for_test(key) == 0); // tombstone swept, no leftover claim
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 2); // r1's real arm plus r2's second (real) attempt
    const auto armed_before_detach = b->armed_ids(); // {r1's sub, r2b's sub}, in arm order

    // The eventual detach disarms EXACTLY the subscription the second r2 adopted - not
    // zero (a leaked watcher), not a phantom entry the stale tombstone's erroneous
    // erase would have left behind. r1's own compensating disarm already ran earlier
    // (its late "success" was withdrawn, nobody adopted it) - wait for BOTH disarms,
    // not just the first one to land.
    rt->detach_rule("r2");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 2; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarmed_ids() == armed_before_detach); // both real arms, each disarmed
                                                     // exactly once - nothing leaked,
                                                     // nothing double-disarmed

    // A further attach on the same key still succeeds - the key is not permanently
    // unarmable (#4221's stated worst-case consequence of the un-fixed defect).
    auto gen_r3 = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true);
    REQUIRE(gen_r3);
    CHECK(rt->armed_key_count() == 1);
    rt->detach_rule("r3");
    rt->begin_stop();
}

// rung 9c PR-2 Unit 4 (adversarial review C1, PR #4318 fjarvis): on_arm_complete's
// compensating branch built the ArmCompensation continuation (a heap allocation plus
// a string copy) entirely OUTSIDE any try, while a live, un-disarmed backend
// subscription was tracked only by a local no longer guarded by `compensating`. A
// throw there escaped this noexcept function: std::terminate, the agent gone, the
// OS watcher never disarmed. Inverted death test: the child must exit 0, never die
// by SIGABRT.
TEST_CASE("rung 9c PR-2 Unit 4 (adversarial review C1, PR #4318): a throw while building "
          "the compensating-disarm continuation is contained on the noexcept drain "
          "(inverted death test: the child must not abort)",
          "[spark][runtime][liveness][death]") {
    // Mutation (the pre-fix shape): make_shared<ArmCompensation>()/the `key` copy ran
    // unguarded -> fault point 4's throw escapes on_arm_complete (noexcept) ->
    // std::terminate: the child dies by SIGABRT (WIFSIGNALED), exit code never reached.
    REQUIRE(yuzu::test::wait_until_quiescent());
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        // ---- child ----
        ::signal(SIGABRT, SIG_DFL);
        auto r = std::make_shared<FakeReader>();
        auto b = std::make_shared<FakeBackend>();
        b->hang_next_arm.store(true);
        auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

        std::atomic<bool> a_done{false};
        std::thread a_thread{[&] {
            rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
            a_done.store(true, std::memory_order_release);
        }};
        if (!b->wait_entered_hang(std::chrono::seconds(30)))
            ::_exit(90);

        // Withdraw while the arm is still parked (#2233 item 3's Case-0 shape): the
        // waiter resolves "withdrawn" now, but the backend's late arm - and the
        // compensating disarm it needs - only lands once release_hang() fires below.
        rt->detach_rule("r1");
        if (rt->rule_count() != 0 || rt->armed_key_count() != 0)
            ::_exit(91);

        // Arm fault point 4: on_arm_complete's compensating branch throws building
        // ArmCompensation itself, with the subscription already tracked only by a
        // local - exactly the window C1 found.
        rt->set_drain_fault_point_for_test(4);
        b->release_hang(); // the late arm lands -> compensating -> fault point 4
        if (!yuzu::test::spin_until([&] { return a_done.load(std::memory_order_acquire); },
                                    std::chrono::seconds(30)))
            ::_exit(92);
        if (!yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                    std::chrono::seconds(10)))
            ::_exit(93); // the direct-disarm-and-fall-through recovery never ran
        if (rt->rule_count() != 0 || rt->armed_key_count() != 0)
            ::_exit(94);
        if (rt->claim_drain_failures() != 1)
            ::_exit(95); // the caught throw must count as a drain failure, not vanish

        // Runtime is still healthy after the contained throw: a fresh attach on the
        // same key/rule arms cleanly.
        const auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        if (!gen.has_value())
            ::_exit(96);
        if (rt->armed_key_count() != 1 || b->arms.load() != 2)
            ::_exit(97);
        // Join before _exit: TSan's _exit interceptor runs its finalizer, which reports an
        // unjoined (even if finished) thread as a "thread leak" and exits 66 - the child
        // would then fail the parent's exit-0 check on every nightly TSan run. a_done is
        // already true here, so this returns immediately.
        a_thread.join();
        rt->begin_stop();
        ::_exit(0);
    }

    // ---- parent ---- poll, never block: a regression that hangs must fail, not stall the suite.
    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (std::chrono::steady_clock::now() < deadline) {
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        REQUIRE(w == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        FAIL("child never exited within 60 s");
    }
    INFO("child status: exited=" << WIFEXITED(status) << " code=" << (WIFEXITED(status) ? WEXITSTATUS(status) : -1)
                                 << " signaled=" << WIFSIGNALED(status)
                                 << " sig=" << (WIFSIGNALED(status) ? WTERMSIG(status) : 0));
    CHECK_FALSE(WIFSIGNALED(status)); // the pre-fix shape: SIGABRT from std::terminate
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

// Gate 8 re-review (cpp-safety + security-guardian, PR #4318, independent of fjarvis's
// original C1): the FIRST fix shape assigned `cont = std::make_shared<ArmCompensation>()`
// before the fallible `cont->key = key` copy, so a throw on the key copy alone left
// `cont` non-null with an empty `key` - `std::string::operator=` gives the strong
// exception guarantee, so the failed assignment never touched `cont->key`. That made
// the `if (cont)` continuation branch run a SECOND time on top of the direct disarm the
// catch handler had already issued (harmless only because SparkEngine::disarm() happens
// to be id-idempotent - not a documented ISparkBackend contract), and made
// finalize_arm_compensation()'s claims_.find("") miss the real key entirely, leaving
// its already-terminal head claim un-popped and the key PERMANENTLY wedged (no further
// arm/disarm possible on it short of a process restart - a silent enforcement hole).
// Fault point 5 fires after the allocation succeeds but before the key copy runs, so
// this reproduces exactly that interleaving. Kept as an inverted death test, like Unit
// 4 above: the true fix leaves `cont` assigned only as the LAST statement of the try
// (regardless of which of the two fallible steps throws), so this must behave
// identically to fault point 4 - single disarm, one drain-failure count, and critically
// the same key re-arms cleanly afterward (proving it was never wedged).
TEST_CASE("rung 9c PR-2 Unit 4b (Gate 8 re-review, PR #4318): a throw AFTER the "
          "ArmCompensation allocation but before the key copy must not leave `cont` "
          "half-built (double disarm / wedged key)",
          "[spark][runtime][liveness][death]") {
    // Mutation (the first fix's own shape): `cont` was assigned straight from
    // make_shared() before the key copy was known to succeed -> fault point 5's throw
    // leaves a non-null, empty-keyed `cont` -> double disarm + claims_.find("") misses
    // the real key -> the head claim is never popped -> the key is wedged forever
    // (surfaced here as the second attach_rule() below never completing/arming).
    REQUIRE(yuzu::test::wait_until_quiescent());
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        // ---- child ----
        ::signal(SIGABRT, SIG_DFL);
        auto r = std::make_shared<FakeReader>();
        auto b = std::make_shared<FakeBackend>();
        b->hang_next_arm.store(true);
        auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

        std::atomic<bool> a_done{false};
        std::thread a_thread{[&] {
            rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
            a_done.store(true, std::memory_order_release);
        }};
        if (!b->wait_entered_hang(std::chrono::seconds(30)))
            ::_exit(90);

        rt->detach_rule("r1");
        if (rt->rule_count() != 0 || rt->armed_key_count() != 0)
            ::_exit(91);

        // Arm fault point 5: the allocation itself succeeds, then the key copy throws -
        // exactly the window a `cont`-assigned-before-the-copy fix shape leaves open.
        rt->set_drain_fault_point_for_test(5);
        b->release_hang(); // the late arm lands -> compensating -> fault point 5
        if (!yuzu::test::spin_until([&] { return a_done.load(std::memory_order_acquire); },
                                    std::chrono::seconds(30)))
            ::_exit(92);
        // Gate 8 re-review (quality-engineer, PR #4318): this file's own "withdrawn"
        // wakeup path (see the "#2233 item 3 (C5/k3)" test case earlier in this file,
        // where detach_rule_locked's Case 0 notifies the waiting attach_rule()
        // immediately) means `a_thread`'s attach_rule() can return - and this
        // spin_until can start polling - BEFORE release_hang() even runs, so there is
        // no ordering guarantee between when polling starts and when either disarm
        // lands. Empirically (Gate 8 red-test
        // against the pre-7c45c36a3 double-disarm shape, 15/15 runs, mixed timing)
        // the synchronous catch-handler disarm and the buggy shape's second,
        // io_executor_-submitted disarm land close enough together that this 1ms-
        // polling spin_until times out rather than ever observing exactly 1 - so this
        // check DOES still fail on a real double-disarm today, but by timeout, not by
        // directly witnessing ">1"; a slower/loaded second disarm could in principle
        // let this check see disarms==1 and pass, which is exactly why the explicit,
        // non-waiting recheck below exists as the check that cannot age out under load.
        if (!yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                    std::chrono::seconds(10)))
            ::_exit(93); // no disarm within 10s, or it never settled at exactly 1
        if (rt->rule_count() != 0 || rt->armed_key_count() != 0)
            ::_exit(94);
        if (rt->claim_drain_failures() != 1)
            ::_exit(95); // the caught throw must count as a drain failure, not vanish

        // The critical regression check: the key must NOT be wedged. If `cont` had
        // been half-built (non-null, empty key), the withdrawn head claim above would
        // never have been popped and this attach would queue behind it forever.
        const auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        if (!gen.has_value())
            ::_exit(96); // the key is wedged - exactly the bug this test guards against
        if (rt->armed_key_count() != 1 || b->arms.load() != 2)
            ::_exit(97);

        // Gate 8 re-review (quality-engineer, PR #4318): a non-waiting recheck, taken
        // here (not earlier) because by now the second attach_rule() above has fully
        // completed - any async disarm the buggy shape would have submitted has long
        // since landed, so this needs no spin/timeout of its own and never costs a
        // green run any wall-clock time. Catches a double-disarm even in a future
        // where the wedged-key symptom above (exit 96) is independently self-healed
        // without the underlying double-disarm itself being fixed.
        if (b->disarms.load() > 1)
            ::_exit(98); // a second, redundant disarm landed - the double-disarm bug is back
        // Join before _exit (same reason as Unit 4 above): TSan reports an unjoined thread at
        // the _exit finalizer and exits 66. a_done is already true, so this is immediate.
        a_thread.join();
        rt->begin_stop();
        ::_exit(0);
    }

    // ---- parent ---- poll, never block: a regression that hangs must fail, not stall the suite.
    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (std::chrono::steady_clock::now() < deadline) {
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        REQUIRE(w == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        FAIL("child never exited within 60 s");
    }
    INFO("child status: exited=" << WIFEXITED(status) << " code=" << (WIFEXITED(status) ? WEXITSTATUS(status) : -1)
                                 << " signaled=" << WIFSIGNALED(status)
                                 << " sig=" << (WIFSIGNALED(status) ? WTERMSIG(status) : 0));
    CHECK_FALSE(WIFSIGNALED(status));
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}
#endif

// rung 9c R5.2 - adversarial re-review r3 (C4): after detach_rule_locked's durable
// mutation, the compliance-outbox purge (outbox_.drop_rule builds an owning Key string
// per match) can throw. It is CONTAINED: the teardown completes, the queued disarm is
// still handed to the caller and driven, the "disarmed" audit is staged, the failure
// counted.
TEST_CASE("rung 9c R5.2 (adversarial re-review r3 C4): a throw in the outbox purge after the "
          "durable detach is contained - the queued disarm is still driven and the audit staged",
          "[spark][runtime][liveness]") {
    // Mutation (the pre-fix shape): drop_rule unwrapped -> the throw unwinds past the
    // claim hand-off: detach_rule throws, the disarm claim sits queued and undriven
    // (disarms stays 0), no "disarmed" audit entry.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->armed_ids().size() == 1);
    const auto key = spark_key(file_spec("/a"));

    rt->set_detach_post_fault_point_for_test(2);
    REQUIRE_NOTHROW(rt->detach_rule("r1"));
    CHECK(rt->detach_post_commit_failures() == 1);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    // rung 9c PR-2 Unit 3: the queued disarm dispatches off-lock through non-blocking
    // submit_disarm_off_lock() and is popped by its own completion callback - both
    // observed asynchronously, folded into one predicate (see the bad_alloc-building-
    // the-disarm-claim test above for why both must be checked together).
    REQUIRE(yuzu::test::spin_until(
        [&] { return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0; },
        std::chrono::seconds(10))); // the queued disarm was driven
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
    CHECK(drain_lifecycle(*rt).size() == 2); // "armed" at attach + "disarmed" at detach
}

// rung 9c R5.2 - adversarial re-review r3 (C4): the lifecycle-kind string copy, the
// caller-side allocation that used to sit AFTER the durable mutation, now runs before
// it, so a throw there fails the detach cleanly with the rule still confirmed.
TEST_CASE("rung 9c R5.2 (adversarial re-review r3 C4): a throw at the lifecycle-kind copy fails "
          "the detach BEFORE any durable mutation - the rule stays confirmed and a retried "
          "detach disarms once",
          "[spark][runtime][liveness]") {
    // Mutation (the pre-fix placement): the copy (and the seam) after rules_.erase /
    // keys_.erase -> the throw leaves rule_count() == 0 with the queued disarm undriven
    // and the retry finds nothing to detach (disarms stays 0).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(b->armed_ids().size() == 1);
    const auto key = spark_key(file_spec("/a"));

    rt->set_detach_post_fault_point_for_test(1);
    REQUIRE_THROWS_AS(rt->detach_rule("r1"), std::bad_alloc);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(b->disarms.load() == 0);
    CHECK(rt->detach_claim_failures() == 0);
    CHECK(rt->detach_post_commit_failures() == 0);

    rt->detach_rule("r1"); // the retry: one disarm of exactly the armed subscription
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    // rung 9c PR-2 Unit 3: observed asynchronously, folded into one predicate (see
    // the earlier bad_alloc-building-the-disarm-claim test for why).
    REQUIRE(yuzu::test::spin_until(
        [&] { return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0; },
        std::chrono::seconds(10)));
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]);
}

// ── governance pass-3 (independent fan-out) + adversarial round 4 code findings ──────

// cs-1: on_subscription_lost detaches every rule on the dead key; the last detach
// queues a Disarm claim for the DEAD id at the key's head. Before this fix that claim
// lingered undriven, and the next same-key attach first re-drove a guaranteed no-op
// backend disarm (a wasted bounded run() the attach had to wait out) before arming.
TEST_CASE("rung 9c R5.2 (governance pass-3 cs-1): a subscription reported dead completes its "
          "queued disarm claim in place - no backend call for a dead id; the key is clean and "
          "the next same-key attach arms at once",
          "[spark][runtime][liveness]") {
    // Mutation: drop the completion block in on_subscription_lost -> depth stays 1
    // after the Lost, and the next attach's redrive disarms the dead id (disarms == 1).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    REQUIRE(b->armed_ids().size() == 1);

    b->set_health_for_test(b->armed_ids().front(), SubscriptionHealth::Dead);
    rt->revalidate_subscriptions(); // -> on_subscription_lost(key, dead id)
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->claim_queue_depth_for_test(key) == 0); // no undriven claim for a dead id
    CHECK(rt->dead_subscription_disarms_skipped() == 1);
    CHECK(b->disarms.load() == 0);

    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(b->arms.load() == 2);
    CHECK(b->disarms.load() == 0); // the dead id was never "disarmed" on the way
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
}

// rung 9c PR-5a (#4221 cs-103/ch-103): on_subscription_lost's rule-detach loop has no
// catch around it. #4221 calls this "contained/self-healing today per the design's own
// claim, but untested" - the real containment lives ONE LAYER UP, in SparkEngine's own
// consumer-dispatch loop (spark_engine.cpp: `try { consumer->handler(ev); } catch
// (...) { ...errors++... }`, verified directly against that source for this test), not
// in GuardianSparkRuntime itself. This test emulates that real containment explicitly
// (rather than requiring a full SparkEngine wiring just to prove GUARDIAN's own
// post-exception state) and proves the self-heal half #4221 flags as unverified: a
// repeat notification for the same dead subscription completes cleanly, and the key is
// never left permanently wedged.
//
// Uses set_detach_fault_for_test's existing seam, which fires inside
// detach_rule_locked() exactly at the LAST-rule-on-key case (refcount 1->0, right
// before the Disarm claim is constructed - matching #4221's own "throwing LAST
// detach" framing) - two rules share one key so the loop's first detach (not
// last-on-key) succeeds and only the second (last-on-key) hits the seam.
// Mutation-verify: this seam already exists and is exercised nowhere outside this
// test - removing this test silently loses the only coverage that a throw here
// neither corrupts state nor wedges the key permanently.
TEST_CASE("rung 9c PR-5a (#4221 cs-103/ch-103): a throwing LAST detach inside a Lost "
          "notification is contained one layer up and a repeat notification self-heals",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    REQUIRE(rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1); // one shared watcher for both rules

    const auto key = spark_key(file_spec("/a"));
    const auto sub_id = b->armed_ids().at(0);

    rt->set_detach_fault_for_test(true); // consumed once, on the second (last-on-key) detach
    REQUIRE_THROWS_AS(
        rt->on_event(SparkEvent{.key = key, .kind = SparkEventKind::Lost, .subscription_id = sub_id}),
        std::bad_alloc);

    // Contained state, mid-loop: "r1" (detached first, before the throw) is gone;
    // "r2" (the throwing LAST detach) is UNTOUCHED - the seam fires before any of its
    // rules_/index_/keys_ mutation runs, so it is exactly as live as before the Lost
    // notification arrived. A real dead watch behind a still-"live" rule entry - the
    // design's own documented residual (an errored rule un-enforced until the next
    // recovery trigger), not a crash and not silent corruption.
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);

    // Self-heal: a repeat Lost notification for the SAME (key, subscription_id) - the
    // realistic retry shape (the mechanism re-firing, or the poll backstop
    // revalidate_subscriptions() re-observing the same dead id) - completes cleanly now
    // that the fault seam is spent.
    REQUIRE_NOTHROW(rt->on_event(
        SparkEvent{.key = key, .kind = SparkEventKind::Lost, .subscription_id = sub_id}));
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);

    // The key is not permanently wedged: a fresh attach on it succeeds cleanly and
    // does not touch a REPLACEMENT subscription (there isn't one yet - proving the
    // contained throw didn't leave a stray claim or index entry behind either).
    REQUIRE(rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true));
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->detach_rule("r3");
    rt->begin_stop();
}

// sg-3 / ar-4 / cs-5: a Dispatched head that already carries a published outcome is a
// tombstone the drain must never leave behind. Seam 3 throws inside the deferred
// publish AFTER the verdict write and BEFORE the pop, so step (3)'s catch sees a head
// with an outcome; before this fix it left that head in place (not re-Queued because
// it had an outcome, not popped because nothing did), and every later same-key attach
// queued behind it and timed out.
TEST_CASE("rung 9c R5.2 (governance pass-3 sg-3/ar-4/cs-5): a publish that throws after the "
          "verdicts are written still pops the terminal head instead of leaving a Dispatched "
          "tombstone - the next same-key attach arms (rung 9c PR-5d: this claim is now "
          "adopted, not disarmed, but the double-fault recovery shape is identical)",
          "[spark][runtime][liveness]") {
    // Mutation: step (3)'s catch keeps the old "re-Queue only if !outcome" shape ->
    // claim depth stays 1 forever and r2's attach returns "arm timed out".
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key = spark_key(file_spec("/a"));

    auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "arm timed out"); // waiter abandoned; the worker is still parked

    rt->set_drain_fault_point_for_test(3);
    // rung 9c PR-5d: "r1" was never withdrawn, so the late success is ADOPTED - the
    // adoption's own commit (rules_/keys_/index_) already succeeded BEFORE this
    // fault point fires (it lives inside publish_arm_verdicts_locked, called AFTER
    // the commit); the fault only interrupts the immediate publish attempt, and
    // the `if (!published)` recovery path's own firewalled re-publish sweeps the
    // now-purely-bookkeeping claim out of the fifo (its index_held is already
    // false - ownership passed to rules_/keys_ - so the firewall's own
    // erase_if(!index_held) condition removes it, same mechanism the pre-PR-5d
    // "hand back to Queued" recovery used for a claim WITHOUT an outcome yet;
    // this claim already has one from its original abandonment).
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 0; },
                                   std::chrono::seconds(10)));
    CHECK(rt->claim_drain_failures() >= 1); // the catch fired (seam) and was contained
    CHECK(b->disarms.load() == 0); // adopted, not disarmed
    CHECK(rt->armed_key_count() == 1);

    auto gen2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    REQUIRE(gen2); // not queued behind a tombstone, nothing pops - joins the adopted watcher
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 2);
    CHECK(b->arms.load() == 1); // r1's adopted arm only - r2 joined it, no second arm() call
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
}

// cs-2: the firewall branch used to fifo.clear() even when a claim's index release had
// failed, dropping the claim while its (key, rule) mapping stayed in index_ - a ghost
// that made the next same-key attach take the shared-watcher branch (refcount 1->2,
// no 0->1 edge) against a key that has no PerKey: keys_.at(key) threw out of attach_rule.
TEST_CASE("rung 9c R5.2 (governance pass-3 cs-2): a firewalled drain whose index release fails "
          "keeps the claim as a tombstone and never a ghost mapping - the next same-key attach "
          "sweeps it and arms",
          "[spark][runtime][liveness]") {
    // Mutation: restore the unconditional fifo.clear() -> depth 0 with the mapping
    // still held; r2's attach throws std::out_of_range from keys_.at.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    // qe-101: the future is declared BEFORE the Cleanup guard (the file's idiom) so on
    // unwind the guard releases the parked backend first and the future's destructor
    // then joins an attach_rule that has already returned. Ownership order only: with
    // the 30 s REQUIRE and the 5 s backend_op_deadline the destructor could never stall
    // past the deadline either way (cpp-expert cx-202); the order is load-bearing for
    // the CHECKs under Catch2 abort mode, where the guard is the only release.
    auto fut = std::async(std::launch::async, [&] {
        return rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    });
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->set_drain_fault_point_for_test(1);   // bad_alloc before the fifo snapshot -> firewall
    rt->set_index_remove_fault_for_test(true); // the firewall's release of r1 fails once
    b->release_hang();
    auto gen = fut.get();
    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "arm drain failed");
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10))); // (2b) compensated the arm
    CHECK(rt->claim_index_release_failures() == 1);
    // The tombstone is kept (not cleared) and then swept by the SAME publish's refill
    // step, whose sweep retries the release - the single-shot seam is consumed, so the
    // retry succeeds and the entry empties. What the fix guarantees is "no ghost
    // mapping", proven by r2's attach below: with the old fifo.clear() the mapping
    // survived the drop and keys_.at threw out of attach_rule.
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(rt->rule_count() == 0);

    b->reset_hang();
    std::expected<std::uint64_t, std::string> gen2;
    REQUIRE_NOTHROW(gen2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    REQUIRE(gen2);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(b->arms.load() == 2);
    CHECK(rt->claim_queue_depth_for_test(key) == 0); // tombstone swept, release retried
}

// #4354: publish_arm_verdicts_locked's ORDINARY (non-firewall) pop loop used to pop every
// finished claim on fifo-front identity alone, so a claim whose index release had FAILED
// (the retry at the end of on_arm_complete's success branch, or the compensating /
// live.empty / adopted branches) left a (key, rule) mapping in index_ with no fifo
// residue for any sweep to find. The firewall branch (cs-2 above) already keeps such a
// claim as a withdrawn Queued tombstone; these cases pin the same for the ordinary pop.
// Two things are pinned, and the titles say which. The RETAIN branch itself (a release
// that fails at the pop) is hit by the adopted-wedge case, the two recovery-pop cases
// and the firewalled-follower case at the end. The other cases pin the RETRY before the
// pop: the one-shot seam is spent by an earlier staging release, so the pop-time release
// succeeds and the claim is popped with its mapping gone.
//
// All of them observe the leak by consequence, not by counting failures (a failure count
// does not prove the mapping was cleaned up): a ghost mapping makes the key's refcount
// stay above zero, so the real owner's detach never reaches the 0-edge (no backend
// disarm, armed_key_count stays 1) and a later attach joins a watcher nobody re-armed -
// or, when the head never committed, throws out of keys_.at.
namespace {
/// Wait until `key`'s claim queue is empty and every executor worker has exited.
/// FakeBackend::disarm bumps `disarms` BEFORE the runtime pops the Disarm claim, so
/// spinning on `disarms` alone races a negative assertion or teardown.
void settle_key_claims(GuardianSparkRuntime& rt, const std::string& key) {
    REQUIRE(yuzu::test::spin_until([&] { return rt.claim_queue_depth_for_test(key) == 0; },
                                   std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until([&] { return rt.active_backend_op_workers() == 0; },
                                   std::chrono::seconds(10)));
}
} // namespace

TEST_CASE("#4354: a withdrawn sibling whose index release failed at staging is retried before "
          "the ordinary pop, never popped with its mapping - the key still disarms and re-arms",
          "[spark][runtime][liveness]") {
    // Mutation: drop the release-or-retain at the ordinary pop (the pre-fix loop) -> r2's
    // mapping outlives its pop; r1's detach never reaches the 0-edge (armed_key_count()
    // stays 1, no disarm) and r4 joins the old watcher without a new backend arm.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    // Threads before the guard (the file's idiom): on unwind the guard releases the parked
    // backend first, then the QueuedAttach destructors join attaches that have returned.
    QueuedAttach a1, a2;
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 2; },
                                   std::chrono::seconds(10)));

    // Withdraw r2 (Queued behind the hung head) with its own index release failing once:
    // it stays as a withdrawn tombstone holding its mapping.
    rt->set_index_remove_fault_for_test(true);
    rt->detach_rule("r2");
    a2.t.join();
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(a2.gen.error() == "withdrawn");
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 2); // r1 (head) + r2 (tombstone)

    // Re-arm the one-shot seam BEFORE releasing the hang, so the first release of r2 in
    // r1's own drain (the staging loop in its success branch) fails. The seam is then
    // spent, so the pop-time retry succeeds: this case pins that retry, not the retain.
    rt->set_index_remove_fault_for_test(true);
    b->release_hang();
    a1.t.join();
    REQUIRE(a1.gen); // r1 itself commits normally

    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 2); // detach + the staging release; the pop-time retry succeeded
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);

    // r2's mapping must be gone: r1 is now the key's only owner, so its detach reaches the
    // 0-edge synchronously (keys_.erase under detach's own lock) and disarms the watcher.
    const auto disarms_before = b->disarms.load();
    rt->detach_rule("r1");
    CHECK(rt->rule_count() == 0);
    REQUIRE(rt->armed_key_count() == 0); // a surviving ghost mapping keeps the key armed
    CHECK(yuzu::test::spin_until([&] { return b->disarms.load() == disarms_before + 1; },
                                 std::chrono::seconds(10)));
    settle_key_claims(*rt, key);
    CHECK(b->disarms.load() == disarms_before + 1);

    // ...and a fresh attach on the key arms anew.
    const auto arms_before = b->arms.load();
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == arms_before + 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->begin_stop();
}

TEST_CASE("#4354: a live follower queued behind a withdrawn tombstone commits as a sibling and "
          "the queue drains in the same call once the pop-time retry of the tombstone's release "
          "succeeds",
          "[spark][runtime][liveness]") {
    // Mutation: as the case above (r2's mapping leaks), and additionally pinning that the
    // follower behind the retained claim is neither popped out of order nor stranded: the
    // queue still drains to 0 and BOTH live rules commit onto the one watcher.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1, a2, a3;
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 2; },
                                   std::chrono::seconds(10)));
    a3.t = std::thread{[&] { a3.gen = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 3; },
                                   std::chrono::seconds(10)));

    rt->set_index_remove_fault_for_test(true);
    rt->detach_rule("r2");
    a2.t.join();
    REQUIRE_FALSE(a2.gen.has_value());
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 3); // r1 (head), r2 (tombstone), r3 (live)

    rt->set_index_remove_fault_for_test(true);
    b->release_hang();
    a1.t.join();
    a3.t.join();
    REQUIRE(a1.gen);
    REQUIRE(a3.gen); // r3 committed as a sibling of r1's watcher

    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 2);
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arms.load() == 1); // one shared watcher, r3 never armed its own

    // No ghost: the key tears down only when the LAST live rule leaves, then disarms once.
    const auto disarms_before = b->disarms.load();
    rt->detach_rule("r1");
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    rt->detach_rule("r3");
    CHECK(rt->rule_count() == 0);
    REQUIRE(rt->armed_key_count() == 0); // a surviving ghost mapping keeps the key armed
    CHECK(yuzu::test::spin_until([&] { return b->disarms.load() == disarms_before + 1; },
                                 std::chrono::seconds(10)));
    settle_key_claims(*rt, key);
    CHECK(b->disarms.load() == disarms_before + 1);
    rt->begin_stop();
}

TEST_CASE("#4354: an ADOPTED wedge's late success retains a withdrawn follower whose index "
          "release fails, instead of popping it with its mapping",
          "[spark][runtime][liveness]") {
    // Mutation: drop the release-or-retain at the ordinary pop -> the adopted branch
    // attempts no release on r2, so it is popped with its mapping (failures stays 1) and
    // r1's detach never reaches the 0-edge. The seam is re-armed so that a helper which
    // retried but IGNORED the result would leak too: the failed retry must keep the claim.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});
    const auto key = spark_key(file_spec("/a"));

    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    REQUIRE(rt->claim_queue_depth_for_test(key) == 2);

    // Withdraw r2 (Queued behind the hung head) with its release failing: a tombstone.
    rt->set_index_remove_fault_for_test(true);
    rt->detach_rule("r2");
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 2);

    // Wedge r1 BEFORE re-arming the seam (the expiry releases r1's own index mapping, which
    // would otherwise spend it). r2 withdrew, so r1 is a lone wedge and keeps rg->active.
    // KeyClaim::deadline is steady_clock, so poll the expiry rather than sleeping.
    REQUIRE(yuzu::test::spin_until([&] { return rt->expire_overdue_claims() >= 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->claim_index_release_failures() == 1);

    rt->set_index_remove_fault_for_test(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }, std::chrono::seconds(10)));
    settle_key_claims(*rt, key);
    CHECK(b->disarms.load() == 0); // r1 adopted, not disarmed
    CHECK(rt->claim_index_release_failures() == 2); // the drain DID retry r2's release
    CHECK(rt->armed_key_count() == 1);

    // r2's mapping is gone, so r1's detach reaches the 0-edge and disarms.
    rt->detach_rule("r1");
    CHECK(rt->rule_count() == 0);
    REQUIRE(rt->armed_key_count() == 0); // a surviving ghost mapping keeps the key armed
    CHECK(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    settle_key_claims(*rt, key);

    const auto arms_before = b->arms.load();
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == arms_before + 1);
    CHECK(rt->armed_key_count() == 1);
    rt->begin_stop();
}

TEST_CASE("#4354: a withdrawn head whose late success is compensated (live.empty) and whose "
          "staging release failed is retried before the pop, not popped as a ghost - the next "
          "attach arms",
          "[spark][runtime][liveness]") {
    // Mutation: pop the compensated head regardless of its release result -> its mapping
    // survives with no keys_ entry (the head never committed), so r4's attach takes the
    // shared-watcher branch and throws std::out_of_range from keys_.at.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    // Withdraw the in-flight head: it stays as the key's Dispatched marker, its release
    // failing once so it still holds its mapping.
    rt->set_index_remove_fault_for_test(true);
    rt->detach_rule("r1");
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 1);

    // The late success finds no live claim (live.empty), whose own staging release of the
    // head fails again (the seam is then spent, so the pop-time retry succeeds), and the
    // subscription is disarmed by the deferred compensating path.
    rt->set_index_remove_fault_for_test(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 2);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);

    const auto arms_before = b->arms.load();
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == arms_before + 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->begin_stop();
}

TEST_CASE("#4354: a head whose index release fails at the executor-throw staging site is retried "
          "before the pop, not popped as a ghost - the next attach arms",
          "[spark][runtime][liveness]") {
    // Mutation: drop the release-or-retain at the ordinary pop -> the failed release at
    // on_arm_complete's `!r` staging is never retried, r1 is popped with its mapping, and
    // r4's attach takes the shared-watcher branch and throws std::out_of_range from keys_.at.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    // The single-shot hang precedes the throw check, so the parked arm throws once released.
    // The seam is armed only now: nothing releases r1's mapping before the staging site.
    b->throw_arm.store(true);
    rt->set_index_remove_fault_for_test(true);
    b->release_hang();
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());

    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 1); // the staging release; the retry (if any) succeeds
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 0);

    b->throw_arm.store(false);
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->begin_stop();
}

TEST_CASE("#4354: a head whose index release fails at the backend-refused staging site is retried "
          "before the pop, not popped as a ghost - the next attach arms",
          "[spark][runtime][liveness]") {
    // Mutation: as the case above, for on_arm_complete's `!armed_live` staging.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    b->fail_arm.store(true);
    rt->set_index_remove_fault_for_test(true);
    b->release_hang();
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());

    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 0);

    b->fail_arm.store(false);
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->begin_stop();
}

TEST_CASE("#4354: the double-fault recovery pop in on_arm_complete retains a head whose index "
          "release fails, instead of popping it with its mapping",
          "[spark][runtime][liveness]") {
    // Mutation: drop the release-or-retain at the recovery pop in on_arm_complete's catch
    // -> the head is popped with its mapping and r4's attach throws from keys_.at; omit
    // `dispatch = Queued` from the helper -> the retained head is never swept, so the
    // queue never drains. (A publish that throws at fault point 3 never reaches the
    // ordinary pop loop, so this case does not exercise that loop.)
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    // Staging: the backend refuses and r1's release fails (seam shot 1), leaving r1 holding
    // its mapping. Fault point 3 makes the first publish throw after the verdict is
    // written; the gap hook (it fires because nothing was published) re-arms the seam and
    // fault point 3 so the SECOND publish throws into the recovery catch, whose pop then
    // releases r1 (seam shot 2). The hook only stores atomics: it runs on the detached
    // worker, so no Catch2 assertion in here.
    b->fail_arm.store(true);
    rt->set_index_remove_fault_for_test(true);
    rt->set_drain_fault_point_for_test(3);
    rt->set_drain_gap_hook_for_test([rtp = rt.get()] {
        rtp->set_index_remove_fault_for_test(true);
        rtp->set_drain_fault_point_for_test(3);
    });
    b->release_hang();
    a1.t.join();
    REQUIRE_FALSE(a1.gen.has_value());

    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 2); // staging + recovery release
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->arms.load() == 0);

    b->fail_arm.store(false);
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->set_drain_gap_hook_for_test({});
    rt->begin_stop();
}

TEST_CASE("#4354: the double-fault recovery pop in finalize_arm_compensation retains a head whose "
          "index release fails, instead of popping it with its mapping",
          "[spark][runtime][liveness]") {
    // Mutation: drop the release-or-retain at the recovery pop in finalize_arm_compensation's
    // catch -> the head is popped with its mapping and r4's attach throws from keys_.at;
    // omit `dispatch = Queued` from the helper -> the retained head is never swept.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    // Withdraw the in-flight head (the key's Dispatched marker), its release failing once.
    rt->set_index_remove_fault_for_test(true);
    rt->detach_rule("r1");
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 1);

    // The late success is live.empty and its own release of the head fails again (seam
    // shot 2); the subscription is owed a compensating disarm, so on_arm_complete skips
    // its own publish and the ONLY publish is finalize_arm_compensation's. Fault point 3
    // (nothing earlier consumes it) makes that publish throw into the recovery catch; the
    // gap hook re-arms the seam so the recovery pop's release fails (seam shot 3). The hook
    // only stores an atomic: it runs on the detached worker.
    rt->set_index_remove_fault_for_test(true);
    rt->set_drain_fault_point_for_test(3);
    rt->set_drain_gap_hook_for_test([rtp = rt.get()] { rtp->set_index_remove_fault_for_test(true); });
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, std::chrono::seconds(10)));
    settle_key_claims(*rt, key);
    CHECK(rt->claim_index_release_failures() == 3); // detach + live.empty + recovery release
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);

    const auto arms_before = b->arms.load();
    std::expected<std::uint64_t, std::string> gen4;
    REQUIRE_NOTHROW(gen4 = rt->attach_rule("r4", file_spec("/a"), file_exists_rule("r4"), true));
    REQUIRE(gen4);
    CHECK(b->arms.load() == arms_before + 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    rt->set_drain_gap_hook_for_test({});
    rt->begin_stop();
}

TEST_CASE("#4354: a firewalled drain whose head release fails does not fail a live follower "
          "queued after the snapshot",
          "[spark][runtime][liveness]") {
    // Mutation: drop the `finished.empty()` guard on publish_arm_verdicts_locked's firewall
    // branch -> the retained head (still at the fifo front after its failed release) makes
    // the branch fire with a non-empty `finished` and fail EVERY fifo claim, so r2, queued
    // in the drain gap (after the snapshot, hence not in `finished`), gets "arm drain
    // failed" and loses its claim instead of being swept to the front and armed.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));
    auto park = std::make_shared<DrainPark>();

    // Threads before the guard (the file's idiom): on unwind the guard releases the parked
    // backend and the gap hook first, then the QueuedAttach destructor joins a returned attach.
    QueuedAttach a2;
    struct Cleanup {
        FakeBackend* backend;
        DrainPark* park;
        ~Cleanup() {
            backend->release_hang();
            park->release();
        }
    } cleanup{b.get(), park.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);

    // Seam shot 1: withdraw the in-flight head. It stays as the key's Dispatched marker
    // with its release failing, so it still holds its mapping.
    rt->set_index_remove_fault_for_test(true);
    rt->detach_rule("r1");
    CHECK(rt->claim_index_release_failures() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 1);

    // Seam shot 2: the late success finds no live claim (live.empty), so the compensating
    // path owes a disarm and r1's own release fails again. Fault point 4 (nothing earlier
    // consumes it) makes the continuation allocation throw: the drain is firewalled, the
    // subscription is disarmed directly, and the publish runs inline with finished == [r1].
    // The gap hook fires first (nothing is published yet). It parks until r2 has queued
    // behind r1, which is therefore NOT in `finished`, and only then re-arms the seam
    // (shot 3) so that the ordinary loop's release of r1 inside that publish fails and r1
    // is retained at the front. The hook only touches atomics and the park: it runs on the
    // detached worker, so no Catch2 assertion in here.
    rt->set_index_remove_fault_for_test(true);
    rt->set_drain_fault_point_for_test(4);
    rt->set_drain_gap_hook_for_test([rtp = rt.get(), park] {
        park->wait();
        rtp->set_index_remove_fault_for_test(true);
    });
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load(); }, std::chrono::seconds(10)));

    a2.t = std::thread{[&] { a2.gen = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true); }};
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 2; },
                                   std::chrono::seconds(10)));
    park->release();
    a2.t.join();
    INFO("r2: " << (a2.gen.has_value() ? std::string{"armed"} : a2.gen.error()));
    REQUIRE(a2.gen.has_value()); // not "arm drain failed": the live follower was armed

    settle_key_claims(*rt, key);
    // Three shots, each consumed by exactly one failing release: the detach, the live.empty
    // release, and the ordinary loop's release of the firewalled head.
    CHECK(rt->claim_index_release_failures() == 3);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(b->disarms.load() == 1); // r1's subscription, disarmed directly (firewalled)
    CHECK(b->arms.load() == 2);    // r1's compensated arm, then r2's own

    rt->set_drain_gap_hook_for_test({});
    rt->begin_stop();
}

// #5322 WP0: the index-release fault seam is counted (n > 0: the next n releases fail) or
// sticky (n < 0: every release fails until reset), and the old bool setter is still the
// one-shot. The gauge is runtime-only and 0 on a quiescent runtime (its positive cases
// arrive with the work packages that create retained tombstones).
TEST_CASE("#5322: counted/sticky index-release fault seam", "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    QueuedAttach a1;
    // Clear the seam FIRST, then release the hang, so a failing assertion can neither
    // leave releases failing nor leave the attach thread parked in the backend.
    struct Cleanup {
        GuardianSparkRuntime* rt;
        FakeBackend* backend;
        ~Cleanup() {
            rt->set_index_remove_fault_count_for_test(0);
            backend->release_hang();
        }
    } cleanup{rt.get(), b.get()};

    CHECK(rt->retained_tombstones() == 0); // quiescent runtime

    a1.t = std::thread{[&] { a1.gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // The hung head is Dispatched with its mapping held. detach_rule's Case 0 releases it
    // (release attempt 1), and the hung arm's late completion takes the live.empty()
    // branch (release attempt 2); the publish pop is attempt 3.
    const auto failures_before = rt->claim_index_release_failures();

    SECTION("counted: n = 2 fails exactly the first two release attempts") {
        rt->set_index_remove_fault_count_for_test(2);
        rt->detach_rule("r1");
        a1.t.join();
        REQUIRE_FALSE(a1.gen.has_value());
        CHECK(a1.gen.error() == "withdrawn");
        CHECK(rt->claim_index_release_failures() == failures_before + 1);

        b->release_hang();
        settle_key_claims(*rt, key);
        CHECK(rt->claim_index_release_failures() == failures_before + 2);
        CHECK(rt->claim_queue_depth_for_test(key) == 0);
        CHECK(rt->retained_tombstones() == 0);
        CHECK(rt->rule_count() == 0);
    }

    SECTION("sticky: n = -1 keeps failing, is never consumed, and 0 turns it off") {
        rt->set_index_remove_fault_count_for_test(-1);
        rt->detach_rule("r1");
        a1.t.join();
        REQUIRE_FALSE(a1.gen.has_value());
        CHECK(rt->claim_index_release_failures() == failures_before + 1);

        b->release_hang();
        // The live.empty() release and the publish pop's release both fail as well: three
        // attempts in all, none of which consumed the seam.
        REQUIRE(yuzu::test::spin_until(
            [&] { return rt->claim_index_release_failures() >= failures_before + 3; },
            std::chrono::seconds(10)));
        CHECK(rt->claim_queue_depth_for_test(key) == 1); // retained: its release never succeeded

        rt->set_index_remove_fault_count_for_test(0);
        // The next same-key attach sweeps the tombstone and retries its release, which now
        // succeeds (a fresh attach is not a failure to be counted).
        const auto failures_off = rt->claim_index_release_failures();
        std::expected<std::uint64_t, std::string> gen2;
        REQUIRE_NOTHROW(gen2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
        REQUIRE(gen2);
        settle_key_claims(*rt, key);
        CHECK(rt->claim_index_release_failures() == failures_off);
        CHECK(rt->claim_queue_depth_for_test(key) == 0);
        CHECK(rt->retained_tombstones() == 0);
    }

    SECTION("bool setter: true is a one-shot (stores 1), false stores 0") {
        rt->set_index_remove_fault_for_test(true);
        rt->detach_rule("r1"); // consumes the single shot
        a1.t.join();
        REQUIRE_FALSE(a1.gen.has_value());
        CHECK(rt->claim_index_release_failures() == failures_before + 1);

        b->release_hang();
        settle_key_claims(*rt, key);
        CHECK(rt->claim_index_release_failures() == failures_before + 1); // spent: later releases succeed
        CHECK(rt->claim_queue_depth_for_test(key) == 0);

        rt->set_index_remove_fault_for_test(true);
        rt->set_index_remove_fault_for_test(false); // stores 0: nothing fires
        std::expected<std::uint64_t, std::string> gen2;
        REQUIRE_NOTHROW(gen2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
        REQUIRE(gen2);
        rt->detach_rule("r2");
        settle_key_claims(*rt, key);
        CHECK(rt->claim_index_release_failures() == failures_before + 1);
    }

    rt->begin_stop();
}

// #4605 / #5322 WP1: steps 1-3 of the #4605 repro, shared by the T5 cases. One rule (r1)
// has an arm wedged on key A (parked in the backend past its 50 ms deadline), a second
// r1 arm in flight on key B (which moved r1's index mapping to B), and a re-attach on A
// that re-observed the wedge. Per-key gates park each arm inside the backend, so the
// test, not a clock, decides when each arm completes. Steps are methods, not a
// constructor, so a failed REQUIRE still runs the destructor that frees the parked
// workers (a throwing constructor never runs it).
namespace {
struct Repro4605 {
    using RT = GuardianSparkRuntime;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<RT> rt =
        make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::milliseconds(50)});
    const std::string key_a = spark_key(file_spec("/a"));
    const std::string key_b = spark_key(file_spec("/b"));
    std::shared_ptr<FakeBackend::ArmGate> gate_a = b->park_next_arm_for_key(key_a);
    std::shared_ptr<FakeBackend::ArmGate> gate_b = b->park_next_arm_for_key(key_b);
    RT::ArmReceipt receipt_a; ///< r1's wedged claim on A
    RT::ArmReceipt receipt_b; ///< r1's in-flight claim on B

    // The seam is cleared FIRST, then the gates opened, so a failing assertion can
    // neither leave releases failing nor leave a worker parked in the backend.
    ~Repro4605() {
        rt->set_index_remove_fault_count_for_test(0);
        rt->set_drain_fault_point_for_test(0);
        b->release_all_key_gates();
        rt->begin_stop();
    }

    [[nodiscard]] std::size_t depth(const std::string& key) const {
        return rt->claim_queue_depth_for_test(key);
    }

    /// Step 1: r1 on A, parked in the backend, then wedged by its 50 ms deadline.
    void wedge_r1_on_a() {
        using namespace std::chrono_literals;
        auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(a.has_value());
        receipt_a = a->receipt;
        REQUIRE(gate_a->wait_entered(10s));
        REQUIRE(yuzu::test::spin_until(
            [&] {
                rt->expire_overdue_claims();
                return rt->receipt_status(receipt_a) == RT::ReceiptStatus::Wedged;
            },
            10s));
    }
    /// Step 2: r1 re-attached on B. Its mapping moves to B; the arm parks in the backend.
    void queue_r1_on_b() {
        using namespace std::chrono_literals;
        auto b1 = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/b"), file_exists_rule("r1"), true);
        REQUIRE(b1.has_value());
        receipt_b = b1->receipt;
        REQUIRE(gate_b->wait_entered(10s));
        REQUIRE(rt->receipt_status(receipt_b) == RT::ReceiptStatus::Pending);
    }
    /// Step 3: r1 re-attached on A. Re-observes A's wedge and touches no index state.
    void reobserve_r1_on_a() {
        const auto before = rt->wedged_reobservations();
        auto again = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(again.has_value());
        REQUIRE(again->receipt.claim == receipt_a.claim);
        REQUIRE(rt->wedged_reobservations() == before + 1);
    }
    /// Step 4: A's late success is adopted (its adoption moves r1's mapping from B to A).
    void adopt_r1_on_a() {
        using namespace std::chrono_literals;
        gate_a->release();
        REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }, 10s));
        REQUIRE(rt->armed_key_count() == 1);
        REQUIRE(depth(key_a) == 0);
        (void)drain_lifecycle(*rt); // boundary: the adoption's "armed" entry is spent
    }
};

// T4a / T7: a hung head H on key K, a rule `r` queued behind it, and the sticky index-release
// seam. On code that redispatches a tombstone the head loops arm/compensate, so `park_every`
// is set (under the gate's own mutex, once workers are live) AFTER the hung head committed to
// bound it. Cleanup clears the seam FIRST, then opens the park and the hang.
struct SeamRig4605 {
    using RT = GuardianSparkRuntime;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<RT> rt;
    const std::string key = spark_key(file_spec("/a"));
    SeamRig4605() {
        b->hang_next_arm.store(true);
        rt = make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::seconds(30)});
    }
    ~SeamRig4605() {
        rt->set_index_remove_fault_count_for_test(0);
        b->arm_park.open();
        b->release_hang();
        rt->begin_stop();
    }
    void bound_redispatch_loop() {
        std::lock_guard<std::mutex> lk{b->arm_park.mu};
        b->arm_park.park_every = 1;
    }
};
} // namespace

TEST_CASE("#4605: a claim whose index mapping moved away cannot commit after the rule is detached",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    Repro4605 f;
    f.wedge_r1_on_a();
    f.queue_r1_on_b();
    f.reobserve_r1_on_a();
    f.adopt_r1_on_a(); // armed id 1 (A); r1's mapping now points at A
    REQUIRE(f.b->armed_ids().size() == 1);

    // Step 5: detach finds r1's mapping on A and disarms A. B's claim is not on that key,
    // so Case 0 cannot see it and it stays in flight.
    f.rt->detach_rule("r1");
    CHECK(f.rt->rule_count() == 0);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    CHECK(f.rt->armed_key_count() == 0);

    // Step 6: B's arm completes after the withdrawal. It must not commit a rule nobody wants.
    f.gate_b->release();
    REQUIRE(yuzu::test::spin_until([&] { return f.depth(f.key_b) == 0; }, 10s));
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(yuzu::test::spin_until([&] { return f.b->disarms.load() == 2; }, 10s));
    REQUIRE(f.b->armed_ids().size() == 2);
    CHECK(f.b->disarmed_ids() == f.b->armed_ids()); // both subscriptions, by exact id
    const auto lc = drain_lifecycle(*f.rt);
    CHECK(std::none_of(lc.begin(), lc.end(),
                       [](const OutboxEntry& e) { return e.lifecycle_kind == "armed"; }));
}

TEST_CASE("#4605: a claim whose index mapping moved away does not commit over the adopted rule",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    Repro4605 f;
    f.wedge_r1_on_a();
    f.queue_r1_on_b();
    f.reobserve_r1_on_a();
    f.adopt_r1_on_a(); // armed id 1 (A)

    // No withdrawal: r1 stays wanted on A. B's late success must be disarmed, not committed.
    f.gate_b->release();
    REQUIRE(yuzu::test::spin_until([&] { return f.depth(f.key_b) == 0; }, 10s));
    CHECK(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    CHECK(f.rt->rule_count() == 1);
    CHECK(f.rt->armed_key_count() == 1);
    REQUIRE(f.b->armed_ids().size() == 2);
    CHECK(f.b->disarmed_ids() == std::vector<std::uint64_t>{f.b->armed_ids()[1]}); // B's, not A's
    CHECK(f.rt->keys_for_type(SparkType::File) == std::vector<std::string>{f.key_a});
}

// Pins the other order (S2: ownership decides the winner). Green on dev too.
TEST_CASE("#4605: when the in-flight claim completes first it owns the rule and the wedge is refused",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    Repro4605 f;
    f.wedge_r1_on_a();
    f.queue_r1_on_b();
    f.reobserve_r1_on_a();

    f.gate_b->release(); // armed id 1 (B)
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1 && f.depth(f.key_b) == 0; }, 10s));
    CHECK(f.rt->keys_for_type(SparkType::File) == std::vector<std::string>{f.key_b});

    f.gate_a->release(); // armed id 2 (A): its late success is stale
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->wedge_adopt_stale_refused() == 1; }, 10s));
    CHECK(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(f.b->armed_ids().size() == 2);
    CHECK(f.b->disarmed_ids() == std::vector<std::uint64_t>{f.b->armed_ids()[1]}); // A's
    CHECK(f.rt->rule_count() == 1);
    CHECK(f.rt->keys_for_type(SparkType::File) == std::vector<std::string>{f.key_b});
    CHECK(f.rt->receipt_status(f.receipt_a) == GuardianSparkRuntime::ReceiptStatus::Wedged);
}

TEST_CASE("#4605: an adoption that fails after the mapping moved leaves no claim able to commit",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    Repro4605 f;
    f.wedge_r1_on_a();
    f.queue_r1_on_b();
    f.reobserve_r1_on_a();

    // Fault 12 sits after index_->add (which moved r1's mapping from B to A) and before
    // the PerKey is built; the catch erases the re-added mapping, so r1 maps nowhere.
    f.rt->set_drain_fault_point_for_test(12);
    f.gate_a->release(); // armed id 1 (A)
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s)); // A compensated
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->armed_key_count() == 0);

    // B still believes it owns r1's mapping; the index says it does not.
    f.gate_b->release(); // armed id 2 (B)
    REQUIRE(yuzu::test::spin_until([&] { return f.depth(f.key_b) == 0; }, 10s));
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(yuzu::test::spin_until([&] { return f.b->disarms.load() == 2; }, 10s));
    REQUIRE(f.b->armed_ids().size() == 2);
    CHECK(f.b->disarmed_ids() == f.b->armed_ids());
}

TEST_CASE("#4605: a non-owning claim with a live sibling is staged Withdrawn and the sibling commits",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    Repro4605 f;
    f.wedge_r1_on_a();
    f.queue_r1_on_b();
    auto x = f.rt->attach_rule(RT::NonWaiting{}, "x", file_spec("/b"), file_exists_rule("x"), true);
    REQUIRE(x.has_value()); // queues behind r1's claim on B
    f.reobserve_r1_on_a();
    f.adopt_r1_on_a(); // armed id 1 (A); r1's mapping now points at A

    f.gate_b->release(); // armed id 2 (B): x adopts it as the owning sibling
    REQUIRE(yuzu::test::spin_until([&] { return f.depth(f.key_b) == 0; }, 10s));
    CHECK(f.rt->receipt_status(f.receipt_b) == RT::ReceiptStatus::Withdrawn);
    CHECK(f.b->disarms.load() == 0);
    CHECK(f.rt->rule_count() == 2);
    CHECK(f.rt->armed_key_count() == 2);

    // Identity via teardown: x holds B's subscription, r1 still holds A's.
    f.rt->detach_rule("x");
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(f.b->armed_ids().size() == 2);
    CHECK(f.b->disarmed_ids() == std::vector<std::uint64_t>{f.b->armed_ids()[1]}); // B's
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.rt->rule_count() == 1);
    f.rt->detach_rule("r1");
    CHECK(yuzu::test::spin_until([&] { return f.b->disarms.load() == 2; }, 10s));
    CHECK(f.b->disarmed_ids() == (std::vector<std::uint64_t>{f.b->armed_ids()[1], f.b->armed_ids()[0]}));
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->armed_key_count() == 0);
}

TEST_CASE("#5322: a same-rule re-attach under the sticky seam leaves no residue to abort on",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    SeamRig4605 f;
    auto g1 = f.rt->attach_rule(RT::NonWaiting{}, "r", file_spec("/a"), file_exists_rule("r"), true);
    REQUIRE(g1.has_value());
    REQUIRE(f.b->wait_entered_hang(10s));

    f.rt->set_index_remove_fault_count_for_test(-1);
    const auto failures_before = f.rt->claim_index_release_failures();
    // Case 0 withdraws generation 1 in place (its release fails: 1), generation 2 queues and
    // add() transfers the mapping to it. Generation 2 carries changed content: an identical
    // attach re-observes generation 1's live claim instead (#4415).
    auto g2 = f.rt->attach_rule(RT::NonWaiting{}, "r", file_spec("/a"), file_exists_rule_redeployed("r"), true);
    REQUIRE(g2.has_value());
    CHECK(f.rt->claim_index_release_failures() == failures_before + 1);

    f.b->release_hang(); // generation 2 commits as the owning sibling
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    f.bound_redispatch_loop();
    CHECK(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->claim_index_release_failures() == failures_before + 1); // generation 1's later releases are no-ops
    CHECK(f.rt->rule_count() == 1);

    f.rt->detach_rule("r");
    CHECK(f.rt->detach_sweep_left_residue() == 0);
    CHECK(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    CHECK(f.rt->armed_key_count() == 0);
}

TEST_CASE("#5322: releasing a claim that no longer owns its mapping cannot fail",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    SeamRig4605 f;
    auto h = f.rt->attach_rule(RT::NonWaiting{}, "h", file_spec("/a"), file_exists_rule("h"), true);
    REQUIRE(h.has_value());
    REQUIRE(f.b->wait_entered_hang(10s));
    auto g1 = f.rt->attach_rule(RT::NonWaiting{}, "r", file_spec("/a"), file_exists_rule("r"), true);
    REQUIRE(g1.has_value()); // queued behind H

    f.rt->set_index_remove_fault_count_for_test(-1);
    const auto failures_before = f.rt->claim_index_release_failures();
    // Case 0 withdraws generation 1 in the MIDDLE of the fifo (its release fails: 1),
    // generation 2 queues behind it and the mapping transfers. Generation 2 carries changed
    // content: an identical attach re-observes generation 1's queued claim instead (#4415).
    auto g2 = f.rt->attach_rule(RT::NonWaiting{}, "r", file_spec("/a"), file_exists_rule_redeployed("r"), true);
    REQUIRE(g2.has_value());
    CHECK(f.rt->claim_index_release_failures() == failures_before + 1);

    f.b->release_hang(); // H and generation 2 commit; generation 1 is a non-owner
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 2; }, 10s));
    f.bound_redispatch_loop();
    CHECK(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->claim_index_release_failures() == failures_before + 1);
}

// adversarial round 4 K2/C5: index_add_rollback's .fn runs inside ~GuardianRollback,
// which swallows exceptions; remove_rule's key copy could throw there and leave a ghost
// mapping. erase_rule is the same walk without the copy (noexcept).
TEST_CASE("source tripwire: index_add_rollback's .fn uses the noexcept erase_rule rather than the "
          "allocating remove_rule (adversarial round 4 K2/C5)",
          "[spark][runtime][liveness][source_tripwire]") {
    // Mutation-verified: `index_->remove_rule(rule_id)` inside the lambda makes this fail.
    std::ifstream input(std::filesystem::path(YUZU_AGENT_SRC_DIR) / "guardian_spark_runtime.cpp");
    REQUIRE(input.is_open());
    const std::string source((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());
    const auto start = source.find("index_add_rollback.fn = [this, rule_id, gen, &index_added] {");
    REQUIRE(start != std::string::npos);
    const auto end = source.find("};", start);
    REQUIRE(end != std::string::npos);
    const std::string body = source.substr(start, end - start);
    CHECK(body.find("index_->erase_rule(rule_id, gen)") != std::string::npos);
    CHECK(body.find("index_->remove_rule(") == std::string::npos);
}

// qe-4: detach_all's claimed-only branch (a rule whose arm is in flight, no rules_
// entry yet) had no direct test.
TEST_CASE("rung 9c R5.2 (governance pass-3 qe-4): detach_all withdraws a rule that is still "
          "only CLAIMED - its waiter returns \"withdrawn\" and the late arm is disarmed",
          "[spark][runtime][liveness]") {
    // Mutation: drop the claimed-rules loop from detach_all -> the in-flight r1 commits
    // after release (gen has a value, rule_count() == 1, nothing disarmed).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    // qe-101: the future is declared BEFORE the Cleanup guard (the file's idiom) so on
    // unwind the guard releases the parked backend first and the future's destructor
    // then joins an attach_rule that has already returned. Ownership order only: with
    // the 30 s REQUIRE and the 5 s backend_op_deadline the destructor could never stall
    // past the deadline either way (cpp-expert cx-202); the order is load-bearing for
    // the CHECKs under Catch2 abort mode, where the guard is the only release.
    auto fut = std::async(std::launch::async, [&] {
        return rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    });
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    CHECK(rt->rule_count() == 0);                     // claimed, not committed
    CHECK(rt->claim_queue_depth_for_test(key) == 1);

    rt->detach_all(); // the claimed-only branch: withdraws r1's in-flight claim
    auto gen = fut.get();
    REQUIRE_FALSE(gen);
    CHECK(gen.error() == "withdrawn");

    b->release_hang(); // the late success has no live claim to adopt -> disarmed
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->armed_ids() == b->disarmed_ids());
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 0; },
                                   std::chrono::seconds(10)));
}

// ── rung 9c PR-2, Unit 2 (non-waiting arm entry, Astra opine review 2026-09-12 /
// coordinator ruling same date) ─────────────────────────────────────────────────
// attach_rule(NonWaiting, ...) shares attach_core() with the blocking overload
// above (Unit 1) and never calls wait_for_claim(). Checkpoint invariant per the
// staged plan: returning Accepted never abandons a claim; completion-before-return
// and stop races preserve ownership. Nothing in production calls this overload yet
// (Unit 6) - these are runtime-level tests only.

TEST_CASE("attach_rule(NonWaiting, ...): an inline-type arm resolves immediately as "
          "Armed, exactly like the blocking overload",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1",
                               SparkSpec{SparkType::Startup, StartupSparkParams{}},
                               file_exists_rule("r1"), true);
    REQUIRE(res.has_value());
    CHECK(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Armed);
    CHECK(res->generation != 0);
    CHECK(rt->rule_count() == 1);
}

TEST_CASE("attach_rule(NonWaiting, ...): an inline-type arm failure resolves "
          "immediately as Failed, exactly like the blocking overload",
          "[spark][runtime]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    b->fail_arm = true;
    auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1",
                               SparkSpec{SparkType::Startup, StartupSparkParams{}},
                               file_exists_rule("r1"), true);
    REQUIRE_FALSE(res.has_value());
    CHECK(rt->rule_count() == 0);
}

TEST_CASE("attach_rule(NonWaiting, ...): a parked bounded arm returns Accepted with "
          "a Pending receipt, and never abandons the claim - it commits normally "
          "once released",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                               file_exists_rule("r1"), true);
    // Release the parked worker on every exit path (governance cs-202 idiom, same
    // as the blocking-overload timeout tests above).
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    REQUIRE(res.has_value());
    CHECK(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK_FALSE(rt->is_terminal(res->receipt));
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(rt->rule_count() == 0); // not yet committed - still claimed only

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(res->receipt); },
                                   std::chrono::seconds(10)));
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Committed);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("attach_rule(NonWaiting, ...): a same-key call queued behind an "
          "in-flight blocking arm is Accepted too, and joins the same watcher "
          "without dispatching its own backend arm",
          "[spark][runtime][liveness]") {
    // Mirrors the blocking-overload "QUEUES behind an in-flight arm" test above, but
    // the SECOND (queued) call goes through the non-waiting overload - Astra opine
    // review Blocker 1: "Queued siblings need this handoff too. They may be
    // accepted without their own executor submission. Setting the flag only when
    // submit() succeeds would still abandon them."
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::thread a_thread{[&] { rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); }};
    struct Cleanup {
        FakeBackend* backend;
        std::thread* t;
        ~Cleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } cleanup{b.get(), &a_thread};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    CHECK(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(b->arm_entries.load() == 1); // r2 queued - it never entered arm() itself

    b->release_hang();
    a_thread.join();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(res2->receipt); },
                                   std::chrono::seconds(10)));
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Committed);
    CHECK(rt->rule_count() == 2);       // r1 (blocking) and r2 (non-waiting) both committed
    CHECK(rt->armed_key_count() == 1);  // one shared watcher
    CHECK(b->arms.load() == 1);         // exactly one real backend arm - r2 joined it
}

TEST_CASE("expire_overdue_claims(): a non-waiting claim's own overdue arm, with "
          "nobody blocked in wait_for_claim() to notice, is ADOPTED once the late "
          "success arrives - ruling 14(b): apply by current desired state, and "
          "nobody withdrew this rule while it was wedged",
          "[spark][runtime][liveness]") {
    // rung 9c PR-5d: this narrows #3816's cleanup policy for asynchronous desired-
    // state ownership, it does not reverse it - exactly-once result delivery and
    // continuous subscription ownership stay intact (the claim is still adopted or
    // disarmed exactly once, never twice, never leaked). What changes is that a
    // late success's disposition is now conditional on current desired state
    // instead of unconditional: this is the STEADY-STATE case (nobody withdrew
    // "r1"), covered by the withdrawn-regression-guard test right below this one.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                               file_exists_rule("r1"), true);
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res.has_value());
    REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    // Not yet overdue: a no-op, idempotent call changes nothing.
    CHECK(rt->expire_overdue_claims() == 0);
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);

    // Real wall-clock wait past the 50ms deadline - KeyClaim::deadline is
    // std::chrono::steady_clock, not the injected test clock make_rt() wires for
    // attach_now/debounce bookkeeping, so this must be an actual sleep.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->is_terminal(res->receipt));
    // rung 9c PR-5c (#4221): this claim timed out while Dispatching (the backend
    // arm() call itself hung, not merely queued) - WaiterTimedOutDispatched, which
    // the enum split now names Wedged rather than the pre-split Expired.
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->backend_op_timeouts() == 1);
    CHECK(rt->rule_count() == 0); // never committed yet - the expiry beat the arm

    // The worker is still parked; releasing it now delivers a late success for a
    // rule NOBODY has withdrawn - rung 9c PR-5d adopts it: one watcher, live and
    // enforcing, zero compensating disarms. The receipt's own Wedged status is a
    // historical fact about THIS episode's timeout and must not flip to Committed -
    // sticky-Wedged is untouched by adoption (assert this explicitly, per the
    // umbrella kickoff's own test requirement).
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0); // adopted, never compensated
    CHECK(rt->backend_op_late_arms() == 0); // this counter is the disarm-path's own signal
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->armed_key_count() == 1);
    const auto status = rt->status_for_rule("r1");
    REQUIRE(status.has_value());
}

TEST_CASE("expire_overdue_claims(): a non-waiting claim's own overdue arm is "
          "disarmed, not adopted, when the rule was WITHDRAWN while wedged - "
          "regression guard for the pre-PR-5d default behaviour",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                               file_exists_rule("r1"), true);
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res.has_value());
    REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Withdrawal reaches this retained claim through the candidacy sweep,
    // even after abandonment released its index mapping.
    rt->detach_rule("r1");

    // The worker is still parked; releasing it now delivers a late success for a
    // rule that IS no longer wanted - disarmed, exactly like the pre-PR-5d default.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->backend_op_late_arms() == 1);
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
}

TEST_CASE("expire_overdue_claims(): a late FAILURE on a still-desired wedged rule "
          "stays failed - no adoption, nothing to disarm, nothing newly armed",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                               file_exists_rule("r1"), true);
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res.has_value());
    REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Nobody withdrew "r1" (still desired), but the backend's own late answer is a
    // FAILURE, not a success - row 4 of the late-result matrix: stays failed, no
    // new behaviour. `armed_live` is false in on_arm_complete, so the adoption
    // branch (which requires a live subscription to commit) never engages at all.
    b->fail_arm.store(true);
    b->release_hang();
    // Nothing to spin on but the claim's own eventual resolution - the claim was
    // already terminal (Wedged) before the late failure landed, so its own status
    // cannot change further; spin on the backend having actually been entered a
    // second time (there is only one arm() call total here, already counted) is
    // moot. A short bounded wait for arm_entries staying 1 and rule_count staying 0
    // is the only observable signal a genuinely async failure gives this test.
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(b->disarms.load() == 0); // nothing was ever armed - nothing to disarm
}

TEST_CASE("rung 9c PR-5d: a Reobserved retry's own late success is adopted too - "
          "both the original and the reobserved receipt see the same Wedged "
          "status, and both agree the rule is now live",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // An identical (rule_id, spec) retry re-observes the same wedged head instead
    // of queuing a new claim (rung 9c PR-5c up-2) - the SAME underlying KeyClaim,
    // confirmed by pointer identity below.
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(res2.has_value());
    REQUIRE(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(rt->wedged_reobservations() == 1);
    CHECK(res2->receipt.claim == res1->receipt.claim);

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->armed_key_count() == 1);
}

// ── rung 9c PR-2, Unit 4 (compensation continuation, Astra opine review 2026-09-12)
// ─────────────────────────────────────────────────────────────────────────────────
// on_arm_complete's compensating disarm now dispatches through submit(), not a
// bounded run(): the arm claim it owns stays the key's barrier - not popped, not
// published - until the REAL disarm completion runs finalize_arm_compensation(),
// however long that takes. Checkpoint invariant: "An unwanted successful arm is
// owned continuously; its replacement cannot dispatch ahead of compensation."

TEST_CASE("rung 9c PR-2 Unit 4: a same-key rearm queued behind a withdrawn arm's "
          "compensating disarm cannot dispatch its own backend arm until that "
          "disarm actually completes",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    std::expected<std::uint64_t, std::string> gen_r1;
    std::thread a_thread{[&] {
        gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    }};
    struct ArmCleanup {
        FakeBackend* backend;
        std::thread* t;
        ~ArmCleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } arm_cleanup{b.get(), &a_thread};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    // Case-0 withdraw: r1's dispatched head stays as the key's marker; nothing to
    // disarm YET (the arm hasn't landed), so detach_rule() returns immediately.
    rt->detach_rule("r1");

    // Park the NEXT disarm too - the compensating disarm this withdrawal owes once
    // r1's late arm lands.
    b->hang_next_disarm.store(true);
    struct DisarmCleanup {
        FakeBackend* backend;
        ~DisarmCleanup() { backend->release_disarm_hang(); }
    } disarm_cleanup{b.get()};

    b->release_hang(); // r1's arm lands: withdrawn -> compensation owed -> submitted -> parks
    REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(30)));

    // r2 queues behind r1's still-present head (the compensating disarm's barrier) -
    // Accepted, not dispatched: only r1's original arm has ever entered arm().
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    CHECK(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(b->arm_entries.load() == 1); // the proof: r2 has NOT dispatched ahead of compensation

    b->release_disarm_hang(); // r1's compensation actually completes now
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(res2->receipt); },
                                   std::chrono::seconds(10)));
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Committed);
    CHECK(b->arm_entries.load() == 2); // r2 dispatched for real only after the barrier cleared
    CHECK(b->arms.load() == 2);
    REQUIRE(b->disarmed_ids().size() == 1);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[0]); // r1's OLD subscription, disarmed
    REQUIRE(b->armed_ids().size() == 2);
    CHECK(rt->rule_count() == 1); // only r2 - r1 was withdrawn, never committed
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("rung 9c PR-2 Unit 4: begin_stop() while a compensating disarm is still "
          "parked drops a queued sibling but leaves the barrier claim for its own "
          "completion to retire",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});
    const auto key = spark_key(file_spec("/a"));

    std::expected<std::uint64_t, std::string> gen_r1;
    std::thread a_thread{[&] {
        gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    }};
    struct ArmCleanup {
        FakeBackend* backend;
        std::thread* t;
        ~ArmCleanup() {
            backend->release_hang();
            if (t->joinable())
                t->join();
        }
    } arm_cleanup{b.get(), &a_thread};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    rt->detach_rule("r1");
    b->hang_next_disarm.store(true);
    struct DisarmCleanup {
        FakeBackend* backend;
        ~DisarmCleanup() { backend->release_disarm_hang(); }
    } disarm_cleanup{b.get()};
    b->release_hang();
    REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(30)));

    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    REQUIRE(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    REQUIRE(rt->claim_queue_depth_for_test(key) == 2); // r1's barrier + r2's queued claim

    const auto stopped_before = rt->claims_dropped_at_stop();
    rt->begin_stop(); // r2 (Queued) is dropped Stopped; r1 (Dispatched) is left in place

    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Stopped);
    CHECK(rt->claims_dropped_at_stop() == stopped_before + 1);
    CHECK(rt->claim_queue_depth_for_test(key) == 1); // only r1's barrier survives

    b->release_disarm_hang(); // r1's compensation completes: pops it, fifo empties, no refill
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 0; },
                                   std::chrono::seconds(10)));
    CHECK(b->arm_entries.load() == 1); // r2 never dispatched - dropped before the barrier cleared
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// rung 9c PR-5b (#4221): up-3 (compensating-disarm reservation), up-4 (terminal-
// recovery maintenance pass), ch-1 (fill-in-allocation fault seams), up-5
// (disarm_retained_ real lifecycle + convergence-lane redrive wiring).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("up-3 (#4221) + #5168: the compensating-disarm reservation defers at capacity before "
          "any backend arm runs - the accumulation-to-ceiling path stays unreachable and the "
          "deferred arm is redriven the moment a permit frees",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    b->arm_park.park_every = 1; // every arm() call parks until pulse()

    // File-class reservation capacity == GuardianIoExecutor::Config{}.file_quota == 4.
    constexpr int kCapacity = 4;
    std::vector<std::thread> threads;
    std::vector<std::expected<std::uint64_t, std::string>> results(static_cast<std::size_t>(kCapacity));
    struct GateCleanup {
        FakeBackend* backend;
        std::vector<std::thread>* ts;
        ~GateCleanup() {
            backend->arm_park.open();
            for (auto& t : *ts)
                if (t.joinable())
                    t.join();
        }
    } gate_cleanup{b.get(), &threads};
    for (int i = 0; i < kCapacity; ++i) {
        threads.emplace_back([&, i] {
            const auto rid = "r" + std::to_string(i);
            results[static_cast<std::size_t>(i)] = rt->attach_rule(
                rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true);
        });
    }
    REQUIRE(yuzu::test::spin_until([&] { return b->arm_entries.load() == kCapacity; },
                                   std::chrono::seconds(10)));

    // A 5th, distinct-key File attach: capacity is fully reserved by the 4 parked
    // arms above, so it is refused reservation BEFORE ever calling backend->arm() -
    // but (#5168) that is a CONGESTION refusal, so the claim is parked (Accepted,
    // not Failed) instead of failed, and left for the next permit release to redrive.
    const auto res5 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r4", file_spec("/k4"),
                                      file_exists_rule("r4"), true);
    REQUIRE(res5.has_value());
    CHECK(res5->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(rt->receipt_status(res5->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(rt->compensation_reservation_refused() == 1);
    CHECK(rt->arms_parked() == 1);
    CHECK(rt->arms_parked_total() == 1);
    CHECK(b->arm_entries.load() == kCapacity); // the 5th never entered arm()
    CHECK(rt->io_executor_stats_for_test().counters[0].rejected_ceiling == 0); // never got that far

    {
        std::lock_guard lk(b->arm_park.mu);
        b->arm_park.park_every = 0; // the redriven 5th arm must not park again
    }
    b->arm_park.pulse(); // release all 4 parked arms: their permits free, the 5th redrives
    for (auto& t : threads)
        t.join();
    for (int i = 0; i < kCapacity; ++i)
        CHECK(results[static_cast<std::size_t>(i)].has_value());
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return rt->receipt_status(res5->receipt) == GuardianSparkRuntime::ReceiptStatus::Committed;
        },
        std::chrono::seconds(10)));
    CHECK(b->arm_entries.load() == kCapacity + 1);
    CHECK(rt->arms_parked() == 0);
    CHECK(rt->arm_redrives() >= 1);
    CHECK(b->arm_park.watchdog_trips == 0);

    // Capacity has recovered: a 6th distinct key now succeeds.
    const auto res6 = rt->attach_rule("r5", file_spec("/k5"), file_exists_rule("r5"), true);
    REQUIRE(res6.has_value());
}

// #5168 rig: File-class reservation capacity is 4 (Config{}.file_quota). fill_pool()
// parks four NonWaiting arms inside backend arm() so every permit is held; the next
// distinct-key attach is then PARKED by the runtime. ~ParkedPoolRig opens the gate
// before rt is destroyed (members destruct after the destructor body).
struct ParkedPoolRig {
    static constexpr int kCapacity = 4;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<GuardianSparkRuntime> rt;
    explicit ParkedPoolRig(GuardianSparkRuntime::Config cfg = {}) : rt(make_rt(r, b, cfg)) {}
    ~ParkedPoolRig() {
        b->arm_park.open();
        // Detached io_executor_ workers may still be finishing (they log and touch the
        // backend after the gate opens): wait for them, bounded and non-throwing, so no
        // worker outlives the test body into static destruction.
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (rt->io_executor_stats_for_test().active_total != 0 &&
               std::chrono::steady_clock::now() < end)
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        if (rt->io_executor_stats_for_test().active_total != 0)
            std::fputs("ParkedPoolRig: io_executor workers still alive after 10 s\n", stderr);
    }
    /// Number of backend calls currently blocked inside the gate.
    [[nodiscard]] int gate_parked() const {
        std::lock_guard lk(b->arm_park.mu);
        return b->arm_park.parked;
    }
    void fill_pool() {
        b->arm_park.park_every = 1;
        for (int i = 0; i < kCapacity; ++i) {
            const auto rid = "r" + std::to_string(i);
            const auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, rid,
                                             file_spec("/k" + std::to_string(i)),
                                             file_exists_rule(rid), true);
            REQUIRE(res.has_value());
        }
        // arm_entries is bumped BEFORE the gate, so wait for the calls to actually be parked.
        REQUIRE(yuzu::test::spin_until([&] { return gate_parked() == kCapacity; }));
    }
    /// Attach a distinct-key rule that finds the pool full; it must come back Accepted.
    GuardianSparkRuntime::ArmReceipt park_rule(const std::string& rid, const std::string& path) {
        const auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, rid, file_spec(path),
                                         file_exists_rule(rid), true);
        REQUIRE(res.has_value());
        REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
        return res->receipt;
    }
    /// Let every parked backend call finish and every later arm run without parking.
    void release_gate() {
        {
            std::lock_guard lk(b->arm_park.mu);
            b->arm_park.park_every = 0;
        }
        b->arm_park.pulse();
    }
    /// Wait until no io_executor_ worker is alive, so a negative assertion is not
    /// racing a completion callback's off-lock dispatch.
    void settle() {
        REQUIRE(yuzu::test::spin_until(
            [&] { return rt->io_executor_stats_for_test().active_total == 0; }));
    }
    [[nodiscard]] GuardianSparkRuntime::ReceiptStatus status(const GuardianSparkRuntime::ArmReceipt& rc) const {
        return rt->receipt_status(rc);
    }
};

TEST_CASE("#5168: a parked arm is dropped Stopped by begin_stop and never dispatches",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    const auto rc = rig.park_rule("r4", "/k4");
    REQUIRE(rig.rt->arms_parked() == 1);

    const auto stopped_before = rig.rt->claims_dropped_at_stop();
    rig.rt->begin_stop();
    CHECK(rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Stopped);
    CHECK(rig.rt->claims_dropped_at_stop() == stopped_before + 1);
    CHECK(rig.rt->arms_parked() == 0);
    CHECK(rig.rt->parked_arm_waiter_depth_for_test() == 0); // begin_stop cleared the deques
    rig.release_gate(); // permits free after stop: nothing may redrive the dropped claim
    rig.settle();
    CHECK(rig.rt->redrive_parked_arms() == 0);
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity);
}

TEST_CASE("#5168: detaching a rule whose arm is parked withdraws it and it is never redriven",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    const auto rc = rig.park_rule("r4", "/k4");
    REQUIRE(rig.rt->arms_parked() == 1);

    rig.rt->detach_rule("r4");
    CHECK(rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Withdrawn);
    CHECK(rig.rt->arms_parked() == 0);
    rig.release_gate(); // permits free: a stale waiter entry must not dispatch the withdrawn claim
    rig.settle();
    CHECK(rig.rt->redrive_parked_arms() == 0);
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity);
}

TEST_CASE("#5168: a parked arm that outlives its claim deadline expires CongestionExpired "
          "and is not dispatched afterwards",
          "[spark][runtime][liveness]") {
    GuardianSparkRuntime::Config cfg;
    cfg.backend_op_deadline = std::chrono::milliseconds{200};
    ParkedPoolRig rig{cfg};
    rig.fill_pool();
    const auto rc = rig.park_rule("r4", "/k4");
    REQUIRE(rig.rt->arms_parked() == 1);

    // No clock seam: the deadline is real steady_clock. Poll expiry instead of sleeping.
    REQUIRE(yuzu::test::spin_until([&] {
        (void)rig.rt->expire_overdue_claims();
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::CongestionExpired;
    }));
    CHECK(rig.rt->arms_parked() == 0);
    rig.release_gate(); // permits free AFTER expiry: the expired claim must stay undispatched
    rig.settle();
    CHECK(rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::CongestionExpired);
    CHECK(rig.rt->redrive_parked_arms() == 0);
    CHECK(rig.rt->arm_redrives() == 0);
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity);
}

TEST_CASE("#5168: an arm refused for EXECUTOR capacity (not the reservation pool) is parked "
          "and redriven by the disarm completion hook",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    constexpr int kQuota = 4; // File class: Config{}.file_quota
    for (int i = 0; i < kQuota; ++i) {
        const auto rid = "r" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true));
    }
    struct GateCleanup {
        FakeBackend* backend;
        ~GateCleanup() { backend->disarm_park.open(); }
    } gate_cleanup{rig.b.get()};
    rig.b->disarm_park.park_every = 1; // every disarm parks, holding its File-class quota
    for (int i = 0; i < kQuota; ++i)
        rig.rt->detach_rule("r" + std::to_string(i));
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == kQuota; }));

    // Reservation permits are free (the 4 arms published long ago) but the executor's
    // File quota is fully held by the parked disarms: CapacityExhausted, parked.
    const auto rc = rig.park_rule("r9", "/k9");
    CHECK(rig.rt->arms_parked() == 1);
    CHECK(rig.rt->compensation_reservation_refused() == 0); // not the reservation pool
    CHECK(rig.rt->io_executor_stats_for_test().counters[0].rejected_capacity >= 1);

    {
        std::lock_guard lk(rig.b->disarm_park.mu);
        rig.b->disarm_park.park_every = 0;
    }
    rig.b->disarm_park.pulse(); // disarms finish: on_disarm_complete's hook redrives the arm
    // No manual redrive_parked_arms() here (and make_rt has no scheduler): only the
    // completion hook can rescue the claim, so a missing hook leaves it Pending.
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
    CHECK(rig.rt->arms_parked() == 0);
    CHECK(rig.rt->arm_redrives() >= 1);
}

TEST_CASE("#5168: a same-key follower behind a parked head is adopted when the head is withdrawn",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    // Two rules on ONE key: ra is the parked head, rb queues behind it.
    const auto ra = rig.park_rule("ra", "/same");
    const auto rb = rig.park_rule("rb", "/same");
    REQUIRE(rig.rt->arms_parked() == 1);
    CHECK(rig.status(rb) == GuardianSparkRuntime::ReceiptStatus::Pending);

    rig.rt->detach_rule("ra"); // erases the parked head; rb becomes a Queued head
    CHECK(rig.status(ra) == GuardianSparkRuntime::ReceiptStatus::Withdrawn);
    CHECK(rig.rt->arms_parked() == 1); // rb was adopted, not stranded
    rig.release_gate();
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.status(rb) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity + 1);
}

TEST_CASE("#5168: replacing a rule whose arm is parked dispatches exactly the new claim",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    const auto old_rc = rig.park_rule("r4", "/k4");
    REQUIRE(rig.rt->arms_parked() == 1);
    const auto new_rc = rig.park_rule("r4", "/k4b"); // same rule, new spec: old claim withdrawn
    CHECK(rig.status(old_rc) == GuardianSparkRuntime::ReceiptStatus::Withdrawn);
    CHECK(rig.rt->arms_parked() == 1);
    rig.release_gate();
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.status(new_rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
    rig.settle();
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity + 1); // the old claim never armed
    CHECK(rig.status(old_rc) == GuardianSparkRuntime::ReceiptStatus::Withdrawn);
}

TEST_CASE("#5168: the parked-arm waiter deque stays bounded while the pool stays exhausted",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    for (int i = 0; i < 30; ++i) {
        const auto rid = "x" + std::to_string(i);
        (void)rig.park_rule(rid, "/kx" + std::to_string(i));
        rig.rt->detach_rule(rid); // leaves a stale weak entry behind
    }
    // Every push compacts stale entries, so at most the last (detached) one lingers.
    CHECK(rig.rt->parked_arm_waiter_depth_for_test() <= 1);
    CHECK(rig.rt->arms_parked() == 0);
}

TEST_CASE("#5168: a redrive that throws after taking a parked arm hands it back and it is "
          "dispatched by the next pass",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    constexpr int kQuota = 4;
    for (int i = 0; i < kQuota; ++i) {
        const auto rid = "r" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true));
    }
    struct GateCleanup {
        FakeBackend* backend;
        ~GateCleanup() { backend->disarm_park.open(); }
    } gate_cleanup{rig.b.get()};
    rig.b->disarm_park.park_every = 1;
    for (int i = 0; i < kQuota; ++i)
        rig.rt->detach_rule("r" + std::to_string(i));
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == kQuota; }));
    const auto rc = rig.park_rule("r9", "/k9"); // parked: executor quota held by the disarms
    REQUIRE(rig.rt->arms_parked() == 1);

    const auto failures_before = rig.rt->claim_drain_failures();
    rig.rt->set_drain_fault_point_for_test(10); // throws after the take, before the dispatch
    CHECK_NOTHROW(rig.rt->redrive_parked_arms());
    CHECK(rig.rt->claim_drain_failures() == failures_before + 1);
    // Not left Dispatching: the next pass adopts it again, and once the quota frees the
    // completion hook (or that pass) dispatches it.
    {
        std::lock_guard lk(rig.b->disarm_park.mu);
        rig.b->disarm_park.park_every = 0;
    }
    rig.b->disarm_park.pulse();
    REQUIRE(yuzu::test::spin_until([&] {
        (void)rig.rt->redrive_parked_arms();
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
}

TEST_CASE("#5168: a failed waiter-deque push leaves the claim adoptable and it is dispatched by "
          "the next redrive pass",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    const auto failures_before = rig.rt->claim_drain_failures();
    rig.rt->set_drain_fault_point_for_test(11); // the deque push throws
    const auto rc = rig.park_rule("r4", "/k4");
    CHECK(rig.rt->claim_drain_failures() == failures_before + 1);
    CHECK(rig.rt->arms_parked() == 0); // parking was rolled back: nothing believes it is parked
    CHECK(rig.rt->arms_parked_total() == 0);
    rig.release_gate();
    rig.settle();
    REQUIRE(yuzu::test::spin_until([&] {
        (void)rig.rt->redrive_parked_arms(); // adopts the un-parked head, then dispatches it
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
}

TEST_CASE("#5168: a throw dispatching a hook-taken parked arm hands it back and the next redrive "
          "dispatches it",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    const auto rc = rig.park_rule("r4", "/k4");
    REQUIRE(rig.rt->arms_parked() == 1);
    const auto failures_before = rig.rt->claim_drain_failures();
    rig.rt->set_drain_fault_point_for_test(10); // throws at the first hook-taken dispatch
    rig.release_gate();
    rig.settle();
    CHECK(rig.rt->claim_drain_failures() == failures_before + 1);
    CHECK(rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Pending); // not lost, not dispatched
    REQUIRE(yuzu::test::spin_until([&] {
        (void)rig.rt->redrive_parked_arms();
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
}

TEST_CASE("#5168: a taken parked arm whose dispatch throws after begin_stop is resolved Stopped "
          "and not left Queued",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    const auto rc = rig.park_rule("r4", "/k4");
    REQUIRE(rig.rt->arms_parked() == 1);
    // The hook runs at dispatch_arm_off_lock's entry for the hook-taken claim: stop the
    // runtime there (the claim is Dispatching, so begin_stop's walk skips it), then throw.
    rig.rt->set_dispatch_entry_hook_for_test([&] {
        rig.rt->begin_stop();
        throw std::runtime_error("dispatch threw after stop");
    });
    rig.release_gate();
    rig.settle();
    CHECK(rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Stopped);
    CHECK(rig.rt->arms_parked() == 0);
    CHECK(rig.rt->claim_queue_depth_for_test(spark_key(file_spec("/k4"))) == 0); // no residue
    CHECK(rig.rt->redrive_parked_arms() == 0);
}

TEST_CASE("#5168: terminal refusals of parked arms do not recurse and every parked arm ends "
          "Failed",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.fill_pool();
    constexpr int kParked = 40;
    std::vector<GuardianSparkRuntime::ArmReceipt> receipts;
    for (int i = 0; i < kParked; ++i)
        receipts.push_back(rig.park_rule("p" + std::to_string(i), "/kp" + std::to_string(i)));
    REQUIRE(rig.rt->arms_parked() == static_cast<std::size_t>(kParked));
    rig.rt->set_io_executor_fail_launch_for_test(true); // every later submit is a terminal refusal
    rig.release_gate();
    rig.settle();
    // Only the four permit-release hooks may have taken a parked arm: a terminal refusal
    // must not chain into the next parked claim (the old recursive drain would have failed
    // all 40 here, from one call stack).
    CHECK(rig.rt->arm_redrives() >= 1); // the hooks did take parked arms (not vacuous)
    CHECK(rig.rt->arm_redrives() <= static_cast<std::uint64_t>(ParkedPoolRig::kCapacity));
    CHECK(rig.rt->arms_parked() >= static_cast<std::size_t>(kParked - ParkedPoolRig::kCapacity));
    REQUIRE(yuzu::test::spin_until([&] {
        (void)rig.rt->redrive_parked_arms(); // a terminal refusal drains nothing itself
        return rig.rt->arms_parked() == 0;
    }));
    for (const auto& rc : receipts)
        CHECK(rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Failed);
}

TEST_CASE("#5168: the normal completion release site redrives a parked arm while other permit "
          "holders are still parked",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    rig.b->arm_park.park_every = 1;
    for (int i = 0; i < 3; ++i) { // three permits held inside the gate
        const auto rid = "r" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, rid,
                                    file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true)
                    .has_value());
    }
    REQUIRE(yuzu::test::spin_until([&] { return rig.gate_parked() == 3; }));
    {
        std::lock_guard lk(rig.b->arm_park.mu);
        rig.b->arm_park.park_every = 0; // later arms do not park in the gate
    }
    rig.b->hang_next_arm.store(true); // the fourth permit is held by a hung arm()
    REQUIRE(rig.rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r3", file_spec("/k3"),
                                file_exists_rule("r3"), true)
                .has_value());
    REQUIRE(rig.b->wait_entered_hang(std::chrono::seconds(10)));
    const auto rc = rig.park_rule("r4", "/k4"); // all four permits held: parked
    REQUIRE(rig.rt->arms_parked() == 1);
    rig.b->release_hang(); // ONLY the hung arm finishes; r0..r2 stay parked in the gate
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
    CHECK(rig.rt->arms_parked() == 0);
}

TEST_CASE("#5168: the convergence scheduler redrives a parked arm that no completion hook can "
          "reach",
          "[spark][runtime][liveness]") {
    ParkedPoolRig rig;
    constexpr int kQuota = 4;
    for (int i = 0; i < kQuota; ++i) {
        const auto rid = "r" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true));
    }
    struct GateCleanup {
        FakeBackend* backend;
        ~GateCleanup() { backend->disarm_park.open(); }
    } gate_cleanup{rig.b.get()};
    rig.b->disarm_park.park_every = 1;
    for (int i = 0; i < kQuota; ++i)
        rig.rt->detach_rule("r" + std::to_string(i));
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == kQuota; }));
    const auto rc = rig.park_rule("r9", "/k9"); // parked: the executor quota is held by disarms
    REQUIRE(rig.rt->arms_parked() == 1);
    // A manual redrive takes it (a permit is free) and the injected throw hands it back
    // un-parked: now it is in no deque, so no completion hook can find it.
    rig.rt->set_drain_fault_point_for_test(10);
    (void)rig.rt->redrive_parked_arms();
    REQUIRE(rig.rt->arms_parked() == 0);

    ConvergenceScheduler::Config cfg;
    cfg.priority_poll_ms = 5;
    cfg.jitter_pct = 0;
    ConvergenceScheduler sched{*rig.rt, cfg};
    sched.start();
    {
        std::lock_guard lk(rig.b->disarm_park.mu);
        rig.b->disarm_park.park_every = 0;
    }
    rig.b->disarm_park.pulse();
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.status(rc) == GuardianSparkRuntime::ReceiptStatus::Committed;
    }));
    sched.stop();
}

TEST_CASE("up-3 (#4221): the compensation reservation is released on synchronous submission "
          "failure - repeated LaunchFailed refusals never exhaust the pool",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    rt->set_io_executor_fail_launch_for_test(true);
    // File capacity is 4; drive well past it on DISTINCT keys - if the reservation
    // ever leaked on this synchronous-failure path, a later attempt would fail with
    // the reservation-exhausted reason instead of the expected LaunchFailed one.
    for (int i = 0; i < 10; ++i) {
        const auto rid = "r" + std::to_string(i);
        const auto res =
            rt->attach_rule(rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true);
        REQUIRE_FALSE(res.has_value());
        CHECK(res.error() == "arm worker launch failed");
    }
    rt->set_io_executor_fail_launch_for_test(false);
    CHECK(rt->compensation_reservation_refused() == 0); // never once hit the reservation gate
    const auto ok = rt->attach_rule("rok", file_spec("/kok"), file_exists_rule("rok"), true);
    REQUIRE(ok.has_value());
}

// ═══════════════════════════════════════════════════════════════════════════
// rung 9c PR-5c (#4221): the Dispatching-window race. abandon_claim_locked() can
// tag a claim WaiterTimedOutDispatched while dispatch_arm_off_lock()'s own
// admission decision is still unresolved; fail_all_claims_locked()'s guard
// (`if (c->end == ClaimEnd::None)`) then can't overwrite that stale value once
// admission genuinely resolves. All three tests below reproduce a genuine REFILL
// dispatch for a second claim (r2) on the same key as a withdrawn r1: r2 must be
// queued only AFTER on_arm_complete() has already decided nobody is eligible to
// ADOPT r1's late result (i.e. from inside the drain-gap hook, which fires right
// before the compensating disarm is submitted) - queuing r2 any earlier makes it
// a legitimate adopter of r1's own watcher instead (the "N consumers, 1 watcher"
// dedup path), which resolves inline and never dispatches r2 separately at all.
// Only a genuine refill's own dispatch runs on a detached worker thread, separate
// from the caller that already holds r2's own receipt - which is what makes the
// corrected `end` value observable via receipt_status() at all.
//
// CI finding (macOS, 2026-09-16): the three tests below saw
// "std::future_error: The state of the promise has already been set" crash the
// "REFILLED claim ... reservation-exhaustion" variant on CI (not reproduced
// locally after 250+ runs, incl. under heavy artificial CPU contention). r2's
// own claim legitimately passes through a transient Wedged classification in
// that variant (its own REQUIRE below waits for receipt_status() to move away
// from Wedged).
//
// Root cause: UNCONFIRMED (governance follow-up, 2026-09-16 - a 7-reviewer
// round traced this hard; do not restate as settled). #4415 (filed, deferred,
// confirmed pre-existing/not introduced by this PR) was the original
// candidate - a full-ruleset teardown+rearm storm against a
// persistently-wedged key, driven every heartbeat cycle - but this round
// traced it against make_rt()'s actual harness and found no heartbeat thread
// exists here to drive it: expire_overdue_claims() (the real heartbeat
// driver) is called at most once per test. Two further candidates were
// traced and also refuted: expire_overdue_claims()'s own reap-and-refill path
// (reap_stranded_claims_locked deliberately excludes a Dispatching/Dispatched
// head per its own comment, and r2's claim stays Dispatching throughout this
// test's call), and r2's own reservation-exhaustion refusal
// (dispatch_arm_off_lock's compensation-reservation check fails
// SYNCHRONOUSLY, inline, before io_executor_.submit() is ever reached, so it
// cannot itself produce a second on_arm_complete() call). No mechanism this
// round traced legitimately reaches a second firing within this bare-runtime
// harness; whether the CI crash was a genuine second firing via a mechanism
// not yet found, or something else entirely, remains open - see #4415 for
// the live investigation, not this comment.
//
// The fix below is deliberately mechanism-agnostic: rather than chase the
// unconfirmed trigger, make the hook and its two signalling promises SAFE
// against a second firing instead of merely single-shot - a second gap_hook
// call is a no-op (r2 is already correctly set up by the first, and this is
// logged to stderr for CI-log forensic visibility - see
// gap_hook_fire_count's own comment below), and a second set_value() on
// either promise is an ignored late/duplicate signal rather than an
// uncaught exception. This assumes the test's OWN genuine firing arrives
// before any hypothetical second one; if that ordering ever inverted, the
// outcome is a bounded REQUIRE/CHECK failure downstream (this file's
// existing spin_until timeouts), not a hang (sre finding, governance
// follow-up, 2026-09-16).
//
// Lifetime, corrected (cpp-safety + security-guardian finding, governance
// follow-up, 2026-09-16): a stale gap-hook invocation that already copied
// the closure under registry_mu_ before Cleanup's destructor clears the
// registration is the SAME already-parked cross-teardown TOCTOU Cleanup's
// own destructor comment below describes ("tracked, not fixed" there;
// tracked as finding HC-1b-residual-toctou-already-copied-hook in
// governance.d/4417-spark-9c-pr5c-macos-tsan-fix.MinBIf.jsonl, referred to
// as "HC-1b" below for brevity), not a distinct hazard class -
// gap_hook_fire_count is one more [&]-captured local newly reachable
// through that pre-existing, deferred window, exactly like
// entered/release_hook/r2_thread already were. Independently confirmed
// unchanged/not worsened by this fix (narrows the blast radius of an
// in-frame second firing from a guaranteed crash to a safe no-op; does not
// itself widen or narrow that window). This is NOT a claim that these
// firings, if they happen, cannot outlive this TEST_CASE's own stack frame
// via that same TOCTOU - an earlier draft of this comment wrongly claimed
// that; see Cleanup's own destructor comment below for the actual,
// still-open window.
static void set_value_once(std::promise<void>& p) noexcept {
    try {
        p.set_value();
    } catch (const std::future_error& e) {
        // cpp-expert/cpp-safety/unhappy-path finding (governance follow-up,
        // 2026-09-16, UP-4): the catch clause itself still catches every
        // future_error code (security-guardian correction, Gate 8, 2026-09-16:
        // an earlier version of this comment said "narrowed from a blanket
        // catch", which overstated it) - what's new is discriminating INSIDE
        // the catch: promise_already_satisfied is the duplicate-wake case this
        // function exists to swallow; no_state (set_value on an empty/moved-
        // from promise) is a genuinely different defect class and must not be
        // silently absorbed. noexcept forbids rethrowing here, so report
        // loudly instead - fprintf(stderr) is safe from any thread (plain
        // stdio, not Catch2's non-thread-safe assertion machinery).
        if (e.code() != std::future_errc::promise_already_satisfied) {
            std::fprintf(stderr,
                         "set_value_once(): unexpected future_error (%s) - not "
                         "a duplicate-wake, swallowing anyway because this "
                         "function is noexcept; investigate\n",
                         e.what());
        }
        // Already satisfied by an earlier (first, or a late-arriving second)
        // firing - a duplicate wake, not a defect in the waiter's own logic.
    }
}
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("rung 9c PR-5c (#4221): the Dispatching-window race no longer misclassifies "
          "an ordinary admission failure on a REFILLED claim as Wedged",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});
    const auto key = spark_key(file_spec("/a"));

    std::expected<std::uint64_t, std::string> gen_r1;
    std::thread a_thread{[&] {
        gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->detach_rule("r1"); // Case 0: withdrawn, stays as the key's marker for its late result
    a_thread.join();
    REQUIRE_FALSE(gen_r1.has_value());
    CHECK(gen_r1.error() == "withdrawn");

    // From inside the drain-gap hook - fires once on_arm_complete() has already
    // decided nobody is eligible to adopt r1's late result, right before the
    // compensating disarm is submitted (its own doc comment: "the ONE gap where a
    // key's outcome is decided but its claims are still unpublished") - queue r2
    // and install our own entry hook for ITS eventual (genuine) refill dispatch.
    std::expected<GuardianSparkRuntime::ArmOutcome, GuardianSparkRuntime::ArmError> res2;
    std::thread r2_thread;
    std::promise<void> entered;
    std::promise<void> release_hook;
    bool released_by_test = false;
    auto entered_fut = entered.get_future();
    auto release_fut = release_hook.get_future().share(); // cpp-safety/chaos-injector
        // finding (governance follow-up, 2026-09-16, CH-3): get_future() throws
        // future_already_retrieved on any call after the first, REGARDLESS of
        // whether set_value() was ever called - retrieved once here, before any
        // hook registration, so the entry hook below can safely .wait() on the
        // shared_future even if it were ever invoked more than once. Today
        // prevented under this test's own sequencing (move-consumption at
        // dispatch_arm_off_lock's entry-hook read, under registry_mu_; no
        // other dispatch reaches this runtime instance between the drain-gap
        // hook's registration and r2's own consumption of it) - #4415 tracks
        // the open question of whether anything can violate that sequencing
        // (tracked as finding UP-5 in
        // governance.d/4417-spark-9c-pr5c-second-macos-followup.OatQnp.jsonl:
        // speculative, not confirmed as live, linked to #4415). This hoist is
        // defense-in-depth either way.
    std::atomic<bool> r2_queued_before_dispatch{false}; // set from the hook below (a
        // worker thread, not this one) - atomic per this file's own established
        // pattern for exactly this hook-thread-to-main-thread signal (see
        // r2_queue_wait_ok a few tests up); see the hook's own comment for why this
        // can't be a REQUIRE() there directly
    std::atomic<bool> hook_done{false}; // Gate 8 round 4 cpp-safety finding
        // (governance follow-up, 2026-09-16, HP-1): true ONLY as the hook's own
        // LAST statement below, once r2_queued_before_dispatch has already been
        // stored - unlike entered_fut (a DISPATCH-ENTRY signal that can fire from
        // r2_thread directly, independent of this hook, on the exact regression
        // this test exists to catch), this is a genuine HOOK-COMPLETION signal,
        // matching r2_queue_wait_ok's own precedent (its outer wait spins on its
        // own hook's LAST store, not on a different signal entirely). Declared
        // BEFORE Cleanup so it outlives Cleanup's destructor, which waits on it
        // FIRST, before touching r2_thread or anything else this frame owns.
    std::atomic<int> gap_hook_fire_count{0}; // cpp-safety/quality-engineer/
        // unhappy-path finding (governance follow-up, 2026-09-16, UP-1/QE-1):
        // was a bool gap_hook_ran - upgraded to a fire count so a repeat firing
        // is forensically visible in CI logs (see the hook body below) instead
        // of a silent no-op; a genuine (non-benign) repeat firing this file's
        // assertions cannot otherwise distinguish from #4415's still-unconfirmed
        // candidate mechanism (see the CI-finding comment above set_value_once)
        // now leaves a trace. Only the FIRST firing sets r2 up; every later one
        // is a no-op, not a re-spawn (re-running the body below would reassign
        // r2_thread while the first r2_thread may still be joinable -
        // std::terminate per [thread.thread.assign] - and double-register the
        // entry hook for no purpose, since r2 is already correctly parked by
        // the first firing). Reachable through the same pre-existing,
        // already-parked HC-1b TOCTOU as entered/release_hook/r2_thread - see
        // the CI-finding comment above set_value_once for the full account.
        // relaxed is sufficient (cpp-safety-confirmed, Gate 8 governance
        // follow-up, 2026-09-16): this guard's only job is exactly-one-winner
        // RMW mutual exclusion on ITS OWN modification order - it publishes no
        // other field through itself, so no stronger ordering is needed.
    std::atomic<int> entry_hook_fire_count{0}; // Gate 8 governance follow-up
        // (round 5, 2026-09-16) rewrite of the original external-review comment,
        // correcting two findings raised against it (quality-engineer,
        // consistency-auditor): `entered` IS the only promise this file's hooks
        // ever set from a worker thread (release_hook is always main-thread-
        // sequenced: set only in Cleanup's destructor and in this test's own
        // main-thread flow, never inside a hook lambda), but that does NOT make entry_hook
        // the more plausible duplicate-fire route - the opposite: production code
        // MOVES `dispatch_entry_hook_for_test_` out at first fire
        // (guardian_spark_runtime.cpp:557), so this hook is single-fire by
        // construction under normal operation, unlike `drain_gap_hook_for_test_`
        // (COPIED at :919, genuinely capable of firing again - why
        // gap_hook_fire_count needs its early-return guard and CHECK). A
        // CHECK==1 here would in fact be safely orderable too - entered_fut's
        // own wait_for()==ready already synchronizes-with the fetch_add below
        // (security-guardian/cpp-safety confirmed) - but is kept diagnostic-only:
        // a repeat firing here can only mean the same pre-existing, already-
        // tracked HC-1b TOCTOU (#4431) or an unspecified moved-from std::function edge
        // case, not a legitimate repeat path the way gap_hook_fire_count's is.
        // relaxed is sufficient (same reasoning as gap_hook_fire_count's own
        // note): this guard's only job is exactly-one-winner RMW mutual
        // exclusion on its own modification order - it publishes no other field
        // through itself.
    rt->set_drain_gap_hook_for_test([&] {
        // cpp-expert/security-guardian/unhappy-path finding (Gate 8 governance
        // follow-up, 2026-09-16): use fetch_add's OWN return value for the
        // printed count, not a separate .load() - under 3+ concurrent firings
        // a separate load could print a stale or duplicate count relative to
        // the caller's own fetch_add result.
        if (const int prior = gap_hook_fire_count.fetch_add(1, std::memory_order_relaxed);
            prior > 0) {
            std::fprintf(stderr,
                         "drain-gap hook fired again (fire #%d) after the first "
                         "firing already parked r2 - no-op (see "
                         "gap_hook_fire_count's own declaration comment). Plain "
                         "fprintf(stderr), not a Catch2 assertion, so safe from "
                         "this (non-main) thread.\n",
                         prior + 1);
            return;
        }
        // See entry_hook_fire_count's own declaration comment above for why
        // this hook is single-fire by construction (unlike the gap hook above)
        // and why no early-return guard is needed here: set_value_once already
        // makes a repeat set_value() safe, and a shared_future tolerates repeat
        // .wait() calls.
        rt->set_dispatch_entry_hook_for_test([&] {
            if (const int prior = entry_hook_fire_count.fetch_add(1, std::memory_order_relaxed);
                prior > 0) {
                std::fprintf(stderr,
                             "dispatch-entry hook fired again (fire #%d) - entered "
                             "was already set; set_value_once absorbs it safely, "
                             "but this is worth investigating (see "
                             "entry_hook_fire_count's own declaration comment).\n",
                             prior + 1);
            }
            set_value_once(entered);
            release_fut.wait();
        });
        r2_thread = std::thread{[&] {
            res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                   file_exists_rule("r2"), true);
        }};
        // CI finding (macOS crash, 2026-09-16): Catch2's assertion machinery is NOT
        // thread-safe from any thread but the one running the test case - this hook
        // runs on a detached io_executor_ worker (fired from inside
        // on_arm_complete()'s own drain), not the main test thread. A REQUIRE here
        // raced Catch2's internal OutputRedirect state under TSan (confirmed) and,
        // on a genuine failure, throws Catch::TestFailureException with no handler
        // on this thread - std::terminate (reproduced identically under artificial
        // CPU contention on Linux: "terminate called after throwing an instance of
        // 'Catch::TestFailureException'" at this exact line). Capture the result
        // instead; the real REQUIRE runs after entered_fut proves this hook has
        // already returned - see below.
        r2_queued_before_dispatch.store(
            yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
        hook_done.store(true); // MUST be the hook's last statement - see hook_done's
                               // own declaration comment above.
    });
    struct Cleanup {
        std::atomic<bool>* hook_done;
        GuardianSparkRuntime* rt; // non-owning, same convention as the other raw-pointer
                                 // fields below; rt is declared far earlier in this
                                 // TEST_CASE so it outlives cleanup (LIFO destruction)
        std::promise<void>* release_hook;
        bool* released;
        std::thread* r2t;
        ~Cleanup() {
            // Gate 8 round 4 cpp-safety finding (governance follow-up, 2026-09-16,
            // HP-1): wait for the drain-gap hook's own worker thread to genuinely
            // finish BEFORE touching anything else this frame owns - on the exact
            // regression this test exists to catch, entered_fut (below) can go
            // ready, and REQUIRE(r2_queued_before_dispatch.load()) can throw and
            // start unwinding THIS destructor, while that worker thread is still
            // alive: without this wait, r2_queued_before_dispatch's storage (and
            // this test's own [&] hook, still registered on rt) would be destroyed
            // while that thread is still about to write into them - a genuine
            // use-after-free, not a residual/theoretical race. Bounded (matches the
            // outer wait's own margin), so a genuinely wedged hook still fails
            // loudly rather than hanging teardown. Ordering matters: this MUST run
            // before the joinable()/join() below, because the hook is what ASSIGNS
            // r2t (see r2_thread's own assignment above) - reading joinable() first
            // would itself race that assignment.
            // Never REQUIRE/CHECK/throw here: ~Cleanup() has no exception
            // specification, so per [class.dtor] it is implicitly noexcept(true)
            // regardless of unwind state - ANY throw here terminates unconditionally,
            // not merely "if already unwinding" (cpp-expert finding, governance
            // follow-up, 2026-09-16, Gate 8 round 5). Exactly the crash class this
            // whole file's governance history exists to avoid either way. A timeout
            // is loud (stderr), never silent, but never fatal from here.
            // quality-engineer finding (governance follow-up, 2026-09-16, Gate 8
            // round 5): spin_until() ALREADY multiplies its own timeout by
            // kSpinScale internally (test_helpers.hpp) - passing a pre-scaled
            // duration here double-scales to kSpinScale^2 (1080s under TSan/ASan,
            // not the intended 180s). Pass the bare, unscaled duration, matching
            // every other spin_until call site in this file.
            if (!yuzu::test::spin_until([&] { return hook_done->load(); },
                                        std::chrono::seconds(30))) {
                std::fprintf(stderr,
                             "Cleanup::~Cleanup(): hook_done wait timed out - the "
                             "drain-gap hook's worker thread did not finish within "
                             "its bound; proceeding anyway (see hook_done's own "
                             "declaration comment)\n");
            }
            // cpp-safety finding (governance follow-up, 2026-09-16, Gate 8 round 5,
            // HC-1): clear BOTH test hooks (each captures this frame's locals by
            // reference) BEFORE releasing/joining anything else - hook_done above
            // only proves the drain-gap hook's OWN first firing has finished; it says
            // nothing about whether on_arm_complete could invoke it AGAIN (e.g. for
            // r2's own eventual completion) while this frame is being torn down.
            // set_*_hook_for_test({}) takes the runtime's registry_mu_, the same lock
            // on_arm_complete copies the hook under, so this closes the window for
            // any not-yet-in-flight second firing. (A firing that already copied the
            // hook before this clear lands is a narrower, separate TOCTOU - tracked,
            // not fixed, in this pass.)
            rt->set_drain_gap_hook_for_test({});
            rt->set_dispatch_entry_hook_for_test({});
            if (!*released)
                set_value_once(*release_hook);
            if (r2t->joinable())
                r2t->join();
        }
    } cleanup{&hook_done, rt.get(), &release_hook, &released_by_test, &r2_thread};

    b->release_hang(); // r1's late arm lands: drain -> gap hook (queues r2) -> compensation
    // Gate 3 sre finding (governance follow-up, 2026-09-16): must be scaled by
    // kSpinScale like the file's own spin_until-based precedent (r2_queue_wait_ok
    // a few tests up uses spin_until for ITS outer wait too, which scales
    // internally) - the gap hook's own inner spin_until above is bounded to
    // std::chrono::seconds(10) but THAT bound is scaled by kSpinScale (up to 6x
    // under TSan/ASan). An unscaled 30s outer bound could then be shorter than a
    // scaled-up inner wait still legitimately running, so unwinding here could
    // start while the drain-gap hook's worker thread is still alive and about to
    // write into r2_queued_before_dispatch above - a stack lifetime hazard, not
    // just a slow test. Scale this bound the same way so it always stays the
    // larger of the two. Gate 4 unhappy-path (governance follow-up, 2026-09-16,
    // UP-1) found a tried 2x-margin variant of this fix (outer bound 20s) HALVED
    // the plain-build (kSpinScale==1) margin-over-the-inner-10s-bound from 20s
    // to 10s versus the pre-170778b42 baseline of 30s - and this commit's OWN
    // message records the original
    // crash reproduced under plain CPU contention on Linux, not only under
    // TSan/ASan, so a thin plain-build margin is not a safe trade. Reverted to
    // the file's usual 3x margin (30s); the CI-entry-timeout-budget concern
    // this 2x variant was chasing (a Gate 8 sre finding) is real but only bites
    // in an already-red, all-three-hang build and is better closed structurally
    // (its own meson entry, matching the [tsan-heavy] split precedent) than by
    // trimming this margin - tracked, not fixed, in this pass.
    REQUIRE(entered_fut.wait_for(std::chrono::seconds(30) * yuzu::test::kSpinScale) ==
            std::future_status::ready);
    // External review finding (fjarvis's adversarial panel, Codex+Kimi convergent,
    // 2026-09-16): entered_fut succeeding does NOT by itself prove the drain-gap
    // hook has returned or that r2_queued_before_dispatch has been stored (entry_hook
    // can fire from r2_thread directly, independent of the hook's own thread - see
    // hook_done's own declaration comment above - so entered_fut can go ready WHILE
    // the hook is still inside its own spin_until, before it has written anything).
    // An earlier version of this comment claimed the read below was "safe" because
    // Cleanup's destructor waits on hook_done - true for UAF-safety (HP-1, still
    // correct), but irrelevant to THIS read: the destructor only runs AFTER this
    // REQUIRE, on the unwind path IF it throws - it protects safe teardown of a
    // spurious failure, it does not prevent one. Wait for hook_done HERE, on the
    // main thread, before reading the flag it guards - bare duration (spin_until
    // scales internally, matching every other call site in this file); no deadlock
    // risk since the hook's own wait is bounded and depends on nothing from this
    // thread.
    REQUIRE(yuzu::test::spin_until([&] { return hook_done.load(); }, std::chrono::seconds(30)));
    REQUIRE(r2_queued_before_dispatch.load());
    r2_thread.join();
    rt->set_drain_gap_hook_for_test({});
    // quality-engineer/unhappy-path finding (Gate 8 governance follow-up,
    // 2026-09-16): unlike Cleanup's noexcept destructor (which must never
    // assert), THIS is a safe, ordinary main-thread assertion point - after
    // r2_thread has joined and the hook is cleared, so no further firing can
    // be registered. A stale ALREADY-in-flight copy from the pre-existing,
    // parked HC-1b TOCTOU could theoretically still land after this line, but
    // that window is unchanged by this file's own fix and already tracked
    // separately - this CHECK closes the ordinary case: on every one of this
    // round's 25 empirical runs the count was 1, never higher.
    CHECK(gap_hook_fire_count.load(std::memory_order_relaxed) == 1);
    REQUIRE(res2.has_value());
    REQUIRE(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    // r2 is now Dispatching (try_dispatch_head_locked flipped it before this
    // function was ever entered) but its own admission is still unresolved -
    // parked in the hook. Time it out from the test's own thread.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1); // only r2 - r1 already compensated and popped.

    // rung 9c PR-5e (#4221), reframed by #5459 (option D): this is EXACTLY the unsettled
    // window the outstanding-wedge classification exists to exclude - receipt_status()
    // already reads Wedged (checked below, unchanged from before this PR), but r2's own
    // `dispatch` is still Dispatching (this test's own comment above), not yet Dispatched
    // - a retry-suppression predicate relying on receipt_status() alone would treat this
    // as an outstanding wedge one tick before dispatch_arm_off_lock's own re-lock
    // corrects it. Neither flavour (hung = wedge_eligible, compensating =
    // compensation_pending) may read true here.
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK_FALSE(rt->receipt_wedge_k_eligible(res2->receipt));
    CHECK_FALSE(rt->receipt_status_wedge_aware(res2->receipt).wedge_eligible);
    CHECK_FALSE(rt->receipt_status_wedge_aware(res2->receipt).compensation_pending);
    CHECK(rt->receipt_recovery_status(res2->receipt) ==
          GuardianSparkRuntime::RecoveryStatus::Blocking);

    // Adversarial review finding (Kimi K3 + Codex Sol independently converging,
    // mutation-proven): GuardianArmAckLedger::drain_locked()'s own PRIMARY per-pending
    // loop must ALSO gate on the outstanding-wedge classification (wedge_eligible ||
    // compensation_pending) before inserting into failed_receipts - not just the
    // recovery-scan loop that re-validates EXISTING entries a tick later. Drive a real
    // ledger drain WHILE r2 sits in this exact unsettled window (receipt_status()
    // already Wedged, neither flag true yet) - deleting that insertion-site gate leaves every test in this file
    // and in test_guardian_arm_ack.cpp green (proven by mutation during review), since
    // none of them reach this specific window through a real ledger drain. This is
    // that missing regression test.
    {
        GuardianArmAckLedger ledger;
        ledger.begin_delta_application(1, std::string(64, 'r'), 1, {"r2"});
        ledger.add_pending("r2", res2->receipt);
        CHECK(ledger.drain_locked(*rt, 10) == 1); // resolved (Wedged), but NOT an outstanding wedge yet
        CHECK(ledger.failed_receipt_count_for_test() == 0); // must NOT be inserted while unsettled
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1); // still counted as an ordinary failure - resolved_failed unaffected
    }

    // Let admission resolve for real, as an ORDINARY (non-Stopped) refusal.
    rt->set_io_executor_fail_launch_for_test(true);
    released_by_test = true;
    set_value_once(release_hook);
    // NOT is_terminal(): expire_overdue_claims() above already made that trivially
    // true (WaiterTimedOutDispatched/Wedged is itself a terminal-shaped status) -
    // wait specifically for the value to move AWAY from the stale Wedged result,
    // which only happens once the real (corrected) resolution below has actually run.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return rt->receipt_status(res2->receipt) != GuardianSparkRuntime::ReceiptStatus::Wedged;
        },
        std::chrono::seconds(10)));
    rt->set_io_executor_fail_launch_for_test(false);

    // rung 9c PR-5e (#4221): post-correction, receipt_status() has
    // moved to Failed (checked below, unchanged) - receipt_wedge_k_eligible() (and
    // compensation_pending) must stay false too, for the OPPOSITE reason now: `dispatch` never reaches
    // Dispatched on this synchronous-admission-failure path (dispatch_arm_off_lock()
    // only ever writes Dispatched on a successful submission), so the strict
    // `dispatch == Dispatched` clause excludes it just as it did in the unsettled
    // window above - the two checks together never produce a false-eligible window
    // on either side of the correction.
    CHECK_FALSE(rt->receipt_wedge_k_eligible(res2->receipt));
    CHECK_FALSE(rt->receipt_status_wedge_aware(res2->receipt).compensation_pending);

    // Pre-fix: fail_all_claims_locked()'s guard could not overwrite the stale
    // WaiterTimedOutDispatched already on r2, so this stayed Wedged even though
    // the real cause was an ordinary admission rejection, not a timeout.
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Failed);
    CHECK(rt->rule_count() == 0); // r1 withdrawn, never committed; r2 failed too

    // The key fully recovers: a fresh attach now arms normally.
    const auto res3 = rt->attach_rule("r3", file_spec("/a"), file_exists_rule("r3"), true);
    REQUIRE(res3.has_value());
    CHECK(rt->rule_count() == 1);
}

TEST_CASE("rung 9c PR-5c (#4221): the Dispatching-window race, Stopped variant - a "
          "stop landing in the same window still reports Stopped, not a stale timeout",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    std::expected<std::uint64_t, std::string> gen_r1;
    std::thread a_thread{[&] {
        gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->detach_rule("r1");
    a_thread.join();
    REQUIRE_FALSE(gen_r1.has_value());

    std::expected<GuardianSparkRuntime::ArmOutcome, GuardianSparkRuntime::ArmError> res2;
    std::thread r2_thread;
    std::promise<void> entered;
    std::promise<void> release_hook;
    bool released_by_test = false;
    auto entered_fut = entered.get_future();
    auto release_fut = release_hook.get_future().share(); // cpp-safety/chaos-injector
        // finding (governance follow-up, 2026-09-16, CH-3): get_future() throws
        // future_already_retrieved on any call after the first, REGARDLESS of
        // whether set_value() was ever called - retrieved once here, before any
        // hook registration, so the entry hook below can safely .wait() on the
        // shared_future even if it were ever invoked more than once. Today
        // prevented under this test's own sequencing (move-consumption at
        // dispatch_arm_off_lock's entry-hook read, under registry_mu_; no
        // other dispatch reaches this runtime instance between the drain-gap
        // hook's registration and r2's own consumption of it) - #4415 tracks
        // the open question of whether anything can violate that sequencing
        // (tracked as finding UP-5 in
        // governance.d/4417-spark-9c-pr5c-second-macos-followup.OatQnp.jsonl:
        // speculative, not confirmed as live, linked to #4415). This hoist is
        // defense-in-depth either way.
    std::atomic<bool> r2_queued_before_dispatch{false}; // set from the hook below (a
        // worker thread, not this one) - atomic per this file's own established
        // pattern for exactly this hook-thread-to-main-thread signal (see
        // r2_queue_wait_ok a few tests up); see the hook's own comment for why this
        // can't be a REQUIRE() there directly
    std::atomic<bool> hook_done{false}; // Gate 8 round 4 cpp-safety finding
        // (governance follow-up, 2026-09-16, HP-1): true ONLY as the hook's own
        // LAST statement below, once r2_queued_before_dispatch has already been
        // stored - unlike entered_fut (a DISPATCH-ENTRY signal that can fire from
        // r2_thread directly, independent of this hook, on the exact regression
        // this test exists to catch), this is a genuine HOOK-COMPLETION signal,
        // matching r2_queue_wait_ok's own precedent (its outer wait spins on its
        // own hook's LAST store, not on a different signal entirely). Declared
        // BEFORE Cleanup so it outlives Cleanup's destructor, which waits on it
        // FIRST, before touching r2_thread or anything else this frame owns.
    std::atomic<int> gap_hook_fire_count{0}; // cpp-safety/quality-engineer/
        // unhappy-path finding (governance follow-up, 2026-09-16, UP-1/QE-1):
        // was a bool gap_hook_ran - upgraded to a fire count so a repeat firing
        // is forensically visible in CI logs (see the hook body below) instead
        // of a silent no-op; a genuine (non-benign) repeat firing this file's
        // assertions cannot otherwise distinguish from #4415's still-unconfirmed
        // candidate mechanism (see the CI-finding comment above set_value_once)
        // now leaves a trace. Only the FIRST firing sets r2 up; every later one
        // is a no-op, not a re-spawn (re-running the body below would reassign
        // r2_thread while the first r2_thread may still be joinable -
        // std::terminate per [thread.thread.assign] - and double-register the
        // entry hook for no purpose, since r2 is already correctly parked by
        // the first firing). Reachable through the same pre-existing,
        // already-parked HC-1b TOCTOU as entered/release_hook/r2_thread - see
        // the CI-finding comment above set_value_once for the full account.
        // relaxed is sufficient (cpp-safety-confirmed, Gate 8 governance
        // follow-up, 2026-09-16): this guard's only job is exactly-one-winner
        // RMW mutual exclusion on ITS OWN modification order - it publishes no
        // other field through itself, so no stronger ordering is needed.
    std::atomic<int> entry_hook_fire_count{0}; // Gate 8 governance follow-up
        // (round 5, 2026-09-16) rewrite of the original external-review comment,
        // correcting two findings raised against it (quality-engineer,
        // consistency-auditor): `entered` IS the only promise this file's hooks
        // ever set from a worker thread (release_hook is always main-thread-
        // sequenced: set only in Cleanup's destructor and in this test's own
        // main-thread flow, never inside a hook lambda), but that does NOT make entry_hook
        // the more plausible duplicate-fire route - the opposite: production code
        // MOVES `dispatch_entry_hook_for_test_` out at first fire
        // (guardian_spark_runtime.cpp:557), so this hook is single-fire by
        // construction under normal operation, unlike `drain_gap_hook_for_test_`
        // (COPIED at :919, genuinely capable of firing again - why
        // gap_hook_fire_count needs its early-return guard and CHECK). A
        // CHECK==1 here would in fact be safely orderable too - entered_fut's
        // own wait_for()==ready already synchronizes-with the fetch_add below
        // (security-guardian/cpp-safety confirmed) - but is kept diagnostic-only:
        // a repeat firing here can only mean the same pre-existing, already-
        // tracked HC-1b TOCTOU (#4431) or an unspecified moved-from std::function edge
        // case, not a legitimate repeat path the way gap_hook_fire_count's is.
        // relaxed is sufficient (same reasoning as gap_hook_fire_count's own
        // note): this guard's only job is exactly-one-winner RMW mutual
        // exclusion on its own modification order - it publishes no other field
        // through itself.
    rt->set_drain_gap_hook_for_test([&] {
        // cpp-expert/security-guardian/unhappy-path finding (Gate 8 governance
        // follow-up, 2026-09-16): use fetch_add's OWN return value for the
        // printed count, not a separate .load() - under 3+ concurrent firings
        // a separate load could print a stale or duplicate count relative to
        // the caller's own fetch_add result.
        if (const int prior = gap_hook_fire_count.fetch_add(1, std::memory_order_relaxed);
            prior > 0) {
            std::fprintf(stderr,
                         "drain-gap hook fired again (fire #%d) after the first "
                         "firing already parked r2 - no-op (see "
                         "gap_hook_fire_count's own declaration comment). Plain "
                         "fprintf(stderr), not a Catch2 assertion, so safe from "
                         "this (non-main) thread.\n",
                         prior + 1);
            return;
        }
        // See entry_hook_fire_count's own declaration comment above for why
        // this hook is single-fire by construction (unlike the gap hook above)
        // and why no early-return guard is needed here: set_value_once already
        // makes a repeat set_value() safe, and a shared_future tolerates repeat
        // .wait() calls.
        rt->set_dispatch_entry_hook_for_test([&] {
            if (const int prior = entry_hook_fire_count.fetch_add(1, std::memory_order_relaxed);
                prior > 0) {
                std::fprintf(stderr,
                             "dispatch-entry hook fired again (fire #%d) - entered "
                             "was already set; set_value_once absorbs it safely, "
                             "but this is worth investigating (see "
                             "entry_hook_fire_count's own declaration comment).\n",
                             prior + 1);
            }
            set_value_once(entered);
            release_fut.wait();
        });
        r2_thread = std::thread{[&] {
            res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                   file_exists_rule("r2"), true);
        }};
        // CI finding (macOS crash, 2026-09-16): Catch2's assertion machinery is NOT
        // thread-safe from any thread but the one running the test case - this hook
        // runs on a detached io_executor_ worker (fired from inside
        // on_arm_complete()'s own drain), not the main test thread. A REQUIRE here
        // raced Catch2's internal OutputRedirect state under TSan (confirmed) and,
        // on a genuine failure, throws Catch::TestFailureException with no handler
        // on this thread - std::terminate (reproduced identically under artificial
        // CPU contention on Linux: "terminate called after throwing an instance of
        // 'Catch::TestFailureException'" at this exact line). Capture the result
        // instead; the real REQUIRE runs after entered_fut proves this hook has
        // already returned - see below.
        r2_queued_before_dispatch.store(
            yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
        hook_done.store(true); // MUST be the hook's last statement - see hook_done's
                               // own declaration comment above.
    });
    struct Cleanup {
        std::atomic<bool>* hook_done;
        GuardianSparkRuntime* rt; // non-owning, same convention as the other raw-pointer
                                 // fields below; rt is declared far earlier in this
                                 // TEST_CASE so it outlives cleanup (LIFO destruction)
        std::promise<void>* release_hook;
        bool* released;
        std::thread* r2t;
        ~Cleanup() {
            // Gate 8 round 4 cpp-safety finding (governance follow-up, 2026-09-16,
            // HP-1): wait for the drain-gap hook's own worker thread to genuinely
            // finish BEFORE touching anything else this frame owns - on the exact
            // regression this test exists to catch, entered_fut (below) can go
            // ready, and REQUIRE(r2_queued_before_dispatch.load()) can throw and
            // start unwinding THIS destructor, while that worker thread is still
            // alive: without this wait, r2_queued_before_dispatch's storage (and
            // this test's own [&] hook, still registered on rt) would be destroyed
            // while that thread is still about to write into them - a genuine
            // use-after-free, not a residual/theoretical race. Bounded (matches the
            // outer wait's own margin), so a genuinely wedged hook still fails
            // loudly rather than hanging teardown. Ordering matters: this MUST run
            // before the joinable()/join() below, because the hook is what ASSIGNS
            // r2t (see r2_thread's own assignment above) - reading joinable() first
            // would itself race that assignment.
            // Never REQUIRE/CHECK/throw here: ~Cleanup() has no exception
            // specification, so per [class.dtor] it is implicitly noexcept(true)
            // regardless of unwind state - ANY throw here terminates unconditionally,
            // not merely "if already unwinding" (cpp-expert finding, governance
            // follow-up, 2026-09-16, Gate 8 round 5). Exactly the crash class this
            // whole file's governance history exists to avoid either way. A timeout
            // is loud (stderr), never silent, but never fatal from here.
            // quality-engineer finding (governance follow-up, 2026-09-16, Gate 8
            // round 5): spin_until() ALREADY multiplies its own timeout by
            // kSpinScale internally (test_helpers.hpp) - passing a pre-scaled
            // duration here double-scales to kSpinScale^2 (1080s under TSan/ASan,
            // not the intended 180s). Pass the bare, unscaled duration, matching
            // every other spin_until call site in this file.
            if (!yuzu::test::spin_until([&] { return hook_done->load(); },
                                        std::chrono::seconds(30))) {
                std::fprintf(stderr,
                             "Cleanup::~Cleanup(): hook_done wait timed out - the "
                             "drain-gap hook's worker thread did not finish within "
                             "its bound; proceeding anyway (see hook_done's own "
                             "declaration comment)\n");
            }
            // cpp-safety finding (governance follow-up, 2026-09-16, Gate 8 round 5,
            // HC-1): clear BOTH test hooks (each captures this frame's locals by
            // reference) BEFORE releasing/joining anything else - hook_done above
            // only proves the drain-gap hook's OWN first firing has finished; it says
            // nothing about whether on_arm_complete could invoke it AGAIN (e.g. for
            // r2's own eventual completion) while this frame is being torn down.
            // set_*_hook_for_test({}) takes the runtime's registry_mu_, the same lock
            // on_arm_complete copies the hook under, so this closes the window for
            // any not-yet-in-flight second firing. (A firing that already copied the
            // hook before this clear lands is a narrower, separate TOCTOU - tracked,
            // not fixed, in this pass.)
            rt->set_drain_gap_hook_for_test({});
            rt->set_dispatch_entry_hook_for_test({});
            if (!*released)
                set_value_once(*release_hook);
            if (r2t->joinable())
                r2t->join();
        }
    } cleanup{&hook_done, rt.get(), &release_hook, &released_by_test, &r2_thread};

    b->release_hang();
    // Gate 3 sre finding (governance follow-up, 2026-09-16): must be scaled by
    // kSpinScale like the file's own spin_until-based precedent (r2_queue_wait_ok
    // a few tests up uses spin_until for ITS outer wait too, which scales
    // internally) - the gap hook's own inner spin_until above is bounded to
    // std::chrono::seconds(10) but THAT bound is scaled by kSpinScale (up to 6x
    // under TSan/ASan). An unscaled 30s outer bound could then be shorter than a
    // scaled-up inner wait still legitimately running, so unwinding here could
    // start while the drain-gap hook's worker thread is still alive and about to
    // write into r2_queued_before_dispatch above - a stack lifetime hazard, not
    // just a slow test. Scale this bound the same way so it always stays the
    // larger of the two. Gate 4 unhappy-path (governance follow-up, 2026-09-16,
    // UP-1) found a tried 2x-margin variant of this fix (outer bound 20s) HALVED
    // the plain-build (kSpinScale==1) margin-over-the-inner-10s-bound from 20s
    // to 10s versus the pre-170778b42 baseline of 30s - and this commit's OWN
    // message records the original
    // crash reproduced under plain CPU contention on Linux, not only under
    // TSan/ASan, so a thin plain-build margin is not a safe trade. Reverted to
    // the file's usual 3x margin (30s); the CI-entry-timeout-budget concern
    // this 2x variant was chasing (a Gate 8 sre finding) is real but only bites
    // in an already-red, all-three-hang build and is better closed structurally
    // (its own meson entry, matching the [tsan-heavy] split precedent) than by
    // trimming this margin - tracked, not fixed, in this pass.
    REQUIRE(entered_fut.wait_for(std::chrono::seconds(30) * yuzu::test::kSpinScale) ==
            std::future_status::ready);
    // External review finding (fjarvis's adversarial panel, Codex+Kimi convergent,
    // 2026-09-16): entered_fut succeeding does NOT by itself prove the drain-gap
    // hook has returned or that r2_queued_before_dispatch has been stored (entry_hook
    // can fire from r2_thread directly, independent of the hook's own thread - see
    // hook_done's own declaration comment above - so entered_fut can go ready WHILE
    // the hook is still inside its own spin_until, before it has written anything).
    // An earlier version of this comment claimed the read below was "safe" because
    // Cleanup's destructor waits on hook_done - true for UAF-safety (HP-1, still
    // correct), but irrelevant to THIS read: the destructor only runs AFTER this
    // REQUIRE, on the unwind path IF it throws - it protects safe teardown of a
    // spurious failure, it does not prevent one. Wait for hook_done HERE, on the
    // main thread, before reading the flag it guards - bare duration (spin_until
    // scales internally, matching every other call site in this file); no deadlock
    // risk since the hook's own wait is bounded and depends on nothing from this
    // thread.
    REQUIRE(yuzu::test::spin_until([&] { return hook_done.load(); }, std::chrono::seconds(30)));
    REQUIRE(r2_queued_before_dispatch.load());
    r2_thread.join();
    rt->set_drain_gap_hook_for_test({});
    // quality-engineer/unhappy-path finding (Gate 8 governance follow-up,
    // 2026-09-16): unlike Cleanup's noexcept destructor (which must never
    // assert), THIS is a safe, ordinary main-thread assertion point - after
    // r2_thread has joined and the hook is cleared, so no further firing can
    // be registered. A stale ALREADY-in-flight copy from the pre-existing,
    // parked HC-1b TOCTOU could theoretically still land after this line, but
    // that window is unchanged by this file's own fix and already tracked
    // separately - this CHECK closes the ordinary case: on every one of this
    // round's 25 empirical runs the count was 1, never higher.
    CHECK(gap_hook_fire_count.load(std::memory_order_relaxed) == 1);
    REQUIRE(res2.has_value());
    REQUIRE(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);

    // begin_stop() itself would drop a Queued claim outright, but r2 is already
    // Dispatching (retained in place by abandon_claim_locked above) - it survives
    // to reach dispatch_arm_off_lock()'s own submission attempt, which now observes
    // Stopped synchronously once the executor is stopping.
    rt->begin_stop();
    released_by_test = true;
    set_value_once(release_hook);
    // NOT is_terminal(): see the equivalent comment in the non-Stopped variant
    // above - wait for the value to move away from the stale Wedged result.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return rt->receipt_status(res2->receipt) != GuardianSparkRuntime::ReceiptStatus::Wedged;
        },
        std::chrono::seconds(10)));

    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Stopped);
}

TEST_CASE("rung 9c PR-5c (#4221): the Dispatching-window race on a REFILLED claim also "
          "reaches the compensation-reservation-exhaustion call site, not only submission",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});
    const auto key = spark_key(file_spec("/a"));

    std::expected<std::uint64_t, std::string> gen_r1;
    std::thread a_thread{[&] {
        gen_r1 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    }};
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    rt->detach_rule("r1");
    a_thread.join();
    REQUIRE_FALSE(gen_r1.has_value());

    // r2 is queued and parked at its own dispatch entry - BEFORE it ever reaches
    // the reservation check - from inside the drain-gap hook, same as the other
    // two tests above.
    std::expected<GuardianSparkRuntime::ArmOutcome, GuardianSparkRuntime::ArmError> res2;
    std::thread r2_thread;
    std::promise<void> entered;
    std::promise<void> release_hook;
    bool released_by_test = false;
    auto entered_fut = entered.get_future();
    auto release_fut = release_hook.get_future().share(); // cpp-safety/chaos-injector
        // finding (governance follow-up, 2026-09-16, CH-3): get_future() throws
        // future_already_retrieved on any call after the first, REGARDLESS of
        // whether set_value() was ever called - retrieved once here, before any
        // hook registration, so the entry hook below can safely .wait() on the
        // shared_future even if it were ever invoked more than once. Today
        // prevented under this test's own sequencing (move-consumption at
        // dispatch_arm_off_lock's entry-hook read, under registry_mu_; no
        // other dispatch reaches this runtime instance between the drain-gap
        // hook's registration and r2's own consumption of it) - #4415 tracks
        // the open question of whether anything can violate that sequencing
        // (tracked as finding UP-5 in
        // governance.d/4417-spark-9c-pr5c-second-macos-followup.OatQnp.jsonl:
        // speculative, not confirmed as live, linked to #4415). This hoist is
        // defense-in-depth either way.
    std::atomic<bool> r2_queued_before_dispatch{false}; // set from the hook below (a
        // worker thread, not this one) - atomic per this file's own established
        // pattern for exactly this hook-thread-to-main-thread signal (see
        // r2_queue_wait_ok a few tests up); see the hook's own comment for why this
        // can't be a REQUIRE() there directly
    std::atomic<bool> hook_done{false}; // Gate 8 round 4 cpp-safety finding
        // (governance follow-up, 2026-09-16, HP-1): true ONLY as the hook's own
        // LAST statement below, once r2_queued_before_dispatch has already been
        // stored - unlike entered_fut (a DISPATCH-ENTRY signal that can fire from
        // r2_thread directly, independent of this hook, on the exact regression
        // this test exists to catch), this is a genuine HOOK-COMPLETION signal,
        // matching r2_queue_wait_ok's own precedent (its outer wait spins on its
        // own hook's LAST store, not on a different signal entirely). Declared
        // BEFORE Cleanup so it outlives Cleanup's destructor, which waits on it
        // FIRST, before touching r2_thread or anything else this frame owns.
    std::atomic<int> gap_hook_fire_count{0}; // cpp-safety/quality-engineer/
        // unhappy-path finding (governance follow-up, 2026-09-16, UP-1/QE-1):
        // was a bool gap_hook_ran - upgraded to a fire count so a repeat firing
        // is forensically visible in CI logs (see the hook body below) instead
        // of a silent no-op; a genuine (non-benign) repeat firing this file's
        // assertions cannot otherwise distinguish from #4415's still-unconfirmed
        // candidate mechanism (see the CI-finding comment above set_value_once)
        // now leaves a trace. Only the FIRST firing sets r2 up; every later one
        // is a no-op, not a re-spawn (re-running the body below would reassign
        // r2_thread while the first r2_thread may still be joinable -
        // std::terminate per [thread.thread.assign] - and double-register the
        // entry hook for no purpose, since r2 is already correctly parked by
        // the first firing). Reachable through the same pre-existing,
        // already-parked HC-1b TOCTOU as entered/release_hook/r2_thread - see
        // the CI-finding comment above set_value_once for the full account.
        // relaxed is sufficient (cpp-safety-confirmed, Gate 8 governance
        // follow-up, 2026-09-16): this guard's only job is exactly-one-winner
        // RMW mutual exclusion on ITS OWN modification order - it publishes no
        // other field through itself, so no stronger ordering is needed.
    std::atomic<int> entry_hook_fire_count{0}; // Gate 8 governance follow-up
        // (round 5, 2026-09-16) rewrite of the original external-review comment,
        // correcting two findings raised against it (quality-engineer,
        // consistency-auditor): `entered` IS the only promise this file's hooks
        // ever set from a worker thread (release_hook is always main-thread-
        // sequenced: set only in Cleanup's destructor and in this test's own
        // main-thread flow, never inside a hook lambda), but that does NOT make entry_hook
        // the more plausible duplicate-fire route - the opposite: production code
        // MOVES `dispatch_entry_hook_for_test_` out at first fire
        // (guardian_spark_runtime.cpp:557), so this hook is single-fire by
        // construction under normal operation, unlike `drain_gap_hook_for_test_`
        // (COPIED at :919, genuinely capable of firing again - why
        // gap_hook_fire_count needs its early-return guard and CHECK). A
        // CHECK==1 here would in fact be safely orderable too - entered_fut's
        // own wait_for()==ready already synchronizes-with the fetch_add below
        // (security-guardian/cpp-safety confirmed) - but is kept diagnostic-only:
        // a repeat firing here can only mean the same pre-existing, already-
        // tracked HC-1b TOCTOU (#4431) or an unspecified moved-from std::function edge
        // case, not a legitimate repeat path the way gap_hook_fire_count's is.
        // relaxed is sufficient (same reasoning as gap_hook_fire_count's own
        // note): this guard's only job is exactly-one-winner RMW mutual
        // exclusion on its own modification order - it publishes no other field
        // through itself.
    rt->set_drain_gap_hook_for_test([&] {
        // cpp-expert/security-guardian/unhappy-path finding (Gate 8 governance
        // follow-up, 2026-09-16): use fetch_add's OWN return value for the
        // printed count, not a separate .load() - under 3+ concurrent firings
        // a separate load could print a stale or duplicate count relative to
        // the caller's own fetch_add result.
        if (const int prior = gap_hook_fire_count.fetch_add(1, std::memory_order_relaxed);
            prior > 0) {
            std::fprintf(stderr,
                         "drain-gap hook fired again (fire #%d) after the first "
                         "firing already parked r2 - no-op (see "
                         "gap_hook_fire_count's own declaration comment). Plain "
                         "fprintf(stderr), not a Catch2 assertion, so safe from "
                         "this (non-main) thread.\n",
                         prior + 1);
            return;
        }
        // See entry_hook_fire_count's own declaration comment above for why
        // this hook is single-fire by construction (unlike the gap hook above)
        // and why no early-return guard is needed here: set_value_once already
        // makes a repeat set_value() safe, and a shared_future tolerates repeat
        // .wait() calls.
        rt->set_dispatch_entry_hook_for_test([&] {
            if (const int prior = entry_hook_fire_count.fetch_add(1, std::memory_order_relaxed);
                prior > 0) {
                std::fprintf(stderr,
                             "dispatch-entry hook fired again (fire #%d) - entered "
                             "was already set; set_value_once absorbs it safely, "
                             "but this is worth investigating (see "
                             "entry_hook_fire_count's own declaration comment).\n",
                             prior + 1);
            }
            set_value_once(entered);
            release_fut.wait();
        });
        r2_thread = std::thread{[&] {
            res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                   file_exists_rule("r2"), true);
        }};
        // CI finding (macOS crash, 2026-09-16): Catch2's assertion machinery is NOT
        // thread-safe from any thread but the one running the test case - this hook
        // runs on a detached io_executor_ worker (fired from inside
        // on_arm_complete()'s own drain), not the main test thread. A REQUIRE here
        // raced Catch2's internal OutputRedirect state under TSan (confirmed) and,
        // on a genuine failure, throws Catch::TestFailureException with no handler
        // on this thread - std::terminate (reproduced identically under artificial
        // CPU contention on Linux: "terminate called after throwing an instance of
        // 'Catch::TestFailureException'" at this exact line). Capture the result
        // instead; the real REQUIRE runs after entered_fut proves this hook has
        // already returned - see below.
        r2_queued_before_dispatch.store(
            yuzu::test::spin_until([&] { return rt->backend_op_queued() == 1; },
                                   std::chrono::seconds(10)));
        hook_done.store(true); // MUST be the hook's last statement - see hook_done's
                               // own declaration comment above.
    });
    struct Cleanup {
        std::atomic<bool>* hook_done;
        GuardianSparkRuntime* rt; // non-owning, same convention as the other raw-pointer
                                 // fields below; rt is declared far earlier in this
                                 // TEST_CASE so it outlives cleanup (LIFO destruction)
        std::promise<void>* release_hook;
        bool* released;
        std::thread* r2t;
        ~Cleanup() {
            // Gate 8 round 4 cpp-safety finding (governance follow-up, 2026-09-16,
            // HP-1): wait for the drain-gap hook's own worker thread to genuinely
            // finish BEFORE touching anything else this frame owns - on the exact
            // regression this test exists to catch, entered_fut (below) can go
            // ready, and REQUIRE(r2_queued_before_dispatch.load()) can throw and
            // start unwinding THIS destructor, while that worker thread is still
            // alive: without this wait, r2_queued_before_dispatch's storage (and
            // this test's own [&] hook, still registered on rt) would be destroyed
            // while that thread is still about to write into them - a genuine
            // use-after-free, not a residual/theoretical race. Bounded (matches the
            // outer wait's own margin), so a genuinely wedged hook still fails
            // loudly rather than hanging teardown. Ordering matters: this MUST run
            // before the joinable()/join() below, because the hook is what ASSIGNS
            // r2t (see r2_thread's own assignment above) - reading joinable() first
            // would itself race that assignment.
            // Never REQUIRE/CHECK/throw here: ~Cleanup() has no exception
            // specification, so per [class.dtor] it is implicitly noexcept(true)
            // regardless of unwind state - ANY throw here terminates unconditionally,
            // not merely "if already unwinding" (cpp-expert finding, governance
            // follow-up, 2026-09-16, Gate 8 round 5). Exactly the crash class this
            // whole file's governance history exists to avoid either way. A timeout
            // is loud (stderr), never silent, but never fatal from here.
            // quality-engineer finding (governance follow-up, 2026-09-16, Gate 8
            // round 5): spin_until() ALREADY multiplies its own timeout by
            // kSpinScale internally (test_helpers.hpp) - passing a pre-scaled
            // duration here double-scales to kSpinScale^2 (1080s under TSan/ASan,
            // not the intended 180s). Pass the bare, unscaled duration, matching
            // every other spin_until call site in this file.
            if (!yuzu::test::spin_until([&] { return hook_done->load(); },
                                        std::chrono::seconds(30))) {
                std::fprintf(stderr,
                             "Cleanup::~Cleanup(): hook_done wait timed out - the "
                             "drain-gap hook's worker thread did not finish within "
                             "its bound; proceeding anyway (see hook_done's own "
                             "declaration comment)\n");
            }
            // cpp-safety finding (governance follow-up, 2026-09-16, Gate 8 round 5,
            // HC-1): clear BOTH test hooks (each captures this frame's locals by
            // reference) BEFORE releasing/joining anything else - hook_done above
            // only proves the drain-gap hook's OWN first firing has finished; it says
            // nothing about whether on_arm_complete could invoke it AGAIN (e.g. for
            // r2's own eventual completion) while this frame is being torn down.
            // set_*_hook_for_test({}) takes the runtime's registry_mu_, the same lock
            // on_arm_complete copies the hook under, so this closes the window for
            // any not-yet-in-flight second firing. (A firing that already copied the
            // hook before this clear lands is a narrower, separate TOCTOU - tracked,
            // not fixed, in this pass.)
            rt->set_drain_gap_hook_for_test({});
            rt->set_dispatch_entry_hook_for_test({});
            if (!*released)
                set_value_once(*release_hook);
            if (r2t->joinable())
                r2t->join();
        }
    } cleanup{&hook_done, rt.get(), &release_hook, &released_by_test, &r2_thread};

    b->release_hang(); // r1's late arm is compensated, popped (releasing its OWN
                       // reservation as part of that same completion), and r2 is
                       // refilled -> parked in our hook, before its own reservation
                       // attempt.
    // Gate 3 sre finding (governance follow-up, 2026-09-16): must be scaled by
    // kSpinScale like the file's own spin_until-based precedent (r2_queue_wait_ok
    // a few tests up uses spin_until for ITS outer wait too, which scales
    // internally) - the gap hook's own inner spin_until above is bounded to
    // std::chrono::seconds(10) but THAT bound is scaled by kSpinScale (up to 6x
    // under TSan/ASan). An unscaled 30s outer bound could then be shorter than a
    // scaled-up inner wait still legitimately running, so unwinding here could
    // start while the drain-gap hook's worker thread is still alive and about to
    // write into r2_queued_before_dispatch above - a stack lifetime hazard, not
    // just a slow test. Scale this bound the same way so it always stays the
    // larger of the two. Gate 4 unhappy-path (governance follow-up, 2026-09-16,
    // UP-1) found a tried 2x-margin variant of this fix (outer bound 20s) HALVED
    // the plain-build (kSpinScale==1) margin-over-the-inner-10s-bound from 20s
    // to 10s versus the pre-170778b42 baseline of 30s - and this commit's OWN
    // message records the original
    // crash reproduced under plain CPU contention on Linux, not only under
    // TSan/ASan, so a thin plain-build margin is not a safe trade. Reverted to
    // the file's usual 3x margin (30s); the CI-entry-timeout-budget concern
    // this 2x variant was chasing (a Gate 8 sre finding) is real but only bites
    // in an already-red, all-three-hang build and is better closed structurally
    // (its own meson entry, matching the [tsan-heavy] split precedent) than by
    // trimming this margin - tracked, not fixed, in this pass.
    REQUIRE(entered_fut.wait_for(std::chrono::seconds(30) * yuzu::test::kSpinScale) ==
            std::future_status::ready);
    // External review finding (fjarvis's adversarial panel, Codex+Kimi convergent,
    // 2026-09-16): entered_fut succeeding does NOT by itself prove the drain-gap
    // hook has returned or that r2_queued_before_dispatch has been stored (entry_hook
    // can fire from r2_thread directly, independent of the hook's own thread - see
    // hook_done's own declaration comment above - so entered_fut can go ready WHILE
    // the hook is still inside its own spin_until, before it has written anything).
    // An earlier version of this comment claimed the read below was "safe" because
    // Cleanup's destructor waits on hook_done - true for UAF-safety (HP-1, still
    // correct), but irrelevant to THIS read: the destructor only runs AFTER this
    // REQUIRE, on the unwind path IF it throws - it protects safe teardown of a
    // spurious failure, it does not prevent one. Wait for hook_done HERE, on the
    // main thread, before reading the flag it guards - bare duration (spin_until
    // scales internally, matching every other call site in this file); no deadlock
    // risk since the hook's own wait is bounded and depends on nothing from this
    // thread.
    REQUIRE(yuzu::test::spin_until([&] { return hook_done.load(); }, std::chrono::seconds(30)));
    REQUIRE(r2_queued_before_dispatch.load());
    r2_thread.join();
    rt->set_drain_gap_hook_for_test({});
    // quality-engineer/unhappy-path finding (Gate 8 governance follow-up,
    // 2026-09-16): unlike Cleanup's noexcept destructor (which must never
    // assert), THIS is a safe, ordinary main-thread assertion point - after
    // r2_thread has joined and the hook is cleared, so no further firing can
    // be registered. A stale ALREADY-in-flight copy from the pre-existing,
    // parked HC-1b TOCTOU could theoretically still land after this line, but
    // that window is unchanged by this file's own fix and already tracked
    // separately - this CHECK closes the ordinary case: on every one of this
    // round's 25 empirical runs the count was 1, never higher.
    CHECK(gap_hook_fire_count.load(std::memory_order_relaxed) == 1);
    REQUIRE(res2.has_value());

    // NOW saturate File-class reservation capacity (4) with 4 parked arms on
    // distinct keys - r1's own reservation is already released (its whole
    // compensation completed before the refill above ever ran), so full capacity
    // is genuinely free here, and r2 is safely parked in our hook, unable to reach
    // its own reservation attempt until we release it below.
    b->arm_park.park_every = 1;
    constexpr int kFillerCount = 4;
    const auto rules_before_fillers = rt->rule_count();
    std::vector<std::thread> fillers;
    std::vector<std::expected<std::uint64_t, std::string>> filler_results(
        static_cast<std::size_t>(kFillerCount));
    for (int i = 0; i < kFillerCount; ++i) {
        fillers.emplace_back([&, i] {
            const auto rid = "f" + std::to_string(i);
            filler_results[static_cast<std::size_t>(i)] = rt->attach_rule(
                rid, file_spec("/f" + std::to_string(i)), file_exists_rule(rid), true);
        });
    }
    // Constructed BEFORE the REQUIRE below can throw: a std::thread destructor
    // running while still joinable() is std::terminate(), not an exception - this
    // guard must survive a failed spin_until, not just the success path.
    struct FillerCleanup {
        BlockingGate* gate;
        std::vector<std::thread>* t;
        ~FillerCleanup() {
            gate->pulse();
            for (auto& th : *t)
                if (th.joinable())
                    th.join();
        }
    } filler_cleanup{&b->arm_park, &fillers};
    REQUIRE(yuzu::test::spin_until(
        [&] {
            std::lock_guard<std::mutex> lk(b->arm_park.mu);
            return b->arm_park.parked == kFillerCount;
        },
        std::chrono::seconds(10)));
    // TSan finding (2026-09-16): park_every is read by maybe_park() under
    // arm_park.mu, so take the same lock to make this write. (The wait above is on
    // the gate's parked count, not on arm_entries, which is bumped at arm() ENTRY
    // before the park - #6681.)
    {
        std::lock_guard<std::mutex> lk(b->arm_park.mu);
        b->arm_park.park_every = 0; // stop parking future arrivals - r2 must reach
                                   // the reservation check itself, not get parked
                                   // in arm()
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);

    released_by_test = true;
    set_value_once(release_hook); // r2 proceeds into a now-exhausted reservation pool
    // NOT is_terminal(): see the equivalent comment in the submission-failure
    // variant above - wait for the value to move away from the stale Wedged result.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            return rt->receipt_status(res2->receipt) != GuardianSparkRuntime::ReceiptStatus::Wedged;
        },
        std::chrono::seconds(10)));

    CHECK(rt->compensation_reservation_refused() >= 1);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Failed);

    // #6681: the four fillers' arms are still parked on detached executor workers. Their
    // attach_rule() calls have returned, so joining the filler threads (FillerCleanup, at scope
    // exit) waits for nothing, and the commits land after the test case. Exit segfaults were
    // seen in that window, with the log showing these commits after main() returned (cause not
    // backtraced). Release the gate and wait for every one to commit now.
    b->arm_park.pulse();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->rule_count() >= rules_before_fillers + kFillerCount; },
        std::chrono::seconds(10)));
}

// ── rung 9c PR-5c (#4221 up-2): immediate refusal of a genuinely new claimant onto
// a Wedged key, paired with same-rule_id/same-spec re-observation ─────────────────

TEST_CASE("rung 9c PR-5c (#4221 up-2), coupling proof: an identical (rule_id, spec) "
          "retry onto a Wedged key re-observes the existing head instead of being "
          "refused - the actual coupling immediate-refusal-alone would break "
          "(manually confirmed empirically: reverting to unconditional refusal makes "
          "this test's res2/wedged_reobservations assertions fail). Also the PR-5d "
          "adversarial-review Blocker-1 regression guard: detach_all() (a routine "
          "full-sync retry's own teardown) must not permanently strand this rule's "
          "adoption candidacy when the very next reconciliation re-observes it as "
          "STILL desired - only a genuinely OMITTED rule stays deactivated.",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    REQUIRE(res1->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Simulate a routine full-sync retry's own teardown pass: a Wedged head is
    // waiter_abandoned, so detach_all()'s claimed-rule sweep (which explicitly
    // excludes waiter_abandoned claims) does not touch it - Fable's confirmed
    // no-op, from the PLAN doc's "Correction to the kickoff".
    rt->detach_all();
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1);

    // The identical retry: SAME rule_id, SAME spec.
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(res2.has_value());
    CHECK(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    // Same underlying claim object - re-observation constructs nothing new.
    CHECK(res2->receipt.claim == res1->receipt.claim);
    CHECK(rt->wedged_reobservations() == 1);
    CHECK(rt->wedged_refusals() == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1); // unchanged
    CHECK(b->arm_entries.load() == 1); // never a second backend arm

    b->release_hang();
    // Adversarial-review Blocker-1 fix: the detach_all() above deactivated this
    // claim's adoption candidacy (correct for a rule the new push OMITS), but the
    // identical retry immediately above proved rule_id/spec are STILL desired -
    // the hoisted Reobserved branch now restores candidacy for exactly that case,
    // so the late success is ADOPTED, not disarmed (this is the behavior change
    // from the pre-fix version of this test, which asserted disarms==1/
    // rule_count==0 here - that was pinning the bug, not a correct baseline).
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // A different rule_id sharing the same spec (same key) still arms normally as
    // an ordinary live sibling of the now-adopted r1 - proves the reactivated
    // subscription is a real, healthy PerKey entry, not a stale/ghost one. "N
    // consumers, 1 watcher": the sibling reuses r1's already-live subscription,
    // no second backend arm() call.
    const auto res3 = rt->attach_rule("r-fresh", file_spec("/a"), file_exists_rule("r-fresh"), true);
    REQUIRE(res3.has_value());
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->arm_entries.load() == 1);
}

TEST_CASE("#4508: full-sync withdrawal, re-observation and a real withdrawal",
          "[spark][runtime][liveness][wedge-candidates]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{
                               .backend_op_deadline = std::chrono::milliseconds(50)});
    const auto key = spark_key(file_spec("/a"));
    auto gate = b->park_next_arm_for_key(key);
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_all_key_gates(); }
    } cleanup{b.get()};
    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(res1.has_value());
    REQUIRE(gate->wait_entered(std::chrono::seconds(10)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_wedge_candidate_for_test(res1->receipt));

    rt->detach_all();
    CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(res1->receipt));
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(res2.has_value());
    CHECK(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(res2->receipt.claim == res1->receipt.claim);
    CHECK(rt->receipt_wedge_candidate_for_test(res1->receipt));
    CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
    rt->detach_rule("r1");
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(res1->receipt));
    CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    gate->release();
    REQUIRE(yuzu::test::spin_until([&] {
        return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0;
    }, std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
}

TEST_CASE("Governance Gate 7 fix (rung 9c PR-5d follow-up round 2): a clean "
          "withdraw-then-redeploy-to-a-different-key sequence stays safe against a "
          "stale key-A late success - the rg->active check alone excludes adoption "
          "here (r1 was WITHDRAWN, not redeployed while still wedged); see the next "
          "test for the genuinely reachable rules_.contains guard branch",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key_a = spark_key(file_spec("/a"));

    // Wedge r1 on key A.
    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Withdrawal must deactivate every candidate for r1 across keys.
    rt->detach_rule("r1");

    // Key B's arm resolves immediately (no hang) - only the stale key-A claim is
    // still outstanding.
    auto res2 = rt->attach_rule("r1", file_spec("/b"), file_exists_rule("r1"), true);
    REQUIRE(res2.has_value());
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1); // key B, live

    // The stale key-A backend arm() finally completes. r1 was WITHDRAWN before
    // the redeploy, so rg->active already reads false for the key-A claim -
    // adoption is refused by the pre-existing `claim->rg->active` check alone,
    // never reaching the new `rules_.contains` guard at all.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() >= 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    const auto res3 = rt->attach_rule("r-fresh", file_spec("/b"), file_exists_rule("r-fresh"), true);
    REQUIRE(res3.has_value());
    CHECK(rt->rule_count() == 2); // r1 (key B) + r-fresh, sharing key B's watcher
}

TEST_CASE("Governance Gate 8 finding (rung 9c PR-5d /governance run): an ordinary "
          "flip-flop redeploy - wedge on key A, redeploy to key B, redeploy BACK to "
          "key A while the original key-A arm is still in flight - reaches the "
          "rules_.contains defense-in-depth guard's true branch with NO fault "
          "injection. Corrects the prior (false) claim that this branch is "
          "unreachable via the public API: is_retained_wedge() never consults "
          "rg->active, so a Reobserved-restore on the return-to-A redeploy "
          "legitimately reactivates rg->active for the still-outstanding key-A "
          "claim even though rules_[\"r1\"] correctly stays live on key B "
          "throughout - proving the guard's own refuse-and-disarm path, not just "
          "its absence, under ordinary desired-state churn",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    CHECK(rt->wedge_adopt_stale_refused() == 0);

    // r1 wedges on key A - the original arm() call hangs indefinitely (FakeBackend
    // never resolves it until release_hang() below).
    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Redeploy r1 to key B - a different spec, so this is an ordinary detach(A)-
    // then-attach(B), NOT a reobservation. Resolves immediately (no hang on this
    // arm), committing rules_["r1"] live on key B.
    auto res2 = rt->attach_rule("r1", file_spec("/b"), file_exists_rule("r1"), true);
    REQUIRE(res2.has_value());
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1); // key B, live

    // Redeploy r1 BACK to key A - identical (rule_id, spec) to the STILL-wedged
    // key-A claim from step 1 (its backend arm() call has never returned).
    // is_retained_wedge() checks only kind/dispatch/waiter_abandoned/end - none of
    // which detach_rule_locked's earlier deactivation touched - so this matches
    // the Reobserved-restore branch and legitimately reactivates that claim's
    // rg->active, even though rules_["r1"] is correctly still live on key B.
    auto res3 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(res3.has_value());
    CHECK(res3->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(res3->receipt.claim == res1->receipt.claim); // same claim object as step 1
    CHECK(rt->wedged_reobservations() >= 1);

    // The ORIGINAL key-A arm() finally completes. rg->active now reads true
    // (restored by step 3) AND rules_["r1"] already holds key B's live
    // generation - exactly the guard's true branch, reached with zero fault
    // injection. It must refuse adoption and disarm the stale key-A success,
    // never touching the live key-B generation.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() >= 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->wedge_adopt_stale_refused() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);

    // Key B's generation is genuinely untouched, not merely uncounted: a fresh
    // sibling on key B still reuses its one shared watcher, exactly as it would
    // if the flip-flop above had never happened.
    const auto res4 = rt->attach_rule("r-fresh", file_spec("/b"), file_exists_rule("r-fresh"), true);
    REQUIRE(res4.has_value());
    CHECK(rt->rule_count() == 2);
    CHECK(rt->armed_key_count() == 1);
}

// #6681: `FakeBackend::disarms` is bumped when disarm() RETURNS, but the runtime retires the
// retained wedge from its FIFO in a completion continuation that runs after that, so for a
// moment the key can still hold the wedge and the runtime correctly refuses a new claimant
// ("spark key wedged"). That refusal of a brand-new rule id mutates no rule state, so a test
// that asserts the runtime is healthy afterwards retries until the result stops being exactly
// that refusal; a key that never un-wedges still fails at the deadline. Only that exact string
// is tolerated: any other error, including "arm timed out", ends the retry.
template <class Attempt>
auto attach_past_wedge_refusal(Attempt&& attempt) {
    decltype(attempt()) res{};
    const bool settled = yuzu::test::spin_until(
        [&] {
            res = attempt();
            return res.has_value() || res.error() != "spark key wedged";
        },
        std::chrono::seconds(10));
    CAPTURE(res.has_value() ? std::string{} : res.error());
    REQUIRE(settled);
    return res;
}

TEST_CASE("#4508: re-observation supersedes a different wedged key before withdrawal",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key_a = spark_key(file_spec("/a"));
    const auto key_b = spark_key(file_spec("/b"));

    // Wedge r1 on key A - its own backend arm() call hangs until release_hang()
    // below, shared across every hang in this test (single-gate FakeBackend, one
    // release wakes every still-parked call at once - exactly what this test
    // wants, since all three claims must resolve together at the very end).
    auto res_a = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                 file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res_a.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->claim_queue_depth_for_test(key_a) == 1);

    // Redeploy to B: A loses candidacy but remains parked in its FIFO.
    b->hang_next_arm.store(true);
    auto res_b = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/b"),
                                 file_exists_rule("r1"), true);
    REQUIRE(res_b.has_value());
    CHECK(rt->rule_count() == 0); // never committed - still just a claim, on either key
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1); // wedges key B's claim too
    CHECK(rt->receipt_status(res_b->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->claim_queue_depth_for_test(key_b) == 1);

    // Re-observe A before B resolves; A becomes the freshest desired candidate.
    auto res_again_a = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                       file_exists_rule("r1"), true);
    REQUIRE(res_again_a.has_value());
    CHECK(res_again_a->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(res_again_a->receipt.claim == res_a->receipt.claim); // re-observes the SAME key-A claim
    CHECK(rt->wedged_reobservations() >= 1);

    // Withdrawal must deactivate every candidate for r1 across keys.
    rt->detach_rule("r1");

    // Release every parked backend call at once - both claim A's and claim B's
    // arm() calls resolve to a late SUCCESS (FakeBackend's default outcome).
    // r1 was withdrawn a moment ago: NEITHER should be adopted.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() >= 2; },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->receipt_status(res_b->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // The runtime stays healthy afterward - a fresh attach on either key arms
    // normally, proving neither key's index/subscription state was left corrupt
    // by the orphaned-then-disarmed claim.
    const auto res_fresh = attach_past_wedge_refusal([&] {
        return rt->attach_rule("r-fresh", file_spec("/b"), file_exists_rule("r-fresh"), true);
    });
    CAPTURE(res_fresh.has_value() ? std::string{} : res_fresh.error());
    REQUIRE(res_fresh.has_value());
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("#4508: a later timeout yields to the re-observed candidate",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key_a = spark_key(file_spec("/a"));
    const auto key_b = spark_key(file_spec("/b"));

    // Wedge r1 on key A - its own backend arm() call hangs until release_hang()
    // below, shared across every hang in this test (single-gate FakeBackend, one
    // release wakes every still-parked call at once).
    auto res_a = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                 file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res_a.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Redeploy to B: A loses candidacy but remains parked in its FIFO.
    b->hang_next_arm.store(true);
    auto res_b = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/b"),
                                 file_exists_rule("r1"), true);
    REQUIRE(res_b.has_value());
    CHECK(rt->rule_count() == 0); // never committed - still just a claim, on either key

    // Re-observe A before B resolves; A becomes the freshest desired candidate.
    auto res_again_a = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                       file_exists_rule("r1"), true);
    REQUIRE(res_again_a.has_value());
    CHECK(res_again_a->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(res_again_a->receipt.claim == res_a->receipt.claim); // re-observes the SAME key-A claim
    CHECK(rt->wedged_reobservations() >= 1);

    // B times out after A was re-observed, so abandonment must yield to A.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1); // wedges key B's claim
    CHECK(rt->receipt_status(res_b->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Withdrawal must deactivate every candidate for r1 across keys.
    rt->detach_rule("r1");

    // Release every parked backend call at once - both claim A's and claim B's arm()
    // calls resolve to a late SUCCESS (FakeBackend's default outcome). r1 was
    // withdrawn a moment ago: NEITHER should be adopted. Pre-fix, claim A's
    // rg->active read true (never deactivated) and on_arm_complete wrongly adopted
    // it - only claim B disarmed, rule_count()/armed_key_count() wrongly read 1 (this
    // is the exact RED evidence this fix was empirically verified against:
    // disarms==1, rule_count()==1, armed_key_count()==1, instead of 2/0/0).
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() >= 2; },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->receipt_status(res_b->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // The runtime stays healthy afterward - a fresh attach on either key arms
    // normally, proving neither key's index/subscription state was left corrupt by
    // the orphaned-then-disarmed claim.
    const auto res_fresh = attach_past_wedge_refusal([&] {
        return rt->attach_rule("r-fresh", file_spec("/a"), file_exists_rule("r-fresh"), true);
    });
    CAPTURE(res_fresh.has_value() ? std::string{} : res_fresh.error());
    REQUIRE(res_fresh.has_value());
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("This rung 9c PR-5d /governance run's own Gate 4 unhappy-path pass (fix "
          "shape independently confirmed by cpp-safety): detach_rule_locked's Case "
          "0 `return nullptr;`s from INSIDE its own loop the instant it matches a "
          "live, un-abandoned claim for rule_id - skipping every line after it in "
          "the function, including the wedge-lookup that used to sit below it. A "
          "flip-flop-back-and-withdraw sequence leaves a DIFFERENT, still-wedged "
          "claim on a stale key silently orphaned: Case 0 finds and withdraws the "
          "NEW key's still-Dispatching claim and returns before the OLD key's "
          "wedged claim's own rg->active is ever touched",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};
    const auto key_a = spark_key(file_spec("/a"));
    const auto key_b = spark_key(file_spec("/b"));

    // Wedge r1 on key A - its own backend arm() call hangs until release_hang()
    // below, shared across every hang in this test (single-gate FakeBackend, one
    // release wakes every still-parked call at once).
    auto res_a = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                 file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res_a.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->claim_queue_depth_for_test(key_a) == 1);

    // Sweep wedge candidates before Case 0 can withdraw a different pending claim.
    b->hang_next_arm.store(true);
    auto res_b = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/b"),
                                 file_exists_rule("r1"), true);
    REQUIRE(res_b.has_value());
    CHECK(rt->rule_count() == 0); // never committed - still just a claim, on either key
    CHECK(rt->claim_queue_depth_for_test(key_b) == 1);
    CHECK(rt->claim_queue_depth_for_test(key_a) == 1); // claim A still parked, untouched

    // Re-observe A before B resolves; A becomes the freshest desired candidate.
    auto res_again_a = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                       file_exists_rule("r1"), true);
    REQUIRE(res_again_a.has_value());
    CHECK(res_again_a->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(res_again_a->receipt.claim == res_a->receipt.claim); // re-observes the SAME key-A claim
    CHECK(rt->wedged_reobservations() >= 1);

    // Sweep wedge candidates before Case 0 can withdraw a different pending claim.
    rt->detach_rule("r1");

    // Claim B was withdrawn while still Dispatching - Case 0's own branch, never
    // expire_overdue_claims()'d, so its outcome is "withdrawn"/ClaimEnd::Withdrawn,
    // not the wedge branch's sticky-Wedged receipt (matching the shape Case 0
    // itself produces - see that block's own comment - not
    // ClaimEnd::WaiterTimedOutDispatched/ReceiptStatus::Wedged). It stays queued as
    // the key's own marker (Case 0 only erases a Queued, not yet dispatched, claim
    // outright) until its own arm() call resolves, below.
    CHECK(rt->receipt_status(res_b->receipt) == GuardianSparkRuntime::ReceiptStatus::Withdrawn);
    CHECK(rt->claim_queue_depth_for_test(key_b) == 1);
    // Claim A's own receipt is untouched by this withdrawal - the sticky-Wedged
    // receipt from its ORIGINAL timeout, above, stays exactly what it already was;
    // what the fix corrects (rg->active) is not observable via receipt_status().
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // Release every parked backend call at once - both claim A's and claim B's
    // arm() calls resolve to a late SUCCESS (FakeBackend's default outcome), NOT a
    // timeout for claim B this time. r1 was withdrawn a moment ago: NEITHER should
    // be adopted. Pre-fix, claim A's rg->active read true (never deactivated) and
    // on_arm_complete wrongly adopted it - only claim B's late success disarmed,
    // rule_count()/armed_key_count() wrongly read 1 instead of 2 disarms / 0 / 0.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() >= 2; },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    CHECK(rt->receipt_status(res_a->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->receipt_status(res_b->receipt) == GuardianSparkRuntime::ReceiptStatus::Withdrawn);

    // The runtime stays healthy afterward - a fresh attach on either key arms
    // normally, proving neither key's index/subscription state was left corrupt by
    // the orphaned-then-disarmed claim.
    const auto res_fresh = attach_past_wedge_refusal([&] {
        return rt->attach_rule("r-fresh", file_spec("/a"), file_exists_rule("r-fresh"), true);
    });
    CAPTURE(res_fresh.has_value() ? std::string{} : res_fresh.error());
    REQUIRE(res_fresh.has_value());
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
}

TEST_CASE("rung 9c PR-5c (#4221 up-2): a genuinely new claimant (different rule_id) "
          "onto a Wedged key is refused immediately, synchronously, with no new "
          "claim ever queued",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                file_exists_rule("r2"), true);
    REQUIRE_FALSE(res2.has_value());
    CHECK(res2.error().message == "spark key wedged");
    // rung 9c PR-5c round 2 (#4221): this refusal fires at the hoisted pre-check,
    // before any detach_rule_locked("r2") could run - prior_state_preserved is
    // true, matching every hoisted-check refusal regardless of whether "r2" had
    // any prior state to begin with (it didn't, here).
    CHECK(res2.error().prior_state_preserved);
    CHECK(rt->wedged_refusals() == 1);
    CHECK(rt->wedged_reobservations() == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1); // no new claim queued
    CHECK(rt->rule_count() == 0);

    // rung 9c PR-5d: "r1" itself was never withdrawn - r2's refusal touches
    // nothing about it (the hoisted pre-check returns before detach_rule_locked
    // even runs) - so r1's own late success is adopted, not disarmed.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0);
}

TEST_CASE("rung 9c PR-5c (#4221 up-2): a refused new claimant does not disturb an "
          "UNRELATED live follower already queued behind the Wedged head - a "
          "same-rule_id follower would confound this via attach_core's own Case 0 "
          "detach_rule_locked, so this uses a genuinely third, unrelated rule_id",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());

    // Let r1's own deadline elapse well past overdue BEFORE r2 ever attaches, so
    // r2's own FRESH (not-yet-elapsed) deadline survives the single
    // expire_overdue_claims() sweep below - isolating r1 as the only claim
    // actually overdue at that point (expire_overdue_claims() scans every live
    // claim in every key's fifo, not just heads, so attaching r2 first would make
    // both overdue simultaneously and defeat this test's own setup).
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    // r2 attaches HERE, while r1 is still merely Dispatching (nothing has
    // abandoned it yet - waiter_abandoned is still false) - it queues behind r1
    // the ordinary way, unaffected by up-2 (which only refuses an arrival reaching
    // an ALREADY-wedged head).
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r2", file_spec("/a"),
                                file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    CHECK(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 2);

    CHECK(rt->expire_overdue_claims() == 1); // r1 alone; r2's own deadline was just set
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);

    // r3: a genuinely new, UNRELATED claimant - its own rule_id, distinct from r2.
    auto res3 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r3", file_spec("/a"),
                                file_exists_rule("r3"), true);
    REQUIRE_FALSE(res3.has_value());
    CHECK(res3.error().message == "spark key wedged");
    CHECK(res3.error().prior_state_preserved); // hoisted pre-check, rung 9c PR-5c round 2
    CHECK(rt->wedged_refusals() == 1);

    // r2, the live follower, is exactly as it was - unaffected by r3's refusal.
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 2); // r1 + r2 only

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(res2->receipt); },
                                   std::chrono::seconds(10)));
    // r2 adopts r1's late success the ordinary "N consumers, 1 watcher" way - it
    // was never abandoned, so publish_arm_verdicts_locked's own `live` set still
    // includes it.
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Committed);
    CHECK(rt->rule_count() == 1);
    // Adversarial-review should-fix (rung 9c PR-5d follow-up): explicit proof r1
    // itself, NOT just "rule_count()==1", is the one NOT adopted here - the
    // `live.empty()` guard (not structural uniqueness, see the corrected comment
    // at on_arm_complete's adoption branch) is what excludes it while r2 is a
    // live follower. r1's own rule stays unenforced until the next Reapply
    // re-attaches it fresh; its receipt stays exactly what it already was.
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
}

TEST_CASE("rung 9c PR-5c (#4221 up-2), crash-regression: the BLOCKING attach_rule() "
          "wrapper's Reobserved case returns the wedged head's own outcome "
          "immediately - a missing case here falls through to "
          "wait_for_claim(key, nullptr, ...), a null-pointer dereference, not merely "
          "a misclassification",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(500)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res1.has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // The BLOCKING wrapper, same rule_id/spec - must hit Reobserved and return the
    // existing outcome immediately, well under backend_op_deadline (500ms), never
    // call wait_for_claim on a null arm_claim. A generous margin (300ms out of a
    // 500ms deadline) avoids CI timing flakiness while still conclusively proving
    // no full-deadline wait occurred.
    const auto started = std::chrono::steady_clock::now();
    auto gen2 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    REQUIRE_FALSE(gen2);
    CHECK(gen2.error() == "arm timed out");
    CHECK(elapsed < std::chrono::milliseconds(300));
    CHECK(rt->wedged_reobservations() == 1);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1);

    // rung 9c PR-5d: nobody withdrew "r1" - the late success is adopted.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0);
}

TEST_CASE("rung 9c PR-5c (#4221 up-2): repeated identical retries onto a Wedged key "
          "re-observe every time - the queue never grows and no new timeout is ever "
          "independently counted",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);

    for (int i = 1; i <= 5; ++i) {
        auto gen = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE_FALSE(gen);
        CHECK(gen.error() == "arm timed out");
        CHECK(rt->wedged_reobservations() == static_cast<std::uint64_t>(i));
        CHECK(rt->backend_op_timeouts() == 1); // never a second, independent timeout
        CHECK(rt->backend_op_queued() == 0);   // never a second claim
        CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1);
        CHECK(b->arm_entries.load() == 1);     // never a second backend arm
    }

    // rung 9c PR-5d: "r1" was never withdrawn across any of the 5 retries - its
    // late success is adopted, not disarmed.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0);
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0);

    // Adversarial-review finding (2026-09-15): same ghost-mapping regression test as
    // the coupling-proof case above - repeated re-observation must leave nothing
    // behind that blocks a genuinely fresh arm on the same key afterward. Under
    // PR-5d "r1" is now adopted and already owns this key's watcher, so a
    // DIFFERENT rule_id on the SAME key joins it rather than minting a second arm.
    const auto res_fresh = rt->attach_rule("r-fresh", file_spec("/a"), file_exists_rule("r-fresh"), true);
    REQUIRE(res_fresh.has_value());
    CHECK(rt->rule_count() == 2);
    CHECK(b->arm_entries.load() == 1); // r1's original arm only - r-fresh joined it
}

TEST_CASE("rung 9c PR-5c (#4221 up-2): a changed spec on the SAME rule_id targets a "
          "DIFFERENT key entirely - ordinary replacement, never a wedge interaction",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // SAME rule_id "r1", a DIFFERENT spec ("/b", not "/a") - spark_key() encodes
    // the spec canonically, so this targets a completely different key, never
    // reaching the wedge check at all.
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/b"),
                                file_exists_rule("r1"), true);
    REQUIRE(res2.has_value());
    // The /b arm is NOT hung (hang_next_arm was consumed by /a's), so its detached worker
    // can finish before attach_rule() re-locks registry_mu_. attach_rule(NonWaiting) then
    // returns Armed with an empty receipt rather than Accepted; both are the ordinary
    // off-lock-dispatch outcome and this test is about the absence of any wedge
    // interaction, not about which one the scheduler produces. Only an Accepted result
    // carries a receipt to poll.
    const bool res2_accepted = res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted;
    CHECK(rt->wedged_reobservations() == 0);
    CHECK(rt->wedged_refusals() == 0);
    // The old key's wedged head is untouched: detach_rule_locked("r1") (Case 0,
    // run before the wedge check) explicitly excludes waiter_abandoned claims, so
    // it can never see or disturb it.
    CHECK(rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    if (res2_accepted) {
        REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(res2->receipt); },
                                       std::chrono::seconds(10)));
        CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Committed);
    } else {
        // Armed: the arm already committed before attach_rule() returned, so there is no
        // receipt to poll. The commit evidence the Accepted branch gets from its receipt
        // comes from the outcome instead: a real generation was assigned, and rule r1 is
        // registered as the committed generation (rule_active_for_test() is nullopt for
        // an uncommitted or absent rule).
        CHECK(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Armed);
        CHECK(res2->generation != 0);
        CHECK(rt->rule_active_for_test("r1").has_value());
    }
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 1); // r1 on "/b" still armed; only the "/a" episode disarmed
}

TEST_CASE("rung 9c PR-5c (#4221 up-2): begin_stop() wins over re-observation - a "
          "same-rule_id retry onto a Wedged key during shutdown fails with "
          "\"stopping\", never touching either wedge counter",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    rt->begin_stop();

    auto gen2 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen2);
    // attach_core()'s stopping_ check runs FIRST, before the wedge check even
    // looks at the FIFO head - stopping always wins.
    CHECK(gen2.error() == "stopping");
    CHECK(rt->wedged_reobservations() == 0);
    CHECK(rt->wedged_refusals() == 0);

    b->release_hang();
}

TEST_CASE("rung 9c PR-5c (#4221 up-2): re-observation still works when the "
          "abandonment's own index release failed via the fault seam (index_held "
          "stuck true) - that seam must never corrupt the wedge classification",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    auto res1 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                file_exists_rule("r1"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    // Consumed once by the next release_claim_index_locked - abandon_claim_locked's
    // own unconditional call, inside expire_overdue_claims() below.
    rt->set_index_remove_fault_for_test(true);
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->claim_index_release_failures() == 1); // the seam fired, contained
    CHECK(rt->receipt_status(res1->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    auto gen2 = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE_FALSE(gen2);
    CHECK(gen2.error() == "arm timed out");
    CHECK(rt->wedged_reobservations() == 1); // classified correctly despite index_held
    CHECK(rt->wedged_refusals() == 0);

    // rung 9c PR-5d: "r1" was never withdrawn - adopted, not disarmed, despite the
    // stuck index_held from the fault seam above (index_->add()'s own idempotent
    // no-op for an identical (key, rule_id, generation) makes this safe - see
    // on_arm_complete's adoption branch).
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// Governance UP-1 (this governance run's finding, #4221 rung 9c PR-5c follow-up -
// NOT the PR's own "up-1/piece-1" Dispatching-window race above, a different
// finding that happens to share the "UP-1" label): retargeting a rule from a
// working key onto an already-Wedged key held by a DIFFERENT rule_id must not
// tear down the calling rule's own live arm before refusing - attach_core()
// used to call detach_rule_locked(rule_id) UNCONDITIONALLY, before the up-2
// wedge check even ran, so a retarget onto a wedged key left the calling rule
// with ZERO live arms and no automatic recovery path (the sticky-Wedged design
// means a same-rule retry never un-wedges the target key by itself, and a
// different-claimant refusal never creates a claim of its own).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("governance UP-1 (#4221 rung 9c PR-5c follow-up): retargeting a rule onto an "
          "already-Wedged key held by a DIFFERENT rule_id is refused WITHOUT tearing "
          "down the calling rule's own pre-existing live arm on its previous key",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                          std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    // (1) R attaches normally on K1 (/a) - a real, committed, working arm. Not
    // hung: hang_next_arm defaults false, so this arms synchronously.
    auto gen1 = rt->attach_rule("R", file_spec("/a"), file_exists_rule("R"), true);
    REQUIRE(gen1.has_value());
    REQUIRE(rt->rule_count() == 1);
    REQUIRE(rt->armed_key_count() == 1);
    REQUIRE(b->disarms.load() == 0);

    // (2) Hang the next arm, then R2 attaches on K2 (/b) - parks Dispatching.
    b->hang_next_arm.store(true);
    auto res2 = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "R2", file_spec("/b"),
                                file_exists_rule("R2"), true);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    REQUIRE(res2.has_value());
    REQUIRE(res2->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    // (3) K2's head goes Wedged - claimed by R2, not R.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(res2->receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // (4) R retargets from K1 onto the now-Wedged K2 (a genuinely different
    // rule_id's wedge - R2, not R) - must be refused synchronously.
    auto gen3 = rt->attach_rule("R", file_spec("/b"), file_exists_rule("R"), true);
    REQUIRE_FALSE(gen3.has_value());
    CHECK(gen3.error() == "spark key wedged");
    CHECK(rt->wedged_refusals() == 1);
    CHECK(rt->wedged_reobservations() == 0);

    // The fix: R's ORIGINAL arm on K1 is still live - rule_count()/
    // armed_key_count() did not drop, and K1's real subscription was never
    // handed to a disarm. Pre-fix, detach_rule_locked("R") ran unconditionally
    // BEFORE the wedge check, synchronously erasing rules_["R"] and keys_[K1]
    // (and queuing K1's disarm) well before this call ever returned - both
    // counts would already read 0 here.
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->disarms.load() == 0); // K1's subscription was never torn down

    // R2's own hung, wedged claim still recovers normally once released - rung 9c
    // PR-5d: R2 was never withdrawn either (R's refusal never touched it - the
    // hoisted different-rule_id check returns before any detach runs), so its late
    // success is ADOPTED, joining R's own live arm as a second, independent rule.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 2; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 0); // neither R's nor R2's subscription was ever torn down
    CHECK(rt->armed_key_count() == 2); // K1 (R) and K2 (R2), both live
}

TEST_CASE("up-4 (#4221): a Queued, withdrawn head with no outcome (a double-fault residue) "
          "is reaped by expire_overdue_claims' new terminal-recovery pass - the CONFIRMED "
          "real defect (Fable review), reached here via genuine allocation-failure seams, "
          "not a fabricated state",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    // Construction: fault point 1 makes the initial staging throw before `finished`/
    // `verdicts` are ever populated - firewalled=true with an EMPTY finished, which is
    // the ONLY way publish_arm_verdicts_locked's firewall branch (not the ordinary
    // fill-in loop) is reached. The drain gap hook fires exactly once, synchronously,
    // between that catch and the (still-live) compensating-disarm continuation this
    // key's real, successful arm now owes - re-arming fault point 7 there, timed so it
    // fires inside the firewall loop AFTER release_claim_index_locked has already
    // failed (index_remove_fault_for_test) and marked the claim withdrawn+Queued, but
    // BEFORE its outcome is written. That exact window is the residue.
    std::atomic<bool> hook_fired{false};
    rt->set_index_remove_fault_for_test(true);
    rt->set_drain_fault_point_for_test(1);
    rt->set_drain_gap_hook_for_test([&] {
        rt->set_drain_fault_point_for_test(7);
        hook_fired.store(true, std::memory_order_release);
    });

    const auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                     file_exists_rule("r1"), true);
    REQUIRE(res.has_value());
    REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    // Do not clear the hook until it has actually fired (on_arm_complete runs
    // asynchronously - this NonWaiting attach can return before it even starts).
    // Clearing it prematurely would race the callback and silently skip re-arming
    // fault point 7, letting this claim resolve normally instead of stranding.
    REQUIRE(yuzu::test::spin_until([&] { return hook_fired.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    rt->set_drain_gap_hook_for_test({});

    // The compensating disarm (the real arm succeeded; nobody adopted it) must still
    // run - that part is unaffected by either fault seam.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    await_double_fault_residue(*rt); // finalize has returned: Queued, compensation_finished

    // The residue itself: still queued, no receipt resolution, no further sweep has
    // touched it (neither expire_overdue_claims's own overdue-arm scan - this claim
    // was never dispatched-and-abandoned - nor redrive_retained_disarms - this is an
    // Arm claim, not a Disarm).
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(rt->claim_drain_failures() >= 1);

    // The up-4 fix: the maintenance pass reaps it without any further same-key event.
    rt->expire_overdue_claims();
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(rt->is_terminal(res->receipt));

    // Runtime stays healthy: a fresh attach on the same key arms cleanly afterward.
    const auto res2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);
}

TEST_CASE("up-4/ch-1 (#4221, Gate 8 governance follow-up): fault point 9 - an allocation "
          "failure INSIDE reap_stranded_claims_locked's own synthesize_fallback_outcome_locked "
          "call degrades to retry-next-pass, never a terminate, now that its noexcept is "
          "correctly dropped",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));

    // Identical construction to the up-4 test above: strand a Queued, withdrawn,
    // no-outcome Arm claim via the same genuine double-fault window (fault point 1
    // at initial staging, a gap-hook re-arming fault point 7 inside the firewall
    // loop's own fill-in allocation) - see that test's own comment for the full
    // mechanics. This claim's rule is NEVER committed to rules_ (the firewalled
    // path never reaches the ordinary fill-in loop that would commit it), which is
    // exactly what makes reap_stranded_claims_locked's later call to
    // synthesize_fallback_outcome_locked take the FAILURE branch - the one guarded
    // by fault point 9 - rather than the Armed branch.
    std::atomic<bool> hook_fired{false};
    rt->set_index_remove_fault_for_test(true);
    rt->set_drain_fault_point_for_test(1);
    rt->set_drain_gap_hook_for_test([&] {
        rt->set_drain_fault_point_for_test(7);
        hook_fired.store(true, std::memory_order_release);
    });

    const auto res = rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", file_spec("/a"),
                                     file_exists_rule("r1"), true);
    REQUIRE(res.has_value());
    REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    REQUIRE(yuzu::test::spin_until([&] { return hook_fired.load(std::memory_order_acquire); },
                                   std::chrono::seconds(10)));
    rt->set_drain_gap_hook_for_test({});
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    await_double_fault_residue(*rt); // finalize has returned: Queued, compensation_finished
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1);
    const auto failures_before = rt->claim_drain_failures();

    // Arm fault point 9 for exactly one throw, then call expire_overdue_claims():
    // reap_stranded_claims_locked reaches the stranded head, calls
    // synthesize_fallback_outcome_locked, which throws bad_alloc at the seam this
    // governance run added. The now-genuinely-functional try/catch around that call
    // (correctly contained ONLY because noexcept was dropped in the same fix - a
    // throw escaping a noexcept function would std::terminate before this catch
    // ever ran) must count the failure and leave the claim for the next pass,
    // never crash the process and never half-write the claim's outcome.
    rt->set_drain_fault_point_for_test(9);
    rt->expire_overdue_claims();
    CHECK(rt->claim_queue_depth_for_test(key) == 1); // NOT reaped this pass
    CHECK(rt->receipt_status(res->receipt) == GuardianSparkRuntime::ReceiptStatus::Pending);
    CHECK(rt->claim_drain_failures() > failures_before);

    // A clean pass (fault cleared - the one-shot compare_exchange already consumed
    // it, but be explicit) reaps it exactly as the up-4 test's own final step does.
    rt->expire_overdue_claims();
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    CHECK(rt->is_terminal(res->receipt));

    // Runtime stays healthy afterward.
    const auto res2 = rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true);
    REQUIRE(res2.has_value());
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 1);
}

TEST_CASE("up-5 (#4221): disarm_retained() is a real lifecycle count, not a monotonic "
          "counter - it decrements on the retained claim's own successful completion, "
          "and a repeated refusal on the SAME claim never inflates it",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));

    rt->set_io_executor_fail_launch_for_test(true);
    rt->detach_rule("r1");
    rt->set_io_executor_fail_launch_for_test(false);
    REQUIRE(rt->disarm_retained() == 1);

    // A repeated refusal on the SAME retained claim must not inflate the count.
    rt->set_io_executor_fail_launch_for_test(true);
    CHECK(rt->redrive_retained_disarms() == 1); // attempted, refused again
    rt->set_io_executor_fail_launch_for_test(false);
    CHECK(rt->disarm_retained() == 1); // still 1, not 2

    // Now let it succeed: the count must return to 0.
    REQUIRE(rt->redrive_retained_disarms() == 1);
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; },
                                   std::chrono::seconds(10)));
    // The backend's disarm counter flips BEFORE the runtime's completion callback
    // decrements the retained count and pops the claim, so asserting them right after
    // that spin raced the callback (`disarm_retained() == 0` read 1 under TSan). Wait on
    // the lifecycle state itself.
    const auto key = spark_key(file_spec("/a"));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->disarm_retained() == 0 && rt->claim_queue_depth_for_test(key) == 0; },
        std::chrono::seconds(10)));
    CHECK(rt->disarm_retained() == 0);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
}

TEST_CASE("up-5 (#4221): the convergence lane's priority loop redrives a retained disarm "
          "on its own, with no further attach/detach/direct-redrive call - proving the "
          "scheduler wiring itself, not just the runtime function in isolation",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));

    rt->set_io_executor_fail_launch_for_test(true);
    rt->detach_rule("r1");
    REQUIRE(rt->disarm_retained() == 1);
    REQUIRE(rt->rule_count() == 0);
    REQUIRE(rt->armed_key_count() == 0);

    ConvergenceScheduler::Config cfg;
    cfg.priority_poll_ms = 20; // fast, deterministic-enough polling for a unit test
    cfg.jitter_pct = 0;
    ConvergenceScheduler sched{*rt, cfg};
    sched.start();

    // Clear the refusal and make NO further attach/detach/direct-redrive calls -
    // the scheduler alone must complete cleanup.
    rt->set_io_executor_fail_launch_for_test(false);
    REQUIRE(yuzu::test::spin_until([&] { return rt->disarm_retained() == 0; },
                                   std::chrono::seconds(10)));
    CHECK(b->disarms.load() == 1);
    sched.stop();
    CHECK(sched.sweep_exception_count() == 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// rung 9c PR-5b hardening, this governance run (#4221): CompensationPermit /
// RetainedGuard RAII semantics, added when cpp-safety's Gate 3 adjudication
// declined the "impossibility" exception for the pre-hardening plain-bool manual
// acquire/release pairing (governance.d ledger, this run). These two types are
// exercised in full end-to-end fault scenarios above already (the up-3/up-3-b/
// up-4/up-5 cases), but nothing pinned their OWN move/engage/release contract in
// isolation - this does, directly against a local counter, independent of the
// wider runtime state machine.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("RAII hardening (#4221): CompensationPermit engage/move/release semantics",
          "[spark][runtime][liveness]") {
    std::atomic<int> slot{0};

    SECTION("default-constructed permit is disengaged - no-op reset, no decrement") {
        CompensationPermit p;
        p.reset();
        CHECK(slot.load() == 0);
    }

    SECTION("engaging increments the target exactly once; destruction releases exactly once") {
        slot.fetch_add(1); // simulate the caller's own increment (try_reserve's contract:
                            // the counter is bumped BEFORE the permit is constructed)
        {
            CompensationPermit p{&slot};
            CHECK(slot.load() == 1);
        }
        CHECK(slot.load() == 0);
    }

    SECTION("reset() is idempotent - a second reset() does not double-decrement") {
        slot.fetch_add(1);
        CompensationPermit p{&slot};
        p.reset();
        CHECK(slot.load() == 0);
        p.reset(); // must be a safe no-op, not a second fetch_sub
        CHECK(slot.load() == 0);
    }

    SECTION("move construction transfers ownership - the moved-from permit releases nothing") {
        slot.fetch_add(1);
        CompensationPermit p1{&slot};
        CompensationPermit p2{std::move(p1)};
        p1.reset(); // moved-from: must be a no-op, the slot is p2's now
        CHECK(slot.load() == 1);
        p2.reset();
        CHECK(slot.load() == 0);
    }

    SECTION("move assignment releases the assignee's own prior permit before adopting the new one") {
        std::atomic<int> slot2{0};
        slot.fetch_add(1);
        slot2.fetch_add(1);
        CompensationPermit p1{&slot};
        CompensationPermit p2{&slot2};
        p2 = std::move(p1); // p2's own slot2 reservation must release before adopting slot
        CHECK(slot2.load() == 0);
        CHECK(slot.load() == 1); // not yet released - p2 now owns it
        p2.reset();
        CHECK(slot.load() == 0);
    }

    SECTION("std::optional<CompensationPermit>::emplace/reset matches KeyClaim's own usage") {
        slot.fetch_add(1);
        std::optional<CompensationPermit> opt;
        opt.emplace(&slot);
        CHECK(slot.load() == 1);
        opt.reset(); // std::optional::reset() destroys the held permit -> releases
        CHECK(slot.load() == 0);
        opt.reset(); // no-op: nothing held
        CHECK(slot.load() == 0);
    }
}

TEST_CASE("RAII hardening (#4221): RetainedGuard engage/move/release semantics",
          "[spark][runtime][liveness]") {
    std::atomic<std::uint64_t> counter{0};

    SECTION("default-constructed guard is disengaged - no-op reset, no decrement") {
        RetainedGuard g;
        g.reset();
        CHECK(counter.load() == 0);
    }

    SECTION("engaging then destroying decrements exactly once, matching disarm_retained()'s own "
            "explicit-fetch_add-before-construct contract (mark_retained_locked's own shape)") {
        counter.fetch_add(1);
        {
            RetainedGuard g{&counter};
            CHECK(counter.load() == 1);
        }
        CHECK(counter.load() == 0);
    }

    SECTION("reset() is idempotent") {
        counter.fetch_add(1);
        RetainedGuard g{&counter};
        g.reset();
        CHECK(counter.load() == 0);
        g.reset();
        CHECK(counter.load() == 0);
    }

    SECTION("move construction transfers ownership") {
        counter.fetch_add(1);
        RetainedGuard g1{&counter};
        RetainedGuard g2{std::move(g1)};
        g1.reset();
        CHECK(counter.load() == 1);
        g2.reset();
        CHECK(counter.load() == 0);
    }

    SECTION("std::optional<RetainedGuard> emplace/reset matches KeyClaim::retained_guard's own usage, "
            "including the idempotency mark_retained_locked/clear_retained_locked rely on") {
        counter.fetch_add(1);
        std::optional<RetainedGuard> opt;
        opt.emplace(&counter);
        CHECK(counter.load() == 1);
        // mark_retained_locked's own idempotency check: "if already engaged, do nothing" -
        // re-emplace-guarded-by-caller (never re-emplace an already-engaged optional
        // directly, or it would re-engage without a matching counter bump; the runtime
        // guards this with `if (claim.retained_guard) return;` before ever calling
        // emplace - this SECTION pins that emplace() itself is a plain re-engage with no
        // built-in idempotency, so that caller-side guard is load-bearing, not optional).
        CHECK(bool{opt});
        opt.reset();
        CHECK(counter.load() == 0);
        opt.reset();
        CHECK(counter.load() == 0);
    }
}

TEST_CASE("#4508 CH-3: faulted withdrawal preserves an adopted unpublished generation",
          "[spark][runtime][liveness][wedge-candidates][ch3]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 50ms});
    const auto key_a = spark_key(file_spec("/a"));
    auto gA = b->park_next_arm_for_key(key_a);
    auto park = std::make_shared<DrainPark>();
    struct Cleanup {
        FakeBackend* b;
        DrainPark* park;
        ~Cleanup() { park->release(); b->release_all_key_gates(); }
    } cleanup{b.get(), park.get()};

    auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(a.has_value());
    REQUIRE(gA->wait_entered(10s));
    std::this_thread::sleep_for(200ms);
    REQUIRE(rt->expire_overdue_claims() == 1);
    CHECK(rt->receipt_status(a->receipt) == RT::ReceiptStatus::Wedged);
    CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
    CHECK(rt->receipt_wedge_candidate_for_test(a->receipt));

    rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    rt->set_drain_fault_point_for_test(3);
    gA->release();
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load(); }, 10s));
    REQUIRE(rt->rule_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key_a) == 1);
    CHECK(rt->receipt_recovered(a->receipt));
    CHECK(rt->receipt_status(a->receipt) == RT::ReceiptStatus::Wedged);
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
    CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    CHECK(rt->rule_active_for_test("r1") == true);

    rt->set_detach_post_fault_point_for_test(1);
    REQUIRE_THROWS_AS(rt->detach_rule("r1"), std::bad_alloc);
    CHECK(rt->rule_active_for_test("r1") == true); // W0: rg aliases rules_' generation
    CHECK(rt->rule_count() == 1);
    CHECK(rt->armed_key_count() == 1);
    CHECK(b->disarms.load() == 0);

    park->release();
    REQUIRE(yuzu::test::spin_until([&] {
        return b->disarmed_ids().empty() && rt->claim_queue_depth_for_test(key_a) == 0;
    }, 10s));
    rt->set_drain_gap_hook_for_test({});
    CHECK(rt->claim_drain_failures() >= 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->receipt_recovered(a->receipt));
    CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
    rt->detach_rule("r1");
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0);
    REQUIRE(yuzu::test::spin_until([&] {
        return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key_a) == 0;
    }, 10s));
    CHECK(b->disarmed_ids() == b->armed_ids());
}

TEST_CASE("#4508 CH-4: expiry after ordinary commit preserves the real wedge candidate",
          "[spark][runtime][liveness][wedge-candidates][ch4]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 50ms});
    const auto key_a = spark_key(file_spec("/a"));
    const auto key_c = spark_key(file_spec("/c"));
    auto gA = b->park_next_arm_for_key(key_a);
    auto gC = b->park_next_arm_for_key(key_c);
    auto park = std::make_shared<DrainPark>();
    // Construct before step 1: even the first failed REQUIRE must release gA.
    struct Cleanup {
        FakeBackend* b;
        DrainPark* park;
        ~Cleanup() { park->release(); b->release_all_key_gates(); }
    } cleanup{b.get(), park.get()};

    auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(a.has_value());
    REQUIRE(gA->wait_entered(10s));
    std::this_thread::sleep_for(200ms);
    REQUIRE(rt->expire_overdue_claims() == 1);
    CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
    CHECK(rt->receipt_wedge_candidate_for_test(a->receipt));

    auto c = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/c"), file_exists_rule("r1"), true);
    REQUIRE(c.has_value());
    REQUIRE(gC->wait_entered(10s));
    CHECK(rt->receipt_status(c->receipt) == RT::ReceiptStatus::Pending);
    CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
    rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    rt->set_drain_fault_point_for_test(2);
    gC->release();
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load(); }, 10s));
    REQUIRE(rt->rule_count() == 1);
    CHECK(rt->claim_queue_depth_for_test(key_c) == 1);
    CHECK(rt->receipt_status(c->receipt) == RT::ReceiptStatus::Pending);
    CHECK(rt->receipt_recovered(c->receipt));
    CHECK(rt->keys_for_type(SparkType::File) == std::vector<std::string>{key_c});

    auto again = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(again.has_value());
    CHECK(again->kind == RT::ArmOutcomeKind::Accepted);
    CHECK(again->receipt.claim == a->receipt.claim);
    CHECK(rt->wedged_reobservations() >= 1);
    CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
    CHECK(rt->receipt_wedge_candidate_for_test(a->receipt));
    CHECK(rt->rule_count() == 1);
    std::this_thread::sleep_for(200ms);
    CHECK(rt->expire_overdue_claims() == 1); // C's rg was moved, whether commit succeeded or threw
    CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(c->receipt));
    CHECK(rt->receipt_status(c->receipt) == RT::ReceiptStatus::Wedged);
    CHECK(rt->receipt_recovered(c->receipt)); // H12: current receipt-history behavior
    CHECK(rt->receipt_wedge_candidate_for_test(a->receipt));

    park->release();
    REQUIRE(yuzu::test::spin_until([&] {
        return b->disarmed_ids().empty() && rt->claim_queue_depth_for_test(key_c) == 0;
    }, 10s));
    rt->set_drain_gap_hook_for_test({});
    CHECK(rt->rule_count() == 1);
    gA->release();
    REQUIRE(yuzu::test::spin_until([&] {
        return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key_a) == 0;
    }, 10s));
    CHECK(rt->wedge_adopt_stale_refused() == 1);
    CHECK(rt->rule_count() == 1);
    CHECK(rt->keys_for_type(SparkType::File) == std::vector<std::string>{key_c});
    CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    CHECK(rt->receipt_status(a->receipt) == RT::ReceiptStatus::Wedged);
    CHECK_FALSE(rt->receipt_recovered(a->receipt));
    // m-l: A is popped, still active, and not committed. Only membership rejects it.
    CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
    REQUIRE(b->armed_ids().size() == 2);
    CHECK(b->disarmed_ids()[0] == b->armed_ids()[1]);
    rt->detach_rule("r1");
    REQUIRE(yuzu::test::spin_until([&] {
        return b->disarmed_ids().size() == 2 && rt->claim_queue_depth_for_test(key_c) == 0;
    }, 10s));
    CHECK(rt->rule_count() == 0);
}

TEST_CASE("#4508 CH-1: three-key flip-flop preserves one desired wedge",
          "[spark][runtime][liveness][wedge-candidates][ch1]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    // G1: two B-timeout positions x six release orders. G2: two B-timeout
    // positions x C pending/wedged. G3: C pending/wedged, global withdrawal.
    for (int row = 0; row != 18; ++row) {
        DYNAMIC_SECTION("row " << row) {
            const bool keep = row < 12;
            const bool withdraw_all = row >= 16;
            const bool b_expires_first = keep ? row < 6 : (row < 14 || withdraw_all);
            const bool c_wedges = keep || row % 2 == 0;
            auto r = std::make_shared<FakeReader>();
            auto b = std::make_shared<FakeBackend>();
            auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 50ms});
            const std::array specs{file_spec("/a"), file_spec("/b"), file_spec("/c")};
            const std::array keys{spark_key(specs[0]), spark_key(specs[1]), spark_key(specs[2])};
            const std::array gates{b->park_next_arm_for_key(keys[0]),
                                   b->park_next_arm_for_key(keys[1]),
                                   b->park_next_arm_for_key(keys[2])};
            struct Cleanup {
                FakeBackend* b;
                ~Cleanup() { b->release_all_key_gates(); }
            } cleanup{b.get()};
            const auto attach = [&](int i) {
                auto result = rt->attach_rule(RT::NonWaiting{}, "r1", specs[i],
                                               file_exists_rule("r1"), true);
                REQUIRE(result.has_value());
                REQUIRE(result->kind == RT::ArmOutcomeKind::Accepted);
                return result->receipt;
            };
            const auto expire = [&] {
                std::this_thread::sleep_for(200ms);
                REQUIRE(rt->expire_overdue_claims() == 1);
            };
            const auto a = attach(0);
            REQUIRE(gates[0]->wait_entered(10s));
            expire();
            CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
            CHECK(rt->receipt_wedge_candidate_for_test(a));
            const auto rb = attach(1);
            REQUIRE(gates[1]->wait_entered(10s));
            CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
            if (b_expires_first) {
                expire();
                CHECK(rt->receipt_wedge_candidate_for_test(rb));
            }
            CHECK(attach(0).claim == a.claim);
            CHECK(rt->receipt_wedge_candidate_for_test(a));
            if (!b_expires_first)
                expire();
            CHECK_FALSE(rt->receipt_wedge_candidate_for_test(rb));
            CHECK(rt->wedge_candidate_count_for_test("r1") == 1);

            const auto c = attach(2);
            REQUIRE(gates[2]->wait_entered(10s));
            CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a));
            CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
            if (c_wedges) {
                expire();
                CHECK(rt->receipt_wedge_candidate_for_test(c));
            }
            // Restore after C's creation. Pending C is explicitly withdrawn
            // below; no C-success-without-withdrawal H1 row is included.
            CHECK(attach(0).claim == a.claim);
            CHECK(rt->receipt_wedge_candidate_for_test(a));
            CHECK_FALSE(rt->receipt_wedge_candidate_for_test(c));
            CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
            if (!keep) {
                if (withdraw_all)
                    rt->detach_all();
                else
                    rt->detach_rule("r1");
                CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
                CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a));
            }
            const std::array<std::array<int, 3>, 6> orders{{
                {0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}};
            const auto order = keep ? orders[row % 6] : orders[5];
            std::size_t disarmed = 0;
            for (const auto i : order) {
                gates[i]->release();
                if (!keep || i != 0)
                    ++disarmed;
                REQUIRE(yuzu::test::spin_until([&] {
                    return b->disarmed_ids().size() == disarmed &&
                           rt->claim_queue_depth_for_test(keys[i]) == 0;
                }, 10s));
                CHECK(rt->wedge_candidate_count_for_test("r1") <= 1);
            }
            CHECK(rt->rule_count() == (keep ? 1 : 0));
            CHECK(rt->armed_key_count() == (keep ? 1 : 0));
            CHECK(rt->receipt_recovered(a) == keep);
            CHECK(rt->receipt_status(a) == RT::ReceiptStatus::Wedged);
            CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a));
            CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
            CHECK(rt->keys_for_type(SparkType::File) ==
                  (keep ? std::vector<std::string>{keys[0]} : std::vector<std::string>{}));
            const auto armed_ids = b->armed_ids();
            REQUIRE(armed_ids.size() == 3);
            auto expected_disarmed = armed_ids;
            if (keep) {
                const auto a_position = std::find(order.begin(), order.end(), 0) - order.begin();
                expected_disarmed.erase(expected_disarmed.begin() + a_position);
            }
            CHECK(b->disarmed_ids() == expected_disarmed);
            if (keep) {
                rt->detach_rule("r1");
                REQUIRE(yuzu::test::spin_until([&] {
                    return b->disarmed_ids().size() == 3 && rt->claim_queue_depth_for_test(keys[0]) == 0;
                }, 10s));
                CHECK(rt->rule_count() == 0);
            }
        }
    }
}

TEST_CASE("#4508 CH-1x: per-rule withdrawal isolates another rule's wedge",
          "[spark][runtime][liveness][wedge-candidates][ch1x]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    for (const bool all : {false, true}) {
        DYNAMIC_SECTION("detach_all=" << all) {
            auto r = std::make_shared<FakeReader>();
            auto b = std::make_shared<FakeBackend>();
            auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 50ms});
            const auto key_x = spark_key(file_spec("/x"));
            const auto key_a = spark_key(file_spec("/a"));
            auto gX = b->park_next_arm_for_key(key_x);
            auto gA = b->park_next_arm_for_key(key_a);
            struct Cleanup {
                FakeBackend* b;
                ~Cleanup() { b->release_all_key_gates(); }
            } cleanup{b.get()};
            auto x = rt->attach_rule(RT::NonWaiting{}, "r2", file_spec("/x"), file_exists_rule("r2"), true);
            REQUIRE(x.has_value());
            REQUIRE(gX->wait_entered(10s));
            std::this_thread::sleep_for(200ms);
            REQUIRE(rt->expire_overdue_claims() == 1);
            auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
            REQUIRE(a.has_value());
            REQUIRE(gA->wait_entered(10s));
            std::this_thread::sleep_for(200ms);
            REQUIRE(rt->expire_overdue_claims() == 1);
            if (all)
                rt->detach_all();
            else
                rt->detach_rule("r1");
            CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
            CHECK(rt->wedge_candidate_count_for_test("r2") == (all ? 0 : 1));
            CHECK(rt->receipt_wedge_candidate_for_test(x->receipt) == !all);
            gA->release();
            REQUIRE(yuzu::test::spin_until([&] {
                return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key_a) == 0;
            }, 10s));
            gX->release();
            REQUIRE(yuzu::test::spin_until([&] {
                return b->disarmed_ids().size() == (all ? 2 : 1) && rt->claim_queue_depth_for_test(key_x) == 0;
            }, 10s));
            CHECK(rt->rule_count() == (all ? 0 : 1));
            CHECK(rt->receipt_recovered(x->receipt) == !all);
            CHECK(rt->keys_for_type(SparkType::File) ==
                  (all ? std::vector<std::string>{} : std::vector<std::string>{key_x}));
            if (!all) {
                rt->detach_rule("r2");
                REQUIRE(yuzu::test::spin_until([&] {
                    return b->disarmed_ids().size() == 2 && rt->claim_queue_depth_for_test(key_x) == 0;
                }, 10s));
            }
        }
    }
}

TEST_CASE("#4508 CH-2: candidate reads follow claim outcomes and dispatch state",
          "[spark][runtime][liveness][wedge-candidates][ch2]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 50ms});
    const auto key = spark_key(file_spec("/a"));
    auto gate = b->park_next_arm_for_key(key);
    struct Cleanup {
        FakeBackend* b;
        ~Cleanup() { b->release_all_key_gates(); }
    } cleanup{b.get()};

    SECTION("a Dispatching wedge loses candidacy when admission is reclassified Stopped") {
        RT::ArmReceipt observed;
        rt->set_dispatch_entry_hook_for_test([&] {
            std::this_thread::sleep_for(200ms);
            REQUIRE(rt->expire_overdue_claims() == 1);
            auto again = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"),
                                          file_exists_rule("r1"), true);
            REQUIRE(again.has_value());
            observed = again->receipt;
            CHECK(rt->receipt_wedge_candidate_for_test(observed)); // Dispatching, not Dispatched
            CHECK(rt->wedge_candidate_count_for_test("r1") == 1);
            rt->begin_stop();
        });
        auto result = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"),
                                      file_exists_rule("r1"), true);
        CHECK_FALSE(result.has_value());
        REQUIRE(observed.claim);
        CHECK(rt->receipt_status(observed) == RT::ReceiptStatus::Stopped);
        // Discriminate WHY candidacy went false: the claim has already left
        // claims_ by the time the outer attach_rule call returns, so it's
        // membership (not the outcome/end classification) that the accessor's
        // false result rests on here - confirmed empirically, not assumed.
        CHECK(rt->claim_queue_depth_for_test(key) == 0);
        CHECK_FALSE(rt->receipt_wedge_candidate_for_test(observed));
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        CHECK(b->arm_entries.load() == 0);
    }
    SECTION("withdrawn wedge late success is compensated") {
        auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(a.has_value());
        REQUIRE(gate->wait_entered(10s));
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        std::this_thread::sleep_for(200ms);
        REQUIRE(rt->expire_overdue_claims() == 1);
        CHECK(rt->receipt_wedge_candidate_for_test(a->receipt));
        rt->detach_rule("r1");
        CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
        gate->release();
        REQUIRE(yuzu::test::spin_until([&] {
            return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0;
        }, 10s));
        CHECK(rt->rule_count() == 0);
    }
    SECTION("a queued withdrawn follower never becomes a candidate") {
        auto a = rt->attach_rule(RT::NonWaiting{}, "head", file_spec("/a"), file_exists_rule("head"), true);
        REQUIRE(a.has_value());
        REQUIRE(gate->wait_entered(10s));
        auto follower = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(follower.has_value());
        CHECK(rt->claim_queue_depth_for_test(key) == 2);
        CHECK_FALSE(rt->receipt_wedge_candidate_for_test(follower->receipt));
        rt->detach_rule("r1");
        CHECK(rt->receipt_status(follower->receipt) == RT::ReceiptStatus::Withdrawn);
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        CHECK_FALSE(rt->receipt_wedge_candidate_for_test(follower->receipt));
        std::this_thread::sleep_for(200ms);
        REQUIRE(rt->expire_overdue_claims() == 1);
        rt->detach_rule("head");
        gate->release();
        REQUIRE(yuzu::test::spin_until([&] {
            return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0;
        }, 10s));
        CHECK(rt->rule_count() == 0);
    }
    SECTION("a withdrawn but still-Dispatching claim is not re-abandoned by expiry (m-f)") {
        auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(a.has_value());
        REQUIRE(gate->wait_entered(10s));
        // Still Dispatching (parked, never resolved) - withdraw it now, before it
        // ever wedges. Case 0 matches it (not yet waiter_abandoned, no outcome
        // yet) and sets outcome=Withdrawn/end=Withdrawn, but leaves it as the
        // key's fifo head (only a Queued claim is erased there).
        rt->detach_rule("r1");
        CHECK(rt->receipt_status(a->receipt) == RT::ReceiptStatus::Withdrawn);
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
        // Let its original deadline elapse while it's STILL parked (unresolved)
        // and already carries a terminal outcome. expire_overdue_claims's
        // outcome-check must skip it - re-abandoning it here would overwrite
        // `end` back to WaiterTimedOutDispatched and set waiter_abandoned=true,
        // resurrecting it as a wedge candidate for a rule just withdrawn (m-f).
        std::this_thread::sleep_for(200ms);
        CHECK(rt->expire_overdue_claims() == 0);
        CHECK(rt->receipt_status(a->receipt) == RT::ReceiptStatus::Withdrawn);
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
        gate->release();
        REQUIRE(yuzu::test::spin_until([&] {
            return b->disarmed_ids().size() == 1 && rt->claim_queue_depth_for_test(key) == 0;
        }, 10s));
        CHECK(rt->rule_count() == 0);
    }
    SECTION("a rollback whose claim was already withdrawn mid-dispatch is not re-abandoned (m-h)") {
        rt->set_dispatch_entry_hook_for_test([&] {
            rt->detach_rule("r1");
            throw std::runtime_error{"m-h hook"};
        });
        REQUIRE_THROWS_AS(
            rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true),
            std::runtime_error);
        rt->set_dispatch_entry_hook_for_test({});
        // claim_rollback.fn fired during the throw's unwind and must have seen
        // arm_claim->outcome already set (by detach_rule's own Case 0,
        // synchronously, inside the hook) and returned without touching it
        // again - a second abandon_claim_locked call would overwrite `end` back
        // to WaiterTimedOutDispatched and set waiter_abandoned=true, wrongly
        // resurrecting candidacy for a rule already withdrawn (m-h).
        CHECK(rt->claim_queue_depth_for_test(key) == 1);
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        auto r2 = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(r2.has_value());
        CHECK(r2->kind == RT::ArmOutcomeKind::Accepted);
        CHECK(rt->receipt_status(r2->receipt) == RT::ReceiptStatus::Pending);
        CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
    }
    for (const bool throws : {false, true}) {
        DYNAMIC_SECTION("wedged backend failure, throws=" << throws) {
            auto a = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
            REQUIRE(a.has_value());
            REQUIRE(gate->wait_entered(10s));
            std::this_thread::sleep_for(200ms);
            REQUIRE(rt->expire_overdue_claims() == 1);
            CHECK(rt->receipt_wedge_candidate_for_test(a->receipt));
            b->throw_arm.store(throws);
            b->fail_arm.store(!throws);
            gate->release();
            REQUIRE(yuzu::test::spin_until([&] {
                return b->disarmed_ids().empty() && rt->claim_queue_depth_for_test(key) == 0;
            }, 10s));
            CHECK(rt->rule_count() == 0);
            CHECK(rt->receipt_status(a->receipt) == RT::ReceiptStatus::Wedged);
            CHECK_FALSE(rt->receipt_recovered(a->receipt));
            CHECK_FALSE(rt->receipt_wedge_candidate_for_test(a->receipt));
            CHECK(rt->wedge_candidate_count_for_test("r1") == 0);
        }
    }
}

// ---------------------------------------------------------------------------
// #5322 WP2a: a dead Queued claim is never SELECTED for a fresh dispatch (INV-1), the
// dispatch-entry guard is stop-aware, sweep-before-adopt, and ONE heartbeat sweep
// (reap_stranded_claims_locked) releases tombstones and refills the follower behind them.
// Every case here is `[liveness]`; positives use spin_until, deadline expiries are polled on
// the TARGET receipt, and each rig clears the index-release seam FIRST so a failing
// assertion can neither leave releases failing nor leave a worker parked.
// The tombstone shapes below are produced only by the index-release test seam: production
// erase_rule is noexcept, so a release cannot fail outside these tests.
// ---------------------------------------------------------------------------
namespace {
/// SeamRig4605 (hung head `h` on key /a, 30 s deadline) plus the shared #5322 steps. The
/// seam, the drain fault point and the entry hook are cleared before the base destructor
/// opens the park and the hang.
struct TombRig5322 : SeamRig4605 {
    using RT = GuardianSparkRuntime;
    std::shared_ptr<std::atomic<int>> dispatch_entries = std::make_shared<std::atomic<int>>(0);
    ~TombRig5322() {
        rt->set_index_remove_fault_count_for_test(0);
        rt->set_drain_fault_point_for_test(0);
        rt->set_dispatch_entry_hook_for_test({});
    }
    [[nodiscard]] std::size_t depth() const { return rt->claim_queue_depth_for_test(key); }
    void attach(const std::string& rid) {
        auto res = rt->attach_rule(RT::NonWaiting{}, rid, file_spec("/a"), file_exists_rule(rid), true);
        REQUIRE(res.has_value());
        REQUIRE(res->kind == RT::ArmOutcomeKind::Accepted);
    }
    /// For an attach NOT held behind the hung head or a full pool: the arm runs on a free
    /// worker, so its claim may commit before the non-waiting attach returns (Armed, an empty
    /// receipt) or still be in flight (Accepted). Both are a fresh arm; the caller's spin_until
    /// conditions on the backend counts tell the outcomes apart from a join.
    void attach_free_pool(const std::string& rid) {
        auto res = rt->attach_rule(RT::NonWaiting{}, rid, file_spec("/a"), file_exists_rule(rid), true);
        REQUIRE(res.has_value());
        REQUIRE((res->kind == RT::ArmOutcomeKind::Accepted ||
                 res->kind == RT::ArmOutcomeKind::Armed));
    }
    /// Hung head `h`, rule `ra` queued behind it, the seam sticky, `ra` detached: ra's claim
    /// is a retained tombstone in the middle of the fifo (its release fails, so Case 0
    /// leaves it withdrawn and Queued).
    void tombstone_behind_hung_head() {
        using namespace std::chrono_literals;
        attach("h");
        REQUIRE(b->wait_entered_hang(10s));
        attach("ra");
        rt->set_index_remove_fault_count_for_test(-1);
        rt->detach_rule("ra");
        REQUIRE(depth() == 2);
        REQUIRE(rt->retained_tombstones() == 1);
    }
    /// Release the hang: `h` commits, its publish pops it and stops at the tombstone.
    /// Returns once the publish is done (the boundary every later negative assertion needs).
    void commit_head_leaving_tombstone() {
        using namespace std::chrono_literals;
        b->release_hang();
        REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }, 10s));
        REQUIRE(yuzu::test::spin_until(
            [&] { return rt->retained_tombstones() == 1 && depth() == 1; }, 10s));
    }
    /// Same, but the quiescence boundary is a CHECK: a caller whose own assertion names the
    /// defect (a tombstone that was selected for dispatch never reaches the boundary) still
    /// gets to run it.
    void commit_head_leaving_tombstone_soft() {
        using namespace std::chrono_literals;
        b->release_hang();
        REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }, 10s));
        CHECK(yuzu::test::spin_until(
            [&] { return rt->retained_tombstones() == 1 && depth() == 1; }, 10s));
    }
    /// Count the dispatcher entries (the one-shot hook is consumed by the first dispatch; a
    /// tombstone that is selected at all enters at least once).
    void count_dispatcher_entries() {
        rt->set_dispatch_entry_hook_for_test([n = dispatch_entries] { n->fetch_add(1); });
    }
};

/// ParkedPoolRig with the seam cleared first. Declared AFTER the rig so it runs first.
struct SeamOff5322 {
    GuardianSparkRuntime* rt;
    ~SeamOff5322() {
        rt->set_index_remove_fault_count_for_test(0);
        rt->set_drain_fault_point_for_test(0);
        rt->set_dispatch_entry_hook_for_test({});
    }
};

/// The pool is full, `ra` is parked on /x, `rb` queued behind it, the seam sticky and `ra`
/// detached: a retained tombstone at the head of /x with a clean follower behind it.
struct PoolTomb5322 {
    using RT = GuardianSparkRuntime;
    ParkedPoolRig rig;
    SeamOff5322 off{rig.rt.get()};
    const std::string key_x = spark_key(file_spec("/x"));
    RT::ArmReceipt receipt_b;
    explicit PoolTomb5322(RT::Config cfg = {}) : rig(cfg) {}
    void build() {
        rig.fill_pool();
        (void)rig.park_rule("ra", "/x");
        auto rb = rig.rt->attach_rule(RT::NonWaiting{}, "rb", file_spec("/x"), file_exists_rule("rb"), true);
        REQUIRE(rb.has_value());
        REQUIRE(rb->kind == RT::ArmOutcomeKind::Accepted);
        receipt_b = rb->receipt;
        REQUIRE(rig.rt->claim_queue_depth_for_test(key_x) == 2);
        rig.rt->set_index_remove_fault_count_for_test(-1);
        rig.rt->detach_rule("ra");
        REQUIRE(rig.rt->claim_queue_depth_for_test(key_x) == 2);
        REQUIRE(rig.rt->retained_tombstones() == 1);
    }
    [[nodiscard]] std::size_t depth() const { return rig.rt->claim_queue_depth_for_test(key_x); }
};
} // namespace

// #5322: the registry cross-structure invariant checker (a test-only diagnostic) as a REQUIRE
// whose failure prints the violation lines. The `ORPHANS_OK` form accepts a refcount-0 keys_
// entry that no heartbeat pass has healed yet.
#define REQUIRE_REGISTRY_INVARIANTS_5322(rtref) \
    REQUIRE((rtref).invariant_violations_for_test() == std::vector<std::string>{})
#define REQUIRE_REGISTRY_INVARIANTS_ORPHANS_OK_5322(rtref) \
    REQUIRE((rtref).invariant_violations_for_test(true) == std::vector<std::string>{})

// Guard isolation: this case does NOT isolate try_dispatch_head_locked's is_dead_claim
// guard. Its tombstone is a withdrawn one (a detach whose index release failed), and it
// asserts the backend arm count, the receipt statuses, the queue depth and
// retained_tombstones (it counts no dispatcher entries), so removing just that guard
// leaves it green: dispatch_arm_off_lock's entry guard (withdrawn / commit_exception) still
// keeps the tombstone from reaching the backend. The dispatch_entries assertion in the
// "behind a committed head" case below is what isolates the selector guard.
TEST_CASE("#5322: a tombstone head is never redispatched while the pool is exhausted",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    ParkedPoolRig rig;
    SeamOff5322 off{rig.rt.get()};
    const auto key_x = spark_key(file_spec("/x"));
    rig.fill_pool();
    (void)rig.park_rule("ra", "/x");
    rig.rt->set_index_remove_fault_count_for_test(-1);
    rig.rt->detach_rule("ra");
    REQUIRE(rig.rt->claim_queue_depth_for_test(key_x) == 1);
    REQUIRE(rig.rt->retained_tombstones() == 1);

    // A follower attaches: the attach drives the head. A tombstone must not be dispatched
    // (the full pool would stamp the CLEAN follower AdmissionRejected).
    auto rb = rig.rt->attach_rule(RT::NonWaiting{}, "rb", file_spec("/x"), file_exists_rule("rb"), true);
    REQUIRE(rb.has_value());
    REQUIRE(rb->kind == RT::ArmOutcomeKind::Accepted);
    REQUIRE(rig.status(rb->receipt) == RT::ReceiptStatus::Pending);
    CHECK(rig.rt->claim_queue_depth_for_test(key_x) == 2);
    CHECK(rig.rt->retained_tombstones() == 1);
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity);

    rig.rt->set_index_remove_fault_count_for_test(0);
    (void)rig.rt->expire_overdue_claims(); // the heartbeat pops the tombstone; rb is refilled
    CHECK(rig.rt->retained_tombstones() == 0);
    CHECK(rig.rt->claim_queue_depth_for_test(key_x) == 1); // rb alone (parked: the pool is still full)
    CHECK(rig.status(rb->receipt) == RT::ReceiptStatus::Pending);

    rig.release_gate();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.status(rb->receipt) == RT::ReceiptStatus::Committed; }, 10s));
}

// Guard isolation: this case isolates try_dispatch_head_locked's is_dead_claim guard (the
// selector) via the dispatch_entries == 0 assertion. The entry hook it counts fires at the
// top of dispatch_arm_off_lock, before that function's own entry guard, so a tombstone the
// selector wrongly picks is counted even though the entry guard would still stop it from
// arming; the arm_entries check alone could not tell the two guards apart.
TEST_CASE("#5322: a tombstone behind a committed head is not dispatched and one pass releases it",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    TombRig5322 f;
    f.tombstone_behind_hung_head();
    f.count_dispatcher_entries();
    f.commit_head_leaving_tombstone_soft();

    // Three heartbeats with the seam still failing: the tombstone is neither dispatched nor
    // released, and the backend is never asked to arm again.
    for (int i = 0; i < 3; ++i)
        (void)f.rt->expire_overdue_claims();
    REQUIRE(f.dispatch_entries->load() == 0);
    CHECK(f.b->arm_entries.load() == 1);
    CHECK(f.rt->retained_tombstones() == 1);
    CHECK(f.depth() == 1);

    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.depth() == 0);
    CHECK(f.rt->armed_key_count() == 1); // h's watcher is untouched
    CHECK(f.b->arm_entries.load() == 1);
}

TEST_CASE("#5322: a clean follower behind a stuck tombstone is refilled after the seam clears",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    PoolTomb5322 f;
    f.build();
    f.rig.rt->set_index_remove_fault_count_for_test(0);
    f.rig.release_gate();
    (void)f.rig.rt->expire_overdue_claims();
    CHECK(f.rig.rt->retained_tombstones() == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rig.status(f.receipt_b) == RT::ReceiptStatus::Committed; }, 10s));
}

TEST_CASE("#5322: a clean follower behind a stuck tombstone expires CongestionExpired never Failed",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    RT::Config cfg;
    cfg.backend_op_deadline = 50ms;
    PoolTomb5322 f{cfg};
    f.build();
    // The seam is never cleared: the follower's own deadline ends it. The poll is on the
    // TARGET receipt, never on an expiry count (the fillers expire too).
    REQUIRE(yuzu::test::spin_until(
        [&] {
            (void)f.rig.rt->expire_overdue_claims();
            return f.rig.status(f.receipt_b) == RT::ReceiptStatus::CongestionExpired;
        },
        10s));
    CHECK(f.rig.status(f.receipt_b) != RT::ReceiptStatus::Failed);
    // #5323: the abandoned follower's own release also fails under the sticky seam, so it is
    // RETAINED behind the stuck owner (it used to be erased with its mapping leaked).
    CHECK(f.rig.rt->retained_tombstones() == 2);
    CHECK(f.depth() == 2);
    f.rig.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rig.rt->expire_overdue_claims(); // one pass releases both
    CHECK(f.rig.rt->retained_tombstones() == 0);
    CHECK(f.depth() == 0);
}

TEST_CASE("#5322: redrive_parked_arms sweeps a released tombstone first and drives the follower",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    PoolTomb5322 f;
    f.build();
    f.rig.rt->set_index_remove_fault_count_for_test(0);
    f.rig.release_gate();
    f.rig.settle();
    REQUIRE(f.rig.rt->retained_tombstones() == 1);
    // NOT the heartbeat: the redrive lane alone must pop the tombstone (sweep-first) and
    // park-then-redrive the follower it exposes, in this one call.
    (void)f.rig.rt->redrive_parked_arms();
    CHECK(f.rig.rt->retained_tombstones() == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rig.status(f.receipt_b) == RT::ReceiptStatus::Committed; }, 10s));
}

TEST_CASE("#5322: a same-rule re-attach over an orphan watcher's tombstone re-arms in the same attach",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    TombRig5322 f;
    f.attach("y");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z"); // z's claim: a retained tombstone behind y
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone();

    // y goes: z's ghost mapping is the key's only one, so keys_ is an orphan watcher.
    f.rt->detach_rule("y");
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.b->disarms.load() == 0);

    // z re-attaches (no park_every: the synchronous teardown below needs none).
    const auto residue_before = f.rt->detach_sweep_left_residue();
    const auto claim_failures_before = f.rt->detach_claim_failures();
    f.attach_free_pool("z");
    CHECK(f.rt->detach_sweep_left_residue() == residue_before + 1);
    CHECK(f.rt->detach_claim_failures() == claim_failures_before + 1);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    (void)f.rt->expire_overdue_claims(); // N-3: nothing is left behind
    CHECK(f.depth() == 0);
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->armed_key_count() == 1);
}

TEST_CASE("#5322: heartbeat observability is one release attempt per tombstone per pass",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    // One erase_rule attempt per terminal tombstone per reaper pass. Other same-key events
    // each add their own attempt (an attach's sweep, sweep-before-adopt, a follower's own
    // abandonment, a publish pop, a detach's sweep, the synthesis release), so +1 per pass
    // is asserted only in this quiescent rig, after the drain's own attempts are spent.
    TombRig5322 f;
    f.tombstone_behind_hung_head();
    f.commit_head_leaving_tombstone();
    const auto base = f.rt->claim_index_release_failures();
    for (int i = 1; i <= 3; ++i) {
        (void)f.rt->expire_overdue_claims();
        CHECK(f.rt->claim_index_release_failures() == base + static_cast<std::uint64_t>(i));
    }
    CHECK(f.rt->tombstones_released_by_reaper() == 0);
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->tombstones_released_by_reaper() == 1);
}

TEST_CASE("#5322: a dispatch whose claim was withdrawn before the arm is handed back and never armed",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    ParkedPoolRig rig;
    // Shared and captured by value: the hook runs on an executor worker that may still be
    // inside wait() when a failing REQUIRE unwinds this frame.
    auto gate_sp = std::make_shared<DrainPark>();
    DrainPark& gate = *gate_sp;
    struct Cleanup {
        RT* rt;
        DrainPark* gate;
        ~Cleanup() {
            rt->set_dispatch_entry_hook_for_test({});
            gate->release();
        }
    } cleanup{rig.rt.get(), gate_sp.get()};
    const auto key_x = spark_key(file_spec("/x"));
    rig.fill_pool();
    const auto rc = rig.park_rule("r", "/x");

    // The hook runs on the worker that redrives the parked claim, after the claim is the
    // Dispatching head and before the reservation: a detach landing there withdraws it in
    // place (it is Dispatching, so Case 0 keeps it as a marker).
    rig.rt->set_dispatch_entry_hook_for_test([gate_sp, rt = rig.rt.get()] {
        gate_sp->wait();
        rt->detach_rule("r");
    });
    rig.release_gate();
    REQUIRE(yuzu::test::spin_until([&] { return gate.entered.load(); }, 10s));
    CHECK(rig.status(rc) == RT::ReceiptStatus::Pending); // the receipt, taken before the hook proceeds

    // Refill the reservation pool while the hook holds r before its reservation: four new
    // arms park inside the backend (each holds a permit once it has entered arm()), so the
    // guard runs against a FULL pool. A guard that was not the first arm of the chain would
    // fall through to the exhaustion branch and fail the key's claims.
    {
        std::lock_guard lk(rig.b->arm_park.mu);
        rig.b->arm_park.park_every = 1;
    }
    for (int i = 0; i < ParkedPoolRig::kCapacity; ++i) {
        const auto rid = "q" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(RT::NonWaiting{}, rid, file_spec("/q" + std::to_string(i)),
                                    file_exists_rule(rid), true));
    }
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.b->arm_entries.load() == 2 * ParkedPoolRig::kCapacity; }, 10s));
    const auto refused_before = rig.rt->compensation_reservation_refused();

    gate.release();
    // The pool stays full until the guard has run: the heartbeat pops r only once the guard
    // handed it back to Queued (the reaper never touches a Dispatching head). Without the
    // guard r reaches the exhaustion branch instead, which fails and erases the key.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            (void)rig.rt->expire_overdue_claims();
            return rig.rt->claim_queue_depth_for_test(key_x) == 0;
        },
        10s));
    CHECK(rig.rt->compensation_reservation_refused() == refused_before);
    CHECK(rig.status(rc) == RT::ReceiptStatus::Withdrawn);
    CHECK(rig.b->arm_entries.load() == 2 * ParkedPoolRig::kCapacity); // r never entered arm()
    rig.release_gate(); // frees the q arms; settle() then waits out the hook's thread too
    rig.settle();
    CHECK(rig.b->arm_entries.load() == 2 * ParkedPoolRig::kCapacity);
    CHECK(rig.b->disarms.load() == 0);
}

TEST_CASE("#5322: the dispatch entry guard on a stopping runtime drops the claim like begin_stop",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    ParkedPoolRig rig;
    auto gate_sp = std::make_shared<DrainPark>(); // shared + captured by value, as above
    DrainPark& gate = *gate_sp;
    struct Cleanup {
        RT* rt;
        DrainPark* gate;
        ~Cleanup() {
            rt->set_dispatch_entry_hook_for_test({});
            gate->release();
        }
    } cleanup{rig.rt.get(), gate_sp.get()};
    const auto key_x = spark_key(file_spec("/x"));
    rig.fill_pool();
    const auto rc = rig.park_rule("r", "/x");
    const auto dropped_before = rig.rt->claims_dropped_at_stop();

    // begin_stop() only requests the reader's stop (nonblocking); detach_rule has no stop
    // check. begin_stop's walk skips the claim (it is Dispatching), so the guard must drop it.
    rig.rt->set_dispatch_entry_hook_for_test([gate_sp, rt = rig.rt.get()] {
        gate_sp->wait();
        rt->begin_stop();
        rt->detach_rule("r");
    });
    rig.release_gate();
    REQUIRE(yuzu::test::spin_until([&] { return gate.entered.load(); }, 10s));
    gate.release();
    rig.settle();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.rt->claims_dropped_at_stop() == dropped_before + 1; }, 10s));
    CHECK(rig.rt->claim_queue_depth_for_test(key_x) == 0);
    CHECK(rig.status(rc) == RT::ReceiptStatus::Withdrawn); // Case 0's outcome is kept
    CHECK(rig.b->arm_entries.load() == ParkedPoolRig::kCapacity);
}

TEST_CASE("#5322: a committed Queued suffix is reaped with its tombstone in one pass",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    TombRig5322 f;
    f.attach("y");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z");
    f.attach("l");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z"); // t in the middle: [y, t, l]
    REQUIRE(f.depth() == 3);
    f.b->release_hang(); // y and l commit; the publish pops y and stops at t
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rt->retained_tombstones() == 1 && f.depth() == 2; }, 10s));

    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims(); // t AND the committed l popped, the entry erased
    CHECK(f.depth() == 0);
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.rt->rule_count() == 2);
}

TEST_CASE("#5322: begin_stop drops a retained tombstone and counts it",
          "[spark][runtime][liveness]") {
    TombRig5322 f;
    f.tombstone_behind_hung_head();
    f.commit_head_leaving_tombstone();
    const auto dropped_before = f.rt->claims_dropped_at_stop();
    const auto failures_before = f.rt->claim_index_release_failures();
    f.rt->begin_stop();
    CHECK(f.rt->claims_dropped_at_stop() == dropped_before + 1);
    CHECK(f.rt->claim_index_release_failures() == failures_before + 1); // the mapping stayed held
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.depth() == 0);
}

TEST_CASE("#5322: a reaper refill whose push throws parks the exposed head instead of leaving it undriven",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    PoolTomb5322 f;
    f.build();
    f.rig.rt->set_index_remove_fault_count_for_test(0);
    f.rig.release_gate();
    f.rig.settle(); // the pool is no longer full

    const auto parked_before = f.rig.rt->arms_parked();
    const auto failures_before = f.rig.rt->claim_drain_failures();
    f.rig.rt->set_drain_fault_point_for_test(16); // the refill collection push throws
    (void)f.rig.rt->expire_overdue_claims();
    CHECK(f.rig.rt->retained_tombstones() == 0); // the tombstone itself was popped
    CHECK(f.rig.rt->claim_queue_depth_for_test(f.key_x) == 1);
    CHECK(f.rig.status(f.receipt_b) == RT::ReceiptStatus::Pending); // rb was not dispatched
    CHECK(f.rig.b->arm_entries.load() == ParkedPoolRig::kCapacity);
    CHECK(f.rig.rt->arms_parked() == parked_before + 1); // the catch parked it
    CHECK(f.rig.rt->claim_drain_failures() == failures_before + 1);

    (void)f.rig.rt->expire_overdue_claims(); // the reaper never re-selects a clean head
    CHECK(f.rig.rt->arms_parked() == parked_before + 1);
    CHECK(f.rig.rt->claim_drain_failures() == failures_before + 1);

    (void)f.rig.rt->redrive_parked_arms();
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rig.status(f.receipt_b) == RT::ReceiptStatus::Committed; }, 10s));
}

// An attach on a COMMITTED key joins its watcher whatever the fifo holds (INV-2). Here the
// fifo holds a retained tombstone at the front; the attach used to queue behind it and be
// refilled onto the committed key, where it CommitThrew at the keys_.emplace collision.
TEST_CASE("#5322: an attach on a committed key behind a tombstone joins the watcher instead of queuing",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    f.tombstone_behind_hung_head();
    f.commit_head_leaving_tombstone();
    REQUIRE(f.b->arm_entries.load() == 1);

    // A synchronous join returns an EMPTY receipt (which reads Failed by construction), so
    // the outcome kind is the assertion, never the receipt.
    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    CHECK(w->kind == RT::ArmOutcomeKind::Armed);
    CHECK(f.rt->rule_count() == 2);
    CHECK(f.b->arms.load() == 1);
    CHECK(f.b->arm_entries.load() == 1);
    CHECK(f.depth() == 1); // the tombstone alone: w never queued

    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims(); // pops t; nothing is refilled
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.depth() == 0);
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.rt->rule_count() == 2);
    CHECK(f.b->arm_entries.load() == 1);
    CHECK(f.b->disarms.load() == 0);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

// Pins clause (1) of the committed-key invariant: the fault-2 gap leaves H committed in
// keys_ but unpublished, and a different rule attaching there joins the watcher instead of
// queuing behind H (it used to be dispatched as a second backend arm after the publish).
TEST_CASE("#5322: an attach in the commit-to-publish gap joins the committed watcher",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::seconds(30)});
    auto park = std::make_shared<DrainPark>();
    struct Cleanup {
        RT* rt;
        DrainPark* park;
        ~Cleanup() {
            rt->set_drain_fault_point_for_test(0);
            park->release();
            rt->set_drain_gap_hook_for_test({});
        }
    } cleanup{rt.get(), park.get()};
    const auto key = spark_key(file_spec("/a"));
    rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    rt->set_drain_fault_point_for_test(2);

    auto h = rt->attach_rule(RT::NonWaiting{}, "h", file_spec("/a"), file_exists_rule("h"), true);
    REQUIRE(h.has_value());
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load(); }, 10s));
    REQUIRE(rt->rule_count() == 1);
    REQUIRE(rt->claim_queue_depth_for_test(key) == 1); // H: committed, unpublished

    const auto failures_before = rt->claim_drain_failures();
    // A synchronous join returns an EMPTY receipt (Failed by construction): assert the kind.
    auto w = rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    CHECK(w->kind == RT::ArmOutcomeKind::Armed);
    CHECK(rt->rule_count() == 2);
    CHECK(rt->claim_queue_depth_for_test(key) == 1); // H alone: w never queued
    CHECK(b->arms.load() == 1);

    park->release();
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 0; }, 10s));
    CHECK(rt->receipt_status(h->receipt) == RT::ReceiptStatus::Committed);
    CHECK(rt->claim_drain_failures() == failures_before + 1); // the firewall count
    CHECK(b->arms.load() == 1);                               // no second backend arm
    CHECK(b->disarms.load() == 0);
    CHECK(rt->armed_key_count() == 1);
    CHECK(rt->rule_count() == 2);
    REQUIRE_REGISTRY_INVARIANTS_5322(*rt);
}

// A refcount-0 orphan (keys_[K] present, no rules on K, an empty claims entry) is joined by
// the next attach: no second backend arm, the watcher survives the empty entry's erasure.
TEST_CASE("#5322: an attach on an orphan watcher joins it instead of arming over it",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    f.attach("y");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z"); // z's claim: a retained tombstone behind y
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone();

    // y goes: z's ghost mapping is the key's only one, so keys_ is an orphan watcher
    // (refcount 1). The seam clears and the redrive lane (NOT the heartbeat) pops the
    // tombstone: the ->0 edge is discarded, the entry is left empty, nothing is disarmed.
    f.rt->detach_rule("y");
    REQUIRE(f.rt->armed_key_count() == 1);
    REQUIRE(f.b->disarms.load() == 0);
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->redrive_parked_arms();
    REQUIRE(f.rt->retained_tombstones() == 0);
    REQUIRE(f.depth() == 0);
    REQUIRE(f.rt->rule_count() == 0);
    REQUIRE(f.rt->armed_key_count() == 1); // the orphan

    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    CHECK(w->kind == RT::ArmOutcomeKind::Armed);
    CHECK(f.b->arms.load() == 1);
    CHECK(f.rt->rule_count() == 1);
    CHECK(f.rt->armed_key_count() == 1);

    (void)f.rt->expire_overdue_claims(); // erases the empty entry; the watcher is KEPT
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.rt->rule_count() == 1);
    CHECK(f.b->arms.load() == 1);
    CHECK(f.b->disarms.load() == 0);
    CHECK(f.rt->orphan_disarms_started() == 0); // refcount 1: not an orphan any more
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

// Lost never leaves keys_ holding the dead id. Three orders of the detach loop, then the
// refcount-0 orphan where the loop runs zero times.
TEST_CASE("#5322: Lost with the ghost detached first leaves no dead watcher and the key re-arms",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    // rules_for(K) is sorted: "a_ghost" detaches before "z_live".
    f.attach("z_live");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("a_ghost");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("a_ghost");
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone(); // no park_every: the synchronous teardown needs none
    const auto sub = f.b->armed_ids().at(0);
    const auto skipped_before = f.rt->dead_subscription_disarms_skipped();

    f.rt->on_event(SparkEvent{.key = f.key, .kind = SparkEventKind::Lost, .subscription_id = sub});
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->dead_watchers_erased_on_lost() == 0); // the detach loop erased keys_ itself
    CHECK(f.rt->dead_subscription_disarms_skipped() == skipped_before + 1);
    CHECK(f.b->disarms.load() == 0);
    CHECK(f.depth() == 0);

    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    // No kind assertion: Accepted (claim in flight) or Armed (a free-pool claim that committed
    // before the attach returned) are both a fresh arm; a JOIN of the dead watcher is told
    // apart by the backend arm count below.
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->armed_key_count() == 1; }, 10s));
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5322: Lost with the ghost detached last leaves no dead watcher and the key re-arms",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    // "z_ghost" detaches after "a_live". Never park_every here: the last-resort disarm is
    // synchronous and the test must not depend on a parked redispatch.
    f.attach("a_live");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z_ghost");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z_ghost");
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone();
    const auto sub = f.b->armed_ids().at(0);
    const auto residue_before = f.rt->detach_sweep_left_residue();
    const auto claim_failures_before = f.rt->detach_claim_failures();

    f.rt->on_event(SparkEvent{.key = f.key, .kind = SparkEventKind::Lost, .subscription_id = sub});
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->dead_watchers_erased_on_lost() == 0);
    CHECK(f.rt->detach_sweep_left_residue() == residue_before + 1);
    CHECK(f.rt->detach_claim_failures() == claim_failures_before + 1);
    // The last-resort disarm ran synchronously on the dead id (a pre-existing inefficiency).
    CHECK(f.b->disarms.load() == 1);
    CHECK(f.depth() == 1); // t stays until the next pass

    (void)f.rt->expire_overdue_claims(); // N-3: the ghost mapping is gone, so t releases
    CHECK(f.depth() == 0);
    CHECK(f.rt->retained_tombstones() == 0);

    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    // No kind assertion: Accepted (claim in flight) or Armed (a free-pool claim that committed
    // before the attach returned) are both a fresh arm; a JOIN of the dead watcher is told
    // apart by the backend arm count below.
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->armed_key_count() == 1; }, 10s));
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5322: Lost on an orphan watcher with no rules erases the dead watcher",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    f.attach("y");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z");
    REQUIRE(f.depth() == 2);
    f.commit_head_leaving_tombstone();
    f.rt->detach_rule("y");
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->redrive_parked_arms(); // refcount 0, keys_[K] present, an empty entry
    REQUIRE(f.rt->retained_tombstones() == 0);
    REQUIRE(f.rt->armed_key_count() == 1);
    REQUIRE(f.rt->rule_count() == 0);
    const auto sub = f.b->armed_ids().at(0);
    const auto skipped_before = f.rt->dead_subscription_disarms_skipped();

    f.rt->on_event(SparkEvent{.key = f.key, .kind = SparkEventKind::Lost, .subscription_id = sub});
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(f.rt->dead_watchers_erased_on_lost() == 1);
    CHECK(f.b->disarms.load() == 0); // the dead id is never disarmed
    CHECK(f.rt->dead_subscription_disarms_skipped() == skipped_before);

    // No teardown idiom comparing disarmed_ids() with armed_ids() here: the dead id is not
    // disarmed. The next attach arms anew rather than joining the dead watcher.
    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    // No kind assertion: Accepted (claim in flight) or Armed (a free-pool claim that committed
    // before the attach returned) are both a fresh arm; a JOIN of the dead watcher is told
    // apart by the backend arm count below.
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->armed_key_count() == 1; }, 10s));
    CHECK(f.rt->rule_count() == 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

// The last-on-key sweep can RELEASE the detaching rule's own owner tombstone (the seam has
// cleared since the tombstone was retained). remove_rule then finds no mapping and returns
// nullopt although the key's last rule is going: the teardown is owed iff this was the key's
// last rule, which the pre-sweep refcount says, not remove_rule's return. A live assert on the
// two agreeing used to abort the agent (SIGABRT) here. Both cases leave arm_park.park_every
// unset and assert detach_sweep_left_residue is unchanged, so neither takes the synchronous
// backend disarm of the `!claim_pushed` residue fallback.
TEST_CASE("#5322: Lost where the sweep releases the ghost's own tombstone tears the key down without aborting",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    // "z_ghost" detaches after "a_live" (rules_for(K) is sorted).
    f.attach("a_live");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z_ghost");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z_ghost");
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone();
    const auto sub = f.b->armed_ids().at(0);
    const auto residue_before = f.rt->detach_sweep_left_residue();
    const auto claim_failures_before = f.rt->detach_claim_failures();
    const auto skipped_before = f.rt->dead_subscription_disarms_skipped();

    f.rt->set_index_remove_fault_count_for_test(0); // the sweep now SUCCEEDS
    f.rt->on_event(SparkEvent{.key = f.key, .kind = SparkEventKind::Lost, .subscription_id = sub});
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(f.rt->rule_count() == 0);
    CHECK(f.rt->dead_watchers_erased_on_lost() == 0); // the detach loop erased keys_ itself
    CHECK(f.rt->detach_sweep_left_residue() == residue_before);
    CHECK(f.rt->detach_claim_failures() == claim_failures_before);
    CHECK(f.rt->dead_subscription_disarms_skipped() == skipped_before + 1);
    CHECK(f.b->disarms.load() == 0); // the dead id is never disarmed
    CHECK(f.depth() == 0);
    CHECK(f.rt->retained_tombstones() == 0);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);

    // The dead subscription is not left in keys_: a fresh attach arms anew (arms 2), it does
    // not join the dead watcher (arms would stay 1).
    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->armed_key_count() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));

    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->orphan_disarms_started() == 0); // nothing was left for the orphan pass
    CHECK(f.rt->armed_key_count() == 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5322: a same-rule re-attach where the sweep releases its own tombstone tears the key down without aborting",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    TombRig5322 f;
    f.attach("y");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z"); // z's claim: a retained tombstone behind y
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone();

    // y goes: z's ghost mapping is the key's only one, so keys_ is an orphan watcher.
    f.rt->detach_rule("y");
    REQUIRE(f.rt->armed_key_count() == 1);
    REQUIRE(f.b->disarms.load() == 0);

    f.rt->set_index_remove_fault_count_for_test(0); // z's own re-attach sweep now SUCCEEDS
    const auto residue_before = f.rt->detach_sweep_left_residue();
    const auto claim_failures_before = f.rt->detach_claim_failures();
    // No kind assertion: queued behind the teardown (Accepted) or already committed are both
    // a fresh arm; the backend counts below tell a join apart.
    auto z = f.rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "z", file_spec("/a"),
                               file_exists_rule("z"), true);
    REQUIRE(z.has_value());
    CHECK(f.rt->detach_sweep_left_residue() == residue_before);
    CHECK(f.rt->detach_claim_failures() == claim_failures_before);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->armed_key_count() == 1);
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->orphan_disarms_started() == 0);
    CHECK(f.rt->armed_key_count() == 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

// ---------------------------------------------------------------------------
// WP3 (#5322): the orphan pass. A keys_ entry whose index refcount reached 0 through a
// release nobody acted on (a reaper or redrive-lane pop of the last ghost mapping) is
// disarmed by the heartbeat's pass: a durable Disarm claim, queued in the same critical
// section that erases keys_[K].
// ---------------------------------------------------------------------------
namespace {
/// Hung head `y` and rule `z` on /a; the seam is sticky and `z` detached (a retained tombstone
/// behind `y`); `y` commits and is then detached. The key's only remaining index mapping is
/// z's ghost, so keys_[K] is an orphan WATCHER whose refcount is still 1: nothing is disarmed
/// and the tombstone is still queued. The caller decides who pops it.
void orphan_awaiting_pop_5322(TombRig5322& f) {
    using namespace std::chrono_literals;
    f.attach("y");
    REQUIRE(f.b->wait_entered_hang(10s));
    f.attach("z");
    f.rt->set_index_remove_fault_count_for_test(-1);
    f.rt->detach_rule("z");
    REQUIRE(f.depth() == 2);
    REQUIRE(f.rt->retained_tombstones() == 1);
    f.commit_head_leaving_tombstone();
    f.rt->detach_rule("y");
    REQUIRE(f.rt->armed_key_count() == 1);
    REQUIRE(f.b->disarms.load() == 0);
    REQUIRE(f.rt->orphan_disarms_started() == 0);
}

/// The redrive lane (NOT the heartbeat, whose orphan pass would disarm K) pops the tombstone:
/// the ->0 edge is discarded and the claims entry is left empty. keys_[K] is a refcount-0
/// orphan that no pass has seen yet.
void orphan_after_redrive_5322(TombRig5322& f) {
    orphan_awaiting_pop_5322(f);
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->redrive_parked_arms();
    REQUIRE(f.rt->retained_tombstones() == 0);
    REQUIRE(f.depth() == 0);
    REQUIRE(f.rt->rule_count() == 0);
    REQUIRE(f.rt->armed_key_count() == 1);
    REQUIRE(f.b->disarms.load() == 0);
}
} // namespace

TEST_CASE("#5322: an orphan watcher whose last mapping was released late is disarmed by the next pass",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    orphan_awaiting_pop_5322(f);

    // One pass: the reaper pops the tombstone (the ->0 edge, discarded), erases the empty
    // entry, and the orphan pass in the same call starts the teardown.
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(f.rt->orphan_disarms_started() == 1);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    const auto first = f.b->armed_ids();
    REQUIRE(first.size() == 1);
    CHECK(f.b->disarmed_ids() == first); // the orphan's own subscription, exactly once

    // The key re-arms anew (a claim in flight or one that already committed: both are a
    // fresh arm; a JOIN of the doomed watcher would leave arms at 1).
    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.rt->orphan_disarms_started() == 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5322: the orphan pass never disarms a key that still has a rule", "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::seconds(30)});
    for (const auto* rid : {"a", "b"}) {
        auto res = rt->attach_rule(RT::NonWaiting{}, rid, file_spec("/a"), file_exists_rule(rid), true);
        REQUIRE(res.has_value());
    }
    {
        auto res = rt->attach_rule(RT::NonWaiting{}, "c", file_spec("/b"), file_exists_rule("c"), true);
        REQUIRE(res.has_value());
    }
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 3; }, 10s));
    REQUIRE(rt->armed_key_count() == 2);

    for (int i = 0; i < 3; ++i) {
        (void)rt->expire_overdue_claims();
        (void)rt->redrive_parked_arms();
    }
    CHECK(rt->orphan_disarms_started() == 0);
    CHECK(b->disarms.load() == 0);
    CHECK(rt->armed_key_count() == 2);
    CHECK(rt->rule_count() == 3);
    rt->begin_stop();
}

// Deterministic: the attach waits for the teardown to FINISH (depth 0), so what it sees is a
// key with no keys_ entry and no claim. If the pass had left keys_[K] behind, the attach
// would join the doomed watcher instead of arming a new one.
TEST_CASE("#5322: an attach after the orphan teardown arms a fresh watcher and does not join the doomed one",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    TombRig5322 f;
    orphan_awaiting_pop_5322(f);
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims();
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    REQUIRE(f.rt->armed_key_count() == 0);

    auto w = f.rt->attach_rule(RT::NonWaiting{}, "w", file_spec("/a"), file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    // A free pool may commit the claim before attach_rule returns (Armed, an empty receipt);
    // only a queued claim carries a receipt to wait on.
    if (w->kind == RT::ArmOutcomeKind::Accepted)
        REQUIRE(yuzu::test::spin_until(
            [&] { return f.rt->receipt_status(w->receipt) == RT::ReceiptStatus::Committed; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.b->armed_ids().size() == 2; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    CHECK(f.rt->armed_key_count() == 1);
    // Identity, not counts: the doomed subscription is the one that was disarmed, and the new
    // watcher's subscription was never disarmed.
    const auto armed = f.b->armed_ids();
    CHECK(f.b->disarmed_ids() == std::vector<std::uint64_t>{armed.at(0)});
    CHECK(f.b->disarms.load() == 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5322: a throw building one orphan's Disarm leaves keys_ owning the watcher and the next pass retries",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    TombRig5322 f;
    orphan_after_redrive_5322(f);

    const auto failures_before = f.rt->claim_drain_failures();
    f.rt->set_drain_fault_point_for_test(13); // the Disarm build throws, inside the per-orphan try
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->claim_drain_failures() == failures_before + 1);
    CHECK(f.rt->armed_key_count() == 1); // keys_ still owns the watcher
    CHECK(f.depth() == 0);               // no claim, no empty entry
    // The unhealed orphan is exactly what the checker reports, and exactly what it accepts when
    // told an orphan is expected here.
    CHECK(f.rt->invariant_violations_for_test().size() == 1);
    REQUIRE_REGISTRY_INVARIANTS_ORPHANS_OK_5322(*f.rt);
    CHECK(f.rt->orphan_disarms_started() == 0);
    CHECK(f.b->disarms.load() == 0);

    (void)f.rt->expire_overdue_claims(); // the point is consumed: the retry disarms
    CHECK(f.rt->armed_key_count() == 0);
    CHECK(f.rt->orphan_disarms_started() == 1);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    CHECK(f.rt->claim_drain_failures() == failures_before + 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5322: a throw in the orphan pass's off-lock collection push leaves the Disarm durable and redriven",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    TombRig5322 f;
    orphan_after_redrive_5322(f);

    const auto failures_before = f.rt->claim_drain_failures();
    f.rt->set_drain_fault_point_for_test(14); // after the Disarm is durable and keys_ erased
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->claim_drain_failures() == failures_before + 1);
    CHECK(f.rt->armed_key_count() == 0); // keys_ erased in the same critical section as the push
    CHECK(f.depth() == 1);               // the Disarm, durable in claims_
    CHECK(f.rt->orphan_disarms_started() == 1);
    CHECK(f.b->disarms.load() == 0);     // never submitted: the collection push threw
    CHECK(f.rt->rule_count() == 0);

    (void)f.rt->redrive_retained_disarms(); // the lane drives it
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    const auto armed = f.b->armed_ids();
    REQUIRE(armed.size() == 1);
    CHECK(f.b->disarmed_ids() == armed);
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

// The throw is at the TOP of the orphan pass, outside the per-orphan try (point 13 cannot show
// this: it is contained per orphan). The reaper's refill in the same call was already flipped
// to Dispatching; if the throw unwound expire_overdue_claims it would never get a worker.
TEST_CASE("#5322: a throw in the orphan pass itself does not strand the reaper's refill",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    PoolTomb5322 f{RT::Config{.backend_op_deadline = std::chrono::seconds(30)}};
    auto& rt = *f.rig.rt;
    const auto key_j = spark_key(file_spec("/j"));

    // An orphan watcher on /j, built before the pool is filled.
    f.rig.b->hang_next_arm.store(true);
    {
        auto jy = rt.attach_rule(RT::NonWaiting{}, "jy", file_spec("/j"), file_exists_rule("jy"), true);
        REQUIRE(jy.has_value());
        REQUIRE(jy->kind == RT::ArmOutcomeKind::Accepted);
    }
    REQUIRE(f.rig.b->wait_entered_hang(10s));
    {
        auto jz = rt.attach_rule(RT::NonWaiting{}, "jz", file_spec("/j"), file_exists_rule("jz"), true);
        REQUIRE(jz.has_value());
        REQUIRE(jz->kind == RT::ArmOutcomeKind::Accepted);
    }
    rt.set_index_remove_fault_count_for_test(-1);
    rt.detach_rule("jz");
    REQUIRE(rt.claim_queue_depth_for_test(key_j) == 2);
    REQUIRE(rt.retained_tombstones() == 1);
    f.rig.b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt.rule_count() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt.retained_tombstones() == 1 && rt.claim_queue_depth_for_test(key_j) == 1; }, 10s));
    rt.detach_rule("jy");
    rt.set_index_remove_fault_count_for_test(0);
    (void)rt.redrive_parked_arms();
    REQUIRE(rt.retained_tombstones() == 0);
    REQUIRE(rt.claim_queue_depth_for_test(key_j) == 0);
    REQUIRE(rt.rule_count() == 0);
    REQUIRE(rt.armed_key_count() == 1); // J: refcount 0, no claim
    f.rig.settle();                     // the workers are done: the pool can now be filled

    // T2a's state on /x: ra a retained tombstone at the head, rb clean behind it.
    f.build();
    rt.set_index_remove_fault_count_for_test(0);
    f.rig.release_gate();

    const auto failures_before = rt.claim_drain_failures();
    rt.set_drain_fault_point_for_test(15); // the walk throws before touching J
    CHECK_NOTHROW((void)rt.expire_overdue_claims()); // contained: the refill still gets its worker
    CHECK(rt.claim_drain_failures() == failures_before + 1);
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rig.status(f.receipt_b) == RT::ReceiptStatus::Committed; }, 10s));
    f.rig.settle();
    // J, the four fillers and /x. J is untouched by the faulted pass.
    REQUIRE(yuzu::test::spin_until([&] { return rt.armed_key_count() == 6; }, 10s));
    CHECK(rt.orphan_disarms_started() == 0);
    CHECK(f.rig.b->disarms.load() == 0);

    (void)rt.expire_overdue_claims(); // the next pass disarms J
    CHECK(rt.orphan_disarms_started() == 1);
    REQUIRE(yuzu::test::spin_until([&] { return f.rig.b->disarms.load() == 1; }, 10s));
    CHECK(rt.armed_key_count() == 5);
    REQUIRE_REGISTRY_INVARIANTS_5322(rt);
}

// begin_stop owns the shutdown path: an orphan pass after it starts no teardown (a queued
// Disarm would be dropped by the stopped runtime anyway), and nothing here relies on the
// runtime being usable after stop.
TEST_CASE("#5322: the orphan pass is inert once the runtime is stopping",
          "[spark][runtime][liveness]") {
    TombRig5322 f;
    orphan_after_redrive_5322(f);
    f.rt->begin_stop();
    const auto armed_before = f.rt->armed_key_count();
    const auto disarms_before = f.b->disarms.load();
    REQUIRE(armed_before == 1); // the orphan watcher is still in keys_

    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->orphan_disarms_started() == 0);
    CHECK(f.depth() == 0); // no Disarm claim was queued
    CHECK(f.rt->armed_key_count() == armed_before);
    CHECK(f.b->disarms.load() == disarms_before);
}

// ---------------------------------------------------------------------------
// #5323 WP4: abandon_claim_locked's Queued branch retains the claim when its index release
// fails, instead of erasing it with the mapping still held (a ghost (key, rule) entry whose
// refcount never reaches zero, so the key never disarms).
// ---------------------------------------------------------------------------
namespace {
/// A hung head on /a with a SHORT claim deadline. The destructor clears the index-release
/// seam FIRST, then opens the park and the hang, then stops.
struct Abandon5323Rig {
    using RT = GuardianSparkRuntime;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<RT> rt;
    const std::string key = spark_key(file_spec("/a"));
    Abandon5323Rig() {
        b->hang_next_arm.store(true);
        rt = make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::milliseconds(50)});
    }
    ~Abandon5323Rig() {
        rt->set_index_remove_fault_count_for_test(0);
        b->arm_park.open();
        b->release_hang();
        rt->begin_stop();
    }
    [[nodiscard]] std::size_t depth() const { return rt->claim_queue_depth_for_test(key); }
    [[nodiscard]] RT::ArmReceipt attach_queued(const std::string& rid) {
        auto res = rt->attach_rule(RT::NonWaiting{}, rid, file_spec("/a"), file_exists_rule(rid), true);
        REQUIRE(res.has_value());
        REQUIRE(res->kind == RT::ArmOutcomeKind::Accepted); // queued behind the hung head
        return res->receipt;
    }
};
} // namespace

TEST_CASE("#5323: an abandoned Queued claim whose index release fails is retained and the key still disarms",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    Abandon5323Rig f;
    const auto rch = f.attach_queued("H");
    REQUIRE(f.b->wait_entered_hang(10s));
    const auto rc2 = f.attach_queued("r2");
    f.rt->set_index_remove_fault_count_for_test(-1);

    // The hung head and r2 both pass their 50 ms deadline; poll the TARGET receipt.
    const auto timeouts_before = f.rt->backend_op_timeouts();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            (void)f.rt->expire_overdue_claims();
            return f.rt->receipt_status(rc2) == RT::ReceiptStatus::CongestionExpired;
        },
        10s));
    CHECK(f.rt->receipt_status(rch) == RT::ReceiptStatus::Wedged);
    // r2's release failed: it stays in the fifo as a withdrawn tombstone behind H.
    CHECK(f.rt->retained_tombstones() == 1);
    CHECK(f.depth() == 2);
    // Counted once per abandonment: H (wedged) and r2.
    CHECK(f.rt->backend_op_timeouts() == timeouts_before + 2);

    // Reaper retries (which fail under the seam) are counted elsewhere, never here.
    const auto timeouts_after = f.rt->backend_op_timeouts();
    (void)f.rt->expire_overdue_claims();
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->backend_op_timeouts() == timeouts_after);
    CHECK(f.rt->retained_tombstones() == 1);

    // H's late success takes the wedge path and commits; r2's tombstone is still held.
    f.b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rt->retained_tombstones() == 1 && f.depth() == 1; }, 10s));

    // Seam clears: one pass releases r2's mapping and pops it.
    f.rt->set_index_remove_fault_count_for_test(0);
    (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->retained_tombstones() == 0);
    CHECK(f.depth() == 0);
    CHECK(f.rt->armed_key_count() == 1);

    // H was the last rule on the key and r2's mapping is gone: detaching H disarms it.
    f.rt->detach_rule("H");
    CHECK(f.rt->armed_key_count() == 0);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->disarms.load() == 1; }, 10s));

    // The key arms afresh.
    (void)f.rt->attach_rule(RT::NonWaiting{}, "r3", file_spec("/a"), file_exists_rule("r3"), true);
    REQUIRE(yuzu::test::spin_until([&] { return f.b->arms.load() == 2; }, 10s));
}

TEST_CASE("#5322: a blocking waiter is woken by the pass that reaper-synthesizes its outcome",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    // A LONG deadline: a missed notify leaves the waiter asleep far past the 2 s bound
    // below, so the failure is unambiguous (the waiter is never woken by its own deadline).
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 30s});
    const auto key = spark_key(file_spec("/a"));

    // The up-4 double-fault construction (see the "up-4 (#4221)" case above), but with the
    // BLOCKING attach_rule overload on its own thread: fault point 1 fails the initial
    // staging, the gap hook re-arms fault point 7 so the firewall loop throws after
    // release_claim_index_locked failed (index_remove_fault) and marked the claim
    // withdrawn+Queued, before its outcome is written. The waiter's claim is that residue.
    std::atomic<bool> hook_fired{false};
    rt->set_index_remove_fault_for_test(true);
    rt->set_drain_fault_point_for_test(1);
    rt->set_drain_gap_hook_for_test([&] {
        rt->set_drain_fault_point_for_test(7);
        hook_fired.store(true, std::memory_order_release);
    });

    std::atomic<bool> waiter_done{false};
    std::optional<std::expected<std::uint64_t, std::string>> waiter_result;
    std::thread waiter([&] {
        waiter_result = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        waiter_done.store(true, std::memory_order_release);
    });
    // On EVERY exit path (a RED run included): stop the runtime so a still-blocked waiter
    // returns "stopping" instead of sleeping out its 30 s deadline, then join it.
    yuzu::test::ScopeExit cleanup{[&] {
        rt->set_drain_gap_hook_for_test({});
        rt->begin_stop();
        if (waiter.joinable())
            waiter.join();
    }};

    REQUIRE(yuzu::test::spin_until([&] { return hook_fired.load(std::memory_order_acquire); },
                                   10s));
    // The compensating disarm has run and, once finalize_arm_compensation has returned
    // (compensation_finished), the residue is in place:
    // one Queued claim, no outcome, so the waiter is still blocked.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, 10s));
    await_double_fault_residue(*rt); // finalize has returned: Queued, compensation_finished
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 1; }, 10s));
    REQUIRE_FALSE(waiter_done.load(std::memory_order_acquire));

    // This pass expires nothing (the claim is not overdue) and refills nothing: the ONLY
    // thing it does is reap the residue and write its fallback outcome. The waiter must be
    // woken by it, not at its own 30 s deadline.
    CHECK(rt->expire_overdue_claims() == 0);
    CHECK(rt->claim_queue_depth_for_test(key) == 0);
    REQUIRE(yuzu::test::spin_until([&] { return waiter_done.load(std::memory_order_acquire); },
                                   2s));
    waiter.join();
    REQUIRE(waiter_result.has_value());
    REQUIRE_FALSE(waiter_result->has_value());
    CHECK(waiter_result->error() == "arm drain failed");
}

TEST_CASE("#5322: a blocking waiter is woken by a synthesizing pass even when the reaper's own release fails",
          "[spark][runtime][liveness]") {
    using namespace std::chrono_literals;
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    // A LONG deadline: a missed notify leaves the waiter asleep far past the 2 s bound
    // below, so the failure is unambiguous (the waiter is never woken by its own deadline).
    auto rt = make_rt(r, b, RT::Config{.backend_op_deadline = 30s});
    const auto key = spark_key(file_spec("/a"));

    // The up-4 double-fault construction (see the "up-4 (#4221)" case above), but with the
    // BLOCKING attach_rule overload on its own thread: fault point 1 fails the initial
    // staging, the gap hook re-arms fault point 7 so the firewall loop throws after
    // release_claim_index_locked failed (index_remove_fault) and marked the claim
    // withdrawn+Queued, before its outcome is written. The waiter's claim is that residue.
    std::atomic<bool> hook_fired{false};
    rt->set_index_remove_fault_count_for_test(-1); // sticky: the reaper's releases fail too
    rt->set_drain_fault_point_for_test(1);
    rt->set_drain_gap_hook_for_test([&] {
        rt->set_drain_fault_point_for_test(7);
        hook_fired.store(true, std::memory_order_release);
    });

    std::atomic<bool> waiter_done{false};
    std::optional<std::expected<std::uint64_t, std::string>> waiter_result;
    std::thread waiter([&] {
        waiter_result = rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        waiter_done.store(true, std::memory_order_release);
    });
    // On EVERY exit path (a RED run included): stop the runtime so a still-blocked waiter
    // returns "stopping" instead of sleeping out its 30 s deadline, then join it.
    yuzu::test::ScopeExit cleanup{[&] {
        rt->set_index_remove_fault_count_for_test(0);
        rt->set_drain_gap_hook_for_test({});
        rt->begin_stop();
        if (waiter.joinable())
            waiter.join();
    }};

    REQUIRE(yuzu::test::spin_until([&] { return hook_fired.load(std::memory_order_acquire); },
                                   10s));
    // The compensating disarm has run and, once finalize_arm_compensation has returned
    // (compensation_finished), the residue is in place:
    // one Queued claim, no outcome, so the waiter is still blocked.
    REQUIRE(yuzu::test::spin_until([&] { return b->disarms.load() == 1; }, 10s));
    await_double_fault_residue(*rt); // finalize has returned: Queued, compensation_finished
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key) == 1; }, 10s));
    REQUIRE_FALSE(waiter_done.load(std::memory_order_acquire));

    // The seam stays sticky through the pass, so the reaper's own release of the residue fails
    // AFTER it synthesized the outcome: the tombstone is kept (the depth check below). The pass must
    // still wake the waiter (its outcome is now written), not leave it asleep to its 30 s
    // deadline: no later pass would wake it either, since each reaps 0.
    const auto release_failures_before = rt->claim_index_release_failures();
    CHECK(rt->expire_overdue_claims() == 0);
    CHECK(rt->claim_index_release_failures() == release_failures_before + 2); // synthesis + loop
    CHECK(rt->claim_queue_depth_for_test(key) == 1); // retained: the release failed
    REQUIRE(yuzu::test::spin_until([&] { return waiter_done.load(std::memory_order_acquire); },
                                   2s));
    waiter.join();
    REQUIRE(waiter_result.has_value());
    REQUIRE_FALSE(waiter_result->has_value());
    CHECK(waiter_result->error() == "arm drain failed");
}

// An inline-type key (Startup here) is torn down by a synchronous backend disarm inside the
// detach, the only teardown call that has no deferred claim. A throw from it must not skip
// the keys_ erase: the rule and its index mapping are already gone, so a surviving refcount-0
// keys_ entry would be JOINED by the next attach on that key (a stale watcher, no new arm).
TEST_CASE("#5322: a throwing inline disarm in the last detach is contained and the key is erased",
          "[spark][runtime][liveness]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const SparkSpec spec{SparkType::Startup, StartupSparkParams{}};

    REQUIRE(rt->attach_rule("r1", spec, file_exists_rule("r1"), true));
    REQUIRE(b->arms.load() == 1);
    REQUIRE(rt->armed_key_count() == 1);

    b->throw_next_disarm = true;
    CHECK_NOTHROW(rt->detach_rule("r1"));
    CHECK(b->disarm_entries.load() == 1); // the disarm was attempted, and it threw
    CHECK_FALSE(b->throw_next_disarm.load());
    CHECK(rt->detach_post_commit_failures() == 1); // the contained throw is counted
    CHECK(rt->rule_count() == 0);
    CHECK(rt->armed_key_count() == 0); // the keys_ entry is gone, not left at refcount 0
    REQUIRE_REGISTRY_INVARIANTS_5322(*rt);

    // A fresh attach on the same key arms anew; it does not join a stale watcher.
    REQUIRE(rt->attach_rule("r2", spec, file_exists_rule("r2"), true));
    CHECK(b->arms.load() == 2);
    CHECK(rt->armed_key_count() == 1);
    REQUIRE_REGISTRY_INVARIANTS_5322(*rt);
}

// ---------------------------------------------------------------------------
// #5403: a Disarm that stays pending (a hung backend disarm, a retained one, a quota-held
// one) blocks its key; an ADMITTED hung call also holds its class quota slot and, if the hang
// is inside the mechanism, the engine's per-type lock (a retained Queued Disarm holds only
// its key). The runtime never releases, pops or force-cancels it; it
// reports the age of the oldest pending Disarm (oldest_pending_disarm_age) and counts, once
// per claim, a Disarm pending past kDisarmPendingObserveThreshold (disarm_deadline_elapsed).
// "Pending too long" is the claim: an old Queued Disarm is not evidence the backend hung.
// Every case takes a synthetic `now` (created_at is the real steady_clock, so now + X is at
// least X old) - nothing here sleeps to age a claim. The backend deadline is 120 s so a
// synthetic now of +31 s does not also expire an Arm queued behind the Disarm (cases that
// want the Arm expired pass +121 s).
// ---------------------------------------------------------------------------
namespace {
using namespace std::chrono_literals;
/// One File key /a armed by "r1". Cleanup (declared in the body, so it runs before rt and b
/// are destroyed) releases every park and hang, stops the runtime and waits for the detached
/// workers, so a failing REQUIRE cannot leave a worker parked.
struct HungDisarmRig5403 {
    using RT = GuardianSparkRuntime;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<RT> rt;
    const std::string key = spark_key(file_spec("/a"));
    HungDisarmRig5403()
        : rt(make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::seconds(120)})) {
        REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    }
    ~HungDisarmRig5403() {
        b->release_disarm_hang();
        b->disarm_park.open();
        b->arm_park.open();
        rt->begin_stop();
        // Event-polled, sanitizer-scaled wait (the hangs and parks above are already released
        // and the runtime is stopped, so the workers can only be on their way out).
        (void)yuzu::test::spin_until([&] { return rt->active_backend_op_workers() == 0; }, 10s);
    }
    /// Park the next backend disarm, detach r1 (its Disarm claim is admitted and then hangs
    /// inside backend->disarm), and wait until the worker is really inside the hang.
    void hang_disarm_of_r1() {
        b->hang_next_disarm.store(true);
        rt->detach_rule("r1");
        REQUIRE(b->wait_entered_disarm_hang(10s));
    }
    /// A non-waiting same-key attach: it queues its Arm BEHIND the Disarm head.
    RT::ArmReceipt attach_behind(const std::string& rid) {
        auto res = rt->attach_rule(RT::NonWaiting{}, rid, file_spec("/a"), file_exists_rule(rid), true);
        REQUIRE(res.has_value());
        REQUIRE(res->kind == RT::ArmOutcomeKind::Accepted);
        return res->receipt;
    }
    [[nodiscard]] std::size_t depth() const { return rt->claim_queue_depth_for_test(key); }
    [[nodiscard]] static clk::time_point later(std::chrono::seconds s) { return clk::now() + s; }
};
} // namespace

TEST_CASE("#5403: a Disarm hung inside the backend is aged by oldest_pending_disarm_age, an Arm "
          "queued behind it stays Queued, and release commits the Arm and empties the gauge",
          "[spark][runtime][liveness][5403]") {
    using RT = GuardianSparkRuntime;
    HungDisarmRig5403 f;
    CHECK_FALSE(f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1000s)).has_value());
    const int arm_base = f.b->arm_entries.load();
    const int disarm_base = f.b->disarm_entries.load();

    f.hang_disarm_of_r1();
    CHECK(f.b->disarm_entries.load() == disarm_base + 1);
    const auto rc = f.attach_behind("r2");
    CHECK(f.depth() == 2);
    CHECK(f.rt->receipt_status(rc) == RT::ReceiptStatus::Pending);
    // The backend ENTRY counts, not `arms` (which only counts calls past the gates): the
    // Arm must not have entered the backend while the Disarm is still inside it.
    CHECK(f.b->arm_entries.load() == arm_base);
    CHECK(f.b->disarm_entries.load() == disarm_base + 1);

    const auto age = f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(31s));
    REQUIRE(age.has_value());
    CHECK(*age >= 31s);
    CHECK(*age > 0s);

    // The observation past the threshold changes nothing but a counter (M5: a pop on timeout
    // would dispatch the queued Arm into the backend while the Disarm is still inside it).
    (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(31s));
    CHECK(f.rt->disarm_deadline_elapsed() == 1);
    CHECK(f.depth() == 2);
    CHECK(f.rt->receipt_status(rc) == RT::ReceiptStatus::Pending);
    CHECK(f.b->arm_entries.load() == arm_base);
    CHECK(f.rt->disarm_retained() == 0);
    CHECK(f.rt->claims_dropped_at_stop() == 0);
    CHECK(f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(32s)).has_value());

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return f.rt->receipt_status(rc) == RT::ReceiptStatus::Committed; }, 10s));
    CHECK(f.b->arm_entries.load() == arm_base + 1);
    REQUIRE(yuzu::test::spin_until(
        [&] { return !f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1000s)).has_value(); },
        10s));
    CHECK(f.rt->disarm_deadline_elapsed() == 1); // monotonic: the completion does not undo it
}

TEST_CASE("#5403: an orphan Disarm that hangs is started once, stays the only Disarm in its key's "
          "fifo across repeated passes, and ages",
          "[spark][runtime][liveness][5403]") {
    TombRig5322 f;
    struct DisarmRelease {
        FakeBackend* backend;
        ~DisarmRelease() { backend->release_disarm_hang(); }
    } release{f.b.get()}; // declared after the rig: runs first
    orphan_after_redrive_5322(f);
    const int disarm_base = f.b->disarm_entries.load();
    f.b->hang_next_disarm.store(true);

    (void)f.rt->expire_overdue_claims(); // the orphan pass builds and submits the Disarm
    REQUIRE(f.b->wait_entered_disarm_hang(10s));
    for (int i = 0; i < 50; ++i)
        (void)f.rt->expire_overdue_claims();
    CHECK(f.rt->orphan_disarms_started() == 1);
    CHECK(f.depth() == 1); // exactly one Disarm, no duplicate and no Arm
    CHECK(f.b->disarm_entries.load() == disarm_base + 1);
    CHECK(f.rt->armed_key_count() == 0); // keys_ erased in the same section that queued it

    const auto a10 = f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(10s));
    const auto a20 = f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(20s));
    REQUIRE(a10.has_value());
    REQUIRE(a20.has_value());
    CHECK(*a20 > *a10);

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    CHECK_FALSE(f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1000s)).has_value());
    CHECK(f.rt->orphan_disarms_started() == 1);
    // The key is free again: a new rule arms a fresh watcher.
    auto w = f.rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "w", file_spec("/a"),
                               file_exists_rule("w"), true);
    REQUIRE(w.has_value());
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, 10s));
    REQUIRE_REGISTRY_INVARIANTS_5322(*f.rt);
}

TEST_CASE("#5403: Disarms holding their class quota are reflected in the gauge while a different "
          "key's Arm is parked, and finish when the quota frees",
          "[spark][runtime][liveness][5403]") {
    using RT = GuardianSparkRuntime;
    ParkedPoolRig rig;
    constexpr int kQuota = 4; // File class: Config{}.file_quota
    for (int i = 0; i < kQuota; ++i) {
        const auto rid = "r" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(rid, file_spec("/k" + std::to_string(i)), file_exists_rule(rid), true));
    }
    struct GateCleanup {
        FakeBackend* backend;
        ~GateCleanup() { backend->disarm_park.open(); }
    } gate_cleanup{rig.b.get()};
    CHECK_FALSE(rig.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1s)).has_value());
    rig.b->disarm_park.park_every = 1; // every disarm parks, holding its File-class quota
    for (int i = 0; i < kQuota; ++i)
        rig.rt->detach_rule("r" + std::to_string(i));
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == kQuota; }));

    const auto rc = rig.park_rule("r9", "/k9");
    CHECK(rig.rt->arms_parked() == 1);
    const auto age = rig.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1s));
    REQUIRE(age.has_value());
    CHECK(*age >= 1s);
    CHECK(*age > 0s);

    {
        std::lock_guard lk(rig.b->disarm_park.mu);
        rig.b->disarm_park.park_every = 0;
    }
    rig.b->disarm_park.pulse();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.status(rc) == RT::ReceiptStatus::Committed; }));
    REQUIRE(yuzu::test::spin_until([&] {
        return !rig.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1000s)).has_value();
    }));
    CHECK(rig.rt->arms_parked() == 0);
}

TEST_CASE("#5403: a retained Queued Disarm ages from its creation, not from its last retention",
          "[spark][runtime][liveness][5403]") {
    HungDisarmRig5403 f;
    f.rt->set_io_executor_fail_launch_for_test(true); // LaunchFailed at admission
    struct SeamOff {
        GuardianSparkRuntime* rt;
        ~SeamOff() { rt->set_io_executor_fail_launch_for_test(false); }
    } seam_off{f.rt.get()};
    f.rt->detach_rule("r1");
    REQUIRE(f.rt->disarm_retained() == 1);
    REQUIRE(f.depth() == 1);
    REQUIRE(f.b->disarm_entries.load() == 0); // never reached the backend

    // A fixed synthetic now: the age moves only if created_at does.
    const auto now_fixed = HungDisarmRig5403::later(100s);
    const auto a1 = f.rt->oldest_pending_disarm_age(now_fixed);
    REQUIRE(a1.has_value());
    CHECK(*a1 > 100s);

    // Another refusal on the SAME claim (a re-retention, admission_rejections 2) must not
    // restart its clock.
    CHECK(f.rt->redrive_retained_disarms() == 1);
    REQUIRE(f.rt->disarm_retained() == 1);
    REQUIRE(f.depth() == 1);
    const auto a2 = f.rt->oldest_pending_disarm_age(now_fixed);
    REQUIRE(a2.has_value());
    CHECK(*a2 == *a1);

    // A retained Queued claim is pending too: a pass past the threshold counts it.
    (void)f.rt->expire_overdue_claims_at_for_test(now_fixed);
    CHECK(f.rt->disarm_deadline_elapsed() == 1);

    f.rt->set_io_executor_fail_launch_for_test(false);
    CHECK(f.rt->redrive_retained_disarms() == 1);
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    CHECK_FALSE(f.rt->oldest_pending_disarm_age(now_fixed).has_value());
}

TEST_CASE("#5403: the deadline observation is counted once per claim and releases nothing "
          "(Dispatched-hung and retained-Queued)",
          "[spark][runtime][liveness][5403]") {
    using RT = GuardianSparkRuntime;
    SECTION("a Dispatched Disarm hung in the backend") {
        HungDisarmRig5403 f;
        const int arm_base = f.b->arm_entries.load();
        f.hang_disarm_of_r1();
        const auto rc = f.attach_behind("r2");
        const int disarm_entries = f.b->disarm_entries.load();
        // Below the threshold: nothing is observed. 20 s, not 29 s: a real-clock margin of
        // several seconds, so a loaded runner cannot push created_at past the 30 s line.
        (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(20s));
        CHECK(f.rt->disarm_deadline_elapsed() == 0);
        for (int i = 0; i < 25; ++i) {
            (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(31s + std::chrono::seconds(i)));
            REQUIRE(f.rt->disarm_deadline_elapsed() == 1);
            REQUIRE(f.depth() == 2);
            REQUIRE(f.rt->receipt_status(rc) == RT::ReceiptStatus::Pending);
            REQUIRE(f.b->arm_entries.load() == arm_base);
            REQUIRE(f.b->disarm_entries.load() == disarm_entries);
            REQUIRE(f.rt->active_backend_op_workers() >= 1); // the hung worker is untouched
        }
        f.b->release_disarm_hang();
        REQUIRE(yuzu::test::spin_until(
            [&] { return f.rt->receipt_status(rc) == RT::ReceiptStatus::Committed; }, 10s));
        CHECK(f.rt->disarm_deadline_elapsed() == 1);
    }
    SECTION("a retained Queued Disarm") {
        HungDisarmRig5403 f;
        f.rt->set_io_executor_fail_launch_for_test(true);
        struct SeamOff {
            GuardianSparkRuntime* rt;
            ~SeamOff() { rt->set_io_executor_fail_launch_for_test(false); }
        } seam_off{f.rt.get()};
        f.rt->detach_rule("r1");
        REQUIRE(f.rt->disarm_retained() == 1);
        for (int i = 0; i < 25; ++i) {
            (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(31s + std::chrono::seconds(i)));
            REQUIRE(f.rt->disarm_deadline_elapsed() == 1);
            REQUIRE(f.depth() == 1);
            REQUIRE(f.rt->disarm_retained() == 1);
            REQUIRE(f.b->disarm_entries.load() == 0);
        }
    }
    SECTION("two claims on two keys are each counted once") {
        HungDisarmRig5403 f;
        REQUIRE(f.rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true));
        f.rt->set_io_executor_fail_launch_for_test(true);
        struct SeamOff {
            GuardianSparkRuntime* rt;
            ~SeamOff() { rt->set_io_executor_fail_launch_for_test(false); }
        } seam_off{f.rt.get()};
        f.rt->detach_rule("r1");
        f.rt->detach_rule("r2");
        REQUIRE(f.rt->disarm_retained() == 2);
        for (int i = 0; i < 5; ++i)
            (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(31s));
        CHECK(f.rt->disarm_deadline_elapsed() == 2);
    }
}

TEST_CASE("#5403: begin_stop with a hung Dispatched Disarm drops only the Queued claims, keeps "
          "the worker counted, and the gauge still reads",
          "[spark][runtime][liveness][5403]") {
    using RT = GuardianSparkRuntime;
    HungDisarmRig5403 f;
    REQUIRE(f.rt->attach_rule("r3", file_spec("/b"), file_exists_rule("r3"), true));
    // /b: a retained Queued Disarm (admission refused once).
    f.rt->set_io_executor_fail_launch_for_test(true);
    f.rt->detach_rule("r3");
    f.rt->set_io_executor_fail_launch_for_test(false);
    REQUIRE(f.rt->disarm_retained() == 1);
    // /a: the Dispatched Disarm hangs, an Arm queues behind it.
    f.hang_disarm_of_r1();
    const auto rc = f.attach_behind("r2");
    REQUIRE(f.depth() == 2);
    const auto dropped_before = f.rt->claims_dropped_at_stop();

    f.rt->begin_stop();
    CHECK(f.rt->claims_dropped_at_stop() == dropped_before + 2); // /b's Disarm and /a's Arm
    CHECK(f.rt->receipt_status(rc) == RT::ReceiptStatus::Stopped);
    CHECK(f.rt->active_backend_op_workers() > 0); // the hung worker stays counted (F3)
    CHECK(f.depth() == 1);                        // only the Dispatched head remains
    std::optional<std::chrono::steady_clock::duration> age;
    CHECK_NOTHROW(age = f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(31s)));
    REQUIRE(age.has_value());
    CHECK(*age >= 31s);
    CHECK_NOTHROW((void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(31s)));

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->active_backend_op_workers() == 0; }, 10s));
    CHECK_FALSE(f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(1000s)).has_value());
}

TEST_CASE("#5403: single-rule serialized retries behind a hung Disarm keep the key's fifo bounded "
          "and every expired Arm is CongestionExpired",
          "[spark][runtime][liveness][5403]") {
    using RT = GuardianSparkRuntime;
    HungDisarmRig5403 f;
    const int arm_base = f.b->arm_entries.load();
    f.hang_disarm_of_r1();
    for (int i = 0; i < 12; ++i) {
        const auto rc = f.attach_behind("r2"); // the same rule, retried
        REQUIRE(f.depth() == 2);               // the head plus this cycle's one Arm
        // Past the 120 s backend deadline: the Arm is abandoned (the existing Arm expiry),
        // the Disarm head is untouched.
        (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(121s));
        REQUIRE(f.rt->receipt_status(rc) == RT::ReceiptStatus::CongestionExpired);
        REQUIRE(f.depth() == 1);
        REQUIRE(f.b->arm_entries.load() == arm_base);
    }
    CHECK(f.rt->disarm_deadline_elapsed() == 1); // one claim, however many passes and retries
    CHECK(f.rt->oldest_pending_disarm_age(HungDisarmRig5403::later(121s)).has_value());

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.depth() == 0; }, 10s));
    // Recovery: the key accepts a fresh arm once the hung call returned.
    REQUIRE(f.rt->attach_rule("r2", file_spec("/a"), file_exists_rule("r2"), true));
    CHECK(f.b->arm_entries.load() == arm_base + 1);
}

// ---------------------------------------------------------------------------
// #4472 stranding repro (re-based on #5459 option D): a hung arm's late success is COMPENSATED
// (the rule is withdrawn at that instant, by a full_sync teardown), the same rule is re-attached
// and re-observes the same retained Wedged claim, and the compensating disarm is still inside the
// backend when the ack ledger drains. Under the deleted K-waiver acknowledgment was the last thing
// that could ever re-arm the rule; under option D there is no waiver, so the generation stays held
// and the server's retry arrives. What these cases pin is the ledger/runtime classification that
// makes that cheap and safe: the compensating wedge is retained (CompensationPending), identical
// retries are Suppressed while the teardown is outstanding, nothing acknowledges, and once the
// teardown pops the claim the next retry is a Reapply that arms the rule.
//
// Level: a real GuardianSparkRuntime plus a real GuardianArmAckLedger, driven by the test thread
// in the order GuardianEngine::apply_rules does (begin_full_application, detach_all, attach_rule,
// add_pending) and journal_maintenance_tick does (drain_locked, can_advance). The engine fixture
// cannot park the arm's completion between detach_all and the re-attach (both run inside one
// apply_rules under mtx_ with no seam between them). What is modelled rather than exercised: the
// engine persists policy_generation iff can_advance() is true on the heartbeat drain, and the
// server re-sends its push iff the agent still reports a generation behind its own.
// ---------------------------------------------------------------------------
namespace {
struct PostK4472Rig {
    using RT = GuardianSparkRuntime;
    using Retry = GuardianArmAckLedger::RetryDecision;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<RT> rt;
    const std::string key = spark_key(file_spec("/a"));
    const std::string digest = std::string(64, 'a'); // a real-shaped SHA-256 hex, so identity is exact
    GuardianArmAckLedger ledger;
    RT::ArmReceipt wedge_receipt;

    explicit PostK4472Rig(std::chrono::seconds op_deadline = std::chrono::seconds(120))
        : rt(make_rt(r, b, RT::Config{.backend_op_deadline = op_deadline})) {}
    // Releases every park and hang before the runtime is stopped, so a failing REQUIRE cannot
    // leave a detached worker parked (the HungDisarmRig5403 destructor's order).
    ~PostK4472Rig() {
        b->release_disarm_hang();
        b->release_hang();
        b->disarm_park.open();
        b->arm_park.open();
        rt->begin_stop();
        // Event-polled, sanitizer-scaled wait (see HungDisarmRig5403's destructor).
        (void)yuzu::test::spin_until([&] { return rt->active_backend_op_workers() == 0; },
                                     std::chrono::seconds(10));
    }

    /// What the ledger answers for the identical push the server would re-send (generation 1,
    /// the rig's digest, full_sync). Mutates the ledger's suppression budget on a wedge Suppress,
    /// exactly like the production call.
    [[nodiscard]] Retry retry() { return ledger.decide_retry(1, digest, /*full_sync=*/true, *rt); }

    /// One full_sync application as apply_rules builds it for a single rule: a new identical
    /// application, the teardown, the re-attach.
    /// Strict: this re-attach re-observes a retained Wedged claim (the key is NOT free), so it
    /// can only ever be Accepted; anything else is a regression the caller must see.
    RT::ArmReceipt reapply_attach() {
        const auto out = reapply_attach_outcome();
        REQUIRE(out.kind == RT::ArmOutcomeKind::Accepted);
        return out.receipt;
    }
    /// The teardown and re-attach with the outcome left to the caller. Only a re-attach onto a
    /// FREE key may use this: there the fresh arm can complete before attach_rule resumes, so
    /// Armed is as legal as Accepted.
    RT::ArmOutcome reapply_attach_outcome() {
        ledger.begin_full_application(1, digest, 1);
        rt->detach_all();
        return attach_r1_outcome();
    }
    RT::ArmOutcome attach_r1_outcome() {
        auto res = rt->attach_rule(RT::NonWaiting{}, "r1", file_spec("/a"), file_exists_rule("r1"), true);
        REQUIRE(res.has_value());
        return *res;
    }
    RT::ArmReceipt attach_r1() {
        const auto out = attach_r1_outcome();
        REQUIRE(out.kind == RT::ArmOutcomeKind::Accepted);
        return out.receipt;
    }
    /// The first application: the arm hangs inside the backend, passes its (synthetic)
    /// deadline, and the claim is a retained Wedged head that the ledger records as the sole
    /// outstanding-wedge failure. The generation is held (#5459: no waiver), and an identical
    /// retry is Suppressed because that wedge is outstanding.
    void establish_wedge() {
        b->hang_next_arm.store(true);
        ledger.begin_full_application(1, digest, 1);
        wedge_receipt = attach_r1();
        REQUIRE(b->wait_entered_hang(std::chrono::seconds(10)));
        // A live, un-abandoned ARM head aged past the 30 s pending-Disarm threshold (but not past
        // its own 120 s deadline) must not be observed as a pending Disarm: the observation
        // selects ClaimKind::Disarm only. Mutation (the `kind != Disarm` clause dropped from
        // observe_pending_disarms_locked): an Arm head has no outcome yet and a default
        // created_at, so it counts here and this goes red.
        REQUIRE(rt->expire_overdue_claims_at_for_test(clk::now() + std::chrono::seconds(31)) == 0);
        REQUIRE(rt->disarm_deadline_elapsed() == 0);
        REQUIRE(rt->expire_overdue_claims_at_for_test(clk::now() + std::chrono::seconds(121)) == 1);
        REQUIRE(rt->disarm_deadline_elapsed() == 0); // and still 0 once the Arm is abandoned
        REQUIRE(rt->receipt_status(wedge_receipt) == RT::ReceiptStatus::Wedged);
        ledger.add_pending("r1", wedge_receipt);
        REQUIRE(ledger.drain_locked(*rt, 10) == 1);
        REQUIRE(ledger.failed_receipt_count_for_test() == 1);
        REQUIRE_FALSE(ledger.can_advance());
    }
    /// A further application (a forced Reapply: the safety valve, or changed content) up to and
    /// including the re-attach: the late success lands after detach_all (rg->active is false, so
    /// it is not adopted) and its compensating disarm parks inside the backend; the re-attach then
    /// re-observes the same claim.
    RT::ArmReceipt reapply_with_compensation_outstanding() {
        ledger.begin_full_application(1, digest, 1);
        rt->detach_all();
        b->hang_next_disarm.store(true);
        b->release_hang(); // the hung arm returns its subscription now
        // Inside backend->disarm: on_arm_complete chose to compensate and has finished its
        // registry_mu_ work, so the compensation bookkeeping is set from here on.
        REQUIRE(b->wait_entered_disarm_hang(std::chrono::seconds(10)));
        REQUIRE(b->disarm_entries.load() == 1);
        const auto rc = attach_r1();
        REQUIRE(rt->claim_queue_depth_for_test(key) == 1); // the same claim, not a new one
        return rc;
    }
    [[nodiscard]] std::size_t live_subscriptions() const {
        const auto armed = b->armed_ids();
        const auto disarmed = b->disarmed_ids();
        std::size_t n = 0;
        for (const auto id : armed)
            if (std::find(disarmed.begin(), disarmed.end(), id) == disarmed.end())
                ++n;
        return n;
    }
    /// The server's reconcile re-sends the identical push iff the agent still reports a
    /// generation behind its own (server.cpp), i.e. iff the ledger did not advance. A further
    /// identical application: same teardown, same re-attach, now against a free key.
    /// The fresh arm may already be committed when attach_rule resumes (completion can precede
    /// its resumption), in which case the outcome is Armed and, exactly as in
    /// GuardianEngine::reconcile_rule_locked, there is no receipt to register with the ledger.
    void model_server_retry() {
        const auto out = reapply_attach_outcome();
        if (out.kind == RT::ArmOutcomeKind::Accepted)
            ledger.add_pending("r1", out.receipt);
    }
};
} // namespace

TEST_CASE("#4472: a compensating disarm still outstanding at the drain is retained, never "
          "acknowledged, its retries are suppressed, and the rule ends armed once it pops",
          "[spark][runtime][liveness][4472][5459]") {
    PostK4472Rig f;
    f.establish_wedge();
    CHECK(f.retry() == PostK4472Rig::Retry::Suppress); // the plain hung wedge: held, retry suppressed
    const auto rc = f.reapply_with_compensation_outstanding();

    // Precondition that makes the next assertions meaningful: the receipt still reads Wedged, one
    // claim is still queued on the key, and its compensating disarm is parked inside the backend.
    REQUIRE(f.rt->receipt_status(rc) == PostK4472Rig::RT::ReceiptStatus::Wedged);
    REQUIRE(f.rt->claim_queue_depth_for_test(f.key) == 1);
    REQUIRE(f.b->disarm_entries.load() == 1);

    f.ledger.add_pending("r1", rc);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);

    // The classification: not a hung arm (nothing acknowledges it either way), a compensating
    // wedge the ledger RETAINS so the held retry stays suppressed.
    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(rc));
    CHECK(f.rt->receipt_recovery_status(rc) == PostK4472Rig::RT::RecoveryStatus::CompensationPending);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);

    // (a) The acknowledgment decision: false. can_advance() true here would make the engine persist
    // policy_generation, and the server would stop re-sending.
    CHECK_FALSE(f.ledger.can_advance());
    // (b) Held pushes while the teardown is outstanding cost nothing: Suppress, repeatedly.
    CHECK(f.retry() == PostK4472Rig::Retry::Suppress);
    CHECK(f.retry() == PostK4472Rig::Retry::Suppress);
    CHECK_FALSE(f.ledger.can_advance()); // suppression never acknowledges
    CHECK(f.b->disarm_entries.load() == 1); // and nothing was torn down or re-armed meanwhile
    CHECK(f.b->arm_entries.load() == 1);

    // The compensating disarm completes; finalize_arm_compensation pops the claim.
    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; },
                                   std::chrono::seconds(10)));
    REQUIRE(f.b->disarm_entries.load() == 1);

    // The pop ends the outstanding wedge: the very next push is a Reapply, with NO drain in
    // between (the live read, not the retained map, decides), and again after the drain.
    CHECK(f.retry() == PostK4472Rig::Retry::Reapply);
    CHECK_FALSE(f.ledger.can_advance());
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.retry() == PostK4472Rig::Retry::Reapply);
    CHECK_FALSE(f.ledger.can_advance());

    // The heal arrives through ONE fresh arm after the pop, not through a leaked second dispatch
    // while the compensation was outstanding: the delta across the retry is exactly 1, and the
    // whole run entered the backend arm twice. The rule ends armed, on the backend, not only on a
    // receipt.
    const int arm_base = f.b->arm_entries.load();
    f.model_server_retry();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(f.b->arm_entries.load() == arm_base + 1);
    CHECK(f.b->arm_entries.load() == 2);
    CHECK(f.rt->rule_count() == 1);
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.live_subscriptions() == 1);
}

TEST_CASE("#4472 control: a compensating disarm that finished before the drain is no longer an "
          "outstanding wedge, the generation is held, the retry is a Reapply and arms the rule",
          "[spark][runtime][liveness][4472][5459]") {
    PostK4472Rig f;
    f.establish_wedge();
    const auto rc = f.reapply_with_compensation_outstanding();

    // Same sequence, but the compensating disarm completes (and the claim is popped) before the
    // ledger drains.
    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; },
                                   std::chrono::seconds(10)));
    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(rc));
    CHECK_FALSE(f.rt->receipt_status_wedge_aware(rc).compensation_pending);

    f.ledger.add_pending("r1", rc);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0); // popped: not retained
    CHECK_FALSE(f.ledger.can_advance());
    // A counted failure with no retained outstanding wedge: the rule must be re-armed.
    REQUIRE(f.retry() == PostK4472Rig::Retry::Reapply);

    f.model_server_retry();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(f.rt->armed_key_count() == 1);
    CHECK(f.live_subscriptions() == 1);
}

// ---------------------------------------------------------------------------
// #4472 fix pins. The marker for "a compensating disarm is outstanding" is
// KeyClaim::compensation_finished, written by on_arm_complete's CompensationOwedMark in the
// FIRST registry_mu_ critical section (on every exit, including an exception unwinding past
// staging). wedge_episode_locked reads it, so a heartbeat drain can never see the
// returned-and-being-disarmed claim as a still-hung (Eligible) wedge: it reads
// CompensationPending (#5459), which the ledger retains for retry suppression but never
// acknowledges. The cases below each park a worker at a different point of that window; none
// sleeps.
// ---------------------------------------------------------------------------

namespace {
/// Rig-side helpers shared by the #4472 pins: withdraw the wedged rule (so the hung arm's late
/// success is NOT adopted and is compensated), then let that late success return.
void withdraw_and_return_late_arm(PostK4472Rig& f) {
    f.rt->detach_all();
    f.b->release_hang(); // the hung arm returns its subscription; nobody wants it
}
} // namespace

TEST_CASE("#4472: a drain parked in the staging-to-continuation gap already sees the compensation "
          "as owed (CompensationPending) and the wedge as not a hung arm",
          "[spark][runtime][liveness][4472]") {
    // Mutation (marking moved back to a second registry_mu_ acquisition after the gap hook):
    // the worker parks here with the flag still true and receipt_wedge_k_eligible reads TRUE
    // (and compensation_pending reads false).
    PostK4472Rig f;
    auto park = std::make_shared<DrainPark>();
    struct Cleanup {
        DrainPark* park;
        ~Cleanup() { park->release(); }
    } cleanup{park.get()};
    f.rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    f.establish_wedge();
    // Precondition: a genuinely hung arm IS an eligible (hung) wedge and not compensation-pending,
    // so the assertions below are the fix and not a classification that is disabled altogether.
    REQUIRE(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));
    REQUIRE_FALSE(f.rt->receipt_status_wedge_aware(f.wedge_receipt).compensation_pending);

    withdraw_and_return_late_arm(f);
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load(); }, std::chrono::seconds(10)));
    // The worker is between the staging critical section and the compensating disarm: nothing
    // has been submitted to the backend yet.
    REQUIRE(f.b->disarm_entries.load() == 0);

    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));
    // #5459: outstanding (still the Dispatched FIFO front), but a compensating teardown, not a hung arm.
    CHECK(f.rt->receipt_recovery_status(f.wedge_receipt) ==
          PostK4472Rig::RT::RecoveryStatus::CompensationPending);
    CHECK(f.rt->receipt_status_wedge_aware(f.wedge_receipt).status ==
          PostK4472Rig::RT::ReceiptStatus::Wedged);
    CHECK_FALSE(f.rt->receipt_status_wedge_aware(f.wedge_receipt).wedge_eligible);
    CHECK(f.rt->receipt_status_wedge_aware(f.wedge_receipt).compensation_pending);
    CHECK(f.rt->oldest_outstanding_compensation_age(clk::now()).has_value());

    park->release();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; },
                                   std::chrono::seconds(10)));
    CHECK(f.b->disarm_entries.load() == 1);
    CHECK_FALSE(f.rt->oldest_outstanding_compensation_age(clk::now()).has_value());
    f.rt->set_drain_gap_hook_for_test({});
}

TEST_CASE("#4472: an exception unwinding past staging still leaves the compensation marked "
          "owed (the marker is a scope guard, declared before the first fallible step)",
          "[spark][runtime][liveness][4472]") {
    // Mutation (guard declared below fault point 1): the throw unwinds before any guard
    // exists, the flag stays true, and the parked worker reads as a hung (eligible) wedge.
    PostK4472Rig f;
    auto park = std::make_shared<DrainPark>();
    struct Cleanup {
        DrainPark* park;
        ~Cleanup() { park->release(); }
    } cleanup{park.get()};
    f.rt->set_drain_gap_hook_for_test([park] { park->wait(); });
    f.establish_wedge();
    REQUIRE(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));

    f.rt->set_drain_fault_point_for_test(1); // std::bad_alloc, thrown after `compensating` is set
    withdraw_and_return_late_arm(f);
    // The gap hook is reached after the catch (the firewalled path still disarms what it owns).
    REQUIRE(yuzu::test::spin_until([&] { return park->entered.load(); }, std::chrono::seconds(10)));
    REQUIRE(f.b->disarm_entries.load() == 0);

    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));
    CHECK(f.rt->receipt_status_wedge_aware(f.wedge_receipt).compensation_pending);
    const auto age = f.rt->oldest_outstanding_compensation_age(clk::now() + std::chrono::seconds(5));
    REQUIRE(age.has_value());
    CHECK(*age >= std::chrono::seconds(4)); // the deadline was set by the guard, not left unset

    park->release();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; },
                                   std::chrono::seconds(10)));
    CHECK(f.b->disarm_entries.load() == 1); // the subscription was still compensated, not leaked
    CHECK(f.live_subscriptions() == 0);
    f.rt->set_drain_gap_hook_for_test({});
}

TEST_CASE("#4472: a wedge retained in failed_receipts on an earlier drain becomes CompensationPending "
          "once its compensation starts, stays retained and suppressed, and settles on the pop",
          "[spark][runtime][liveness][4472][5459]") {
    // The recovery-scan path (receipt_recovery_status) shares the classification; the supplied
    // repro only exercises the fresh-pending path. #5459: the entry used to go Blocking here and
    // be ERASED from failed_receipts (the ledger lost its only handle on the compensating claim,
    // so every held push paid a full teardown). Mutation (CompensationPending folded back into
    // Blocking in the recovery loop): the retained count reads 0 below and the held push is a
    // Reapply instead of a Suppress.
    PostK4472Rig f;
    f.establish_wedge();
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
    REQUIRE(f.rt->receipt_recovery_status(f.wedge_receipt) ==
            PostK4472Rig::RT::RecoveryStatus::WedgeEligible);

    f.rt->detach_all();
    f.b->hang_next_disarm.store(true);
    f.b->release_hang();
    REQUIRE(f.b->wait_entered_disarm_hang(std::chrono::seconds(10)));

    // Drain N+1 WITHOUT begin_*_application.
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.rt->receipt_recovery_status(f.wedge_receipt) ==
          PostK4472Rig::RT::RecoveryStatus::CompensationPending);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1); // still retained
    CHECK_FALSE(f.ledger.can_advance());                  // and never acknowledged
    CHECK(f.retry() == PostK4472Rig::Retry::Suppress);

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; },
                                   std::chrono::seconds(10)));
    // The pop settles the entry to Blocking: the push is a Reapply immediately (live read), and the
    // next drain drops the entry while resolved_failed stays counted, so the generation stays held.
    CHECK(f.rt->receipt_recovery_status(f.wedge_receipt) ==
          PostK4472Rig::RT::RecoveryStatus::Blocking);
    CHECK(f.retry() == PostK4472Rig::Retry::Reapply);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == PostK4472Rig::Retry::Reapply);
}

TEST_CASE("#4472: a genuinely hung arm stays an eligible (hung) wedge, not CompensationPending, "
          "while its compensation permit is engaged (the permit is not the marker)",
          "[spark][runtime][liveness][4472]") {
    // Mutation (predicate reads the permit): the permit is engaged for every in-flight arm, so
    // every plain hung arm would read CompensationPending (and not eligible).
    PostK4472Rig f;
    f.establish_wedge();
    CHECK(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));
    CHECK_FALSE(f.rt->receipt_status_wedge_aware(f.wedge_receipt).compensation_pending);
    CHECK(f.rt->receipt_recovery_status(f.wedge_receipt) ==
          PostK4472Rig::RT::RecoveryStatus::WedgeEligible);
    CHECK_FALSE(f.rt->oldest_outstanding_compensation_age(clk::now()).has_value());
}

TEST_CASE("#4472: compensation age is nullopt before, starts at the owed instant, latches once "
          "across passes, never shows as a plain Disarm, and vanishes when the teardown finishes",
          "[spark][runtime][liveness][4472][compensation-age]") {
    // Mutation (age measured from the original arm's creation): the age at the synthetic reading
    // exceeds the owed-instant upper bound below.
    using namespace std::chrono_literals;
    PostK4472Rig f;
    f.establish_wedge();
    CHECK_FALSE(f.rt->oldest_outstanding_compensation_age(clk::now() + 1000s).has_value());
    CHECK(f.rt->compensation_deadline_elapsed() == 0);

    f.rt->detach_all();
    f.b->hang_next_disarm.store(true);
    const auto t_before = clk::now();
    f.b->release_hang();
    REQUIRE(f.b->wait_entered_disarm_hang(10s));
    const auto t_after = clk::now();

    // The owed instant lies in [t_before, t_after], so at t_before + 500 s the age is in
    // [500 s - (t_after - t_before), 500 s]. A creation-based measure exceeds the upper bound.
    const auto probe = t_before + 500s;
    const auto age = f.rt->oldest_outstanding_compensation_age(probe);
    REQUIRE(age.has_value());
    CHECK(*age <= 500s);
    CHECK(*age >= 500s - (t_after - t_before));
    // A reading before the owed instant clamps to zero instead of wrapping.
    const auto clamped = f.rt->oldest_outstanding_compensation_age(clk::time_point{});
    REQUIRE(clamped.has_value());
    CHECK(*clamped == clk::duration::zero());
    // A compensation is an ARM claim: the plain-Disarm age never sees it.
    CHECK_FALSE(f.rt->oldest_pending_disarm_age(probe).has_value());

    // The once-per-claim latch: below the deadline nothing; past it exactly one, across many
    // passes, with nothing released (the claim, the worker and the backend disarm are untouched).
    f.rt->expire_overdue_claims_at_for_test(t_before + 10s);
    CHECK(f.rt->compensation_deadline_elapsed() == 0);
    for (int i = 0; i < 6; ++i)
        f.rt->expire_overdue_claims_at_for_test(t_after + 200s + std::chrono::seconds(i));
    CHECK(f.rt->compensation_deadline_elapsed() == 1);
    // The compensating head is an ARM claim, far past the 30 s Disarm threshold, and the
    // Disarm observation must not count it. Here the head already carries an outcome (the
    // wedge's), so either the `outcome` clause or the `kind != Disarm` clause alone filters
    // it: this assertion does not test the kind clause. Only establish_wedge's +31 s pass on
    // a live Arm head (no outcome yet) does.
    CHECK(f.rt->disarm_deadline_elapsed() == 0);
    CHECK(f.rt->claim_queue_depth_for_test(f.key) == 1);
    CHECK(f.b->disarm_entries.load() == 1);
    CHECK(f.rt->oldest_outstanding_compensation_age(probe).has_value());

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
    CHECK_FALSE(f.rt->oldest_outstanding_compensation_age(probe).has_value());
    CHECK(f.rt->compensation_deadline_elapsed() == 1); // cumulative, not undone
}

TEST_CASE("#4472: the direct disarm fallback inside a compensation is covered by the age "
          "(it runs with the flag already false)",
          "[spark][runtime][liveness][4472][compensation-age]") {
    // Fault point 4 = the continuation allocation threw: the worker falls back to a direct
    // backend disarm on itself. Park that disarm and look from the test thread.
    using namespace std::chrono_literals;
    PostK4472Rig f;
    f.establish_wedge();
    f.rt->detach_all();
    f.rt->set_drain_fault_point_for_test(4);
    f.b->hang_next_disarm.store(true);
    f.b->release_hang();
    REQUIRE(f.b->wait_entered_disarm_hang(10s)); // inside direct_disarm_fallback

    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));
    CHECK(f.rt->receipt_status_wedge_aware(f.wedge_receipt).compensation_pending);
    const auto age = f.rt->oldest_outstanding_compensation_age(clk::now() + 50s);
    REQUIRE(age.has_value());
    CHECK(*age >= 49s);

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
    CHECK_FALSE(f.rt->oldest_outstanding_compensation_age(clk::now()).has_value());
    CHECK(f.live_subscriptions() == 0);
}

// ---------------------------------------------------------------------------
// #4472 governance hardening round: tests added after review (latch ordering, begin_stop with
// a compensation outstanding, the stress case, the tripwire, the owed-instant identity). Same rigs, same conventions: a synthetic `now` ages claims, nothing
// sleeps to age one, every wait is event-polled.
// ---------------------------------------------------------------------------

TEST_CASE("#5403 hardening: the once-per-claim latch and counter precede the per-pass warn cap, "
          "so six retained Disarms count six in ONE pass and stay six",
          "[spark][runtime][liveness][5403]") {
    // Mutation (the per-pass cap `continue` moved ABOVE the latch in
    // observe_pending_disarms_locked): the first pass latches and counts only the first
    // kDisarmPendingWarnsPerPass (4), the count reads 4 after pass one and creeps to 6 on later
    // passes, so "one pass past the threshold counts all six" goes red.
    HungDisarmRig5403 f;
    constexpr int kKeys = 6; // more than the per-pass warn cap (4)
    for (int i = 1; i < kKeys; ++i) {
        const auto rid = "q" + std::to_string(i);
        REQUIRE(f.rt->attach_rule(rid, file_spec("/q" + std::to_string(i)), file_exists_rule(rid),
                                  true));
    }
    f.rt->set_io_executor_fail_launch_for_test(true); // every Disarm is refused at admission
    struct SeamOff {
        GuardianSparkRuntime* rt;
        ~SeamOff() { rt->set_io_executor_fail_launch_for_test(false); }
    } seam_off{f.rt.get()};
    f.rt->detach_rule("r1");
    for (int i = 1; i < kKeys; ++i)
        f.rt->detach_rule("q" + std::to_string(i));
    REQUIRE(f.rt->disarm_retained() == static_cast<std::uint64_t>(kKeys));
    REQUIRE(f.b->disarm_entries.load() == 0); // all retained Queued, none reached the backend

    (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(31s));
    CHECK(f.rt->disarm_deadline_elapsed() == static_cast<std::uint64_t>(kKeys));
    (void)f.rt->expire_overdue_claims_at_for_test(HungDisarmRig5403::later(40s));
    CHECK(f.rt->disarm_deadline_elapsed() == static_cast<std::uint64_t>(kKeys)); // once per claim
    // Observation only: every retained claim is still there.
    CHECK(f.rt->disarm_retained() == static_cast<std::uint64_t>(kKeys));
}

TEST_CASE("#4472: begin_stop with a compensating disarm outstanding keeps the hung worker "
          "counted, releases no claim, and the accessors and passes do not throw",
          "[spark][runtime][liveness][4472]") {
    // The compensating head is a Dispatched ARM claim whose compensating disarm is
    // parked inside the backend. begin_stop() drops only QUEUED claims, so this head stays; the
    // F3 contract (the hung worker stays counted in active_backend_op_workers) is what lets the
    // process hard_exit rather than race teardown against it.
    //
    // NOT tested, by design (confirmed by reading the code): "compensation age across a Queued
    // hand-back". finalize_arm_compensation's catch hands a head back to Queued only when it
    // has NO outcome, and abandon_claim_locked always writes an early outcome for a wedge, so a
    // wedged claim's compensation can never take that arm; the cases a compensation CAN reach
    // are the pop (finalize's try, or its catch with an outcome) and are covered below.
    using namespace std::chrono_literals;
    PostK4472Rig f;
    f.establish_wedge();
    f.rt->detach_all();
    f.b->hang_next_disarm.store(true);
    f.b->release_hang();
    REQUIRE(f.b->wait_entered_disarm_hang(10s));
    REQUIRE(f.rt->oldest_outstanding_compensation_age(clk::now()).has_value());
    const auto dropped_before = f.rt->claims_dropped_at_stop();

    f.rt->begin_stop();
    CHECK(f.rt->active_backend_op_workers() > 0);        // the hung worker stays counted (F3)
    CHECK(f.rt->claim_queue_depth_for_test(f.key) == 1); // no claim released by the stop
    CHECK(f.rt->claims_dropped_at_stop() == dropped_before); // a Dispatched head is not dropped
    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(f.wedge_receipt));

    std::optional<clk::duration> comp_age;
    std::optional<clk::duration> disarm_age;
    CHECK_NOTHROW(comp_age = f.rt->oldest_outstanding_compensation_age(clk::now() + 31s));
    CHECK_NOTHROW(disarm_age = f.rt->oldest_pending_disarm_age(clk::now() + 31s));
    REQUIRE(comp_age.has_value());
    CHECK(*comp_age >= 31s);
    CHECK_FALSE(disarm_age.has_value()); // an Arm claim's teardown is never a plain Disarm
    CHECK_NOTHROW((void)f.rt->retained_tombstones());
    CHECK_NOTHROW((void)f.rt->expire_overdue_claims_at_for_test(clk::now() + 1000s));
    CHECK_NOTHROW((void)f.rt->expire_overdue_claims());
    CHECK(f.rt->claim_queue_depth_for_test(f.key) == 1); // still nothing released by a pass

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->active_backend_op_workers() == 0; }, 10s));
    CHECK_NOTHROW((void)f.rt->oldest_outstanding_compensation_age(clk::now()));
}

TEST_CASE("#4472 stress: accessors, the zero-arg expiry and aged expiry passes racing arms "
          "that complete and compensate on workers stay consistent and leak nothing",
          "[spark][runtime][liveness][4472][stress]") {
    // Until now the heartbeat-cadence accessors were only ever read while workers were
    // PARKED. Here the test thread reads them (and runs the zero-arg production expiry plus an
    // aged pass that abandons in-flight arms) continuously while a driver thread repeatedly
    // starts arms on workers, withdraws their rules mid-flight, and lets the late successes
    // return, so each one is compensated by a worker. Event-driven throughout (a keyed arm gate
    // and a drain poll); no sleep ages anything; bounded rounds. Meant for the TSan run
    // (filter [stress]); every Catch2 assertion stays on this thread.
    //
    // Deterministic overlap: before the driver starts, ONE compensation is held outstanding on a
    // separate (Registry) key by hanging its compensating disarm. It stays outstanding for the
    // whole racing phase, so EVERY read of oldest_outstanding_compensation_age must report an
    // owed age (asserted below); without it, whether a read landed mid-compensation would be
    // pure timing.
    using RT = GuardianSparkRuntime;
    using namespace std::chrono_literals;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    constexpr int kKeys = 3; // within the File class quota
    constexpr int kRounds = 12;
    std::vector<std::string> paths, keys, rids;
    for (int i = 0; i < kKeys; ++i) {
        paths.push_back("/s" + std::to_string(i));
        keys.push_back(spark_key(file_spec(paths.back())));
        rids.push_back("s" + std::to_string(i));
    }
    // Shared state and the cleanup guard are declared BEFORE the pre-phase, so a failing REQUIRE
    // there (a parked arm worker, the hung compensating disarm) is released on unwind instead of
    // leaking a parked thread. `driver` is default-constructed here and started after the
    // pre-phase; the guard is declared after everything the driver touches, so it joins the
    // driver before any of that state is destroyed.
    std::atomic<bool> done{false};
    // 0 = ok; otherwise the first failing step (1 attach, 2 arm never entered, 3 claim never drained).
    std::atomic<int> driver_error{0};
    // The aged (abandoning) pass is only meaningful once every arm of the round is in flight in
    // the backend: run earlier it would abandon a claim before its arm ever starts (the attach
    // itself then reports "arm timed out" and no arm enters the gate). The reader runs it only
    // while `window_open`, and the driver flips that under the same mutex, so a pass never
    // overlaps an attach and the window never closes under a pass that is still running.
    std::mutex window_mu;
    bool window_open = false;
    std::thread driver;
    struct Cleanup {
        std::thread& driver;
        FakeBackend& backend;
        GuardianSparkRuntime& rt;
        ~Cleanup() {
            backend.release_all_key_gates();
            backend.release_disarm_hang(); // the held compensation, if a REQUIRE left it parked
            backend.arm_park.open();
            backend.disarm_park.open();
            if (driver.joinable())
                driver.join();
            rt.begin_stop();
            (void)yuzu::test::spin_until([&] { return rt.active_backend_op_workers() == 0; }, 10s);
        }
    } cleanup{driver, *b, *rt};

    // The held compensation (see above): a Registry key, so its hung compensating disarm
    // occupies a Registry class slot and never competes with the driver's File arms.
    const auto held_spec = reg_spec("HKLM", "Software\\yuzu_test_stress_held");
    const auto held_key = spark_key(held_spec);
    {
        auto held_gate = b->park_next_arm_for_key(held_key);
        auto res = rt->attach_rule(RT::NonWaiting{}, "held", held_spec,
                                   registry_rule("held", "v", "1"), true);
        REQUIRE(res.has_value());
        REQUIRE(res->kind == RT::ArmOutcomeKind::Accepted);
        REQUIRE(held_gate->wait_entered(10s));
        rt->detach_rule("held"); // withdrawn while its arm is in flight: the late success is owed
        b->hang_next_disarm.store(true);
        held_gate->release(); // the late success returns; its compensating disarm hangs
        REQUIRE(b->wait_entered_disarm_hang(10s));
        REQUIRE(rt->oldest_outstanding_compensation_age(clk::now()).has_value());
    }
    driver = std::thread([&] {
        for (int round = 0; round < kRounds && driver_error.load() == 0; ++round) {
            std::vector<std::shared_ptr<FakeBackend::ArmGate>> gates;
            for (int k = 0; k < kKeys; ++k) {
                gates.push_back(b->park_next_arm_for_key(keys[k]));
                auto res = rt->attach_rule(RT::NonWaiting{}, rids[k], file_spec(paths[k]),
                                           file_exists_rule(rids[k]), true);
                if (!res || res->kind != RT::ArmOutcomeKind::Accepted)
                    driver_error.store(1 + 10 * round);
            }
            for (int k = 0; k < kKeys; ++k)
                if (!gates[k]->wait_entered(10s))
                    driver_error.store(2 + 10 * round);
            for (int k = 0; k < kKeys; ++k)
                rt->detach_rule(rids[k]); // withdrawn while its arm is in flight
            {
                std::lock_guard lk(window_mu);
                window_open = true;
            }
            if (round % 2 == 0) // abandon first, then let the late success return (the wedge shape)
                (void)rt->expire_overdue_claims_at_for_test(clk::now() + 1000s);
            for (int k = 0; k < kKeys; ++k)
                gates[k]->release(); // the late success returns: compensated on a worker
            for (int k = 0; k < kKeys; ++k)
                if (!yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(keys[k]) == 0; },
                                            10s))
                    driver_error.store(3 + 10 * round);
            {
                std::lock_guard lk(window_mu);
                window_open = false;
            }
        }
        done.store(true, std::memory_order_release);
    });

    std::uint64_t iters = 0;
    std::uint64_t reads_without_owed_age = 0;
    while (!done.load(std::memory_order_acquire) || iters < 50) {
        const auto now = clk::now();
        // The held compensation is outstanding for the whole loop, so this read can never miss.
        if (!rt->oldest_outstanding_compensation_age(now).has_value())
            ++reads_without_owed_age;
        (void)rt->oldest_pending_disarm_age(now);
        (void)rt->retained_tombstones();
        (void)rt->compensation_deadline_elapsed();
        (void)rt->disarm_deadline_elapsed();
        (void)rt->claim_drain_failures();
        (void)rt->expire_overdue_claims(); // the production form
        {
            std::lock_guard lk(window_mu);
            if (window_open && iters % 4 == 0)
                (void)rt->expire_overdue_claims_at_for_test(now + 1000s); // abandons in-flight arms
        }
        ++iters;
        std::this_thread::yield();
    }
    driver.join();
    INFO("driver step code (round*10 + 1 attach / 2 arm never entered / 3 claim never drained): "
         << driver_error.load());
    REQUIRE(driver_error.load() == 0);
    // Every read overlapped the held compensation (and the accessors, the zero-arg pass and the
    // aged passes all ran against it without popping it).
    CHECK(reads_without_owed_age == 0);
    CHECK(rt->claim_queue_depth_for_test(held_key) == 1);

    // Release the held compensation: its teardown finishes and the claim pops.
    b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(held_key) == 0; }, 10s));

    // Nothing leaked: every subscription any arm produced was disarmed, no rule or claim is left,
    // and the registry invariants (including the compensation tripwire) hold.
    for (int k = 0; k < kKeys; ++k)
        CHECK(rt->claim_queue_depth_for_test(keys[k]) == 0);
    CHECK(rt->rule_count() == 0);
    auto armed = b->armed_ids();
    auto disarmed = b->disarmed_ids();
    std::sort(armed.begin(), armed.end());
    std::sort(disarmed.begin(), disarmed.end());
    CHECK(armed.size() == static_cast<std::size_t>(kKeys * kRounds + 1)); // +1: the held one
    CHECK(armed == disarmed);
    CHECK_FALSE(rt->oldest_outstanding_compensation_age(clk::now()).has_value());
    CHECK(rt->invariant_violations_for_test(/*allow_orphans=*/true).empty());
}

TEST_CASE("#4472 tripwire: compensation_finished is written with the pop, never alone (normal "
          "finalize, finalize's publish throwing, and the direct-disarm fallback)",
          "[spark][runtime][liveness][4472][tripwire]") {
    // The invariant (see wedge_episode_locked's comment): a claim that owed a
    // compensation and now reads compensation_finished is not still a Dispatched/Dispatching
    // head. invariant_violations_for_test carries the clause; this drives each path that writes
    // finished=true with a pop and checks it holds throughout. The dispatch -> Queued
    // double-fault hand-back (publish AND the recovery both throwing) has no clean seam and is
    // not driven; invariant_violations_for_test's comment records that leg and the false
    // positive the clause would give on a re-driven hand-back claim.
    using namespace std::chrono_literals;
    PostK4472Rig f;
    f.establish_wedge();
    CHECK(f.rt->invariant_violations_for_test(/*allow_orphans=*/true).empty());

    SECTION("normal finalize: owed while the disarm hangs, popped when it returns") {
        f.rt->detach_all();
        f.b->hang_next_disarm.store(true);
        f.b->release_hang();
        REQUIRE(f.b->wait_entered_disarm_hang(10s));
        // In flight: finished is false, so the clause is silent while the claim is Dispatched.
        CHECK(f.rt->invariant_violations_for_test(true).empty());
        CHECK(f.rt->claim_queue_depth_for_test(f.key) == 1);
        f.b->release_disarm_hang();
        REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
        CHECK(f.rt->invariant_violations_for_test(true).empty());
    }
    SECTION("finalize's publish throws (fault 3): the recovery pops with the flag in the same section") {
        f.rt->detach_all();
        f.rt->set_drain_fault_point_for_test(3); // consumed by finalize's publish (on_arm_complete returns first)
        f.b->release_hang();
        REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
        CHECK(f.rt->claim_drain_failures() >= 1);
        CHECK(f.rt->invariant_violations_for_test(true).empty());
        CHECK(f.live_subscriptions() == 0);
    }
    SECTION("direct disarm fallback (fault 4): finished is written with the publish and pop") {
        f.rt->detach_all();
        f.rt->set_drain_fault_point_for_test(4);
        f.b->release_hang();
        REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
        CHECK(f.rt->invariant_violations_for_test(true).empty());
        CHECK(f.live_subscriptions() == 0);
    }
}

TEST_CASE("#4472: the compensation owed instant is compensation_deadline minus "
          "cfg.backend_op_deadline, for a non-default deadline too",
          "[spark][runtime][liveness][4472][compensation-age]") {
    // The age scan derives the owed instant as compensation_deadline -
    // cfg_.backend_op_deadline instead of storing a second timestamp, which couples the gauge to
    // how the guard builds the deadline (on_arm_complete's CompensationOwedMark: now() +
    // cfg_.backend_op_deadline, once). Pin the identity against a deadline that is NOT the rig's
    // usual 120 s, through both observers: the age and the once-per-claim latch. If the guard
    // is changed to build the deadline differently, one of these moves by the width and fails.
    using namespace std::chrono_literals;
    PostK4472Rig f{std::chrono::seconds(37)};
    f.establish_wedge();
    f.rt->detach_all();
    f.b->hang_next_disarm.store(true);
    const auto t_before = clk::now();
    f.b->release_hang();
    REQUIRE(f.b->wait_entered_disarm_hang(10s));
    const auto t_after = clk::now();

    // Age: the owed instant lies in [t_before, t_after].
    const auto probe = t_before + 500s;
    const auto age = f.rt->oldest_outstanding_compensation_age(probe);
    REQUIRE(age.has_value());
    CHECK(*age <= 500s);
    CHECK(*age >= 500s - (t_after - t_before));

    // Latch: the deadline lies in [t_before + 37 s, t_after + 37 s]. A pass 1 s short of the
    // earliest possible deadline observes nothing; a pass at the latest possible one does.
    f.rt->expire_overdue_claims_at_for_test(t_before + 36s);
    CHECK(f.rt->compensation_deadline_elapsed() == 0);
    f.rt->expire_overdue_claims_at_for_test(t_after + 37s);
    CHECK(f.rt->compensation_deadline_elapsed() == 1);

    f.b->release_disarm_hang();
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->claim_queue_depth_for_test(f.key) == 0; }, 10s));
}

// ── #4045: staged baseline captures ─────────────────────────────────────────────────────────
// The runtime never touches a KvStore (file header); it STAGES the baseline-on-arm capture
// edge and the engine-owned persister drains it by snapshot + erase-by-identity (a staged
// entry leaves staging only after its KV write). These pin the staging rules in isolation.

namespace {
using CapturedBaseline = GuardianSparkRuntime::CapturedBaseline;

bool same_capture(const CapturedBaseline& c, const std::string& rule, const std::string& path,
                  const std::string& hash) {
    return c.rule_id == rule && c.path == path && c.hash == hash;
}
} // namespace

TEST_CASE("#4045 R1: a no-expected file-hash rule stages its first capture exactly once",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // file hash "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));

    rt->evaluate_key(key, EvalReason::Initial);
    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r1", "/a", "h"));

    // A snapshot is a COPY: the capture stays staged (visible to attach_core) until erased,
    // and a committed baseline is not a new edge, so a re-evaluation never stages it again.
    rt->evaluate_key(key, EvalReason::Event);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    rt->erase_staged_baselines_if_unchanged(got);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(rt->snapshot_staged_baselines().empty());
}

TEST_CASE("#4045 R2: an authored expected_hash stages nothing", "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    const auto key = spark_key(file_spec("/a"));
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1", "h"), true));

    rt->evaluate_key(key, EvalReason::Initial);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(rt->snapshot_staged_baselines().empty());
}

TEST_CASE("#4045 R3: a capture whose enqueue is rejected is not staged until it commits",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor: two drifting rules fill it
    auto rt = make_rt(r, b, cfg);
    rt->attach_rule("d1", file_spec("/d1"), file_exists_rule("d1", /*present=*/false), true);
    rt->attach_rule("d2", file_spec("/d2"), file_exists_rule("d2", /*present=*/false), true);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/d1")), EvalReason::Initial); // slot 1 (drift)
    rt->evaluate_key(spark_key(file_spec("/d2")), EvalReason::Initial); // slot 2 (full)
    REQUIRE(rt->outbox_size() == 2);

    // r1's compliant edge is rejected at the cap: scratch stays uncommitted, so the capture
    // must NOT be staged (the persisted hash is always one the live state committed).
    const auto key = spark_key(file_spec("/a"));
    rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(rt->outbox_backpressure_drops() == 1);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(rt->snapshot_staged_baselines().empty());

    drain_all(*rt); // frees the slots; the retry commits and stages exactly one
    rt->evaluate_key(key, EvalReason::Convergence);
    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r1", "/a", "h"));
}

TEST_CASE("#4045 R4: a retarget (new path, same rule_id) replaces the staged entry and counts "
          "the lost capture",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // captures "h", staged
    CHECK(rt->staged_baseline_drops() == 0);

    // A DIFFERENT path for the same rule_id obsoletes the old target's capture. The old one
    // was never persisted (it is still staged), so it is LOST and the loss is counted (an
    // A -> B -> A re-authoring would otherwise re-baseline A from drifted content in silence).
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h3"});
    REQUIRE(rt->attach_rule("r1", file_spec("/b"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/b")), EvalReason::Initial);
    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r1", "/b", "h3"));
    CHECK(rt->staged_baseline_drops() == 1);

    // ...and back to A while B is still unpersisted: B's capture is lost the same way.
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h4"});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    CHECK(rt->staged_baseline_drops() == 2);
}

TEST_CASE("#4045 R4b: re-attach on the same path keeps the FIRST capture (first-capture-wins)",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);

    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r1", "/a", "h")); // NOT "h2"
    CHECK(rt->staged_baseline_drops() == 0);       // same path: not a loss
}

TEST_CASE("#4045 R5: staging has NO cap: 300 captures all stay staged, none dropped",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 4096; // every compliant edge must enqueue
    auto rt = make_rt(r, b, cfg);
    constexpr std::size_t kN = 300; // more than a fixed staging cap of 256 would hold
    for (std::size_t i = 0; i < kN; ++i) {
        const std::string id = "r" + std::to_string(i);
        const std::string path = "/p" + std::to_string(i);
        REQUIRE(rt->attach_rule(id, file_spec(path), file_hash_rule(id), true));
        rt->evaluate_key(spark_key(file_spec(path)), EvalReason::Initial);
    }
    CHECK(rt->staged_baseline_count_for_test() == kN);
    CHECK(rt->staged_baseline_drops() == 0);

    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == kN);
    rt->erase_staged_baselines_if_unchanged(got);
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#4045 R6: erase-by-identity leaves a newer capture alone, ignores an absent one and "
          "fires no waker",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);

    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "new1"});
    REQUIRE(rt->attach_rule("s1", file_spec("/a"), file_hash_rule("s1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // s1 /a new1
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "new2"});
    REQUIRE(rt->attach_rule("s2", file_spec("/b"), file_hash_rule("s2"), true));
    rt->evaluate_key(spark_key(file_spec("/b")), EvalReason::Initial); // s2 /b new2
    REQUIRE(rt->staged_baseline_count_for_test() == 2);

    // Wakers are installed only AFTER the last attach_rule has returned: a commit copies the
    // wakers under registry_mu_ at commit time, so an earlier arm can never fire these. The
    // counter is shared state, so a late call could not touch a dead stack slot either.
    auto wakes = std::make_shared<std::atomic<int>>(0);
    rt->set_pending_initial_waker([wakes] { wakes->fetch_add(1); });
    rt->set_outbox_enqueue_waker([wakes] { wakes->fetch_add(1); });

    // What a persister that snapshotted earlier believes it persisted: s1 as snapshotted, s2
    // under its OLD target, s3 (never staged).
    const std::vector<CapturedBaseline> done{{"s1", "/a", "new1"}, {"s2", "/old", "new2"},
                                             {"s3", "/c", "x"}};
    rt->erase_staged_baselines_if_unchanged(done);
    CHECK(wakes->load() == 0); // a failing or recovering KV must never spin the drain worker
    const auto left = rt->snapshot_staged_baselines();
    REQUIRE(left.size() == 1); // s1 erased; s2 stays (its capture is for a different path)
    CHECK(same_capture(left[0], "s2", "/b", "new2"));
    // A hash that no longer matches is also left alone.
    const std::vector<CapturedBaseline> stale{{"s2", "/b", "other"}};
    rt->erase_staged_baselines_if_unchanged(stale);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    rt->set_pending_initial_waker({});
    rt->set_outbox_enqueue_waker({});
}

TEST_CASE("#4045 R7: snapshot still reads staging after begin_stop()",
          "[spark][runtime][baseline]") {
    // The engine's stop() flush runs AFTER begin_stop(); a stopping_ early-return in the
    // snapshot would silently empty it.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    REQUIRE(rt->staged_baseline_count_for_test() == 1);

    rt->begin_stop();
    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r1", "/a", "h"));
    rt->erase_staged_baselines_if_unchanged(got); // and the erase is not stopping_-gated either
    CHECK(rt->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#4045 R8: a throwing snapshot leaves staging exactly as it was",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    for (int i = 0; i < 3; ++i) {
        const std::string id = "r" + std::to_string(i);
        const std::string path = "/p" + std::to_string(i);
        REQUIRE(rt->attach_rule(id, file_spec(path), file_hash_rule(id), true));
        rt->evaluate_key(spark_key(file_spec(path)), EvalReason::Initial);
    }
    REQUIRE(rt->staged_baseline_count_for_test() == 3);

    rt->fail_next_snapshot_for_test();
    CHECK_THROWS_AS(rt->snapshot_staged_baselines(), std::bad_alloc);
    CHECK(rt->staged_baseline_count_for_test() == 3); // nothing was moved out, nothing lost
    CHECK(rt->staged_baseline_drops() == 0);
    CHECK(rt->snapshot_staged_baselines().size() == 3); // the seam fires once
}

TEST_CASE("#4045 R9: an allocation failure while staging is a COUNTED drop, the baseline STAYS "
          "committed (drift is still detected against it) and the next evaluation re-stages the "
          "ORIGINAL hash",
          "[spark][runtime][baseline]") {
    // Staging is fallible, and a capture that could not be staged must neither be forgotten nor
    // be allowed to launder later drift. Clearing the baseline on a failed stage (the first
    // attempt at this) made the NEXT evaluation, often the very change event, capture the
    // drifted content as the baseline. The baseline therefore stays committed in the live
    // state, the generation records that it is not staged yet, and every later evaluation
    // retries staging the committed hash.
    auto r = std::make_shared<FakeReader>(); // file hash "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->fail_next_stage_baseline_for_test();
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    CHECK(rt->staged_baseline_count_for_test() == 0); // staging failed...
    CHECK(rt->staged_baseline_drops() == 1);          // ...and it is counted, never silent
    // The rule's own verdict was committed (the compliant edge is on the outbox).
    int compliant_edges = 0;
    for (const auto& e : drain_all(*rt))
        if (e.domain == OutboxDomain::Compliance && e.drift.compliant)
            ++compliant_edges;
    CHECK(compliant_edges == 1);

    // The file changes BEFORE anything is staged. The baseline is still "h", so this is DRIFT
    // against the original capture (RED if the failed stage cleared the baseline: the change is
    // then re-captured as the baseline and no drift is reported).
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Event);
    bool drift_vs_original = false;
    int further_compliant = 0;
    for (const auto& e : drain_all(*rt)) {
        if (e.domain != OutboxDomain::Compliance)
            continue;
        if (e.drift.compliant)
            ++further_compliant;
        else
            drift_vs_original = drift_vs_original ||
                                (e.drift.expected_value == "h" && e.drift.detected_value == "h2");
    }
    CHECK(drift_vs_original);
    CHECK(further_compliant == 0); // the retry never re-emits a compliant edge

    // That same evaluation retried staging, and staged the ORIGINAL hash, not the drifted one.
    {
        const auto again = rt->snapshot_staged_baselines();
        REQUIRE(again.size() == 1);
        CHECK(same_capture(again[0], "r1", "/a", "h"));
    }
    CHECK(rt->staged_baseline_drops() == 1); // the retry staged cleanly: no second drop

    // Once staged the retry is finished: a later evaluation stages nothing more.
    rt->erase_staged_baselines_if_unchanged(rt->snapshot_staged_baselines());
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Convergence);
    CHECK(rt->snapshot_staged_baselines().empty());

    // stage_baseline_for_test goes through the same rule (first capture wins on one path).
    rt->stage_baseline_for_test("r2", "/x", "h1");
    rt->stage_baseline_for_test("r2", "/x", "h2");
    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r2", "/x", "h1"));
}

TEST_CASE("#4045 R9b: a rule whose staging keeps failing stays drift-detecting, every failed "
          "retry is counted and re-emits nothing, and the first successful retry stages the "
          "original hash",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    rt->fail_next_stage_baseline_for_test(4); // the capture and the next THREE retries all fail
    rt->evaluate_key(key, EvalReason::Initial);
    CHECK(rt->staged_baseline_drops() == 1);
    int first_compliance = 0;
    for (const auto& e : drain_all(*rt))
        if (e.domain == OutboxDomain::Compliance)
            ++first_compliance;
    CHECK(first_compliance == 1); // the compliant edge

    // Retry 1, file unchanged: fails again, and emits NOTHING (the verdict and emit state
    // committed with the capture; RED if a failed stage left the scratch uncommitted, which
    // would re-emit the compliant edge on every retry).
    rt->evaluate_key(key, EvalReason::Event);
    CHECK(rt->staged_baseline_drops() == 2);
    int repeat_compliance = 0;
    for (const auto& e : drain_all(*rt))
        if (e.domain == OutboxDomain::Compliance)
            ++repeat_compliance;
    CHECK(repeat_compliance == 0);

    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    rt->evaluate_key(key, EvalReason::Event); // retry 2 fails
    CHECK(rt->staged_baseline_drops() == 3);
    int drift_edges = 0;
    for (const auto& e : drain_all(*rt))
        if (e.domain == OutboxDomain::Compliance && !e.drift.compliant)
            ++drift_edges;
    CHECK(drift_edges == 1); // drift against "h", reported while nothing is staged

    r->file = read_known(FileSnapshot{.exists = true, .size = 5, .hash = "h3"});
    rt->evaluate_key(key, EvalReason::Event); // retry 3 fails
    CHECK(rt->staged_baseline_drops() == 4);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    bool still_vs_original = false;
    for (const auto& e : drain_all(*rt))
        still_vs_original = still_vs_original ||
                            (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                             e.drift.expected_value == "h" && e.drift.detected_value == "h3");
    CHECK(still_vs_original);

    rt->evaluate_key(key, EvalReason::Convergence); // retry 4 succeeds
    const auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 1);
    CHECK(same_capture(got[0], "r1", "/a", "h")); // the ORIGINAL, whatever the file holds now
    CHECK(rt->staged_baseline_drops() == 4);
}

TEST_CASE("#4045 R9c: a same-id re-attach while the capture is unstaged inherits the original "
          "hash (staging it first); only a second staging failure falls back to a counted "
          "re-capture",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    rt->fail_next_stage_baseline_for_test();
    rt->evaluate_key(key, EvalReason::Initial); // captured "h", NOT staged
    REQUIRE(rt->staged_baseline_count_for_test() == 0);
    (void)drain_all(*rt);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});

    // An identical re-push (every policy push re-attaches) must not re-baseline "h2".
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    {
        const auto got = rt->snapshot_staged_baselines();
        REQUIRE(got.size() == 1);
        CHECK(same_capture(got[0], "r1", "/a", "h")); // staged at attach, from the old generation
    }
    rt->evaluate_key(key, EvalReason::Initial);
    bool drift_vs_original = false;
    for (const auto& e : drain_all(*rt))
        drift_vs_original = drift_vs_original ||
                            (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                             e.drift.expected_value == "h" && e.drift.detected_value == "h2");
    CHECK(drift_vs_original);
    CHECK(rt->staged_baseline_drops() == 1);

    // Residual, counted: the retry at the re-attach AND the withdrawal's own retry fail too, so
    // the new generation has nothing to inherit and captures afresh (the same bad_alloc window
    // as the very first capture; the drop counter reads 3 for the three failed attempts).
    auto r2 = std::make_shared<FakeReader>();
    auto b2 = std::make_shared<FakeBackend>();
    auto rt2 = make_rt(r2, b2);
    REQUIRE(rt2->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt2->fail_next_stage_baseline_for_test(3);
    rt2->evaluate_key(key, EvalReason::Initial);
    REQUIRE(rt2->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    CHECK(rt2->staged_baseline_drops() == 3);
    CHECK(rt2->staged_baseline_count_for_test() == 0);
}

TEST_CASE("#4045 R9c2: a delta re-push whose attach-time staging retry fails but whose "
          "withdrawal retry succeeds still inherits the ORIGINAL hash",
          "[spark][runtime][baseline]") {
    // attach_core reads staging for the inherited hash BEFORE it detaches the prior generation,
    // and the withdrawal's own staging retry runs inside that detach: the read has to be
    // repeated afterwards, or the replacement captures afresh although the original is staged.
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    // Failure 1: the capture is not staged. Failure 2: the attach-time retry. The withdrawal's
    // retry (inside detach_rule_locked) then succeeds.
    rt->fail_next_stage_baseline_for_test(2);
    rt->evaluate_key(key, EvalReason::Initial); // captured "h", NOT staged
    REQUIRE(rt->staged_baseline_count_for_test() == 0);
    (void)drain_all(*rt);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});

    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    CHECK(rt->staged_baseline_drops() == 2);
    {
        const auto got = rt->snapshot_staged_baselines();
        REQUIRE(got.size() == 1);
        CHECK(same_capture(got[0], "r1", "/a", "h")); // staged by the withdrawal
    }
    rt->evaluate_key(key, EvalReason::Initial);
    bool drift_vs_original = false;
    bool compliant_on_drifted_file = false;
    for (const auto& e : drain_all(*rt)) {
        if (e.domain != OutboxDomain::Compliance)
            continue;
        drift_vs_original = drift_vs_original || (!e.drift.compliant && e.drift.expected_value == "h" &&
                                                  e.drift.detected_value == "h2");
        compliant_on_drifted_file = compliant_on_drifted_file || e.drift.compliant;
    }
    // RED: the replacement captured "h2" afresh and reported compliant on the drifted file.
    CHECK(drift_vs_original);
    CHECK_FALSE(compliant_on_drifted_file);
    CHECK(rt->staged_baseline_drops() == 2); // the replacement staged nothing further
}

TEST_CASE("#4045 R9c3: if reading the staged hash back after the withdrawal throws, the rule "
          "keeps its live arm, the failure is counted, and only the inheritance is lost",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    rt->fail_next_stage_baseline_for_test(2); // not staged; the attach-time retry fails too
    rt->evaluate_key(key, EvalReason::Initial);
    (void)drain_all(*rt);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    rt->fail_next_inherit_copy_for_test(); // the copy of the hash staged by the withdrawal
    // The prior generation is already detached when the copy fails: attach must still succeed.
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    CHECK(rt->staged_baseline_drops() == 3); // two failed stagings + the failed read-back
    CHECK(rt->staged_baseline_count_for_test() == 1); // the original is still staged for the persister
    rt->evaluate_key(key, EvalReason::Initial); // the replacement captured afresh (the residual)
    CHECK(rt->rule_count() == 1); // the rule is armed and evaluating
}

TEST_CASE("#4045 R9d: a withdrawal (detach_all, as a full_sync does, or detach_rule) while the "
          "capture is unstaged stages the committed hash first, so the re-attached rule still "
          "inherits the ORIGINAL baseline",
          "[spark][runtime][baseline]") {
    // A full_sync push tears every generation down BEFORE it re-arms (nothing is left for
    // attach_core to retry from), and a delta push that drops a rule withdraws it the same way.
    for (const bool all : {true, false}) {
        auto r = std::make_shared<FakeReader>(); // "h"
        auto b = std::make_shared<FakeBackend>();
        auto rt = make_rt(r, b);
        REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
        const auto key = spark_key(file_spec("/a"));
        rt->fail_next_stage_baseline_for_test();
        rt->evaluate_key(key, EvalReason::Initial); // captured "h", NOT staged
        REQUIRE(rt->staged_baseline_count_for_test() == 0);
        (void)drain_all(*rt);
        r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});

        if (all)
            rt->detach_all();
        else
            rt->detach_rule("r1");
        {
            const auto got = rt->snapshot_staged_baselines();
            REQUIRE(got.size() == 1);
            CHECK(same_capture(got[0], "r1", "/a", "h")); // staged by the withdrawal
        }
        REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
        rt->evaluate_key(key, EvalReason::Initial);
        bool drift_vs_original = false;
        for (const auto& e : drain_all(*rt))
            drift_vs_original = drift_vs_original ||
                                (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                                 e.drift.expected_value == "h" && e.drift.detected_value == "h2");
        CHECK(drift_vs_original);
        CHECK(rt->staged_baseline_drops() == 1);
    }
}

TEST_CASE("#4045 R10: a failing inherit copy in attach_core leaves the PRIOR generation armed and "
          "the staged capture intact (the copy happens before the detach)",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // captures "h", staged
    REQUIRE(rt->staged_baseline_count_for_test() == 1);
    (void)drain_all(*rt);

    // The same-id replace inherits the staged "h"; its copy fails. Nothing was detached yet, so
    // the throw is a plain early return and the rule is still armed on its OLD generation.
    rt->fail_next_inherit_copy_for_test();
    CHECK_THROWS_AS(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true),
                    std::bad_alloc);
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK(rt->staged_baseline_drops() == 0);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Event);
    bool drift_vs_h = false;
    for (const auto& e : drain_all(*rt))
        drift_vs_h = drift_vs_h || (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                                    e.drift.expected_value == "h" && e.drift.detected_value == "h2");
    CHECK(drift_vs_h); // RED if the detach had already run: no live arm would have evaluated

    // The seam fires once: a retry attaches and still inherits the staged capture.
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    bool drift_again = false;
    for (const auto& e : drain_all(*rt))
        drift_again = drift_again || (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                                      e.drift.expected_value == "h" && e.drift.detected_value == "h2");
    CHECK(drift_again);
}


// ── #4045: re-push inheritance guards and the stop-time sweep contract ─────────────────────
TEST_CASE("#4045 R11: an explicit expected_hash re-push is NOT overridden by a staged leftover",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>(); // "h"
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    rt->evaluate_key(key, EvalReason::Initial); // captured "h" and staged
    REQUIRE(rt->staged_baseline_count_for_test() == 1);
    (void)drain_all(*rt);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1", "explicit"), true));
    rt->evaluate_key(key, EvalReason::Initial);
    bool drift_vs_explicit = false;
    for (const auto& e : drain_all(*rt))
        drift_vs_explicit = drift_vs_explicit ||
                            (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                             e.drift.expected_value == "explicit");
    CHECK(drift_vs_explicit);
}
TEST_CASE("#4045 R11b: same, with the staging retry failing at attach (re-read path)",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    const auto key = spark_key(file_spec("/a"));
    rt->fail_next_stage_baseline_for_test(2);
    rt->evaluate_key(key, EvalReason::Initial); // not staged
    (void)drain_all(*rt);
    r->file = read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h2"});
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1", "explicit"), true));
    rt->evaluate_key(key, EvalReason::Initial);
    bool drift_vs_explicit = false;
    for (const auto& e : drain_all(*rt))
        drift_vs_explicit = drift_vs_explicit ||
                            (e.domain == OutboxDomain::Compliance && !e.drift.compliant &&
                             e.drift.expected_value == "explicit");
    CHECK(drift_vs_explicit);
}
TEST_CASE("#4045 R12: a kind-switching re-push with a staged leftover counts no spurious drop",
          "[spark][runtime][baseline]") {
    // baseline_on_arm_file is three clauses (hash kind, empty authored hash, file params). The
    // kind and params clauses mask each other for any realistic rule: dropping either ONE alone
    // stays green here (the other still excludes the rule), so this case goes RED only when
    // both are dropped; the authored-hash clause is pinned by R11 and R11b.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial);
    REQUIRE(rt->staged_baseline_count_for_test() == 1);
    REQUIRE(rt->attach_rule("r1", svc_spec("svc"), svc_running_rule("r1"), true));
    CHECK(rt->staged_baseline_drops() == 0);
}
TEST_CASE("#4045 R13: the stop-time sweep is idempotent (a staged generation is not staged again)",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->fail_next_stage_baseline_for_test();
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // unstaged
    CHECK(rt->stage_unstaged_baselines() == 0);
    REQUIRE(rt->staged_baseline_count_for_test() == 1);
    const auto snap = rt->snapshot_staged_baselines();
    rt->erase_staged_baselines_if_unchanged(snap); // "persisted"
    REQUIRE(rt->staged_baseline_count_for_test() == 0);
    CHECK(rt->stage_unstaged_baselines() == 0);
    CHECK(rt->staged_baseline_count_for_test() == 0);
    CHECK(rt->staged_baseline_drops() == 1); // the arm-time failure only: no second attempt
}
TEST_CASE("#4045 R13b: a sweep whose staging failed leaves the capture retryable",
          "[spark][runtime][baseline]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_hash_rule("r1"), true));
    rt->fail_next_stage_baseline_for_test(2);
    rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Initial); // unstaged (fail 1)
    CHECK(rt->stage_unstaged_baselines() == 1);                        // fail 2: still unstaged
    REQUIRE(rt->staged_baseline_count_for_test() == 0);
    CHECK(rt->stage_unstaged_baselines() == 0); // the flag stayed set, so the next call retries
    CHECK(rt->staged_baseline_count_for_test() == 1);
    CHECK(rt->staged_baseline_drops() == 2);
}

TEST_CASE("#4045 R14: the stop-time sweep runs only AFTER the runtime began stopping",
          "[spark][runtime][baseline]") {
    // GuardianEngine::stop() sweeps after the runtime's begin_stop(), so no commit can stage
    // between the sweep and the final flush (evaluate_key's commit refuses once stopping_).
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    CHECK(rt->unstaged_sweep_stopping_for_test() == -1); // not run yet
    (void)rt->stage_unstaged_baselines();
    CHECK(rt->unstaged_sweep_stopping_for_test() == 0);
    rt->begin_stop();
    (void)rt->stage_unstaged_baselines();
    CHECK(rt->unstaged_sweep_stopping_for_test() == 1);
}

// ── #5605: the lock-free mirror of the staging map's size ─────────────────────────────────────
// staged_baseline_count_ is written only under registry_mu_, by store(size()) at the two sites
// that change the map's size, and read lock-free by the persister. Every case below requires
// mirror == staged_baseline_count_for_test() (the map's real size) after each operation.
namespace {
void check_mirror_matches(const GuardianSparkRuntime& rt) {
    CHECK(rt.staged_baseline_count_mirror_for_test() == rt.staged_baseline_count_for_test());
    CHECK(rt.staged_baseline_count_source()->load() == rt.staged_baseline_count_for_test());
}
} // namespace

TEST_CASE("#5605 T1: the staging mirror tracks every insert",
          "[spark][runtime][baseline][mirror]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    CHECK(rt->staged_baseline_count_mirror_for_test() == 0);
    rt->stage_baseline_for_test("r1", "/a", "h1");
    check_mirror_matches(*rt);
    rt->stage_baseline_for_test("r2", "/b", "h2");
    check_mirror_matches(*rt);
    rt->stage_baseline_for_test("r3", "/c", "h3");
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 3);
    // First capture wins on one path: a same-path restage is not an insert.
    rt->stage_baseline_for_test("r1", "/a", "other");
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 3);
}

TEST_CASE("#5605 T2: a retarget replace is size-neutral and counts a drop, not a mirror change",
          "[spark][runtime][baseline][mirror]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    rt->stage_baseline_for_test("r1", "/a", "h1");
    REQUIRE(rt->staged_baseline_count_mirror_for_test() == 1);
    REQUIRE(rt->staged_baseline_drops() == 0);
    rt->stage_baseline_for_test("r1", "/b", "h2"); // the same rule_id, another path
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 1);
    CHECK(rt->staged_baseline_drops() == 1);
}

TEST_CASE("#5605 T3: the mirror drops on a matching erase and holds on a stale one",
          "[spark][runtime][baseline][mirror]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    rt->stage_baseline_for_test("r1", "/a", "h1");
    rt->stage_baseline_for_test("r2", "/b", "h2");
    auto got = rt->snapshot_staged_baselines();
    REQUIRE(got.size() == 2);
    check_mirror_matches(*rt);

    // A stale tuple (the staged hash differs) erases nothing.
    auto stale = got;
    for (auto& c : stale)
        c.hash += "-changed";
    rt->erase_staged_baselines_if_unchanged(stale);
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 2);

    // One matching entry erases exactly one.
    rt->erase_staged_baselines_if_unchanged(std::span<const CapturedBaseline>{got.data(), 1});
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 1);

    rt->erase_staged_baselines_if_unchanged(got);
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 0);
}

TEST_CASE("#5605 T4: a failed staging does not move the mirror (the committed-but-unstaged "
          "residual stays out of the gauge and in the cumulative drop counter)",
          "[spark][runtime][baseline][mirror]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    rt->stage_baseline_for_test("r1", "/a", "h1");
    REQUIRE(rt->staged_baseline_count_mirror_for_test() == 1);
    rt->fail_next_stage_baseline_for_test();
    rt->stage_baseline_for_test("r2", "/b", "h2"); // allocation-failure seam: not staged
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 1);
    CHECK(rt->staged_baseline_drops() == 1);
}

TEST_CASE("#5605 T5: the mirror equals the map size after concurrent staging, snapshots and "
          "erases",
          "[spark][runtime][baseline][mirror]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    constexpr int kThreads = 4;
    constexpr int kPerThread = 200;
    std::atomic<bool> stagers_done{false};
    std::atomic<int> finished{0};
    std::vector<std::thread> stagers;
    std::thread drainer;
    // Declared BEFORE the first thread is created and destroyed AFTER them: a joinable
    // std::thread destructor is std::terminate(), so if a later thread constructor throws (or a
    // check unwinds) this must still stop and join the drainer and every stager already started.
    yuzu::test::ScopeExit join_all{[&] {
        stagers_done.store(true);
        for (auto& th : stagers)
            if (th.joinable())
                th.join();
        if (drainer.joinable())
            drainer.join();
    }};
    for (int t = 0; t < kThreads; ++t) {
        stagers.emplace_back([&, t] {
            for (int i = 0; i < kPerThread; ++i)
                rt->stage_baseline_for_test("r" + std::to_string(t) + "_" + std::to_string(i), "/p",
                                            "h");
            if (finished.fetch_add(1) + 1 == kThreads)
                stagers_done.store(true);
        });
    }
    // One drainer snapshots and erases in a loop, exactly like the persister's pass. The counted
    // self-heal inside snapshot/erase checks the mirror on every iteration (asserted at the end).
    drainer = std::thread([&] {
        while (!stagers_done.load()) {
            const auto got = rt->snapshot_staged_baselines();
            rt->erase_staged_baselines_if_unchanged(got);
        }
    });
    for (auto& th : stagers)
        th.join();
    drainer.join();
    check_mirror_matches(*rt);
    // Drain whatever is left; the mirror must reach exactly zero.
    rt->erase_staged_baselines_if_unchanged(rt->snapshot_staged_baselines());
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 0);
    CHECK(rt->staged_baseline_mirror_resyncs_for_test() == 0); // no write site ever drifted
}

TEST_CASE("#5605 T6: a mirror that disagrees with the map is repaired and counted, never an abort",
          "[spark][runtime][baseline][mirror]") {
    auto rt = make_rt(std::make_shared<FakeReader>(), std::make_shared<FakeBackend>());
    rt->stage_baseline_for_test("r1", "/a", "h1");
    rt->stage_baseline_for_test("r2", "/b", "h2");
    REQUIRE(rt->staged_baseline_mirror_resyncs_for_test() == 0);

    // snapshot_staged_baselines() repairs a skewed mirror (here too high) and counts it once.
    rt->skew_staged_baseline_mirror_for_test(7);
    auto got = rt->snapshot_staged_baselines();
    CHECK(got.size() == 2); // the snapshot is read from the map, not from the mirror
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 2);
    CHECK(rt->staged_baseline_mirror_resyncs_for_test() == 1);

    // erase_staged_baselines_if_unchanged() repairs a skew in the other direction (too low) and
    // increments the counter again. The second occurrence is counted; the log line is not
    // observable from here, so only the counter is asserted.
    rt->skew_staged_baseline_mirror_for_test(0);
    rt->erase_staged_baselines_if_unchanged(std::span<const CapturedBaseline>{got.data(), 1});
    check_mirror_matches(*rt);
    CHECK(rt->staged_baseline_count_mirror_for_test() == 1);
    CHECK(rt->staged_baseline_mirror_resyncs_for_test() == 2);

    // A consistent mirror is left alone: no further count.
    (void)rt->snapshot_staged_baselines();
    rt->erase_staged_baselines_if_unchanged(std::span<const CapturedBaseline>{});
    CHECK(rt->staged_baseline_mirror_resyncs_for_test() == 2);
}

// ── #5718: VerdictResync (a census resync after server-state loss) ─────────────────────────
// An Armed skip under VerdictResync::Yes marks the committed generation owed a fresh verdict
// (RuleGeneration::force_verdict); the next pass for its key resets the scratch emit decider, so
// a healthy unchanged rule emits a new, stamped verdict WITHOUT any backend arm or disarm. Every
// case here drains the rule's first verdict BEFORE the forced step and then requires a NEW entry
// (new event_id, nonzero (boot_epoch, emit_seq) pair above the earlier one); a count alone would
// pass against the stale first edge. The injected clock is a SettableClock, so the drift cases
// stay inside the debounce window (1000 ms, RuleAssertion::debounce_ms) by construction.

namespace {
constexpr std::uint64_t k5718Epoch = 1'790'000'718ULL;
using VResync5718 = GuardianSparkRuntime::VerdictResync;

ReadResult<FileSnapshot> hashed_file_5718(const std::string& hash) {
    return read_known(FileSnapshot{.exists = true, .size = 4, .hash = hash});
}

struct ResyncRig5718 {
    std::shared_ptr<FakeReader> reader = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> backend = std::make_shared<FakeBackend>();
    SettableClock clock;
    std::shared_ptr<GuardianSparkRuntime> rt;
    explicit ResyncRig5718(std::size_t outbox_capacity = 4096) {
        GuardianSparkRuntime::Config cfg;
        cfg.outbox_capacity = outbox_capacity;
        cfg.emit_seq_source = std::make_shared<GuardianEmitSeqSource>(k5718Epoch);
        rt = make_rt_with_clock(reader, backend, clock, cfg);
    }
    /// Arm (blocking overload, resync No), run the first Known eval, assert the rule no longer owes
    /// it, and return what that first eval put on the outbox (the rule's earlier verdict).
    std::vector<OutboxEntry> arm_and_drain(const std::string& rid, const SparkSpec& spec,
                                           const RuleAssertion& assertion) {
        REQUIRE(rt->attach_rule(rid, spec, assertion, true));
        const auto key = spark_key(spec);
        rt->evaluate_key(key, EvalReason::Initial);
        REQUIRE(rt->pending_initial(key).empty());
        // drain_all also removes the armed lifecycle entry (it returns Sent for every entry and
        // keeps only the non-lifecycle ones), so the earlier arm leaves nothing behind.
        return drain_all(*rt);
    }
    std::expected<GuardianSparkRuntime::ArmOutcome, GuardianSparkRuntime::ArmError>
    resync(const std::string& rid, const SparkSpec& spec, const RuleAssertion& assertion,
           VResync5718 mode = VResync5718::Yes) {
        return rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, rid, spec, assertion, true, mode);
    }
    /// A Yes request that succeeded AND marked the committed generation.
    bool resync_marks(const std::string& rid, const SparkSpec& spec, const RuleAssertion& assertion) {
        const auto res = resync(rid, spec, assertion, VResync5718::Yes);
        return res.has_value() && res->verdict_forced;
    }
};

/// A verdict is FRESH when it is not the earlier one: a new event_id, the nonzero wire pair, a
/// sequence strictly above the earlier entry's, and the expected compliance polarity.
void check_fresh_verdict_5718(const OutboxEntry& e, const OutboxEntry& earlier, bool compliant) {
    REQUIRE(earlier.seq > 0);
    REQUIRE(earlier.boot_epoch == k5718Epoch);
    CHECK(e.domain == OutboxDomain::Compliance);
    CHECK(e.drift.compliant == compliant);
    CHECK_FALSE(e.event_id.empty());
    CHECK(e.event_id != earlier.event_id);
    CHECK(e.boot_epoch != 0);
    CHECK(e.boot_epoch == k5718Epoch);
    CHECK(e.seq > earlier.seq);
    const auto ev = guardian_outbox_entry_to_event(e, "linux");
    CHECK(ev.boot_epoch() == k5718Epoch);
    CHECK(ev.emit_seq() == e.seq);
    CHECK(ev.event_type() == (compliant ? "guard.compliant" : "drift.detected"));
}

/// Pass-through that sweeps exactly as the priority lane does, without starting any thread.
void sweep_priority_5718(GuardianSparkRuntime& rt) {
    ConvergenceScheduler sched{rt};
    sched.sweep_pending_initial();
}
} // namespace

TEST_CASE("#5718 case 1: a healthy unchanged rule under VerdictResync::Yes emits one fresh "
          "compliant verdict and touches no backend",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    REQUIRE(first[0].drift.compliant);
    REQUIRE(rig.rt->pending_initial(key).empty()); // the initial verdict is drained, not owed

    const int arms = rig.backend->arms.load();
    const int arm_entries = rig.backend->arm_entries.load();
    const int disarms = rig.backend->disarms.load();
    const int disarm_entries = rig.backend->disarm_entries.load();

    const auto res = rig.resync("r1", spec, file_exists_rule("r1", true));
    REQUIRE(res.has_value());
    CHECK(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Armed);
    CHECK(res->skipped);
    CHECK(res->verdict_forced);
    CHECK(rig.rt->keys_with_forced_verdict() == std::vector<std::string>{key});

    sweep_priority_5718(*rig.rt);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/true);
    CHECK(got[0].rule_id == "r1");

    // Nothing was torn down or re-armed, and the bits are spent.
    CHECK(rig.backend->arms.load() == arms);
    CHECK(rig.backend->arm_entries.load() == arm_entries);
    CHECK(rig.backend->disarms.load() == disarms);
    CHECK(rig.backend->disarm_entries.load() == disarm_entries);
    CHECK(drain_lifecycle(*rig.rt).empty());
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    // The request is satisfied once: a second sweep reads nothing and emits nothing.
    const int reads = rig.reader->reads.load();
    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads);
    CHECK(drain_all(*rig.rt).empty());
}

TEST_CASE("#5718 case 2: a forced drift pass INSIDE the debounce window emits the CURRENT "
          "values; the same pass without the bit emits nothing",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    rig.reader->file = hashed_file_5718("bad1");
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_hash_rule("r1", "good"));
    REQUIRE(first.size() == 1);
    REQUIRE_FALSE(first[0].drift.compliant);
    REQUIRE(first[0].drift.detected_value == "bad1");

    // 100 ms after the first drift emit: well inside the 1000 ms window, so the identical
    // observation is debounce-folded. The reader's snapshot has CHANGED since the first edge.
    rig.clock.advance(100);
    rig.reader->file = hashed_file_5718("bad2");

    // Control: no bit. The pass is folded (nothing on the wire), so the resync below is the only
    // reason an event appears. If this emitted, the case would prove nothing about the bit.
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(drain_all(*rig.rt).empty());

    const auto res = rig.resync("r1", spec, file_hash_rule("r1", "good"));
    REQUIRE(res.has_value());
    REQUIRE(res->verdict_forced);
    sweep_priority_5718(*rig.rt);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/false);
    CHECK(got[0].drift.detected_value == "bad2"); // the CURRENT value, not the first edge's
    CHECK(got[0].drift.expected_value == "good");

    // The forced pass moved last_emit to the (unchanged) clock, so an unforced pass is folded again.
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(drain_all(*rig.rt).empty());
}

TEST_CASE("#5718 case 2b (characterisation): an UNFORCED drift pass after the debounce window "
          "re-emits by itself, so a forced drift verdict is not what keeps a drifted row alive",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    rig.reader->file = hashed_file_5718("bad1");
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_hash_rule("r1", "good"));
    REQUIRE(first.size() == 1);

    rig.clock.advance(1500); // past the 1000 ms window
    rig.reader->file = hashed_file_5718("bad2");
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    CHECK_FALSE(got[0].drift.compliant);
    CHECK(got[0].drift.detected_value == "bad2");
    CHECK(got[0].event_id != first[0].event_id);
}

TEST_CASE("#5718 case 3: a forced drift inside the window carries the folded suppressed count "
          "in collapsed_count",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    rig.reader->file = hashed_file_5718("bad1");
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_hash_rule("r1", "good"));
    REQUIRE(first.size() == 1);

    rig.clock.advance(100);
    for (int i = 0; i < 3; ++i) // three unforced passes, each debounce-folded into `suppressed`
        rig.rt->evaluate_key(key, EvalReason::Convergence);
    REQUIRE(drain_all(*rig.rt).empty());

    REQUIRE(rig.resync_marks("r1", spec, file_hash_rule("r1", "good")));
    sweep_priority_5718(*rig.rt);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/false);
    CHECK(got[0].drift.collapsed_count == 3);
    const auto ev = guardian_outbox_entry_to_event(got[0], "linux");
    CHECK(ev.drift_rate() == 3.0);
}

TEST_CASE("#5718 case 4: VerdictResync::No (and the defaulted overload) marks nothing and "
          "emits nothing",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);

    SECTION("explicit No") {
        const auto res = rig.resync("r1", spec, file_exists_rule("r1", true), VResync5718::No);
        REQUIRE(res.has_value());
        CHECK(res->skipped);
        CHECK_FALSE(res->verdict_forced);
    }
    SECTION("the defaulted parameter of the pre-#5718 call shape") {
        const auto res = rig.rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", spec,
                                             file_exists_rule("r1", true), true);
        REQUIRE(res.has_value());
        CHECK(res->skipped);
        CHECK_FALSE(res->verdict_forced);
    }
    CHECK(rig.rt->keys_with_forced_verdict().empty());
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);

    const int reads = rig.reader->reads.load();
    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads);
    CHECK(drain_all(*rig.rt).empty());
}

TEST_CASE("#5718 case 5: a rule armed but never Known emits exactly ONE verdict at its first "
          "Known eval and both bits clear",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    REQUIRE(rig.rt->attach_rule("r1", spec, file_exists_rule("r1", true), true));
    REQUIRE(rig.rt->pending_initial(key) == std::vector<std::string>{"r1"}); // still owes its first

    const auto res = rig.resync("r1", spec, file_exists_rule("r1", true));
    REQUIRE(res.has_value());
    REQUIRE(res->verdict_forced);
    // Both worklists name the key; one sweep must evaluate it once.
    CHECK(rig.rt->keys_with_forced_verdict() == std::vector<std::string>{key});
    CHECK(rig.rt->keys_with_pending_initial() == std::vector<std::string>{key});

    const int reads = rig.reader->reads.load();
    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads + 1);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    CHECK(got[0].drift.compliant);
    CHECK(got[0].boot_epoch == k5718Epoch);
    CHECK(got[0].seq > 0);
    CHECK(rig.rt->pending_initial(key).empty());
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);

    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads + 1);
    CHECK(drain_all(*rig.rt).empty());
}

TEST_CASE("#5718 case 6: a Reobserved skip (own arm still in flight) sets no bit; exactly one "
          "verdict follows when the arm commits",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    rig.backend->hang_next_arm.store(true);
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{rig.backend.get()};

    const auto first = rig.resync("r1", spec, file_exists_rule("r1", true), VResync5718::No);
    REQUIRE(first.has_value());
    REQUIRE(rig.backend->wait_entered_hang(std::chrono::seconds(30)));
    CHECK(first->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);

    // The identical push under Yes while that arm is in flight: a Reobserved skip.
    const auto again = rig.resync("r1", spec, file_exists_rule("r1", true), VResync5718::Yes);
    REQUIRE(again.has_value());
    CHECK(again->skipped);
    CHECK_FALSE(again->verdict_forced);
    CHECK(rig.rt->keys_with_forced_verdict().empty());
    CHECK_FALSE(rig.rt->force_verdict_state_for_test("r1").has_value()); // nothing committed yet

    rig.backend->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rig.rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    REQUIRE(yuzu::test::spin_until([&] { return !rig.rt->pending_initial(key).empty(); },
                                   std::chrono::seconds(10)));
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    // The committed arm reseeded pending_initial, so the first Known eval emits by itself, once.
    sweep_priority_5718(*rig.rt);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    CHECK(got[0].drift.compliant);
    sweep_priority_5718(*rig.rt);
    CHECK(drain_all(*rig.rt).empty());
}

namespace {
/// Fill a capacity-2 outbox with two drifting fillers on keys /d and /e (reader reports the file
/// present, a filler expects it absent). Callers first drain every forced rule's own entry: the
/// outbox coalesces per (domain, rule_id), and a coalesce always succeeds, so a rejection needs
/// the forced rule's entry to be absent and the buffer full of OTHER rules' entries.
void fill_outbox_with_fillers_5718(ResyncRig5718& rig) {
    REQUIRE(rig.rt->attach_rule("d1", file_spec("/d"), file_exists_rule("d1", false), true));
    REQUIRE(rig.rt->attach_rule("d2", file_spec("/e"), file_exists_rule("d2", false), true));
    rig.rt->evaluate_key(spark_key(file_spec("/d")), EvalReason::Initial);
    rig.rt->evaluate_key(spark_key(file_spec("/e")), EvalReason::Initial);
    REQUIRE(rig.rt->outbox_size() == 2);
}
} // namespace

TEST_CASE("#5718 case 7: outbox full defers the forced pass; three further priority sweeps read "
          "nothing; a type-lane pass then emits once and clears both bits",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig(/*outbox_capacity=*/2);
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    fill_outbox_with_fillers_5718(rig);
    const auto drops = rig.rt->outbox_backpressure_drops();

    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
    sweep_priority_5718(*rig.rt); // the one priority attempt: rejected at the outbox
    CHECK(rig.rt->outbox_backpressure_drops() == drops + 1);
    {
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK(st->forced);   // still owed
        CHECK(st->deferred); // but off the priority worklist
    }
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    // Count READS at the reader, not sweeps: every other key is idle, so any read here would be
    // this key's.
    const int reads = rig.reader->reads.load();
    for (int i = 0; i < 3; ++i)
        sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads);
    CHECK(rig.rt->outbox_backpressure_drops() == drops + 1);

    // Make space, then a pass for another reason (the key's type lane, called directly).
    const auto fillers = drain_all(*rig.rt);
    REQUIRE(fillers.size() == 2);
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(rig.reader->reads.load() == reads + 1);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/true);
    CHECK(got[0].rule_id == "r1");
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);
}

TEST_CASE("#5718 case 8: a second request after a rejection clears the deferral and earns one "
          "more priority read",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig(/*outbox_capacity=*/2);
    const auto spec = file_spec("/a");
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    fill_outbox_with_fillers_5718(rig);

    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
    sweep_priority_5718(*rig.rt); // rejected, deferred
    REQUIRE(rig.rt->force_verdict_state_for_test("r1")->deferred);
    REQUIRE(rig.rt->keys_with_forced_verdict().empty());

    const auto again = rig.resync("r1", spec, file_exists_rule("r1", true));
    REQUIRE(again.has_value());
    CHECK(again->verdict_forced);
    {
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK(st->forced);
        CHECK_FALSE(st->deferred); // the deferral is cleared by the new request
    }
    CHECK(rig.rt->keys_with_forced_verdict().size() == 1);

    const int reads = rig.reader->reads.load();
    sweep_priority_5718(*rig.rt); // exactly one more attempt; the outbox is still full
    CHECK(rig.reader->reads.load() == reads + 1);
    CHECK(rig.rt->force_verdict_state_for_test("r1")->deferred);
    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads + 1);

    // With space, a third request is served by its priority attempt.
    REQUIRE(drain_all(*rig.rt).size() == 2);
    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
    sweep_priority_5718(*rig.rt);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/true);
}

TEST_CASE("#5718 case 9 (freshness contract): a request landing during an in-flight pass is "
          "served by that pass, exactly once",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    REQUIRE(rig.rt->pending_initial(key).empty());

    std::mutex m;
    std::condition_variable cv;
    bool entered = false;
    bool go = false;
    std::atomic<bool> first_read{true};
    rig.reader->on_read = [&] {
        if (!first_read.exchange(false))
            return;
        std::unique_lock lk{m};
        entered = true;
        cv.notify_all();
        cv.wait_for(lk, std::chrono::seconds(30), [&] { return go; });
    };
    const auto release = [&] {
        {
            std::lock_guard lk{m};
            go = true;
        }
        cv.notify_all();
    };

    std::thread pass{[&] { rig.rt->evaluate_key(key, EvalReason::Convergence); }};
    struct Joiner {
        std::thread& t;
        decltype(release)& rel;
        ~Joiner() {
            rel();
            if (t.joinable())
                t.join();
        }
    } joiner{pass, release};
    {
        std::unique_lock lk{m};
        REQUIRE(cv.wait_for(lk, std::chrono::seconds(30), [&] { return entered; }));
    }

    // The pass is blocked inside its read, before its commit section. The request lands now.
    const auto res = rig.resync("r1", spec, file_exists_rule("r1", true));
    REQUIRE(res.has_value());
    REQUIRE(res->verdict_forced);
    REQUIRE(rig.rt->force_verdict_state_for_test("r1")->forced);

    release();
    pass.join();
    rig.reader->on_read = nullptr;

    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1); // the in-flight pass read the bit at its commit
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/true);
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    const int reads = rig.reader->reads.load();
    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads);
    CHECK(drain_all(*rig.rt).empty());
}

TEST_CASE("#5718 case 10: a rule rebuilt or detached with the bit set is not served by it",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
    REQUIRE(rig.rt->keys_with_forced_verdict() == std::vector<std::string>{key});

    SECTION("rebuilt by a content change") {
        // The blocking overload with changed content replaces the generation (a rebuild).
        REQUIRE(rig.rt->attach_rule("r1", spec, file_exists_rule_redeployed("r1"), true));
        CHECK(rig.rt->keys_with_forced_verdict().empty());
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->forced); // the bit died with the old generation
        CHECK_FALSE(st->deferred);

        // The new generation owes its OWN first verdict; that is one entry, not two.
        sweep_priority_5718(*rig.rt);
        const auto got = drain_all(*rig.rt);
        REQUIRE(got.size() == 1);
        sweep_priority_5718(*rig.rt);
        CHECK(drain_all(*rig.rt).empty());
    }
    SECTION("detached") {
        rig.rt->detach_rule("r1");
        CHECK(rig.rt->keys_with_forced_verdict().empty());
        CHECK_FALSE(rig.rt->force_verdict_state_for_test("r1").has_value());
        const int reads = rig.reader->reads.load();
        sweep_priority_5718(*rig.rt);
        CHECK(rig.reader->reads.load() == reads);
        CHECK(drain_all(*rig.rt).empty());
    }
}

TEST_CASE("#5718 case 11: two rules on one key, one forced: one read, one forced verdict, the "
          "sibling silent",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    REQUIRE(rig.rt->attach_rule("r1", spec, file_exists_rule("r1", true), true));
    REQUIRE(rig.rt->attach_rule("r2", spec, file_exists_rule("r2", true), true));
    rig.rt->evaluate_key(spark_key(spec), EvalReason::Initial);
    const auto firsts = drain_all(*rig.rt);
    REQUIRE(firsts.size() == 2);
    const OutboxEntry* first_r1 = firsts[0].rule_id == "r1" ? &firsts[0] : &firsts[1];

    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
    CHECK(rig.rt->keys_with_forced_verdict().size() == 1);

    const int reads = rig.reader->reads.load();
    sweep_priority_5718(*rig.rt);
    CHECK(rig.reader->reads.load() == reads + 1);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    CHECK(got[0].rule_id == "r1");
    check_fresh_verdict_5718(got[0], *first_r1, /*compliant=*/true);
    const auto sibling = rig.rt->force_verdict_state_for_test("r2");
    REQUIRE(sibling.has_value());
    CHECK_FALSE(sibling->forced);
}

TEST_CASE("#5718 case 12: a capped worklist advances one key per sweep, and a rejected key "
          "never blocks the others",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig(/*outbox_capacity=*/2);
    const std::vector<std::string> rules{"r1", "r2", "r3"};
    const std::vector<std::string> paths{"/a", "/b", "/c"};
    std::map<std::string, OutboxEntry> firsts;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto got = rig.arm_and_drain(rules[i], file_spec(paths[i]),
                                           file_exists_rule(rules[i], true));
        REQUIRE(got.size() == 1);
        firsts.emplace(rules[i], got[0]);
    }
    fill_outbox_with_fillers_5718(rig);
    for (std::size_t i = 0; i < rules.size(); ++i)
        REQUIRE(rig.resync_marks(rules[i], file_spec(paths[i]), file_exists_rule(rules[i], true)));
    REQUIRE(rig.rt->keys_with_forced_verdict().size() == 3);

    // Outbox full: each capped sweep names ONE key, evaluates it (rejected, deferred) and the
    // next sweep names a DIFFERENT one; after three there is nothing left.
    std::set<std::string> served;
    for (int i = 0; i < 3; ++i) {
        const auto page = rig.rt->keys_with_forced_verdict(1);
        REQUIRE(page.size() == 1);
        CHECK(served.insert(page[0]).second); // never a key already tried
        rig.rt->evaluate_key(page[0], EvalReason::Convergence);
    }
    CHECK(served.size() == 3);
    CHECK(rig.rt->keys_with_forced_verdict(1).empty());
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    // With space and a fresh request each, a capped worklist serves one key per sweep.
    REQUIRE(drain_all(*rig.rt).size() == 2); // the fillers
    for (std::size_t i = 0; i < rules.size(); ++i)
        REQUIRE(rig.resync_marks(rules[i], file_spec(paths[i]), file_exists_rule(rules[i], true)));
    std::set<std::string> served_again;
    std::vector<OutboxEntry> got; // drained per sweep: the outbox holds only two entries
    for (int i = 0; i < 3; ++i) {
        const auto page = rig.rt->keys_with_forced_verdict(1);
        REQUIRE(page.size() == 1);
        CHECK(served_again.insert(page[0]).second);
        rig.rt->evaluate_key(page[0], EvalReason::Convergence);
        for (auto& e : drain_all(*rig.rt))
            got.push_back(std::move(e));
    }
    CHECK(served_again.size() == 3);
    CHECK(rig.rt->keys_with_forced_verdict(1).empty());
    REQUIRE(got.size() == 3);
    std::set<std::string> verdict_rules;
    for (const auto& e : got) {
        verdict_rules.insert(e.rule_id);
        check_fresh_verdict_5718(e, firsts.at(e.rule_id), /*compliant=*/true);
    }
    CHECK(verdict_rules == std::set<std::string>{"r1", "r2", "r3"});
}

TEST_CASE("#5718 case 13: an Unknown read on the forced pass emits the guard.unhealthy edge and "
          "clears both bits",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));

    rig.reader->file = read_unknown<FileSnapshot>("io");
    sweep_priority_5718(*rig.rt);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    CHECK(got[0].domain == OutboxDomain::Health);
    CHECK_FALSE(got[0].healthy);
    CHECK(got[0].event_id != first[0].event_id);
    CHECK(got[0].boot_epoch == k5718Epoch);
    CHECK(got[0].seq > first[0].seq);
    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);
    CHECK(rig.rt->keys_with_forced_verdict().empty());
}

namespace {
/// A waker whose COPY throws while `armed` is set. std::function copies the stored callable, so
/// the runtime's `waker = pending_initial_waker_` at the Armed skip runs this copy constructor.
struct ThrowOnCopyWaker5718 {
    std::shared_ptr<std::atomic<bool>> armed;
    std::shared_ptr<std::atomic<int>> calls;
    ThrowOnCopyWaker5718(std::shared_ptr<std::atomic<bool>> a, std::shared_ptr<std::atomic<int>> c)
        : armed(std::move(a)), calls(std::move(c)) {}
    ThrowOnCopyWaker5718(const ThrowOnCopyWaker5718& o) : armed(o.armed), calls(o.calls) {
        if (armed->load())
            throw std::runtime_error("waker copy boom");
    }
    ThrowOnCopyWaker5718(ThrowOnCopyWaker5718&&) noexcept = default;
    ThrowOnCopyWaker5718& operator=(const ThrowOnCopyWaker5718&) = default;
    ThrowOnCopyWaker5718& operator=(ThrowOnCopyWaker5718&&) noexcept = default;
    void operator()() const { calls->fetch_add(1); }
};
} // namespace

TEST_CASE("#5718 case 15: a throwing waker copy at the skip propagates and leaves no bit set",
          "[spark][runtime][5718]") {
    // The waker is copied BEFORE any mutation at the skip, so the throw leaves nothing behind.
    // The exception propagates out of attach_rule (it is not swallowed into a plain skip result).
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);

    auto armed = std::make_shared<std::atomic<bool>>(false);
    auto calls = std::make_shared<std::atomic<int>>(0);
    rig.rt->set_pending_initial_waker(ThrowOnCopyWaker5718{armed, calls});
    const int arms = rig.backend->arms.load();
    const int disarms = rig.backend->disarms.load();

    armed->store(true);
    CHECK_THROWS_AS(rig.resync("r1", spec, file_exists_rule("r1", true)), std::runtime_error);
    armed->store(false);

    const auto st = rig.rt->force_verdict_state_for_test("r1");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->forced);
    CHECK_FALSE(st->deferred);
    CHECK(rig.rt->keys_with_forced_verdict().empty());
    CHECK(calls->load() == 0); // the waker was never invoked
    CHECK(rig.backend->arms.load() == arms);
    CHECK(rig.backend->disarms.load() == disarms);
    CHECK(rig.rt->rule_count() == 1);

    // The rule is intact: the same request now succeeds, sets the bit and invokes the waker once.
    const auto res = rig.resync("r1", spec, file_exists_rule("r1", true));
    REQUIRE(res.has_value());
    CHECK(res->verdict_forced);
    CHECK(calls->load() == 1);
    CHECK(rig.rt->force_verdict_state_for_test("r1")->forced);
    rig.rt->set_pending_initial_waker({});
}

// ── #5718 governance round: freshness contract, stop and rebuild matrix ────────────────
namespace {
/// Holds the FIRST reader call of one evaluate_key pass blocked inside the reader, i.e. before the
/// pass's commit section, until release_and_join(). Every wait is bounded (30 s) and the
/// destructor always releases and joins, so a failing REQUIRE cannot wedge the binary. The reader
/// returns its `file` member only AFTER on_read returns, so a change made to the reader during the
/// hold is what the held pass reads: the cases below change the target only AFTER
/// release_and_join() (the read has returned), which is what the freshness contract is about.
struct HeldRead5718 {
    ResyncRig5718& rig;
    std::mutex m;
    std::condition_variable cv;
    bool entered{false};
    bool go{false};
    std::atomic<bool> first_read{true};
    std::thread pass;

    explicit HeldRead5718(ResyncRig5718& r) : rig(r) {
        rig.reader->on_read = [this] {
            if (!first_read.exchange(false))
                return;
            std::unique_lock lk{m};
            entered = true;
            cv.notify_all();
            cv.wait_for(lk, std::chrono::seconds(30), [this] { return go; });
        };
    }
    void start(const std::string& key, EvalReason reason) {
        pass = std::thread{[this, key, reason] { rig.rt->evaluate_key(key, reason); }};
        std::unique_lock lk{m};
        REQUIRE(cv.wait_for(lk, std::chrono::seconds(30), [this] { return entered; }));
    }
    void release_and_join() {
        {
            std::lock_guard lk{m};
            go = true;
        }
        cv.notify_all();
        if (pass.joinable())
            pass.join();
        rig.reader->on_read = nullptr;
    }
    ~HeldRead5718() { release_and_join(); }
    HeldRead5718(const HeldRead5718&) = delete;
    HeldRead5718& operator=(const HeldRead5718&) = delete;
};

// Measures how long `fn` takes. steady_clock is used for MEASURING only (never for path salting).
// The held-read cases use it to prove that a lifecycle call does not wait for the held pass.
template <class Fn>
std::chrono::steady_clock::duration elapsed_5718(Fn&& fn) {
    const auto t0 = std::chrono::steady_clock::now();
    std::forward<Fn>(fn)();
    return std::chrono::steady_clock::now() - t0;
}
// Well below the 30 s bound on the held read, so a call that waited on the held pass fails.
constexpr std::chrono::seconds kNoWaitBound5718{10};

ReadResult<FileSnapshot> absent_file_5718() {
    return read_known(FileSnapshot{.exists = false});
}
} // namespace

TEST_CASE("#5718 case 16 (freshness contract): a verdict forced from a read that predates the "
          "request is stale for at most one read; a change AFTER that read still emits its edge "
          "and the census ends at the truth",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);

    SECTION("compliant at the read, the target drifts after it returns") {
        const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
        REQUIRE(first.size() == 1);
        std::vector<OutboxEntry> emitted;

        HeldRead5718 held{rig};
        held.start(key, EvalReason::Convergence);
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true))); // SET mid-read
        held.release_and_join();
        for (auto& e : drain_all(*rig.rt))
            emitted.push_back(std::move(e));
        REQUIRE(emitted.size() == 1);
        check_fresh_verdict_5718(emitted[0], first[0], /*compliant=*/true); // the pre-SET read

        // The target changes only now, after the read returned and the forced pass committed.
        rig.reader->file = absent_file_5718();
        rig.rt->evaluate_key(key, EvalReason::Convergence);
        for (auto& e : drain_all(*rig.rt))
            emitted.push_back(std::move(e));
        REQUIRE(emitted.size() == 2);
        CHECK_FALSE(emitted[1].drift.compliant); // the drift edge was NOT swallowed
        CHECK(emitted[1].domain == OutboxDomain::Compliance);
        CHECK(emitted[1].boot_epoch == k5718Epoch);
        CHECK(emitted[1].seq > emitted[0].seq); // the later edge wins by sequence
        CHECK(emitted.back().drift.compliant == false); // census = truth (the file is absent)

        // Steady state: the same observation again is silent, and nothing is still owed.
        rig.rt->evaluate_key(key, EvalReason::Convergence);
        CHECK(drain_all(*rig.rt).empty());
        CHECK(rig.rt->keys_with_forced_verdict().empty());
    }
    SECTION("drifted at the read, the target is repaired after it returns") {
        rig.reader->file = hashed_file_5718("bad1");
        const auto first = rig.arm_and_drain("r1", spec, file_hash_rule("r1", "good"));
        REQUIRE(first.size() == 1);
        REQUIRE_FALSE(first[0].drift.compliant);
        std::vector<OutboxEntry> emitted;

        HeldRead5718 held{rig};
        held.start(key, EvalReason::Convergence);
        REQUIRE(rig.resync_marks("r1", spec, file_hash_rule("r1", "good")));
        held.release_and_join();
        for (auto& e : drain_all(*rig.rt))
            emitted.push_back(std::move(e));
        REQUIRE(emitted.size() == 1);
        check_fresh_verdict_5718(emitted[0], first[0], /*compliant=*/false);

        rig.reader->file = hashed_file_5718("good");
        rig.rt->evaluate_key(key, EvalReason::Convergence);
        for (auto& e : drain_all(*rig.rt))
            emitted.push_back(std::move(e));
        REQUIRE(emitted.size() == 2);
        CHECK(emitted[1].drift.compliant); // the compliant edge was NOT swallowed
        CHECK(emitted[1].seq > emitted[0].seq);
        CHECK(emitted.back().drift.compliant == true); // census = truth (the hash matches)

        rig.rt->evaluate_key(key, EvalReason::Convergence);
        CHECK(drain_all(*rig.rt).empty());
        CHECK(rig.rt->keys_with_forced_verdict().empty());
    }
}

TEST_CASE("#5718 case 17: a forced bit set before stop is never served after it, and nothing "
          "hangs",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);

    SECTION("stop between the request and the next pass") {
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
        rig.rt->begin_stop();
        const int reads = rig.reader->reads.load();
        CHECK(rig.rt->keys_with_forced_verdict().empty()); // stopped rules leave the worklist
        sweep_priority_5718(*rig.rt);
        rig.rt->evaluate_key(key, EvalReason::Convergence);
        rig.rt->evaluate_key(key, EvalReason::Event);
        CHECK(rig.reader->reads.load() == reads); // no pass reads once stopping
        CHECK(drain_all(*rig.rt).empty());
    }
    SECTION("stop lands while the forced pass is blocked in its read") {
        HeldRead5718 held{rig};
        held.start(key, EvalReason::Convergence);
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
        // begin_stop must not wait for the held pass.
        CHECK(elapsed_5718([&] { rig.rt->begin_stop(); }) < kNoWaitBound5718);
        held.release_and_join();
        // The pass reached its commit section after stop: it returns at the stopping gate, so the
        // verdict it would have forced is dropped, never emitted late.
        CHECK(drain_all(*rig.rt).empty());
        sweep_priority_5718(*rig.rt);
        CHECK(drain_all(*rig.rt).empty());
    }
}

// Case 18 sections: detach_rule, detach_all and a replace while the forced pass is blocked in its
// read all tear the old generation down before the re-attach. The fourth section covers a changed
// re-push with NO detach, where attach_core rebuilds the rule in place: the new generation must not
// inherit the old generation's force bits.
TEST_CASE("#5718 case 18: a rule detached or rebuilt with the bit set leaves no stale bit that "
          "double-emits on the new generation",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);

    // After the teardown, the new generation owes its OWN first verdict and nothing else.
    const auto expect_exactly_one_fresh = [&] {
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->forced);
        CHECK_FALSE(st->deferred);
        CHECK(rig.rt->keys_with_forced_verdict().empty());
        sweep_priority_5718(*rig.rt);
        const auto got = drain_all(*rig.rt);
        REQUIRE(got.size() == 1);
        check_fresh_verdict_5718(got[0], first[0], /*compliant=*/true);
        sweep_priority_5718(*rig.rt);
        rig.rt->evaluate_key(key, EvalReason::Convergence);
        CHECK(drain_all(*rig.rt).empty()); // a stale bit would emit a second time here
    };

    SECTION("detach_rule then an identical re-attach") {
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
        rig.rt->detach_rule("r1");
        REQUIRE(rig.rt->attach_rule("r1", spec, file_exists_rule("r1", true), true));
        expect_exactly_one_fresh();
    }
    SECTION("detach_all then an identical re-attach") {
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
        rig.rt->detach_all();
        REQUIRE(rig.rt->attach_rule("r1", spec, file_exists_rule("r1", true), true));
        expect_exactly_one_fresh();
    }
    SECTION("rebuilt in place by a changed push (no detach before the re-attach)") {
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
        REQUIRE(rig.rt->attach_rule("r1", spec, file_exists_rule("r1", false), true));
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->forced);
        CHECK_FALSE(st->deferred);
        CHECK(rig.rt->keys_with_forced_verdict().empty());
        sweep_priority_5718(*rig.rt);
        const auto got = drain_all(*rig.rt);
        CHECK(got.size() == 1);
        sweep_priority_5718(*rig.rt);
        rig.rt->evaluate_key(key, EvalReason::Convergence);
        CHECK(drain_all(*rig.rt).empty()); // a carried-over bit would emit a second time here
    }
    SECTION("replaced while the forced pass is blocked in its read") {
        HeldRead5718 held{rig};
        held.start(key, EvalReason::Convergence);
        REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
        // Neither the detach nor the re-attach may wait for the held pass.
        CHECK(elapsed_5718([&] { rig.rt->detach_rule("r1"); }) < kNoWaitBound5718);
        bool attached = false;
        CHECK(elapsed_5718([&] {
                  attached = static_cast<bool>(
                      rig.rt->attach_rule("r1", spec, file_exists_rule("r1", true), true));
              }) < kNoWaitBound5718);
        REQUIRE(attached);
        held.release_and_join();
        // The held pass planned the OLD generation; its commit drops it, so it emits nothing.
        CHECK(drain_all(*rig.rt).empty());
        expect_exactly_one_fresh();
    }
}

TEST_CASE("#5718 case 19: a deferred bit stays owed while the outbox is full and is served "
          "exactly once by a later pass of another reason",
          "[spark][runtime][5718]") {
    ResyncRig5718 rig(/*outbox_capacity=*/2);
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto first = rig.arm_and_drain("r1", spec, file_exists_rule("r1", true));
    REQUIRE(first.size() == 1);
    fill_outbox_with_fillers_5718(rig);
    REQUIRE(rig.resync_marks("r1", spec, file_exists_rule("r1", true)));
    sweep_priority_5718(*rig.rt); // the priority attempt is rejected and deferred
    REQUIRE(rig.rt->force_verdict_state_for_test("r1")->deferred);

    // A pass of another reason while the outbox is STILL full is rejected too: nothing is lost,
    // the bit stays owed.
    rig.rt->evaluate_key(key, EvalReason::Event);
    {
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK(st->forced);
        CHECK(st->deferred);
    }

    REQUIRE(drain_all(*rig.rt).size() == 2); // make room (the two fillers)
    rig.rt->evaluate_key(key, EvalReason::Event);
    const auto got = drain_all(*rig.rt);
    REQUIRE(got.size() == 1);
    check_fresh_verdict_5718(got[0], first[0], /*compliant=*/true);
    {
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->forced);
        CHECK_FALSE(st->deferred);
    }

    // Exactly once: no further pass of any kind re-emits it.
    rig.rt->evaluate_key(key, EvalReason::Event);
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    sweep_priority_5718(*rig.rt);
    CHECK(drain_all(*rig.rt).empty());
    CHECK(rig.rt->keys_with_forced_verdict().empty());
}

TEST_CASE("#5718 case 20: a rule that cannot emit a compliant verdict is never marked for a "
          "resync, so the request is refused at the set site and never consumed silently",
          "[spark][runtime][5718]") {
    // A generation attached with emit_compliant_edge == false cannot produce a compliant
    // verdict, so a forced pass over a healthy rule would emit nothing and still clear the
    // bits. The bit must therefore never be set for such a generation.
    ResyncRig5718 rig;
    const auto spec = file_spec("/a");
    const auto key = spark_key(spec);
    const auto assertion = file_exists_rule("r1", true);
    REQUIRE(rig.rt->attach_rule("r1", spec, assertion, /*emit_compliant_edge=*/false));
    rig.rt->evaluate_key(key, EvalReason::Initial);
    REQUIRE(rig.rt->pending_initial(key).empty());
    (void)drain_all(*rig.rt); // the armed lifecycle entry; a compliant first read emits no edge

    // The pending-initial waker is installed only now, after the arm and the drain above, so the
    // count below is the skip's own wake and nothing else (a commit copies the wakers at commit
    // time). A refused request marked nothing, so the drain worker has nothing new to serve.
    auto wakes = std::make_shared<std::atomic<int>>(0);
    rig.rt->set_pending_initial_waker([wakes] { wakes->fetch_add(1); });

    const auto res = rig.rt->attach_rule(GuardianSparkRuntime::NonWaiting{}, "r1", spec, assertion,
                                         /*emit_compliant_edge=*/false, VResync5718::Yes);
    REQUIRE(res.has_value());
    CHECK(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Armed);
    CHECK(res->skipped);
    CHECK_FALSE(res->verdict_forced); // reported honestly, so the engine's marked count is true
    CHECK(wakes->load() == 0);        // a skip that marked nothing wakes nothing
    {
        const auto st = rig.rt->force_verdict_state_for_test("r1");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->forced);
        CHECK_FALSE(st->deferred);
    }
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    // A later sweep and passes of every reason emit nothing extra.
    sweep_priority_5718(*rig.rt);
    rig.rt->evaluate_key(key, EvalReason::Event);
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(drain_all(*rig.rt).empty());
    CHECK(rig.rt->keys_with_forced_verdict().empty());

    // Positive control: the same sequence on an emit_compliant_edge == true rule is marked. The
    // ConvergenceScheduler built by sweep_priority_5718 installs its own waker and clears it on
    // destruction, so ours is gone; reinstall it for the exact-once count.
    rig.rt->set_pending_initial_waker([wakes] { wakes->fetch_add(1); });
    const auto spec2 = file_spec("/b");
    const auto first = rig.arm_and_drain("r2", spec2, file_exists_rule("r2", true));
    REQUIRE(first.size() == 1);
    const int wakes_before = wakes->load(); // r2's own arm commit wakes too; only the skip counts
    REQUIRE(rig.resync_marks("r2", spec2, file_exists_rule("r2", true)));
    CHECK(rig.rt->keys_with_forced_verdict() == std::vector<std::string>{spark_key(spec2)});
    // A skip that marked a rule wakes the drain worker exactly once.
    CHECK(wakes->load() - wakes_before == 1);
    rig.rt->set_pending_initial_waker({});
}

// ── Ruling 108 / #9907 item 1 (Spark half): a drift that follows a REPORTED compliant edge is
// not folded by the window an earlier drift opened. The outbox coalesces Compliance entries to
// the latest per rule, so every step DRAINS before the next: that makes every intermediate verdict
// (each drift and each compliant edge) observable, where an undrained sequence leaves only the
// last queued payload (a size-only check cannot tell the fixed decider from the broken one). The
// clock is a SettableClock, so each step sits inside the 72 s debounce window (the
// Registry/Service default) by construction.

namespace {
struct DriftAfterCompliantRig {
    std::shared_ptr<FakeReader> reader = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> backend = std::make_shared<FakeBackend>();
    SettableClock clock;
    std::shared_ptr<GuardianSparkRuntime> rt;
    SparkSpec spec = reg_spec("HKLM", "Software\\Yuzu9907");
    std::string key = spark_key(spec);
    DriftAfterCompliantRig() { rt = make_rt_with_clock(reader, backend, clock); }
    std::uint64_t gen = 0; // the armed generation, for mark_fixed / report_fix
    void arm(bool enforce) {
        auto a = registry_rule("r1", "v", "good");
        a.debounce_ms = 72000;
        a.enforce = enforce;
        const auto armed = rt->attach_rule("r1", spec, a, true);
        REQUIRE(armed.has_value());
        gen = *armed;
        (void)drain_all(*rt); // arm-time entries are not what these tests assert on
    }
    /// Set the registry value, advance the clock, run one event pass, drain, return the entries.
    std::vector<OutboxEntry> pass(const char* value, std::int64_t advance_ms,
                                  EvalReason reason = EvalReason::Event) {
        reader->reg_snap = read_known(RegistrySnapshot{.present = true, .value = value});
        clock.advance(advance_ms);
        rt->evaluate_key(key, reason);
        return drain_all(*rt);
    }
};
} // namespace

TEST_CASE("drift after a reported compliant edge inside the window is reported (audit rule)",
          "[spark][runtime][9907]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/false);
    const auto d1 = rig.pass("bad", 1000);
    REQUIRE(d1.size() == 1);
    CHECK_FALSE(d1[0].drift.compliant);
    const auto ok = rig.pass("good", 10000);
    REQUIRE(ok.size() == 1);
    CHECK(ok[0].drift.compliant);
    const auto d2 = rig.pass("bad", 10000); // 20 s after the first drift: inside 72 s
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
    CHECK(d2[0].event_id != d1[0].event_id);
    CHECK(d2[0].seq > d1[0].seq);
}

TEST_CASE("drift after a reported compliant edge inside the window is reported (enforce, no fix observer)",
          "[spark][runtime][9907]") {
    DriftAfterCompliantRig rig; // no set_fix_observer: --spark-fix-disable shape
    rig.arm(/*enforce=*/true);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    REQUIRE(rig.pass("good", 10000).size() == 1);
    const auto d2 = rig.pass("bad", 10000);
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
}

TEST_CASE("persistent drift with no compliant read between still folds inside the window (#3388 guard)",
          "[spark][runtime][9907]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/false);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    // Repeated reads arrive as convergence sweeps, the reason the scheduler dispatches.
    CHECK(rig.pass("bad", 60000, EvalReason::Convergence).empty()); // +60 s: inside 72 s, folded
    const auto later = rig.pass("bad", 12000, EvalReason::Convergence); // +72 s: window elapsed
    REQUIRE(later.size() == 1);
    CHECK_FALSE(later[0].drift.compliant);
}

TEST_CASE("drifts folded before a compliant edge are carried into the next reported drift (audit rule)",
          "[spark][runtime][9907]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/false);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    CHECK(rig.pass("bad", 10000).empty()); // folded: suppressed = 1
    const auto ok = rig.pass("good", 10000);
    REQUIRE(ok.size() == 1);
    CHECK(ok[0].drift.compliant);
    CHECK(ok[0].drift.collapsed_count == 0); // the edge never carries the count
    const auto d2 = rig.pass("bad", 10000); // inside the window of the first drift
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
    CHECK(d2[0].drift.collapsed_count == 1);
}

// Ruling 118: the File default must reach the runtime THROUGH THE BRIDGE, not through a debounce
// the test sets by hand (the Registry cases above author `debounce_ms = 72000` themselves). One
// File rule with no authored event_debounce_ms, built by the real bridge converters: an Event
// drift is reported, a convergence sweep 30 s later folds, and one 72 s after the report reports
// with the folded count. A File-only regression that drops the shared last_emit anchor, or a
// bridge default that moves back towards the 600 s sweep, goes red here. The last read lands
// exactly 72 s after the report and is reported, because the fold test is strict (`<`).
TEST_CASE("a File rule with no authored debounce folds a sweep 30 s after an Event drift and reports "
          "the folded count at 72 s",
          "[spark][runtime][9907]") {
    yuzu::guardian::v1::GuaranteedStateRule rule;
    rule.set_rule_id("r1");
    rule.mutable_spark()->set_type("file-change");
    rule.mutable_assertion()->set_type("file-exists");
    (*rule.mutable_assertion()->mutable_params())["path"] = "/yuzu9907";
    const auto spec = spark_spec_from_rule(rule);
    auto assertion = rule_assertion_from_rule(rule);
    REQUIRE(spec.has_value());
    REQUIRE(assertion.has_value());
    REQUIRE(assertion->debounce_ms == 72'000); // the bridge default, nothing authored

    auto reader = std::make_shared<FakeReader>();
    auto backend = std::make_shared<FakeBackend>();
    SettableClock clock;
    auto rt = make_rt_with_clock(reader, backend, clock);
    REQUIRE(rt->attach_rule("r1", *spec, *assertion, true));
    // Discard what the attach queued; the first drift below emits because last_emit is empty.
    (void)drain_all(*rt);

    const auto key = spark_key(*spec);
    reader->file = read_known(FileSnapshot{.exists = false});
    clock.advance(1000);
    rt->evaluate_key(key, EvalReason::Event);
    const auto first = drain_all(*rt);
    REQUIRE(first.size() == 1);
    CHECK_FALSE(first[0].drift.compliant);

    clock.advance(30'000); // +30 s: inside 72 s, folded
    rt->evaluate_key(key, EvalReason::Convergence);
    CHECK(drain_all(*rt).empty());

    clock.advance(42'000); // +72 s after the report: the window has elapsed
    rt->evaluate_key(key, EvalReason::Convergence);
    const auto later = drain_all(*rt);
    REQUIRE(later.size() == 1);
    CHECK_FALSE(later[0].drift.compliant);
    CHECK(later[0].drift.collapsed_count == 1);
}

// ── #10543: a successful fix write is the server hearing "compliant" too, so the next drift is
// reported inside the window WITHOUT a fix observer or a built signal (the observer's own
// folded_edge rescue is absent in these rigs). Every step drains (see the note above).

namespace {
GuardDrift successful_fix_record() {
    GuardDrift rec;
    rec.rule_id = "r1";
    rec.remediation_attempted = true;
    rec.remediation_success = true;
    return rec;
}
} // namespace

TEST_CASE("drift after mark_fixed inside the window is reported (no fix observer)",
          "[spark][runtime][10543]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/true);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    rig.rt->mark_fixed("r1", rig.gen);
    const auto d2 = rig.pass("bad", 10000); // 10 s after the first drift: inside 72 s
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
}

TEST_CASE("drift after a successful report_fix inside the window is reported (no fix observer)",
          "[spark][runtime][10543]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/true);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    REQUIRE(rig.rt->report_fix("r1", rig.gen, successful_fix_record(), 1));
    const auto fixed = drain_all(*rig.rt);
    REQUIRE(fixed.size() == 1);
    const auto d2 = rig.pass("bad", 10000);
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
    CHECK(d2[0].seq > fixed[0].seq); // UP-14: the drift is ordered after the fix result
}

TEST_CASE("drift after a dispatcher-path write inside the window is reported (mark_fixed runs first)",
          "[spark][runtime][10543]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/true);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    // The dispatcher path: mark_fixed, THEN the pre-read pass, whose own emit re-sets the anchor.
    rig.rt->mark_fixed("r1", rig.gen);
    FixPreRead pre;
    pre.written["r1"] = {rig.gen, read_known(RegistrySnapshot{.present = true, .value = "bad"}),
                         std::nullopt, 0, true};
    // The live value is "good" so only the pre-read can say "bad": the intermediate drift
    // proves the pre-read pass ran and was used. Both halves are needed: asserting the
    // intermediate emission alone passes with a live read, and "good" alone would emit a
    // compliant edge that also clears the anchor.
    rig.reader->reg_snap = read_known(RegistrySnapshot{.present = true, .value = "good"});
    rig.clock.advance(10000);
    rig.rt->evaluate_key(rig.key, EvalReason::Event, std::nullopt, &pre);
    const auto mid = drain_all(*rig.rt);
    REQUIRE(mid.size() == 1);
    CHECK_FALSE(mid[0].drift.compliant);
    CHECK(mid[0].drift.detected_value == "bad");
    const auto d2 = rig.pass("bad", 10000);
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
}

TEST_CASE("folded drifts are carried into the drift reported after a fix write",
          "[spark][runtime][10543]") {
    DriftAfterCompliantRig rig;
    rig.arm(/*enforce=*/true);
    REQUIRE(rig.pass("bad", 1000).size() == 1);
    CHECK(rig.pass("bad", 10000).empty()); // folded: suppressed = 1
    rig.rt->mark_fixed("r1", rig.gen);
    const auto d2 = rig.pass("bad", 10000);
    REQUIRE(d2.size() == 1);
    CHECK(d2[0].drift.collapsed_count == 1);
}

TEST_CASE("a failed write or a stale generation does not clear the debounce anchor (#3388 guard)",
          "[spark][runtime][10543]") {
    {
        DriftAfterCompliantRig rig;
        rig.arm(/*enforce=*/true);
        REQUIRE(rig.pass("bad", 1000).size() == 1);
        GuardDrift failed = successful_fix_record();
        failed.remediation_success = false;
        REQUIRE(rig.rt->report_fix("r1", rig.gen, failed, 1));
        (void)drain_all(*rig.rt);
        CHECK(rig.pass("bad", 10000).empty()); // persistent drift under a failing fix: folded
    }
    {
        DriftAfterCompliantRig rig;
        rig.arm(/*enforce=*/true);
        REQUIRE(rig.pass("bad", 1000).size() == 1);
        rig.rt->mark_fixed("r1", rig.gen + 1); // not this generation
        CHECK(rig.pass("bad", 10000).empty());
    }
}

TEST_CASE("drift after a fix write is reported when the signal build fails (observer present)",
          "[spark][runtime][10543]") {
    DriftAfterCompliantRig rig;
    rig.rt->set_fix_observer([](const std::vector<FixSignal>&) {});
    rig.arm(/*enforce=*/true);
    // The observer owns a signalled drift's report; here it reports nothing, so only the
    // unsignalled path (a failed build) can put the drift in the outbox.
    (void)rig.pass("bad", 1000);
    rig.rt->mark_fixed("r1", rig.gen);
    rig.rt->fail_next_fix_signal_for_test();
    const auto d2 = rig.pass("bad", 10000);
    REQUIRE(d2.size() == 1);
    CHECK_FALSE(d2[0].drift.compliant);
}

// #10874 Part A: a disarm refused at admission (class quota full) is redriven when a slot of
// its class frees, not only by the periodic sweep.
namespace {

/// Detached workers log; none may still be running when a test (or the process) ends.
void await_redrive_workers(const GuardianSparkRuntime& rt) {
    if (!yuzu::test::spin_until(
            [&] { return rt.io_executor_stats_for_test().active_total == 0; },
            std::chrono::seconds(10)))
        WARN("io workers still running at test teardown");
}

struct RedriveClass {
    const char* name;
    IoClass cls;
    int quota;
    SparkSpec (*spec)(int);
    RuleAssertion (*rule)(const std::string&);
};

const RedriveClass kRedriveFile{
    "File", IoClass::File, 4,
    [](int i) { return file_spec("/q" + std::to_string(i)); },
    [](const std::string& id) { return file_exists_rule(id); }};
const RedriveClass kRedriveRegistry{
    "Registry", IoClass::Registry, 3,
    [](int i) { return reg_spec("HKLM", "SOFTWARE\\q" + std::to_string(i)); },
    [](const std::string& id) { return registry_rule(id, "v", "1"); }};
const RedriveClass kRedriveService{
    "Service", IoClass::Service, 3,
    [](int i) { return svc_spec("svc" + std::to_string(i)); },
    [](const std::string& id) { return svc_running_rule(id); }};

/// `count` rules armed on distinct keys of one class, with the backend's disarm held.
struct RedriveRig {
    const RedriveClass& k;
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<GuardianSparkRuntime> rt;

    RedriveRig(const RedriveClass& klass, int count,
               std::chrono::milliseconds op_deadline = GuardianSparkRuntime::Config{}
                                                           .backend_op_deadline)
        : k(klass),
          rt(make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = op_deadline})) {
        for (int i = 0; i < count; ++i)
            REQUIRE(rt->attach_rule(id(i), k.spec(i), k.rule(id(i)), true));
        b->hold_disarms.store(true);
    }
    ~RedriveRig() {
        // A test that failed part-way may leave a hook armed that reads its locals.
        rt->set_disarm_post_submit_hook_for_test(nullptr);
        b->open_disarms(); // and must not strand held workers
        await_redrive_workers(*rt);
    }

    static std::string id(int i) { return "q" + std::to_string(i); }
    std::uint64_t rejected_capacity() const {
        return rt->io_executor_stats_for_test()
            .counters[static_cast<std::size_t>(k.cls)]
            .rejected_capacity;
    }
    /// Detach `quota` rules; their disarms hold every slot of the class.
    void fill_quota() {
        for (int i = 0; i < k.quota; ++i)
            rt->detach_rule(id(i));
        REQUIRE(yuzu::test::spin_until([&] { return b->disarm_entries.load() == k.quota; },
                                       std::chrono::seconds(10)));
    }
    /// The fault is reached: one more disarm, refused for capacity and retained.
    void refuse_one() {
        const auto before = rejected_capacity();
        rt->detach_rule(id(k.quota));
        REQUIRE(rejected_capacity() == before + 1);
        REQUIRE(rt->disarm_retained() == 1);
        REQUIRE(b->disarm_entries.load() == k.quota);
    }
};

void check_release_redrives(const RedriveClass& k) {
    INFO(k.name);
    RedriveRig rig{k, k.quota + 1};
    rig.fill_quota();
    rig.refuse_one();
    rig.b->release_disarms(1);
    // No sweep, no attach, no detach from here on.
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == k.quota + 1; },
                                   std::chrono::seconds(10)));
    CHECK(rig.rt->disarm_redrives_on_release() == 1);
    // The redriven disarm is held like the others and stays counted until it completes.
    CHECK(rig.rt->disarm_retained() == 1);
    rig.b->open_disarms();
    REQUIRE(yuzu::test::spin_until([&] { return rig.rt->disarm_retained() == 0; },
                                   std::chrono::seconds(10)));
}

} // namespace

TEST_CASE("#10874: a File disarm refused for capacity is redriven when a slot frees",
          "[spark][runtime][liveness][10874]") {
    check_release_redrives(kRedriveFile);
}

TEST_CASE("#10874: a Registry or Service disarm refused for capacity is redriven when a slot "
          "frees",
          "[spark][runtime][liveness][10874]") {
    SECTION("Registry") { check_release_redrives(kRedriveRegistry); }
    SECTION("Service") { check_release_redrives(kRedriveService); }
}

TEST_CASE("#10874: the arm behind a refused disarm commits without a sweep",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, k.quota + 1};
    rig.fill_quota();
    rig.refuse_one();
    const std::string rid = RedriveRig::id(k.quota);
    const auto res = rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(k.quota),
                                         file_exists_rule_redeployed(rid), true);
    REQUIRE(res.has_value());
    REQUIRE(rig.rt->claim_queue_depth_for_test(spark_key(k.spec(k.quota))) == 2);
    rig.b->release_disarms(1);
    CHECK(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == k.quota + 1; },
                                 std::chrono::seconds(10)));
    rig.b->open_disarms();
    CHECK(yuzu::test::spin_until(
        [&] { return rig.rt->receipt_status(res->receipt) == RT::ReceiptStatus::Committed; },
        std::chrono::seconds(10)));
    CHECK(rig.rt->expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() +
                                                    std::chrono::seconds(6)) == 0);
}

TEST_CASE("#10874 control: with no slot freed a refused disarm stays retained, and the sweep "
          "still redrives it",
          "[spark][runtime][liveness][10874]") {
    const auto& k = kRedriveFile;
    RedriveRig rig{k, k.quota + 1};
    rig.fill_quota();
    rig.refuse_one();
    CHECK_FALSE(yuzu::test::spin_until(
        [&] { return rig.b->disarm_entries.load() != k.quota; }, std::chrono::milliseconds(200)));
    rig.b->open_disarms();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            (void)rig.rt->redrive_retained_disarms();
            return rig.b->disarm_entries.load() == k.quota + 1 && rig.rt->disarm_retained() == 0;
        },
        std::chrono::seconds(10)));
}

TEST_CASE("#10874: a burst of same-class rebuilds past the quota all commit without a sweep",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    constexpr int kRules = 100;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, kRules};
    std::vector<RT::ArmReceipt> receipts;
    for (int i = 0; i < kRules; ++i) {
        const std::string rid = RedriveRig::id(i);
        rig.rt->detach_rule(rid);
        const auto res = rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(i),
                                             file_exists_rule_redeployed(rid), true);
        REQUIRE(res.has_value());
        receipts.push_back(res->receipt);
    }
    REQUIRE(rig.rejected_capacity() > 0); // the fault is reached
    for (int step = 0; step < 8; ++step)
        rig.b->release_disarms(1);
    rig.b->open_disarms();
    CHECK(yuzu::test::spin_until(
        [&] {
            return rig.rt->disarm_retained() == 0 &&
                   std::all_of(receipts.begin(), receipts.end(), [&](const RT::ArmReceipt& r) {
                       return rig.rt->receipt_status(r) == RT::ReceiptStatus::Committed;
                   });
        },
        std::chrono::seconds(20)));
    CHECK(rig.rt->disarm_retained() == 0);
    CHECK(rig.rt->arms_parked() == 0);
    CHECK(rig.rt->armed_key_count() == kRules);
    CHECK(rig.rt->expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() +
                                                    std::chrono::seconds(6)) == 0);
}

namespace {

/// Claims still queued on the first `n` rules' keys (one per unfinished disarm).
std::size_t redrive_pending(RedriveRig& rig, int n) {
    std::size_t total = 0;
    for (int i = 0; i < n; ++i)
        total += rig.rt->claim_queue_depth_for_test(spark_key(rig.k.spec(i)));
    return total;
}

/// Release one held disarm and wait until its completion callback has popped its claim.
/// `pending_after` counts the claims left on the first `n` keys.
bool release_one_and_settle(RedriveRig& rig, int n, std::size_t pending_after) {
    rig.b->release_disarms(1);
    return yuzu::test::spin_until([&] { return redrive_pending(rig, n) == pending_after; },
                                  std::chrono::seconds(10));
}

bool never(std::function<bool()> pred) {
    return !yuzu::test::spin_until(std::move(pred), std::chrono::milliseconds(200));
}

} // namespace

TEST_CASE("#10874: only capacity and ceiling refusals are redrivable",
          "[spark][runtime][liveness][10874]") {
    using F = IoFailure;
    for (const auto f : {F::Timeout, F::Stopped, F::CapacityExhausted, F::AlreadyRunning,
                         F::LaunchFailed, F::WorkerThrew, F::CeilingExhausted})
        CHECK(is_redrivable_refusal(f) == (f == F::CapacityExhausted || f == F::CeilingExhausted));
}

TEST_CASE("#10874: a slot freed between the refusal and its re-lock is not missed",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 5};
    rig.fill_quota();
    bool settled = false;
    rig.rt->set_disarm_post_submit_hook_for_test(
        [&] { settled = release_one_and_settle(rig, 4, 3); });
    rig.rt->detach_rule(RedriveRig::id(4));
    REQUIRE(settled);
    REQUIRE(rig.rejected_capacity() == 1);
    CHECK(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                 std::chrono::seconds(10)));
    CHECK(rig.rt->disarm_redrives_on_release() == 0); // the re-lock recheck, not a take
    CHECK(rig.rt->retained_disarm_waiter_depth_for_test() == 0);
}

TEST_CASE("#10874: a second refusal can race a second slot release and is not missed",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 6};
    rig.fill_quota();
    bool first = false, second = false;
    rig.rt->set_disarm_post_submit_hook_for_test([&] {
        first = release_one_and_settle(rig, 4, 3);
        rig.rt->detach_rule(RedriveRig::id(5)); // a competing disarm takes the freed slot
        first = first && yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                                std::chrono::seconds(10));
        rig.rt->set_disarm_post_submit_hook_for_test(
            [&] { second = release_one_and_settle(rig, 6, 4); }); // q5 may be the one released
    });
    rig.rt->detach_rule(RedriveRig::id(4));
    REQUIRE(first);
    REQUIRE(second);
    REQUIRE(rig.rejected_capacity() == 2);
    CHECK(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 6; },
                                 std::chrono::seconds(10)));
}

TEST_CASE("#10874: a disarm never queued before does not go ahead of older waiters",
          "[spark][runtime][liveness][10874]") {
    const auto& k = kRedriveFile;
    RedriveRig rig{k, k.quota + 3};
    rig.fill_quota();
    rig.rt->detach_rule(RedriveRig::id(4)); // waiter A
    rig.rt->detach_rule(RedriveRig::id(5)); // waiter B
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    // C's first refusal races a release that A takes, so C is refused twice before it has
    // ever been queued.
    bool a_entered = false;
    rig.rt->set_disarm_post_submit_hook_for_test([&] {
        rig.b->release_disarms(1);
        a_entered = yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                           std::chrono::seconds(10));
    });
    rig.rt->detach_rule(RedriveRig::id(6));
    REQUIRE(a_entered);
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    rig.b->release_disarms(1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 6; },
                                   std::chrono::seconds(10)));
    CHECK(rig.b->disarm_entry_ids()[5] == rig.b->armed_ids()[5]); // B, not C
    rig.b->open_disarms();
    REQUIRE(yuzu::test::spin_until([&] { return rig.rt->disarm_retained() == 0; },
                                   std::chrono::seconds(10)));
}

TEST_CASE("#10874: a disarm taken on release has exactly one submitter",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 5};
    rig.fill_quota();
    rig.refuse_one();
    rig.b->release_disarms(1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                   std::chrono::seconds(10)));
    CHECK(rig.rt->redrive_retained_disarms() == 0); // it is not a Queued head any more
    CHECK(rig.rt->io_executor_stats_for_test().counters[0].rejected_key == 0);
}

TEST_CASE("#10874: a disarm whose worker threw is left to the sweep",
          "[spark][runtime][liveness][10874]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    b->throw_next_disarm.store(true);
    rt->detach_rule("r1");
    REQUIRE(yuzu::test::spin_until([&] { return rt->disarm_retained() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(never([&] { return b->disarm_entries.load() > 1; }));
    CHECK(rt->retained_disarm_waiter_depth_for_test() == 0);
    CHECK(rt->redrive_retained_disarms() == 1);
    CHECK(yuzu::test::spin_until([&] { return rt->disarm_retained() == 0; },
                                 std::chrono::seconds(10)));
    await_redrive_workers(*rt);
}

TEST_CASE("#10874: a disarm refused at launch is not redriven by a slot release",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 4};
    for (int i = 0; i < 3; ++i) // one slot stays free, so the refusal is not for capacity
        rig.rt->detach_rule(RedriveRig::id(i));
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 3; },
                                   std::chrono::seconds(10)));
    rig.rt->set_io_executor_fail_launch_for_test(true);
    rig.rt->detach_rule(RedriveRig::id(3));
    rig.rt->set_io_executor_fail_launch_for_test(false);
    REQUIRE(rig.rt->disarm_retained() == 1);
    REQUIRE(rig.rejected_capacity() == 0);
    CHECK(rig.rt->retained_disarm_waiter_depth_for_test() == 0);
    REQUIRE(release_one_and_settle(rig, 3, 2));
    CHECK(never([&] { return rig.b->disarm_entries.load() != 3; }));
    CHECK(rig.rt->disarm_redrives_on_release() == 0);
}

TEST_CASE("#10874: a disarm re-refused at launch loses its place in the release queue",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 6};
    rig.fill_quota();
    rig.rt->detach_rule(RedriveRig::id(4));
    rig.rt->detach_rule(RedriveRig::id(5));
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    // One slot frees and the release takes q4; its launch fails, so the slot stays free
    // while q5 is still queued for it.
    rig.rt->set_io_executor_fail_launch_for_test(true);
    REQUIRE(release_one_and_settle(rig, 4, 3));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.rt->io_executor_stats_for_test().counters[0].launch_failures == 1; },
        std::chrono::seconds(10)));
    // q4 is back to Queued a moment after that count; once it is, the sweep takes both and
    // both are refused at launch.
    REQUIRE(yuzu::test::spin_until([&] { return rig.rt->redrive_retained_disarms() == 2; },
                                   std::chrono::seconds(10)));
    rig.rt->set_io_executor_fail_launch_for_test(false);
    CHECK(rig.rt->retained_disarm_waiter_depth_for_test() == 0);
    REQUIRE(release_one_and_settle(rig, 4, 2));
    CHECK(never([&] { return rig.b->disarm_entries.load() != 4; }));
    CHECK(rig.rt->disarm_redrives_on_release() == 1);
}

TEST_CASE("source tripwire: the disarm drive copies nothing between the Dispatching flip and "
          "its try (#10874)",
          "[spark][runtime][liveness][source_tripwire][10874]") {
    // The claim is already Dispatching here: a throw outside the try would leave it with no
    // submitter. test_guardian_spark_disarm_alloc.cpp injects the failure, on unsanitised
    // Linux only; this check covers the other builds.
    std::ifstream input(std::filesystem::path(YUZU_AGENT_SRC_DIR) / "guardian_spark_runtime.cpp");
    REQUIRE(input.is_open());
    const std::string source((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());
    const auto def = source.find("void GuardianSparkRuntime::drive_dispatching_disarm_off_lock(");
    REQUIRE(def != std::string::npos);
    const auto first_try = source.find("try {", def);
    REQUIRE(first_try != std::string::npos);
    const auto head = source.substr(def, first_try - def);
    CHECK(head.find("const std::string& key = claim->key;") != std::string::npos);
    CHECK(head.find("const std::string key") == std::string::npos);
}

TEST_CASE("#10874: begin_stop drops queued retained disarms", "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 5};
    rig.fill_quota();
    rig.refuse_one();
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 1);
    rig.rt->begin_stop();
    CHECK(rig.rt->claims_dropped_at_stop() == 1);
    CHECK(rig.rt->disarm_retained() == 0);
    CHECK(rig.rt->retained_disarm_waiter_depth_for_test() == 0);
    rig.b->open_disarms();
    CHECK(yuzu::test::spin_until(
        [&] { return rig.rt->io_executor_stats_for_test().active_total == 0; },
        std::chrono::seconds(10)));
}

TEST_CASE("#10874: a stop landing between a refusal and its re-lock drops the claim",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 5};
    rig.fill_quota();
    rig.rt->set_disarm_post_submit_hook_for_test([&] { rig.rt->begin_stop(); });
    rig.rt->detach_rule(RedriveRig::id(4));
    REQUIRE(rig.rejected_capacity() == 1);
    CHECK(rig.rt->claims_dropped_at_stop() == 1);
    CHECK(rig.rt->disarm_retained() == 0);
    CHECK(rig.rt->retained_disarm_waiter_depth_for_test() == 0);
}

TEST_CASE("#10874: retained disarms go oldest first, then the parked arm, before its deadline",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    constexpr int kRetained = 3;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, 4 + kRetained};
    rig.fill_quota();
    for (int i = 4; i < 4 + kRetained; ++i)
        rig.rt->detach_rule(RedriveRig::id(i));
    REQUIRE(rig.rt->disarm_retained() == kRetained);
    const auto arms_before = rig.b->arm_entries.load();
    const auto t0 = std::chrono::steady_clock::now();
    const auto res = rig.rt->attach_rule(RT::NonWaiting{}, "late", file_spec("/late"),
                                         file_exists_rule("late"), true);
    REQUIRE(res.has_value());
    REQUIRE(rig.rt->arms_parked() == 1);
    for (int i = 0; i < kRetained; ++i) {
        rig.b->release_disarms(1);
        REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5 + i; },
                                       std::chrono::seconds(10)));
        CHECK(rig.b->arm_entries.load() == arms_before);
    }
    REQUIRE(rig.rt->arms_parked() == 1);
    CHECK(rig.rt->expire_overdue_claims_at_for_test(t0 + std::chrono::milliseconds(4999)) == 0);
    rig.b->release_disarms(1);
    CHECK(yuzu::test::spin_until(
        [&] { return rig.rt->receipt_status(res->receipt) == RT::ReceiptStatus::Committed; },
        std::chrono::seconds(10)));
    const auto entered = rig.b->disarm_entry_ids();
    const auto armed = rig.b->armed_ids();
    REQUIRE(entered.size() == 4 + kRetained);
    for (int i = 4; i < 4 + kRetained; ++i)
        CHECK(entered[i] == armed[i]);
}

TEST_CASE("#10874: a slot a same-class refill arm will use is not offered to a disarm",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, 5};
    struct Gates {
        FakeBackend& b;
        ~Gates() { b.release_all_key_gates(); }
    } gates{*rig.b};
    std::vector<RT::ArmReceipt> receipts;
    for (int i = 0; i < 4; ++i) {
        rig.b->park_next_arm_for_key(spark_key(k.spec(i)));
        const std::string rid = RedriveRig::id(i);
        rig.rt->detach_rule(rid);
        const auto res = rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(i),
                                             file_exists_rule_redeployed(rid), true);
        REQUIRE(res.has_value());
        receipts.push_back(res->receipt);
    }
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 4; },
                                   std::chrono::seconds(10)));
    rig.refuse_one();
    const auto arms_before = rig.b->arm_entries.load();
    rig.b->release_disarms(1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->arm_entries.load() == arms_before + 1; },
                                   std::chrono::seconds(10)));
    CHECK(rig.rejected_capacity() == 1);
    CHECK(rig.b->disarm_entries.load() == 4);
    rig.b->release_all_key_gates();
    CHECK(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                 std::chrono::seconds(10)));
    CHECK(rig.rejected_capacity() == 1);
}

TEST_CASE("#10874: a refusal does not recheck into a slot set aside for a refill arm",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    std::atomic<bool> refill_held{false};
    std::atomic<bool> go{false};
    RedriveRig rig{k, 5};
    struct Go {
        std::atomic<bool>& flag;
        ~Go() { flag.store(true); }
    } let_go{go};
    for (int i = 0; i < 4; ++i) {
        const std::string rid = RedriveRig::id(i);
        rig.rt->detach_rule(rid);
        REQUIRE(rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(i),
                                    file_exists_rule_redeployed(rid), true));
    }
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 4; },
                                   std::chrono::seconds(10)));
    const auto arms_before = rig.b->arm_entries.load();
    // Hold the refill arm before it is admitted, with its slot already freed.
    rig.rt->set_dispatch_entry_hook_for_test([&] {
        refill_held.store(true);
        (void)yuzu::test::spin_until([&] { return go.load(); }, std::chrono::seconds(10));
    });
    bool held = false;
    rig.rt->set_disarm_post_submit_hook_for_test([&] {
        rig.b->release_disarms(1);
        held = yuzu::test::spin_until([&] { return refill_held.load(); }, std::chrono::seconds(10));
    });
    rig.rt->detach_rule(RedriveRig::id(4));
    REQUIRE(held);
    CHECK(rig.b->disarm_entries.load() == 4);
    CHECK(rig.rejected_capacity() == 1);
    CHECK(rig.rt->retained_disarm_waiter_depth_for_test() == 1);
    go.store(true);
    CHECK(yuzu::test::spin_until([&] { return rig.b->arm_entries.load() == arms_before + 1; },
                                 std::chrono::seconds(10)));
}

TEST_CASE("#10874: retries that settle out of order keep first-queueing order",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, 7};
    rig.fill_quota();
    rig.rt->detach_rule(RedriveRig::id(4)); // older waiter
    rig.rt->detach_rule(RedriveRig::id(5)); // newer waiter
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    // A same-key attach retries a retained disarm. The older claim's retry runs inside the
    // newer one's, so it settles first; a release pops both entries while they are in flight.
    const auto retry = [&](int i) {
        const std::string rid = "again" + std::to_string(i);
        return rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(i), file_exists_rule(rid), true)
            .has_value();
    };
    bool older = false, newer = false, popped = false;
    rig.rt->set_disarm_post_submit_hook_for_test([&] {
        rig.rt->set_disarm_post_submit_hook_for_test([&] {
            rig.b->release_disarms(1);
            popped = yuzu::test::spin_until(
                [&] { return rig.rt->retained_disarm_waiter_depth_for_test() == 0; },
                std::chrono::seconds(10));
            rig.rt->detach_rule(RedriveRig::id(6)); // a fresh disarm takes the freed slot
            popped =
                popped && yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                                 std::chrono::seconds(10));
        });
        older = retry(4);
    });
    newer = retry(5);
    REQUIRE(older);
    REQUIRE(newer);
    REQUIRE(popped);
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    rig.b->release_disarms(1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 6; },
                                   std::chrono::seconds(10)));
    CHECK(rig.b->disarm_entry_ids()[5] == rig.b->armed_ids()[4]);
}

TEST_CASE("#10874: a retry that settles between two waiters is queued between them",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, 8};
    rig.fill_quota();
    rig.rt->detach_rule(RedriveRig::id(4)); // A
    rig.rt->detach_rule(RedriveRig::id(5)); // B
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    const auto retry = [&](int i) {
        const std::string rid = "again" + std::to_string(i);
        return rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(i), file_exists_rule(rid), true)
            .has_value();
    };
    // Both retries are in flight when a release pops their entries; C is queued then. A
    // settles first and goes ahead of C, then B has to land between the two.
    bool older = false, newer = false, ready = false;
    rig.rt->set_disarm_post_submit_hook_for_test([&] {
        rig.rt->set_disarm_post_submit_hook_for_test([&] {
            rig.b->release_disarms(1);
            ready = yuzu::test::spin_until(
                [&] { return rig.rt->retained_disarm_waiter_depth_for_test() == 0; },
                std::chrono::seconds(10));
            rig.rt->detach_rule(RedriveRig::id(6)); // takes the freed slot
            ready =
                ready && yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                                std::chrono::seconds(10));
            rig.rt->detach_rule(RedriveRig::id(7)); // C
            ready = ready && rig.rt->retained_disarm_waiter_depth_for_test() == 1;
        });
        older = retry(4);
    });
    newer = retry(5);
    REQUIRE(older);
    REQUIRE(newer);
    REQUIRE(ready);
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 3);
    for (int taken = 6; taken <= 8; ++taken) {
        rig.b->release_disarms(1);
        REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == taken; },
                                       std::chrono::seconds(10)));
    }
    const auto entered = rig.b->disarm_entry_ids();
    const auto armed = rig.b->armed_ids();
    CHECK(entered[5] == armed[4]);
    CHECK(entered[6] == armed[5]);
    CHECK(entered[7] == armed[7]);
}

TEST_CASE("#10874: a redrive that throws before submitting keeps its place",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 6};
    rig.fill_quota();
    rig.rt->detach_rule(RedriveRig::id(4));
    rig.rt->detach_rule(RedriveRig::id(5));
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 2);
    const auto failures = rig.rt->claim_drain_failures();
    rig.rt->set_drain_fault_point_for_test(10);
    REQUIRE(release_one_and_settle(rig, 4, 3));
    REQUIRE(yuzu::test::spin_until([&] { return rig.rt->claim_drain_failures() == failures + 1; },
                                   std::chrono::seconds(10)));
    CHECK(
        yuzu::test::spin_until([&] { return rig.rt->retained_disarm_waiter_depth_for_test() == 2; },
                               std::chrono::seconds(10)));
    CHECK(rig.b->disarm_entries.load() == 4);
    rig.b->release_disarms(1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                   std::chrono::seconds(10)));
    CHECK(rig.b->disarm_entry_ids()[4] == rig.b->armed_ids()[4]);
}

TEST_CASE("#10874: releasing only a compensation permit takes a parked arm, never a disarm",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    struct Release {
        FakeBackend& b;
        const GuardianSparkRuntime& rt;
        ~Release() {
            b.release_all_key_gates();
            b.open_disarms();
            await_redrive_workers(rt);
        }
    } release{*b, *rt};
    for (int i = 0; i < 4; ++i)
        REQUIRE(rt->attach_rule(RedriveRig::id(i), kRedriveFile.spec(i),
                                kRedriveFile.rule(RedriveRig::id(i)), true));
    b->hold_disarms.store(true);
    const auto gate = b->park_next_arm_for_key(spark_key(file_spec("/hung")));
    REQUIRE(rt->attach_rule(RT::NonWaiting{}, "hung", file_spec("/hung"), file_exists_rule("hung"),
                            true));
    REQUIRE(gate->wait_entered(std::chrono::seconds(10)));
    for (int i = 0; i < 4; ++i)
        rt->detach_rule(RedriveRig::id(i)); // three held, the fourth refused
    REQUIRE(yuzu::test::spin_until([&] { return b->disarm_entries.load() == 3; },
                                   std::chrono::seconds(10)));
    REQUIRE(rt->retained_disarm_waiter_depth_for_test() == 1);
    const auto parked = rt->attach_rule(RT::NonWaiting{}, "parked", file_spec("/parked"),
                                        file_exists_rule("parked"), true);
    REQUIRE(parked.has_value());
    REQUIRE(rt->arms_parked() == 1);
    const auto redrives_before = rt->arm_redrives(); // parking already retried it once
    rt->detach_rule("hung");
    b->hold_disarms.store(false); // the direct fallback must not block; the held three stay
    rt->set_io_executor_fail_launch_for_test(true); // the compensating disarm is refused
    // The next arm dispatch is the parked arm's, taken by the permit release: let it launch.
    rt->set_dispatch_entry_hook_for_test(
        [&] { rt->set_io_executor_fail_launch_for_test(false); });
    const auto parked_gate = b->park_next_arm_for_key(spark_key(file_spec("/parked")));
    gate->release();
    // Held inside the backend: admitted, and its own completion has freed no slot yet.
    REQUIRE(parked_gate->wait_entered(std::chrono::seconds(10)));
    CHECK(rt->arm_redrives() == redrives_before + 1);
    CHECK(rt->disarm_redrives_on_release() == 0);
    CHECK(rt->retained_disarm_waiter_depth_for_test() == 1);
    parked_gate->release();
    CHECK(yuzu::test::spin_until(
        [&] { return rt->receipt_status(parked->receipt) == RT::ReceiptStatus::Committed; },
        std::chrono::seconds(10)));
}

TEST_CASE("#10874: a claim whose queue entry was dropped as stale can be queued again",
          "[spark][runtime][liveness][10874]") {
    RedriveRig rig{kRedriveFile, 6};
    rig.fill_quota();
    rig.refuse_one();
    bool ok = false;
    rig.rt->set_disarm_post_submit_hook_for_test([&] {
        // The sweep holds the claim: the release pops its queue entry as stale.
        ok = release_one_and_settle(rig, 4, 3);
        rig.rt->detach_rule(RedriveRig::id(5)); // takes the freed slot
    });
    CHECK(rig.rt->redrive_retained_disarms() == 1);
    REQUIRE(ok);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 5; },
                                   std::chrono::seconds(10)));
    REQUIRE(rig.rt->retained_disarm_waiter_depth_for_test() == 1);
    rig.b->release_disarms(1);
    CHECK(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == 6; },
                                 std::chrono::seconds(10)));
}

TEST_CASE("#10874: the per-class refusal counters add up to the executor's capacity refusals",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b);
    struct Release {
        FakeBackend& b;
        const GuardianSparkRuntime& rt;
        ~Release() {
            b.release_all_key_gates();
            b.open_disarms();
            await_redrive_workers(rt);
        }
    } release{*b, *rt};
    for (int i = 0; i < 4; ++i)
        REQUIRE(rt->attach_rule(RedriveRig::id(i), kRedriveFile.spec(i),
                                kRedriveFile.rule(RedriveRig::id(i)), true));
    b->hold_disarms.store(true);
    const auto gate = b->park_next_arm_for_key(spark_key(file_spec("/hung")));
    REQUIRE(rt->attach_rule(RT::NonWaiting{}, "hung", file_spec("/hung"),
                            file_exists_rule("hung"), true));
    REQUIRE(gate->wait_entered(std::chrono::seconds(10)));
    for (int i = 0; i < 3; ++i)
        rt->detach_rule(RedriveRig::id(i));
    REQUIRE(yuzu::test::spin_until([&] { return b->disarm_entries.load() == 3; },
                                   std::chrono::seconds(10)));
    // A refused arm (parked, and refused again by its one-shot retry).
    REQUIRE(rt->attach_rule(RT::NonWaiting{}, "parked", file_spec("/parked"),
                            file_exists_rule("parked"), true));
    const auto file = static_cast<std::size_t>(IoClass::File);
    CHECK(rt->arm_capacity_refusals()[file] > 0);
    CHECK(rt->disarm_capacity_refusals()[file] == 0);
    // The late arm of a withdrawn rule owes a compensating disarm; fill the slot its arm
    // freed just before that disarm is submitted, so it is refused.
    bool filled = false;
    rt->set_drain_gap_hook_for_test([&] {
        rt->detach_rule(RedriveRig::id(3));
        filled = yuzu::test::spin_until([&] { return b->disarm_entries.load() == 4; },
                                        std::chrono::seconds(10));
        b->hold_disarms.store(false); // the direct fallback must not block
    });
    rt->detach_rule("hung");
    const auto before = rt->disarm_capacity_refusals()[file];
    gate->release();
    CHECK(yuzu::test::spin_until(
        [&] { return rt->disarm_capacity_refusals()[file] == before + 1; },
        std::chrono::seconds(10)));
    b->open_disarms();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->io_executor_stats_for_test().active_total == 0; },
        std::chrono::seconds(10)));
    CHECK(filled);
    const auto arm = rt->arm_capacity_refusals();
    const auto disarm = rt->disarm_capacity_refusals();
    const auto stats = rt->io_executor_stats_for_test();
    for (std::size_t c = 0; c < kIoClassCount; ++c)
        CHECK(arm[c] + disarm[c] == stats.counters[c].rejected_capacity);
}

TEST_CASE("#10874: an arm that expires behind a retained disarm is counted, and no other expiry",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, k.quota + 1};
    rig.fill_quota();
    rig.refuse_one();
    const auto later = [] { return std::chrono::steady_clock::now() + std::chrono::seconds(6); };
    // An arm behind an ADMITTED (held) disarm expires too, and is not counted.
    const auto admitted = rig.rt->attach_rule(RT::NonWaiting{}, "behind-held", k.spec(0),
                                              file_exists_rule("behind-held"), true);
    REQUIRE(admitted.has_value());
    CHECK(rig.rt->expire_overdue_claims_at_for_test(later()) == 1);
    CHECK(rig.rt->arms_expired_behind_retained_disarm() == 0);
    // The attach on the retained key redrives its head; the class is still full, so the
    // disarm stays retained and the arm waits behind it.
    const std::string rid = RedriveRig::id(k.quota);
    const auto res = rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(k.quota),
                                         file_exists_rule_redeployed(rid), true);
    REQUIRE(res.has_value());
    REQUIRE(rig.rt->disarm_retained() == 1);
    CHECK(rig.rt->expire_overdue_claims_at_for_test(later()) == 1);
    CHECK(rig.rt->arms_expired_behind_retained_disarm() == 1);
    CHECK(rig.rt->expire_overdue_claims_at_for_test(later()) == 0);
    CHECK(rig.rt->arms_expired_behind_retained_disarm() == 1);
}

TEST_CASE("#10874: an expiry behind a retained disarm's admitted redrive is still counted",
          "[spark][runtime][liveness][10874]") {
    using RT = GuardianSparkRuntime;
    const auto& k = kRedriveFile;
    RedriveRig rig{k, k.quota + 1};
    rig.fill_quota();
    rig.refuse_one();
    rig.b->release_disarms(1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.b->disarm_entries.load() == k.quota + 1; },
                                   std::chrono::seconds(10)));
    const std::string rid = RedriveRig::id(k.quota);
    REQUIRE(rig.rt->attach_rule(RT::NonWaiting{}, rid, k.spec(k.quota),
                                file_exists_rule_redeployed(rid), true));
    CHECK(rig.rt->expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() +
                                                    std::chrono::seconds(6)) == 1);
    CHECK(rig.rt->arms_expired_behind_retained_disarm() == 1);
}

TEST_CASE("#10874: a blocking attach that times out behind a retained disarm is counted",
          "[spark][runtime][liveness][10874]") {
    const auto& k = kRedriveFile;
    RedriveRig rig{k, k.quota + 1, std::chrono::milliseconds(500)};
    rig.fill_quota();
    rig.refuse_one();
    const std::string rid = RedriveRig::id(k.quota);
    CHECK_FALSE(rig.rt->attach_rule(rid, k.spec(k.quota), file_exists_rule_redeployed(rid), true));
    CHECK(rig.rt->arms_expired_behind_retained_disarm() == 1);
}
