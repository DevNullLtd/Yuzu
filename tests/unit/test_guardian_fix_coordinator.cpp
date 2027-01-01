// test_guardian_fix_coordinator.cpp - the fix policy (when to write, what to report),
// driven with a fake port, fake actions and a settable clock.

#include "guardian_fix_coordinator.hpp"

#include "test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <spdlog/sinks/base_sink.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;

namespace {

struct Actions : IFixActions {
    std::mutex mu;
    std::condition_variable cv;
    bool hold{false};
    std::string hold_only; ///< hold just this value_name; empty = every write
    std::atomic<bool> skip{false}; ///< the write finds it cannot write yet
    std::atomic<bool> hold_read{false}; ///< block in the read, before the gate
    std::mutex read_mu;
    std::string hold_read_only; ///< block the read of just this value_name (under read_mu)
    std::atomic<int> reading{0};
    std::atomic<bool> right{false}; ///< the read finds the target already right
    std::atomic<int> found_right{0};
    std::atomic<int> skipped{0};
    FixOutcome result{.attempted = true, .success = true, .action = "registry-write"};
    std::vector<std::string> wrote; ///< value_name of every apply
    std::thread::id wrote_on;       ///< thread of the latest apply
    int on_that_thread{0};          ///< applies that thread has made, its latest included
    /// Set: the gate is asked a second time before the write, as the Windows registry
    /// action does before a second mutating call; `between` runs before that ask.
    std::function<void()> between;
    std::atomic<int> repeat_yes{0};
    std::atomic<int> repeat_no{0};
    std::atomic<bool> ask_after_refusal{false}; ///< ask once more though refused
    /// A refused repeat that had already changed something, as a created key has.
    std::atomic<bool> changed_before_refusal{false};

    FixOutcome apply(const SparkSpec&, const RuleAssertion& a,
                     const FixGate& may_write) noexcept override {
        if (hold_read.load()) {
            ++reading;
            yuzu::test::spin_until([this] { return !hold_read.load(); }, 300s);
        }
        if (reads_held(a.value_name)) {
            ++reading;
            yuzu::test::spin_until([this, &a] { return !reads_held(a.value_name); }, 300s);
        }
        if (right.load()) {
            ++found_right;
            return FixOutcome{.already_compliant = true};
        }
        if (skip.load()) {
            ++skipped;
            return FixOutcome{};
        }
        if (may_write && !may_write({ComplianceVerdict::Drifted, "seen"})) {
            if (ask_after_refusal.load())
                ++(may_write({ComplianceVerdict::Drifted, "seen"}) ? repeat_yes : repeat_no);
            return FixOutcome{};
        }
        if (may_write && between) {
            between();
            const bool again = may_write({ComplianceVerdict::Drifted, "seen"});
            ++(again ? repeat_yes : repeat_no);
            if (!again)
                return changed_before_refusal.load()
                           ? FixOutcome{.attempted = true, .action = "registry-create"}
                           : FixOutcome{};
        }
        std::unique_lock<std::mutex> lk{mu};
        wrote.push_back(a.value_name);
        wrote_on = std::this_thread::get_id();
        static thread_local int here = 0; // a thread id can be reused; this cannot
        on_that_thread = ++here;
        cv.wait_for(lk, 300s, [this, &a] { // outlasts a scaled spin_until
            return !hold || (!hold_only.empty() && hold_only != a.value_name);
        });
        return result;
    }
    bool reads_held(const std::string& value_name) {
        std::lock_guard<std::mutex> lk{read_mu};
        return !hold_read_only.empty() && hold_read_only == value_name;
    }
    void set_read_hold(const std::string& value_name) {
        std::lock_guard<std::mutex> lk{read_mu};
        hold_read_only = value_name;
    }
    std::size_t count() {
        std::lock_guard<std::mutex> lk{mu};
        return wrote.size();
    }
    std::string last() {
        std::lock_guard<std::mutex> lk{mu};
        return wrote.empty() ? std::string{} : wrote.back();
    }
    void set_hold(bool h) {
        {
            std::lock_guard<std::mutex> lk{mu};
            hold = h;
        }
        cv.notify_all();
    }
};

struct Port : IFixPort {
    mutable std::mutex mu;
    std::map<std::string, std::uint64_t> current; ///< rule_id -> armed generation
    std::vector<std::string> rechecks;
    std::vector<GuardDrift> records;
    std::vector<std::int64_t> detected;
    std::vector<std::string> stalls; ///< rule ids reported stalled
    std::vector<std::uint64_t> stall_generations; ///< the generation of each, in the same order
    bool refuse{false};
    std::string refuse_stalled_id; ///< report_stalled refuses just this rule
    int refusals{0};
    std::vector<std::pair<char, std::string>> events; ///< 'd' record, 's' stall, 'r' restate
    std::map<std::string, int> stall_attempts;        ///< every report_stalled call
    std::string latch_stalled_id;     ///< report_stalled of this rule waits for `unlatch`
    std::atomic<bool> latched{false}; ///< it is waiting
    std::atomic<bool> unlatch{false};
    mutable bool throw_once{false}; ///< still_current throws the next time it is asked
    mutable int stale_after{-1}; ///< still_current answers true this many more times
    std::vector<std::string> marked; ///< rule ids marked fixed, in order
    std::vector<std::vector<std::string>> fixed_at_recheck; ///< results stored by then
    void mark_fixed(const std::string& id, std::uint64_t) override {
        std::lock_guard<std::mutex> lk{mu};
        marked.push_back(id);
    }

    bool still_current(const std::string& id, std::uint64_t gen) const override {
        std::lock_guard<std::mutex> lk{mu};
        if (throw_once) {
            throw_once = false;
            throw std::runtime_error{"test"};
        }
        if (stale_after == 0)
            return false;
        if (stale_after > 0)
            --stale_after;
        const auto it = current.find(id);
        return it != current.end() && it->second == gen;
    }
    void request_recheck(const std::string& key) override {
        std::lock_guard<std::mutex> lk{mu};
        rechecks.push_back(key);
        auto& stored = fixed_at_recheck.emplace_back();
        for (const GuardDrift& d : records)
            if (d.remediation_attempted)
                stored.push_back(d.rule_id);
    }
    bool report(const std::string& id, std::uint64_t, const GuardDrift& d,
                std::int64_t detected_wall_ns) override {
        std::lock_guard<std::mutex> lk{mu};
        if (refuse) {
            ++refusals;
            return false;
        }
        records.push_back(d);
        events.emplace_back('d', id);
        detected.push_back(detected_wall_ns);
        return true;
    }
    std::vector<std::string> restated;
    void restate(const std::string& id, std::uint64_t) override {
        std::lock_guard<std::mutex> lk{mu};
        restated.push_back(id);
        events.emplace_back('r', id);
    }
    /// The kind of the last thing said of `id`, or 0.
    char last_event(const std::string& id) const {
        std::lock_guard<std::mutex> lk{mu};
        for (auto it = events.rbegin(); it != events.rend(); ++it)
            if (it->second == id)
                return it->first;
        return 0;
    }
    int attempts(const std::string& id) const {
        std::lock_guard<std::mutex> lk{mu};
        const auto it = stall_attempts.find(id);
        return it == stall_attempts.end() ? 0 : it->second;
    }
    std::vector<std::string> restated_ids() const {
        std::lock_guard<std::mutex> lk{mu};
        return restated;
    }
    std::vector<std::string> stalled_ids() const {
        std::lock_guard<std::mutex> lk{mu};
        return stalls;
    }
    // As the runtime does: a report for a generation that is no longer armed is answered
    // "done" and stores nothing.
    bool report_stalled(const std::string& id, std::uint64_t gen) override {
        std::unique_lock<std::mutex> lk{mu};
        ++stall_attempts[id];
        if (latch_stalled_id == id) {
            lk.unlock();
            latched = true;
            yuzu::test::spin_until([this] { return unlatch.load(); }, 300s);
            lk.lock();
        }
        if (refuse || (!refuse_stalled_id.empty() && refuse_stalled_id == id)) {
            ++refusals;
            return false;
        }
        const auto it = current.find(id);
        if (it == current.end() || it->second != gen)
            return true;
        stalls.push_back(id);
        events.emplace_back('s', id);
        stall_generations.push_back(gen);
        return true;
    }
    std::vector<std::uint64_t> stalled_generations() const {
        std::lock_guard<std::mutex> lk{mu};
        return stall_generations;
    }
    std::size_t stall_count() const {
        std::lock_guard<std::mutex> lk{mu};
        return stalls.size();
    }
    std::size_t record_count() const {
        std::lock_guard<std::mutex> lk{mu};
        return records.size();
    }
    GuardDrift record(std::size_t i) const {
        std::lock_guard<std::mutex> lk{mu};
        return records.at(i);
    }
    std::size_t recheck_count() const {
        std::lock_guard<std::mutex> lk{mu};
        return rechecks.size();
    }
};

struct Rig {
    std::shared_ptr<Actions> actions{std::make_shared<Actions>()};
    std::shared_ptr<Port> port{std::make_shared<Port>()};
    std::shared_ptr<std::atomic<std::int64_t>> ms{
        std::make_shared<std::atomic<std::int64_t>>(1'000'000)};
    std::unique_ptr<GuardianFixCoordinator> co;
    std::function<void(const std::vector<FixSignal>&)> feed;
    // Releases held writes before the coordinator goes, on every exit path.
    struct Release {
        std::shared_ptr<Actions> a;
        std::shared_ptr<Port> p;
        std::unique_ptr<GuardianFixCoordinator>& co;
        ~Release() {
            p->unlatch = true;
            a->set_hold(false);
            a->hold_read = false;
            a->set_read_hold({});
            // Fixer threads are detached: one still running at process exit would race the
            // destruction of statics.
            if (co)
                (void)yuzu::test::spin_until([this] { return co->active_workers() == 0; });
        }
    } release{actions, port, co};

    explicit Rig(GuardianFixCoordinator::Config cfg = {}) {
        auto m = ms;
        co = std::make_unique<GuardianFixCoordinator>(actions, port, cfg, [m] {
            return std::chrono::steady_clock::time_point{} + std::chrono::milliseconds{m->load()};
        });
        feed = co->observer();
    }
    void settle() {
        REQUIRE(yuzu::test::spin_until([this] { return co->idle_for_test(); }));
    }
    /// settle() does not wait for a write that is running.
    void rest() {
        settle();
        REQUIRE(yuzu::test::spin_until([this] { return co->active_workers() == 0; }));
        settle();
    }
    void advance(std::chrono::milliseconds d) {
        ms->fetch_add(d.count());
        co->wake_for_test();
        settle();
    }
    void send(const FixSignal& s) {
        feed({s});
        settle();
    }
    /// Wait for `writes` applies and `records` records, then for the threads to rest.
    void expect(std::size_t writes, std::size_t records) {
        REQUIRE(yuzu::test::spin_until([&] {
            return actions->count() >= writes && port->record_count() >= records &&
                   co->idle_for_test();
        }));
        CHECK(actions->count() == writes);
        CHECK(port->record_count() == records);
    }
};

FixSignal drift(Rig& rig, const std::string& id, EvalReason reason = EvalReason::Event,
                bool would_report = true) {
    FixSignal s;
    s.key = "key";
    s.rule_id = id;
    s.generation = 1;
    s.reason = reason;
    s.verdict = ComplianceVerdict::Drifted;
    s.would_report = would_report;
    s.drift.rule_id = id;
    s.drift.detected_value = "bad";
    s.spec = SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", "k"}};
    s.assertion.kind = AssertionKind::RegistryEquals;
    s.assertion.rule_id = id;
    s.assertion.value_name = id;
    s.assertion.enforce = true;
    s.detected_wall_ns = 42;
    std::lock_guard<std::mutex> lk{rig.port->mu};
    rig.port->current.emplace(id, 1);
    return s;
}
/// Another watched key, so another registry path too.
void on_key(FixSignal& s, const std::string& key) {
    s.key = key;
    s.spec = SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", key}};
}
FixSignal sweep(Rig& rig, const std::string& id, bool would_report = false) {
    return drift(rig, id, EvalReason::Convergence, would_report);
}

} // namespace

TEST_CASE("fix coordinator: a drift is written once and reported with its result",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a", EvalReason::Initial));
    rig.expect(1, 1);
    const GuardDrift rec = rig.port->record(0);
    CHECK(rec.remediation_attempted);
    CHECK(rec.remediation_success);
    CHECK(rec.remediation_action == "registry-write");
    CHECK(rec.detected_value == "bad");
    CHECK(rig.port->detected.at(0) == 42);

    rig.advance(1min);
    rig.send(sweep(rig, "a"));
    rig.expect(1, 1); // a repeat sweep of the same drift does not write
    rig.send(sweep(rig, "a", /*would_report=*/true));
    rig.expect(1, 2); // but its alert is not lost
    CHECK_FALSE(rig.port->record(1).remediation_attempted);
}

TEST_CASE("fix coordinator: a write is followed by a re-read, so a silent re-drift is written",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    CHECK(rig.port->recheck_count() == 1);
    auto right = sweep(rig, "a"); // what that re-read finds; the write raised no event
    right.verdict = ComplianceVerdict::Compliant;
    rig.send(right);
    rig.advance(5s);
    rig.send(sweep(rig, "a"));
    rig.expect(2, 2);
}

TEST_CASE("fix coordinator: a write is re-read only once its record is stored", "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.settle();
    CHECK(rig.port->recheck_count() == 0);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(1s);
    rig.expect(1, 1);
    CHECK(rig.port->recheck_count() == 1);
}

TEST_CASE("fix coordinator: a write triggered by a debounced event still yields its record",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a", EvalReason::Event, /*would_report=*/false));
    rig.expect(1, 1);
    CHECK(rig.port->record(0).remediation_attempted);
}

TEST_CASE("fix coordinator: writes of one rule are spaced, and the wake rechecks",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "a")); // inside the 5 s spacing
    rig.expect(1, 2);
    CHECK(rig.port->recheck_count() == 1); // the re-read after the first write
    rig.advance(5s);
    CHECK(rig.port->recheck_count() == 2);
    rig.send(sweep(rig, "a")); // the recheck's pass: a sweep reason, owed a write
    rig.expect(2, 3);
}

TEST_CASE("fix coordinator: backoff refuses inside its window and wakes itself",
          "[guardian][fix]") {
    Rig rig{{.min_write_spacing = 0ms}};
    auto s = drift(rig, "a");
    s.assertion.resilience.mode = ResilienceMode::Backoff;
    s.assertion.resilience.backoff_initial_ms = 2000;
    rig.send(s);
    rig.expect(1, 1);
    rig.advance(1s);
    rig.send(s);
    rig.expect(1, 2);
    CHECK_FALSE(rig.port->record(1).remediation_attempted);
    const std::size_t before = rig.port->recheck_count();
    rig.advance(1s);
    CHECK(rig.port->recheck_count() == before + 1); // the backoff wake
    s.reason = EvalReason::Convergence;
    s.would_report = false;
    rig.send(s);
    rig.expect(2, 3);
}

TEST_CASE("fix coordinator: bounded gives up, sweeps do not reset it, and resume retries",
          "[guardian][fix]") {
    Rig rig{{.min_write_spacing = 0ms}};
    auto s = drift(rig, "a");
    s.assertion.resilience.mode = ResilienceMode::Bounded;
    s.assertion.resilience.max_attempts = 2;
    s.assertion.resilience.resume_after_ms = 600'000;
    rig.send(s);
    rig.expect(1, 1);
    rig.advance(1s);
    rig.send(s);
    rig.expect(2, 2);
    rig.advance(1s);
    rig.send(s); // third cycle of the same fight
    rig.expect(2, 3);
    CHECK_FALSE(rig.port->record(2).remediation_attempted);

    auto quiet = s;
    quiet.reason = EvalReason::Convergence;
    quiet.would_report = false;
    for (int i = 0; i < 5; ++i) {
        rig.advance(70s);
        rig.send(quiet);
    }
    rig.expect(2, 3);

    const std::size_t before = rig.port->recheck_count();
    rig.advance(10min);
    CHECK(rig.port->recheck_count() == before + 1); // the resume wake
    rig.send(quiet);
    rig.expect(3, 4);
}

TEST_CASE("fix coordinator: the off switch reports without writing, and lifts on a sweep",
          "[guardian][fix]") {
    Rig rig;
    rig.co->set_enabled(false);
    rig.send(drift(rig, "a"));
    rig.expect(0, 1);
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    rig.co->set_enabled(true);
    rig.send(sweep(rig, "a"));
    rig.expect(1, 2);
}

TEST_CASE("fix coordinator: an unreadable pass neither writes nor forgets the verdict",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    auto unknown = drift(rig, "a", EvalReason::Event, false);
    unknown.verdict = ComplianceVerdict::Unknown;
    rig.advance(1min);
    rig.send(unknown);
    rig.send(sweep(rig, "a"));
    rig.expect(1, 1);
}

TEST_CASE("fix coordinator: drift during a write is rechecked after it, not written twice",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "a"));
    CHECK(rig.actions->count() == 1);
    rig.actions->set_hold(false);
    rig.expect(1, 1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->recheck_count() == 1; }));
    rig.settle();
    rig.advance(5s);
    rig.send(sweep(rig, "a"));
    rig.expect(2, 2);
}

TEST_CASE("fix coordinator: a second rule on a busy key is written when the key frees",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    rig.send(drift(rig, "b"));
    rig.expect(1, 1); // b's alert goes out while it waits
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    rig.actions->set_hold(false);
    rig.expect(1, 2);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->recheck_count() >= 1; }));
    rig.settle();
    rig.send(sweep(rig, "b"));
    rig.expect(2, 3);
    CHECK(rig.actions->last() == "b");
}

TEST_CASE("fix coordinator: a hung write alerts at its deadline, and the result follows",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    CHECK(rig.port->record_count() == 0);
    CHECK(rig.co->stalled_writes() == 0);
    CHECK(rig.port->stall_count() == 0);
    rig.advance(10s);
    rig.expect(1, 1);
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    CHECK(rig.co->stalled_writes() == 1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.advance(60s); // said once per write, not on every tick
    CHECK(rig.port->stall_count() == 1);
    CHECK(rig.port->restated_ids().empty());
    rig.actions->set_hold(false);
    rig.expect(1, 2);
    CHECK(rig.port->record(1).remediation_attempted);
    CHECK(rig.co->stalled_writes() == 0);
    // The stall report is stamped later than the result, so the verdict is sent again.
    CHECK(rig.port->restated_ids() == std::vector<std::string>{"a"});
}

TEST_CASE("fix coordinator: a write back after its deadline is reported while its pass hangs",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(10s);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold = true;
        rig.actions->hold_only = "a";
    }
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 3; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->stall_count() == 1 && rig.port->record_count() == 3; }));
    CHECK(rig.co->stalled_writes() == 1);
    { // a returns; b, later in the same pass, hangs
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "b";
    }
    rig.actions->cv.notify_all();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.actions->count() == 4 && rig.port->record_count() >= 4; }));
    CHECK(rig.port->record(3).rule_id == "a");
    CHECK(rig.port->record(3).remediation_attempted);
    CHECK(rig.co->stalled_writes() == 0);
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->restated_ids() == std::vector<std::string>{"a"}; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    CHECK(rig.co->stalled_writes() == 1);
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.co->stalled_writes() == 0 && rig.co->idle_for_test(); }));
}

TEST_CASE("fix coordinator: a key that left the overflow thread is not written while its write "
          "is stuck there",
          "[guardian][fix]") {
    // The overflow thread counts towards the cap, so two keys must leave to free a place.
    // 6 s: the write is not yet past its 10 s deadline. 10 s: it is.
    const int after_ms = GENERATE(6'000, 10'000);
    Rig rig{GuardianFixCoordinator::Config{.max_fixers = 2}};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    auto x = drift(rig, "x");
    on_key(x, "keyx");
    rig.send(x);
    rig.expect(2, 2); // "key" and "keyx" have the two threads
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "b";
    }
    rig.actions->set_hold(true);
    auto b = drift(rig, "b");
    on_key(b, "key2");
    rig.feed({b});
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 3; }));
    rig.ms->fetch_add(after_ms);
    rig.co->wake_for_test();
    if (after_ms == 10'000)
        REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    { // "a" and "x" are withdrawn, so "key2" gets a thread of its own
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current.erase("a");
        rig.port->current.erase("x");
    }
    auto c = sweep(rig, "c");
    on_key(c, "key2");
    auto passed = std::make_shared<std::atomic<bool>>(false);
    REQUIRE(yuzu::test::spin_until([&] {
        rig.feed({c}); // never idle: a write is stuck
        return rig.co->dispatcher()("key2",
                                    [passed](const FixPreRead&) { passed->store(true); });
    }));
    REQUIRE(yuzu::test::spin_until([&] { return passed->load(); }));
    CHECK(rig.actions->count() == 3); // nothing written over the stuck write
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.co->stalled_writes() == 0 && rig.co->idle_for_test(); }));
    rig.rest();
    rig.send(c); // the refused rule is still owed its write
    rig.rest();
    CHECK(rig.actions->count() == 4);
    CHECK(rig.actions->last() == "c");
}

TEST_CASE("fix coordinator: a drift does not fold into an unstored stall report",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a", EvalReason::Event, false));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return rig.port->refusals > 0; // the stall report was offered and is waiting
    }));
    rig.send(sweep(rig, "a", true));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(10s); // past the retry delay
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->stall_count() == 1 && rig.port->record_count() == 1; }));
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    rig.actions->set_hold(false);
}

TEST_CASE("fix coordinator: a write that is back is not stalled by a later one of its pass",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(10s); // past the spacing between writes of one rule
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold = true;
        rig.actions->hold_only = "b";
    }
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 4; }));
    // Not advance(): a pass that is inside a write never looks idle.
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    CHECK(rig.co->stalled_writes() == 1);
    CHECK(rig.port->stalled_ids() == std::vector<std::string>{"b"});
    // a's result and b's unfixed drift: a is not called unfixed while its pass hangs.
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 4; }));
    REQUIRE(rig.port->record_count() == 4);
    CHECK(rig.port->record(2).rule_id == "a");
    CHECK(rig.port->record(2).remediation_attempted);
    CHECK(rig.port->record(3).rule_id == "b");
    CHECK_FALSE(rig.port->record(3).remediation_attempted);
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.co->stalled_writes() == 0 && rig.port->record_count() >= 5 &&
               rig.co->idle_for_test();
    }));
    CHECK(rig.port->record_count() == 5); // a's result is not sent twice
    CHECK(rig.port->record(4).rule_id == "b");
}

TEST_CASE("fix coordinator: an early result not yet stored holds back its rule's recheck",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(10s);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold = true;
        rig.actions->hold_only = "b";
    }
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 4; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    const std::size_t rechecks = rig.port->recheck_count();
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return rig.co->stalled_writes() == 1 && rig.port->refusals > 0;
    }));
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.co->stalled_writes() == 0 && rig.co->idle_for_test(); }));
    CHECK(rig.port->recheck_count() == rechecks); // nothing is stored yet
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(10s); // past the retry delay
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->recheck_count() > rechecks; }));
    // The first re-read asked for comes after a's result (the second of a) is stored.
    std::lock_guard<std::mutex> lk{rig.port->mu};
    const auto& stored = rig.port->fixed_at_recheck.at(rechecks);
    CHECK(std::count(stored.begin(), stored.end(), "a") == 2);
}

TEST_CASE("fix coordinator: a record dropped from a full backlog still gets its recheck",
          "[guardian][fix]") {
    GuardianFixCoordinator::Config cfg;
    cfg.max_pending_records = 0;
    Rig rig{cfg};
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.co->dropped_records() > 0 && rig.port->recheck_count() > 0 &&
               !rig.port->restated_ids().empty(); // a lost result: the verdict is sent again
    }));
}

TEST_CASE("fix coordinator: a stalled write that wrote nothing has its rule's verdict sent again",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->result = {};
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(10s);
    CHECK(rig.co->stalled_writes() == 1);
    CHECK(rig.port->restated_ids().empty());
    const std::size_t rechecks = rig.port->recheck_count();
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] {
        return rig.co->stalled_writes() == 0 && rig.port->recheck_count() > rechecks;
    }));
    CHECK(rig.port->restated_ids() == std::vector<std::string>{"a"});
}

TEST_CASE("fix coordinator: a stall report not yet stored is dropped once its write is back",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->result = {};
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a", EvalReason::Event, false));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    CHECK(rig.co->stalled_writes() == 1);
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return rig.port->refusals > 0; // a report is waiting
    }));
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->stalled_writes() == 0; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(10s); // past the retry delay
    CHECK(rig.port->stall_count() == 0);
}

TEST_CASE("fix coordinator: a failed write is reported as attempted and not successful",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->result = {.attempted = true, .success = false, .action = "registry-create"};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    CHECK(rig.port->record(0).remediation_attempted);
    CHECK_FALSE(rig.port->record(0).remediation_success);
    CHECK(rig.port->record(0).remediation_action == "registry-create");
    CHECK(rig.port->restated_ids().empty()); // only a stalled or lost result restates
}

TEST_CASE("fix coordinator: a start of an absent service is retried on a timer",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->result = {
        .attempted = true, .success = false, .action = "service-start", .target_absent = true};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    const std::size_t before = rig.port->recheck_count(); // the re-read after the attempt
    rig.advance(29s);
    CHECK(rig.port->recheck_count() == before);
    rig.advance(1s);
    CHECK(rig.port->recheck_count() == before + 1);
    // Installed by now: the recheck's pass reports the same drift, and it is acted on.
    rig.actions->result = {.attempted = true, .success = true, .action = "service-start"};
    rig.send(sweep(rig, "a"));
    rig.expect(2, 2);
    CHECK(rig.port->record(1).remediation_success);
    rig.advance(60s);
    CHECK(rig.port->recheck_count() == before + 2); // only the re-read after that write
}

TEST_CASE("fix coordinator: a write that finds the value right still alerts the drift",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->result = {.already_compliant = true};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    CHECK(rig.port->recheck_count() == 1);
}

TEST_CASE("fix coordinator: a stale generation is neither written nor reported",
          "[guardian][fix]") {
    Rig rig;
    auto s = drift(rig, "a");
    s.generation = 2; // the port holds generation 1
    rig.send(s);
    rig.expect(0, 0);
}

TEST_CASE("fix coordinator: a generation that goes stale before the worker is not written",
          "[guardian][fix]") {
    Rig rig;
    auto s = drift(rig, "a");
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->stale_after = 1; // the policy thread sees it current, the worker does not
    }
    rig.send(s);
    rig.expect(0, 1); // the alert survives; nothing was written
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
}

TEST_CASE("fix coordinator: a write that cannot launch alerts and is tried again",
          "[guardian][fix]") {
    Rig rig;
    rig.co->fail_launch_for_test(true);
    rig.send(drift(rig, "a"));
    rig.expect(0, 1);
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    rig.co->fail_launch_for_test(false);
    rig.advance(1s);
    CHECK(rig.port->recheck_count() == 1); // nothing was written, so only the retry wake
    rig.send(sweep(rig, "a"));
    rig.expect(1, 2);
}

TEST_CASE("fix coordinator: a refused record is kept and retried in order", "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.actions->count() == 1 && rig.co->active_workers() == 0; }));
    rig.settle();
    rig.send(sweep(rig, "a", true));
    CHECK(rig.port->record_count() == 0);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(1s);
    rig.expect(1, 2);
    CHECK(rig.port->record(0).remediation_attempted);
    CHECK_FALSE(rig.port->record(1).remediation_attempted);
    CHECK(rig.co->dropped_records() == 0);
}

TEST_CASE("fix coordinator: stop returns with a write hung, and drops what comes after",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.co->stop();
    CHECK(rig.co->active_workers() == 1);
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 0; }));
    rig.feed({drift(rig, "b")});
    CHECK(rig.actions->count() == 1);
    CHECK(rig.port->record_count() == 0);
    rig.co.reset();
    rig.feed({drift(rig, "c")}); // the observer outlives the coordinator
}

TEST_CASE("fix coordinator: an event is written first and reported by the evaluation after",
          "[guardian][fix]") {
    Rig rig;
    const auto dispatch = rig.co->dispatcher();
    CHECK_FALSE(dispatch("key", [](const FixPreRead&) {})); // no rule seen for the key yet
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.advance(6s); // past the write spacing
    std::thread::id reported_on;
    std::size_t written_at_report = 0;
    REQUIRE(dispatch("key", [&](const FixPreRead&) {
        reported_on = std::this_thread::get_id();
        written_at_report = rig.actions->count();
        rig.feed({drift(rig, "a")});
    }));
    rig.expect(2, 2);
    CHECK(written_at_report == 2); // the write did not wait for the evaluation
    CHECK(reported_on != std::this_thread::get_id());
    CHECK(rig.actions->wrote_on == reported_on);
    CHECK(rig.port->record(1).remediation_attempted);
    CHECK(rig.port->record(1).detected_value == "bad"); // the evaluation's drift
    rig.co->set_enabled(false);
    CHECK_FALSE(dispatch("key", [](const FixPreRead&) {}));
}

TEST_CASE("fix coordinator: a write with no evaluation signal is still recorded",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.advance(6s);
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    rig.expect(2, 2);
    CHECK(rig.port->record(1).remediation_attempted);
    CHECK(rig.port->record(1).detected_value == "seen"); // what the fix pass read
}

TEST_CASE("fix coordinator: a write refused by spacing is reported once and not written",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    REQUIRE(rig.co->dispatcher()("key", [&](const FixPreRead&) { rig.feed({drift(rig, "a")}); }));
    rig.expect(1, 2);
    CHECK_FALSE(rig.port->record(1).remediation_attempted);
}

TEST_CASE("fix coordinator: one event writes every drifted rule of its key", "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1); // settle() does not wait for a write still running
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(6s);
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    rig.expect(4, 4);
}

TEST_CASE("fix coordinator: a write that hangs after an event still alerts", "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.advance(6s);
    rig.actions->set_hold(true);
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.ms->fetch_add(11'000); // past the deadline; the fix pass is still running
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() == 2; }));
    CHECK_FALSE(rig.port->record(1).remediation_attempted);
    rig.actions->set_hold(false);
    rig.expect(2, 3);
    CHECK(rig.port->record(2).remediation_attempted);
}

TEST_CASE("fix coordinator: a signal the policy fails on still reports its drift",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 1;
    }
    const auto signal = drift(rig, "a");
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->throw_once = true;
    }
    rig.send(signal);
    rig.expect(0, 1);
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
}

TEST_CASE("fix coordinator: keys past the thread cap still write, without dispatch",
          "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_fixers = 1}};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    auto other = drift(rig, "b");
    on_key(other, "key2");
    rig.send(other);
    rig.expect(2, 2);
    CHECK_FALSE(rig.co->dispatcher()("key2", [](const FixPreRead&) {}));
}

TEST_CASE("fix coordinator: a stalled fixer is not given more events and does not hold up stop",
          "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.fixer_stall = 500ms}};
    const auto dispatch = rig.co->dispatcher();
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    auto release = std::make_shared<std::atomic<bool>>(false);
    auto entered = std::make_shared<std::atomic<bool>>(false);
    struct Unblock { // a failed check must not leave the fixer spinning
        std::shared_ptr<std::atomic<bool>> flag;
        ~Unblock() { flag->store(true); }
    } unblock{release};
    REQUIRE(dispatch("key", [release, entered](const FixPreRead&) {
        entered->store(true);
        while (!release->load())
            std::this_thread::sleep_for(1ms);
    }));
    REQUIRE(yuzu::test::spin_until([&] { return entered->load(); }));
    const auto rechecks_before = rig.port->recheck_count();
    auto parked_ran = std::make_shared<std::atomic<bool>>(false);
    REQUIRE(dispatch("key", [parked_ran](const FixPreRead&) { parked_ran->store(true); }));
    // Once the thread counts as stalled, the waiting event goes to the recheck thread.
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->recheck_count() > rechecks_before; }));
    CHECK_FALSE(parked_ran->load());
    CHECK_FALSE(dispatch("key", [](const FixPreRead&) {}));
    rig.co->stop();
    CHECK(rig.co->active_workers() == 1);
    release->store(true);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 0; }));
}

TEST_CASE("fix coordinator: a successful write is marked fixed, a failed one is not",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    CHECK(rig.port->marked == std::vector<std::string>{"a"}); // the queued write
    rig.advance(6s);
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead& pre) { CHECK(pre.written.at("a").fixed); }));
    rig.expect(2, 2);
    CHECK(rig.port->marked == std::vector<std::string>{"a", "a"}); // the fix pass
}

TEST_CASE("fix coordinator: a pass whose evaluation throws leaves no job behind",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.advance(6s);
    REQUIRE(rig.co->dispatcher()(
        "key", [](const FixPreRead&) { throw std::runtime_error{"test"}; }));
    rig.expect(2, 2);
    rig.advance(6s);
    rig.send(drift(rig, "a"));
    rig.expect(3, 3); // the rule and its key are free again
}

TEST_CASE("fix coordinator: a withdrawn rule's thread goes without another rule signalling",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current.erase("a");
    }
    rig.advance(31s);
    REQUIRE(yuzu::test::spin_until(
        [&] { return !rig.co->dispatcher()("key", [](const FixPreRead&) {}); }));
}

namespace {
FixSignal bounded(Rig& rig, const std::string& id, std::uint32_t attempts,
                  std::uint64_t quiet_ms) {
    FixSignal s = drift(rig, id);
    s.assertion.resilience.mode = ResilienceMode::Bounded;
    s.assertion.resilience.max_attempts = attempts;
    s.assertion.resilience.quiet_reset_ms = quiet_ms;
    return s;
}
} // namespace

TEST_CASE("fix coordinator: a quiet reset below the write spacing still lets bounded give up",
          "[guardian][fix]") {
    Rig rig;
    for (int i = 0; i < 4; ++i) {
        rig.send(bounded(rig, "a", 2, 3000));
        rig.rest();
        rig.advance(6s); // past the spacing, and longer than the authored quiet reset
    }
    CHECK(rig.actions->count() == 2);
}

TEST_CASE("fix coordinator: a re-delivered unchanged rule restarts a given-up policy",
          "[guardian][fix]") {
    Rig rig;
    for (int i = 0; i < 3; ++i) {
        rig.send(bounded(rig, "a", 1, 60000));
        rig.rest();
        rig.advance(6s);
    }
    CHECK(rig.actions->count() == 1);
    auto again = bounded(rig, "a", 1, 60000);
    again.reason = EvalReason::Convergence;
    again.would_report = false;
    again.repushed = true;
    rig.send(again);
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.settle();
}

TEST_CASE("fix coordinator: a write the worker skips costs no attempt", "[guardian][fix]") {
    Rig rig;
    rig.actions->skip.store(true);
    rig.send(bounded(rig, "a", 1, 60000));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.actions->skipped.load() == 1 && rig.co->active_workers() == 0; }));
    rig.settle();
    rig.actions->skip.store(false);
    rig.send(bounded(rig, "a", 1, 60000));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.settle();
}

TEST_CASE("fix coordinator: a stalled overflow thread does not hold the other overflow keys",
          "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.fixer_stall = 200ms, .max_fixers = 1}};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1); // "key" has the one thread
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "b";
    }
    rig.actions->set_hold(true);
    auto b = drift(rig, "b");
    on_key(b, "key2");
    rig.feed({b});
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    auto c = drift(rig, "c");
    on_key(c, "key3");
    rig.feed({c});
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 3; }));
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.co->active_workers() == 0 && rig.co->idle_for_test(); }));
}

TEST_CASE("fix coordinator: a batch larger than the record cap is not trimmed unless refused",
          "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_pending_records = 2}};
    rig.co->set_enabled(false);
    std::vector<FixSignal> batch;
    for (const char* id : {"a", "b", "c", "d", "e"})
        batch.push_back(drift(rig, id));
    rig.feed(batch);
    rig.expect(0, 5);
    CHECK(rig.co->dropped_records() == 0);
}

TEST_CASE("fix coordinator: records the port refuses are trimmed to the cap", "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_pending_records = 2}};
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.co->set_enabled(false);
    std::vector<FixSignal> batch;
    for (const char* id : {"a", "b", "c", "d", "e"})
        batch.push_back(drift(rig, id));
    rig.feed(batch);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->dropped_records() == 3; }));
}

TEST_CASE("fix coordinator: stop while a fix pass returns from its write", "[guardian][fix]") {
    // For the sanitizer legs: the returning pass and stop() touch the same job state.
    for (int i = 0; i < 20; ++i) {
        Rig rig;
        rig.send(drift(rig, "a"));
        rig.expect(1, 1);
        rig.advance(6s);
        rig.actions->set_hold(true);
        REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
        REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
        std::thread release{[&] { rig.actions->set_hold(false); }};
        rig.co->stop();
        release.join();
        REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 0; }));
    }
}

TEST_CASE("fix coordinator: a rule that goes while the queued write reads is not written",
          "[guardian][fix]") {
    Rig rig;
    const bool disabled = GENERATE(false, true);
    rig.actions->hold_read.store(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() == 1; }));
    if (disabled) {
        rig.co->set_enabled(false);
    } else {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current.erase("a");
    }
    rig.actions->hold_read.store(false);
    rig.rest();
    CHECK(rig.actions->count() == 0);
}

TEST_CASE("fix coordinator: an edited rule keeps the write spacing", "[guardian][fix]") {
    Rig rig;
    // With another rule signalling first, the old generation is pruned before the new one.
    const bool pruned = GENERATE(false, true);
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    auto edited = drift(rig, "a");
    edited.generation = 2;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    if (pruned) {
        auto other = drift(rig, "b");
        on_key(other, "key2");
        rig.send(other);
        rig.expect(2, 2);
    }
    const std::size_t writes = rig.actions->count();
    const std::size_t records = rig.port->record_count();
    rig.send(edited);
    rig.expect(writes, records + 1); // refused: the alert only
    rig.advance(5s);
    edited.reason = EvalReason::Convergence;
    edited.would_report = false;
    rig.send(edited);
    rig.expect(writes + 1, records + 2);
}

TEST_CASE("fix coordinator: a queued write that ran late is spaced from when it returned",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(9s); // past the spacing, short of the write deadline
    rig.actions->set_hold(false);
    rig.rest();
    rig.send(drift(rig, "a"));
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a write that cannot launch costs no bounded attempt",
          "[guardian][fix]") {
    Rig rig;
    rig.co->fail_launch_for_test(true);
    rig.send(bounded(rig, "a", 1, 60000));
    rig.expect(0, 1);
    rig.co->fail_launch_for_test(false);
    rig.advance(1s);
    rig.send(bounded(rig, "a", 1, 60000));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.rest();
}

TEST_CASE("fix coordinator: a rule edited under a long write is spaced from its return",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(6s); // past the spacing from admission, short of the write deadline
    auto edited = drift(rig, "a");
    edited.generation = 2;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    // Moved to another key, or the same key with another rule's signal pruning the old entry.
    const bool moved = GENERATE(false, true);
    if (moved) {
        on_key(edited, "key2");
    } else {
        auto other = drift(rig, "b");
        on_key(other, "key3");
        rig.send(other);
        REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    }
    const std::size_t writes = rig.actions->count();
    if (moved) { // unmoved, the new generation is first seen after the old write is back
        rig.send(edited);
        CHECK(rig.actions->count() == writes);
    }
    const std::size_t rechecks = rig.port->recheck_count();
    rig.actions->set_hold(false);
    rig.rest();
    if (moved) { // the old write's return asks for the refused rule's own key
        std::lock_guard<std::mutex> lk{rig.port->mu};
        CHECK(std::count(rig.port->rechecks.begin() + static_cast<std::ptrdiff_t>(rechecks),
                         rig.port->rechecks.end(), "key2") == 1);
    }
    rig.send(edited);
    rig.rest();
    CHECK(rig.actions->count() == writes);
    rig.advance(5s);
    edited.reason = EvalReason::Convergence;
    rig.send(edited);
    rig.rest();
    CHECK(rig.actions->count() == writes + 1);
}

TEST_CASE("fix coordinator: a read that finds the value right costs no attempt or spacing",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->right.store(true);
    rig.send(bounded(rig, "a", 1, 60000));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->found_right.load() == 1; }));
    rig.rest();
    rig.actions->right.store(false);
    rig.send(bounded(rig, "a", 1, 60000));
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a job that cannot be made costs no bounded attempt",
          "[guardian][fix]") {
    Rig rig;
    const bool on_event = GENERATE(false, true);
    auto s = bounded(rig, "a", 1, 60000);
    if (on_event) { // the rule is known and compliant before the event's fix pass
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
        s.verdict = ComplianceVerdict::Drifted;
    }
    const auto attempt = [&] {
        if (on_event) {
            REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
            rig.rest();
        } else {
            rig.send(s);
        }
    };
    rig.co->fail_next_job_for_test();
    attempt();
    rig.rest();
    CHECK(rig.actions->count() == 0);
    rig.advance(1s);
    attempt();
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a second write queued on a key refuses the next rule",
          "[guardian][fix]") {
    Rig rig;
    for (const char* id : {"a", "b"})
        rig.send(drift(rig, id));
    rig.expect(2, 2);
    rig.advance(10s);
    const auto second = [&](const char* id) { return sweep(rig, id); };
    // Inside one evaluation: a's job ends, c's write is queued, then b's job ends while c's
    // is still queued. d must not be queued behind it.
    const std::vector<FixSignal> batch{second("a"), second("c"), second("b"), second("d")};
    auto feed = rig.feed;
    REQUIRE(rig.co->dispatcher()("key", [feed, batch](const FixPreRead&) { feed(batch); }));
    rig.rest();
    rig.rest();
    CHECK(rig.actions->count() == 5); // a, b, then a, b and c
    CHECK(rig.actions->last() == "c");
}

TEST_CASE("fix coordinator: an overdue write that fails does not restate", "[guardian][fix]") {
    Rig rig;
    rig.actions->result = {.attempted = true, .success = false, .action = "registry-write"};
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    const std::size_t rechecks = rig.port->recheck_count();
    rig.actions->set_hold(false);
    rig.rest();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->recheck_count() > rechecks; }));
    const GuardDrift result = rig.port->record(rig.port->record_count() - 1);
    CHECK(result.remediation_attempted);
    CHECK_FALSE(result.remediation_success);
    CHECK(rig.port->restated_ids().empty()); // "errored" is not the success to say again
}

TEST_CASE("fix coordinator: two writes stalled at once are both counted", "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    auto b = drift(rig, "b");
    on_key(b, "key2");
    rig.send(b);
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    CHECK(rig.co->stalled_writes() == 2);
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->stalled_writes() == 0; }));
    rig.rest();
}

TEST_CASE("fix coordinator: a stall report that cannot be queued is queued later",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.co->fail_next_stall_report_for_test();
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    CHECK(rig.co->stalled_writes() == 1);
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: pruning keeps the overflow thread its rules use", "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_fixers = 1}};
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    auto b = drift(rig, "b");
    on_key(b, "key2");
    rig.send(b); // the overflow thread
    rig.expect(2, 2);
    rig.rest();
    auto c = drift(rig, "c"); // a new rule: withdrawn rules and idle threads are pruned
    on_key(c, "key3");
    rig.send(c);
    rig.expect(3, 3);
    rig.rest();
    rig.advance(5s);
    rig.send(b);
    rig.expect(4, 4);
    std::lock_guard<std::mutex> lk{rig.actions->mu};
    CHECK(rig.actions->on_that_thread == 3); // b, c and b again
}

TEST_CASE("fix coordinator: a rule moved while its event write is being reported is spaced",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.advance(10s);
    auto reporting = std::make_shared<std::atomic<bool>>(false);
    auto release = std::make_shared<std::atomic<bool>>(false);
    rig.actions->set_hold(true);
    REQUIRE(rig.co->dispatcher()("key", [reporting, release](const FixPreRead&) {
        reporting->store(true);
        yuzu::test::spin_until([&] { return release->load(); });
    }));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.ms->fetch_add(6'000); // past the spacing from admission
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return reporting->load(); }));
    auto moved = drift(rig, "a");
    moved.generation = 2;
    on_key(moved, "key2");
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    rig.feed({moved});
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 2; }));
    CHECK(rig.actions->count() == 2); // the write returned just now: 5 s from here
    release->store(true);
    rig.rest();
}

TEST_CASE("fix coordinator: another spelling of a stuck target is not written",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.ms->fetch_add(10'000); // overdue: only the target's own hold is left
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    auto edited = drift(rig, "a");
    edited.generation = 2;
    on_key(edited, "key2");
    edited.spec = SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", "\\K\\"}};
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    rig.feed({edited});
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 2; }));
    CHECK(rig.actions->count() == 1);
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: a full backlog never drops a stall report", "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_pending_records = 1}};
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a", EvalReason::Event, false));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return rig.port->refusals > 0;
    }));
    for (const char* id : {"b", "c", "d"}) { // newer drifts push older records out
        auto s = drift(rig, id);
        on_key(s, std::string{"key-"} + id);
        rig.send(s);
    }
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->dropped_records() > 0; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.actions->set_hold(false);
}

TEST_CASE("fix coordinator: a moved rule is rechecked when the write it waits on goes overdue",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    auto moved = drift(rig, "a");
    moved.generation = 2;
    on_key(moved, "key2");
    moved.spec = SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", "k2"}};
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    rig.feed({moved});
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return std::count(rig.port->rechecks.begin(), rig.port->rechecks.end(), "key2") == 1;
    }));
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: a generation armed during a pass gets its own gate",
          "[guardian][fix]") {
    Rig rig;
    rig.send(bounded(rig, "a", 1, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    auto edited = bounded(rig, "a", 1, 600'000);
    edited.generation = 2;
    auto feed = rig.feed;
    auto port = rig.port;
    // The pass's gate refuses generation 1 (given up); the evaluation then sees generation 2.
    REQUIRE(rig.co->dispatcher()("key", [feed, port, edited](const FixPreRead&) {
        {
            std::lock_guard<std::mutex> lk{port->mu};
            port->current["a"] = 2;
        }
        feed({edited});
    }));
    rig.rest();
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.rest();
}

TEST_CASE("fix coordinator: a re-push during a queued read still gives back the spacing",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->hold_read.store(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() == 1; }));
    auto again = drift(rig, "a");
    again.repushed = true;
    rig.send(again);
    rig.actions->right.store(true);
    rig.actions->hold_read.store(false);
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->found_right.load() == 1; }));
    rig.rest();
    rig.actions->right.store(false);
    rig.send(drift(rig, "a")); // same instant: nothing was written, so nothing to space
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a result that cannot be queued is counted and read again",
          "[guardian][fix]") {
    Rig rig;
    rig.co->fail_next_record_for_test();
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->dropped_records() == 1; }));
    rig.rest();
    CHECK(rig.port->record_count() == 0);
    CHECK(rig.port->restated_ids() == std::vector<std::string>{"a"});
    CHECK(rig.port->recheck_count() >= 1);
}

TEST_CASE("fix coordinator: no attempt is charged when neither the job nor its alert can be made",
          "[guardian][fix]") {
    Rig rig;
    rig.co->fail_next_job_for_test();
    rig.co->fail_next_record_for_test();
    rig.send(bounded(rig, "a", 1, 60'000));
    rig.rest();
    CHECK(rig.actions->count() == 0);
    rig.advance(1s);
    rig.send(bounded(rig, "a", 1, 60'000));
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: an edit does not inherit the spacing of a write that was skipped",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->hold_read.store(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() == 1; }));
    auto edited = drift(rig, "a", EvalReason::Initial);
    edited.generation = 2;
    on_key(edited, "key2");
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    rig.send(edited);
    rig.actions->hold_read.store(false);
    rig.rest();
    CHECK(rig.actions->count() == 0); // the old generation is not written
    edited.reason = EvalReason::Event;
    rig.send(edited); // same instant: nothing was written, so nothing to space from
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a stall report is dropped once its write is back", "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_pending_records = 1}};
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    for (int i = 0; i < 4; ++i) {
        rig.actions->set_hold(true);
        rig.send(drift(rig, "a", EvalReason::Event, false));
        REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == std::size_t(i) + 1; }));
        rig.advance(10s);
        CHECK(rig.co->stalled_writes() == 1);
        rig.actions->set_hold(false);
        rig.rest();
        rig.advance(6s);
    }
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; }));
    rig.settle();
    CHECK(rig.port->stall_count() == 0); // none of the four is still true
}

TEST_CASE("fix coordinator: a queued registry write does not go ahead on an unreadable value",
          "[guardian][fix]") {
    struct Unreadable final : IFixActions {
        std::atomic<int> asked{0};
        std::atomic<bool> admitted{false};
        FixOutcome apply(const SparkSpec&, const RuleAssertion&,
                         const FixGate& gate) noexcept override {
            const bool go = !gate || gate({ComplianceVerdict::Unknown, {}});
            admitted.store(go);
            ++asked;
            return {.attempted = go};
        }
    };
    const bool service = GENERATE(false, true);
    Rig rig;
    auto actions = std::make_shared<Unreadable>();
    GuardianFixCoordinator co{actions, rig.port};
    auto s = drift(rig, "a");
    if (service)
        s.assertion.kind = AssertionKind::ServiceRunning;
    co.observer()({s});
    REQUIRE(yuzu::test::spin_until(
        [&] { return actions->asked.load() == 1 && co.active_workers() == 0; }));
    // A service that cannot be opened is still asked for, so its failure is reported.
    CHECK(actions->admitted.load() == service);
}

// ── #10470: a stuck call names every rule it holds ──────────────────────────────

namespace {
std::vector<std::string> sorted_ids(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    return v;
}
std::size_t times(const std::vector<std::string>& v, const std::string& id) {
    return static_cast<std::size_t>(std::count(v.begin(), v.end(), id));
}
} // namespace

TEST_CASE("fix coordinator: a rule edited under a stuck write is reported stalled itself",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    auto edited = drift(rig, "a");
    edited.generation = 2;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current["a"] = 2;
    }
    rig.send(edited); // inside the window: refused behind the write of generation 1
    CHECK(rig.actions->count() == 1);
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    // The runtime drops the report of generation 1, which is no longer armed.
    CHECK(rig.port->stalled_generations() == std::vector<std::uint64_t>{2});
    rig.advance(60s);
    CHECK(rig.port->stall_count() == 1);
}

TEST_CASE("fix coordinator: a rule refused behind a stuck write is reported stalled once",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b")); // same key: refused behind a's write
    auto fine = drift(rig, "c");
    fine.verdict = ComplianceVerdict::Compliant; // nothing to write: nothing is held
    rig.send(fine);
    CHECK(rig.port->stall_count() == 0); // within the deadline nobody is called stuck
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    CHECK(sorted_ids(rig.port->stalled_ids()) == std::vector<std::string>{"a", "b"});
    CHECK(rig.co->stalled_writes() == 1); // one write, not one per rule
    rig.advance(60s);
    CHECK(rig.port->stall_count() == 2);
    rig.actions->set_hold(false);
    rig.rest();
    CHECK(rig.port->stall_count() == 2);
    const auto restated = rig.port->restated_ids();
    CHECK(times(restated, "b") == 1); // b's "errored" is replaced
    CHECK(times(restated, "a") == 1);
    CHECK(times(restated, "c") == 0);
}

TEST_CASE("fix coordinator: a stall report for a held rule is retried until stored",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse_stalled_id = "b"; // a's own report is stored; b's is the one refused
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.advance(60s);
    CHECK(rig.port->stalled_ids() == std::vector<std::string>{"a"});
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse_stalled_id.clear();
    }
    rig.advance(60s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    CHECK(sorted_ids(rig.port->stalled_ids()) == std::vector<std::string>{"a", "b"});
    rig.advance(60s);
    CHECK(rig.port->stall_count() == 2);
}

TEST_CASE("fix coordinator: a stall report for a held rule is dropped once the write is back",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    rig.actions->set_hold(false);
    rig.rest();
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(60s);
    CHECK(rig.port->stall_count() == 0); // neither is still true
}

TEST_CASE("fix coordinator: a rule is not called stalled before its holder's deadline",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(9s);
    rig.send(drift(rig, "b")); // refused, but the write is still within its deadline
    CHECK(rig.port->stall_count() == 0);
    rig.advance(1s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
}

TEST_CASE("fix coordinator: a rule refused after the deadline is reported stalled at once",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.send(drift(rig, "b")); // the deadline has passed: the refusal is what names b
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    CHECK(sorted_ids(rig.port->stalled_ids()) == std::vector<std::string>{"a", "b"});
    rig.send(drift(rig, "b", EvalReason::Event, false)); // nothing to report: not said again
    rig.advance(60s);
    CHECK(rig.port->stall_count() == 2);
    rig.send(drift(rig, "b")); // its drift record would leave the server on "drifted"
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 3; }));
    CHECK(rig.port->last_event("b") == 's');
}

TEST_CASE("fix coordinator: a drift refused while its returned write's pass hangs is reported",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(10s); // past the spacing between writes of one rule
    rig.actions->set_read_hold("b");
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    // a writes and returns; b, later in the pass, hangs in its read.
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 3; }));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    // Not advance(): a pass that is inside a call never looks idle.
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 3; }));
    CHECK(rig.co->stalled_writes() == 0); // a's write is back: not a stuck write
    CHECK(rig.port->stall_count() == 0);
    rig.feed({drift(rig, "a")}); // a drifts again: held by the pass, so not written
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    CHECK(rig.port->stalled_ids() == std::vector<std::string>{"a"});
    CHECK(rig.co->stalled_writes() == 0);
    rig.feed({drift(rig, "a", EvalReason::Event, false)}); // nothing new: not said again
    rig.feed({drift(rig, "c")});                           // a marker, handled after it
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    CHECK(times(rig.port->stalled_ids(), "a") == 1);
    const auto restated_before = times(rig.port->restated_ids(), "a");
    rig.actions->set_read_hold({});
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->idle_for_test(); }));
    CHECK(rig.co->stalled_writes() == 0);
    CHECK(rig.port->record(2).rule_id == "a"); // a's result is not sent twice
    // The pass's completion sends a's verdict again once, as it does without a notice.
    CHECK(times(rig.port->restated_ids(), "a") == restated_before + 1);
}

TEST_CASE("fix coordinator: a stall report that overtakes its release is taken back",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.advance(10s);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    // A pass, so the holder completes on its fixer thread while the policy thread is inside
    // the report.
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.feed({drift(rig, "b")});
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 2; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->latch_stalled_id = "b";
    }
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->latched.load(); }));
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 0; }));
    rig.port->unlatch = true;
    REQUIRE(yuzu::test::spin_until([&] {
        return times(rig.port->stalled_ids(), "b") == 1 && rig.port->last_event("b") != 's';
    }));
    rig.settle();
}

TEST_CASE("fix coordinator: a held rule is still named after a stall report throws",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    rig.co->fail_next_stall_report_for_test();
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] {
        rig.co->wake_for_test();
        return rig.port->stall_count() == 2;
    }));
    CHECK(sorted_ids(rig.port->stalled_ids()) == std::vector<std::string>{"a", "b"});
}

TEST_CASE("fix coordinator: editing a held rule leaves no reports behind", "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    for (std::uint64_t generation = 2; generation <= 6; ++generation) {
        auto edited = drift(rig, "b");
        edited.generation = generation;
        {
            std::lock_guard<std::mutex> lk{rig.port->mu};
            rig.port->current["b"] = generation;
        }
        rig.send(edited);
    }
    const int before = rig.port->attempts("b");
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(60s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    rig.settle();
    CHECK(rig.port->attempts("b") == before + 1); // the armed generation's, and no other
}

TEST_CASE("fix coordinator: a rule refused by a pass ends on stalled, not drifted",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2"; // its own thread, the same registry key
    auto fine = b;
    fine.verdict = ComplianceVerdict::Compliant;
    rig.send(fine);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    REQUIRE(rig.co->dispatcher()("key2", [&rig, b](const FixPreRead&) { rig.feed({b}); }));
    REQUIRE(yuzu::test::spin_until([&] {
        return times(rig.port->stalled_ids(), "b") >= 1 && rig.port->record_count() >= 2 &&
               rig.port->last_event("b") == 's';
    }));
}

TEST_CASE("fix coordinator: a held rule that reads compliant is not then called stalled",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    auto fine = drift(rig, "b");
    fine.verdict = ComplianceVerdict::Compliant;
    rig.send(fine);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(60s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() >= 1; }));
    rig.settle();
    CHECK(rig.port->stalled_ids() == std::vector<std::string>{"a"});
}

TEST_CASE("fix coordinator: a held report never stored is not followed by a second verdict",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse_stalled_id = "b";
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.actions->set_hold(false);
    rig.rest();
    CHECK(times(rig.port->restated_ids(), "b") == 0); // the server never heard "errored"
}

TEST_CASE("fix coordinator: the end of one stuck write releases only its own rules",
          "[guardian][fix]") {
    Rig rig;
    auto other = [&](const std::string& id) {
        auto s = drift(rig, id);
        on_key(s, "key2");
        return s;
    };
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    rig.send(other("d"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.send(drift(rig, "b"));
    rig.send(other("e"));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 4; }));
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "d"; // a returns, d stays
    }
    rig.actions->cv.notify_all();
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->restated_ids(), "b") == 1; }));
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->idle_for_test(); }));
    CHECK(times(rig.port->restated_ids(), "e") == 0);
}

TEST_CASE("fix coordinator: two calls past their deadline on one key name each rule once",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2"; // its own thread, the same registry key
    for (FixSignal s : {drift(rig, "a"), drift(rig, "z"), b}) {
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
    }
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "b";
    }
    rig.actions->set_hold(true);
    rig.actions->set_read_hold("z");
    // a writes and returns, z hangs in its read: the pass keeps a's job.
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    REQUIRE(rig.co->dispatcher()("key2", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "b") == 1; }));
    rig.feed({b});
    rig.feed({drift(rig, "c")}); // a marker, handled after it
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "c") == 1; }));
    CHECK(rig.port->attempts("b") == 1);
    // a's pass ends while b's write is still out: the key is still held, so c is too.
    rig.actions->set_read_hold({});
    // The pass is complete once its thread has left it. Never idle: b is still inside a call.
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 1; }));
    CHECK(times(rig.port->restated_ids(), "c") == 0);
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->restated_ids(), "c") == 1; }));
}

TEST_CASE("fix coordinator: a held rule that is then written has its verdict sent again",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2";
    for (FixSignal s : {drift(rig, "a"), drift(rig, "z"), b}) {
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
    }
    rig.actions->set_read_hold("z");
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; }));
    rig.feed({b}); // refused: a's unfinished pass holds the key
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "b") == 1; }));
    // A pass of b's own thread may write it, since a's write is back.
    REQUIRE(rig.co->dispatcher()("key2", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.actions->count() == 2 && times(rig.port->restated_ids(), "b") == 1; }));
}

TEST_CASE("fix coordinator: a compliant read after a stored held report is sent again",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 2; }));
    // The runtime stores a verdict before signalling it, so the stored report may be the
    // later of the two.
    const auto rechecks = rig.port->recheck_count();
    auto fine = drift(rig, "b");
    fine.verdict = ComplianceVerdict::Compliant;
    rig.send(fine);
    CHECK(times(rig.port->restated_ids(), "b") == 1);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->recheck_count() > rechecks; }));
}

TEST_CASE("fix coordinator: a held report stored while the rule's next write is queued is "
          "taken back",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2";
    auto fine_b = b;
    fine_b.verdict = ComplianceVerdict::Compliant;
    rig.send(fine_b);
    auto fine_a = drift(rig, "a");
    fine_a.verdict = ComplianceVerdict::Compliant;
    rig.send(fine_a);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.feed({b}); // held behind a
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->record_count() >= 1 && rig.co->active_workers() == 1; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->latch_stalled_id = "b";
    }
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->latched.load(); }));
    rig.actions->set_hold(false);
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 0; }));
    // b's own write is now queued, and cannot complete while the policy thread is busy.
    rig.actions->skip = true;
    REQUIRE(rig.co->dispatcher()("key2", [&rig, b](const FixPreRead&) {
        auto again = b;
        again.would_report = false;
        rig.feed({again});
    }));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->skipped.load() >= 2; }));
    rig.port->unlatch = true;
    REQUIRE(yuzu::test::spin_until([&] {
        return times(rig.port->stalled_ids(), "b") == 1 && rig.port->last_event("b") != 's';
    }));
    rig.rest();
}

TEST_CASE("fix coordinator: held reports take none of the backlog cap", "[guardian][fix]") {
    Rig rig{GuardianFixCoordinator::Config{.max_pending_records = 4}};
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    for (const char* id : {"b", "c", "d"})
        rig.send(drift(rig, id));
    rig.advance(10s); // four drift records wait, and four stall reports
    rig.advance(5s);
    CHECK(rig.co->dropped_records() == 0);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(5s);
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->record_count() == 4 && rig.port->stall_count() == 4; }));
}

TEST_CASE("fix coordinator: a rule that reads compliant before the deadline is not held",
          "[guardian][fix]") {
    Rig rig;
    for (FixSignal s : {drift(rig, "a"), drift(rig, "z")}) {
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
    }
    rig.actions->set_read_hold("z");
    // a writes and returns, z hangs in its read: the pass keeps a's job.
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    rig.feed({drift(rig, "a")}); // seen while its own job is open
    auto fine = drift(rig, "a");
    fine.verdict = ComplianceVerdict::Compliant;
    rig.feed({fine});
    auto marker = drift(rig, "m"); // another key and value: handled after those two
    on_key(marker, "key-m");
    rig.feed({marker});
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    rig.feed({drift(rig, "c")}); // refused by a's unfinished pass, so named
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "c") == 1; }));
    CHECK(times(rig.port->stalled_ids(), "a") == 0);
}

TEST_CASE("fix coordinator: a refused rule is named although another write finished meanwhile",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    auto other = drift(rig, "c"); // another key: its completion asks for b to be read again
    on_key(other, "key2");
    rig.send(other);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 2; }));
    rig.advance(10s); // no verdict for b has come back
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() >= 1; }));
    rig.settle();
    CHECK(sorted_ids(rig.port->stalled_ids()) == std::vector<std::string>{"a", "b"});
}

TEST_CASE("fix coordinator: a held report outlives the end of its rule's own pass",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2"; // its own thread, the same registry key
    for (FixSignal s : {drift(rig, "a"), drift(rig, "z"), b}) {
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
    }
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "b";
    }
    rig.actions->set_hold(true);
    rig.actions->set_read_hold("z");
    // a writes and returns, z hangs in its read: the pass keeps a's job. b's write hangs.
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    REQUIRE(rig.co->dispatcher()("key2", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse_stalled_id = "a";
    }
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "b") == 1; }));
    rig.feed({drift(rig, "a")}); // refused behind b's write; its report is not taken yet
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->attempts("a") >= 1; }));
    // A marker the policy thread handles only after the refused offer is back in its queue.
    auto marker = drift(rig, "m");
    on_key(marker, "key-m");
    rig.feed({marker});
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 3; }));
    rig.actions->set_read_hold({}); // a's pass ends; b still holds the key
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->active_workers() == 1; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse_stalled_id.clear();
    }
    REQUIRE(yuzu::test::spin_until([&] {
        rig.ms->fetch_add(2'000);
        rig.co->wake_for_test();
        return times(rig.port->stalled_ids(), "a") >= 1;
    }));
}

TEST_CASE("fix coordinator: a refusal does not outlast the hold it was made under",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    rig.actions->set_hold(false); // the hold ends; no verdict for b comes back
    rig.rest();
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "d";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "d")); // a later write of the key hangs
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() >= 1; }));
    rig.settle();
    CHECK(rig.port->stalled_ids() == std::vector<std::string>{"d"});
}

TEST_CASE("fix coordinator: a refused rule that is then written is not later called held",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2";
    for (FixSignal s : {drift(rig, "a"), drift(rig, "z"), b}) {
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
    }
    rig.actions->set_read_hold("z");
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    rig.feed({b}); // refused behind a's pass, within the deadline
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; })); // handled
    REQUIRE(rig.co->dispatcher()("key2", [](const FixPreRead&) {}));                // then written
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.actions->count() == 2 && rig.co->active_workers() == 1; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    // b's drift, b's result, and at the deadline a's result.
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 3; }));
    auto marker = drift(rig, "m"); // another key: handled after the deadline tick
    on_key(marker, "key-m");
    rig.feed({marker});
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->last_event("m") == 'd'; }));
    CHECK(times(rig.port->stalled_ids(), "b") == 0);
}

TEST_CASE("fix coordinator: a rule refused by a pass is named although another write finished",
          "[guardian][fix]") {
    std::atomic<bool> passed{false}; // outlives the rig: a fixer thread sets it
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2"; // its own thread, the same registry key
    auto fine = b;
    fine.verdict = ComplianceVerdict::Compliant;
    rig.send(fine);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    REQUIRE(rig.co->dispatcher()("key2", [&passed](const FixPreRead&) { passed = true; }));
    REQUIRE(yuzu::test::spin_until([&] { return passed.load(); })); // b refused behind a
    auto other = drift(rig, "c");
    on_key(other, "key3");
    rig.send(other);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] {
        return times(rig.port->stalled_ids(), "a") == 1 && times(rig.port->stalled_ids(), "b") == 1;
    }));
}

TEST_CASE("fix coordinator: a pass that meets a rule's own unfinished job names it",
          "[guardian][fix]") {
    Rig rig;
    for (FixSignal s : {drift(rig, "a"), drift(rig, "z")}) {
        s.verdict = ComplianceVerdict::Compliant;
        rig.send(s);
    }
    rig.actions->set_read_hold("z");
    // a writes and returns, z hangs in its read: the pass keeps a's job past its deadline.
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->reading.load() >= 1; }));
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 1; }));
    CHECK(rig.port->stall_count() == 0);
    // The rule moves to another thread without a drift, so only a pass there can refuse it.
    auto moved = drift(rig, "a");
    moved.key = "key2";
    moved.verdict = ComplianceVerdict::Compliant;
    rig.feed({moved});
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.co->dispatcher()("key2", [](const FixPreRead&) {}); }));
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "a") == 1; }));
}

TEST_CASE("fix coordinator: a deadline on one key says nothing of a refusal on another",
          "[guardian][fix]") {
    Rig rig;
    auto other = [&](const std::string& id) {
        auto s = drift(rig, id);
        on_key(s, "key2");
        return s;
    };
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.advance(5s);
    rig.send(other("d"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.send(other("e")); // refused behind d
    rig.advance(5s);      // a's deadline, not d's
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.actions->set_hold(false); // both return, d within its deadline
    rig.rest();
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "f";
    }
    rig.actions->set_hold(true);
    rig.send(other("f")); // a later write of e's key hangs
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 3; }));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "f") == 1; }));
    rig.settle();
    CHECK(times(rig.port->stalled_ids(), "e") == 0);
}

TEST_CASE("fix coordinator: a refused offer overtaken by a new report is not offered again",
          "[guardian][fix]") {
    std::atomic<bool> decided{false}; // outlives the rig: a fixer thread sets it
    Rig rig;
    auto c = drift(rig, "c");
    c.key = "key2"; // a second thread, to decide a drift while the policy thread is busy
    c.verdict = ComplianceVerdict::Compliant;
    rig.send(c);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->latch_stalled_id = "b";
        rig.port->refuse_stalled_id = "b";
    }
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->latched.load(); }));
    REQUIRE(rig.co->dispatcher()("key2", [&](const FixPreRead&) {
        rig.feed({drift(rig, "b")}); // a new report is queued behind its drift record
        decided = true;
    }));
    REQUIRE(yuzu::test::spin_until([&] { return decided.load(); }));
    auto refusals = [&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return rig.port->refusals;
    };
    const int before = refusals();
    rig.port->unlatch = true; // the old offer is refused
    REQUIRE(yuzu::test::spin_until([&] { return refusals() > before; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse_stalled_id.clear();
    }
    REQUIRE(yuzu::test::spin_until([&] {
        rig.ms->fetch_add(2'000);
        rig.co->wake_for_test();
        return times(rig.port->stalled_ids(), "b") >= 1;
    }));
    rig.advance(10s);
    CHECK(times(rig.port->stalled_ids(), "b") == 1);
}

TEST_CASE("fix coordinator: a removed rule's waiting report is dropped", "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(drift(rig, "b"));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true;
    }
    rig.advance(10s);
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->current.erase("b");
    }
    rig.advance(31s); // withdrawn rules are dropped
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.settle();
    CHECK(rig.port->attempts("b") == 0); // never offered: a's report was ahead of it
}

TEST_CASE("fix coordinator: the end of a hold asks for a held rule to be read again",
          "[guardian][fix]") {
    Rig rig;
    auto b = drift(rig, "b");
    b.key = "key2"; // its own thread, the same registry key
    auto fine = b;
    fine.verdict = ComplianceVerdict::Compliant;
    rig.send(fine);
    auto rechecks_of_b = [&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return times(rig.port->rechecks, "key2");
    };
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold_only = "a";
    }
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.send(b);
    auto other = drift(rig, "c"); // its completion uses up b's own wait
    on_key(other, "key3");
    rig.send(other);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() >= 2; }));
    rig.advance(10s);
    REQUIRE(yuzu::test::spin_until([&] { return times(rig.port->stalled_ids(), "b") == 1; }));
    rig.settle();
    const auto before = rechecks_of_b();
    rig.actions->set_hold(false);
    rig.rest();
    REQUIRE(yuzu::test::spin_until([&] { return rechecks_of_b() == before + 1; }));
}

namespace {

/// One write of rule "a" through the observer (submit path) or the dispatcher (event path),
/// with `between` run between the gate's two asks.
void fix_asking_twice(Rig& rig, bool event_path, std::function<void()> between) {
    rig.actions->between = std::move(between);
    if (event_path)
        REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    else
        rig.feed({bounded(rig, "a", 2, 600'000)});
    rig.rest();
    rig.actions->between = {};
}

std::size_t results_reported(Rig& rig) {
    std::lock_guard<std::mutex> lk{rig.port->mu};
    return static_cast<std::size_t>(
        std::count_if(rig.port->records.begin(), rig.port->records.end(),
                      [](const GuardDrift& d) { return d.remediation_attempted; }));
}

} // namespace

TEST_CASE("fix coordinator: a second ask of one write is answered yes for a current rule",
          "[guardian][fix]") {
    const bool event_path = GENERATE(false, true);
    CAPTURE(event_path);
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    fix_asking_twice(rig, event_path, [] {});
    CHECK(rig.actions->repeat_yes.load() == 1);
    CHECK(rig.actions->repeat_no.load() == 0);
    rig.expect(2, 2);
    rig.advance(10s); // the repeat marked nothing dirty, so no third write is owed
    rig.rest();
    CHECK(rig.actions->count() == 2);
}

TEST_CASE("fix coordinator: a second ask is refused once the rule is no longer wanted",
          "[guardian][fix]") {
    const bool event_path = GENERATE(false, true);
    const bool disabled = GENERATE(false, true);
    CAPTURE(event_path, disabled);
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    auto port = rig.port;
    auto* co = rig.co.get();
    fix_asking_twice(rig, event_path, [port, co, disabled] {
        if (disabled) {
            co->set_enabled(false);
            return;
        }
        std::lock_guard<std::mutex> lk{port->mu};
        port->current.erase("a");
    });
    CHECK(rig.actions->repeat_no.load() == 1);
    CHECK(rig.actions->count() == 1);
    CHECK(results_reported(rig) == 1); // no result for the write that was not made
    // Nothing was written, so no attempt and no spacing: the last attempt is still there.
    co->set_enabled(true);
    {
        std::lock_guard<std::mutex> lk{port->mu};
        port->current["a"] = 1;
    }
    rig.send(bounded(rig, "a", 2, 600'000));
    CHECK(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.rest();
}

TEST_CASE("fix coordinator: a second ask that cannot tell is answered no", "[guardian][fix]") {
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    auto port = rig.port;
    fix_asking_twice(rig, /*event_path=*/true, [port] {
        std::lock_guard<std::mutex> lk{port->mu};
        port->throw_once = true;
    });
    CHECK(rig.actions->repeat_no.load() == 1);
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a repeat of a refused ask admits nothing", "[guardian][fix]") {
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(1s); // inside the write spacing: the first ask is refused
    rig.actions->ask_after_refusal.store(true);
    // The rule is current and enabled, so only the refused first ask makes this a no.
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    rig.rest();
    CHECK(rig.actions->repeat_yes.load() == 0);
    CHECK(rig.actions->repeat_no.load() == 1);
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a stuck write's drift record that cannot be queued is tried again",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.co->fail_next_record_for_test();
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->record_count() == 1 && rig.port->stall_count() == 1; }));
    CHECK_FALSE(rig.port->record(0).remediation_attempted);
    { // the drift goes first, so "errored" replaces it
        std::lock_guard<std::mutex> lk{rig.port->mu};
        REQUIRE(rig.port->events.size() == 2);
        CHECK(rig.port->events[0].first == 'd');
        CHECK(rig.port->events[1].first == 's');
    }
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: a returned write's result that cannot be queued does not wait for "
          "its pass",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(10s);
    {
        std::lock_guard<std::mutex> lk{rig.actions->mu};
        rig.actions->hold = true;
        rig.actions->hold_only = "b"; // a returns; b, later in the same pass, hangs
    }
    REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 4; }));
    rig.co->fail_next_record_for_test();
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    // a's result and b's plain drift.
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->record_count() == 4; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        CHECK(std::count_if(rig.port->records.begin() + 2, rig.port->records.end(),
                            [](const GuardDrift& d) {
                                return d.rule_id == "a" && d.remediation_attempted;
                            }) == 1);
    }
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: a refused repeat after a change is recorded and charged",
          "[guardian][fix]") {
    const bool event_path = GENERATE(false, true);
    CAPTURE(event_path);
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    rig.actions->changed_before_refusal.store(true);
    auto port = rig.port;
    fix_asking_twice(rig, event_path, [port] {
        std::lock_guard<std::mutex> lk{port->mu};
        port->current.erase("a");
    });
    CHECK(rig.actions->count() == 1);
    REQUIRE(results_reported(rig) == 2); // withdrawn, and the change is still reported
    {
        std::lock_guard<std::mutex> lk{port->mu};
        CHECK(port->records.back().remediation_action == "registry-create");
        CHECK_FALSE(port->records.back().remediation_success);
        port->current["a"] = 1;
    }
    // Both attempts are used, so nothing more is written.
    rig.advance(10s);
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.rest();
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: an edit between the two asks refuses the write", "[guardian][fix]") {
    const bool event_path = GENERATE(false, true);
    CAPTURE(event_path);
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    auto port = rig.port;
    fix_asking_twice(rig, event_path, [port] {
        std::lock_guard<std::mutex> lk{port->mu};
        port->current["a"] = 2;
    });
    CHECK(rig.actions->repeat_no.load() == 1);
    CHECK(rig.actions->count() == 1);
    // The new generation inherits no spacing from the write that was not made.
    FixSignal edited = bounded(rig, "a", 2, 600'000);
    edited.generation = 2;
    rig.send(edited);
    CHECK(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.rest();
}

TEST_CASE("fix coordinator: a stop between the two asks refuses the write", "[guardian][fix]") {
    const bool event_path = GENERATE(false, true);
    CAPTURE(event_path);
    Rig rig;
    rig.send(bounded(rig, "a", 2, 600'000));
    rig.expect(1, 1);
    rig.advance(10s);
    auto* co = rig.co.get();
    rig.actions->between = [co] {
        co->request_stop();
    };
    // A stopped coordinator never reads idle, so wait for the answer itself.
    if (event_path)
        REQUIRE(rig.co->dispatcher()("key", [](const FixPreRead&) {}));
    else
        rig.feed({bounded(rig, "a", 2, 600'000)});
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->repeat_no.load() == 1; }));
    // stop() leaves a running fixer thread detached: wait for it to let go of the fake.
    rig.co.reset();
    rig.feed = {};
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.actions.use_count() == 2; })); // the rig and Release
    CHECK(rig.actions->repeat_yes.load() == 0);
    CHECK(rig.actions->count() == 1);
}

TEST_CASE("fix coordinator: a refused repeat does not hold back the next rule of the pass",
          "[guardian][fix]") {
    Rig rig;
    rig.send(drift(rig, "a"));
    rig.expect(1, 1);
    rig.send(drift(rig, "b"));
    rig.expect(2, 2);
    rig.advance(10s);
    auto port = rig.port;
    fix_asking_twice(rig, /*event_path=*/true, [port] {
        std::lock_guard<std::mutex> lk{port->mu};
        port->current.erase("a");
    });
    CHECK(rig.actions->repeat_no.load() == 1);
    CHECK(rig.actions->repeat_yes.load() == 1);
    CHECK(rig.actions->count() == 3);
    CHECK(rig.actions->last() == "b");
}

TEST_CASE("fix coordinator: a newer drift is not replaced by the retry of an older one",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.co->fail_next_record_for_test();
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->stalled_writes() == 1; }));
    FixSignal newer = drift(rig, "a");
    newer.drift.detected_value = "newer";
    rig.send(newer);
    REQUIRE(yuzu::test::spin_until([&] { return rig.port->stall_count() == 1; }));
    rig.actions->set_hold(false);
    rig.rest();
    std::lock_guard<std::mutex> lk{rig.port->mu};
    std::string last;
    std::size_t drifts = 0; ///< records and those folded into them
    for (const GuardDrift& d : rig.port->records)
        if (!d.remediation_attempted) {
            last = d.detected_value;
            drifts += 1 + d.collapsed_count;
        }
    CHECK(last == "newer");
    CHECK(drifts == 2); // the older one is counted, not lost
}

TEST_CASE("fix coordinator: a drift sent after the rule read compliant is followed by a restate",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    FixSignal ok = drift(rig, "a");
    ok.verdict = ComplianceVerdict::Compliant;
    ok.would_report = false;
    rig.send(ok); // read compliant before the deadline passes
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    // The restate follows the record, under a later lock: wait for it, not the record.
    REQUIRE(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return !rig.port->restated.empty();
    }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        const auto& ev = rig.port->events;
        const auto at =
            std::find_if(ev.begin(), ev.end(), [](const auto& e) { return e.first == 'd'; });
        REQUIRE(at != ev.end());
        CHECK(std::any_of(at, ev.end(), [](const auto& e) { return e.first == 'r'; }));
    }
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: an owed drift that folds into a waiting record still restates",
          "[guardian][fix]") {
    Rig rig;
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = true; // records wait in the coordinator
    }
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    rig.rest();
    rig.send(drift(rig, "a")); // inside the write spacing: a plain record waits
    rig.advance(10s);
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    FixSignal ok = drift(rig, "a");
    ok.verdict = ComplianceVerdict::Compliant;
    ok.would_report = false;
    rig.send(ok);
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until([&] { return rig.co->stalled_writes() == 1; }));
    {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        rig.port->refuse = false;
    }
    rig.ms->fetch_add(600'000); // past the wait after a refusal
    rig.co->wake_for_test();
    // The write is still out, so only the folded record can ask for the restate.
    CHECK(yuzu::test::spin_until([&] {
        std::lock_guard<std::mutex> lk{rig.port->mu};
        return !rig.port->restated.empty();
    }));
    rig.actions->set_hold(false);
    rig.rest();
}

TEST_CASE("fix coordinator: one job's failed queue does not put off the next job's report",
          "[guardian][fix]") {
    Rig rig;
    rig.actions->set_hold(true);
    rig.send(drift(rig, "a"));
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 1; }));
    FixSignal other = drift(rig, "b");
    other.key = "key2";
    other.spec = SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", "k2"}};
    rig.send(other);
    REQUIRE(yuzu::test::spin_until([&] { return rig.actions->count() == 2; }));
    rig.co->fail_next_record_for_test(); // a's, the older job
    rig.ms->fetch_add(10'000);
    rig.co->wake_for_test();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rig.port->record_count() == 2 && rig.port->stall_count() == 2; }));
    CHECK(rig.port->record(0).rule_id == "b"); // not held back to the next tick with a's
    rig.actions->set_hold(false);
    rig.rest();
}

namespace {

/// Records each line and each flush request of the default logger, in order.
struct OrderSink : spdlog::sinks::base_sink<std::mutex> {
    std::vector<std::string> events;
    void sink_it_(const spdlog::details::log_msg& msg) override {
        events.emplace_back(msg.payload.data(), msg.payload.size());
    }
    void flush_() override { events.emplace_back("<flush>"); }
    std::vector<std::string> snapshot() {
        std::lock_guard<std::mutex> lk{mutex_};
        return events;
    }
};
struct DefaultLoggerCapture {
    std::shared_ptr<OrderSink> sink{std::make_shared<OrderSink>()};
    std::shared_ptr<spdlog::logger> saved{spdlog::default_logger()};
    DefaultLoggerCapture() {
        spdlog::set_default_logger(std::make_shared<spdlog::logger>("fix-order", sink));
    }
    ~DefaultLoggerCapture() {
        // Restore first: dropping the current default would leave it null for a moment.
        // set_default_logger registered the capture logger by name, so drop it after.
        spdlog::set_default_logger(saved);
        spdlog::drop("fix-order");
    }
};

} // namespace

TEST_CASE("fix coordinator: the line recording a write is followed by a flush request",
          "[guardian][fix]") {
    const bool success = GENERATE(true, false);
    CAPTURE(success);
    DefaultLoggerCapture capture; // outlives the rig and its threads
    {
        Rig r;
        r.actions->result.success = success;
        r.send(drift(r, "r1"));
        r.expect(1, 1);
        r.rest();
    }
    const auto events = capture.sink->snapshot();
#ifdef __APPLE__
    // spdlog is linked statically into both libyuzu_agent_core and this binary there, so the
    // swap above may not reach the library's default logger (see test_log_capture.hpp, #3355).
    if (events.empty())
        SKIP("the library's default logger is not reachable from the test binary");
#endif
    const std::string wanted =
        success ? "registry-write for rule 'r1' succeeded" : "registry-write for rule 'r1' failed";
    const auto line = std::find_if(events.begin(), events.end(), [&](const std::string& e) {
        return e.find(wanted) != std::string::npos;
    });
    REQUIRE(line != events.end());
    REQUIRE(line + 1 != events.end());
    CHECK(*(line + 1) == "<flush>");
}
