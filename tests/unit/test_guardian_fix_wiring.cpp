// test_guardian_fix_wiring.cpp - the fix path joined up: runtime, coordinator, port and
// outbox with a fake reader and fake actions; the outbox's fix-result slot; the
// pending-state hold; and GuardianEngine's construction of the path.

#include "guardian_fix_coordinator.hpp"
#include "guardian_fix_port.hpp"
#include "guardian_health_heartbeat.hpp" // GuardianHealthStats
#include "guardian_outbox.hpp"
#include "guardian_spark_runtime.hpp"
#include "spark_engine.hpp"

#include "test_helpers.hpp"

#include <yuzu/agent/guardian_engine.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/spark.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;

namespace {

/// The endpoint: one registry value and one service, readable and "fixable".
struct World {
    std::mutex mu;
    std::string value{"bad"};
    ReadResult<ServiceRunState> svc{read_known(ServiceRunState::Stopped)};
    std::atomic<int> writes{0};
    std::atomic<bool> reg_unreadable{false};
    std::atomic<bool> hold_read{false};
    std::atomic<bool> hold_write{false};
    std::atomic<bool> write_held{false};
    /// The gate is asked a second time, after `hold_write` is released.
    std::atomic<bool> ask_twice{false};
    std::atomic<int> repeat_yes{0};
    std::atomic<int> repeat_no{0};
};

struct Reader : IStateReader {
    std::shared_ptr<World> w;
    explicit Reader(std::shared_ptr<World> world) : w(std::move(world)) {}
    ReadResult<FileSnapshot> read_file(const FileSparkParams&, const FileReadPlan&) override {
        return read_known(FileSnapshot{.exists = true});
    }
    RegistryRead read_registry(const RegistrySparkParams&, const RegistryReadPlan& plan) override {
        for (int i = 0; w->hold_read.load() && i < 20000; ++i) { // bounded: fail, not hang
            std::this_thread::sleep_for(1ms);
        }
        std::lock_guard<std::mutex> lk{w->mu};
        RegistryRead out;
        for (const auto& name : plan.value_names)
            out.values.emplace(
                name, w->reg_unreadable.load()
                          ? read_unknown<RegistrySnapshot>("access denied")
                          : read_known(RegistrySnapshot{.present = true, .value = w->value}));
        return out;
    }
    ReadResult<ServiceRunState> read_service(const ServiceSparkParams&) override {
        std::lock_guard<std::mutex> lk{w->mu};
        return w->svc;
    }
    void request_stop() noexcept override {}
};

struct Backend : ISparkBackend {
    std::atomic<std::uint64_t> next{1};
    std::expected<std::uint64_t, std::string> arm(const SparkSpec&) override {
        return next.fetch_add(1);
    }
    void disarm(std::uint64_t) override {}
};

/// Takes a watch and never fires: enough for a registry rule to arm on any platform.
struct QuietMechanism : ISparkMechanism {
    void start(SparkEmitFn, SparkFaultFn) override {}
    std::expected<void, std::string> watch(const std::string&, const SparkParams&) override {
        return {};
    }
    void unwatch(const std::string&) override {}
    void stop() override {}
    [[nodiscard]] SparkMechanismStats stats() const override { return {}; }
};

struct Actions : IFixActions {
    std::shared_ptr<World> w;
    explicit Actions(std::shared_ptr<World> world) : w(std::move(world)) {}
    FixOutcome apply(const SparkSpec&, const RuleAssertion& a,
                     const FixGate& may_write) noexcept override {
        std::string seen;
        {
            std::lock_guard<std::mutex> lk{w->mu};
            seen = w->value;
        }
        FixOutcome out;
        out.read_latency_us = 7;
        out.registry_seen = read_known(RegistrySnapshot{.present = true, .value = seen});
        if (seen == a.expected_value) {
            out.already_compliant = true;
            return out;
        }
        if (may_write && !may_write({ComplianceVerdict::Drifted, seen}))
            return out;
        for (int i = 0; w->hold_write.load() && i < 20000; ++i) {
            w->write_held.store(true);
            std::this_thread::sleep_for(1ms);
        }
        if (may_write && w->ask_twice.load()) {
            const bool again = may_write({ComplianceVerdict::Drifted, seen});
            ++(again ? w->repeat_yes : w->repeat_no);
            if (!again)
                return out;
        }
        {
            std::lock_guard<std::mutex> lk{w->mu};
            w->value = a.expected_value;
        }
        w->writes.fetch_add(1);
        out.attempted = true;
        out.success = true;
        out.action = "registry-write";
        return out;
    }
};

SparkSpec reg_spec() {
    return SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", "Software\\Yuzu"}};
}

RuleAssertion reg_rule() {
    RuleAssertion a;
    a.kind = AssertionKind::RegistryEquals;
    a.rule_id = "r1";
    a.rule_name = "name";
    a.value_name = "v";
    a.expected_value = "good";
    a.value_type = "REG_SZ";
    a.enforce = true;
    return a;
}

std::vector<OutboxEntry> drain_all(GuardianSparkRuntime& rt) {
    std::vector<OutboxEntry> got;
    rt.drain([&got](const OutboxEntry& e) {
        if (e.domain != OutboxDomain::Lifecycle)
            got.push_back(e);
        return SendResult::Sent;
    });
    return got;
}

/// The wiring GuardianEngine builds, without the engine.
struct Joined {
    std::shared_ptr<World> world{std::make_shared<World>()};
    std::shared_ptr<GuardianSparkRuntime> rt;
    GuardianFixCoordinator co{std::make_shared<Actions>(world),
                              std::make_shared<RuntimeFixPort>(rt)};
    std::string key{spark_key(reg_spec())};

    explicit Joined(GuardianSparkRuntime::Config cfg = {})
        : rt(std::make_shared<GuardianSparkRuntime>(std::make_shared<Reader>(world),
                                                    std::make_shared<Backend>(), cfg)) {
        rt->set_fix_observer(co.observer());
        REQUIRE(rt->attach_rule("r1", reg_spec(), reg_rule(), true).has_value());
    }
    void settle() {
        REQUIRE(yuzu::test::spin_until([this] { return co.idle_for_test(); }));
    }
};

} // namespace

TEST_CASE("fix wiring: a drift is fixed and reported once, as a result", "[guardian][fix]") {
    Joined j;
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    // idle_for_test() does not cover a write still on its worker, so wait for the record.
    std::vector<OutboxEntry> sent;
    const auto collect = [&] {
        for (auto& e : drain_all(*j.rt))
            sent.push_back(std::move(e));
        return !sent.empty();
    };
    REQUIRE(yuzu::test::spin_until(collect));
    j.settle();
    collect();
    REQUIRE(sent.size() == 1); // no drift.detected beside the result
    CHECK(j.world->writes.load() == 1);
    CHECK(sent[0].domain == OutboxDomain::Compliance);
    CHECK(sent[0].drift.remediation_attempted);
    CHECK(sent[0].drift.remediation_success);
    CHECK(sent[0].drift.detected_value == "bad");
    CHECK(sent[0].seq != 0);
    // The write's own notification: the result already said compliant, so no second edge.
    j.rt->evaluate_key(j.key, EvalReason::Event);
    j.settle();
    CHECK(drain_all(*j.rt).empty());
    CHECK(j.world->writes.load() == 1);
}

namespace {
SparkEvent fired(const std::string& key) {
    SparkEvent ev;
    ev.key = key;
    ev.type = SparkType::Registry;
    ev.at = std::chrono::system_clock::now();
    return ev;
}
} // namespace

TEST_CASE("fix wiring: an event is fixed without waiting for the runtime's read, then reported",
          "[guardian][fix]") {
    Joined j;
    j.rt->set_fix_dispatcher(j.co.dispatcher());
    j.co.set_enabled(false);
    j.rt->evaluate_key(j.key, EvalReason::Initial); // the key gets its thread
    j.settle();
    drain_all(*j.rt);
    j.co.set_enabled(true);
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->value = "worse";
    }
    j.world->hold_read.store(true); // the runtime cannot read: the report must not need to
    GuardianSparkRuntime::make_handler(j.rt)(fired(j.key));
    std::vector<OutboxEntry> sent;
    REQUIRE(yuzu::test::spin_until([&] {
        for (auto& e : drain_all(*j.rt))
            sent.push_back(std::move(e));
        return !sent.empty();
    }));
    CHECK(j.world->writes.load() == 1);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].drift.remediation_success);
    CHECK(sent[0].drift.detected_value == "worse"); // what was there before the write
    CHECK(sent[0].drift.detection_latency_us == 7);
    j.world->hold_read.store(false);
    j.settle();
    j.rt->set_fix_dispatcher({});
}

TEST_CASE("fix wiring: a write that hangs after an event does not block evaluation of the key",
          "[guardian][fix]") {
    Joined j;
    j.rt->set_fix_dispatcher(j.co.dispatcher());
    j.co.set_enabled(false);
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    j.settle();
    j.co.set_enabled(true);
    j.world->hold_write.store(true);
    GuardianSparkRuntime::make_handler(j.rt)(fired(j.key));
    REQUIRE(yuzu::test::spin_until([&] { return j.world->write_held.load(); }));
    const auto t0 = std::chrono::steady_clock::now();
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    CHECK(std::chrono::steady_clock::now() - t0 < 2s);
    j.world->hold_write.store(false);
    REQUIRE(yuzu::test::spin_until([&] { return j.world->writes.load() == 1; }));
    j.settle();
    j.rt->set_fix_dispatcher({});
}

TEST_CASE("fix wiring: with fixing disabled the drift is reported and nothing is written",
          "[guardian][fix]") {
    Joined j;
    j.co.set_enabled(false);
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    j.settle();
    const auto sent = drain_all(*j.rt);
    REQUIRE(sent.size() == 1);
    CHECK_FALSE(sent[0].drift.remediation_attempted);
    CHECK_FALSE(sent[0].drift.compliant);
    CHECK(j.world->writes.load() == 0);
}

TEST_CASE("fix wiring: a signal that cannot be built leaves the drift to the evaluation",
          "[guardian][fix]") {
    Joined j;
    j.rt->fail_next_fix_signal_for_test();
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    j.settle();
    const auto sent = drain_all(*j.rt);
    REQUIRE(sent.size() == 1);
    CHECK_FALSE(sent[0].drift.remediation_attempted);
    CHECK(j.world->writes.load() == 0);
}

TEST_CASE("fix wiring: a stalled write makes its current rule unhealthy", "[guardian][fix]") {
    Joined j;
    std::vector<FixSignal> held;
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    REQUIRE(held.size() == 1);
    (void)drain_all(*j.rt);
    CHECK(j.rt->report_fix_stalled("r1", 999));
    CHECK(j.rt->report_fix_stalled("nope", held[0].generation));
    CHECK(drain_all(*j.rt).empty());
    const auto before = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
    CHECK(j.rt->report_fix_stalled("r1", held[0].generation));
    const auto sent = drain_all(*j.rt);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].domain == OutboxDomain::Health);
    CHECK_FALSE(sent[0].healthy);
    CHECK(sent[0].rule_id == "r1");
    // Not truncated to the millisecond, which would sort it before a drift just made.
    CHECK(sent[0].enqueued_ns >= before);
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a write past its deadline reaches the outbox as unhealthy, and a "
          "forgotten verdict is sent again",
          "[guardian][fix]") {
    Joined j;
    j.world->hold_write.store(true);
    GuardianFixCoordinator::Config cfg;
    cfg.write_deadline = 50ms;
    GuardianFixCoordinator co{std::make_shared<Actions>(j.world),
                              std::make_shared<RuntimeFixPort>(j.rt), cfg, {}};
    j.rt->set_fix_observer(co.observer());
    std::vector<FixSignal> held;
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    std::vector<OutboxEntry> sent;
    const bool unhealthy = yuzu::test::spin_until([&] {
        for (auto& e : drain_all(*j.rt))
            sent.push_back(std::move(e));
        return !sent.empty() && sent.back().domain == OutboxDomain::Health;
    });
    j.world->hold_write.store(false);
    REQUIRE(unhealthy);
    CHECK_FALSE(sent.back().healthy);
    CHECK(sent.back().write_stalled); // its own outbox slot
    CHECK(sent.back().rule_id == "r1");
    REQUIRE(yuzu::test::spin_until([&] { return co.stalled_writes() == 0 && co.idle_for_test(); }));
    co.stop();
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->value = "bad";
    }
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    REQUIRE_FALSE(held.empty());
    CHECK_FALSE(held.back().would_report); // an unchanged verdict is not repeated
    RuntimeFixPort{j.rt}.restate("r1", held.back().generation);
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    CHECK(held.back().would_report);
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a write that succeeds after its deadline is followed by compliant",
          "[guardian][fix]") {
    Joined j;
    GuardianFixCoordinator::Config cfg;
    cfg.write_deadline = 200ms;
    GuardianFixCoordinator co{std::make_shared<Actions>(j.world),
                              std::make_shared<RuntimeFixPort>(j.rt), cfg, {}};
    j.rt->set_fix_observer(co.observer());
    j.rt->set_fix_dispatcher(co.dispatcher());
    co.set_enabled(false);
    j.rt->evaluate_key(j.key, EvalReason::Initial); // the key gets its thread
    REQUIRE(yuzu::test::spin_until([&] { return co.idle_for_test(); }));
    (void)drain_all(*j.rt);
    co.set_enabled(true);
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->value = "worse";
    }
    j.world->hold_write.store(true);
    GuardianSparkRuntime::make_handler(j.rt)(fired(j.key));
    std::vector<OutboxEntry> sent;
    const auto collect = [&] {
        for (auto& e : drain_all(*j.rt))
            sent.push_back(std::move(e));
    };
    const bool unhealthy = yuzu::test::spin_until([&] {
        collect();
        return std::any_of(sent.begin(), sent.end(), [](const OutboxEntry& e) {
            return e.domain == OutboxDomain::Health && !e.healthy && e.write_stalled;
        });
    });
    j.world->hold_write.store(false);
    REQUIRE(unhealthy);
    // The stall report is the later stamp, so the success alone would not clear "errored".
    CHECK(yuzu::test::spin_until([&] {
        j.rt->evaluate_key(j.key, EvalReason::Convergence);
        collect();
        std::uint64_t result = 0;
        for (const auto& e : sent)
            if (e.domain == OutboxDomain::Compliance && e.drift.remediation_attempted)
                result = e.seq;
        return result != 0 && std::any_of(sent.begin(), sent.end(), [result](const OutboxEntry& e) {
                   return e.domain == OutboxDomain::Compliance && e.drift.compliant &&
                          e.seq > result;
               });
    }));
    j.rt->set_fix_dispatcher({});
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a result over an unreadable rule is followed by unreadable again",
          "[guardian][fix]") {
    Joined j;
    j.world->hold_write.store(true);
    j.rt->evaluate_key(j.key, EvalReason::Initial); // queued write, held
    const bool held = yuzu::test::spin_until([&] { return j.world->write_held.load(); });
    j.world->reg_unreadable.store(true);
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    std::vector<OutboxEntry> sent;
    const auto collect = [&] {
        for (auto& e : drain_all(*j.rt))
            sent.push_back(std::move(e));
    };
    const auto result_seq = [&sent] {
        std::uint64_t seq = 0;
        for (const auto& e : sent)
            if (e.domain == OutboxDomain::Compliance && e.drift.remediation_attempted)
                seq = e.seq;
        return seq;
    };
    j.world->hold_write.store(false);
    REQUIRE(held);
    REQUIRE(yuzu::test::spin_until([&] {
        collect();
        return result_seq() != 0;
    }));
    j.settle();
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    collect();
    CHECK(std::any_of(sent.begin(), sent.end(), [&](const OutboxEntry& e) {
        return e.domain == OutboxDomain::Health && !e.healthy && e.seq > result_seq();
    }));
}

TEST_CASE("fix wiring: a rule edited during an event's write is judged on a live read",
          "[guardian][fix]") {
    std::mutex sent_mu;
    std::vector<OutboxEntry> sent; // before `j`: the waker writes here until the threads stop
    Joined j;
    j.rt->set_fix_dispatcher(j.co.dispatcher());
    j.co.set_enabled(false);
    j.rt->evaluate_key(j.key, EvalReason::Initial); // the key gets its thread
    j.settle();
    (void)drain_all(*j.rt);
    j.co.set_enabled(true);
    j.world->hold_write.store(true);
    GuardianSparkRuntime::make_handler(j.rt)(fired(j.key));
    const bool held = yuzu::test::spin_until([&] { return j.world->write_held.load(); });
    // Taken as each entry is queued: a later one of the rule would replace it in the outbox.
    j.rt->set_outbox_enqueue_waker([&sent, &sent_mu, rt = j.rt.get()] {
        auto got = drain_all(*rt);
        const std::lock_guard<std::mutex> lk{sent_mu};
        for (auto& e : got)
            sent.push_back(std::move(e));
    });
    auto edited = reg_rule(); // now audit only, and wants what was there before the write
    edited.expected_value = "bad";
    edited.enforce = false;
    const bool attached = j.rt->attach_rule("r1", reg_spec(), edited, true).has_value();
    j.world->hold_write.store(false);
    REQUIRE(held);
    REQUIRE(attached);
    REQUIRE(yuzu::test::spin_until([&] {
        const std::lock_guard<std::mutex> lk{sent_mu};
        return std::any_of(sent.begin(), sent.end(), [](const OutboxEntry& e) {
            return e.domain == OutboxDomain::Compliance && !e.drift.remediation_attempted;
        });
    }));
    j.settle();
    {
        const std::lock_guard<std::mutex> lk{sent_mu};
        CHECK(std::none_of(sent.begin(), sent.end(), [](const OutboxEntry& e) {
            return e.domain == OutboxDomain::Compliance && e.drift.compliant;
        }));
    }
    j.rt->set_fix_dispatcher({});
    j.rt->set_outbox_enqueue_waker({});
}

TEST_CASE(
    "fix wiring: a rule withdrawn or edited before a second write gets neither write nor record",
    "[guardian][fix]") {
    const bool edit = GENERATE(false, true);
    CAPTURE(edit);
    std::mutex sent_mu;
    std::vector<OutboxEntry> sent; // before `j`: the waker writes here until the threads stop
    Joined j;
    j.rt->set_fix_dispatcher(j.co.dispatcher());
    j.co.set_enabled(false);
    j.rt->evaluate_key(j.key, EvalReason::Initial); // the key gets its thread
    j.settle();
    (void)drain_all(*j.rt);
    j.co.set_enabled(true);
    j.world->ask_twice.store(true);
    j.world->hold_write.store(true);
    GuardianSparkRuntime::make_handler(j.rt)(fired(j.key));
    const bool held = yuzu::test::spin_until([&] { return j.world->write_held.load(); });
    j.rt->set_outbox_enqueue_waker([&sent, &sent_mu, rt = j.rt.get()] {
        auto got = drain_all(*rt);
        const std::lock_guard<std::mutex> lk{sent_mu};
        for (auto& e : got)
            sent.push_back(std::move(e));
    });
    bool changed = true;
    if (edit) {
        auto edited = reg_rule();
        edited.expected_value = "bad";
        edited.enforce = false;
        changed = j.rt->attach_rule("r1", reg_spec(), edited, true).has_value();
    } else {
        j.rt->detach_rule("r1");
    }
    j.world->hold_write.store(false);
    REQUIRE(held);
    REQUIRE(changed);
    REQUIRE(yuzu::test::spin_until([&] { return j.world->repeat_no.load() == 1; }));
    j.settle();
    CHECK(j.world->repeat_yes.load() == 0);
    CHECK(j.world->writes.load() == 0);
    {
        const std::lock_guard<std::mutex> lk{sent_mu};
        CHECK(std::none_of(sent.begin(), sent.end(), [](const OutboxEntry& e) {
            return e.domain == OutboxDomain::Compliance && e.drift.remediation_attempted;
        }));
    }
    j.rt->set_fix_dispatcher({});
    j.rt->set_outbox_enqueue_waker({});
}

TEST_CASE("fix wiring: a stale drift is dropped, a write already made is still reported",
          "[guardian][fix]") {
    Joined j;
    std::vector<FixSignal> held;
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    REQUIRE(held.size() == 1);
    GuardDrift d;
    d.rule_id = "r1";
    CHECK(j.rt->report_fix("r1", 999, d, 1));
    CHECK(j.rt->report_fix("nope", 1, d, 1));
    CHECK(drain_all(*j.rt).empty());
    d.remediation_attempted = true;
    d.remediation_success = true;
    CHECK(j.rt->report_fix("r1", 999, d, 1));
    const auto sent = drain_all(*j.rt);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].drift.remediation_attempted);
    CHECK(j.rt->report_fix("nope", 1, d, 1)); // the rule is gone, the write was made
    CHECK(drain_all(*j.rt).size() == 1);
    j.rt->begin_stop();
    CHECK(j.rt->report_fix("r1", held[0].generation, d, 1));
    CHECK(drain_all(*j.rt).empty());
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a result a full outbox refuses changes nothing and is stored once on retry",
          "[guardian][fix]") {
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor
    Joined j{cfg};
    std::vector<FixSignal> held;
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    j.rt->evaluate_key(j.key, EvalReason::Initial); // drifted, left to the observer
    REQUIRE(held.size() == 1);
    GuardDrift other; // results of a rule that is gone: they fill both slots
    other.rule_id = "gone";
    other.remediation_attempted = true;
    REQUIRE(j.rt->report_fix("gone", 1, other, 1));
    REQUIRE(j.rt->report_fix("gone", 1, other, 2));
    REQUIRE(j.rt->outbox_size() == 2);

    GuardDrift done = held[0].drift;
    done.remediation_attempted = true;
    done.remediation_success = true;
    CHECK_FALSE(j.rt->report_fix("r1", held[0].generation, done, 3));
    CHECK(j.rt->outbox_size() == 2);
    CHECK(j.rt->outbox_backpressure_drops() == 1);
    REQUIRE(drain_all(*j.rt).size() == 2);

    SECTION("the retry stores the record once") {
        REQUIRE(j.rt->report_fix("r1", held[0].generation, done, 3));
        const auto sent = drain_all(*j.rt);
        REQUIRE(sent.size() == 1);
        CHECK(sent[0].rule_id == "r1");
        CHECK(sent[0].drift.remediation_success);
        CHECK(drain_all(*j.rt).empty());
    }
    SECTION("the rule was not told compliant") {
        {
            std::lock_guard<std::mutex> lk{j.world->mu};
            j.world->value = "good";
        }
        j.rt->evaluate_key(j.key, EvalReason::Event);
        const auto sent = drain_all(*j.rt);
        REQUIRE(sent.size() == 1); // the compliant edge is still owed
        CHECK(sent[0].drift.compliant);
        CHECK_FALSE(sent[0].drift.remediation_attempted);
    }
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a re-pushed rule is marked on its next signal only",
          "[guardian][fix]") {
    Joined j;
    std::vector<FixSignal> held;
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    j.rt->mark_repushed("r1");
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    REQUIRE(held.size() == 3);
    CHECK_FALSE(held[0].repushed);
    CHECK(held[1].repushed);
    CHECK_FALSE(held[2].repushed);
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a service stuck between states past the hold reads as unhealthy",
          "[guardian][fix]") {
    auto world = std::make_shared<World>();
    GuardianSparkRuntime::Config cfg;
    cfg.service_pending_hold_ms = 0;
    auto rt = std::make_shared<GuardianSparkRuntime>(std::make_shared<Reader>(world),
                                                     std::make_shared<Backend>(), cfg);
    const SparkSpec spec{SparkType::Service, ServiceSparkParams{"spooler"}};
    RuleAssertion a;
    a.kind = AssertionKind::ServiceRunning;
    a.rule_id = "s1";
    a.enforce = true;
    REQUIRE(rt->attach_rule("s1", spec, a, true).has_value());
    world->svc = read_pending<ServiceRunState>();
    rt->evaluate_key(spark_key(spec), EvalReason::Initial);
    const auto sent = drain_all(*rt);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].domain == OutboxDomain::Health);
    CHECK_FALSE(sent[0].healthy);
}

TEST_CASE("fix wiring: a drift sent after a newer compliant edge is followed by compliant again",
          "[guardian][fix]") {
    Joined j;
    std::vector<FixSignal> held;
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    j.rt->evaluate_key(j.key, EvalReason::Initial); // drifted, left to the observer
    REQUIRE(held.size() == 1);
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->value = "good"; // someone else put it right
    }
    j.rt->evaluate_key(j.key, EvalReason::Event);
    REQUIRE(j.rt->report_fix("r1", held[0].generation, held[0].drift, 1)); // late
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    const auto sent = drain_all(*j.rt);
    REQUIRE_FALSE(sent.empty());
    CHECK(sent.back().drift.compliant);
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a late result of a replaced rule is followed by the live verdict",
          "[guardian][fix]") {
    for (const bool live_is_compliant : {true, false}) {
        CAPTURE(live_is_compliant);
        Joined j;
        std::vector<FixSignal> held;
        j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
            held.insert(held.end(), batch.begin(), batch.end());
        });
        j.rt->evaluate_key(j.key, EvalReason::Initial);
        REQUIRE(held.size() == 1);
        const std::uint64_t old_generation = held[0].generation;
        auto edited = reg_rule();
        edited.enforce = false; // audit: the evaluation reports by itself
        edited.expected_value = live_is_compliant ? "bad" : "other";
        {
            std::lock_guard<std::mutex> lk{j.world->mu};
            j.world->value = "bad";
        }
        REQUIRE(j.rt->attach_rule("r1", reg_spec(), edited, true).has_value());
        j.rt->evaluate_key(j.key, EvalReason::Initial);
        const auto before = drain_all(*j.rt);
        REQUIRE_FALSE(before.empty());
        REQUIRE(before.back().drift.compliant == live_is_compliant);

        GuardDrift late = held[0].drift;
        late.remediation_attempted = true;
        late.remediation_success = !live_is_compliant; // the opposite of the live verdict
        REQUIRE(j.rt->report_fix("r1", old_generation, late, 1));
        j.rt->evaluate_key(j.key, EvalReason::Convergence);
        const auto sent = drain_all(*j.rt);
        REQUIRE(sent.size() == 2);
        CHECK(sent.back().drift.compliant == live_is_compliant);
        CHECK_FALSE(sent.back().drift.remediation_attempted);
        j.rt->set_fix_observer({});
    }
}

TEST_CASE("fix wiring: a late result of a replaced rule does not hide an errored rule",
          "[guardian][fix]") {
    Joined j;
    std::vector<FixSignal> held;
    j.rt->set_fix_observer([&held](const std::vector<FixSignal>& batch) {
        held.insert(held.end(), batch.begin(), batch.end());
    });
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    REQUIRE(held.size() == 1);
    auto edited = reg_rule();
    edited.expected_value = "other";
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->reg_unreadable = true;
    }
    REQUIRE(j.rt->attach_rule("r1", reg_spec(), edited, true).has_value());
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    REQUIRE_FALSE(drain_all(*j.rt).empty());
    GuardDrift late = held[0].drift;
    late.remediation_attempted = true;
    late.remediation_success = true;
    REQUIRE(j.rt->report_fix("r1", held[0].generation, late, 1));
    j.rt->evaluate_key(j.key, EvalReason::Convergence);
    const auto sent = drain_all(*j.rt);
    REQUIRE(sent.size() == 2);
    CHECK(sent.back().domain == OutboxDomain::Health);
    CHECK_FALSE(sent.back().healthy);
    j.rt->set_fix_observer({});
}

TEST_CASE("fix wiring: a service that leaves a pending state starts its hold again",
          "[guardian][fix]") {
    auto world = std::make_shared<World>();
    GuardianSparkRuntime::Config cfg;
    cfg.service_pending_hold_ms = 200;
    auto rt = std::make_shared<GuardianSparkRuntime>(std::make_shared<Reader>(world),
                                                     std::make_shared<Backend>(), cfg);
    const SparkSpec spec{SparkType::Service, ServiceSparkParams{"spooler"}};
    RuleAssertion a;
    a.kind = AssertionKind::ServiceRunning;
    a.rule_id = "s1";
    REQUIRE(rt->attach_rule("s1", spec, a, true).has_value());
    const auto read = [&](ReadResult<ServiceRunState> state) {
        {
            std::lock_guard<std::mutex> lk{world->mu};
            world->svc = std::move(state);
        }
        rt->evaluate_key(spark_key(spec), EvalReason::Convergence);
    };
    read(read_pending<ServiceRunState>());
    read(read_known(ServiceRunState::Running));
    std::this_thread::sleep_for(250ms);
    (void)drain_all(*rt);
    read(read_pending<ServiceRunState>());
    CHECK(drain_all(*rt).empty());
}

TEST_CASE("fix wiring: a service between states gives no verdict and no event", "[guardian][fix]") {
    auto world = std::make_shared<World>();
    auto rt = std::make_shared<GuardianSparkRuntime>(std::make_shared<Reader>(world),
                                                     std::make_shared<Backend>());
    std::vector<FixSignal> signals;
    rt->set_fix_observer([&signals](const std::vector<FixSignal>& b) {
        signals.insert(signals.end(), b.begin(), b.end());
    });
    const SparkSpec spec{SparkType::Service, ServiceSparkParams{"spooler"}};
    RuleAssertion a;
    a.kind = AssertionKind::ServiceRunning;
    a.rule_id = "s1";
    a.enforce = true;
    REQUIRE(rt->attach_rule("s1", spec, a, true).has_value());

    world->svc = read_pending<ServiceRunState>();
    rt->evaluate_key(spark_key(spec), EvalReason::Initial);
    CHECK(signals.empty());
    CHECK(drain_all(*rt).empty()); // no guard.unhealthy

    world->svc = read_known(ServiceRunState::Running);
    rt->evaluate_key(spark_key(spec), EvalReason::Event);
    REQUIRE(signals.size() == 1);
    CHECK(signals[0].verdict == ComplianceVerdict::Compliant);
    const auto sent = drain_all(*rt);
    REQUIRE(sent.size() == 1); // the first verdict: the compliant edge, no recovery pair
    CHECK(sent[0].drift.compliant);
}

TEST_CASE("fix outbox: results keep their own slots and outlive the rule", "[guardian][fix]") {
    GuardianOutbox box{8};
    const auto entry = [](const std::string& id, bool attempted, bool success) {
        GuardDrift d;
        d.remediation_attempted = attempted;
        d.remediation_success = success;
        return OutboxEntry::compliance("r1", 1, id, 0, d);
    };
    REQUIRE(box.enqueue(entry("failed-1", true, false)));
    REQUIRE(box.enqueue(entry("drift", false, false)));
    REQUIRE(box.enqueue(entry("succeeded", true, true)));
    REQUIRE(box.enqueue(entry("latest-drift", false, false)));
    CHECK(box.size() == 3); // the failure, the success, and the latest verdict
    REQUIRE(box.enqueue(entry("failed-2", true, false)));
    CHECK(box.size() == 4); // the second failure does not replace the first
    CHECK(box.front_copy()->event_id == "failed-1");
    box.drop_rule("r1"); // the verdict goes; what was written stays
    CHECK(box.size() == 3);
    for (const char* id : {"failed-1", "succeeded", "failed-2"}) { // emit order
        const auto head = box.front_copy();
        REQUIRE(head.has_value());
        CHECK(head->event_id == id);
        CHECK(head->drift.collapsed_count == 0);
        REQUIRE(box.pop_front_if(id));
    }
    CHECK(box.empty());
}

TEST_CASE("fix wiring: the engine builds the fix path only for an active spark path with actions",
          "[guardian][fix]") {
    const auto wired = [](bool prefer_spark, bool with_actions, bool disabled = false) {
        yuzu::test::TempDbFile db{"yuzu_test_fixwire_"};
        auto opened = KvStore::open(db.path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark;
        spark.start();
        bool built = false;
        {
            GuardianEngine engine{&kv, "agent-test", prefer_spark};
            engine.set_spark_fix_disabled(disabled);
            if (with_actions)
                engine.set_fix_actions_for_test(
                    std::make_shared<Actions>(std::make_shared<World>()));
            engine.wire_spark_engine(&spark, /*spark_disabled_by_config=*/false,
                                     [](const OutboxEntry&) { return SendResult::Sent; });
            built = engine.fix_path_wired_for_test();
            engine.stop();
            CHECK(engine.active_io_workers() == 0);
        }
        spark.stop();
        return built;
    };
    CHECK(wired(true, true));
    CHECK_FALSE(wired(true, true, /*disabled=*/true)); // --spark-fix-disable
    CHECK_FALSE(wired(false, true)); // production today: prefer_spark is false
#ifndef _WIN32
    CHECK_FALSE(wired(true, false)); // no platform fix actions
#endif
}

TEST_CASE("fix wiring: a compliant read after a successful write is not a change of its own",
          "[guardian][fix]") {
    Joined j;
    std::uint64_t generation = 0;
    j.rt->set_fix_observer([&generation](const std::vector<FixSignal>& batch) {
        generation = batch.front().generation;
    });
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->value = "good"; // as the write leaves it
    }
    j.rt->evaluate_key(j.key, EvalReason::Initial); // compliant: to learn the generation
    (void)drain_all(*j.rt);
    j.rt->set_fix_observer({}); // the drift goes out plainly, nothing is written
    FixPreRead pre;
    pre.written["r1"] = {generation,
                         read_known(RegistrySnapshot{.present = true, .value = "worse"}),
                         std::nullopt, 0, true};
    j.rt->evaluate_key(j.key, EvalReason::Event, std::nullopt, &pre);
    const auto first = drain_all(*j.rt);
    REQUIRE(first.size() == 1);
    CHECK(first[0].drift.detected_value == "worse");
    j.rt->evaluate_key(j.key, EvalReason::Convergence); // reads the written value
    CHECK(drain_all(*j.rt).empty());
}

TEST_CASE("fix wiring: only the rule that wrote is judged by the read before its write",
          "[guardian][fix]") {
    Joined j;
    std::uint64_t generation = 0;
    j.rt->set_fix_observer([&generation](const std::vector<FixSignal>& batch) {
        generation = batch.front().generation;
    });
    {
        std::lock_guard<std::mutex> lk{j.world->mu};
        j.world->value = "good";
    }
    j.rt->evaluate_key(j.key, EvalReason::Initial);
    (void)drain_all(*j.rt);
    j.rt->set_fix_observer({});
    auto other = reg_rule(); // audit only, and wants what was there before r1's write
    other.rule_id = "r2";
    other.expected_value = "worse";
    other.enforce = false;
    REQUIRE(j.rt->attach_rule("r2", reg_spec(), other, true).has_value());
    FixPreRead pre;
    pre.written["r1"] = {generation,
                         read_known(RegistrySnapshot{.present = true, .value = "worse"}),
                         std::nullopt, 0, true};
    j.rt->evaluate_key(j.key, EvalReason::Event, std::nullopt, &pre);
    bool saw_r2 = false;
    for (const auto& e : drain_all(*j.rt)) {
        if (e.domain != OutboxDomain::Compliance)
            continue;
        if (e.rule_id == "r1")
            CHECK(e.drift.detected_value == "worse");
        if (e.rule_id == "r2") {
            saw_r2 = true;
            CHECK_FALSE(e.drift.compliant); // the live value is "good"
            CHECK(e.drift.detected_value == "good");
        }
    }
    CHECK(saw_r2);
}

TEST_CASE("fix wiring: the engine reports stalled writes and stops with a write in flight",
          "[guardian][fix]") {
    yuzu::test::TempDbFile db{"yuzu_test_fixstop_"};
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv{std::move(*opened)};
    SparkEngine spark;
    // Refused where the platform has its own registry mechanism; either way the rule arms.
    (void)spark.register_mechanism(SparkType::Registry, std::make_unique<QuietMechanism>());
    spark.start();
    auto world = std::make_shared<World>();
    world->hold_write.store(true);
    {
        GuardianEngine engine{&kv, "agent-test", true};
        engine.set_fix_actions_for_test(std::make_shared<Actions>(world));
        engine.wire_spark_engine(&spark, /*spark_disabled_by_config=*/false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
        auto* rt = engine.spark_runtime_for_test();
        auto* co = engine.fix_coordinator_for_test();
        REQUIRE(rt);
        REQUIRE(co);
        // The platform's reader may not read a registry here: the signal is made Drifted.
        rt->set_fix_observer([send = co->observer()](const std::vector<FixSignal>& batch) {
            auto drifted = batch;
            for (auto& sig : drifted)
                sig.verdict = ComplianceVerdict::Drifted;
            send(drifted);
        });
        REQUIRE(rt->attach_rule("r1", reg_spec(), reg_rule(), true).has_value());
        rt->evaluate_key(spark_key(reg_spec()), EvalReason::Initial);
        const bool held = yuzu::test::spin_until([&] { return world->write_held.load(); });
        const auto fix = engine.spark_fix_stats();
        REQUIRE(fix);
        CHECK_FALSE(fix->fix_disabled);
        CHECK(fix->reports_dropped == co->dropped_records());
        CHECK(engine.spark_claim_health_stats().fix_writes_stalled == 0);
        co->add_stalled_for_test();
        CHECK(engine.spark_claim_health_stats().fix_writes_stalled == 1);
        engine.stop();
        CHECK(engine.active_io_workers() > 0); // the write is still out; stop did not wait
        world->hold_write.store(false);
        CHECK(held);
        CHECK(yuzu::test::spin_until([&] { return engine.active_io_workers() == 0; }));
    }
    spark.stop();
}

TEST_CASE("fix wiring: the engine reports the fix switch only when Spark is the path",
          "[guardian][fix]") {
    const auto stats = [](bool prefer_spark, bool disabled) {
        yuzu::test::TempDbFile db{"yuzu_test_fixstat_"};
        auto opened = KvStore::open(db.path);
        REQUIRE(opened.has_value());
        KvStore kv{std::move(*opened)};
        SparkEngine spark;
        spark.start();
        std::optional<GuardianSparkFixStats> out;
        {
            GuardianEngine engine{&kv, "agent-test", prefer_spark};
            engine.set_spark_fix_disabled(disabled);
            engine.wire_spark_engine(&spark, /*spark_disabled_by_config=*/false,
                                     [](const OutboxEntry&) { return SendResult::Sent; });
            out = engine.spark_fix_stats();
            engine.stop();
            CHECK_FALSE(engine.spark_fix_stats()); // a stopped producer is not reporting
        }
        spark.stop();
        return out;
    };
    const auto off = stats(true, true);
    REQUIRE(off);
    CHECK(off->fix_disabled);
    CHECK(off->reports_dropped == 0);
    CHECK_FALSE(stats(false, true)); // production today: prefer_spark is false
}
