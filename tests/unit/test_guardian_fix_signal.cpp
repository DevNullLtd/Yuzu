// test_guardian_fix_signal.cpp - the FixSignal seam of GuardianSparkRuntime: which
// evaluation passes signal an observer and what a signal carries. Own small fakes, so it
// does not depend on the fixtures private to test_guardian_spark_runtime.cpp.

#include "guardian_spark_runtime.hpp"

#include "guardian_fix_types.hpp"

#include <yuzu/agent/spark.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::agent;

namespace {

struct Reader : IStateReader {
    ReadResult<FileSnapshot> file{read_known(FileSnapshot{.exists = true})};
    ReadResult<RegistrySnapshot> reg{read_known(RegistrySnapshot{.present = true, .value = "bad"})};
    ReadResult<ServiceRunState> svc{read_known(ServiceRunState::Stopped)};

    ReadResult<FileSnapshot> read_file(const FileSparkParams&, const FileReadPlan&) override {
        return file;
    }
    RegistryRead read_registry(const RegistrySparkParams&, const RegistryReadPlan& plan) override {
        RegistryRead out;
        for (const auto& name : plan.value_names)
            out.values.emplace(name, reg);
        return out;
    }
    ReadResult<ServiceRunState> read_service(const ServiceSparkParams&) override { return svc; }
    void request_stop() noexcept override {}
};

struct Backend : ISparkBackend {
    std::atomic<std::uint64_t> next{1};
    std::expected<std::uint64_t, std::string> arm(const SparkSpec&) override {
        return next.fetch_add(1);
    }
    void disarm(std::uint64_t) override {}
};

/// Every signal the runtime delivered, in order.
struct Collector {
    std::mutex mu;
    std::vector<FixSignal> got;
    void install(GuardianSparkRuntime& rt) {
        rt.set_fix_observer([this](const std::vector<FixSignal>& batch) {
            std::lock_guard<std::mutex> lk{mu};
            got.insert(got.end(), batch.begin(), batch.end());
        });
    }
    std::vector<FixSignal> take() {
        std::lock_guard<std::mutex> lk{mu};
        return std::exchange(got, {});
    }
};

struct Rig {
    std::shared_ptr<Reader> reader{std::make_shared<Reader>()};
    std::shared_ptr<Backend> backend{std::make_shared<Backend>()};
    std::shared_ptr<GuardianSparkRuntime> rt;
    explicit Rig(GuardianSparkRuntime::Config cfg = {}) {
        // One second per clock read, held in a shared_ptr so the clock is self-contained.
        auto tick = std::make_shared<std::atomic<std::int64_t>>(0);
        rt = std::make_shared<GuardianSparkRuntime>(reader, backend, cfg, [tick] {
            return std::chrono::steady_clock::time_point{} +
                   std::chrono::milliseconds(tick->fetch_add(1000));
        });
    }
};

SparkSpec reg_spec(const std::string& key = "Software\\Yuzu") {
    return SparkSpec{SparkType::Registry, RegistrySparkParams{"HKLM", key}};
}
SparkSpec svc_spec() {
    return SparkSpec{SparkType::Service, ServiceSparkParams{"spooler"}};
}
SparkSpec file_spec() {
    return SparkSpec{SparkType::File, FileSparkParams{"/a"}};
}

RuleAssertion reg_rule(const std::string& id, bool enforce = true) {
    RuleAssertion a;
    a.kind = AssertionKind::RegistryEquals;
    a.rule_id = id;
    a.rule_name = "name";
    a.value_name = "v";
    a.expected_value = "good";
    a.value_type = "REG_SZ";
    a.debounce_ms = 3'600'000; // far above the clock step: a repeat drift is folded
    a.enforce = enforce;
    return a;
}

} // namespace

TEST_CASE("fix signal: an enforce registry rule signals on every pass, folded drift included",
          "[spark][runtime][fix]") {
    Rig rig;
    Collector c;
    c.install(*rig.rt);
    const auto key = spark_key(reg_spec());
    const auto gen = rig.rt->attach_rule("r1", reg_spec(), reg_rule("r1"), true);
    REQUIRE(gen.has_value());

    rig.rt->evaluate_key(key, EvalReason::Initial);
    rig.rt->evaluate_key(key, EvalReason::Convergence);
    const auto got = c.take();
    REQUIRE(got.size() == 2);
    CHECK(got[0].key == key);
    CHECK(got[0].rule_id == "r1");
    CHECK(got[0].generation == *gen);
    CHECK(got[0].reason == EvalReason::Initial);
    CHECK(got[0].verdict == ComplianceVerdict::Drifted);
    CHECK(got[0].would_report);
    CHECK(got[0].drift.detected_value == "bad");
    CHECK(got[0].drift.expected_value == "good");
    CHECK(got[0].drift.guard_type == "registry");
    CHECK(got[0].spec == reg_spec());
    CHECK(got[0].assertion.enforce);
    CHECK(got[0].assertion.value_type == "REG_SZ");
    CHECK(got[0].detected_wall_ns > 0);
    // Second pass: the drift is inside the debounce window, so nothing is emitted.
    CHECK(got[1].reason == EvalReason::Convergence);
    CHECK(got[1].verdict == ComplianceVerdict::Drifted);
    CHECK_FALSE(got[1].would_report);
    CHECK(got[1].drift.detected_value == "bad");
    CHECK(got[1].drift.rule_id == "r1");
}

TEST_CASE("fix signal: a drift after a compliant verdict is reported inside the debounce window",
          "[spark][runtime][fix]") {
    Rig rig;
    Collector c;
    c.install(*rig.rt);
    const auto key = spark_key(reg_spec());
    const auto gen = rig.rt->attach_rule("r1", reg_spec(), reg_rule("r1"), true);
    REQUIRE(gen.has_value());
    const auto pass = [&](const char* value) {
        rig.reader->reg = read_known(RegistrySnapshot{.present = true, .value = value});
        rig.rt->evaluate_key(key, EvalReason::Event);
        const auto got = c.take();
        REQUIRE(got.size() == 1);
        return got.front();
    };

    CHECK(pass("bad").would_report);
    CHECK_FALSE(pass("bad").would_report); // folded
    CHECK_FALSE(pass("good").would_report);
    const auto again = pass("bad"); // the server last heard "compliant"
    CHECK(again.would_report);
    CHECK(again.drift.collapsed_count == 1); // the one folded before the compliant pass
    CHECK_FALSE(pass("bad").would_report);

    // A successful write is the server hearing "compliant" too.
    GuardDrift written = again.drift;
    written.remediation_attempted = true;
    written.remediation_success = true;
    REQUIRE(rig.rt->report_fix("r1", *gen, written, 1));
    CHECK(pass("bad").would_report);
}

TEST_CASE("fix signal: a compliant and an unreadable pass signal their verdicts",
          "[spark][runtime][fix]") {
    Rig rig;
    Collector c;
    c.install(*rig.rt);
    const auto key = spark_key(reg_spec());
    REQUIRE(rig.rt->attach_rule("r1", reg_spec(), reg_rule("r1"), true).has_value());

    rig.reader->reg = read_known(RegistrySnapshot{.present = true, .value = "good"});
    rig.rt->evaluate_key(key, EvalReason::Event);
    rig.reader->reg = read_unknown<RegistrySnapshot>("denied");
    rig.rt->evaluate_key(key, EvalReason::Event);
    const auto got = c.take();
    REQUIRE(got.size() == 2);
    CHECK(got[0].verdict == ComplianceVerdict::Compliant);
    CHECK_FALSE(got[0].would_report); // a compliant edge is not a drift report
    CHECK(got[1].verdict == ComplianceVerdict::Unknown);
    CHECK_FALSE(got[1].would_report);
}

TEST_CASE("fix signal: an enforce service rule signals", "[spark][runtime][fix]") {
    Rig rig;
    Collector c;
    c.install(*rig.rt);
    RuleAssertion a;
    a.kind = AssertionKind::ServiceRunning;
    a.rule_id = "s1";
    a.enforce = true;
    REQUIRE(rig.rt->attach_rule("s1", svc_spec(), a, true).has_value());
    rig.rt->evaluate_key(spark_key(svc_spec()), EvalReason::Initial);
    const auto got = c.take();
    REQUIRE(got.size() == 1);
    CHECK(got[0].verdict == ComplianceVerdict::Drifted);
    CHECK(got[0].drift.detected_value == "stopped");
}

TEST_CASE("fix signal: a pass whose enqueue the outbox rejects still signals",
          "[spark][runtime][fix]") {
    GuardianSparkRuntime::Config cfg;
    cfg.outbox_capacity = 2; // the floor; a third key's entry is rejected
    Rig rig{cfg};
    // Compliant reads: their edge is enqueued here, a signalled drift is not.
    rig.reader->reg = read_known(RegistrySnapshot{.present = true, .value = "good"});
    Collector c;
    c.install(*rig.rt);
    for (const char* k : {"a", "b", "c"}) {
        REQUIRE(rig.rt
                    ->attach_rule(std::string("r-") + k, reg_spec(k),
                                  reg_rule(std::string("r-") + k), true)
                    .has_value());
        rig.rt->evaluate_key(spark_key(reg_spec(k)), EvalReason::Initial);
    }
    REQUIRE(rig.rt->outbox_backpressure_drops() == 1);
    const auto got = c.take();
    REQUIRE(got.size() == 3);
    CHECK(got[2].rule_id == "r-c");
    CHECK(got[2].verdict == ComplianceVerdict::Compliant);
}

TEST_CASE("fix signal: none for an audit rule, a file rule, or a detached rule",
          "[spark][runtime][fix]") {
    Rig rig;
    Collector c;
    c.install(*rig.rt);

    REQUIRE(rig.rt->attach_rule("audit", reg_spec(), reg_rule("audit", false), true).has_value());
    rig.rt->evaluate_key(spark_key(reg_spec()), EvalReason::Initial);

    RuleAssertion file;
    file.kind = AssertionKind::FileExists;
    file.rule_id = "file";
    file.expect_present = false;
    file.enforce = true;
    REQUIRE(rig.rt->attach_rule("file", file_spec(), file, true).has_value());
    rig.rt->evaluate_key(spark_key(file_spec()), EvalReason::Initial);
    CHECK(c.take().empty());

    REQUIRE(rig.rt->attach_rule("r1", reg_spec("other"), reg_rule("r1"), true).has_value());
    rig.rt->detach_rule("r1");
    rig.rt->evaluate_key(spark_key(reg_spec("other")), EvalReason::Initial);
    CHECK(c.take().empty());
}

TEST_CASE("fix signal: still_current follows the armed generation, from inside the observer",
          "[spark][runtime][fix]") {
    Rig rig;
    std::atomic<int> current{0};
    std::atomic<int> calls{0};
    GuardianSparkRuntime* rt = rig.rt.get();
    rig.rt->set_fix_observer([&current, &calls, rt](const std::vector<FixSignal>& batch) {
        for (const FixSignal& s : batch) {
            ++calls;
            if (rt->still_current(s.rule_id, s.generation)) // takes registry_mu_
                ++current;
        }
    });
    const auto gen = rig.rt->attach_rule("r1", reg_spec(), reg_rule("r1"), true);
    REQUIRE(gen.has_value());
    rig.rt->evaluate_key(spark_key(reg_spec()), EvalReason::Initial);
    CHECK(calls.load() == 1);
    CHECK(current.load() == 1);
    CHECK(rig.rt->still_current("r1", *gen));
    CHECK_FALSE(rig.rt->still_current("r1", *gen + 1));
    rig.rt->detach_rule("r1");
    CHECK_FALSE(rig.rt->still_current("r1", *gen));
}

TEST_CASE("fix signal: a failed build keeps the drift event, a throwing observer is contained",
          "[spark][runtime][fix]") {
    Rig rig;
    Collector c;
    c.install(*rig.rt);
    const auto key = spark_key(reg_spec());
    REQUIRE(rig.rt->attach_rule("r1", reg_spec(), reg_rule("r1"), true).has_value());
    rig.rt->fail_next_fix_signal_for_test();
    rig.rt->evaluate_key(key, EvalReason::Initial);
    CHECK(c.take().empty());
    CHECK(rig.rt->outbox_size() == 1);

    Rig other;
    other.rt->set_fix_observer(
        [](const std::vector<FixSignal>&) { throw std::runtime_error("observer"); });
    REQUIRE(other.rt->attach_rule("r1", reg_spec(), reg_rule("r1"), true).has_value());
    REQUIRE_NOTHROW(other.rt->evaluate_key(key, EvalReason::Initial));
    CHECK(other.rt->outbox_size() == 1); // the drift is sent despite the observer
}
