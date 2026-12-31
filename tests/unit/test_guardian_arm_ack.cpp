// test_guardian_arm_ack.cpp - rung 9c PR-2 Unit 5 (ack bookkeeping preparation,
// docs/spark-stage2-guardian-consumer-design.md §R5.3). GuardianArmAckLedger and
// guardian_push_content_id() are exercised directly here, against a real
// GuardianSparkRuntime + a minimal fake backend (genuine ArmReceipts via
// attach_rule(NonWaiting, ...), not faked statuses) - PREPARATION ONLY: nothing
// here wires the ledger into GuardianEngine::apply_rules() (that is Unit 6).

#include "guardian_arm_ack.hpp"

#include "guaranteed_state.pb.h"

#include <yuzu/agent/spark.hpp>

#include "test_bounded_return.hpp" // yuzu::test::must_return_within
#include "test_helpers.hpp"       // yuzu::test::spin_until

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <variant>
#include <vector>

using namespace yuzu::agent;
namespace gpb = ::yuzu::guardian::v1;

namespace {

struct FakeReader : IStateReader {
    ReadResult<FileSnapshot> read_file(const FileSparkParams&, const FileReadPlan&) override {
        return read_known(FileSnapshot{.exists = true});
    }
    RegistryRead read_registry(const RegistrySparkParams&, const RegistryReadPlan& plan) override {
        RegistryRead out;
        for (const auto& vn : plan.value_names)
            out.values.emplace(vn, read_known(RegistrySnapshot{.present = true, .value = "v"}));
        return out;
    }
    ReadResult<ServiceRunState> read_service(const ServiceSparkParams&) override {
        return read_known(ServiceRunState::Running);
    }
    void request_stop() noexcept override {}
};

// Minimal fake, sized for this file only (test_guardian_convergence_scheduler.cpp's own
// precedent: each consumer of GuardianSparkRuntime writes its own lean fake rather than
// sharing test_guardian_spark_runtime.cpp's full-featured one). A single hang gate is
// enough - Unit 5's ledger tests need "accepted, still pending" and "later resolves",
// not the soak/lane machinery the runtime's own test suite exercises.
struct FakeBackend : ISparkBackend {
    std::atomic<std::uint64_t> next{1};
    std::atomic<bool> fail_arm{false};
    std::atomic<bool> hang_next_arm{false};
    /// Unlike hang_next_arm (single-shot, consumed by the first caller), this parks
    /// EVERY arm() call - needed for the bounded-drain test below, which needs several
    /// independent keys simultaneously Pending, not just one.
    std::atomic<bool> hang_every_arm{false};
    std::atomic<int> parked{0};
    std::mutex gate_mu_;
    std::condition_variable gate_cv_;
    bool entered_hang_{false};
    bool released_{false};
    // Per-path single-shot gates (all guarded by gate_mu_), independent of the global
    // gate above: lets a test park a SECOND arm and release it alone while an earlier
    // arm stays parked on the global gate (e.g. a still-wedged r1). Checked BEFORE the
    // global gate, so a path-gated arm never consumes hang_next_arm.
    std::set<std::string> hang_paths_;
    std::set<std::string> entered_paths_;
    std::set<std::string> released_paths_;

    /// accept()'s precondition: an arm that could resolve (success OR fail_arm) on
    /// the worker before attach_rule(NonWaiting) re-checks the claim may legitimately
    /// return Armed or a failure instead of Accepted. So every fresh (non-Reobserved)
    /// accept() must be preceded by arming a gate whose release it controls.
    std::expected<std::uint64_t, std::string> arm(const SparkSpec& spec) override {
        const auto* file = std::get_if<FileSparkParams>(&spec.params);
        bool path_gated = false;
        if (file) {
            std::unique_lock<std::mutex> lk{gate_mu_};
            if (hang_paths_.erase(file->path) > 0) {
                path_gated = true;
                entered_paths_.insert(file->path);
                gate_cv_.notify_all();
                gate_cv_.wait(lk, [this, file] { return released_paths_.contains(file->path); });
            }
        }
        if (!path_gated && (hang_next_arm.exchange(false) || hang_every_arm.load())) {
            std::unique_lock<std::mutex> lk{gate_mu_};
            entered_hang_ = true;
            ++parked;
            gate_cv_.notify_all();
            gate_cv_.wait(lk, [this] { return released_; });
        }
        if (fail_arm.load())
            return std::unexpected(std::string{"no mechanism"});
        return next.fetch_add(1);
    }
    /// #5459: parks the NEXT disarm() call (single-shot) until release_disarm(), so a
    /// test can hold a wedge's compensating teardown outstanding (the claim stays the
    /// Dispatched FIFO front with compensation_finished false). `hang_next_disarm` is an
    /// atomic exchanged without gate_mu_; `disarm_entered_` / `disarm_released_` are
    /// guarded by gate_mu_. Single-use per rig: the gate latches open once released.
    std::atomic<bool> hang_next_disarm{false};
    bool disarm_entered_{false};
    bool disarm_released_{false};
    void disarm(std::uint64_t) override {
        if (!hang_next_disarm.exchange(false))
            return;
        std::unique_lock<std::mutex> lk{gate_mu_};
        disarm_entered_ = true;
        gate_cv_.notify_all();
        gate_cv_.wait(lk, [this] { return disarm_released_; });
    }
    bool wait_entered_disarm(std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> lk{gate_mu_};
        return gate_cv_.wait_for(lk, timeout, [this] { return disarm_entered_; });
    }
    void release_disarm() {
        {
            std::lock_guard<std::mutex> lk{gate_mu_};
            disarm_released_ = true;
        }
        gate_cv_.notify_all();
    }

    bool wait_entered_hang(std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> lk{gate_mu_};
        return gate_cv_.wait_for(lk, timeout, [this] { return entered_hang_; });
    }
    bool wait_parked(int n, std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> lk{gate_mu_};
        return gate_cv_.wait_for(lk, timeout, [this, n] { return parked.load() >= n; });
    }
    /// Releases the global gate AND every armed or parked per-path gate - the
    /// teardown-safe "let every worker go" call every Cleanup guard relies on.
    void release_hang() {
        {
            std::lock_guard<std::mutex> lk{gate_mu_};
            released_ = true;
            released_paths_.insert(entered_paths_.begin(), entered_paths_.end());
            released_paths_.insert(hang_paths_.begin(), hang_paths_.end());
        }
        gate_cv_.notify_all();
    }
    /// Re-arms the global gate after a previous release_hang(): without this, a
    /// second wait_entered_hang()/release_hang() pair passes trivially (both flags
    /// are still true) and hang_next_arm, being single-shot, no longer parks
    /// anything. Only valid while nothing is parked on the global gate.
    void reset_hang() {
        std::lock_guard<std::mutex> lk{gate_mu_};
        entered_hang_ = false;
        released_ = false;
    }

    /// Per-path gate: the NEXT arm() of `path` parks until release_path(path) (or
    /// release_hang()). Re-armable - clears any earlier entered/released state.
    void hang_next_arm_on(const std::string& path) {
        std::lock_guard<std::mutex> lk{gate_mu_};
        hang_paths_.insert(path);
        entered_paths_.erase(path);
        released_paths_.erase(path);
    }
    bool wait_entered_path(const std::string& path, std::chrono::seconds timeout) {
        std::unique_lock<std::mutex> lk{gate_mu_};
        return gate_cv_.wait_for(lk, timeout, [this, &path] { return entered_paths_.contains(path); });
    }
    void release_path(const std::string& path) {
        {
            std::lock_guard<std::mutex> lk{gate_mu_};
            released_paths_.insert(path);
        }
        gate_cv_.notify_all();
    }
};

SparkSpec file_spec(const std::string& path) {
    return SparkSpec{SparkType::File, FileSparkParams{path}};
}
RuleAssertion file_exists_rule(const std::string& rule_id) {
    RuleAssertion a;
    a.kind = AssertionKind::FileExists;
    a.rule_id = rule_id;
    a.expect_present = true;
    return a;
}

std::shared_ptr<GuardianSparkRuntime> make_rt(std::shared_ptr<FakeReader> r,
                                              std::shared_ptr<FakeBackend> b,
                                              GuardianSparkRuntime::Config cfg = {}) {
    return std::make_shared<GuardianSparkRuntime>(std::move(r), std::move(b), cfg);
}

/// Accept rule_id via attach_rule(NonWaiting, ...) and REQUIRE it came back Accepted
/// (a parked FakeBackend arm never resolves synchronously). Returns the receipt.
GuardianSparkRuntime::ArmReceipt accept(GuardianSparkRuntime& rt, const std::string& rule_id,
                                        const std::string& path = "/a") {
    auto res = rt.attach_rule(GuardianSparkRuntime::NonWaiting{}, rule_id, file_spec(path),
                              file_exists_rule(rule_id), true);
    REQUIRE(res.has_value());
    REQUIRE(res->kind == GuardianSparkRuntime::ArmOutcomeKind::Accepted);
    return res->receipt;
}

/// A minimal single-rule push, for guardian_push_content_id() and decide_retry() tests.
gpb::GuaranteedStatePush one_rule_push(const std::string& rule_id, const std::string& param_value,
                                       bool full_sync = false) {
    gpb::GuaranteedStatePush push;
    push.set_full_sync(full_sync);
    auto* rule = push.add_rules();
    rule->set_rule_id(rule_id);
    rule->set_enabled(true);
    rule->set_enforcement_mode("enforce");
    rule->set_version(1);
    rule->mutable_spark()->set_type("file-change");
    rule->mutable_spark()->mutable_params()->insert({"path", param_value});
    rule->mutable_assertion()->set_type("file-exists");
    return push;
}

using RD = GuardianArmAckLedger::RetryDecision;
using RT = GuardianSparkRuntime;
using OB = GuardianArmAckLedger::ObligationForTest;
using BFS = GuardianArmAckLedger::BeginFaultSite;
using DFS = GuardianArmAckLedger::DrainFaultSite;
using NamedRules = std::set<std::string, std::less<>>;

/// #5459 (option D) rig: a real GuardianSparkRuntime + real GuardianArmAckLedger over the
/// file's FakeBackend, with deterministic, sleep-free wedge creation. The runtime's
/// backend_op_deadline is 120 s, so no claim can age out on the real clock inside a test
/// (drain_locked()'s own expire_overdue_claims() sweep therefore never touches a Pending
/// sibling); claims are aged on demand with age_out(), which advances the sweep's clock
/// instead of sleeping. Every claim parks on its OWN per-path gate, so wedges, Pending
/// siblings and refusals can be created independently and settled one at a time.
struct Rig5459 {
    std::shared_ptr<FakeReader> r = std::make_shared<FakeReader>();
    std::shared_ptr<FakeBackend> b = std::make_shared<FakeBackend>();
    std::shared_ptr<RT> rt = make_rt(r, b, RT::Config{.backend_op_deadline = std::chrono::seconds(120)});
    const std::string digest = std::string(64, 'a'); // real-shaped SHA-256 hex: identity is exact
    GuardianArmAckLedger ledger;

    Rig5459() = default;
    // Releases every park before the runtime stops, so a failing REQUIRE cannot leave a
    // detached worker parked. A worker still alive after the bounded wait is a LEAK (a gate
    // this destructor does not release), which must never read green: FAIL_CHECK records a
    // failed assertion without throwing (safe in a destructor, including during the unwind
    // of a failing REQUIRE) unless the binary runs with Catch2's --abort/-x, which makes
    // FAIL_CHECK throw: that combination plus a real leak would terminate the process
    // instead of reporting a red assertion. Nothing in scripts/ or the workflows uses -x.
    ~Rig5459() {
        b->release_disarm();
        b->release_hang();
        rt->begin_stop();
        const bool drained = yuzu::test::spin_until(
            [&] { return rt->active_backend_op_workers() == 0; }, std::chrono::seconds(10));
        if (!drained)
            FAIL_CHECK("Rig5459: a backend worker was still alive after every gate was released "
                       "(leaked parked worker)");
    }

    [[nodiscard]] static std::string key_of(const std::string& path) { return spark_key(file_spec(path)); }

    /// Accepts `rule_id` and parks its arm inside the backend (Pending).
    RT::ArmReceipt hang(const std::string& rule_id, const std::string& path) {
        b->hang_next_arm_on(path);
        auto receipt = accept(*rt, rule_id, path);
        REQUIRE(b->wait_entered_path(path, std::chrono::seconds(30)));
        return receipt;
    }
    /// Ages every currently-Pending claim past its 120 s deadline (no sleep).
    void age_out() {
        REQUIRE(rt->expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() +
                                                      std::chrono::seconds(121)) >= 1);
    }
    /// A genuinely hung, dispatched arm aged past its deadline: a retained Wedged claim that
    /// is the key's Dispatched FIFO front, with no compensation outstanding.
    RT::ArmReceipt wedge(const std::string& rule_id, const std::string& path) {
        auto receipt = hang(rule_id, path);
        age_out();
        REQUIRE(rt->receipt_status(receipt) == RT::ReceiptStatus::Wedged);
        REQUIRE(rt->receipt_wedge_k_eligible(receipt));
        return receipt;
    }
    /// Must be created AFTER every age_out() of the test: stays Pending.
    RT::ArmReceipt pending_sibling(const std::string& rule_id, const std::string& path) {
        return hang(rule_id, path);
    }
    RT::ArmReceipt committed_sibling(const std::string& rule_id, const std::string& path) {
        auto receipt = hang(rule_id, path);
        b->release_path(path);
        REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));
        REQUIRE(rt->receipt_status(receipt) == RT::ReceiptStatus::Committed);
        return receipt;
    }
    /// An ORDINARY (non-wedge) failure: a real backend refusal, resolved before any expiry.
    RT::ArmReceipt failed_sibling(const std::string& rule_id, const std::string& path) {
        auto receipt = hang(rule_id, path);
        b->fail_arm.store(true);
        b->release_path(path);
        REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));
        b->fail_arm.store(false);
        REQUIRE(rt->receipt_status(receipt) == RT::ReceiptStatus::Failed);
        return receipt;
    }
    /// The wedged arm finally refuses: the claim is popped and nothing adopts it.
    void late_failure(const std::string& path) {
        b->fail_arm.store(true);
        b->release_path(path);
        REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key_of(path)) == 0; },
                                       std::chrono::seconds(10)));
        b->fail_arm.store(false);
    }
    /// The wedged rule is withdrawn (so its late success is NOT adopted) and the hung arm
    /// returns: the compensating disarm parks inside the backend, the claim stays the
    /// Dispatched FIFO front with compensation_finished false.
    void start_compensation(const std::string& path) {
        b->hang_next_disarm.store(true);
        rt->detach_all();
        b->release_path(path);
        REQUIRE(b->wait_entered_disarm(std::chrono::seconds(10)));
        REQUIRE(rt->claim_queue_depth_for_test(key_of(path)) == 1);
    }
    void finish_compensation(const std::string& path) {
        b->release_disarm();
        REQUIRE(yuzu::test::spin_until([&] { return rt->claim_queue_depth_for_test(key_of(path)) == 0; },
                                       std::chrono::seconds(10)));
    }
    void open_app(std::size_t applied = 1) { ledger.begin_delta_application(1, digest, applied, {"r1"}); }
    [[nodiscard]] RD retry() { return ledger.decide_retry(1, digest, false, *rt); }
    /// #5547: a delta application (full_sync == false, so retry() matches it) naming `named`.
    void open_delta(const NamedRules& named = {}, std::size_t applied = 1) {
        ledger.begin_delta_application(1, digest, applied, named);
    }
    /// #5547: a full-sync application (Application::full_sync == true, so it matches
    /// retry_full(), not retry()).
    void open_full(std::size_t applied = 1) { ledger.begin_full_application(1, digest, applied); }
    [[nodiscard]] RD retry_full() { return ledger.decide_retry(1, digest, true, *rt); }
    /// arm_stats().failed, i.e. resolved_failed.
    [[nodiscard]] std::size_t failed_gauge() const {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        return static_cast<std::size_t>(s->failed);
    }
    /// Invariant: resolved_failed == failed_receipts.size() + failed_ids.size().
    [[nodiscard]] bool counts_consistent() const {
        return failed_gauge() ==
               ledger.failed_receipt_count_for_test() + ledger.failed_id_count_for_test();
    }
    /// The late success of a Pending arm: released, adopted/committed, receipt terminal.
    void commit(const RT::ArmReceipt& receipt, const std::string& path) {
        b->release_path(path);
        REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); },
                                       std::chrono::seconds(10)));
    }
    /// Everything exact about the current application, for before/after equality.
    [[nodiscard]] auto snapshot() const {
        return std::make_tuple(
            ledger.pending_generation(), ledger.applied_count(), ledger.pending_count_for_test(),
            ledger.failed_receipt_count_for_test(), ledger.failed_id_count_for_test(),
            ledger.sync_failed_count_for_test(), ledger.boot_origin_count_for_test(),
            ledger.boot_claim_count_for_test(), failed_gauge(), ledger.latched_failure_for_test(),
            ledger.inherited_latch_for_test(), ledger.wedge_suppress_count_for_test());
    }
};

} // namespace

TEST_CASE("guardian_push_content_id(): identical content hashes identically "
          "regardless of param insertion order",
          "[spark][ack]") {
    gpb::GuaranteedStatePush a;
    a.set_full_sync(false);
    auto* ra = a.add_rules();
    ra->set_rule_id("r1");
    ra->set_enabled(true);
    ra->set_enforcement_mode("enforce");
    ra->set_version(1);
    ra->mutable_spark()->set_type("file-change");
    ra->mutable_spark()->mutable_params()->insert({"path", "/a"});
    ra->mutable_spark()->mutable_params()->insert({"recursive", "true"});

    gpb::GuaranteedStatePush b;
    b.set_full_sync(false);
    auto* rb = b.add_rules();
    rb->set_rule_id("r1");
    rb->set_enabled(true);
    rb->set_enforcement_mode("enforce");
    rb->set_version(1);
    rb->mutable_spark()->set_type("file-change");
    rb->mutable_spark()->mutable_params()->insert({"recursive", "true"}); // reversed insertion order
    rb->mutable_spark()->mutable_params()->insert({"path", "/a"});

    CHECK(guardian_push_content_id(a) == guardian_push_content_id(b));
}

TEST_CASE("guardian_push_content_id(): a changed param value changes the id; "
          "full_sync alone also changes it",
          "[spark][ack]") {
    const auto base = one_rule_push("r1", "/a");
    const auto changed_param = one_rule_push("r1", "/b");
    const auto changed_full_sync = one_rule_push("r1", "/a", /*full_sync=*/true);

    const auto id_base = guardian_push_content_id(base);
    CHECK(id_base == guardian_push_content_id(one_rule_push("r1", "/a"))); // stable, reproducible
    CHECK(id_base != guardian_push_content_id(changed_param));
    CHECK(id_base != guardian_push_content_id(changed_full_sync));
}

TEST_CASE("GuardianArmAckLedger: a superseded application's stale receipt cannot "
          "satisfy the NEW application, even once it commits",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_every_arm.store(true); // r1 (gen 1) and r2 (gen 2) both need to park independently
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(/*generation=*/1, "content-a", /*applied=*/1, {"r1"});
    auto r1 = accept(*rt, "r1", "/a");
    ledger.add_pending("r1", r1);
    CHECK_FALSE(ledger.can_advance()); // r1 still pending

    // A higher-generation application supersedes it before r1 ever resolves - r1's own
    // claim is NOT re-added to generation 2; generation 2 gets its own, different rule.
    ledger.begin_delta_application(/*generation=*/2, "content-b", /*applied=*/1, {"r1"});
    auto r2 = accept(*rt, "r2", "/b");
    ledger.add_pending("r2", r2);
    CHECK_FALSE(ledger.can_advance()); // r2 still pending - not vacuously true
    REQUIRE(b->wait_parked(2, std::chrono::seconds(30)));

    // Release both - r1 (generation 1's own claim, no longer watched by any ledger) and
    // r2 (generation 2's own claim) resolve independently.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(r1) && rt->is_terminal(r2); },
                                   std::chrono::seconds(10)));

    // Draining generation 2's ledger must resolve EXACTLY r2 - r1's commit was never
    // added to this application's pending map, so it is neither seen nor counted here.
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10) == 1);
    CHECK(ledger.can_advance());
    CHECK(ledger.applied_count() == 1); // generation 2's own stashed count, unaffected by r1
}

TEST_CASE("GuardianArmAckLedger: can_advance() is false with zero pending, zero "
          "armed, and one resolved failure - never vacuously true",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    // Hang first so attach_core's own completion-before-return race always resolves
    // to Accepted (the worker cannot possibly finish before it's released), THEN flip
    // fail_arm before releasing - a genuinely asynchronous Failed resolution.
    b->hang_next_arm.store(true);
    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Failed);

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 0, {"r1"});
    ledger.add_pending("r1", receipt);
    ledger.drain_locked(*rt, 10);
    CHECK(ledger.can_advance() == false);
}

TEST_CASE("GuardianArmAckLedger: a latched teardown failure holds the generation "
          "even once every receipt commits",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 0, {"r1"});
    ledger.latch_failure(); // e.g. this generation's full_sync kv sweep failed
    auto receipt = accept(*rt, "r1");
    ledger.add_pending("r1", receipt);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Committed);

    ledger.drain_locked(*rt, 10);
    CHECK_FALSE(ledger.can_advance()); // r1 committed cleanly, but the latch still holds it
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): identical (generation, content, "
          "full_sync) while every receipt is still pending is Suppressed",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    // Governance finding UP-2/SHOULD-2 (Gate 4): decide_retry() now requires BOTH
    // sides of a content_id comparison to look like a real SHA-256 digest (64 hex
    // chars) before trusting the comparison at all - a human-readable placeholder
    // like the old "content-x" would now unconditionally Reapply regardless of what
    // this test is trying to pin, since it isn't a valid hash. Use real-shaped hex
    // stand-ins so the SUPPRESS/REAPPLY assertions below still exercise the
    // content-comparison branch they were written to test, not the sentinel guard.
    const std::string content_x(64, 'a');
    const std::string content_y(64, 'b');

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(5, content_x, 3, {"r1"});
    ledger.add_pending("r1", accept(*rt, "r1"));
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    ledger.drain_locked(*rt, 10); // r1 still parked - stays Pending
    CHECK(ledger.decide_retry(5, content_x, false, *rt) == GuardianArmAckLedger::RetryDecision::Suppress);
    CHECK(ledger.applied_count() == 3);

    // A different generation is never a retry - always Reapply.
    CHECK(ledger.decide_retry(6, content_x, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
    // Changed content under the SAME generation number is Reapply too.
    CHECK(ledger.decide_retry(5, content_y, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
    // Changed full_sync flag alone is Reapply.
    CHECK(ledger.decide_retry(5, content_x, true, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
    // A non-hash sentinel content_id (the boot placeholder, or a hash-throw
    // fallback) is NEVER trusted to mean "same content", even if it happens to
    // match byte-for-byte - it degrades to Reapply instead.
    CHECK(ledger.decide_retry(5, "", false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }, std::chrono::seconds(10)));
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): once a pending receipt resolves "
          "to an ORDINARY (non-wedge) failure, the same (generation, content) is "
          "Reapply, not Suppress",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    const std::string content_x(64, 'a'); // see the sibling Suppress test above for why

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(5, content_x, 1, {"r1"});
    auto receipt = accept(*rt, "r1");
    ledger.add_pending("r1", receipt);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));

    ledger.drain_locked(*rt, 10);
    CHECK(ledger.decide_retry(5, content_x, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): bounded per call - 3 pending "
          "receipts resolve over two ticks, at most 2 per call",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_every_arm.store(true); // every one of the 3 keys below parks independently
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 3, {"r1"});
    // 3 DISTINCT keys (paths) - same-key siblings would queue behind one shared
    // arm instead of each dispatching (and parking) their own, per R5.2.
    auto r1 = accept(*rt, "r1", "/a");
    auto r2 = accept(*rt, "r2", "/b");
    auto r3 = accept(*rt, "r3", "/c");
    ledger.add_pending("r1", r1);
    ledger.add_pending("r2", r2);
    ledger.add_pending("r3", r3);
    REQUIRE(b->wait_parked(3, std::chrono::seconds(30)));

    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(r1) && rt->is_terminal(r2) &&
                                                rt->is_terminal(r3); },
                                   std::chrono::seconds(10)));

    const auto first = ledger.drain_locked(*rt, /*max_per_tick=*/2);
    CHECK(first == 2);
    CHECK_FALSE(ledger.can_advance()); // one still un-drained

    const auto second = ledger.drain_locked(*rt, /*max_per_tick=*/2);
    CHECK(second == 1);
    CHECK(ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::retire(): drops the current application without "
          "resolving it further, and can_advance() reports false afterward",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 1, {"r1"});
    ledger.add_pending("r1", accept(*rt, "r1"));
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    ledger.retire();
    CHECK_FALSE(ledger.can_advance()); // no current application at all
    CHECK(ledger.decide_retry(1, "content", false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);

    b->release_hang(); // the runtime's own claim still resolves on its own schedule (§R5.5)
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; }, std::chrono::seconds(10)));
}

// ---------------------------------------------------------------------------
// Governance hardening round (Gates 2-6, rung 9c PR-2): sec-1/arch-1 and cae-1
// regression tests. sec-1/arch-1 was the production-live wedge (confirmed
// reachable today via spark_runtime_, independent of prefer_spark_ - see
// sre's and enterprise-readiness's Gate 6 findings): decide_retry() used to
// vacuously Suppress whenever `pending` was empty, which is the case on
// EVERY push at prefer_spark_=false (Accepted is unreachable there) - so a
// failed generation-advance persist was never retried by any repeat push.
// cae-1 was guardian_push_content_id()'s canonicalization not being
// block-boundary-injective (cpp-expert, hand-verified collision).
// ---------------------------------------------------------------------------

TEST_CASE("GuardianArmAckLedger::decide_retry(): no pending receipts and no retained "
          "outstanding work is Reapply, never a vacuous Suppress",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    const std::string content(64, 'c');

    GuardianArmAckLedger ledger;
    // Nothing was ever Accepted this application (the ordinary case at
    // prefer_spark_=false) - pending stays empty for its whole lifetime.
    ledger.begin_delta_application(5, content, 3, {"r1"});
    CHECK(ledger.can_advance()); // trivially true - nothing to hold the generation

    // TARGET (sec-1/arch-1): before the fix, an identical (generation, content,
    // full_sync) retry against an application with nothing pending fell through
    // to a vacuous Suppress - exactly the shape of a server retry arriving after
    // a transient persist_generation_locked() failure, which this decision
    // alone is what silently and permanently wedged the reported generation.
    // Reapply here is what lets the caller's own tail gate retry that persist.
    CHECK(ledger.decide_retry(5, content, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);

    // #5459: an empty `pending` is no longer the ONLY thing that decides this (an
    // outstanding wedge in a pending-empty application Suppresses - see the wedge tests
    // below); what stays true is that NOTHING in flight at all is Reapply, and that a drain
    // of the empty application does not change that.
    CHECK(ledger.drain_locked(*rt, 10) == 0);
    CHECK(ledger.decide_retry(5, content, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): default-path pin - with nothing Accepted "
          "(prefer_spark_=false) EVERY decision is Reapply (#5459)",
          "[spark][ack][5459]") {
    // GuardianEngine wires spark_runtime_ (and so this ledger's decide_retry()) at boot
    // regardless of prefer_spark_, so this is live in production at the default. The
    // restructured decision must not Suppress a push that has nothing in flight, on ANY
    // path: matching identity, mismatching identity, sentinel, latched, no application.
    Rig5459 f;
    CHECK(f.retry() == RD::Reapply); // no current application at all

    f.ledger.begin_delta_application(5, f.digest, 3, {"r1"}); // nothing is ever add_pending()ed
    CHECK(f.ledger.decide_retry(5, f.digest, false, *f.rt) == RD::Reapply); // identical retry
    CHECK(f.ledger.decide_retry(6, f.digest, false, *f.rt) == RD::Reapply);
    CHECK(f.ledger.decide_retry(5, std::string(64, 'b'), false, *f.rt) == RD::Reapply);
    CHECK(f.ledger.decide_retry(5, f.digest, true, *f.rt) == RD::Reapply);
    CHECK(f.ledger.decide_retry(5, "", false, *f.rt) == RD::Reapply);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.decide_retry(5, f.digest, false, *f.rt) == RD::Reapply);

    f.ledger.latch_failure();
    CHECK(f.ledger.decide_retry(5, f.digest, false, *f.rt) == RD::Reapply);

    // A sentinel content_id on the OPEN application never matches either, even against
    // itself, and even with an outstanding wedge in it.
    auto w = f.wedge("r1", "/a");
    f.ledger.begin_delta_application(5, "", 1, {"r1"});
    f.ledger.add_pending("r1", w);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.decide_retry(5, "", false, *f.rt) == RD::Reapply);

    // An EMPTY application (nothing add_pending()ed) is Reapply even while the runtime
    // itself holds a live outstanding wedge: the ledger only reasons about receipts ITS
    // application accepted, so a wedge it never saw can never turn a decision into Suppress.
    f.ledger.begin_delta_application(7, f.digest, 1, {"r1"});
    CHECK(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::WedgeEligible);
    CHECK(f.ledger.decide_retry(7, f.digest, false, *f.rt) == RD::Reapply);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.decide_retry(7, f.digest, false, *f.rt) == RD::Reapply);

    // And after retire() there is no application at all.
    f.ledger.retire();
    CHECK(f.ledger.decide_retry(7, f.digest, false, *f.rt) == RD::Reapply);
    CHECK(f.ledger.decide_retry(5, "", false, *f.rt) == RD::Reapply);
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): failed_out feeds an async arm "
          "failure back to the caller (UP-3 regression, Gate 8 quality-engineer gap)",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, std::string(64, 'd'), 1, {"r1"});
    auto receipt = accept(*rt, "r1");
    ledger.add_pending("r1", receipt);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));

    // TARGET: drain_locked()'s optional out-param must be INCREMENTED (never reset)
    // by exactly the number of receipts THIS call resolved to non-Committed, so
    // GuardianEngine::journal_maintenance_tick() can fold it into the engine's
    // arm_failures_ counter (previously only this ledger's own internal
    // resolved_failed and a local log line saw an async-resolved failure). That counter
    // has no production reader today (arm_failure_count() is read only by tests, #4062),
    // so this is not a fleet-visible signal.
    std::size_t failed = 0;
    const auto resolved = ledger.drain_locked(*rt, 10, &failed);
    CHECK(resolved == 1);
    CHECK(failed == 1);

    // A second call with nothing left pending must not double-count.
    std::size_t failed_again = 0;
    ledger.drain_locked(*rt, 10, &failed_again);
    CHECK(failed_again == 0);

    // Omitting the out-param entirely (every pre-existing call site) must remain
    // valid and behave exactly as before - the default is nullptr, checked before
    // every increment.
    //
    // Re-arm the backend exactly like r1's half: hang_next_arm was consumed by r1,
    // fail_arm is still set, and the global gate's entered/released flags are still
    // true - without this reset r2's arm fails on the worker straight away, racing
    // accept()'s Accepted expectation (the flake seen on macOS CI), and the
    // wait_entered_hang()/release_hang() pair below passes trivially.
    b->fail_arm.store(false);
    b->reset_hang();
    b->hang_next_arm.store(true);
    yuzu::test::ScopeExit release_guard{[&] { b->release_hang(); }};
    GuardianArmAckLedger ledger2;
    ledger2.begin_delta_application(2, std::string(64, 'e'), 1, {"r1"});
    auto receipt2 = accept(*rt, "r2");
    ledger2.add_pending("r2", receipt2);
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt2); }, std::chrono::seconds(10)));
    REQUIRE(rt->receipt_status(receipt2) == GuardianSparkRuntime::ReceiptStatus::Failed);
    CHECK(ledger2.drain_locked(*rt, 10) == 1); // no third argument - must not crash
}

TEST_CASE("guardian_push_content_id(): different (spark, assertion) block splits "
          "of the SAME flat field sequence must NOT hash identically",
          "[spark][ack]") {
    // TARGET (cae-1, cpp-expert's hand-constructed collision, independently
    // re-derived by the orchestrator and confirmed with a standalone Python
    // trace before this fix landed): concatenating canonicalize_spec_block()'s
    // own already-field-injective output directly (no length prefix on the
    // BLOCK as a whole) let two rules with different spark/assertion splits of
    // an identical flat field sequence canonicalize - and therefore hash - to
    // the same content_id. Rule X: spark={type:"T", params:{k1:v1,k2:v2}},
    // assertion={type:"A", params:{}}. Rule Y: spark={type:"T",
    // params:{k1:v1}}, assertion={type:"k2", params:{v2:"A"}}. Both produced
    // the flat field sequence [T,k1,v1,k2,v2,A] before the fix.
    gpb::GuaranteedStatePush x;
    x.set_full_sync(false);
    auto* rx = x.add_rules();
    rx->set_rule_id("r1");
    rx->set_enabled(true);
    rx->set_enforcement_mode("enforce");
    rx->set_version(1);
    rx->mutable_spark()->set_type("T");
    rx->mutable_spark()->mutable_params()->insert({"k1", "v1"});
    rx->mutable_spark()->mutable_params()->insert({"k2", "v2"});
    rx->mutable_assertion()->set_type("A");

    gpb::GuaranteedStatePush y;
    y.set_full_sync(false);
    auto* ry = y.add_rules();
    ry->set_rule_id("r1");
    ry->set_enabled(true);
    ry->set_enforcement_mode("enforce");
    ry->set_version(1);
    ry->mutable_spark()->set_type("T");
    ry->mutable_spark()->mutable_params()->insert({"k1", "v1"});
    ry->mutable_assertion()->set_type("k2");
    ry->mutable_assertion()->mutable_params()->insert({"v2", "A"});

    CHECK(guardian_push_content_id(x) != guardian_push_content_id(y));
}

// ---------------------------------------------------------------------------
// rung 9c PR-3: GuardianArmAckLedger::arm_stats() - the re-statable snapshot
// GuardianEngine::arm_stats() forwards (behind its own prefer_spark_ dormancy
// gate, tested at the GuardianEngine level in test_guardian_engine.cpp - this
// file tests the LEDGER's own contract only, which has no notion of
// prefer_spark_ and must not gain one).
// ---------------------------------------------------------------------------

TEST_CASE("GuardianArmAckLedger::arm_stats(): no current application returns "
          "nullopt - governance fix, adversarial review CODEX-1/K1: the settled "
          "KICKOFF-v2 interface is std::optional, absent on no-application, not a "
          "present {0, 0}",
          "[spark][ack][arm_stats]") {
    GuardianArmAckLedger ledger;
    CHECK_FALSE(ledger.arm_stats().has_value());
}

TEST_CASE("GuardianArmAckLedger::arm_stats(): a live empty application reads a "
          "PRESENT {0, 0} - the common case, not the same as no application at all",
          "[spark][ack][arm_stats]") {
    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 0, {"r1"});
    const auto s = ledger.arm_stats();
    REQUIRE(s.has_value());
    CHECK(s->pending == 0);
    CHECK(s->failed == 0);
}

TEST_CASE("GuardianArmAckLedger::arm_stats(): an accepted receipt increases pending; "
          "a Committed drain reduces it back to 0",
          "[spark][ack][arm_stats]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    b->hang_next_arm.store(true);
    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 1, {"r1"});
    ledger.add_pending("r1", receipt);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 1);
        CHECK(s->failed == 0);
    }

    b->release_hang(); // resolves Committed (fail_arm was never set)
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));
    ledger.drain_locked(*rt, 10);

    const auto s = ledger.arm_stats();
    REQUIRE(s.has_value());
    CHECK(s->pending == 0);
    CHECK(s->failed == 0);
}

TEST_CASE("GuardianArmAckLedger::arm_stats(): a Failed drain increases failed; "
          "RED-FIRST - replacing the application via begin_delta_application() (the "
          "same path decide_retry()'s Reapply takes on an ordinary retry) "
          "brings a PRESENT failed back to 0",
          "[spark][ack][arm_stats]") {
    // This proves the production snapshot CAN decrease via APPLICATION
    // REPLACEMENT - the mechanism already live today through decide_retry()'s
    // Reapply-on-resolved_failed>0 path (see decide_retry()'s own test above).
    // It does NOT prove same-application late-success recovery (a still-
    // pending receipt flipping from Failed to Committed without a new
    // application) - that is rung 9c PR-5's job, not built here. See
    // GuardianArmStats::failed's own doc comment (guardian_arm_heartbeat.hpp)
    // for why "monotonic until PR-5" is the wrong way to describe this field.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(30)});

    b->hang_next_arm.store(true);
    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->is_terminal(receipt); }, std::chrono::seconds(10)));
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Failed);

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 1, {"r1"});
    ledger.add_pending("r1", receipt);
    ledger.drain_locked(*rt, 10);

    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1); // present, nonzero - not absent
    }

    // A fresh application replaces the failed one - exactly what happens on the
    // NEXT push for a generation decide_retry() sent to Reapply because
    // resolved_failed > 0 (see the "identical (generation, content, full_sync) is
    // Suppress" test above, which pins that Reapply trigger).
    ledger.begin_delta_application(2, "content-2", 0, {"r1"});
    const auto s = ledger.arm_stats();
    REQUIRE(s.has_value()); // PRESENT zero, not merely "no longer 1", and not absent
    CHECK(s->pending == 0);
    CHECK(s->failed == 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// rung 9c PR-5c (#4221): the ReceiptStatus enum split - Expired became
// CongestionExpired (timed out merely queued) / Wedged (timed out while
// dispatching/dispatched). Both new variants fold into drain_locked()'s
// resolved_failed exactly like the pre-split Expired did - this PR adds
// classification only (the K-bound acknowledgement policy 5e once added was deleted
// by #5459 option D: a counted wedge now holds the generation).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("GuardianArmAckLedger::drain_locked(): a Wedged receipt (timed out while "
          "dispatching) resolves as an ordinary failure, exactly once",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    b->hang_next_arm.store(true);
    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 1, {"r1"});
    ledger.add_pending("r1", receipt);

    std::size_t failed_out = 0;
    const std::size_t drained = ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out);
    const auto statuses = ledger.resolved_statuses_for_test();
    CHECK(std::find(statuses.begin(), statuses.end(),
                    GuardianSparkRuntime::ReceiptStatus::Wedged) != statuses.end());
    CHECK(drained == 1);
    CHECK(failed_out == 1);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1);
    }
    CHECK_FALSE(ledger.can_advance());

    // Already resolved and erased from pending - a second drain on the same
    // application finds nothing left to resolve, never double-counts this claim.
    std::size_t failed_out2 = 0;
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out2) == 0);
    CHECK(failed_out2 == 0);
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): concern 2 (rung 9c PR-5d) - a Wedged "
          "receipt's arm-failed contribution clears once the runtime ADOPTS its late "
          "success, without touching the cumulative failed_out counter",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};

    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    // #5459: a real SHA-256-shaped content_id (decide_retry() never trusts a sentinel).
    const std::string digest(64, 'a');
    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, digest, 1, {"r1"});
    ledger.add_pending("r1", receipt);

    // First drain: resolves Wedged as an ordinary failure, exactly like the sibling
    // test above - AND retains the receipt in failed_receipts (concern 2's own new
    // bookkeeping), since Wedged is the one status a later runtime adoption can
    // retroactively recover.
    std::size_t failed_out = 0;
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out) == 1);
    CHECK(failed_out == 1);
    CHECK(ledger.failed_receipt_count_for_test() == 1);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
    }
    CHECK_FALSE(ledger.can_advance());

    // #5459 (option D): the generation is HELD, not acknowledged, while the wedge is
    // outstanding - and every identical server re-push in that window is Suppressed
    // (no teardown, no re-arm), never an acknowledgement. This is what keeps the server's
    // re-push alive until the late result lands.
    for (int i = 0; i < 3; ++i) {
        CHECK(ledger.decide_retry(1, digest, false, *rt) == GuardianArmAckLedger::RetryDecision::Suppress);
        CHECK_FALSE(ledger.can_advance());
    }
    CHECK(ledger.failed_receipt_count_for_test() == 1);

    // Nobody withdrew "r1" - releasing the parked backend call now delivers a late
    // success the runtime ADOPTS (rung 9c PR-5d concern 1), not disarms.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return rt->rule_count() == 1; },
                                   std::chrono::seconds(10)));
    CHECK(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged); // sticky

    // Second drain: the recovery scan notices the adoption via
    // receipt_recovery_status() and clears this rule's own resolved_failed
    // contribution - failed_out (the
    // cumulative failure counter) does NOT move, since this is a recovery,
    // not a new failure.
    std::size_t failed_out2 = 0;
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out2) == 0); // nothing NEW resolved
    CHECK(failed_out2 == 0);
    CHECK(ledger.failed_receipt_count_for_test() == 0);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0);
    }
    CHECK(ledger.can_advance()); // recovered - nothing left blocking this application
    // ... and with nothing outstanding any more an identical retry is a Reapply again, which
    // is also what lets a failed generation-persist be retried.
    CHECK(ledger.decide_retry(1, digest, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): concern 2 - a Wedged receipt that is "
          "later WITHDRAWN (never adopted) never recovers via receipt_recovered(), and "
          "resolved_failed never clears, but the entry leaves the outstanding-wedge set "
          "(rung 9c PR-5e, #4221) since it is no longer still-claimed, and the next "
          "identical retry is a Reapply (#5459)",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); } // idempotent - the explicit release below still fires
    } cleanup{b.get()};

    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);

    const std::string digest(64, 'a');
    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, digest, 1, {"r1"});
    ledger.add_pending("r1", receipt);
    std::size_t failed_out = 0;
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out) == 1);
    CHECK(ledger.failed_receipt_count_for_test() == 1);
    CHECK(ledger.decide_retry(1, digest, false, *rt) == GuardianArmAckLedger::RetryDecision::Suppress);

    // The operator withdraws "r1" while it is still wedged.
    rt->detach_rule("r1");

    // Late success for a no-longer-desired rule -> disarmed, not adopted. This
    // file's own minimal FakeBackend does not count disarms (its disarm() is a
    // plain no-op override) - the claim actually leaving the runtime's own queue
    // is the observable signal here.
    b->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0; },
        std::chrono::seconds(10)));
    CHECK(rt->rule_count() == 0);

    // #5459: BEFORE any further drain the entry is still in failed_receipts, but the live
    // re-read finds its claim popped - an identical retry is a Reapply, never a Suppress
    // on the stale map.
    CHECK(ledger.decide_retry(1, digest, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);

    std::size_t failed_out2 = 0;
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out2) == 0);
    CHECK(failed_out2 == 0);
    // Never recovered: receipt_recovered() requires rules_ to carry this exact
    // (rule_id, generation), which withdrawal never installs - resolved_failed stays
    // exactly as it was, still 1 (checked via arm_stats() below).
    //
    // The entry itself DOES leave failed_receipts, via the "still-claimed" (FIFO-front)
    // check, not receipt_recovered()'s adoption check - the claim was popped from its
    // key's FIFO the instant the late, disarmed success was published
    // (claim_queue_depth_for_test() == 0 above), so it is no longer an outstanding wedge.
    // resolved_failed itself never moves, so `resolved_failed != failed_receipts.size()`
    // holds permanently for this application: decide_retry() answers Reapply and
    // can_advance() stays false - see below.
    CHECK(ledger.failed_receipt_count_for_test() == 0);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1); // resolved_failed itself is untouched by the pruning
    }
    CHECK_FALSE(ledger.can_advance());
    CHECK(ledger.decide_retry(1, digest, false, *rt) == GuardianArmAckLedger::RetryDecision::Reapply);
}

TEST_CASE("receipt_status_name(): every ReceiptStatus renders a distinct, correct "
          "name - the mapping drain_locked()'s async-failure warn line depends on",
          "[spark][ack]") {
    // Governance follow-up (Gate 4, happy-path + unhappy-path, 2026-09-16): the
    // LogCapture-based assertions removed from the two tests below (cross-image
    // hazard) incidentally covered this mapping too - direct, LogCapture-free
    // coverage restored here instead, now that receipt_status_name() is exported
    // for exactly this purpose (see its own declaration comment).
    using S = GuardianSparkRuntime::ReceiptStatus;
    CHECK(std::string_view(receipt_status_name(S::Pending)) == "Pending");
    CHECK(std::string_view(receipt_status_name(S::Committed)) == "Committed");
    CHECK(std::string_view(receipt_status_name(S::Failed)) == "Failed");
    CHECK(std::string_view(receipt_status_name(S::CongestionExpired)) == "CongestionExpired");
    CHECK(std::string_view(receipt_status_name(S::Wedged)) == "Wedged");
    CHECK(std::string_view(receipt_status_name(S::Withdrawn)) == "Withdrawn");
    CHECK(std::string_view(receipt_status_name(S::Stopped)) == "Stopped");
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a CongestionExpired receipt (timed "
          "out merely queued, never reached dispatch) resolves as an ordinary "
          "failure too",
          "[spark][ack]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_every_arm.store(true); // r1 (the head) parks; r2 queues behind it
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    // Same key: r1 occupies the head (Dispatching, parked); r2 queues behind it
    // and never reaches dispatch at all before its own deadline elapses.
    auto r1_receipt = accept(*rt, "r1", "/a");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    auto r2_receipt = accept(*rt, "r2", "/a");
    struct Cleanup {
        FakeBackend* backend;
        ~Cleanup() { backend->release_hang(); }
    } cleanup{b.get()};

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    // Both r1 (Dispatching) and r2 (Queued) are overdue by now.
    REQUIRE(rt->expire_overdue_claims() == 2);
    REQUIRE(rt->receipt_status(r1_receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    REQUIRE(rt->receipt_status(r2_receipt) == GuardianSparkRuntime::ReceiptStatus::CongestionExpired);

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, "content", 2, {"r1"});
    ledger.add_pending("r1", r1_receipt);
    ledger.add_pending("r2", r2_receipt);

    std::size_t failed_out = 0;
    const std::size_t drained = ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out);
    const auto statuses = ledger.resolved_statuses_for_test();
    CHECK(std::find(statuses.begin(), statuses.end(),
                    GuardianSparkRuntime::ReceiptStatus::Wedged) != statuses.end());
    CHECK(std::find(statuses.begin(), statuses.end(),
                    GuardianSparkRuntime::ReceiptStatus::CongestionExpired) != statuses.end());
    CHECK(drained == 2);
    CHECK(failed_out == 2);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 2);
    }
    CHECK_FALSE(ledger.can_advance());

    // Adversarial-review finding (2026-09-15): the Wedged test above already covers
    // this half (":660-664") - CongestionExpired needs the identical proof. Both
    // receipts are already resolved and erased from pending; a second drain finds
    // nothing left for either and must not double-count.
    std::size_t failed_out2 = 0;
    CHECK(ledger.drain_locked(*rt, /*max_per_tick=*/10, &failed_out2) == 0);
    CHECK(failed_out2 == 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// #5459 (option D): the rung 9c PR-5e K-bound waiver is DELETED. can_advance()
// never acknowledges an outstanding wedge (however many identical re-applies it
// has survived); the waiver's predicate moved to decide_retry(), which Suppresses
// an identical retry whose only unresolved items are live outstanding wedges
// (hung, or with a compensating teardown outstanding) so a held generation does
// not cost a full teardown + re-arm per server re-push. The tests below pin both
// halves: no acknowledgement, and exactly-when-suppress.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("GuardianArmAckLedger::can_advance(): never acknowledges an outstanding wedge, "
          "including beyond the old K-bound (#5459 option D)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");

    f.open_app();
    f.ledger.add_pending("r1", w);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK_FALSE(f.ledger.can_advance());

    // The old waiver acknowledged after 3 identical re-applies. There is none now: six
    // identical re-applications, each re-observing the same retained claim, never
    // acknowledge. (Each open_app() names r1, the only rule in play, so the delta drops r1's
    // old entry and each application starts with fresh accounting and a fresh suppression
    // budget.)
    for (int i = 1; i <= 6; ++i) {
        f.open_app();
        f.ledger.add_pending("r1", accept(*f.rt, "r1", "/a")); // Reobserved: same underlying claim
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.retry() == RD::Suppress); // held, not acknowledged, and not re-armed
    }
    {
        const auto s = f.ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1); // the failure stays visible: suppression never erases evidence
        CHECK(s->pending == 0);
    }

    // A DISTINCT push (different content) is a fresh application with clean accounting.
    f.ledger.begin_delta_application(1, std::string(64, 'b'), 1, {"r1"});
    CHECK(f.ledger.failed_receipt_count_for_test() == 0); // no leak
    CHECK(f.ledger.can_advance()); // trivially true - nothing pending or failed YET
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): an outstanding wedge in a pending-EMPTY "
          "application is Suppressed, and the generation stays held (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app(3);
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.pending_count_for_test() == 0);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);

    for (int i = 0; i < 5; ++i)
        CHECK(f.retry() == RD::Suppress);
    CHECK(f.ledger.applied_count() == 3); // the stashed count handed back by a Suppress
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    {
        const auto s = f.ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
        CHECK(s->pending == 0);
    }
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): a live-eligible Wedged receipt the bounded "
          "drain has NOT reached yet (still in `pending`) is Suppressed, not a spurious "
          "Reapply (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w); // deliberately NOT drained
    REQUIRE(f.ledger.pending_count_for_test() == 1);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): wedges alongside Pending and Committed "
          "siblings, and several wedges at once, are Suppressed; the first wedge to pop "
          "makes the next retry a Reapply even while the others stay wedged (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w1 = f.wedge("r1", "/a");
    auto w2 = f.wedge("r2", "/b");
    auto pend = f.pending_sibling("r3", "/c"); // created after the last age_out(): stays Pending
    auto done = f.committed_sibling("r4", "/d");

    f.open_app(4);
    f.ledger.add_pending("r1", w1);
    f.ledger.add_pending("r2", w2);
    f.ledger.add_pending("r3", pend);
    f.ledger.add_pending("r4", done);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 3); // r1, r2 wedged + r4 committed; r3 still Pending
    CHECK(f.ledger.pending_count_for_test() == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 2);
    CHECK(f.retry() == RD::Suppress);
    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.can_advance());

    // r2's hung arm finally refuses - its claim pops. r1 is still wedged and r3 still
    // Pending, but one counted failure is no longer an outstanding wedge: a real re-arm is
    // owed, even BEFORE the next drain has pruned the entry.
    f.late_failure("/b");
    CHECK(f.retry() == RD::Reapply);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1); // r1 only
    CHECK(f.retry() == RD::Reapply);                       // resolved_failed(2) != size(1)
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): an outstanding wedge never overrides an "
          "identity change or a latched failure (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);

    // Many identity mismatches never consume the suppression budget (only the wedge
    // Suppress branch counts), so the matching retry afterwards is still a Suppress.
    for (int i = 0; i < 3 * static_cast<int>(kWedgeSuppressMaxDecisions); ++i) {
        CHECK(f.ledger.decide_retry(2, f.digest, false, *f.rt) == RD::Reapply);
        CHECK(f.ledger.decide_retry(1, std::string(64, 'b'), false, *f.rt) == RD::Reapply);
        CHECK(f.ledger.decide_retry(1, f.digest, true, *f.rt) == RD::Reapply);
        CHECK(f.ledger.decide_retry(1, "", false, *f.rt) == RD::Reapply);
    }
    CHECK(f.retry() == RD::Suppress);

    // A latched apply_rules() generation-hold failure forces a real re-apply.
    f.ledger.latch_failure();
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::can_advance(): a wedge plus an ORDINARY failure in the same "
          "application forces Reapply and never acknowledges, however many re-applies "
          "(#5459; was the K-waiver non-Wedged-blocks case)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    auto bad = f.failed_sibling("r2", "/b");

    f.open_app(2);
    f.ledger.add_pending("r1", w);
    f.ledger.add_pending("r2", bad);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 2);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1); // only r1 - r2 was never Wedged at all
    CHECK_FALSE(f.ledger.can_advance()); // resolved_failed(2) != failed_receipts.size()(1)
    CHECK(f.retry() == RD::Reapply);     // mixed set: the ordinary failure needs a real re-arm

    // Beyond the old K: r1 is re-observed each time (same retained head); r2 gets a brand
    // new claim that refuses again - "the same rule keeps failing every push".
    for (int i = 0; i < 4; ++i) {
        f.open_app(2);
        f.ledger.add_pending("r1", accept(*f.rt, "r1", "/a")); // Reobserved
        f.ledger.add_pending("r2", f.failed_sibling("r2", "/b"));
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 2);
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.retry() == RD::Reapply);
    }
    {
        const auto s = f.ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 2);
    }
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): a wedge plus an UNDRAINED ordinary failure "
          "(past the bounded drain's cap) is Reapply, read live from the runtime (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    auto bad = f.failed_sibling("r2", "/b");

    f.open_app(2);
    f.ledger.add_pending("r1", w);
    f.ledger.add_pending("r2", bad);
    // max_per_tick = 1 resolves r1 (map order) and leaves r2 - already Failed in the runtime -
    // sitting un-drained in `pending`, uncounted in resolved_failed.
    CHECK(f.ledger.drain_locked(*f.rt, 1) == 1);
    REQUIRE(f.ledger.pending_count_for_test() == 1);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());

    // Fully drained: still Reapply (the counted failure has no retained wedge candidate).
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.retry() == RD::Reapply);
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): safety valve - kWedgeSuppressMaxDecisions "
          "wedge Suppresses, then Reapply; Pending-only suppression never spends the "
          "budget; only begin_*_application()/retire() reset it (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");

    // The budget is exhausted and then stays exhausted - a drain, an identity mismatch, or
    // a further call never replenishes it.
    auto exhaust = [&] {
        for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i) {
            REQUIRE(f.retry() == RD::Suppress);
            if (i % 3 == 0)
                f.ledger.drain_locked(*f.rt, 10); // heartbeat drains must not reset the count
        }
        for (int i = 0; i < 3; ++i) {
            CHECK(f.retry() == RD::Reapply);
            CHECK(f.ledger.decide_retry(2, f.digest, false, *f.rt) == RD::Reapply);
            f.ledger.drain_locked(*f.rt, 10);
        }
        CHECK_FALSE(f.ledger.can_advance()); // the valve forces a re-apply, never an ack
    };

    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    exhaust();

    // A new application (what the forced Reapply produces) starts a fresh budget. The same
    // wedge is re-observed: forcing a Reapply never unsticks the claim itself.
    f.open_app();
    f.ledger.add_pending("r1", accept(*f.rt, "r1", "/a"));
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    exhaust();

    // Pending-only suppression is the pre-existing behaviour and is NOT valve-bounded.
    Rig5459 g;
    auto p = g.pending_sibling("r1", "/a");
    g.open_app();
    g.ledger.add_pending("r1", p);
    for (std::size_t i = 0; i < 3 * kWedgeSuppressMaxDecisions; ++i)
        CHECK(g.retry() == RD::Suppress);
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): safety valve - a push kWedgeSuppressMaxAge "
          "after the application opened is a Reapply whatever the count (#10432)",
          "[spark][ack][5459]") {
    std::chrono::steady_clock::time_point now{std::chrono::hours{1}};
    Rig5459 f; // after `now`: its ledger's clock refers to it
    f.ledger.set_clock_for_test([&now] { return now; });
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);

    now += kWedgeSuppressMaxAge - std::chrono::nanoseconds{1};
    CHECK(f.retry() == RD::Suppress);
    now += std::chrono::nanoseconds{1};
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance()); // the valve forces a re-apply, never an ack

    // The application that Reapply opens starts a new age.
    f.open_app();
    f.ledger.add_pending("r1", accept(*f.rt, "r1", "/a"));
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.retry() == RD::Suppress);

    // A full-sync application is stamped too: young means Suppress, old means Reapply.
    Rig5459 h;
    h.ledger.set_clock_for_test([&now] { return now; });
    auto hw = h.wedge("r1", "/a");
    h.open_full();
    h.ledger.add_pending("r1", hw);
    REQUIRE(h.ledger.drain_locked(*h.rt, 10) == 1);
    CHECK(h.retry_full() == RD::Suppress);
    now += kWedgeSuppressMaxAge;
    CHECK(h.retry_full() == RD::Reapply);

    // Pending-only suppression is not bounded by age either.
    Rig5459 g;
    g.ledger.set_clock_for_test([&now] { return now; });
    auto p = g.pending_sibling("r1", "/a");
    g.open_app();
    g.ledger.add_pending("r1", p);
    now += 10 * kWedgeSuppressMaxAge;
    CHECK(g.retry() == RD::Suppress);
}

TEST_CASE("GuardianArmAckLedger: a valve-forced Reapply is recorded by cause; a Suppress and "
          "every other Reapply leave it clear (#10475)",
          "[spark][ack][5459][10475]") {
    std::chrono::steady_clock::time_point now{std::chrono::hours{1}};
    Rig5459 f; // after `now`: its ledger's clock refers to it
    f.ledger.set_clock_for_test([&now] { return now; });
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);

    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.last_valve_force().has_value());

    // Age: one Suppress spent, then the bound passes.
    now += kWedgeSuppressMaxAge;
    CHECK(f.retry() == RD::Reapply);
    REQUIRE(f.ledger.last_valve_force().has_value());
    CHECK(f.ledger.last_valve_force()->cause == GuardianArmAckLedger::ValveForce::Cause::Age);
    CHECK(f.ledger.last_valve_force()->suppressed == 1);
    CHECK(f.ledger.last_valve_force()->age == kWedgeSuppressMaxAge);

    // A different-generation Reapply is not a valve force: the record clears.
    CHECK(f.ledger.decide_retry(999, std::string(64, 'a'), false, *f.rt) == RD::Reapply);
    CHECK_FALSE(f.ledger.last_valve_force().has_value());

    // Count: a young application, budget spent. Count is tested first, so it takes the credit.
    Rig5459 g;
    g.ledger.set_clock_for_test([&now] { return now; });
    auto gw = g.wedge("r1", "/a");
    g.open_app();
    g.ledger.add_pending("r1", gw);
    REQUIRE(g.ledger.drain_locked(*g.rt, 10) == 1);
    for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
        REQUIRE(g.retry() == RD::Suppress);
    CHECK(g.retry() == RD::Reapply);
    REQUIRE(g.ledger.last_valve_force().has_value());
    CHECK(g.ledger.last_valve_force()->cause == GuardianArmAckLedger::ValveForce::Cause::Count);
    CHECK(g.ledger.last_valve_force()->suppressed == kWedgeSuppressMaxDecisions);

    // Both terms true: attributed to count (the first term that held).
    now += kWedgeSuppressMaxAge;
    CHECK(g.retry() == RD::Reapply);
    REQUIRE(g.ledger.last_valve_force().has_value());
    CHECK(g.ledger.last_valve_force()->cause == GuardianArmAckLedger::ValveForce::Cause::Count);
    CHECK(g.ledger.last_valve_force()->suppressed == kWedgeSuppressMaxDecisions);
    CHECK(g.ledger.last_valve_force()->age == kWedgeSuppressMaxAge);
}

// The operator docs state the valve as 10 suppressions or 270 s. Pin both numbers so a change
// to either is a decision that has to touch those docs, not an accident (the budget tests below
// are written in terms of the constants and would follow them silently).
static_assert(kWedgeSuppressMaxAge == std::chrono::seconds{270},
              "the operator docs state the wedge-suppression age bound as 270 s: update them in "
              "the same change");
static_assert(kWedgeSuppressMaxDecisions == 10,
              "the operator docs state the wedge-suppression valve as 10 decisions: update "
              "them in the same change");

TEST_CASE("GuardianArmAckLedger::decide_retry(): the safety valve bounds EVERY wedge Suppress "
          "branch - a retained compensating wedge, and an outstanding wedge (hung or "
          "compensating) still in `pending` - never an unbounded second path (#5459)",
          "[spark][ack][5459]") {
    // Exhausts the budget through whatever branch the rig set up: exactly
    // kWedgeSuppressMaxDecisions Suppresses, then Reapply, and the budget does not come
    // back (a Reapply decision is not a reset, only begin_*_application()/retire() are).
    auto exhaust = [](Rig5459& f) {
        for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
            REQUIRE(f.retry() == RD::Suppress);
        for (int i = 0; i < 3; ++i)
            CHECK(f.retry() == RD::Reapply);
        CHECK_FALSE(f.ledger.can_advance()); // the valve forces a re-apply, never an ack
    };

    SECTION("retained compensating wedge (CompensationPending, pending empty)") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.start_compensation("/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.ledger.pending_count_for_test() == 0);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
        REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::CompensationPending);
        exhaust(f);
    }
    SECTION("outstanding hung wedge still in `pending` (pending loop, wedge_eligible)") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w); // deliberately NOT drained
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
        exhaust(f);
    }
    SECTION("compensating wedge still in `pending` (pending loop, compensation_pending)") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.start_compensation("/a");
        f.open_app();
        f.ledger.add_pending("r1", w); // deliberately NOT drained
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
        REQUIRE(f.rt->receipt_status_wedge_aware(w).compensation_pending);
        exhaust(f);
    }
}

// ---------------------------------------------------------------------------
// #10476: the age bound in EVERY held state. The valve is one line shared by all of them
// (decide_retry's `outstanding_wedge` arm), so a per-state exemption from the age term would
// leave the count-bound tests above green. Each section builds the state exactly as its
// count-bound proof does, keeps the count UNSPENT so age is the binding bound, and steps the
// injected clock to one nanosecond short of the bound (Suppress: the control) and then onto it,
// and, in a second pass, 30 s past it (an age check narrowed to equality passes the first only).
// ---------------------------------------------------------------------------

TEST_CASE("GuardianArmAckLedger::decide_retry(): the safety valve's AGE bound applies in every "
          "held state - a retained compensating wedge, a Recovered entry, and an outstanding wedge "
          "(hung or compensating) still in `pending` (#10476)",
          "[spark][ack][5459][10476]") {
    std::chrono::steady_clock::time_point now{std::chrono::hours{1}};
    using Cause = GuardianArmAckLedger::ValveForce::Cause;
    // 0 s: the decisive decision lands ON the bound. 30 s: it lands strictly past it (300 s, the
    // server's capped push cadence). Each value re-runs every section with a fresh rig.
    const auto over = GENERATE(std::chrono::seconds{0}, std::chrono::seconds{30});

    // Shared tail: one Suppress spent, age is the binding bound, control then decision.
    auto expect_age_forces = [&now, over](Rig5459& f) {
        REQUIRE(f.retry() == RD::Suppress);
        REQUIRE(f.ledger.wedge_suppress_count_for_test() < kWedgeSuppressMaxDecisions);
        now += kWedgeSuppressMaxAge - std::chrono::nanoseconds{1};
        CHECK(f.retry() == RD::Suppress); // control: one nanosecond young
        CHECK_FALSE(f.ledger.last_valve_force().has_value());
        now += std::chrono::nanoseconds{1} + over;
        CHECK(f.retry() == RD::Reapply);
        REQUIRE(f.ledger.last_valve_force().has_value());
        CHECK(f.ledger.last_valve_force()->cause == Cause::Age);
        CHECK(f.ledger.last_valve_force()->age == kWedgeSuppressMaxAge + over);
        CHECK(f.ledger.last_valve_force()->suppressed == 2);
        CHECK_FALSE(f.ledger.can_advance()); // the valve forces a re-apply, never an ack
    };

    SECTION("retained compensating wedge (CompensationPending, pending empty)") {
        Rig5459 f; // after `now`: its ledger's clock refers to it
        f.ledger.set_clock_for_test([&now] { return now; });
        auto w = f.wedge("r1", "/a");
        f.start_compensation("/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.ledger.pending_count_for_test() == 0);
        REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::CompensationPending);
        expect_age_forces(f);
    }
    SECTION("Recovered (late success adopted, no drain since)") {
        Rig5459 f;
        f.ledger.set_clock_for_test([&now] { return now; });
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        f.b->release_path("/a");
        REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; },
                                       std::chrono::seconds(10)));
        REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Recovered);
        expect_age_forces(f);
        // The forced Reapply acknowledged nothing: the next drain records the recovery and acks.
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.can_advance());
    }
    SECTION("outstanding hung wedge still in `pending` (pending loop, wedge_eligible)") {
        Rig5459 f;
        f.ledger.set_clock_for_test([&now] { return now; });
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w); // deliberately NOT drained
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
        expect_age_forces(f);
    }
    SECTION("compensating wedge still in `pending` (pending loop, compensation_pending)") {
        Rig5459 f;
        f.ledger.set_clock_for_test([&now] { return now; });
        auto w = f.wedge("r1", "/a");
        f.start_compensation("/a");
        f.open_app();
        f.ledger.add_pending("r1", w); // deliberately NOT drained
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
        REQUIRE(f.rt->receipt_status_wedge_aware(w).compensation_pending);
        expect_age_forces(f);
    }
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): a Committed-only hold is never valve-bounded, "
          "a retained wedge pushed STRICTLY PAST the age bound is forced with no Suppress spent, "
          "and a delta that CARRIES an omitted wedge restarts both the age and the count - "
          "deliberate, owner-accepted behaviour, pinned as current (#10476)",
          "[spark][ack][5459][10476]") {
    std::chrono::steady_clock::time_point now{std::chrono::hours{1}};
    using Cause = GuardianArmAckLedger::ValveForce::Cause;

    SECTION("Committed receipt still in `pending`: no outstanding wedge, so no valve") {
        Rig5459 f;
        f.ledger.set_clock_for_test([&now] { return now; });
        auto done = f.committed_sibling("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", done); // deliberately NOT drained
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        now += 10 * kWedgeSuppressMaxAge;
        for (std::size_t i = 0; i < 3 * kWedgeSuppressMaxDecisions; ++i)
            CHECK(f.retry() == RD::Suppress);
        CHECK_FALSE(f.ledger.last_valve_force().has_value());
    }
    SECTION("a push strictly past the bound (the server's 300 s cadence) is forced, not only one "
            "at it") {
        // An age check narrowed to equality would pass every exact-bound probe above and still
        // Suppress here (#10476).
        Rig5459 f;
        f.ledger.set_clock_for_test([&now] { return now; });
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        now += std::chrono::seconds{300};
        CHECK(f.retry() == RD::Reapply);
        REQUIRE(f.ledger.last_valve_force().has_value());
        CHECK(f.ledger.last_valve_force()->cause == Cause::Age);
        CHECK(f.ledger.last_valve_force()->suppressed == 0);
        CHECK(f.ledger.last_valve_force()->age == std::chrono::seconds{300});
    }
    SECTION("delta carry: the carried wedge's age and count restart with the new application") {
        // Owner ruling 120 (2026-12-23): a delta application that carries an omitted wedge
        // starts a NEW application with a fresh age and count, so successive deltas that each
        // arrive before the current application reaches the age bound can defer the valve
        // indefinitely. Accepted, not a defect; the server's own repeat pushes are full pushes,
        // so only an operator or MCP merge push (full_sync=false) can keep restarting the budget.
        Rig5459 f;
        f.ledger.set_clock_for_test([&now] { return now; });
        auto w = f.wedge("r1", "/a");
        f.open_delta({"r1"});
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.retry() == RD::Suppress);
        REQUIRE(f.ledger.wedge_suppress_count_for_test() == 1);

        now += kWedgeSuppressMaxAge - std::chrono::nanoseconds{1}; // one ns short of the bound
        // Both a re-push of the SAME content (same digest) and a successive delta with DIFFERENT
        // content (another valid digest) restart the budget: the restart must not depend on the
        // two applications sharing, or not sharing, an identity.
        const bool same_digest = GENERATE(true, false);
        const std::string digest2 = same_digest ? f.digest : std::string(64, 'b');
        f.ledger.begin_delta_application(1, digest2, 1, {"r2"}); // omits r1: its wedge is carried
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK(f.ledger.wedge_suppress_count_for_test() == 0); // the count restarted
        // Young either way; the later steps prove the restart.
        CHECK(f.ledger.decide_retry(1, digest2, false, *f.rt) == RD::Suppress);
        CHECK_FALSE(f.ledger.last_valve_force().has_value());

        now += kWedgeSuppressMaxAge - std::chrono::nanoseconds{1};
        // A full bound minus 1 ns after the NEW opening.
        CHECK(f.ledger.decide_retry(1, digest2, false, *f.rt) == RD::Suppress);
        now += std::chrono::nanoseconds{1};
        CHECK(f.ledger.decide_retry(1, digest2, false, *f.rt) == RD::Reapply);
        REQUIRE(f.ledger.last_valve_force().has_value());
        CHECK(f.ledger.last_valve_force()->cause == Cause::Age);
    }
}

// ---------------------------------------------------------------------------
// #5459 (option D), compensation-aware suppression: #4472 made a wedge whose late
// result has RETURNED, with a compensating teardown outstanding, not K-eligible. The
// ledger must still hold a handle on it (BOTH drain loops retain it) so held pushes
// during the compensation do not pay a full teardown - while NEVER acknowledging it.
// ---------------------------------------------------------------------------

TEST_CASE("GuardianSparkRuntime: a wedge whose compensating teardown is outstanding reports "
          "compensation_pending / CompensationPending, never wedge_eligible (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    CHECK(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::WedgeEligible);
    {
        const auto wa = f.rt->receipt_status_wedge_aware(w);
        CHECK(wa.status == RT::ReceiptStatus::Wedged);
        CHECK(wa.wedge_eligible);
        CHECK_FALSE(wa.compensation_pending);
    }

    f.start_compensation("/a");
    CHECK(f.rt->receipt_status(w) == RT::ReceiptStatus::Wedged); // sticky
    CHECK_FALSE(f.rt->receipt_wedge_k_eligible(w)); // the accessor keeps its narrow meaning
    CHECK(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::CompensationPending);
    {
        const auto wa = f.rt->receipt_status_wedge_aware(w);
        CHECK(wa.status == RT::ReceiptStatus::Wedged);
        CHECK_FALSE(wa.wedge_eligible);
        CHECK(wa.compensation_pending);
    }

    f.finish_compensation("/a"); // the teardown pops the claim
    CHECK(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Blocking);
    {
        const auto wa = f.rt->receipt_status_wedge_aware(w);
        CHECK(wa.status == RT::ReceiptStatus::Wedged); // still sticky
        CHECK_FALSE(wa.wedge_eligible);
        CHECK_FALSE(wa.compensation_pending);
    }
}

TEST_CASE("GuardianSparkRuntime: Recovered keeps first priority - an adopted wedge reports "
          "Recovered, with neither wedge flag set (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);

    f.b->release_path("/a"); // nobody withdrew r1: the late success is ADOPTED
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    CHECK(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Recovered);
    const auto wa = f.rt->receipt_status_wedge_aware(w);
    CHECK(wa.status == RT::ReceiptStatus::Wedged);
    CHECK_FALSE(wa.wedge_eligible);
    CHECK_FALSE(wa.compensation_pending);

    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0); // the recovery scan records the recovery
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.ledger.can_advance()); // the ONLY way a wedge's generation is ever acknowledged
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a compensating wedge is retained in "
          "failed_receipts by the PRIMARY drain loop, suppressed until the teardown pops it, "
          "then Reapply BEFORE the next drain (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.start_compensation("/a"); // compensation is already outstanding at the FIRST drain

    f.open_app();
    f.ledger.add_pending("r1", w);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1); // retained, though not wedge_eligible
    CHECK(f.retry() == RD::Suppress);
    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.can_advance()); // suppression only - never an acknowledgement

    // A second drain (the recovery loop) keeps it too.
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.retry() == RD::Suppress);

    f.finish_compensation("/a");
    // The claim popped with no replacement arm: the rule is unarmed and needs the server's
    // re-push to be a REAL re-apply - before any drain has pruned the stale entry.
    CHECK(f.retry() == RD::Reapply);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a wedge retained while hung and compensating "
          "LATER is kept by the RECOVERY drain loop, suppressed until the pop (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.retry() == RD::Suppress);

    f.start_compensation("/a"); // WITHOUT a new application, after the receipt was retained
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1); // was erased as Blocking before #5459
    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.can_advance());

    f.finish_compensation("/a");
    CHECK(f.retry() == RD::Reapply);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): identity is checked BEFORE any wedge "
          "reasoning - with an outstanding eligible wedge in either bookkeeping shape, any "
          "identity mismatch or sentinel is Reapply and only the exact identity Suppresses "
          "(#5459)",
          "[spark][ack][5459]") {
    const std::string other(64, 'b');
    const std::string not_hex(64, 'g'); // 64 chars, but not a SHA-256 digest
    const std::string short_hex(63, 'a');

    auto check_identity = [&](Rig5459& f) {
        // A decision for a DIFFERENT push is never a retry of this one, wedge or not.
        CHECK(f.ledger.decide_retry(2, f.digest, false, *f.rt) == RD::Reapply);  // generation
        CHECK(f.ledger.decide_retry(1, other, false, *f.rt) == RD::Reapply);     // content_id
        CHECK(f.ledger.decide_retry(1, f.digest, true, *f.rt) == RD::Reapply);   // full_sync
        CHECK(f.ledger.decide_retry(1, "", false, *f.rt) == RD::Reapply);        // sentinel
        CHECK(f.ledger.decide_retry(1, not_hex, false, *f.rt) == RD::Reapply);   // sentinel
        CHECK(f.ledger.decide_retry(1, short_hex, false, *f.rt) == RD::Reapply); // sentinel
        // None of those spent the suppression budget: the whole budget is still there.
        for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
            CHECK(f.retry() == RD::Suppress);
        CHECK(f.retry() == RD::Reapply);
    };

    SECTION("wedge retained by a drain (pending empty)") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.ledger.pending_count_for_test() == 0);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
        check_identity(f);
    }
    SECTION("wedge still undrained in `pending`") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        check_identity(f);
    }
    SECTION("a sentinel on the OPEN application never matches, even against a sentinel") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.ledger.begin_delta_application(1, not_hex, 1, {"r1"});
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        CHECK(f.ledger.decide_retry(1, not_hex, false, *f.rt) == RD::Reapply);
        CHECK(f.ledger.decide_retry(1, f.digest, false, *f.rt) == RD::Reapply);
    }
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): a compensating wedge still in `pending` "
          "(compensation started before the FIRST drain) is Suppressed, never Reapply; "
          "once the teardown pops it the next push is Reapply even before a drain (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.start_compensation("/a"); // outstanding BEFORE the ledger has ever drained the receipt

    f.open_app();
    f.ledger.add_pending("r1", w); // deliberately NOT drained: only the PENDING loop sees it
    REQUIRE(f.ledger.pending_count_for_test() == 1);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.retry() == RD::Suppress);
    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.can_advance());

    f.finish_compensation("/a"); // popped, nothing adopted it
    CHECK(f.retry() == RD::Reapply); // before any drain
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0); // a popped claim is Blocking: not retained
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());
}

// Recovered > CompensationPending (the priority receipt_recovery_status() states) is NOT
// constructible against the real runtime: Recovered is keyed on the claim's own
// (rule_id, generation), adoption pops the claim in the SAME registry_mu_ critical
// section, and a re-attach of the same rule onto a compensating head returns Reobserved
// (the same claim), never a newer queued incarnation (AC-5). So a claim that is still the
// Dispatched FIFO front can never also be adopted. The priority is therefore pinned only
// where it is observable, by the "Recovered keeps first priority" test above (adoption
// reads Recovered with both wedge flags false) and the CompensationPending test above.

TEST_CASE("GuardianArmAckLedger::decide_retry(): a retained wedge whose late success was "
          "ADOPTED since the last drain is Suppressed (the rule just armed - no teardown), "
          "then the next drain clears it and the generation acknowledges (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1); // retained: still hung
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.retry() == RD::Suppress);

    // The hung arm finally succeeds and nobody withdrew the rule: the late success is
    // ADOPTED. NO tick (drain) runs between the adoption and the next push.
    f.b->release_path("/a");
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Recovered);
    // Sticky Wedged but no longer the FIFO front: exactly what the old eligible-only live
    // check misread as a settled failure.
    REQUIRE(f.rt->receipt_status(w) == RT::ReceiptStatus::Wedged);
    REQUIRE_FALSE(f.rt->receipt_wedge_k_eligible(w));

    CHECK(f.retry() == RD::Suppress); // NOT Reapply: tearing down would undo the recovery
    CHECK(f.rt->rule_count() == 1);   // the rule keeps the subscription it just armed
    CHECK(f.rt->rule_active_for_test("r1") == std::optional<bool>{true});
    CHECK_FALSE(f.ledger.can_advance()); // suppression never acknowledges
    CHECK(f.retry() == RD::Suppress);

    // The next tick's recovery scan records the recovery; only now does the generation ack.
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.ledger.can_advance());
    {
        const auto s = f.ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0);
        CHECK(s->pending == 0);
    }
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): a Recovered entry spends the safety-valve "
          "budget like any other Suppress (#5459)",
          "[spark][ack][5459]") {
    // Deliberate: the Recovered window is one heartbeat tick long so the valve is usually not
    // the binding bound for it in production, but an uncounted Suppress would be a second
    // unbounded suppression path. Pinned so a change is a decision, not an accident.
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    f.b->release_path("/a");
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Recovered);

    for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
        CHECK(f.retry() == RD::Suppress);
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance()); // still held until a drain records the recovery
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): budget spent on a hung wedge, then its late "
          "success is adopted (Recovered) - the next push is the ONE forced Reapply, never an "
          "acknowledgment, and the recovery scan still acknowledges the old application "
          "(#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
        REQUIRE(f.retry() == RD::Suppress); // the whole budget, spent while the arm is hung

    // The hung arm now succeeds and nobody withdrew the rule: ADOPTED (Recovered). No drain
    // has run since.
    f.b->release_path("/a");
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Recovered);

    // The valve is already spent, so the Recovered entry is NOT held: this is the single
    // forced Reapply (in production a teardown of the rule that just armed - the safe
    // direction, one wasted teardown). It acknowledges nothing.
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());

    // The recovery scan of the next tick clears the counted failure and acknowledges; no
    // further forced Reapply is needed to get there.
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::decide_retry(): a Blocking failed_receipts entry is Reapply "
          "even when a sibling entry is Recovered (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w1 = f.wedge("r1", "/a");
    auto w2 = f.wedge("r2", "/b");
    f.open_app(2);
    f.ledger.add_pending("r1", w1);
    f.ledger.add_pending("r2", w2);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 2);
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 2);
    CHECK(f.retry() == RD::Suppress);

    f.b->release_path("/a"); // r1: late success adopted
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    CHECK(f.retry() == RD::Suppress); // Recovered + still-hung wedge

    f.late_failure("/b"); // r2: late failure, popped without adoption
    CHECK(f.retry() == RD::Reapply);
}

TEST_CASE("GuardianArmAckLedger::begin_*_application(): a fresh application starts with clean "
          "failure accounting and a fresh suppression budget; retire() likewise (#5459)",
          "[spark][ack][5459]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");

    auto establish = [&](bool reobserve) {
        f.open_app();
        f.ledger.add_pending("r1", reobserve ? accept(*f.rt, "r1", "/a") : w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
    };
    auto exhaust_budget = [&] {
        for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
            REQUIRE(f.retry() == RD::Suppress);
        REQUIRE(f.retry() == RD::Reapply);
    };

    establish(false);
    exhaust_budget();

    // An identical begin_delta_application() (what the forced Reapply does): no stale failure
    // state leaks, and an application with nothing outstanding is a Reapply.
    f.open_app();
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    {
        const auto s = f.ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0);
        CHECK(s->pending == 0);
    }
    CHECK(f.ledger.can_advance()); // vacuously true - a fresh, empty application
    CHECK(f.retry() == RD::Reapply);

    // The budget came back with it.
    establish(true);
    exhaust_budget();

    // retire() drops the application: nothing to suppress against, and the next one starts fresh.
    f.ledger.retire();
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);
    establish(true);
    exhaust_budget();
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a genuinely dispatched claim that "
          "later resolves to a real backend refusal leaves the outstanding-wedge set - the "
          "\"still-claimed\" requirement (rung 9c PR-5e, #4221) - and the next retry is a "
          "Reapply even BEFORE the next drain (#5459)",
          "[spark][ack]") {
    // Scope note (PR #4529 review finding): this test drives the refusal to
    // completion, THEN reads - a settled-ordering check, not a concurrent one.
    // It proves the eligibility transition happens correctly once observed, but
    // a `drain_locked()` call issued WHILE the transition is still in flight is
    // never raced here. See the genuinely concurrent test below
    // ("receipt_status_wedge_aware(): a real concurrent poller...") for that
    // property - a real background reader racing the actual production
    // completion path, not this test's own sequential ordering.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    // The backend call is genuinely running (dispatch reached Dispatched well before
    // the deadline - hang_next_arm blocks INSIDE arm(), which only runs after
    // io_executor_.submit() already succeeded) - this is the SETTLED case, not the
    // Dispatching-window race.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    REQUIRE(rt->receipt_wedge_k_eligible(receipt)); // genuinely outstanding right now

    GuardianArmAckLedger ledger;
    ledger.begin_delta_application(1, std::string(64, '2'), 1, {"r1"});
    ledger.add_pending("r1", receipt);
    CHECK(ledger.drain_locked(*rt, 10) == 1);
    CHECK(ledger.failed_receipt_count_for_test() == 1); // retained - genuinely eligible right now

    // The backend call NOW resolves for real, as a genuine refusal (not a success,
    // not a hang) - on_arm_complete()'s !armed_live branch stages BackendRefused,
    // but publish_arm_verdicts_locked() skips overwriting an already-resolved
    // claim's outcome/end (the sticky-Wedged contract) - `end` stays
    // WaiterTimedOutDispatched forever, but the claim is POPPED from its key's FIFO.
    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt->claim_queue_depth_for_test(spark_key(file_spec("/a"))) == 0; },
        std::chrono::seconds(10)));
    CHECK(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged); // still sticky
    CHECK_FALSE(rt->receipt_wedge_k_eligible(receipt)); // no longer still-claimed

    // #5459: the ledger still holds the entry (no drain has run since the pop), but
    // decide_retry() re-reads the runtime LIVE - the exact-FIFO-front check fails for the
    // popped claim, so the retry is a Reapply (the rule must be re-armed) rather than a
    // Suppress on the stale map. No drain has run in between.
    REQUIRE(ledger.failed_receipt_count_for_test() == 1);
    CHECK(ledger.decide_retry(1, std::string(64, '2'), false, *rt) ==
          GuardianArmAckLedger::RetryDecision::Reapply);

    std::size_t failed_out2 = 0;
    CHECK(ledger.drain_locked(*rt, 10, &failed_out2) == 0); // nothing new in `pending`
    CHECK(failed_out2 == 0);
    // Pruned from the outstanding-wedge set, but resolved_failed itself is untouched
    // (still a genuine, counted failure): the retry stays a Reapply and nothing
    // acknowledges.
    CHECK(ledger.failed_receipt_count_for_test() == 0);
    CHECK(ledger.decide_retry(1, std::string(64, '2'), false, *rt) ==
          GuardianArmAckLedger::RetryDecision::Reapply);
    {
        const auto s = ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
    }
    CHECK_FALSE(ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::can_advance(): latch_failure() blocks unconditionally, and "
          "forces decide_retry() to Reapply even with an otherwise outstanding wedge "
          "(governance Gate 3 quality-engineer finding; #5459 removed the K setup)",
          "[spark][ack]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Suppress); // the otherwise fully-suppressible failure set

    // Latch an unrelated application-level failure (e.g. a full_sync KV sweep failure
    // apply_rules() itself would have hit) on this SAME application. It blocks
    // acknowledgement (as everything here does) and it overrides suppression: the latched
    // failure is a real re-apply owed, not an arm that is merely still in flight.
    f.ledger.latch_failure();
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);

    // Draining again (still genuinely wedged) must not clear the latch or change the verdict.
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0); // nothing new in `pending`
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);
}

TEST_CASE("GuardianArmAckLedger::can_advance(): a wedge that settles to a real refusal "
          "AFTER the drain is never acknowledged, and its next retry is a Reapply - there "
          "is no drain-time acknowledgement to linearize on (#5459 option D)",
          "[spark][ack][5459]") {
    // Before #5459 the K-waiver acknowledged on the drain-time read: a completion landing
    // after the drain but before can_advance() could not revoke that tick's decision, so a
    // generation could be persisted over a rule that then failed (the drain-to-persist gap).
    // With the waiver deleted nothing is acknowledged off a wedge at all, so this ordering
    // can no longer publish a false advancement.
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    for (int i = 0; i < 3; ++i) {
        f.open_app();
        f.ledger.add_pending("r1", accept(*f.rt, "r1", "/a")); // Reobserved: same underlying claim
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
        CHECK_FALSE(f.ledger.can_advance());
    }
    REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.retry() == RD::Suppress);

    // The claim settles to a real refusal - AFTER the drain read it as outstanding.
    f.late_failure("/a");
    CHECK(f.rt->receipt_status(w) == RT::ReceiptStatus::Wedged); // sticky
    CHECK_FALSE(f.ledger.can_advance());                         // no acknowledgement, at any point
    CHECK(f.retry() == RD::Reapply); // the exact-FIFO-front check fails: re-arm, before any drain

    // A SUBSEQUENT drain (the next heartbeat tick) prunes the settled entry; still held, still Reapply.
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0); // nothing new in `pending`
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);
}

TEST_CASE("GuardianSparkRuntime::receipt_status_wedge_aware(): a real concurrent "
          "poller racing the actual production completion path never observes an "
          "inconsistent (status, wedge_eligible) pair (rung 9c PR-5e, #4221, PR "
          "#4529 review finding, round 3 - fixed per happy-path/unhappy-path/"
          "consistency-auditor convergent Gate 4 findings)",
          "[spark][ack]") {
    // Unlike the sequential test above, this races a REAL background reader
    // against the REAL production completion path (a genuine backend refusal
    // resolving on its own detached worker) - no test hook stands in for the
    // race, so this exercises actual concurrency, not settled-then-read
    // ordering. The poller starts BEFORE expire_overdue_claims(): `end` is
    // sticky and unique - once Wedged, `status` never changes again for this
    // receipt, so a poller started AFTER the Pending->Wedged transition can
    // only ever race `wedge_eligible`'s own later true->false narrowing,
    // never the transition a split two-call accessor would actually
    // mishandle. Starting earlier makes BOTH sub-fields of the pair
    // genuinely in flight together at least once: (1) `status` observed
    // Pending, then later Wedged, NEVER the reverse for the same receipt;
    // (2) once a poll observes `status == Wedged && !wedge_eligible`
    // (settled to a genuine refusal, no longer still-claimed) HAVING
    // PREVIOUSLY observed it eligible, no LATER poll ever observes
    // `wedge_eligible == true` again for the same receipt - eligibility only
    // ever narrows for one episode, it cannot un-settle.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    b->hang_next_arm.store(true);
    auto rt = make_rt(r, b, GuardianSparkRuntime::Config{.backend_op_deadline =
                                                         std::chrono::milliseconds(50)});

    auto receipt = accept(*rt, "r1");
    REQUIRE(b->wait_entered_hang(std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    std::atomic<bool> stop{false};
    std::atomic<int> poll_count{0};
    std::atomic<bool> saw_pending_after_wedged{false};
    std::atomic<bool> saw_eligible_after_settled_ineligible{false};
    // #5459: this scenario (a hung arm that later REFUSES) never owes a compensating
    // teardown, and eligible/compensation_pending are mutually exclusive in any single read.
    std::atomic<bool> saw_compensation_pending{false};
    std::atomic<bool> saw_both_wedge_flags{false};
    // consistency-auditor/happy-path/unhappy-path (round 3, converging): the
    // round-2 versions of these two flags proved only "Wedged was sampled at
    // least once" / "settled-ineligible was sampled at least once" - true even
    // for a poller starting AFTER the transition it claims to have raced. Each
    // now requires having observed the PRE-transition state first, so the flag
    // is genuine proof the straddle itself was sampled, not just the after-state.
    std::atomic<bool> observed_pending_then_wedged{false};
    std::atomic<bool> observed_eligible_then_settled_ineligible{false};
    // Barrier flag for the release below (see its comment): set once the poller has
    // sampled the Wedged-and-still-eligible state at least once.
    std::atomic<bool> poller_saw_eligible_wedged{false};
    std::thread poller{[&] {
        bool ever_pending = false;
        bool ever_wedged = false;
        bool ever_eligible_wedged = false;
        bool ever_settled_ineligible = false;
        while (!stop.load(std::memory_order_relaxed)) {
            const auto wa = rt->receipt_status_wedge_aware(receipt);
            poll_count.fetch_add(1, std::memory_order_relaxed);
            if (wa.status == GuardianSparkRuntime::ReceiptStatus::Pending)
                ever_pending = true;
            if (ever_wedged && wa.status == GuardianSparkRuntime::ReceiptStatus::Pending)
                saw_pending_after_wedged.store(true, std::memory_order_relaxed);
            if (wa.status == GuardianSparkRuntime::ReceiptStatus::Wedged) {
                if (!ever_wedged && ever_pending)
                    observed_pending_then_wedged.store(true, std::memory_order_relaxed);
                ever_wedged = true;
            }
            if (wa.status == GuardianSparkRuntime::ReceiptStatus::Wedged && wa.wedge_eligible) {
                ever_eligible_wedged = true;
                poller_saw_eligible_wedged.store(true, std::memory_order_relaxed);
            }
            if (wa.compensation_pending)
                saw_compensation_pending.store(true, std::memory_order_relaxed);
            if (wa.compensation_pending && wa.wedge_eligible)
                saw_both_wedge_flags.store(true, std::memory_order_relaxed);
            if (ever_settled_ineligible && wa.wedge_eligible)
                saw_eligible_after_settled_ineligible.store(true, std::memory_order_relaxed);
            if (wa.status == GuardianSparkRuntime::ReceiptStatus::Wedged && !wa.wedge_eligible) {
                if (!ever_settled_ineligible && ever_eligible_wedged)
                    observed_eligible_then_settled_ineligible.store(true, std::memory_order_relaxed);
                ever_settled_ineligible = true;
            }
        }
    }};
    // cpp-safety/security-guardian/cpp-expert (round 2, all three independently):
    // a REQUIRE between `poller`'s construction and its join can throw and unwind
    // past a still-joinable std::thread, which calls std::terminate() rather than
    // failing this one test - the exact hazard class this file's sibling
    // (test_guardian_engine_spark_reconcile.cpp) already guards against via a
    // local RAII type, and the shared, promoted fix for it here:
    // yuzu::test::ScopeExit (test_helpers.hpp, already included transitively).
    // Declared immediately after `poller` so it destructs FIRST on any unwind
    // path (reverse declaration order) - sets `stop` before joining, since the
    // poll loop only exits on that flag (joining first would deadlock the
    // unwind). consistency-auditor (round 3): also releases the backend's own
    // hung arm-worker BEFORE stopping/joining the poller - every other
    // hang-then-check test in this file does this via a local Cleanup guard
    // (e.g. this file's own wedge tests above); the round-2 version of
    // this guard omitted it, so a REQUIRE failure between wait_entered_hang()
    // and the explicit release_hang() below would leak FakeBackend's own
    // parked arm-worker thread for the process lifetime - exactly the defect
    // class this file's G2R2-linearization-test-no-cleanup finding already
    // fixed once elsewhere. release_hang() is idempotent (a plain bool flag),
    // so calling it again on the normal path below is safe.
    yuzu::test::ScopeExit poller_guard{[&] {
        b->release_hang();
        stop.store(true, std::memory_order_relaxed);
        if (poller.joinable())
            poller.join();
    }};
    // Barrier: block until the poller has genuinely started and sampled the
    // still-Pending state at least once before advancing the claim to Wedged -
    // without this, thread-creation scheduling latency alone can let
    // expire_overdue_claims() below run before the poller's very first
    // iteration, silently skipping the Pending->Wedged straddle entirely
    // (reproduced empirically: observed_pending_then_wedged read false on a
    // lightly-loaded run with no code defect involved).
    REQUIRE(yuzu::test::spin_until([&] { return poll_count.load(std::memory_order_relaxed) > 0; },
                                   std::chrono::seconds(10)));

    REQUIRE(rt->expire_overdue_claims() == 1);
    REQUIRE(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged);
    REQUIRE(rt->receipt_wedge_k_eligible(receipt));

    // Second barrier (#4661): the eligible->settled-ineligible straddle can only be
    // sampled if the poller observes the Wedged-and-eligible state BEFORE the release
    // below settles it. Under CPU contention the poller can go unscheduled for the
    // whole expire -> release window, so the settled-ineligible state is the only one
    // it ever sees and the straddle flag stays false with no code defect involved
    // (the final spin_until then times out: it waits on a flag that can no longer be
    // set). Waiting on this latched flag instead of sampling the transient state is
    // the same idiom as the poll_count barrier above. Eligibility cannot narrow before
    // the release (the claim stays parked and FIFO-front), so this waits for a state
    // the test already asserts above; it does not weaken any check.
    REQUIRE(yuzu::test::spin_until(
        [&] { return poller_saw_eligible_wedged.load(std::memory_order_relaxed); },
        std::chrono::seconds(10)));

    // The real completion, racing the poller above on its own detached worker -
    // not test-hook-gated.
    b->fail_arm.store(true);
    b->release_hang();
    REQUIRE(yuzu::test::spin_until([&] { return !rt->receipt_wedge_k_eligible(receipt); },
                                   std::chrono::seconds(10)));
    // unhappy-path (round 3): a fixed sleep is not a liveness wait and can
    // starve on a loaded shared CI runner, producing a false BLOCKING red with
    // no production defect behind it - spin on the flag actually needed
    // instead, matching this file's own established idiom.
    REQUIRE(yuzu::test::spin_until(
        [&] { return observed_eligible_then_settled_ineligible.load(std::memory_order_relaxed); },
        std::chrono::seconds(10)));
    stop.store(true, std::memory_order_relaxed);
    poller.join();

    CHECK(poll_count.load(std::memory_order_relaxed) > 0);
    CHECK(observed_pending_then_wedged.load(std::memory_order_relaxed)); // the straddle
        // was genuinely sampled, not just "Wedged was seen at some point"
    CHECK(observed_eligible_then_settled_ineligible.load(std::memory_order_relaxed)); // ditto
    CHECK_FALSE(saw_pending_after_wedged.load(std::memory_order_relaxed));
    CHECK_FALSE(saw_eligible_after_settled_ineligible.load(std::memory_order_relaxed));
    CHECK_FALSE(saw_compensation_pending.load(std::memory_order_relaxed));
    CHECK_FALSE(saw_both_wedge_flags.load(std::memory_order_relaxed));
    CHECK(rt->receipt_status(receipt) == GuardianSparkRuntime::ReceiptStatus::Wedged); // still sticky
    CHECK_FALSE(rt->receipt_wedge_k_eligible(receipt));
}

// ═══════════════════════════════════════════════════════════════════════════
// #5547: a delta push that omits an unresolved rule must not drop its retry
// obligation. begin_delta_application() carries each unresolved per-rule outcome of the
// open application for a rule the delta does not name; begin_full_application() carries
// only the unattributed legacy latch. Every test below asserts the EXACT carried state
// (which set holds which rule, the failed gauge, the counts) and not only can_advance(),
// which alone would stay green for the wrong reason.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): a still-PENDING receipt of an "
          "omitted rule is carried and is later resolved by a drain (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto p = f.pending_sibling("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", p);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::Pending);

    f.open_delta({"r2"}, 5); // names only r2: r1 is omitted
    CHECK(f.ledger.obligation_for_test("r1") == OB::Pending);
    CHECK(f.ledger.pending_count_for_test() == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.failed_gauge() == 0);
    CHECK(f.ledger.applied_count() == 5); // per-push, never carried
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Suppress); // still genuinely in flight: nothing to re-arm
    {
        const auto s = f.ledger.arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 1);
    }

    // Its late success resolves the carried receipt and only then does the generation advance.
    f.commit(p, "/a");
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): a retained eligible wedge of an "
          "omitted rule is carried with its failure count and is still Suppressed (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);

    f.open_delta({"r2"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.ledger.pending_count_for_test() == 0);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance()); // the old application's hold survives the replacement
    CHECK(f.retry() == RD::Suppress);    // counts equal and the wedge is live: suppress, not re-arm
    CHECK_FALSE(f.ledger.can_advance());

    // The hung arm finally succeeds: the carried handle sees the recovery.
    f.b->release_path("/a");
    REQUIRE(
        yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.failed_gauge() == 0);
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): a compensation-pending wedge of an "
          "omitted rule is carried, Suppressed, then becomes a Reapply-forcing failed id (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.start_compensation("/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);

    f.open_delta({"r2"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.counts_consistent());
    CHECK(f.retry() == RD::Suppress);
    CHECK_FALSE(f.ledger.can_advance());

    f.finish_compensation("/a"); // the claim pops; nothing re-armed the rule
    CHECK(f.retry() == RD::Reapply);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    // The recovery scan's Blocking arm moves the entry; it is NOT erased and not uncounted.
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.counts_consistent());
    CHECK(f.retry() == RD::Reapply);
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): a Recovered wedge of an omitted "
          "rule is carried and acknowledged by the next recovery scan (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    f.b->release_path("/a"); // nobody withdrew r1: the late success is adopted
    REQUIRE(
        yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; }, std::chrono::seconds(10)));
    REQUIRE(f.rt->receipt_recovery_status(w) == RT::RecoveryStatus::Recovered);

    f.open_delta({"r2"}); // before any drain has recorded the recovery
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    CHECK(f.failed_gauge() == 1);
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Suppress); // tearing it down would undo the recovery
    CHECK(f.rt->rule_active_for_test("r1") == std::optional<bool>{true});

    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0); // the recovery scan on the carried handle
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.failed_gauge() == 0);
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): an ordinary async failure of an "
          "omitted rule is carried by id, holds the generation and forces Reapply (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto bad = f.failed_sibling("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", bad);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedId);

    f.open_delta({"r2"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.ledger.failed_id_count_for_test() == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0); // the receipt itself is not kept
    CHECK(f.ledger.pending_count_for_test() == 0);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);
    // A repeat delta that still omits it keeps carrying it.
    f.open_delta({"r3"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.failed_gauge() == 1);
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::note_sync_failure(): a synchronous per-rule failure holds the "
          "generation, is carried past an omitting delta, and is outside the failed gauge "
          "(#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    f.open_delta({"r1"});
    f.ledger.note_sync_failure("r1", false);
    CHECK(f.ledger.obligation_for_test("r1") == OB::SyncFailed);
    CHECK(f.ledger.sync_failed_count_for_test() == 1);
    CHECK_FALSE(f.ledger.latched_failure_for_test()); // per-rule, not the application-wide latch
    CHECK_FALSE(f.ledger.can_advance());

    f.open_delta({"r2"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::SyncFailed);
    CHECK(f.ledger.sync_failed_count_for_test() == 1);
    CHECK(f.failed_gauge() == 0); // arm_stats().failed counts accepted-receipt failures only
    CHECK_FALSE(f.ledger.boot_origin_for_test("r1"));
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);

    // A delta that NAMES the rule supersedes the entry.
    f.open_delta({"r1"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::note_sync_failure(): with no current application it is a no-op, "
          "and the boot tag rides with the carried entry (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    f.ledger.note_sync_failure("r1", true); // no application yet
    CHECK(f.ledger.sync_failed_count_for_test() == 0);
    CHECK(f.ledger.boot_origin_count_for_test() == 0);

    f.open_delta({"r1"});
    f.ledger.note_sync_failure("r1", true);
    CHECK(f.ledger.boot_origin_for_test("r1"));
    f.open_delta({"r2"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::SyncFailed);
    CHECK(f.ledger.boot_origin_for_test("r1"));
    CHECK(f.ledger.boot_origin_count_for_test() == 1);
}

TEST_CASE("GuardianArmAckLedger: the application-wide latch is inherited by a replacing delta "
          "as a debt distinct from the new application's own latch (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    f.open_delta({"r1"});
    f.ledger.latch_failure();
    REQUIRE(f.ledger.latched_failure_for_test());

    f.open_delta({"r2"});
    CHECK(f.ledger.inherited_latch_for_test());
    CHECK_FALSE(f.ledger.latched_failure_for_test()); // this application has raised nothing
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);

    f.open_delta({"r3"}); // a second replacement keeps the debt
    CHECK(f.ledger.inherited_latch_for_test());
    CHECK_FALSE(f.ledger.can_advance());

    // A failure raised by THIS application is separate: discharging the inherited debt
    // leaves it in force, and a clean application's discharge opens the gate.
    f.ledger.latch_failure();
    f.ledger.discharge_inherited_latch();
    CHECK_FALSE(f.ledger.inherited_latch_for_test());
    CHECK(f.ledger.latched_failure_for_test());
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Reapply);

    f.open_delta({"r4"}); // the own latch becomes inherited in turn
    CHECK(f.ledger.inherited_latch_for_test());
    f.ledger.discharge_inherited_latch();
    CHECK_FALSE(f.ledger.inherited_latch_for_test());
    CHECK_FALSE(f.ledger.latched_failure_for_test());
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::discharge_inherited_latch(): a no-op with no current "
          "application; never touches per-rule outcomes (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    f.ledger.discharge_inherited_latch(); // must not crash with no application
    CHECK_FALSE(f.ledger.can_advance());

    f.open_delta({"r1"});
    f.ledger.note_sync_failure("r1", false);
    f.ledger.latch_failure();
    f.open_delta({"r2"});
    f.ledger.discharge_inherited_latch();
    CHECK_FALSE(f.ledger.inherited_latch_for_test());
    CHECK(f.ledger.obligation_for_test("r1") == OB::SyncFailed); // untouched
    CHECK_FALSE(f.ledger.can_advance());
}

// ── Drop rules ────────────────────────────────────────────────────────────

namespace {
/// Builds, in one application naming r1..r4, every carried kind: r1 retained wedge,
/// r2 still pending, r3 ordinary failure (failed id), r4 synchronous failure; plus the
/// application-wide latch. Returns the receipts so the runtime objects outlive the test.
struct AllKinds {
    RT::ArmReceipt wedge, pend, bad;
};
AllKinds build_all_kinds(Rig5459& f) {
    AllKinds k;
    k.wedge = f.wedge("r1", "/a");
    k.bad = f.failed_sibling("r3", "/c");
    k.pend = f.pending_sibling("r2", "/b");
    f.open_delta({"r1", "r2", "r3", "r4"}, 4);
    f.ledger.add_pending("r1", k.wedge);
    f.ledger.add_pending("r2", k.pend);
    f.ledger.add_pending("r3", k.bad);
    f.ledger.note_sync_failure("r4", false);
    f.ledger.latch_failure();
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 2); // r1 (wedge) + r3 (failed); r2 stays Pending
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    REQUIRE(f.ledger.obligation_for_test("r2") == OB::Pending);
    REQUIRE(f.ledger.obligation_for_test("r3") == OB::FailedId);
    REQUIRE(f.ledger.obligation_for_test("r4") == OB::SyncFailed);
    return k;
}
} // namespace

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): every kind is carried together, "
          "one source per id, with exact counts (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    const auto keep_alive = build_all_kinds(f);
    (void)keep_alive;
    f.open_delta({"r9"}, 7);
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    CHECK(f.ledger.obligation_for_test("r2") == OB::Pending);
    CHECK(f.ledger.obligation_for_test("r3") == OB::FailedId);
    CHECK(f.ledger.obligation_for_test("r4") == OB::SyncFailed);
    CHECK(f.ledger.pending_count_for_test() == 1);
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.ledger.failed_id_count_for_test() == 1);
    CHECK(f.ledger.sync_failed_count_for_test() == 1);
    CHECK(f.failed_gauge() == 2);
    CHECK(f.counts_consistent());
    CHECK(f.ledger.applied_count() == 7);
    CHECK(f.ledger.inherited_latch_for_test()); // the latch of the old application
    CHECK_FALSE(f.ledger.latched_failure_for_test());
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.ledger.drain_locked(*f.rt, 10) ==
          0); // r2 is still Pending; the carried r1 stays retained
    CHECK(f.counts_consistent());
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): drop rules - a rule the delta "
          "NAMES (enabled or disabled alike) is covered by the new application and not "
          "carried; unnamed rules still are (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    const auto keep_alive = build_all_kinds(f);
    (void)keep_alive;

    // Names r1 (wedge) and r3 (failed id) only. A disabled rule is named in the push but
    // gets no add_pending(): at this seam "named" and "named and disabled" are the same
    // thing, so there is nothing further to distinguish.
    f.open_delta({"r1", "r3"});
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.ledger.obligation_for_test("r3") == OB::None);
    CHECK(f.ledger.obligation_for_test("r2") == OB::Pending);
    CHECK(f.ledger.obligation_for_test("r4") == OB::SyncFailed);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.failed_gauge() == 0);
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance()); // r2, r4 and the inherited latch remain

    // Naming everything drops every per-rule obligation; only the inherited latch is left.
    f.open_delta({"r2", "r4"});
    CHECK(f.ledger.obligation_for_test("r2") == OB::None);
    CHECK(f.ledger.obligation_for_test("r4") == OB::None);
    CHECK(f.ledger.pending_count_for_test() == 0);
    CHECK(f.ledger.sync_failed_count_for_test() == 0);
    CHECK(f.ledger.inherited_latch_for_test());
    CHECK_FALSE(f.ledger.can_advance());
    f.ledger.discharge_inherited_latch();
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): a disabled rule that is named but "
          "never add_pending()ed leaves no obligation behind (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto bad = f.failed_sibling("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", bad);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE_FALSE(f.ledger.can_advance());
    f.open_delta({"r1"}); // re-pushed, now disabled: reconcile adds nothing for it
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_full_application(): carries no per-rule obligation, "
          "only the inherited latch (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    const auto keep_alive = build_all_kinds(f);
    (void)keep_alive;
    f.open_full(3);
    for (const char* id : {"r1", "r2", "r3", "r4"})
        CHECK(f.ledger.obligation_for_test(id) == OB::None);
    CHECK(f.ledger.pending_count_for_test() == 0);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.ledger.sync_failed_count_for_test() == 0);
    CHECK(f.ledger.boot_origin_count_for_test() == 0);
    CHECK(f.failed_gauge() == 0);
    CHECK(f.ledger.applied_count() == 3);
    CHECK(f.ledger.inherited_latch_for_test()); // the one thing a full sync carries
    CHECK_FALSE(f.ledger.latched_failure_for_test());
    CHECK_FALSE(f.ledger.can_advance());  // until the full sync completes cleanly
    CHECK(f.retry_full() == RD::Reapply); // full_sync identity matches; the debt forces it
    f.ledger.discharge_inherited_latch();
    CHECK(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::begin_full_application(): a wedge omitted by a full sync is not "
          "carried - the full sync detaches it (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE_FALSE(f.ledger.can_advance());
    f.open_full();
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.failed_gauge() == 0);
    CHECK(f.ledger.can_advance()); // no latch was set, so nothing is inherited
}

TEST_CASE("GuardianArmAckLedger: a recovery drops the carried obligation and its boot tag; "
          "retire() drops everything and nothing is inherited afterwards (#5547)",
          "[spark][ack][5547]") {
    SECTION("recovery") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_delta({"r1"});
        f.ledger.add_pending("r1", w, /*boot_origin=*/true);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        f.open_delta({"r2"});
        REQUIRE(f.ledger.boot_origin_for_test("r1"));
        f.b->release_path("/a");
        REQUIRE(yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; },
                                       std::chrono::seconds(10)));
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.obligation_for_test("r1") == OB::None);
        CHECK_FALSE(f.ledger.boot_origin_for_test("r1")); // tag subset of the live obligations
        CHECK(f.ledger.boot_origin_count_for_test() == 0);
        CHECK(f.failed_gauge() == 0);
        CHECK(f.ledger.can_advance());
    }
    SECTION("retire") {
        Rig5459 f;
        const auto keep_alive = build_all_kinds(f);
        (void)keep_alive;
        f.ledger.retire();
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.ledger.sync_failed_count_for_test() == 0);
        CHECK(f.ledger.obligation_for_test("r1") == OB::None);
        CHECK_FALSE(f.ledger.can_advance());
        f.open_delta({"r9"}); // nothing is inherited from a retired application
        CHECK_FALSE(f.ledger.inherited_latch_for_test());
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.pending_count_for_test() == 0);
        CHECK(f.ledger.can_advance());
    }
}

// ── decide_retry arithmetic ───────────────────────────────────────────────

TEST_CASE("GuardianArmAckLedger::decide_retry(): a carried failed id or sync failure beside a "
          "live wedge forces Reapply instead of letting the wedge Suppress (#5547)",
          "[spark][ack][5547]") {
    SECTION("sync failure beside a retained wedge (counts alone are equal)") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_delta({"r1", "r2"});
        f.ledger.add_pending("r1", w);
        f.ledger.note_sync_failure("r2", false);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.failed_gauge() == f.ledger.failed_receipt_count_for_test()); // 1 == 1
        CHECK(f.retry() == RD::Reapply);
        f.open_delta({"r3"});
        CHECK(f.retry() == RD::Reapply);                      // and again after the carry
        CHECK(f.ledger.wedge_suppress_count_for_test() == 0); // the budget was never spent
    }
    SECTION("failed id beside a retained wedge") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        auto bad = f.failed_sibling("r2", "/b");
        f.open_delta({"r1", "r2"});
        f.ledger.add_pending("r1", w);
        f.ledger.add_pending("r2", bad);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 2);
        f.open_delta({"r3"});
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        CHECK(f.ledger.obligation_for_test("r2") == OB::FailedId);
        CHECK(f.retry() == RD::Reapply);
        CHECK(f.ledger.wedge_suppress_count_for_test() == 0);
    }
    SECTION("inherited latch beside a retained wedge") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_delta({"r1"});
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.retry() == RD::Suppress);
        f.ledger.latch_failure();
        f.open_delta({"r2"});
        CHECK(f.ledger.inherited_latch_for_test());
        CHECK(f.retry() == RD::Reapply); // would be Suppress without the inherited-latch test
    }
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): the suppress budget restarts at "
          "zero on replacement (AC-11 (4)) (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
        REQUIRE(f.retry() == RD::Suppress);
    REQUIRE(f.retry() == RD::Reapply);
    REQUIRE(f.ledger.wedge_suppress_count_for_test() == kWedgeSuppressMaxDecisions);

    f.open_delta({"r2"}); // carries the still-hung wedge
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    CHECK(f.ledger.wedge_suppress_count_for_test() == 0);
    for (std::size_t i = 0; i < kWedgeSuppressMaxDecisions; ++i)
        CHECK(f.retry() == RD::Suppress); // a full fresh budget
    CHECK(f.retry() == RD::Reapply);
}

// ── Build before replace ──────────────────────────────────────────────────

TEST_CASE("GuardianArmAckLedger: a throw while building a replacement leaves the open "
          "application, every obligation and the suppress budget untouched (#5547)",
          "[spark][ack][5547]") {
    SECTION("every kind of obligation, at each fault site, delta and full") {
        Rig5459 f;
        const auto keep_alive = build_all_kinds(f);
        (void)keep_alive;
        f.ledger.note_sync_failure("r4", true); // boot-tagged
        const auto before = f.snapshot();
        REQUIRE(f.ledger.boot_origin_count_for_test() == 1);

        for (const auto site : {BFS::MidCarry, BFS::BeforePublish}) {
            f.ledger.set_begin_fault_hook_for_test([site](BFS reached) {
                if (reached == site)
                    throw std::runtime_error("injected");
            });
            CHECK_THROWS_AS(f.ledger.begin_delta_application(2, std::string(64, 'b'), 9, {"r9"}),
                            std::runtime_error);
            CHECK(f.snapshot() == before);
            CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
            CHECK(f.ledger.obligation_for_test("r2") == OB::Pending);
            CHECK(f.ledger.obligation_for_test("r3") == OB::FailedId);
            CHECK(f.ledger.obligation_for_test("r4") == OB::SyncFailed);
            CHECK(f.ledger.latched_failure_for_test()); // still the OLD application's own latch
            CHECK_FALSE(f.ledger.inherited_latch_for_test());
        }
        // The full entry point has no carry loop, so only BeforePublish applies to it.
        f.ledger.set_begin_fault_hook_for_test([](BFS reached) {
            if (reached == BFS::BeforePublish)
                throw std::runtime_error("injected");
        });
        CHECK_THROWS_AS(f.ledger.begin_full_application(2, std::string(64, 'b'), 9),
                        std::runtime_error);
        CHECK(f.snapshot() == before);

        // With the fault removed the same call succeeds and carries.
        f.ledger.set_begin_fault_hook_for_test({});
        f.ledger.begin_delta_application(2, std::string(64, 'b'), 9, {"r9"});
        CHECK(f.ledger.pending_generation() == 2);
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        CHECK(f.ledger.obligation_for_test("r4") == OB::SyncFailed);
        CHECK(f.ledger.boot_origin_for_test("r4"));
    }
    SECTION("the identity and the remaining suppress budget survive") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_delta({"r1"});
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        for (int i = 0; i < 3; ++i)
            REQUIRE(f.retry() == RD::Suppress);
        REQUIRE(f.ledger.wedge_suppress_count_for_test() == 3);

        f.ledger.set_begin_fault_hook_for_test([](BFS) { throw std::runtime_error("injected"); });
        CHECK_THROWS_AS(f.ledger.begin_delta_application(2, std::string(64, 'b'), 1, {"r2"}),
                        std::runtime_error);
        CHECK(f.ledger.pending_generation() == 1);
        CHECK(f.ledger.wedge_suppress_count_for_test() == 3);
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        f.ledger.set_begin_fault_hook_for_test({});
        // Exactly the remaining seven Suppress decisions are left, then the valve opens.
        for (std::size_t i = 3; i < kWedgeSuppressMaxDecisions; ++i)
            CHECK(f.retry() == RD::Suppress);
        CHECK(f.retry() == RD::Reapply);
    }
}

// ── Transactional drain ───────────────────────────────────────────────────

TEST_CASE("GuardianArmAckLedger::drain_locked(): a throw after a receipt's accounting leaves it "
          "in `pending`, and the re-drain does not count it a second time (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto ra = f.failed_sibling("r1", "/a");
    auto rb = f.failed_sibling("r2", "/b");
    f.open_delta({"r1", "r2"}, 2);
    f.ledger.add_pending("r1", ra);
    f.ledger.add_pending("r2", rb);
    f.ledger.set_drain_fault_hook_for_test([](DFS site, std::string_view id) {
        if (site == DFS::AfterAccounting && id == "r1")
            throw std::runtime_error("injected");
    });

    std::size_t failed_out = 0;
    bool boot_failed = false;
    CHECK_THROWS_AS(f.ledger.drain_locked(*f.rt, 10, &failed_out, &boot_failed),
                    std::runtime_error);
    // r1's accounting committed before the throw and is visible to the caller...
    CHECK(failed_out == 1);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.ledger.failed_id_count_for_test() == 1);
    CHECK_FALSE(boot_failed);
    // ...but the receipt was not erased, and r2 was never reached.
    CHECK(f.ledger.pending_count_for_test() == 2);

    f.ledger.set_drain_fault_hook_for_test({});
    CHECK(f.ledger.drain_locked(*f.rt, 10, &failed_out, &boot_failed) == 2);
    CHECK(failed_out == 2);       // r1 NOT counted again
    CHECK(f.failed_gauge() == 2); // resolved_failed matches the two ids
    CHECK(f.ledger.failed_id_count_for_test() == 2);
    CHECK(f.ledger.pending_count_for_test() == 0);
    CHECK(f.counts_consistent());
    CHECK(f.ledger.resolved_statuses_for_test().size() == 2); // one diagnostic per distinct failure
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a boot-origin failure committed before a "
          "sibling's throw is still reported through the out-param (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto ra = f.failed_sibling("r1", "/a");
    auto rb = f.failed_sibling("r2", "/b");
    f.open_delta({"r1", "r2"}, 2);
    f.ledger.add_pending("r1", ra, /*boot_origin=*/true);
    f.ledger.add_pending("r2", rb, /*boot_origin=*/false);
    f.ledger.set_drain_fault_hook_for_test([](DFS site, std::string_view id) {
        if (site == DFS::AfterAccounting && id == "r2")
            throw std::runtime_error("injected");
    });
    std::size_t failed_out = 0;
    bool boot_failed = false;
    CHECK_THROWS_AS(f.ledger.drain_locked(*f.rt, 10, &failed_out, &boot_failed),
                    std::runtime_error);
    CHECK(boot_failed); // r1 is no longer pending: this is the only chance to learn of it
    CHECK(failed_out == 2);
    CHECK(f.failed_gauge() == 2);
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.ledger.boot_origin_for_test("r1"));
    CHECK_FALSE(f.ledger.boot_origin_for_test("r2"));

    // The re-drain neither double-counts nor loses the tag.
    f.ledger.set_drain_fault_hook_for_test({});
    bool boot_again = false;
    CHECK(f.ledger.drain_locked(*f.rt, 10, &failed_out, &boot_again) == 1);
    CHECK_FALSE(boot_again); // r2 is not boot-origin; r1 was already reported
    CHECK(failed_out == 2);
    CHECK(f.failed_gauge() == 2);
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): the boot out-param follows the tag only, and a "
          "committed boot rule drops its tag (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto bad = f.failed_sibling("r1", "/a");
    auto ok = f.committed_sibling("r2", "/b");
    f.open_delta({"r1", "r2"}, 2);
    f.ledger.add_pending("r1", bad, false);
    f.ledger.add_pending("r2", ok, true);
    REQUIRE(f.ledger.boot_origin_for_test("r2"));
    bool boot_failed = false;
    CHECK(f.ledger.drain_locked(*f.rt, 10, nullptr, &boot_failed) == 2);
    CHECK_FALSE(boot_failed);                         // the only failure is not boot-origin
    CHECK_FALSE(f.ledger.boot_origin_for_test("r2")); // committed: no longer an obligation
    CHECK(f.ledger.boot_origin_count_for_test() == 0);
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): the recovery scan's Blocking arm inserts into "
          "failed_ids BEFORE erasing from failed_receipts, so a throwing insert loses nothing "
          "(#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    f.late_failure("/a"); // popped without adoption: the entry now reads Blocking

    f.ledger.set_drain_fault_hook_for_test([](DFS site, std::string_view id) {
        if (site == DFS::BeforeBlockingInsert && id == "r1")
            throw std::runtime_error("injected");
    });
    CHECK_THROWS_AS(f.ledger.drain_locked(*f.rt, 10), std::runtime_error);
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt); // not lost
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance());

    f.ledger.set_drain_fault_hook_for_test({});
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.failed_gauge() == 1); // moved, not recounted and not dropped
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance());
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a Wedged receipt that is neither wedge-eligible "
          "nor compensation-pending (popped before its first drain) is a counted failed id, "
          "not retained (#5547; the AC-15 shape stays as documented)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.start_compensation("/a");
    f.finish_compensation("/a"); // popped, nothing adopted it, before the ledger ever drained it
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w);
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.ledger.failed_receipt_count_for_test() == 0);
    CHECK(f.failed_gauge() == 1);
    CHECK(f.counts_consistent());
    f.open_delta(
        {"r2"}); // carried like any ordinary failure: repaired by a full sync or a naming push
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.retry() == RD::Reapply);
    f.open_full();
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
}

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): an id left in two sets by a throwing "
          "drain is carried from exactly one, by a stated priority (#5547)",
          "[spark][ack][5547]") {
    SECTION("failed id over pending") {
        Rig5459 f;
        auto bad = f.failed_sibling("r1", "/a");
        auto other = f.failed_sibling("r2", "/b");
        f.open_delta({"r1", "r2"});
        f.ledger.add_pending("r1", bad);
        f.ledger.add_pending("r2", other);
        f.ledger.set_drain_fault_hook_for_test([](DFS site, std::string_view id) {
            if (site == DFS::AfterAccounting && id == "r1")
                throw std::runtime_error("injected");
        });
        CHECK_THROWS_AS(f.ledger.drain_locked(*f.rt, 10), std::runtime_error);
        REQUIRE(f.ledger.pending_count_for_test() == 2); // r1 is in failed_ids AND pending

        f.open_delta({"r9"});
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.ledger.pending_count_for_test() == 1); // r2 only
        CHECK(f.ledger.obligation_for_test("r2") == OB::Pending);
        CHECK(f.failed_gauge() == 1);
        CHECK(f.counts_consistent());
    }
    SECTION("retained wedge over pending") {
        Rig5459 f;
        auto w = f.wedge("r1", "/a");
        f.open_delta({"r1"});
        f.ledger.add_pending("r1", w);
        f.ledger.set_drain_fault_hook_for_test([](DFS site, std::string_view id) {
            if (site == DFS::AfterAccounting && id == "r1")
                throw std::runtime_error("injected");
        });
        CHECK_THROWS_AS(f.ledger.drain_locked(*f.rt, 10), std::runtime_error);
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);

        f.open_delta({"r9"});
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        CHECK(f.ledger.pending_count_for_test() == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK(f.failed_gauge() == 1);
        CHECK(f.counts_consistent());
        CHECK(f.retry() == RD::Suppress);
    }
}

// ── boot_claims: boot provenance across re-observation ────────────────────

TEST_CASE("GuardianArmAckLedger::add_pending(): a named re-observation of the SAME boot claim "
          "keeps its boot tag, so its later failure is reported as boot-origin (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto p = f.pending_sibling("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", p, /*boot_origin=*/true);
    REQUIRE(f.ledger.boot_origin_for_test("r1"));

    f.open_delta({"r1"}); // names r1: the obligation is dropped, the claim identity is not
    CHECK(f.ledger.obligation_for_test("r1") == OB::None);
    CHECK(f.ledger.boot_origin_count_for_test() == 0);
    CHECK(f.ledger.boot_claim_count_for_test() == 1);
    auto again = accept(*f.rt, "r1", "/a");
    REQUIRE(again.claim == p.claim); // PR-A: an identical pending arm re-observes the same claim
    f.ledger.add_pending("r1", again, /*boot_origin=*/false);
    CHECK(f.ledger.boot_origin_for_test("r1"));
    CHECK(f.ledger.obligation_for_test("r1") == OB::Pending);

    f.b->fail_arm.store(true);
    f.b->release_path("/a");
    REQUIRE(yuzu::test::spin_until([&] { return f.rt->is_terminal(p); }, std::chrono::seconds(10)));
    bool boot_failed = false;
    CHECK(f.ledger.drain_locked(*f.rt, 10, nullptr, &boot_failed) == 1);
    CHECK(boot_failed);
    CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
    CHECK(f.ledger.boot_origin_for_test("r1"));
}

TEST_CASE("GuardianArmAckLedger::add_pending(): a genuinely NEW attempt for a boot rule is not "
          "tagged merely because the rule id matches, and its stale claim entry is dropped "
          "(#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    f.open_delta({"r1"});
    f.ledger.add_pending("r1", w, /*boot_origin=*/true);
    REQUIRE(f.ledger.boot_claim_count_for_test() == 1);
    f.late_failure("/a"); // the boot claim pops; the next arm is a different claim

    f.open_delta({"r1"});
    auto fresh = f.hang("r1", "/a");
    REQUIRE_FALSE(fresh.claim == w.claim);
    f.ledger.add_pending("r1", fresh, /*boot_origin=*/false);
    CHECK_FALSE(f.ledger.boot_origin_for_test("r1"));
    CHECK(f.ledger.boot_origin_count_for_test() == 0);
    CHECK(f.ledger.boot_claim_count_for_test() == 0); // pruned
    CHECK(f.ledger.obligation_for_test("r1") == OB::Pending);
}

TEST_CASE("GuardianArmAckLedger: boot tags ride with carried obligations; boot_claims is copied "
          "by BOTH entry points as identity only (#5547)",
          "[spark][ack][5547]") {
    Rig5459 f;
    auto w = f.wedge("r1", "/a");
    auto bad = f.failed_sibling("r2", "/b");
    f.open_delta({"r1", "r2"});
    f.ledger.add_pending("r1", w, true);
    f.ledger.add_pending("r2", bad, false);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 2);

    f.open_delta({"r3"}); // omits both
    CHECK(f.ledger.boot_origin_for_test("r1"));
    CHECK_FALSE(f.ledger.boot_origin_for_test("r2"));
    CHECK(f.ledger.boot_origin_count_for_test() == 1);
    CHECK(f.ledger.boot_claim_count_for_test() == 1);

    f.open_delta({"r1"}); // names the boot rule: tag dropped with the obligation, identity kept
    CHECK(f.ledger.boot_origin_count_for_test() == 0);
    CHECK(f.ledger.boot_claim_count_for_test() == 1);
    CHECK(f.ledger.obligation_for_test("r2") == OB::FailedId);

    f.open_full(); // a full sync carries no obligation and no tag, but keeps the identity
    CHECK(f.ledger.boot_origin_count_for_test() == 0);
    CHECK(f.ledger.obligation_for_test("r2") == OB::None);
    CHECK(f.ledger.boot_claim_count_for_test() == 1);

    f.ledger.retire();
    f.open_delta({"r1"});
    CHECK(f.ledger.boot_claim_count_for_test() == 0); // retire() drops everything
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a Withdrawn or a Stopped receipt is an ordinary "
          "failure kept in failed_ids, its receipt discarded (#5547)",
          "[spark][ack][5547]") {
    // Both statuses share the ordinary-failure arm of drain_locked() with Failed: only the rule id
    // is kept, in failed_ids. Mutation: either status removed from that case label (the receipt is
    // dropped from pending without being counted: drain_locked() still returns 1, failed_ids stays
    // empty and resolved_failed stays 0).
    {
        Rig5459 f;
        f.open_delta({"r1"});
        auto p = f.pending_sibling("r1", "/a");
        f.ledger.add_pending("r1", p);
        f.rt->detach_rule("r1"); // the rule is detached while its arm is in flight
        REQUIRE(f.rt->receipt_status(p) == RT::ReceiptStatus::Withdrawn);
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.pending_count_for_test() == 0);
        CHECK_FALSE(f.ledger.can_advance());
    }
    {
        Rig5459 f;
        f.open_delta({"r1"});
        auto p = f.pending_sibling("r1", "/a");
        f.ledger.add_pending("r1", p);
        f.rt->begin_stop(); // the runtime stops while the arm is in flight
        f.b->release_path("/a");
        REQUIRE(yuzu::test::spin_until([&] { return f.rt->is_terminal(p); }, std::chrono::seconds(10)));
        REQUIRE(f.rt->receipt_status(p) == RT::ReceiptStatus::Stopped);
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedId);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.pending_count_for_test() == 0);
        CHECK_FALSE(f.ledger.can_advance());
    }
}

// ── #5550: a late outcome landed at an exact instant ──────────────────────────────────────
//
// Three deterministic landings (no thread, no race): inside begin_delta_application()'s carry,
// inside a drain, and between two receipt reads. The third needs the runtime's one-shot
// receipt-read test seam (GuardianSparkRuntime::set_receipt_read_hook_for_test()).

namespace {

/// Which late outcome a hook lands for the wedged r1 on "/a".
enum class Landing { AdoptedSuccess, LateFailure, CompensationFinishes };

/// Lands `kind` and waits (liveness bound only) until the runtime shows it. Runs inside a test
/// hook on the case thread: no Catch2 macro, never throws. Success: nobody withdrew r1, so the
/// late success is ADOPTED (rule_count() 1). Failure: the arm refuses and the claim is popped
/// with nothing adopted. Compensation: the parked compensating disarm finishes and pops the
/// claim (callers run Rig5459::start_compensation() first, on the case thread).
bool land_late_outcome(Rig5459& f, Landing kind) {
    const auto popped = [&] {
        return f.rt->claim_queue_depth_for_test(Rig5459::key_of("/a")) == 0;
    };
    switch (kind) {
    case Landing::AdoptedSuccess:
        f.b->release_path("/a");
        return yuzu::test::spin_until([&] { return f.rt->rule_count() == 1; },
                                      std::chrono::seconds(10));
    case Landing::LateFailure: {
        f.b->fail_arm.store(true);
        f.b->release_path("/a");
        const bool ok = yuzu::test::spin_until(popped, std::chrono::seconds(10));
        f.b->fail_arm.store(false);
        return ok;
    }
    case Landing::CompensationFinishes:
        f.b->release_disarm();
        return yuzu::test::spin_until(popped, std::chrono::seconds(10));
    }
    return false;
}

const char* site_name(int site) {
    switch (site) {
    case static_cast<int>(RT::ReceiptReadSite::RecoveryStatus):
        return "RecoveryStatus";
    case static_cast<int>(RT::ReceiptReadSite::Recovered):
        return "Recovered";
    case static_cast<int>(RT::ReceiptReadSite::Status):
        return "Status";
    case static_cast<int>(RT::ReceiptReadSite::StatusWedgeAware):
        return "StatusWedgeAware";
    default:
        return "none";
    }
}

/// State a receipt-read hook writes. Declare it BEFORE the rig so it outlives every callback
/// (the hook is stored in the runtime, which the rig owns).
struct SeamProbe {
    std::atomic<bool> fired{false};
    std::atomic<bool> landed_ok{false};
    std::atomic<int> site{-1};
};

/// Arms the one-shot receipt-read hook: on the first hooked accessor exit it records the site,
/// lands `kind` and waits for the landing. ARM LAST (the very line before the operation): any
/// hooked accessor the test itself calls after this consumes the hook early, and
/// Rig5459::wedge() calls receipt_status().
void arm_landing(Rig5459& f, SeamProbe& probe, Landing kind) {
    f.rt->set_receipt_read_hook_for_test([&f, &probe, kind](RT::ReceiptReadSite s) {
        // Runs on the thread that made the consuming call, with registry_mu_ released. It calls
        // only the backend and non-receipt runtime accessors: never the ledger, a receipt accessor
        // or a Catch2 macro.
        probe.site.store(static_cast<int>(s));
        probe.fired.store(true);
        probe.landed_ok.store(land_late_outcome(f, kind));
    });
}

/// The operation under the hook must return: a hook that waits for a landing that cannot happen
/// would otherwise hang to the meson timeout. Ends the process with a named message on expiry.
template <typename F> void under_bound(const char* what, F&& op) {
    yuzu::test::must_return_within(std::chrono::seconds{30} * yuzu::test::kSpinScale, what,
                                   std::forward<F>(op));
}

} // namespace

TEST_CASE("GuardianArmAckLedger::begin_delta_application(): a late outcome landing INSIDE the "
          "carry is read live from the carried handle, never baked into a verdict (#5550)",
          "[spark][ack][5459][5550][5550carry]") {
    // The carry copies the retained receipt (a handle) and makes no runtime call, so an outcome
    // landing inside it must be seen by the next live read, not lost or pre-judged. Deadlock
    // argument: the hook runs on the case thread inside a ledger call that holds no lock
    // (guardian_arm_ack.cpp's MidCarry site is outside every runtime accessor), the completion
    // needs only registry_mu_, and there is no engine (so no mtx_).
    std::atomic<bool> fired{false};
    std::atomic<bool> landed_ok{false};
    Rig5459 f;
    // Declared after the rig, so it runs first on every exit path: the hook captures this case's
    // locals by reference and must not outlive a failing REQUIRE.
    const yuzu::test::ScopeExit clear_hook{[&f] { f.ledger.set_begin_fault_hook_for_test({}); }};
    auto w = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);

    const auto run_carry = [&](Landing kind) {
        f.ledger.set_begin_fault_hook_for_test([&](BFS site) {
            if (site != BFS::MidCarry || fired.exchange(true))
                return;
            landed_ok.store(land_late_outcome(f, kind));
        });
        f.open_delta({"r2"}); // names only r2: r1 is omitted, so its obligation is carried
        f.ledger.set_begin_fault_hook_for_test({});
        REQUIRE(fired.load());
        REQUIRE(landed_ok.load());
        // Carried as the handle (a FailedReceipt), not as a verdict.
        CHECK(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.counts_consistent());
    };

    SECTION("adopted success") {
        run_carry(Landing::AdoptedSuccess);
        CHECK(f.retry() == RD::Suppress); // read live BEFORE any drain: Recovered
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.counts_consistent());
        CHECK(f.ledger.can_advance());
        CHECK(f.rt->rule_count() == 1);
    }
    SECTION("late failure") {
        run_carry(Landing::LateFailure);
        CHECK(f.retry() == RD::Reapply); // read live BEFORE any drain: Blocking (a Blocking read here is permanent)
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.counts_consistent());
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.retry() == RD::Reapply);
        CHECK(f.rt->rule_count() == 0);
    }
    SECTION("compensation finishes") {
        f.start_compensation("/a"); // on the case thread, before the hook is set
        REQUIRE(f.retry() == RD::Suppress);
        run_carry(Landing::CompensationFinishes);
        CHECK(f.retry() == RD::Reapply); // read live BEFORE any drain: Blocking
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.counts_consistent());
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.retry() == RD::Reapply);
        CHECK(f.rt->rule_count() == 0);
    }
}

TEST_CASE("GuardianArmAckLedger::drain_locked(): a retained wedge's late success landing "
          "INSIDE a drain (at a sibling's AfterAccounting) is recovered by the NEXT drain "
          "and the generation stays held until then (#5550)",
          "[spark][ack][5459][5550][5550middrain]") {
    // The sibling must be a SECOND wedge: an ordinary failure goes to failed_ids and
    // decide_retry() answers Reapply before it reads anything live. Naming only r2 in the
    // second delta carries r1 (a named rule is excluded from the carry).
    std::atomic<bool> fired{false};
    std::atomic<bool> landed_ok{false};
    Rig5459 f;
    // Declared after the rig, so it runs first on every exit path (see [5550carry]).
    const yuzu::test::ScopeExit clear_hook{[&f] { f.ledger.set_drain_fault_hook_for_test({}); }};
    auto w1 = f.wedge("r1", "/a");
    f.open_app();
    f.ledger.add_pending("r1", w1);
    REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
    auto w2 = f.wedge("r2", "/b"); // age_out() touches only the Pending r2 claim
    f.open_delta({"r2"});
    f.ledger.add_pending("r2", w2);
    REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
    REQUIRE(f.ledger.obligation_for_test("r2") == OB::Pending);
    REQUIRE(f.ledger.failed_id_count_for_test() == 0);

    f.ledger.set_drain_fault_hook_for_test([&](DFS site, std::string_view id) {
        if (site != DFS::AfterAccounting || id != "r2" || fired.exchange(true))
            return;
        landed_ok.store(land_late_outcome(f, Landing::AdoptedSuccess)); // r1's "/a" success
    });
    // The scan passes r1 while it is still hung (WedgeEligible), the pending loop retains r2
    // and fires the hook, r1 is then adopted: both entries are retained, one of them stale.
    CHECK(f.ledger.drain_locked(*f.rt, 10) == 1);
    f.ledger.set_drain_fault_hook_for_test({});
    REQUIRE(fired.load());
    REQUIRE(landed_ok.load());
    CHECK(f.ledger.failed_receipt_count_for_test() == 2); // stale by design
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.ledger.pending_count_for_test() == 0);
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance());
    CHECK(f.retry() == RD::Suppress); // r1 reads Recovered live, r2 still WedgeEligible
    CHECK(f.rt->rule_count() == 1);

    CHECK(f.ledger.drain_locked(*f.rt, 10) == 0); // the scan records r1's recovery
    CHECK(f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(f.ledger.failed_id_count_for_test() == 0);
    CHECK(f.counts_consistent());
    CHECK_FALSE(f.ledger.can_advance()); // r2 still holds the generation
    CHECK(f.retry() == RD::Suppress);
}

TEST_CASE("GuardianArmAckLedger: a late outcome landing BETWEEN two receipt reads is read once "
          "and never split (#5550 receipt-read seam)",
          "[spark][ack][5459][5550][5550seam]") {
    // The runtime's receipt-read hook fires after the FIRST hooked accessor's read and before
    // whatever the ledger does next. Each section lands the outcome at exactly that instant, so
    // a ledger that splits a classification into two reads sees a state that never existed.
    // The hook runs on the case thread, outside registry_mu_ and outside every ledger lock (the
    // rig has no engine): the landing needs only registry_mu_ and the backend gate the hook
    // itself releases, so it cannot deadlock. This case proves tolerance of this instant, not how
    // often production lands there.
    SeamProbe probe;
    Rig5459 f;
    RT* const rt = f.rt.get();
    // Declared after the rig, so it runs first on every exit path: an unfired hook must never
    // run against dead locals (and never call anything that can throw).
    const yuzu::test::ScopeExit clear_hook{[rt] { rt->set_receipt_read_hook_for_test({}); }};

    const auto report = [&](const char* section) {
        std::fprintf(stderr, "[5550seam] %s fired=%d landed_ok=%d site=%s\n", section,
                     probe.fired.load() ? 1 : 0, probe.landed_ok.load() ? 1 : 0,
                     site_name(probe.site.load()));
    };
    // S1..S4 prefix: r1 wedged and retained by a first drain (still hung), hook NOT yet armed.
    const auto retain_wedge = [&](bool compensating) {
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*f.rt, 10) == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
        REQUIRE(f.ledger.failed_id_count_for_test() == 0);
        REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        REQUIRE_FALSE(f.ledger.can_advance());
        if (compensating)
            f.start_compensation("/a");
    };

    SECTION("S1 recovery scan, adopted success") {
        retain_wedge(false);
        std::size_t drained = 99;
        arm_landing(f, probe, Landing::AdoptedSuccess); // ARM LAST
        under_bound("[5550seam] S1 drain_locked", [&] { drained = f.ledger.drain_locked(*f.rt, 10); });
        report("S1");
        REQUIRE(probe.fired.load());
        REQUIRE(probe.landed_ok.load());
        // The first hooked read of this operation is the one the hook consumed.
        CHECK(std::string{site_name(probe.site.load())} == "RecoveryStatus");
        CHECK(drained == 0);
        // The scan read the PRE-landing state (WedgeEligible): retained, stale by design.
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.rt->rule_count() == 1);
        CHECK(f.counts_consistent());
        CHECK(f.retry() == RD::Suppress); // read live: Recovered
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.ledger.can_advance());
    }
    SECTION("S2 decide_retry, adopted success") {
        retain_wedge(false);
        RD decision = RD::Reapply;
        arm_landing(f, probe, Landing::AdoptedSuccess); // ARM LAST
        under_bound("[5550seam] S2 decide_retry", [&] { decision = f.retry(); });
        report("S2");
        REQUIRE(probe.fired.load());
        REQUIRE(probe.landed_ok.load());
        // The first hooked read of this operation is the one the hook consumed.
        CHECK(std::string{site_name(probe.site.load())} == "RecoveryStatus");
        // Suppress holds whichever side of the landing the read is on, so this section does not
        // pin read ORDER (a split read also answers Suppress here); it pins that one read is one decision.
        CHECK(decision == RD::Suppress);
        CHECK(f.ledger.wedge_suppress_count_for_test() == 1);
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.ledger.can_advance());
    }
    SECTION("S3 recovery scan, late failure") {
        retain_wedge(false);
        arm_landing(f, probe, Landing::LateFailure); // ARM LAST
        under_bound("[5550seam] S3 drain_locked", [&] { (void)f.ledger.drain_locked(*f.rt, 10); });
        report("S3");
        REQUIRE(probe.fired.load());
        REQUIRE(probe.landed_ok.load());
        // The first hooked read of this operation is the one the hook consumed.
        CHECK(std::string{site_name(probe.site.load())} == "RecoveryStatus");
        // The hook fires after the scan's first read (WedgeEligible), so the first drain
        // retains the entry: (1, 0), never the (0, 1) a read that already saw the pop would give.
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.counts_consistent());
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.retry() == RD::Reapply);
        CHECK(f.rt->rule_count() == 0);
    }
    SECTION("S4 recovery scan, compensation finishes") {
        retain_wedge(true);
        arm_landing(f, probe, Landing::CompensationFinishes); // ARM LAST
        under_bound("[5550seam] S4 drain_locked", [&] { (void)f.ledger.drain_locked(*f.rt, 10); });
        report("S4");
        REQUIRE(probe.fired.load());
        REQUIRE(probe.landed_ok.load());
        // The first hooked read of this operation is the one the hook consumed.
        CHECK(std::string{site_name(probe.site.load())} == "RecoveryStatus");
        // The hook fires after the scan's first read (WedgeEligible), so the first drain
        // retains the entry: (1, 0), never the (0, 1) a read that already saw the pop would give.
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.counts_consistent());
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 1);
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.retry() == RD::Reapply);
        CHECK(f.rt->rule_count() == 0);
    }
    SECTION("S5 pending loop, adopted success") {
        // No earlier drain: the wedge is still in `pending`, so the first hooked accessor exit
        // of the drain is the pending loop's own read (the recovery scan's set is empty).
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.pending_count_for_test() == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 0);
        REQUIRE(f.ledger.failed_id_count_for_test() == 0);
        std::size_t drained = 99;
        arm_landing(f, probe, Landing::AdoptedSuccess); // ARM LAST
        under_bound("[5550seam] S5 drain_locked", [&] { drained = f.ledger.drain_locked(*f.rt, 10); });
        report("S5");
        REQUIRE(probe.fired.load());
        REQUIRE(probe.landed_ok.load());
        // The first hooked read of this operation is the one the hook consumed.
        CHECK(std::string{site_name(probe.site.load())} == "StatusWedgeAware");
        CHECK(drained == 1);
        // The loop read the PRE-landing state (Wedged and eligible, both flags from one read):
        // retained, never a failed id. A split that took the flags from a later read would
        // record an ordinary failure here and force a Reapply.
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.ledger.failed_receipt_count_for_test() == 1);
        CHECK(f.ledger.pending_count_for_test() == 0);
        CHECK_FALSE(f.ledger.can_advance());
        CHECK(f.rt->rule_count() == 1);
        CHECK(f.counts_consistent());
        CHECK(f.retry() == RD::Suppress);
        CHECK(f.ledger.drain_locked(*f.rt, 10) == 0); // the scan reads Recovered
        CHECK(f.ledger.failed_receipt_count_for_test() == 0);
        CHECK(f.ledger.failed_id_count_for_test() == 0);
        CHECK(f.ledger.can_advance());
    }
}

// ── #5550: the receipt-read seam's own contract ([5550seamcontract]) ──────────────────────
//
// What the seam promises, per hooked accessor, independent of the ledger: the hook fires exactly
// once, reports the site that consumed it, runs with registry_mu_ already released, and the call
// returns the value read BEFORE the hook ran; a second call fires nothing; an empty receipt
// consumes nothing; a hook that throws is consumed and its exception reaches the caller; a hook
// that calls a receipt accessor sees the hook already consumed. Each phase has its own rig. The
// hooks call only atomics, runtime accessors and (in the nested phase) receipt accessors, never
// the ledger or a Catch2 macro.

namespace {

/// What a contract hook records. Declared BEFORE the rig so it outlives the hook.
struct ContractProbe {
    std::atomic<int> count{0};
    std::atomic<int> site{-1};
    std::atomic<int> rule_count_in_hook{-1};
    std::atomic<bool> landed_ok{false};
    std::atomic<int> nested_calls{0};
};

/// One hooked accessor. `call` returns the accessor's value encoded as an int.
struct SeamContractSite {
    const char* name;
    RT::ReceiptReadSite site;
    bool pending_receipt;  // the receipt of a Pending arm (is_terminal needs a value that changes)
    bool second_differs;   // the accessor's own value differs once the late success has landed
    std::function<int(RT&, const RT::ArmReceipt&)> call;
};

const std::vector<SeamContractSite>& seam_contract_sites() {
    static const std::vector<SeamContractSite> sites = {
        {"receipt_recovery_status", RT::ReceiptReadSite::RecoveryStatus, false, true,
         [](RT& rt, const RT::ArmReceipt& r) { return static_cast<int>(rt.receipt_recovery_status(r)); }},
        {"receipt_recovered", RT::ReceiptReadSite::Recovered, false, true,
         [](RT& rt, const RT::ArmReceipt& r) { return rt.receipt_recovered(r) ? 1 : 0; }},
        // receipt_status() stays Wedged after the adoption, and a late failure leaves the wedged
        // claim's end unchanged as well, so the value this accessor returns never differs across
        // the landing and `got == before` is not a value-level check here.
        // The is_terminal row (a Pending receipt, whose value does change) carries the
        // value-level proof for the Status site; this row proves the call, the site, the consumed
        // hook and the landing (rule_count()).
        {"receipt_status", RT::ReceiptReadSite::Status, false, false,
         [](RT& rt, const RT::ArmReceipt& r) { return static_cast<int>(rt.receipt_status(r)); }},
        {"is_terminal", RT::ReceiptReadSite::Status, true, true,
         [](RT& rt, const RT::ArmReceipt& r) { return rt.is_terminal(r) ? 1 : 0; }},
        {"receipt_status_wedge_aware", RT::ReceiptReadSite::StatusWedgeAware, false, true,
         [](RT& rt, const RT::ArmReceipt& r) {
             const auto st = rt.receipt_status_wedge_aware(r);
             return static_cast<int>(st.status) * 4 + (st.wedge_eligible ? 2 : 0) +
                    (st.compensation_pending ? 1 : 0);
         }},
    };
    return sites;
}

RT::ArmReceipt contract_receipt(Rig5459& f, const SeamContractSite& sc) {
    return sc.pending_receipt ? f.hang("r1", "/a") : f.wedge("r1", "/a");
}

/// Landing phase: the hook fires once, at the right site, with registry_mu_ released, and the
/// call returns the pre-hook value although the late success landed inside the hook.
void contract_landing(const SeamContractSite& sc) {
    ContractProbe probe;
    Rig5459 f;
    RT* const rt = f.rt.get();
    const yuzu::test::ScopeExit clear_hook{[rt] { rt->set_receipt_read_hook_for_test({}); }};
    const auto w = contract_receipt(f, sc);
    const int before = sc.call(*rt, w); // no hook armed yet: the no-hook baseline
    // ARM LAST: the next hooked accessor call is the one under test.
    rt->set_receipt_read_hook_for_test([&f, &probe, rt](RT::ReceiptReadSite s) {
        probe.count.fetch_add(1);
        probe.site.store(static_cast<int>(s));
        // rule_count() takes registry_mu_: it would self-deadlock if the accessor still held it.
        probe.rule_count_in_hook.store(static_cast<int>(rt->rule_count()));
        probe.landed_ok.store(land_late_outcome(f, Landing::AdoptedSuccess));
    });
    int got = -1;
    REQUIRE(probe.count.load() == 0); // armed but unfired: nothing has consumed the hook yet
    under_bound("[5550seamcontract] landing call", [&] { got = sc.call(*rt, w); });
    REQUIRE(probe.count.load() == 1);
    CHECK(std::string{site_name(probe.site.load())} == site_name(static_cast<int>(sc.site)));
    CHECK(probe.rule_count_in_hook.load() == 0); // read before the landing, so before the adoption
    REQUIRE(probe.landed_ok.load());
    CHECK(got == before); // the value read BEFORE the hook ran, never re-read
    CHECK(rt->rule_count() == 1); // the landing took effect after that read
    const int after = sc.call(*rt, w);
    CHECK(probe.count.load() == 1); // a second call fires nothing
    if (sc.second_differs)
        CHECK(after != before);
}

/// Empty-receipt phase: an empty receipt reads nothing and consumes nothing, on every accessor.
void contract_empty_receipt(const SeamContractSite& sc) {
    ContractProbe probe;
    Rig5459 f;
    RT* const rt = f.rt.get();
    const yuzu::test::ScopeExit clear_hook{[rt] { rt->set_receipt_read_hook_for_test({}); }};
    const auto w = contract_receipt(f, sc);
    // ARM LAST for the real call; the empty-receipt calls below must not consume it.
    rt->set_receipt_read_hook_for_test([&probe](RT::ReceiptReadSite s) {
        probe.count.fetch_add(1);
        probe.site.store(static_cast<int>(s));
    });
    const RT::ArmReceipt empty{};
    for (const auto& other : seam_contract_sites()) {
        INFO("empty receipt on " << other.name);
        (void)other.call(*rt, empty);
        CHECK(probe.count.load() == 0);
    }
    under_bound("[5550seamcontract] real call after the empty ones", [&] { (void)sc.call(*rt, w); });
    CHECK(probe.count.load() == 1); // still armed: the real call fires it
    CHECK(std::string{site_name(probe.site.load())} == site_name(static_cast<int>(sc.site)));
}

/// Throwing phase: the exception reaches the caller, the hook is consumed, and the runtime
/// is still usable (registry_mu_ is not left held).
void contract_throwing_hook(const SeamContractSite& sc) {
    ContractProbe probe;
    Rig5459 f;
    RT* const rt = f.rt.get();
    const yuzu::test::ScopeExit clear_hook{[rt] { rt->set_receipt_read_hook_for_test({}); }};
    const auto w = contract_receipt(f, sc);
    rt->set_receipt_read_hook_for_test([&probe](RT::ReceiptReadSite s) {
        probe.count.fetch_add(1);
        probe.site.store(static_cast<int>(s));
        throw std::runtime_error("yuzu_test receipt-read hook failure");
    });
    const auto throwing_call = [&] {
        under_bound("[5550seamcontract] throwing hook call", [&] { (void)sc.call(*rt, w); });
    };
    REQUIRE_THROWS_AS(throwing_call(), std::runtime_error);
    CHECK(probe.count.load() == 1);
    CHECK(rt->rule_count() == 0); // callable: the lock was released before the hook ran
    under_bound("[5550seamcontract] call after the throwing hook", [&] { (void)sc.call(*rt, w); });
    CHECK(probe.count.load() == 1); // consumed: a further call fires nothing
}

/// Nested phase: a hook that calls a receipt accessor (every one of them) does not recurse; it
/// sees the hook already consumed.
void contract_nested_accessor(const SeamContractSite& sc) {
    ContractProbe probe;
    Rig5459 f;
    RT* const rt = f.rt.get();
    const auto w = contract_receipt(f, sc);
    // Declared AFTER `w`, which the hook captures by reference, so it runs first on every exit
    // path and the hook never outlives the receipt it reads.
    const yuzu::test::ScopeExit clear_hook{[rt] { rt->set_receipt_read_hook_for_test({}); }};
    rt->set_receipt_read_hook_for_test([&probe, rt, &w](RT::ReceiptReadSite s) {
        probe.count.fetch_add(1);
        probe.site.store(static_cast<int>(s));
        for (const auto& other : seam_contract_sites()) {
            (void)other.call(*rt, w);
            probe.nested_calls.fetch_add(1);
        }
    });
    under_bound("[5550seamcontract] nested accessor call", [&] { (void)sc.call(*rt, w); });
    CHECK(probe.count.load() == 1);
    CHECK(probe.nested_calls.load() == static_cast<int>(seam_contract_sites().size()));
}

} // namespace

TEST_CASE("GuardianSparkRuntime: the receipt-read hook fires once per accessor, after the lock is "
          "released, and returns the value read before it (#5550 seam contract)",
          "[spark][ack][5459][5550][5550seamcontract]") {
    for (const auto& sc : seam_contract_sites()) {
        SECTION(sc.name) {
            INFO("accessor " << sc.name);
            // Each phase builds its own rig, so every leaf section starts from a fresh one.
            SECTION("landing") {
                contract_landing(sc);
            }
            SECTION("empty receipt") {
                contract_empty_receipt(sc);
            }
            SECTION("throwing hook") {
                contract_throwing_hook(sc);
            }
            SECTION("nested accessor") {
                contract_nested_accessor(sc);
            }
        }
    }
}

// ── #5550: the ledger raced against a real late outcome ([5550race]) ─────────────────────────────
//
// Real threads, real scheduling, the runtime's own completion worker. Per iteration a heartbeat
// actor hammers the ledger (and only the heartbeat touches it while the actors run) and a
// releaser actor lands the outcome once the heartbeat has seen the pre-state. The case thread
// builds the pre-state before any thread starts and reads the actors' records only after both
// joins. No Catch2 macro runs on an actor thread, no actor sleeps (the waits yield, they never
// call spin_until), and nothing here hooks the
// runtime: the deterministic split-read kills live in [5550seam]. What this adds is the
// per-observation invariants under genuine interleaving, the lock topology, and a body for the
// ThreadSanitizer run.

namespace {

enum class RaceScenario { AdoptedSuccess, LateFailure, CompensationFinishes };
enum class RaceLoop { Drain, Decide, Mixed };

/// Cross-thread control flags. Declared BEFORE the rig so they outlive every actor.
struct RaceShared {
    std::atomic<bool> abort{false};
    std::atomic<bool> observed_pre{false};
    std::atomic<bool> landed{false};
    std::atomic<bool> land_timed_out{false};
    std::atomic<bool> heart_done{false};
};

/// What the heartbeat saw. Owned by the heartbeat while it runs; the case thread reads it only
/// after the join.
struct HeartbeatRecord {
    bool saw_pre = false;
    bool saw_landed = false;
    bool timed_out = false;
    std::uint64_t rounds = 0;
    std::uint64_t rounds_when_landed = 0;
    std::uint64_t violations = 0;
    // The pre-repair snapshot: the state after the promised two post-landing rounds, taken
    // before any final drain or helper.
    bool can_advance = false;
    std::size_t receipts = 0;
    std::size_t ids = 0;
    bool decided = false;
    RD last_decision = RD::Reapply;
    std::vector<std::string> notes; // capped: the first few violations, for the failure report
};

constexpr const char* kCompensationClause = "reads compensation_finished while still in flight";
constexpr std::size_t kMaxRaceNotes = 4;

void note_violation(HeartbeatRecord& rec, const char* what) {
    ++rec.violations;
    if (rec.notes.size() < kMaxRaceNotes)
        rec.notes.emplace_back(std::string{what} + " (round " + std::to_string(rec.rounds + 1) + ")");
}

/// The heartbeat's tight loop. No sleep, no spin_until, no Catch2 macro, never throws out (the
/// caller wraps it). Ends two rounds after it sees `landed`, on `abort`, when the releaser gave
/// up, or at a wall-clock liveness deadline (checked every 1024 rounds so the clock read does
/// not dilute the loop): never a round-count cap.
void heartbeat_loop(GuardianArmAckLedger& ledger, RT& rt, const std::string& digest, RaceLoop loop,
                    RaceShared& sh, HeartbeatRecord& rec) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10} * yuzu::test::kSpinScale;
    std::uint64_t decisions = 0;
    const auto round = [&] {
        std::size_t receipts = 0;
        std::size_t ids = 0;
        bool pre_ok = true;
        switch (loop) {
        case RaceLoop::Drain: {
            (void)ledger.drain_locked(rt, 10);
            const bool can = ledger.can_advance();
            receipts = ledger.failed_receipt_count_for_test();
            ids = ledger.failed_id_count_for_test();
            if (ids != 0)
                note_violation(rec, "(a)/Drain: a failed id was recorded for an adopted success");
            if (can && rt.rule_count() != 1)
                note_violation(rec, "(a)/Drain: can_advance() before the rule was live");
            rec.can_advance = can;
            break;
        }
        case RaceLoop::Decide: {
            const auto d = ledger.decide_retry(1, digest, false, rt);
            rec.decided = true;
            rec.last_decision = d;
            if (d != RD::Suppress) {
                note_violation(rec, "(a)/Decide: an answer other than Suppress while the budget is unspent");
                pre_ok = false;
            }
            // The replacing delta restarts the suppress budget: keep every decision inside
            // the window where Suppress is mandatory. 8 decisions is below kWedgeSuppressMaxDecisions.
            if (++decisions % 8 == 0)
                ledger.begin_delta_application(1, digest, 1, NamedRules{});
            receipts = ledger.failed_receipt_count_for_test();
            ids = ledger.failed_id_count_for_test();
            rec.can_advance = ledger.can_advance();
            break;
        }
        case RaceLoop::Mixed: {
            (void)ledger.drain_locked(rt, 10);
            rec.last_decision = ledger.decide_retry(1, digest, false, rt);
            rec.decided = true;
            const bool can = ledger.can_advance();
            receipts = ledger.failed_receipt_count_for_test();
            ids = ledger.failed_id_count_for_test();
            if (can)
                note_violation(rec, "(b)/(c): can_advance() while a failure is owed");
            const auto stats = ledger.arm_stats();
            if (!stats || static_cast<std::size_t>(stats->failed) != receipts + ids)
                note_violation(rec, "(b)/(c): resolved_failed != failed_receipts + failed_ids");
            for (const auto& line : rt.invariant_violations_for_test(/*allow_orphans=*/true))
                if (line.find(kCompensationClause) != std::string::npos)
                    note_violation(rec, "(c): a claim reads compensation_finished while in flight");
            rec.can_advance = can;
            break;
        }
        }
        rec.receipts = receipts;
        rec.ids = ids;
        if (rec.rounds == 0)
            rec.saw_pre = pre_ok && receipts == 1 && ids == 0;
    };

    for (;;) {
        round();
        ++rec.rounds;
        if (rec.rounds == 1)
            sh.observed_pre.store(true);
        if (sh.abort.load() || sh.land_timed_out.load())
            break;
        if (!rec.saw_landed && sh.landed.load()) {
            rec.saw_landed = true;
            rec.rounds_when_landed = rec.rounds;
        }
        if (rec.saw_landed && rec.rounds >= rec.rounds_when_landed + 2)
            break;
        if ((rec.rounds & 1023U) == 0 && std::chrono::steady_clock::now() >= deadline) {
            rec.timed_out = true;
            break;
        }
    }
}

/// The releaser: waits for the heartbeat to have seen the pre-state, then lands the outcome with
/// raw backend calls and waits (liveness bound only) until the runtime shows it. Never calls a
/// Rig5459 helper, never touches the ledger.
void releaser_body(FakeBackend& b, RT& rt, const std::string& key, RaceScenario scenario, RaceShared& sh) {
    while (!sh.observed_pre.load() && !sh.abort.load() && !sh.heart_done.load())
        std::this_thread::yield();
    if (!sh.observed_pre.load() || sh.abort.load()) {
        sh.land_timed_out.store(true);
        return;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10} * yuzu::test::kSpinScale;
    const auto wait_for = [&](auto pred) {
        while (!pred()) {
            if (sh.abort.load() || std::chrono::steady_clock::now() >= deadline)
                return false;
            std::this_thread::yield();
        }
        return true;
    };
    bool ok = false;
    switch (scenario) {
    case RaceScenario::AdoptedSuccess:
        b.release_path("/a");
        ok = wait_for([&] { return rt.rule_count() == 1; });
        break;
    case RaceScenario::LateFailure: // fail_arm was set by the case thread before any thread started
        b.release_path("/a");
        ok = wait_for([&] { return rt.claim_queue_depth_for_test(key) == 0; });
        break;
    case RaceScenario::CompensationFinishes:
        b.release_disarm();
        ok = wait_for([&] { return rt.claim_queue_depth_for_test(key) == 0; });
        break;
    }
    (ok ? sh.landed : sh.land_timed_out).store(true);
}

struct RaceTotals {
    int iterations = 0;
    int violating_iterations = 0;
    std::uint64_t violations = 0;
    int actor_exceptions = 0;
    int pre_unobserved = 0;
    int not_landed = 0;
    int land_timed_out = 0;
    int heartbeat_timed_out = 0;
    int snapshot_bad = 0;
    int end_bad = 0;
    // The first iteration whose landing or loop stalled ends this run (-1: none stalled) and,
    // through g_race_stalled_5550, every later run of the case: a stall costs a 10 s liveness wait
    // per iteration, so continuing would run for minutes.
    int stalled_at = -1;
    std::string stalled_why;
    std::vector<std::uint64_t> rounds_before_landing; // capped at 64
    std::vector<std::string> notes;                   // capped
};

/// Set by the first run that stalls and never reset, so every LATER section of the case fails at
/// once instead of waiting out another liveness bound. Catch2 re-enters the case body once per
/// leaf SECTION, so a flag reset at the top of the body would be cleared by every re-entry and
/// would never carry from one section to the next; a process-lifetime flag survives them. It is
/// correct because the case runs once per process (a fresh process starts clear) and no other
/// case calls run_ledger_race().
std::atomic<bool> g_race_stalled_5550{false};

/// The reason the FIRST stall gave (scenario, iteration, which condition held, and the text of any
/// actor exception of that iteration), kept so a later section's failure names the cause instead of
/// only saying that an earlier one stalled. Process-lifetime like the flag, for the same reason.
/// Written once, on the case thread, in run_ledger_race() just before it sets the flag, and read
/// only on the case thread in report_and_check_race(): the actors are joined before either, so it
/// needs no synchronisation (the flag stays an atomic only for its own, unchanged, semantics).
std::string g_race_first_stall_5550;

/// The text of an actor's exception, so the failure report names the cause instead of dropping it.
std::string describe_exception(const std::exception_ptr& ep) {
    try {
        std::rethrow_exception(ep);
    } catch (const std::exception& e) {
        return e.what();
    } catch (...) {
        return "a non-standard exception";
    }
}

const char* race_name(RaceScenario s, RaceLoop l) {
    switch (s) {
    case RaceScenario::AdoptedSuccess:
        return l == RaceLoop::Drain ? "(a)/Drain" : "(a)/Decide";
    case RaceScenario::LateFailure:
        return "(b)/Mixed";
    case RaceScenario::CompensationFinishes:
        return "(c)/Mixed";
    }
    return "?";
}

void add_note(RaceTotals& t, std::string s) {
    if (t.notes.size() < 8)
        t.notes.push_back(std::move(s));
}

/// Joins both actors on every exit path. Declared AFTER the rig (so it runs first) and BEFORE
/// either thread is launched, so a throw from the second thread constructor still unwinds
/// through a guard that joins the first. Sets abort and releases every gate, then joins.
struct RaceGuard {
    RaceShared& sh;
    FakeBackend& b;
    std::thread& heart;
    std::thread& release;
    ~RaceGuard() {
        sh.abort.store(true);
        b.release_disarm();
        b.release_hang();
        if (heart.joinable())
            heart.join();
        if (release.joinable())
            release.join();
    }
};

RaceTotals run_ledger_race(RaceScenario scenario, RaceLoop loop, int iterations) {
    RaceTotals t;
    const bool expect_failure = scenario != RaceScenario::AdoptedSuccess;
    for (int i = 0; i < iterations; ++i) {
        INFO("scenario " << race_name(scenario, loop) << " iteration " << i);
        RaceShared sh;
        HeartbeatRecord rec;
        std::exception_ptr heart_err;
        std::exception_ptr release_err;
        Rig5459 f;
        RT* const rt = f.rt.get(); // taken once, on the case thread
        const std::string key = Rig5459::key_of("/a");

        // Pre-state, on the case thread, with the REQUIRE-bearing helpers, before any thread.
        auto w = f.wedge("r1", "/a");
        f.open_app();
        f.ledger.add_pending("r1", w);
        REQUIRE(f.ledger.drain_locked(*rt, 10) == 1);
        REQUIRE(f.ledger.failed_receipt_count_for_test() == 1);
        REQUIRE(f.ledger.failed_id_count_for_test() == 0);
        REQUIRE(f.ledger.obligation_for_test("r1") == OB::FailedReceipt);
        REQUIRE_FALSE(f.ledger.can_advance());
        if (scenario == RaceScenario::CompensationFinishes)
            f.start_compensation("/a");
        if (scenario == RaceScenario::LateFailure)
            f.b->fail_arm.store(true); // a fresh rig per iteration, so it never leaks onward

        // Launch through both joins is one bounded exercise: a lock inversion would otherwise
        // hang to the meson timeout, and a deadline cannot interrupt a blocked mutex.
        yuzu::test::must_return_within(
            std::chrono::seconds{60} * yuzu::test::kSpinScale, "#5550 ledger race iteration", [&] {
                std::thread heart;
                std::thread release;
                RaceGuard guard{sh, *f.b, heart, release};
                heart = std::thread([&] {
                    try {
                        heartbeat_loop(f.ledger, *rt, f.digest, loop, sh, rec);
                    } catch (...) {
                        heart_err = std::current_exception();
                    }
                    sh.heart_done.store(true);
                });
                release = std::thread([&] {
                    try {
                        releaser_body(*f.b, *rt, key, scenario, sh);
                    } catch (...) {
                        release_err = std::current_exception();
                        sh.land_timed_out.store(true);
                    }
                });
                heart.join();
                release.join();
            });

        // Join first, then read. A harness failure is never counted as a detector observation.
        ++t.iterations;
        std::string actor_text; // the actors' exception text, kept for a stall's reason below
        const std::string tag = std::string{race_name(scenario, loop)} + " iteration " + std::to_string(i);
        if (heart_err || release_err) {
            ++t.actor_exceptions;
            if (heart_err) {
                actor_text += "the heartbeat actor threw: " + describe_exception(heart_err);
                add_note(t, tag + ": the heartbeat actor threw: " + describe_exception(heart_err));
            }
            if (release_err) {
                if (!actor_text.empty())
                    actor_text += "; ";
                actor_text += "the releaser actor threw: " + describe_exception(release_err);
                add_note(t, tag + ": the releaser actor threw: " + describe_exception(release_err));
            }
        }
        if (!rec.saw_pre) {
            ++t.pre_unobserved;
            add_note(t, tag + ": the first round did not see the pre-state");
        }
        if (!rec.saw_landed || !sh.landed.load()) {
            ++t.not_landed;
            add_note(t, tag + ": the landing was not seen inside the loop");
        }
        if (sh.land_timed_out.load()) {
            ++t.land_timed_out;
            add_note(t, tag + ": the releaser's landing wait ran out");
        }
        if (rec.timed_out) {
            ++t.heartbeat_timed_out;
            add_note(t, tag + ": the heartbeat hit its liveness deadline");
        }
        if (rec.violations != 0) {
            ++t.violating_iterations;
            t.violations += rec.violations;
            for (const auto& n : rec.notes)
                add_note(t, tag + ": " + n);
        }
        if (t.rounds_before_landing.size() < 64 && rec.saw_landed)
            t.rounds_before_landing.push_back(rec.rounds_when_landed);
        if (rec.timed_out || sh.land_timed_out.load() || !rec.saw_landed || !sh.landed.load()) {
            t.stalled_at = i;
            const auto add_why = [&](const char* word) {
                if (!t.stalled_why.empty())
                    t.stalled_why += ' ';
                t.stalled_why += word;
            };
            if (rec.timed_out)
                add_why("heartbeat_timed_out");
            if (sh.land_timed_out.load())
                add_why("land_timed_out");
            if (!rec.saw_landed || !sh.landed.load())
                add_why("not_landed");
            g_race_first_stall_5550 = tag + ": " + t.stalled_why;
            if (!actor_text.empty())
                g_race_first_stall_5550 += " (" + actor_text + ")";
            g_race_stalled_5550.store(true);
            break; // fail fast: the repair and end-state checks below add nothing to a stall
        }

        // The pre-repair snapshot FIRST: what the loop itself reached, before any final drain.
        // Decide never drains, so its retained entry is still counted (stale by design) and the
        // answer it saw is Suppress; the others have reached the settled end state in the loop.
        const bool snap_ok =
            loop == RaceLoop::Drain
                ? (rec.can_advance && rec.receipts == 0 && rec.ids == 0)
                : loop == RaceLoop::Decide
                      ? (!rec.can_advance && rec.receipts == 1 && rec.ids == 0 && rec.decided &&
                         rec.last_decision == RD::Suppress)
                      : (!rec.can_advance && rec.receipts == 0 && rec.ids == 1 && rec.decided &&
                         rec.last_decision == RD::Reapply);
        const std::size_t rules_after = rt->rule_count();
        const std::size_t depth_after = rt->claim_queue_depth_for_test(key);
        if (!snap_ok || rules_after != (expect_failure ? 0U : 1U) || depth_after != 0) {
            ++t.snapshot_bad;
            add_note(t, tag + ": pre-repair snapshot can_advance=" + std::to_string(rec.can_advance) +
                            " receipts=" + std::to_string(rec.receipts) + " ids=" + std::to_string(rec.ids) +
                            " rule_count=" + std::to_string(rules_after) +
                            " claim_depth=" + std::to_string(depth_after));
        }

        // Only now one final drain, which confirms the same end state and produces none of it.
        (void)f.ledger.drain_locked(*rt, 10);
        const auto stats = f.ledger.arm_stats();
        const std::size_t receipts = f.ledger.failed_receipt_count_for_test();
        const std::size_t ids = f.ledger.failed_id_count_for_test();
        const bool counts_ok = stats && static_cast<std::size_t>(stats->failed) == receipts + ids;
        const bool end_ok =
            counts_ok && receipts == 0 &&
            (expect_failure ? (ids == 1 && !f.ledger.can_advance() && f.retry() == RD::Reapply &&
                               f.rt->rule_count() == 0)
                            : (ids == 0 && f.ledger.can_advance() && f.rt->rule_count() == 1 &&
                               f.b->next.load() == 2));
        if (!end_ok) {
            ++t.end_bad;
            add_note(t, tag + ": end state receipts=" + std::to_string(receipts) + " ids=" + std::to_string(ids) +
                            " can_advance=" + std::to_string(f.ledger.can_advance()));
        }
    }
    return t;
}

/// One explicit stderr line per scenario (Catch2 INFO prints only on failure, so it is not a
/// success-run report), then the assertions. The totals are asserted AFTER the loop so a bad
/// iteration never stops collection early. No hit-rate figure is asserted anywhere.
void report_and_check_race(RaceScenario scenario, RaceLoop loop, int iterations) {
    if (g_race_stalled_5550.load())
        FAIL("an earlier section stalled: " << g_race_first_stall_5550 << "; not waiting again");
    auto t = run_ledger_race(scenario, loop, iterations);
    std::sort(t.rounds_before_landing.begin(), t.rounds_before_landing.end());
    const unsigned long long rmin = t.rounds_before_landing.empty() ? 0 : t.rounds_before_landing.front();
    const unsigned long long rmed =
        t.rounds_before_landing.empty() ? 0 : t.rounds_before_landing[t.rounds_before_landing.size() / 2];
    std::fprintf(stderr,
                 "[5550race] scenario=%s iterations=%d rounds_before_landing_min=%llu median=%llu "
                 "violations=%llu violating_iterations=%d actor_exceptions=%d pre_unobserved=%d "
                 "not_landed=%d land_timed_out=%d heartbeat_timed_out=%d snapshot_bad=%d end_bad=%d\n",
                 race_name(scenario, loop), t.iterations, rmin, rmed,
                 static_cast<unsigned long long>(t.violations), t.violating_iterations, t.actor_exceptions,
                 t.pre_unobserved, t.not_landed, t.land_timed_out, t.heartbeat_timed_out, t.snapshot_bad,
                 t.end_bad);
    for (const auto& n : t.notes) {
        std::fprintf(stderr, "[5550race]   %s\n", n.c_str());
        UNSCOPED_INFO(n);
    }
    if (t.stalled_at >= 0) {
        INFO("scenario " << race_name(scenario, loop) << " stalled at iteration " << t.stalled_at
                         << " of " << iterations << ": " << t.stalled_why);
        FAIL("#5550 ledger race stalled (the late outcome never landed or the heartbeat hit its "
             "liveness deadline); the run stopped at the first stalled iteration");
    }
    CHECK(t.iterations == iterations);
    CHECK(t.actor_exceptions == 0);
    CHECK(t.pre_unobserved == 0);
    CHECK(t.not_landed == 0);
    CHECK(t.land_timed_out == 0);
    CHECK(t.heartbeat_timed_out == 0);
    CHECK(t.violations == 0);
    CHECK(t.snapshot_bad == 0);
    CHECK(t.end_bad == 0);
}

} // namespace

TEST_CASE("GuardianArmAckLedger: the ack ledger raced against a real late outcome keeps its "
          "per-observation invariants (#5550 light race)",
          "[spark][ack][5459][5550][5550race]") {
    // Light case only. Sensitivity lives in (a): a retained entry can read only WedgeEligible
    // (before) or Recovered (after), so one Blocking reading is a permanent, visible violation.
    // (b) and (c) are raced for the never-can_advance() invariant, the end state and the
    // sanitizer exposure (a late failure or a finished compensation reads Blocking either side
    // of the pop). The Mixed loop also asks the runtime's own invariant accessor for the
    // compensation clause. (a)/Decide re-opens the application every 8 decisions (a replacing
    // delta that omits the rule restarts the suppress budget), never ordinary identical retries.
    // The landing can be at most observed to fall during the loop, not inside a single ledger
    // call: the deterministic straddle is [5550seam].
    SECTION("(a) adopted success, Drain loop") {
        report_and_check_race(RaceScenario::AdoptedSuccess, RaceLoop::Drain, 25);
    }
    SECTION("(a) adopted success, Decide loop") {
        report_and_check_race(RaceScenario::AdoptedSuccess, RaceLoop::Decide, 25);
    }
    SECTION("(b) late failure, Mixed loop") {
        report_and_check_race(RaceScenario::LateFailure, RaceLoop::Mixed, 10);
    }
    SECTION("(c) compensation finishes, Mixed loop") {
        report_and_check_race(RaceScenario::CompensationFinishes, RaceLoop::Mixed, 10);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// #10874: the ledger's own re-arm bookkeeping for a rule whose arm expired behind
// congestion. One drain_locked() call is one tick of the schedule; the clock is injected.
// ═══════════════════════════════════════════════════════════════════════════
namespace {

using RR = GuardianArmAckLedger::RetryResult;
using namespace std::chrono_literals;

struct Retry10874 {
    Rig5459 f;
    std::shared_ptr<std::chrono::steady_clock::time_point> now =
        std::make_shared<std::chrono::steady_clock::time_point>(std::chrono::steady_clock::now());
    Retry10874() {
        f.ledger.set_clock_for_test([n = now] { return *n; });
        f.open_full();
    }
    /// `ids` queued behind one hung head on `path`, expired: each ends CongestionExpired.
    std::vector<RT::ArmReceipt> expired(const std::vector<std::string>& ids, const std::string& path) {
        f.hang("head@" + path, path);
        std::vector<RT::ArmReceipt> out;
        for (const auto& id : ids)
            out.push_back(accept(*f.rt, id, path));
        f.age_out();
        for (const auto& r : out)
            REQUIRE(f.rt->receipt_status(r) == RT::ReceiptStatus::CongestionExpired);
        return out;
    }
    /// Register `ids` as expired arms of this application and observe them (one tick).
    void observe(const std::vector<std::string>& ids, const std::string& path) {
        auto receipts = expired(ids, path);
        for (std::size_t i = 0; i < ids.size(); ++i)
            f.ledger.add_pending(ids[i], receipts[i]);
        tick();
    }
    void tick() { f.ledger.drain_locked(*f.rt, 1000); }
    /// One tick, the clock well past the floor, then what is due.
    std::vector<std::string> next(std::size_t max = kArmRetryMaxPerTick) {
        tick();
        *now += 60s;
        return f.ledger.take_due_retries(max);
    }
    [[nodiscard]] std::optional<std::size_t> attempts(const std::string& id) const {
        return f.ledger.retry_attempts_for_test(id);
    }
};

const std::vector<std::string> kR1{"r1"};

} // namespace

TEST_CASE("#10874 retry_scope_admits: only CongestionExpired", "[spark][ack][10874]") {
    using S = RT::ReceiptStatus;
    static_assert(retry_scope_admits(S::CongestionExpired));
    for (const S s : {S::Pending, S::Committed, S::Failed, S::Wedged, S::Withdrawn, S::Stopped})
        CHECK_FALSE(retry_scope_admits(s));
    CHECK(retry_scope_admits(S::CongestionExpired));
}

TEST_CASE("#10874 ledger: retry state is created for a CongestionExpired failure only",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    CHECK(r.attempts("r1") == std::size_t{0});

    auto failed = r.f.failed_sibling("r2", "/f");
    auto wedged = r.f.wedge("r3", "/w");
    auto boot = r.expired({"r4", "r5"}, "/b"); // one head: the File quota is 4
    auto withdrawn = r.f.hang("r6", "/d");
    r.f.rt->detach_rule("r6");
    r.f.ledger.add_pending("r2", failed);
    r.f.ledger.add_pending("r3", wedged);
    r.f.ledger.add_pending("r4", boot[0], /*boot_origin=*/true);
    r.f.ledger.note_sync_failure("r5", false);
    r.f.ledger.add_pending("r5", boot[1]);
    r.f.ledger.add_pending("r6", withdrawn);
    r.tick();

    for (const char* id : {"r2", "r3", "r4", "r5", "r6"}) {
        INFO(id);
        CHECK_FALSE(r.attempts(id).has_value());
    }
    for (int i = 0; i < 3; ++i) {
        const auto due = r.next();
        CHECK((due.empty() || due == kR1));
    }
}

TEST_CASE("#10874 ledger: attempts fall 1, 2, 4, 8 and 16 ticks after the observation, five "
          "of them, and the failure stays counted",
          "[spark][ack][10874]") {
    static_assert(kArmRetryMaxAttempts == 5);
    static_assert(kArmRetryFloor == 10s);
    Retry10874 r;
    r.observe(kR1, "/a"); // tick 1
    std::vector<int> due_at;
    for (int tick = 2; tick <= 60; ++tick) {
        if (r.next() == kR1)
            due_at.push_back(tick);
    }
    CHECK(due_at == std::vector<int>{2, 3, 5, 9, 17});
    CHECK(r.attempts("r1") == std::size_t{5});
    CHECK(r.f.failed_gauge() == 1);
    CHECK_FALSE(r.f.ledger.can_advance());
    CHECK(r.f.counts_consistent());
}

TEST_CASE("#10874 ledger: the 10 s floor starts at the observation and holds between attempts",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    for (int i = 0; i < 6; ++i) { // ticks enough, no time
        r.tick();
        CHECK(r.f.ledger.take_due_retries(32).empty());
    }
    *r.now += 9s;
    r.tick();
    CHECK(r.f.ledger.take_due_retries(32).empty());
    *r.now += 1s;
    CHECK(r.f.ledger.take_due_retries(32) == kR1);
    r.tick(); // due by ticks, not by time
    *r.now += 9s;
    CHECK(r.f.ledger.take_due_retries(32).empty());
    *r.now += 1s;
    CHECK(r.f.ledger.take_due_retries(32) == kR1);
}

TEST_CASE("#10874 ledger: a slipped rule is never attempted twice in one tick",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    for (int i = 0; i < 6; ++i)
        CHECK(r.next(/*max=*/0).empty());
    CHECK(r.next() == kR1);
    *r.now += 600s;
    CHECK(r.f.ledger.take_due_retries(32).empty()); // same tick
    CHECK(r.next() == kR1);                         // the next one
}

TEST_CASE("#10874 ledger: at most 32 are taken per tick, earliest due first, the rest slip",
          "[spark][ack][10874]") {
    static_assert(kArmRetryMaxPerTick == 32);
    Retry10874 r;
    std::vector<std::string> ids;
    for (int i = 10; i < 50; ++i)
        ids.push_back("r" + std::to_string(i));
    r.observe(ids, "/a");
    const auto first = r.next();
    REQUIRE(first.size() == 32);
    const auto second = r.next();
    REQUIRE(second.size() == 32);
    // The eight that slipped are the oldest due now.
    const std::set<std::string> taken(first.begin(), first.end());
    for (std::size_t i = 0; i < 8; ++i)
        CHECK_FALSE(taken.contains(second[i]));
    CHECK(taken.contains(second[8]));
}

TEST_CASE("#10874 ledger: the older observation goes first", "[spark][ack][10874]") {
    Retry10874 r;
    r.observe({"z-old"}, "/a");
    r.observe({"a-new"}, "/b");
    for (int i = 0; i < 4; ++i)
        CHECK(r.next(0).empty());
    CHECK(r.next(1) == std::vector<std::string>{"z-old"});
}

TEST_CASE("#10874 ledger: rules due on the same tick go oldest observation first, not id order",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe({"z-old"}, "/a"); // tick 1, due on tick 2
    r.observe({"a-new"}, "/b"); // tick 2, due on tick 3
    *r.now += 60s;
    REQUIRE(r.f.ledger.take_due_retries(32) == std::vector<std::string>{"z-old"}); // next: tick 3
    CHECK(r.next() == std::vector<std::string>{"z-old", "a-new"});
}

TEST_CASE("#10874 ledger: a committed retry removes the counted failure; a synchronous Armed "
          "does the same",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    SECTION("drained commit") {
        r.f.ledger.add_pending("r1", r.f.committed_sibling("r1", "/b"));
        r.tick();
    }
    SECTION("synchronous Armed") {
        r.f.ledger.note_retry_result("r1", RR::Armed);
    }
    CHECK(r.f.failed_gauge() == 0);
    CHECK(r.f.ledger.failed_id_count_for_test() == 0);
    CHECK(r.f.counts_consistent());
    CHECK_FALSE(r.attempts("r1").has_value());
    CHECK(r.f.ledger.can_advance());
}

TEST_CASE("#10874 ledger: a committed retry of a boot-tagged receipt leaves no boot tag",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    r.f.ledger.add_pending("r1", r.f.committed_sibling("r1", "/b"), /*boot_origin=*/true);
    r.tick();
    CHECK(r.f.failed_gauge() == 0);
    CHECK(r.f.ledger.boot_origin_count_for_test() == 0);
}

TEST_CASE("#10874 ledger: a retry that expires again is not a second failure",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    r.f.ledger.add_pending("r1", r.expired(kR1, "/e")[0]);
    r.tick();
    CHECK(r.f.failed_gauge() == 1);
    CHECK(r.f.counts_consistent());
    CHECK(r.attempts("r1") == std::size_t{1});
}

TEST_CASE("#10874 ledger: nothing is due while an arm of the rule is pending",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    r.f.ledger.add_pending("r1", r.f.hang("r1", "/p"));
    for (int i = 0; i < 6; ++i)
        CHECK(r.next().empty());
    CHECK(r.attempts("r1") == std::size_t{1});
}

TEST_CASE("#10874 ledger: a delta carries the retry state and the retried arm in flight; a full "
          "application and retire() drop the state",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    r.f.ledger.add_pending("r1", r.f.hang("r1", "/p"));
    SECTION("delta omitting the rule") {
        r.f.open_delta({"other"});
        CHECK(r.attempts("r1") == std::size_t{1});
        CHECK(r.f.ledger.pending_count_for_test() == 1); // still watched
        CHECK(r.f.failed_gauge() == 1);
        CHECK(r.next().empty()); // not due while it is in flight
        r.f.b->release_path("/p");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.f.rt->claim_queue_depth_for_test(Rig5459::key_of("/p")) == 0; },
            std::chrono::seconds(10)));
        r.tick();
        CHECK(r.f.failed_gauge() == 0);
        CHECK_FALSE(r.attempts("r1").has_value());
    }
    SECTION("delta naming the rule") {
        r.f.open_delta({"r1"});
        CHECK_FALSE(r.attempts("r1").has_value());
    }
    SECTION("full application") {
        r.f.open_full();
        CHECK_FALSE(r.attempts("r1").has_value());
        CHECK(r.next().empty());
    }
    SECTION("retire") {
        r.f.ledger.retire();
        CHECK_FALSE(r.attempts("r1").has_value());
        CHECK(r.next().empty());
    }
}

TEST_CASE("#10874 ledger: a retried arm that wedges moves the failure, counts it once and "
          "keeps the attempt count",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    auto wedge = r.f.wedge("r1", "/w");
    r.f.ledger.add_pending("r1", wedge);
    bool throw_once = false;
    r.f.ledger.set_drain_fault_hook_for_test(
        [&](GuardianArmAckLedger::DrainFaultSite site, std::string_view) {
            if (throw_once && site == GuardianArmAckLedger::DrainFaultSite::AfterAccounting) {
                throw_once = false;
                throw std::runtime_error("injected");
            }
        });
    std::size_t failed_out = 0;
    // Whether the drain is disturbed: a throw after the move, then a re-drain.
    const bool disturbed = GENERATE(false, true);
    if (disturbed) {
        throw_once = true;
        CHECK_THROWS(r.f.ledger.drain_locked(*r.f.rt, 10, &failed_out));
    }
    r.f.ledger.drain_locked(*r.f.rt, 10, &failed_out);
    CHECK(failed_out == 0);
    CHECK(r.f.failed_gauge() == 1);
    CHECK(r.f.ledger.failed_receipt_count_for_test() == 1);
    CHECK(r.f.ledger.failed_id_count_for_test() == 0);
    CHECK(r.attempts("r1") == std::size_t{1});
    CHECK(r.next().empty()); // a retained wedge is not retried
    r.f.open_delta({"other"});
    CHECK(r.attempts("r1") == std::size_t{1}); // carried with the wedge
    SECTION("late success is adopted") {
        r.f.b->release_path("/w");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.f.rt->claim_queue_depth_for_test(Rig5459::key_of("/w")) == 0; },
            std::chrono::seconds(10)));
        r.tick();
        CHECK(r.f.failed_gauge() == 0);
        CHECK_FALSE(r.attempts("r1").has_value());
    }
    SECTION("late refusal settles it back and ends retrying") {
        r.f.late_failure("/w");
        r.tick();
        CHECK(r.f.ledger.failed_id_count_for_test() == 1);
        CHECK(r.f.failed_gauge() == 1);
        std::size_t due = 0;
        for (int i = 0; i < 40; ++i)
            due += r.next().size();
        CHECK(due == 0);
        CHECK_FALSE(r.attempts("r1").has_value());
    }
}

TEST_CASE("#10874 ledger: a retry that ends Failed stops retrying and stays counted",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    SECTION("drained") {
        r.f.ledger.add_pending("r1", r.f.failed_sibling("r1", "/f"));
        r.tick();
    }
    SECTION("synchronous") { r.f.ledger.note_retry_result("r1", RR::Failed); }
    SECTION("no rule") { r.f.ledger.note_retry_result("r1", RR::NoRule); }
    SECTION("inert") { r.f.ledger.note_retry_result("r1", RR::Inert); }
    CHECK_FALSE(r.attempts("r1").has_value());
    CHECK(r.f.failed_gauge() == 1);
    CHECK(r.f.counts_consistent());
    CHECK(r.next().empty());
}

TEST_CASE("#10874 ledger: the time floor runs from when the attempt finished, not from when "
          "its batch was chosen",
          "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    *r.now += 30s; // earlier rules of the batch took this long
    r.f.ledger.note_retry_result("r1", RR::KeyWedged);
    *r.now += 5s;
    r.tick();
    CHECK(r.f.ledger.take_due_retries(kArmRetryMaxPerTick).empty());
    *r.now += 5s;
    r.tick();
    CHECK(r.f.ledger.take_due_retries(kArmRetryMaxPerTick) == kR1);
}

TEST_CASE("#10874 ledger: a wedged-key refusal keeps the retry state", "[spark][ack][10874]") {
    Retry10874 r;
    r.observe(kR1, "/a");
    REQUIRE(r.next() == kR1);
    r.f.ledger.note_retry_result("r1", RR::KeyWedged);
    CHECK(r.attempts("r1") == std::size_t{1});
    CHECK(r.next() == kR1);
    CHECK(r.f.failed_gauge() == 1);
}
