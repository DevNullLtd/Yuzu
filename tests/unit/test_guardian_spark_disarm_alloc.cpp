/**
 * test_guardian_spark_disarm_alloc.cpp - #10874: an allocation failure on the thread that
 * dispatches a disarm never strands it.
 *
 * A SEPARATE EXECUTABLE for the reason in test_spark_alloc_budget.cpp: it replaces the global
 * operator new. Built only on Linux without a sanitizer.
 *
 * Each case fails the 1st, 2nd, 3rd ... allocation the calling thread makes, one per fresh
 * runtime, until the operation makes no further allocation. After every failure the fault is
 * off and the only help given is what a running agent gets (a repeated detach and the retained
 * disarm sweep); the same key must then arm again. A disarm left Dispatching with no
 * submitter fails that, because the new arm waits behind it until its deadline.
 */

#include "guardian_spark_runtime.hpp"

#include <spdlog/spdlog.h>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <thread>

namespace {
// thread_local: the executor's workers are never failed.
thread_local std::uint64_t g_fail_in = 0; ///< 0 = off, n = fail the nth allocation from here
thread_local bool g_failed = false;

void* allocate(std::size_t n, std::size_t align) noexcept {
    if (g_fail_in != 0 && --g_fail_in == 0) {
        g_failed = true;
        return nullptr;
    }
    const std::size_t want = n == 0 ? 1 : n;
    if (align > alignof(std::max_align_t))
        return std::aligned_alloc(align, (want + align - 1) / align * align);
    return std::malloc(want);
}

void* allocate_or_throw(std::size_t n, std::size_t align) {
    if (void* p = allocate(n, align))
        return p;
    throw std::bad_alloc{};
}
} // namespace

void* operator new(std::size_t n) {
    return allocate_or_throw(n, alignof(std::max_align_t));
}
void* operator new[](std::size_t n) {
    return allocate_or_throw(n, alignof(std::max_align_t));
}
void* operator new(std::size_t n, std::align_val_t a) {
    return allocate_or_throw(n, static_cast<std::size_t>(a));
}
void* operator new[](std::size_t n, std::align_val_t a) {
    return allocate_or_throw(n, static_cast<std::size_t>(a));
}
void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
    return allocate(n, alignof(std::max_align_t));
}
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept {
    return allocate(n, alignof(std::max_align_t));
}
void operator delete(void* p) noexcept {
    std::free(p);
}
void operator delete[](void* p) noexcept {
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}
void operator delete[](void* p, std::size_t) noexcept {
    std::free(p);
}
void operator delete(void* p, std::align_val_t) noexcept {
    std::free(p);
}
void operator delete[](void* p, std::align_val_t) noexcept {
    std::free(p);
}
void operator delete(void* p, std::size_t, std::align_val_t) noexcept {
    std::free(p);
}
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept {
    std::free(p);
}
void operator delete(void* p, const std::nothrow_t&) noexcept {
    std::free(p);
}
void operator delete[](void* p, const std::nothrow_t&) noexcept {
    std::free(p);
}

using namespace yuzu::agent;

namespace {

struct Reader : IStateReader {
    ReadResult<FileSnapshot> read_file(const FileSparkParams&, const FileReadPlan&) override {
        return read_known(FileSnapshot{.exists = true, .size = 4, .hash = "h"});
    }
    RegistryRead read_registry(const RegistrySparkParams&, const RegistryReadPlan&) override {
        return {};
    }
    ReadResult<ServiceRunState> read_service(const ServiceSparkParams&) override {
        return read_known(ServiceRunState::Running);
    }
    void request_stop() noexcept override {}
};

struct Backend : ISparkBackend {
    std::atomic<std::uint64_t> next{1};
    std::atomic<bool> throw_next_disarm{false};
    std::atomic<std::uint64_t> disarmed{0};
    std::expected<std::uint64_t, std::string> arm(const SparkSpec&) override { return next++; }
    void disarm(std::uint64_t) override {
        if (throw_next_disarm.exchange(false))
            throw std::runtime_error("disarm failed");
        ++disarmed;
    }
    /// Every subscription handed out has been disarmed.
    bool all_disarmed() const { return disarmed.load() == next.load() - 1; }
};

/// Longer than any small-string buffer, so a copy of the key allocates.
const SparkSpec kSpec{SparkType::File, FileSparkParams{"/" + std::string(200, 'k')}};
const SparkSpec kOtherSpec{SparkType::File, FileSparkParams{"/" + std::string(200, 'm')}};

RuleAssertion rule(const std::string& id) {
    RuleAssertion a;
    a.kind = AssertionKind::FileExists;
    a.rule_id = id;
    a.expect_present = true;
    return a;
}

struct Rig {
    std::shared_ptr<Backend> backend = std::make_shared<Backend>();
    std::shared_ptr<GuardianSparkRuntime> rt = std::make_shared<GuardianSparkRuntime>(
        std::make_shared<Reader>(), backend,
        GuardianSparkRuntime::Config{.backend_op_deadline = std::chrono::seconds(2)});
    Rig() { REQUIRE(rt->attach_rule("r", kSpec, rule("r"), true)); }

    void settle() const {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (rt->io_executor_stats_for_test().active_total != 0 &&
               std::chrono::steady_clock::now() < until)
            std::this_thread::yield();
    }
    /// What a running agent does next, then a re-arm on the same key.
    bool key_can_arm_again(const SparkSpec& spec) {
        rt->detach_rule("r");
        settle();
        rt->redrive_retained_disarms();
        settle();
        if (!rt->attach_rule("again", spec, rule("again"), true).has_value())
            return false;
        rt->detach_all();
        settle();
        rt->redrive_retained_disarms();
        settle();
        return true;
    }
};

/// Run `op` on a fresh rig with its nth allocation failing; false once `op` has no nth.
template <class Prepare, class Op>
bool survives_failure_at(std::uint64_t n, Prepare prepare, Op op, const SparkSpec& spec = kSpec) {
    Rig rig;
    prepare(rig);
    g_failed = false;
    g_fail_in = n;
    try {
        op(rig);
    } catch (const std::bad_alloc&) {}
    g_fail_in = 0;
    const bool injected = g_failed;
    rig.settle();
    INFO("failed allocation #" << n);
    CHECK(rig.key_can_arm_again(spec));
    CHECK(rig.backend->all_disarmed());
    return injected;
}

constexpr std::uint64_t kMaxAllocations = 500;

} // namespace

TEST_CASE("#10874: a failed allocation during a detach never strands the disarm",
          "[spark][runtime][liveness][10874]") {
    spdlog::set_level(spdlog::level::off);
    std::uint64_t n = 1;
    while (n < kMaxAllocations &&
           survives_failure_at(n, [](Rig&) {}, [](Rig& r) { r.rt->detach_rule("r"); }))
        ++n;
    CHECK(n > 1); // the fault was injected at least once
    CHECK(n < kMaxAllocations);
}

TEST_CASE("#10874: a failed allocation during the retained disarm sweep never strands it",
          "[spark][runtime][liveness][10874]") {
    spdlog::set_level(spdlog::level::off);
    const auto retain = [](Rig& r) {
        r.backend->throw_next_disarm = true;
        r.rt->detach_rule("r");
        r.settle();
        REQUIRE(r.rt->disarm_retained() == 1);
    };
    std::uint64_t n = 1;
    while (n < kMaxAllocations &&
           survives_failure_at(n, retain, [](Rig& r) { r.rt->redrive_retained_disarms(); }))
        ++n;
    CHECK(n > 1);
    CHECK(n < kMaxAllocations);
}

TEST_CASE("#10874: a failed allocation while a rule moves key never strands the new arm",
          "[spark][runtime][liveness][10874]") {
    spdlog::set_level(spdlog::level::off);
    const auto move = [](Rig& r) {
        (void)r.rt->attach_rule("r", kOtherSpec, rule("r"), true);
    };
    std::uint64_t n = 1;
    while (n < kMaxAllocations && survives_failure_at(n, [](Rig&) {}, move, kOtherSpec))
        ++n;
    CHECK(n > 1);
    CHECK(n < kMaxAllocations);
}
