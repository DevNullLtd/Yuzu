// test_guardian_spark_reapply_skip_engine.cpp - #4415 PR-A, ENGINE level, RED-FIRST.
//
// What this pins. Before #4415 every full_sync push tore down and re-armed EVERY Spark rule
// (GuardianSparkRuntime::detach_all() then a fresh attach per rule), so one stuck key made the
// whole ruleset pay a teardown + re-arm per Reapply, and an identical healthy re-push was not free
// either. PR-A replaced that with a per-rule skip (a rule that is already healthy and unchanged is
// left alone) and a full_sync detach scoped to the rules ABSENT from the push. These cases drive
// the REAL GuardianEngine (prefer_spark=true) + REAL SparkEngine + the real runtime / ack ledger /
// io executor with a counting fake ISparkMechanism, and assert EFFECT SETS (per-key watch/unwatch
// calls, the mechanism's live watch set, lifecycle and compliant outbox entries, the ack ledger's
// stats, the held generation in memory and on disk). They never assert on "applied" or arm_stats
// alone.
//
// COLOUR TAXONOMY (the report that accompanies this file states which is which):
//   RED-BY-DESIGN   fails on the baseline (origin/dev) at an effect assertion that names the
//                   storm ("expected watch==1 on a healthy sibling, got 2"). Turns green when the
//                   skip lands.
//   GUARD           deliberately GREEN on the baseline: it pins the other side of a skip term (an
//                   Unknown rule, a faulted subscription, an empty baseline seed must still be
//                   REBUILT). A guard is the only thing that stops "skip everything" from passing.
//                   Every guarded case also carries a sibling-untouched assertion, so the CASE as a
//                   whole is red on the baseline while its "rebuilt" half is a guard.
//
// MUTATION TARGETS (each case is built to go red under at least one): delete the skip branch; delete
// the scoped full_sync filter; drop the content term; drop the claims-empty term; drop the faulted
// bit; drop the backend-health term (the probe in attach_core, the sweep in detach_rules_except).
// See each case's `Mutations:` line.
//
// Effect assertions are CHECK, never REQUIRE, so a red case runs to its end and reports every
// mismatch; REQUIRE is reserved for SETUP PREMISES. No sleeps: every wait is spin_until on an
// observable event, and "this did not change" is asserted after a stable-signature settle.
//
// Rules are FILE-typed on real temp files (deterministic Known state on every OS) except where a
// case needs a hung arm on a DIFFERENT io class from its healthy siblings, which uses one Service
// rule that is never evaluated while hung. The File mechanism is a fake: the real one is Windows-only.

#include <yuzu/agent/guardian_engine.hpp>
#include <yuzu/agent/guardian_rebuild_tally.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp> // sha256_file

#include "guaranteed_state.pb.h"
#include "guardian_arm_ack.hpp" // kWedgeSuppressMaxDecisions
#include "guardian_arm_heartbeat.hpp"
#include "guardian_convergence_scheduler.hpp" // sweep_lane (#5718 S6)
#include "guardian_health_heartbeat.hpp"      // GuardianSparkFaultStats (#7658)
#include "guardian_baseline_persister.hpp"
#include "guardian_outbox.hpp"
#include "guardian_spark_bridge.hpp" // spark_spec_from_rule / rule_assertion_from_rule (#5718 A3.7)
#include "guardian_spark_runtime.hpp"
#include "spark_engine.hpp"
#include "spark_mechanism.hpp"

#include "test_helpers.hpp"
#include "test_log_capture.hpp" // LogCapture (the probe-guarded emission test)

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>
#include <sqlite3.h> // the KV write-effect probe (a second connection with row triggers)

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace gpb = ::yuzu::guardian::v1;
using yuzu::agent::FileSparkParams;
using yuzu::agent::GuardianBaselinePersister;
using yuzu::agent::GuardianEngine;
using yuzu::agent::ISparkMechanism;
using yuzu::agent::KvStore;
using yuzu::agent::OutboxDomain;
using yuzu::agent::OutboxEntry;
using yuzu::agent::SendResult;
using yuzu::agent::ServiceSparkParams;
using yuzu::agent::SparkEmitFn;
using yuzu::agent::SparkEngine;
using yuzu::agent::SparkFaultFn;
using yuzu::agent::SparkMechanismStats;
using yuzu::agent::SparkParams;
using yuzu::agent::SparkSpec;
using yuzu::agent::SparkType;

namespace {

using namespace std::chrono_literals;

// ---------------------------------------------------------------------------------------------
// A counting fake mechanism. Per-key counters are taken at ENTRY (before any gate), so "this key
// was not touched" is exact; the hang gate is the one-shot shape FakeServiceMechanism uses.
// ---------------------------------------------------------------------------------------------
class CountingMechanism final : public ISparkMechanism {
public:
    void start(SparkEmitFn, SparkFaultFn fault) override {
        std::lock_guard<std::mutex> lk{mu_};
        fault_ = std::move(fault);
    }

    std::expected<void, std::string> watch(const std::string& key, const SparkParams&) override {
        if (refuse_.load(std::memory_order_relaxed))
            return std::unexpected("forced watch refusal");
        bool hang = false;
        {
            std::lock_guard<std::mutex> lk{mu_};
            ++counts_[key].watch;
            ++total_watch_;
            const int ordinal = ++ordinal_;
            hang = hang_next_;
            hang_next_ = false;
            if (hang_ordinal_ != 0 && ordinal == hang_ordinal_) {
                hang = true;
                hang_ordinal_ = 0;
            }
            if (hang)
                hung_key_ = key;
        }
        if (hang) {
            std::unique_lock<std::mutex> gate{gate_mu_};
            entered_hang_ = true;
            gate_cv_.notify_all();
            gate_cv_.wait(gate, [this] { return released_; });
            if (late_refuse_.load(std::memory_order_relaxed))
                return std::unexpected("forced late watch refusal");
        }
        std::lock_guard<std::mutex> lk{mu_};
        watched_.insert(key);
        return {};
    }

    void unwatch(const std::string& key) override {
        bool hang = false;
        {
            std::lock_guard<std::mutex> lk{mu_};
            ++counts_[key].unwatch;
            ++total_unwatch_;
            watched_.erase(key);
            hang = hang_next_unwatch_;
            hang_next_unwatch_ = false;
        }
        if (hang) { // #5547: a compensating teardown that never returns (CompensationPending)
            std::unique_lock<std::mutex> gate{gate_mu_};
            entered_unwatch_ = true;
            gate_cv_.notify_all();
            gate_cv_.wait(gate, [this] { return unwatch_released_; });
        }
    }

    void stop() override {}
    [[nodiscard]] SparkMechanismStats stats() const override { return {}; }

    // ---- control ----
    void refuse_watches() { refuse_.store(true, std::memory_order_relaxed); }
    std::atomic<bool> refuse_{false};
    void hang_next_watch() {
        std::lock_guard<std::mutex> lk{mu_};
        hang_next_ = true;
    }
    /// The Nth watch() to ENTER this mechanism (1-based) hangs; SparkEngine serialises a type's
    /// mechanism calls, so for one type this is the lock order.
    void hang_watch_ordinal(int n) {
        std::lock_guard<std::mutex> lk{mu_};
        hang_ordinal_ = n;
    }
    void set_late_refuse() { late_refuse_.store(true, std::memory_order_relaxed); }
    /// #5547: the next unwatch() to ENTER this mechanism parks until release_unwatch().
    void hang_next_unwatch() {
        std::lock_guard<std::mutex> lk{mu_};
        hang_next_unwatch_ = true;
    }
    bool wait_entered_unwatch(std::chrono::seconds t) {
        std::unique_lock<std::mutex> gate{gate_mu_};
        return gate_cv_.wait_for(gate, t, [this] { return entered_unwatch_; });
    }
    void release_unwatch() {
        {
            std::lock_guard<std::mutex> gate{gate_mu_};
            unwatch_released_ = true;
        }
        gate_cv_.notify_all();
    }
    bool wait_entered_hang(std::chrono::seconds t) {
        std::unique_lock<std::mutex> gate{gate_mu_};
        return gate_cv_.wait_for(gate, t, [this] { return entered_hang_; });
    }
    void release_hang() {
        {
            std::lock_guard<std::mutex> gate{gate_mu_};
            released_ = true;
        }
        gate_cv_.notify_all();
    }
    /// A mechanism-reported fault / recovery on `key` (what an OS handle going deaf looks like).
    void fire_fault(const std::string& key, bool faulted, const std::string& reason) {
        SparkFaultFn f;
        {
            std::lock_guard<std::mutex> lk{mu_};
            f = fault_;
        }
        REQUIRE(static_cast<bool>(f));
        f(key, faulted, reason);
    }

    // ---- observation ----
    int watch_calls(const std::string& key) {
        std::lock_guard<std::mutex> lk{mu_};
        const auto it = counts_.find(key);
        return it == counts_.end() ? 0 : it->second.watch;
    }
    int unwatch_calls(const std::string& key) {
        std::lock_guard<std::mutex> lk{mu_};
        const auto it = counts_.find(key);
        return it == counts_.end() ? 0 : it->second.unwatch;
    }
    int total_watch() {
        std::lock_guard<std::mutex> lk{mu_};
        return total_watch_;
    }
    int total_unwatch() {
        std::lock_guard<std::mutex> lk{mu_};
        return total_unwatch_;
    }
    std::set<std::string> watched_snapshot() {
        std::lock_guard<std::mutex> lk{mu_};
        return watched_;
    }
    std::string hung_key() {
        std::lock_guard<std::mutex> lk{mu_};
        return hung_key_;
    }

private:
    struct KeyCounts {
        int watch{0};
        int unwatch{0};
    };
    std::mutex mu_;
    std::map<std::string, KeyCounts> counts_;
    std::set<std::string> watched_;
    SparkFaultFn fault_;
    int total_watch_{0};
    int total_unwatch_{0};
    int ordinal_{0};
    bool hang_next_{false};
    int hang_ordinal_{0};
    std::string hung_key_;
    std::atomic<bool> late_refuse_{false};
    std::mutex gate_mu_;
    std::condition_variable gate_cv_;
    bool entered_hang_{false};
    bool released_{false};
    bool hang_next_unwatch_{false};  // guarded by mu_
    bool entered_unwatch_{false};    // guarded by gate_mu_
    bool unwatch_released_{false};   // guarded by gate_mu_
};

// ---------------------------------------------------------------------------------------------
// Rule builders (the originals live in another test file's anonymous namespace).
// ---------------------------------------------------------------------------------------------
gpb::GuaranteedStateRule file_rule(const std::string& id, const fs::path& path,
                                   const std::string& name = {}) {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(name.empty() ? id : name);
    r.set_enabled(true);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("file-change");
    auto* a = r.mutable_assertion();
    a->set_type("file-exists");
    (*a->mutable_params())["path"] = path.string();
    return r;
}

// file-hash-equals; no authored expected_hash => baseline-on-arm (#4045).
gpb::GuaranteedStateRule file_hash_rule(const std::string& id, const fs::path& path) {
    gpb::GuaranteedStateRule r = file_rule(id, path);
    r.mutable_assertion()->set_type("file-hash-equals");
    return r;
}

gpb::GuaranteedStateRule service_rule(const std::string& id, const std::string& service) {
    gpb::GuaranteedStateRule r;
    r.set_rule_id(id);
    r.set_name(id);
    r.set_enabled(true);
    r.set_enforcement_mode("audit");
    r.mutable_spark()->set_type("service-status-change");
    auto* a = r.mutable_assertion();
    a->set_type("service-running");
    (*a->mutable_params())["service_name"] = service;
    return r;
}

/// Serialised ONCE and re-sent byte-for-byte, so an "identical re-push" is genuinely identical
/// (the same content id), never a rebuilt proto that merely compares equal.
std::string push_bytes(const std::vector<gpb::GuaranteedStateRule>& rules, std::uint64_t generation,
                       bool full_sync = true, bool emit_verdicts = false) {
    gpb::GuaranteedStatePush p;
    p.set_full_sync(full_sync);
    p.set_policy_generation(generation);
    p.set_emit_verdicts(emit_verdicts); // #5718: false (the proto3 default) is not serialised
    for (const auto& r : rules)
        *p.add_rules() = r;
    return p.SerializeAsString();
}

std::string file_key(const fs::path& p) {
    return yuzu::agent::spark_key(SparkSpec{SparkType::File, FileSparkParams{p.string()}});
}
std::string service_key(const std::string& name) {
    return yuzu::agent::spark_key(SparkSpec{SparkType::Service, ServiceSparkParams{name}});
}

fs::path unique_kv_path() {
#ifdef _WIN32
    const std::string uid = "_win";
#else
    const std::string uid = "_" + std::to_string(static_cast<unsigned long>(::geteuid()));
#endif
    const auto dir = fs::temp_directory_path() / ("yuzu_test_guardian_4415pra" + uid);
    return dir / (yuzu::test::unique_temp_path("skip_").filename().string() + ".db");
}

constexpr std::uint64_t kGen = 5;
constexpr std::string_view kKvNs = "__guardian__";
constexpr std::string_view kKvGenKey = "meta:policy_generation";

// ---------------------------------------------------------------------------------------------
// The rig: a restartable GuardianEngine (prefer_spark=true) over ONE on-disk KV, a SparkEngine with
// a File and a Service counting mechanism, and a send sink that records every outbox entry.
// ---------------------------------------------------------------------------------------------
struct Rig {
    yuzu::test::TempDbFile db{unique_kv_path()}; // declared first: destroyed last
    yuzu::test::TempDir dir{"yuzu_test_4415pra_"};
    std::unique_ptr<KvStore> kv;
    std::unique_ptr<SparkEngine> spark;
    CountingMechanism* fm{nullptr}; // File; owned by `spark`
    CountingMechanism* sm{nullptr}; // Service; owned by `spark`
    std::unique_ptr<GuardianEngine> engine;
    std::mutex sent_mu;
    std::vector<OutboxEntry> sent;
    bool prefer_spark{true}; ///< false = the production configuration (legacy guards detect)
    /// #5718: while set, the send sink answers Retain and records nothing, so the Spark outbox
    /// holds what it is given (the drain worker stops at the first Retain).
    std::atomic<bool> hold_sink{false};
    /// #5718: the boot epoch handed to the engine (UP-14). 0, the default, sends no ordering pair;
    /// the #5718 cases set a non-zero value so a verdict's (boot_epoch, seq) pair can be asserted.
    std::uint64_t boot_epoch{0};
    /// #5718: 0 keeps the production outbox capacity; otherwise applied before wire_spark_engine.
    std::size_t spark_outbox_capacity{0};
    /// #5718: 0 keeps the drain worker's production backstop; otherwise a shorter one, so a
    /// released sink drains promptly. Applied before wire_spark_engine.
    std::uint64_t drain_periodic_ms{0};

    Rig() {
        fs::create_directories(dir.path);
        fs::create_directories(db.path.parent_path());
    }
    Rig(const Rig&) = delete;
    Rig& operator=(const Rig&) = delete;
    ~Rig() { close(); }

    /// One engine incarnation in the PRODUCTION boot order (wire_spark_engine before start_local).
    /// A claim deadline of an hour means only the synthetic clock ever expires a claim.
    /// `before_start_local` (#5718) runs after wire_spark_engine and before start_local, so a case
    /// can attach rules directly to the runtime ahead of the boot re-arm walk.
    void open(std::function<void(const std::string&)> rearm_hook = nullptr,
              std::function<void(Rig&)> before_start_local = nullptr) {
        auto opened = KvStore::open(db.path);
        REQUIRE(opened.has_value());
        kv = std::make_unique<KvStore>(std::move(*opened));
        spark = std::make_unique<SparkEngine>();
        auto f = std::make_unique<CountingMechanism>();
        CountingMechanism* const file_mech = f.get();
        REQUIRE(spark->register_mechanism(SparkType::File, std::move(f)).has_value());
        fm = file_mech; // aliased only once the SparkEngine owns it
        auto s = std::make_unique<CountingMechanism>();
        CountingMechanism* const service_mech = s.get();
        REQUIRE(spark->register_mechanism(SparkType::Service, std::move(s)).has_value());
        sm = service_mech;
        spark->start();
        {
            std::lock_guard<std::mutex> lk{sent_mu};
            sent.clear();
        }
        engine = std::make_unique<GuardianEngine>(kv.get(), "agent-4415", prefer_spark, boot_epoch);
        engine->set_spark_backend_op_deadline_for_test(std::chrono::hours(1));
        if (spark_outbox_capacity != 0)
            engine->set_spark_outbox_capacity_for_test(spark_outbox_capacity);
        if (drain_periodic_ms != 0)
            engine->set_drain_worker_timing_for_test(drain_periodic_ms);
        if (rearm_hook)
            engine->set_rearm_fault_hook_for_test(std::move(rearm_hook));
        engine->wire_spark_engine(spark.get(), /*spark_disabled_by_config=*/false,
                                  [this](const OutboxEntry& e) {
                                      if (hold_sink.load(std::memory_order_acquire))
                                          return SendResult::Retain;
                                      std::lock_guard<std::mutex> lk{sent_mu};
                                      sent.push_back(e);
                                      return SendResult::Sent;
                                  });
        if (before_start_local)
            before_start_local(*this);
        REQUIRE(engine->start_local().has_value());
        if (prefer_spark)
            REQUIRE(engine->spark_availability() == GuardianEngine::SparkAvailability::Available);
    }

    /// Releases every gate FIRST (a parked worker would otherwise outlive the engine that owns its
    /// claim), waits (bounded, no REQUIRE: this also runs from the destructor) for the workers,
    /// then tears down in production order: engine, SparkEngine, KV.
    void close() {
        if (fm) {
            fm->release_hang();
            fm->release_unwatch();
        }
        if (sm) {
            sm->release_hang();
            sm->release_unwatch();
        }
        if (engine) {
            if (!yuzu::test::spin_until([&] { return engine->active_io_workers() == 0; }, 10s))
                FAIL_CHECK("Rig::close: a backend worker was still alive after every gate was released");
        }
        engine.reset();
        if (spark)
            spark->stop();
        spark.reset();
        fm = nullptr;
        sm = nullptr;
        kv.reset();
    }

    fs::path make_file(const std::string& name, const std::string& content = "x") {
        const fs::path p = dir.path / name;
        std::ofstream o(p, std::ios::binary | std::ios::trunc);
        o << content;
        REQUIRE(o.good());
        return p;
    }

    yuzu::agent::GuardianSparkRuntime& rt() {
        auto* r = engine->spark_runtime_for_test();
        REQUIRE(r != nullptr);
        return *r;
    }

    void dispatch(const std::string& bytes) {
        const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*engine, bytes);
        REQUIRE(dr.exit_code == 0);
    }

    // ---- outbox observation ----
    std::size_t count_entries(OutboxDomain d, const std::string& rule_id = {},
                              const std::string& kind = {}) {
        std::lock_guard<std::mutex> lk{sent_mu};
        return static_cast<std::size_t>(std::count_if(sent.begin(), sent.end(), [&](const OutboxEntry& e) {
            return e.domain == d && (rule_id.empty() || e.rule_id == rule_id) &&
                   (kind.empty() || e.lifecycle_kind == kind);
        }));
    }
    std::size_t lifecycle(const std::string& rule_id = {}, const std::string& kind = {}) {
        return count_entries(OutboxDomain::Lifecycle, rule_id, kind);
    }
    std::size_t compliant_events(const std::string& rule_id = {}) {
        std::lock_guard<std::mutex> lk{sent_mu};
        return static_cast<std::size_t>(std::count_if(sent.begin(), sent.end(), [&](const OutboxEntry& e) {
            return e.domain == OutboxDomain::Compliance && e.drift.compliant &&
                   (rule_id.empty() || e.rule_id == rule_id);
        }));
    }
    std::size_t health_events(const std::string& rule_id, bool healthy) {
        std::lock_guard<std::mutex> lk{sent_mu};
        return static_cast<std::size_t>(std::count_if(sent.begin(), sent.end(), [&](const OutboxEntry& e) {
            return e.domain == OutboxDomain::Health && e.rule_id == rule_id && e.healthy == healthy;
        }));
    }

    // ---- waits (event-driven) ----
    bool wait_armed(std::size_t n, std::chrono::milliseconds t = 15s) {
        return yuzu::test::spin_until(
            [&] {
                engine->journal_maintenance_tick();
                return engine->spark_armed_rule_count() == n;
            },
            t);
    }
    bool wait_compliant(const std::vector<std::string>& ids, std::chrono::milliseconds t = 15s) {
        return yuzu::test::spin_until(
            [&] {
                return std::all_of(ids.begin(), ids.end(),
                                   [&](const std::string& id) { return compliant_events(id) >= 1; });
            },
            t);
    }
    bool wait_generation(std::uint64_t g, std::chrono::milliseconds t = 15s) {
        return yuzu::test::spin_until(
            [&] {
                engine->journal_maintenance_tick();
                return engine->policy_generation() == g;
            },
            t);
    }
    std::optional<std::uint64_t> persisted_generation() {
        const auto v = kv->get(kKvNs, kKvGenKey);
        if (!v)
            return std::nullopt;
        return static_cast<std::uint64_t>(std::stoull(*v));
    }
    /// The generation is HELD: neither the in-memory nor the durable value has moved.
    void require_generation_held() {
        REQUIRE(engine->policy_generation() == 0);
        REQUIRE(persisted_generation().value_or(0) == 0);
    }

    /// Ticks the heartbeat maintenance and polls a state signature until it has been unchanged
    /// for `stable` consecutive polls. This is how "nothing happened" is asserted without a sleep:
    /// settle, snapshot, push, settle, compare. The signature covers every observable a rebuild
    /// moves (mechanism calls, outbox entries, ledger, workers, armed set).
    bool settle(int stable = 10, std::chrono::milliseconds t = 10s) {
        using Sig = std::array<std::uint64_t, 9>;
        const auto sig = [&]() -> Sig {
            std::uint64_t sent_n = 0;
            {
                std::lock_guard<std::mutex> lk{sent_mu};
                sent_n = sent.size();
            }
            return {static_cast<std::uint64_t>(fm->total_watch()),
                    static_cast<std::uint64_t>(fm->total_unwatch()),
                    static_cast<std::uint64_t>(sm->total_watch()),
                    static_cast<std::uint64_t>(sm->total_unwatch()),
                    sent_n,
                    engine->ack_pending_count_for_test(),
                    engine->active_io_workers(),
                    engine->spark_armed_rule_count(),
                    engine->ack_failed_receipt_count_for_test()};
        };
        Sig last = sig();
        int same = 0;
        return yuzu::test::spin_until(
            [&] {
                engine->journal_maintenance_tick();
                const Sig now = sig();
                if (now == last)
                    ++same;
                else {
                    same = 0;
                    last = now;
                }
                return same >= stable;
            },
            t);
    }

    /// settle() plus the quiescence a stable signature alone does not prove: exactly `armed`
    /// rules armed, no arm acknowledgement still pending and no backend worker alive. For the
    /// cases whose healthy rules must have finished, unlike the hung-arm cases that settle on
    /// purpose with a worker parked.
    bool settle_idle(std::size_t armed, std::chrono::milliseconds t = 10s) {
        if (!settle(10, t))
            return false;
        return yuzu::test::spin_until(
            [&] {
                engine->journal_maintenance_tick();
                return engine->spark_armed_rule_count() == armed &&
                       engine->ack_pending_count_for_test() == 0 &&
                       engine->active_io_workers() == 0;
            },
            t);
    }
};

/// `key` was armed exactly once and never torn down on `m`.
void check_untouched(CountingMechanism& m, const std::string& what, const std::string& key) {
    CAPTURE(what);
    CHECK(m.watch_calls(key) == 1);
    CHECK(m.unwatch_calls(key) == 0);
}
/// `key` was rebuilt exactly once: one teardown and one more arm.
void check_rebuilt_once(CountingMechanism& m, const std::string& what, const std::string& key) {
    CAPTURE(what);
    CHECK(m.watch_calls(key) == 2);
    CHECK(m.unwatch_calls(key) == 1);
}

// ---------------------------------------------------------------------------------------------
// Wedge scaffolding shared by cases 6, 7, 9a and 9b: one hung arm (expired by the synthetic clock
// into a retained wedge), generation 5 held, the held pushes Suppressed up to the safety valve.
// ---------------------------------------------------------------------------------------------

/// Waits for `hm`'s hang to be entered, for `expected_armed` rules to commit, wedges the hung
/// claim with the synthetic clock, drains the ledger, and verifies generation 5 is HELD.
/// Returns the hung key.
std::string park_and_wedge(Rig& r, CountingMechanism& hm, std::size_t expected_armed) {
    REQUIRE(hm.wait_entered_hang(30s)); // event-driven: the arm is IN watch()
    const std::string hk = hm.hung_key();
    REQUIRE_FALSE(hk.empty());
    REQUIRE(r.wait_armed(expected_armed));
    auto& rt = r.rt(); // once, outside every poll (rt() holds a REQUIRE)
    REQUIRE(yuzu::test::spin_until([&] { return rt.active_backend_op_workers() == 1; }, 10s));
    REQUIRE(rt.claim_queue_depth_for_test(hk) == 1);
    REQUIRE(rt.expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 2h) == 1);
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.engine->journal_maintenance_tick();
            return r.engine->ack_pending_count_for_test() == 0;
        },
        10s));
    r.require_generation_held();
    const auto s = r.engine->arm_stats();
    REQUIRE(s.has_value());
    REQUIRE(s->failed == 1); // the wedge is the one retained failure suppression keys on
    REQUIRE(s->pending == 0);
    return hk;
}

/// One identical re-push while the generation is held and the wedge is outstanding: it must be
/// SUPPRESSED (nothing reaches either mechanism, the open application survives, the detach epoch
/// does not move, nothing is acknowledged).
void suppressed_repush(Rig& r, const std::string& bytes, const std::string& hung_key) {
    const int fw = r.fm->total_watch(), fu = r.fm->total_unwatch();
    const int sw = r.sm->total_watch(), su = r.sm->total_unwatch();
    auto& rt = r.rt();
    const auto epoch = rt.application_fence_for_test().first;
    r.dispatch(bytes);
    const auto s = r.engine->arm_stats();
    REQUIRE(s.has_value());
    CHECK(s->pending == 0);
    CHECK(s->failed == 1); // a Reapply would begin a new application (failed 0)
    CHECK(r.fm->total_watch() == fw);
    CHECK(r.fm->total_unwatch() == fu);
    CHECK(r.sm->total_watch() == sw);
    CHECK(r.sm->total_unwatch() == su);
    CHECK(rt.claim_queue_depth_for_test(hung_key) == 1);
    CHECK(rt.application_fence_for_test().first == epoch); // a pure hold never moves the epoch
    r.engine->journal_maintenance_tick();
    r.require_generation_held();
}
void suppressed_repushes(Rig& r, const std::string& bytes, const std::string& hung_key, int n) {
    for (int i = 0; i < n; ++i)
        suppressed_repush(r, bytes, hung_key);
}

/// Waits for the released hung call's completion callback to FINISH: the worker has returned and
/// the claim is gone from its key's FIFO.
void await_late_result_landed(Rig& r, const std::string& hung_key) {
    auto& rt = r.rt();
    REQUIRE(yuzu::test::spin_until(
        [&] { return rt.active_backend_op_workers() == 0 && rt.claim_queue_depth_for_test(hung_key) == 0; },
        10s));
}

constexpr int kValve = static_cast<int>(yuzu::agent::kWedgeSuppressMaxDecisions);

/// #5547: counts reconcile_rule_locked's attach step per rule id, and can make it throw once for
/// one id. The engine's post-attach hook fires once per attach_rule call, so a count that does
/// not move across a push proves apply_rules did not reconcile the rule (a Suppressed retry),
/// and one that moves proves it did (a Reapply). A throw there reaches apply_rules' per-rule
/// firewall exactly like any other reconcile throw. Held by shared_ptr so the engine's copy of
/// the hook never outlives it.
struct AttachProbe {
    std::mutex mu;
    std::map<std::string, int> calls;
    std::string throw_for; ///< consumed on first use
    int count(const std::string& id) {
        std::lock_guard<std::mutex> lk{mu};
        const auto it = calls.find(id);
        return it == calls.end() ? 0 : it->second;
    }
    void throw_once(std::string id) {
        std::lock_guard<std::mutex> lk{mu};
        throw_for = std::move(id);
    }
};
std::shared_ptr<AttachProbe> install_attach_probe(Rig& r) {
    auto probe = std::make_shared<AttachProbe>();
    r.engine->set_post_attach_hook_for_test([probe](const std::string& id) {
        bool do_throw = false;
        {
            std::lock_guard<std::mutex> lk{probe->mu};
            ++probe->calls[id];
            if (!probe->throw_for.empty() && probe->throw_for == id) {
                probe->throw_for.clear();
                do_throw = true;
            }
        }
        if (do_throw)
            throw std::runtime_error("injected post-attach throw");
    });
    return probe;
}

/// Ticks until the ledger has nothing pending (every accepted arm has been drained).
void drain_until_idle(Rig& r) {
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.engine->journal_maintenance_tick();
            return r.engine->ack_pending_count_for_test() == 0;
        },
        10s));
}

/// A bounded COUNT of ticks (not a wait): nothing re-arms or acknowledges on its own, so after
/// this a held generation has been given every chance to advance.
void tick_n(Rig& r, int n = 20) {
    for (int i = 0; i < n; ++i)
        r.engine->journal_maintenance_tick();
}

} // namespace

// =================================================================================================
// 1. An identical full_sync re-push of R healthy rules touches NO healthy rule.
//    RED-BY-DESIGN. Mutations: delete the skip branch (red).
// =================================================================================================
TEST_CASE("#4415 PR-A (1): an identical full_sync re-push of R healthy rules touches no rule - no "
          "watch, no unwatch, the live watch set, lifecycle and compliant entries all unchanged",
          "[spark][guardian][reconcile][4415prA]") {
    constexpr int R = 5;
    Rig r;
    r.open();
    std::vector<gpb::GuaranteedStateRule> rules;
    std::vector<std::string> ids, keys;
    for (int i = 0; i < R; ++i) {
        const auto p = r.make_file("t" + std::to_string(i));
        ids.push_back("r" + std::to_string(i));
        keys.push_back(file_key(p));
        rules.push_back(file_rule(ids.back(), p));
    }
    const std::string bytes = push_bytes(rules, kGen);

    r.dispatch(bytes);
    REQUIRE(r.wait_armed(R));
    REQUIRE(r.wait_compliant(ids));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    for (const auto& k : keys)
        REQUIRE(r.fm->watch_calls(k) == 1);
    const auto watched_before = r.fm->watched_snapshot();
    REQUIRE(watched_before.size() == R);
    const auto lifecycle_before = r.lifecycle();
    const auto compliant_before = r.compliant_events();
    std::map<std::string, std::size_t> compliant_by_rule;
    for (const auto& id : ids)
        compliant_by_rule[id] = r.compliant_events(id);
    REQUIRE(lifecycle_before == R);

    r.dispatch(bytes); // byte-identical re-push
    CHECK(r.settle_idle(R));

    // Headline: the whole ruleset's mechanism traffic across the identical re-push.
    CHECK(r.fm->total_watch() == R);
    CHECK(r.fm->total_unwatch() == 0);
    CHECK(r.fm->watched_snapshot() == watched_before);
    for (int i = 0; i < R; ++i)
        check_untouched(*r.fm, ids[i], keys[i]);
    CHECK(r.lifecycle() == lifecycle_before);
    CHECK(r.compliant_events() == compliant_before);
    for (const auto& id : ids) {
        CAPTURE(id);
        CHECK(r.lifecycle(id, "disarmed") == 0);
        CHECK(r.compliant_events(id) == compliant_by_rule[id]);
    }
    CHECK(r.engine->spark_armed_rule_count() == R);
    CHECK(r.engine->policy_generation() == kGen);
}

TEST_CASE("fix path: a push restarts a rule's fix policy, the server's retry of it does not",
          "[spark][guardian][reconcile][fix]") {
    constexpr int R = 2;
    Rig r;
    r.open();
    std::vector<gpb::GuaranteedStateRule> rules;
    std::vector<std::string> ids;
    for (int i = 0; i < R; ++i) {
        ids.push_back("r" + std::to_string(i));
        rules.push_back(file_rule(ids.back(), r.make_file("t" + std::to_string(i))));
    }
    r.dispatch(push_bytes(rules, kGen));
    REQUIRE(r.wait_armed(R));
    REQUIRE(r.wait_generation(kGen));
    CHECK(r.engine->last_fix_repush_marks_for_test() == 0); // first arm

    r.dispatch(push_bytes(rules, kGen)); // an operator re-push to a converged agent
    CHECK(r.engine->last_fix_repush_marks_for_test() == R);
    for (const auto& id : ids)
        CHECK(r.rt().repush_marked_for_test(id));

    // A rule whose watch is refused fails its arm, so the generation is held and the
    // identical push is applied again, not suppressed.
    r.sm->refuse_watches();
    rules.push_back(service_rule("held", "svc"));
    r.dispatch(push_bytes(rules, kGen + 1));
    CHECK(r.engine->last_fix_repush_marks_for_test() == R);
    REQUIRE(r.settle_idle(R));
    REQUIRE(r.engine->policy_generation() == kGen);

    r.dispatch(push_bytes(rules, kGen + 1)); // the server's retry
    CHECK(r.engine->last_fix_repush_marks_for_test() == 0);
    REQUIRE(r.settle_idle(R));
    // An operator's push that asks for verdicts is never taken for a retry.
    r.dispatch(push_bytes(rules, kGen + 1, /*full_sync=*/true, /*emit_verdicts=*/true));
    CHECK(r.engine->last_fix_repush_marks_for_test() == R);
}

TEST_CASE("spark re-apply skip: a push cut short and retried does not mark its rules again",
          "[guardian][spark][reapply_skip][fix]") {
    constexpr int R = 3;
    Rig r;
    r.open();
    std::vector<gpb::GuaranteedStateRule> rules;
    for (int i = 0; i < R; ++i)
        rules.push_back(file_rule("r" + std::to_string(i), r.make_file("t" + std::to_string(i))));
    r.dispatch(push_bytes(rules, kGen));
    REQUIRE(r.wait_armed(R));
    REQUIRE(r.wait_generation(kGen));

    // Cut the next push short before its rule loop.
    r.engine->set_apply_post_drain_hook_for_test(
        [] { throw std::runtime_error("injected: push cut short"); });
    try {
        (void)yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.engine,
                                                                 push_bytes(rules, kGen + 1));
    } catch (const std::runtime_error&) {
    }
    r.engine->set_apply_post_drain_hook_for_test(nullptr);

    r.dispatch(push_bytes(rules, kGen + 1)); // the server's retry
    CHECK(r.engine->last_fix_repush_marks_for_test() == 0);
}

// =================================================================================================
// 2. full_sync OMITTING a rule detaches exactly that rule's key, including the shared-key case.
//    RED-BY-DESIGN. Mutations: delete the scoped full_sync filter (re-introduces the global
//    detach_all: red); delete the skip branch (red).
// =================================================================================================
TEST_CASE("#4415 PR-A (2): a full_sync omitting rule X detaches exactly X's key; when X and Y share "
          "one spark key, Y stays attached and its subscription is never torn down",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto shared = r.make_file("shared");
    const auto pb = r.make_file("b");
    const auto pc = r.make_file("c");
    const std::string ka = file_key(shared), kb = file_key(pb), kc = file_key(pc);
    // X and Y are two rules on the SAME path, hence the same spark key.
    const auto X = file_rule("X", shared), Y = file_rule("Y", shared);
    const auto Z = file_rule("Z", pb), W = file_rule("W", pc);

    r.dispatch(push_bytes({X, Y, Z, W}, kGen));
    REQUIRE(r.wait_armed(4));
    REQUIRE(r.wait_compliant({"X", "Y", "Z", "W"}));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    REQUIRE(r.fm->watch_calls(ka) == 1); // one subscription serves both rules
    REQUIRE(r.fm->watch_calls(kb) == 1);
    REQUIRE(r.fm->watch_calls(kc) == 1);
    const auto lifecycle_y_before = r.lifecycle("Y");
    const auto lifecycle_z_before = r.lifecycle("Z");
    const auto lifecycle_w_before = r.lifecycle("W");
    const auto x_disarmed_before = r.lifecycle("X", "disarmed");

    // Phase 1: omit X only. Y still holds the shared key, so NOTHING about that key may change.
    r.dispatch(push_bytes({Y, Z, W}, kGen));
    CHECK(r.settle());
    CHECK(r.fm->watch_calls(ka) == 1);   // Y's key: not re-armed
    CHECK(r.fm->unwatch_calls(ka) == 0); // ...and not torn down
    check_untouched(*r.fm, "Z", kb);
    check_untouched(*r.fm, "W", kc);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{ka, kb, kc});
    CHECK(r.engine->spark_armed_rule_count() == 3);
    CHECK(r.lifecycle("X", "disarmed") == x_disarmed_before + 1); // X is withdrawn, once
    CHECK(r.lifecycle("Y") == lifecycle_y_before);
    CHECK(r.lifecycle("Z") == lifecycle_z_before);
    CHECK(r.lifecycle("W") == lifecycle_w_before);
    CHECK(r.rt().status_for_rule("Y").has_value());
    CHECK_FALSE(r.rt().status_for_rule("X").has_value());

    // Phase 2: omit Y too. Now (and only now) the shared key goes, exactly once.
    r.dispatch(push_bytes({Z, W}, kGen));
    CHECK(r.settle());
    CHECK(r.fm->watch_calls(ka) == 1);
    CHECK(r.fm->unwatch_calls(ka) == 1);
    check_untouched(*r.fm, "Z", kb);
    check_untouched(*r.fm, "W", kc);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{kb, kc});
    CHECK(r.engine->spark_armed_rule_count() == 2);
    CHECK(r.lifecycle("Y", "disarmed") == 1);
    CHECK(r.lifecycle("Z") == lifecycle_z_before);
    CHECK(r.lifecycle("W") == lifecycle_w_before);
    CHECK_FALSE(r.rt().status_for_rule("Y").has_value());
}

// =================================================================================================
// 3. A one-rule content change rebuilds only that rule; siblings are untouched.
//    RED-BY-DESIGN. Mutations: drop the content term (phase 1 goes red because the changed rule is
//    then skipped: its key counts stay 1/0 and the new name never appears); delete the skip branch.
// =================================================================================================
TEST_CASE("#4415 PR-A (3): a one-rule content change rebuilds only that rule (same key, different "
          "content, and a retarget); every sibling is untouched",
          "[spark][guardian][reconcile][4415prA]") {
    constexpr int R = 4;
    Rig r;
    r.open();
    std::vector<fs::path> paths;
    std::vector<std::string> ids, keys;
    for (int i = 0; i < R; ++i) {
        paths.push_back(r.make_file("t" + std::to_string(i)));
        ids.push_back("r" + std::to_string(i));
        keys.push_back(file_key(paths.back()));
    }
    const auto build = [&](const std::string& r2_name, const fs::path& r2_path) {
        std::vector<gpb::GuaranteedStateRule> v;
        for (int i = 0; i < R; ++i)
            v.push_back(i == 2 ? file_rule(ids[i], r2_path, r2_name) : file_rule(ids[i], paths[i]));
        return push_bytes(v, kGen);
    };

    r.dispatch(build({}, paths[2]));
    REQUIRE(r.wait_armed(R));
    REQUIRE(r.wait_compliant(ids));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    const auto armed_r2_before = r.lifecycle("r2", "armed");
    REQUIRE(armed_r2_before == 1);

    // Phase 1: same key (name is content, not part of the spark spec), different content.
    r.dispatch(build("renamed-r2", paths[2]));
    CHECK(r.settle());
    check_rebuilt_once(*r.fm, "r2 (content changed, same key)", keys[2]);
    for (int i : {0, 1, 3})
        check_untouched(*r.fm, ids[i], keys[i]);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{keys[0], keys[1], keys[2], keys[3]});
    CHECK(r.lifecycle("r2", "armed") == armed_r2_before + 1); // the new generation is live
    {
        // The new content is what is live: the fresh "armed" entry carries the new name.
        std::lock_guard<std::mutex> lk{r.sent_mu};
        std::string last_name;
        for (const auto& e : r.sent)
            if (e.domain == OutboxDomain::Lifecycle && e.rule_id == "r2" && e.lifecycle_kind == "armed")
                last_name = e.rule_name;
        CHECK(last_name == "renamed-r2");
    }

    // Phase 2: a retarget (different path, so a different key). The old key goes, the new one
    // arms, and the siblings are still untouched.
    const auto moved = r.make_file("moved");
    const std::string moved_key = file_key(moved);
    r.dispatch(build("renamed-r2", moved));
    CHECK(r.settle());
    // The rebuild line labels a retarget first_attach: the rule has a committed arm, but on its
    // OLD key, so reuse_existing_locked finds no entry for its new target key (not a lost arm).
    {
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line.find("path=spark") != std::string::npos);
        CHECK(line.find("rebuilt 1 rule(s)") != std::string::npos);
        CHECK(line.find("first_attach=1") != std::string::npos);
        CHECK(line.find("content_changed=0") != std::string::npos);
    }
    CHECK(r.fm->watch_calls(moved_key) == 1);
    CHECK(r.fm->unwatch_calls(keys[2]) == 2); // phase 1's teardown plus this one
    for (int i : {0, 1, 3})
        check_untouched(*r.fm, ids[i], keys[i]);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{keys[0], keys[1], keys[3], moved_key});
}

// =================================================================================================
// 3b. A changed AUTHORED expected_hash is content the identity deliberately leaves out (a
//     baseline-on-arm rule's seed differs push to push), so reuse_existing_locked compares it
//     against the live effective hash. Everything else identical, H1 -> H2 must rebuild ONLY that
//     rule. Mutation: delete the `pushed.expected_hash != live_hash` clause (the changed rule is
//     skipped and keeps H1: its key counts stay 1/0), or the `pushed_hash` term on the claims branch.
// =================================================================================================
TEST_CASE("#4415 PR-A (3b): a changed authored expected_hash rebuilds that rule only",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("h0"), p1 = r.make_file("h1");
    const std::string h1(64, 'a'), h2(64, 'b');
    const auto build = [&](const std::string& hash) {
        auto hr = file_hash_rule("hr", p0);
        (*hr.mutable_assertion()->mutable_params())["expected_hash"] = hash;
        return push_bytes({hr, file_rule("s1", p1)}, kGen);
    };
    r.dispatch(build(h1));
    REQUIRE(r.wait_armed(2));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    const std::string kh = file_key(p0), ks = file_key(p1);

    r.dispatch(build(h1)); // identical: both skipped
    CHECK(r.settle_idle(2));
    check_untouched(*r.fm, "hr (identical hash)", kh);
    check_untouched(*r.fm, "s1", ks);

    r.dispatch(build(h2)); // only the authored hash differs
    CHECK(r.settle_idle(2));
    check_rebuilt_once(*r.fm, "hr (authored hash changed)", kh);
    check_untouched(*r.fm, "s1", ks);
}

// =================================================================================================
// 4. Baseline-on-arm (AC-10 case 6).
//    4a RED-BY-DESIGN: a persisted baseline equal to the live one is SKIPPED.
//    4b MIXED: with the persisted baseline gone (EMPTY seed) the baseline rule is REBUILT (a GUARD,
//       green on the baseline: the "until its next re-arm" window must not widen to "until
//       restart") while the siblings are untouched (red on the baseline).
//    Mutations: drop the baseline term (4b's rebuilt-once assertion goes red: the rule is skipped
//    on an empty seed); delete the skip branch (4a red).
// =================================================================================================
namespace {
struct BaselineRig {
    Rig r;
    fs::path target;
    std::string hash;
    std::vector<std::string> ids{"hr", "s0", "s1"};
    std::string kh, k0, k1;
    std::string bytes;

    void build() {
        r.open();
        target = r.make_file("baseline_target", "content A");
        hash = yuzu::agent::sha256_file(target);
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
        kh = file_key(target);
        k0 = file_key(p0);
        k1 = file_key(p1);
        bytes = push_bytes({file_hash_rule("hr", target), file_rule("s0", p0), file_rule("s1", p1)}, kGen);
        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant(ids));
        // The capture reaches the durable KV record through the persister (a forced pass).
        auto* persister = r.engine->baseline_persister_for_test();
        REQUIRE(persister != nullptr);
        persister->persist_staged(r.rt(), GuardianBaselinePersister::Trigger::Forced);
        REQUIRE(baseline_hash().value_or("") == hash);
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());
    }
    std::optional<std::string> baseline_hash() {
        const auto v = r.kv->get(GuardianEngine::kv_namespace(), "baseline:hr");
        if (!v)
            return std::nullopt;
        return nlohmann::json::parse(*v).value("hash", std::string{});
    }
};
} // namespace

TEST_CASE("#4415 PR-A (4a): a baseline-on-arm rule whose persisted baseline equals the live one is "
          "skipped on an identical re-push, with every sibling",
          "[spark][guardian][reconcile][4415prA]") {
    BaselineRig b;
    b.build();
    auto& r = b.r;

    r.dispatch(b.bytes);
    CHECK(r.settle());
    check_untouched(*r.fm, "hr (baseline-on-arm, persisted == live)", b.kh);
    check_untouched(*r.fm, "s0", b.k0);
    check_untouched(*r.fm, "s1", b.k1);
    CHECK(r.fm->total_watch() == 3);
    CHECK(r.fm->total_unwatch() == 0);
    CHECK(r.lifecycle("hr", "disarmed") == 0);
    CHECK(b.baseline_hash().value_or("") == b.hash); // the durable baseline is unchanged
}

TEST_CASE("#4415 PR-A (4b): with the persisted baseline gone (an EMPTY seed) the baseline-on-arm "
          "rule is rebuilt - the skip never widens the AC-10 window - and its siblings stay untouched",
          "[spark][guardian][reconcile][4415prA]") {
    BaselineRig b;
    b.build();
    auto& r = b.r;
    REQUIRE(r.kv->del(GuardianEngine::kv_namespace(), "baseline:hr"));
    REQUIRE_FALSE(b.baseline_hash().has_value());

    r.dispatch(b.bytes);
    CHECK(r.settle());
    // GUARD (green on the baseline): the empty seed forces the rebuild.
    check_rebuilt_once(*r.fm, "hr (empty baseline seed)", b.kh);
    // RED on the baseline: the siblings have no reason to move.
    check_untouched(*r.fm, "s0", b.k0);
    check_untouched(*r.fm, "s1", b.k1);
}

// =================================================================================================
// 5. A rule in an Unknown-eval episode, and a rule whose subscription faulted, are REBUILT.
//    5a/5b are GUARDS for their rebuilt half (green on the baseline, which rebuilds everything) and
//    RED-BY-DESIGN for the sibling-untouched half. Mutations: drop the !in_unknown term (5a's
//    rebuilt-once goes red); drop the faulted bit (5b's goes red, and its recovery phase pins the
//    bit's clear edge).
// =================================================================================================
TEST_CASE("#4415 PR-A (5a): a rule in an Unknown-eval episode is rebuilt on an identical re-push; "
          "healthy siblings are not",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    // A symlink loop makes read_file_blocking return Unknown (open ELOOP, stat ELOOP), on every
    // user including root, with no permission dependency.
    const fs::path a = r.dir.path / "loop_a", b = r.dir.path / "loop_b";
    std::error_code link_ec;
    fs::create_symlink("loop_b", a, link_ec);
    if (!link_ec)
        fs::create_symlink("loop_a", b, link_ec);
    if (link_ec)
        SKIP("symlinks are unavailable here (" << link_ec.message() << "): the Unknown-read premise needs a loop");
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string ku = file_key(a), k0 = file_key(p0), k1 = file_key(p1);
    const std::string bytes =
        push_bytes({file_rule("u1", a), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

    r.dispatch(bytes);
    REQUIRE(r.wait_armed(3));
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    REQUIRE(yuzu::test::spin_until(
        [&] {
            const auto st = r.rt().status_for_rule("u1");
            return st.has_value() && st->in_unknown;
        },
        15s)); // the premise: u1 is in an Unknown episode
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());

    r.dispatch(bytes);
    CHECK(r.settle());
    check_rebuilt_once(*r.fm, "u1 (Unknown episode)", ku); // GUARD
    check_untouched(*r.fm, "s0", k0);                       // RED on the baseline
    check_untouched(*r.fm, "s1", k1);
}

TEST_CASE("#4415 PR-A (5b): a rule whose subscription the mechanism reported faulted is rebuilt on "
          "an identical re-push, healthy siblings are not, and once the fault has recovered a "
          "further identical re-push touches nothing",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p2 = r.make_file("s2");
    const std::string k0 = file_key(p0), k1 = file_key(p1), k2 = file_key(p2);
    const std::string bytes =
        push_bytes({file_rule("s0", p0), file_rule("s1", p1), file_rule("s2", p2)}, kGen);

    r.dispatch(bytes);
    REQUIRE(r.wait_armed(3));
    REQUIRE(r.wait_compliant({"s0", "s1", "s2"}));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());

    // Phase A: s1's handle goes deaf (the runtime hears it as a Health entry, asynchronously).
    r.fm->fire_fault(k1, true, "handle went deaf");
    REQUIRE(yuzu::test::spin_until([&] { return r.health_events("s1", /*healthy=*/false) >= 1; }, 15s));
    r.dispatch(bytes);
    CHECK(r.settle());
    check_rebuilt_once(*r.fm, "s1 (faulted subscription)", k1); // GUARD
    check_untouched(*r.fm, "s0", k0);                           // RED on the baseline
    check_untouched(*r.fm, "s2", k2);

    // Phase B: s2 faults and RECOVERS before the next push: the bit is clear, nothing is rebuilt.
    r.fm->fire_fault(k2, true, "handle went deaf");
    REQUIRE(yuzu::test::spin_until([&] { return r.health_events("s2", false) >= 1; }, 15s));
    r.fm->fire_fault(k2, false, "recovered");
    REQUIRE(yuzu::test::spin_until([&] { return r.health_events("s2", true) >= 1; }, 15s));
    REQUIRE(r.settle());
    const int w_before = r.fm->total_watch(), u_before = r.fm->total_unwatch();
    r.dispatch(bytes);
    CHECK(r.settle());
    CHECK(r.fm->total_watch() == w_before);   // RED on the baseline
    CHECK(r.fm->total_unwatch() == u_before);
}

// =================================================================================================
// 5c. Two rules share ONE key and the mechanism reports it faulted. Each rule is non-skipped by the
//    faulted bit, but each detach only drops the key's refcount from 2 to 1, so without a repair
//    both rejoin the SAME deaf watcher (the old detach_all() tore the key down). The full_sync
//    detach must rebuild the key once, with both rules re-armed.
//    RED on stage 1 alone. Mutation: drop the faulted-key term in detach_rules_except.
// =================================================================================================
TEST_CASE("#4415 PR-A (5c): two rules sharing one faulted key are both re-armed on a fresh watcher "
          "by an identical full_sync re-push; a further identical re-push touches nothing",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto shared = r.make_file("shared"), other = r.make_file("other");
    const std::string ks = file_key(shared), ko = file_key(other);
    const std::string bytes = push_bytes(
        {file_rule("a", shared), file_rule("b", shared), file_rule("s", other)}, kGen);

    r.dispatch(bytes);
    REQUIRE(r.wait_armed(3));
    REQUIRE(r.wait_compliant({"a", "b", "s"}));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    REQUIRE(r.fm->watch_calls(ks) == 1); // the premise: ONE watcher serves both rules

    r.fm->fire_fault(ks, true, "handle went deaf");
    REQUIRE(yuzu::test::spin_until(
        [&] { return r.health_events("a", false) >= 1 && r.health_events("b", false) >= 1; }, 15s));
    r.dispatch(bytes);
    CHECK(r.settle());
    check_rebuilt_once(*r.fm, "the shared faulted key", ks); // RED on stage 1: still one watch
    check_untouched(*r.fm, "s (healthy sibling)", ko);
    CHECK(r.engine->spark_armed_rule_count() == 3);
    CHECK(r.fm->watched_snapshot().contains(ks)); // re-established, not left torn down

    // The rebuilt key starts clear: nothing more is rebuilt.
    const int w_before = r.fm->total_watch(), u_before = r.fm->total_unwatch();
    r.dispatch(bytes);
    CHECK(r.settle());
    CHECK(r.fm->total_watch() == w_before);
    CHECK(r.fm->total_unwatch() == u_before);
}

// =================================================================================================
// 6. Wedge on a DIFFERENT io class + healthy siblings, valve spent: the forced Reapply leaves the
//    siblings untouched, the generation stays held in memory AND on disk, the wedge is re-counted.
//    RED-BY-DESIGN. Mutations: delete the skip branch; delete the scoped full_sync filter.
// =================================================================================================
TEST_CASE("#4415 PR-A (6): a hung Service arm plus healthy File siblings, safety valve spent: the "
          "forced Reapply leaves the siblings untouched, holds the generation (memory and disk) and "
          "re-counts the wedge",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string k0 = file_key(p0), k1 = file_key(p1), ksvc = service_key("yuzu-4415-hung");
    const std::string bytes = push_bytes(
        {service_rule("h", "yuzu-4415-hung"), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

    r.sm->hang_next_watch();
    r.dispatch(bytes);
    const std::string hk = park_and_wedge(r, *r.sm, /*expected_armed=*/2);
    REQUIRE(hk == ksvc);
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    suppressed_repushes(r, bytes, hk, kValve); // the budget is spent by pure holds
    check_untouched(*r.fm, "s0", k0);
    check_untouched(*r.fm, "s1", k1);

    // The forced Reapply.
    r.dispatch(bytes);
    CHECK(r.settle());
    check_untouched(*r.fm, "s0 (healthy sibling, forced Reapply)", k0);
    check_untouched(*r.fm, "s1", k1);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{k0, k1});
    CHECK(r.fm->total_watch() == 2);
    CHECK(r.fm->total_unwatch() == 0);
    CHECK(r.sm->watch_calls(hk) == 1); // the hung claim is re-observed, never re-armed
    CHECK(r.sm->unwatch_calls(hk) == 0);
    CHECK(r.lifecycle("s0", "disarmed") == 0);
    CHECK(r.lifecycle("s1", "disarmed") == 0);
    CHECK(r.rt().claim_queue_depth_for_test(hk) == 1);
    CHECK(r.engine->spark_armed_rule_count() == 2);
    // The wedge is re-counted by the new application once its ledger drains; nothing else fails.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.engine->journal_maintenance_tick();
            return r.engine->ack_pending_count_for_test() == 0;
        },
        10s));
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
        CHECK(s->pending == 0);
    }
    CHECK(r.engine->policy_generation() == 0); // held in memory...
    CHECK(r.persisted_generation().value_or(0) == 0); // ...and on disk

    // Suppression resumes (the valve's budget is back to zero) and still touches nothing.
    suppressed_repush(r, bytes, hk);
    check_untouched(*r.fm, "s0 (after the valve)", k0);
}

// =================================================================================================
// 7. A late failure of one rule rebuilds exactly that rule.
//    RED-BY-DESIGN. Mutations: delete the skip branch; delete the scoped full_sync filter.
// =================================================================================================
TEST_CASE("#4415 PR-A (7): a hung arm that later REFUSES is rebuilt by the next push and ONLY it; "
          "the healthy siblings are untouched, and only then is the generation acknowledged",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string k0 = file_key(p0), k1 = file_key(p1);
    const std::string bytes = push_bytes(
        {service_rule("h", "yuzu-4415-late"), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

    r.sm->hang_next_watch();
    r.dispatch(bytes);
    const std::string hk = park_and_wedge(r, *r.sm, 2);
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    suppressed_repushes(r, bytes, hk, 3);

    // Only now does the parked call return, as a refusal.
    r.sm->set_late_refuse();
    r.sm->release_hang();
    await_late_result_landed(r, hk);
    for (int i = 0; i < 20; ++i)
        r.engine->journal_maintenance_tick(); // a count of ticks, not a wait: nothing re-arms alone
    REQUIRE(r.engine->spark_armed_rule_count() == 2);
    r.require_generation_held();
    REQUIRE(r.sm->watch_calls(hk) == 1);

    r.dispatch(bytes); // the owed re-push: the wedge has popped, so this is a real Reapply
    CHECK(r.settle());
    CHECK(r.sm->watch_calls(hk) == 2); // the failed rule, and only it, is rebuilt
    check_untouched(*r.fm, "s0 (healthy sibling, late failure of another rule)", k0);
    check_untouched(*r.fm, "s1", k1);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{k0, k1});
    CHECK(r.lifecycle("s0", "disarmed") == 0);
    CHECK(r.lifecycle("s1", "disarmed") == 0);
    CHECK(r.wait_generation(kGen)); // acknowledged once the rule is live again
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
}

// =================================================================================================
// 8. #5513 catch-up: the same-generation catch-up push re-arms ONLY the boot-failed rule.
//    RED-BY-DESIGN. Mutations: delete the skip branch; delete the scoped full_sync filter.
// =================================================================================================
TEST_CASE("#4415 PR-A (8): #5513 boot catch-up (prefer_spark=true): the catch-up push re-arms only "
          "the rule whose boot re-arm failed; the two that armed at boot are untouched",
          "[spark][guardian][reconcile][4415prA][5513]") {
    constexpr std::uint64_t kBootGen = 7;
    Rig r;
    std::string bytes;
    std::string k0, k1, k2;
    {
        // Incarnation 1: arm three rules, acknowledge, shut down. The KV keeps rules + generation.
        r.open();
        const auto p0 = r.make_file("b0"), p1 = r.make_file("b1"), p2 = r.make_file("b2");
        k0 = file_key(p0);
        k1 = file_key(p1);
        k2 = file_key(p2);
        bytes = push_bytes({file_rule("r0", p0), file_rule("r1", p1), file_rule("r2", p2)}, kBootGen);
        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_generation(kBootGen));
        REQUIRE(r.settle());
        r.close();
    }
    // Incarnation 2: r1's boot re-arm throws (injected thread exhaustion); r0 and r2 arm at boot.
    r.open([](const std::string& rule_id) {
        if (rule_id == "r1")
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "injected thread exhaustion");
    });
    REQUIRE(r.engine->boot_rearm_unresolved());
    REQUIRE(r.engine->policy_generation() == 0); // reports 0 until the catch-up resolves it
    REQUIRE(r.wait_armed(2));
    REQUIRE(r.settle());
    REQUIRE(r.fm->watch_calls(k0) == 1);
    REQUIRE(r.fm->watch_calls(k2) == 1);
    REQUIRE(r.fm->watch_calls(k1) == 0);

    r.dispatch(bytes); // the server's catch-up push: same rules, same generation
    CHECK(r.settle());
    CHECK(r.fm->watch_calls(k1) == 1); // the boot-failed rule is armed now
    check_untouched(*r.fm, "r0 (armed at boot)", k0);
    check_untouched(*r.fm, "r2 (armed at boot)", k2);
    CHECK(r.fm->unwatch_calls(k1) == 0);
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{k0, k1, k2});
    CHECK(r.engine->spark_armed_rule_count() == 3);
    CHECK(r.wait_generation(kBootGen));
    CHECK_FALSE(r.engine->boot_rearm_unresolved());
}

// =================================================================================================
// 9. The DESIRED post-fix semantics of the existing [5459valve] / [5459fu10] cases, as NEW cases.
//    The old cases pin the defect (a forced Reapply tears down and re-arms the just-armed rule / the
//    healthy same-type sibling) and are to be REWRITTEN at implementation time, not weakened.
// =================================================================================================

// 9a. [5459valve], post-fix: valve spent, then the late success is adopted: the next identical push
//     is NOT a teardown and acknowledges the held generation inline (AC-9's last sentence).
//     RED-BY-DESIGN. Mutations: delete the skip branch (a forced Reapply tears the rule down).
TEST_CASE("#4415 PR-A (9a): valve spent, then the late success is adopted: the next identical push "
          "tears nothing down and acknowledges the held generation inline on that very push",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p = r.make_file("h");
    const std::string kh = file_key(p);
    const std::string bytes = push_bytes({file_rule("h", p)}, kGen);

    r.fm->hang_next_watch();
    r.dispatch(bytes);
    const std::string hk = park_and_wedge(r, *r.fm, /*expected_armed=*/0);
    REQUIRE(hk == kh);
    suppressed_repushes(r, bytes, hk, kValve); // budget spent

    // The hung arm succeeds and nobody withdrew the rule: adopted. NO tick runs between the
    // adoption and the next push, so the ledger still holds the entry as Recovered-but-uncleared.
    r.fm->release_hang();
    await_late_result_landed(r, hk);
    REQUIRE(r.engine->spark_armed_rule_count() == 1);
    REQUIRE(r.fm->watch_calls(kh) == 1);
    REQUIRE(r.fm->unwatch_calls(kh) == 0);
    r.require_generation_held();

    r.dispatch(bytes); // the valve is spent: a forced Reapply, which must now be a no-op for `h`
    // Acknowledged inline: no tick, no wait. The new application has no receipt, so it can advance.
    CHECK(r.engine->policy_generation() == kGen);
    CHECK(r.settle());
    CHECK(r.fm->watch_calls(kh) == 1);   // no replacement arm
    CHECK(r.fm->unwatch_calls(kh) == 0); // no teardown of the just-armed subscription
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{kh});
    CHECK(r.engine->spark_armed_rule_count() == 1);
    CHECK(r.lifecycle("h", "disarmed") == 0);
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0);
        CHECK(s->pending == 0);
    }
}

// 9b. [5459fu10] (AC-16), post-fix: a hung File arm with a healthy SAME-type sibling, valve spent:
//     the forced Reapply does NOT withdraw the sibling (no disarm worker, no queued re-arm, no
//     CongestionExpired), the wedge is re-counted once, the generation stays held, the next push
//     suppresses again, and the late success is acknowledged by maintenance alone.
//     RED-BY-DESIGN. Mutations: delete the skip branch; delete the scoped full_sync filter; drop
//     the claims-empty term (a sibling whose key still has a claim is not skipped).
TEST_CASE("#4415 PR-A (9b): AC-16 post-fix: the forced Reapply during a hung same-type watch() does "
          "not withdraw the healthy same-type sibling; nothing queues behind the hung call and "
          "nothing expires",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto pa = r.make_file("a"), pb = r.make_file("b");
    const std::string bytes = push_bytes({file_rule("ra", pa), file_rule("rb", pb)}, kGen);

    r.fm->hang_watch_ordinal(2); // the first File watch() commits, the second hangs
    r.dispatch(bytes);
    const std::string hk = park_and_wedge(r, *r.fm, /*expected_armed=*/1);
    const auto watched = r.fm->watched_snapshot();
    REQUIRE(watched.size() == 1);
    const std::string sib = *watched.begin();
    REQUIRE(sib != hk);
    REQUIRE((sib == file_key(pa) || sib == file_key(pb)));
    REQUIRE(r.wait_compliant({sib == file_key(pa) ? "ra" : "rb"}));
    suppressed_repushes(r, bytes, hk, kValve);
    check_untouched(*r.fm, "sibling during pure holds", sib);

    // The forced Reapply.
    r.dispatch(bytes);
    CHECK(r.settle());
    auto& rt = r.rt();
    check_untouched(*r.fm, "same-type sibling, forced Reapply", sib);
    CHECK(rt.claim_queue_depth_for_test(sib) == 0); // no pending disarm, no queued re-arm
    CHECK(rt.claim_queue_depth_for_test(hk) == 1);  // the very same hung claim, re-observed
    CHECK(rt.active_backend_op_workers() == 1);     // only the hung call: no disarm worker blocked behind it
    CHECK(r.fm->watched_snapshot() == std::set<std::string>{sib});
    CHECK(r.engine->spark_armed_rule_count() == 1);
    CHECK(rt.expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 2h) == 0); // no CongestionExpired
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.engine->journal_maintenance_tick();
            return r.engine->ack_pending_count_for_test() == 0;
        },
        10s));
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1); // the wedge alone; the baseline reads 2 (the sibling's expired re-arm)
    }
    CHECK(r.engine->policy_generation() == 0); // held in memory...
    CHECK(r.persisted_generation().value_or(0) == 0); // ...and on disk

    // The following push is a Suppress again (budget back to zero), and touches nothing.
    suppressed_repush(r, bytes, hk);
    check_untouched(*r.fm, "sibling after the valve", sib);

    // The hang is released: the hung arm's late success is adopted and, with the sibling never
    // withdrawn, the held generation is acknowledged by maintenance alone (no re-push needed).
    r.fm->release_hang();
    await_late_result_landed(r, hk);
    REQUIRE(r.wait_armed(2));
    CHECK(r.wait_generation(kGen));
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
    CHECK(r.fm->watch_calls(hk) == 1); // adopted its ORIGINAL arm
    CHECK(r.fm->unwatch_calls(hk) == 0);
    check_untouched(*r.fm, "sibling at the end", sib);
}

// =================================================================================================
// KV PERSISTENCE (#4415 PR-A, third commit: "KV skip"). Every full_sync push today deletes EVERY
// `rule:` row (list_entries + del_keys) and then re-persists every rule (put_rule_locked ->
// kv_->set), so an identical re-push costs ~2R KV events and a crash between the sweep and the
// re-persist loses the whole persisted ruleset. The fix: (a) delete only the `rule:` rows ABSENT
// from the push; (b) put_rule_locked skips the write when the stored bytes already equal
// rule_to_json(rule).dump() (an unreadable stored row falls through to a write). Every existing
// failure latch stays.
//
// OBSERVABILITY. KvStore is `final` with no virtual surface (only the narrow IJournalStore seam, which
// GuardianEngine does not use), so the writes are observed where they land: a SECOND SQLite
// connection to the same on-disk file installs AFTER INSERT / AFTER UPDATE / AFTER DELETE row
// triggers on kv_store that append (op, key) to a log table in the same file. The upsert
// (INSERT .. ON CONFLICT DO UPDATE) fires AFTER UPDATE even when the new bytes equal the old, so an
// identical rewrite IS a logged write. The triggers are the test's own DDL; no product seam.
// Assertions are on EFFECT SETS (which keys were written / deleted), never on log text.
// KNOWN GAP, stated rather than hidden: put_rule_locked's stored-row READ failing cannot be
// injected (KvStore is final and non-virtual, with no read-failure seam), so the "an unreadable
// row is written, never skipped" arm is held only by the shape of its guard (a skip needs a
// present, equal row) and by KV-5's differing-bytes case. A failed del_keys and a failed row
// scan ARE injected (KV-8a, KV-8b).
// The apply_rules KV work is synchronous inside dispatch(), so the log is complete when dispatch
// returns; settle() is still called so nothing asynchronous is left running at close().
// =================================================================================================
namespace {

struct KvOp {
    char op; // 'W' = insert or update (a write), 'D' = delete
    std::string key;
};

class KvProbe {
public:
    KvProbe() = default;
    KvProbe(const KvProbe&) = delete;
    KvProbe& operator=(const KvProbe&) = delete;
    ~KvProbe() {
        if (db_)
            sqlite3_close(db_); // closes even a handle whose sqlite3_open() failed
    }

    /// Opens the probe connection (the kv_store table must already exist: call after Rig::open()).
    void install(const fs::path& db_path) {
        const int rc = sqlite3_open(db_path.string().c_str(), &db_);
        REQUIRE(rc == SQLITE_OK);
        sqlite3_busy_timeout(db_, 5000);
        exec("CREATE TABLE IF NOT EXISTS yuzu_test_kvlog("
             " seq INTEGER PRIMARY KEY AUTOINCREMENT, op TEXT NOT NULL, k TEXT NOT NULL);"
             "CREATE TRIGGER IF NOT EXISTS yuzu_test_kv_ins AFTER INSERT ON kv_store"
             " WHEN NEW.plugin = '__guardian__'"
             " BEGIN INSERT INTO yuzu_test_kvlog(op, k) VALUES('W', NEW.key); END;"
             "CREATE TRIGGER IF NOT EXISTS yuzu_test_kv_upd AFTER UPDATE ON kv_store"
             " WHEN NEW.plugin = '__guardian__'"
             " BEGIN INSERT INTO yuzu_test_kvlog(op, k) VALUES('W', NEW.key); END;"
             "CREATE TRIGGER IF NOT EXISTS yuzu_test_kv_del AFTER DELETE ON kv_store"
             " WHEN OLD.plugin = '__guardian__'"
             " BEGIN INSERT INTO yuzu_test_kvlog(op, k) VALUES('D', OLD.key); END;");
    }
    void exec(const char* sql) {
        REQUIRE(db_ != nullptr);
        char* raw_err = nullptr;
        const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &raw_err);
        // Owned before the message string is built, so a throwing std::string cannot leak it.
        const std::unique_ptr<char, decltype(&sqlite3_free)> err{raw_err, &sqlite3_free};
        const std::string msg = err ? err.get() : "";
        CAPTURE(sql, msg);
        REQUIRE(rc == SQLITE_OK);
    }
    void clear() { exec("DELETE FROM yuzu_test_kvlog"); }

    std::vector<KvOp> ops() {
        REQUIRE(db_ != nullptr);
        std::vector<KvOp> out;
        std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> st{nullptr, &sqlite3_finalize};
        {
            sqlite3_stmt* raw = nullptr;
            const int rc = sqlite3_prepare_v2(db_, "SELECT op, k FROM yuzu_test_kvlog ORDER BY seq",
                                              -1, &raw, nullptr);
            st.reset(raw); // owned even when prepare reports an error
            REQUIRE(rc == SQLITE_OK);
        }
        int rc;
        while ((rc = sqlite3_step(st.get())) == SQLITE_ROW) {
            const auto* o = sqlite3_column_text(st.get(), 0);
            const auto* k = sqlite3_column_text(st.get(), 1);
            out.push_back({static_cast<char>(o ? o[0] : '?'),
                           k ? reinterpret_cast<const char*>(k) : ""});
        }
        if (rc != SQLITE_DONE) {
            throw std::runtime_error("KV probe read failed (" + std::to_string(rc) +
                                     "): " + sqlite3_errmsg(db_));
        }
        return out;
    }
    /// The keys written / deleted (with multiplicity: a key hit twice appears twice) under `prefix`.
    std::vector<std::string> keys(char op, std::string_view prefix) {
        std::vector<std::string> out;
        for (auto& o : ops())
            if (o.op == op && o.key.rfind(prefix, 0) == 0)
                out.push_back(o.key);
        std::sort(out.begin(), out.end());
        return out;
    }
    std::vector<std::string> writes(std::string_view prefix = "rule:") { return keys('W', prefix); }
    std::vector<std::string> deletes(std::string_view prefix = "rule:") { return keys('D', prefix); }

private:
    sqlite3* db_{nullptr};
};

/// Rig + probe; the probe closes first (declared after the rig).
struct KvRig {
    Rig r;
    KvProbe probe;
    void start() {
        r.open();
        probe.install(r.db.path);
    }
    std::map<std::string, std::string> rule_rows() {
        auto rows = r.kv->list_entries(kKvNs, "rule:");
        REQUIRE(rows.has_value());
        std::map<std::string, std::string> out;
        for (auto& row : *rows)
            out[row.key] = row.value;
        return out;
    }
    std::vector<std::string> rule_row_keys() {
        std::vector<std::string> out;
        for (auto& [k, v] : rule_rows())
            out.push_back(k);
        return out;
    }
};

struct KvRules {
    std::vector<fs::path> paths;
    std::vector<std::string> ids, row_keys, spark_keys;
    std::vector<gpb::GuaranteedStateRule> rules;
};
KvRules make_kv_rules(Rig& r, int n) {
    KvRules s;
    for (int i = 0; i < n; ++i) {
        s.paths.push_back(r.make_file("kv" + std::to_string(i)));
        s.ids.push_back("r" + std::to_string(i));
        s.row_keys.push_back("rule:" + s.ids.back());
        s.spark_keys.push_back(file_key(s.paths.back()));
        s.rules.push_back(file_rule(s.ids.back(), s.paths.back()));
    }
    return s;
}
std::vector<std::string> sorted(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    return v;
}

/// First push of `bytes`, waited to quiescence, with the setup PREMISES that make the probe and the
/// arm trustworthy: the probe really saw R row writes, and the rules armed.
void first_push(KvRig& k, const KvRules& s, const std::string& bytes) {
    k.probe.clear();
    k.r.dispatch(bytes);
    REQUIRE(k.r.wait_armed(s.ids.size()));
    REQUIRE(k.r.wait_compliant(s.ids));
    REQUIRE(k.r.wait_generation(kGen));
    REQUIRE(k.r.settle());
    // Premise: the probe works (every rule row was written exactly once by the first push).
    REQUIRE(k.probe.writes() == sorted(s.row_keys));
    REQUIRE(k.rule_row_keys() == sorted(s.row_keys));
}

} // namespace

TEST_CASE("KV effect probe rejects failed reads instead of reporting no mutations",
          "[spark][guardian][reconcile][4415kv][kv-probe]") {
    yuzu::test::TempDbFile db{"yuzu_test_kv_probe_"};
    auto kv = KvStore::open(db.path);
    REQUIRE(kv.has_value());
    KvProbe probe;
    probe.install(db.path);
    REQUIRE(probe.ops().empty()); // a successful empty read remains a useful oracle
    REQUIRE(kv->set(kKvNs, "rule:first", "first"));
    REQUIRE(kv->set(kKvNs, "rule:second", "second"));
    REQUIRE(probe.writes() == std::vector<std::string>{"rule:first", "rule:second"});

    probe.exec("ALTER TABLE yuzu_test_kvlog RENAME TO yuzu_test_kvlog_saved");
    // abs(INT64_MIN) prepares successfully and fails when SQLite evaluates a
    // row. Cover both failure before any evidence and after a valid prefix.
    SECTION("first row fails") {
        probe.exec("CREATE VIEW yuzu_test_kvlog AS SELECT seq, abs(-9223372036854775808) AS op, k "
                   "FROM yuzu_test_kvlog_saved");
    }
    SECTION("a later row fails") {
        probe.exec("CREATE VIEW yuzu_test_kvlog AS SELECT seq, "
                   "CASE WHEN k='rule:second' THEN abs(-9223372036854775808) ELSE op END AS op, k "
                   "FROM yuzu_test_kvlog_saved");
    }
    REQUIRE_THROWS_AS(probe.ops(), std::runtime_error);
    REQUIRE_THROWS_AS(probe.deletes(), std::runtime_error);
    probe.exec("DROP VIEW yuzu_test_kvlog");
    probe.exec("ALTER TABLE yuzu_test_kvlog_saved RENAME TO yuzu_test_kvlog");
    CHECK(probe.writes() == std::vector<std::string>{"rule:first", "rule:second"});
    probe.clear();
    CHECK(probe.ops().empty());
}

// -------------------------------------------------------------------------------------------------
// KV-1. An identical full_sync re-push of R rules: ZERO rule-row deletes and ZERO rule-row writes.
//       RED-BY-DESIGN (baseline: R deletes then R writes). Mutations: delete the delete-only-absent
//       filter (deletes go red); delete the equal-bytes skip (writes go red).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (1): an identical full_sync re-push of R rules deletes no rule row and "
          "writes no rule row; the row bytes and the persisted generation are unchanged",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr int R = 5;
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, R);
    const std::string bytes = push_bytes(s.rules, kGen);
    first_push(k, s, bytes);
    const auto rows_before = k.rule_rows();

    k.probe.clear();
    k.r.dispatch(bytes); // byte-identical re-push
    CHECK(k.r.settle_idle(R));

    CHECK(k.probe.deletes().empty());
    CHECK(k.probe.writes().empty());
    CHECK(k.rule_rows() == rows_before);
    REQUIRE(k.r.persisted_generation().has_value());
    CHECK(*k.r.persisted_generation() == kGen);
    CHECK(k.r.engine->policy_generation() == kGen);
}

// -------------------------------------------------------------------------------------------------
// KV-1d. An identical DELTA (full_sync=false) re-push of a subset of the rules: the pushed rules are
//        skipped (no mechanism call), no row is deleted or rewritten, and the rules the delta does
//        not carry are untouched. Mutation: delete the skip branch (the pushed rules' key counts
//        move); delete the equal-bytes skip (writes go red).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (1d): an identical delta re-push skips the pushed rules, rewrites no row "
          "and leaves the rules it does not carry alone",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr int R = 4;
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, R);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();

    const std::string delta = push_bytes({s.rules[0], s.rules[1]}, kGen + 1, /*full_sync=*/false);
    k.probe.clear();
    k.r.dispatch(delta);
    CHECK(k.r.settle_idle(R));

    for (int i = 0; i < R; ++i)
        check_untouched(*k.r.fm, s.ids[static_cast<std::size_t>(i)], s.spark_keys[static_cast<std::size_t>(i)]);
    CHECK(k.probe.deletes().empty());
    CHECK(k.probe.writes().empty());
    CHECK(k.rule_rows() == rows_before);
    CHECK(k.r.engine->spark_armed_rule_count() == R);
}

// -------------------------------------------------------------------------------------------------
// KV-2. A changed rule in an otherwise identical push: ONLY that row is rewritten, none deleted, and
//       the new content is what is stored (and what a restart would load).
//       RED-BY-DESIGN on "others untouched" (the changed-row-readable half is a GUARD).
//       Mutations: skip on rule_id alone, ignoring the bytes (the new content is never stored: the
//       readable assertion goes red); delete the equal-bytes skip (writes go red).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (2): a changed rule in an otherwise identical push rewrites ONLY its own "
          "row; every other row is neither deleted nor rewritten; the new content is stored",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    KvRig k;
    k.start();
    auto s = make_kv_rules(k.r, 4);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();

    auto changed = s.rules;
    changed[1].set_name("r1 renamed by 4415 KV test"); // same rule_id, same spark key, new content
    k.probe.clear();
    k.r.dispatch(push_bytes(changed, kGen));
    CHECK(k.r.settle());

    // GUARD (green on the baseline): the changed row holds the NEW bytes.
    const auto after = k.r.kv->get(kKvNs, "rule:r1");
    REQUIRE(after.has_value());
    CHECK(after->find("r1 renamed by 4415 KV test") != std::string::npos);
    CHECK(*after != rows_before.at("rule:r1"));
    // RED on the baseline: only that row moved.
    CHECK(k.probe.writes() == std::vector<std::string>{"rule:r1"});
    CHECK(k.probe.deletes().empty());
    const auto rows_after = k.rule_rows();
    for (const auto& key : {"rule:r0", "rule:r2", "rule:r3"}) {
        CAPTURE(key);
        CHECK(rows_after.at(key) == rows_before.at(key));
    }
}

// -------------------------------------------------------------------------------------------------
// KV-3. A rule removed from the push: its row is deleted, the others are neither deleted nor
//       rewritten. The row-deleted half is a GUARD (green on the baseline); the rest is RED.
//       Mutations: stop deleting absent rows (the guard goes red); delete-all (deletes go red).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (3): a rule removed from the push has its row deleted; the surviving rows "
          "are neither deleted nor rewritten",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, 4);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();

    const std::vector<gpb::GuaranteedStateRule> kept{s.rules[0], s.rules[1], s.rules[3]};
    k.probe.clear();
    k.r.dispatch(push_bytes(kept, kGen));
    CHECK(k.r.settle());

    // GUARD (green on the baseline): the removed rule's row is gone, in the store and in the log.
    CHECK_FALSE(k.r.kv->get(kKvNs, "rule:r2").has_value());
    const auto del = k.probe.deletes();
    CHECK(std::find(del.begin(), del.end(), "rule:r2") != del.end());
    // RED on the baseline: it is the ONLY row deleted and no row is rewritten.
    CHECK(del == std::vector<std::string>{"rule:r2"});
    CHECK(k.probe.writes().empty());
    auto expected = rows_before;
    expected.erase("rule:r2");
    CHECK(k.rule_rows() == expected);
}

// -------------------------------------------------------------------------------------------------
// KV-3b. A stale row whose rule_id is outside the #4665 charset (and absent from the push) is still
//        deleted - the hard cutover is unchanged - and the pushed rows are untouched.
//        MIXED: the stale-row-deleted half is a GUARD; "siblings untouched" is RED.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (3b): a stale row with a non-conforming rule_id absent from the push is "
          "still deleted (#4665 hard cutover); the pushed rows are untouched",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, 3);
    const std::string bytes = push_bytes(s.rules, kGen);
    first_push(k, s, bytes);
    const std::string stale = "rule:bad id!";
    REQUIRE(k.r.kv->set(kKvNs, stale, R"({"rule_id":"bad id!"})"));
    const auto rows_before = k.rule_rows();
    REQUIRE(rows_before.count(stale) == 1);

    k.probe.clear();
    k.r.dispatch(bytes);
    CHECK(k.r.settle());

    CHECK_FALSE(k.r.kv->get(kKvNs, stale).has_value());           // GUARD
    CHECK(k.probe.deletes() == std::vector<std::string>{stale}); // RED: nothing else deleted
    CHECK(k.probe.writes().empty());                             // RED: nothing rewritten
    CHECK(k.rule_row_keys() == sorted(s.row_keys));
}

// -------------------------------------------------------------------------------------------------
// KV-4. A new rule added to the push: its row is written, the existing rows are neither deleted nor
//       rewritten. The new-row-stored half is a GUARD; the rest is RED.
//       Mutations: skip when the key is absent (the guard goes red); delete-all/rewrite-all.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (4): a rule added to the push is written; the existing rows are neither "
          "deleted nor rewritten",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    KvRig k;
    k.start();
    auto s = make_kv_rules(k.r, 4);
    const std::vector<gpb::GuaranteedStateRule> initial{s.rules[0], s.rules[1], s.rules[2]};
    {
        KvRules first = s;
        first.ids.pop_back();
        first.row_keys.pop_back();
        first.spark_keys.pop_back();
        first.rules = initial;
        first_push(k, first, push_bytes(initial, kGen));
    }
    const auto rows_before = k.rule_rows();

    k.probe.clear();
    k.r.dispatch(push_bytes(s.rules, kGen)); // r0..r2 identical, r3 new
    CHECK(k.r.settle());

    CHECK(k.r.kv->get(kKvNs, "rule:r3").has_value()); // GUARD
    CHECK(k.probe.writes() == std::vector<std::string>{"rule:r3"});
    CHECK(k.probe.deletes().empty());
    const auto rows_after = k.rule_rows();
    for (const auto& id : {"rule:r0", "rule:r1", "rule:r2"}) {
        CAPTURE(id);
        CHECK(rows_after.at(id) == rows_before.at(id));
    }
    CHECK(rows_after.size() == 4);
}

// -------------------------------------------------------------------------------------------------
// KV-5. A stored row that DIFFERS from the pushed rule's bytes (corrupt / hand-edited / older
//       serialisation) is rewritten to the canonical bytes; its identical siblings are not touched.
//       This is the observable half of "an unreadable or non-equal stored row falls through to a
//       write, never a skip". The rewritten-to-canonical half is a GUARD; "only that row" is RED.
//       (A genuine store READ failure cannot be separated from a write failure with a real store:
//       see the report.) Mutations: skip when the key merely exists (the guard goes red).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (5): a stored row whose bytes differ from the pushed rule is rewritten to "
          "the canonical bytes; the rows that already match are not touched",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, 3);
    const std::string bytes = push_bytes(s.rules, kGen);
    first_push(k, s, bytes);
    const auto canonical = k.rule_rows();
    REQUIRE(k.r.kv->set(kKvNs, "rule:r1", "{not json"));

    k.probe.clear(); // (the corrupting write above is not part of the push's effect set)
    k.r.dispatch(bytes);
    CHECK(k.r.settle());

    CHECK(k.rule_rows() == canonical);                                      // GUARD: repaired
    CHECK(k.probe.writes() == std::vector<std::string>{"rule:r1"});         // RED: only that row
    CHECK(k.probe.deletes().empty());                                       // RED
}

// -------------------------------------------------------------------------------------------------
// KV-6. Restart re-arm sees EXACTLY the pushed set after (a) an identical re-push, (b) a changed
//       push, (c) a removal push. GUARD (green on the baseline AND after the fix): the persisted rows
//       are what start_local() re-arms, so a skipped or scoped KV write must not lose or resurrect a
//       rule across a restart.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (6): after an identical, a changed or a removal re-push, a restart re-arms "
          "exactly the pushed set - nothing lost, nothing resurrected",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, 3);
    first_push(k, s, push_bytes(s.rules, kGen));

    std::vector<gpb::GuaranteedStateRule> second = s.rules;
    std::set<std::string> expected_spark;
    std::vector<std::string> expected_rows;
    std::string absent_spark; // a spark key that must NOT be armed after the restart

    SECTION("identical re-push") {
        k.r.dispatch(push_bytes(second, kGen));
        expected_spark = {s.spark_keys[0], s.spark_keys[1], s.spark_keys[2]};
        expected_rows = sorted(s.row_keys);
    }
    SECTION("changed re-push (r1 retargeted to a new path)") {
        const auto moved = k.r.make_file("kv1_moved");
        second[1] = file_rule("r1", moved);
        k.r.dispatch(push_bytes(second, kGen));
        expected_spark = {s.spark_keys[0], file_key(moved), s.spark_keys[2]};
        expected_rows = sorted(s.row_keys);
        absent_spark = s.spark_keys[1];
    }
    SECTION("removal re-push (r1 dropped)") {
        second = {s.rules[0], s.rules[2]};
        k.r.dispatch(push_bytes(second, kGen));
        expected_spark = {s.spark_keys[0], s.spark_keys[2]};
        expected_rows = sorted(std::vector<std::string>{s.row_keys[0], s.row_keys[2]});
        absent_spark = s.spark_keys[1];
    }
    REQUIRE(k.r.settle());
    CHECK(k.rule_row_keys() == expected_rows);

    k.r.close();
    k.r.open(); // a fresh engine over the same KV: start_local()'s restart re-arm loop
    CHECK(k.r.wait_armed(expected_spark.size()));
    CHECK(k.r.settle());
    CHECK(k.r.fm->watched_snapshot() == expected_spark);
    CHECK(k.r.engine->spark_armed_rule_count() == expected_spark.size());
    if (!absent_spark.empty())
        CHECK(k.r.fm->watch_calls(absent_spark) == 0);
    CHECK(k.rule_row_keys() == expected_rows);
}

// -------------------------------------------------------------------------------------------------
// KV-7. Baseline rows (#4021) and the generation key survive identical re-push AND a removal push
//       that drops the baseline's own rule. GUARD (green on the baseline AND after the fix): pins
//       that scoping the sweep to `rule:` rows never widens it.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (7): baseline rows and the generation key are never deleted by an identical "
          "re-push or by a removal push, including a removal of the baseline's own rule",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    BaselineRig b;
    b.build(); // rules hr (file-hash-equals, baseline persisted), s0, s1
    auto& r = b.r;
    KvProbe probe;
    probe.install(r.db.path);
    const std::string sentinel = "baseline:yuzu_test_orphan"; // a baseline with NO rule in any push
    REQUIRE(r.kv->set(kKvNs, sentinel, R"({"hash":"deadbeef"})"));
    const auto baseline_hr = r.kv->get(kKvNs, "baseline:hr");
    REQUIRE(baseline_hr.has_value());

    probe.clear();
    r.dispatch(b.bytes); // identical re-push
    CHECK(r.settle());
    CHECK(probe.deletes("baseline:").empty());
    CHECK(probe.deletes("meta:").empty());
    CHECK(r.kv->get(kKvNs, "baseline:hr") == baseline_hr);
    CHECK(r.kv->get(kKvNs, sentinel).value_or("") == R"({"hash":"deadbeef"})");
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);

    // Removal push dropping hr itself: its baseline is deliberately kept (absence is not deletion).
    const auto p0 = r.dir.path / "s0", p1 = r.dir.path / "s1";
    probe.clear();
    r.dispatch(push_bytes({file_rule("s0", p0), file_rule("s1", p1)}, kGen));
    CHECK(r.settle());
    CHECK(probe.deletes("baseline:").empty());
    CHECK(probe.deletes("meta:").empty());
    CHECK(r.kv->get(kKvNs, "baseline:hr") == baseline_hr);
    CHECK(r.kv->get(kKvNs, sentinel).has_value());
    CHECK_FALSE(r.kv->get(kKvNs, "rule:hr").has_value()); // the rule row itself IS removed
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
}

// -------------------------------------------------------------------------------------------------
// KV-8a. A del_keys that FAILS (an aborting BEFORE DELETE trigger, the test's own DDL) is an
//        undercount: the generation is HELD, in memory and on disk, and no row is lost. After the
//        fault is removed, the repeat push heals it. GUARD (green on the baseline AND after the fix;
//        the removal push forces a delete on both).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (8a): a failed del_keys on a removal push holds the generation and loses no "
          "row; the repeat push after the fault clears advances it",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr std::uint64_t kNext = kGen + 1;
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, 3);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();

    k.probe.exec("CREATE TRIGGER yuzu_test_kv_veto BEFORE DELETE ON kv_store"
                 " WHEN OLD.plugin = '__guardian__' AND OLD.key LIKE 'rule:%'"
                 " BEGIN SELECT RAISE(ABORT, 'yuzu_test injected del_keys failure'); END;");
    const std::vector<gpb::GuaranteedStateRule> kept{s.rules[0], s.rules[1]}; // r2 removed
    const std::string removal = push_bytes(kept, kNext);
    k.probe.clear();
    k.r.dispatch(removal);
    CHECK(k.r.settle());

    CHECK(k.probe.deletes().empty()); // the vetoed deletes rolled back: no row was lost
    CHECK(k.r.engine->policy_generation() == kGen); // HELD in memory...
    REQUIRE(k.r.persisted_generation().has_value());
    CHECK(*k.r.persisted_generation() == kGen); // ...and on disk
    for (const auto& key : {"rule:r0", "rule:r1", "rule:r2"})
        CHECK(k.r.kv->get(kKvNs, key).has_value());

    k.probe.exec("DROP TRIGGER yuzu_test_kv_veto");
    k.r.dispatch(removal); // the server's retry
    CHECK(k.r.settle());
    CHECK(k.r.wait_generation(kNext));
    CHECK_FALSE(k.r.kv->get(kKvNs, "rule:r2").has_value());
    CHECK(k.rule_row_keys() == sorted(std::vector<std::string>{"rule:r0", "rule:r1"}));
}

// -------------------------------------------------------------------------------------------------
// KV-8b. A store whose read path is broken (the `value` column renamed through the probe connection,
//        which breaks list_entries, get and set alike - SQLite offers no seam that fails ONLY
//        list_entries) holds the generation and deletes NOTHING: the sweep is skipped, never run on
//        a guess. DELETE does not name `value`, so a wrongly-proceeding sweep WOULD succeed here and
//        show up as logged deletes. GUARD (green on the baseline AND after the fix). The hold is
//        double-sourced (the list_entries latch and put_rule_locked's failure), so this pins the
//        pair, not the list_entries latch alone.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (8b): an unreadable rule-row scan holds the generation and deletes no row",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr std::uint64_t kNext = kGen + 1;
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, 3);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();

    k.probe.exec("ALTER TABLE kv_store RENAME COLUMN value TO yuzu_test_value");
    const std::vector<gpb::GuaranteedStateRule> kept{s.rules[0], s.rules[1]}; // r2 removed
    k.probe.clear();
    const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(*k.r.engine,
                                                                       push_bytes(kept, kNext));
    (void)dr; // the push may report failure (the rule write cannot persist); only the effects matter
    CHECK(k.r.settle());
    const auto deletes = k.probe.deletes(""); // every key, not only rule:
    k.probe.exec("ALTER TABLE kv_store RENAME COLUMN yuzu_test_value TO value");

    CHECK(deletes.empty()); // no sweep on an unreadable scan
    CHECK(k.r.engine->policy_generation() == kGen);
    REQUIRE(k.r.persisted_generation().has_value());
    CHECK(*k.r.persisted_generation() == kGen);
    CHECK(k.rule_rows() == rows_before); // every row intact, bytes included
}

// =================================================================================================
// PRESERVED-RULE LOG LINE (#4415 PR-A). A full_sync names the rules it skipped, so a reader can
// account for every rule in the push (re-armed, preserved, or neither = failed) instead of
// inferring the preserved set by count. The line is recorded at emission
// (last_full_sync_preserved_line_for_test), not captured from spdlog: the agent core is a shared
// library on some toolchains and a test-side default-logger swap does not reach it (#3355).
// Mutations: delete the note() call in reconcile_rule_locked (every `ids=` goes empty: red);
// reset the tally after the loop instead of before (the line reports the previous push: red);
// drop the `if (!skipped)` distinction by noting every Armed outcome (the changed rule appears: red).
// =================================================================================================
TEST_CASE("#4415 PR-A (10): a full_sync names exactly the rules it skipped - none on the first push, "
          "all on an identical re-push, not the changed rule, not an omitted one",
          "[spark][guardian][reconcile][4415prA]") {
    constexpr int R = 4;
    Rig r;
    r.open();
    std::vector<fs::path> paths;
    std::vector<std::string> ids;
    for (int i = 0; i < R; ++i) {
        paths.push_back(r.make_file("t" + std::to_string(i)));
        ids.push_back("r" + std::to_string(i));
    }
    const auto build = [&](const std::string& r2_name, int omit) {
        std::vector<gpb::GuaranteedStateRule> v;
        for (int i = 0; i < R; ++i) {
            if (i == omit)
                continue;
            v.push_back(i == 2 ? file_rule(ids[i], paths[i], r2_name) : file_rule(ids[i], paths[i]));
        }
        return push_bytes(v, kGen);
    };

    CHECK(r.engine->last_full_sync_preserved_line_for_test().empty()); // nothing emitted yet

    r.dispatch(build({}, -1));
    REQUIRE(r.wait_armed(R));
    REQUIRE(r.wait_compliant(ids));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    // First push: every rule is built, none skipped. The line is still emitted (N = 0).
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 0 rule(s) (skipped re-arm) ids=[] more=0");

    r.dispatch(build({}, -1)); // byte-identical
    REQUIRE(r.settle());
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 4 rule(s) (skipped re-arm) ids=[r0,r1,r2,r3] more=0");

    r.dispatch(build("renamed-r2", -1)); // r2's content changed: rebuilt, so NOT preserved
    REQUIRE(r.settle());
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 3 rule(s) (skipped re-arm) ids=[r0,r1,r3] more=0");

    r.dispatch(build("renamed-r2", 3)); // r3 omitted (detached), the rest unchanged
    REQUIRE(r.settle());
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 3 rule(s) (skipped re-arm) ids=[r0,r1,r2] more=0");
}

// RED before the pending split: a rule whose identical arm is still IN FLIGHT was tallied with the
// committed ones, so the reader counted an unconfirmed arm as accounted for (R5.7 completeness).
// Mutation: note() every `skipped` outcome regardless of kind (the hung rule joins `ids=`: red).
TEST_CASE("#4415 PR-A (10c): a rule whose identical arm is still in flight is reported separately "
          "from the committed-preserved ones",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string bytes = push_bytes(
        {service_rule("h", "yuzu-4415-hung"), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

    r.sm->hang_next_watch(); // the Service arm parks mid-watch(): its claim stays Pending
    r.dispatch(bytes);
    REQUIRE(r.sm->wait_entered_hang(10s));
    REQUIRE(r.wait_armed(2)); // the two File siblings committed
    REQUIRE(r.wait_compliant({"s0", "s1"}));

    // An IDENTICAL re-push while h is pending is a retry the ledger suppresses (no apply_rules), so
    // the push must differ: an added rule makes it a real re-apply that re-observes h's live arm.
    const auto p2 = r.make_file("s2");
    r.dispatch(push_bytes({service_rule("h", "yuzu-4415-hung"), file_rule("s0", p0),
                           file_rule("s1", p1), file_rule("s2", p2)},
                          kGen));
    CHECK(r.settle());
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 2 rule(s) (skipped re-arm) ids=[s0,s1] more=0 "
          "pending_reused 1 ids=[h] more=0");
    CHECK(r.sm->watch_calls(service_key("yuzu-4415-hung")) == 1); // re-observed, not re-armed
}

// A re-observed in-flight arm must not launder a failure: when its late result is a REFUSAL the
// generation stays held (the re-observation was not an acknowledgement), and the next differing
// push rebuilds ONLY that rule while every committed sibling is still untouched.
// Pins: the generation hold and the single-rule rebuild after a refused re-observed arm.
// Not mutation-checked by a seam. The recipe, applied by hand: make the re-observed claim report
// Armed (not Accepted) from attach_core, or skip registering its receipt with the application;
// either leaves the ledger nothing to fail and the generation reaches kGen, so the hold CHECK
// below goes red.
TEST_CASE("#4415 PR-A (10e): a re-observed in-flight arm that then refuses holds the generation, "
          "and the next push rebuilds only that rule",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p2 = r.make_file("s2");
    const std::string hk = service_key("yuzu-4415-refused");
    const auto hung = service_rule("h", "yuzu-4415-refused");

    r.sm->hang_next_watch();
    r.dispatch(push_bytes({hung, file_rule("s0", p0), file_rule("s1", p1)}, kGen));
    REQUIRE(r.sm->wait_entered_hang(10s));
    REQUIRE(r.wait_armed(2));
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    // A differing push (a rule is added) re-observes h's live arm rather than re-arming it.
    r.dispatch(push_bytes({hung, file_rule("s0", p0), file_rule("s1", p1), file_rule("s2", p2)}, kGen));
    REQUIRE(r.wait_armed(3));
    CHECK(r.sm->watch_calls(hk) == 1);

    r.sm->set_late_refuse();
    r.sm->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] { return r.rt().active_backend_op_workers() == 0 && r.rt().claim_queue_depth_for_test(hk) == 0; },
        10s));
    r.engine->journal_maintenance_tick();
    CHECK(r.engine->policy_generation() == 0); // held: the refused arm was never acknowledged
    CHECK(r.engine->spark_armed_rule_count() == 3);

    const auto p3 = r.make_file("s3");
    r.dispatch(push_bytes({hung, file_rule("s0", p0), file_rule("s1", p1), file_rule("s2", p2),
                           file_rule("s3", p3)},
                          kGen));
    CHECK(r.settle());
    CHECK(r.sm->watch_calls(hk) == 2); // h alone is attempted again
    for (const auto& [id, p] : {std::pair<const char*, fs::path>{"s0", p0}, {"s1", p1}, {"s2", p2}})
        check_untouched(*r.fm, id, file_key(p));
}

TEST_CASE("#4415 PR-A (10d): the pending-reused list is bounded and sanitised like the committed one, "
          "and a push with none keeps the exact pre-pending line",
          "[spark][guardian][4415prA]") {
    using yuzu::agent::GuardianPreservedTally;
    GuardianPreservedTally t;
    t.note("a");
    CHECK(t.format() == "Guardian: full_sync preserved 1 rule(s) (skipped re-arm) ids=[a] more=0");
    CHECK(t.pending_count() == 0);

    t.note_pending("p b\nx");
    CHECK(t.pending_count() == 1);
    CHECK(t.format().find('\n') == std::string::npos);
    CHECK(t.format() == "Guardian: full_sync preserved 1 rule(s) (skipped re-arm) ids=[a] more=0 "
                        "pending_reused 1 ids=[p_b_x] more=0");

    const std::size_t n = GuardianPreservedTally::kMaxIds + 7;
    for (std::size_t i = 0; i < n; ++i)
        t.note_pending("q" + std::to_string(i));
    CHECK(t.pending_ids().size() == GuardianPreservedTally::kMaxIds);
    CHECK(t.format().ends_with("more=" + std::to_string(n + 1 - GuardianPreservedTally::kMaxIds)));
    t.reset();
    CHECK(t.pending_count() == 0);
    CHECK(t.format() == "Guardian: full_sync preserved 0 rule(s) (skipped re-arm) ids=[] more=0");
}

TEST_CASE("#4415 PR-A (10b): the preserved tally is bounded and sanitised - ids are capped with the "
          "remainder counted in `more`, and a hostile id cannot forge a field or a line",
          "[spark][guardian][4415prA]") {
    using yuzu::agent::GuardianPreservedTally;
    GuardianPreservedTally t;
    CHECK(t.format() == "Guardian: full_sync preserved 0 rule(s) (skipped re-arm) ids=[] more=0");

    const std::size_t n = GuardianPreservedTally::kMaxIds + 40;
    for (std::size_t i = 0; i < n; ++i)
        t.note("rule-" + std::to_string(i));
    CHECK(t.count() == n);
    CHECK(t.ids().size() == GuardianPreservedTally::kMaxIds);
    const auto line = t.format();
    CHECK(line.find("preserved " + std::to_string(n) + " rule(s)") != std::string::npos);
    CHECK(line.ends_with("more=40"));
    CHECK(line.find("rule-" + std::to_string(GuardianPreservedTally::kMaxIds)) == std::string::npos);

    // Byte budget: a few maximum-length ids stop the list well short of kMaxIds, still counted.
    t.reset();
    CHECK(t.count() == 0);
    const std::string longid(yuzu::kGuardianLogIdMaxBytes, 'x');
    for (int i = 0; i < 40; ++i)
        t.note(longid);
    CHECK(t.count() == 40);
    CHECK(t.ids().size() < 40);
    CHECK(t.ids().size() * yuzu::kGuardianLogIdMaxBytes <= GuardianPreservedTally::kMaxIdBytes);
    CHECK(t.format().ends_with("more=" + std::to_string(40 - t.ids().size())));

    // Hostile id: newline, space, '=', ',' and ']' must not survive as separators.
    t.reset();
    t.note("a b\nGuardian: x=1,y]");
    const auto hostile = t.format();
    CHECK(hostile.find('\n') == std::string::npos);
    CHECK(t.ids().size() == 1);
    CHECK(t.ids()[0].find_first_of(" \n=,") == std::string::npos);
}

// -------------------------------------------------------------------------------------------------
// #5719 (C1). GuardianRebuildTally: the pure tally behind the `full_sync rebuilt` line. No engine,
// no runtime; these pin the counting, the shared id budget, the invariant and the golden bytes.
// -------------------------------------------------------------------------------------------------
namespace {
using yuzu::agent::GuardianRebuildPath;
using yuzu::agent::GuardianRebuildReason;
using yuzu::agent::GuardianRebuildTally;

// The tally cases that do not care which path produced the line format with the Spark path.
constexpr GuardianRebuildPath kRebuildPath = GuardianRebuildPath::Spark;

constexpr std::array<GuardianRebuildReason, 11> kAllRebuildReasons{
    GuardianRebuildReason::KeyBusy,         GuardianRebuildReason::FirstAttach,
    GuardianRebuildReason::KeyFaulted,      GuardianRebuildReason::KeyDead,
    GuardianRebuildReason::HealthUnknown,   GuardianRebuildReason::SubscriptionReplaced,
    GuardianRebuildReason::UnknownEpisode,  GuardianRebuildReason::ContentChanged,
    GuardianRebuildReason::BaselineEmpty,   GuardianRebuildReason::BaselineDiffers,
    GuardianRebuildReason::Other};

// Every non-None enumerator is listed above: Other is the last enumerator and None is 0, so the
// list size must equal Other's value. A new enumerator (or one dropped from the list) fails the
// build here, because is_unhealthy_reason's -Wswitch is only a warning in this build.
static_assert(static_cast<std::size_t>(GuardianRebuildReason::Other) == kAllRebuildReasons.size(),
              "kAllRebuildReasons must list every non-None GuardianRebuildReason (Other last)");
// NOTE: the guard above only holds while Other stays the LAST enumerator. An enumerator added
// AFTER Other is not counted by it (Other's value would not change), so it would not be caught:
// keep Other last, and add any new reason before it.

bool is_count_only(GuardianRebuildReason r) {
    return r == GuardianRebuildReason::FirstAttach || r == GuardianRebuildReason::ContentChanged;
}

GuardianRebuildReason reason_from_token(const std::string& tok) {
    for (const auto r : kAllRebuildReasons)
        if (yuzu::agent::guardian_rebuild_reason_token(r) == tok)
            return r;
    return GuardianRebuildReason::None;
}

std::size_t sum_of_buckets(const GuardianRebuildTally& t) {
    std::size_t n = 0;
    for (const auto r : kAllRebuildReasons)
        n += t.count(r);
    return n;
}
} // namespace

// Mutations: make note() bump the wrong bucket (swap two cases in the index), or skip the
// increment for any one reason; the per-reason count CHECKs go red.
TEST_CASE("#5719 C1: the rebuild tally counts every reason in its own bucket and lists ids only for "
          "the id-bearing groups",
          "[spark][guardian][reconcile][4415prA][5719]") {
    for (const auto r : kAllRebuildReasons) {
        CAPTURE(std::string(yuzu::agent::guardian_rebuild_reason_token(r)));
        GuardianRebuildTally t;
        t.note("rule-a", r);
        t.note("rule-b", r);
        CHECK(t.count(r) == 2);
        CHECK(t.total() == 2);
        for (const auto other : kAllRebuildReasons)
            if (other != r)
                CHECK(t.count(other) == 0);
        if (is_count_only(r)) {
            // first_attach and content_changed are count-only: no id is ever kept or printed.
            CHECK(t.ids(r).empty());
            const auto line = t.format(kRebuildPath);
            CHECK(line.find("rule-a") == std::string::npos);
            CHECK(line.find("rule-b") == std::string::npos);
            CHECK(line.find("ids=[") == std::string::npos);
            CHECK(line.ends_with(" more=0"));
        } else {
            CHECK(t.ids(r) == std::vector<std::string>{"rule-a", "rule-b"});
            const auto token = std::string(yuzu::agent::guardian_rebuild_reason_token(r));
            CHECK(t.format(kRebuildPath).find(" " + token + "=2 ids=[rule-a,rule-b]") != std::string::npos);
            CHECK(t.format(kRebuildPath).ends_with(" more=0"));
        }
    }
}

// Mutation: let note(None) count (delete the `i == 0` early return); every CHECK here goes red.
TEST_CASE("#5719 C1: note(None) is a no-op, so a rule without a reason appears in no bucket",
          "[spark][guardian][reconcile][4415prA][5719]") {
    GuardianRebuildTally t;
    t.note("a", GuardianRebuildReason::None);
    CHECK(t.total() == 0);
    CHECK(sum_of_buckets(t) == 0);
    CHECK(t.format(kRebuildPath).find("rebuilt 0 rule(s)") != std::string::npos);
    CHECK(t.format(kRebuildPath).find("ids=[") == std::string::npos);
    t.note("b", GuardianRebuildReason::KeyDead);
    t.note("c", GuardianRebuildReason::None);
    CHECK(t.total() == 1);
    CHECK(t.ids(GuardianRebuildReason::KeyDead) == std::vector<std::string>{"b"});
}

// Mutation: give each group its own budget (the shared listed_/id_bytes_ become per-group), or
// compute `more` from one group only; the shared-budget and `more` CHECKs go red.
TEST_CASE("#5719 C1: the id-bearing groups share ONE id budget and `more` counts every unlisted id",
          "[spark][guardian][reconcile][4415prA][5719]") {
    GuardianRebuildTally t;
    // Count-only reasons never consume the budget.
    for (std::size_t i = 0; i < GuardianRebuildTally::kMaxIds + 10; ++i)
        t.note("c" + std::to_string(i), GuardianRebuildReason::FirstAttach);
    CHECK(t.format(kRebuildPath).ends_with(" more=0"));

    // kMaxIds across TWO id-bearing groups: the first fills the whole list, the second gets none.
    const std::size_t n = GuardianRebuildTally::kMaxIds;
    for (std::size_t i = 0; i < n; ++i)
        t.note("f" + std::to_string(i), GuardianRebuildReason::KeyFaulted);
    for (std::size_t i = 0; i < 5; ++i)
        t.note("d" + std::to_string(i), GuardianRebuildReason::KeyDead);
    CHECK(t.ids(GuardianRebuildReason::KeyFaulted).size() == n);
    CHECK(t.ids(GuardianRebuildReason::KeyDead).empty());
    CHECK(t.count(GuardianRebuildReason::KeyDead) == 5);
    const auto line = t.format(kRebuildPath);
    CHECK(line.ends_with(" more=5"));
    CHECK(line.find(" dead_key=5 ids=[") != std::string::npos); // count > 0 prints an (empty) list
    CHECK(line.find("d0") == std::string::npos);
    CHECK(t.total() == GuardianRebuildTally::kMaxIds + 10 + n + 5);

    // The byte budget is shared too: maximum-length ids stop the list well short of kMaxIds.
    t.reset();
    const std::string longid(yuzu::kGuardianLogIdMaxBytes, 'x');
    for (int i = 0; i < 20; ++i)
        t.note(longid, (i % 2) ? GuardianRebuildReason::HealthUnknown : GuardianRebuildReason::Other);
    const std::size_t listed = t.ids(GuardianRebuildReason::HealthUnknown).size() +
                               t.ids(GuardianRebuildReason::Other).size();
    CHECK(listed < 20);
    CHECK(listed * yuzu::kGuardianLogIdMaxBytes <= GuardianRebuildTally::kMaxIdBytes);
    CHECK(t.total() == 20);
    CHECK(t.format(kRebuildPath).ends_with(" more=" + std::to_string(20 - listed)));

    // reset() returns the budget.
    t.reset();
    CHECK(t.total() == 0);
    t.note("z", GuardianRebuildReason::KeyBusy);
    CHECK(t.ids(GuardianRebuildReason::KeyBusy) == std::vector<std::string>{"z"});
    CHECK(t.format(kRebuildPath).ends_with(" more=0"));
}

// Mutation: let ids through unsanitised (drop log_id_token), or print a count-only group's ids.
TEST_CASE("#5719 C1: a hostile rule id cannot forge a field or a line in the rebuild tally",
          "[spark][guardian][reconcile][4415prA][5719]") {
    GuardianRebuildTally t;
    t.note("a b\nGuardian: x=1,y]", GuardianRebuildReason::KeyFaulted);
    const auto line = t.format(kRebuildPath);
    CHECK(line.find('\n') == std::string::npos);
    REQUIRE(t.ids(GuardianRebuildReason::KeyFaulted).size() == 1);
    CHECK(t.ids(GuardianRebuildReason::KeyFaulted)[0].find_first_of(" \n=,") == std::string::npos);
    // log_id_token leaves ']' alone (same as the preserved tally), so it is not asserted here.
}

// INVARIANT: total() equals the sum of the eleven bucket counts, whatever was noted.
// Mutation: make total() a separate counter that note() forgets to bump for one reason, or have
// note(None) bump it.
TEST_CASE("#5719 C1: INVARIANT - total() equals the sum of the bucket counts",
          "[spark][guardian][reconcile][4415prA][5719]") {
    GuardianRebuildTally t;
    CHECK(t.total() == sum_of_buckets(t));
    std::size_t k = 0;
    for (int round = 0; round < 3; ++round)
        for (const auto r : kAllRebuildReasons) {
            for (std::size_t j = 0; j <= k % 4; ++j)
                t.note("r" + std::to_string(k) + "-" + std::to_string(j), r);
            ++k;
            t.note("none", GuardianRebuildReason::None);
            CHECK(t.total() == sum_of_buckets(t));
        }
    CHECK(t.total() > 0);
    // The N printed on the line is the same figure.
    CHECK(t.format(kRebuildPath).find("rebuilt " + std::to_string(sum_of_buckets(t)) + " rule(s)") !=
          std::string::npos);
}

// Mutation: reorder the printed groups, change a literal in the header, or drop the stable
// zero-count tokens; the byte-for-byte comparison goes red. The fixture is the shared golden.
TEST_CASE("#5719 C1: format() equals the golden fixture byte for byte",
          "[spark][guardian][reconcile][4415prA][5719]") {
    const auto path = fs::path{YUZU_TEST_FIXTURE_DIR} / "spark" / "rebuild_line.json";
    std::ifstream f(path);
    REQUIRE(f.good());
    const auto fixture = nlohmann::json::parse(f);
    REQUIRE(fixture.at("cases").size() >= 3);
    for (const auto& c : fixture.at("cases")) {
        CAPTURE(c.at("name").get<std::string>());
        GuardianRebuildTally t;
        for (const auto& n : c.at("notes")) {
            const auto why = reason_from_token(n.at("reason").get<std::string>());
            REQUIRE(why != GuardianRebuildReason::None);
            t.note(n.at("rule_id").get<std::string>(), why);
        }
        const auto path_name = c.at("path").get<std::string>();
        REQUIRE((path_name == "legacy" || path_name == "spark"));
        CHECK(t.format(path_name == "spark" ? GuardianRebuildPath::Spark : GuardianRebuildPath::Legacy) ==
              c.at("expected_line").get<std::string>());
    }
}

// Mutation: give two reasons one token, or let a token carry a space, comma or bracket.
TEST_CASE("#5719 C1: rebuild reason tokens are unique and free of space, comma and bracket",
          "[spark][guardian][reconcile][4415prA][5719]") {
    std::set<std::string> seen;
    for (const auto r : kAllRebuildReasons) {
        const std::string tok{yuzu::agent::guardian_rebuild_reason_token(r)};
        CAPTURE(tok);
        CHECK_FALSE(tok.empty());
        CHECK(tok.find_first_of(" ,[]=\n") == std::string::npos);
        CHECK(tok != "none");
        CHECK(seen.insert(tok).second);
    }
    CHECK(seen.size() == 11);
    CHECK(yuzu::agent::guardian_rebuild_reason_token(GuardianRebuildReason::None) == "none");
}

// #7658: every enumerator is classified by hand, so a new reason added to the enum without a
// decision here is red (the switch in is_unhealthy_reason has no default and also draws -Wswitch).
// Mutations: return true for SubscriptionReplaced (that CHECK goes red); drop UnknownEpisode from
// the true arm (red); make None true (red).
TEST_CASE("#7658: is_unhealthy_reason classifies every GuardianRebuildReason, SubscriptionReplaced "
          "and None are false",
          "[spark][guardian][reconcile][4415prA][5719][7658]") {
    using yuzu::agent::is_unhealthy_reason;
    // The four that mean "the existing arm was observed unhealthy or could not be shown healthy".
    CHECK(is_unhealthy_reason(GuardianRebuildReason::KeyFaulted));
    CHECK(is_unhealthy_reason(GuardianRebuildReason::KeyDead));
    CHECK(is_unhealthy_reason(GuardianRebuildReason::HealthUnknown));
    CHECK(is_unhealthy_reason(GuardianRebuildReason::UnknownEpisode));
    // Everything else, named so a reader sees the whole table.
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::None));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::KeyBusy));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::FirstAttach));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::SubscriptionReplaced));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::ContentChanged));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::BaselineEmpty));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::BaselineDiffers));
    CHECK_FALSE(is_unhealthy_reason(GuardianRebuildReason::Other));
    // Coverage: kAllRebuildReasons is the 11 non-None enumerators; exactly four are unhealthy.
    std::size_t n = 0;
    for (const auto r : kAllRebuildReasons)
        n += is_unhealthy_reason(r) ? 1 : 0;
    CHECK(n == 4);
    // constexpr: usable in a static_assert.
    static_assert(is_unhealthy_reason(GuardianRebuildReason::KeyDead));
    static_assert(!is_unhealthy_reason(GuardianRebuildReason::SubscriptionReplaced));
}

// -------------------------------------------------------------------------------------------------
// KV-9. The PRODUCTION configuration (prefer_spark=false): the rule rows follow the same shape on
//       the legacy detection path, which is the path that is live today. An identical full_sync
//       re-push writes and deletes nothing; omitting one rule deletes exactly that row.
//       Mutation: remove the equal-bytes skip in put_rule_locked (the writes CHECKs go red).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (9): on the legacy path an identical full_sync writes and deletes no rule "
          "row, and omitting one rule deletes exactly its row",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr int R = 4;
    KvRig k;
    k.r.prefer_spark = false;
    k.start();
    const auto s = make_kv_rules(k.r, R);
    const std::string bytes = push_bytes(s.rules, kGen);
    k.probe.clear();
    k.r.dispatch(bytes);
    REQUIRE(k.r.wait_generation(kGen));
    REQUIRE(k.probe.writes() == sorted(s.row_keys)); // premise: the probe sees every first write
    const auto rows_before = k.rule_rows();

    k.probe.clear();
    k.r.dispatch(bytes); // byte-identical re-push
    CHECK(k.probe.deletes().empty());
    CHECK(k.probe.writes().empty());
    CHECK(k.rule_rows() == rows_before);
    CHECK(k.r.engine->policy_generation() == kGen);

    const std::vector<gpb::GuaranteedStateRule> kept{s.rules[0], s.rules[1], s.rules[3]};
    k.probe.clear();
    k.r.dispatch(push_bytes(kept, kGen));
    CHECK(k.probe.deletes() == std::vector<std::string>{"rule:r2"});
    CHECK(k.probe.writes().empty());
    auto expected = rows_before;
    expected.erase("rule:r2");
    CHECK(k.rule_rows() == expected);
}

// -------------------------------------------------------------------------------------------------
// KV-10 (CH-2a). A rule-row write fails mid-push, after the absent-row sweep: the omitted rule's
//       row is gone and its rule is detached, the generation is held (memory and disk), the kept
//       rules KEEP ENFORCING their old content (AC-18 loss 5: the loop returned before reaching
//       them, so none was rebuilt), no preserved-line is recorded for the aborted push, and the
//       server's retry after the fault clears converges. The abort is a trigger on the engine's
//       own table (PRAGMA max_page_count does not reach the engine's connection).
//       Mutations (each goes red): pass an empty keep-set to detach_rules_except in apply_rules
//       (every kept rule is torn down, so the untouched-watch checks fail); skip the absent-row
//       delete (r7's row survives).
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (10): a failed rule-row write mid-push holds the generation, leaves the "
          "kept rules enforcing their old content and converges on the retry",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr int R = 10;
    constexpr std::uint64_t kNext = kGen + 1;
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, R);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();
    const std::string line_before = k.r.engine->last_full_sync_preserved_line_for_test();

    k.probe.exec("CREATE TRIGGER yuzu_test_kv_veto_ins BEFORE INSERT ON kv_store"
                 " WHEN NEW.plugin = '__guardian__' AND NEW.key = 'rule:r3'"
                 " BEGIN SELECT RAISE(ABORT, 'yuzu_test injected rule write failure'); END;"
                 "CREATE TRIGGER yuzu_test_kv_veto_upd BEFORE UPDATE ON kv_store"
                 " WHEN NEW.plugin = '__guardian__' AND NEW.key = 'rule:r3'"
                 " BEGIN SELECT RAISE(ABORT, 'yuzu_test injected rule write failure'); END;");
    std::vector<gpb::GuaranteedStateRule> next;
    for (int i = 0; i < R; ++i) {
        if (i == 7)
            continue; // omitted
        next.push_back(i == 3 ? file_rule("r3", s.paths[3], "r3-renamed") : s.rules[i]);
    }
    const std::string bytes = push_bytes(next, kNext);
    k.probe.clear();
    (void)yuzu::agent::guardian_dispatch_push_bytes_for_test(*k.r.engine, bytes); // fails: r3
    CHECK(k.r.settle());

    CHECK(k.r.engine->policy_generation() == kGen); // HELD in memory...
    REQUIRE(k.r.persisted_generation().has_value());
    CHECK(*k.r.persisted_generation() == kGen); // ...and on disk
    CHECK(k.probe.deletes() == std::vector<std::string>{"rule:r7"}); // the sweep ran first
    CHECK_FALSE(k.r.kv->get(kKvNs, "rule:r7").has_value());
    CHECK(k.r.fm->unwatch_calls(s.spark_keys[7]) == 1); // the omitted rule is detached...
    for (int i = 0; i < R; ++i) {
        if (i != 7)
            check_untouched(*k.r.fm, "kept rule " + s.ids[i], s.spark_keys[i]); // ...kept ones are not
    }
    CHECK(k.r.engine->spark_armed_rule_count() == R - 1);
    auto expected = rows_before;
    expected.erase("rule:r7");
    CHECK(k.rule_rows() == expected); // r3's row still carries its OLD bytes
    CHECK(k.r.engine->last_full_sync_preserved_line_for_test() == line_before); // none recorded

    k.probe.exec("DROP TRIGGER yuzu_test_kv_veto_ins; DROP TRIGGER yuzu_test_kv_veto_upd;");
    k.r.dispatch(bytes); // the server's retry
    CHECK(k.r.settle());
    CHECK(k.r.wait_generation(kNext));
    const auto rows_after = k.rule_rows();
    CHECK(rows_after.size() == static_cast<std::size_t>(R - 1));
    CHECK(rows_after.count("rule:r7") == 0);
    CHECK(rows_after.at("rule:r3") != rows_before.at("rule:r3")); // the change landed
    check_rebuilt_once(*k.r.fm, "r3 (changed)", s.spark_keys[3]);
    for (int i = 0; i < R; ++i) {
        if (i != 7 && i != 3)
            check_untouched(*k.r.fm, "r" + std::to_string(i), s.spark_keys[i]);
    }
}

// -------------------------------------------------------------------------------------------------
// KV-11 (CH-2b). The crash window after the absent-row sweep and before any rewrite. The KV image
//       is FROZEN there by triggers (the delete of r7's row arms a flag, and every later write,
//       generation included, is vetoed), then the engine is closed and reopened on the same db.
//       Boot re-arms exactly the surviving rows (the omitted rule stays gone, the kept ones carry
//       their OLD content), the generation is the old one, and a re-push converges.
//       Mutation: skip the absent-row delete (the freeze never arms, the push completes before the
//       "crash", and the pre-restart row image check goes red). An empty keep-set stays green here:
//       the KV rows alone drive the boot re-arm, and the keep-set is pinned by KV-10 and 7b.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A KV (11): a restart in the window after the absent-row sweep re-arms exactly "
          "the surviving rows at the old generation, and a re-push converges",
          "[spark][guardian][reconcile][4415prA][4415kv]") {
    constexpr int R = 6;
    constexpr std::uint64_t kNext = kGen + 1;
    KvRig k;
    k.start();
    const auto s = make_kv_rules(k.r, R);
    first_push(k, s, push_bytes(s.rules, kGen));
    const auto rows_before = k.rule_rows();

    k.probe.exec("CREATE TABLE yuzu_test_freeze(x INTEGER);"
                 "CREATE TRIGGER yuzu_test_freeze_arm AFTER DELETE ON kv_store"
                 " WHEN OLD.plugin = '__guardian__' AND OLD.key = 'rule:r4'"
                 " BEGIN INSERT INTO yuzu_test_freeze VALUES(1); END;"
                 "CREATE TRIGGER yuzu_test_freeze_ins BEFORE INSERT ON kv_store"
                 " WHEN NEW.plugin = '__guardian__' AND EXISTS(SELECT 1 FROM yuzu_test_freeze)"
                 " BEGIN SELECT RAISE(ABORT, 'yuzu_test frozen image'); END;"
                 "CREATE TRIGGER yuzu_test_freeze_upd BEFORE UPDATE ON kv_store"
                 " WHEN NEW.plugin = '__guardian__' AND EXISTS(SELECT 1 FROM yuzu_test_freeze)"
                 " BEGIN SELECT RAISE(ABORT, 'yuzu_test frozen image'); END;"
                 "CREATE TRIGGER yuzu_test_freeze_del BEFORE DELETE ON kv_store"
                 " WHEN OLD.plugin = '__guardian__' AND EXISTS(SELECT 1 FROM yuzu_test_freeze)"
                 " BEGIN SELECT RAISE(ABORT, 'yuzu_test frozen image'); END;");
    std::vector<gpb::GuaranteedStateRule> next;
    for (int i = 0; i < R; ++i) {
        if (i == 4)
            continue; // omitted
        next.push_back(i == 1 ? file_rule("r1", s.paths[1], "r1-renamed") : s.rules[i]);
    }
    const std::string bytes = push_bytes(next, kNext);
    (void)yuzu::agent::guardian_dispatch_push_bytes_for_test(*k.r.engine, bytes);
    CHECK(k.r.settle());
    k.r.close(); // the "crash"

    k.probe.exec("DROP TRIGGER yuzu_test_freeze_arm; DROP TRIGGER yuzu_test_freeze_ins;"
                 "DROP TRIGGER yuzu_test_freeze_upd; DROP TRIGGER yuzu_test_freeze_del;"
                 "DROP TABLE yuzu_test_freeze;");
    auto expected = rows_before;
    expected.erase("rule:r4");
    k.r.open();
    CHECK(k.rule_rows() == expected); // the image the crash left: r4 gone, r1 with OLD bytes
    REQUIRE(k.r.wait_armed(R - 1));
    CHECK(k.r.engine->policy_generation() == kGen);
    std::set<std::string> live;
    for (int i = 0; i < R; ++i)
        if (i != 4)
            live.insert(s.spark_keys[i]);
    CHECK(k.r.fm->watched_snapshot() == live);
    CHECK(k.r.fm->watch_calls(s.spark_keys[4]) == 0);

    k.r.dispatch(bytes); // the server re-pushes: it never saw the new generation acknowledged
    CHECK(k.r.settle());
    CHECK(k.r.wait_generation(kNext));
    const auto rows_after = k.rule_rows();
    CHECK(rows_after.size() == static_cast<std::size_t>(R - 1));
    CHECK(rows_after.at("rule:r1") != rows_before.at("rule:r1"));
    check_rebuilt_once(*k.r.fm, "r1 (changed)", s.spark_keys[1]);
    CHECK(k.r.fm->watched_snapshot() == live);
}

// -------------------------------------------------------------------------------------------------
// CH-5. A disable then a re-enable of a rule whose Disarm is stuck behind a hung call of the same
//       mechanism type queues [Disarm, Arm] on its key; once the disarm is abandoned (retained) an
//       identical push re-observes the queued Arm and drives nothing itself. The arm must still be
//       driven once the hang is released, within a 10 s cap here (the redrive cadence is about 5 s
//       in production). Observed: it is driven without waiting for the redrive: making
//       redrive_retained_disarms() return 0 leaves this case green, so it pins the outcome, not the
//       redrive mechanism, and the "waits for the redrive" wording of UP-8 is a worst-case bound.
// -------------------------------------------------------------------------------------------------
TEST_CASE("#4415 PR-A (CH-5): a re-enabled rule behind a retained disarm is driven once the hang "
          "is released, after an identical push re-observes it",
          "[spark][guardian][reconcile][4415prA]") {
    Rig r;
    r.open();
    const std::string svc_h = "yuzu-4415-ch5h", svc_x = "yuzu-4415-ch5x";
    const auto h = service_rule("h", svc_h);
    const auto x = service_rule("x", svc_x);
    auto x_off = x;
    x_off.set_enabled(false);
    const std::string hk = service_key(svc_h), xk = service_key(svc_x);

    r.dispatch(push_bytes({x}, kGen));
    REQUIRE(r.wait_armed(1));
    // x must be a Service rule (same mechanism type as h, so its calls queue behind the hang) and
    // must be SKIPPED by the next push so that h's arm takes the hang. On a host with no system
    // bus (macOS, a bare container) a Service rule reads Unknown and is rebuilt instead, so x's
    // own watch would take the hang: wait for x's first verdict and SKIP the case on such a host.
    {
        auto& rt = r.rt(); // once, outside the poll
        decltype(rt.status_for_rule("x")) first_verdict; // the snapshot that satisfied the poll
        REQUIRE(yuzu::test::spin_until(
            [&] {
                first_verdict = rt.status_for_rule("x");
                return first_verdict.has_value() &&
                       (first_verdict->last_compliant.has_value() || first_verdict->in_unknown);
            },
            30s));
        if (first_verdict->in_unknown)
            SKIP("this host reads the Service rule Unknown (no system bus), so the re-push rebuilds it instead of skipping it");
    }
    r.sm->hang_next_watch();
    r.dispatch(push_bytes({x, h}, kGen));
    REQUIRE(r.sm->wait_entered_hang(10s));
    REQUIRE(r.sm->hung_key() == hk);
    r.dispatch(push_bytes({h, x_off}, kGen)); // x disabled: its disarm waits behind the hung call
    REQUIRE(yuzu::test::spin_until([&] { return r.rt().claim_queue_depth_for_test(xk) == 1; }, 10s));
    r.dispatch(push_bytes({h, x}, kGen)); // re-enabled: the arm queues behind the disarm
    REQUIRE(yuzu::test::spin_until([&] { return r.rt().claim_queue_depth_for_test(xk) == 2; }, 10s));
    // h's hung arm becomes a retained wedge and x's stuck disarm a retained disarm.
    REQUIRE(r.rt().expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 2h) == 2);
    r.dispatch(push_bytes({h, x}, kGen)); // identical: re-observes, drives nothing itself
    CHECK(r.rt().claim_queue_depth_for_test(xk) == 2); // premise: [Disarm, Arm] still queued
    r.sm->release_hang();
    CHECK(yuzu::test::spin_until(
        [&] {
            r.engine->journal_maintenance_tick();
            return r.rt().claim_queue_depth_for_test(xk) == 0 && r.sm->watched_snapshot().count(xk) == 1;
        },
        10s));
    CHECK(r.sm->watched_snapshot().count(xk) == 1); // x is enforcing again
}

// -------------------------------------------------------------------------------------------------
// #5547 - a delta push that omits an unresolved rule must not drop that rule's retry obligation.
//
// Before the fix GuardianArmAckLedger::begin_application() replaced the open application
// wholesale, so a delta (additive, no teardown) that did not name a rule with a still-pending arm,
// a retained wedge, a drained failure or a synchronous failure opened an application that knew
// nothing of it, was clean, and acknowledged the generation while the rule was unarmed. The cases
// below drive the REAL engine, runtime and ledger and assert EFFECT SETS: the held generation (in
// memory and on disk), arm_stats(), and whether apply_rules reconciled a rule (the attach probe).
// None of them reads ack_failed_receipt_count_for_test() alone as the proof of tracking: it reads
// 0 both with and without the fix for a receipt that is merely pending.
//
// FALSE-GREEN TRAPS avoided here: a synchronous refusal in place of a hang (the refusal is not
// the unresolved arm), the repairing full_sync pushed BEFORE the hold is asserted, and a default
// generation-zero push (it can never advance anything).
// -------------------------------------------------------------------------------------------------

// CH-7 (flipped). An arm re-observed by an identical full_sync, then followed by a DELTA that does
// not name the rule, which finally REFUSES. A delta has no teardown, so nothing withdraws the
// rule; the open application's pending receipt for it is CARRIED into the delta's application, so
// the refusal is counted, the generation is never acknowledged, and the next full_sync repairs it.
// Mutations: begin_delta_application replaced by begin_full_application (nothing carried); the
// carry loop for `pending` deleted.
TEST_CASE("#4415 PR-A (CH-7, #5547): a re-observed arm that a delta leaves unnamed and that later "
          "refuses holds the generation, and the next full_sync repairs it",
          "[spark][guardian][reconcile][4415prA][5547]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0");
    const std::string svc = "yuzu-4415-ch7";
    const std::string hk = service_key(svc);
    const auto h = service_rule("h", svc);
    const auto s0 = file_rule("s0", p0);
    const std::string bytes = push_bytes({h, s0}, kGen);

    r.sm->hang_next_watch();
    r.dispatch(bytes);
    REQUIRE(r.sm->wait_entered_hang(10s));
    REQUIRE(r.wait_armed(1));
    r.dispatch(bytes); // identical full_sync: h's in-flight arm is re-observed
    CHECK(r.sm->watch_calls(hk) == 1);
    REQUIRE(r.engine->policy_generation() != kGen); // premise: not yet acknowledged
    r.dispatch(push_bytes({s0}, kGen, /*full_sync=*/false)); // a delta that does not name h

    // The delta did not acknowledge anything, and h's still-pending receipt is tracked by the
    // application the delta opened (a delta without the carry opens one with pending == 0).
    r.require_generation_held();
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 1);
        CHECK(s->failed == 0);
    }

    r.sm->set_late_refuse();
    r.sm->release_hang();
    await_late_result_landed(r, hk);
    drain_until_idle(r);
    tick_n(r);
    CHECK(r.engine->spark_armed_rule_count() == 1); // h is not armed
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->pending == 0);
        CHECK(s->failed == 1); // the refusal is counted by the carried receipt
    }
    r.require_generation_held(); // the loss CH-7 used to pin: the generation was acknowledged here

    r.dispatch(bytes); // the next full_sync repairs it
    CHECK(r.settle());
    CHECK(r.sm->watch_calls(hk) == 2);
    CHECK(r.engine->spark_armed_rule_count() == 2);
    check_untouched(*r.fm, "s0 (healthy sibling)", file_key(p0));
    CHECK(r.wait_generation(kGen)); // acknowledged only now
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
}

// AC 1 (wedge variant). A retained wedge survives a delta that omits it: the generation stays held,
// an identical delta re-push is Suppressed (the wedge is outstanding), and when the hung arm finally
// succeeds the adopted rule is acknowledged without a second arm.
// Mutations: the carry loop for `failed_receipts` deleted (ack_failed_receipt_count_for_test()
// reads 0 and the delta acknowledges); begin_delta_application replaced by begin_full_application.
TEST_CASE("#5547 AC 1: a retained wedge survives a delta that omits it, the identical delta is "
          "suppressed, and the late success is adopted and then acknowledged",
          "[spark][guardian][reconcile][5547]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0");
    const std::string svc = "yuzu-5547-ac1";
    const std::string hk = service_key(svc);
    const auto s0 = file_rule("s0", p0);
    auto probe = install_attach_probe(r);

    r.sm->hang_next_watch();
    r.dispatch(push_bytes({service_rule("h", svc), s0}, kGen));
    REQUIRE(park_and_wedge(r, *r.sm, /*expected_armed=*/1) == hk);
    REQUIRE(r.wait_compliant({"s0"}));

    const std::string delta = push_bytes({s0}, kGen, /*full_sync=*/false);
    r.dispatch(delta);
    CHECK(r.engine->ack_failed_receipt_count_for_test() == 1); // h's retained wedge was carried
    r.engine->journal_maintenance_tick();
    r.require_generation_held();
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
        CHECK(s->pending == 0);
    }

    // An identical re-push is a Suppress: apply_rules does not reconcile s0 again.
    const int attaches = probe->count("s0");
    REQUIRE(attaches >= 2); // the full_sync and the first delta
    r.dispatch(delta);
    CHECK(probe->count("s0") == attaches);
    r.require_generation_held();

    // The hang returns a success the runtime adopts (h is still desired): acknowledged, no re-arm.
    r.sm->release_hang();
    await_late_result_landed(r, hk);
    CHECK(r.wait_generation(kGen));
    CHECK(r.sm->watch_calls(hk) == 1);
    CHECK(r.engine->spark_armed_rule_count() == 2);
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
}

// A synchronous refusal (ReconcileOutcome::Failed) is attributed to its rule and survives a delta
// that omits the rule. The refusal is real: x targets the key a DIFFERENT rule's wedge holds.
// Sequence: wedge h; delta {x} (x refused); the hang returns a refusal; delta {h} re-arms h cleanly
// (x is carried by it); the generation is STILL held, now by x's synchronous failure alone; an
// identical delta is a Reapply; a delta naming x clears it. The last step also pins that the
// failure was recorded against x and not as an application-wide latch (which would be inherited by
// every later application and never cleared by a delta).
// Mutations: the Failed-site note_sync_failure deleted (the {h} delta acknowledges); the tail latch
// keyed on the TOTAL failure count instead of the unattributed subset (the {x} delta never clears).
TEST_CASE("#5547: a synchronous per-rule refusal survives a delta that omits the rule, forces a "
          "Reapply, and is cleared only by a push that names the rule",
          "[spark][guardian][reconcile][5547]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0");
    const std::string svc = "yuzu-5547-sx";
    const std::string hk = service_key(svc);
    const auto h = service_rule("h", svc);
    const auto x = service_rule("x", svc); // same service, so the same key as h
    auto probe = install_attach_probe(r);

    r.sm->hang_next_watch();
    r.dispatch(push_bytes({h, file_rule("s0", p0)}, kGen));
    REQUIRE(park_and_wedge(r, *r.sm, /*expected_armed=*/1) == hk);

    const auto refusals = r.rt().wedged_refusals();
    r.dispatch(push_bytes({x}, kGen, /*full_sync=*/false));
    REQUIRE(r.rt().wedged_refusals() == refusals + 1); // premise: x was refused synchronously
    REQUIRE(r.sm->watch_calls(hk) == 1);               // and nothing re-armed the key

    // The hung call returns a refusal: h's wedge pops. Drain it (it settles to an ordinary failure).
    r.sm->set_late_refuse();
    r.sm->release_hang();
    await_late_result_landed(r, hk);
    tick_n(r);
    r.require_generation_held();

    // A delta naming h re-arms it; x is omitted and its synchronous failure is carried.
    r.dispatch(push_bytes({h}, kGen, /*full_sync=*/false));
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 2; }, 10s));
    drain_until_idle(r);
    tick_n(r);
    CHECK(r.sm->watch_calls(hk) == 2);
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 0); // synchronous failures are outside the accepted-receipt gauge
        CHECK(s->pending == 0);
    }
    r.require_generation_held(); // held by x's failure alone

    const std::string delta_h = push_bytes({h}, kGen, /*full_sync=*/false);
    const int before = probe->count("h");
    r.dispatch(delta_h); // identical to the delta the open application came from
    CHECK(probe->count("h") == before + 1); // a Reapply, not a Suppress
    r.require_generation_held();

    // x joins h's now-healthy key; naming it clears exactly its own failure.
    r.dispatch(push_bytes({x}, kGen, /*full_sync=*/false));
    CHECK(r.wait_generation(kGen));
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
}

// The per-rule THROW site of the same obligation (reconcile throws after the attach).
// Mutations: the throw-site note_sync_failure deleted.
TEST_CASE("#5547: a per-rule reconcile throw survives a delta that omits the rule and is cleared by "
          "naming it",
          "[spark][guardian][reconcile][5547]") {
    Rig r;
    r.open();
    const auto pa = r.make_file("a"), pb = r.make_file("b");
    const auto a = file_rule("a", pa), b = file_rule("b", pb);
    auto probe = install_attach_probe(r);

    probe->throw_once("a");
    r.dispatch(push_bytes({a, b}, kGen, /*full_sync=*/false));
    tick_n(r);
    r.require_generation_held();

    const std::string delta_b = push_bytes({b}, kGen, /*full_sync=*/false);
    r.dispatch(delta_b); // omits a
    tick_n(r);
    r.require_generation_held();

    const int before = probe->count("b");
    r.dispatch(delta_b); // identical: a carried synchronous failure forces a Reapply
    CHECK(probe->count("b") == before + 1);
    r.require_generation_held();

    r.dispatch(push_bytes({a}, kGen, /*full_sync=*/false)); // names a; it no longer throws
    CHECK(r.wait_generation(kGen));
}

// A wedge whose compensating teardown is outstanding (CompensationPending) is carried too. The
// withdrawal is injected at the runtime: the production routes that withdraw a rule are a push that
// NAMES it (its entry is dropped by design) or a full_sync (which carries nothing), neither of
// which leaves a carried entry to turn compensation-pending.
// Mutations: the carry loop for `failed_receipts` deleted.
TEST_CASE("#5547: a wedge that turns compensation-pending after a delta omitted it stays held, "
          "suppresses the identical delta, then forces a Reapply once the teardown pops it",
          "[spark][guardian][reconcile][5547]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0");
    const std::string svc = "yuzu-5547-comp";
    const std::string hk = service_key(svc);
    const auto s0 = file_rule("s0", p0);
    auto probe = install_attach_probe(r);

    r.sm->hang_next_watch();
    r.dispatch(push_bytes({service_rule("h", svc), s0}, kGen));
    REQUIRE(park_and_wedge(r, *r.sm, /*expected_armed=*/1) == hk);

    const std::string delta = push_bytes({s0}, kGen, /*full_sync=*/false);
    r.dispatch(delta); // omits h: its retained wedge is carried
    REQUIRE(r.engine->ack_failed_receipt_count_for_test() == 1);

    // h is withdrawn while the hung arm is outstanding; the arm then returns, is not adopted, and
    // its compensating unwatch parks.
    r.sm->hang_next_unwatch();
    r.rt().detach_rule("h");
    r.sm->release_hang();
    REQUIRE(r.sm->wait_entered_unwatch(10s));
    tick_n(r);
    CHECK(r.engine->ack_failed_receipt_count_for_test() == 1); // still retained: compensation outstanding
    r.require_generation_held();

    const int attaches = probe->count("s0");
    r.dispatch(delta);
    CHECK(probe->count("s0") == attaches); // Suppressed while the teardown is outstanding
    r.require_generation_held();

    // The teardown finishes and pops the claim: the wedge settles to an ordinary failure, which is
    // still counted (arm_stats) and still holds; the identical delta is now a Reapply.
    r.sm->release_unwatch();
    REQUIRE(yuzu::test::spin_until([&] { return r.rt().claim_queue_depth_for_test(hk) == 0; }, 10s));
    drain_until_idle(r);
    tick_n(r);
    CHECK(r.engine->ack_failed_receipt_count_for_test() == 0);
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1);
    }
    r.require_generation_held();
    r.dispatch(delta);
    CHECK(probe->count("s0") == attaches + 1);
    r.require_generation_held();

    // h is not in the desired set any more: a full_sync without it repairs.
    r.dispatch(push_bytes({s0}, kGen));
    CHECK(r.wait_generation(kGen));
}

// Option A (flip-gate AC-15, deliberately NOT changed by #5547). A Wedged receipt that is drained
// after its claim already popped (here: the late success was adopted before the first drain) has
// neither wedge flag, so it is counted as an ordinary failure and its receipt is discarded. That
// false failure used to cost one avoidable Reapply; it is now CARRIED, so it holds the generation
// across omitting deltas until a full_sync or a push that names the rule. This case pins that
// documented behaviour, not a no-hold outcome.
// Mutations: the carry loop for `failed_ids` deleted.
TEST_CASE("#5547 (option A): a wedge drained after its claim popped is a carried false failure that "
          "only a full_sync or a naming push clears",
          "[spark][guardian][reconcile][5547]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0");
    const std::string svc = "yuzu-5547-optA";
    const std::string hk = service_key(svc);
    const auto h = service_rule("h", svc);
    const auto s0 = file_rule("s0", p0);
    auto probe = install_attach_probe(r);

    r.sm->hang_next_watch();
    r.dispatch(push_bytes({h, s0}, kGen));
    REQUIRE(r.sm->wait_entered_hang(30s));
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 1; }, 10s));
    // NO tick from here until the claim has popped: the first drain must see it already gone.
    REQUIRE(r.rt().expire_overdue_claims_at_for_test(std::chrono::steady_clock::now() + 2h) == 1);
    r.sm->release_hang(); // a late success; h is still desired, so it is adopted
    await_late_result_landed(r, hk);
    REQUIRE(r.engine->spark_armed_rule_count() == 2); // h IS armed
    drain_until_idle(r);
    REQUIRE(r.engine->ack_failed_receipt_count_for_test() == 0); // not retained: the premise of AC-15
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        REQUIRE(s->failed == 1); // ... yet counted
    }
    r.require_generation_held();

    const std::string delta = push_bytes({s0}, kGen, /*full_sync=*/false);
    r.dispatch(delta); // omits h
    tick_n(r);
    r.require_generation_held();
    {
        const auto s = r.engine->arm_stats();
        REQUIRE(s.has_value());
        CHECK(s->failed == 1); // sustained across the omitting delta (it used to reset to 0)
    }
    const int before = probe->count("s0");
    r.dispatch(delta);
    CHECK(probe->count("s0") == before + 1); // a failure with no wedge to protect: Reapply every time
    r.require_generation_held();

    // The skip below needs the Service rule to read Known, not Unknown. A host with no system bus
    // or no service reader (a bare container, macOS) reads it Unknown, so the full_sync rebuilds
    // it instead; the watch and unwatch counts then say nothing about the carry, and only the
    // generation is checked there, with a WARN so the run says it skipped them. The poll is
    // bounded and its result unused (nothing here REQUIREs a verdict, so the bound only limits
    // the wait): a verdict that never settles keeps the checks on and a slow read fails visibly.
    bool h_reads_unknown = false;
    {
        auto& rt = r.rt(); // once, outside the poll
        decltype(rt.status_for_rule("h")) verdict;
        (void)yuzu::test::spin_until(
            [&] {
                verdict = rt.status_for_rule("h");
                return verdict.has_value() &&
                       (verdict->last_compliant.has_value() || verdict->in_unknown);
            },
            5s);
        h_reads_unknown = verdict.has_value() && verdict->in_unknown;
    }
    r.dispatch(push_bytes({h, s0}, kGen)); // a full_sync names h: healthy and unchanged, skipped
    CHECK(r.wait_generation(kGen));
    if (h_reads_unknown) {
        WARN("the Service rule h read Unknown on this host, so the full_sync rebuilt it: the skip "
             "checks (watch_calls == 1, unwatch_calls == 0) were not run");
    } else {
        CHECK(r.sm->watch_calls(hk) == 1);
        CHECK(r.sm->unwatch_calls(hk) == 0);
    }
}

// Astra's scenario (plan section 2). The unattributed debt of a failed full_sync is inherited by
// every later application. A later full_sync that sweeps fine but fails to reconcile A is NOT a
// successful authoritative full sync, so the inherited debt survives it, and a delta naming A can
// clear only A. Only a clean full_sync discharges the debt, and it acknowledges in that same call.
// The unattributed debt is a teardown throw (the runtime's detach fault).
// Mutations: the discharge conditioned on full_sync() alone (the second full_sync clears the debt,
// so the delta naming A acknowledges); the discharge deleted (the last full_sync never clears it);
// begin_full_application dropping the inherited latch (the debt is forgotten at the second step).
TEST_CASE("#5547: an inherited latch survives a full_sync that fails to reconcile a rule, and a delta "
          "naming that rule clears only the rule",
          "[spark][guardian][reconcile][5547]") {
    constexpr std::uint64_t kNext = kGen + 1;
    Rig r;
    r.open();
    const auto p1 = r.make_file("r1"), pa = r.make_file("a"), px = r.make_file("x");
    const auto r1 = file_rule("r1", p1), a = file_rule("a", pa), x = file_rule("x", px);
    auto probe = install_attach_probe(r);

    r.dispatch(push_bytes({r1}, kGen));
    REQUIRE(r.wait_armed(1));
    REQUIRE(r.wait_generation(kGen));

    // Step 1: a full_sync that omits r1 and whose teardown of r1 throws. Unattributed failure.
    r.rt().set_detach_fault_for_test(true);
    r.dispatch(push_bytes({x}, kNext));
    REQUIRE(r.wait_armed(2)); // r1 survived the failed teardown; x armed
    tick_n(r);
    REQUIRE(r.engine->policy_generation() == kGen); // premise: held below kNext
    REQUIRE(r.persisted_generation().value_or(0) == kGen);

    // Step 2: a full_sync that sweeps fine but whose reconcile of a throws.
    probe->throw_once("a");
    r.dispatch(push_bytes({x, a}, kNext));
    tick_n(r);
    CHECK(r.engine->policy_generation() == kGen);

    // Step 3: a delta naming a (no longer throwing) clears a's own failure but not the debt.
    r.dispatch(push_bytes({a}, kNext, /*full_sync=*/false));
    tick_n(r);
    CHECK(r.engine->policy_generation() == kGen);
    CHECK(r.persisted_generation().value_or(0) == kGen);

    // Step 4: a clean full_sync discharges the debt and acknowledges in that same call.
    //
    // Settle any arm the earlier steps left pending BEFORE this dispatch. The ledger advances the
    // generation only when nothing is pending (`can_advance`), and a receipt from step 2 or 3 can
    // still be in the ledger on a loaded runner, so the read below could see the old generation
    // (seen once on the nightly coverage leg: `policy_generation() == kNext` failed). That reading
    // of the failure is inferred from the code, not reproduced. Draining here keeps the
    // property this step pins intact: the DISPATCH itself, with no maintenance tick after it,
    // is what acknowledges. Draining after it would mask a regression that only acknowledged
    // on a tick.
    drain_until_idle(r);
    r.dispatch(push_bytes({x, a}, kNext));
    CHECK(r.engine->policy_generation() == kNext); // no tick between the dispatch and this read
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kNext);
}

// -------------------------------------------------------------------------------------------------
// #5719 (C2b). The ENGINE half of the `full_sync rebuilt` line: what apply_rules reports, per push,
// for the rules a full_sync carried and rebuilt. RED-FIRST: these cases are intentionally red until
// the engine wiring (C5) lands. The expectations are built with GuardianRebuildTally::format() so a
// line is compared byte for byte; the tally's own format is pinned against the golden fixture by the
// C1 cases above, and the dormancy case reads the all-zero golden straight from that fixture.
//
// The Rig's mechanisms are io-class, so a forced disarm leaves its claim queued and the async
// KeyBusy branch is what a forced rebuild shows at the RUNTIME level; at ENGINE level the reported
// reason must still be the FORCED one (faulted_key), never key_busy or first_attach. The inline
// FirstAttach race branch of that same window (an inline SparkType, or a disarm that already
// completed) is not reachable from this Rig, whose File and Service mechanisms are both io-class;
// it is pinned at the runtime level only if the FakeBackend there supports an inline type.
// -------------------------------------------------------------------------------------------------
namespace {

std::string expected_rebuild_line(
    std::initializer_list<std::pair<std::string, GuardianRebuildReason>> notes,
    GuardianRebuildPath path = GuardianRebuildPath::Spark) {
    GuardianRebuildTally t;
    for (const auto& [id, why] : notes)
        t.note(id, why);
    return t.format(path);
}

std::string preserved_line(const std::string& n, const std::string& ids) {
    return "Guardian: full_sync preserved " + n + " rule(s) (skipped re-arm) ids=[" + ids + "] more=0";
}

/// A named golden line from the shared fixture: `all_zero` is the legacy-path (production) line,
/// `spark_all_zero` the Spark-path line of a push that rebuilt nothing.
std::string golden_rebuild_line(const std::string& name) {
    std::ifstream f(fs::path{YUZU_TEST_FIXTURE_DIR} / "spark" / "rebuild_line.json");
    REQUIRE(f.good());
    const auto fixture = nlohmann::json::parse(f);
    for (const auto& c : fixture.at("cases"))
        if (c.at("name").get<std::string>() == name)
            return c.at("expected_line").get<std::string>();
    FAIL("rebuild_line.json has no " << name << " case");
    return {};
}

std::string golden_all_zero_rebuild_line() { return golden_rebuild_line("all_zero"); }

std::size_t count_of(const std::string& haystack, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = haystack.find(needle); at != std::string::npos; at = haystack.find(needle, at + 1))
        ++n;
    return n;
}
std::string golden_spark_all_zero_rebuild_line() { return golden_rebuild_line("spark_all_zero"); }

} // namespace

// (a) The line across pushes: first_attach=R on the first push, `rebuilt 0` on an identical re-push,
// content_changed=1 after a rename, and a DELTA push logs nothing, so the stored line is the last
// full_sync's. The preserved line is re-asserted with the PR-A (10) literals, byte for byte, in the
// same run: this change must not move it. (The `detach_all complete` line is runtime spdlog output
// that an engine-level test cannot capture, #3355; its shape is pinned by test_log_handoff.cpp and
// the lockstep test, and this change does not touch its call site.)
// Mutations: never note() a first attach (the first line reads first_attach=0); note an identical
// skip as a rebuild (the second line is not `rebuilt 0`); report content_changed under any other
// token; log the line from a delta push or leave the tally unreset (the delta/identical step
// goes red); drop the rebuild line (every CHECK on it goes red).
TEST_CASE("#5719 engine: the full_sync rebuild line reports first_attach, then rebuilt 0, then "
          "content_changed, and a delta push leaves the stored line alone",
          "[spark][guardian][reconcile][4415prA][5719]") {
    constexpr int R = 4;
    Rig r;
    r.open();
    std::vector<fs::path> paths;
    std::vector<std::string> ids;
    for (int i = 0; i < R; ++i) {
        paths.push_back(r.make_file("t" + std::to_string(i)));
        ids.push_back("r" + std::to_string(i));
    }
    // names[i] empty = the rule's default name (its id); a non-empty name changes its content.
    const auto build = [&](const std::array<std::string, R>& names, std::uint64_t gen = kGen) {
        std::vector<gpb::GuaranteedStateRule> v;
        for (int i = 0; i < R; ++i)
            v.push_back(file_rule(ids[static_cast<std::size_t>(i)], paths[static_cast<std::size_t>(i)],
                                  names[static_cast<std::size_t>(i)]));
        return push_bytes(v, gen);
    };

    CHECK(r.engine->last_full_sync_rebuild_line_for_test().empty()); // nothing emitted yet

    // First push: every rule is built for the first time.
    r.dispatch(build({}));
    REQUIRE(r.wait_armed(R));
    REQUIRE(r.wait_compliant(ids));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() ==
          expected_rebuild_line({{"r0", GuardianRebuildReason::FirstAttach},
                                 {"r1", GuardianRebuildReason::FirstAttach},
                                 {"r2", GuardianRebuildReason::FirstAttach},
                                 {"r3", GuardianRebuildReason::FirstAttach}}));
    CHECK(r.engine->last_full_sync_rebuild_line_for_test().find("first_attach=4") != std::string::npos);
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 0 rule(s) (skipped re-arm) ids=[] more=0"); // as PR-A (10)

    // Identical re-push: nothing is rebuilt.
    r.dispatch(build({}));
    REQUIRE(r.settle());
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == golden_spark_all_zero_rebuild_line());
    CHECK(r.engine->last_full_sync_rebuild_line_for_test().find("rebuilt 0 rule(s)") != std::string::npos);
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 4 rule(s) (skipped re-arm) ids=[r0,r1,r2,r3] more=0");

    // A rename of r2: its content changed, so it is rebuilt (count-only, no id) and not preserved.
    r.dispatch(build({"", "", "renamed-r2", ""}));
    REQUIRE(r.settle());
    const std::string renamed_line = expected_rebuild_line({{"r2", GuardianRebuildReason::ContentChanged}});
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == renamed_line);
    CHECK(r.engine->last_full_sync_rebuild_line_for_test().find("content_changed=1") != std::string::npos);
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 3 rule(s) (skipped re-arm) ids=[r0,r1,r3] more=0");

    // A DELTA that renames r1 rebuilds it, but a delta logs no line: both stored lines stay.
    {
        std::vector<gpb::GuaranteedStateRule> v{file_rule("r1", paths[1], "renamed-r1")};
        r.dispatch(push_bytes(v, kGen + 1, /*full_sync=*/false));
        REQUIRE(r.settle());
        CHECK(r.engine->last_full_sync_rebuild_line_for_test() == renamed_line);
        CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
              "Guardian: full_sync preserved 3 rule(s) (skipped re-arm) ids=[r0,r1,r3] more=0");
    }

    // A full_sync that matches the state the delta left: nothing is rebuilt, and the delta's own
    // rebuild did not leak into this push's tally.
    r.dispatch(build({"", "renamed-r1", "renamed-r2", ""}, kGen + 1));
    REQUIRE(r.settle());
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == golden_spark_all_zero_rebuild_line());
    CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
          "Guardian: full_sync preserved 4 rule(s) (skipped re-arm) ids=[r0,r1,r2,r3] more=0");
}

// (b) A kept rule on a faulted key that stays on that key, torn down by the full_sync's scoped
// detach, is reported with the FORCED cause (faulted_key, with its id), never key_busy and never
// first_attach, even though the
// attach path itself sees one of those after the teardown. A shared key reports BOTH siblings.
// Mutations: drop forced_rebuilds_ (the rule shows key_busy or first_attach: red); consult
// forced_rebuilds_ only for a first_attach (the io-class key_busy shows: red); record the forced
// reason for one sibling of a shared key only (the shared case lists one id: red).
// Third and fourth sections: drop the key match when the forced cause is applied (the retargeted
// rule shows faulted_key instead of first_attach: red).
TEST_CASE("#5719 engine: a kept rule on a faulted key is reported faulted_key with its id, never "
          "key_busy or first_attach",
          "[spark][guardian][reconcile][4415prA][5719]") {
    SECTION("one faulted key") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p2 = r.make_file("s2");
        const std::string k0 = file_key(p0), k1 = file_key(p1), k2 = file_key(p2);
        const std::string bytes =
            push_bytes({file_rule("s0", p0), file_rule("s1", p1), file_rule("s2", p2)}, kGen);

        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant({"s0", "s1", "s2"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());

        r.fm->fire_fault(k1, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until([&] { return r.health_events("s1", /*healthy=*/false) >= 1; }, 15s));
        r.dispatch(bytes);
        CHECK(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"s1", GuardianRebuildReason::KeyFaulted}}));
        CHECK(line.find("faulted_key=1 ids=[s1]") != std::string::npos);
        CHECK(line.find("key_busy=0") != std::string::npos);
        CHECK(line.find("first_attach=0") != std::string::npos);
        CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_line("2", "s0,s2"));
        check_rebuilt_once(*r.fm, "s1 (faulted subscription)", k1); // premise, green today
        check_untouched(*r.fm, "s0", k0);
        check_untouched(*r.fm, "s2", k2);
    }
    SECTION("two rules sharing one faulted key report both siblings") {
        Rig r;
        r.open();
        const auto shared = r.make_file("shared"), other = r.make_file("other");
        const std::string ks = file_key(shared), ko = file_key(other);
        const std::string bytes = push_bytes(
            {file_rule("a", shared), file_rule("b", shared), file_rule("s", other)}, kGen);

        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant({"a", "b", "s"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());
        REQUIRE(r.fm->watch_calls(ks) == 1);

        r.fm->fire_fault(ks, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.health_events("a", false) >= 1 && r.health_events("b", false) >= 1; }, 15s));
        r.dispatch(bytes);
        CHECK(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"a", GuardianRebuildReason::KeyFaulted},
                                             {"b", GuardianRebuildReason::KeyFaulted}}));
        CHECK(line.find("faulted_key=2 ids=[a,b]") != std::string::npos);
        CHECK(line.find("key_busy=0") != std::string::npos);
        CHECK(line.find("first_attach=0") != std::string::npos);
        CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_line("1", "s"));
        check_untouched(*r.fm, "s (healthy sibling)", ko);
    }
    SECTION("a rule retargeted off its faulted key in the same push is a first attach of the new key") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p3 = r.make_file("s3");
        const std::string k0 = file_key(p0), k1 = file_key(p1);
        REQUIRE(file_key(p3) != k1);
        r.dispatch(push_bytes({file_rule("s0", p0), file_rule("s1", p1)}, kGen));
        REQUIRE(r.wait_armed(2));
        REQUIRE(r.wait_compliant({"s0", "s1"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());

        r.fm->fire_fault(k1, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until([&] { return r.health_events("s1", /*healthy=*/false) >= 1; }, 15s));
        // The same full push keeps s1 but moves it to p3: its old key is faulted, its new key is not.
        r.dispatch(push_bytes({file_rule("s0", p0), file_rule("s1", p3)}, kGen));
        CHECK(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"s1", GuardianRebuildReason::FirstAttach}}));
        CHECK(line.find("first_attach=1 ") != std::string::npos);
        CHECK(line.find("faulted_key=0") != std::string::npos);
        // Premises: the scoped detach tore the faulted key down once, and s1 armed on its new key
        // once; without them the line above could read first_attach with or without the key match.
        // The arm and disarm complete on mechanism threads, after settle(): wait, never sleep.
        CHECK(yuzu::test::spin_until([&] { return r.fm->unwatch_calls(k1) == 1; }, 15s));
        CHECK(yuzu::test::spin_until([&] { return r.fm->watch_calls(file_key(p3)) == 1; }, 15s));
        check_untouched(*r.fm, "s0", k0);
    }
    SECTION("two rules share a faulted key, one is retargeted: each is reported by its key") {
        Rig r;
        r.open();
        const auto shared = r.make_file("shared"), other = r.make_file("other");
        const auto moved = r.make_file("moved");
        const std::string ks = file_key(shared), ko = file_key(other);
        REQUIRE(file_key(moved) != ks);
        r.dispatch(
            push_bytes({file_rule("a", shared), file_rule("b", shared), file_rule("s", other)}, kGen));
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant({"a", "b", "s"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());

        r.fm->fire_fault(ks, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.health_events("a", false) >= 1 && r.health_events("b", false) >= 1; },
            15s));
        // a moves to its own file in the same full push; b stays on the faulted shared key.
        r.dispatch(
            push_bytes({file_rule("a", moved), file_rule("b", shared), file_rule("s", other)}, kGen));
        CHECK(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"a", GuardianRebuildReason::FirstAttach},
                                             {"b", GuardianRebuildReason::KeyFaulted}}));
        CHECK(line.find("first_attach=1 ") != std::string::npos);
        CHECK(line.find("faulted_key=1 ids=[b]") != std::string::npos);
        CHECK(yuzu::test::spin_until([&] { return r.fm->watch_calls(file_key(moved)) == 1; }, 15s));
        check_untouched(*r.fm, "s (healthy sibling)", ko);
    }
}

// #7658. The engine's two lock-free cumulative counters. rules_skipped counts the CONFIRMED skip
// (an Armed outcome) only; rules_rebuilt_unhealthy counts a rebuild whose EFFECTIVE reason (the
// scoped detach's recorded cause, else attach_rule's) is unhealthy. Neither is reset by a push.
// Mutations: also count the pending skip (the pending-skip case goes red); decide on
// res->rebuild_reason instead of the effective reason (the faulted-key case reads 0: red);
// count every rebuild (the content-change and first-attach checks go red); reset the counters
// with the per-push tally (the survival checks go red).
TEST_CASE(
    "#7658: rules_skipped counts confirmed skips only, accumulates across pushes, and is zero "
    "on the legacy path",
    "[spark][guardian][reconcile][4415prA][7658]") {
    SECTION(
        "identical re-pushes: each skips every rule and the total survives the per-push reset") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("k0"), p1 = r.make_file("k1"), p2 = r.make_file("k2");
        const std::string bytes =
            push_bytes({file_rule("k0", p0), file_rule("k1", p1), file_rule("k2", p2)}, kGen);

        CHECK(r.engine->rules_skipped() == 0);
        CHECK(r.engine->rules_rebuilt_unhealthy() == 0);
        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant({"k0", "k1", "k2"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());
        CHECK(r.engine->rules_skipped() == 0); // first attach is a build, not a skip

        r.dispatch(bytes);
        REQUIRE(r.settle());
        CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
              "Guardian: full_sync preserved 3 rule(s) (skipped re-arm) ids=[k0,k1,k2] more=0");
        CHECK(r.engine->rules_skipped() == 3);

        // The per-push tally restarts at zero on this push; the engine counter does not.
        r.dispatch(bytes);
        REQUIRE(r.settle());
        CHECK(r.engine->rules_skipped() == 6);
        CHECK(r.engine->rules_rebuilt_unhealthy() == 0);

        // The Group D accessor sees the same values, filled outside the engine lock.
        const auto hs = r.engine->spark_claim_health_stats();
        CHECK(hs.rules_skipped == 6);
        CHECK(hs.rules_rebuilt_unhealthy == 0);
    }
    SECTION("a skip that is still pending is not counted") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
        r.sm->hang_next_watch(); // the Service arm parks mid-watch(): its claim stays Pending
        r.dispatch(push_bytes(
            {service_rule("h", "yuzu-7658-hung"), file_rule("s0", p0), file_rule("s1", p1)}, kGen));
        REQUIRE(r.sm->wait_entered_hang(10s));
        REQUIRE(r.wait_armed(2));
        REQUIRE(r.wait_compliant({"s0", "s1"}));
        CHECK(r.engine->rules_skipped() == 0);

        const auto p2 = r.make_file("s2");
        r.dispatch(push_bytes({service_rule("h", "yuzu-7658-hung"), file_rule("s0", p0),
                               file_rule("s1", p1), file_rule("s2", p2)},
                              kGen));
        CHECK(r.settle());
        // Premise (the same line as PR-A (10c)): two committed skips and one pending
        // re-observation.
        CHECK(r.engine->last_full_sync_preserved_line_for_test() ==
              "Guardian: full_sync preserved 2 rule(s) (skipped re-arm) ids=[s0,s1] more=0 "
              "pending_reused 1 ids=[h] more=0");
        CHECK(r.engine->rules_skipped() == 2); // s0 and s1 only: h's pending skip is not counted
    }
    SECTION("the legacy path (prefer_spark=false) never counts and reports no fault stats") {
        Rig r;
        r.prefer_spark = false;
        r.open();
        const auto p0 = r.make_file("d0");
        const std::string bytes = push_bytes({file_rule("d0", p0)}, kGen);
        r.dispatch(bytes);
        REQUIRE(r.wait_generation(kGen));
        r.dispatch(bytes);
        CHECK(r.engine->rules_skipped() == 0);
        CHECK(r.engine->rules_rebuilt_unhealthy() == 0);
        CHECK_FALSE(
            r.engine->spark_fault_stats().has_value()); // not measured, not "measured clean"
    }
}

TEST_CASE("#7658: rules_rebuilt_unhealthy counts a faulted-key rebuild by its EFFECTIVE (forced) "
          "reason, and neither a content change nor a first attach",
          "[spark][guardian][reconcile][4415prA][5719][7658]") {
    SECTION("a kept rule on a faulted key: the forced faulted_key cause counts, once") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p2 = r.make_file("s2");
        const std::string k1 = file_key(p1);
        const std::string bytes =
            push_bytes({file_rule("s0", p0), file_rule("s1", p1), file_rule("s2", p2)}, kGen);
        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant({"s0", "s1", "s2"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());
        CHECK(r.engine->rules_rebuilt_unhealthy() == 0);

        r.fm->fire_fault(k1, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.health_events("s1", /*healthy=*/false) >= 1; }, 15s));
        r.dispatch(bytes);
        CHECK(r.settle());
        // Premise: the reported reason is faulted_key. The attach path itself reports key_busy or
        // first_attach after the scoped detach, so counting here proves the FORCED reason decided.
        CHECK(r.engine->last_full_sync_rebuild_line_for_test() ==
              expected_rebuild_line({{"s1", GuardianRebuildReason::KeyFaulted}}));
        CHECK(r.engine->rules_rebuilt_unhealthy() == 1);
        CHECK(r.engine->rules_skipped() == 2); // s0 and s2 preserved

        // An identical re-push after the rebuild: the per-push rebuild tally is empty again, the
        // engine counters keep their totals, and all three healthy rules now skip (2 + 3 = 5).
        r.dispatch(bytes);
        REQUIRE(r.settle());
        CHECK(r.engine->last_full_sync_rebuild_line_for_test() ==
              golden_spark_all_zero_rebuild_line());
        CHECK(r.engine->rules_rebuilt_unhealthy() == 1);
        CHECK(r.engine->rules_skipped() == 5);

        const auto hs = r.engine->spark_claim_health_stats();
        CHECK(hs.rules_rebuilt_unhealthy == 1);
        CHECK(hs.rules_skipped == 5);
    }
    SECTION("a rule retargeted off its faulted key is a first attach and is not counted") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p3 = r.make_file("s3");
        const std::string k1 = file_key(p1);
        REQUIRE(file_key(p3) != k1);
        r.dispatch(push_bytes({file_rule("s0", p0), file_rule("s1", p1)}, kGen));
        REQUIRE(r.wait_armed(2));
        REQUIRE(r.wait_compliant({"s0", "s1"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());

        r.fm->fire_fault(k1, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.health_events("s1", /*healthy=*/false) >= 1; }, 15s));
        r.dispatch(push_bytes({file_rule("s0", p0), file_rule("s1", p3)}, kGen));
        CHECK(r.settle());
        CHECK(r.engine->last_full_sync_rebuild_line_for_test() ==
              expected_rebuild_line({{"s1", GuardianRebuildReason::FirstAttach}}));
        CHECK(r.engine->rules_rebuilt_unhealthy() == 0);
    }
    SECTION("a content change is a rebuild but not an unhealthy one") {
        Rig r;
        r.open();
        const auto p0 = r.make_file("c0"), p1 = r.make_file("c1");
        r.dispatch(push_bytes({file_rule("c0", p0), file_rule("c1", p1)}, kGen));
        REQUIRE(r.wait_armed(2));
        REQUIRE(r.wait_compliant({"c0", "c1"}));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());

        r.dispatch(push_bytes({file_rule("c0", p0, "renamed-c0"), file_rule("c1", p1)}, kGen));
        REQUIRE(r.settle());
        CHECK(r.engine->last_full_sync_rebuild_line_for_test() ==
              expected_rebuild_line({{"c0", GuardianRebuildReason::ContentChanged}}));
        CHECK(r.engine->rules_rebuilt_unhealthy() == 0);
        CHECK(r.engine->rules_skipped() == 1); // c1
    }
}

TEST_CASE("#7658: spark_fault_stats is engaged (zeros) on a live prefer_spark engine and absent "
          "without one",
          "[spark][guardian][reconcile][7658]") {
    Rig r;
    r.open();
    const auto stats = r.engine->spark_fault_stats();
    REQUIRE(stats.has_value()); // measured clean, not "not measured"
    CHECK(stats->health_probe_failures == 0);
    CHECK(stats->sweep_snapshot_failures == 0);
    CHECK(stats->sweep_health_query_failures == 0);
}

// prefer_spark true but NO runtime ever wired: the `!spark_runtime_` arm of spark_fault_stats (the
// legacy-path case above covers the `!prefer_spark_` arm). Mutation: drop the `!spark_runtime_`
// check (a null dereference, or a fabricated measured-clean reading).
TEST_CASE("#7658: spark_fault_stats is absent on a prefer_spark engine with no runtime wired",
          "[spark][guardian][reconcile][7658]") {
    yuzu::test::TempDbFile db{unique_kv_path()};
    fs::create_directories(db.path.parent_path());
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv = std::move(*opened);
    GuardianEngine engine(&kv, "agent-7658-unwired", /*prefer_spark=*/true, /*boot_epoch=*/0);
    CHECK_FALSE(engine.spark_fault_stats().has_value());
    // The engine counters are engine state, zero and readable with no runtime.
    CHECK(engine.rules_skipped() == 0);
    CHECK(engine.rules_rebuilt_unhealthy() == 0);
}

// SparkFailed with prefer_spark_ true reads as NOT MEASURED, never "measured clean": the fleet
// reader must see no fault tags from an agent whose Spark wiring failed (it is detecting on
// neither backend). Two routes: a null SparkEngine (no runtime is ever built) and a wiring that
// fails AFTER the runtime is built (consumer registration refused by a stopped SparkEngine), where
// rollback_spark_wiring_locked resets spark_runtime_. Mutation: engage on `prefer_spark_` alone
// (the second section dereferences or reads a dead runtime: red).
TEST_CASE("#7658: spark_fault_stats is absent when the Spark wiring failed (SparkFailed with "
          "prefer_spark true)",
          "[spark][guardian][reconcile][7658]") {
    yuzu::test::TempDbFile db{unique_kv_path()};
    fs::create_directories(db.path.parent_path());
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv = std::move(*opened);
    const auto sink = [](const OutboxEntry&) {
        return SendResult::Sent;
    };

    SECTION("null SparkEngine: no runtime is ever built") {
        GuardianEngine engine(&kv, "agent-7658-failed-a", /*prefer_spark=*/true, /*boot_epoch=*/0);
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/false, sink);
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
        CHECK_FALSE(engine.spark_fault_stats().has_value());
    }
    SECTION("wiring fails after the runtime is built: the rollback resets spark_runtime_") {
        SparkEngine spark;
        spark.start();
        spark.stop(); // register_consumer now refuses ("engine is stopped")
        GuardianEngine engine(&kv, "agent-7658-failed-b", /*prefer_spark=*/true, /*boot_epoch=*/0);
        engine.wire_spark_engine(&spark, /*spark_disabled_by_config=*/false, sink);
        REQUIRE(engine.spark_availability() == GuardianEngine::SparkAvailability::SparkFailed);
        CHECK(engine.spark_runtime_for_test() == nullptr); // premise: the runtime was reset
        CHECK_FALSE(engine.spark_fault_stats().has_value());
    }
}

// A DELTA push also reaches reconcile_rule_locked, so a confirmed skip there counts (the counters
// are not full_sync-only). Mutation: move the increment out of reconcile_rule_locked into the
// full_sync-only preserved-line code (the delta total stays 0: red).
TEST_CASE("#7658: rules_skipped also counts on a delta push",
          "[spark][guardian][reconcile][4415prA][7658]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("d0"), p1 = r.make_file("d1"), p2 = r.make_file("d2");
    const auto rules = std::vector{file_rule("d0", p0), file_rule("d1", p1), file_rule("d2", p2)};
    r.dispatch(push_bytes(rules, kGen));
    REQUIRE(r.wait_armed(3));
    REQUIRE(r.wait_compliant({"d0", "d1", "d2"}));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    CHECK(r.engine->rules_skipped() == 0);

    // An identical delta naming two of the three rules: both are confirmed skips.
    r.dispatch(push_bytes({rules[0], rules[1]}, kGen + 1, /*full_sync=*/false));
    REQUIRE(r.settle());
    CHECK(r.engine->rules_skipped() == 2);
    CHECK(r.engine->rules_rebuilt_unhealthy() == 0);
}

// The lock-free counters and the mtx_-taking accessors are read from the heartbeat thread while
// the apply path writes them and stop() runs. Pins what must hold under ANY interleaving (a
// TSan run is what gives the data-race half teeth): the readers never crash or deadlock, the
// cumulative counters never move backwards, and after stop() the Spark-engaged answer is still
// well-formed. Catch2 assertions stay on the case thread; the reader only counts.
TEST_CASE("#7658: a reader polling the counters and spark_fault_stats races pushes and stop()",
          "[spark][guardian][reconcile][4415prA][7658][concurrency]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("c0"), p1 = r.make_file("c1");
    const std::string full = push_bytes({file_rule("c0", p0), file_rule("c1", p1)}, kGen);
    const std::string delta =
        push_bytes({file_rule("c0", p0), file_rule("c1", p1)}, kGen + 1, /*full_sync=*/false);

    std::atomic<bool> quit{false};
    std::atomic<std::uint64_t> reads{0};
    std::atomic<std::uint64_t> backwards{0}; // a cumulative counter that decreased
    std::atomic<std::uint64_t> malformed{0}; // a fault read that was nullopt on a live Spark engine
    std::atomic<std::uint64_t> pushes{0};    // pushes the sender has fully applied
    std::thread reader;
    std::thread sender;
    const yuzu::test::ScopeExit join_workers([&] {
        quit.store(true, std::memory_order_release);
        if (sender.joinable())
            sender.join();
        if (reader.joinable())
            reader.join();
    });
    reader = std::thread([&] {
        std::uint64_t last_skipped = 0, last_rebuilt = 0;
        while (!quit.load(std::memory_order_acquire)) {
            const auto skipped = r.engine->rules_skipped();
            const auto rebuilt = r.engine->rules_rebuilt_unhealthy();
            if (skipped < last_skipped || rebuilt < last_rebuilt)
                backwards.fetch_add(1, std::memory_order_relaxed);
            last_skipped = skipped;
            last_rebuilt = rebuilt;
            if (!r.engine->spark_fault_stats().has_value())
                malformed.fetch_add(1, std::memory_order_relaxed);
            (void)r.engine->spark_claim_health_stats();
            reads.fetch_add(1, std::memory_order_release);
            std::this_thread::yield();
        }
    });
    sender = std::thread([&] {
        for (std::uint64_t i = 0; !quit.load(std::memory_order_acquire); ++i) {
            (void)yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.engine,
                                                                     (i % 2 == 0) ? full : delta);
            pushes.fetch_add(1, std::memory_order_release);
        }
    });

    // stop() only once the sender has applied enough pushes (an unchanged re-push is a skip), so
    // the counters the reader polled were genuinely moving, not read at rest.
    const bool overlapped = yuzu::test::spin_until(
        [&] {
            return reads.load(std::memory_order_acquire) >= 16 &&
                   pushes.load(std::memory_order_acquire) >= 8;
        },
        30s);
    r.engine->stop();
    const auto reads_at_stop = reads.load(std::memory_order_acquire);
    const bool read_after_stop = yuzu::test::spin_until(
        [&] { return reads.load(std::memory_order_acquire) >= reads_at_stop + 4; }, 30s);
    quit.store(true, std::memory_order_release);
    sender.join();
    reader.join();

    CHECK(overlapped);
    CHECK(read_after_stop); // the reader is not wedged behind the stopped engine
    CHECK(backwards.load() == 0);
    CHECK(malformed.load() == 0);
    CHECK(r.engine->rules_skipped() > 0); // the pushes did move a counter the reader was polling
}

// (c) An Unknown-eval episode and an empty persisted baseline are reported under their own tokens,
// with the id, and the healthy siblings are preserved (recipes 5a and 4b).
// Mutations: map UnknownEpisode or BaselineEmpty to Other, or to another token in the runtime's
// reuse_existing_locked (the token CHECK goes red); never note() a non-skipped Armed outcome
// (both lines stay `rebuilt 0`).
TEST_CASE("#5719 engine: an Unknown-episode rule and an empty-baseline rule are reported under "
          "unknown_episode and baseline_empty",
          "[spark][guardian][reconcile][4415prA][5719]") {
    SECTION("Unknown episode") {
        Rig r;
        r.open();
        const fs::path a = r.dir.path / "loop_a", b = r.dir.path / "loop_b";
        std::error_code link_ec;
        fs::create_symlink("loop_b", a, link_ec);
        if (!link_ec)
            fs::create_symlink("loop_a", b, link_ec);
        if (link_ec)
            SKIP("symlinks are unavailable here (" << link_ec.message() << "): the Unknown-read premise needs a loop");
        const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
        const std::string bytes =
            push_bytes({file_rule("u1", a), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

        r.dispatch(bytes);
        REQUIRE(r.wait_armed(3));
        REQUIRE(r.wait_compliant({"s0", "s1"}));
        REQUIRE(yuzu::test::spin_until(
            [&] {
                const auto st = r.rt().status_for_rule("u1");
                return st.has_value() && st->in_unknown;
            },
            15s));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());

        r.dispatch(bytes);
        CHECK(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"u1", GuardianRebuildReason::UnknownEpisode}}));
        CHECK(line.find("unknown_episode=1 ids=[u1]") != std::string::npos);
        CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_line("2", "s0,s1"));
    }
    SECTION("empty persisted baseline") {
        BaselineRig b;
        b.build();
        auto& r = b.r;
        REQUIRE(r.kv->del(GuardianEngine::kv_namespace(), "baseline:hr"));
        REQUIRE_FALSE(b.baseline_hash().has_value());

        r.dispatch(b.bytes);
        CHECK(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"hr", GuardianRebuildReason::BaselineEmpty}}));
        CHECK(line.find("baseline_empty=1 ids=[hr]") != std::string::npos);
        CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_line("2", "s0,s1"));
    }
}

// (d) A wedge re-observation (the retained wedged arm of rule h, seen again by a forced Reapply)
// carries no rebuild reason, so it appears in NEITHER the rebuild line nor the preserved line. The
// first push's line also pins that an in-flight (Accepted) arm counts as a rebuild attempt: the
// "rebuild attempted" wording of the line. Recipe: PR-A (6).
// Mutations: give the retained-wedge pre-check Reobserved return a reason (h appears in the
// rebuild line: red); note an outcome whose reason is None (the same); preserve the wedge (h
// appears in the preserved line: red).
TEST_CASE("#5719 engine: a wedge re-observation appears in neither the rebuild line nor the "
          "preserved line",
          "[spark][guardian][reconcile][4415prA][5719]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string ksvc = service_key("yuzu-4415-hung");
    const std::string bytes = push_bytes(
        {service_rule("h", "yuzu-4415-hung"), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

    r.sm->hang_next_watch();
    r.dispatch(bytes);
    const std::string hk = park_and_wedge(r, *r.sm, /*expected_armed=*/2);
    REQUIRE(hk == ksvc);
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    // The first push attempted all three arms, the hung one included (it is Accepted, not armed).
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() ==
          expected_rebuild_line({{"h", GuardianRebuildReason::FirstAttach},
                                 {"s0", GuardianRebuildReason::FirstAttach},
                                 {"s1", GuardianRebuildReason::FirstAttach}}));
    suppressed_repushes(r, bytes, hk, kValve); // spend the safety valve with pure holds

    r.dispatch(bytes); // the forced Reapply: h's wedge is re-observed, the siblings are skipped
    CHECK(r.settle());
    CHECK(r.sm->watch_calls(hk) == 1); // premise: re-observed, never re-armed
    const auto rebuild = r.engine->last_full_sync_rebuild_line_for_test();
    const auto preserved = r.engine->last_full_sync_preserved_line_for_test();
    CHECK(rebuild == golden_spark_all_zero_rebuild_line());
    CHECK(rebuild.find("ids=[") == std::string::npos);
    CHECK(preserved == preserved_line("2", "s0,s1"));
    CHECK(preserved.find("[h") == std::string::npos);
    CHECK(preserved.find(",h") == std::string::npos);
    CHECK(preserved.find("pending_reused") == std::string::npos);
}

// (e) DORMANCY. With prefer_spark=false (the production configuration, KV-9's precedent) the line is
// absent before the first full_sync and is the all-zero golden after it, byte for byte, however many
// rules the push carried: the attach path is never reached, so no reason is ever recorded.
// Mutations: log the line only when prefer_spark_ is true (it stays empty: red); note a rule on the
// legacy path (the line stops being all-zero: red); print a different zero line (golden mismatch).
TEST_CASE("#5719 engine: on the legacy path (prefer_spark=false) the rebuild line is empty before "
          "the first full_sync and the all-zero golden after it",
          "[spark][guardian][reconcile][4415prA][5719]") {
    Rig r;
    r.prefer_spark = false;
    r.open();
    const auto p0 = r.make_file("d0"), p1 = r.make_file("d1"), p2 = r.make_file("d2");
    const std::string bytes =
        push_bytes({file_rule("d0", p0), file_rule("d1", p1), file_rule("d2", p2)}, kGen);

    CHECK(r.engine->last_full_sync_rebuild_line_for_test().empty());
    r.dispatch(bytes);
    REQUIRE(r.wait_generation(kGen));
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == golden_all_zero_rebuild_line());
    CHECK(r.engine->spark_armed_rule_count() == 0); // premise: nothing armed on the Spark path

    r.dispatch(bytes); // an identical re-push: still all zero
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == golden_all_zero_rebuild_line());
}

// (f) THE PATH MARKER. The line says which arm path the push took, so `rebuilt 0` is never read as
// "nothing was rebuilt" on the legacy path, where every carried rule that has a legacy guard is
// stopped and re-armed on each full_sync. The marker is computed with the expression
// reconcile_rule_locked uses to pick the path.
// Mutations caught here: hard-code either token; swap the two tokens (both SECTIONs go red).
// Mutation NOT caught here: compute the path from prefer_spark_ alone (availability is Available
// in this Rig); the case below, with Spark unwired or failed, catches it.
TEST_CASE("#5719 engine: the rebuild line names the arm path (path=spark with prefer_spark, "
          "path=legacy without)",
          "[spark][guardian][reconcile][4415prA][5719]") {
    const auto p_of = [](Rig& r) { return r.make_file("pm"); };
    SECTION("prefer_spark true: path=spark") {
        Rig r;
        r.open();
        const auto p = p_of(r);
        r.dispatch(push_bytes({file_rule("pm", p)}, kGen));
        REQUIRE(r.wait_armed(1));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == expected_rebuild_line({{"pm", GuardianRebuildReason::FirstAttach}},
                                            GuardianRebuildPath::Spark));
        CHECK(line.find("(rebuild attempted): path=spark first_attach=1 ") != std::string::npos);
        CHECK(line.find("path=legacy") == std::string::npos);
    }
    SECTION("prefer_spark false: path=legacy, and zero rebuilt even though the rule was re-armed") {
        Rig r;
        r.prefer_spark = false;
        r.open();
        const auto p = p_of(r);
        r.dispatch(push_bytes({file_rule("pm", p)}, kGen));
        REQUIRE(r.wait_generation(kGen));
        const auto line = r.engine->last_full_sync_rebuild_line_for_test();
        CHECK(line == golden_all_zero_rebuild_line());
        CHECK(line.find("(rebuild attempted): path=legacy first_attach=0 ") != std::string::npos);
        CHECK(line.find("path=spark") == std::string::npos);
    }
}

// (f2) THE PATH MARKER WHEN SPARK IS PREFERRED BUT NOT AVAILABLE. With prefer_spark_ true and Spark
// never wired (Unwired), or wired with a null engine (SparkFailed), reconcile_rule_locked returns
// Inert for every rule before it reaches the Spark attach path (the SparkFailed/Unwired branch), so
// the tally is never fed and the line must read `path=legacy` with `rebuilt 0`, although NO rule is
// armed on either backend. The marker is therefore not a function of prefer_spark_ alone.
// Mutations: compute the path from prefer_spark_ alone (both SECTIONs read path=spark: red).
TEST_CASE("#5719 engine: with prefer_spark but Spark unwired or failed, the rebuild line reads "
          "path=legacy and rebuilt 0",
          "[spark][guardian][reconcile][4415prA][5719]") {
    yuzu::test::TempDbFile db{unique_kv_path()};
    yuzu::test::TempDir dir{"yuzu_test_4415pra_"};
    fs::create_directories(dir.path);
    fs::create_directories(db.path.parent_path());
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv = std::move(*opened);

    const fs::path target = dir.path / "pm";
    {
        std::ofstream o(target, std::ios::binary | std::ios::trunc);
        o << "x";
        REQUIRE(o.good());
    }
    const std::string bytes = push_bytes({file_rule("pm", target), file_rule("pn", target)}, kGen);

    GuardianEngine engine{&kv, "agent-4415", /*prefer_spark=*/true};
    GuardianEngine::SparkAvailability expected = GuardianEngine::SparkAvailability::Unwired;
    SECTION("Unwired: wire_spark_engine is never called") {
        // expected stays Unwired
    }
    SECTION("SparkFailed: wire_spark_engine is given a null engine") {
        expected = GuardianEngine::SparkAvailability::SparkFailed;
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/false,
                                 [](const OutboxEntry&) { return SendResult::Sent; });
    }
    REQUIRE(engine.start_local().has_value());
    REQUIRE(engine.spark_availability() == expected); // premise: the state this case names

    const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(engine, bytes);
    REQUIRE(dr.exit_code == 0);
    const auto line = engine.last_full_sync_rebuild_line_for_test();
    CHECK(line.find("path=legacy") != std::string::npos);
    CHECK(line.find("rebuilt 0 rule(s)") != std::string::npos);
    CHECK(line.find("path=spark") == std::string::npos);
    CHECK(engine.spark_armed_rule_count() == 0); // premise: nothing is armed on the Spark side
}

// (g) THE EMITTED LINE. Every case above reads the test accessor, which is assigned AFTER the
// spdlog call, so deleting `spdlog::info("{}", line)` kept them green (mutant M7). This case reads
// what was actually logged. A LogCapture swap does not reach code in a separate shared library on
// every toolchain (test_log_capture.hpp, #3355), so the case is guarded by an in-band probe: the
// engine's PRESERVED line is logged through the same call shape from the same function, and if it
// is absent from the capture the capture cannot see the library and the case SKIPs instead of
// passing vacuously. Where the probe is present (Linux), the rebuild line must be there exactly once.
// Mutations: delete the spdlog::info of the rebuild line (red); log it twice (red); log a line
// other than the one stored for the accessor (red).
TEST_CASE("#5719 engine: the rebuild line is actually logged, exactly once, equal to the stored line",
          "[spark][guardian][reconcile][4415prA][5719]") {
    yuzu::test::LogCapture cap;
    std::string stored_rebuild, stored_preserved;
    {
        Rig r;
        r.open();
        const auto p0 = r.make_file("lg0"), p1 = r.make_file("lg1");
        r.dispatch(push_bytes({file_rule("lg0", p0), file_rule("lg1", p1)}, kGen));
        REQUIRE(r.wait_armed(2));
        REQUIRE(r.wait_generation(kGen));
        REQUIRE(r.settle());
        stored_rebuild = r.engine->last_full_sync_rebuild_line_for_test();
        stored_preserved = r.engine->last_full_sync_preserved_line_for_test();
    } // the Rig (engine, spark engine, workers) is gone: nothing logs through the capture any more
    cap.stop();
    const std::string logged = cap.text();
    REQUIRE_FALSE(stored_rebuild.empty());
    REQUIRE_FALSE(stored_preserved.empty());
    if (count_of(logged, stored_preserved) == 0)
        SKIP("the log capture does not reach the agent library's spdlog registry on this toolchain "
             "(#3355): the preserved-line probe is absent");
    CHECK(count_of(logged, stored_rebuild) == 1);
    CHECK(count_of(logged, "Guardian: full_sync rebuilt ") == 1);
}

// (h) A rule id with every valid special character reaches the id-bearing part of the line intact.
// first_attach and content_changed are count-only, so the id is carried by a faulted key.
// Mutations: sanitise '.', '_' or '-' away in log_id_token for this path (the id check goes red).
TEST_CASE("#5719 engine: a rule id with the valid special characters is listed verbatim",
          "[spark][guardian][reconcile][4415prA][5719]") {
    constexpr const char* kId = "a.b_c-1";
    Rig r;
    r.open();
    const auto p0 = r.make_file("sp0"), p1 = r.make_file("sp1");
    const std::string k1 = file_key(p1);
    const std::string bytes = push_bytes({file_rule("sp0", p0), file_rule(kId, p1)}, kGen);

    r.dispatch(bytes);
    REQUIRE(r.wait_armed(2));
    REQUIRE(r.wait_compliant({"sp0", kId}));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());

    r.fm->fire_fault(k1, true, "handle went deaf");
    REQUIRE(yuzu::test::spin_until([&] { return r.health_events(kId, /*healthy=*/false) >= 1; }, 15s));
    r.dispatch(bytes);
    CHECK(r.settle());
    const auto line = r.engine->last_full_sync_rebuild_line_for_test();
    CHECK(line == expected_rebuild_line({{kId, GuardianRebuildReason::KeyFaulted}}));
    CHECK(line.find("faulted_key=1 ids=[a.b_c-1] ") != std::string::npos);
}

// (i) A wedge re-observation carries NO reason, and the engine consults the forced-rebuild record
// only for an outcome that reported one. The forced entry is seeded from the post-attach hook (the
// apply thread, under mtx_), after the push's scoped detach installed its own: no runtime state the
// Rig can build pairs a forced entry with the retained-wedge pre-check return, so this pins the
// ENGINE's decision, not the runtime's reachability of that pairing. The entry carries the rule's
// own target key, so the key match passes and only the reason check stands between it and the line.
// Mutation: consult forced_rebuilds_ before (or without) checking res->rebuild_reason (the rule
// id h appears under faulted_key in the rebuild line: red).
TEST_CASE("#5719 engine: a forced-rebuild entry never turns a wedge re-observation into a rebuild",
          "[spark][guardian][reconcile][4415prA][5719]") {
    Rig r;
    r.open();
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string ksvc = service_key("yuzu-4415-hung");
    const std::string bytes = push_bytes(
        {service_rule("h", "yuzu-4415-hung"), file_rule("s0", p0), file_rule("s1", p1)}, kGen);

    r.sm->hang_next_watch();
    r.dispatch(bytes);
    const std::string hk = park_and_wedge(r, *r.sm, /*expected_armed=*/2);
    REQUIRE(hk == ksvc);
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    suppressed_repushes(r, bytes, hk, kValve);

    r.engine->set_post_attach_hook_for_test([&r, ksvc](const std::string& id) {
        if (id == "h")
            r.engine->force_rebuild_reason_unlocked_for_test("h", GuardianRebuildReason::KeyFaulted,
                                                             ksvc);
    });
    r.dispatch(bytes); // the forced Reapply: h's wedge is re-observed
    CHECK(r.settle());
    CHECK(r.sm->watch_calls(hk) == 1); // premise: re-observed, never re-armed
    const auto rebuild = r.engine->last_full_sync_rebuild_line_for_test();
    CHECK(rebuild == golden_spark_all_zero_rebuild_line());
    CHECK(rebuild.find("faulted_key=0") != std::string::npos);
    CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_line("2", "s0,s1"));
}

// =================================================================================================
// #5718 A3: the engine half of the census resync (`emit_verdicts` on the operator push).
//
// What this pins. A push that carries emit_verdicts bypasses decide_retry's duplicate-retry
// suppression, passes VerdictResync::Yes to attach_rule from reconcile_rule_locked, and logs one
// `Guardian: census resync requested (marked=N, full_sync=B, path=P)` line per push that reaches
// the end of the rule loop. A healthy unchanged committed rule is marked at the Armed skip, never
// rebuilt, and its next evaluation emits a fresh stamped verdict. Every case here is Spark
// (prefer_spark=true, Available) except where it says otherwise, and each asserts that at its top,
// so a silent fall back to the legacy path fails rather than passing on the wrong backend.
//
// Verdicts are counted from the Rig's send sink with their payload (a NEW event_id, a higher emit
// seq, a non-zero boot epoch), never as a bare count: a count alone passes against the stale first
// edge. Backend effects (watch/unwatch per key, the claim queue depth, the attach probe) are
// asserted after EACH push of a storm case, not only at its end.
// =================================================================================================
namespace {

struct Fleet5718 {
    std::vector<gpb::GuaranteedStateRule> rules;
    std::vector<std::string> ids, keys;
};

Fleet5718 make_fleet_5718(Rig& r, int n, const std::string& prefix = "h") {
    Fleet5718 f;
    for (int i = 0; i < n; ++i) {
        const auto p = r.make_file(prefix + "_f" + std::to_string(i));
        f.ids.push_back(prefix + std::to_string(i));
        f.keys.push_back(file_key(p));
        f.rules.push_back(file_rule(f.ids.back(), p));
    }
    return f;
}

std::string fleet_push_5718(const Fleet5718& f, bool full_sync, bool emit_verdicts,
                            std::uint64_t generation = kGen) {
    return push_bytes(f.rules, generation, full_sync, emit_verdicts);
}

/// Opens the Rig with a non-zero boot epoch, so every verdict carries an ordering pair.
void open_5718(Rig& r) {
    r.boot_epoch = 1'700'000'000ULL;
    r.open();
}

/// The top-of-case premise: the engine is on the Spark path. A silent legacy fallback would make
/// every Spark assertion below vacuous.
void require_spark_5718(Rig& r) {
    REQUIRE(r.engine->prefer_spark());
    REQUIRE(r.engine->spark_availability() == GuardianEngine::SparkAvailability::Available);
}

std::vector<OutboxEntry> compliance_5718(Rig& r, const std::string& id) {
    std::lock_guard<std::mutex> lk{r.sent_mu};
    std::vector<OutboxEntry> out;
    for (const auto& e : r.sent)
        if (e.domain == OutboxDomain::Compliance && e.rule_id == id)
            out.push_back(e);
    return out;
}

bool wait_compliance_count_5718(Rig& r, const std::string& id, std::size_t n,
                                std::chrono::milliseconds t = 15s) {
    return yuzu::test::spin_until([&] { return compliance_5718(r, id).size() >= n; }, t);
}

/// The new entry is a fresh, stamped, compliant verdict: not the stale earlier edge.
void check_fresh_verdict_5718(const OutboxEntry& prev, const OutboxEntry& now) {
    CHECK(now.drift.compliant);
    CHECK(now.event_id != prev.event_id);
    CHECK(now.seq > prev.seq);
    CHECK(now.boot_epoch != 0);
}

/// Unflagged full push, then every rule armed, verdict drained, generation held and the engine
/// quiet. Each rule ends with EXACTLY one compliance entry and no owed initial verdict.
void bring_up_5718(Rig& r, const Fleet5718& f) {
    r.dispatch(fleet_push_5718(f, true, false));
    REQUIRE(r.wait_armed(f.ids.size()));
    REQUIRE(r.wait_compliant(f.ids));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    auto& rt = r.rt();
    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        REQUIRE(rt.pending_initial(f.keys[i]).empty()); // no owed first verdict at the flagged step
        REQUIRE(compliance_5718(r, f.ids[i]).size() == 1);
        REQUIRE(r.fm->watch_calls(f.keys[i]) == 1);
    }
}

/// Like Rig::settle but WITHOUT journal_maintenance_tick: a tick drains the ack ledger, which
/// destroys the Committed-undrained state the suppression case needs.
bool quiet_no_tick_5718(Rig& r, int stable = 10, std::chrono::milliseconds t = 10s) {
    using Sig = std::array<std::uint64_t, 7>;
    const auto sig = [&]() -> Sig {
        std::uint64_t sent_n = 0;
        {
            std::lock_guard<std::mutex> lk{r.sent_mu};
            sent_n = r.sent.size();
        }
        return {static_cast<std::uint64_t>(r.fm->total_watch()),
                static_cast<std::uint64_t>(r.fm->total_unwatch()),
                static_cast<std::uint64_t>(r.sm->total_watch()),
                static_cast<std::uint64_t>(r.sm->total_unwatch()),
                sent_n,
                r.engine->active_io_workers(),
                r.engine->spark_armed_rule_count()};
    };
    Sig last = sig();
    int same = 0;
    return yuzu::test::spin_until(
        [&] {
            const Sig now = sig();
            if (now == last)
                ++same;
            else {
                same = 0;
                last = now;
            }
            return same >= stable;
        },
        t);
}

std::string resync_line_5718(std::size_t marked, bool full_sync, const char* path) {
    return "Guardian: census resync requested (marked=" + std::to_string(marked) +
           ", full_sync=" + (full_sync ? "true" : "false") + ", path=" + path + ")";
}

std::string preserved_line_5718(const std::vector<std::string>& ids) {
    std::string joined;
    for (const auto& id : ids)
        joined += (joined.empty() ? "" : ",") + id;
    return "Guardian: full_sync preserved " + std::to_string(ids.size()) +
           " rule(s) (skipped re-arm) ids=[" + joined + "] more=0";
}

} // namespace

// A3.1. A flagged FULL push on a healthy fleet: one fresh verdict per rule, nothing rebuilt, the
// preserved line still names every rule, the rebuild line is the all-zero Spark line, and the
// resync line reports every rule marked.
TEST_CASE("#5718 A3.1: a flagged full push emits one fresh verdict per healthy rule, rebuilds "
          "nothing and logs the resync line",
          "[spark][guardian][reconcile][4415prA][5718]") {
    constexpr int R = 3;
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, R);
    bring_up_5718(r, f);
    auto probe = install_attach_probe(r);
    CHECK(r.engine->census_resync_line_count_for_test() == 0);
    CHECK(r.engine->last_census_resync_line_for_test().empty());
    std::vector<OutboxEntry> before;
    for (const auto& id : f.ids)
        before.push_back(compliance_5718(r, id).back());
    const auto lifecycle_before = r.lifecycle();

    r.dispatch(fleet_push_5718(f, true, true)); // identical content, flag set
    for (const auto& id : f.ids)
        REQUIRE(wait_compliance_count_5718(r, id, 2));
    CHECK(r.settle());

    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        CAPTURE(f.ids[i]);
        const auto es = compliance_5718(r, f.ids[i]);
        REQUIRE(es.size() == 2); // exactly one per push, not zero and not two
        check_fresh_verdict_5718(before[i], es.back());
        CHECK(probe->count(f.ids[i]) == 1); // the rule loop WAS reached (not Suppressed)
        check_untouched(*r.fm, f.ids[i], f.keys[i]);
        CHECK(r.lifecycle(f.ids[i], "disarmed") == 0);
        CHECK(r.rt().pending_initial(f.keys[i]).empty());
        if (const auto st = r.rt().force_verdict_state_for_test(f.ids[i])) {
            CHECK_FALSE(st->forced); // consumed by the pass
            CHECK_FALSE(st->deferred);
        }
    }
    CHECK(r.fm->total_watch() == R);
    CHECK(r.fm->total_unwatch() == 0);
    CHECK(r.lifecycle() == lifecycle_before);
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == golden_spark_all_zero_rebuild_line());
    CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_line_5718(f.ids));
    CHECK(r.engine->last_verdict_resync_marked_for_test() == static_cast<std::size_t>(R));
    CHECK(r.engine->census_resync_line_count_for_test() == 1);
    CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(R, true, "spark"));
    CHECK(r.engine->policy_generation() == kGen);
}

// A3.2. A flagged DELTA: the same verdicts and the same resync line with full_sync=false, and NO
// preserved or rebuild line (those two are full_sync only), so the stored copies do not move.
TEST_CASE("#5718 A3.2: a flagged delta emits the same verdicts, logs full_sync=false and logs no "
          "preserved or rebuild line",
          "[spark][guardian][reconcile][4415prA][5718]") {
    constexpr int R = 3;
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, R);
    bring_up_5718(r, f);
    const auto rebuild_before = r.engine->last_full_sync_rebuild_line_for_test();
    const auto preserved_before = r.engine->last_full_sync_preserved_line_for_test();
    std::vector<OutboxEntry> before;
    for (const auto& id : f.ids)
        before.push_back(compliance_5718(r, id).back());

    r.dispatch(fleet_push_5718(f, false, true));
    for (const auto& id : f.ids)
        REQUIRE(wait_compliance_count_5718(r, id, 2));
    CHECK(r.settle());

    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        CAPTURE(f.ids[i]);
        const auto es = compliance_5718(r, f.ids[i]);
        REQUIRE(es.size() == 2);
        check_fresh_verdict_5718(before[i], es.back());
        check_untouched(*r.fm, f.ids[i], f.keys[i]);
    }
    CHECK(r.engine->last_full_sync_rebuild_line_for_test() == rebuild_before); // delta logs none
    CHECK(r.engine->last_full_sync_preserved_line_for_test() == preserved_before);
    CHECK(r.engine->last_verdict_resync_marked_for_test() == static_cast<std::size_t>(R));
    CHECK(r.engine->census_resync_line_count_for_test() == 1);
    CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(R, false, "spark"));
}

// A3.3. The control: an identical UNFLAGGED push (full and delta) emits no verdict and no resync
// line, and marks nothing.
TEST_CASE("#5718 A3.3: an identical unflagged push emits no verdict and no resync line",
          "[spark][guardian][reconcile][4415prA][5718]") {
    constexpr int R = 3;
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, R);
    bring_up_5718(r, f);
    auto probe = install_attach_probe(r);

    r.dispatch(fleet_push_5718(f, true, false));
    r.dispatch(fleet_push_5718(f, false, false));
    CHECK(r.settle());

    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        CAPTURE(f.ids[i]);
        CHECK(compliance_5718(r, f.ids[i]).size() == 1); // still only the first edge
        CHECK(probe->count(f.ids[i]) == 2);              // both pushes reached the loop
        check_untouched(*r.fm, f.ids[i], f.keys[i]);
        if (const auto st = r.rt().force_verdict_state_for_test(f.ids[i])) {
            CHECK_FALSE(st->forced);
            CHECK_FALSE(st->deferred);
        }
    }
    CHECK(r.engine->last_verdict_resync_marked_for_test() == 0);
    CHECK(r.engine->census_resync_line_count_for_test() == 0);
    CHECK(r.engine->last_census_resync_line_for_test().empty());
    CHECK(r.rt().keys_with_forced_verdict().empty());
}

// A3.4. The suppression schedule. The hazard: a Committed-but-undrained receipt keeps the open
// application's `pending` non-empty, so an identical push is Suppressed and never reaches the
// rule loop, and the flag cannot act. The bypass runs the loop for a flagged push. The content id
// does not cover emit_verdicts (guardian_push_content_id hashes full_sync and the rules only), so
// the flagged and unflagged pushes are identical to the ledger. NO maintenance tick runs between
// the arm and the pushes (a tick drains the receipt and destroys the premise).
TEST_CASE("#5718 A3.4: the flag bypasses duplicate-retry suppression that an unflagged identical "
          "push hits, and the next unflagged push is a Reapply that rebuilds and emits nothing",
          "[spark][guardian][reconcile][4415prA][5718]") {
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto p = r.make_file("sup");
    const std::string key = file_key(p);
    auto probe = install_attach_probe(r);
    const std::string unflagged = push_bytes({file_rule("a", p)}, kGen, true, false);
    const std::string flagged = push_bytes({file_rule("a", p)}, kGen, true, true);

    r.dispatch(unflagged);
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 1; }, 15s));
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events("a") >= 1; }, 15s));
    REQUIRE(yuzu::test::spin_until([&] { return r.rt().pending_initial(key).empty(); }, 15s));
    REQUIRE(quiet_no_tick_5718(r));
    // The premise: the arm committed, its receipt is still in the open application.
    REQUIRE(r.engine->ack_pending_count_for_test() == 1);
    REQUIRE(probe->count("a") == 1);
    const auto first = compliance_5718(r, "a");
    REQUIRE(first.size() == 1);

    // (ii) control: an identical UNFLAGGED push is Suppressed; the rule loop is not reached.
    r.dispatch(unflagged);
    CHECK(quiet_no_tick_5718(r));
    CHECK(probe->count("a") == 1);
    CHECK(compliance_5718(r, "a").size() == 1);
    CHECK(r.engine->ack_pending_count_for_test() == 1); // the application was left alone
    CHECK(r.engine->census_resync_line_count_for_test() == 0);

    // (iii) the flagged push reaches the loop and emits a NEW verdict.
    r.dispatch(flagged);
    REQUIRE(wait_compliance_count_5718(r, "a", 2));
    CHECK(quiet_no_tick_5718(r));
    CHECK(probe->count("a") == 2);
    const auto after_flag = compliance_5718(r, "a");
    REQUIRE(after_flag.size() == 2);
    check_fresh_verdict_5718(first.back(), after_flag.back());
    CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(1, true, "spark"));
    CHECK(r.engine->census_resync_line_count_for_test() == 1);
    check_untouched(*r.fm, "a", key);

    // (iv) the flagged application has an empty `pending` (the skipped rule is Armed, no receipt),
    // so decide_retry ends `pending.empty() ? Reapply : Suppress`: the next unflagged identical
    // push runs the loop, rebuilds nothing and emits nothing.
    r.dispatch(unflagged);
    CHECK(quiet_no_tick_5718(r));
    CHECK(probe->count("a") == 3);
    CHECK(compliance_5718(r, "a").size() == 2);
    check_untouched(*r.fm, "a", key);
    CHECK(r.engine->census_resync_line_count_for_test() == 1); // no new line
}

// A3.5. A flagged full push BELOW the held generation is refused by the #5611 gate before the
// suppression check: nothing is emitted, the refusal counter moves and no resync line is logged.
TEST_CASE("#5718 A3.5: a flagged full push below the held generation is refused, emits nothing "
          "and logs no resync line",
          "[spark][guardian][reconcile][4415prA][5718]") {
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, 2);
    bring_up_5718(r, f);
    REQUIRE(r.engine->policy_generation() == kGen);
    const auto refusals = r.engine->lower_generation_refusals();
    auto probe = install_attach_probe(r);

    const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
        *r.engine, fleet_push_5718(f, true, true, kGen - 1));
    CHECK(dr.exit_code != 0);
    CHECK(r.engine->lower_generation_refusals() == refusals + 1);
    CHECK(r.settle());
    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        CHECK(compliance_5718(r, f.ids[i]).size() == 1);
        CHECK(probe->count(f.ids[i]) == 0);
        check_untouched(*r.fm, f.ids[i], f.keys[i]);
    }
    CHECK(r.engine->census_resync_line_count_for_test() == 0);
    CHECK(r.engine->last_census_resync_line_for_test().empty());
    CHECK(r.engine->policy_generation() == kGen);
}

// A3.6. ENGINE PIN, NOT A SUPPORTED RESTORE ROUTE. A delta below the held generation is not covered
// by the #5611 refusal, so it applies (and a flagged one emits verdicts), but the held generation
// never moves backwards: the tail only advances on a HIGHER label. A server that lost its
// generation state is recovered by a full_sync above the held value, not by this.
TEST_CASE("#5718 A3.6: a flagged delta below the held generation applies and emits but leaves the "
          "held generation unchanged (engine pin, NOT a supported restore route)",
          "[spark][guardian][reconcile][4415prA][5718]") {
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, 2);
    bring_up_5718(r, f);
    REQUIRE(r.engine->policy_generation() == kGen);
    std::vector<OutboxEntry> before;
    for (const auto& id : f.ids)
        before.push_back(compliance_5718(r, id).back());

    r.dispatch(fleet_push_5718(f, false, true, kGen - 1));
    for (const auto& id : f.ids)
        REQUIRE(wait_compliance_count_5718(r, id, 2));
    CHECK(r.settle());
    for (std::size_t i = 0; i < f.ids.size(); ++i)
        check_fresh_verdict_5718(before[i], compliance_5718(r, f.ids[i]).back());
    CHECK(r.engine->policy_generation() == kGen);
    REQUIRE(r.persisted_generation().has_value());
    CHECK(*r.persisted_generation() == kGen);
    CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(2, false, "spark"));
}

// A3.7. The boot re-arm walk never forces. REASONED characterisation, with the premise made real:
// a fresh runtime sees only first attaches, which no Armed skip can mark whatever the walk passes,
// so the rules are attached to the runtime BEFORE start_local() and committed. The walk then meets
// an identical healthy Armed rule for each (a skip), the one situation in which a `true` passed by
// the walk would set a bit. The skip is REQUIRED (one watch per key), so the case cannot pass
// vacuously.
TEST_CASE("#5718 A3.7: the boot re-arm walk skips an armed rule without marking it or emitting",
          "[spark][guardian][reconcile][4415prA][5718]") {
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, 2);
    bring_up_5718(r, f); // persists the rules (KV rows) for the second incarnation
    r.close();

    r.boot_epoch = 1'700'000'000ULL;
    r.open(nullptr, [&f](Rig& rg) {
        auto& rt = rg.rt();
        for (const auto& rule : f.rules) {
            auto spec = yuzu::agent::spark_spec_from_rule(rule);
            auto assertion = yuzu::agent::rule_assertion_from_rule(rule);
            REQUIRE(static_cast<bool>(spec));
            REQUIRE(static_cast<bool>(assertion));
            auto res = rt.attach_rule(yuzu::agent::GuardianSparkRuntime::NonWaiting{}, rule.rule_id(),
                                      std::move(*spec), std::move(*assertion),
                                      /*emit_compliant_edge=*/true);
            REQUIRE(res.has_value());
        }
        // Committed: the key's claim queue is empty and the mechanism was armed once.
        REQUIRE(yuzu::test::spin_until(
            [&] {
                for (const auto& k : f.keys)
                    if (rg.fm->watch_calls(k) != 1 || rt.claim_queue_depth_for_test(k) != 0)
                        return false;
                return true;
            },
            15s));
        REQUIRE(rg.wait_compliant(f.ids)); // each rule's first verdict is out before the walk
    });
    require_spark_5718(r);

    auto& rt = r.rt();
    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        CAPTURE(f.ids[i]);
        CHECK(r.fm->watch_calls(f.keys[i]) == 1); // the walk SKIPPED (premise of the whole case)
        CHECK(r.fm->unwatch_calls(f.keys[i]) == 0);
        if (const auto st = rt.force_verdict_state_for_test(f.ids[i])) {
            CHECK_FALSE(st->forced);
            CHECK_FALSE(st->deferred);
        }
    }
    CHECK(rt.keys_with_forced_verdict().empty());
    // #7658: the engine's confirmed-skip counter saw exactly the boot walk's skips (one per rule).
    CHECK(r.engine->rules_skipped() == f.ids.size());
    CHECK(r.engine->last_verdict_resync_marked_for_test() == 0);
    CHECK(r.engine->census_resync_line_count_for_test() == 0);
    CHECK(quiet_no_tick_5718(r));
    for (const auto& id : f.ids)
        CHECK(compliance_5718(r, id).size() == 1); // only the pre-attach verdict, none forced
}

// A3.8. A flagged push to an engine that prefers Spark but has no usable Spark (never wired, or
// wired with a null engine): no emission, no crash, nothing armed, and the line reads marked=0 with
// path=legacy (the same expression the rebuild line uses).
TEST_CASE("#5718 A3.8: a flagged push with Spark unwired or failed emits nothing and logs "
          "marked=0 path=legacy",
          "[spark][guardian][reconcile][4415prA][5718]") {
    yuzu::test::TempDbFile db{unique_kv_path()};
    yuzu::test::TempDir dir{"yuzu_test_4415pra_"};
    fs::create_directories(dir.path);
    fs::create_directories(db.path.parent_path());
    auto opened = KvStore::open(db.path);
    REQUIRE(opened.has_value());
    KvStore kv = std::move(*opened);

    const fs::path target = dir.path / "pm";
    {
        std::ofstream o(target, std::ios::binary | std::ios::trunc);
        o << "x";
        REQUIRE(o.good());
    }
    const std::vector<gpb::GuaranteedStateRule> rules{file_rule("pm", target), file_rule("pn", target)};

    std::mutex sent_mu;
    std::size_t sent = 0;
    GuardianEngine engine{&kv, "agent-5718", /*prefer_spark=*/true};
    GuardianEngine::SparkAvailability expected = GuardianEngine::SparkAvailability::Unwired;
    SECTION("Unwired: wire_spark_engine is never called") {
        // expected stays Unwired
    }
    SECTION("SparkFailed: wire_spark_engine is given a null engine") {
        expected = GuardianEngine::SparkAvailability::SparkFailed;
        engine.wire_spark_engine(nullptr, /*spark_disabled_by_config=*/false,
                                 [&](const OutboxEntry&) {
                                     std::lock_guard<std::mutex> lk{sent_mu};
                                     ++sent;
                                     return SendResult::Sent;
                                 });
    }
    REQUIRE(engine.start_local().has_value());
    REQUIRE(engine.prefer_spark());
    REQUIRE(engine.spark_availability() == expected);

    for (const bool full_sync : {true, false}) {
        CAPTURE(full_sync);
        const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
            engine, push_bytes(rules, kGen, full_sync, /*emit_verdicts=*/true));
        REQUIRE(dr.exit_code == 0);
        CHECK(engine.last_verdict_resync_marked_for_test() == 0);
        CHECK(engine.last_census_resync_line_for_test() == resync_line_5718(0, full_sync, "legacy"));
    }
    CHECK(engine.census_resync_line_count_for_test() == 2);
    CHECK(engine.spark_armed_rule_count() == 0);
    {
        std::lock_guard<std::mutex> lk{sent_mu};
        CHECK(sent == 0);
    }
}

// =================================================================================================
// #5718 storm cases S1 to S7. Each sends the flagged push THREE times in a row, in both shapes
// (full and delta), and asserts after EACH push on backend call counts and the claim queue, not
// only on events. The STOP condition recorded in the plan: repeated teardown of an unchanged
// in-flight, wedged or healthy rule, or a recovery postponed with no bound. Expectations for S2 to
// S4 are REASONED from the code (decide_retry, the wedge sweep, the compensation path) and encode
// what the code does; a failure there is evidence, not a value to adjust. The claim OBJECT itself
// has no accessor at engine level: "the same claim stays the head" is evidenced by watch == 1,
// unwatch == 0, claim_queue_depth == 1 and the detach epoch not moving.
// =================================================================================================

// S1. A pending arm (Accepted, in flight): a flagged push re-observes it. No second arm dispatch,
// the claim stays the head of its key, no bit is set for the rule, and exactly one verdict follows
// the commit.
TEST_CASE("#5718 S1: three flagged pushes over an in-flight arm dispatch no second arm, set no bit "
          "and leave exactly one verdict after the commit",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool full_sync = GENERATE(true, false);
    CAPTURE(full_sync);
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto p = r.make_file("s1");
    const std::string hk = file_key(p);
    const auto rule = file_rule("h", p);
    auto probe = install_attach_probe(r);

    r.fm->hang_next_watch();
    r.dispatch(push_bytes({rule}, kGen, true, false));
    REQUIRE(r.fm->wait_entered_hang(30s));
    auto& rt = r.rt();
    REQUIRE(rt.claim_queue_depth_for_test(hk) == 1);
    const auto epoch = rt.application_fence_for_test().first;
    const int attaches = probe->count("h");

    for (int k = 1; k <= 3; ++k) {
        CAPTURE(k);
        r.dispatch(push_bytes({rule}, kGen, full_sync, true));
        CHECK(probe->count("h") == attaches + k); // the loop ran for every flagged push
        CHECK(r.fm->watch_calls(hk) == 1);        // no additional arm dispatch
        CHECK(r.fm->unwatch_calls(hk) == 0);
        CHECK(rt.claim_queue_depth_for_test(hk) == 1); // the in-flight claim is still the only one
        // Every full_sync advances the detach epoch by one whatever it detaches (the log line reads
        // detached_rules=0, withdrawn_claims=0 for these); a delta never moves it.
        CHECK(rt.application_fence_for_test().first == epoch + (full_sync ? k : 0));
        CHECK(rt.keys_with_forced_verdict().empty());
        if (const auto st = rt.force_verdict_state_for_test("h")) {
            CHECK_FALSE(st->forced);
            CHECK_FALSE(st->deferred);
        }
        CHECK(r.engine->last_verdict_resync_marked_for_test() == 0); // Reobserved sets no bit
        CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(0, full_sync, "spark"));
    }
    CHECK(compliance_5718(r, "h").empty()); // no verdict while the arm is still in flight

    r.fm->release_hang();
    REQUIRE(r.wait_armed(1));
    REQUIRE(wait_compliance_count_5718(r, "h", 1));
    CHECK(r.settle());
    CHECK(compliance_5718(r, "h").size() == 1); // exactly one verdict after the commit
    CHECK(r.fm->watch_calls(hk) == 1);
    CHECK(r.fm->unwatch_calls(hk) == 0);
    CHECK(rt.keys_with_forced_verdict().empty());
}

// S2. A retained wedge (a hung Service arm outlived by the synthetic clock) beside healthy File
// siblings: every flagged push re-observes the wedge (wedged_reobservations rises), never arms or
// disarms it, and each healthy sibling emits one fresh verdict per push. When the hung call later
// succeeds, the held generation is acknowledged by maintenance: recovery is not postponed.
TEST_CASE("#5718 S2: three flagged pushes over a retained wedge re-observe it without a new arm or "
          "a disarm, emit once per healthy sibling per push, and leave recovery intact",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool full_sync = GENERATE(true, false);
    CAPTURE(full_sync);
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1");
    const std::string k0 = file_key(p0), k1 = file_key(p1), ksvc = service_key("yuzu-5718-s2");
    const std::vector<gpb::GuaranteedStateRule> rules{service_rule("h", "yuzu-5718-s2"),
                                                      file_rule("s0", p0), file_rule("s1", p1)};
    r.sm->hang_next_watch();
    r.dispatch(push_bytes(rules, kGen));
    const std::string hk = park_and_wedge(r, *r.sm, /*expected_armed=*/2);
    REQUIRE(hk == ksvc);
    REQUIRE(r.wait_compliant({"s0", "s1"}));
    auto& rt = r.rt();
    REQUIRE(rt.pending_initial(k0).empty());
    REQUIRE(rt.pending_initial(k1).empty());
    auto probe = install_attach_probe(r);
    std::uint64_t reobs = rt.wedged_reobservations();

    for (int k = 1; k <= 3; ++k) {
        CAPTURE(k);
        std::vector<OutboxEntry> before;
        for (const auto* id : {"s0", "s1"})
            before.push_back(compliance_5718(r, id).back());
        r.dispatch(push_bytes(rules, kGen, full_sync, true));
        for (const auto* id : {"s0", "s1"})
            REQUIRE(wait_compliance_count_5718(r, id, static_cast<std::size_t>(1 + k)));
        CHECK(r.settle());
        CHECK(probe->count("h") == k);
        CHECK(rt.wedged_reobservations() > reobs); // the wedge was re-observed, not re-armed
        reobs = rt.wedged_reobservations();
        CHECK(r.sm->watch_calls(hk) == 1);
        CHECK(r.sm->unwatch_calls(hk) == 0); // the wedge is never disarmed
        CHECK(rt.claim_queue_depth_for_test(hk) == 1);
        check_untouched(*r.fm, "s0", k0);
        check_untouched(*r.fm, "s1", k1);
        CHECK(compliance_5718(r, "s0").size() == static_cast<std::size_t>(1 + k));
        CHECK(compliance_5718(r, "s1").size() == static_cast<std::size_t>(1 + k));
        check_fresh_verdict_5718(before[0], compliance_5718(r, "s0").back());
        check_fresh_verdict_5718(before[1], compliance_5718(r, "s1").back());
        CHECK(r.lifecycle("s0", "disarmed") == 0);
        CHECK(r.lifecycle("s1", "disarmed") == 0);
        r.require_generation_held();
    }

    // Recovery is bounded: the late success is adopted and maintenance acknowledges the generation.
    r.sm->release_hang();
    await_late_result_landed(r, hk);
    CHECK(r.wait_generation(kGen));
    CHECK(r.sm->unwatch_calls(hk) == 0); // adopted, never torn down
}

// S3. Compensation pending (the wedged rule was withdrawn, its arm returned late and its
// compensating teardown parks): flagged pushes that omit the rule must neither restart nor
// duplicate that teardown. A delta carries the retained wedge, so the generation stays held. A
// flagged FULL push is a different application that omits the rule altogether: REASONED, it
// acknowledges the generation at once (the rule is no longer desired; the 5547 case ends the same
// way with an unflagged full_sync that is not suppressed). That acknowledgement while the parked
// teardown is still outstanding is an OBSERVATION recorded here, not a defect pinned as correct.
TEST_CASE("#5718 S3: three flagged pushes during a pending compensation neither restart nor "
          "duplicate the compensating disarm",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool full_sync = GENERATE(true, false);
    CAPTURE(full_sync);
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto p0 = r.make_file("s0");
    const std::string svc = "yuzu-5718-s3";
    const std::string hk = service_key(svc);
    const auto s0 = file_rule("s0", p0);
    const std::string k0 = file_key(p0);
    auto probe = install_attach_probe(r);

    r.sm->hang_next_watch();
    r.dispatch(push_bytes({service_rule("h", svc), s0}, kGen));
    REQUIRE(park_and_wedge(r, *r.sm, /*expected_armed=*/1) == hk);
    REQUIRE(r.wait_compliant({"s0"}));
    r.dispatch(push_bytes({s0}, kGen, /*full_sync=*/false)); // omits h: the retained wedge is carried
    REQUIRE(r.engine->ack_failed_receipt_count_for_test() == 1);

    r.sm->hang_next_unwatch();
    r.rt().detach_rule("h");
    r.sm->release_hang();
    REQUIRE(r.sm->wait_entered_unwatch(10s)); // the compensating disarm is parked in unwatch()
    tick_n(r);
    REQUIRE(r.engine->ack_failed_receipt_count_for_test() == 1);
    r.require_generation_held();
    auto& rt = r.rt();
    const int s0_attaches = probe->count("s0"); // the earlier pushes also reached the loop
    const int unwatches = r.sm->unwatch_calls(hk);
    const int watches = r.sm->watch_calls(hk);
    const std::size_t depth = rt.claim_queue_depth_for_test(hk);
    REQUIRE(unwatches == 1);

    for (int k = 1; k <= 3; ++k) {
        CAPTURE(k);
        r.dispatch(push_bytes({s0}, kGen, full_sync, true));
        REQUIRE(wait_compliance_count_5718(r, "s0", static_cast<std::size_t>(1 + k)));
        CHECK(probe->count("s0") == s0_attaches + k);
        CHECK(r.sm->unwatch_calls(hk) == unwatches); // not restarted, not duplicated
        CHECK(r.sm->watch_calls(hk) == watches);
        CHECK(rt.claim_queue_depth_for_test(hk) == depth); // the queue does not grow per push
        CHECK(r.fm->watch_calls(k0) == 1);
        CHECK(r.fm->unwatch_calls(k0) == 0);
        if (full_sync) {
            // REASONED: the fresh application carries no failure, so it acknowledges inline.
            CHECK(r.engine->policy_generation() == kGen);
        } else {
            CHECK(r.engine->ack_failed_receipt_count_for_test() == 1);
            r.require_generation_held();
        }
    }
    CHECK(compliance_5718(r, "s0").size() == 4);

    // The teardown finishes exactly once.
    r.sm->release_unwatch();
    REQUIRE(yuzu::test::spin_until([&] { return rt.claim_queue_depth_for_test(hk) == 0; }, 10s));
    CHECK(r.sm->unwatch_calls(hk) == unwatches);
}

// S4. A recovered-but-undrained failed receipt: a hung File arm wedged and then ADOPTED after its
// late success, with no maintenance tick since. Without the flag an identical push is Suppressed
// (the recovered wedge counts as outstanding, the safety valve is not spent), recorded here as the
// control. Flagged pushes bypass that, so each runs the loop: they must not tear the recovered
// rule down, and the generation is acknowledged inline by the first of them (the fresh application
// has no receipt), well inside the plan's bound of one maintenance tick after the last push.
TEST_CASE("#5718 S4: flagged pushes over a recovered-undrained wedge never tear the recovered rule "
          "down and do not postpone its acknowledgement",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool flagged = GENERATE(false, true); // false = the unflagged control
    const bool full_sync = GENERATE(true, false);
    CAPTURE(flagged, full_sync);
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto p = r.make_file("s4");
    const std::string kh = file_key(p);
    const auto rule = file_rule("h", p);
    auto probe = install_attach_probe(r);

    r.fm->hang_next_watch();
    // The first push has the SHAPE of the pushes that follow: decide_retry compares the content id,
    // which includes full_sync, so a delta only meets a Suppress against a delta application.
    r.dispatch(push_bytes({rule}, kGen, full_sync));
    const std::string hk = park_and_wedge(r, *r.fm, /*expected_armed=*/0);
    REQUIRE(hk == kh);
    r.fm->release_hang();
    await_late_result_landed(r, hk);
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 1; }, 15s));
    REQUIRE(wait_compliance_count_5718(r, "h", 1)); // the first Known verdict is out
    REQUIRE(r.rt().pending_initial(kh).empty());
    REQUIRE(quiet_no_tick_5718(r));
    r.require_generation_held(); // NO tick has run since the adoption: undrained
    const int attaches = probe->count("h");

    for (int k = 1; k <= 3; ++k) {
        CAPTURE(k);
        r.dispatch(push_bytes({rule}, kGen, full_sync, flagged));
        if (flagged) {
            REQUIRE(wait_compliance_count_5718(r, "h", static_cast<std::size_t>(1 + k)));
            CHECK(probe->count("h") == attaches + k); // the loop ran for every flagged push
            CHECK(r.engine->policy_generation() == kGen); // acknowledged inline, from the first push
        } else {
            CHECK(quiet_no_tick_5718(r));
            // Control: Suppressed (the loop is not reached) until the valve spends its budget. The
            // budget is kWedgeSuppressMaxDecisions, so only the first push is asserted as such.
            if (k == 1) {
                CHECK(probe->count("h") == attaches);
                r.require_generation_held();
            }
        }
        CHECK(r.fm->watch_calls(kh) == 1); // the recovered rule is never torn down or re-armed
        CHECK(r.fm->unwatch_calls(kh) == 0);
        CHECK(r.fm->watched_snapshot() == std::set<std::string>{kh});
        CHECK(r.lifecycle("h", "disarmed") == 0);
    }
    tick_n(r, 5); // the plan's bound: acknowledged by the first tick after the last push at the latest
    CHECK(r.engine->policy_generation() == kGen);
    CHECK(compliance_5718(r, "h").size() == (flagged ? 4u : 1u));
}

namespace {

/// What S5 compares between the flagged run and its no-flag control.
struct S5Result {
    int s0_watch{0}, s0_unwatch{0}, s1_watch{0}, s1_unwatch{0}, s2_watch{0}, s2_unwatch{0};
    std::size_t s0_verdicts{0}, s1_verdicts{0}, s2_verdicts{0};
    std::vector<int> s1_attaches_per_push;
};

/// Three rounds of: s1's handle goes deaf, then ONE push (flagged or not) of the whole fleet, then
/// settle. The unflagged pushes are not Suppressed (the application is drained and has no pending
/// receipt), so the control is a genuine non-suppressed schedule of the same shape.
S5Result run_s5_5718(bool flagged, bool full_sync) {
    S5Result out;
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto p0 = r.make_file("s0"), p1 = r.make_file("s1"), p2 = r.make_file("s2");
    const std::string k0 = file_key(p0), k1 = file_key(p1), k2 = file_key(p2);
    const std::vector<gpb::GuaranteedStateRule> rules{file_rule("s0", p0), file_rule("s1", p1),
                                                      file_rule("s2", p2)};
    r.dispatch(push_bytes(rules, kGen));
    REQUIRE(r.wait_armed(3));
    REQUIRE(r.wait_compliant({"s0", "s1", "s2"}));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.settle());
    auto probe = install_attach_probe(r);

    for (int round = 1; round <= 3; ++round) {
        CAPTURE(flagged, full_sync, round);
        r.fm->fire_fault(k1, true, "handle went deaf");
        REQUIRE(yuzu::test::spin_until(
            [&] { return r.health_events("s1", /*healthy=*/false) >= static_cast<std::size_t>(round); },
            15s));
        r.dispatch(push_bytes(rules, kGen, full_sync, flagged));
        REQUIRE(wait_compliance_count_5718(r, "s1", static_cast<std::size_t>(1 + round)));
        if (flagged)
            REQUIRE(wait_compliance_count_5718(r, "s0", static_cast<std::size_t>(1 + round)));
        REQUIRE(r.settle());
        out.s1_attaches_per_push.push_back(probe->count("s1"));
        // The unhealthy rule is rebuilt by EVERY push (a fresh fault each round); healthy rules
        // never are.
        CHECK(r.fm->watch_calls(k1) == 1 + round);
        CHECK(r.fm->unwatch_calls(k1) == round);
        check_untouched(*r.fm, "s0", k0);
        check_untouched(*r.fm, "s2", k2);
    }
    out.s0_watch = r.fm->watch_calls(k0);
    out.s0_unwatch = r.fm->unwatch_calls(k0);
    out.s1_watch = r.fm->watch_calls(k1);
    out.s1_unwatch = r.fm->unwatch_calls(k1);
    out.s2_watch = r.fm->watch_calls(k2);
    out.s2_unwatch = r.fm->unwatch_calls(k2);
    out.s0_verdicts = compliance_5718(r, "s0").size();
    out.s1_verdicts = compliance_5718(r, "s1").size();
    out.s2_verdicts = compliance_5718(r, "s2").size();
    return out;
}

} // namespace

// S5. An unhealthy sibling (a faulted key): the flagged push rebuilds it exactly as any
// non-suppressed push does (equal to the no-flag control), and never rebuilds a healthy rule.
// The healthy rules emit one verdict per flagged push; the control emits none for them.
TEST_CASE("#5718 S5: flagged pushes rebuild an unhealthy sibling exactly as unflagged pushes do "
          "and never rebuild a healthy rule",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool full_sync = GENERATE(true, false);
    CAPTURE(full_sync);
    const S5Result flagged = run_s5_5718(/*flagged=*/true, full_sync);
    const S5Result control = run_s5_5718(/*flagged=*/false, full_sync);
    CHECK(flagged.s1_watch == control.s1_watch); // the SAME rebuild count as three unflagged pushes
    CHECK(flagged.s1_unwatch == control.s1_unwatch);
    CHECK(flagged.s1_watch == 4);
    CHECK(flagged.s1_unwatch == 3);
    CHECK(flagged.s1_attaches_per_push == control.s1_attaches_per_push);
    CHECK(flagged.s1_verdicts == control.s1_verdicts); // a rebuilt rule's own first verdict, no extra
    for (const auto& res : {flagged, control}) {
        CHECK(res.s0_watch == 1);
        CHECK(res.s0_unwatch == 0);
        CHECK(res.s2_watch == 1);
        CHECK(res.s2_unwatch == 0);
    }
    CHECK(flagged.s0_verdicts == 4); // initial + one per flagged push
    CHECK(flagged.s2_verdicts == 4);
    CHECK(control.s0_verdicts == 1); // the control forces nothing
    CHECK(control.s2_verdicts == 1);
}

namespace {

struct S6Result {
    std::uint64_t drops_delta{0};
    std::size_t a_verdicts_while_full{0}, b_verdicts_while_full{0};
    std::size_t a_verdicts_after{0}, b_verdicts_after{0};
    bool bits_kept_after_pushes{false};
    bool bits_clear_after_space{false};
};

S6Result run_s6_5718(bool flagged, bool full_sync) {
    S6Result out;
    Rig r;
    r.spark_outbox_capacity = 2;
    r.drain_periodic_ms = 200;
    open_5718(r);
    require_spark_5718(r);
    const auto ab = make_fleet_5718(r, 2, "ab");
    const auto xy = make_fleet_5718(r, 2, "xy");
    bring_up_5718(r, ab);
    auto& rt = r.rt();
    auto probe = install_attach_probe(r);

    // Fill the (capacity 2) outbox with OTHER rules' verdicts: a coalesce over the forced rule's own
    // entry would always succeed, so the rejection needs those entries absent and the buffer full.
    r.hold_sink.store(true, std::memory_order_release);
    r.dispatch(push_bytes(xy.rules, kGen, /*full_sync=*/false));
    REQUIRE(yuzu::test::spin_until([&] { return rt.outbox_size() == 2; }, 15s));
    const std::uint64_t drops_before = rt.outbox_backpressure_drops();
    std::vector<gpb::GuaranteedStateRule> all = ab.rules;
    all.insert(all.end(), xy.rules.begin(), xy.rules.end());
    const std::vector<gpb::GuaranteedStateRule>& pushed = full_sync ? all : ab.rules;

    for (int k = 1; k <= 3; ++k) {
        CAPTURE(flagged, full_sync, k);
        r.dispatch(push_bytes(pushed, kGen, full_sync, flagged));
        if (flagged) {
            // The one priority-lane attempt of this request: rejected at the outbox, bit kept,
            // deferral recorded.
            REQUIRE(yuzu::test::spin_until(
                [&] {
                    const auto a = rt.force_verdict_state_for_test("ab0");
                    const auto b = rt.force_verdict_state_for_test("ab1");
                    return a && b && a->deferred && b->deferred;
                },
                15s));
            // Reads per key <= one per request. The engine has no read counter; each rejected
            // forced pass is one outbox backpressure drop (A2 case 7's proxy), so this bounds the
            // priority-lane evaluations of the two forced keys at one each per push.
            CHECK(rt.outbox_backpressure_drops() - drops_before <= static_cast<std::uint64_t>(2 * k));
        }
        CHECK(r.settle());
        CHECK(probe->count("ab0") == k);
        check_untouched(*r.fm, "ab0", ab.keys[0]);
        check_untouched(*r.fm, "ab1", ab.keys[1]);
    }
    // The bound is per REQUEST, not per sweep: with the outbox still full, three further priority
    // sweeps (each also reads keys_with_forced_verdict) must not read the deferred keys again, so
    // the drop count stays exactly where the third push left it.
    {
        auto* sched = r.engine->convergence_scheduler_for_test();
        REQUIRE(sched != nullptr);
        const std::uint64_t drops_now = rt.outbox_backpressure_drops();
        for (int i = 0; i < 3; ++i)
            sched->sweep_pending_initial();
        CHECK(rt.outbox_backpressure_drops() == drops_now);
    }
    out.drops_delta = rt.outbox_backpressure_drops() - drops_before;
    out.a_verdicts_while_full = compliance_5718(r, "ab0").size();
    out.b_verdicts_while_full = compliance_5718(r, "ab1").size();
    if (flagged) {
        const auto a = rt.force_verdict_state_for_test("ab0");
        const auto b = rt.force_verdict_state_for_test("ab1");
        out.bits_kept_after_pushes = a && b && a->forced && b->forced && a->deferred && b->deferred;
    }

    // Space is made: release the sink, wait for the drain, then run ONE lane pass (the pass that
    // runs for another reason). Each forced rule emits exactly one verdict and its bits clear.
    r.hold_sink.store(false, std::memory_order_release);
    REQUIRE(yuzu::test::spin_until([&] { return rt.outbox_size() == 0; }, 15s));
    auto* sched = r.engine->convergence_scheduler_for_test();
    REQUIRE(sched != nullptr);
    sched->sweep_lane(yuzu::agent::SparkType::File);
    REQUIRE(yuzu::test::spin_until([&] { return rt.outbox_size() == 0; }, 15s));
    CHECK(r.settle());
    out.a_verdicts_after = compliance_5718(r, "ab0").size();
    out.b_verdicts_after = compliance_5718(r, "ab1").size();
    const auto a = rt.force_verdict_state_for_test("ab0");
    const auto b = rt.force_verdict_state_for_test("ab1");
    out.bits_clear_after_space = a && b && !a->forced && !a->deferred && !b->forced && !b->deferred;
    return out;
}

} // namespace

// S6. The outbox is full across all three pushes. The rule gets ONE priority-lane attempt per
// request (A2's one-attempt rule), so evaluations per forced key are bounded by the push count,
// never one per 5 s sweep; the bits are kept; and once space exists, one lane pass emits exactly one
// verdict per rule. The control runs the same schedule without the flag: no bit, no rejection.
TEST_CASE("#5718 S6: with the outbox full across three flagged pushes the forced rules are read at "
          "most once per push, keep their bits and emit once after space is made",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool full_sync = GENERATE(true, false);
    CAPTURE(full_sync);
    const S6Result f = run_s6_5718(/*flagged=*/true, full_sync);
    const S6Result c = run_s6_5718(/*flagged=*/false, full_sync);
    CHECK(f.drops_delta == 6); // 2 forced keys x 3 requests, one rejected attempt each
    CHECK(f.bits_kept_after_pushes);
    CHECK(f.a_verdicts_while_full == 1); // nothing leaves while the outbox is full
    CHECK(f.b_verdicts_while_full == 1);
    CHECK(f.a_verdicts_after == 2); // one verdict per rule after space, not one per push
    CHECK(f.b_verdicts_after == 2);
    CHECK(f.bits_clear_after_space);
    CHECK(c.drops_delta == 0); // the control sets no bit and reads nothing
    CHECK(c.a_verdicts_after == 1);
    CHECK(c.b_verdicts_after == 1);
}

// S7. A flagged push arriving while the previous forced pass may still be in flight. The overlap
// cannot be forced deterministically at engine level (the read gate is a runtime seam; A2 case 9
// owns the deterministic overlap), so three back-to-back dispatches with no settle between are
// used. Whatever the interleaving, a rule gets between one and three fresh verdicts (a bit set
// while its pass is in flight coalesces), never zero, and nothing is rebuilt. The control runs the
// same unsettled schedule without the flag: exactly the initial verdict, still no rebuild.
TEST_CASE("#5718 S7: flagged pushes in quick succession coalesce to a bounded number of verdicts "
          "per rule, never zero and never a rebuild",
          "[spark][guardian][reconcile][4415prA][5718]") {
    const bool full_sync = GENERATE(true, false);
    const bool flagged = GENERATE(true, false);
    CAPTURE(full_sync, flagged);
    constexpr int R = 3;
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, R);
    bring_up_5718(r, f);
    auto probe = install_attach_probe(r);
    std::vector<OutboxEntry> before;
    for (const auto& id : f.ids)
        before.push_back(compliance_5718(r, id).back());

    for (int k = 0; k < 3; ++k)
        r.dispatch(fleet_push_5718(f, full_sync, flagged));
    if (flagged)
        for (const auto& id : f.ids)
            REQUIRE(wait_compliance_count_5718(r, id, 2)); // never zero
    REQUIRE(yuzu::test::spin_until(
        [&] { return r.rt().keys_with_forced_verdict().empty(); }, 15s)); // every bit consumed
    CHECK(r.settle());

    for (std::size_t i = 0; i < f.ids.size(); ++i) {
        CAPTURE(f.ids[i]);
        const auto es = compliance_5718(r, f.ids[i]);
        if (flagged) {
            CHECK(es.size() >= 2);
            CHECK(es.size() <= 4);
            check_fresh_verdict_5718(before[i], es.back());
        } else {
            CHECK(es.size() == 1);
        }
        CHECK(probe->count(f.ids[i]) == 3);
        check_untouched(*r.fm, f.ids[i], f.keys[i]); // never a rebuild
        CHECK(r.lifecycle(f.ids[i], "disarmed") == 0);
        if (const auto st = r.rt().force_verdict_state_for_test(f.ids[i])) {
            CHECK_FALSE(st->forced);
            CHECK_FALSE(st->deferred);
        }
    }
    CHECK(r.fm->total_watch() == R);
    CHECK(r.fm->total_unwatch() == 0);
}

// #5718 C1 (g8-q-F5). A flagged push races the heartbeat sweep and stop(). One thread sends
// flagged pushes (alternating full and delta, every one with emit_verdicts set) as fast as the
// engine accepts them, one thread runs the maintenance sweep (journal_maintenance_tick, which the
// heartbeat drives) and polls the placement counters, and the case thread calls stop() in the
// middle. What this pins is what must hold under ANY interleaving, never a timing or a verdict
// count: no deadlock and no crash (the two waits below are bounded; a worker that deadlocked
// would instead show as a ctest timeout), a rule is never armed on both backends at once, a push
// accepted before stop() is logged as a census resync request exactly once, stop() is sticky (a
// push after it is refused and changes nothing), and the engine never holds more Spark arms than
// rules nor any legacy guard. stop() does not empty the runtime's rule table (it only refuses
// new work), so the case does not expect a zero count. The worker-thread mutex guard
// (YUZU_WORKER_MUTEX_GUARD, on in debug and sanitizer builds) aborts the process if a joined or
// detached worker takes mtx_, so a TSan or debug run of this case also covers that role.
// Catch2 assertions stay on the case thread: the worker threads only count. A scope guard joins
// both workers on any exit from the case, so an exception cannot destroy a joinable thread.
TEST_CASE("#5718 C1: flagged pushes racing the maintenance sweep and stop() never arm a rule on "
          "both backends, log each accepted push once and refuse every push after stop()",
          "[spark][guardian][reconcile][4415prA][5718][concurrency]") {
    constexpr int R = 3;
    Rig r;
    open_5718(r);
    require_spark_5718(r);
    const auto f = make_fleet_5718(r, R);
    bring_up_5718(r, f);
    REQUIRE(r.engine->census_resync_line_count_for_test() == 0); // the bring-up was unflagged

    const std::string full = fleet_push_5718(f, /*full_sync=*/true, /*emit_verdicts=*/true);
    const std::string delta = fleet_push_5718(f, /*full_sync=*/false, /*emit_verdicts=*/true);

    std::atomic<bool> quit{false};
    std::atomic<bool> stopped{false};         // set by the case thread right AFTER stop() returns
    std::atomic<std::uint64_t> attempts{0};   // pushes the sender finished (any outcome)
    std::atomic<std::uint64_t> accepted{0};   // exit_code == 0
    std::atomic<std::uint64_t> refused_after_stop{0};
    std::atomic<std::uint64_t> accepted_after_stop{0};
    std::atomic<std::uint64_t> ticks{0};
    std::atomic<std::uint64_t> double_armed{0}; // legacy guards seen while Spark owns every rule
    std::atomic<std::uint64_t> over_armed{0};   // more Spark arms than rules

    // Declared before the workers start and joining them on every exit path: an exception between
    // here and the explicit joins below (a failed allocation in spin_until, or in the second
    // thread's construction while the first is running) must not destroy a joinable std::thread.
    std::thread sender;
    std::thread sweeper;
    const yuzu::test::ScopeExit join_workers([&] {
        quit.store(true, std::memory_order_release);
        if (sender.joinable())
            sender.join();
        if (sweeper.joinable())
            sweeper.join();
    });

    sender = std::thread([&] {
        // Unbounded: quit is always set (explicitly below, or by the scope guard on unwind).
        for (std::uint64_t i = 0; !quit.load(std::memory_order_acquire); ++i) {
            // Read BEFORE the push: if stop() had already returned, this push cannot be accepted.
            const bool was_stopped = stopped.load(std::memory_order_acquire);
            const auto dr = yuzu::agent::guardian_dispatch_push_bytes_for_test(
                *r.engine, (i % 2 == 0) ? full : delta);
            if (dr.exit_code == 0) {
                accepted.fetch_add(1, std::memory_order_relaxed);
                if (was_stopped)
                    accepted_after_stop.fetch_add(1, std::memory_order_relaxed);
            } else if (was_stopped) {
                refused_after_stop.fetch_add(1, std::memory_order_relaxed);
            }
            attempts.fetch_add(1, std::memory_order_release);
        }
    });
    sweeper = std::thread([&] {
        while (!quit.load(std::memory_order_acquire)) {
            r.engine->journal_maintenance_tick();
            if (r.engine->armed_guard_count() != 0) // prefer_spark: every rule is Spark-armed
                double_armed.fetch_add(1, std::memory_order_relaxed);
            if (r.engine->spark_armed_rule_count() > static_cast<std::size_t>(R))
                over_armed.fetch_add(1, std::memory_order_relaxed);
            ticks.fetch_add(1, std::memory_order_release);
            std::this_thread::yield(); // a tight lock-and-unlock loop must not starve the sender
        }
    });

    // Let both threads overlap for a bounded number of events, then stop in the middle.
    const bool overlapped = yuzu::test::spin_until(
        [&] { return attempts.load(std::memory_order_acquire) >= 8 &&
                     ticks.load(std::memory_order_acquire) >= 8; },
        30s);
    r.engine->stop();
    stopped.store(true, std::memory_order_release);
    // Keep the race going until the sender has been refused a few times after stop().
    const bool refused_seen = yuzu::test::spin_until(
        [&] { return refused_after_stop.load(std::memory_order_acquire) >= 3; }, 30s);
    quit.store(true, std::memory_order_release);
    sender.join();
    sweeper.join();

    REQUIRE(overlapped);
    CHECK(refused_seen);
    CHECK(double_armed.load() == 0);
    CHECK(over_armed.load() == 0);
    CHECK(accepted_after_stop.load() == 0); // stop() is sticky
    CHECK(refused_after_stop.load() >= 3);
    CHECK(accepted.load() >= 1);
    // One census line per accepted flagged push: none lost to the race, none doubled.
    CHECK(r.engine->census_resync_line_count_for_test() == accepted.load());
    CHECK(r.engine->last_census_resync_line_for_test().rfind(
              "Guardian: census resync requested (marked=", 0) == 0);
    // The engine ends with no legacy guard and no more Spark arms than rules.
    const auto armed_at_join = r.engine->spark_armed_rule_count();
    CHECK(armed_at_join <= static_cast<std::size_t>(R));
    CHECK(r.engine->armed_guard_count() == 0);
    // A push after the join is still refused (sticky) and changes neither the arms nor the log.
    const auto lines_at_join = r.engine->census_resync_line_count_for_test();
    const auto late = yuzu::agent::guardian_dispatch_push_bytes_for_test(*r.engine, full);
    CHECK(late.exit_code != 0);
    CHECK(r.engine->spark_armed_rule_count() == armed_at_join);
    CHECK(r.engine->census_resync_line_count_for_test() == lines_at_join);
}

// =============================================================================================
// #5676 layer B: a rule whose subscription was lost is re-armed by the next push and emits its
// first compliant (or drift) verdict again. The runtime half is `[5676a]` in
// test_guardian_spark_runtime.cpp; this is the same recovery through the real GuardianEngine, the
// production boot order, the arm acknowledgement ledger and the convergence scheduler.
//
// The Lost producer is the raw-sibling trick the #2818 case in
// test_guardian_engine_spark_reconcile.cpp uses: a raw consumer arms the SAME File key through
// the SparkEngine while the File mechanism's first watch() is parked, Guardian's attach joins the
// in-flight key, and the late refusal when the park is released fails the whole key, so every
// subscriber (Guardian's rule included) is notified Lost.
//
// The operator census resync push (the third re-arm trigger) is covered by the last case of this
// group, `[5676census]`, as a recovery that arrives; the other cases use an ordinary push.
//
// What this does NOT show: restart recovery (the boot re-arm walk), that a census push is ISSUED
// after a local Lost (the server gate does not push after one), the server side of the census, or
// any real File mechanism.
// =============================================================================================
namespace {

std::vector<OutboxEntry> sent_snapshot(Rig& r) {
    std::lock_guard<std::mutex> lk{r.sent_mu};
    return r.sent;
}

/// The raw sibling that parks the File key's first watch(), as ONE owning object so nothing the
/// armer thread touches is a local of a helper frame. The result slot is declared BEFORE the
/// thread, and the destructor releases the hang and joins before any member dies, so an early
/// exit from a REQUIRE (stack unwinding) can never leave the armer writing a dead slot. (A
/// helper that captured a local slot by reference was a stack-use-after-return under ASan and a
/// data race under TSan on exactly that path.) The Rig must be declared before this object.
struct HungSibling {
    Rig& r;
    std::expected<SparkEngine::SubscriptionId, std::string> slot{
        std::unexpected(std::string{"armer did not run"})};
    std::thread armer;

    explicit HungSibling(Rig& rig) : r(rig) {}
    HungSibling(const HungSibling&) = delete;
    HungSibling& operator=(const HungSibling&) = delete;
    ~HungSibling() { release_and_join(); }

    /// Lets the parked watch() return (the late refusal) and joins the armer. Idempotent.
    void release_and_join() {
        if (r.fm)
            r.fm->release_hang();
        if (armer.joinable())
            armer.join();
    }
};

/// Parks the File key's first watch() behind a raw sibling arm and waits until it is parked.
void start_hung_sibling(Rig& r, HungSibling& hs, const fs::path& path) {
    auto raw = r.spark->register_consumer("g3pr2-raw-sibling", [](const yuzu::agent::SparkEvent&) {});
    REQUIRE(raw.has_value());
    r.fm->hang_next_watch();
    r.fm->set_late_refuse();
    hs.armer = std::thread([&hs, p = path.string(), id = *raw] {
        hs.slot = hs.r.spark->arm(id, SparkSpec{SparkType::File, FileSparkParams{p}});
    });
    REQUIRE(r.fm->wait_entered_hang(30s)); // event-driven (returns the moment the arm is parked)
}

/// What the Lost leaves behind that the recovery assertions compare against.
struct LostRule {
    OutboxEntry pre_lost{};       ///< the rule's compliant entry from before the Lost
    std::size_t pre_count{0};     ///< compliant entries for the rule before the Lost
    OutboxEntry errored{};        ///< the `errored` lifecycle entry the Lost produced
    std::size_t errored_idx{0};   ///< its index in `Rig::sent`
};

/// Brings `rid` (a file-exists rule on `path`) up while the sibling holds the File key's watch
/// parked, then releases the park so the late refusal loses the key. Every wait is asserted.
/// Returns once the rule is erased (`spark_armed_rule_count() == 0`) and the sink is quiet.
///
/// CURRENT-BEHAVIOUR PIN: the preconditions below (the rule stays erased, one unwatch, and the
/// second watch only after the operator push) encode today's "no self-heal after a local Lost"
/// behaviour, which `docs/spark-flip-gate.md` records as a deliberate deferral. A future design
/// that re-arms the rule on its own is expected to fail them here, not at a recovery assertion;
/// revise these tests with that design instead of treating the failure as a regression.
LostRule drive_rule_to_lost(Rig& r, HungSibling& hs, const fs::path& path, const std::string& rid) {
    start_hung_sibling(r, hs, path);
    r.dispatch(push_bytes({file_rule(rid, path)}, kGen));
    REQUIRE(r.wait_armed(1));
    REQUIRE(r.wait_generation(kGen));
    REQUIRE(r.wait_compliant({rid}));
    REQUIRE(r.settle());

    LostRule lost;
    lost.pre_count = r.compliant_events(rid);
    REQUIRE(lost.pre_count >= 1); // recorded, never a literal
    bool found_pre = false;
    for (const auto& e : sent_snapshot(r))
        if (e.domain == OutboxDomain::Compliance && e.rule_id == rid && e.drift.compliant) {
            lost.pre_lost = e;
            found_pre = true;
        }
    REQUIRE(found_pre);
    REQUIRE(r.fm->watch_calls(file_key(path)) == 1);

    hs.release_and_join();
    CHECK_FALSE(hs.slot.has_value()); // the sibling's own arm was the one refused
    REQUIRE(yuzu::test::spin_until([&] { return r.lifecycle(rid, "errored") >= 1; }, 10s));
    // The discriminator for "the rule was really erased, not just reported errored". Without it
    // a Lost that only reports `errored` (the rule left in `rules_`) is not caught by anything
    // below: with the guard removed, a measured run showed the full_sync push (the scoped
    // detach_rules_except(push_ids), #4415, #5719) still rebuilding the un-erased rule (the log
    // line reads "full_sync rebuilt 1 rule(s)" with first_attach=1 and every dead/faulted key
    // counter 0), so `wait_armed(1)` passes at once and every recovery assertion still holds (the
    // difference is only an extra lifecycle `disarmed` entry). Which arm decides that rebuild was
    // not traced. Among the four #5676 layer B cases, mutant RB-1 is killed only here.
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 0; }, 10s));
    REQUIRE(r.settle());
    REQUIRE(r.fm->unwatch_calls(file_key(path)) == 1);

    {
        std::lock_guard<std::mutex> lk{r.sent_mu};
        bool found_errored = false;
        for (std::size_t i = 0; i < r.sent.size(); ++i) {
            const auto& e = r.sent[i];
            if (e.domain == OutboxDomain::Lifecycle && e.rule_id == rid && e.lifecycle_kind == "errored") {
                lost.errored = e;
                lost.errored_idx = i;
                found_errored = true;
            }
        }
        REQUIRE(found_errored);
    }
    return lost;
}

/// The entries for `rid` newer than the errored entry (selected by `seq`, never by position).
struct Recovery {
    std::vector<OutboxEntry> compliance; ///< compliance-lane entries after the errored entry
    std::vector<OutboxEntry> armed;      ///< lifecycle `armed` entries after the errored entry
    std::size_t all_compliant{0};        ///< every compliant entry for the rule, old and new
};
/// Counts, from now on, the invocations of the runtime's pending-initial waker (the one the
/// convergence scheduler installs, which the commit of a rebuilt rule fires so the scheduler reads
/// the new rule's pending initial evaluation promptly). The counter wraps the installed waker and
/// delegates to it, so the scheduler still gets woken. The count is shared state held by the
/// wrapper too, so it stays valid if the runtime outlives this scope. A recovery that does NOT
/// fire the waker is still found by the scheduler's own 5 s priority poll, so a compliant edge
/// arriving says nothing about the waker: only this count does (mutant RB-4w, #5676).
std::shared_ptr<std::atomic<int>> count_pending_initial_wakes(Rig& r) {
    auto* rt = r.engine->spark_runtime_for_test();
    REQUIRE(rt != nullptr);
    auto wakes = std::make_shared<std::atomic<int>>(0);
    rt->set_pending_initial_waker([old = rt->pending_initial_waker_for_test(), wakes] {
        wakes->fetch_add(1, std::memory_order_relaxed);
        if (old)
            old();
    });
    return wakes;
}

Recovery recovery_since(Rig& r, const std::string& rid, const LostRule& lost) {
    Recovery out;
    for (const auto& e : sent_snapshot(r)) {
        if (e.rule_id != rid)
            continue;
        if (e.domain == OutboxDomain::Compliance && e.drift.compliant)
            ++out.all_compliant;
        if (e.seq <= lost.errored.seq)
            continue;
        if (e.domain == OutboxDomain::Compliance)
            out.compliance.push_back(e);
        if (e.domain == OutboxDomain::Lifecycle && e.lifecycle_kind == "armed")
            out.armed.push_back(e);
    }
    return out;
}

/// The sink-order index of `event_id` in `Rig::sent`, or `sent.size()` when absent.
std::size_t sent_index_of(Rig& r, const std::string& event_id) {
    std::lock_guard<std::mutex> lk{r.sent_mu};
    for (std::size_t i = 0; i < r.sent.size(); ++i)
        if (r.sent[i].event_id == event_id)
            return i;
    return r.sent.size();
}

/// What a re-armed rule must show regardless of the verdict: the re-attach reached the
/// mechanism (a second watch on the key, after the one unwatch that preceded the re-arm) and the
/// re-arm `armed` entry sits between the errored entry and the new verdict in `seq`.
void check_rearm_ordering(Rig& r, const fs::path& path, const LostRule& lost, const Recovery& rec,
                          const OutboxEntry& verdict) {
    // Exactly one re-arm `armed` entry: each case below re-arms the rule once (one second watch,
    // asserted below), so a second `armed` would mean a duplicate attach, not a legal variant.
    REQUIRE(rec.armed.size() == 1);
    CHECK(rec.armed.front().seq > lost.errored.seq);
    CHECK(rec.armed.front().seq < verdict.seq);
    CHECK(verdict.seq > lost.errored.seq);
    // The assertion that the re-arm reached the mechanism and was not skipped: the hung first
    // watch and the re-arm are the two; exactly one unwatch occurred before the re-arm, and its
    // source is not asserted here.
    CHECK(r.fm->watch_calls(file_key(path)) == 2);
    CHECK(r.fm->unwatch_calls(file_key(path)) == 1);
    // Sink arrival order. errored < armed holds by this case's own serialisation (the errored
    // entry was recorded and the sink settled before the push), so it is NOT hold evidence on
    // its own. armed < verdict is the cross-lane delivery-order evidence for the recovery pair:
    // the re-arm `armed` lifecycle entry and the verdict travel on different lanes, and only the
    // cross-lane hold keeps the sink order equal to the seq order. (It is still not a proof of
    // the hold's bound: it shows the order in these runs, not why.)
    const auto errored_at = sent_index_of(r, lost.errored.event_id);
    const auto armed_at = sent_index_of(r, rec.armed.front().event_id);
    const auto verdict_at = sent_index_of(r, verdict.event_id);
    CHECK(errored_at < armed_at);
    CHECK(armed_at < verdict_at);
}

} // namespace

TEST_CASE("#5676 layer B: a lost rule re-armed by the next push emits its first compliant edge again",
          "[spark][guardian][reconcile][5676][5676b]") {
    // Run at an increased policy generation and at the SAME generation, each in a fresh fixture.
    // The same-generation push is accepted only because the arm acknowledgement ledger is drained
    // (decide_retry answers Reapply for "nothing pending and no outstanding wedge"); the pending
    // receipt case below shows the same bytes Suppressed while the ledger is not.
    const bool same_generation = GENERATE(false, true);
    CAPTURE(same_generation);
    const std::uint64_t push_generation = same_generation ? kGen : kGen + 1;

    Rig r;
    r.open();
    const auto path = r.make_file("g3pr2_5676b");
    HungSibling hs{r};
    // One id per generator branch: the mutation evidence
    // (governance.d/5766-g3-pr2-send-lane-and-recovery.7ac9Pt.mutants.md) keys process-global
    // "second attach of this id" mutants on the `g3pr2-` prefix, and both branches run in one process.
    const std::string rid = same_generation ? "g3pr2-5676b-same" : "g3pr2-5676b-gen";
    const auto lost = drive_rule_to_lost(r, hs, path, rid);

    if (same_generation) {
        // The drained-ledger precondition is asserted, never assumed.
        r.engine->journal_maintenance_tick();
        REQUIRE(r.engine->ack_pending_count_for_test() == 0);
        REQUIRE(r.engine->ack_failed_receipt_count_for_test() == 0);
    }
    const auto wakes = count_pending_initial_wakes(r);
    r.dispatch(push_bytes({file_rule(rid, path)}, push_generation));
    REQUIRE(r.wait_armed(1));
    REQUIRE(r.wait_generation(push_generation));
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events(rid) == lost.pre_count + 1; }, 20s));
    REQUIRE(r.settle());
    // The rebuild fired the pending-initial waker (the commit calls it after releasing its lock).
    // The edge above would also arrive without it, found by the 5 s priority poll.
    CHECK(yuzu::test::spin_until([&] { return wakes->load() >= 1; }));

    const auto rec = recovery_since(r, rid, lost);
    // Exactly one new edge in the OBSERVED completed recovery: settle() is a stable-signature
    // poll, not quiescence, so a much later duplicate is not excluded by this.
    REQUIRE(rec.all_compliant == lost.pre_count + 1);
    REQUIRE(rec.compliance.size() == 1);
    const auto& edge = rec.compliance.front();
    CHECK(edge.drift.compliant);
    // `generation` is the runtime's incarnation token for the attach, not the server policy
    // generation (which is asserted through wait_generation above): a changed token is the
    // proof the rule was rebuilt.
    CHECK(edge.generation != lost.pre_lost.generation);
    check_rearm_ordering(r, path, lost, rec, edge);
}

TEST_CASE("#5676 layer B: a lost rule whose file is gone re-arms and reports drift, not a compliant edge",
          "[spark][guardian][reconcile][5676][5676bdrift]") {
    Rig r;
    r.open();
    const auto path = r.make_file("g3pr2_5676bdrift");
    HungSibling hs{r};
    const std::string rid = "g3pr2-5676bdrift";
    const auto lost = drive_rule_to_lost(r, hs, path, rid);

    std::error_code ec;
    REQUIRE(fs::remove(path, ec));
    REQUIRE_FALSE(ec);
    REQUIRE_FALSE(fs::exists(path));
    const auto wakes = count_pending_initial_wakes(r);
    r.dispatch(push_bytes({file_rule(rid, path)}, kGen + 1));
    REQUIRE(r.wait_armed(1));
    REQUIRE(r.wait_generation(kGen + 1));
    CHECK(yuzu::test::spin_until([&] { return wakes->load() >= 1; })); // see [5676b]
    // A drift verdict is not gated on the rule's previous compliance, so this case is expected
    // to survive a mutant that only stales the evaluation state (RB-3); it is here for the
    // non-compliant payload and for the re-arm ordering.
    REQUIRE(yuzu::test::spin_until(
        [&] {
            const auto rec = recovery_since(r, rid, lost);
            return std::any_of(rec.compliance.begin(), rec.compliance.end(),
                               [](const OutboxEntry& e) { return !e.drift.compliant; });
        },
        20s));
    REQUIRE(r.settle());

    const auto rec = recovery_since(r, rid, lost);
    REQUIRE(rec.compliance.size() == 1);
    const auto& drift = rec.compliance.front();
    CHECK_FALSE(drift.drift.compliant);
    CHECK(drift.drift.rule_id == rid);
    CHECK(drift.drift.guard_type == "file");
    CHECK(drift.drift.detected_value != drift.drift.expected_value);
    CHECK(drift.generation != lost.pre_lost.generation);
    // No compliant edge: the file is gone, so the compliant count stays at the pre-Lost value.
    CHECK(rec.all_compliant == lost.pre_count);
    check_rearm_ordering(r, path, lost, rec, drift);
}

TEST_CASE("#5676 layer B: an identical same-generation push is Suppressed while a receipt is pending, "
          "then recovers once the ledger drains",
          "[spark][guardian][reconcile][5676][5676bsuppress]") {
    // CURRENT-BEHAVIOUR PIN (see drive_rule_to_lost): this case pins the decide_retry Suppress
    // for an identical push while a receipt is pending, as it behaves today; a design that
    // bypasses Suppress for an errored rule would change it on purpose.
    // The same-generation recovery in the first case is conditional on a drained ledger. Here a
    // Service sibling in the same push keeps its arm parked, so its receipt stays Pending, and
    // the identical push after the file key's Lost is Suppressed: nothing rebuilds. Releasing the
    // Service hang drains the ledger and the same bytes then recover the rule.
    Rig r;
    r.open();
    const auto path = r.make_file("g3pr2_5676bsuppress");
    HungSibling hs{r};
    const std::string rid = "g3pr2-5676bsuppress";
    start_hung_sibling(r, hs, path);
    r.sm->hang_next_watch(); // the Service arm stays parked: its receipt stays Pending

    const std::string bytes =
        push_bytes({file_rule(rid, path), service_rule("g3pr2-5676bsuppress-svc", "g3pr2-svc")}, kGen);
    r.dispatch(bytes);
    REQUIRE(r.sm->wait_entered_hang(10s));
    REQUIRE(r.wait_compliant({rid}));
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() >= 1; }, 10s));
    REQUIRE(r.settle());
    const auto pre_count = r.compliant_events(rid);
    REQUIRE(pre_count >= 1);
    r.engine->journal_maintenance_tick();
    REQUIRE(r.engine->ack_pending_count_for_test() >= 1); // the ledger is NOT drained

    hs.release_and_join(); // the file key is lost
    CHECK_FALSE(hs.slot.has_value());
    REQUIRE(yuzu::test::spin_until([&] { return r.lifecycle(rid, "errored") >= 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return r.fm->unwatch_calls(file_key(path)) >= 1; }, 10s));
    REQUIRE(r.settle());
    const int watch_before = r.fm->watch_calls(file_key(path));

    // Identical bytes, same generation, pending receipt: Suppressed. The window is a bounded
    // negative poll. It watches the watch count, which a rebuild moves only once the scheduler's
    // priority poll (5 s) or the pending-initial waker has evaluated the new rule: a rebuild driven
    // by the poll alone would land after this 3 s window and be missed. The waker count below sees
    // the commit itself, which is synchronous with the dispatch, so a rebuild cannot hide from it.
    const auto wakes = count_pending_initial_wakes(r);
    r.dispatch(bytes);
    REQUIRE(r.settle());
    CHECK_FALSE(yuzu::test::spin_until([&] { return r.fm->watch_calls(file_key(path)) > watch_before; }, 3s));
    CHECK(r.compliant_events(rid) == pre_count);
    CHECK(wakes->load() == 0); // Suppressed: no rule was committed, so nothing was woken

    // The ledger drains once the Service arm is let go, and the SAME bytes now recover the rule.
    r.sm->release_hang();
    REQUIRE(yuzu::test::spin_until(
        [&] {
            r.engine->journal_maintenance_tick();
            return r.engine->ack_pending_count_for_test() == 0;
        },
        15s));
    REQUIRE(r.settle());
    // Still NOT recovered before the third dispatch: the drain alone rebuilds nothing (no second
    // watch on the file key, no new compliant edge). Without this, the two checks after the third
    // dispatch could be satisfied by a self-heal on drain and the push would prove nothing. Like
    // the Suppress poll above, this is a point-in-time read after settle(), not a bounded
    // negative poll.
    CHECK(r.fm->watch_calls(file_key(path)) == watch_before);
    CHECK(r.compliant_events(rid) == pre_count);
    CHECK(r.engine->ack_pending_count_for_test() == 0);
    // A fresh counter: releasing the Service hang committed the sibling's arm, which fired the
    // waker for the sibling, so the first counter no longer isolates the file rule's rebuild.
    const auto rebuild_wakes = count_pending_initial_wakes(r);
    r.dispatch(bytes);
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events(rid) == pre_count + 1; }, 20s));
    REQUIRE(r.settle());
    CHECK(r.fm->watch_calls(file_key(path)) == 2);
    CHECK(yuzu::test::spin_until([&] { return rebuild_wakes->load() >= 1; })); // the rebuild woke the scheduler
}

TEST_CASE("#5676 layer B: a lost rule recovered by an operator census resync push emits its first "
          "compliant edge again",
          "[spark][guardian][reconcile][5676][5676census]") {
    // The third #5676 re-arm trigger (#8955, #5718): the operator census resync push, a full_sync
    // carrying emit_verdicts. The Lost left the rule ERASED (drive_rule_to_lost asserts
    // `spark_armed_rule_count() == 0`), so the flagged push's reconcile attaches it afresh: this
    // is a first attach, not an Armed skip, so no verdict is "marked" (the census line says
    // marked=0) and the verdict it emits is the rebuilt rule's own first evaluation, the same edge
    // the unflagged recovery in `[5676b]` produces. What the flag adds is that the push is never
    // Suppressed (the decide_retry bypass); this case does NOT pin that bypass (the ledger is
    // drained here, so an unflagged identical push also recovers; `[5676censusbypass]` pins it with
    // a pending receipt, and `[5676censusarmed]` pins the marked=1 Armed-skip path), it uses the
    // SAME generation.
    //
    // What this does NOT prove: that a census push is ISSUED after a local Lost. The server gate
    // does not push after a Lost, so recovery by this trigger needs an operator to ask for it;
    // this pins what happens when one arrives, not that one does.
    Rig r;
    r.open();
    const auto path = r.make_file("g3pr2_5676census");
    HungSibling hs{r};
    const std::string rid = "g3pr2-5676census";
    const auto lost = drive_rule_to_lost(r, hs, path, rid);

    const auto resync_lines_before = r.engine->census_resync_line_count_for_test();
    const auto wakes = count_pending_initial_wakes(r);
    r.dispatch(push_bytes({file_rule(rid, path)}, kGen, /*full_sync=*/true, /*emit_verdicts=*/true));
    REQUIRE(r.wait_armed(1));
    REQUIRE(r.wait_generation(kGen));
    CHECK(yuzu::test::spin_until([&] { return wakes->load() >= 1; })); // see [5676b]
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events(rid) == lost.pre_count + 1; }, 20s));
    REQUIRE(r.settle());

    // The flagged push really went through the flagged path, and marked nothing (a rebuilt rule).
    CHECK(r.engine->census_resync_line_count_for_test() == resync_lines_before + 1);
    CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(0, true, "spark"));

    const auto rec = recovery_since(r, rid, lost);
    // Exactly one new edge in the OBSERVED completed recovery (settle() is a stable-signature
    // poll, not quiescence), and it is NEW: neither the pre-Lost entry nor a re-send of it.
    REQUIRE(rec.all_compliant == lost.pre_count + 1);
    REQUIRE(rec.compliance.size() == 1);
    const auto& edge = rec.compliance.front();
    CHECK(edge.drift.compliant);
    CHECK(edge.event_id != lost.pre_lost.event_id);
    CHECK(edge.seq > lost.pre_lost.seq);
    CHECK(edge.generation != lost.pre_lost.generation);
    // errored < armed < verdict by seq and by sink arrival order, and a second watch on the key.
    check_rearm_ordering(r, path, lost, rec, edge);
}

TEST_CASE("#5676 layer B: a census resync push is never Suppressed, so it recovers a lost rule while "
          "a receipt is pending",
          "[spark][guardian][reconcile][5676][5676census][5676censusbypass]") {
    // The Suppress bypass of a flagged push (`!push.emit_verdicts()` in apply_rules). `[5676census]`
    // runs with a drained ledger, where an unflagged identical push also recovers, so it cannot
    // tell the bypass from its absence. Here a Service sibling keeps one receipt Pending (as in
    // `[5676bsuppress]`), so the same bytes UNFLAGGED are Suppressed (the control below), and the
    // FLAGGED push must still rebuild the lost file rule. Removing the bypass leaves the flagged
    // push Suppressed and this case red.
    Rig r;
    r.open();
    const auto path = r.make_file("g3pr2_5676censusbypass");
    HungSibling hs{r};
    const std::string rid = "g3pr2-5676censusbypass";
    start_hung_sibling(r, hs, path);
    r.sm->hang_next_watch(); // the Service arm stays parked: its receipt stays Pending
    const auto rules = std::vector<gpb::GuaranteedStateRule>{
        file_rule(rid, path), service_rule("g3pr2-5676censusbypass-svc", "g3pr2-svc")};
    const std::string bytes = push_bytes(rules, kGen);
    r.dispatch(bytes);
    REQUIRE(r.sm->wait_entered_hang(10s));
    REQUIRE(r.wait_compliant({rid}));
    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() >= 1; }, 10s));
    REQUIRE(r.settle());
    const auto pre_count = r.compliant_events(rid);
    REQUIRE(pre_count >= 1);
    r.engine->journal_maintenance_tick();
    REQUIRE(r.engine->ack_pending_count_for_test() >= 1); // the ledger is NOT drained

    hs.release_and_join(); // the file key is lost
    CHECK_FALSE(hs.slot.has_value());
    REQUIRE(yuzu::test::spin_until([&] { return r.lifecycle(rid, "errored") >= 1; }, 10s));
    REQUIRE(yuzu::test::spin_until([&] { return r.fm->unwatch_calls(file_key(path)) >= 1; }, 10s));
    REQUIRE(r.settle());
    const int watch_before = r.fm->watch_calls(file_key(path));

    // Control: the identical UNFLAGGED push is Suppressed, nothing is rebuilt.
    r.dispatch(bytes);
    REQUIRE(r.settle());
    CHECK_FALSE(yuzu::test::spin_until([&] { return r.fm->watch_calls(file_key(path)) > watch_before; }, 3s));
    REQUIRE(r.fm->watch_calls(file_key(path)) == watch_before);
    REQUIRE(r.engine->ack_pending_count_for_test() >= 1); // still pending: the bypass is what differs

    // The same bytes, flagged: the content id is unchanged (the flag is not hashed), so only the
    // bypass lets it past decide_retry's Suppress.
    const auto lines_before = r.engine->census_resync_line_count_for_test();
    r.dispatch(push_bytes(rules, kGen, /*full_sync=*/true, /*emit_verdicts=*/true));
    REQUIRE(yuzu::test::spin_until([&] { return r.fm->watch_calls(file_key(path)) > watch_before; }, 20s));
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events(rid) == pre_count + 1; }, 20s));
    CHECK(r.engine->census_resync_line_count_for_test() == lines_before + 1);

    // Let the Service arm go so the fixture can tear down.
    r.sm->release_hang();
    REQUIRE(r.settle());
}

TEST_CASE("#5676 layer B: a second census resync push finds the recovered rule Armed and marks it for "
          "a verdict",
          "[spark][guardian][reconcile][5676][5676census][5676censusarmed]") {
    // After `[5676census]`'s recovery the rule is healthy and unchanged, so a further flagged push
    // is an ARMED SKIP: the attach asks the runtime to mark the rule (VerdictResync::Yes), the census
    // line says marked=1 and the rule emits one new compliant verdict. That is the only place the
    // flag passed to the runtime matters on the Layer B path; the first flagged push in
    // `[5676census]` is a first attach and marks nothing. A mutant forcing VerdictResync::No at the
    // engine's attach reads marked=0 here and emits no verdict.
    Rig r;
    r.open();
    const auto path = r.make_file("g3pr2_5676censusarmed");
    HungSibling hs{r};
    const std::string rid = "g3pr2-5676censusarmed";
    const auto lost = drive_rule_to_lost(r, hs, path, rid);

    const auto flagged = push_bytes({file_rule(rid, path)}, kGen, /*full_sync=*/true, /*emit_verdicts=*/true);
    r.dispatch(flagged); // the first census push: a rebuild, marked=0 (see [5676census])
    REQUIRE(r.wait_armed(1));
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events(rid) == lost.pre_count + 1; }, 20s));
    REQUIRE(r.settle());
    const auto recovered_count = r.compliant_events(rid);
    const auto lines_before = r.engine->census_resync_line_count_for_test();

    r.dispatch(flagged); // the second: the rule is Armed and unchanged, so it is skipped and marked
    REQUIRE(yuzu::test::spin_until(
        [&] { return r.engine->census_resync_line_count_for_test() == lines_before + 1; }, 20s));
    CHECK(r.engine->last_census_resync_line_for_test() == resync_line_5718(1, true, "spark"));
    REQUIRE(yuzu::test::spin_until([&] { return r.compliant_events(rid) == recovered_count + 1; }, 20s));
    REQUIRE(r.settle());
    CHECK(r.fm->watch_calls(file_key(path)) == 2); // not rebuilt a second time
}
