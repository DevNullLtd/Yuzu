// test_guardian_outbox_drain_worker.cpp - the live-drain worker (ADR-0021 rung
// 7, F6). Drives it against a real GuardianSparkRuntime (fake reader/backend,
// matching the runtime's own test style) with a short periodic bound so the
// backstop-poll path is exercisable in test time too.

#include "guardian_outbox_drain_worker.hpp"

#include "guardian_joined_thread_role.hpp"
#include "guardian_lifecycle_journal.hpp"

#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/spark.hpp>

#include "test_bounded_return.hpp" // must_return_within (#5766 S1: stop() under test must RETURN)
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <yuzu/agent/scoped_fd.hpp>

#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace yuzu::agent;
using namespace std::chrono_literals;

namespace {

struct FakeReader : IStateReader {
    ReadResult<FileSnapshot> file{read_known(FileSnapshot{.exists = true})};
    ReadResult<FileSnapshot> read_file(const FileSparkParams&, const FileReadPlan&) override {
        return file;
    }
    RegistryRead read_registry(const RegistrySparkParams&, const RegistryReadPlan&) override {
        return {};
    }
    ReadResult<ServiceRunState> read_service(const ServiceSparkParams&) override {
        return read_known(ServiceRunState::Running);
    }
    void request_stop() noexcept override {}
};

struct FakeBackend : ISparkBackend {
    std::atomic<std::uint64_t> next{1};
    std::expected<std::uint64_t, std::string> arm(const SparkSpec&) override {
        return next.fetch_add(1);
    }
    void disarm(std::uint64_t) override {}
};

RuleAssertion file_exists_rule(const std::string& rule_id) {
    RuleAssertion a;
    a.kind = AssertionKind::FileExists;
    a.rule_id = rule_id;
    a.expect_present = true;
    return a;
}

SparkSpec file_spec(const std::string& path) {
    return SparkSpec{SparkType::File, FileSparkParams{path}};
}

// A collecting, always-Sent fake send_fn - the worker's own mechanics are
// under test here, not any real wire serialization (that's rung 7.7's job).
struct CollectingSink {
    std::mutex mu;
    std::vector<OutboxEntry> sent;
    SendResult operator()(const OutboxEntry& e) {
        std::lock_guard<std::mutex> lk{mu};
        sent.push_back(e);
        return SendResult::Sent;
    }
    std::size_t count() {
        std::lock_guard<std::mutex> lk{mu};
        return sent.size();
    }
};

// spin_until / kSpinScale promoted to yuzu::test (test_helpers.hpp) — #2238, CON-S4
// promote-at-second-user. Brought into this anonymous namespace's lookup so every
// unqualified call site below keeps working unchanged.
using yuzu::test::kSpinScale;
using yuzu::test::spin_until;

// A real KvStore + durable journal alongside the runtime, for the C0 (#2298)
// maintenance-on-the-worker cases: prune + page now run HERE, not on the
// heartbeat / reconnect threads.
/// Wall clock in ms, matching the journal's retention basis. Tests that page need a
/// now_ms consistent with the ts_ms the rig persists.
inline std::int64_t journal_now_ms_for_test() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct JournalRig {
    yuzu::test::TempDbFile db{"yuzu_test_drainmaint-"};
    std::unique_ptr<KvStore> kv;
    std::shared_ptr<FakeReader> reader; ///< kept so a test can flip verdicts (compliance traffic)
    std::shared_ptr<GuardianSparkRuntime> rt;
    std::shared_ptr<GuardianLifecycleJournal> journal;
    /// `outbox_capacity` 0 = the production default (4096). NOTE: the lifecycle window is
    /// FLOORED at kMaxJournalEntriesPerBatch, so any smaller value is clamped UP to 256 and
    /// logs that it did. Passing a small number therefore does NOT make the headroom branch
    /// reachable - a test that needs headroom to bind must fill the window to near its real
    /// capacity and REQUIRE the headroom it expects. Getting this wrong is not a loud failure:
    /// it silently makes the test vacuous, which is how the head-of-line guard below spent a
    /// round asserting nothing (#2345 Gate 4 consistency).
    explicit JournalRig(std::size_t outbox_capacity = 0) {
        auto r = KvStore::open(db.path);
        REQUIRE(r.has_value());
        kv = std::make_unique<KvStore>(std::move(*r));
        reader = std::make_shared<FakeReader>();
        if (outbox_capacity > 0) {
            GuardianSparkRuntime::Config cfg;
            cfg.outbox_capacity = outbox_capacity;
            rt = std::make_shared<GuardianSparkRuntime>(reader, std::make_shared<FakeBackend>(),
                                                        cfg, RuntimeClock{});
        } else {
            rt = std::make_shared<GuardianSparkRuntime>(reader, std::make_shared<FakeBackend>());
        }
        journal = std::make_shared<GuardianLifecycleJournal>(kv.get());
    }

    /// Persist ONE durable batch containing `n` records - the multi-entry shape the headroom
    /// gate actually keys off (it is all-or-nothing per batch).
    void persist_batch(const std::string& tag, std::size_t n) {
        std::vector<std::shared_ptr<const JournalRecord>> pending;
        pending.reserve(n);
        for (std::size_t i = 0; i < n; ++i)
            pending.push_back(std::make_shared<const JournalRecord>(JournalRecord{
                .rule_id = tag + "-" + std::to_string(i), .generation = 1,
                .event_id = "e-" + tag + "-" + std::to_string(i),
                .enqueued_ns = 1'700'000'000'000'000'000, .kind = "armed",
                .guard_type = "file", .rule_name = "n"}));
        REQUIRE(journal->persist(pending, nullptr, kJournalPersistUnbounded, kJournalPersistUnbounded) == n);
    }
    /// Persist one record as its own durable batch (one persist call = one batch key),
    /// WITHOUT going through the runtime - so the only way it can reach the send window
    /// is the worker's paging pass.
    void persist(const std::string& rule) {
        std::vector<std::shared_ptr<const JournalRecord>> pending{
            std::make_shared<const JournalRecord>(
                JournalRecord{.rule_id = rule, .generation = 1, .event_id = "e-" + rule,
                              .enqueued_ns = 1'700'000'000'000'000'000, .kind = "armed",
                              .guard_type = "file", .rule_name = "n"})};
        REQUIRE(journal->persist(pending, nullptr, kJournalPersistUnbounded, kJournalPersistUnbounded) == 1);
    }
};

} // namespace

TEST_CASE("drain_once sends everything currently pending", "[spark][guardian][drain]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rt, std::ref(sink));
    worker.drain_once();

    CHECK(sink.count() == 1); // the "armed" lifecycle entry from attach_rule
}

TEST_CASE("worker survives + counts a throwing send (item 4 hardening)",
          "[spark][guardian][drain]") {
    // A send that throws (e.g. a bad_alloc serializing an entry) must NOT terminate the
    // bare worker thread - which would abort the whole agent (#2037 class). drain_log_
    // unlocked catches the send throw (counting send_exception_count, retaining the head);
    // the entry drains once the send stops throwing. (The worker's own drain_exception_
    // count is a further backstop for a throw in the drain MACHINERY - front_copy/
    // pop_front_if bad_alloc - which needs an allocation-fault seam to exercise; covered by
    // review, not this test.)
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);

    std::atomic<int> throws_left{2};
    std::atomic<bool> drained{false};
    auto sink = [&](const OutboxEntry&) -> SendResult {
        if (throws_left.fetch_sub(1) > 0)
            throw std::runtime_error("send boom");
        drained = true;
        return SendResult::Sent;
    };
    GuardianOutboxDrainWorker worker(*rt, sink, /*periodic_bound_ms=*/20); // fast retry
    worker.start();
    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // enqueues "armed"

    // Reaching here at all proves the worker thread did not terminate on the throws.
    REQUIRE(spin_until([&] { return drained.load(); }, 3s));
    CHECK(rt->send_exception_count() >= 1); // the send throws were counted, not silent
    worker.stop();
}

TEST_CASE("start()/stop() wake promptly on a fresh enqueue, not waiting for the periodic bound",
          "[spark][guardian][drain]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);

    CollectingSink sink;
    // A long periodic bound - if the wake-on-enqueue path is broken, this test
    // times out waiting for the (nonexistent, since we assert well before the
    // bound) backstop poll rather than failing fast.
    GuardianOutboxDrainWorker worker(*rt, std::ref(sink), /*periodic_bound_ms=*/60'000);
    worker.start();

    rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    REQUIRE(spin_until([&] { return sink.count() >= 1; }, 2s));

    worker.stop();
}

TEST_CASE("the periodic bound drains even without an explicit enqueue-wake",
          "[spark][guardian][drain]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rt, std::ref(sink), /*periodic_bound_ms=*/20);
    worker.start();
    // Let the boot cycle (which runs WITHOUT waiting) complete first. Attaching before
    // start() - as this test used to - no longer exercises the backstop at all, because that
    // first cycle drains the entry before any timeout elapses (#2298 Sol review).
    CHECK(spin_until([&] { return worker.drain_exception_count() == 0; }, 1s));
    std::this_thread::sleep_for(60ms); // >= 2 periodic bounds: the boot cycle is long done

    // try_page_batch is the one enqueue path that deliberately does NOT fire the waker, so
    // an entry placed this way can ONLY be shipped by the periodic backstop poll.
    std::vector<OutboxEntry> batch;
    batch.push_back(OutboxEntry::lifecycle("r1", 1, "e-backstop", 1'700'000'000'000'000'000,
                                           "armed", "file", "n"));
    REQUIRE(rt->try_page_batch(std::move(batch)).added == 1);
    CHECK(sink.count() == 0); // nothing woke the worker

    REQUIRE(spin_until([&] { return sink.count() >= 1; }, 2s)); // the backstop did
    worker.stop();
}

TEST_CASE("#3953 item 6: stop() closes both lane executors before publishing sig_->stopping "
          "does not admit a send in the gap",
          "[spark][guardian][drain][chaos]") {
    // Never start()ed: offer()'s one-caller contract holds on THIS test thread, so
    // calling wrapped_send_for_test() directly from inside the hook is deterministic -
    // no real thread scheduling involved, matching the send_executor file's own
    // pre_launch_race_hook_for_test_ pattern.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);
    std::atomic<int> invocations{0};
    auto sink = [&](const OutboxEntry&) -> SendResult {
        invocations.fetch_add(1);
        return SendResult::Sent;
    };
    GuardianOutboxDrainWorker worker(*rt, sink);

    auto entry = OutboxEntry::lifecycle("r1", 1, "e1", 1'700'000'000'000'000'000, "armed");
    std::optional<SendResult> observed;
    worker.set_stop_race_hook_for_test(
        [&] { observed = worker.wrapped_send_for_test(entry); });

    worker.stop();

    REQUIRE(observed.has_value());
    CHECK(*observed == SendResult::Retain);
    CHECK(invocations.load() == 0);
    // On TODAY's order this test's own admitted send launches a REAL detached thread
    // (the executor hasn't been told to stop yet when the hook fires) - spin_until,
    // don't assert active_send_workers()==0 synchronously: a real worker is in
    // flight, only its eventual thread-exit decrement makes the count read 0.
    CHECK(spin_until([&] { return worker.active_send_workers() == 0; }, 3s));
}

TEST_CASE("#3953 item 6 follow-up: the gap BETWEEN the two lane executors' own stop() "
          "calls still admits a compliance send after lifecycle already refuses",
          "[spark][guardian][drain][chaos]") {
    // Governance Gate 4 unhappy-path (UP-4): stop() calls lifecycle_send_exec_.stop()
    // THEN compliance_send_exec_.stop() - a real, tolerated (per the orphan-exit
    // contract) admission window exists between the two calls, and nothing previously
    // exercised it in isolation. Never start()ed: offer()'s one-caller contract holds
    // on THIS test thread.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);
    std::atomic<int> compliance_invocations{0};
    std::atomic<int> lifecycle_invocations{0};
    auto sink = [&](const OutboxEntry& e) -> SendResult {
        // Sent, not Retain: wrapped_send()'s .value_or(Retain) makes Retain ambiguous
        // between "refused" and "sent but retained" - Sent disambiguates admission.
        if (e.domain == OutboxDomain::Lifecycle)
            lifecycle_invocations.fetch_add(1);
        else
            compliance_invocations.fetch_add(1);
        return SendResult::Sent;
    };
    GuardianOutboxDrainWorker worker(*rt, sink);

    auto lifecycle_entry = OutboxEntry::lifecycle("r1", 1, "e-lifecycle",
                                                   1'700'000'000'000'000'000, "armed");
    GuardDrift drift;
    drift.rule_id = "r2";
    auto compliance_entry =
        OutboxEntry::compliance("r2", 1, "e-compliance", 1'700'000'000'000'000'000, drift);

    std::optional<SendResult> compliance_result;
    std::optional<SendResult> lifecycle_result;
    // Fires between lifecycle_send_exec_.stop() and compliance_send_exec_.stop(): at
    // this instant lifecycle's lane already refuses, compliance's does not yet.
    worker.set_between_lane_stops_hook_for_test([&] {
        compliance_result = worker.wrapped_send_for_test(compliance_entry);
        lifecycle_result = worker.wrapped_send_for_test(lifecycle_entry);
    });

    worker.stop();

    REQUIRE(compliance_result.has_value());
    REQUIRE(lifecycle_result.has_value());
    CHECK(*compliance_result == SendResult::Sent);  // compliance's lane not yet stopped
    CHECK(*lifecycle_result == SendResult::Retain); // lifecycle's lane already stopped
    CHECK(compliance_invocations.load() == 1);
    CHECK(lifecycle_invocations.load() == 0);
    CHECK(spin_until([&] { return worker.active_send_workers() == 0; }, 3s));
}

TEST_CASE("stop() is idempotent and joins cleanly with nothing pending",
          "[spark][guardian][drain]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rt, std::ref(sink));
    worker.start();
    worker.stop();
    worker.stop(); // idempotent
    SUCCEED("double-stop did not hang or crash");
}

TEST_CASE("destroying the worker while running stops and joins it (dtor calls stop())",
          "[spark][guardian][drain]") {
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);
    CollectingSink sink;
    {
        GuardianOutboxDrainWorker worker(*rt, std::ref(sink));
        worker.start();
        rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
        // worker destructs here without an explicit stop() call
    }
    SUCCEED("destructor-driven stop joined cleanly");
}

TEST_CASE("a copied waker outliving the worker is a harmless no-op (Signal stays alive)",
          "[spark][guardian][drain]") {
    // Mirrors ConvergenceScheduler's own copied-waker-outlives-scheduler test.
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b);
    CollectingSink sink;
    std::function<void()> copied_waker;
    {
        GuardianOutboxDrainWorker worker(*rt, std::ref(sink));
        worker.start();
        copied_waker = rt->outbox_enqueue_waker_for_test();
        worker.stop();
    } // worker destroyed
    REQUIRE(copied_waker);
    copied_waker(); // must not crash / touch a destroyed mutex
    SUCCEED("post-destruction waker invocation was safe");
}

// ---------------------------------------------------------------------------
// C0 (#2298 gate 1): journal maintenance (retention prune + replay paging)
// relocated onto this worker, off the heartbeat and reconnect threads.
// ---------------------------------------------------------------------------

TEST_CASE("maintenance_once is a no-op without a journal (the pre-C0 construction)",
          "[spark][guardian][drain][maint]") {
    auto rt = std::make_shared<GuardianSparkRuntime>(std::make_shared<FakeReader>(),
                                                     std::make_shared<FakeBackend>());
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rt, std::ref(sink)); // journal defaults to null
    CHECK_FALSE(worker.maintenance_once({.prune = true, .page = true}).records_paged > 0);
    CHECK(worker.journal_maint_exception_count() == 0);
}

TEST_CASE("maintenance_once pages a durable batch into the window and reports it",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist("r1");

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink),
                                     GuardianOutboxDrainWorker::kDefaultPeriodicBoundMs,
                                     {.journal = rig.journal});
    // Nothing is in the window until maintenance pages it: the record was persisted
    // straight to the journal, never through the runtime.
    worker.drain_once();
    CHECK(sink.count() == 0);

    CHECK(worker.maintenance_once({.prune = true, .page = true}).records_paged > 0);
    worker.drain_once();
    REQUIRE(sink.count() == 1);
    CHECK(sink.sent[0].event_id == "e-r1");
    CHECK(rig.journal->pages() >= 1);
}

TEST_CASE("a running worker pages AND ships a durable batch in one wake (no second-wake wait)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist("r1");

    CollectingSink sink;
    // A long periodic bound. try_page_batch does not fire the enqueue waker; running
    // maintenance ahead of the drain (C0) is what ships a paged entry within the same wake.
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/60'000,
                                     {.journal = rig.journal});
    worker.start();
    worker.notify(); // the reconnect kick
    // 30 s, not the 5 s default: this waits on a real journal scan plus a send, and under a
    // sanitizer build sharing a box with the rest of the suite that overran 5 s in one full
    // TSan run out of two (isolated, it passes 5/5). The deadline is only there to stop a
    // never-shipping worker hanging the suite; a longer one does not weaken what is asserted.
    //
    // `>= 1`, NOT `== 1` (#5644). The worker can legitimately ship this entry TWICE: the
    // boot cycle (force_page_ is seeded true) pages and ships it, and when notify() lands
    // after that cycle consumed the seed, the second cycle runs a forced page and re-offers
    // the entry (redelivery is at-least-once by design; the server dedupes by event_id).
    // Both passes can complete between two 1 ms polls, so a poll delayed on a loaded box
    // saw 2 and never saw 1 again: the old `== 1` timed out after 30 s with sink.count() ==
    // 2, about 1 failed run in 640 under heavy parallel load, in a bimodal fast / 30 s
    // pattern (a starved scheduler would show a long tail, not a cliff).
    //
    // This asserts only that the entry ships. It does not by itself discriminate "one wake"
    // from "two": notify() always supplies a second cycle, so a regression that shipped only
    // on that cycle would also pass. That gap is pre-existing and tracked as a follow-up (a
    // no-notify test with a long periodic bound).
    CHECK(spin_until([&] { return sink.count() >= 1; }, 30s));
    worker.stop();
}

TEST_CASE("notify() wakes the worker promptly - the reconnect kick replaces inline paging",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/60'000,
                                     {.journal = rig.journal});
    worker.start();
    worker.notify();
    CHECK(spin_until([&] { return rig.journal->pages() >= 1; })); // the kick, not the bound
    const auto before = rig.journal->pages();
    worker.notify();
    CHECK(spin_until([&] { return rig.journal->pages() > before; })); // NOT a 60 s wait
    worker.stop();
}

TEST_CASE("notify() after stop() is a no-op and never resurrects the worker",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/20,
                                     {.journal = rig.journal});
    worker.start();
    worker.stop();
    const auto after_stop = rig.journal->pages();
    worker.notify();
    std::this_thread::sleep_for(60ms); // > 2 periodic bounds had the thread still been alive
    CHECK(rig.journal->pages() == after_stop);
}

TEST_CASE("the maintenance cadence is TIME-based, not per-wake (an enqueue storm cannot spin it)",
          "[spark][guardian][drain][maint]") {
    // The regression guard for #2298 governance f-1/A1/sec-M1. The earlier version of this
    // test drove maintenance_once() directly against an EMPTY journal and asserted
    // batches_pruned()==0, which is trivially true whether prune ran once or twenty times -
    // it proved nothing (Gate 3 quality-engineer). This one counts ACTUAL journal scans via
    // the pre-scan hook, against a RUNNING worker being hammered with wakes, which is the
    // shape that regresses if anyone reties the cadence to wake count.
    JournalRig rig;
    rig.persist("r1"); // a real journal, so a scan has something to do

    std::atomic<int> prune_scans{0};
    rig.journal->set_pre_scan_hook_for_test([&] { prune_scans.fetch_add(1); });

    CollectingSink sink;
    // Hour-long cadences: NOTHING in this test may legitimately prune or page after the
    // forced boot page, however many times the worker wakes.
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/1,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    worker.start();
    // Hammer the waker the way a Guardian drift storm would.
    for (int i = 0; i < 200; ++i)
        worker.notify();
    std::this_thread::sleep_for(150ms); // many wakes at a 1 ms periodic bound
    worker.stop();

    // notify() forces a page each time, and a page's boot barrier prunes ONCE (latching
    // boot_pruned_). What must NOT happen is a scan per wake.
    CHECK(prune_scans.load() <= 2);
    CHECK(rig.journal->pages() <= 205); // forced pages only; no cadence pages on top
}

TEST_CASE("an enqueue-driven wake does not page (only the cadence and the kick do)",
          "[spark][guardian][drain][maint]") {
    // sec-M1 stated precisely: paging is a full journal scan, and the token bucket only
    // throttles NET-NEW paging, so the scan itself must be cadence-bound. A wake caused by
    // an ordinary outbox enqueue must therefore ship the entry WITHOUT rescanning.
    JournalRig rig;
    rig.persist("r1");

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/60'000,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    worker.start();
    CHECK(spin_until([&] { return rig.journal->pages() >= 1; })); // the seeded boot page
    const auto pages_after_boot = rig.journal->pages();

    // Now drive 50 enqueue wakes through the REAL waker (attach_rule enqueues a lifecycle
    // entry, which fires the runtime's outbox waker).
    for (int i = 0; i < 50; ++i)
        rig.rt->attach_rule("r" + std::to_string(i), file_spec("/p" + std::to_string(i)),
                            file_exists_rule("r" + std::to_string(i)), true);
    CHECK(spin_until([&] { return sink.count() >= 50; })); // they shipped...
    CHECK(rig.journal->pages() == pages_after_boot);       // ...with no extra journal scan
    worker.stop();
}

TEST_CASE("a zero prune interval prunes every maintenance pass (retention still runs here)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/2,
                                               /*max_bytes=*/static_cast<std::size_t>(-1),
                                               /*max_quarantine=*/100);
    for (int i = 0; i < 6; ++i)
        rig.persist("r" + std::to_string(i));

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink),
                                     GuardianOutboxDrainWorker::kDefaultPeriodicBoundMs,
                                     {.journal = rig.journal, .prune_interval = 0ms});
    worker.maintenance_once({.prune = true, .page = true});
    CHECK(rig.journal->batches_pruned() >= 4); // trimmed to the 2-batch cap on the worker
}

TEST_CASE("request_stop() makes a maintenance pass a no-op (bounds the drain-worker join)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist("r1");
    rig.journal->request_stop();

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink),
                                     GuardianOutboxDrainWorker::kDefaultPeriodicBoundMs,
                                     {.journal = rig.journal, .prune_interval = 0ms});
    CHECK_FALSE(worker.maintenance_once({.prune = true, .page = true}).records_paged > 0);
    CHECK(rig.journal->pages() == 0);        // page_into_window bailed before its scan
    CHECK(rig.journal->batches_pruned() == 0); // prune bailed before its scan
    worker.drain_once();
    CHECK(sink.count() == 0); // and nothing reached the window after the stop signal
}

TEST_CASE("a stop landing INSIDE a scan is honoured mid-pass, not just at the entry gate",
          "[spark][guardian][drain][maint]") {
    // The earlier version called request_stop() BEFORE stop(), so every subsequent pass
    // short-circuited at prune's entry guard and the mid-loop gates added by 551e91ac were
    // never executed (Gate 3 quality-engineer). Here the pre-scan hook fires request_stop()
    // from INSIDE a scan already in flight, which is the interleaving those gates exist for.
    JournalRig rig;
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/2,
                                               /*max_bytes=*/static_cast<std::size_t>(-1),
                                               /*max_quarantine=*/100);
    for (int i = 0; i < 40; ++i)
        rig.persist("r" + std::to_string(i));

    std::atomic<bool> stopped_mid_scan{false};
    rig.journal->set_pre_scan_hook_for_test([&] {
        rig.journal->request_stop(); // the scan is already past its entry gate
        stopped_mid_scan.store(true);
    });

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink),
                                     GuardianOutboxDrainWorker::kDefaultPeriodicBoundMs,
                                     {.journal = rig.journal, .prune_interval = 0ms});
    worker.maintenance_once({.prune = true, .page = true});

    CHECK(stopped_mid_scan.load());
    // The mid-scan gates must have aborted the pass: nothing was evicted despite 40 batches
    // against a 2-batch cap, and the label-GC / quarantine-bounding scans never ran.
    CHECK(rig.journal->batches_pruned() == 0);
    CHECK(rig.journal->prune_failures() == 0); // an abort is not a failure
}

TEST_CASE("stop() during a running worker's maintenance joins cleanly",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    for (int i = 0; i < 40; ++i)
        rig.persist("r" + std::to_string(i));

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/1,
                                     {.journal = rig.journal, .prune_interval = 0ms});
    worker.start();
    CHECK(spin_until([&] { return rig.journal->pages() >= 1; }));
    // Production teardown order: the journal is signalled FIRST, then the worker joined.
    rig.journal->request_stop();
    worker.stop();
    const auto pages_at_join = rig.journal->pages();
    std::this_thread::sleep_for(20ms);
    CHECK(rig.journal->pages() == pages_at_join); // no maintenance survived the join
    CHECK(worker.journal_maint_exception_count() == 0);
}

TEST_CASE("a throwing maintenance pass is firewalled, counted, and does not stop the loop",
          "[spark][guardian][drain][maint]") {
    // journal_maint_exception_count() was asserted ==0 everywhere but never driven nonzero
    // (Gate 3 quality-engineer). The pre-scan hook throws straight out of prune_locked_
    // uncaught, so no new seam is needed to prove the firewall.
    JournalRig rig;
    rig.persist("r1");
    std::atomic<int> throws{0};
    rig.journal->set_pre_scan_hook_for_test([&] {
        if (throws.fetch_add(1) < 3)
            throw std::runtime_error("scan boom");
    });

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    worker.start();
    CHECK(spin_until([&] { return worker.journal_maint_exception_count() >= 1; }));
    // The loop survived and kept going: once the hook stops throwing, work resumes.
    CHECK(spin_until([&] { return rig.journal->pages() >= 1; }));
    worker.stop();
    CHECK(worker.drain_exception_count() == 0); // the drain firewall was NOT tripped
}

TEST_CASE("item 6 stamps: seeded at start(), advanced by a non-throwing pass",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    // Before start() the stamps are 0 - the reader's "no worker" sentinel, which is what
    // journal_age_stats() keys its nullopt on for the wired-but-not-started window.
    CHECK(worker.last_page_success_steady_ms() == 0);
    CHECK(worker.last_prune_success_steady_ms() == 0);

    worker.start();
    // Seeded synchronously in start(): non-zero from the very first instant, so a worker
    // that starts and then dies reads as a growing age from its first heartbeat (item 14).
    const auto page_seed = worker.last_page_success_steady_ms();
    const auto prune_seed = worker.last_prune_success_steady_ms();
    CHECK(page_seed > 0);
    CHECK(prune_seed > 0);

    // 0ms intervals: passes run continuously and succeed, so both stamps must ADVANCE
    // past their seeds (a success re-stamps with a later steady reading).
    CHECK(spin_until([&] { return worker.last_page_success_steady_ms() > page_seed; }));
    CHECK(spin_until([&] { return worker.last_prune_success_steady_ms() > prune_seed; }));
    worker.stop();
}

TEST_CASE("item 6 stamps: a permanently-throwing pass never advances them",
          "[spark][guardian][drain][maint]") {
    // The cadence locals advance even on a throw (deliberate min-GAP pacing); the SUCCESS
    // stamps must not - a permanently-failing maintenance loop has to read as an
    // ever-growing age, or item 6's gauge cannot distinguish it from a healthy one.
    JournalRig rig;
    rig.persist("r1");
    // Throws on EVERY scan, forever: the prune pass throws directly, and the page pass
    // throws inside its boot-prune barrier - both firewalled, neither ever succeeds.
    rig.journal->set_pre_scan_hook_for_test([] { throw std::runtime_error("scan boom"); });

    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    worker.start();
    const auto page_seed = worker.last_page_success_steady_ms();
    const auto prune_seed = worker.last_prune_success_steady_ms();
    REQUIRE(page_seed > 0);
    REQUIRE(prune_seed > 0);
    // Let several passes throw, then verify neither stamp moved off its seed.
    CHECK(spin_until([&] { return worker.journal_maint_exception_count() >= 4; }));
    CHECK(worker.last_page_success_steady_ms() == page_seed);
    CHECK(worker.last_prune_success_steady_ms() == prune_seed);
    worker.stop();
}

TEST_CASE("progress flag: a token-starved (deferred) pass is NOT verified-idle (flag false)",
          "[spark][guardian][drain][maint]") {
    // A pass that returns on deferred_no_token did no replay and verified nothing, so the flag must
    // be false (the page stamp then reads as a growing age on a permanently token-starved worker).
    // Deterministic and running-worker-free: the burn is synchronous, so no wall-clock token refill
    // can race the assertion (the earlier running-worker form of this test was a documented flake
    // risk under CI contention - governance QE-1). The gate's end-to-end consumption of a false
    // flag is proven by the read-fail / prune-scan / boot-barrier stamp tests above.
    JournalRig rig;
    // Burn the startup token burst: page net-new batches until a pass reports deferred_no_token.
    // Successive synchronous calls advance wall-clock by ~microseconds, far below the 0.1/s refill,
    // so the bucket drains and stays dry within the loop.
    rig.persist_batch("seed", 2);
    REQUIRE(rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test()).records_paged == 2);
    for (int i = 0; i < 12; ++i)
        rig.persist_batch("f" + std::to_string(i), 1);
    JournalPageStats stats;
    bool dry = false;
    for (int i = 0; i < 40 && !dry; ++i) {
        stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
        dry = stats.deferred_no_token;
    }
    REQUIRE(dry); // net-new work still pending, bucket empty
    CHECK(stats.records_paged == 0);
    CHECK_FALSE(stats.progress_or_verified_idle);
}

TEST_CASE("item 6 stamps: a page pass whose read fails does not refresh the age (#2452)",
          "[spark][guardian][drain][maint]") {
    // The other half of the page gate: a candidate/value read failure leaves the pass unable to
    // establish what is replayable, so it must not read as fresh. Inject a long run of page
    // candidate-scan failures - each increments page_read_failures and does no replay - while
    // prune stays healthy and advances (proving the passes ran).
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    // Latch the boot-prune barrier with one clean synchronous page first (a read failure before
    // it latches would merely be retried), then fail every subsequent page candidate scan. A
    // read-failed pass returns before charging a token, so the bucket never drains and every
    // pass reaches (and fails at) the candidate scan.
    REQUIRE(worker.maintenance_once({.page = true}).records_paged == 1);
    rig.journal->inject_page_read_failures_for_test(1'000'000); // outlasts the whole test window

    worker.start();
    const auto page_seed = worker.last_page_success_steady_ms();
    const auto prune_seed = worker.last_prune_success_steady_ms();
    REQUIRE(page_seed > 0);
    REQUIRE(prune_seed > 0);
    REQUIRE(spin_until([&] { return worker.last_prune_success_steady_ms() > prune_seed; }));
    const auto prune_mark = worker.last_prune_success_steady_ms();
    REQUIRE(spin_until([&] { return worker.last_prune_success_steady_ms() > prune_mark; }));
    CHECK(worker.last_page_success_steady_ms() == page_seed); // frozen: every pass read-failed
    CHECK(rig.journal->page_read_failures() > 0);             // ...and the passes really ran
    worker.stop();
}

TEST_CASE("item 6 stamps: a prune whose scan fails does not refresh the age (#2452)",
          "[spark][guardian][drain][maint]") {
    // The prune-side sibling of the page gate. A prune whose scan fails returns read_ok=false
    // WITHOUT throwing (a KvStore read error is fail-safe), so gating the success stamp on "did
    // not throw" alone would read a permanently-unreadable retention loop as fresh. Inject a long
    // run of prune scan failures; prune_failures counts the passes that ran while the stamp must
    // stay at its seed.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 1h, // keep page out of it
                                      .prune_interval = 0ms});
    rig.journal->inject_read_failures_for_test(1'000'000); // every prune scan fails, no throw

    worker.start();
    const auto prune_seed = worker.last_prune_success_steady_ms();
    REQUIRE(prune_seed > 0);
    // Wait for several prune passes to have run and fail-scanned, then confirm the success stamp
    // never advanced. RED before #2452: `if (ok)` advanced it on every read_ok=false pass.
    REQUIRE(spin_until([&] { return rig.journal->prune_failures() >= 4; }));
    CHECK(worker.last_prune_success_steady_ms() == prune_seed);
    worker.stop();
}

TEST_CASE("item 6 stamps: a page pass whose boot-prune barrier scan fails does not refresh the age (#2452)",
          "[spark][guardian][drain][maint]") {
    // The boot-prune barrier inside page_into_window runs a prune scan before the FIRST replay can
    // page anything. If that scan fails, the pass paged nothing and established nothing - but the
    // failure is counted on prune_failures, NOT page_read_failures, and the pass sets no
    // deferred/sent-scan flag. Without JournalPageStats::read_failed the page stamp would advance
    // on this zero-work pass (a residual instance of the same #2452 bug class, found in review).
    // Inject prune scan failures so the barrier never latches; every page pass takes this exit. Do
    // NOT pre-page (that would latch the barrier). prune_failures proves cycles ran - both the
    // maintenance prune and the barrier's own prune increment it - while the page stamp stays put.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    rig.journal->inject_read_failures_for_test(1'000'000); // every prune scan fails; barrier never latches

    worker.start();
    const auto page_seed = worker.last_page_success_steady_ms();
    REQUIRE(page_seed > 0);
    REQUIRE(spin_until([&] { return rig.journal->prune_failures() >= 4; }));
    CHECK(worker.last_page_success_steady_ms() == page_seed); // frozen: every page pass hit the failing barrier
    CHECK(rig.journal->page_read_failures() == 0); // the barrier is counted on prune_failures, not here
    worker.stop();
}

// ── progress_or_verified_idle: the page stamp's positive gate signal (#2452 Gate 7) ──
// These pin the flag DIRECTLY on page_into_window's return (synchronous, deterministic) rather
// than through a running worker: the worker gate's CONSUMPTION of the flag is proven end-to-end by
// the four stamp tests above (each a pass with flag==false leaves the stamp frozen). A page pass is
// healthy iff it placed records OR ran a full scan finding a clean, unblocked, uncorrupted,
// readable idle backlog; every degraded/no-work outcome must leave the flag false.

TEST_CASE("progress flag: a clean idle pass is verified-idle (flag true)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig; // empty journal
    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.records_paged == 0);
    CHECK(stats.progress_or_verified_idle); // scan completed, nothing to page, nothing wrong
}

TEST_CASE("progress flag: a pass that places records is progress (flag true)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist_batch("r", 2);
    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.records_paged == 2);
    CHECK(stats.progress_or_verified_idle);
}

TEST_CASE("progress flag: a quarantine-only pass is NOT verified-idle (flag false, UP-2)",
          "[spark][guardian][drain][maint]") {
    // A pass that only quarantines corrupt batches placed nothing and verified no clean backlog -
    // it must not read fresh, else a mass-corruption endpoint shows a healthy age while zero
    // records reach the server. Quarantine is a SUCCESSFUL read of a corrupt value (not a read
    // failure), so only the any_quarantine_this_pass term keeps the flag false. RED before Gate 7.
    JournalRig rig;
    const std::int64_t now = journal_now_ms_for_test();
    for (std::uint64_t i = 0; i < 3; ++i)
        REQUIRE(rig.kv->set(kJournalNamespace,
                            journal_batch_key(now, "corrupt" + std::to_string(i), i),
                            "not valid json"));
    const auto stats = rig.journal->page_into_window(*rig.rt, now);
    CHECK(stats.records_paged == 0);
    CHECK(rig.journal->quarantined() == 3); // the pass really did quarantine every candidate
    CHECK_FALSE(stats.progress_or_verified_idle);
}

TEST_CASE("progress flag: a quarantine-RENAME-FAILING pass is NOT verified-idle (flag false, UP-5)",
          "[spark][guardian][drain][maint]") {
    // Even when the corrupt batch's quarantine rename FAILS (a pre-planted quarantine: twin
    // conflicts), the pass placed nothing and left a stuck corrupt batch - not a clean idle
    // backlog. The corrupt signal is set BEFORE the rename, so a rename failure cannot slip past
    // the positive flag (the residual no-work exit the negative enumeration would have missed).
    JournalRig rig;
    const std::int64_t now = journal_now_ms_for_test();
    const auto key = journal_batch_key(now, "corrupt", 0);
    REQUIRE(rig.kv->set(kJournalNamespace, key, "not valid json"));
    // Pre-plant the quarantine twin so the page-side rename conflicts (not Renamed).
    REQUIRE(rig.kv->set(kJournalNamespace, journal_quarantine_key(key), "pre-existing twin"));
    const auto stats = rig.journal->page_into_window(*rig.rt, now);
    CHECK(stats.records_paged == 0);
    CHECK(rig.journal->quarantine_failures() >= 1); // the rename really failed
    CHECK_FALSE(stats.progress_or_verified_idle);
}

TEST_CASE("progress flag: a fully-window-blocked pass is NOT verified-idle (flag false, UP-1)",
          "[spark][guardian][drain][maint]") {
    // records_paged==0 with headroom_blocked=true is a genuine replay-congestion stall behind a
    // saturated send window, not a clean idle - the flag must be false so the age gauge grows.
    JournalRig rig{/*outbox_capacity=*/1}; // clamped up to kMaxJournalEntriesPerBatch
    const std::size_t cap = rig.rt->lifecycle_headroom();
    rig.persist_batch("blocked", 3); // needs 3 slots
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap; ++i) // fill the window completely: nothing fits
        fill.push_back(OutboxEntry::lifecycle("live", 1, "live-" + std::to_string(i),
                                              1'700'000'000'000'000'000, "armed", "file", "n"));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap);
    REQUIRE(rig.rt->lifecycle_headroom() == 0);
    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.headroom_blocked);
    CHECK(stats.records_paged == 0);
    CHECK_FALSE(stats.progress_or_verified_idle);
}

TEST_CASE("progress flag: a value-read-failing pass that places nothing is NOT verified-idle (flag false)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist_batch("r", 2);
    rig.journal->inject_value_read_failures_for_test(1); // the one candidate's value read fails
    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.records_paged == 0);
    CHECK(stats.read_failed);
    CHECK_FALSE(stats.progress_or_verified_idle);
}

TEST_CASE("progress flag: a sent-scan-failing idle pass is NOT verified-idle (flag false, UP8-2)",
          "[spark][guardian][drain][maint]") {
    // A degraded sent-label scan means the pass could not fully verify what was already delivered,
    // so an otherwise-idle pass is not "verified idle" (parity with the pre-Gate-7 gate, restored
    // after governance Gate 8 found the term dropped). Empty backlog isolates it: the sent-scan
    // still runs (it is unconditional on !replay_sent), fails, and nothing places - so
    // sent_scan_failed is the SOLE false-driver. A pass that re-offers everything and PLACES
    // records still reads fresh via the records_paged>0 override.
    JournalRig rig; // empty backlog
    rig.journal->inject_sent_scan_failures_for_test(1);
    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.sent_scan_failed);
    CHECK(stats.records_paged == 0);
    CHECK_FALSE(stats.progress_or_verified_idle);
}

TEST_CASE("progress flag: records placed OVERRIDES a same-pass read failure (flag true, QE-4/#2452)",
          "[spark][guardian][drain][maint]") {
    // The records_paged>0 disjunct: a pass that placed records is progress even if one other
    // candidate read failed - so a persistently flaky single candidate cannot cry wolf while the
    // rest of the backlog drains. Non-vacuous BECAUSE this is a single synchronous pass carrying
    // BOTH signals at once: reverting the `records_paged>0 ||` disjunct reddens this (the pass
    // would then read as stale despite real progress).
    JournalRig rig;
    rig.persist_batch("a", 2); // first-considered candidate; its value read is failed below
    rig.persist_batch("b", 2); // second candidate; pages normally
    rig.journal->inject_value_read_failures_for_test(1); // fails only the FIRST value read
    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.read_failed);          // a candidate value read did fail this pass
    CHECK(stats.records_paged > 0);    // ...but another candidate still paged
    CHECK(stats.progress_or_verified_idle); // progress wins: the stamp reads fresh
}

TEST_CASE("item 6 stamps + episode age: lock-free readers race a live worker (TSan checkpoint)",
          "[spark][guardian][drain][maint][tsan]") {
    // The age telemetry's concurrency shape is lock-free readers (the heartbeat)
    // against a mutex-serialized writer (the drain thread). Safe by inspection - this
    // exists so nightly TSan actually DRIVES it (governance Gate 3 cpp-safety): a
    // main-thread polling loop hammers every new accessor while the worker runs
    // continuous maintenance passes.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/1,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    worker.start();
    const auto deadline = std::chrono::steady_clock::now() + kSpinScale * 200ms;
    std::uint64_t last_page = 0, last_prune = 0, age = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        last_page = worker.last_page_success_steady_ms();
        last_prune = worker.last_prune_success_steady_ms();
        const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count();
        age = rig.journal->headroom_blocked_age_ms(now_ms);
        (void)rig.journal->headroom_blocked_since_for_test();
    }
    worker.stop();
    CHECK(last_page > 0);  // seeded + racing reads observed real values
    CHECK(last_prune > 0);
    CHECK(age == 0); // nothing blocked in this rig
}

TEST_CASE("item 13 / #2469: one throw in loop()'s tail is counted and the worker keeps running",
          "[spark][guardian][drain][maint]") {
    // The loop's own tail (the refill re-arm's rt_.lifecycle_headroom() call - std::mutex::lock
    // can throw - and the cadence arithmetic) sits OUTSIDE every inner firewall. Before #2469 a
    // throw there reached the thread lambda's catch and the worker stopped for good: no outbox
    // delivery and no journal upkeep until the agent restarted. Now loop() catches it inside the
    // iteration, counts it once, backs off and carries on.
    //
    // MUTATION EVIDENCE (run at verify time, not asserted here):
    //   (a) remove the iteration's try/catch in loop() -> the throw reaches the thread lambda's
    //       last-resort catch, the worker stops, the stamps freeze and r2 is never delivered ->
    //       red (this is the pre-#2469 code's behaviour);
    //   (b) remove note_loop_fault's journal_maint_exceptions_.fetch_add -> the first spin times
    //       out -> red.
    // In this rig nothing in MAINTENANCE throws, so only the iteration's catch can drive the
    // counter to 1 - which is what makes (b) a clean pin despite the counter being shared with
    // the inner firewalls.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    // Armed BEFORE start(): thread creation is the happens-before edge, so the worker's first
    // cycle observes it without a data race.
    worker.inject_loop_tail_throw_for_test();
    CHECK(worker.last_page_success_steady_ms() == 0); // not started yet

    worker.start();
    REQUIRE(spin_until([&] { return worker.journal_maint_exception_count() == 1; }));
    const auto page_ms = worker.last_page_success_steady_ms();
    const auto prune_ms = worker.last_prune_success_steady_ms();

    // Alive: both 0ms-cadence passes run again and advance their success stamps past the
    // values read just after the fault, and a record persisted AFTER the fault is paged and
    // delivered. Only a running loop can do either.
    CHECK(spin_until([&] { return worker.last_page_success_steady_ms() > page_ms; }));
    CHECK(spin_until([&] { return worker.last_prune_success_steady_ms() > prune_ms; }));
    rig.persist("r2");
    const auto delivered = [&](const std::string& event_id) {
        std::lock_guard<std::mutex> lk{sink.mu};
        return std::any_of(sink.sent.begin(), sink.sent.end(),
                           [&](const OutboxEntry& e) { return e.event_id == event_id; });
    };
    CHECK(spin_until([&] { return delivered("e-r2"); }));
    CHECK(worker.drain_exception_count() == 0); // the DRAIN firewall was not tripped

    worker.stop();
    CHECK(worker.journal_maint_exception_count() == 1); // one armed throw, one count
}

TEST_CASE("#2469: a persistent loop fault is rate-limited by the back-off, then clears",
          "[spark][guardian][drain][maint]") {
    // A fault that repeats on every cycle must not become a hot loop: after each catch the
    // worker backs off for min(periodic bound, 1 s) without touching sig_->mu or sig_->cv. The
    // seam takes a count, so a fault that later clears can be modelled.
    // Not the 5 ms bound the other tests use: a 20 ms back-off keeps the cycle bound below well
    // clear of scheduler noise.
    //
    // MUTATION EVIDENCE (run at verify time, not asserted here):
    //   (a) make loop_fault_backoff() return at once -> each throwing cycle is skip_wait-driven
    //       and immediate, so the cycle count over the window is in the thousands -> red on the
    //       cycle bound below;
    //   (b) remove the iteration's try/catch -> the count stops at 1 and the worker dies -> the
    //       first REQUIRE times out -> red.
    JournalRig rig;
    CollectingSink sink;
    constexpr std::uint64_t kBoundMs = 20;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), kBoundMs,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,
                                      .prune_interval = 0ms});
    worker.inject_loop_tail_throw_for_test(1'000'000); // effectively persistent
    worker.start();
    REQUIRE(spin_until([&] { return worker.journal_maint_exception_count() >= 2; }));

    // t0 BEFORE the cycle baseline: a stall between the two reads then widens the timed window,
    // which only loosens the bound, instead of counting cycles outside it.
    const auto t0 = std::chrono::steady_clock::now();
    const auto cycles_before = worker.loop_cycles_for_test();
    std::this_thread::sleep_for(300ms);
    const auto cycles = worker.loop_cycles_for_test() - cycles_before;
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    // At most one throwing cycle per back-off (kBoundMs), plus slack for the cycle in progress
    // at each end of the window. A sleep only overshoots, so this bound cannot flake on a slow
    // runner; a hot loop would be orders of magnitude above it.
    CHECK(cycles <= static_cast<std::uint64_t>(elapsed_ms) / kBoundMs + 2);
    CHECK(cycles >= 1); // still cycling, not dead

    // Clear the fault. The seam sits after maintenance and the drain, so delivery does not show
    // recovery here; what does is the fault count going flat while the worker keeps cycling. A
    // cycle that consumed a throw just before the clear can still be throwing, so the baseline
    // is taken only after a few further cycles have completed.
    worker.inject_loop_tail_throw_for_test(0);
    const auto cycles_at_clear = worker.loop_cycles_for_test();
    REQUIRE(spin_until([&] { return worker.loop_cycles_for_test() >= cycles_at_clear + 3; }));
    const auto faults = worker.journal_maint_exception_count();
    const auto cycles_at_baseline = worker.loop_cycles_for_test();
    REQUIRE(spin_until([&] { return worker.loop_cycles_for_test() >= cycles_at_baseline + 3; }));
    CHECK(worker.journal_maint_exception_count() == faults);
    worker.stop();
}

TEST_CASE("#2469: stop() during a loop-fault back-off returns promptly and joins",
          "[spark][guardian][drain][maint]") {
    // A 1 s periodic bound makes the back-off the full kLoopFaultBackoffMax. The back-off
    // sleeps in kLoopFaultBackoffSlice slices and checks stop_requested() between them, so
    // stop() must not wait out the second.
    //
    // MUTATION EVIDENCE (run at verify time, not asserted here): replace the sliced sleep with
    // one sleep_for(total) -> stop() takes about 1 s -> red on the duration bound below.
    JournalRig rig;
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/1'000,
                                     {.journal = rig.journal});
    worker.inject_loop_tail_throw_for_test(1'000'000);
    worker.start();
    // The boot cycle runs without waiting, reaches the tail and throws: the worker is now in
    // its first back-off.
    REQUIRE(spin_until([&] { return worker.journal_maint_exception_count() >= 1; }));
    std::this_thread::sleep_for(50ms); // well inside the 1 s back-off

    const auto t0 = std::chrono::steady_clock::now();
    worker.stop();
    const auto stop_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    // A FIXED bound, deliberately not scaled by kSpinScale: it must stay below the 1 s back-off
    // or the unsliced-sleep mutant passes on a sanitizer leg. The sliced back-off returns in
    // about one 10 ms slice.
    CHECK(stop_ms < 800);
    CHECK(worker.journal_maint_exception_count() == 1); // no second cycle ran
}

TEST_CASE("#2469: a zero periodic bound still backs off by one slice after a loop fault",
          "[spark][guardian][drain][maint]") {
    // The back-off is min(periodic bound, 1 s), floored at kLoopFaultBackoffSlice. Without the
    // floor a zero bound made the back-off zero and a persistent fault a hot loop.
    //
    // MUTATION EVIDENCE (run at verify time, not asserted here): drop the (std::max) floor in
    // loop_fault_backoff() -> thousands of faults in the window -> red on the bound below.
    JournalRig rig;
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/0,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    worker.inject_loop_tail_throw_for_test(1'000'000);
    worker.start();
    REQUIRE(spin_until([&] { return worker.journal_maint_exception_count() >= 1; }));
    const auto t0 = std::chrono::steady_clock::now();
    const auto faults_before = worker.journal_maint_exception_count();
    std::this_thread::sleep_for(200ms);
    const auto faults = worker.journal_maint_exception_count() - faults_before;
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    // At most one fault per 10 ms slice, plus slack for the cycle in progress at each end.
    CHECK(faults <= static_cast<std::uint64_t>(elapsed_ms) /
                            static_cast<std::uint64_t>(kLoopFaultBackoffSlice.count()) +
                        2);
    worker.stop();
}

TEST_CASE("#2469: a fault after a forced page is consumed restores the page",
          "[spark][guardian][drain][maint]") {
    // loop() takes the boot forced page off force_page_ before the page pass runs. A fault in
    // that window (in production the re-arm lock; here the post-consume seam) must not drop the
    // kick: the catch puts force_page_ back, and the next cycle runs the page. With hour-long
    // cadences only a forced page can place r1 in the send window, so delivery of r1 proves the
    // restore.
    //
    // MUTATION EVIDENCE (run at verify time, not asserted here): delete the force_page_ store in
    // loop()'s catch -> the boot page is lost, r1 is not paged for an hour -> the spin below
    // times out -> red.
    JournalRig rig;
    rig.persist("r1"); // durable only: nothing but a page can reach the send window
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    worker.inject_post_consume_throw_for_test();
    worker.start();
    REQUIRE(spin_until([&] { return worker.journal_maint_exception_count() == 1; }));
    CHECK(spin_until([&] {
        std::lock_guard<std::mutex> lk{sink.mu};
        return std::any_of(sink.sent.begin(), sink.sent.end(),
                           [](const OutboxEntry& e) { return e.event_id == "e-r1"; });
    }));
    worker.stop();
    CHECK(worker.journal_maint_exception_count() == 1);
    CHECK(rig.journal->pages() == 1); // restored once, not duplicated
}

TEST_CASE("a throwing send does not suppress journal maintenance (independent firewalls)",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    rig.persist("r1");
    // The send throws on every entry (counted + head-retained by the runtime's own drain
    // firewall). Journal maintenance must still run every pass: before C0 these two lived on
    // different threads, and folding them onto one must not let either starve the other.
    auto throwing = [](const OutboxEntry&) -> SendResult { throw std::runtime_error("boom"); };
    GuardianOutboxDrainWorker worker(*rig.rt, throwing, /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal});
    worker.start();
    CHECK(spin_until([&] { return rig.journal->records_paged() >= 1; }));
    CHECK(spin_until([&] { return rig.rt->send_exception_count() >= 1; }));
    worker.stop();
    CHECK(worker.journal_maint_exception_count() == 0); // maintenance itself never threw
}

TEST_CASE("a running worker's maintenance races a persister + reconnect kicks (TSan checkpoint)",
          "[spark][guardian][drain][maint][tsan]") {
    // The exact post-C0 concurrency shape: prune + page on the WORKER thread, persist on a
    // separate thread (the heartbeat's surviving phase-1 retry), and reconnect kicks arriving
    // from a third. Before C0 prune/page and persist were serialised on one heartbeat thread,
    // so this interleaving is the one the relocation introduces.
    JournalRig rig;
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/16,
                                               /*max_bytes=*/static_cast<std::size_t>(-1),
                                               /*max_quarantine=*/100);
    for (int i = 0; i < 16; ++i)
        rig.persist("seed" + std::to_string(i));

    // The send is the PRODUCTION wrapper shape, not a bare sink: mark_batch_sent issues a
    // KvStore WRITE from the worker thread, which must race prune's del_keys on the same
    // store. A CollectingSink would never exercise that (Gate 3 cpp-safety).
    CollectingSink sink;
    auto journaled_send = [&](const OutboxEntry& e) -> SendResult {
        const SendResult r = sink(e);
        if (r == SendResult::Sent && e.journal_last_in_batch && !e.journal_batch_key.empty())
            rig.journal->mark_batch_sent(e.journal_batch_key);
        return r;
    };
    GuardianOutboxDrainWorker worker(*rig.rt, journaled_send, /*periodic_bound_ms=*/1,
                                     {.journal = rig.journal, .prune_interval = 0ms});
    worker.start();

    std::atomic<bool> stop{false};
    // Drives the REAL phase-1 persist path (snapshot_pending -> persist ->
    // erase_persisted_prefix -> backfill_batch_provenance over outbox_mu_/pending_journal_),
    // which is precisely the state C0 newly splits across two threads. Persisting straight
    // into the journal, as this test previously did, bypasses all of it.
    std::thread persister([&] {
        for (int i = 0; !stop.load(std::memory_order_relaxed) && i < 200; ++i) {
            const auto rid = "live" + std::to_string(i);
            rig.rt->attach_rule(rid, file_spec("/" + rid), file_exists_rule(rid), true);
                        auto snap = rig.rt->snapshot_pending();
                auto& pending = snap.records;
            if (pending.empty())
                continue;
            std::vector<PersistedBatch> batches;
            const std::size_t written = rig.journal->persist(pending, &batches, kJournalPersistUnbounded, kJournalPersistUnbounded);
            if (written > 0) {
                rig.rt->erase_persisted_prefix(written, snap.drops_at_snapshot);
                for (const auto& b : batches)
                    if (!b.event_ids.empty())
                        rig.rt->backfill_batch_provenance(b.key, b.event_ids, b.event_ids.back());
            }
        }
    });
    std::thread kicker([&] {
        while (!stop.load(std::memory_order_relaxed))
            worker.notify();
    });

    std::this_thread::sleep_for(200ms);
    stop.store(true, std::memory_order_relaxed);
    persister.join();
    kicker.join();

    // Production teardown order: the journal is signalled FIRST, then the worker is joined.
    rig.journal->request_stop();
    worker.stop();
    SUCCEED("no data race / crash across worker maintenance + persist + reconnect kicks");
}

TEST_CASE("the drain-worker role marker is set on that thread and nowhere else",
          "[spark][guardian][drain][maint]") {
    // This is what GuardianEngine::WorkerHostileMutex consults to abort rather than deadlock
    // if the worker ever takes mtx_ (#2298 A2, reworked after Sol found the earlier
    // pointer-based mechanism was itself a data race and a potential UAF). The abort ITSELF is
    // proven by the forked-child death test in test_guardian_engine_spark_reconcile.cpp; what
    // this covers is the PREDICATE it keys off - true on a joined worker thread, false
    // elsewhere - which that death test cannot isolate.
    JournalRig rig;
    CHECK_FALSE(on_guardian_joined_thread()); // the test thread is not the worker

    // A separate, directly-constructed marker proves the TRUE case (on_guardian_joined_
    // thread() reads true while GuardianJoinedThreadRole is alive on the calling thread),
    // independent of the drain worker - #2233 item 4 moved the injected `send` off the
    // joined thread entirely (see below), so the worker's own loop() no longer has any
    // externally-observable point that is both "marked" and test-injectable.
    std::atomic<bool> marked_true{false};
    std::thread marked_thread([&] {
        GuardianJoinedThreadRole role_marker;
        marked_true.store(on_guardian_joined_thread());
    });
    marked_thread.join();
    CHECK(marked_true.load());

    std::atomic<bool> marker_inside{true}; // default true so a missed callback fails loudly
    std::atomic<bool> observed{false};
    auto observing_send = [&](const OutboxEntry&) -> SendResult {
        // #2233 item 4: `send` now runs on GuardianOutboxSendExecutor's DETACHED worker,
        // not on this class's own joined thread (guardian_outbox_send_executor.hpp) - so
        // it correctly reads false here. That is the point of the fix: stop() no longer
        // joins whatever thread `send` happens to be running on, so send() taking
        // GuardianEngine::mtx_ can no longer deadlock stop() the way it could before -
        // the exposure this marker exists to catch is why an injected `send` was ever the
        // vehicle for this test.
        marker_inside.store(on_guardian_joined_thread());
        observed.store(true);
        return SendResult::Sent;
    };
    GuardianOutboxDrainWorker worker(*rig.rt, observing_send, /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal});
    worker.start();
    rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    CHECK(spin_until([&] { return observed.load(); }));
    CHECK_FALSE(marker_inside.load());
    worker.stop();
    CHECK_FALSE(on_guardian_joined_thread()); // still false here after the join
}

TEST_CASE("a bounded drain truncates, reports it, and later passes finish the backlog",
          "[spark][guardian][drain][maint]") {
    JournalRig rig;
    for (int i = 0; i < 12; ++i)
        rig.rt->attach_rule("r" + std::to_string(i), file_spec("/p" + std::to_string(i)),
                            file_exists_rule("r" + std::to_string(i)), true);

    CollectingSink sink;
    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 4;
    const auto first = rig.rt->drain_bounded(std::ref(sink), limits);
    CHECK(first.sent == 4);
    CHECK(first.truncated); // entries remain: the caller must re-drain, not sleep
    const auto second = rig.rt->drain_bounded(std::ref(sink), limits);
    CHECK(second.sent == 4);
    rig.rt->drain(std::ref(sink)); // unbounded finish
    CHECK(sink.count() == 12);     // nothing lost, nothing duplicated
}

TEST_CASE("a bounded drain reserves a share so lifecycle cannot starve compliance",
          "[spark][guardian][drain][maint]") {
    // Regression guard for the detection blackout a naive shared budget reintroduced: with
    // lifecycle drained first out of ONE budget, a busy lifecycle log meant compliance/health
    // never ran at all - the exact failure Gate 4 UP-3 removed (#2298 Sol review).
    JournalRig rig;
    for (int i = 0; i < 20; ++i)
        rig.rt->attach_rule("r" + std::to_string(i), file_spec("/p" + std::to_string(i)),
                            file_exists_rule("r" + std::to_string(i)), true);
    rig.rt->evaluate_key(spark_key(file_spec("/p0")), EvalReason::Convergence);

    CollectingSink sink;
    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 8; // lifecycle alone would consume all 8 without a reserve
    rig.rt->drain_bounded(std::ref(sink), limits);

    bool saw_non_lifecycle = false;
    {
        std::lock_guard<std::mutex> lk{sink.mu};
        for (const auto& e : sink.sent)
            if (e.domain != OutboxDomain::Lifecycle)
                saw_non_lifecycle = true;
    }
    CHECK(saw_non_lifecycle);
}

TEST_CASE("a drain starts no further sends once stop is requested",
          "[spark][guardian][drain][maint]") {
    // A count bound let a whole 512-send pass BEGIN after stop() was already blocked in
    // join(); should_stop is now checked before every send (#2298 Sol review).
    JournalRig rig;
    for (int i = 0; i < 20; ++i)
        rig.rt->attach_rule("r" + std::to_string(i), file_spec("/p" + std::to_string(i)),
                            file_exists_rule("r" + std::to_string(i)), true);

    std::atomic<int> sends{0};
    std::atomic<bool> stopping{false};
    auto counting_send = [&](const OutboxEntry&) -> SendResult {
        if (sends.fetch_add(1) >= 2)
            stopping.store(true); // shutdown lands mid-pass
        return SendResult::Sent;
    };
    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 100;
    limits.should_stop = [&] { return stopping.load(); };
    const auto out = rig.rt->drain_bounded(counting_send, limits);
    CHECK(out.truncated);
    CHECK(sends.load() <= 4); // stopped promptly; did not run the whole allowance
}

TEST_CASE("a prune failure does not swallow a forced reconnect page",
          "[spark][guardian][drain][maint]") {
    // prune and page shared one try/catch and both cadence stamps were taken BEFORE the pass,
    // so a prune throw consumed the force flag and lost the reconnect kick for a whole
    // cadence interval (#2298 Sol review).
    JournalRig rig;
    rig.persist("r1");
    std::atomic<int> scans{0};
    rig.journal->set_pre_scan_hook_for_test([&] {
        if (scans.fetch_add(1) < 2)
            throw std::runtime_error("prune boom");
    });

    CollectingSink sink;
    // Page cadence an hour out, so ONLY a forced page can ever run in this test.
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 0ms});
    worker.start();
    CHECK(spin_until([&] { return worker.journal_maint_exception_count() >= 1; }));
    // The prune throws ate the first cycles, but the force was re-armed rather than lost,
    // so the durable record still reaches the wire.
    CHECK(spin_until([&] { return sink.count() >= 1; }));
    worker.stop();
}

// A send shaped like the PRODUCTION one (agent.cpp send_guardian_outbox_entry): writes to a
// stream that may be absent, and reports Retain - not an exception, not a drop - whenever the
// link is down or the write fails. Every other test here uses an always-Sent sink, which never
// exercises head-retention, the backlog it builds, or the drain-stops-at-the-head behaviour
// that Retain triggers (#2298 Sol review).
struct StreamLikeSink {
    std::mutex mu;
    bool stream_up{false};       ///< nullptr guardian_sink_stream_ equivalent
    bool write_fails{false};     ///< Write() returning false equivalent
    std::size_t retained{0};
    std::vector<std::string> sent_ids;

    SendResult operator()(const OutboxEntry& e) {
        std::lock_guard<std::mutex> lk{mu};
        if (!stream_up || write_fails) {
            ++retained;
            return SendResult::Retain; // keep the head and stop this pass
        }
        sent_ids.push_back(e.event_id);
        return SendResult::Sent;
    }
    std::size_t count() {
        std::lock_guard<std::mutex> lk{mu};
        return sent_ids.size();
    }
    std::size_t retain_count() {
        std::lock_guard<std::mutex> lk{mu};
        return retained;
    }
    void set_stream(bool up) {
        std::lock_guard<std::mutex> lk{mu};
        stream_up = up;
    }
};

TEST_CASE("a link-down/reconnect cycle with REAL Retain semantics loses nothing",
          "[spark][guardian][drain][maint]") {
    // The end-to-end shape C0 has to survive at cutover: entries pile up while the link is
    // down (send Retains, journal persists), then the link returns and the reconnect kick has
    // to get the whole backlog moving - including the case Sol raised, where the send window
    // is already full so the kick's page places nothing and only the drain frees room.
    JournalRig rig;
    StreamLikeSink sink; // starts with the stream DOWN

    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/20,
                                     {.journal = rig.journal,
                                      // Small drain budget so the backlog needs several
                                      // truncated passes, exercising the re-drain path.
                                      .drain_budget = 3});
    worker.start();

    // Link DOWN: arm rules, and persist their staged records durably the way the heartbeat's
    // retry-persist would.
    for (int i = 0; i < 12; ++i) {
        const auto rid = "r" + std::to_string(i);
        rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true);
    }
    {
                auto snap = rig.rt->snapshot_pending();
                auto& pending = snap.records;
        if (!pending.empty()) {
            std::vector<PersistedBatch> batches;
            const std::size_t written = rig.journal->persist(pending, &batches, kJournalPersistUnbounded, kJournalPersistUnbounded);
            if (written > 0)
                rig.rt->erase_persisted_prefix(written, snap.drops_at_snapshot);
        }
    }
    std::this_thread::sleep_for(100ms); // several wakes, all Retaining
    CHECK(sink.count() == 0);           // nothing shipped while the link was down

    // Link UP + the reconnect kick.
    sink.set_stream(true);
    worker.notify();

    // Everything must arrive, without needing a second kick.
    CHECK(spin_until([&] { return sink.count() >= 12; }, 10s));
    worker.stop();

    std::lock_guard<std::mutex> lk{sink.mu};
    const std::set<std::string> unique(sink.sent_ids.begin(), sink.sent_ids.end());
    // NO LOSS is the assertion. Deliberately NOT exactly-once: the durable journal is
    // AT-LEAST-ONCE by design - it replays on every reconnect, and an entry that was already
    // sent and popped from the window before the replay pass gets re-sent. The server
    // de-duplicates on the event_id primary key and counts it as
    // yuzu_server_guardian_events_redelivered_total, which docs/user-manual/metrics.md
    // documents as expected after an outage and explicitly NOT a loss signal. An earlier
    // draft of this test asserted exactly-once and failed - the assertion was wrong, not the
    // code, and pinning the real contract here is the point.
    CHECK(unique.size() == 12);          // every distinct event arrived
    CHECK(sink.sent_ids.size() >= 12);   // redelivery is permitted, loss is not
}

TEST_CASE("a mid-drain link drop retains the head and resumes without loss",
          "[spark][guardian][drain][maint]") {
    // Retain is not a failure - it means "keep the head, stop this pass". A link that drops
    // PART WAY through a backlog must therefore leave the remainder intact and resume from
    // exactly where it stopped once the stream returns.
    JournalRig rig;
    StreamLikeSink sink;
    sink.set_stream(true);

    for (int i = 0; i < 10; ++i) {
        const auto rid = "r" + std::to_string(i);
        rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true);
    }

    // Ship a few, then drop the link mid-backlog.
    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 4;
    const auto first = rig.rt->drain_bounded(std::ref(sink), limits);
    CHECK(first.sent == 4);

    sink.set_stream(false);
    const auto during_outage = rig.rt->drain_bounded(std::ref(sink), limits);
    CHECK(during_outage.sent == 0);        // the head is retained, not consumed
    CHECK_FALSE(during_outage.truncated);  // Retain is not a limit hit - do NOT hot-loop

    sink.set_stream(true);
    rig.rt->drain(std::ref(sink)); // unbounded catch-up
    CHECK(sink.count() == 10);

    std::lock_guard<std::mutex> lk{sink.mu};
    std::set<std::string> unique(sink.sent_ids.begin(), sink.sent_ids.end());
    CHECK(unique.size() == 10); // nothing lost, nothing duplicated across the outage
}

TEST_CASE("a jammed lifecycle head plus live compliance traffic does not re-arm the page",
          "[spark][guardian][drain][maint]") {
    // Regression guard for #2298 Gate 4 UP-2, caused BY the reconnect-refill fix. The old
    // re-arm keyed on "a page ran and placed nothing, and the drain sent something", and both
    // halves are true in a reachable, benign state that has nothing to do with a full window:
    //
    //   - a lifecycle head that cannot send (Retain) jams the lifecycle log, so the batches
    //     the boot page placed STAY window members and every later page legitimately adds 0;
    //   - compliance/health drains independently (failure isolation, Gate 4 UP-3), so the
    //     drain is non-empty every cycle.
    //
    // That re-armed the force flag on every cycle and restored the per-wake full-journal scan
    // the 30 s cadence exists to prevent. The fix requires headroom_blocked - a candidate the
    // window genuinely could not fit.
    JournalRig rig;
    rig.persist("r1");
    rig.persist("r2");

    // Lifecycle jams; everything else flows.
    std::atomic<int> compliance_sent{0};
    auto split_sink = [&](const OutboxEntry& e) -> SendResult {
        if (e.domain == OutboxDomain::Lifecycle)
            return SendResult::Retain; // head retained: the window never drains
        compliance_sent.fetch_add(1);
        return SendResult::Sent;
    };

    // A 200 ms page cadence against a 2 ms wake bound: cadence alone allows ~5 pages/second,
    // while a per-cycle re-arm allows hundreds. That gap is what makes this load-bearing.
    //
    // H = 0 (#3972): the jammed lifecycle head is OLDER than every verdict below, so under the
    // symmetric hold compliance would be held for the default 1 s - the whole test - and
    // `drained` would stay 0 on every cycle, which is the "hollow test" this comment warns
    // against. A zero hold releases on the next pass, keeping compliance draining each cycle.
    GuardianOutboxDrainWorker worker(*rig.rt, split_sink, /*periodic_bound_ms=*/2,
                                     {.journal = rig.journal,
                                      .page_interval = 200ms,
                                      .prune_interval = 1h,
                                      .cross_lane_order_hold = 0ms});
    worker.start();
    CHECK(spin_until([&] { return rig.journal->pages() >= 1; })); // boot page places both

    // Real compliance traffic: a rule on /a whose observed state FLIPS every evaluation, so
    // each one is a genuine verdict edge and emits. (Evaluating a key with no rule, or with a
    // stable verdict, emits nothing - and then `drained` is 0 and the buggy condition never
    // fires, which is how an earlier version of this test passed against the bug.)
    REQUIRE(rig.rt->attach_rule("cmp", file_spec("/a"), file_exists_rule("cmp"), true));
    const auto until = std::chrono::steady_clock::now() + 1s;
    int n = 0;
    while (std::chrono::steady_clock::now() < until) {
        // Dense enough that EVERY worker cycle has something to drain. The buggy re-arm
        // required drained > 0 on the very cycle a page ran, so sparse traffic breaks the
        // chain by luck and hides the bug.
        for (int i = 0; i < 8; ++i) {
            rig.reader->file = read_known(FileSnapshot{.exists = (n % 2 == 0)});
            rig.rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Convergence);
            ++n;
        }
        std::this_thread::sleep_for(1ms);
    }
    worker.stop();

    const auto pages = rig.journal->pages();
    INFO("pages=" << pages << " compliance_sent=" << compliance_sent.load() << " evals=" << n);
    // ~1 s at a 200 ms cadence: a handful. Generous ceiling so this fails on the BUG, not on
    // scheduling jitter - the buggy condition produced pages on essentially every cycle.
    // MEASURED, not guessed: with the fix this is a stable 5 (1 s at a 200 ms cadence, plus
    // the boot page); with the buggy condition it was 9-11 across repeated runs, because each
    // cadence page re-armed exactly one extra page whose drain then found nothing, breaking
    // the chain. 7 sits in that gap. Note the amplification is ~2x and self-limiting rather
    // than the unbounded event-rate loop it was first reported as - the extra cycle runs
    // microseconds later, so there is nothing left for it to drain.
    CHECK(pages <= 7);
    CHECK(compliance_sent.load() > 0); // not hollow: the buggy re-arm needs a non-empty drain
}

// ---------------------------------------------------------------------------
// Gate 5 chaos scenarios promoted to P0 (in-process; see the chaos design in
// docs/guardian-c0-thread-reloc-design.md).
// ---------------------------------------------------------------------------

TEST_CASE("CH-3: the drain bound holds against a SLOW-but-succeeding send",
          "[spark][guardian][drain][maint][chaos]") {
    // The largest untested surface C0 created. Every existing drain test uses a send that
    // returns instantly, or throws, or Retains - none exercises the case the wall-clock cap
    // exists for: sends that all SUCCEED but are individually slow, making a count-bounded
    // pass arbitrarily long while stop() waits on the join.
    JournalRig rig;
    for (int i = 0; i < 60; ++i) {
        const auto rid = "r" + std::to_string(i);
        rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true);
    }

    std::atomic<int> sends{0};
    auto slow_send = [&](const OutboxEntry&) -> SendResult {
        sends.fetch_add(1);
        std::this_thread::sleep_for(20ms); // slow, but succeeding
        return SendResult::Sent;
    };

    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 1000;  // deliberately NOT the binding constraint
    limits.max_wall = 150ms;    // this is
    const auto t0 = std::chrono::steady_clock::now();
    const auto out = rig.rt->drain_bounded(slow_send, limits);
    const auto elapsed = std::chrono::steady_clock::now() - t0;

    CHECK(out.truncated); // the wall clock cut it short, so the caller re-drains
    // Assert the SEND COUNT, not wall time. The property is "the cap bounded the pass"; the
    // discriminator is that far fewer than the 60-rule backlog shipped. A count bound is
    // runner-independent where a wall-clock bound is not: sleep_for(20ms) is a MINIMUM, so on
    // a slow/contended CI runner it sleeps longer, which makes the deadline bite after FEWER
    // sends, never more - so this only gets safer under load, while `elapsed < 270ms` fails
    // (it did, on macOS CI). max_wall 150ms / 20ms-per-send is ~8 sends; 30 is generous margin
    // and still half the backlog.
    INFO("elapsed_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
                       << " sends=" << sends.load()); // diagnostics only; NOT asserted
    CHECK(sends.load() < 30); // truncated well short of the 60-rule backlog
}

TEST_CASE("CH-3b: the compliance reserve survives pathological denominators",
          "[spark][guardian][drain][maint][chaos]") {
    // den == 0 is a divide-by-zero if the guard is ever dropped; den > max_entries used to
    // floor the reserve to nothing (Gate 4 UP-8).
    for (const std::size_t den : {std::size_t{0}, std::size_t{1}, std::size_t{8},
                                  std::size_t{1000},
                                  std::numeric_limits<std::size_t>::max()}) {
        JournalRig rig;
        for (int i = 0; i < 6; ++i) {
            const auto rid = "r" + std::to_string(i);
            rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true);
        }
        // Attach a rule to the key BEFORE evaluating it, and flip its observed state so the
        // evaluation is a real verdict edge. Evaluating an unattached key emits nothing, so
        // the compliance entry the reserve is supposed to protect never existed and the
        // assertion below was vacuous (#2345 minor).
        REQUIRE(rig.rt->attach_rule("cmp", file_spec("/cmp"), file_exists_rule("cmp"), true));
        rig.reader->file = read_known(FileSnapshot{.exists = false});
        rig.rt->evaluate_key(spark_key(file_spec("/cmp")), EvalReason::Convergence);

        // SLOW sends, so the WALL is genuinely the binding constraint. With an instant sink the
        // wall never binds and a mis-sliced lifecycle deadline starves nobody - the coverage
        // would be nominal only. (Adding max_wall without making it bind was the first,
        // inadequate version of this fix.)
        CollectingSink sink;
        auto slow = [&](const OutboxEntry& e) -> SendResult {
            std::this_thread::sleep_for(30ms);
            return sink(e);
        };
        GuardianSparkRuntime::DrainLimits limits;
        limits.max_entries = 4;
        // The WALL dimension needs the same pathological-input coverage as the count: round 4
        // added wall slicing derived from this same ratio, and an unclamped cast could make
        // the lifecycle slice LONGER than the whole pass, leaving compliance with an
        // already-expired deadline (#2345 Gate 2 sec-MEDIUM). Without max_wall set, this test
        // exercised only the count path and would not have seen that.
        limits.max_wall = 500ms;
        limits.compliance_reserve_den = den;
        INFO("compliance_reserve_den = " << den);
        const auto out = rig.rt->drain_bounded(slow, limits); // must not crash
        CHECK(out.sent <= 4); // the overall cap holds
        // The DISCRIMINATING observable: with a sane denominator a compliance entry actually
        // ships. `out.sent <= 4` alone was true even when compliance shipped nothing.
        // Only a denominator ABOVE kMaxReserveRatio is clamped to "no reserve"; every sane
        // one still gets at least the floor of 1 slot, so it must still ship compliance. The
        // earlier `den <= 8` gate was stricter than the code's guarantee and left den=1000
        // asserting only "did not crash" (#2345 Gate 3 QE).
        if (den > 0 && den <= 1'000'000) {
            bool saw_compliance = false;
            std::lock_guard<std::mutex> lk{sink.mu};
            for (const auto& e : sink.sent)
                if (e.domain != OutboxDomain::Lifecycle)
                    saw_compliance = true;
            CHECK(saw_compliance);
        }
    }
}

TEST_CASE("CH-1: a slow send does not make stop() additionally run a full maintenance pass",
          "[spark][guardian][drain][maint][chaos]") {
    // #2233 item 4 / #3847 (revised): before that fix, an in-flight send was UNBOUNDED and
    // no mechanism in this class could beat a blocked syscall, so this test deliberately did
    // not assert that stop() beats a blocked send. drain_bounded() now routes send through
    // GuardianOutboxSendExecutor (guardian_outbox_send_executor.hpp), which detaches the
    // call - so stop() no longer waits on it at all. This asserts THAT property directly: the
    // send sleeps 800 ms (well past kGuardianSendOfferWait's 200 ms and past a maintenance
    // pass over 200 batches, so a pass-swallowed-into-the-join failure mode would also fail
    // this bound), yet stop() returns in a small fraction of that.
    JournalRig rig;
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/10'000,
                                               /*max_bytes=*/static_cast<std::size_t>(-1),
                                               /*max_quarantine=*/100);
    for (int i = 0; i < 200; ++i) // a journal big enough that a full pass is measurable
        rig.persist("seed" + std::to_string(i));

    std::atomic<bool> in_send{false};
    auto slow_send = [&](const OutboxEntry&) -> SendResult {
        in_send.store(true);
        std::this_thread::sleep_for(800ms);
        return SendResult::Sent;
    };

    GuardianOutboxDrainWorker worker(*rig.rt, slow_send, /*periodic_bound_ms=*/1,
                                     {.journal = rig.journal,
                                      .page_interval = 0ms,   // maintenance every cycle
                                      .prune_interval = 0ms});
    worker.start();
    CHECK(spin_until([&] { return in_send.load(); }, 10s));

    // Stop while a send is in flight AND maintenance is running every cycle.
    const auto t0 = std::chrono::steady_clock::now();
    rig.journal->request_stop(); // production order: signal the journal, then join
    worker.stop();
    const auto elapsed = std::chrono::steady_clock::now() - t0;

    CHECK(elapsed < 400ms); // decoupled from the 800 ms send entirely, not merely bounded below it

    // The detached send is still running past stop() (that's the point) - it captures
    // `in_send` by reference into THIS stack frame, so the frame must not unwind while it is
    // still alive. Wait for it to finish before returning (exercises active_send_workers(),
    // the same orphan-exit observable production wires into GuardianEngine::active_io_workers()).
    REQUIRE(spin_until([&] { return worker.active_send_workers() == 0; }, 3s));
}

// ---------------------------------------------------------------------------
// #2233 item 4 / #3847: the drain worker's next tick proceeds while a prior
// send is artificially stalled - the acceptance bar the two tests above only
// partially cover (they prove stop() decouples; these prove the LIVE worker
// keeps making progress, not just that shutdown is prompt).
// ---------------------------------------------------------------------------

TEST_CASE("item 4: journal maintenance keeps advancing while a send is stalled",
          "[spark][guardian][drain][maint][chaos]") {
    JournalRig rig;
    rig.persist("seed"); // a real durable record, so a page pass has something to place
    rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true); // enqueues "armed"

    std::mutex send_mu;
    std::condition_variable send_cv;
    bool release{false};
    std::atomic<int> invocations{0};
    auto stalling_send = [&](const OutboxEntry&) -> SendResult {
        invocations.fetch_add(1);
        std::unique_lock<std::mutex> lk{send_mu};
        send_cv.wait(lk, [&] { return release; });
        return SendResult::Sent;
    };

    GuardianOutboxDrainWorker worker(*rig.rt, stalling_send, /*periodic_bound_ms=*/20,
                                     {.journal = rig.journal, .page_interval = 0ms,
                                      .prune_interval = 0ms});
    worker.start();
    REQUIRE(spin_until([&] { return invocations.load() >= 1; }, 3s)); // the send is now stuck

    // Sample the stamps at the moment the send is confirmed stuck, then prove they advance
    // PAST that point - i.e. a LATER pass ran maintenance - while the send is still blocked.
    // Before the fix this worker thread would itself be inside send(), so neither could move.
    const auto page_at_stall = worker.last_page_success_steady_ms();
    const auto prune_at_stall = worker.last_prune_success_steady_ms();
    CHECK(spin_until([&] { return worker.last_page_success_steady_ms() > page_at_stall; }, 3s));
    CHECK(spin_until([&] { return worker.last_prune_success_steady_ms() > prune_at_stall; }, 3s));

    {
        std::lock_guard<std::mutex> lk{send_mu};
        release = true;
    }
    send_cv.notify_all();
    // Wait for the detached send to actually finish before this frame's captures (send_mu,
    // send_cv, release, invocations) unwind - GuardianOutboxSendExecutor does not join it.
    REQUIRE(spin_until([&] { return worker.active_send_workers() == 0; }, 3s));
    worker.stop();
}

TEST_CASE("item 4: a stalled send is single-flight, never resubmitted while in flight",
          "[spark][guardian][drain][chaos]") {
    JournalRig rig;
    rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);

    std::mutex send_mu;
    std::condition_variable send_cv;
    bool release{false};
    std::atomic<int> invocations{0};
    auto stalling_send = [&](const OutboxEntry&) -> SendResult {
        invocations.fetch_add(1);
        std::unique_lock<std::mutex> lk{send_mu};
        send_cv.wait(lk, [&] { return release; });
        return SendResult::Sent;
    };

    // A fast periodic bound forces many worker ticks while the one send stays stuck - if the
    // wrapper ever resubmitted instead of retaining, this would show up as invocations > 1.
    GuardianOutboxDrainWorker worker(*rig.rt, stalling_send, /*periodic_bound_ms=*/5);
    worker.start();
    REQUIRE(spin_until([&] { return invocations.load() >= 1; }, 3s));

    std::this_thread::sleep_for(150ms); // many ticks at a 5ms periodic bound
    CHECK(invocations.load() == 1);

    {
        std::lock_guard<std::mutex> lk{send_mu};
        release = true;
    }
    send_cv.notify_all();
    REQUIRE(spin_until([&] { return worker.active_send_workers() == 0; }, 3s));
    CHECK(invocations.load() == 1); // still exactly one send for the one entry
    worker.stop();
}

TEST_CASE("#3953 item 3: an internal re-check bounds detection latency for a send that "
          "finishes between the per-attempt offer wait and the periodic backstop",
          "[spark][guardian][drain][chaos]") {
    // A 1-hour periodic bound - matching R4's own config - so only the internal
    // re-check (kGuardianSendRecheckInterval) can make progress inside this test's
    // window; without it, the second entry sits behind loop()'s full 1-hour sleep and
    // this test times out. Default GuardianMaintenanceConfig (journal=nullptr) means no
    // maintenance pass runs regardless of interval, so this exercises send cadence only.
    JournalRig rig;
    std::atomic<int> sent_count{0};
    auto sink = [&](const OutboxEntry&) -> SendResult {
        // Only the FIRST send stalls - long enough to exceed kGuardianSendOfferWait
        // (200ms) several times over, so the margin against scheduling jitter is wide
        // (Fable's review: a tighter stall left too little slack against two 200ms
        // offer waits).
        if (sent_count.fetch_add(1) == 0)
            std::this_thread::sleep_for(1s);
        return SendResult::Sent;
    };
    GuardianOutboxDrainWorker worker(*rig.rt, sink, /*periodic_bound_ms=*/3'600'000);
    worker.start();

    rig.rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true);
    rig.rt->attach_rule("r2", file_spec("/b"), file_exists_rule("r2"), true);

    CHECK(spin_until([&] { return sent_count.load() >= 2; }, 5s));
    worker.stop();
}

namespace {

// #3980 fixture: ONE compliance send parked on a CV (lifecycle sends are instant), the
// worker running with a periodic bound so long (1 h) that only the loop's own clamps and the
// loop-tail probe can make progress, and a short send_stall_threshold so the stall is crossed
// in test time. The threshold is deliberately larger than the 200 ms offer wait plus the time
// it takes to withdraw the rule, so the first offer() RETURNS nullopt below the threshold.
//
// The destructor is the scope-exit guard: it stops the worker (no further admissions), opens
// the CV and drains the detached sends, so a REQUIRE unwind can never leave a parked send
// referencing a destroyed sink. CHECK, not REQUIRE: it may run during unwind.
constexpr std::uint64_t kOrphanPeriodicMs = 3'600'000;
constexpr std::chrono::milliseconds kOrphanStallThreshold{600};

struct ParkedComplianceSink {
    std::mutex mu;
    std::condition_variable cv;
    bool release{false};
    std::atomic<int> compliance_invocations{0};
    /// Lifecycle sends delivered (they return Sent at once). #5766 S1 reads it to prove its
    /// traffic thread produced lifecycle traffic beyond what the fixture's own startup delivered.
    std::atomic<int> lifecycle_invocations{0};
    SendResult operator()(const OutboxEntry& e) {
        if (e.domain == OutboxDomain::Lifecycle) {
            lifecycle_invocations.fetch_add(1);
            return SendResult::Sent;
        }
        compliance_invocations.fetch_add(1);
        std::unique_lock<std::mutex> lk{mu};
        cv.wait(lk, [&] { return release; });
        return SendResult::Sent;
    }
    void open() {
        {
            std::lock_guard<std::mutex> lk{mu};
            release = true;
        }
        cv.notify_all();
    }
};

struct OrphanFixture {
    JournalRig rig;
    ParkedComplianceSink sink;
    GuardianOutboxDrainWorker worker;

    OrphanFixture()
        : worker(*rig.rt, std::ref(sink), kOrphanPeriodicMs,
                 // H = 0: these tests pin the #3980 probe/clamp rules in isolation. The `disarmed`
                 // that detach_rule() enqueues would otherwise be HELD behind the running orphan
                 // (#3972), and that hold's own recheck clamp would mask the rule under test; the
                 // interaction of the two is #3972 T1.
                 {.send_stall_threshold = kOrphanStallThreshold, .cross_lane_order_hold = 0ms}) {
        enqueue_drift("cmp");
        worker.start(); // last: nothing below can throw while a send is parked
    }
    ~OrphanFixture() {
        worker.stop();
        sink.open();
        CHECK(spin_until([&] { return worker.active_send_workers() == 0; }, 5s));
    }
    OrphanFixture(const OrphanFixture&) = delete;
    OrphanFixture& operator=(const OrphanFixture&) = delete;

    /// A real compliance verdict on a fresh rule: attach compliant, then flip to drift.
    void enqueue_drift(const std::string& rule) {
        rig.reader->file = read_known(FileSnapshot{.exists = true});
        REQUIRE(rig.rt->attach_rule(rule, file_spec("/" + rule), file_exists_rule(rule), true));
        rig.reader->file = read_known(FileSnapshot{.exists = false});
        rig.rt->evaluate_key(spark_key(file_spec("/" + rule)), EvalReason::Convergence);
    }
    const GuardianOutboxSendExecutor& compliance() const {
        return worker.compliance_send_exec_for_test();
    }
    /// Barrier: the compliance send was launched, the first offer() has been entered exactly
    /// once, the send has actually ENTERED the sink (so it is parked there, not merely
    /// launched) and no stall is counted yet. `running` alone is not that: the executor sets it
    /// when it launches the send, before the detached worker reaches the sink, so a caller
    /// asserting compliance_invocations == 1 right after the barrier raced that thread (ASan,
    /// `0 == 1`).
    bool wait_parked() {
        return spin_until(
            [&] {
                return compliance().offer_calls_for_test() == 1 &&
                       compliance().in_flight_snapshot().running &&
                       sink.compliance_invocations.load() == 1 &&
                       worker.send_stall_count() == 0;
            },
            5s);
    }
};

} // namespace

TEST_CASE("#3980: an orphan stalled on an emptied compliance lane is counted and reaped by "
          "the loop-tail probe alone, and the cadence then returns to the periodic bound",
          "[spark][guardian][drain][chaos]") {
    // THE FALSIFIER. detach_rule() drops the rule's verdict from the outbox while its send is
    // still parked, so the compliance lane is EMPTY under a running send: no head means no
    // offer() ever runs again for that lane, which is the only place a stall used to be
    // counted and a finished slot reclaimed. Only the worker's per-cycle probe can do either.
    OrphanFixture f;
    REQUIRE(f.wait_parked()); // the first offer() returned nullopt below the threshold
    REQUIRE(f.sink.compliance_invocations.load() == 1);

    f.rig.rt->detach_rule("cmp");
    REQUIRE(f.rig.rt->outbox_size() == 0);
    CHECK(f.worker.send_stall_count() == 0);
    CHECK(f.compliance().offer_calls_for_test() == 1);

    // The stall is counted with offer() NEVER called again: only the probe can have done it.
    REQUIRE(spin_until([&] { return f.worker.send_stall_count() == 1; }, 5s));
    CHECK(f.compliance().offer_calls_for_test() == 1);
    CHECK(f.compliance().in_flight_snapshot().stall_counted);

    // Cadence: a COUNTED stall contributes no clamp, so the loop is back on the periodic bound
    // and stops cycling. The one justified sleep of this test: a NEGATIVE assertion ("nothing
    // happens") has no event to wait on, so it spans three recheck intervals - at the old
    // 200 ms recheck clamp the loop would have run ~3 more cycles inside it.
    REQUIRE(spin_until(
        [&] {
            return f.worker.last_computed_wait_ms_for_test() ==
                   static_cast<std::int64_t>(kOrphanPeriodicMs);
        },
        3s));
    const auto cycles = f.worker.loop_cycles_for_test();
    std::this_thread::sleep_for(3 * kGuardianSendRecheckInterval);
    CHECK(f.worker.loop_cycles_for_test() == cycles);
    CHECK(f.worker.last_computed_wait_ms_for_test() == static_cast<std::int64_t>(kOrphanPeriodicMs));

    // The send is still parked; a stale in_flight is the documented cost of "no clamp once
    // counted". Complete it and wake the loop the way the periodic tick eventually would
    // (notify() enqueues NOTHING): the probe reaps the finished slot on the emptied lane.
    CHECK(f.compliance().in_flight_snapshot().running);
    f.sink.open();
    // Let the released send actually FINISH before waking the loop. notify() wakes the loop at
    // once, and its tail probe can only reclaim a slot whose send is already done: if the
    // detached send thread has not run yet (a starved box), the probe reclaims nothing, a
    // counted stall contributes no clamp, and the next cycle is the 1 h periodic bound - so the
    // 5 s wait below would time out (#6041: 40 of 240 runs on two pinned cores). `running` is
    // `in_flight && !done`, so !running with in_flight still true is exactly "finished, not yet
    // reaped": the state the probe is documented to reclaim.
    REQUIRE(spin_until(
        [&] {
            const auto snap = f.compliance().in_flight_snapshot();
            return snap.in_flight && !snap.running;
        },
        5s));
    f.worker.notify();
    REQUIRE(spin_until([&] { return !f.compliance().in_flight_snapshot().in_flight; }, 5s));
    CHECK(f.compliance().offer_calls_for_test() == 1); // reaped by the probe, not by an offer()
    CHECK(f.worker.send_stall_count() == 1);

    // Only now does a fresh enqueue exist - and it launches (the slot really was freed).
    f.enqueue_drift("cmp2");
    REQUIRE(spin_until([&] { return f.sink.compliance_invocations.load() >= 2; }, 5s));
    CHECK(f.compliance().offer_calls_for_test() >= 2);
}

TEST_CASE("#3980: an orphan that finishes BEFORE the stall threshold is reaped on an emptied "
          "lane with no enqueue and no external wake",
          "[spark][guardian][drain][chaos]") {
    OrphanFixture f;
    REQUIRE(f.wait_parked());
    f.rig.rt->detach_rule("cmp");
    REQUIRE(f.rig.rt->outbox_size() == 0);

    // The first offer() has returned once the loop reached its tail (cycles are counted there),
    // so releasing now cannot be consumed by an offer(): the slot is an unreaped orphan.
    REQUIRE(spin_until([&] { return f.worker.loop_cycles_for_test() >= 1; }, 5s));
    f.sink.open();

    // No notify(), no enqueue: the clamp's own wake (or the tail it already ran) must reap it.
    REQUIRE(spin_until([&] { return !f.compliance().in_flight_snapshot().in_flight; }, 5s));
    CHECK(f.compliance().offer_calls_for_test() == 1);
    CHECK(f.worker.send_stall_count() == 0); // completed under the threshold: never a stall
}

TEST_CASE("#3980: below the stall threshold an orphan's wait is its remaining time to the "
          "threshold, not the 200 ms recheck",
          "[spark][guardian][drain][chaos]") {
    OrphanFixture f;
    REQUIRE(f.wait_parked());
    f.rig.rt->detach_rule("cmp");
    REQUIRE(f.rig.rt->outbox_size() == 0);

    // The first value written after the withdrawal: > the recheck interval (the orphan has most
    // of the threshold left) and <= the threshold. The old rule wrote exactly the recheck.
    const auto recheck = static_cast<std::int64_t>(kGuardianSendRecheckInterval.count());
    const auto threshold = static_cast<std::int64_t>(kOrphanStallThreshold.count());
    REQUIRE(spin_until(
        [&] {
            const auto w = f.worker.last_computed_wait_ms_for_test();
            return w > recheck && w <= threshold;
        },
        3s));
    const auto computed = f.worker.last_computed_wait_ms_for_test();
    const auto remaining_now = f.compliance().in_flight_snapshot().remaining_to_stall.count();
    CHECK(computed >= remaining_now); // remaining only shrinks after the wait was computed
    CHECK(f.worker.send_stall_count() == 0);
}

TEST_CASE("#3980: while the compliance lane still HAS a head, an uncounted in-flight send "
          "keeps the 200 ms recheck (the item-3 cliff fix is not replaced by the orphan rule)",
          "[spark][guardian][drain][chaos]") {
    OrphanFixture f;
    REQUIRE(f.wait_parked());
    // No withdrawal: the head is still queued, so offer() owns this send and the loop re-checks
    // it at the recheck interval, NOT at its remaining time to the threshold (~400 ms here).
    REQUIRE(f.rig.rt->outbox_size() == 1);
    CHECK(spin_until(
        [&] {
            return f.worker.last_computed_wait_ms_for_test() ==
                   static_cast<std::int64_t>(kGuardianSendRecheckInterval.count());
        },
        3s));
    CHECK(f.worker.send_stall_count() == 0);
}

TEST_CASE("#3972 stress: stop() raced against the loop-tail orphan reclaim never hangs or leaks a send "
          "worker",
          "[spark][guardian][drain][.stress]") {
    // The #3980 probe reaps a finished orphan from the drain thread's loop tail, and stop()
    // joins that same thread from another. Each iteration parks a compliance send, withdraws its
    // verdict (an orphan on an EMPTIED lane), waits for the first offer() to give up on it, then
    // races two actors from a start barrier: one releases the send and kicks the loop (so the
    // tail's probe has a finished slot to reclaim), the other calls stop(). Each actor first
    // yields a random number of times, so over the run the stop lands before, inside and after
    // the reclaim. Event-driven throughout: no sleep, only the barrier and yields. The 200 ms
    // offer wait inside each fixture is the iteration floor (an orphan cannot exist earlier).
    // Hidden: it is a stress run (~100 x 0.25 s), so no shard selects it; Meson runs it as `agent
    // outbox drain stress`. A positive tag filter such as '[drain]' includes the hidden cases
    // (this one and the chaos case); append ~[.] to skip them (about +25 s together).
    constexpr int kIterations = 100;
    const auto seed = std::random_device{}();
    INFO("seed " << seed);
    std::mt19937 rng{seed};
    int reclaimed_by_end = 0;
    for (int it = 0; it < kIterations; ++it) {
        INFO("iteration " << it);
        OrphanFixture f;
        REQUIRE(f.wait_parked());
        f.rig.rt->detach_rule("cmp");
        REQUIRE(f.rig.rt->outbox_size() == 0);
        // The first offer() has returned (cycles are counted at the loop tail): the parked send
        // is now an orphan on an emptied lane, reapable only by the tail probe.
        REQUIRE(spin_until([&] { return f.worker.loop_cycles_for_test() >= 1; }, 5s));

        const int yields_release = static_cast<int>(rng() % 400);
        const int yields_stop = static_cast<int>(rng() % 400);
        std::atomic<int> arrived{0};
        const auto rendezvous = [&] {
            arrived.fetch_add(1);
            while (arrived.load() < 2)
                std::this_thread::yield();
        };
        std::thread releaser([&] {
            rendezvous();
            for (int i = 0; i < yields_release; ++i)
                std::this_thread::yield();
            f.sink.open();
            f.worker.notify();
        });
        rendezvous();
        for (int i = 0; i < yields_stop; ++i)
            std::this_thread::yield();
        const auto t_stop = std::chrono::steady_clock::now();
        f.worker.stop();
        const auto stop_took = std::chrono::steady_clock::now() - t_stop;
        releaser.join();

        // CHECK from here on: nothing may unwind past a joined thread.
        CHECK(stop_took < 5s);
        CHECK(spin_until([&] { return f.worker.active_send_workers() == 0; }, 5s));
        reclaimed_by_end += !f.compliance().in_flight_snapshot().in_flight;
    }
    WARN("#3972 stress: " << reclaimed_by_end << " of " << kIterations
                  << " iterations had the orphan reclaimed before stop() returned");
}

// ---------------------------------------------------------------------------
// #3972: the bounded SYMMETRIC seq-ordered cross-lane launch hold.
//
// Every test here runs the real worker against a real GuardianSparkRuntime with H = kHold
// (600 ms) and N = 2 unless it names kRoomyHold / kMidHold / kUnreachedHold below (the
// production H is 1 s / N 64; tests override), and a sink that RECORDS the order and time of
// every invocation.
// Sends are CV-gated per lane, so "this entry has not been invoked" is an event, never a sleep.
// The direct tests (no start()) drive wrapped_send_for_test() with hand-built entries: with no
// drain thread there is no probe either, which is what lets them pin "running, not in_flight"
// and the seq == 0 fail-open deterministically.
// ---------------------------------------------------------------------------

namespace {

constexpr std::chrono::milliseconds kHold{600};
constexpr std::size_t kAllowance = 2;
// Holds for the tests whose setup must finish INSIDE the hold, on a wall clock: T2 (twenty 10 ms
// sends), T3 (two 200 ms offer waits before the third denial), T4 (the second launch within the
// carried-over allowance) and CH-4 (four denied passes before the swap). At kHold (600 ms) those
// have 200-400 ms of slack, which a CI runner sharing a machine with another job does not
// provide: a run there got through about 13 of T2's 20 sends before the hold expired (4-5x
// slower than idle). The assertions that compare against the hold are written in terms of it, so
// what each test pins is the same; only the headroom changes.
//   kRoomyHold     - T3 and CH-4 wait the hold out, so it costs that much wall time per test.
//   kMidHold       - T4 waits out TWO holds (c1, then c3), so about 7-8 s of wall time; 3 s still
//                    leaves its c2 - c1 check 2.5 s (about 5x its idle ~0.5 s) of headroom.
//   kUnreachedHold - T2 never reaches the hold (it asserts no release), so it costs nothing.
constexpr std::chrono::milliseconds kRoomyHold{5000};
constexpr std::chrono::milliseconds kMidHold{3000};
constexpr std::chrono::milliseconds kUnreachedHold{30000};
constexpr std::size_t kLifecycleIdx = 0;
constexpr std::size_t kComplianceIdx = 1;
constexpr std::size_t lane_idx(OutboxDomain d) { return d == OutboxDomain::Lifecycle ? 0 : 1; }

struct HoldSink {
    struct Ev {
        bool end{false};
        OutboxDomain domain{OutboxDomain::Compliance};
        std::uint64_t seq{0};
        std::string rule;
        std::string kind; ///< lifecycle_kind, or "verdict" for compliance
        std::chrono::steady_clock::time_point at;
    };
    std::mutex mu;
    std::condition_variable cv;
    int permits[2]{-1, -1};                 ///< per lane; -1 = open, 0 = park, n = let n through
    std::chrono::milliseconds delay[2]{0ms, 0ms};
    std::atomic<bool> throws[2]{false, false}; ///< atomic: the #3972 chaos case clears it while the worker runs
    bool link_up{true};                     ///< false: every send Retains (never logged as started)
    std::size_t retained[2]{0, 0};
    std::vector<Ev> log;
    std::function<void(const OutboxEntry&)> on_compliance_start; ///< runs outside the lock
    /// Models GuardianEngine's stream_write_mu_ (the #3972 chaos case UP-13): when set, every send
    /// holds it from just after its start event to just before returning. Set before start().
    std::mutex* stream_mu{nullptr};

    SendResult operator()(const OutboxEntry& e) {
        const auto ln = lane_idx(e.domain);
        const auto make = [&](bool end) {
            return Ev{end, e.domain, e.seq, e.rule_id,
                      e.domain == OutboxDomain::Lifecycle ? e.lifecycle_kind : "verdict",
                      std::chrono::steady_clock::now()};
        };
        {
            std::lock_guard<std::mutex> lk{mu};
            if (!link_up) {
                ++retained[ln];
                return SendResult::Retain;
            }
            log.push_back(make(false));
        }
        if (ln == kComplianceIdx && on_compliance_start)
            on_compliance_start(e);
        if (throws[ln])
            throw std::runtime_error("hold test: injected send throw");
        std::unique_lock<std::mutex> stream_lk;
        if (stream_mu)
            stream_lk = std::unique_lock<std::mutex>{*stream_mu};
        std::unique_lock<std::mutex> lk{mu};
        cv.wait(lk, [&] { return permits[ln] != 0; });
        if (permits[ln] > 0)
            --permits[ln];
        const auto d = delay[ln];
        lk.unlock();
        if (d.count() > 0)
            std::this_thread::sleep_for(d);
        lk.lock();
        log.push_back(make(true));
        return SendResult::Sent;
    }
    void set_permits(std::size_t ln, int n) {
        {
            std::lock_guard<std::mutex> lk{mu};
            permits[ln] = n;
        }
        cv.notify_all();
    }
    void open_all() {
        {
            std::lock_guard<std::mutex> lk{mu};
            permits[0] = permits[1] = -1;
        }
        cv.notify_all();
    }
    void set_link(bool up) {
        std::lock_guard<std::mutex> lk{mu};
        link_up = up;
    }
    std::vector<Ev> snapshot() {
        std::lock_guard<std::mutex> lk{mu};
        return log;
    }
    std::size_t n_started(OutboxDomain d) {
        std::lock_guard<std::mutex> lk{mu};
        std::size_t n = 0;
        for (const auto& ev : log)
            n += !ev.end && lane_idx(ev.domain) == lane_idx(d);
        return n;
    }
    std::size_t n_ended(OutboxDomain d) {
        std::lock_guard<std::mutex> lk{mu};
        std::size_t n = 0;
        for (const auto& ev : log)
            n += ev.end && lane_idx(ev.domain) == lane_idx(d);
        return n;
    }
    std::size_t n_retained(OutboxDomain d) {
        std::lock_guard<std::mutex> lk{mu};
        return retained[lane_idx(d)];
    }
    /// The nth (0-based) START event of a lane; nullopt if it has not happened.
    std::optional<Ev> nth_start(OutboxDomain d, std::size_t nth) {
        std::lock_guard<std::mutex> lk{mu};
        for (const auto& ev : log)
            if (!ev.end && lane_idx(ev.domain) == lane_idx(d) && nth-- == 0)
                return ev;
        return std::nullopt;
    }
    std::optional<Ev> nth_end(OutboxDomain d, std::size_t nth) {
        std::lock_guard<std::mutex> lk{mu};
        for (const auto& ev : log)
            if (ev.end && lane_idx(ev.domain) == lane_idx(d) && nth-- == 0)
                return ev;
        return std::nullopt;
    }
};

/// Index in `log` of the first (start|end) event matching domain + seq; log.size() if none.
std::size_t ev_index(const std::vector<HoldSink::Ev>& log, bool end, OutboxDomain d, std::uint64_t seq) {
    for (std::size_t i = 0; i < log.size(); ++i)
        if (log[i].end == end && log[i].domain == d && log[i].seq == seq)
            return i;
    return log.size();
}

struct HoldRig {
    std::shared_ptr<FakeReader> reader{std::make_shared<FakeReader>()};
    std::shared_ptr<GuardianSparkRuntime> rt{
        std::make_shared<GuardianSparkRuntime>(reader, std::make_shared<FakeBackend>())};
    HoldSink sink;
    std::unique_ptr<GuardianOutboxDrainWorker> worker;

    explicit HoldRig(std::uint64_t periodic_ms = 20, std::chrono::milliseconds hold = kHold,
                     std::size_t allowance = kAllowance,
                     std::chrono::milliseconds drain_max_wall = kGuardianDrainMaxWall) {
        GuardianMaintenanceConfig cfg;
        cfg.drain_max_wall = drain_max_wall;
        cfg.cross_lane_order_hold = hold;
        cfg.cross_lane_release_allowance = allowance;
        worker = std::make_unique<GuardianOutboxDrainWorker>(*rt, std::ref(sink), periodic_ms, cfg);
    }
    /// Scope-exit guard: stop admissions, open every gate, then wait the detached sends out so
    /// a REQUIRE unwind can never leave a parked send referencing a destroyed sink.
    ~HoldRig() {
        worker->stop();
        sink.open_all();
        CHECK(spin_until([&] { return worker->active_send_workers() == 0; }, 5s));
    }
    HoldRig(const HoldRig&) = delete;
    HoldRig& operator=(const HoldRig&) = delete;

    void start() { worker->start(); }
    /// Raw helpers (no Catch2 macros: T2b calls them from a detached send thread).
    bool arm(const std::string& rule) {
        reader->file = read_known(FileSnapshot{.exists = true}); // attaches compliant: no verdict
        return rt->attach_rule(rule, file_spec("/" + rule), file_exists_rule(rule), true).has_value();
    }
    void verdict(const std::string& rule) { // a drift edge: one (younger) compliance entry
        reader->file = read_known(FileSnapshot{.exists = false});
        rt->evaluate_key(spark_key(file_spec("/" + rule)), EvalReason::Convergence);
    }
    /// One lifecycle `armed` and nothing else.
    void lifecycle_only(const std::string& rule) { REQUIRE(arm(rule)); }
    /// A lifecycle `armed`, then (younger) a compliance drift verdict on the same rule.
    void drift(const std::string& rule) {
        lifecycle_only(rule);
        verdict(rule);
    }
    const GuardianOutboxSendExecutor& compliance() const { return worker->compliance_send_exec_for_test(); }
    const GuardianOutboxSendExecutor& lifecycle() const { return worker->lifecycle_send_exec_for_test(); }
};

OutboxEntry hand_entry(OutboxDomain d, std::uint64_t seq, const std::string& id) {
    OutboxEntry e;
    e.domain = d;
    e.seq = seq;
    e.event_id = id;
    e.rule_id = id;
    e.lifecycle_kind = d == OutboxDomain::Lifecycle ? "armed" : "";
    return e;
}

/// Wait until `until` (a duration IS the property under test in the few places this is used).
bool wait_until_time(std::chrono::steady_clock::time_point until) {
    return spin_until([&] { return std::chrono::steady_clock::now() >= until; }, 30s);
}

} // namespace

TEST_CASE("#3972 T1: a lifecycle entry younger than a compliance ORPHAN is held until the "
          "orphan's send returns",
          "[spark][guardian][drain][order]") {
    // The #5690 direction. detach_rule() withdraws the rule's verdict (the lane EMPTIES under a
    // running send) and enqueues the rule's `disarmed`. Nothing is PENDING in the compliance
    // lane - only the running term of the predicate can hold the younger lifecycle entry.
    HoldRig f;
    f.sink.set_permits(kComplianceIdx, 0);
    f.drift("cmp");
    f.start();
    REQUIRE(spin_until([&] {
        return f.sink.n_started(OutboxDomain::Compliance) == 1 && f.compliance().in_flight_snapshot().running;
    }));
    const auto verdict_seq = f.sink.nth_start(OutboxDomain::Compliance, 0)->seq;

    f.rt->detach_rule("cmp");
    REQUIRE(f.rt->outbox_size() == 0); // orphan: running, no longer pending
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Lifecycle) >= 1; }));
    CHECK(f.worker->last_blocker_seq_for_test(OutboxDomain::Lifecycle) == verdict_seq);
    CHECK(f.sink.n_started(OutboxDomain::Lifecycle) == 1); // only cmp's `armed`; `disarmed` is held
    CHECK(f.worker->cross_lane_order_release_count() == 0);

    f.sink.set_permits(kComplianceIdx, -1); // the orphan's send returns (well inside H)
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) == 2; }));
    const auto log = f.sink.snapshot();
    const auto disarmed_seq = f.sink.nth_start(OutboxDomain::Lifecycle, 1)->seq;
    CHECK(f.sink.nth_start(OutboxDomain::Lifecycle, 1)->kind == "disarmed");
    CHECK(ev_index(log, true, OutboxDomain::Compliance, verdict_seq) <
          ev_index(log, false, OutboxDomain::Lifecycle, disarmed_seq));
    CHECK(f.worker->cross_lane_order_release_count() == 0); // released by COMPLETION, not by H
}

TEST_CASE("#3972 T1b: the same held entry is released by H when the orphan never returns",
          "[spark][guardian][drain][order]") {
    HoldRig f;
    f.sink.set_permits(kComplianceIdx, 0);
    f.drift("cmp");
    f.start();
    REQUIRE(spin_until([&] {
        return f.sink.n_started(OutboxDomain::Compliance) == 1 && f.compliance().in_flight_snapshot().running;
    }));
    const auto t0 = std::chrono::steady_clock::now(); // strictly before the first denial
    f.rt->detach_rule("cmp");
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) == 2; }));
    const auto released_at = f.sink.nth_start(OutboxDomain::Lifecycle, 1)->at;
    CHECK(released_at - t0 >= kHold); // the clock starts at a denial that is after t0
    CHECK(f.sink.n_ended(OutboxDomain::Compliance) == 0); // the orphan is STILL parked
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->cross_lane_order_release_count() == 1);
}

TEST_CASE("#3972 T1c: a send that is done but not yet reclaimed no longer blocks (running, "
          "not in_flight)",
          "[spark][guardian][drain][order]") {
    // No start(): no drain thread, so no probe, so the finished orphan stays in_flight.
    HoldRig f(20, std::chrono::hours{1});
    f.sink.set_permits(kComplianceIdx, 0);
    const auto c = hand_entry(OutboxDomain::Compliance, 2, "c-1");
    const auto l = hand_entry(OutboxDomain::Lifecycle, 3, "l-1");
    CHECK(f.worker->wrapped_send_for_test(c) == SendResult::Retain); // parked past the 200 ms wait
    REQUIRE(f.compliance().in_flight_snapshot().running);
    CHECK(f.worker->wrapped_send_for_test(l) == SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.sink.n_started(OutboxDomain::Lifecycle) == 0);

    f.sink.set_permits(kComplianceIdx, -1);
    REQUIRE(spin_until([&] { return !f.compliance().in_flight_snapshot().running; }));
    CHECK(f.compliance().in_flight_snapshot().in_flight); // done, unconsumed, unreclaimed
    CHECK(f.worker->wrapped_send_for_test(l) == SendResult::Sent);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
}

TEST_CASE("#3972 T2: a compliance entry waits for EVERY older lifecycle send (pending term), "
          "and lifecycle order stays monotone",
          "[spark][guardian][drain][order]") {
    // The lifecycle backlog is larger than one drain_max_wall slice, so several passes run; the
    // verdict is denied each time its lane is offered. Between two lifecycle sends the lifecycle
    // executor is idle (nothing RUNNING) - only the pending term keeps the verdict back.
    // The hold must NOT be what releases the verdict (the last CHECK asserts no release), so it
    // is far longer than any plausible time for twenty 10 ms sends; the pending term alone
    // orders them.
    HoldRig f(20, kUnreachedHold, kAllowance, /*drain_max_wall=*/60ms);
    f.sink.delay[kLifecycleIdx] = 10ms;
    for (int i = 0; i < 20; ++i)
        f.lifecycle_only("lc" + std::to_string(i));
    f.drift("cmp");
    f.start();
    // Liveness deadlines only (the assertions below carry the ordering). They are explicit
    // because the default 5 s is not enough on a heavily throttled runner.
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) >= 1; },
                       3 * kRoomyHold));
    REQUIRE(
        spin_until([&] { return f.sink.n_ended(OutboxDomain::Lifecycle) >= 21; }, 3 * kRoomyHold));

    const auto log = f.sink.snapshot();
    const auto verdict_seq = f.sink.nth_start(OutboxDomain::Compliance, 0)->seq;
    const auto verdict_start = ev_index(log, false, OutboxDomain::Compliance, verdict_seq);
    std::uint64_t prev = 0;
    for (std::size_t i = 0; i < log.size(); ++i) {
        const auto& ev = log[i];
        if (ev.domain != OutboxDomain::Lifecycle)
            continue;
        if (!ev.end) {
            CHECK(ev.seq > prev); // lifecycle FIFO unchanged
            prev = ev.seq;
        }
        if (ev.end && ev.seq < verdict_seq)
            CHECK(i < verdict_start); // every older lifecycle send returned before the verdict
    }
    CHECK(f.worker->cross_lane_order_release_count() == 0); // ordered by the hold, not released
}

TEST_CASE("#3972 T2b: an arm and verdict injected from inside a compliance send still reach the "
          "wire in enqueue order",
          "[spark][guardian][drain][order]") {
    // The injection runs on the detached send worker while that send sits inside its offer wait
    // (it takes only registry_mu_/outbox_mu_, never the engine mtx_, so it is legal there). The
    // new rule's `armed` (lifecycle, younger than the running verdict) must not overtake it.
    // Declared BEFORE the rig: the rig's destructor waits the detached send out, and that send's
    // on_compliance_start reads `injected`, so it must outlive the rig.
    std::atomic<bool> injected{false};
    HoldRig f;
    f.sink.delay[kComplianceIdx] = 100ms;
    f.sink.on_compliance_start = [&](const OutboxEntry&) {
        if (injected.exchange(true))
            return;
        f.arm("late");
        f.verdict("late");
    };
    f.drift("cmp");
    f.start();
    REQUIRE(spin_until([&] { return f.sink.n_ended(OutboxDomain::Compliance) >= 2; }));

    const auto log = f.sink.snapshot();
    const auto cmp_verdict = f.sink.nth_start(OutboxDomain::Compliance, 0)->seq;
    const auto late_verdict = f.sink.nth_start(OutboxDomain::Compliance, 1)->seq;
    std::uint64_t late_armed = 0;
    for (const auto& ev : log)
        if (!ev.end && ev.domain == OutboxDomain::Lifecycle && ev.rule == "late")
            late_armed = ev.seq;
    REQUIRE(late_armed != 0);
    CHECK(ev_index(log, true, OutboxDomain::Compliance, cmp_verdict) <
          ev_index(log, false, OutboxDomain::Lifecycle, late_armed));
    CHECK(ev_index(log, true, OutboxDomain::Lifecycle, late_armed) <
          ev_index(log, false, OutboxDomain::Compliance, late_verdict));
}

TEST_CASE("#3972 T3: the hold clock is cumulative across changing blocker identities",
          "[spark][guardian][drain][order]") {
    // Three lifecycle sends, each parked until THIS test lets it go, and only once the
    // compliance lane has been denied behind exactly that send (so each outlasted the 200 ms
    // offer wait and was seen RUNNING). A per-send timer would restart at every new blocker and
    // never reach H; the cumulative clock releases compliance H after the FIRST denial, while the
    // third send is still parked.
    HoldRig f(20, kRoomyHold);
    f.sink.set_permits(kLifecycleIdx, 0);
    for (int i = 0; i < 3; ++i)
        f.lifecycle_only("lc" + std::to_string(i));
    f.drift("cmp");
    const auto t0 = std::chrono::steady_clock::now(); // before the first denial
    f.start();

    for (std::size_t k = 0; k < 2; ++k) {
        REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) > k; }));
        const auto seq = f.sink.nth_start(OutboxDomain::Lifecycle, k)->seq;
        REQUIRE(spin_until([&] {
            return f.worker->last_blocker_seq_for_test(OutboxDomain::Compliance) == seq;
        }));
        f.sink.set_permits(kLifecycleIdx, 1); // let exactly this one return
    }
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) > 2; }));
    const auto third = f.sink.nth_start(OutboxDomain::Lifecycle, 2)->seq;
    REQUIRE(spin_until(
        [&] { return f.worker->last_blocker_seq_for_test(OutboxDomain::Compliance) == third; }));
    const auto third_denied_at = std::chrono::steady_clock::now(); // >= the denial itself
    REQUIRE(f.worker->releases_for_test(OutboxDomain::Compliance) == 0);

    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 1; },
                       3 * kRoomyHold));
    const auto released_at = f.sink.nth_start(OutboxDomain::Compliance, 0)->at;
    CHECK(released_at - t0 >= kRoomyHold); // never before H of cumulative holding
    // But not H from the THIRD: a per-send timer would release >= kRoomyHold after it. The slack
    // is capped at kHold / 4 (150 ms), NOT at a fraction of the hold in use: the real gap between
    // the first and the third denial is a fixed ~2 x 200 ms of offer waits, whatever H is, so a
    // cap that grows with H (kRoomyHold / 4 = 1.25 s) would, at kSpinScale 6 under a sanitizer,
    // push the bound below the expected release. (An uncapped 100 ms * 6 does the same, and
    // ASan and TSan both failed the check that way before the cap existed.)
    CHECK(released_at - third_denied_at <
          kRoomyHold - std::min<std::chrono::milliseconds>(100ms * kSpinScale, kHold / 4));
    CHECK(f.sink.n_ended(OutboxDomain::Lifecycle) == 2);    // the third send is still parked
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
}

TEST_CASE("#3972 T4: a release is an ALLOWANCE of N launches that persists across passes, then "
          "a further H is needed",
          "[spark][guardian][drain][order]") {
    // Lifecycle parked forever (the blocker). Three compliance verdicts whose sends take 300 ms
    // (> the 200 ms offer wait, so each spans pass boundaries). N = 2.
    constexpr auto kWait = 3 * kMidHold; // liveness deadlines only, not timing assertions
    HoldRig f(20, kMidHold);
    f.sink.set_permits(kLifecycleIdx, 0);
    f.sink.delay[kComplianceIdx] = 300ms;
    f.lifecycle_only("L");
    f.drift("c1");
    f.drift("c2");
    f.drift("c3");
    const auto t0 = std::chrono::steady_clock::now();
    f.start();

    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) >= 1; }, kWait));
    const auto c1 = f.sink.nth_start(OutboxDomain::Compliance, 0)->at;
    CHECK(c1 - t0 >= kMidHold);
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) >= 2; }, kWait));
    const auto c2 = f.sink.nth_start(OutboxDomain::Compliance, 1)->at;
    // The allowance carried over: no second H. c2 starts about one 300 ms send plus a pass
    // (~0.5 s idle) after c1; without the carry-over c2 would wait a further H after c1's send
    // ends, i.e. at least 300 ms + H after c1. A bound of exactly H separates the two by that
    // fixed 300 ms send (the sink sleeps at least that long, so load cannot shrink it) and has
    // H - 0.5 s of room on the passing side. A bound of the form H - x would shrink as
    // kSpinScale grows; H does not.
    CHECK(c2 - c1 < kMidHold);
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);

    REQUIRE(spin_until([&] { return f.sink.n_ended(OutboxDomain::Compliance) >= 2; }, kWait));
    const auto c2_end = f.sink.nth_end(OutboxDomain::Compliance, 1)->at;
    const auto d0 = f.worker->denials_for_test(OutboxDomain::Compliance);
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) > d0; },
                       kWait));
    CHECK(f.sink.n_started(OutboxDomain::Compliance) == 2); // the third is held again
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) >= 3; }, kWait));
    CHECK(f.sink.nth_start(OutboxDomain::Compliance, 2)->at - c2_end >= kMidHold);
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 2);
}

TEST_CASE("#3972 T4b: a leftover allowance is cleared when the lane next finds no blocker",
          "[spark][guardian][drain][order]") {
    // Release with N = 2, use ONE launch, let the blocker complete and the lane run unblocked,
    // then introduce a NEW older lifecycle entry. The leftover unit must not pre-authorise an
    // overtake of it: the verdict is denied and waits a fresh H.
    HoldRig f;
    f.sink.set_permits(kLifecycleIdx, 0);
    f.lifecycle_only("L");
    f.drift("c1");
    f.start();
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 1; }));
    REQUIRE(f.worker->releases_for_test(OutboxDomain::Compliance) == 1); // allowance 2 -> 1 left

    f.sink.set_permits(kLifecycleIdx, -1); // the blocker completes, the lifecycle backlog drains
    REQUIRE(spin_until([&] { return f.sink.n_ended(OutboxDomain::Lifecycle) >= 2; }));
    f.lifecycle_only("c2"); // ships first, so c2's verdict is offered with NO blocker
    REQUIRE(spin_until([&] { return f.sink.n_ended(OutboxDomain::Lifecycle) >= 3; }));
    f.verdict("c2");
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 2; }));

    f.sink.set_permits(kLifecycleIdx, 0); // a new older lifecycle entry that sticks
    const auto t_pre = std::chrono::steady_clock::now();
    f.lifecycle_only("c3");
    REQUIRE(spin_until([&] {
        return f.sink.n_started(OutboxDomain::Lifecycle) == 4 && f.lifecycle().in_flight_snapshot().running;
    }));
    f.verdict("c3"); // younger than the parked `armed`
    const auto d0 = f.worker->denials_for_test(OutboxDomain::Compliance);
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) > d0; }));
    CHECK(f.sink.n_started(OutboxDomain::Compliance) == 2); // no leftover unit let it through
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 3; }));
    CHECK(f.sink.nth_start(OutboxDomain::Compliance, 2)->at - t_pre >= kHold);
}

TEST_CASE("#3972 T4c: a leftover allowance is cleared when the held lane EMPTIES, so a new "
          "entry behind the same blocker waits a fresh H",
          "[spark][guardian][drain][order]") {
    // Release with N = 2, use ONE launch, let that entry leave the compliance lane (the lane
    // EMPTIES), then enqueue a NEW compliance entry behind the SAME older, still-running
    // lifecycle blocker. An episode ends when the lane empties, so the leftover unit must not
    // let the new entry overtake: it is denied and needs a further H (a second release).
    HoldRig f;
    f.sink.set_permits(kLifecycleIdx, 0);
    f.lifecycle_only("L");
    f.drift("c1");
    f.start();
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 1; }));
    REQUIRE(f.worker->releases_for_test(OutboxDomain::Compliance) == 1); // allowance 2 -> 1 left
    REQUIRE(spin_until([&] {
        return f.sink.n_ended(OutboxDomain::Compliance) == 1 && f.rt->outbox_size() == 0;
    })); // c1 shipped and left the lane: it is EMPTY, the blocker `L` is still parked

    REQUIRE(f.arm("c2"));
    const auto t_pre = std::chrono::steady_clock::now();
    const auto d0 = f.worker->denials_for_test(OutboxDomain::Compliance);
    f.verdict("c2"); // a new compliance entry, younger than the parked `L`
    REQUIRE(spin_until([&] {
        return f.worker->denials_for_test(OutboxDomain::Compliance) > d0 ||
               f.sink.n_started(OutboxDomain::Compliance) >= 2;
    }));
    CHECK(f.sink.n_started(OutboxDomain::Compliance) == 1); // the stale unit let nothing through
    CHECK(f.worker->denials_for_test(OutboxDomain::Compliance) > d0);
    CHECK(f.worker->cross_lane_order_release_count() == 1);

    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 2; }));
    CHECK(f.sink.nth_start(OutboxDomain::Compliance, 1)->at - t_pre >= kHold);
    CHECK(f.worker->cross_lane_order_release_count() == 2);
}

TEST_CASE("#3972 T4d: a leftover allowance is cleared by the no-blocker branch itself, with the "
          "lane never emptying",
          "[spark][guardian][drain][order]") {
    // T4b cannot pin the `!blocked` clear: its lane empties between the release and the new
    // blocker, so the epoch clause would clear the allowance even if the branch did not. Here the
    // lifecycle lane is driven call by call with hand-fed entries, which never move the real
    // empty epoch, so only the no-blocker branch can clear the leftover unit (H = 0, N = 3).
    HoldRig f(20, 0ms, 3);
    f.sink.set_permits(kComplianceIdx, 0);
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain); // older compliance send parks

    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain); // denied: hold clock starts
    CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Sent);   // released: allowance 3 -> 2
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);

    f.sink.set_permits(kComplianceIdx, -1); // the blocker finishes and is consumed
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Sent);
    // No blocker now: this launch must clear the leftover allowance.
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 8, "l-8")) ==
          SendResult::Sent);

    // A NEW older compliance send parks; a younger lifecycle entry behind it must be denied, not
    // let through on the allowance left over from the earlier episode.
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Compliance, 9, "c-9")) ==
          SendResult::Retain);
    const auto d0 = f.worker->denials_for_test(OutboxDomain::Lifecycle);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 10, "l-10")) ==
          SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == d0 + 1);
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1); // no second release yet
}

TEST_CASE("#3972 T5: a lane that EMPTIES mid-episode restarts its hold clock",
          "[spark][guardian][drain][order]") {
    HoldRig f;
    f.sink.set_permits(kLifecycleIdx, 0);
    f.lifecycle_only("L");
    f.drift("c1");
    f.start();
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) >= 1; }));
    // Let a good part of H pass on c1's clock (the duration IS the property here).
    REQUIRE(wait_until_time(std::chrono::steady_clock::now() + 350ms));
    REQUIRE(f.sink.n_started(OutboxDomain::Compliance) == 0);

    f.rt->detach_rule("c1"); // the compliance lane empties
    REQUIRE(f.rt->outbox_size() == 0);
    const auto t_pre = std::chrono::steady_clock::now();
    f.drift("c2"); // a different entry, a different episode
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 1; }));
    CHECK(f.sink.nth_start(OutboxDomain::Compliance, 0)->at - t_pre >= kHold);
}

TEST_CASE("#3972 T5b: continuous coalescing of the held entry neither resets nor postpones "
          "the clock",
          "[spark][guardian][drain][order]") {
    HoldRig f;
    f.sink.set_permits(kLifecycleIdx, 0);
    f.lifecycle_only("L");
    f.drift("c1");
    const auto t0 = std::chrono::steady_clock::now();
    f.start();
    // A fresh verdict edge on the SAME rule every ~40 ms: each coalesces over the pending entry
    // (latest wins, new seq, same position), so the lane never empties.
    int i = 0;
    while (f.sink.n_started(OutboxDomain::Compliance) == 0 &&
           std::chrono::steady_clock::now() - t0 < 10s) {
        f.reader->file = read_known(FileSnapshot{.exists = (i++ % 2 == 1)});
        f.rt->evaluate_key(spark_key(file_spec("/c1")), EvalReason::Convergence);
        std::this_thread::sleep_for(40ms);
    }
    REQUIRE(f.sink.n_started(OutboxDomain::Compliance) >= 1);
    const auto released_at = f.sink.nth_start(OutboxDomain::Compliance, 0)->at;
    CHECK(released_at - t0 >= kHold);
    CHECK(released_at - t0 < kHold + 1000ms * kSpinScale);
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
}

TEST_CASE("item 4 regression: a stalled lifecycle send holds a YOUNGER compliance entry for "
          "at most H, then compliance is released (#3972 T6a)",
          "[spark][guardian][drain][chaos][order]") {
    // #3847/#2233 item 4 (Gate 4 UP-1): a stalled lifecycle send must not starve compliance
    // FOREVER - lifecycle and compliance have their own executors precisely so one lane's stuck
    // send cannot silence the other. #3972 refines the property into a BOUNDED one: the verdict
    // is YOUNGER than the stuck lifecycle entry, so compliance is held for H (never longer), then
    // released while the lifecycle send is STILL running. (Before #3972 this test asserted the
    // unbounded inverse - compliance ships immediately - which is exactly the cross-lane wire
    // reordering #3972 closes for every case where the older send is not stuck.)
    HoldRig f;
    f.sink.set_permits(kLifecycleIdx, 0); // lifecycle is stalled INDEFINITELY (CV-gated)
    f.start();

    f.lifecycle_only("r1"); // OLDER: r1's `armed`, which now parks
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) >= 1; }));

    const auto t_pre = std::chrono::steady_clock::now();
    f.drift("cmp"); // YOUNGER: a real drift verdict on a separate rule
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) >= 1; }));
    CHECK(f.sink.n_started(OutboxDomain::Compliance) == 0); // held: the older send is running

    // Bounded: released after H with the lifecycle send STILL parked, never released early.
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) >= 1; }));
    CHECK(f.sink.nth_start(OutboxDomain::Compliance, 0)->at - t_pre >= kHold);
    CHECK(f.sink.n_started(OutboxDomain::Lifecycle) == 1);
    CHECK(f.sink.n_ended(OutboxDomain::Lifecycle) == 0);
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
}

TEST_CASE("#3972 T6b: the hold is symmetric - a YOUNGER lifecycle entry is held behind a "
          "stalled OLDER compliance send, for at most H",
          "[spark][guardian][drain][order]") {
    HoldRig f;
    f.sink.set_permits(kComplianceIdx, 0);
    f.drift("cmp"); // `armed` ships; the verdict (older than what follows) parks
    f.start();
    REQUIRE(spin_until([&] {
        return f.sink.n_started(OutboxDomain::Compliance) == 1 && f.compliance().in_flight_snapshot().running;
    }));
    REQUIRE(f.sink.n_started(OutboxDomain::Lifecycle) == 1);

    const auto t_pre = std::chrono::steady_clock::now();
    f.lifecycle_only("r1"); // higher seq than the parked verdict
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Lifecycle) >= 1; }));
    CHECK(f.sink.n_started(OutboxDomain::Lifecycle) == 1); // held

    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) == 2; }));
    CHECK(f.sink.nth_start(OutboxDomain::Lifecycle, 1)->at - t_pre >= kHold);
    CHECK(f.sink.n_ended(OutboxDomain::Compliance) == 0); // compliance still parked
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
}

TEST_CASE("#3972 T7: a permanently throwing lifecycle head holds compliance for H, then "
          "compliance ships",
          "[spark][guardian][drain][order]") {
    HoldRig f;
    f.sink.throws[kLifecycleIdx] = true;
    f.drift("cmp"); // `armed` (throws every attempt), then the younger verdict
    const auto t0 = std::chrono::steady_clock::now();
    f.start();
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) >= 1; }));
    CHECK(f.sink.n_started(OutboxDomain::Compliance) == 0);

    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) >= 1; }));
    CHECK(f.sink.nth_start(OutboxDomain::Compliance, 0)->at - t0 >= kHold);
    CHECK(f.rt->send_exception_count() >= 1); // the throws were counted, not swallowed
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
}

TEST_CASE("CH-4: the hold clock is per LANE and cumulative - a head swap inside the episode "
          "does not restart it",
          "[spark][guardian][drain][order]") {
    // PINS THE INTENDED SEMANTICS (the GUARANTEE comment in
    // GuardianSparkRuntime::drain_bounded(), guardian_spark_runtime.cpp, and the comment in
    // GuardianOutboxDrainWorker::wrapped_send()), not an accident: the
    // clock measures how long the LANE has been continuously denied, from its first denial in
    // the episode. It is reset only by (a) no blocker, (b) the lane EMPTYING (epoch change) or
    // (c) a release; wrapped_send() sets it on the first denial only (`if (!h.held_since)`) and
    // keys nothing on the head's identity. So when the held head C(a) is withdrawn late in the
    // episode and a younger C(b) takes its place WITHOUT the lane ever emptying, C(b) is released
    // after the REMAINDER of H, not after a fresh H. A per-entry clock would let a producer that
    // keeps replacing the head postpone the release indefinitely.
    //
    // WHEN the swap lands: a pass costs ~200 ms (the lifecycle offer waits out the parked send
    // before the compliance phase runs), so a swap at 0.9 H would be followed by no denial at all
    // before the release instant, and a clock that restarted on a new head could not be told
    // apart. The swap is therefore anchored on the 4th denial (~0.12 H of the cumulative clock at
    // H = 5 s, an idle machine; it needs about 3 passes, so the hold must outlast that on a loaded
    // one), which leaves at least one more denied pass on the NEW head before H runs out.
    constexpr std::chrono::milliseconds H = kRoomyHold;
    HoldRig f(20, H);
    f.sink.set_permits(kLifecycleIdx, 0); // the blocker: an OLDER lifecycle send parked forever
    f.lifecycle_only("L");
    f.drift("a"); // C(a): the head that will be withdrawn
    f.drift("b"); // C(b): younger, same lane, stays pending
    const auto t0 = std::chrono::steady_clock::now(); // before the first denial
    f.start();
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) >= 4; }));
    REQUIRE(f.sink.n_started(OutboxDomain::Compliance) == 0);
    REQUIRE(f.worker->releases_for_test(OutboxDomain::Compliance) == 0);

    const auto t_swap = std::chrono::steady_clock::now();
    f.rt->detach_rule("a"); // drop_rule removes C(a); C(b) remains, so the lane never empties
    REQUIRE(f.rt->outbox_size() == 1);
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 1; }, 3 * H));
    const auto released = f.sink.nth_start(OutboxDomain::Compliance, 0);
    CHECK(released->rule == "b");
    CHECK(released->at - t0 >= H); // never before a full cumulative H
    // The remainder, not a fresh H: a clock restarted by the swap would release >= H after it.
    // Expected gap: the rest of the episode (H minus the ~0.6 s the swap waited for its 4th
    // denial) plus at most one pass (~0.2 s), i.e. about H - 0.6 s to H - 0.4 s. A clock restarted
    // by the swap starts counting at a denial AFTER the swap, so it releases at least H after it;
    // H - 100 ms therefore separates the two with ~300 ms to spare on the passing side, and it
    // is absolute because a fraction of H would eat that room as H grows.
    CHECK(released->at - t_swap < H - 100ms);
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
}

TEST_CASE("#3972 T8: link down - nothing overtakes; link up - wire order is enqueue order",
          "[spark][guardian][drain][order]") {
    HoldRig f;
    f.sink.set_link(false);
    f.lifecycle_only("a");
    f.drift("b");
    f.drift("c"); // armed/verdict interleaved across both lanes
    f.start();
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) >= 1; }));
    REQUIRE(spin_until([&] { return f.sink.n_retained(OutboxDomain::Lifecycle) >= 1; }));
    CHECK(f.sink.snapshot().empty()); // nothing reached the wire while the link was down

    f.sink.set_link(true); // well inside H of the first denial
    REQUIRE(spin_until([&] {
        return f.sink.n_ended(OutboxDomain::Lifecycle) + f.sink.n_ended(OutboxDomain::Compliance) == 5;
    }));
    std::uint64_t prev = 0;
    for (const auto& ev : f.sink.snapshot()) {
        if (ev.end)
            continue;
        CHECK(ev.seq > prev);
        prev = ev.seq;
    }
    CHECK(f.worker->cross_lane_order_release_count() == 0);
}

TEST_CASE("#3972 T9: interleaved L,C,L,C ship in one bounded burst off the loop-tail skip_wait "
          "alone (periodic 1 h)",
          "[spark][guardian][drain][order]") {
    HoldRig f(/*periodic_ms=*/3'600'000);
    f.drift("a"); // L1, C2
    f.drift("b"); // L3, C4
    f.start();
    // Pass 1 ships L1, C2, L3 and DENIES C4 (L3 was pending); the blocking lane Sent, so the
    // very next pass runs without waiting. Without that rule C4 would wait for the release
    // clamp (~H) or the hour.
    REQUIRE(spin_until(
        [&] { return f.sink.n_ended(OutboxDomain::Lifecycle) + f.sink.n_ended(OutboxDomain::Compliance) == 4; },
        std::chrono::milliseconds{kHold.count() * 2 / 3}));
    std::uint64_t prev = 0;
    for (const auto& ev : f.sink.snapshot()) {
        if (ev.end)
            continue;
        CHECK(ev.seq > prev);
        prev = ev.seq;
    }
    CHECK(f.worker->cross_lane_order_release_count() == 0);
}

TEST_CASE("#3972 T9b: a denial behind a blocker that makes no progress schedules ONE wake at "
          "the release instant and does not spin",
          "[spark][guardian][drain][order]") {
    HoldRig f(/*periodic_ms=*/3'600'000);
    f.sink.set_link(false); // the lifecycle head Retains forever: pending, no progress
    f.drift("a");
    f.start();
    REQUIRE(spin_until([&] { return f.worker->denials_for_test(OutboxDomain::Compliance) >= 1; }));
    // The wait is the remaining hold, not the hour.
    REQUIRE(spin_until([&] {
        const auto w = f.worker->last_computed_wait_ms_for_test();
        return w > 0 && w <= kHold.count();
    }));
    // The one justified sleep: a NEGATIVE assertion ("the loop does not spin") has no event to
    // wait on. The window stays inside H, so no release cycle can fall in it.
    const auto cycles = f.worker->loop_cycles_for_test();
    std::this_thread::sleep_for(250ms);
    CHECK(f.worker->loop_cycles_for_test() == cycles);

    // ...and the scheduled wake does fire at the release instant (periodic is 1 h).
    REQUIRE(spin_until([&] { return f.sink.n_retained(OutboxDomain::Compliance) >= 1; }));
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
}

TEST_CASE("#3972 T10: an unstamped (seq == 0) entry is never held and never blocks",
          "[spark][guardian][drain][order]") {
    HoldRig f(20, std::chrono::hours{1});
    f.sink.set_permits(kComplianceIdx, 0);
    // Held side unstamped: a lifecycle entry with seq 0 launches past a running OLDER send.
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Compliance, 5, "c-5")) ==
          SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 0, "l-0")) ==
          SendResult::Sent);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 0);
    // ...and a stamped younger entry IS held by that stamped running send (control).
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 9, "l-9")) ==
          SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    f.sink.open_all();
    REQUIRE(spin_until([&] { return !f.compliance().in_flight_snapshot().running; }));
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Compliance, 5, "c-5")) ==
          SendResult::Sent);

    // Blocking side unstamped: a seq 0 running send holds nothing.
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Compliance, 0, "c-0")) ==
          SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);
    CHECK(f.compliance().in_flight_snapshot().seq == 0);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 12, "l-12")) ==
          SendResult::Sent);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1); // unchanged
}

TEST_CASE("UP-14: the cross-lane hold keys on seq alone; boot_epoch neither holds nor exempts",
          "[spark][guardian][drain][order][emit_seq]") {
    HoldRig f(20, std::chrono::hours{1});
    f.sink.set_permits(kComplianceIdx, 0);
    // A paged-style running send (seq stamped, boot_epoch 0) still blocks a younger stamped
    // entry that carries a nonzero epoch: the wire epoch plays no part in the hold.
    auto running = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    running.boot_epoch = 0;
    CHECK(f.worker->wrapped_send_for_test(running) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);
    auto younger = hand_entry(OutboxDomain::Lifecycle, 9, "l-9");
    younger.boot_epoch = 7;
    CHECK(f.worker->wrapped_send_for_test(younger) == SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    f.sink.open_all();
    REQUIRE(spin_until([&] { return !f.compliance().in_flight_snapshot().running; }));

    // A nonzero epoch does not rescue an unstamped (seq == 0) entry from the fail-open rule:
    // a seq 0 running send holds nothing, whatever epoch it carries.
    f.sink.set_permits(kComplianceIdx, 0);
    auto unstamped = hand_entry(OutboxDomain::Compliance, 0, "c-0");
    unstamped.boot_epoch = 7;
    CHECK(f.worker->wrapped_send_for_test(unstamped) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);
    auto free_entry = hand_entry(OutboxDomain::Lifecycle, 12, "l-12");
    free_entry.boot_epoch = 7;
    CHECK(f.worker->wrapped_send_for_test(free_entry) == SendResult::Sent);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1); // unchanged
}

TEST_CASE("UP-14: a Retain resend through the worker re-sends the entry with its pair intact",
          "[spark][guardian][drain][emit_seq]") {
    auto src = std::make_shared<GuardianEmitSeqSource>(1'790'000'777ULL);
    GuardianSparkRuntime::Config cfg;
    cfg.emit_seq_source = src;
    auto r = std::make_shared<FakeReader>();
    auto b = std::make_shared<FakeBackend>();
    auto rt = std::make_shared<GuardianSparkRuntime>(r, b, cfg);

    std::mutex mu;
    std::vector<OutboxEntry> seen;
    std::atomic<bool> link_up{false};
    auto sink = [&](const OutboxEntry& e) -> SendResult {
        {
            std::lock_guard<std::mutex> lk{mu};
            seen.push_back(e);
        }
        return link_up.load() ? SendResult::Sent : SendResult::Retain;
    };
    GuardianOutboxDrainWorker worker(*rt, std::ref(sink), /*periodic_bound_ms=*/20);
    worker.start();
    REQUIRE(rt->attach_rule("r1", file_spec("/a"), file_exists_rule("r1"), true));
    const auto seen_count = [&] {
        std::lock_guard<std::mutex> lk{mu};
        return seen.size();
    };
    REQUIRE(spin_until([&] { return seen_count() >= 1; }, 3s)); // first attempt: Retain
    link_up = true;
    REQUIRE(spin_until([&] { return !rt->lifecycle_front_seq().has_value(); },
                       3s)); // resent, then Sent
    worker.stop();

    std::lock_guard<std::mutex> lk{mu};
    REQUIRE(seen.size() >= 2);
    for (const auto& e : seen) {
        CHECK(e.seq > 0);
        CHECK(e.boot_epoch == 1'790'000'777ULL);
        CHECK(e.seq == seen.front().seq);
        CHECK(e.boot_epoch == seen.front().boot_epoch);
    }
}

TEST_CASE("#3972 T10b: an unstamped (seq == 0) entry is counted on its own lane; a stamped one is not",
          "[spark][guardian][drain][order]") {
    // The counter is the observable half of the fail-open diagnostic (the once-per-lane warn is
    // not asserted: that would need spdlog capture). Health maps to the compliance lane.
    HoldRig f(20, std::chrono::hours{1});
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 7, "l-7")) == SendResult::Sent);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Compliance, 8, "c-8")) == SendResult::Sent);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Lifecycle) == 0);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Compliance) == 0);

    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 0, "l-0a")) == SendResult::Sent);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Compliance) == 0);
    // Counted on every occurrence, even though the warn is logged only once per lane.
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 0, "l-0b")) == SendResult::Sent);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Lifecycle) == 2);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Health, 0, "h-0")) == SendResult::Sent);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Compliance) == 1);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Health) == 1); // same lane as Compliance

    // A stamped entry after an unstamped one does not move either counter.
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 9, "l-9")) == SendResult::Sent);
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Lifecycle) == 2);
    // The blocker-read-fault counter is driven by [5766h1] (the hold-read fault seam); here it
    // stays at zero on every unstamped and stamped path above, none of which faults.
    CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 0);
    CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Compliance) == 0);
}

TEST_CASE("#3972 T11: denials are counted per lane and every release increments the fleet sum "
          "once",
          "[spark][guardian][drain][order]") {
    // H = 0 so the SECOND call after a denial is the release: the state machine is driven call
    // by call, with no clock in it.
    HoldRig f(20, 0ms, kAllowance);
    f.sink.set_permits(kComplianceIdx, 0);
    const auto c = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    CHECK(f.worker->wrapped_send_for_test(c) == SendResult::Retain); // older compliance send parks

    const auto l = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    CHECK(f.worker->wrapped_send_for_test(l) == SendResult::Retain); // denied
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->last_blocker_seq_for_test(OutboxDomain::Lifecycle) == 5);
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 0);
    CHECK(f.worker->cross_lane_order_release_count() == 0);
    CHECK(f.worker->wrapped_send_for_test(l) == SendResult::Sent); // released: one overtake
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->cross_lane_order_release_count() == 1);

    // Reverse direction. Finish the compliance send first so lifecycle sees no blocker (which
    // also clears its leftover allowance), then park an OLDER lifecycle send.
    f.sink.set_permits(kComplianceIdx, -1);
    CHECK(f.worker->wrapped_send_for_test(c) == SendResult::Sent);
    f.sink.set_permits(kLifecycleIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 20, "l-20")) ==
          SendResult::Retain);
    const auto c2 = hand_entry(OutboxDomain::Compliance, 25, "c-25");
    CHECK(f.worker->wrapped_send_for_test(c2) == SendResult::Retain); // denied behind l-20
    CHECK(f.worker->denials_for_test(OutboxDomain::Compliance) == 1);
    CHECK(f.worker->last_blocker_seq_for_test(OutboxDomain::Compliance) == 20);
    CHECK(f.worker->wrapped_send_for_test(c2) == SendResult::Sent); // released
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->cross_lane_order_release_count() == 2); // both lanes summed
}

TEST_CASE("#3972 T11b: a Health entry is held, denied and released on the COMPLIANCE lane",
          "[spark][guardian][drain][order]") {
    // lane_of() maps Health to the compliance lane (it shares outbox_ with Compliance). An OLDER
    // lifecycle send parks; a younger Health entry is denied behind it, and every per-lane
    // counter lands on the compliance lane, none on the lifecycle lane.
    HoldRig f(20, 0ms, kAllowance);
    f.sink.set_permits(kLifecycleIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 5, "l-5")) ==
          SendResult::Retain); // the older lifecycle send parks

    const auto h = hand_entry(OutboxDomain::Health, 7, "h-7");
    CHECK(f.worker->wrapped_send_for_test(h) == SendResult::Retain); // denied behind l-5
    CHECK(f.worker->denials_for_test(OutboxDomain::Health) == 1);
    CHECK(f.worker->denials_for_test(OutboxDomain::Compliance) == 1);
    CHECK(f.worker->last_blocker_seq_for_test(OutboxDomain::Compliance) == 5);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 0);

    CHECK(f.worker->wrapped_send_for_test(h) == SendResult::Sent); // released: one overtake
    CHECK(f.worker->releases_for_test(OutboxDomain::Health) == 1);
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) == 1);
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 0);
    CHECK(f.worker->cross_lane_order_release_count() == 1);
}

// ---------------------------------------------------------------------------
// #5766: the three fail-open hold reads, driven through the drain worker's hold-read fault seam
// (set_hold_read_fault_point_for_test). Nothing in production can make these reads throw, so
// without the seam the catch arms are unexercised. Hand-fed (wrapped_send_for_test, never
// start()ed): the state machine is driven call by call, with no drain thread and no clock in it.
// ---------------------------------------------------------------------------

namespace {

struct OfferOutcome {
    SendResult last{SendResult::Retain}; ///< the last call's result: Sent once the offer was consumed
};

/// Offers the SAME entry again (same event id) until its result is consumed (Sent) or `max_calls`
/// is reached. wrapped_send() hard-codes a 200 ms wait for the detached send (the fixed offer
/// wait), so on a slow box a launching offer can come back Retain with the send still running;
/// the same event id then consumes it on a re-offer instead of launching twice. Use ONLY for an
/// offer that is expected to launch or consume: re-offering a DENIED entry is a further gate
/// decision (it keeps denying), and it is counter-neutral only while the blocker is still running
/// (once the blocker finishes, wrapped_send() clears the leftover allowance).
OfferOutcome offer_until_consumed(GuardianOutboxDrainWorker& w, const OutboxEntry& e, int max_calls = 100) {
    OfferOutcome o;
    for (int i = 0; i < max_calls; ++i) {
        const auto r = w.wrapped_send_for_test(e);
        o.last = r;
        if (r == SendResult::Sent)
            break;
    }
    return o;
}

} // namespace

TEST_CASE("#5766 H1: a throwing blocker read launches (fails open) and is counted on the held lane",
          "[spark][guardian][drain][order][5766][5766h1]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    const auto l8 = hand_entry(OutboxDomain::Lifecycle, 8, "l-8");
    SECTION("lifecycle entry behind a compliance blocker") {
        // H = 1 h so a release can never be what launches l-7: only the catch arm can.
        HoldRig f(20, std::chrono::hours{1});
        f.sink.set_permits(kComplianceIdx, 0);
        CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain); // the older send parks
        REQUIRE(f.compliance().in_flight_snapshot().running);

        f.worker->set_hold_read_fault_point_for_test(1);
        REQUIRE(f.worker->hold_read_fault_pending_for_test() == 1);
        const auto o = offer_until_consumed(*f.worker, l7);
        CHECK(o.last == SendResult::Sent); // the blocker read threw: fails open, launches
        CHECK(f.worker->hold_read_fault_pending_for_test() == 0); // the fault fired exactly once
        CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Compliance) == 0);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 0);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 0);

        // Control, unarmed and only after the armed send was consumed: the same blocker really
        // does hold the next entry, so the armed Sent above can only have come from the catch arm.
        CHECK(f.worker->wrapped_send_for_test(l8) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 1);
    }
    SECTION("health entry behind a lifecycle blocker: counted on the compliance lane") {
        // Health maps to the compliance lane (lane_of()), so the fault lands there.
        HoldRig f(20, std::chrono::hours{1});
        f.sink.set_permits(kLifecycleIdx, 0);
        CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 5, "l-5")) ==
              SendResult::Retain);
        REQUIRE(f.lifecycle().in_flight_snapshot().running);

        f.worker->set_hold_read_fault_point_for_test(1);
        const auto o = offer_until_consumed(*f.worker, hand_entry(OutboxDomain::Health, 7, "h-7"));
        CHECK(o.last == SendResult::Sent);
        CHECK(f.worker->hold_read_fault_pending_for_test() == 0);
        CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Compliance) == 1);
        CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 0);
        CHECK(f.worker->denials_for_test(OutboxDomain::Compliance) == 0);
    }
}

TEST_CASE("#5766 H2: a throwing epoch check on an armed hold restarts the hold instead of releasing",
          "[spark][guardian][drain][order][5766][5766h2]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    const auto l8 = hand_entry(OutboxDomain::Lifecycle, 8, "l-8");
    SECTION("the hold clock is reset") {
        // H = 0: without the fault the SECOND call after a denial is the release (T11).
        HoldRig f(20, 0ms, 2);
        f.sink.set_permits(kComplianceIdx, 0);
        CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
        REQUIRE(f.compliance().in_flight_snapshot().running);
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);

        f.worker->set_hold_read_fault_point_for_test(2);
        REQUIRE(f.worker->hold_read_fault_pending_for_test() == 2);
        // The epoch check threw: it fails toward clearing, so this call is a denial, not the release.
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 0);
        CHECK(f.worker->hold_read_fault_pending_for_test() == 0);

        // Unarmed, the next call releases: the third call is what T11's second call is.
        const auto o = offer_until_consumed(*f.worker, l7);
        CHECK(o.last == SendResult::Sent);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
    }
    SECTION("a leftover allowance unit is cleared, not spent") {
        HoldRig f(20, 0ms, 2);
        f.sink.set_permits(kComplianceIdx, 0);
        CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
        REQUIRE(f.compliance().in_flight_snapshot().running);
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        const auto o = offer_until_consumed(*f.worker, l7); // the release; one unit is left of two
        CHECK(o.last == SendResult::Sent);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
        // The re-offers above are counter-neutral only while the blocker is still running (a
        // finished blocker makes wrapped_send() clear the leftover unit itself), so assert it.
        REQUIRE(f.compliance().in_flight_snapshot().running);

        f.worker->set_hold_read_fault_point_for_test(2);
        // Armed, l-8 would overtake on the leftover unit; the faulted epoch check clears it.
        CHECK(f.worker->wrapped_send_for_test(l8) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
        CHECK(f.worker->hold_read_fault_pending_for_test() == 0);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    }
    SECTION("control: unarmed, the leftover unit is spent") {
        HoldRig f(20, 0ms, 2);
        f.sink.set_permits(kComplianceIdx, 0);
        CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
        REQUIRE(f.compliance().in_flight_snapshot().running);
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(offer_until_consumed(*f.worker, l7).last == SendResult::Sent);
        CHECK(offer_until_consumed(*f.worker, l8).last == SendResult::Sent); // the leftover unit
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    }
}

TEST_CASE("#5766 H3: a throwing first-denial epoch sample escapes nowhere and fails toward clearing",
          "[spark][guardian][drain][order][5766][5766h3]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    HoldRig f(20, 0ms, 2);
    // Move the REAL lifecycle epoch first: enqueue one lifecycle `armed` and drain it, so the
    // lifecycle lane empties and its empty_epoch rises from 0. A sample that is then lost keeps
    // epoch_at_hold's initial 0, which no longer matches the real epoch.
    REQUIRE(f.arm("x"));
    f.rt->drain([](const OutboxEntry&) { return SendResult::Sent; });
    REQUIRE(f.rt->lifecycle_empty_epoch() >= 1);
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);

    SECTION("armed: the stale sample costs one extra denial") {
        f.worker->set_hold_read_fault_point_for_test(3);
        REQUIRE(f.worker->hold_read_fault_pending_for_test() == 3);
        // Offer 1: denied; the epoch sample throws and is swallowed (epoch_at_hold stays 0).
        SendResult r1{SendResult::Sent};
        CHECK_NOTHROW(r1 = f.worker->wrapped_send_for_test(l7));
        CHECK(r1 == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->hold_read_fault_pending_for_test() == 0);
        // Offer 2: the epoch check sees real epoch != 0 and clears the clock, so this is another
        // denial (which re-samples the epoch), where the unarmed control below releases.
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 0);
        // Offer 3: the re-sample succeeded, so this one releases.
        CHECK(offer_until_consumed(*f.worker, l7).last == SendResult::Sent);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
    }
    SECTION("control: unarmed, the second offer releases") {
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(offer_until_consumed(*f.worker, l7).last == SendResult::Sent);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    }
    SECTION("armed: a lost sample KEEPS the previous episode's still-true value") {
        // The production catch relies on this: epoch_at_hold keeps the previous sample, and the
        // clock (held_since) set just before the read stays set. Here the previous sample is the
        // real epoch (taken by a successful first denial below), so keeping it means the next
        // offer is a RELEASE, not another denial. Clearing the clock or zeroing the sample each
        // turn that release into a third denial.
        // Allowance 1 so l-7's release spends the whole unit and l-8 is a fresh denial.
        HoldRig g(20, 0ms, 1);
        const auto l8 = hand_entry(OutboxDomain::Lifecycle, 8, "l-8");
        REQUIRE(g.arm("x"));
        g.rt->drain([](const OutboxEntry&) { return SendResult::Sent; });
        REQUIRE(g.rt->lifecycle_empty_epoch() >= 1);
        g.sink.set_permits(kComplianceIdx, 0);
        CHECK(g.worker->wrapped_send_for_test(c5) == SendResult::Retain);
        REQUIRE(g.compliance().in_flight_snapshot().running);

        // Episode 1, no fault: denied (samples the real epoch, nonzero), then released.
        CHECK(g.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(offer_until_consumed(*g.worker, l7).last == SendResult::Sent);
        REQUIRE(g.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        REQUIRE(g.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
        REQUIRE(g.compliance().in_flight_snapshot().running); // the blocker is still there

        // Episode 2: the first denial's sample is lost; the previous (equal, nonzero) value stands.
        g.worker->set_hold_read_fault_point_for_test(3);
        REQUIRE(g.worker->hold_read_fault_pending_for_test() == 3);
        CHECK(g.worker->wrapped_send_for_test(l8) == SendResult::Retain);
        CHECK(g.worker->hold_read_fault_pending_for_test() == 0);
        CHECK(g.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
        // The clock and sample survived, so the very next offer releases.
        CHECK(offer_until_consumed(*g.worker, l8).last == SendResult::Sent);
        CHECK(g.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
        CHECK(g.worker->releases_for_test(OutboxDomain::Lifecycle) == 2);
    }
}

TEST_CASE("#5766 H4: the hold-read fault seam's own contract",
          "[spark][guardian][drain][order][5766][5766seamcontract]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    const auto l8 = hand_entry(OutboxDomain::Lifecycle, 8, "l-8");
    HoldRig f(20, std::chrono::hours{1});
    CHECK(f.worker->hold_read_fault_pending_for_test() == 0);

    // A point whose arm is not reached stays pending. With no blocker, arm 1 is reached (and does
    // not fire for point 2) and arm 2 is not.
    f.worker->set_hold_read_fault_point_for_test(2);
    CHECK(f.worker->hold_read_fault_pending_for_test() == 2);
    CHECK(offer_until_consumed(*f.worker, l7).last == SendResult::Sent);
    CHECK(f.worker->hold_read_fault_pending_for_test() == 2);
    CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 0);

    // A point outside 1..3 matches no arm: it never fires and stays readable.
    f.worker->set_hold_read_fault_point_for_test(4);
    CHECK(offer_until_consumed(*f.worker, l8).last == SendResult::Sent);
    CHECK(f.worker->hold_read_fault_pending_for_test() == 4);
    CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 0);

    // set(1) then set(0) disarms: the next blocked offer is an ordinary denial, not a fault.
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);
    f.worker->set_hold_read_fault_point_for_test(1);
    f.worker->set_hold_read_fault_point_for_test(0);
    CHECK(f.worker->hold_read_fault_pending_for_test() == 0);
    CHECK(f.worker->wrapped_send_for_test(hand_entry(OutboxDomain::Lifecycle, 9, "l-9")) == SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) == 0);

    // A second call overwrites the first.
    f.worker->set_hold_read_fault_point_for_test(1);
    f.worker->set_hold_read_fault_point_for_test(2);
    CHECK(f.worker->hold_read_fault_pending_for_test() == 2);
}

TEST_CASE("#5766 H4b: a hold-read fault point set before start() fires on the worker thread",
          "[spark][guardian][drain][order][5766][5766seamcontract]") {
    // The setter's comment says "set before start()". Thread creation is the happens-before edge
    // for the relaxed atomic, so the claim is that a point armed here is the one the loop thread's
    // own wrapped_send() consumes (no hand-fed call is involved). Two entries are queued first
    // (a lifecycle `armed`, then a younger compliance verdict), so the drain's stamped sends
    // reach arm 1; the point is consumed by exactly one send, and the fault is counted once.
    HoldRig f(20, std::chrono::hours{1});
    f.worker->set_hold_read_fault_point_for_test(1);
    REQUIRE(f.worker->hold_read_fault_pending_for_test() == 1);
    f.drift("g3pr2-h4b");
    f.start();
    REQUIRE(spin_until([&] { return f.worker->hold_read_fault_pending_for_test() == 0; }, 30s));
    // Both sends are delivered (the faulted one fails open), and only one of them faulted.
    REQUIRE(spin_until([&] {
        std::lock_guard<std::mutex> lk{f.sink.mu};
        std::size_t starts = 0;
        for (const auto& e : f.sink.log)
            starts += e.end ? 0 : 1;
        return starts == 2;
    }, 30s));
    CHECK(f.worker->blocker_read_faults_for_test(OutboxDomain::Lifecycle) +
              f.worker->blocker_read_faults_for_test(OutboxDomain::Compliance) ==
          1);
    CHECK(f.worker->hold_read_fault_pending_for_test() == 0);
}

// ---------------------------------------------------------------------------
// #5766: cross-lane hold edges with no seam. Every case is hand-fed (wrapped_send_for_test, never
// start()ed) with H = 0 unless stated, so the state machine advances call by call with no clock
// in it, and each asserts a denial BEFORE any release (a release needs a prior denial to start
// the clock).
// ---------------------------------------------------------------------------

TEST_CASE("#5766 C1: an allowance of 0 behaves as 1, and both differ from 2",
          "[spark][guardian][drain][order][5766][5766c1]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    const auto l8 = hand_entry(OutboxDomain::Lifecycle, 8, "l-8");
    // 0 is a configured value, not "none": a release always grants at least the launch that
    // released it, so 0 and 1 are the same script and only 2 gets a second overtake for free.
    const std::size_t n = GENERATE(std::size_t{0}, std::size_t{1}, std::size_t{2});
    CAPTURE(n);
    HoldRig f(20, 0ms, n);
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);

    CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(offer_until_consumed(*f.worker, l7).last == SendResult::Sent); // the release
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    if (n < 2) {
        // The unit was spent by the launch that released: l-8 is held again and needs its own
        // denial and release.
        CHECK(f.worker->wrapped_send_for_test(l8) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
        CHECK(offer_until_consumed(*f.worker, l8).last == SendResult::Sent);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 2);
    } else {
        // A second unit is left: l-8 overtakes with no denial and no second release.
        CHECK(offer_until_consumed(*f.worker, l8).last == SendResult::Sent);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    }
}

TEST_CASE("#5766 C2: a non-positive hold behaves as zero",
          "[spark][guardian][drain][order][5766][5766c2]") {
    // Production H is a compile-time constant, so a negative value is reachable only from a test;
    // this pins the "hold <= 0 means one launch denial and then an immediate release" sentence of
    // the config header. It shares T11's mutants and is not an independent kill.
    // apply_cross_lane_tail() is not exercised hand-fed.
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    const auto hold = GENERATE(std::chrono::milliseconds{-1}, std::chrono::milliseconds{0});
    CAPTURE(hold.count());
    HoldRig f(20, hold, 2);
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);

    CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 0);
    CHECK(offer_until_consumed(*f.worker, l7).last == SendResult::Sent);
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
}

TEST_CASE("#5766 C3: a release that launches nothing still counts as a release",
          "[spark][guardian][drain][order][5766][5766c3]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    // A release needs a prior denial (that is what starts the hold clock). If stop() runs FIRST,
    // offer() returns stopping_retain and no denial, hence no release, ever happens; so the
    // no-denial branch pins that nothing is counted, and the denial branch is the one that
    // exercises "released, launched nothing".
    const bool prior_denial = GENERATE(true, false);
    CAPTURE(prior_denial);
    HoldRig f(20, 0ms, 2);
    f.sink.set_permits(kComplianceIdx, 0);
    CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
    REQUIRE(f.compliance().in_flight_snapshot().running);
    if (prior_denial) {
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);
    }
    // stop() flips both executors to stopping and joins nothing on a never-started worker; it
    // cancels no send, so the blocker is still running.
    f.worker->stop();
    REQUIRE(f.compliance().in_flight_snapshot().running);

    CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain);
    CHECK(f.sink.n_started(OutboxDomain::Lifecycle) == 0); // the release launched nothing
    CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == (prior_denial ? 1u : 0u));
    CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == (prior_denial ? 1u : 0u));
}

TEST_CASE("#5766 C4: a launch that throws under an allowance of one still spends the unit",
          "[spark][guardian][drain][order][5766][5766c4]") {
    const auto c5 = hand_entry(OutboxDomain::Compliance, 5, "c-5");
    const auto l7 = hand_entry(OutboxDomain::Lifecycle, 7, "l-7");
    const auto l8 = hand_entry(OutboxDomain::Lifecycle, 8, "l-8");
    // The decrement runs in the LAUNCHING call whether or not that call threw, and a later
    // same-entry offer is not a launch. So the launching offer itself must be the one that threw:
    // if on a slow box it returned Retain with the send still in flight, that rig has no
    // information about the decrement. Build a fresh rig and retry a bounded number of times,
    // then fail with an explicit message instead of a spurious red on a correct tree.
    bool observed = false;
    for (int attempt = 0; attempt < 5 && !observed; ++attempt) {
        HoldRig f(20, 0ms, 1);
        f.sink.throws[kLifecycleIdx] = true;
        f.sink.set_permits(kComplianceIdx, 0);
        CHECK(f.worker->wrapped_send_for_test(c5) == SendResult::Retain);
        REQUIRE(f.compliance().in_flight_snapshot().running);
        CHECK(f.worker->wrapped_send_for_test(l7) == SendResult::Retain); // the denial
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 1);

        bool threw = false;
        try {
            (void)f.worker->wrapped_send_for_test(l7); // the release: launches, and the send throws
        } catch (const std::runtime_error&) {
            threw = true;
        }
        if (!threw)
            continue;
        observed = true;
        CHECK(f.worker->releases_for_test(OutboxDomain::Lifecycle) == 1);
        // The single unit went to the throwing launch, so l-8 is held again: a denial, not a launch.
        SendResult r{SendResult::Sent};
        CHECK_NOTHROW(r = f.worker->wrapped_send_for_test(l8));
        CHECK(r == SendResult::Retain);
        CHECK(f.worker->denials_for_test(OutboxDomain::Lifecycle) == 2);
    }
    INFO("precondition not observed: the launching offer never threw in 5 fresh rigs");
    CHECK(observed);
}

namespace {

/// Joins its threads on scope exit after raising `stop`, so a REQUIRE unwind in the test body
/// can never destroy state the threads still read. Declare it AFTER everything they capture.
struct ChaosThreads {
    std::atomic<bool>& stop;
    std::vector<std::thread> threads;
    explicit ChaosThreads(std::atomic<bool>& s) : stop(s) {}
    ~ChaosThreads() {
        stop.store(true);
        for (auto& t : threads)
            if (t.joinable())
                t.join();
    }
    /// A pause that notices `stop` within 10 ms (pacing, not a wait for an event).
    void nap(std::chrono::milliseconds total) const {
        for (auto left = total; left.count() > 0 && !stop.load(); left -= 10ms)
            std::this_thread::sleep_for(10ms);
    }
};

} // namespace

TEST_CASE("#3972 chaos: compound jam - a throwing lifecycle head, steady verdicts, a flapping link and "
          "arm/detach churn never reorder the wire without a counted release",
          "[spark][guardian][drain][order][.chaos]") {
    // Hidden: ~5 s of wall clock by design (Meson runs it as `agent outbox drain chaos`). A
    // positive tag filter such as '[drain]' or '[order]' includes the hidden cases; append
    // ~[.] to skip them. H is small (150 ms) and the
    // link-down phases (300 ms) outlast it, so releases fire under every ingredient at once.
    //
    // Oracles (the log is the sink's ordered start/end record; "written" = the send's END, which
    // the sink logs after its Sent):
    //   O1  an OVERTAKER (an entry that ended before some OLDER entry of the other lane) implies
    //       cross_lane_order_release_count() >= 1;
    //   O2  overtakers <= releases * N + 2 (N per release, plus the one in-flight send per lane);
    //   O3  no entry lost or duplicated: every (lane, seq) ends at most once, nothing in the
    //       lifecycle lane ends while the throw persists, an entry still pending when the jam is
    //       cleared is delivered afterwards, and the counts match what the threads enqueued;
    //   O4  the worker joins within a bound.
    // Plus: releases > 0 and send_exceptions > 0 (the ingredients really fired).
    constexpr std::chrono::milliseconds H = 150ms;
    constexpr std::size_t N = 8;
    HoldRig f(20, H, N);
    f.sink.throws[kLifecycleIdx] = true;

    // Everything the threads capture is declared before `chaos`, which joins them.
    std::mutex rig_mu; // serialises FakeReader edits and the engine calls driven from threads
    std::atomic<bool> stop{false};
    std::atomic<int> arms{0};
    std::atomic<int> detaches{0};
    std::atomic<int> verdicts{0};
    std::atomic<int> arm_failures{0};

    REQUIRE(f.arm("seed")); // a stuck lifecycle head exists from the first pass
    ++arms;
    f.start();

    ChaosThreads chaos{stop};
    chaos.threads.emplace_back([&] { // steady compliance verdicts, one fresh rule each (no coalescing)
        for (int i = 0; !stop.load(); ++i) {
            {
                std::lock_guard<std::mutex> lk{rig_mu};
                const auto rule = "p" + std::to_string(i);
                if (f.arm(rule)) {
                    ++arms;
                    f.verdict(rule);
                    ++verdicts;
                } else {
                    ++arm_failures;
                }
            }
            chaos.nap(20ms);
        }
    });
    chaos.threads.emplace_back([&] { // link flapper: every phase outlasts H
        bool up = true;
        while (!stop.load()) {
            chaos.nap(300ms);
            up = !up;
            f.sink.set_link(up);
        }
    });
    chaos.threads.emplace_back([&] { // churn on OTHER rules: arm one, detach the previous
        for (int j = 0; !stop.load(); ++j) {
            {
                std::lock_guard<std::mutex> lk{rig_mu};
                if (f.arm("c" + std::to_string(j)))
                    ++arms;
                else
                    ++arm_failures;
                if (j > 0) {
                    f.rt->detach_rule("c" + std::to_string(j - 1));
                    ++detaches;
                }
            }
            chaos.nap(40ms);
        }
    });

    REQUIRE(wait_until_time(std::chrono::steady_clock::now() + 5s));
    stop.store(true);
    for (auto& t : chaos.threads)
        t.join();
    REQUIRE(arm_failures.load() == 0);
    REQUIRE(verdicts.load() > 0);

    // The jam is still on: the lifecycle lane has delivered nothing, and its head is stuck.
    f.sink.set_link(true);
    CHECK(f.sink.n_ended(OutboxDomain::Lifecycle) == 0);
    const auto stuck_lifecycle = f.rt->lifecycle_front_seq();
    REQUIRE(stuck_lifecycle.has_value());
    const auto pending_compliance = f.rt->outbox_front_seq(); // may legitimately be empty
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) > 0);
    CHECK(f.rt->send_exception_count() > 0);

    // Clear the jam and let everything drain through the (still running) gate.
    f.sink.throws[kLifecycleIdx] = false;
    const auto t_drain = std::chrono::steady_clock::now();
    REQUIRE(spin_until(
        [&] {
            return !f.rt->lifecycle_front_seq() && !f.rt->outbox_front_seq() &&
                   !f.lifecycle().in_flight_snapshot().in_flight &&
                   !f.compliance().in_flight_snapshot().in_flight;
        },
        20s));
    INFO("drain took " << std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t_drain).count() << " ms");
    const auto t_stop = std::chrono::steady_clock::now();
    f.worker->stop(); // O4
    CHECK(std::chrono::steady_clock::now() - t_stop < 5s);
    REQUIRE(spin_until([&] { return f.worker->active_send_workers() == 0; }, 5s));

    // O3 / O1 / O2 over the complete log.
    struct End {
        std::size_t lane;
        std::uint64_t seq;
        std::size_t at;
    };
    std::vector<End> ends;
    std::set<std::pair<std::size_t, std::uint64_t>> distinct;
    const auto log = f.sink.snapshot();
    for (std::size_t i = 0; i < log.size(); ++i)
        if (log[i].end) {
            ends.push_back({lane_idx(log[i].domain), log[i].seq, i});
            distinct.emplace(lane_idx(log[i].domain), log[i].seq);
        }
    CHECK(distinct.size() == ends.size()); // nothing delivered twice
    CHECK(distinct.count({kLifecycleIdx, *stuck_lifecycle}) == 1); // the stuck head was delivered
    if (pending_compliance)
        CHECK(distinct.count({kComplianceIdx, *pending_compliance}) == 1);
    std::size_t lifecycle_ends = 0;
    std::size_t compliance_ends = 0;
    for (const auto& e : ends)
        (e.lane == kLifecycleIdx ? lifecycle_ends : compliance_ends) += 1;
    CHECK(compliance_ends == static_cast<std::size_t>(verdicts.load())); // none lost, none extra
    CHECK(lifecycle_ends == static_cast<std::size_t>(arms.load() + detaches.load()));

    std::size_t overtakers = 0;
    for (const auto& b : ends) {
        for (const auto& a : ends) {
            if (a.lane != b.lane && a.seq < b.seq && a.at > b.at) {
                ++overtakers;
                break;
            }
        }
    }
    const auto releases = f.worker->cross_lane_order_release_count();
    INFO("overtakers " << overtakers << ", releases " << releases << ", ends " << ends.size());
    if (overtakers > 0)
        CHECK(releases >= 1); // O1
    CHECK(releases > 0);
    CHECK(overtakers <= releases * N + 2); // O2
}

TEST_CASE("#3972 chaos: identical re-pushes and detach_rules_except under a jammed lifecycle lane "
          "add no lifecycle entry, lose no verdict, and still never reorder without a counted release",
          "[spark][guardian][drain][order][.chaos]") {
    // Hidden: ~4 s of wall clock by design (run it by its name, "#3972 chaos: identical ..."; a
    // positive tag filter such as '[drain]' or '[order]' includes it, append ~[.] to skip it).
    //
    // Covers the interaction of this branch's hold with upstream #4415 (the full_sync re-push
    // skip): the compound-jam case above only ever arms FRESH rule ids on an always-Healthy
    // backend, so it never reaches attach_core's reuse path or detach_rules_except with kept rules.
    // Here a pool of rules is re-pushed with IDENTICAL content over and over (each a skip: no
    // lifecycle entry, a queued verdict of the rule stays put: the last few verdict-carrying
    // rules are re-pushed too), a rotating churn rule is armed
    // and then removed by detach_rules_except (one real `disarmed`), fresh rules carry steady
    // verdicts, and the link flaps, all while the lifecycle sink throws.
    //
    // Oracles (the sink log is the ordered start/end record):
    //   O1  an OVERTAKER implies cross_lane_order_release_count() >= 1;
    //   O2  overtakers <= releases * N + 2;
    //   O3  nothing lost or duplicated, and the lifecycle lane carries EXACTLY one `armed` per fresh
    //       arm plus one `disarmed` per removal: every skipped re-push added zero entries (a re-push
    //       that re-armed would break the equality, and one that re-armed a drifted rule would also
    //       withdraw its queued verdict, breaking the verdict count); every verdict is delivered
    //       once. O3 is the ONLY check that a re-push was a skip (`repushes` counts successful
    //       attaches, not skips);
    //   O4  the worker joins within a bound;
    //   O5  no entry was ever offered unstamped (seq == 0 fails open and would hide an ordering
    //       hole), on either lane.
    // Plus: releases > 0, send_exceptions > 0 and re-pushes > 0 (the ingredients really fired).
    constexpr std::chrono::milliseconds H = 150ms;
    constexpr std::size_t N = 8;
    constexpr int kPool = 6;
    HoldRig f(20, H, N);
    f.sink.throws[kLifecycleIdx] = true;

    std::mutex rig_mu; // serialises FakeReader edits and the engine calls driven from threads
    std::set<std::string, std::less<>> live; // every rule that must survive a detach_rules_except
    std::vector<std::string> verdict_rules;  // rules carrying a verdict, oldest first
    std::atomic<bool> stop{false};
    std::atomic<int> fresh_arms{0};
    std::atomic<int> removals{0};
    std::atomic<int> verdicts{0};
    std::atomic<int> repushes{0};
    std::atomic<int> failures{0};

    const auto pool_rule = [](int i) { return "pool" + std::to_string(i); };
    for (int i = 0; i < kPool; ++i) { // a stuck lifecycle head exists from the first pass
        REQUIRE(f.arm(pool_rule(i)));
        live.insert(pool_rule(i));
        ++fresh_arms;
    }
    f.start();

    ChaosThreads chaos{stop};
    chaos.threads.emplace_back([&] { // steady verdicts on FRESH rules (no coalescing)
        for (int i = 0; !stop.load(); ++i) {
            {
                std::lock_guard<std::mutex> lk{rig_mu};
                const auto rule = "p" + std::to_string(i);
                if (f.arm(rule)) {
                    live.insert(rule);
                    ++fresh_arms;
                    f.verdict(rule);
                    verdict_rules.push_back(rule);
                    ++verdicts;
                } else {
                    ++failures;
                }
            }
            chaos.nap(20ms);
        }
    });
    chaos.threads.emplace_back([&] { // identical re-push of the whole pool, as a full_sync does
        for (int j = 0; !stop.load(); ++j) {
            {
                std::lock_guard<std::mutex> lk{rig_mu};
                for (int i = 0; i < kPool; ++i) {
                    if (f.arm(pool_rule(i)))
                        ++repushes;
                    else
                        ++failures;
                }
                // The most recent verdict-carrying rules (a queued verdict may still be pending).
                for (std::size_t k = verdict_rules.size() > 3 ? verdict_rules.size() - 3 : 0;
                     k < verdict_rules.size(); ++k) {
                    if (f.arm(verdict_rules[k]))
                        ++repushes;
                    else
                        ++failures;
                }
                // A scoped full_sync detach: everything live is kept, nothing may re-arm.
                (void)f.rt->detach_rules_except(live);
            }
            chaos.nap(30ms);
        }
    });
    chaos.threads.emplace_back([&] { // churn: arm c_j, then remove c_{j-1} via detach_rules_except
        for (int j = 0; !stop.load(); ++j) {
            {
                std::lock_guard<std::mutex> lk{rig_mu};
                const auto cur = "c" + std::to_string(j);
                if (f.arm(cur)) {
                    live.insert(cur);
                    ++fresh_arms;
                } else {
                    ++failures;
                }
                if (j > 0) {
                    live.erase("c" + std::to_string(j - 1));
                    (void)f.rt->detach_rules_except(live);
                    ++removals;
                }
            }
            chaos.nap(40ms);
        }
    });
    chaos.threads.emplace_back([&] { // link flapper: every phase outlasts H
        bool up = true;
        while (!stop.load()) {
            chaos.nap(300ms);
            up = !up;
            f.sink.set_link(up);
        }
    });

    REQUIRE(wait_until_time(std::chrono::steady_clock::now() + 4s));
    stop.store(true);
    for (auto& t : chaos.threads)
        t.join();
    REQUIRE(failures.load() == 0);
    REQUIRE(verdicts.load() > 0);
    REQUIRE(repushes.load() > 0);

    f.sink.set_link(true);
    CHECK(f.sink.n_ended(OutboxDomain::Lifecycle) == 0); // the jam held the whole time
    const auto stuck_lifecycle = f.rt->lifecycle_front_seq();
    REQUIRE(stuck_lifecycle.has_value());
    CHECK(f.worker->releases_for_test(OutboxDomain::Compliance) > 0);
    CHECK(f.rt->send_exception_count() > 0);

    f.sink.throws[kLifecycleIdx] = false;
    REQUIRE(spin_until(
        [&] {
            return !f.rt->lifecycle_front_seq() && !f.rt->outbox_front_seq() &&
                   !f.lifecycle().in_flight_snapshot().in_flight &&
                   !f.compliance().in_flight_snapshot().in_flight;
        },
        20s));
    const auto t_stop = std::chrono::steady_clock::now();
    f.worker->stop(); // O4
    CHECK(std::chrono::steady_clock::now() - t_stop < 5s);
    REQUIRE(spin_until([&] { return f.worker->active_send_workers() == 0; }, 5s));

    struct End {
        std::size_t lane;
        std::uint64_t seq;
        std::size_t at;
    };
    std::vector<End> ends;
    std::set<std::pair<std::size_t, std::uint64_t>> distinct;
    const auto log = f.sink.snapshot();
    for (std::size_t i = 0; i < log.size(); ++i)
        if (log[i].end) {
            ends.push_back({lane_idx(log[i].domain), log[i].seq, i});
            distinct.emplace(lane_idx(log[i].domain), log[i].seq);
        }
    CHECK(distinct.size() == ends.size()); // nothing delivered twice
    std::size_t lifecycle_ends = 0;
    std::size_t compliance_ends = 0;
    for (const auto& e : ends)
        (e.lane == kLifecycleIdx ? lifecycle_ends : compliance_ends) += 1;
    CHECK(compliance_ends == static_cast<std::size_t>(verdicts.load())); // none lost, none extra
    CHECK(lifecycle_ends == static_cast<std::size_t>(fresh_arms.load() + removals.load())); // O3

    std::size_t overtakers = 0;
    for (const auto& b : ends)
        for (const auto& a : ends)
            if (a.lane != b.lane && a.seq < b.seq && a.at > b.at) {
                ++overtakers;
                break;
            }
    const auto releases = f.worker->cross_lane_order_release_count();
    INFO("overtakers " << overtakers << ", releases " << releases << ", repushes " << repushes.load()
                       << ", fresh arms " << fresh_arms.load() << ", removals " << removals.load());
    if (overtakers > 0)
        CHECK(releases >= 1); // O1
    CHECK(releases > 0);
    CHECK(overtakers <= releases * N + 2); // O2
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Lifecycle) == 0); // O5
    CHECK(f.worker->unstamped_for_test(OutboxDomain::Compliance) == 0);
}

TEST_CASE("#3972 chaos: a third sender holding the stream write mutex past H - the released send "
          "parks on the mutex, nothing wedges, both sends complete once it is freed",
          "[spark][guardian][drain][order][.chaos]") {
    // Characterises UP-13 (accepted residual, #5690), not a guarantee. The hold gates LAUNCH, not
    // the wire: in production the two lanes' sends contend on stream_write_mu_, so an older send
    // that launched but has not yet acquired it can lose to a younger one released after H. The
    // sink models the mutex (HoldSink::stream_mu); this test holds it from the test thread for
    // longer than H. It does NOT assert which send acquires the mutex first: the hand-off order
    // between waiters is OS-dependent, so any order assertion here would be a flake, not a pin.
    // Hidden: run it by name ("#3972 chaos: ...") or with a '[drain]'/'[order]' positive filter
    // (append ~[.] to skip it; about 1 s).
    std::mutex stream_mu;
    HoldRig f(20, kHold, kAllowance);
    f.sink.stream_mu = &stream_mu;
    // Declared after `f` so a REQUIRE unwind unlocks it before ~HoldRig waits the sends out.
    std::unique_lock<std::mutex> third_sender{stream_mu};

    f.drift("cmp"); // a lifecycle `armed` (older), then a compliance verdict (younger)
    f.start();

    // The older lifecycle send launches and parks on the mutex (its start event is logged first).
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Lifecycle) == 1; }));
    // The younger compliance entry is held, then released after H and launches while the older
    // send is still parked: the release is counted and the released send is parked as well.
    REQUIRE(spin_until([&] { return f.worker->releases_for_test(OutboxDomain::Compliance) == 1; }, 10s));
    REQUIRE(spin_until([&] { return f.sink.n_started(OutboxDomain::Compliance) == 1; }, 10s));
    CHECK(f.sink.n_ended(OutboxDomain::Lifecycle) == 0);
    CHECK(f.sink.n_ended(OutboxDomain::Compliance) == 0);
    CHECK(f.worker->cross_lane_order_release_count() == 1);
    CHECK(f.lifecycle().in_flight_snapshot().running);
    CHECK(f.compliance().in_flight_snapshot().running);

    // The third sender lets go: both parked sends complete, in whichever order the OS picks, and
    // the worker still joins promptly.
    third_sender.unlock();
    REQUIRE(spin_until([&] {
        return f.sink.n_ended(OutboxDomain::Lifecycle) == 1 && f.sink.n_ended(OutboxDomain::Compliance) == 1;
    }, 10s));
    const auto t_stop = std::chrono::steady_clock::now();
    f.worker->stop();
    CHECK(std::chrono::steady_clock::now() - t_stop < 5s);
    CHECK(spin_until([&] { return f.worker->active_send_workers() == 0; }, 5s));
}

TEST_CASE("#3972: the production defaults of the cross-lane hold are 1 s and 64 launches",
          "[spark][guardian][drain][order]") {
    // The HELP text, metrics.md, the flip-gate doc, the design doc
    // (docs/yuzu-guardian-design-v1.1.md), the GUARANTEE comment in
    // GuardianSparkRuntime::drain_bounded() (guardian_spark_runtime.cpp) and the changelog
    // fragment hardcode these numbers (see the comment at the constants); this is the tripwire that makes a change here
    // visible to whoever edits them.
    CHECK(kGuardianCrossLaneOrderHold == 1000ms);
    CHECK(kGuardianCrossLaneReleaseAllowance == 64);
    const GuardianMaintenanceConfig cfg;
    CHECK(cfg.cross_lane_order_hold == kGuardianCrossLaneOrderHold);
    CHECK(cfg.cross_lane_release_allowance == kGuardianCrossLaneReleaseAllowance);
}

// ---------------------------------------------------------------------------
// Round 4 (#2345 review): lane fairness under the WALL bound, and the
// headroom/refill contract. Each asserts the mechanism's own observable.
// ---------------------------------------------------------------------------

TEST_CASE("R4: a wall-bound lifecycle drain still lets compliance start",
          "[spark][guardian][drain][maint][r4]") {
    // The count reserve added earlier is DEAD under wall pressure: drain_log_unlocked checks
    // the deadline BEFORE the budget, so once lifecycle consumes the shared wall, compliance
    // returns on entry and never spends its reserved slots. That is the Gate-4 UP-3 detection
    // blackout reached through the other limit (#2345 important-1).
    JournalRig rig;
    // A deep lifecycle backlog whose sends are slow enough to eat the whole wall.
    for (int i = 0; i < 40; ++i) {
        const auto rid = "lc" + std::to_string(i);
        rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true);
    }
    // ...and real compliance traffic queued behind it.
    REQUIRE(rig.rt->attach_rule("cmp", file_spec("/a"), file_exists_rule("cmp"), true));
    for (int i = 0; i < 4; ++i) {
        rig.reader->file = read_known(FileSnapshot{.exists = (i % 2 == 0)});
        rig.rt->evaluate_key(spark_key(file_spec("/a")), EvalReason::Convergence);
    }

    std::atomic<int> lifecycle_sent{0}, compliance_sent{0};
    auto slow_split = [&](const OutboxEntry& e) -> SendResult {
        std::this_thread::sleep_for(15ms); // slow but succeeding
        if (e.domain == OutboxDomain::Lifecycle)
            lifecycle_sent.fetch_add(1);
        else
            compliance_sent.fetch_add(1);
        return SendResult::Sent;
    };

    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 1000;  // NOT the binding constraint
    limits.max_wall = 120ms;    // this is: ~8 slow sends fit in the whole pass
    rig.rt->drain_bounded(slow_split, limits);

    INFO("lifecycle_sent=" << lifecycle_sent.load()
                           << " compliance_sent=" << compliance_sent.load());
    // The observable: compliance got at least one attempt. Without a per-lane wall slice
    // lifecycle consumes the entire deadline and this is 0.
    CHECK(compliance_sent.load() >= 1);
}

TEST_CASE("R4: an oversized head batch does not defer smaller newer batches",
          "[spark][guardian][drain][maint][r4]") {
    // The headroom miss `break`s before page_cursor_ advances, so an oversized head batch pins
    // the rotation and newer smaller batches never page - the B2 starvation class the cursor
    // exists to prevent, reintroduced by the headroom precheck (#2345 minor / head-of-line).
    //
    // This test was HOLLOW for a round. It asked for a 16-entry window, but the window is
    // floored at kMaxJournalEntriesPerBatch, so it silently got 256 - nothing was ever
    // headroom-blocked, the branch under test never ran, and `records_paged >= 2` passed
    // because BOTH batches paged. It now fills the window against its real capacity and
    // asserts the blocking itself, not a number both outcomes satisfy.
    JournalRig rig{/*outbox_capacity=*/1}; // clamped UP to the floor: exactly one max batch
    const std::size_t cap = rig.rt->lifecycle_headroom();
    REQUIRE(cap == kMaxJournalEntriesPerBatch); // the floor, not the requested size

    rig.persist_batch("big", 12);  // oldest, large
    rig.persist_batch("small", 2); // newer, would fit

    // Leave room for the SMALL batch but not the big one.
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < cap - 3; ++i)
        fill.push_back(OutboxEntry::lifecycle("live", 1, "live-" + std::to_string(i),
                                              1'700'000'000'000'000'000, "armed", "file", "n"));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap - 3);
    REQUIRE(rig.rt->lifecycle_headroom() == 3); // deterministic: 3 >= 2 but 3 < 12

    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    INFO("records_paged=" << stats.records_paged
                          << " headroom_blocked=" << stats.headroom_blocked
                          << " min_blocked=" << stats.min_blocked_headroom);
    // The branch's OWN observables: the big batch was blocked and said what it needed...
    CHECK(stats.headroom_blocked);
    CHECK(stats.min_blocked_headroom == 12);
    // ...and the cursor advanced past it so the smaller NEWER batch still got through.
    CHECK(stats.records_paged == 2);
}

TEST_CASE("R4: a refill re-arm does not wait out the periodic bound",
          "[spark][guardian][drain][maint][r4]") {
    // The re-arm sets force_page_ but neither skip_wait nor the signal generation, so an
    // untruncated drain sleeps the FULL periodic bound before acting on it. Existing reconnect
    // tests use a 20 ms bound, which masks the production 5 s latency (#2345 / Sol).
    //
    // The arrangement matters: the window must be genuinely too small for the pending BATCH,
    // not merely occupied. A first draft of this test forced a page that was never
    // headroom-blocked and passed for an unrelated reason - the same hollow-test failure this
    // round exists to stop repeating.
    // The window is floored at kMaxJournalEntriesPerBatch, so a maximum-size batch is the only
    // one that can be headroom-blocked by a nearly-empty window - which is what this needs.
    JournalRig rig{/*outbox_capacity=*/1}; // clamped up to the floor
    rig.persist_batch("b", kMaxJournalEntriesPerBatch); // all-or-nothing: needs the whole window

    StreamLikeSink sink;
    sink.set_stream(false); // link DOWN: sends Retain, so the window cannot drain
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/3'600'000,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    // Occupy 4 slots BEFORE the worker starts. Attaching after start() races the seeded boot
    // page: if the enqueues land after that pass reads headroom, the whole batch pages,
    // headroom drops, and GuardianLifecycleLog::enqueue silently DROPS the remaining live
    // entries on backpressure - after which this test waits forever for sends that will never
    // happen. A real ordering race, not load-dependent slop (#2345 Gate 3 QE).
    for (int i = 0; i < 4; ++i) {
        const auto rid = "live" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true));
    }
    // Deterministic precondition: some room, but not enough for the batch.
    REQUIRE(rig.rt->lifecycle_headroom() == kMaxJournalEntriesPerBatch - 4);
    worker.start();
    REQUIRE(spin_until([&] { return rig.journal->pages() >= 1; }));
    // Pin the link-down half of the scenario before reconnecting. Merely observing
    // the page counter is too early: the worker increments it before the following
    // drain. If this thread raises the link during that gap, the boot drain can send
    // the four live entries and its refill re-arm coalesces with notify() into one
    // forced page. That is correct runtime behaviour, but the old assertion then
    // waited for a third page that the scenario no longer required.
    REQUIRE(spin_until([&] { return sink.retain_count() >= 1; }));
    const auto pages_before = rig.journal->pages();

    // Link returns. The NEXT cycle pages (blocked: the REQUIRE above pins headroom at
    // kMaxJournalEntriesPerBatch - 4, short of the batch's full 256), then its drain ships the
    // 4 live entries and frees room - which is precisely when the refill re-arm should fire.
    sink.set_stream(true);
    worker.notify();
    CHECK(spin_until([&] { return sink.count() >= 4; }, 10s)); // the drain freed the room

    // The observable: a FURTHER page happens off the re-arm alone. No second notify() here -
    // if the re-arm does not itself wake the loop, this waits the hour-long bound and fails.
    CHECK(spin_until([&] { return rig.journal->pages() > pages_before + 1; }, 10s));
    worker.stop();
}

TEST_CASE("R4: a pathological reserve ratio cannot make a pass exceed its wall budget",
          "[spark][guardian][drain][maint][r4]") {
    // The lifecycle wall slice is derived from the reserve ratio via a size_t->int64_t cast.
    // Unclamped, a pathological denominator makes (den-num)/den wrap to a POSITIVE multiplier
    // greater than one, so lifecycle receives a deadline LONGER than the whole pass and the
    // pass overruns its own max_wall - and compliance's restored deadline is already expired
    // (#2345 Gate 2 sec-MEDIUM-1).
    //
    // The observable is pass DURATION, not compliance delivery: at a pathological denominator
    // the ratio degrades to "no reserve" by design, so compliance starvation is expected there
    // and cannot discriminate. CH-3b could not catch this - its count bound binds first and its
    // compliance assertion is gated to sane denominators.
    JournalRig rig;
    for (int i = 0; i < 40; ++i) {
        const auto rid = "r" + std::to_string(i);
        rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true);
    }

    auto slow = [](const OutboxEntry&) -> SendResult {
        std::this_thread::sleep_for(20ms);
        return SendResult::Sent;
    };
    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 1000; // deliberately NOT binding: the wall must be the constraint
    limits.max_wall = 200ms;
    limits.compliance_reserve_den = std::numeric_limits<std::size_t>::max();
    limits.compliance_reserve_num = 1;

    const auto t0 = std::chrono::steady_clock::now();
    const auto out = rig.rt->drain_bounded(slow, limits);
    const auto elapsed = std::chrono::steady_clock::now() - t0;

    INFO("elapsed_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
                       << " sent=" << out.sent);
    // Assert the SEND COUNT, not wall time (same reasoning as CH-3). The pathological
    // denominator would give lifecycle a deadline longer than the whole pass, so it drains the
    // ENTIRE 40-rule backlog; the clamped path stops near the 200ms/20ms ~= 10-send budget.
    // `out.sent < 40` discriminates the two on any runner - a slow box yields FEWER sends, not
    // a longer wall time that a fixed ms bound would trip over.
    (void)elapsed;
    CHECK(out.sent < 40); // did NOT overrun to run the whole backlog
}

TEST_CASE("R4: a completely full window blocks the pass without sweeping the cursor",
          "[spark][guardian][drain][maint][r4]") {
    // The headroom == 0 path was untested (#2345 Gate 3 QE). It must BREAK rather than
    // continue: with no room at all, no batch can fit, and continuing would take outbox_mu_
    // once per candidate and sweep page_cursor_ over the whole rotation while paging nothing,
    // destroying oldest-first replay locality on reconnect.
    JournalRig rig{/*outbox_capacity=*/1}; // clamped up to the kMaxJournalEntriesPerBatch floor
    rig.persist_batch("b", 2);

    // Fill the window completely. Paged directly rather than via attach_rule: the point is a
    // zero-headroom window, not how the entries got there, and the floor makes that a few
    // hundred entries.
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i < kMaxJournalEntriesPerBatch; ++i)
        fill.push_back(OutboxEntry::lifecycle("live", 1, "live-" + std::to_string(i),
                                              1'700'000'000'000'000'000, "armed", "file", "n"));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == kMaxJournalEntriesPerBatch);
    REQUIRE(rig.rt->lifecycle_headroom() == 0);

    const auto stats = rig.journal->page_into_window(*rig.rt, journal_now_ms_for_test());
    CHECK(stats.records_paged == 0);
    CHECK(stats.headroom_blocked);          // the caller must learn a backlog is waiting...
    CHECK(stats.min_blocked_headroom == 2); // ...and how much room it needs
}

TEST_CASE("R4: a lifecycle send slower than the whole pass still lets compliance ship",
          "[spark][guardian][drain][maint][r4]") {
    // The wall slice alone guarantees compliance an opportunity to START only if the in-flight
    // lifecycle send returns before the full deadline. A single send slower than max_wall
    // therefore left compliance's restored deadline permanently in the past: zero compliance
    // sends, every pass, forever - a detection blackout that survived the wall fix
    // (#2345 Gate 4 UP-3).
    JournalRig rig;
    for (int i = 0; i < 6; ++i) {
        const auto rid = "lc" + std::to_string(i);
        REQUIRE(rig.rt->attach_rule(rid, file_spec("/p" + rid), file_exists_rule(rid), true));
    }
    // Real compliance traffic behind it.
    REQUIRE(rig.rt->attach_rule("cmp", file_spec("/cmp"), file_exists_rule("cmp"), true));
    rig.reader->file = read_known(FileSnapshot{.exists = false});
    rig.rt->evaluate_key(spark_key(file_spec("/cmp")), EvalReason::Convergence);

    std::atomic<int> lifecycle_sent{0}, compliance_sent{0};
    auto very_slow_lifecycle = [&](const OutboxEntry& e) -> SendResult {
        if (e.domain == OutboxDomain::Lifecycle) {
            lifecycle_sent.fetch_add(1);
            std::this_thread::sleep_for(120ms); // ONE send longer than the entire pass budget
        } else {
            compliance_sent.fetch_add(1);
        }
        return SendResult::Sent;
    };

    GuardianSparkRuntime::DrainLimits limits;
    limits.max_entries = 100;
    limits.max_wall = 60ms; // deliberately shorter than a single lifecycle send
    rig.rt->drain_bounded(very_slow_lifecycle, limits);

    INFO("lifecycle_sent=" << lifecycle_sent.load()
                           << " compliance_sent=" << compliance_sent.load());
    CHECK(lifecycle_sent.load() >= 1);  // lifecycle overran the pass, as designed
    CHECK(compliance_sent.load() >= 1); // and compliance STILL got its guaranteed attempt
}

// ---------------------------------------------------------------------------
// #2345 Gate 5 chaos scenarios. Each targets a LOSS channel - a way an audit
// record that was durably written never reaches the server and is then deleted -
// rather than a latency one. All three were observed RED before their fix.
// ---------------------------------------------------------------------------

TEST_CASE("CH-7: required headroom counts net-new records, not raw batch size",
          "[spark][guardian][journal][chaos]") {
    // A batch most of whose records are ALREADY in the send window needs room only for the
    // rest. Charging the raw batch size made the window's own occupants the reason the batch
    // could not be placed: the worker then re-armed on a headroom figure that could not
    // arrive while those same records held the space, and the batch's one unsent record was
    // eventually pruned. RED before the fix: blocked_for_headroom, added == 0.
    auto reader = std::make_shared<FakeReader>();
    GuardianSparkRuntime rt{reader, std::make_shared<FakeBackend>()};
    const std::size_t cap = rt.lifecycle_headroom();
    REQUIRE(cap >= kMaxJournalEntriesPerBatch);

    auto mk = [](std::size_t i) {
        return OutboxEntry::lifecycle("r", 1, "e" + std::to_string(i), 1'700'000'000'000'000'000,
                                      "armed", "file", "n");
    };
    std::vector<OutboxEntry> fill; // leave exactly ONE slot
    for (std::size_t i = 0; i + 1 < cap; ++i)
        fill.push_back(mk(i));
    REQUIRE(rt.try_page_batch(std::move(fill)).added == cap - 1);
    REQUIRE(rt.lifecycle_headroom() == 1);

    std::vector<OutboxEntry> overlapping; // 3 already windowed + 1 genuinely new
    overlapping.push_back(mk(0));
    overlapping.push_back(mk(1));
    overlapping.push_back(mk(2));
    overlapping.push_back(mk(cap)); // never seen
    const auto out = rt.try_page_batch(std::move(overlapping));
    CHECK_FALSE(out.blocked_for_headroom); // one slot is all it ever needed
    CHECK(out.added == 1);
    CHECK(out.required == 0);
}

TEST_CASE("CH-7b: a fully-windowed batch reports neither work nor a blockage",
          "[spark][guardian][journal][chaos]") {
    // The degenerate end of the same bug: every record already present, zero headroom. Read as
    // "blocked", it manufactured an unsatisfiable re-arm target out of a batch with nothing
    // left to do.
    auto reader = std::make_shared<FakeReader>();
    GuardianSparkRuntime rt{reader, std::make_shared<FakeBackend>()};
    const std::size_t cap = rt.lifecycle_headroom();
    auto mk = [](std::size_t i) {
        return OutboxEntry::lifecycle("r", 1, "e" + std::to_string(i), 1'700'000'000'000'000'000,
                                      "armed", "file", "n");
    };
    std::vector<OutboxEntry> full;
    for (std::size_t i = 0; i < cap; ++i)
        full.push_back(mk(i));
    std::vector<OutboxEntry> again{full.begin(), full.begin() + 2};
    REQUIRE(rt.try_page_batch(std::move(full)).added == cap);
    REQUIRE(rt.lifecycle_headroom() == 0);

    const auto out = rt.try_page_batch(std::move(again));
    CHECK(out.added == 0);
    CHECK_FALSE(out.blocked_for_headroom);
    CHECK(out.required == 0);
}

TEST_CASE("CH-5: a forward clock step does not delete the whole journal in one pass",
          "[spark][guardian][journal][chaos]") {
    // Age eviction is anchored to the wall clock, so ONE forward jump - a VM restored from
    // snapshot, a bad NTP correction - puts every batch past retention simultaneously and
    // retention deletes the entire durable audit trail in a single transaction, before any of
    // it has been replayed. RED before the fix: evicted == 3 and nothing survives.
    JournalRig rig;
    // Anchor on the real clock: persist() stamps each batch with system_clock, so a synthetic
    // baseline would make the batches look like the future and retention would never bite.
    const std::int64_t kT = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    // Latch the boot prune-before-page barrier while the journal is still empty, so the page
    // below is an ordinary steady-state replay rather than a boot pass carrying its own prune.
    REQUIRE(rig.journal->page_into_window(*rig.rt, kT).records_paged == 0);
    rig.persist_batch("a", 2);
    rig.persist_batch("b", 2);
    rig.persist_batch("c", 2);

    REQUIRE(rig.journal->prune(kT).evicted == 0); // establishes the clock baseline
    REQUIRE(rig.journal->clock_jump_skips() == 0);

    constexpr std::int64_t kThirtyDays = 30LL * 86400 * 1000;
    const auto jumped = rig.journal->prune(kT + kThirtyDays);
    CHECK(jumped.read_ok);
    CHECK(jumped.evicted == 0); // declined: the trail survives the anomaly
    CHECK(rig.journal->clock_jump_skips() == 1);

    // The trail is still there to be replayed, which is the whole point.
    const auto paged = rig.journal->page_into_window(*rig.rt, kT + kThirtyDays);
    CHECK(paged.records_paged == 6);

    // The pass right after the jump no longer LOOKS like a step (last_prune_now_ms_ has already
    // re-anchored to the jumped value), but the journal is still fully expired under the new
    // clock - a fact set (wipe, no step) `jumped` never recorded. It must decline again on its
    // own merits (#2573 GJ half) rather than ride `jumped`'s still-set latch into a silent
    // eviction.
    const auto settling = rig.journal->prune(kT + kThirtyDays + 1000);
    CHECK(settling.evicted == 0);
    CHECK(rig.journal->clock_jump_skips() == 2);

    // ...and the guard is not a permanent disabling of retention: the SAME fact shape recurring
    // is a suppressed repeat, so this pass finally proceeds.
    const auto after = rig.journal->prune(kT + kThirtyDays + 2000);
    CHECK(after.evicted == 3);
    CHECK(rig.journal->clock_jump_skips() == 2); // not re-counted a third time
}

TEST_CASE("CH-5b: one retention pass cannot age out the whole journal",
          "[spark][guardian][journal][chaos]") {
    // The pacing half of CH-5. Even once the jump is accepted as the new normal, a single pass
    // must not delete everything: ageing has to be slow enough that replay and an operator
    // alert still overlap it. RED before the cap: evicted == kMaxAgeEvictionsPerPass + 10 on
    // the first accepting pass, i.e. the entire journal.
    JournalRig rig;
    const std::int64_t kT = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    constexpr std::size_t kBatches = kMaxAgeEvictionsPerPass + 10;
    for (std::size_t i = 0; i < kBatches; ++i)
        rig.persist_batch("b" + std::to_string(i), 1);

    constexpr std::int64_t kThirtyDays = 30LL * 86400 * 1000;
    REQUIRE(rig.journal->prune(kT).evicted == 0);                // baseline
    REQUIRE(rig.journal->prune(kT + kThirtyDays).evicted == 0);  // the jump itself: declined
    // As in CH-5: the pass right after the jump presents a DISTINCT fact set (wipe, no step)
    // and declines again on its own merits before the cap-paced drain proceeds (#2573 GJ half).
    REQUIRE(rig.journal->prune(kT + kThirtyDays + 1000).evicted == 0);

    const auto accepted = rig.journal->prune(kT + kThirtyDays + 2000);
    CHECK(accepted.evicted == kMaxAgeEvictionsPerPass); // paced, not wholesale
    const auto rest = rig.journal->prune(kT + kThirtyDays + 3000);
    CHECK(rest.evicted == 10); // and the remainder follows on the next pass
}

TEST_CASE("a fully-windowed batch is never read as blocked by the paging pre-check",
          "[spark][guardian][journal][chaos]") {
    // The journal's own pre-check sized a candidate by its RAW entry count, which is the exact
    // accounting error try_page_batch was fixed for, surviving one layer up. A batch already
    // fully in the send window was then reported blocked on a phantom shortage, which the
    // worker's refill re-arm reads as "a backlog is waiting on drain progress" when there is
    // no backlog at all. RED before the fix: headroom_blocked is true.
    constexpr std::size_t kBig = kMaxJournalEntriesPerBatch;
    JournalRig rig{kBig + 8};
    rig.persist_batch("b", kBig);

    std::int64_t now = 1'700'000'000'000;
    REQUIRE(rig.journal->page_into_window(*rig.rt, now).records_paged == kBig);
    // Now occupy the rest, so headroom is far below the batch's raw size while every one of its
    // records is already windowed - it needs no room at all.
    while (rig.rt->lifecycle_headroom() > 3)
        REQUIRE(rig.rt->try_page_batch({OutboxEntry::lifecycle(
                    "live", 1, "live-" + std::to_string(rig.rt->lifecycle_headroom()),
                    1'700'000'000'000'000'000, "armed", "file", "n")}).added == 1);

    now += 10'000;
    const auto stats = rig.journal->page_into_window(*rig.rt, now);
    CHECK(stats.records_paged == 0);     // nothing to do...
    CHECK_FALSE(stats.headroom_blocked); // ...and emphatically not blocked
}

TEST_CASE("CH-5c: a backward clock step retains evidence and still bounds the journal",
          "[spark][guardian][journal][chaos]") {
    // A backward step is the opposite hazard to a forward one. An earlier round clamped the
    // cutoff upward with the previous reading to stop retention "stalling", on the theory that
    // a stalled retention lets the journal climb to its write ceiling and start REFUSING new
    // records. That premise was wrong, and the clamp cost real evidence: the pass AFTER a
    // correction still evicted against the known-bad reading.
    //
    // What must actually hold is both halves of this test: a backward step RETAINS (the safe
    // direction for an audit trail, and the clock's own correction takes effect immediately),
    // and the journal is still bounded, because the count ceiling is computed with no clock at
    // all. RED before the fix: the first half evicts 2.
    JournalRig rig;
    const std::int64_t kT = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    rig.persist_batch("a", 1);
    rig.persist_batch("b", 1);
    constexpr std::int64_t kThirtyDays = 30LL * 86400 * 1000;

    REQUIRE(rig.journal->prune(kT).evicted == 0);
    REQUIRE(rig.journal->prune(kT + kThirtyDays).evicted == 0); // forward jump: declined once

    // Clock steps BACKWARD, to well before the batches were written.
    const auto back = rig.journal->prune(kT - kThirtyDays);
    CHECK(back.evicted == 0); // nothing is "too old" against the corrected clock: retained

    // ...and the journal is still bounded while the clock is wrong, by a rule that never reads
    // it. This is what makes removing the clamp safe rather than merely kinder: a retention
    // window that cannot bite is not the only thing holding the journal down.
    rig.persist_batch("c", 1); // three batches now
    rig.journal->set_retention_limits_for_test(/*days=*/100000, /*max_batches=*/2,
                                               /*max_bytes=*/std::size_t(-1),
                                               /*max_quarantine=*/100);
    const auto capped = rig.journal->prune(kT - kThirtyDays); // clock still wrong
    CHECK(capped.evicted >= 1);                               // the COUNT ceiling still trims
    CHECK(rig.journal->journal_batch_count() <= 2);
}

TEST_CASE("a page-side read failure is counted separately from retention's",
          "[spark][guardian][journal]") {
    // Retention succeeding while replay is stalled means records are deleted on schedule and
    // shipped never. Without its own counter that state is invisible. RED before the fix:
    // page_read_failures stays 0.
    JournalRig rig;
    rig.persist_batch("a", 1);
    std::int64_t now = 1'700'000'000'000;
    REQUIRE(rig.journal->page_into_window(*rig.rt, now).records_paged == 1); // latch boot prune
    REQUIRE(rig.journal->page_read_failures() == 0);

    rig.journal->inject_page_read_failures_for_test(1);
    now += 10'000;
    const auto stats = rig.journal->page_into_window(*rig.rt, now);
    CHECK(stats.records_paged == 0);
    CHECK(rig.journal->page_read_failures() == 1);
    CHECK(rig.journal->prune_failures() == 0); // retention is fine; only replay is stalled
}

TEST_CASE("a page deferred by an empty rate limiter says so, so the kick is not dropped",
          "[spark][guardian][drain][maint]") {
    // A reconnect kick that lands while the paging token bucket is empty was swallowed: the
    // pass returns clean and does no work, so the worker's "re-arm if the forced page failed"
    // never fired and replay waited out a full cadence interval after the link came back. The
    // pass now reports WHY it did nothing, which is what the re-arm condition
    // `forced_page && (!ok || deferred_no_token)` keys off. RED before the fix: the flag does
    // not exist and a dry pass is indistinguishable from an idle one.
    JournalRig rig;
    rig.persist_batch("b", 2);
    StreamLikeSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/3'600'000,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    // Never started: this drives the maintenance seam directly so the assertion is about the
    // pass result, not about racing a running loop.
    const auto first = worker.maintenance_once({.page = true});
    CHECK(first.page_attempted);
    CHECK_FALSE(first.deferred_no_token); // the startup burst had a token
    CHECK(first.records_paged == 2);

    // Burn the burst. A token is charged only for NET-NEW work, so each pass needs something
    // fresh to place - re-paging an already-windowed batch is deliberately free. The bucket
    // refills at kJournalPageRefillPerSec (0.1/s), so within a test it does not come back.
    for (int i = 0; i < 12; ++i)
        rig.persist_batch("f" + std::to_string(i), 1);

    bool went_dry = false;
    for (int i = 0; i < 20 && !went_dry; ++i) {
        const auto r = worker.maintenance_once({.page = true});
        if (r.deferred_no_token) {
            went_dry = true;
            CHECK(r.page_attempted);
            CHECK(r.records_paged == 0); // it did nothing...
        }
    }
    CHECK(went_dry); // ...and said WHY, which is what the re-arm keys off
}

TEST_CASE("a full window reports the SMALLEST pending requirement, not the first seen",
          "[spark][guardian][journal]") {
    // The worker re-arms a page when lifecycle_headroom() reaches min_blocked_headroom, so that
    // figure has to be the smallest thing actually waiting. Reporting the first-encountered
    // batch's requirement made the re-arm wait for room nothing needed - replay stalled a whole
    // cadence interval for a 1-entry batch sitting behind a 256-entry one.
    //
    // The third candidate is the point of this test. It is ALREADY fully windowed, so it needs
    // zero room; an earlier version of the scan folded that zero into the minimum and then
    // discarded the whole result, silently keeping the head's 256. A first draft of this test
    // used only blocked candidates and stayed green against that defect - the fully-windowed
    // one is what makes it real, and it is the common case in production, because live
    // arm/disarm records are both windowed and journal candidates.
    constexpr std::size_t kBig = kMaxJournalEntriesPerBatch;
    JournalRig rig{1}; // clamped up to the floor
    rig.persist_batch("a-big", kBig); // oldest, so it is met first in the rotation
    rig.persist_batch("b-small", 1);  // the smallest thing genuinely pending
    rig.persist_batch("c-windowed", 1); // ...and this one needs no room at all

    std::vector<OutboxEntry> fill; // window full, and it CONTAINS c-windowed's record
    fill.push_back(OutboxEntry::lifecycle("c-windowed-0", 1, "e-c-windowed-0",
                                          1'700'000'000'000'000'000, "armed", "file", "n"));
    for (std::size_t i = 1; i < kBig; ++i)
        fill.push_back(OutboxEntry::lifecycle("live", 1, "live-" + std::to_string(i),
                                              1'700'000'000'000'000'000, "armed", "file", "n"));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == kBig);
    REQUIRE(rig.rt->lifecycle_headroom() == 0);

    const auto stats = rig.journal->page_into_window(*rig.rt, 1'700'000'000'000);
    CHECK(stats.headroom_blocked);
    CHECK(stats.min_blocked_headroom == 1); // b-small, not the head's 256 and not c-windowed's 0
}

TEST_CASE("a batch repeating an event_id is sized by its distinct records",
          "[spark][guardian][journal]") {
    // The paging pre-check sizes a candidate by its NET-NEW records. Counting per entry rather
    // than per distinct event_id let a row that repeats an id overstate its requirement by up
    // to a whole batch, so a batch needing one slot could be deferred as though it needed many.
    // persist() never writes such a row, which is exactly why this needs writing by hand.
    // RED without the de-duplication: the batch is reported blocked and pages nothing.
    JournalRig rig;
    const auto key = journal_batch_key(1'700'000'000'000LL, "dup", 1);
    const std::string row =
        R"({"v":4,"ts_ms":1700000000000,"entries":[)"
        R"({"rule_id":"r","event_id":"dup","kind":"armed","guard_type":"file","rule_name":"n",)"
        R"("generation":1,"enqueued_ns":1700000000000000000},)"
        R"({"rule_id":"r","event_id":"dup","kind":"armed","guard_type":"file","rule_name":"n",)"
        R"("generation":1,"enqueued_ns":1700000000000000000},)"
        R"({"rule_id":"r","event_id":"dup","kind":"armed","guard_type":"file","rule_name":"n",)"
        R"("generation":1,"enqueued_ns":1700000000000000000}]})";
    REQUIRE(rig.kv->set(kJournalNamespace, key, row));

    // Leave exactly ONE free slot: enough for the single distinct record, far short of three.
    const std::size_t cap = rig.rt->lifecycle_headroom();
    std::vector<OutboxEntry> fill;
    for (std::size_t i = 0; i + 1 < cap; ++i)
        fill.push_back(OutboxEntry::lifecycle("live", 1, "live-" + std::to_string(i),
                                              1'700'000'000'000'000'000, "armed", "file", "n"));
    REQUIRE(rig.rt->try_page_batch(std::move(fill)).added == cap - 1);
    REQUIRE(rig.rt->lifecycle_headroom() == 1);

    const auto stats = rig.journal->page_into_window(*rig.rt, 1'700'000'000'000);
    CHECK(stats.records_paged == 1); // one distinct record placed in the one free slot
    CHECK_FALSE(stats.headroom_blocked);
}

TEST_CASE("CH-8: a backward clock step does not freeze replay while retention keeps deleting",
          "[spark][guardian][journal][chaos]") {
    // The paging rate limiter refilled only when now_ms exceeded its last reading, so a
    // backward step - a VM restored from an old snapshot, an NTP correction - parked replay
    // for the whole size of the step. Retention's count and byte ceilings are clock-free and
    // kept deleting throughout. Replay stopped with deletion continuing is the unsent-loss
    // shape this journal exists to prevent, and it was the one case the bucket's own
    // "DELAYS, never skips" comment did not cover.
    // RED before the fix: still deferred_no_token an hour of new-clock time later.
    JournalRig rig;
    constexpr std::int64_t kT = 1'700'000'000'000;
    for (int i = 0; i < 12; ++i)
        rig.persist_batch("b" + std::to_string(i), 1);

    // Spend the startup burst so the bucket, not the burst, governs the next pass.
    bool exhausted = false;
    for (int i = 0; i < 20 && !exhausted; ++i)
        exhausted = rig.journal->page_into_window(*rig.rt, kT).deferred_no_token;
    REQUIRE(exhausted);

    // The clock steps BACK an hour, then advances normally on the new reading. Re-baselining
    // costs the one pass that observes the step - it grants no tokens, so the pacing bound is
    // untouched - and replay must resume immediately after on the new clock. Five passes at
    // 20 s is 100 s of new-clock time; the unfixed code needs the full hour to elapse before
    // it refills at all, so it is still deferred here.
    constexpr std::int64_t kBack = kT - 3'600'000;
    bool resumed = false;
    std::size_t paged = 0;
    for (int i = 1; i <= 5 && !resumed; ++i) {
        const auto st = rig.journal->page_into_window(*rig.rt, kBack + i * 20'000);
        resumed = !st.deferred_no_token;
        paged += st.records_paged;
    }
    CHECK(resumed); // replay resumed on the new baseline, not an hour later
    CHECK(paged > 0);
}

TEST_CASE("CH-9: a failed retention delete does not strand the rows it meant to remove",
          "[spark][guardian][journal][chaos]") {
    // The replay cutoff was published before the delete that justified it. When the delete
    // then failed, the rows were still on disk but replay classified them expired: neither
    // shipped nor removed until some later pass happened to succeed, while a counter
    // documented to mean "this endpoint's clock moved" kept incrementing.
    // RED before the fix: records_paged == 0 - the rows are present and unreachable.
    JournalRig rig;
    const std::int64_t kT = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    REQUIRE(rig.journal->page_into_window(*rig.rt, kT).records_paged == 0); // latch the barrier
    for (int i = 0; i < 3; ++i)
        rig.persist_batch("b" + std::to_string(i), 1);

    constexpr std::int64_t kEightDays = 8LL * 86400 * 1000;
    REQUIRE(rig.journal->prune(kT).evicted == 0);                 // baseline the clock
    REQUIRE(rig.journal->prune(kT + kEightDays).evicted == 0);    // the jump itself: declined

    // The accepting pass tries to delete and the store refuses.
    rig.journal->inject_delete_failures_for_test(1);
    const auto failed = rig.journal->prune(kT + kEightDays + 1000);
    CHECK(failed.evicted == 0);

    // The rows survived the failure, so replay must still be able to reach them.
    const auto paged = rig.journal->page_into_window(*rig.rt, kT + kEightDays + 2000);
    CHECK(paged.records_paged == 3);
}

TEST_CASE("CH-10: a delivered batch is not re-offered on the ordinary cadence pass",
          "[spark][guardian][journal][chaos]") {
    // A delivered batch leaves the in-memory window the instant it ships, and window membership
    // was the ONLY test for "already delivered" - so the next cadence pass saw it as net-new,
    // re-paged it and re-sent it, for as long as retention kept the batch. Per agent that spends
    // the entire paging budget re-delivering what the server already has; across a fleet it is a
    // permanent floor of redundant ingest proportional to endpoint count.
    // RED before the fix: records_paged == 2 on the second cadence pass.
    JournalRig rig;
    constexpr std::int64_t kT = 1'700'000'000'000;
    const std::size_t empty_headroom = rig.rt->lifecycle_headroom(); // window empty at rest
    rig.persist_batch("a", 2);

    REQUIRE(rig.journal->page_into_window(*rig.rt, kT).records_paged == 2);
    REQUIRE(rig.rt->lifecycle_headroom() == empty_headroom - 2);

    // Ship it, so the entries leave the window and only the durable sent-label records that
    // delivery happened at all.
    GuardianSparkRuntime::DrainLimits lim;
    lim.compliance_reserve_num = 0;
    lim.compliance_reserve_den = 0;
    rig.rt->drain_bounded([](const OutboxEntry&) { return SendResult::Sent; }, lim);
    // Precondition, not decoration: if the entries were still windowed the pass below would
    // place nothing for the ordinary membership reason and the test would pass vacuously.
    REQUIRE(rig.rt->lifecycle_headroom() == empty_headroom);
    auto rows = rig.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    rig.journal->mark_batch_sent(rows->front().key);

    // The ordinary cadence pass must leave it alone...
    const auto cadence = rig.journal->page_into_window(*rig.rt, kT + 30'000);
    CHECK(cadence.records_paged == 0);
    CHECK(cadence.skipped_already_sent == 1);

    // ...but a FORCED pass - boot replay or a reconnect kick, the events after which an
    // in-flight send may have been lost - must still re-offer it. That is the safety net, kept
    // where it can pay.
    const auto forced =
        rig.journal->page_into_window(*rig.rt, kT + 60'000, /*replay_sent=*/true);
    CHECK(forced.records_paged == 2);
    CHECK(forced.skipped_already_sent == 0);
}

TEST_CASE("CH-11: a failed sent-label scan falls back to re-offering, and says so",
          "[spark][guardian][journal][chaos]") {
    // Skipping delivered batches depends on reading the sent-labels. If that read fails the
    // pass must fall back to re-offering everything - redelivery is free, a wrongly-skipped
    // batch is lost - and it must SAY so, because an agent whose scan fails every pass
    // silently returns to the fleet-wide redelivery floor this change exists to remove.
    // RED before the fallback is counted: sent_scan_failed stays false and the counter is 0.
    JournalRig rig;
    constexpr std::int64_t kT = 1'700'000'000'000;
    rig.persist_batch("a", 2);
    REQUIRE(rig.journal->page_into_window(*rig.rt, kT).records_paged == 2);

    GuardianSparkRuntime::DrainLimits lim;
    lim.compliance_reserve_num = 0;
    lim.compliance_reserve_den = 0;
    rig.rt->drain_bounded([](const OutboxEntry&) { return SendResult::Sent; }, lim);
    auto rows = rig.kv->list_entries(yuzu::agent::kJournalNamespace, yuzu::agent::kBatchKeyPrefix);
    REQUIRE(rows.has_value());
    rig.journal->mark_batch_sent(rows->front().key);
    // Precondition: with a WORKING scan this batch is skipped. Without it the assertions below
    // could not tell the fallback from an ordinary miss.
    REQUIRE(rig.journal->page_into_window(*rig.rt, kT + 30'000).skipped_already_sent == 1);

    rig.journal->inject_sent_scan_failures_for_test(1);
    const auto degraded = rig.journal->page_into_window(*rig.rt, kT + 60'000);
    CHECK(degraded.sent_scan_failed);
    CHECK(rig.journal->sent_scan_failures() == 1);
    CHECK(degraded.skipped_already_sent == 0); // skipped nothing...
    CHECK(degraded.records_paged == 2);        // ...and re-offered, the safe direction
}

// ── Maintenance phase + forced-page jitter (C0 flip-checklist item 12) ─────────

TEST_CASE("guardian_jitter_offset is uniform over [0, upper) and safe at zero",
          "[spark][guardian][drain][maint]") {
    std::mt19937 rng(12345);
    for (int i = 0; i < 500; ++i) {
        const auto off = guardian_jitter_offset(rng, 30'000ms);
        CHECK(off >= 0ms);
        CHECK(off < 30'000ms); // half-open: an offset of a full interval is a whole skipped pass
    }
    // A zero interval means "no cadence", not "divide by zero".
    CHECK(guardian_jitter_offset(rng, 0ms) == 0ms);
    CHECK(guardian_jitter_offset(rng, -5ms) == 0ms);

    // Two agents seeded differently must not draw the same SEQUENCE - the entire point.
    // Compared as a sequence, not a single draw: uniform_int_distribution's mapping is
    // implementation-defined, so "seed 1 and seed 2 differ on their first draw" is a property
    // of one STL and one collision (~1/30000) away from a cross-toolchain failure that no
    // code change would explain.
    std::mt19937 a(1), b(2);
    std::vector<std::chrono::milliseconds> sa, sb;
    for (int i = 0; i < 8; ++i) {
        sa.push_back(guardian_jitter_offset(a, 30'000ms));
        sb.push_back(guardian_jitter_offset(b, 30'000ms));
    }
    CHECK(sa != sb);
}

TEST_CASE("jitter DEFERS a forced page rather than dropping it",
          "[spark][guardian][drain][maint]") {
    // The forced page is the correlated one: a gateway bounce or a mass restart hands every
    // agent a boot/reconnect replay - a full journal scan plus a token burst - in the same
    // second. Jitter must spread that WITHOUT ever losing a kick, so the deadline is observed
    // through the seam rather than by asserting a wall-clock upper bound on the work.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 1h, // only a FORCED page can fire
                                      .prune_interval = 1h,
                                      .jitter = true});
    worker.seed_jitter_rng_for_test(4242);
    worker.start();

    // The boot force is deferred within the (hour-long) page interval, so it is still pending
    // and still carries a deadline well into the future.
    const auto deadline = worker.force_page_not_before_ms_for_test();
    CHECK(deadline > 0);
    std::this_thread::sleep_for(40ms); // many periodic bounds: a DROP would show up here
    CHECK(rig.journal->pages() == 0);
    CHECK(worker.force_page_not_before_ms_for_test() == deadline); // still pending, not consumed

    worker.stop();
}

TEST_CASE("a jittered forced page still runs once its deadline passes",
          "[spark][guardian][drain][maint]") {
    // The other half of the contract: deferral is not suppression. With a tiny page interval
    // the boot force's offset is bounded by that interval, so the pass must happen - and the
    // deadline must be cleared once it is consumed, or a later kick would inherit it.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 10ms, // jitter bound: offset < 10ms
                                      .prune_interval = 1h,
                                      .jitter = true});
    worker.seed_jitter_rng_for_test(99);
    worker.start();
    // Spin on the OBSERVABLE (a page happened), never on a wall-clock upper bound: a slower
    // runner takes longer to get here, it does not make the assertion wrong.
    const auto give_up = std::chrono::steady_clock::now() + 10s;
    while (rig.journal->pages() == 0 && std::chrono::steady_clock::now() < give_up)
        std::this_thread::sleep_for(1ms);
    CHECK(rig.journal->pages() >= 1);
    worker.stop();
}

TEST_CASE("jitter is OFF unless asked for, so every other cadence test is deterministic",
          "[spark][guardian][drain][maint]") {
    // Enablement is explicit (production wiring calls set_maintenance_jitter). Inferring it
    // from some other configured field would silently defer the boot page in tests that
    // depend on it running immediately, turning a real assertion into a hollow pass.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 1h,
                                      .prune_interval = 1h});
    CHECK(worker.force_page_not_before_ms_for_test() == 0);
    worker.start();
    const auto give_up = std::chrono::steady_clock::now() + 10s;
    while (rig.journal->pages() == 0 && std::chrono::steady_clock::now() < give_up)
        std::this_thread::sleep_for(1ms);
    CHECK(rig.journal->pages() >= 1); // the boot force ran immediately, undeferred
    CHECK(worker.force_page_not_before_ms_for_test() == 0);
    worker.stop();
}

TEST_CASE("a kick storm cannot keep postponing an already-deferred forced page",
          "[spark][guardian][drain][maint]") {
    // First kick wins. Re-drawing the deadline on every notify() would let a FLAPPING link
    // postpone the forced replay indefinitely: each reconnect lands a fresh offset, so the
    // pass that re-offers sent-labelled batches (whose in-flight send may have been lost)
    // keeps being pushed back by exactly the event it exists to respond to. One draw is all
    // the fleet spread needs. RED if notify() sets the deadline unconditionally: the observed
    // deadline moves with each kick.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 1h, // only a forced page can fire
                                      .prune_interval = 1h,
                                      .jitter = true});
    worker.seed_jitter_rng_for_test(7);
    // No start(): the loop must not consume the force while the deadlines are compared, so
    // this exercises notify()'s own state transition rather than racing the worker thread.
    worker.notify();
    const auto first = worker.force_page_not_before_ms_for_test();
    CHECK(first > 0);
    for (int i = 0; i < 20; ++i)
        worker.notify();
    CHECK(worker.force_page_not_before_ms_for_test() == first); // monotone, not re-drawn
}

TEST_CASE("jitter: concurrent notify() against a live jittered loop is race-free",
          "[spark][guardian][drain][maint]") {
    // TSan coverage for the shape the other jitter tests deliberately avoid. The kick-storm
    // test omits start() so it can compare deadlines deterministically, and the deferral test
    // starts the worker but never notifies - so the new sig_->mu critical sections
    // (notify() writing force_page_not_before_ms_ and drawing from jitter_rng_, while the
    // loop reads both to compute its wait deadline and to consume the force) were never
    // executed CONCURRENTLY under the sanitizer (governance Gate 3 cpp-safety).
    //
    // Asserts liveness only. Any timing assertion here would be a wall-clock upper bound,
    // which is the standing flake source on a contended runner.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/2,
                                     {.journal = rig.journal,
                                      .page_interval = 5ms, // tiny, so forces land constantly
                                      .prune_interval = 5ms,
                                      .jitter = true});
    worker.seed_jitter_rng_for_test(31337);
    worker.start();

    std::atomic<bool> stop_kicking{false};
    std::thread kicker([&] {
        while (!stop_kicking.load(std::memory_order_relaxed))
            worker.notify();
    });

    // Spin on the observable rather than sleeping a fixed time: a slower runner takes longer
    // to get here, it does not make the assertion wrong.
    const auto give_up = std::chrono::steady_clock::now() + 10s;
    while (rig.journal->pages() == 0 && std::chrono::steady_clock::now() < give_up)
        std::this_thread::sleep_for(1ms);

    stop_kicking.store(true, std::memory_order_relaxed);
    kicker.join();
    worker.stop();

    CHECK(rig.journal->pages() >= 1); // the loop stayed live under a continuous kick storm
    // A stopped worker leaves no pending deferral that a later observer could misread.
    CHECK(worker.force_page_not_before_ms_for_test() >= 0);
}

// ---------------------------------------------------------------------------
// #5766 S1: stop() against the loop-tail orphan probe with live traffic on BOTH lanes.
//
// A race test, not a mutation-killing test. `#3972 stress` above races stop() against the
// reclaim of one parked compliance orphan while the rest of the runtime is idle. Production
// stop() runs while rules are still arming, disarming and emitting verdicts, so this case adds
// the missing traffic: a thread that keeps attaching a fresh rule (lifecycle `armed`), flipping
// the reader and evaluating it (a compliance verdict) and detaching it (lifecycle `disarmed`)
// while the orphan probe, the releaser and stop() race. What it asserts is LIVENESS and
// sanitizer-cleanliness: stop() returns, no send worker leaks, no TSan/ASan report. It does not
// detect any specific defect. No mutant is claimed for this case; `#3972 stress` (hidden, run by
// name only) and the #3980 cases cover the probe and the join, unmeasured.
//
// Why it is `[tsan-heavy]`: it runs only in a sanitizer build, in the `agent tsan-heavy
// checkpoints` entry (tests/meson.build). In a plain build there is no instrumentation to find
// a race with, and a hang here ends the whole test process (the watchdog below), which must not
// be able to fail an ordinary contributor's run. Run it by its tag in a plain build for a
// liveness check only.
//
// Design choices, each of which the case asserts or records rather than assumes:
//  - "Entered and parked" is `compliance_invocations == 1 && running`, not wait_parked(): the
//    latter also requires `offer_calls == 1`, a window that closes about 400 ms after launch
//    on a slow box, and `send_stall_count() == 0` against the unscaled 600 ms threshold.
//  - OrphanFixture's constructor delivers a lifecycle `armed` at startup, so a bare
//    `lifecycle_invocations >= 1` proves nothing about the traffic thread. The case takes a
//    baseline after the startup traffic has drained and requires the thread's own deliveries
//    beyond it (and, on the compliance lane, an offer() beyond the parked send's first).
//  - The traffic thread is the only toucher of the FakeReader once it starts, sets the reader
//    compliant before every attach (so an attach emits no drift verdict of its own) and passes
//    emit_compliant_edge=false; the compliance traffic is the explicit drift verdict.
//  - It is rate-bounded (a 200 us sleep per cycle, 256 reused ids): each attach_rule on a File
//    spec can spawn a detached io-executor worker and the outbox grows with every cycle.
//  - Which reclaim path wins is NOT asserted. A parked orphan makes any new compliance head
//    return mismatch_still_running, so the probe on an empty lane and offer() on a populated
//    one both occur; the case records the split with WARN, as `#3972 stress` does.
//  - Whether the traffic thread interleaves with stop() itself is recorded, not asserted; what
//    is asserted is that it was alive on both sides of stop() (its op count rises after stop()
//    returns).
//  - Replay: the case prints `#5766 S1 seed=<n>` to stderr before the first iteration. Setting
//    YUZU_TEST_S1_SEED=<n> (an unsigned decimal; unset or empty = a fresh random_device seed)
//    reuses that seed, which fixes the sequence of per-iteration yield counts of the releaser and
//    of stop(). It does NOT fix the thread interleaving or the traffic thread's progress, so a
//    replay narrows a failing schedule but does not reproduce it deterministically. A value that
//    is not an unsigned decimal fitting 32 bits fails the case instead of running a default.
// ---------------------------------------------------------------------------
namespace {

/// The seed for S1: YUZU_TEST_S1_SEED when set and non-empty, else a fresh random_device value.
/// Throws std::runtime_error on a malformed value, so a typo cannot silently run a random seed.
std::uint32_t s1_seed_5766() {
    const char* v = yuzu::test::get_env("YUZU_TEST_S1_SEED");
    if (v == nullptr || *v == '\0')
        return std::random_device{}();
    const std::string_view text{v};
    std::uint32_t seed = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), seed);
    if (ec != std::errc{} || end != text.data() + text.size())
        throw std::runtime_error("YUZU_TEST_S1_SEED must be an unsigned decimal that fits 32 bits, got '" +
                                 std::string{text} + "'");
    return seed;
}

/// Outcome of one S1 iteration. Filled by the iteration body, which uses Catch2 macros only for
/// preconditions that make the rest meaningless; the race outcomes are returned as data.
struct S1Outcome5766 {
    bool stop_in_bound{false};
    bool workers_drained{false};
    bool alive_across_stop{false};
    bool reclaimed{false};      ///< the orphan slot was free by the time stop() had returned
    bool probe_only{false};     ///< ...with no offer() after the race began and no second compliance launch
    long ops_during_stop{0};    ///< traffic-thread cycles between entering and leaving stop()
};

/// One iteration: park an orphan, start the traffic thread, race the releaser against stop().
/// Everything is owned inside this function (fixture, threads), so the caller can wrap the whole
/// call, destruction included, in must_return_within.
S1Outcome5766 run_s1_iteration_5766(std::mt19937& rng) {
    S1Outcome5766 out;
    OrphanFixture f;
    // Own "entered and parked" precondition (see the block comment above).
    REQUIRE(spin_until(
        [&] {
            return f.sink.compliance_invocations.load() == 1 &&
                   f.compliance().in_flight_snapshot().running;
        },
        10s));
    f.rig.rt->detach_rule("cmp");
    REQUIRE(f.rig.rt->outbox_size() == 0);
    // The first offer() has given up on the parked send (cycles are counted at the loop tail):
    // it is an orphan on an emptied lane.
    REQUIRE(spin_until([&] { return f.worker.loop_cycles_for_test() >= 1; }, 5s));
    // The compliance outbox has drained (`outbox_size()` counts the compliance lane only, so
    // the lifecycle lane is NOT awaited here: the fixture's own `disarmed` delivery can still
    // land after the baseline below). The lifecycle conjunct of the anti-vacuity wait is
    // therefore one of three legs, not proof of traffic by itself; `ops >= 3` only shows the
    // traffic thread is alive, and only the compliance offer beyond the baseline shows traffic.
    REQUIRE(spin_until([&] { return f.rig.rt->outbox_size() == 0; }, 5s));
    const int lifecycle_baseline = f.sink.lifecycle_invocations.load();
    const auto offers_baseline = f.compliance().offer_calls_for_test();

    std::atomic<bool> quit{false};
    std::atomic<bool> abort_barrier{false};
    std::atomic<long> ops{0};
    std::atomic<int> arrived{0};
    // The traffic thread: raw runtime calls only, no Catch2 macro (it is not the test thread).
    std::thread traffic([&] {
        long n = 0;
        while (!quit.load(std::memory_order_acquire)) {
            const std::string id = "t" + std::to_string(n % 256);
            f.rig.reader->file = read_known(FileSnapshot{.exists = true});
            f.rig.rt->attach_rule(id, file_spec("/" + id), file_exists_rule(id),
                                  /*emit_compliant_edge=*/false);
            f.rig.reader->file = read_known(FileSnapshot{.exists = false});
            f.rig.rt->evaluate_key(spark_key(file_spec("/" + id)), EvalReason::Convergence);
            f.rig.reader->file = read_known(FileSnapshot{.exists = true});
            f.rig.rt->detach_rule(id);
            ops.fetch_add(1, std::memory_order_release);
            ++n;
            std::this_thread::sleep_for(200us);
        }
    });
    // Declared after the thread and before anything that can throw: joins it on every exit path.
    const yuzu::test::ScopeExit join_traffic{[&] {
        quit.store(true);
        abort_barrier.store(true);
        if (traffic.joinable())
            traffic.join();
    }};

    // Anti-vacuity: the traffic is real before the race starts. `ops` counts the traffic
    // thread's own iterations; a lifecycle delivery beyond the baseline is the traffic thread's
    // unless it is the fixture's late `disarmed` (see above); an offer() beyond the first means
    // a traffic verdict reached the compliance lane behind the parked orphan.
    REQUIRE(spin_until(
        [&] {
            return ops.load() >= 3 && f.sink.lifecycle_invocations.load() > lifecycle_baseline &&
                   f.compliance().offer_calls_for_test() > offers_baseline;
        },
        10s));

    const int yields_release = static_cast<int>(rng() % 400);
    const int yields_stop = static_cast<int>(rng() % 400);
    // A start barrier that the two racing actors leave on abort or timeout, so a thread that
    // never arrives (a later constructor throwing) cannot strand the other.
    const auto rendezvous = [&] {
        arrived.fetch_add(1);
        const auto deadline = std::chrono::steady_clock::now() + 10s * kSpinScale;
        while (arrived.load() < 2 && !abort_barrier.load() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
    };
    std::thread releaser([&] {
        rendezvous();
        for (int i = 0; i < yields_release; ++i)
            std::this_thread::yield();
        f.sink.open();
        f.worker.notify();
    });
    const yuzu::test::ScopeExit join_releaser{[&] {
        abort_barrier.store(true);
        if (releaser.joinable())
            releaser.join();
    }};
    rendezvous();
    for (int i = 0; i < yields_stop; ++i)
        std::this_thread::yield();
    const auto offers_before_race = f.compliance().offer_calls_for_test();
    const long ops_entering_stop = ops.load();
    const auto t_stop = std::chrono::steady_clock::now();
    f.worker.stop();
    const auto stop_took = std::chrono::steady_clock::now() - t_stop;
    const long ops_leaving_stop = ops.load();
    releaser.join();

    out.stop_in_bound = stop_took < 5s * kSpinScale;
    out.ops_during_stop = ops_leaving_stop - ops_entering_stop;
    // The traffic thread was alive on the far side of stop(). This does NOT show that it
    // interleaved with stop(); `ops_during_stop` records that.
    out.alive_across_stop = spin_until([&] { return ops.load() > ops_leaving_stop; }, 5s);
    out.workers_drained = spin_until([&] { return f.worker.active_send_workers() == 0; }, 5s);
    out.reclaimed = !f.compliance().in_flight_snapshot().in_flight;
    out.probe_only = out.reclaimed && f.compliance().offer_calls_for_test() == offers_before_race &&
                     f.sink.compliance_invocations.load() == 1;
    return out;
}

} // namespace

TEST_CASE("#5766 S1: stop() raced against the orphan probe with traffic on both lanes returns and "
          "leaks no send worker",
          "[spark][guardian][drain][5766][5766s1][tsan-heavy]") {
    constexpr int kIterations = 10;
    const auto seed = s1_seed_5766();
    INFO("seed " << seed);
    // INFO is lost when must_return_within ends the process on a hang, so print it once up front.
    std::fprintf(stderr, "#5766 S1 seed=%u\n", static_cast<unsigned>(seed));
    std::mt19937 rng{seed};
    int reclaimed = 0, probe_only = 0, not_reclaimed = 0, alive = 0;
    long ops_during_stop = 0;
    for (int it = 0; it < kIterations; ++it) {
        INFO("iteration " << it);
        S1Outcome5766 out;
        // The WHOLE iteration (setup, race, joins, fixture destruction) runs under the watchdog.
        // A stop() that never returns cannot be unwound, so on a hang the helper ends the whole
        // test process with this name on stderr (test_bounded_return.hpp; flake-retry.py reports
        // it as unclassifiable, which is right for a hang). The bound is not scaled by the
        // helper: 60 s plain, 360 s under a sanitizer, below the 600 s entry timeout. An
        // iteration is about 0.2 s, so the bound is two orders of magnitude of slack.
        yuzu::test::must_return_within(std::chrono::seconds{60 * kSpinScale},
                                       "#5766 S1 iteration", [&] { out = run_s1_iteration_5766(rng); });
        // CHECK from here on: the iteration's threads are joined.
        CHECK(out.stop_in_bound);
        CHECK(out.workers_drained);
        CHECK(out.alive_across_stop);
        alive += out.alive_across_stop;
        ops_during_stop += out.ops_during_stop;
        if (out.reclaimed) {
            ++reclaimed;
            probe_only += out.probe_only;
        } else {
            ++not_reclaimed;
        }
    }
    WARN("#5766 S1: " << reclaimed << " of " << kIterations << " iterations had the orphan reclaimed before "
         << "stop() returned (" << probe_only << " by the probe alone, " << (reclaimed - probe_only)
         << " with an offer() involved), " << not_reclaimed << " were not; traffic thread alive across stop() in "
         << alive << "; its cycles inside stop(): " << ops_during_stop);
}

#ifndef _WIN32
// ---------------------------------------------------------------------------
// #5766 S1 watchdog: a REAL expiry of the helper S1 runs every iteration under, in a forked child.
//
// S1's iteration is wrapped in yuzu::test::must_return_within with the default expiry action,
// which ends the process (hard_exit(3)) after naming the call on stderr. test_bounded_return.hpp
// says the default action's exit code and message are covered by no retained test, because a unit
// test cannot end its own process. A forked child can: it calls the SAME helper with the SAME
// default action (detail::must_return_within_ms with &detail::end_process_on_hang, the exact
// function must_return_within forwards to) over a call that never returns, with a bound short
// enough to expire in the test. The parent asserts the child was ended by the watchdog with exit
// code 3 (not by a signal, and not by returning), and that stderr names the call and the limit.
//
// What this does NOT cover: S1's own bound (60 s, scaled) or call name, which are constants at the
// call site, and a hang inside an S1 iteration itself. fork() without exec in a multi-threaded
// test process has the residual the reconcile death tests state; the same wait for quiescence is
// taken before the fork.
// ---------------------------------------------------------------------------
TEST_CASE("#5766 S1 watchdog: a forced hang ends the child with exit code 3 and names the call",
          "[spark][guardian][drain][5766][5766s1watchdog]") {
    REQUIRE(yuzu::test::wait_until_quiescent());
    int raw[2] = {-1, -1};
    REQUIRE(::pipe(raw) == 0);
    // Both ends are owned from here, so a REQUIRE below cannot leak them.
    yuzu::agent::ScopedFd rd{raw[0]};
    yuzu::agent::ScopedFd wr{raw[1]};
    // The child ends through the watchdog's fflush(nullptr) + hard_exit(3); flush the parent's
    // buffered stdout first so the child does not re-emit it into the test log.
    std::cout.flush();
    std::fflush(nullptr);
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        // ---- child ----: stderr goes to the pipe; the call below never returns on its own. The
        // child ends with _exit/hard_exit, so no ScopedFd destructor runs here.
        ::close(rd.get());
        if (::dup2(wr.get(), STDERR_FILENO) < 0)
            ::_exit(90);
        ::close(wr.get());
        yuzu::test::detail::must_return_within_ms(
            std::chrono::milliseconds{300}, "#5766 S1 watchdog forced hang",
            [] { std::this_thread::sleep_for(std::chrono::seconds{600}); },
            &yuzu::test::detail::end_process_on_hang);
        ::_exit(91); // unreachable if the watchdog works; distinct from the expected 3
    }
    // ---- parent ----
    wr.reset();
    int status = 0;
    pid_t reaped = 0;
    const bool exited = spin_until(
        [&] {
            reaped = ::waitpid(pid, &status, WNOHANG);
            return reaped == pid;
        },
        30s);
    if (!exited) {
        ::kill(pid, SIGKILL);
        (void)::waitpid(pid, &status, 0);
    }
    std::string err;
    char buf[512];
    ssize_t n = 0;
    while ((n = ::read(rd.get(), buf, sizeof(buf))) > 0)
        err.append(buf, static_cast<std::size_t>(n));
    rd.reset();

    INFO("child stderr: " << err);
    REQUIRE(exited);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 3);
    CHECK(err.find("must_return_within: #5766 S1 watchdog forced hang did not return within 0.3 s; "
                   "ending the test process") != std::string::npos);
}
#endif // _WIN32

TEST_CASE("#2469: guardian_loop_fault_backoff caps at 1 s, floors at one slice, never wraps",
          "[spark][guardian][drain][maint]") {
    // The production bound is kDefaultPeriodicBoundMs (5 s), so the cap branch is the one that
    // ships; no threaded test observes it (they use small bounds to stay fast). Pinned here.
    using std::chrono::milliseconds;
    STATIC_REQUIRE(guardian_loop_fault_backoff(0) == kLoopFaultBackoffSlice);
    STATIC_REQUIRE(guardian_loop_fault_backoff(1) == kLoopFaultBackoffSlice);
    STATIC_REQUIRE(guardian_loop_fault_backoff(10) == milliseconds{10});
    STATIC_REQUIRE(guardian_loop_fault_backoff(20) == milliseconds{20});
    STATIC_REQUIRE(guardian_loop_fault_backoff(999) == milliseconds{999});
    STATIC_REQUIRE(guardian_loop_fault_backoff(1'000) == kLoopFaultBackoffMax);
    constexpr auto kProductionBound = GuardianOutboxDrainWorker::kDefaultPeriodicBoundMs;
    STATIC_REQUIRE(guardian_loop_fault_backoff(kProductionBound) == kLoopFaultBackoffMax);
    STATIC_REQUIRE(guardian_loop_fault_backoff(std::numeric_limits<std::uint64_t>::max()) ==
                   kLoopFaultBackoffMax);
    STATIC_REQUIRE(kLoopFaultBackoffMax == milliseconds{1'000});
}

TEST_CASE("#2469: a fault in the start-up jitter draw is counted and the worker runs on",
          "[spark][guardian][drain][maint]") {
    // The jitter draw takes sig_->mu before the loop starts. Its catch must count the fault and
    // let the loop run unjittered; without it the throw reaches the last-resort catch and the
    // worker never cycles.
    //
    // MUTATION EVIDENCE (run at verify time, not asserted here): rethrow from the jitter catch
    // -> the worker ends at the last-resort catch -> loop_cycles stays 0 and r1 is never paged
    // -> red.
    JournalRig rig;
    rig.persist("r1");
    CollectingSink sink;
    // Short cadences so the jittered boot page (deferred up to one page interval) lands quickly.
    GuardianOutboxDrainWorker worker(*rig.rt, std::ref(sink), /*periodic_bound_ms=*/5,
                                     {.journal = rig.journal,
                                      .page_interval = 50ms,
                                      .prune_interval = 50ms,
                                      .jitter = true});
    worker.inject_jitter_draw_throw_for_test();
    worker.start();
    REQUIRE(spin_until([&] { return worker.loop_cycles_for_test() >= 3; }));
    CHECK(spin_until([&] {
        std::lock_guard<std::mutex> lk{sink.mu};
        return std::any_of(sink.sent.begin(), sink.sent.end(),
                           [](const OutboxEntry& e) { return e.event_id == "e-r1"; });
    }));
    worker.stop();
    CHECK(worker.journal_maint_exception_count() == 1);
}
