/**
 * test_guardian_health_heartbeat.cpp -- the writer side of the Guardian health-stream fleet
 * telemetry (M1): the sparse-emit rule + the exact PINNED key name. A one-character drift here
 * would silently produce a zero fleet gauge at the #2298 server-side rollup, so this test locks
 * the wire key.
 */

#include "guardian_health_heartbeat.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::agent;

TEST_CASE("health heartbeat: all-zero stats emits NO tags (sparse / inert agent)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{});
    CHECK(tags.empty()); // nothing to report (also the prefer_spark=false case)
}

TEST_CASE("health heartbeat: non-zero suppression emits the pinned key + value",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.unhealthy_suppressed = 42});
    CHECK(tags.size() == 1);
    // Pinned wire key - the #2298 rollup reader MUST match this exact string.
    CHECK(tags.at("yuzu.guardian_unhealthy_suppressed") == "42");
    CHECK(std::string(kGuardianUnhealthySuppressedTag) == "yuzu.guardian_unhealthy_suppressed");
}

TEST_CASE("health heartbeat: non-zero refresh emits the pinned key + value (F5 6b)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.unhealthy_refreshed = 7});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_unhealthy_refreshed") == "7");
    CHECK(std::string(kGuardianUnhealthyRefreshedTag) == "yuzu.guardian_unhealthy_refreshed");
}

TEST_CASE("health heartbeat: non-zero demotion emits the pinned key + value (F5 6c)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.priority_demoted = 3});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_priority_demoted") == "3");
    CHECK(std::string(kGuardianPriorityDemotedTag) == "yuzu.guardian_priority_demoted");
}

TEST_CASE("health heartbeat: non-zero outbox backpressure drops emits the pinned key + "
          "value (#2993)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.outbox_backpressure_drops = 11});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_outbox_backpressure_drops") == "11");
    CHECK(std::string(kGuardianOutboxBackpressureDropsTag) ==
          "yuzu.guardian_outbox_backpressure_drops");
}

TEST_CASE("health heartbeat: non-zero legacy-sink events-lost emits the pinned key + "
          "value (#4783)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags,
                                        GuardianHealthStats{.legacy_sink_events_lost = 9});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_legacy_sink_events_lost") == "9");
    CHECK(std::string(kGuardianLegacySinkEventsLostTag) ==
          "yuzu.guardian_legacy_sink_events_lost");
}

TEST_CASE("health heartbeat: non-zero legacy-sink gap-rules emits the pinned key + "
          "value (#4783)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.legacy_sink_gap_rules = 5});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_legacy_sink_gap_rules") == "5");
    CHECK(std::string(kGuardianLegacySinkGapRulesTag) == "yuzu.guardian_legacy_sink_gap_rules");
}

TEST_CASE("health heartbeat: non-zero legacy-sink dropped-unwired emits the pinned key + "
          "value (#4783 governance follow-up)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags,
                                        GuardianHealthStats{.legacy_sink_dropped_unwired = 8});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_legacy_sink_dropped_unwired") == "8");
    CHECK(std::string(kGuardianLegacySinkDroppedUnwiredTag) ==
          "yuzu.guardian_legacy_sink_dropped_unwired");
}

TEST_CASE("health heartbeat: zero legacy-sink dropped-unwired omits the tag (sparse)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags,
                                        GuardianHealthStats{.legacy_sink_dropped_unwired = 0});
    CHECK(tags.empty());
}

TEST_CASE("health heartbeat: non-zero Disarm deadline count emits the pinned key + value (#5403)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.disarm_deadline_elapsed = 3});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_disarm_deadline_elapsed") == "3");
    CHECK(std::string(kGuardianDisarmDeadlineElapsedTag) ==
          "yuzu.guardian_disarm_deadline_elapsed");
}

TEST_CASE("health heartbeat: zero Disarm deadline count omits the tag (sparse, #5403)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.disarm_deadline_elapsed = 0});
    CHECK(tags.empty());
}

TEST_CASE("health heartbeat: non-zero compensation deadline count emits the pinned key + value "
          "(#4472)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags,
                                        GuardianHealthStats{.compensation_deadline_elapsed = 4});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_compensation_deadline_elapsed") == "4");
    CHECK(std::string(kGuardianCompensationDeadlineElapsedTag) ==
          "yuzu.guardian_compensation_deadline_elapsed");

    std::map<std::string, std::string> none;
    emit_guardian_health_heartbeat_tags(none,
                                        GuardianHealthStats{.compensation_deadline_elapsed = 0});
    CHECK(none.empty()); // sparse
}

TEST_CASE("health heartbeat: outstanding compensation age is absent for nullopt and present "
          "otherwise, floored seconds (#4472)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_age_tags(tags, GuardianHealthAgeStats{});
    CHECK(tags.empty()); // never a 0 for "none outstanding"

    emit_guardian_health_age_tags(
        tags, GuardianHealthAgeStats{.compensation_pending_age_seconds = std::uint64_t{23}});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_compensation_pending_age_seconds") == "23");
    CHECK(std::string(kGuardianCompensationPendingAgeTag) ==
          "yuzu.guardian_compensation_pending_age_seconds");

    // Outstanding for under a second is a real reading: present, value 0.
    std::map<std::string, std::string> young;
    emit_guardian_health_age_tags(
        young, GuardianHealthAgeStats{.compensation_pending_age_seconds = std::uint64_t{0}});
    CHECK(young.size() == 1);
    CHECK(young.at("yuzu.guardian_compensation_pending_age_seconds") == "0");

    // The two age emitters are independent: neither writes the other's key.
    std::map<std::string, std::string> disarm_only;
    emit_guardian_health_age_tags(
        disarm_only, GuardianHealthAgeStats{.disarm_pending_age_seconds = std::uint64_t{5}});
    CHECK(disarm_only.count("yuzu.guardian_compensation_pending_age_seconds") == 0);
}

TEST_CASE("health heartbeat: pending Disarm age is absent for nullopt and present otherwise "
          "(#5403)",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_age_tags(tags, GuardianHealthAgeStats{});
    CHECK(tags.empty()); // never a 0 for "none pending"

    emit_guardian_health_age_tags(
        tags, GuardianHealthAgeStats{.disarm_pending_age_seconds = std::uint64_t{17}});
    CHECK(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_disarm_pending_age_seconds") == "17");
    CHECK(std::string(kGuardianDisarmPendingAgeTag) == "yuzu.guardian_disarm_pending_age_seconds");

    // A pending Disarm younger than a second is a real reading: present, value 0.
    std::map<std::string, std::string> young;
    emit_guardian_health_age_tags(
        young, GuardianHealthAgeStats{.disarm_pending_age_seconds = std::uint64_t{0}});
    CHECK(young.size() == 1);
    CHECK(young.at("yuzu.guardian_disarm_pending_age_seconds") == "0");
}

namespace {

/// Every GuardianHealthStats field (all twenty-one) with its OWN distinct non-zero value: 1..8 the
/// eight earlier counters, #5404's 9..19, and #4472's compensation count 20, the stalled fix writes 23, so a swapped field in
/// the emitter or in the runtime mapping shows up as a wrong value rather than a still-equal
/// key set.
GuardianHealthStats all_health_stats() {
    return GuardianHealthStats{.unhealthy_suppressed = 1,
                               .unhealthy_refreshed = 2,
                               .priority_demoted = 3,
                               .outbox_backpressure_drops = 4,
                               .legacy_sink_events_lost = 5,
                               .legacy_sink_gap_rules = 6,
                               .legacy_sink_dropped_unwired = 7,
                               .disarm_deadline_elapsed = 8,
                               .compensation_deadline_elapsed = 20,
                               .orphan_disarms_started = 9,
                               .dead_watchers_erased_on_lost = 10,
                               .tombstones_released_by_reaper = 11,
                               .claim_index_release_failures = 12,
                               .claim_drain_failures = 13,
                               .retained_tombstones = 14,
                               .detach_sweep_left_residue = 15,
                               .detach_claim_failures = 16,
                               .detach_post_commit_failures = 17,
                               .claims_dropped_at_stop = 18,
                               .ack_maint_exceptions = 19,
                               .fix_writes_stalled = 23};
}

/// One #5404 field: the pointer-to-member that carries it, the pinned wire key literal, and the
/// shared constant the agent and the tests both name.
struct ClaimField {
    std::uint64_t GuardianHealthStats::*member;
    const char* literal; ///< spelled out here so a constant rename cannot make the test vacuous
    const char* constant;
};

const ClaimField kClaimFields[] = {
    {&GuardianHealthStats::orphan_disarms_started, "yuzu.guardian_orphan_disarms_started",
     kGuardianOrphanDisarmsStartedTag},
    {&GuardianHealthStats::dead_watchers_erased_on_lost,
     "yuzu.guardian_dead_watchers_erased_on_lost", kGuardianDeadWatchersErasedOnLostTag},
    {&GuardianHealthStats::tombstones_released_by_reaper,
     "yuzu.guardian_tombstones_released_by_reaper", kGuardianTombstonesReleasedByReaperTag},
    {&GuardianHealthStats::claim_index_release_failures,
     "yuzu.guardian_claim_index_release_failures", kGuardianClaimIndexReleaseFailuresTag},
    {&GuardianHealthStats::claim_drain_failures, "yuzu.guardian_claim_drain_failures",
     kGuardianClaimDrainFailuresTag},
    {&GuardianHealthStats::retained_tombstones, "yuzu.guardian_retained_tombstones",
     kGuardianRetainedTombstonesTag},
    {&GuardianHealthStats::detach_sweep_left_residue, "yuzu.guardian_detach_sweep_left_residue",
     kGuardianDetachSweepLeftResidueTag},
    {&GuardianHealthStats::detach_claim_failures, "yuzu.guardian_detach_claim_failures",
     kGuardianDetachClaimFailuresTag},
    {&GuardianHealthStats::detach_post_commit_failures,
     "yuzu.guardian_detach_post_commit_failures", kGuardianDetachPostCommitFailuresTag},
    {&GuardianHealthStats::claims_dropped_at_stop, "yuzu.guardian_claims_dropped_at_stop",
     kGuardianClaimsDroppedAtStopTag},
    {&GuardianHealthStats::ack_maint_exceptions, "yuzu.guardian_ack_maint_exceptions",
     kGuardianAckMaintExceptionsTag},
};

} // namespace

TEST_CASE("health heartbeat: each #5404 claim-lifecycle field emits only its own pinned key "
          "when non-zero, and nothing when zero (sparse)",
          "[guardian][health][heartbeat][claim]") {
    for (const auto& f : kClaimFields) {
        INFO("key " << f.literal);
        CHECK(std::string(f.constant) == f.literal); // the shared constant is the pinned string

        GuardianHealthStats on;
        on.*(f.member) = 21;
        std::map<std::string, std::string> tags;
        emit_guardian_health_heartbeat_tags(tags, on);
        REQUIRE(tags.size() == 1);
        REQUIRE(tags.count(f.literal) == 1);
        CHECK(tags.at(f.literal) == "21");

        GuardianHealthStats off;
        off.*(f.member) = 0;
        std::map<std::string, std::string> none;
        emit_guardian_health_heartbeat_tags(none, off);
        CHECK(none.empty()); // sparse: 0 omits the tag, never a fabricated 0
    }
}

TEST_CASE("health heartbeat: all twenty-one counters independent and additive",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, all_health_stats());
    CHECK(tags.size() == 21);
    CHECK(tags.at("yuzu.guardian_compensation_deadline_elapsed") == "20"); // #4472
    CHECK(tags.at("yuzu.guardian_unhealthy_suppressed") == "1");
    CHECK(tags.at("yuzu.guardian_unhealthy_refreshed") == "2");
    CHECK(tags.at("yuzu.guardian_priority_demoted") == "3");
    CHECK(tags.at("yuzu.guardian_outbox_backpressure_drops") == "4");
    CHECK(tags.at("yuzu.guardian_legacy_sink_events_lost") == "5");
    CHECK(tags.at("yuzu.guardian_legacy_sink_gap_rules") == "6");
    CHECK(tags.at("yuzu.guardian_legacy_sink_dropped_unwired") == "7");
    CHECK(tags.at("yuzu.guardian_disarm_deadline_elapsed") == "8");
    // #5404: each carries its OWN value, so a swap between any two emitter lines is red.
    CHECK(tags.at("yuzu.guardian_orphan_disarms_started") == "9");
    CHECK(tags.at("yuzu.guardian_dead_watchers_erased_on_lost") == "10");
    CHECK(tags.at("yuzu.guardian_tombstones_released_by_reaper") == "11");
    CHECK(tags.at("yuzu.guardian_claim_index_release_failures") == "12");
    CHECK(tags.at("yuzu.guardian_claim_drain_failures") == "13");
    CHECK(tags.at("yuzu.guardian_retained_tombstones") == "14");
    CHECK(tags.at("yuzu.guardian_detach_sweep_left_residue") == "15");
    CHECK(tags.at("yuzu.guardian_detach_claim_failures") == "16");
    CHECK(tags.at("yuzu.guardian_detach_post_commit_failures") == "17");
    CHECK(tags.at("yuzu.guardian_claims_dropped_at_stop") == "18");
    CHECK(tags.at("yuzu.guardian_ack_maint_exceptions") == "19");
    CHECK(tags.at("yuzu.guardian_fix_writes_stalled") == "23");
}

TEST_CASE("health heartbeat: stalled fix writes emit their pinned key, and nothing when zero",
          "[guardian][health][heartbeat]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{.fix_writes_stalled = 2});
    REQUIRE(tags.size() == 1);
    CHECK(tags.at("yuzu.guardian_fix_writes_stalled") == "2");
    CHECK(std::string(kGuardianFixWritesStalledTag) == "yuzu.guardian_fix_writes_stalled");
}

namespace {

/// A stand-in with the twelve GuardianSparkRuntime accessors guardian_spark_claim_health_stats
/// reads, each returning its own distinct value. Distinct values are the point: the mapping
/// function is the ONE place a runtime accessor is bound to a health field, so a swapped pair
/// there (detach_claim_failures reading detach_sweep_left_residue) is observable here and in no
/// other test. The real runtime's accessors are bound at compile time (the template is
/// instantiated against it by GuardianEngine::spark_claim_health_stats).
struct FakeClaimRuntime {
    std::uint64_t orphan_disarms_started() const noexcept { return 101; }
    std::uint64_t dead_watchers_erased_on_lost() const noexcept { return 102; }
    std::uint64_t tombstones_released_by_reaper() const noexcept { return 103; }
    std::uint64_t claim_index_release_failures() const noexcept { return 104; }
    std::uint64_t claim_drain_failures() const noexcept { return 105; }
    std::size_t retained_tombstones() const { return 106; }
    std::uint64_t detach_sweep_left_residue() const noexcept { return 107; }
    std::uint64_t detach_claim_failures() const noexcept { return 108; }
    std::uint64_t detach_post_commit_failures() const noexcept { return 109; }
    std::uint64_t claims_dropped_at_stop() const noexcept { return 110; }
    std::uint64_t compensation_deadline_elapsed() const noexcept { return 111; } // #4472
    std::uint64_t disarm_deadline_elapsed() const noexcept { return 112; }       // #5403
    std::uint64_t disarm_retained() const noexcept { return 113; }               // #10874
    std::uint64_t arms_expired_behind_retained_disarm() const noexcept { return 114; }
};

} // namespace

TEST_CASE("health heartbeat: guardian_spark_claim_health_stats binds every runtime accessor "
          "to its own field (#5404)",
          "[guardian][health][heartbeat][claim]") {
    const auto s = guardian_spark_claim_health_stats(FakeClaimRuntime{});
    CHECK(s.orphan_disarms_started == 101);
    CHECK(s.dead_watchers_erased_on_lost == 102);
    CHECK(s.tombstones_released_by_reaper == 103);
    CHECK(s.claim_index_release_failures == 104);
    CHECK(s.claim_drain_failures == 105);
    CHECK(s.retained_tombstones == 106);
    CHECK(s.detach_sweep_left_residue == 107);
    CHECK(s.detach_claim_failures == 108);
    CHECK(s.detach_post_commit_failures == 109);
    CHECK(s.claims_dropped_at_stop == 110);
    CHECK(s.compensation_deadline_elapsed == 111);
    CHECK(s.disarm_deadline_elapsed == 112); // #5403, folded in so the template is the ONE place
    CHECK(s.disarms_retained == 113); // #10874
    CHECK(s.arms_expired_behind_retained_disarm == 114);
    // Only the runtime's fourteen: every earlier counter and the engine-owned ack_maint_exceptions
    // stay 0, so a second emit of this struct adds nothing to the first emit's tags.
    CHECK(s.unhealthy_suppressed == 0);
    CHECK(s.unhealthy_refreshed == 0);
    CHECK(s.priority_demoted == 0);
    CHECK(s.outbox_backpressure_drops == 0);
    CHECK(s.legacy_sink_events_lost == 0);
    CHECK(s.legacy_sink_gap_rules == 0);
    CHECK(s.legacy_sink_dropped_unwired == 0);
    CHECK(s.ack_maint_exceptions == 0);

    // Through the emitter, each lands under its own key with its own value.
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, s);
    CHECK(tags.size() == 14);
    CHECK(tags.at("yuzu.guardian_arms_expired_behind_retained_disarm") == "114");
    CHECK(tags.at("yuzu.guardian_disarms_retained") == "113"); // #10874
    CHECK(tags.at("yuzu.guardian_disarm_deadline_elapsed") == "112");
    CHECK(tags.at("yuzu.guardian_compensation_deadline_elapsed") == "111");
    CHECK(tags.at("yuzu.guardian_orphan_disarms_started") == "101");
    CHECK(tags.at("yuzu.guardian_detach_sweep_left_residue") == "107");
    CHECK(tags.at("yuzu.guardian_detach_claim_failures") == "108");
    CHECK(tags.at("yuzu.guardian_claims_dropped_at_stop") == "110");
}

namespace {

/// A stand-in for GuardianEngine with exactly the three accessors
/// collect_guardian_spark_health_tags calls, each returning its OWN distinct value and recording
/// the `now` it was handed. The real engine is bound at compile time by agent.cpp's heartbeat.
struct FakeSparkEngine {
    std::optional<std::uint64_t> disarm_age{41};
    std::optional<std::uint64_t> compensation_age{42};
    mutable std::chrono::steady_clock::time_point disarm_now{};
    mutable std::chrono::steady_clock::time_point compensation_now{};

    GuardianHealthStats spark_claim_health_stats() const {
        auto s = guardian_spark_claim_health_stats(FakeClaimRuntime{});
        s.ack_maint_exceptions = 113; // engine-owned, filled by the engine exactly like this
        return s;
    }
    std::optional<std::uint64_t>
    oldest_pending_disarm_age_seconds(std::chrono::steady_clock::time_point now) const {
        disarm_now = now;
        return disarm_age;
    }
    std::optional<std::uint64_t>
    oldest_outstanding_compensation_age_seconds(std::chrono::steady_clock::time_point now) const {
        compensation_now = now;
        return compensation_age;
    }
};

} // namespace

TEST_CASE("health heartbeat: collect_guardian_spark_health_tags is the ONE assembly of every "
          "Spark claim-lifecycle tag (#5403/#5404/#4472)",
          "[guardian][health][heartbeat][claim]") {
    // This is the function agent.cpp's heartbeat calls. These assertions pin the helper's
    // output (the wiring the engine tests used to re-assemble by hand, and under which the
    // disarm_deadline_elapsed key was omitted); the single call site in agent.cpp is not
    // covered by any test.
    const FakeSparkEngine eng;
    const auto now = std::chrono::steady_clock::now() + std::chrono::hours(1);
    std::map<std::string, std::string> tags;
    collect_guardian_spark_health_tags(eng, tags, now);

    // 12 runtime counters + the engine-owned ack_maint_exceptions + the two ages.
    CHECK(tags.size() == 17);
    CHECK(tags.at("yuzu.guardian_disarm_deadline_elapsed") == "112");
    CHECK(tags.at("yuzu.guardian_compensation_deadline_elapsed") == "111");
    CHECK(tags.at("yuzu.guardian_orphan_disarms_started") == "101");
    CHECK(tags.at("yuzu.guardian_claims_dropped_at_stop") == "110");
    CHECK(tags.at("yuzu.guardian_ack_maint_exceptions") == "113");
    CHECK(tags.at("yuzu.guardian_disarm_pending_age_seconds") == "41");
    CHECK(tags.at("yuzu.guardian_compensation_pending_age_seconds") == "42");
    // The SAME reading reaches both age accessors.
    CHECK(eng.disarm_now == now);
    CHECK(eng.compensation_now == now);

    // Dormant engine: nothing outstanding and all counters zero emits NOTHING (absent, never 0).
    struct QuietEngine : FakeSparkEngine {
        GuardianHealthStats spark_claim_health_stats() const { return GuardianHealthStats{}; }
    };
    QuietEngine quiet;
    quiet.disarm_age.reset();
    quiet.compensation_age.reset();
    std::map<std::string, std::string> none;
    collect_guardian_spark_health_tags(quiet, none, now);
    CHECK(none.empty());

    // Each age is independent: only the engaged one is emitted.
    FakeSparkEngine only_comp;
    only_comp.disarm_age.reset();
    std::map<std::string, std::string> one_age;
    collect_guardian_spark_health_tags(only_comp, one_age, now);
    CHECK(one_age.count("yuzu.guardian_disarm_pending_age_seconds") == 0);
    CHECK(one_age.count("yuzu.guardian_compensation_pending_age_seconds") == 1);
}

TEST_CASE("health heartbeat: GuardianHealthAgeStats emits each age under its OWN key",
          "[guardian][health][heartbeat]") {
    // Distinct values per field: swapping the two accessors' fields in the emitter keeps the key
    // set identical and is only visible as a wrong value.
    std::map<std::string, std::string> tags;
    emit_guardian_health_age_tags(tags, GuardianHealthAgeStats{.disarm_pending_age_seconds = 7,
                                                               .compensation_pending_age_seconds = 9});
    REQUIRE(tags.size() == 2);
    CHECK(tags.at(kGuardianDisarmPendingAgeTag) == "7");
    CHECK(tags.at(kGuardianCompensationPendingAgeTag) == "9");
}

// -------------------------------------------------------------------------------------------------
// #7658: the two engine-owned routine tallies (sparse, SUM) and the three Spark runtime catch
// counters (presence-gated, count-of-agents).
// -------------------------------------------------------------------------------------------------

TEST_CASE("health heartbeat: rules_skipped and rules_rebuilt_unhealthy emit their own pinned keys "
          "when non-zero and nothing when zero (#7658)",
          "[guardian][health][heartbeat][7658]") {
    CHECK(std::string(kGuardianRulesSkippedTag) == "yuzu.guardian_rules_skipped");
    CHECK(std::string(kGuardianRulesRebuiltUnhealthyTag) ==
          "yuzu.guardian_rules_rebuilt_unhealthy");

    std::map<std::string, std::string> skipped;
    emit_guardian_health_heartbeat_tags(skipped, GuardianHealthStats{.rules_skipped = 5});
    REQUIRE(skipped.size() == 1);
    CHECK(skipped.at("yuzu.guardian_rules_skipped") == "5");

    std::map<std::string, std::string> rebuilt;
    emit_guardian_health_heartbeat_tags(rebuilt, GuardianHealthStats{.rules_rebuilt_unhealthy = 6});
    REQUIRE(rebuilt.size() == 1);
    CHECK(rebuilt.at("yuzu.guardian_rules_rebuilt_unhealthy") == "6");

    // Distinct values in one struct: a swap between the two emitter lines is a wrong value.
    std::map<std::string, std::string> both;
    emit_guardian_health_heartbeat_tags(
        both, GuardianHealthStats{.rules_skipped = 7, .rules_rebuilt_unhealthy = 8});
    REQUIRE(both.size() == 2);
    CHECK(both.at("yuzu.guardian_rules_skipped") == "7");
    CHECK(both.at("yuzu.guardian_rules_rebuilt_unhealthy") == "8");

    std::map<std::string, std::string> none;
    emit_guardian_health_heartbeat_tags(none, GuardianHealthStats{});
    CHECK(none.empty()); // sparse: 0 is never published
}

TEST_CASE("health heartbeat: valve_forced_reapplies emits its own pinned key when non-zero "
          "and nothing when zero (#10475)",
          "[guardian][health][heartbeat][10475]") {
    CHECK(std::string(kGuardianValveForcedReappliesTag) == "yuzu.guardian_valve_forced_reapplies");
    std::map<std::string, std::string> one;
    emit_guardian_health_heartbeat_tags(one, GuardianHealthStats{.valve_forced_reapplies = 9});
    REQUIRE(one.size() == 1);
    CHECK(one.at("yuzu.guardian_valve_forced_reapplies") == "9");
    // Distinct values beside the other two volume counters: a swapped emitter line is a wrong value.
    std::map<std::string, std::string> all;
    emit_guardian_health_heartbeat_tags(
        all, GuardianHealthStats{
                 .rules_skipped = 3, .rules_rebuilt_unhealthy = 4, .valve_forced_reapplies = 5});
    REQUIRE(all.size() == 3);
    CHECK(all.at("yuzu.guardian_rules_skipped") == "3");
    CHECK(all.at("yuzu.guardian_rules_rebuilt_unhealthy") == "4");
    CHECK(all.at("yuzu.guardian_valve_forced_reapplies") == "5");
}

TEST_CASE("health heartbeat: the Spark fault trio is emitted including 0 when present and "
          "nothing for nullopt (#7658)",
          "[guardian][health][heartbeat][7658]") {
    CHECK(std::string(kGuardianHealthProbeFailuresTag) == "yuzu.guardian_health_probe_failures");
    CHECK(std::string(kGuardianSweepSnapshotFailuresTag) ==
          "yuzu.guardian_sweep_snapshot_failures");
    CHECK(std::string(kGuardianSweepHealthQueryFailuresTag) ==
          "yuzu.guardian_sweep_health_query_failures");

    // nullopt (prefer_spark false or no runtime): not measured, so no tag at all.
    std::map<std::string, std::string> absent;
    emit_guardian_spark_fault_tags(absent, std::nullopt);
    CHECK(absent.empty());

    // Present and all zero: measured clean. The three tags MUST exist with value 0.
    std::map<std::string, std::string> zero;
    emit_guardian_spark_fault_tags(zero, GuardianSparkFaultStats{});
    REQUIRE(zero.size() == 3);
    CHECK(zero.at("yuzu.guardian_health_probe_failures") == "0");
    CHECK(zero.at("yuzu.guardian_sweep_snapshot_failures") == "0");
    CHECK(zero.at("yuzu.guardian_sweep_health_query_failures") == "0");

    // Distinct values: a swap between any two emitter lines is a wrong value, not a key-set change.
    std::map<std::string, std::string> vals;
    emit_guardian_spark_fault_tags(vals, GuardianSparkFaultStats{.health_probe_failures = 3,
                                                                 .sweep_snapshot_failures = 4,
                                                                 .sweep_health_query_failures = 5});
    REQUIRE(vals.size() == 3);
    CHECK(vals.at("yuzu.guardian_health_probe_failures") == "3");
    CHECK(vals.at("yuzu.guardian_sweep_snapshot_failures") == "4");
    CHECK(vals.at("yuzu.guardian_sweep_health_query_failures") == "5");
}

namespace {

/// A tag sink that records INSERTION ORDER (std::map hides it) and can throw on the Nth insertion,
/// so the emitter's write order and its behaviour on a mid-write failure are observable. Models
/// the one operation the emitter uses on a TagMap: `tags[key] = value`.
struct OrderedTagSink {
    std::vector<std::pair<std::string, std::string>> rows;
    std::size_t throw_on_insert{
        static_cast<std::size_t>(-1)}; // 0-based index of the insert to fail

    std::string& operator[](const std::string& key) {
        if (rows.size() == throw_on_insert)
            throw std::bad_alloc{};
        rows.emplace_back(key, std::string{});
        return rows.back().second;
    }
    [[nodiscard]] bool has(const std::string& key) const {
        for (const auto& r : rows)
            if (r.first == key)
                return true;
        return false;
    }
};

} // namespace

TEST_CASE("health heartbeat: the Spark fault trio writes the PRESENCE tag LAST, so a write that "
          "fails midway never ships the presence tag without its siblings (#7658 F2/C-1)",
          "[guardian][health][heartbeat][7658]") {
    // Observed insertion order: the two siblings first, the presence tag (the one the fleet reader
    // counts an agent on) last.
    OrderedTagSink ordered;
    emit_guardian_spark_fault_tags(ordered,
                                   GuardianSparkFaultStats{.health_probe_failures = 3,
                                                           .sweep_snapshot_failures = 4,
                                                           .sweep_health_query_failures = 5});
    REQUIRE(ordered.rows.size() == 3);
    CHECK(ordered.rows[0].first == "yuzu.guardian_sweep_snapshot_failures");
    CHECK(ordered.rows[1].first == "yuzu.guardian_sweep_health_query_failures");
    CHECK(ordered.rows[2].first == "yuzu.guardian_health_probe_failures");
    CHECK(ordered.rows[2].second == "3");

    // A failure on ANY insertion: the presence tag is never present unless all three landed.
    for (std::size_t fail_at = 0; fail_at < 3; ++fail_at) {
        OrderedTagSink sink;
        sink.throw_on_insert = fail_at;
        CHECK_THROWS_AS(emit_guardian_spark_fault_tags(sink, GuardianSparkFaultStats{}),
                        std::bad_alloc);
        INFO("failed at insert " << fail_at);
        CHECK_FALSE(sink.has(kGuardianHealthProbeFailuresTag));
    }
}

namespace {

/// A stand-in with the three GuardianSparkRuntime accessors guardian_spark_fault_stats reads, each
/// returning its OWN distinct value (see FakeClaimRuntime for why). The three real accessors have
/// the same names and return types, bound at compile time by GuardianEngine::spark_fault_stats.
struct FakeFaultRuntime {
    std::uint64_t health_probe_failures() const noexcept { return 201; }
    std::uint64_t sweep_snapshot_failures() const noexcept { return 202; }
    std::uint64_t sweep_health_query_failures() const noexcept { return 203; }
};

} // namespace

TEST_CASE("health heartbeat: guardian_spark_fault_stats binds every runtime accessor to its own "
          "field, including the two near-identical sweep counters (#7658)",
          "[guardian][health][heartbeat][7658]") {
    const auto s = guardian_spark_fault_stats(FakeFaultRuntime{});
    CHECK(s.health_probe_failures == 201);
    CHECK(s.sweep_snapshot_failures == 202);
    CHECK(s.sweep_health_query_failures == 203);

    // Through the emitter: each value lands under its own key (a swapped pair in either the
    // mapping or the emitter shows as a wrong value here).
    std::map<std::string, std::string> tags;
    emit_guardian_spark_fault_tags(tags, s);
    REQUIRE(tags.size() == 3);
    CHECK(tags.at("yuzu.guardian_health_probe_failures") == "201");
    CHECK(tags.at("yuzu.guardian_sweep_snapshot_failures") == "202");
    CHECK(tags.at("yuzu.guardian_sweep_health_query_failures") == "203");
}

TEST_CASE("health heartbeat: the report copy counters emit their own keys, sparse",
          "[guardian][health][resend]") {
    std::map<std::string, std::string> tags;
    emit_guardian_health_heartbeat_tags(tags, GuardianHealthStats{});
    CHECK(tags.empty());
    emit_guardian_health_heartbeat_tags(
        tags, GuardianHealthStats{.evicted_current = 3, .replay_stuck = 4, .unacked = 5});
    CHECK(tags == std::map<std::string, std::string>{{"yuzu.guardian_evicted_current", "3"},
                                                    {"yuzu.guardian_replay_stuck", "4"},
                                                    {"yuzu.guardian_unacked", "5"}});
}
