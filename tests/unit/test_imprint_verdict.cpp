// imprint_verdict.hpp: the pure decisions about how current the index is.

#include "imprint_verdict.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace yuzu::imprint;

TEST_CASE("imprint verdict: a pass is due once the interval has passed since the last ended", "[imprint][verdict]") {
    constexpr int64_t ended = 1'000'000;
    CHECK_FALSE(reconcile_due(ended, ended, kReconcileIntervalSeconds));
    CHECK_FALSE(reconcile_due(ended + kReconcileIntervalSeconds - 1, ended, kReconcileIntervalSeconds));
    CHECK(reconcile_due(ended + kReconcileIntervalSeconds, ended, kReconcileIntervalSeconds));
    CHECK(reconcile_due(ended + 10 * kReconcileIntervalSeconds, ended, kReconcileIntervalSeconds));
}

TEST_CASE("imprint verdict: a clock set back from the pass end is due at once", "[imprint][verdict]") {
    constexpr int64_t ended = 1'000'000;
    CHECK(reconcile_due(ended - 1, ended, kReconcileIntervalSeconds));
    CHECK(reconcile_due(0, ended, kReconcileIntervalSeconds));
    // A volume that never ended a pass reads as ended at the epoch.
    CHECK(reconcile_due(kReconcileIntervalSeconds, 0, kReconcileIntervalSeconds));
}

namespace {

/// A volume whose second pass ended with nothing left out: the fixture every refusal below starts from.
VolumeFacts clean_second_pass() {
    VolumeFacts f;
    f.pass = 2;
    f.walking = false;
    return f;
}

} // namespace

TEST_CASE("imprint verdict: the baseline builds, a pass that walks reconciles, a clean pass after it is current",
          "[imprint][verdict]") {
    VolumeFacts f;
    CHECK(volume_state_after(f) == VolumeState::building); // pass 1 walking
    f.walking = false;
    CHECK(volume_state_after(f) == VolumeState::building); // pass 1 ended: the baseline never reads current
    f.pass = 2;
    f.walking = true;
    CHECK(volume_state_after(f) == VolumeState::reconciling);
    f.walking = false;
    CHECK(volume_state_after(f) == VolumeState::current);
    f.pass = 7;
    CHECK(volume_state_after(f) == VolumeState::current);
    f.walking = true;
    CHECK(volume_state_after(f) == VolumeState::reconciling); // a later pass starts: not current while it walks
}

TEST_CASE("imprint verdict: a pass that ended with anything left out is never current", "[imprint][verdict]") {
    REQUIRE(volume_state_after(clean_second_pass()) == VolumeState::current); // the fixture reaches current
    const auto left = [](auto set) {
        auto f = clean_second_pass();
        set(f);
        return f;
    };
    const std::vector<VolumeFacts> unclean{
        left([](VolumeFacts& f) { f.doomed_dirs = 1; }), left([](VolumeFacts& f) { f.gaps = 1; }),
        left([](VolumeFacts& f) { f.failed = 1; }),      left([](VolumeFacts& f) { f.evicted = 1; }),
        left([](VolumeFacts& f) { f.unadmitted = 1; }),
    };
    for (const auto& f : unclean) {
        CHECK_FALSE(pass_clean(f));
        CHECK(volume_state_after(f) == VolumeState::reconciling);
        CHECK(coverage_generation_after(f) == 0);
    }
    auto capped = clean_second_pass();
    capped.capped = true;
    CHECK(volume_state_after(capped) == VolumeState::capped);
    capped.pass = 1; // the cap holds the baseline too
    CHECK(volume_state_after(capped) == VolumeState::capped);
}

TEST_CASE("imprint verdict: a volume the sync set unsupported or detached keeps that state", "[imprint][verdict]") {
    for (const auto state : {VolumeState::unsupported, VolumeState::detached}) {
        auto f = clean_second_pass();
        f.state = state;
        CHECK(volume_state_after(f) == state);
        f.capped = true;
        CHECK(volume_state_after(f) == state);
    }
    // Every other stored state is decided by the facts alone.
    for (const auto state : {VolumeState::building, VolumeState::current, VolumeState::reconciling, VolumeState::capped}) {
        auto f = clean_second_pass();
        f.state = state;
        CHECK(volume_state_after(f) == VolumeState::current);
    }
}

TEST_CASE("imprint verdict: the last clean pass moves only when a pass after the baseline ends clean",
          "[imprint][verdict]") {
    auto f = clean_second_pass();
    f.coverage_generation = 0;
    CHECK(coverage_generation_after(f) == 2);
    f.pass = 5;
    f.coverage_generation = 3;
    CHECK(coverage_generation_after(f) == 5);
    f.walking = true; // a pass that walks leaves the last clean one where it was
    CHECK(coverage_generation_after(f) == 3);
    f.walking = false;
    f.gaps = 1;
    CHECK(coverage_generation_after(f) == 3);
    VolumeFacts baseline;
    baseline.walking = false;
    CHECK(coverage_generation_after(baseline) == 0); // the baseline is not a clean pass
}

TEST_CASE("imprint verdict: every stored coverage row and hash state has its reason", "[imprint][verdict]") {
    // The reasons the plugin records, by kind.
    CHECK(reason_of(CoverageKind::excluded, "operator_excluded") == Reason::excluded);
    CHECK(reason_of(CoverageKind::excluded, "own_store") == Reason::excluded);
    CHECK(reason_of(CoverageKind::excluded, "not_fixed") == Reason::excluded);
    CHECK(reason_of(CoverageKind::excluded, "placeholder") == Reason::placeholder);
    CHECK(reason_of(CoverageKind::evicted, "") == Reason::evicted);
    CHECK(reason_of(CoverageKind::unadmitted, "") == Reason::unadmitted);
    for (const std::string_view r : {"position_lost", "gaps_dropped", "directory_replaced", "volume_replaced", "plan_partial",
                                     "coverage_full", "no_stable_file_id", "mounted_folder", "notify_gap"})
        CHECK(reason_of(CoverageKind::gap, r) == Reason::reconciling);
    CHECK(reason_of(CoverageKind::gap, "walk_stalled") == Reason::failed); // work that timed out
    for (const std::string_view r : {"entry_unreadable", "root_unreadable", "unknown", ""})
        CHECK(reason_of(CoverageKind::failed, r) == Reason::failed);

    CHECK(reason_of_hash_state("pending") == Reason::pending);
    CHECK(reason_of_hash_state("unreadable") == Reason::unreadable);
    CHECK(reason_of_hash_state("unstable") == Reason::unstable);
    CHECK(reason_of_hash_state("skipped") == Reason::skipped);
    CHECK_FALSE(reason_of_hash_state("hashed").has_value());
    CHECK_FALSE(reason_of_hash_state("").has_value());
}

TEST_CASE("imprint verdict: the remainder is the scopes a walk can cover, as ADR-3019 D13 lists them",
          "[imprint][verdict]") {
    // Excluded directories, placeholder files, evicted and unadmitted subtrees, unsupported volumes, volumes or scopes
    // being reconciled, scopes whose work failed, and files known but not hashed.
    for (const auto r : {Reason::excluded, Reason::placeholder, Reason::evicted, Reason::unadmitted, Reason::unsupported,
                         Reason::reconciling, Reason::failed, Reason::pending})
        CHECK(in_remainder(r));
    // Partial with their reason, but not for a walk to cover: a detached volume stays unknown, a file that could not be
    // read or would not stay stable keeps its reason, a volume at the cap is its evicted subtrees, an empty index is
    // no scope.
    for (const auto r : {Reason::capped, Reason::detached, Reason::unreadable, Reason::unstable, Reason::skipped,
                         Reason::no_volume})
        CHECK_FALSE(in_remainder(r));
}

TEST_CASE("imprint verdict: complete only when nothing is left out", "[imprint][verdict]") {
    DeviceFacts f;
    f.add_volume(VolumeState::current);
    f.add_volume(VolumeState::current);
    REQUIRE(verdict_of(f).complete); // the fixture reaches complete before any reason is added
    for (std::size_t i = 0; i < kReasonCount; ++i) {
        auto g = f;
        g.add(static_cast<Reason>(i), 3);
        const auto v = verdict_of(g);
        CHECK_FALSE(v.complete);
        CHECK(v.count(static_cast<Reason>(i)) == 3);
    }
    for (const auto state : {VolumeState::building, VolumeState::reconciling, VolumeState::capped, VolumeState::unsupported,
                             VolumeState::detached}) {
        auto g = f;
        g.add_volume(state);
        CHECK_FALSE(verdict_of(g).complete);
    }
}

TEST_CASE("imprint verdict: volumes and files are counted under their reasons", "[imprint][verdict]") {
    DeviceFacts f;
    f.add_volume(VolumeState::current);
    f.add_volume(VolumeState::building);
    f.add_volume(VolumeState::reconciling);
    f.add_volume(VolumeState::capped);
    f.add_volume(VolumeState::unsupported);
    f.add_volume(VolumeState::unsupported);
    f.add_volume(VolumeState::detached);
    f.add(Reason::pending, 40); // files waiting for a hash make an answer partial; they change no volume state
    f.add(Reason::pending, 2);
    f.add(Reason::unreadable, 5);
    f.add(Reason::reconciling, 1); // a scope whose records a walk invalidated
    const auto v = verdict_of(f);
    CHECK_FALSE(v.complete);
    CHECK(v.count(Reason::pending) == 42);
    CHECK(v.count(Reason::unreadable) == 5);
    CHECK(v.count(Reason::reconciling) == 3); // the building and reconciling volumes and the scope
    CHECK(v.count(Reason::capped) == 1);
    CHECK(v.count(Reason::unsupported) == 2);
    CHECK(v.count(Reason::detached) == 1);
    CHECK(v.count(Reason::no_volume) == 0);
}

TEST_CASE("imprint verdict: an index with no volume covers nothing", "[imprint][verdict]") {
    const auto v = verdict_of(DeviceFacts{});
    CHECK_FALSE(v.complete);
    CHECK(v.count(Reason::no_volume) == 1);
}

TEST_CASE("imprint verdict: a clean pass with files still pending is current and the answer is partial",
          "[imprint][verdict]") {
    CHECK(volume_state_after(clean_second_pass()) == VolumeState::current);
    DeviceFacts f;
    f.add_volume(volume_state_after(clean_second_pass()));
    f.add(Reason::pending, 9);
    CHECK_FALSE(verdict_of(f).complete);
    CHECK(verdict_of(f).count(Reason::pending) == 9);
    f.counted.fill(0); // the digest pass ended with none pending
    CHECK(verdict_of(f).complete);
}

TEST_CASE("imprint verdict: the verdict reads as one line, each reason that holds with its count", "[imprint][verdict]") {
    DeviceFacts f;
    f.add_volume(VolumeState::current);
    CHECK(describe(verdict_of(f)) == "complete");
    f.add(Reason::pending, 12);
    f.add(Reason::unreadable, 3);
    f.add_volume(VolumeState::detached);
    CHECK(describe(verdict_of(f)) == "partial: pending=12 detached=1 unreadable=3");
    CHECK(describe(verdict_of(DeviceFacts{})) == "partial: no_volume=1");
}
