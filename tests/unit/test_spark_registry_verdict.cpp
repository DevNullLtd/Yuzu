// test_spark_registry_verdict.cpp - the pure classification half of the Registry mechanism's
// path-verification verdict (agents/core/src/spark_registry_verdict.hpp, #7877 items 32 and 33,
// Registry R2). Cross-platform: the header names no Windows type, so this runs on Linux and macOS
// as well as Windows, which is what keeps the classifier compiled and exercised off the one
// platform whose translation unit (spark_registry.cpp) includes it. The strike streak, the
// deleted excuse and the fault reason mutate a watch under the mechanism's lock and are covered
// by the real-mechanism cases in test_spark_mechanism.cpp (Windows rig).
//
// Each case names the mutation that would break it.

#include "spark_registry_verdict.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>

using namespace yuzu::agent::registry_verdict;

namespace {
constexpr std::int32_t kNtInvalidHandle = static_cast<std::int32_t>(0xC0000008);
constexpr std::int32_t kNtAccessDenied = static_cast<std::int32_t>(0xC0000022);
constexpr std::int32_t kNtNoMemory = static_cast<std::int32_t>(0xC0000017);
constexpr std::int32_t kNtProcNotFound = static_cast<std::int32_t>(0xC000007A);
constexpr std::int32_t kNtNameMalformed = static_cast<std::int32_t>(0xE0000001);
constexpr std::int32_t kNtNameUnstable = static_cast<std::int32_t>(0xE0000002);
constexpr std::int32_t kNtBufferTooSmall = static_cast<std::int32_t>(0xC0000023);
} // namespace

TEST_CASE("Registry verdict: the status constants are the kernel's signed values",
          "[spark][mechanism][7877]") {
    // A wrong constant here silently turns a proven loss into "undecided" (or the reverse).
    CHECK(static_cast<std::uint32_t>(kNtBufferOverflow) == 0x80000005u);
    CHECK(static_cast<std::uint32_t>(kNtKeyDeleted) == 0xC000017Cu);
    CHECK(static_cast<std::uint32_t>(kNtHiveUnloaded) == 0xC0000425u);
}

TEST_CASE("Registry verdict: classify_held maps a held-name answer to its class",
          "[spark][mechanism][7877]") {
    const std::string c = "\\REGISTRY\\USER\\S\\Soft\\Key";
    const std::string moved = "\\REGISTRY\\USER\\S\\Soft\\Key_renamed";
    const std::string none; // no commit-time name recorded

    SECTION("a readable name equal to the commit-time name is Readable with no loss") {
        const auto v = classify_held(false, true, 0, c, c);
        CHECK(v.kind == Held::Readable);
        CHECK(v.loss == HeldLoss::None);
    }
    SECTION("a readable name that differs from the commit-time name is a proven move") {
        // Mutation: the compare removed -> a rename is never detected.
        const auto v = classify_held(false, true, 0, moved, c);
        CHECK(v.kind == Held::Readable);
        CHECK(v.loss == HeldLoss::KeyMoved);
    }
    SECTION("a readable name with NO commit-time name has nothing to compare with") {
        // Mutation: the empty-C guard dropped -> every no-name watch faults at its first check.
        const auto v = classify_held(false, true, 0, moved, none);
        CHECK(v.kind == Held::Readable);
        CHECK(v.loss == HeldLoss::None);
    }
    SECTION("STATUS_HIVE_UNLOADED is a loss, with or without a commit-time name") {
        for (const auto& committed : {c, none}) {
            const auto v = classify_held(false, true, kNtHiveUnloaded, none, committed);
            CHECK(v.kind == Held::Unreadable);
            CHECK(v.loss == HeldLoss::HiveUnloaded);
        }
    }
    SECTION("a held name past the cap is a proven move only against a recorded name") {
        // Mutation: the empty-C guard dropped -> an unreadable name hides nothing and faults.
        const auto with_c = classify_held(false, true, kNtBufferOverflow, none, c);
        CHECK(with_c.kind == Held::Unreadable);
        CHECK(with_c.loss == HeldLoss::KeyMoved);
        const auto without_c = classify_held(false, true, kNtBufferOverflow, none, none);
        CHECK(without_c.kind == Held::Unreadable);
        CHECK(without_c.loss == HeldLoss::None);
    }
    SECTION("a deleted held key is its own class and never a loss by itself") {
        // The deleted answer is the race with the delete's own notify (excused once, by the
        // mechanism); it must never be mapped to a loss here.
        for (const auto& committed : {c, none}) {
            const auto v = classify_held(false, true, kNtKeyDeleted, none, committed);
            CHECK(v.kind == Held::Deleted);
            CHECK(v.loss == HeldLoss::None);
        }
    }
    SECTION("every other failure, the local sentinels included, is Unreadable with no loss") {
        for (const std::int32_t status :
             {kNtInvalidHandle, kNtAccessDenied, kNtBufferTooSmall, kNtNoMemory, kNtProcNotFound,
              kNtNameMalformed, kNtNameUnstable, static_cast<std::int32_t>(-1)}) {
            const auto v = classify_held(false, true, status, none, c);
            CHECK(v.kind == Held::Unreadable);
            CHECK(v.loss == HeldLoss::None);
        }
    }
    SECTION("no duplicate for a non-root watch is NotQueried") {
        const auto v = classify_held(false, false, 0, none, c);
        CHECK(v.kind == Held::NotQueried);
        CHECK(v.loss == HeldLoss::None);
    }
    SECTION("a root-held watch is RootHeld whatever else the result carries") {
        // Mutation: root-held checked after `queried` -> a root watch reads as a failed duplicate.
        const auto v = classify_held(true, false, kNtInvalidHandle, none, none);
        CHECK(v.kind == Held::RootHeld);
        CHECK(v.loss == HeldLoss::None);
        const auto q = classify_held(true, true, kNtInvalidHandle, none, c);
        CHECK(q.kind == Held::RootHeld);
        CHECK(q.loss == HeldLoss::None);
    }
}

TEST_CASE("Registry verdict: classify_fresh maps a fresh-name answer and honours its gate",
          "[spark][mechanism][7877]") {
    CHECK(classify_fresh(true, 0) == Fresh::Readable);
    CHECK(classify_fresh(true, kNtBufferOverflow) == Fresh::Overflow);
    for (const std::int32_t status :
         {kNtInvalidHandle, kNtAccessDenied, kNtKeyDeleted, kNtHiveUnloaded, kNtNameMalformed,
          kNtNameUnstable, kNtNoMemory}) {
        CHECK(classify_fresh(true, status) == Fresh::Unreadable);
    }
    // The gate wins over every status: a result with no fresh name to judge is NotQueried.
    // Mutation: the gate ignored -> a failed fresh open (status 0 by default) reads as Readable.
    for (const std::int32_t status : {std::int32_t{0}, kNtBufferOverflow, kNtInvalidHandle})
        CHECK(classify_fresh(false, status) == Fresh::NotQueried);
}

TEST_CASE("Registry verdict: the Target name outcome keeps the verdict it had before R2",
          "[spark][mechanism][7877]") {
    const std::string a = "\\REGISTRY\\USER\\S\\Soft\\A";
    const std::string b = "\\REGISTRY\\USER\\S\\Soft\\B";
    const std::string none;
    const auto outcome = [&](const HeldVerdict& hv, Fresh fresh, const std::string& f,
                             const std::string& h) {
        return target_name_outcome(NameVerdict{hv.loss, hv.kind, fresh}, f, h);
    };
    const HeldVerdict readable{Held::Readable, HeldLoss::None};

    SECTION("equal readable names are decided") {
        const auto o = outcome(readable, Fresh::Readable, a, a);
        CHECK(o.lost == HeldLoss::None);
        CHECK_FALSE(o.repointed);
        CHECK_FALSE(o.undecided);
    }
    SECTION("two readable names that differ are a re-point (row 4)") {
        // Mutation: the fresh compare removed -> a shadowed or re-linked path is never reported.
        const auto o = outcome(readable, Fresh::Readable, b, a);
        CHECK(o.repointed);
        CHECK_FALSE(o.undecided);
    }
    SECTION("a fresh name past the cap against a readable held name is a re-point") {
        const auto o = outcome(readable, Fresh::Overflow, none, a);
        CHECK(o.repointed);
    }
    SECTION("a fresh name past the cap against an unreadable held name is undecided") {
        const auto o = outcome({Held::Unreadable, HeldLoss::None}, Fresh::Overflow, none, none);
        CHECK_FALSE(o.repointed);
        CHECK(o.undecided);
        CHECK(o.other_undecided);
    }
    SECTION("an unreadable fresh name is undecided and not a deleted-only answer") {
        const auto o = outcome(readable, Fresh::Unreadable, none, a);
        CHECK(o.undecided);
        CHECK(o.other_undecided);
        CHECK_FALSE(o.held_deleted);
    }
    SECTION("a held-side loss decides first, whatever the fresh side answered") {
        // Mutation: fresh evaluated before the held loss -> a hidden rename reads as undecided.
        const auto moved = outcome({Held::Readable, HeldLoss::KeyMoved}, Fresh::Unreadable, none, b);
        CHECK(moved.lost == HeldLoss::KeyMoved);
        const auto unloaded =
            outcome({Held::Unreadable, HeldLoss::HiveUnloaded}, Fresh::Readable, a, none);
        CHECK(unloaded.lost == HeldLoss::HiveUnloaded);
    }
    SECTION("a deleted held key beside a readable fresh name is the deleted-only answer") {
        // The one result the mechanism excuses once per installed handle.
        const auto o = outcome({Held::Deleted, HeldLoss::None}, Fresh::Readable, a, none);
        CHECK(o.undecided);
        CHECK(o.held_deleted);
        CHECK_FALSE(o.other_undecided);
        CHECK_FALSE(o.repointed);
    }
    SECTION("a deleted held key beside any other indecision is not deleted-only") {
        // Mutation: other_undecided not set by the fresh side -> an unreadable fresh name rides
        // the excuse and a persistent decoy is never struck.
        const auto fresh_bad = outcome({Held::Deleted, HeldLoss::None}, Fresh::Unreadable, none, none);
        CHECK(fresh_bad.held_deleted);
        CHECK(fresh_bad.other_undecided);
        const auto overflow = outcome({Held::Deleted, HeldLoss::None}, Fresh::Overflow, none, none);
        CHECK(overflow.held_deleted);
        CHECK(overflow.other_undecided);
        // No fresh name at all (the open failed) leaves the deleted answer alone here: the PATH
        // indecision is the mechanism's to add.
        const auto no_fresh = outcome({Held::Deleted, HeldLoss::None}, Fresh::NotQueried, none, none);
        CHECK(no_fresh.held_deleted);
        CHECK_FALSE(no_fresh.other_undecided);
    }
    SECTION("no duplicate for a non-root watch, or an unreadable held name, is undecided") {
        for (const Held kind : {Held::NotQueried, Held::Unreadable}) {
            const auto o = outcome({kind, HeldLoss::None}, Fresh::Readable, a, none);
            CHECK(o.undecided);
            CHECK(o.other_undecided);
            CHECK_FALSE(o.held_deleted);
        }
    }
    SECTION("a root-held watch has nothing to compare and decides nothing") {
        // Mutation: RootHeld treated as NotQueried -> every root watch reads as undecided.
        const auto o = outcome({Held::RootHeld, HeldLoss::None}, Fresh::NotQueried, none, none);
        CHECK(o.lost == HeldLoss::None);
        CHECK_FALSE(o.repointed);
        CHECK_FALSE(o.undecided);
    }
}
