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

#include <cstddef>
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

// ---------------------------------------------------------------------------------------------
// Ancestor mode (#7877 item 33)
// ---------------------------------------------------------------------------------------------

TEST_CASE("Registry verdict: relation compares canonical names on a component boundary",
          "[spark][mechanism][7877]") {
    const std::string b = "\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S\\A\\B";
    SECTION("equal names are Equal, and the compare is exact on case") {
        CHECK(relation<char>(b, b) == Relation::Equal);
        // A case-only difference is not the same name here (the held-versus-commit-time compare
        // decides a case-only rename before this is read). Mutation: a folded compare -> Equal.
        std::string upper = b;
        upper[upper.size() - 1] = 'b';
        CHECK(relation<char>(upper, b) == Relation::Unrelated);
    }
    SECTION("a longer name below the held one is FreshDeeper") {
        CHECK(relation<char>(b + "\\Mid", b) == Relation::FreshDeeper);
    }
    SECTION("a shorter name above the held one is FreshShallower") {
        CHECK(relation<char>("\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S", b) ==
              Relation::FreshShallower);
    }
    SECTION("a sibling, a link target and a different hive are Unrelated") {
        CHECK(relation<char>("\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S\\A\\C", b) ==
              Relation::Unrelated);
        CHECK(relation<char>("\\REGISTRY\\USER\\S-1\\Software\\yuzu\\T2", "\\REGISTRY\\USER\\S-1\\"
                                                                          "Software\\yuzu\\T1") ==
              Relation::Unrelated);
        CHECK(relation<char>("\\REGISTRY\\MACHINE\\SOFTWARE\\Classes\\K",
                             "\\REGISTRY\\USER\\S-1_Classes\\K") == Relation::Unrelated);
    }
    SECTION("the component-boundary trap: a longer name that merely extends the last component") {
        // Mutation: a bare prefix test -> `\A\BC` reads as below `\A\B` (a silent re-commit
        // deeper onto a key the path never named).
        CHECK(relation<char>(b + "C", b) == Relation::Unrelated);
        CHECK(relation<char>("\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S\\A\\B",
                             "\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S\\A\\BC") ==
              Relation::Unrelated);
    }
    SECTION("the wide-character instantiation the mechanism uses behaves the same") {
        const std::wstring wb = L"\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S\\A\\B";
        CHECK(relation<wchar_t>(wb, wb) == Relation::Equal);
        CHECK(relation<wchar_t>(wb + L"\\Mid", wb) == Relation::FreshDeeper);
        CHECK(relation<wchar_t>(L"\\REGISTRY\\USER\\S-1\\Software\\yuzu\\S", wb) ==
              Relation::FreshShallower);
        CHECK(relation<wchar_t>(wb + L"C", wb) == Relation::Unrelated);
    }
}

TEST_CASE("Registry verdict: classify_ancestor_fresh orders its classes by precedence",
          "[spark][mechanism][7877]") {
    const auto cls = [](bool has, bool ok, bool target, unsigned refused, bool root, Fresh name) {
        return classify_ancestor_fresh(has, ok, target, refused, root, name);
    };
    SECTION("no result, or a failed one, is FX whatever else the result carries") {
        // Mutation: the ok test after the target test -> a failed open reads as an appearance.
        CHECK(cls(false, true, true, 3, true, Fresh::Readable) == FreshClass::FX);
        CHECK(cls(true, false, true, 3, true, Fresh::Readable) == FreshClass::FX);
    }
    SECTION("an ok Target result is FT before any walk evidence") {
        CHECK(cls(true, true, true, 0, false, Fresh::Readable) == FreshClass::FT);
        CHECK(cls(true, true, true, 2, true, Fresh::Unreadable) == FreshClass::FT);
    }
    SECTION("a refused ancestor is constrained before the root and before the name") {
        // Mutation: root tested before refusal -> a constrained root walk reads as the forced
        // discard and a refusal is never seen.
        CHECK(cls(true, true, false, 1, true, Fresh::NotQueried) == FreshClass::FAc);
        CHECK(cls(true, true, false, 1, false, Fresh::Readable) == FreshClass::FAc);
        CHECK(cls(true, true, false, 1, false, Fresh::Unreadable) == FreshClass::FAc);
    }
    SECTION("the root with no refusal is FAr whatever the (absent) name says") {
        CHECK(cls(true, true, false, 0, true, Fresh::NotQueried) == FreshClass::FAr);
        CHECK(cls(true, true, false, 0, true, Fresh::Readable) == FreshClass::FAr);
    }
    SECTION("a clean ancestor is FA when its name was read and FAu otherwise") {
        CHECK(cls(true, true, false, 0, false, Fresh::Readable) == FreshClass::FA);
        CHECK(cls(true, true, false, 0, false, Fresh::Overflow) == FreshClass::FAu);
        CHECK(cls(true, true, false, 0, false, Fresh::Unreadable) == FreshClass::FAu);
        CHECK(cls(true, true, false, 0, false, Fresh::NotQueried) == FreshClass::FAu);
    }
}

namespace {

using A = AncestorAction;
using F = FreshClass;

constexpr Held kHeldKinds[] = {Held::RootHeld, Held::NotQueried, Held::Readable, Held::Deleted,
                               Held::Unreadable};
constexpr HeldLoss kLosses[] = {HeldLoss::None, HeldLoss::KeyMoved, HeldLoss::HiveUnloaded};
constexpr F kFresh[] = {F::FT, F::FA, F::FAc, F::FAr, F::FAu, F::FX};
constexpr Relation kRelations[] = {Relation::NotComparable, Relation::Equal, Relation::FreshDeeper,
                                   Relation::FreshShallower, Relation::Unrelated};

/// The expected() model's table, restated cell by cell and independently of ancestor_verdict:
/// columns FT FA FAc FAr FAu FX; rows by held kind (a proven loss is its own row).
constexpr A kLostRow[6] = {A::Appeared, A::Recommit,   A::FaultHeldLost,
                           A::FaultHeldLost, A::FaultHeldLost, A::FaultHeldLost};
constexpr A kUnreadableRow[6] = {A::Appeared, A::Strike, A::Strike, A::Strike, A::Strike, A::Strike};

[[nodiscard]] A expected(Held kind, HeldLoss loss, F fresh, Relation rel, bool constrained,
                         bool excused) {
    const auto col = static_cast<std::size_t>(fresh);
    if (loss != HeldLoss::None)
        return kLostRow[col];
    switch (kind) {
    case Held::Unreadable:
    case Held::NotQueried:
        return kUnreadableRow[col];
    case Held::Deleted: {
        const A first = excused ? A::Strike : A::ExcusedDeleted;
        const A row[6] = {A::Appeared, A::Recommit, first, first, A::Strike, A::Strike};
        return row[col];
    }
    case Held::RootHeld: {
        const A row[6] = {A::Appeared,
                          A::Recommit,
                          constrained ? A::SteadyConstrained : A::Strike,
                          A::Discard,
                          A::Strike,
                          A::Strike};
        return row[col];
    }
    case Held::Readable: {
        A fa = A::FaultRepointed; // shallower, unrelated, or not comparable
        if (rel == Relation::Equal)
            fa = A::Discard;
        else if (rel == Relation::FreshDeeper)
            fa = A::RecommitDeeper;
        A fac = A::Strike;
        if (rel == Relation::FreshDeeper)
            fac = A::RecommitDeeper;
        else if (rel == Relation::Equal && constrained)
            fac = A::SteadyConstrained;
        const A row[6] = {A::Appeared, fa, fac, A::FaultRepointed, A::Strike, A::Strike};
        return row[col];
    }
    }
    return A::Strike;
}

} // namespace

TEST_CASE("Registry verdict: the Ancestor verdict table is total and every cell is as designed",
          "[spark][mechanism][7877]") {
    // Every combination of the five held kinds, three held losses, six fresh classes, five
    // relations and the two per-handle flags: 1800 inputs, each one verdict, each checked against
    // the expected() model's cell. Mutation: any single cell changed in ancestor_verdict -> one
    // failing combination, named by INFO.
    std::size_t cells = 0;
    for (const Held kind : kHeldKinds)
        for (const HeldLoss loss : kLosses)
            for (const F fresh : kFresh)
                for (const Relation rel : kRelations)
                    for (const bool constrained : {false, true})
                        for (const bool excused : {false, true}) {
                            AncestorInputs in;
                            in.held = {kind, loss};
                            in.fresh = fresh;
                            in.rel = rel;
                            in.shelter_constrained = constrained;
                            in.deleted_excused = excused;
                            INFO("held " << static_cast<int>(kind) << " loss "
                                         << static_cast<int>(loss) << " fresh "
                                         << static_cast<int>(fresh) << " rel "
                                         << static_cast<int>(rel) << " constrained " << constrained
                                         << " excused " << excused);
                            CHECK(ancestor_verdict(in) ==
                                  expected(kind, loss, fresh, rel, constrained, excused));
                            ++cells;
                        }
    CHECK(cells == 5u * 3u * 6u * 5u * 2u * 2u);
}

TEST_CASE("Registry verdict: the named cells of the Ancestor table", "[spark][mechanism][7877]") {
    const auto verdict = [](Held kind, HeldLoss loss, F fresh, Relation rel = Relation::NotComparable,
                            bool constrained = false, bool excused = false) {
        AncestorInputs in;
        in.held = {kind, loss};
        in.fresh = fresh;
        in.rel = rel;
        in.shelter_constrained = constrained;
        in.deleted_excused = excused;
        return ancestor_verdict(in);
    };
    SECTION("A1: a proven loss with a clean readable walk re-commits, F equal to H included") {
        CHECK(verdict(Held::Readable, HeldLoss::KeyMoved, F::FA, Relation::Equal) == A::Recommit);
        CHECK(verdict(Held::Unreadable, HeldLoss::HiveUnloaded, F::FA) == A::Recommit);
    }
    SECTION("A2: a proven loss with nothing committable faults, never strikes") {
        for (const F f : {F::FAc, F::FAr, F::FAu, F::FX})
            CHECK(verdict(Held::Readable, HeldLoss::KeyMoved, f) == A::FaultHeldLost);
    }
    SECTION("A3: the target present beats every held answer, a proven loss included") {
        for (const Held k : kHeldKinds)
            for (const HeldLoss l : kLosses)
                CHECK(verdict(k, l, F::FT) == A::Appeared);
    }
    SECTION("A4, A5f, A6: the readable same-shelter row by relation") {
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FA, Relation::FreshDeeper) ==
              A::RecommitDeeper);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FA, Relation::FreshShallower) ==
              A::FaultRepointed);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FA, Relation::Unrelated) ==
              A::FaultRepointed);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FA, Relation::Equal) == A::Discard);
        // Readable x FAr is rig-unreachable without a poisoned commit-time name: V1 only.
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAr) == A::FaultRepointed);
    }
    SECTION("A6c and A7: a constrained walk is steady state only when it reproduces the shelter") {
        // The F == H constrained cell with a clean-at-commit shelter is a strike (a new refusal
        // below a working shelter); with a constrained-at-commit shelter it is decided.
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAc, Relation::Equal, true) ==
              A::SteadyConstrained);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAc, Relation::Equal, false) == A::Strike);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAc, Relation::FreshShallower, true) ==
              A::Strike);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAc, Relation::Unrelated, true) ==
              A::Strike);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAc, Relation::FreshDeeper, false) ==
              A::RecommitDeeper);
        CHECK(verdict(Held::Readable, HeldLoss::None, F::FAc, Relation::NotComparable, true) ==
              A::Strike);
    }
    SECTION("the Deleted rows: re-commit, excused once per handle, then strike") {
        CHECK(verdict(Held::Deleted, HeldLoss::None, F::FA) == A::Recommit);
        for (const F f : {F::FAc, F::FAr}) {
            CHECK(verdict(Held::Deleted, HeldLoss::None, f, Relation::NotComparable, false, false) ==
                  A::ExcusedDeleted);
            CHECK(verdict(Held::Deleted, HeldLoss::None, f, Relation::NotComparable, false, true) ==
                  A::Strike);
        }
        // Not the sole indecision: never excused (a persistent decoy must be struck).
        for (const F f : {F::FAu, F::FX})
            CHECK(verdict(Held::Deleted, HeldLoss::None, f, Relation::NotComparable, false, false) ==
                  A::Strike);
    }
    SECTION("RootHeld: no name, so only the fresh class decides") {
        CHECK(verdict(Held::RootHeld, HeldLoss::None, F::FA) == A::Recommit);
        CHECK(verdict(Held::RootHeld, HeldLoss::None, F::FAr) == A::Discard);
        CHECK(verdict(Held::RootHeld, HeldLoss::None, F::FAc, Relation::NotComparable, true) ==
              A::SteadyConstrained);
        CHECK(verdict(Held::RootHeld, HeldLoss::None, F::FAc, Relation::NotComparable, false) ==
              A::Strike);
        CHECK(verdict(Held::RootHeld, HeldLoss::None, F::FAu) == A::Strike);
        CHECK(verdict(Held::RootHeld, HeldLoss::None, F::FX) == A::Strike);
    }
    SECTION("an unreadable or unqueried held name strikes against every non-Target result") {
        // Includes the no-result case (FX with no held information at all).
        for (const Held k : {Held::NotQueried, Held::Unreadable})
            for (const F f : {F::FA, F::FAc, F::FAr, F::FAu, F::FX})
                CHECK(verdict(k, HeldLoss::None, f, Relation::Equal, true, true) == A::Strike);
    }
}
