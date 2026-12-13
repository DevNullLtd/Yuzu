/**
 * spark_registry_verdict.hpp - the pure classification half of the Registry mechanism's
 * path-verification verdict (#7877 items 32 and 33, Registry R2).
 *
 * WHAT THIS IS. spark_registry.cpp (Windows only) reads a verification's raw answers (the
 * NTSTATUS of the held-name and fresh-name queries, the names themselves, the commit-time name)
 * and decides, per result, whether the watch is healthy, lost or UNDECIDED. This header holds
 * only the part of that decision that is a function of those values: it names no OS type (an
 * NTSTATUS is a std::int32_t here), allocates nothing, takes no lock and makes no OS call, so it
 * compiles on every platform and is exercised on Linux and macOS by
 * tests/unit/test_spark_registry_verdict.cpp (cases tagged [spark][mechanism][7877]). The same
 * shape as spark_detached_call.hpp: a header the Windows-only translation unit includes inside
 * `#ifdef _WIN32`, and a test that includes it everywhere.
 *
 * WHAT IT IS NOT. It does not decide the strike streak, the deleted excuse, the fault reason or
 * any state transition: those mutate a RegWatch under the mechanism's lock and stay in
 * spark_registry.cpp (resolve_verify_locked). `target_name_outcome` reconstitutes the Target-mode
 * name verdict exactly as it was before R2 (the held name compared with the commit-time name, the
 * fresh name compared with the held one), and adds the two facts the strike rule needs: whether
 * the held key answered "deleted", and whether anything OTHER than that answer was undecided.
 * The pure code of the ancestor event chain (#7877 R3: its constants, cause table and install
 * predicates and its debt record) lives in a separate header, spark_registry_chain.hpp,
 * because this banner promises no state transitions.
 *
 * The Ancestor-mode half (#7877 item 33) is `relation`, `classify_ancestor_fresh` and
 * `ancestor_verdict`: the TOTAL verdict table of an Ancestor-mode watch (a watch whose target
 * path does not exist and which holds its nearest existing ancestor, the "shelter") as a pure
 * function of the held side, the fresh class of the walk, the relation between the fresh and the
 * held name, and the two per-handle flags the table reads. It returns WHAT to do; the mechanism
 * does it (a re-commit, a staged re-arm, a fault, a discard, a strike) under its lock.
 *
 * The status values below are the NTSTATUS codes the Registry mechanism reads; spark_registry.cpp
 * keeps its own LONG constants and static_asserts that they equal these.
 */
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace yuzu::agent::registry_verdict {

/// NTSTATUS values the verdict distinguishes (as signed 32-bit values, the way the kernel
/// returns them). Everything else is "unreadable".
inline constexpr std::int32_t kNtBufferOverflow = static_cast<std::int32_t>(0x80000005);
inline constexpr std::int32_t kNtKeyDeleted = static_cast<std::int32_t>(0xC000017C);
inline constexpr std::int32_t kNtHiveUnloaded = static_cast<std::int32_t>(0xC0000425);

/// What the HELD handle's name query told us.
enum class Held : std::uint8_t {
    RootHeld,   ///< the watch holds a predefined hive root: no duplicate, no name, nothing to compare
    NotQueried, ///< no duplicate was taken for a non-root watch (DuplicateHandle failed)
    Readable,   ///< status 0: a name was read
    Deleted,    ///< STATUS_KEY_DELETED: the held key was deleted under us
    Unreadable  ///< any other failure, including a name past the cap with no commit-time name
};

/// A proven loss read off the held side alone (it beats every other answer).
enum class HeldLoss : std::uint8_t {
    None,
    KeyMoved,    ///< the held name differs from the commit-time name, or it is past the cap while the
                 ///< commit recorded one that fit
    HiveUnloaded ///< STATUS_HIVE_UNLOADED on the held query
};

/// What the FRESH key's name query told us (only for a result whose name is worth comparing).
enum class Fresh : std::uint8_t {
    NotQueried, ///< no fresh name applies (the open failed, the result is not a Target key, a root key)
    Readable,   ///< status 0
    Overflow,   ///< the name is past the cap
    Unreadable  ///< any other failure
};

struct HeldVerdict {
    Held kind{Held::NotQueried};
    HeldLoss loss{HeldLoss::None};
};

/// The held side of a result. `root_held` says the watch holds a predefined hive root (an empty
/// subkey, or a root-sheltered Ancestor watch): there is no name to read and nothing is undecided.
/// `committed` is the name recorded at the watch's last commit (empty = none recorded); the
/// held-versus-commit-time compare runs only when it is non-empty. Name is std::wstring in the
/// mechanism and std::string in the tests; only `!=` and `empty()` are used.
template <class Name>
[[nodiscard]] inline HeldVerdict classify_held(bool root_held, bool queried, std::int32_t status,
                                               const Name& held_name,
                                               const Name& committed) noexcept {
    if (root_held)
        return {Held::RootHeld, HeldLoss::None};
    if (!queried)
        return {Held::NotQueried, HeldLoss::None};
    if (status == 0) {
        if (!committed.empty() && held_name != committed)
            return {Held::Readable, HeldLoss::KeyMoved};
        return {Held::Readable, HeldLoss::None};
    }
    if (status == kNtHiveUnloaded)
        return {Held::Unreadable, HeldLoss::HiveUnloaded};
    if (status == kNtBufferOverflow) {
        // Past the cap while the commit recorded a name that fit: a PROVEN mismatch. With no
        // commit-time name there is nothing to prove it against: unreadable.
        return {Held::Unreadable, committed.empty() ? HeldLoss::None : HeldLoss::KeyMoved};
    }
    if (status == kNtKeyDeleted)
        return {Held::Deleted, HeldLoss::None};
    return {Held::Unreadable, HeldLoss::None};
}

/// The fresh side of a result. `considered` is the caller's gate: the result is an ok Target key
/// of a non-root watch whose name was queried; anything else has no fresh name to judge.
[[nodiscard]] inline Fresh classify_fresh(bool considered, std::int32_t status) noexcept {
    if (!considered)
        return Fresh::NotQueried;
    if (status == 0)
        return Fresh::Readable;
    if (status == kNtBufferOverflow)
        return Fresh::Overflow;
    return Fresh::Unreadable;
}

/// Both sides of one result.
struct NameVerdict {
    HeldLoss held_loss{HeldLoss::None};
    Held held{Held::NotQueried};
    Fresh fresh{Fresh::NotQueried};
};

/// The Target-mode name verdict of one result, with the two facts the strike rule reads.
struct TargetNameOutcome {
    HeldLoss lost{HeldLoss::None}; ///< a held-side loss (rows 2 and 3); decides first
    bool repointed{false};         ///< the path now names another key (row 4)
    bool undecided{false};         ///< a name query was attempted and yielded no comparable pair
    bool held_deleted{false};      ///< the held key answered "deleted"
    bool other_undecided{false};   ///< an indecision other than a deleted held key
};

/// The Target branch of the name verdict, with the precedence it always had: a held-side loss
/// first (whatever else failed); then the fresh side against a readable held name (a name past
/// the cap with a readable held name, or two readable names that differ, is a re-point); else
/// undecided where a name query could not be completed. `fresh_name` / `held_name` are compared
/// only when both sides are readable.
template <class Name>
[[nodiscard]] inline TargetNameOutcome target_name_outcome(const NameVerdict& v,
                                                           const Name& fresh_name,
                                                           const Name& held_name) noexcept {
    TargetNameOutcome o;
    o.lost = v.held_loss;
    if (o.lost != HeldLoss::None)
        return o;
    switch (v.held) {
    case Held::RootHeld:
    case Held::Readable:
        break;
    case Held::Deleted:
        o.undecided = true;
        o.held_deleted = true;
        break;
    case Held::NotQueried:
    case Held::Unreadable:
        o.undecided = true;
        o.other_undecided = true;
        break;
    }
    switch (v.fresh) {
    case Fresh::NotQueried:
        break;
    case Fresh::Overflow:
        if (v.held == Held::Readable) {
            o.repointed = true; // F past the cap, H readable (so it fit): they differ
            return o;
        }
        o.undecided = true;
        o.other_undecided = true;
        break;
    case Fresh::Unreadable:
        o.undecided = true;
        o.other_undecided = true;
        break;
    case Fresh::Readable:
        if (v.held == Held::Readable && fresh_name != held_name) {
            o.repointed = true;
            return o;
        }
        break;
    }
    return o;
}

// ---------------------------------------------------------------------------------------------
// Ancestor mode (#7877 item 33)
// ---------------------------------------------------------------------------------------------

/// How the fresh name F of a verification's walk stands to the held name H, both canonical.
/// Computed only when both are readable.
enum class Relation : std::uint8_t {
    NotComparable, ///< one side has no readable name
    Equal,         ///< F == H (exact, case included)
    FreshDeeper,   ///< F names a key below H (the path now shelters deeper than the held key)
    FreshShallower, ///< F names a key above H (the path now shelters higher than the held key)
    Unrelated      ///< neither contains the other (a re-pointed link, a shadowing key)
};

/// `f` versus `h` on canonical names. The test is on a COMPONENT boundary: `\A\BC` is not below
/// `\A\B`. A backslash cannot occur inside a key name (a documented API rule; the canonical names
/// of the HKCU, HKCR and link cases were read on the rig and carry no such byte), so the boundary
/// test is exact. Equal is exact on code units, case included: a case-only difference is
/// Unrelated here (and is decided by the held-versus-commit-time compare before this is read).
template <class CharT>
[[nodiscard]] inline Relation relation(const std::basic_string<CharT>& f,
                                       const std::basic_string<CharT>& h) noexcept {
    if (f == h)
        return Relation::Equal;
    const auto fv = std::basic_string_view<CharT>(f);
    const auto hv = std::basic_string_view<CharT>(h);
    const auto sep = static_cast<CharT>('\\');
    if (fv.size() > hv.size() && fv.starts_with(hv) && fv[hv.size()] == sep)
        return Relation::FreshDeeper;
    if (hv.size() > fv.size() && hv.starts_with(fv) && hv[fv.size()] == sep)
        return Relation::FreshShallower;
    return Relation::Unrelated;
}

/// What the fresh walk of a verification of an Ancestor-mode watch produced, as one class. The
/// classes are disjoint by precedence: no result or a failed one, then a Target key, then a
/// refused ancestor (constrained), then the hive root, then the readability of the name.
enum class FreshClass : std::uint8_t {
    FT,  ///< the target itself opened: the path exists now (an appearance)
    FA,  ///< a clean walk to a real ancestor whose name was read
    FAc, ///< constrained: an ancestor of the walk refused the open (any shelter, the root included)
    FAr, ///< the walk reached the hive root with no refusal: the root outcome, no key
    FAu, ///< a clean walk to a real ancestor whose name could not be read (unreadable, past the cap)
    FX   ///< no result at all, or the target open failed (refused, threw)
};

/// The class of one result. `has_result` false (the probe threw or never returned) is FX. `ok`
/// and `target_mode` describe the result, `walk_refused` is the count of ancestor opens that
/// failed with anything but "absent", `reached_root` says the walk ended at the hive root, and
/// `name` is the class of the fresh name query of an ancestor key (NotQueried when it has no key).
[[nodiscard]] constexpr FreshClass classify_ancestor_fresh(bool has_result, bool ok,
                                                           bool target_mode,
                                                           unsigned walk_refused,
                                                           bool reached_root, Fresh name) noexcept {
    if (!has_result || !ok)
        return FreshClass::FX;
    if (target_mode)
        return FreshClass::FT;
    if (walk_refused > 0)
        return FreshClass::FAc;
    if (reached_root)
        return FreshClass::FAr;
    return name == Fresh::Readable ? FreshClass::FA : FreshClass::FAu;
}

/// What the mechanism does with a verification of an Ancestor-mode watch. This header is the
/// record of the row labels (the tests and spark_registry.cpp cite them):
///   A1  a proven held loss with a clean readable walk (FA): Recommit.
/// "Recommit" names the outcome, not the step: a verification's own result holds no notification
/// (#9604), so the mechanism stages an ordinary re-arm and that re-arm's commit installs.
///   A2  a proven held loss with nothing committable (any other fresh class): FaultHeldLost.
///   A3  the target itself opened (FT), beating every held answer: Appeared.
///   A4  Readable held key, the walk now shelters deeper (FA or FAc, FreshDeeper): RecommitDeeper.
///   A5f Readable held key, the fresh shelter is shallower or unrelated (FA), or the walk
///       reached the hive root (FAr): FaultRepointed.
///   A6  the same shelter (Readable, FA, Equal), or the forced root outcome of a RootHeld
///       watch (FAr): Discard.
///   A6c the same shelter, constrained at commit and again now (FAc with shelter_constrained;
///       Equal for a Readable held key): SteadyConstrained.
///   A7  every other undecided cell: Strike.
/// Two row groups carry no label: RootHeld (no name to read, so only the fresh class decides:
/// FA is Recommit, FAr is Discard, FAc is SteadyConstrained or Strike) and Deleted (FA is
/// Recommit; FAc and FAr are ExcusedDeleted the first time per handle, then Strike).
enum class AncestorAction : std::uint8_t {
    Appeared,         ///< A3: the target exists now; stage an ordinary confirmed re-arm, never commit
    Recommit,         ///< A1: a proven loss with a clean readable walk; re-arm on the fresh shelter
    RecommitDeeper,   ///< A4: the walk reaches a deeper shelter than the held one; re-arm on it
    FaultHeldLost,    ///< A2: a proven loss with nothing committable; fault with the held reason
    FaultRepointed,   ///< A5f: the fresh result is shallower or unrelated with no refusal, or the
                      ///< walk reached the hive root (FAr) while the held shelter is readable; fault
    Discard,          ///< A6: the same shelter (or the forced root outcome); keep the live notify
    SteadyConstrained, ///< A6c: the same shelter, constrained at commit and again now; decided
    ExcusedDeleted,   ///< a deleted held key as the sole indecision, first time per handle
    Strike            ///< A7 and every other undecided cell: one strike of the streak
};

/// Everything the verdict reads. `held` comes from classify_held, `fresh` from
/// classify_ancestor_fresh, `rel` from `relation` (NotComparable unless both names are readable),
/// `shelter_constrained` is RegWatch::shelter_constrained (the walk that produced the installed
/// shelter was refused at an ancestor) and `deleted_excused` is RegWatch::deleted_excused.
struct AncestorInputs {
    HeldVerdict held{};
    FreshClass fresh{FreshClass::FX};
    Relation rel{Relation::NotComparable};
    bool shelter_constrained{false};
    bool deleted_excused{false};
};

/// The TOTAL verdict table of an Ancestor-mode verification (5 held kinds x 6 fresh classes, the
/// proven-loss rows decided by `held.loss`). Order of evaluation: an appearance (FT) beats every
/// held answer; a proven held loss next; then the deleted rows; then RootHeld; then the readable
/// same-shelter rows; everything else is undecided and strikes.
[[nodiscard]] constexpr AncestorAction ancestor_verdict(const AncestorInputs& in) noexcept {
    using A = AncestorAction;
    using F = FreshClass;
    if (in.fresh == F::FT)
        return A::Appeared;
    if (in.held.loss != HeldLoss::None) {
        // A proven loss: a clean readable walk is a better shelter to re-commit; anything else has
        // nothing safe to commit (a refused walk must never replace a shelter on a proven loss, a
        // root outcome has no key) and is a visible fault, never a strike.
        return in.fresh == F::FA ? A::Recommit : A::FaultHeldLost;
    }
    switch (in.held.kind) {
    case Held::Deleted:
        switch (in.fresh) {
        case F::FA:
            return A::Recommit; // the delete's own re-arm is benign; the shelter is re-resolved
        case F::FAc:
        case F::FAr:
            return in.deleted_excused ? A::Strike : A::ExcusedDeleted;
        default:
            return A::Strike;
        }
    case Held::RootHeld:
        switch (in.fresh) {
        case F::FA:
            return A::Recommit; // a real shelter now exists on the path
        case F::FAc:
            return in.shelter_constrained ? A::SteadyConstrained : A::Strike;
        case F::FAr:
            return A::Discard; // forced: the root outcome has no key to commit
        default:
            return A::Strike;
        }
    case Held::Readable:
        switch (in.fresh) {
        case F::FA:
            if (in.rel == Relation::Equal)
                return A::Discard;
            return in.rel == Relation::FreshDeeper ? A::RecommitDeeper : A::FaultRepointed;
        case F::FAc:
            if (in.rel == Relation::FreshDeeper)
                return A::RecommitDeeper;
            return (in.rel == Relation::Equal && in.shelter_constrained) ? A::SteadyConstrained
                                                                         : A::Strike;
        case F::FAr:
            return A::FaultRepointed; // the path no longer reaches the held (real) shelter at all
        default:
            return A::Strike;
        }
    case Held::NotQueried:
    case Held::Unreadable:
        return A::Strike;
    }
    return A::Strike;
}

} // namespace yuzu::agent::registry_verdict
