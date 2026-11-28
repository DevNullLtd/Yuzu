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
 *
 * The status values below are the NTSTATUS codes the Registry mechanism reads; spark_registry.cpp
 * keeps its own LONG constants and static_asserts that they equal these.
 */
#pragma once

#include <cstdint>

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

} // namespace yuzu::agent::registry_verdict
