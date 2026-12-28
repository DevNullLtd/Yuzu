/**
 * spark_registry_chain.hpp - the pure half of the Registry ancestor event chain (#7877 R3 PR-A).
 *
 * WHAT THIS IS. The Registry mechanism (spark_registry.cpp, Windows only) watches a key and, with
 * the chain, also tries to hold a NAME-only change notification on each configured ancestor of it
 * that can be opened and registered (the "chain nodes", c1 to c(K-1) for a path of K components;
 * the chain can be partial, see ChainCause), so that a rename or delete of such an ancestor is an
 * event and not only something the sampled verification finds. This header holds
 * the part of that design that is a function of plain values: the constants, the cause table, and
 * the predicates the install and the periodic rule consult. It names no OS type, allocates
 * nothing, takes no lock and makes no OS call, so it compiles on every platform and is exercised
 * on Linux and macOS by tests/unit/test_spark_registry_chain.cpp (cases tagged
 * [spark][mechanism][7877][r3chain]). The same shape as spark_registry_verdict.hpp.
 *
 * THE DEBT HALF. The record of "an ancestor signalled and no decided verification has looked since"
 * (`ChainDebt`) and the five transitions that are the ONLY writers of its scalars live here as
 * well, because they are functions of plain values and Linux CI can then drive every row of the
 * transition table through them (the ROWS legend below). The verdict header promises no state
 * transitions (its banner), which is why the chain is a header of its own.
 *
 * ROWS. The numbered rows in comments here and in spark_registry.cpp name the transitions of the
 * chain debt (a row in a function that has its own table, such as resolve_verify_locked's verdict
 * list, means that function's row):
 *   1  a signal (an ancestor's name notification: `note_signal`).
 *   2  an event verification is staged (`stage`); 2b in a visit where the periodic due test also
 *      fires, the periodic check takes the visit: nothing is staged for the debt, which stays owed
 *      with its `due_at` unchanged and is staged at a later Idle visit.
 *   3  debt is due but the verification lane has no room: `due_at = now + sweep cadence`.
 *   4  an event verification is launched (`launched`): the floor anchor moves.
 *   5  a launch is refused or never launched (the snapshot stays valid); 5b the target fired
 *      meanwhile and the job is converted into the re-arm (`fire_converted_void`); 5c the same
 *      conversion from on_fire's Deferred arm.
 *   6  a harvest that DECIDED (target `Same`, ancestor discard or steady-constrained):
 *      (i) install, (ii) back to Idle, (iii) settle (`settle_decided`) when the install installed
 *      or void the snapshot (`void_snapshot`) when it degraded at entry, and mark the resync owed
 *      when it was an event verification of a Target watch, (iv) dispose the result, (v) push
 *      that resync, (vi) a trailing signal restamps `due_at` (inside `settle_decided`).
 *   7  a harvest that did not decide (a strike or an excused delete, or no result): install only
 *      a chain the job attempted; the snapshot is void, the debt stays owed. A DECIDED result of an
 *      EVENT verification of an unnamed non-root watch (no recorded key name) is converted into
 *      this row, counted by `unnamed_strike_count`, until the watch's `unnamed_strike_spent` is
 *      set.
 *   8  an ancestor re-commit verdict: the snapshot is void and nothing of the verification's
 *      result is installed (it holds no notification, #9604); an ordinary re-arm is staged, and
 *      its commit installs (row 11).
 *   9  a fault row or an appearance: the result is disposed, the snapshot void, the debt owed,
 *      the re-establishing commit installs a chain.
 *   10 a verification the target's fire turned into the re-arm (10b, 10c or 10e by what the result
 *      was; a converted result is never committed, #9604): the snapshot is void whatever the
 *      resolution.
 *   6h an event verification answered on the held handles (#9604) with `HeldAnswer::Same`: the
 *      debt settles (`settle_decided`), a Target watch owes the resync, the chain wait is armed
 *      again and the watch is Idle. Nothing is installed and no strike state is touched.
 *   7h any other held answer: nothing settles; the SAME event verification is staged again at
 *      once by path (the snapshot is kept), and no further held check runs on that chain.
 *   11 a plain commit (`commit_locked`) or a KEEP (an install of a result that attempted no
 *      chain): no debt scalar is written; the stale tripwire (`kept_chain_stale`, counted in
 *      `chain_kept_stale`) lives in the KEEP. It measures a complete, root or stale chain by its
 *      node count and a kept partial chain by the held depth it was armed for
 *      (`RegWatch::chain_armed_held`), since a partial chain holds fewer nodes by construction.
 * Where the rows sit in spark_registry.cpp: rows 6 and 7 are one tail, `finish_verify_locked`,
 * from the install guard to the one allocating push (a DECIDED gate is row 6, a strike or an excuse
 * is row 7, and the third consecutive strike takes row 9 before the tail); rows 6h and 7h are
 * `resolve_held_locked`; row 10 is
 * `resolve_probe_locked`'s fire-converted branches, from the exchange of the purpose flag (10b,
 * 10c and 10e follow it).
 *
 * WHAT IT IS NOT. Nothing here decides a verdict, arms a handle, takes a lock or touches a
 * RegWatch: spark_registry.cpp does that under its lock and calls these functions for the
 * arithmetic. The transitions take `now` and the floor as parameters and read no clock. Everything
 * here is private to agents/core/src.
 *
 * Counts. A "component" is one backslash-separated part of a configured key path. A path of K
 * components has K-1 candidate chain nodes (its ancestors; the watched key's own handle already
 * carries the NAME filter). With node 1 included (kRegChainIncludesNode1, an owner ruling), the
 * node count a complete chain holds is `held_components - 1`; `expected_nodes`,
 * `chain_observable`'s top-node rule and the install's cause all rest on that, so the constant is
 * not a free switch.
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>
#include <type_traits>

namespace yuzu::agent::registry_chain {

// -- Constants ---------------------------------------------------------------------------------

/// The floor between two event verifications of one watch. A starting value (File parity), moved
/// by the rig measurements; never derived from the path-verification interval, never zero.
inline constexpr std::chrono::milliseconds kRegChainFloor{5'000};
static_assert(kRegChainFloor.count() > 0, "a zero floor would let every signal launch at once");

/// The wall-clock budget one chain arm may spend opening nodes, separate from the shelter walk's.
/// It is longer than kRegHealthGrace and kRegCallerWaitBudget (50 ms each, spark_registry.cpp): an
/// establishment, re-arm or retry whose arm spends more than the grace is reported once as
/// "registry watch establishment pending past grace" (grace_check_locked), a Fault edge that
/// clears at the commit (a healthy/faulted flap, not a stuck fault). The budget is checked at the
/// top of each level, so one open that blocks is not bounded by it. Not changed here.
inline constexpr std::chrono::milliseconds kRegChainTraversalBudget{100};
static_assert(kRegChainTraversalBudget.count() > 0);

/// The deepest path (in components) the chain arms; deeper is `too_deep` and no node is opened.
/// The armed-node mask is a std::uint64_t; at most kRegChainMaxDepth - 1 = 63 nodes are armed (a
/// path of 64 components has 63 ancestors).
inline constexpr std::uint8_t kRegChainMaxDepth = 64;
static_assert(kRegChainMaxDepth <= 64, "the armed mask is a std::uint64_t");
static_assert(kRegChainMaxDepth + 1 <= std::numeric_limits<std::uint8_t>::max(),
              "held_components saturates at kRegChainMaxDepth + 1 and must never wrap a uint8_t");

/// Consecutive floors with owed debt and no launch before the watch is counted as starved.
inline constexpr std::uint32_t kRegChainDebtStarvedFloors = 3;
static_assert(kRegChainDebtStarvedFloors > 0);

/// Node 1 (the key directly under the root, the hottest node) is armed under every root kind
/// (owner ruling, 2026-12-01). See the banner: not a constant-only switch.
inline constexpr bool kRegChainIncludesNode1 = true;

// -- The chain result and the cause table ------------------------------------------------------

/// Whether a job armed a chain at all. A job built with `want_chain = true` reports Attempted on
/// every ok result (the root outcome included); anything else reports NotAttempted and the install
/// keeps what the watch already holds.
enum class ChainResult : std::uint8_t { NotAttempted, Attempted };

/// Why an installed chain is, or is not, complete. A closed set: counters and gauges are indexed by
/// it, so a value is never added, removed or moved without every consumer.
///   off              no chain by design (HKCR, an empty subkey, interval 0, the control off), and
///                    the value of a watch that never installed one
///   complete         every candidate node armed, nothing degraded, and a wait to deliver the
///                    signals (a Target at depth 1 has no candidate and needs none)
///   root             a root-held Ancestor result: zero nodes, complete for its depth
///   denied ...       the causes arm_chain or chain_observable can record. arm_chain records, in
///                    code order, too_deep (before it reserves anything), then exhausted (the
///                    reservation or the event), no_wait (the wait), and then per node, in turn:
///                    budget, exhausted (a short path table or resources), denied (an unusable
///                    cut, ERROR_INVALID_NAME), vanished or denied (the open), and notify_failed
///                    or exhausted (the registration). The FIRST cause recorded stays. The
///                    chain_observable refinement at the end of arm_chain, never a degrade of the
///                    arm itself, can replace it with denied_pair or top_unreadable (a node with
///                    no armed neighbour above it)
///   install_failed   the install degraded at its own entry
///   stale            a KEPT chain that no longer fits the new held depth: a complete, root or
///                    stale chain is measured by its node count, a kept partial chain by the held
///                    depth it was armed for (kept_chain_stale)
enum class ChainCause : std::uint8_t {
    off,
    complete,
    root,
    denied,
    denied_pair,
    top_unreadable,
    vanished,
    notify_failed,
    budget,
    exhausted,
    too_deep,
    no_wait,
    install_failed,
    stale,
};

/// The number of ChainCause values (a count, not a value).
inline constexpr std::size_t kChainCauseCount = static_cast<std::size_t>(ChainCause::stale) + 1;
static_assert(kChainCauseCount == 14);

/// A chain is PARTIAL when it cannot be relied on to see every rename above the watched key: every
/// cause except `off` (no chain by design), `complete` and `root`. Derived, never stored.
[[nodiscard]] constexpr bool is_partial(ChainCause c) noexcept {
    return c != ChainCause::off && c != ChainCause::complete && c != ChainCause::root;
}

/// Whether a PARTIAL cause is TRANSIENT: a failure that a second arm is likely to get past, as
/// opposed to one the watched path itself causes (so it would repeat). Used by two rules. First,
/// when an install replaces a complete (or root) chain with a partial one whose cause is transient,
/// the watch's next periodic verification, which carries and repairs a partial chain, is pulled
/// forward to about one floor from now instead of waiting the whole interval (once per partial
/// episode; see install_chain_locked). Second, `periodic_wants_chain` repairs a transient partial
/// chain at every periodic verification. It is a switch with no default over every cause, and the
/// model test pins the whole table, so a new cause forces a decision here.
///   transient  budget (the arm's time budget ran out), exhausted (a resource error, an
///              allocation failure or an unexpected throw), no_wait (the thread-pool wait could
///              not be created)
///   permanent  denied, denied_pair, top_unreadable (an access refusal), vanished (the ancestor was
///              absent), too_deep (the path is deeper than the chain), notify_failed (a
///              registration error that is NOT a resource error: resource errors are `exhausted`,
///              so what is left cannot be told from a persistent refusal), install_failed and
///              stale (not an arm failure: the install did not run, or the kept chain no longer
///              fits the depth). These two are classed here as not transient, so they are never
///              pulled forward, but `periodic_wants_chain` repairs them at every periodic
///              verification like a transient cause, because a re-arm clears them
/// What reaches `exhausted` in arm_chain: an open or notify answering ERROR_NO_SYSTEM_RESOURCES or
/// ERROR_NOT_ENOUGH_MEMORY; any failure to reserve the node vector or to create the chain event
/// (the test-hook injections at those stages and a CreateEventW failure); an allocation failure or
/// any throw out of the arm; and the deterministic ERROR_INVALID_DATA of a prefix that cannot be
/// cut. Any other resource-like code is `denied` (an open) or `notify_failed` (a registration). The
/// deterministic ERROR_INVALID_DATA case is harmless here: a permanent cause cannot have a complete
/// predecessor, and the pull needs one.
///   not partial  off, complete, root
[[nodiscard]] constexpr bool is_transient_partial(ChainCause c) noexcept {
    switch (c) {
    case ChainCause::budget:
    case ChainCause::exhausted:
    case ChainCause::no_wait:
        return true;
    case ChainCause::off:
    case ChainCause::complete:
    case ChainCause::root:
    case ChainCause::denied:
    case ChainCause::denied_pair:
    case ChainCause::top_unreadable:
    case ChainCause::vanished:
    case ChainCause::notify_failed:
    case ChainCause::too_deep:
    case ChainCause::install_failed:
    case ChainCause::stale:
        return false;
    }
    return false; // an out-of-range value is not transient
}

/// The static text a ChainPartial warn names for an installed chain's cause (never a path or a
/// name). A switch over every cause with a default-less shape, but NOT a compile-time guard: MSVC
/// does not warn about an unhandled enumerator here (C4061/C4062 are off), so an unhandled cause
/// reads as "unknown". The guards are the static_assert on kChainCauseCount above and the model
/// test that pins the exact text of every cause (test_spark_registry_chain.cpp). The non-partial
/// causes (off, complete, root) are never staged and read as "complete". Moved here from
/// spark_registry.cpp so that the text is compiled and tested on every platform.
[[nodiscard]] constexpr const char* chain_cause_text(ChainCause c) noexcept {
    switch (c) {
    case ChainCause::off:
    case ChainCause::complete:
    case ChainCause::root:
        return "complete";
    case ChainCause::denied:
        return "an ancestor could not be opened or watched";
    case ChainCause::denied_pair:
        return "two adjacent ancestors could not be opened or watched";
    case ChainCause::top_unreadable:
        return "the top ancestor could not be opened or watched";
    case ChainCause::vanished:
        return "an ancestor was absent when it was opened";
    case ChainCause::notify_failed:
        return "a notification could not be registered on an ancestor";
    case ChainCause::budget:
        return "the time budget for opening ancestors was spent";
    case ChainCause::exhausted:
        return "a resource was exhausted while arming the chain";
    case ChainCause::too_deep:
        return "the path is too deep for the chain";
    case ChainCause::no_wait:
        return "the chain has no wait to deliver its signals";
    case ChainCause::install_failed:
        return "the chain install failed";
    case ChainCause::stale:
        return "the installed chain no longer matches the held depth";
    }
    return "unknown";
}

// -- Install predicates ------------------------------------------------------------------------

/// The node count a COMPLETE chain holds for a result whose held key has `held` components: the
/// ancestors of the held key, with node 1 included. Zero for a root-held or root-outcome depth (a
/// plain `held - 1` would wrap the uint8_t to 255).
[[nodiscard]] constexpr std::uint8_t expected_nodes(std::uint8_t held) noexcept {
    return held == 0 ? std::uint8_t{0} : static_cast<std::uint8_t>(held - 1);
}

/// The keep tripwire: a result that attempted no chain is kept over the installed one, and that is
/// wrong when the installed chain was armed for a different depth than the result now holds. A
/// watch whose chain is `off` never installed one and is exempt at any depth.
///
/// The measure depends on the cause. A COMPLETE or ROOT chain, and a `stale` one, is measured by
/// its node count against `expected_nodes(held)`. A PARTIAL chain (any partial cause other than
/// `stale`) holds fewer nodes than that BY CONSTRUCTION, so its node count says nothing about the
/// depth: it is measured by `armed_held`, the held depth it was armed for, against `held`. A kept
/// partial chain armed for the current depth is therefore not stale at any node count (a permanent
/// partial chain is kept at every periodic verification once its warn is claimed). `stale` keeps
/// the count rule so that a stale chain stays stale until a replacement installs.
[[nodiscard]] constexpr bool kept_chain_stale(ChainCause installed, std::uint8_t nodes,
                                              std::uint8_t held, std::uint8_t armed_held) noexcept {
    if (installed == ChainCause::off)
        return false;
    if (is_partial(installed) && installed != ChainCause::stale)
        return armed_held != held;
    return nodes != expected_nodes(held);
}

/// Whether a KEEP that trips the tripwire starts a new episode and is counted: once per episode, so
/// a KEEP over a chain that is ALREADY `stale` re-marks it and does not count again. The install
/// marks the chain `stale` whenever `kept_chain_stale` holds and bumps `chain_kept_stale` only when
/// this holds as well.
[[nodiscard]] constexpr bool kept_chain_counts(ChainCause installed, std::uint8_t nodes,
                                               std::uint8_t held,
                                               std::uint8_t armed_held) noexcept {
    return kept_chain_stale(installed, nodes, held, armed_held) && installed != ChainCause::stale;
}

/// Whether a chain has armed nodes but no wait to deliver them: the nodes are registered and
/// nothing can ever wake the watch for them. The one definition, read by `install_cause` (the
/// `no_wait` cause) and by `periodic_wants_chain` (a missing wait is repairable whatever cause the
/// chain is recorded under). A chain of no node needs no wait.
[[nodiscard]] constexpr bool wait_missing(std::uint8_t nodes, bool has_wait) noexcept {
    return nodes > 0 && !has_wait;
}

/// The cause the install records for a result that attempted a chain, by PRECEDENCE, never by
/// the count first:
///   1. a degrade `arm_chain` recorded (`first_degrade` is any partial cause) always wins;
///   2. `root` for a root outcome that armed no node;
///   3. `no_wait` when nodes exist and the watch has no wait to deliver them (the one case where
///      the count matches and a delivery resource is missing);
///   4. `complete` when the count matches;
///   5. otherwise `stale`: a count mismatch no recorded degrade explains. Unreachable in
///      production (every other degrade leaves fewer nodes and records why); it is a partial
///      cause so the periodic rule repairs it, and never `complete`.
/// A `first_degrade` that is not partial (off, complete, root) means none was recorded.
[[nodiscard]] constexpr ChainCause install_cause(ChainCause first_degrade, std::uint8_t nodes,
                                                 std::uint8_t expected, bool has_wait,
                                                 bool root_outcome) noexcept {
    if (is_partial(first_degrade))
        return first_degrade;
    if (root_outcome && nodes == 0)
        return ChainCause::root;
    if (wait_missing(nodes, has_wait))
        return ChainCause::no_wait;
    if (nodes == expected)
        return ChainCause::complete;
    return ChainCause::stale;
}

/// Whether a verification result may enter the install at all, by what the result's fresh walk
/// reached. The root OUTCOME (`held` == 0: the fresh walk reached the hive root and holds no key)
/// describes the path, not the watch: it replaces a chain only for a watch that itself holds the
/// hive root, whose installed chain is zero nodes by construction. For a watch that holds a real
/// ancestor it must not install: `install_cause` would read the zero-node result as `root`, a
/// non-partial cause, over a chain that is still armed, retiring its nodes and hiding that the
/// shelter's chain was replaced by nothing. Only an Ancestor watch reaches the install with a root
/// outcome (a Target watch whose result is in Ancestor mode faults first), and the verdict table
/// decides a root outcome only for a root-held watch, so for any other it is a strike or an
/// excused delete. A refused result leaves the watch's chain untouched. Any result with `held`
/// above zero is admitted.
[[nodiscard]] constexpr bool root_outcome_admitted(std::uint8_t held, bool watch_root_held) noexcept {
    return held != 0 || watch_root_held;
}

/// Whether a PERIODIC verification (no event debt in its snapshot) must carry `want_chain`: only
/// for a partial chain, in either watch mode, and only when repairing it can help or has not yet
/// been reported. A TRANSIENT partial cause (`is_transient_partial`: the arm's time budget, a
/// resource error, no wait) can clear on a retry, so it repairs on every periodic verification. A
/// PERMANENT partial cause (the path itself causes it: denied, vanished, too deep, ...; `stale` and
/// `install_failed` are not of this kind and repair every time, see the body) is not expected to
/// clear on a retry, so re-arming it every interval would only cost K-1 opens and registrations on
/// an audited subtree each time; it repairs once, while `warned` (the watch's ChainPartial warn has
/// been claimed for logging, `RegWatch::chain_partial_warned`) is still false, because the warn of
/// the establishment inside watch() itself is destroyed unread (a later, sweeper-side establishment
/// claims its own) and the repair's install is what stages the line
/// that logs it. The cost of that choice: once warned, a permanent partial chain is NOT
/// re-attempted by a periodic verification, so a cause that later clears (an ACL loosened, an
/// ancestor reappearing) is picked up only by what else re-arms the chain: an event verification
/// (a signal from a still-armed node), a fire's re-arm, a Deferred retry, a shelter move, a fresh
/// watch() or an agent restart. "Once" is not absolute: a warn claim the hold-off refuses (a
/// second line inside kRegWarnHoldOff) or a staged line that is dropped leaves `warned` false, and
/// the watch then repairs at every check until a claim succeeds. A periodic retry for permanent
/// causes is deferred (a precondition for enabling the check by default). A complete chain is right
/// while the held key is unchanged, and re-arming it would cost the same every interval. An
/// Ancestor-mode verdict that MOVES the shelter installs nothing from the verification: it stages
/// an ordinary re-arm, which builds the chain for the new shelter (#9604), so no chain is kept
/// across a move.
///
/// `wait_is_missing` (the watch holds armed nodes and no wait: `wait_missing(nodes, has_wait)`)
/// makes any PARTIAL chain repair at every check, whatever its recorded cause. The recorded cause
/// is one value, by precedence (`install_cause`), so a permanent cause that arm_chain's
/// observability refinement recorded over a failed wait creation hides the transient failure:
/// without this term a warned `top_unreadable` chain whose wait could not be created would keep its
/// registered nodes deaf until another route re-armed it, which is more than the permanent gap
/// itself costs. The repair creates the wait (`create_chain_wait` is asked for whenever the watch
/// has none), so the term goes false after one successful repair and the permanent cause is then
/// treated as above. It never makes a chain that is not partial repair. The one cutoff case it does
/// not reach is a transient cutoff (the time budget, a resource error) that arm_chain met AFTER a
/// permanent cause was already recorded: the first cause is kept, the later one is not recorded,
/// and a chain left shorter than the permanent cause alone would leave it is repaired only as the
/// paragraph above says (deferred with the permanent-cause retry).
[[nodiscard]] constexpr bool periodic_wants_chain(ChainCause installed, bool warned,
                                                  bool wait_is_missing) noexcept {
    // `stale` (a kept chain that no longer fits the held depth) and `install_failed` (an install
    // that threw) are not caused by the path: a re-arm builds a fresh chain and clears them, so
    // they repair on every periodic verification like a transient cause.
    return is_partial(installed) &&
           (is_transient_partial(installed) || installed == ChainCause::stale ||
            installed == ChainCause::install_failed || wait_is_missing || !warned);
}

// -- The held check (#9604) --------------------------------------------------------------------
//
// An event verification can be answered on the handles the watch already holds: re-register the
// chain nodes whose notification completed, then read the held target's name once. The mechanism
// (spark_registry.cpp: HeldVerifyJob, resolve_held_locked) does the OS calls; these are its three
// decisions, as functions of values only.

/// Whether a due event verification may be answered on the held handles. Only a Target watch
/// (`target_mode`) whose installed chain is `complete` (a partial chain has levels nothing
/// signals, and is repaired by the by-path check) and whose commit recorded a name to compare the
/// held name with (`named`). `set_intact` is false once a held check has run on the installed
/// chain and not answered Same: its per-node registrations are then in an unknown state, and no
/// further held check runs until a new chain is installed.
[[nodiscard]] constexpr bool held_check_eligible(bool target_mode, ChainCause installed, bool named,
                                                 bool set_intact) noexcept {
    return target_mode && installed == ChainCause::complete && named && set_intact;
}

/// The nodes a held check re-registers, from the mask of the nodes whose own event was signalled
/// (bit i = the i-th node of the chain set): exactly those, bounded by the node count. A node
/// whose registration is still pending is NOT re-registered (a second call would add a wait that
/// is released only when the handle closes).
[[nodiscard]] constexpr std::uint64_t held_reregister_mask(std::uint64_t fired,
                                                           std::size_t node_count) noexcept {
    return node_count >= 64 ? fired : fired & ((std::uint64_t{1} << node_count) - 1);
}

/// What a held check answered. Only `Same` settles; every other value falls through to the
/// by-path event verification.
enum class HeldAnswer : std::uint8_t {
    Same,
    NoResult,       ///< the job produced no result
    NoFiredNode,    ///< no node's own event was signalled: the wake is not explained
    RegisterFailed, ///< a fired node could not be registered again
    NameUnreadable, ///< the held target's name could not be read
    NameDiffers,    ///< the held target's name is not the commit-time name
};

/// The held check's verdict. `fired` is the re-register mask, `registered` the nodes that were
/// registered again; `name_equal` is read only when `name_read`.
[[nodiscard]] constexpr HeldAnswer held_answer(bool has_result, std::uint64_t fired,
                                               std::uint64_t registered, bool name_read,
                                               bool name_equal) noexcept {
    if (!has_result)
        return HeldAnswer::NoResult;
    if (fired == 0)
        return HeldAnswer::NoFiredNode;
    if (registered != fired)
        return HeldAnswer::RegisterFailed;
    if (!name_read)
        return HeldAnswer::NameUnreadable;
    return name_equal ? HeldAnswer::Same : HeldAnswer::NameDiffers;
}

// -- Observability -----------------------------------------------------------------------------

/// What `chain_observable` answers: whether every rename above the watched key is seen by some
/// armed node, and the cause to record (`complete` when every node is armed).
struct ChainObservability {
    bool observable{true};
    ChainCause cause{ChainCause::complete};
    friend constexpr bool operator==(const ChainObservability&, const ChainObservability&) = default;
};

/// The observability rule over the ARMED mask (bit k-1 = node k armed) of a chain of `node_count`
/// nodes: node k must be armed OR node k-1 armed (a parent handle sees its child's rename, and a
/// handle sees its own key's); node 1 has no node above it, so it must be armed.
///   - node 1 unarmed                 -> not observable, `top_unreadable` (reported first when node
///                                       2 is unarmed too)
///   - two consecutive nodes unarmed  -> not observable, `denied_pair`
///   - any single unarmed node        -> observable and partial, `denied`
///   - every node armed, or none      -> observable, `complete`
/// A proof for a LINK-FREE path only: a node opened through a followed registry link holds the
/// link's target, and at a link whose configured parent is unarmed the mask over-reports (design
/// record 3.2). Bits at or above `node_count` are ignored. A `node_count` above kRegChainMaxDepth
/// is `too_deep` and never observable; that constant counts COMPONENTS and a chain has one node
/// fewer, so the branch is unreachable from arm_chain, which refuses a path of
/// kRegChainMaxDepth + 1 components first and arms no node for it.
[[nodiscard]] constexpr ChainObservability chain_observable(std::uint64_t armed_mask,
                                                            std::uint8_t node_count) noexcept {
    if (node_count > kRegChainMaxDepth)
        return {false, ChainCause::too_deep};
    if (node_count == 0)
        return {true, ChainCause::complete};
    const auto armed = [armed_mask](unsigned k) noexcept { return ((armed_mask >> (k - 1)) & 1u) != 0; };
    if (!armed(1))
        return {false, ChainCause::top_unreadable};
    bool any_gap = false;
    for (unsigned k = 2; k <= node_count; ++k) {
        if (!armed(k) && !armed(k - 1))
            return {false, ChainCause::denied_pair};
        if (!armed(k))
            any_gap = true;
    }
    return {true, any_gap ? ChainCause::denied : ChainCause::complete};
}

// -- Component counting and the k-th cut -------------------------------------------------------

namespace detail {

template <class Ch>
[[nodiscard]] constexpr std::uint8_t held_components_impl(std::basic_string_view<Ch> path) noexcept {
    if (path.empty())
        return 0;
    constexpr std::size_t kSaturation = std::size_t{kRegChainMaxDepth} + 1;
    std::size_t n = 1;
    for (const Ch c : path) {
        if (c == static_cast<Ch>('\\')) {
            ++n;
            if (n >= kSaturation) {
                n = kSaturation;
                break;
            }
        }
    }
    return static_cast<std::uint8_t>(n);
}

template <class Ch>
[[nodiscard]] constexpr bool prefix_cut_usable_impl(std::basic_string_view<Ch> path,
                                                    std::size_t cut) noexcept {
    // `cut < path.size()` also keeps `path[cut - 1]` in range; kPrefixNone is the largest size_t.
    return cut != 0 && cut < path.size() && path[cut - 1] != static_cast<Ch>('\\');
}

template <class Ch>
[[nodiscard]] constexpr std::size_t prefix_end_impl(std::basic_string_view<Ch> path, std::size_t k) noexcept {
    if (k == 0)
        return static_cast<std::size_t>(-1);
    std::size_t seen = 0;
    for (std::size_t i = 0; i < path.size(); ++i) {
        if (path[i] == static_cast<Ch>('\\') && ++seen == k)
            return i;
    }
    return static_cast<std::size_t>(-1);
}

} // namespace detail

/// "No such cut": what `prefix_end` answers for k = 0, for the full path (the watched key is not a
/// node) and beyond it. Equal to std::string_view::npos.
inline constexpr std::size_t kPrefixNone = static_cast<std::size_t>(-1);

/// The component count of a key path: its backslash separators plus one, zero for the empty path
/// (the root-held case). SATURATES at kRegChainMaxDepth + 1 (65) before the narrowing store, so the
/// field never wraps: a stored 65 means "65 or more components" and is `too_deep`. The wide
/// overload is the one the mechanism's opens use and `arm_chain` cuts; the narrow one serves the
/// shelter walk's UTF-8 path (a backslash is a single byte there, never a continuation byte), and
/// the two agree on every input.
[[nodiscard]] constexpr std::uint8_t held_components(std::wstring_view path) noexcept {
    return detail::held_components_impl(path);
}
[[nodiscard]] constexpr std::uint8_t held_components(std::string_view path) noexcept {
    return detail::held_components_impl(path);
}

/// The k-th cut (k from 1): the index of the k-th separator, so `path.substr(0, prefix_end(path,
/// k))` is the configured prefix `arm_chain` opens as node k. kPrefixNone for k = 0, for k at or
/// past the component count, and for fewer than k separators. A doubled or leading separator makes
/// the cut whatever the k-th separator yields (an EMPTY prefix at index 0, or a prefix that ends in
/// a separator): `prefix_cut_usable` is the question arm_chain asks of every cut before it opens
/// it.
[[nodiscard]] constexpr std::size_t prefix_end(std::wstring_view path, std::size_t k) noexcept {
    return detail::prefix_end_impl(path, k);
}
[[nodiscard]] constexpr std::size_t prefix_end(std::string_view path, std::size_t k) noexcept {
    return detail::prefix_end_impl(path, k);
}

/// Whether the cut `prefix_end` returned names a prefix that may be opened as a chain node: the cut
/// exists, it is not at index 0, and the component that ends at it is not empty (the character
/// before the cut is not a separator). Index 0 is the empty prefix, a key that starts with a
/// backslash: opening it, `RegOpenKeyExW(root, L"")`, returns the predefined root, and an open of
/// that pseudo-handle completes every notification pending on it (rig-measured, per the comments
/// at `held_is_hive_root` and in probe_once's ancestor walk in spark_registry.cpp), so arm_chain
/// refuses it before the open. A doubled separator (`A\\B`) gives a prefix that ends in a
/// separator, refused the same way. A refused cut is a `denied` degrade with ERROR_INVALID_NAME
/// and stops the arm; the nodes before it stay armed and the cause is partial, so `expected_nodes`
/// (which counts every configured cut) is never read as complete against fewer nodes. The last
/// component of a path is the watched key's own and is never a node. A TRAILING separator is not
/// refused: for `A\B\` the cuts are `A` and `A\B`, and the last one names the watched key itself,
/// so it is armed as a redundant node: a name-only notification on the watched key itself, which
/// adds signals for changes among that key's own children (extra, harmless verifications). On one
/// Windows rig an open of `Software\` under HKCU succeeded (RegOpenKeyExW, read only), and so
/// did a doubled separator; a leading separator failed with ERROR_BAD_PATHNAME. Only the open
/// was probed: how the notification behaves on such a path is not measured.
[[nodiscard]] constexpr bool prefix_cut_usable(std::wstring_view path, std::size_t cut) noexcept {
    return detail::prefix_cut_usable_impl(path, cut);
}
[[nodiscard]] constexpr bool prefix_cut_usable(std::string_view path, std::size_t cut) noexcept {
    return detail::prefix_cut_usable_impl(path, cut);
}

// -- Chain debt --------------------------------------------------------------------------------

using ChainClock = std::chrono::steady_clock;
using ChainTime = ChainClock::time_point;

/// The chain debt of one watch: plain scalars that persist across loss, drain, retry and
/// re-establishment (the watch carries them, not the chain). Chain debt says "an ancestor signalled
/// and no DECIDED verification has looked since"; it is distinct from resync debt (`needs_resync`),
/// which says "Guardian must re-read this key". Nothing but a decided harvest changes `settled`:
/// staging, launching, a refused or failed launch and a plain commit never clear it.
///
/// Every write of a debt scalar goes through the functions below, except one: the sweeper's "due,
/// no lane room" row writes `due_at = now + sweep_cadence()` directly (row 3 of the ROWS legend).
///
/// Invariants the transitions keep (and the L1 cases assert): `settled <= gen`; `snap == 0 ||
/// (settled < snap && snap <= gen)`; `owed() == (gen != settled)`; `settled` and `gen` never
/// decrease. The fourth, `snap != 0` implies an event verification is staged or outstanding, is the
/// caller's: a snapshot-consuming site that clears the purpose flag must also consume `snap`.
struct ChainDebt {
    std::uint64_t gen{0};     ///< bumped by every signal
    std::uint64_t settled{0}; ///< highest gen covered by a DECIDED harvest of an event verification
    std::uint64_t snap{0};    ///< gen captured when the outstanding event verification was STAGED (0 = none)
    ChainTime due_at{};       ///< earliest next event launch
    ChainTime last_launch_at{}; ///< floor anchor: the last event verification that STARTED

    [[nodiscard]] constexpr bool owed() const noexcept { return gen != settled; }
    friend constexpr bool operator==(const ChainDebt&, const ChainDebt&) = default;
};
static_assert(std::is_trivially_copyable_v<ChainDebt>, "the debt is plain scalars, copied by value");
static_assert(!ChainDebt{}.owed(), "a fresh watch owes nothing");

namespace detail {

/// `max(now, last_launch_at + floor)`: the earliest launch that keeps the floor between two event
/// verifications of one watch. A `last_launch_at` equal to the clock's epoch means "never launched"
/// (the default; the same convention as the File mechanism's floored()), so such a watch is due at
/// `now`: without the guard, in the first `floor` after the epoch (boot, for steady_clock) the
/// anchor plus the floor would sit in the future and delay the first event verification by up to a
/// floor. A launch recorded at exactly the epoch tick is not possible in practice.
[[nodiscard]] constexpr ChainTime floor_due(const ChainDebt& d, ChainTime now,
                                            std::chrono::milliseconds floor) noexcept {
    if (d.last_launch_at == ChainTime{})
        return now;
    const ChainTime anchored = d.last_launch_at + floor;
    return anchored > now ? anchored : now;
}

} // namespace detail

/// Row 1, a signal (an ancestor's name notification): `++gen`, and when the watch was not already
/// owing, `due_at = max(now, last_launch_at + floor)`. A signal while debt is owed restamps
/// nothing: the standing `due_at` already covers it. Touches no other field.
constexpr void note_signal(ChainDebt& d, ChainTime now, std::chrono::milliseconds floor) noexcept {
    const bool owed_before = d.owed();
    ++d.gen;
    if (!owed_before)
        d.due_at = detail::floor_due(d, now, floor);
}

/// Row 2, an event verification is STAGED: `due_at = now + seed` FIRST (so a staging that fails can
/// never spin), then `snap = gen`. Settles nothing and never writes `last_launch_at`.
constexpr void stage(ChainDebt& d, ChainTime now, std::chrono::milliseconds seed) noexcept {
    d.due_at = now + seed;
    d.snap = d.gen;
}

/// Row 4, an event verification LAUNCHED (admitted to a worker): `last_launch_at = now`, whether or
/// not the target fired meanwhile. A periodic verification never calls this.
constexpr void launched(ChainDebt& d, ChainTime now) noexcept {
    d.last_launch_at = now;
}

/// The snapshot is void: no decided harvest will consume it. `snap = 0` and `due_at = max(now,
/// last_launch_at + floor)`. The restamp is what keeps the floor across a strike, a worker
/// exception, a recommit, a fault and a fire-converted cycle: row 2 pre-wrote `due_at = now + seed`
/// and row 1 does not restamp while debt is owed, so a bare `snap = 0` would let the next commit be
/// followed by an immediate restage. `gen` and `settled` are untouched, so the debt stays owed. The
/// caller guards on `snap != 0` (rows 7 to 9; row 6 when its install failed).
constexpr void void_snapshot(ChainDebt& d, ChainTime now, std::chrono::milliseconds floor) noexcept {
    d.snap = 0;
    d.due_at = detail::floor_due(d, now, floor);
}

/// Row 6 (iii) and (vi), a DECIDED harvest of an event verification whose install installed:
/// `settled = max(settled, snap)` (never lower it), `snap = 0`, and when a trailing signal left
/// debt owed, `due_at = max(now, last_launch_at + floor)`. The caller guards on `snap != 0`: a
/// periodic harvest settles nothing. A decided harvest whose install FAILED calls `void_snapshot`
/// instead, so the debt stays owed over a chain that may be deaf.
constexpr void settle_decided(ChainDebt& d, ChainTime now, std::chrono::milliseconds floor) noexcept {
    d.settled = d.settled > d.snap ? d.settled : d.snap;
    d.snap = 0;
    if (d.owed())
        d.due_at = detail::floor_due(d, now, floor);
}

/// The snapshot-consuming step of a FIRE-CONVERTED job: the target fired while a verification was
/// staged or outstanding, so the job is the watch's re-arm and is never judged as a verification.
/// `void_snapshot` guarded on `snap != 0`: a converted PERIODIC job (`snap == 0`) owed nothing, so
/// it must leave EVERY debt scalar untouched, `due_at` included (an unguarded restamp would move a
/// standing `due_at` for a job that never advanced the launch anchor).
///
/// Called by the three snapshot-consuming sites, so the guard is one copy that Linux tests and each
/// site can be pinned to call: row 10 (`resolve_probe_locked`, right after the purpose flag is
/// exchanged, for all of 10b, 10c and 10e), row 5b (the `!armed && verify_probe` conversion in
/// `reconcile_probe_launches_locked`, through the shared refusal helper) and row 5c (`on_fire`'s
/// Deferred arm). All three sites call it (spark_registry.cpp: resolve_probe_locked, the refusal
/// helper of reconcile_probe_launches_locked, and on_fire's Deferred arm).
constexpr void fire_converted_void(ChainDebt& d, ChainTime now, std::chrono::milliseconds floor) noexcept {
    if (d.snap != 0)
        void_snapshot(d, now, floor);
}

// -- Decided-move re-arm budget (#10167) -------------------------------------------------------
//
// A Target watch whose key was decided moved, re-pointed or lost is re-armed at once instead of
// after the backend retry delay, while this budget has a token. Without the budget a rename loop
// would drive one re-arm, and its audit records, per rename.

/// The at-once re-arms one watch may spend before a token has to be refilled.
inline constexpr std::uint8_t kRegMoveBurst = 3;

/// One per watch. A commit never resets it: a successful re-arm is exactly what a rename loop
/// produces. `since` is the instant the next refill is counted from; `hold_moves` shifts it forward
/// by the time spent held, so it can lie ahead of the clock. `held_until` is the end of the latest
/// hold.
struct MoveBudget {
    std::uint8_t spent{0};
    ChainTime since{};
    ChainTime held_until{};
};
static_assert(std::is_trivially_copyable_v<MoveBudget>);

/// Gives back one token per whole `refill` elapsed since `since`; the part period stays counted.
constexpr void refill_moves(MoveBudget& b, ChainTime now,
                            std::chrono::milliseconds refill) noexcept {
    if (b.spent != 0 && refill.count() > 0 && now > b.since) {
        const auto whole = (now - b.since) / refill;
        if (whole >= b.spent) {
            b.spent = 0;
        } else {
            b.spent = static_cast<std::uint8_t>(b.spent - whole);
            b.since += whole * refill;
        }
    }
}

/// Takes a token if one is free, after refilling.
[[nodiscard]] constexpr bool take_move(MoveBudget& b, ChainTime now,
                                       std::chrono::milliseconds refill) noexcept {
    refill_moves(b, now, refill);
    if (b.spent >= kRegMoveBurst)
        return false;
    if (b.spent == 0)
        b.since = (std::max)(now, b.held_until);
    ++b.spent;
    return true;
}

/// No token accrues from `now` to `until`, the end of the watch's backend retry delay. Without
/// this a rename loop would get one delayed retry AND one at-once re-arm per refill period. Credit
/// earned before `now` is kept: whole tokens are given back here, and the part period resumes at
/// `until`. A hold that overlaps an earlier one adds only the time past it.
constexpr void hold_moves(MoveBudget& b, ChainTime now, ChainTime until,
                          std::chrono::milliseconds refill) noexcept {
    refill_moves(b, now, refill);
    const ChainTime from = (std::max)(now, b.held_until);
    if (until <= from)
        return;
    if (b.spent != 0)
        b.since += until - from;
    b.held_until = until;
}

} // namespace yuzu::agent::registry_chain
