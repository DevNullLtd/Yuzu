/**
 * spark_registry_chain.hpp - the pure half of the Registry ancestor event chain (#7877 R3 PR-A).
 *
 * WHAT THIS IS. The Registry mechanism (spark_registry.cpp, Windows only) watches a key and, with
 * the chain, also holds a NAME-only change notification on every configured ancestor of it (the
 * "chain nodes", c1 to c(K-1) for a path of K components), so that a rename or delete above the
 * watched key is an event and not only something the sampled verification finds. This header holds
 * the part of that design that is a function of plain values: the constants, the cause table, and
 * the predicates the install and the periodic rule consult. It names no OS type, allocates
 * nothing, takes no lock and makes no OS call, so it compiles on every platform and is exercised
 * on Linux and macOS by tests/unit/test_spark_registry_chain.cpp (cases tagged
 * [spark][mechanism][7877]). The same shape as spark_registry_verdict.hpp.
 *
 * WHAT IT IS NOT. It holds no state transition. The chain-debt record and its transitions are a
 * separate, later part of this header's design; the verdict header promises no state transitions
 * (its banner), which is why the chain is a header of its own. Nothing here decides a verdict, arms
 * a handle or touches a RegWatch: spark_registry.cpp does that under its lock and calls these
 * functions for the arithmetic. Everything here is private to agents/core/src.
 *
 * Counts. A "component" is one backslash-separated part of a configured key path. A path of K
 * components has K-1 candidate chain nodes (its ancestors; the watched key's own handle already
 * carries the NAME filter). With node 1 included (kRegChainIncludesNode1, owner ruling D9), the
 * node count a complete chain holds is `held_components - 1`; `expected_nodes`,
 * `chain_observable`'s top-node rule and the install's cause all rest on that, so the constant is
 * not a free switch (design record FU4).
 */
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>

namespace yuzu::agent::registry_chain {

// -- Constants ---------------------------------------------------------------------------------

/// The floor between two event verifications of one watch. A starting value (File parity), moved
/// by the rig measurements; never derived from the path-verification interval, never zero.
inline constexpr std::chrono::milliseconds kRegChainFloor{5'000};
static_assert(kRegChainFloor.count() > 0, "a zero floor would let every signal launch at once");

/// The wall-clock budget one chain arm may spend opening nodes, separate from the shelter walk's.
inline constexpr std::chrono::milliseconds kRegChainTraversalBudget{100};
static_assert(kRegChainTraversalBudget.count() > 0);

/// The deepest path (in components) the chain arms; deeper is `too_deep` and no node is opened.
/// The armed-node mask is a std::uint64_t, so this is also the widest chain.
inline constexpr std::uint8_t kRegChainMaxDepth = 64;
static_assert(kRegChainMaxDepth <= 64, "the armed mask is a std::uint64_t");
static_assert(kRegChainMaxDepth + 1 <= std::numeric_limits<std::uint8_t>::max(),
              "held_components saturates at kRegChainMaxDepth + 1 and must never wrap a uint8_t");

/// Consecutive floors with owed debt and no launch before the watch is counted as starved.
inline constexpr std::uint32_t kRegChainDebtStarvedFloors = 3;
static_assert(kRegChainDebtStarvedFloors > 0);

/// Node 1 (the key directly under the root, the hottest node) is armed under every root kind
/// (owner ruling D9, 2026-12-01). See the banner: not a constant-only switch.
inline constexpr bool kRegChainIncludesNode1 = true;

// -- The chain result and the cause table ------------------------------------------------------

/// Whether a job armed a chain at all. A job built with `want_chain = true` reports Attempted on
/// every ok result (the root outcome included); anything else reports NotAttempted and the install
/// keeps what the watch already holds.
enum class ChainResult : std::uint8_t { NotAttempted, Attempted };

/// Why an installed chain is, or is not, complete. A closed set: counters and gauges are indexed by
/// it, so a value is never added, removed or moved without every consumer.
///   off              no chain by design (HKCR, an empty subkey, interval 0, the control off), and the
///                    value of a watch that never installed one
///   complete         every candidate node armed, nothing degraded, and a wait to deliver the signals
///                    (a Target at depth 1 has no candidate and needs none)
///   root             a root-held Ancestor result: zero nodes, complete for its depth
///   denied ...       the degrades arm_chain records, in the design record's order
///   install_failed   the install degraded at its own entry
///   stale            a KEPT chain whose node count no longer matches the new held depth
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

/// The mode a watch is in, as far as the periodic rule needs it. Mirrors the mechanism's own
/// two-value enum (a Target watch holds its configured key; an Ancestor watch holds the nearest
/// existing ancestor of an absent key); spark_registry.cpp maps its enum onto this one at the one
/// call site, so this header does not name an enum that only exists in a Windows translation unit.
enum class ChainWatchMode : std::uint8_t { Target, Ancestor };

/// A chain is PARTIAL when it cannot be relied on to see every rename above the watched key: every
/// cause except `off` (no chain by design), `complete` and `root`. Derived, never stored.
[[nodiscard]] constexpr bool is_partial(ChainCause c) noexcept {
    return c != ChainCause::off && c != ChainCause::complete && c != ChainCause::root;
}

// -- Install predicates ------------------------------------------------------------------------

/// The node count a COMPLETE chain holds for a result whose held key has `held` components: the
/// ancestors of the held key, with node 1 included. Zero for a root-held or root-outcome depth (a
/// plain `held - 1` would wrap the uint8_t to 255).
[[nodiscard]] constexpr std::uint8_t expected_nodes(std::uint8_t held) noexcept {
    return held == 0 ? std::uint8_t{0} : static_cast<std::uint8_t>(held - 1);
}

/// The keep tripwire: a result that attempted no chain is kept over the installed one, and that is
/// wrong when the installed chain's node count no longer matches the new held depth. A watch whose
/// chain is `off` never installed one and is exempt at any depth.
[[nodiscard]] constexpr bool kept_chain_stale(ChainCause installed, std::uint8_t nodes,
                                              std::uint8_t held) noexcept {
    return installed != ChainCause::off && nodes != expected_nodes(held);
}

/// The cause the install records for a result that attempted a chain, by PRECEDENCE, never by the
/// count first:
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
    if (nodes > 0 && !has_wait)
        return ChainCause::no_wait;
    if (nodes == expected)
        return ChainCause::complete;
    return ChainCause::stale;
}

/// Whether a PERIODIC verification (no event debt in its snapshot) must carry `want_chain`. An
/// Ancestor-mode verdict can MOVE the shelter, and a chain kept across that move would miss every
/// node between the old and the new shelter with nothing marking it partial, so it always does;
/// a Target-mode watch re-arms only a partial chain (a complete one is right while the held key is
/// unchanged, and re-arming it would cost K-1 opens on an audited subtree every interval).
[[nodiscard]] constexpr bool periodic_wants_chain(ChainWatchMode mode, ChainCause installed) noexcept {
    return mode == ChainWatchMode::Ancestor || is_partial(installed);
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
///   - node 1 unarmed                 -> not observable, `top_unreadable` (reported first when
///                                       node 2 is unarmed too)
///   - two consecutive nodes unarmed  -> not observable, `denied_pair`
///   - any single unarmed node        -> observable and partial, `denied`
///   - every node armed, or none      -> observable, `complete`
/// A proof for a LINK-FREE path only: a node opened through a followed registry link holds the
/// link's target, and at a link whose configured parent is unarmed the mask over-reports (design
/// record 3.2). Bits at or above `node_count` are ignored; more than kRegChainMaxDepth nodes is
/// `too_deep` and never observable.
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

/// The k-th cut (k from 1): the index of the k-th separator, so `path.substr(0, prefix_end(path, k))`
/// is the configured prefix `arm_chain` opens as node k. kPrefixNone for k = 0, for k at or past the
/// component count, and for fewer than k separators. A doubled or trailing separator is not
/// specified here: the cut is whatever the k-th separator yields, and an open that fails at that
/// prefix is a degrade, never a fault.
[[nodiscard]] constexpr std::size_t prefix_end(std::wstring_view path, std::size_t k) noexcept {
    return detail::prefix_end_impl(path, k);
}
[[nodiscard]] constexpr std::size_t prefix_end(std::string_view path, std::size_t k) noexcept {
    return detail::prefix_end_impl(path, k);
}

} // namespace yuzu::agent::registry_chain
