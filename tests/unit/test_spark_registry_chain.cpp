// test_spark_registry_chain.cpp - the pure half of the Registry ancestor event chain
// (agents/core/src/spark_registry_chain.hpp, #7877 R3 PR-A, commit A-1). Cross-platform: the
// header names no Windows type, so this runs on Linux and macOS as well as Windows, which keeps
// the chain's constants, cause table and predicates compiled and exercised off the one platform
// whose translation unit (spark_registry.cpp) will include it. Tagged like the verdict tests
// ([spark][mechanism][7877]) so it runs in agent shard D on every OS.
//
// This file holds the cases L2, L3, L6, L7 and L8 of the design record. The chain-debt table
// (L1) is a later commit and is not here.
//
// Each case names the mutation that would break it.

#include "spark_registry_chain.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

using namespace yuzu::agent::registry_chain;

namespace {

/// Every ChainCause value, in declaration order.
std::vector<ChainCause> all_causes() {
    std::vector<ChainCause> v;
    for (std::size_t i = 0; i < kChainCauseCount; ++i)
        v.push_back(static_cast<ChainCause>(i));
    return v;
}

/// Widen an ASCII string (the test inputs are ASCII, so a char-wise widen is exact).
std::wstring widen(const std::string& s) {
    return std::wstring(s.begin(), s.end());
}

/// `n` components "c0\c1\...\c(n-1)".
std::string path_of(std::size_t n) {
    std::string p;
    for (std::size_t i = 0; i < n; ++i) {
        if (i != 0)
            p += '\\';
        p += 'c';
        p += std::to_string(i);
    }
    return p;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// L2: the floor and the other constants
// ---------------------------------------------------------------------------------------------

TEST_CASE("Registry chain L2: the floor is a positive constant, never derived from a flag",
          "[spark][mechanism][7877]") {
    // Mutation M10 (L2 leg): the floor read from path_verify_ms_ or 0 -> either the header's
    // static_assert fails to build or this value check goes red. A zero floor lets every signal
    // launch an event verification at once.
    // (The header carries the compile-time static_assert; this is the runtime half, so the
    // pin still goes red at case level if that static_assert is ever dropped with the value.)
    CHECK(kRegChainFloor > std::chrono::milliseconds{0});
    CHECK(kRegChainFloor == std::chrono::milliseconds{5'000}); // File parity; P6 and P10 move it
}

TEST_CASE("Registry chain L2: the other constants hold their ruled values", "[spark][mechanism][7877]") {
    static_assert(kRegChainTraversalBudget.count() > 0);
    CHECK(kRegChainTraversalBudget == std::chrono::milliseconds{100});
    CHECK(kRegChainMaxDepth == 64);
    CHECK(kRegChainDebtStarvedFloors == 3);
    // D9 (ruled 2026-12-01): node 1 is armed under every root kind. expected_nodes, the
    // top-node rule of chain_observable and the L7 and L8 expectations below all take node 1 as
    // a candidate, so flipping this constant alone is not a switch (design record FU4): this
    // pin fails first.
    static_assert(kRegChainIncludesNode1);
    CHECK(kRegChainIncludesNode1);
    // The armed mask is a std::uint64_t and the saturated component count must fit a uint8_t.
    static_assert(kRegChainMaxDepth <= 64);
    static_assert(kRegChainMaxDepth + 1 <= 255);
}

TEST_CASE("Registry chain L2: the cause table is closed and ordered", "[spark][mechanism][7877]") {
    // The counters of a later commit are indexed by cause; a value added or moved silently
    // shifts every one of them.
    CHECK(kChainCauseCount == 14);
    CHECK(static_cast<std::size_t>(ChainCause::off) == 0);
    CHECK(static_cast<std::size_t>(ChainCause::stale) == kChainCauseCount - 1);
    CHECK(static_cast<std::uint8_t>(ChainResult::NotAttempted) != static_cast<std::uint8_t>(ChainResult::Attempted));
}

// ---------------------------------------------------------------------------------------------
// L3: chain_observable over every mask up to 8 nodes
// ---------------------------------------------------------------------------------------------

namespace {
/// The rule restated independently of the header (3.2): node k is armed OR node k-1 is armed,
/// and node 1 has no node above it so it must be armed. `armed(k)` is bit k-1.
ChainObservability oracle_observable(std::uint64_t mask, unsigned n) {
    const auto armed = [&](unsigned k) { return ((mask >> (k - 1)) & 1u) != 0; };
    if (n == 0)
        return {true, ChainCause::complete};
    if (!armed(1))
        return {false, ChainCause::top_unreadable};
    bool any_gap = false;
    for (unsigned k = 2; k <= n; ++k) {
        if (!armed(k) && !armed(k - 1))
            return {false, ChainCause::denied_pair};
        if (!armed(k))
            any_gap = true;
    }
    return {true, any_gap ? ChainCause::denied : ChainCause::complete};
}
} // namespace

TEST_CASE("Registry chain L3: chain_observable agrees with the rule on every mask up to 8 nodes",
          "[spark][mechanism][7877]") {
    for (unsigned n = 0; n <= 8; ++n) {
        for (std::uint64_t mask = 0; mask < (std::uint64_t{1} << n); ++mask) {
            const auto got = chain_observable(mask, static_cast<std::uint8_t>(n));
            const auto want = oracle_observable(mask, n);
            INFO("n=" << n << " mask=" << mask);
            CHECK(got.observable == want.observable);
            CHECK(got.cause == want.cause);
        }
    }
}

TEST_CASE("Registry chain L3: the named shapes", "[spark][mechanism][7877]") {
    SECTION("zero nodes is complete and observable") {
        const auto r = chain_observable(0, 0);
        CHECK(r.observable);
        CHECK(r.cause == ChainCause::complete);
    }
    SECTION("every node armed is complete") {
        const auto r = chain_observable(0b1111, 4);
        CHECK(r.observable);
        CHECK(r.cause == ChainCause::complete);
    }
    SECTION("a single unarmed node below the top is observable through its parent, cause denied") {
        // Nodes 1 and 3 armed, node 2 unarmed: node 2's rename is seen by armed node 1.
        const auto r = chain_observable(0b101, 3);
        CHECK(r.observable);
        CHECK(r.cause == ChainCause::denied);
    }
    SECTION("two consecutive unarmed nodes are denied_pair and unobservable") {
        // Mutation: the pair rule dropped -> a rename of node 3 is reported observable.
        const auto r = chain_observable(0b10001, 5); // nodes 2, 3, 4 unarmed
        CHECK_FALSE(r.observable);
        CHECK(r.cause == ChainCause::denied_pair);
    }
    SECTION("node 1 unarmed is top_unreadable on every root kind") {
        // The rule has no root-kind input: node 1 has no node above it, so it must be armed.
        const auto r = chain_observable(0b110, 3);
        CHECK_FALSE(r.observable);
        CHECK(r.cause == ChainCause::top_unreadable);
    }
    SECTION("node 1 unarmed beside an unarmed node 2 reports the top, not the pair") {
        const auto r = chain_observable(0b100, 3);
        CHECK_FALSE(r.observable);
        CHECK(r.cause == ChainCause::top_unreadable);
    }
    SECTION("a single node that is unarmed is top_unreadable") {
        const auto r = chain_observable(0, 1);
        CHECK_FALSE(r.observable);
        CHECK(r.cause == ChainCause::top_unreadable);
    }
    SECTION("mask bits above node_count are ignored") {
        const auto r = chain_observable(~std::uint64_t{0} << 3, 3); // bits 0..2 clear, the rest set
        CHECK_FALSE(r.observable);
        CHECK(r.cause == ChainCause::top_unreadable);
        const auto ok = chain_observable(0b111, 3);
        CHECK(ok.observable);
        CHECK(chain_observable(0b111 | (std::uint64_t{1} << 40), 3).cause == ChainCause::complete);
    }
    SECTION("64 nodes are the widest chain; more is too_deep and never observable") {
        const auto full = chain_observable(~std::uint64_t{0}, 64);
        CHECK(full.observable);
        CHECK(full.cause == ChainCause::complete);
        const auto top_gap = chain_observable(~std::uint64_t{0} >> 1, 64); // node 64 unarmed
        CHECK(top_gap.observable);
        CHECK(top_gap.cause == ChainCause::denied);
        const auto deep = chain_observable(~std::uint64_t{0}, 65);
        CHECK_FALSE(deep.observable);
        CHECK(deep.cause == ChainCause::too_deep);
    }
}

// ---------------------------------------------------------------------------------------------
// L6: too_deep at 65 components
// ---------------------------------------------------------------------------------------------

TEST_CASE("Registry chain L6: 65 components is too_deep, 64 is not", "[spark][mechanism][7877]") {
    const std::string p64 = path_of(64);
    const std::string p65 = path_of(65);
    CHECK(held_components(std::string_view{p64}) == 64);
    CHECK(held_components(std::string_view{p65}) == 65);
    CHECK(held_components(std::string_view{p64}) <= kRegChainMaxDepth);
    CHECK(held_components(std::string_view{p65}) > kRegChainMaxDepth);
    const std::wstring w64 = widen(p64);
    const std::wstring w65 = widen(p65);
    CHECK(held_components(std::wstring_view{w64}) == 64);
    CHECK(held_components(std::wstring_view{w65}) == 65);
    CHECK(held_components(std::wstring_view{w65}) > kRegChainMaxDepth);
    // expected_nodes of the deepest legal path, and of the saturated one (no node is opened
    // for a too_deep result; the number only has to be defined and not wrap).
    CHECK(expected_nodes(held_components(std::string_view{p64})) == 63);
    CHECK(expected_nodes(held_components(std::string_view{p65})) == 64);
}

// ---------------------------------------------------------------------------------------------
// L7: the component counter and the k-th cut
// ---------------------------------------------------------------------------------------------

TEST_CASE("Registry chain L7: held_components counts components in both widths",
          "[spark][mechanism][7877]") {
    // Mutation M39: held_components off by one -> every row below moves.
    CHECK(held_components(std::string_view{"A\\B\\C"}) == 3);
    CHECK(held_components(std::string_view{"A"}) == 1);
    CHECK(held_components(std::string_view{""}) == 0);
    CHECK(held_components(std::wstring_view{L"A\\B\\C"}) == 3);
    CHECK(held_components(std::wstring_view{L"A"}) == 1);
    CHECK(held_components(std::wstring_view{L""}) == 0);
    CHECK(held_components(std::string_view{"Software\\Vendor\\Product\\Key"}) == 4);
}

TEST_CASE("Registry chain L7: the count saturates at 65 and never wraps a uint8_t",
          "[spark][mechanism][7877]") {
    const std::string p300 = path_of(300);
    CHECK(held_components(std::string_view{p300}) == 65);
    const std::wstring w300 = widen(p300);
    CHECK(held_components(std::wstring_view{w300}) == 65);
    // 256 components would wrap a uint8_t to 0 without the saturation.
    const std::string p256 = path_of(256);
    CHECK(held_components(std::string_view{p256}) == 65);
    const std::string p1000 = path_of(1000);
    CHECK(held_components(std::string_view{p1000}) == 65);
}

TEST_CASE("Registry chain L7: the narrow and wide overloads agree on every input",
          "[spark][mechanism][7877]") {
    const std::vector<std::string> inputs = {
        "",           "A",       "A\\B",     "A\\B\\C",      "\\",
        "\\\\",       "A\\",     "A\\\\B",   "\\A",          "A\\B\\",
        "A\\\\\\B",   path_of(1), path_of(2), path_of(63),    path_of(64),
        path_of(65),  path_of(66), path_of(255), path_of(256), path_of(257),
        path_of(300),
    };
    for (const auto& s : inputs) {
        const std::wstring w = widen(s);
        INFO("input length " << s.size());
        CHECK(held_components(std::string_view{s}) == held_components(std::wstring_view{w}));
        for (std::size_t k = 0; k <= 70; ++k)
            CHECK(prefix_end(std::string_view{s}, k) == prefix_end(std::wstring_view{w}, k));
    }
}

TEST_CASE("Registry chain L7: prefix_end is the k-th cut", "[spark][mechanism][7877]") {
    const std::string p = "A\\B\\C";
    SECTION("the k-th prefix is the text before the k-th separator") {
        CHECK(prefix_end(std::string_view{p}, 1) == 1);
        CHECK(prefix_end(std::string_view{p}, 2) == 3);
        CHECK(p.substr(0, prefix_end(std::string_view{p}, 1)) == "A");
        CHECK(p.substr(0, prefix_end(std::string_view{p}, 2)) == "A\\B");
    }
    SECTION("the same in the wide width") {
        const std::wstring w = L"A\\B\\C";
        CHECK(prefix_end(std::wstring_view{w}, 1) == 1);
        CHECK(prefix_end(std::wstring_view{w}, 2) == 3);
        CHECK(w.substr(0, prefix_end(std::wstring_view{w}, 1)) == L"A");
        CHECK(w.substr(0, prefix_end(std::wstring_view{w}, 2)) == L"A\\B");
    }
    SECTION("there is no cut for k = 0, for the full path, or beyond it") {
        // The full path is the target, not a node: a path of n components has n-1 cuts.
        CHECK(prefix_end(std::string_view{p}, 0) == kPrefixNone);
        CHECK(prefix_end(std::string_view{p}, 3) == kPrefixNone);
        CHECK(prefix_end(std::string_view{p}, 100) == kPrefixNone);
        CHECK(prefix_end(std::string_view{"A"}, 1) == kPrefixNone);
        CHECK(prefix_end(std::string_view{""}, 1) == kPrefixNone);
        CHECK(prefix_end(std::wstring_view{L""}, 1) == kPrefixNone);
    }
    SECTION("a path of n components has exactly n-1 cuts (every node the chain may open)") {
        for (std::size_t n = 1; n <= 20; ++n) {
            const std::string s = path_of(n);
            std::size_t cuts = 0;
            for (std::size_t k = 1; k <= n + 1; ++k)
                if (prefix_end(std::string_view{s}, k) != kPrefixNone)
                    ++cuts;
            CHECK(cuts == n - 1);
            CHECK(cuts == expected_nodes(held_components(std::string_view{s})));
        }
    }
    SECTION("doubled and trailing separators: whatever prefix_end yields, never a throw") {
        // Documented, not specified: arm_chain opens whatever prefix the k-th separator gives
        // and an open failure is a degrade, never a fault.
        const std::string d = "A\\\\B\\";
        for (std::size_t k = 0; k <= 8; ++k) {
            const auto e = prefix_end(std::string_view{d}, k);
            CHECK((e == kPrefixNone || e < d.size()));
        }
        CHECK(held_components(std::string_view{d}) == 4);
    }
}

// ---------------------------------------------------------------------------------------------
// L8: the install predicates
// ---------------------------------------------------------------------------------------------

TEST_CASE("Registry chain L8: is_partial is false for off, complete and root only",
          "[spark][mechanism][7877]") {
    for (const auto c : all_causes()) {
        const bool expect_clean =
            c == ChainCause::off || c == ChainCause::complete || c == ChainCause::root;
        INFO("cause " << static_cast<int>(c));
        CHECK(is_partial(c) == !expect_clean);
    }
    // The three degrade causes the install and the tripwire themselves write.
    CHECK(is_partial(ChainCause::install_failed));
    CHECK(is_partial(ChainCause::stale));
    CHECK(is_partial(ChainCause::no_wait));
}

TEST_CASE("Registry chain L8: expected_nodes never underflows the uint8_t", "[spark][mechanism][7877]") {
    // Mutation M49: expected_nodes without the zero guard (held - 1 on a uint8_t 0 is 255).
    CHECK(expected_nodes(0) == 0);
    CHECK(expected_nodes(1) == 0);
    CHECK(expected_nodes(2) == 1);
    CHECK(expected_nodes(65) == 64);
    // The result is a uint8_t, so a wrap would be visible as 255 here.
    static_assert(std::is_same_v<decltype(expected_nodes(0)), std::uint8_t>);
    for (unsigned h = 0; h <= 65; ++h)
        CHECK(expected_nodes(static_cast<std::uint8_t>(h)) == (h == 0 ? 0u : h - 1u));
}

TEST_CASE("Registry chain L8: kept_chain_stale is the row-11 tripwire predicate",
          "[spark][mechanism][7877]") {
    SECTION("never for a chain that was never installed (cause off), at any depth") {
        // Mutation M47: the `off` exemption removed -> every KEEP over off counts.
        for (unsigned held : {0u, 1u, 2u, 3u, 6u, 65u})
            for (unsigned nodes : {0u, 1u, 5u, 64u})
                CHECK_FALSE(kept_chain_stale(ChainCause::off, static_cast<std::uint8_t>(nodes),
                                             static_cast<std::uint8_t>(held)));
    }
    SECTION("false when the node count matches the depth, for every installed cause") {
        for (const auto c : all_causes()) {
            if (c == ChainCause::off)
                continue;
            for (unsigned held = 0; held <= 65; ++held) {
                const auto nodes = expected_nodes(static_cast<std::uint8_t>(held));
                INFO("cause " << static_cast<int>(c) << " held " << held);
                CHECK_FALSE(kept_chain_stale(c, nodes, static_cast<std::uint8_t>(held)));
            }
        }
    }
    SECTION("true when an installed chain's count no longer matches the depth, for every cause") {
        for (const auto c : all_causes()) {
            if (c == ChainCause::off)
                continue;
            INFO("cause " << static_cast<int>(c));
            CHECK(kept_chain_stale(c, 5, 6) == false); // 5 nodes, depth 6: matches
            CHECK(kept_chain_stale(c, 5, 4));          // shelter moved up
            CHECK(kept_chain_stale(c, 5, 7));          // shelter moved down
            CHECK(kept_chain_stale(c, 5, 2));
        }
    }
    SECTION("the depth-0 step: expected_nodes(0) is 0, not 255, so only a node count differs") {
        // A chain with 5 nodes and a root-held depth 0 is stale; a chain with 0 nodes is not.
        CHECK(kept_chain_stale(ChainCause::complete, 5, 0));
        CHECK_FALSE(kept_chain_stale(ChainCause::complete, 0, 0));
        // Mutation M49 (the zero guard gone, expected_nodes(0) is 255) also turns the second
        // check red here, since 0 != 255; the expected_nodes case above is its primary catch.
    }
}

TEST_CASE("Registry chain L8: install_cause by precedence, never the count first",
          "[spark][mechanism][7877]") {
    // The recorded-degrade values: every is_partial cause arm_chain or the install can record.
    SECTION("a recorded degrade always wins, whatever the count and the wait say") {
        // Mutation M51: the cause chosen count-first -> complete over a recorded no_wait.
        for (const auto d : all_causes()) {
            if (!is_partial(d))
                continue;
            for (unsigned nodes : {0u, 1u, 4u}) {
                for (unsigned expected : {0u, 1u, 4u}) {
                    for (bool has_wait : {false, true}) {
                        for (bool root_outcome : {false, true}) {
                            INFO("degrade " << static_cast<int>(d) << " nodes " << nodes << " expected "
                                            << expected << " wait " << has_wait << " root " << root_outcome);
                            CHECK(install_cause(d, static_cast<std::uint8_t>(nodes),
                                                static_cast<std::uint8_t>(expected), has_wait,
                                                root_outcome) == d);
                        }
                    }
                }
            }
        }
    }
    SECTION("no_wait when nodes exist, the wait is absent and nothing else was recorded") {
        // The ONE count-versus-resource conflict: the count matches and a delivery resource is
        // missing. A count-first rule would call this complete.
        CHECK(install_cause(ChainCause::off, 4, 4, false, false) == ChainCause::no_wait);
        CHECK(install_cause(ChainCause::complete, 4, 4, false, false) == ChainCause::no_wait);
        CHECK(install_cause(ChainCause::off, 1, 1, false, false) == ChainCause::no_wait);
        // ...and a recorded no_wait stays no_wait with the count matching.
        CHECK(install_cause(ChainCause::no_wait, 4, 4, false, false) == ChainCause::no_wait);
        CHECK(install_cause(ChainCause::no_wait, 4, 4, true, false) == ChainCause::no_wait);
    }
    SECTION("root for the root outcome or a root-held zero-node result") {
        CHECK(install_cause(ChainCause::off, 0, 0, false, true) == ChainCause::root);
        CHECK(install_cause(ChainCause::off, 0, 0, true, true) == ChainCause::root);
        // A degrade recorded before the root outcome still wins (exhausted at the reservation).
        CHECK(install_cause(ChainCause::exhausted, 0, 0, false, true) == ChainCause::exhausted);
    }
    SECTION("complete only when nothing degraded and the count matches") {
        CHECK(install_cause(ChainCause::off, 4, 4, true, false) == ChainCause::complete);
        CHECK(install_cause(ChainCause::complete, 4, 4, true, false) == ChainCause::complete);
        // A Target at depth 1: zero candidates, complete with no wait needed.
        CHECK(install_cause(ChainCause::off, 0, 0, false, false) == ChainCause::complete);
        CHECK(install_cause(ChainCause::off, 0, 0, true, false) == ChainCause::complete);
        CHECK(install_cause(ChainCause::root, 4, 4, true, false) == ChainCause::complete);
    }
    SECTION("a count mismatch no recorded degrade explains is never complete") {
        // Defensive and unreachable in production: every other degrade leaves fewer nodes than
        // expected AND records why. The answer is a partial cause, so the periodic rule repairs it.
        for (unsigned nodes : {0u, 1u, 3u, 5u}) {
            for (unsigned expected : {0u, 2u, 4u}) {
                if (nodes == expected)
                    continue;
                for (bool has_wait : {false, true}) {
                    const auto c = install_cause(ChainCause::off, static_cast<std::uint8_t>(nodes),
                                                 static_cast<std::uint8_t>(expected), has_wait, false);
                    INFO("nodes " << nodes << " expected " << expected << " wait " << has_wait);
                    CHECK(c != ChainCause::complete);
                    CHECK(c != ChainCause::off);
                    CHECK(c != ChainCause::root);
                    CHECK(is_partial(c));
                }
            }
        }
    }
    SECTION("the result is always a defined cause") {
        for (const auto d : all_causes())
            for (unsigned nodes : {0u, 1u, 4u})
                for (unsigned expected : {0u, 1u, 4u})
                    for (bool w : {false, true})
                        for (bool r : {false, true})
                            CHECK(static_cast<std::size_t>(install_cause(
                                      d, static_cast<std::uint8_t>(nodes), static_cast<std::uint8_t>(expected),
                                      w, r)) < kChainCauseCount);
    }
}

TEST_CASE("Registry chain L8: periodic_wants_chain", "[spark][mechanism][7877]") {
    SECTION("an Ancestor-mode verification always wants a chain, whatever the cause") {
        // Mutation M44: answering false for Ancestor mode leaves a chain at the old shelter's
        // depth after a RecommitDeeper, with nothing marking it partial.
        for (const auto c : all_causes()) {
            INFO("cause " << static_cast<int>(c));
            CHECK(periodic_wants_chain(ChainWatchMode::Ancestor, c));
        }
    }
    SECTION("a Target-mode verification wants a chain exactly when the installed one is partial") {
        for (const auto c : all_causes()) {
            INFO("cause " << static_cast<int>(c));
            CHECK(periodic_wants_chain(ChainWatchMode::Target, c) == is_partial(c));
        }
        CHECK_FALSE(periodic_wants_chain(ChainWatchMode::Target, ChainCause::complete));
        CHECK_FALSE(periodic_wants_chain(ChainWatchMode::Target, ChainCause::off));
        CHECK_FALSE(periodic_wants_chain(ChainWatchMode::Target, ChainCause::root));
        CHECK(periodic_wants_chain(ChainWatchMode::Target, ChainCause::no_wait));
        CHECK(periodic_wants_chain(ChainWatchMode::Target, ChainCause::install_failed));
        CHECK(periodic_wants_chain(ChainWatchMode::Target, ChainCause::stale));
    }
}
