// test_spark_registry_chain.cpp - the pure half of the Registry ancestor event chain
// (agents/core/src/spark_registry_chain.hpp, #7877 R3 PR-A). Cross-platform: the
// header names no Windows type, so this runs on Linux and macOS as well as Windows, which keeps
// the chain's constants, cause table and predicates compiled and exercised off the one platform
// whose translation unit (spark_registry.cpp) will include it. Tagged like the verdict tests
// ([spark][mechanism][7877]) plus [r3chain] (commit A-9), so it runs in the dedicated agent shard
// F on every OS; that also keeps shard F non-empty on Linux and macOS.
//
// This file holds the pure cases L2, L3, L6, L7, L8 and L9 (constants, the cause table and its warn
// text, predicates, the transient/permanent classification of a partial cause) and L1, the
// chain-debt table, plus a floor_due case (a never-launched watch is due at once). L1 drives the
// header's five debt transitions and the fire-converted helper through a small test-local model of
// the rows (the ROWS legend in the header); the model owns every field the header does not (probe
// state, the staged purpose, the retry deadline, the counters), and the header owns the five debt
// scalars. The model pins the TABLE; it cannot see statement order or call guards inside
// spark_registry.cpp, which the real-mechanism Windows cases prove. It also ABSTRACTS retry timing:
// its row 5 retries at now plus a fixed seed where production doubles the admission backoff, its
// fault restamp (row 9) uses the seed where production's fail_backend_locked uses the 30 s doubling
// ladder; the real timings are the Windows cases' to prove.
//
// Each case names the mutation that would break it.

#include "spark_registry_chain.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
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
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M10 (L2 leg): the floor read from path_verify_ms_ or 0 -> either the header's
    // static_assert fails to build or this value check goes red. A zero floor lets every signal
    // launch an event verification at once.
    // (The header carries the compile-time static_assert; this is the runtime half, so the
    // pin still goes red at case level if that static_assert is ever dropped with the value.)
    CHECK(kRegChainFloor > std::chrono::milliseconds{0});
    CHECK(kRegChainFloor == std::chrono::milliseconds{5'000}); // File parity; P6 and P10 move it
}

TEST_CASE("Registry chain L2: the other constants hold their ruled values",
          "[spark][mechanism][7877][r3chain]") {
    static_assert(kRegChainTraversalBudget.count() > 0);
    CHECK(kRegChainTraversalBudget == std::chrono::milliseconds{100});
    CHECK(kRegChainMaxDepth == 64);
    CHECK(kRegChainDebtStarvedFloors == 3);
    // Owner ruling (2026-12-01): node 1 is armed under every root kind. expected_nodes, the
    // top-node rule of chain_observable and the L7 and L8 expectations below all take node 1 as
    // a candidate, so flipping this constant alone is not a switch: this pin fails first.
    static_assert(kRegChainIncludesNode1);
    CHECK(kRegChainIncludesNode1);
    // The armed mask is a std::uint64_t and the saturated component count must fit a uint8_t.
    static_assert(kRegChainMaxDepth <= 64);
    static_assert(kRegChainMaxDepth + 1 <= 255);
}

TEST_CASE("Registry chain L2: the cause table is closed and ordered",
          "[spark][mechanism][7877][r3chain]") {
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
          "[spark][mechanism][7877][r3chain]") {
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

TEST_CASE("Registry chain L3: the named shapes", "[spark][mechanism][7877][r3chain]") {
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

TEST_CASE("Registry chain L6: 65 components is too_deep, 64 is not",
          "[spark][mechanism][7877][r3chain]") {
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
          "[spark][mechanism][7877][r3chain]") {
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
          "[spark][mechanism][7877][r3chain]") {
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
          "[spark][mechanism][7877][r3chain]") {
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

TEST_CASE("Registry chain L7: a wide unit whose low byte is a backslash is not a separator",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M65: the separator test narrowed to the low byte, `(unit & 0xFF) == 0x5C`, in
    // held_components_impl or prefix_end_impl or prefix_cut_usable_impl. Every other wide input of
    // this file is an ASCII widen, which a narrowed compare reads exactly as the full one.
    // U+015C (S with circumflex) is 0x015C: its low byte is 0x5C, a backslash.
    const std::wstring lookalike = L"A\u015CB";
    REQUIRE(lookalike.size() == 3);
    CHECK(held_components(std::wstring_view{lookalike}) == 1);
    CHECK(prefix_end(std::wstring_view{lookalike}, 1) == kPrefixNone);
    // One real separator and one look-alike: two components, one cut, at the real one.
    const std::wstring mixed = L"A\u015CB\\C";
    REQUIRE(mixed.size() == 5);
    CHECK(held_components(std::wstring_view{mixed}) == 2);
    CHECK(prefix_end(std::wstring_view{mixed}, 1) == 3);
    CHECK(prefix_end(std::wstring_view{mixed}, 2) == kPrefixNone);
    CHECK(prefix_cut_usable(std::wstring_view{mixed}, 3));
    // The look-alike right before a real separator is a component, not an empty one.
    const std::wstring before = L"\u015C\\B";
    CHECK(held_components(std::wstring_view{before}) == 2);
    CHECK(prefix_end(std::wstring_view{before}, 1) == 1);
    CHECK(prefix_cut_usable(std::wstring_view{before}, 1));
}

TEST_CASE("Registry chain L7: an empty prefix or an empty component is not a usable cut",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M66: prefix_cut_usable answering true for every existing cut (or arm_chain not
    // asking it). Cut 0 is the EMPTY prefix of a key that starts with a backslash: opening it,
    // RegOpenKeyExW(root, L""), completes every notification pending on the predefined root. A
    // doubled separator cuts at a prefix that ends in a separator. expected_nodes counts every cut
    // held_components implies, so a refused cut leaves fewer armed nodes and a partial cause.
    const auto usable = [](std::wstring_view p, std::size_t k) {
        return prefix_cut_usable(p, prefix_end(p, k));
    };
    SECTION("a leading separator: the first cut is the empty prefix") {
        const std::wstring p = L"\\A\\B";
        CHECK(held_components(std::wstring_view{p}) == 3);
        CHECK(expected_nodes(held_components(std::wstring_view{p})) == 2);
        CHECK(prefix_end(std::wstring_view{p}, 1) == 0);
        CHECK_FALSE(usable(p, 1));
        CHECK(prefix_end(std::wstring_view{p}, 2) == 2);
        CHECK(usable(p, 2)); // the cut after `\A` is a plain one: arm_chain stops at the first bad cut
    }
    SECTION("a doubled separator: the cut after it ends in a separator") {
        const std::wstring p = L"A\\\\B\\C";
        CHECK(held_components(std::wstring_view{p}) == 4);
        CHECK(prefix_end(std::wstring_view{p}, 1) == 1);
        CHECK(usable(p, 1));
        CHECK(prefix_end(std::wstring_view{p}, 2) == 2);
        CHECK_FALSE(usable(p, 2)); // the prefix is `A\`
        CHECK(prefix_end(std::wstring_view{p}, 3) == 4);
        CHECK(usable(p, 3));
    }
    SECTION("a trailing separator adds no unusable cut: the last component is never a node") {
        const std::wstring p = L"A\\B\\";
        CHECK(held_components(std::wstring_view{p}) == 3);
        CHECK(expected_nodes(held_components(std::wstring_view{p})) == 2);
        CHECK(usable(p, 1));
        CHECK(usable(p, 2));
        CHECK(prefix_end(std::wstring_view{p}, 3) == kPrefixNone);
        CHECK_FALSE(usable(p, 3));
    }
    SECTION("a plain path: every cut is usable, in both widths") {
        const std::wstring w = L"A\\B\\C\\D";
        const std::string n = "A\\B\\C\\D";
        for (std::size_t k = 1; k <= 3; ++k) {
            CHECK(usable(w, k));
            CHECK(prefix_cut_usable(std::string_view{n}, prefix_end(std::string_view{n}, k)));
        }
    }
    SECTION("the empty string and the no-cut answer") {
        const std::wstring e;
        CHECK(held_components(std::wstring_view{e}) == 0);
        CHECK(prefix_end(std::wstring_view{e}, 1) == kPrefixNone);
        CHECK_FALSE(usable(e, 1));
        CHECK_FALSE(prefix_cut_usable(std::wstring_view{L"A\\B"}, kPrefixNone));
        CHECK_FALSE(prefix_cut_usable(std::wstring_view{L"A\\B"}, 0));
        CHECK_FALSE(prefix_cut_usable(std::wstring_view{L"A\\B"}, 100));
        // A cut equal to the size is past the last character: no such cut (an `<=` would read
        // path[2] here and answer usable).
        CHECK_FALSE(prefix_cut_usable(std::wstring_view{L"A\\B"}, 3));
        CHECK_FALSE(prefix_cut_usable(std::string_view{"A\\B"}, 3));
    }
}

TEST_CASE("Registry chain L7: prefix_end is the k-th cut", "[spark][mechanism][7877][r3chain]") {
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
          "[spark][mechanism][7877][r3chain]") {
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

TEST_CASE("Registry chain L8: chain_cause_text names every cause with its exact text",
          "[spark][mechanism][7877][r3chain]") {
    // The text a ChainPartial warn carries (spark_registry.cpp stages it for a partial install).
    // Mutation: a text reworded, swapped between two causes or dropped for one cause (vanished
    // had no executed test before this case) fails the exact comparison; a cause added to the enum
    // without a row here fails the size check.
    struct Row {
        ChainCause cause;
        const char* text;
    };
    constexpr std::array<Row, 14> kRows{{
        {ChainCause::off, "complete"},
        {ChainCause::complete, "complete"},
        {ChainCause::root, "complete"},
        {ChainCause::denied, "an ancestor could not be opened or watched"},
        {ChainCause::denied_pair, "two adjacent ancestors could not be opened or watched"},
        {ChainCause::top_unreadable, "the top ancestor could not be opened or watched"},
        {ChainCause::vanished, "an ancestor was absent when it was opened"},
        {ChainCause::notify_failed, "a notification could not be registered on an ancestor"},
        {ChainCause::budget, "the time budget for opening ancestors was spent"},
        {ChainCause::exhausted, "a resource was exhausted while arming the chain"},
        {ChainCause::too_deep, "the path is too deep for the chain"},
        {ChainCause::no_wait, "the chain has no wait to deliver its signals"},
        {ChainCause::install_failed, "the chain install failed"},
        {ChainCause::stale, "the installed chain no longer matches the held depth"},
    }};
    static_assert(kRows.size() == kChainCauseCount, "one row per ChainCause");
    for (std::size_t i = 0; i < kRows.size(); ++i) {
        INFO("cause " << static_cast<int>(kRows[i].cause));
        CHECK(static_cast<std::size_t>(kRows[i].cause) == i); // the rows follow declaration order
        CHECK(std::string_view(chain_cause_text(kRows[i].cause)) == kRows[i].text);
    }
}

TEST_CASE("Registry chain L8: the partial causes read distinct and non-empty, the rest read "
          "complete",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation: two partial causes sharing one text (an operator could not tell them apart), an
    // empty text, or a partial cause reading "complete" or "unknown".
    std::vector<std::string_view> partial_texts;
    for (const auto c : all_causes()) {
        const std::string_view text = chain_cause_text(c);
        INFO("cause " << static_cast<int>(c));
        CHECK_FALSE(text.empty());
        if (is_partial(c)) {
            CHECK(text != "complete");
            CHECK(text != "unknown");
            partial_texts.push_back(text);
        } else {
            CHECK(text == "complete"); // off, complete and root are never staged
        }
    }
    CHECK(partial_texts.size() == kChainCauseCount - 3); // every cause but off, complete and root
    std::sort(partial_texts.begin(), partial_texts.end());
    CHECK(std::adjacent_find(partial_texts.begin(), partial_texts.end()) == partial_texts.end());
    // A value outside the enum is not a cause: the switch falls to its last statement.
    CHECK(std::string_view(chain_cause_text(static_cast<ChainCause>(kChainCauseCount))) ==
          "unknown");
}

TEST_CASE("Registry chain L8: expected_nodes never underflows the uint8_t",
          "[spark][mechanism][7877][r3chain]") {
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
          "[spark][mechanism][7877][r3chain]") {
    // The fourth argument is the held depth the chain was armed for. For a cause that is not
    // partial (or is `stale`) it does not matter; the cases below pass the matching depth unless
    // they say so.
    SECTION("never for a chain that was never installed (cause off), at any depth") {
        // Mutation M47: the `off` exemption removed -> every KEEP over off counts.
        for (unsigned held : {0u, 1u, 2u, 3u, 6u, 65u})
            for (unsigned nodes : {0u, 1u, 5u, 64u})
                for (unsigned armed : {0u, 3u, 65u})
                    CHECK_FALSE(kept_chain_stale(ChainCause::off, static_cast<std::uint8_t>(nodes),
                                                 static_cast<std::uint8_t>(held),
                                                 static_cast<std::uint8_t>(armed)));
    }
    SECTION("false when the node count matches the depth, for every non-partial cause") {
        for (const auto c : all_causes()) {
            if (c == ChainCause::off || (is_partial(c) && c != ChainCause::stale))
                continue;
            for (unsigned held = 0; held <= 65; ++held) {
                const auto nodes = expected_nodes(static_cast<std::uint8_t>(held));
                INFO("cause " << static_cast<int>(c) << " held " << held);
                CHECK_FALSE(kept_chain_stale(c, nodes, static_cast<std::uint8_t>(held),
                                             static_cast<std::uint8_t>(held)));
            }
        }
    }
    SECTION("true when a complete, root or stale chain's count no longer matches the depth") {
        for (const auto c : all_causes()) {
            if (c == ChainCause::off || (is_partial(c) && c != ChainCause::stale))
                continue;
            INFO("cause " << static_cast<int>(c));
            CHECK(kept_chain_stale(c, 5, 6, 6) == false); // 5 nodes, depth 6: matches
            CHECK(kept_chain_stale(c, 5, 4, 6));          // shelter moved up
            CHECK(kept_chain_stale(c, 5, 7, 6));          // shelter moved down
            CHECK(kept_chain_stale(c, 5, 2, 6));
        }
    }
    SECTION("a partial cause other than stale is measured by the armed depth, not the node count") {
        // A partial chain holds fewer nodes than expected_nodes(held) by construction.
        for (const auto c : all_causes()) {
            if (!is_partial(c) || c == ChainCause::stale)
                continue;
            INFO("cause " << static_cast<int>(c));
            for (unsigned nodes : {0u, 1u, 2u, 5u, 64u}) {
                const auto n = static_cast<std::uint8_t>(nodes);
                // Armed for the held depth: never stale, whatever the node count.
                CHECK_FALSE(kept_chain_stale(c, n, 6, 6));
                CHECK_FALSE(kept_chain_stale(c, n, 0, 0));
                // Armed for another depth: stale, even when the node count happens to match.
                CHECK(kept_chain_stale(c, n, 4, 6));
                CHECK(kept_chain_stale(c, n, 7, 6));
                CHECK(kept_chain_stale(c, n, 0, 6));
            }
            CHECK(kept_chain_stale(c, 5, 6, 3)); // 5 nodes match depth 6, but it was armed for 3
        }
    }
    SECTION("stale itself stays stale on a count mismatch and is measured by the count") {
        CHECK(kept_chain_stale(ChainCause::stale, 2, 6, 6)); // 2 nodes, depth 6 expects 5
        CHECK_FALSE(kept_chain_stale(ChainCause::stale, 5, 6, 6));
        CHECK_FALSE(kept_chain_stale(ChainCause::stale, 5, 6, 3)); // the armed depth is not read
    }
    SECTION("the depth-0 step: expected_nodes(0) is 0, not 255, so only a node count differs") {
        // A chain with 5 nodes and a root-held depth 0 is stale; a chain with 0 nodes is not.
        CHECK(kept_chain_stale(ChainCause::complete, 5, 0, 0));
        CHECK_FALSE(kept_chain_stale(ChainCause::complete, 0, 0, 0));
        // Mutation M49 (the zero guard gone, expected_nodes(0) is 255) also turns the second
        // check red here, since 0 != 255; the expected_nodes case above is its primary catch.
    }
}

TEST_CASE("Registry chain L8: install_cause by precedence, never the count first",
          "[spark][mechanism][7877][r3chain]") {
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

TEST_CASE("Registry chain L8: periodic_wants_chain", "[spark][mechanism][7877][r3chain]") {
    // Either watch mode: a periodic verification arms a chain only to repair a partial one, and
    // only when a retry can help or the partial episode's warn has not been claimed yet (#9604).
    // Mutation M44: answering false for a partial cause leaves it partial for ever.
    // Ignoring `warned` would repair a permanent partial chain at every check.
    // The whole table, as LITERALS (not a restatement of the rule's own expression): one row per
    // cause with the answer when the episode's warn is unclaimed, when it is claimed, and when it
    // is claimed but the chain's armed nodes have no wait (the third input). A transient cause
    // (budget, exhausted, no_wait), `stale` and `install_failed` repair either way; a permanent
    // partial cause repairs only while unwarned, or while the wait is missing (a permanent cause
    // recorded over a failed wait creation hides that failure; the repair creates the wait); a
    // chain that is not partial never does, wait or no wait.
    struct Row {
        ChainCause cause;
        bool when_unwarned;
        bool when_warned;
        bool when_warned_wait_missing;
    };
    constexpr std::array<Row, 14> kTable{{
        {ChainCause::off, false, false, false},
        {ChainCause::complete, false, false, false},
        {ChainCause::root, false, false, false},
        {ChainCause::denied, true, false, true},
        {ChainCause::denied_pair, true, false, true},
        {ChainCause::top_unreadable, true, false, true},
        {ChainCause::vanished, true, false, true},
        {ChainCause::notify_failed, true, false, true},
        {ChainCause::budget, true, true, true},
        {ChainCause::exhausted, true, true, true},
        {ChainCause::too_deep, true, false, true},
        {ChainCause::no_wait, true, true, true},
        {ChainCause::install_failed, true, true, true},
        {ChainCause::stale, true, true, true},
    }};
    static_assert(kTable.size() == kChainCauseCount, "one row per ChainCause");
    for (std::size_t i = 0; i < kTable.size(); ++i) {
        INFO("cause index " << i);
        CHECK(static_cast<std::size_t>(kTable[i].cause) == i); // the rows follow declaration order
        CHECK(periodic_wants_chain(kTable[i].cause, false, false) == kTable[i].when_unwarned);
        CHECK(periodic_wants_chain(kTable[i].cause, true, false) == kTable[i].when_warned);
        CHECK(periodic_wants_chain(kTable[i].cause, true, true) ==
              kTable[i].when_warned_wait_missing);
        // An unwarned episode repairs whether or not the wait is missing.
        CHECK(periodic_wants_chain(kTable[i].cause, false, true) == kTable[i].when_unwarned);
    }
    for (const bool warned : {false, true}) {
        for (const bool missing : {false, true}) {
            CHECK_FALSE(periodic_wants_chain(ChainCause::complete, warned, missing));
            CHECK_FALSE(periodic_wants_chain(ChainCause::off, warned, missing));
            CHECK_FALSE(periodic_wants_chain(ChainCause::root, warned, missing));
            CHECK(periodic_wants_chain(ChainCause::budget, warned, missing));
            CHECK(periodic_wants_chain(ChainCause::exhausted, warned, missing));
            CHECK(periodic_wants_chain(ChainCause::no_wait, warned, missing));
            // Repairable whatever the warn flag says: a re-arm builds a fresh chain and clears
            // them.
            CHECK(periodic_wants_chain(ChainCause::install_failed, warned, missing));
            CHECK(periodic_wants_chain(ChainCause::stale, warned, missing));
        }
    }
    CHECK(periodic_wants_chain(ChainCause::denied, false, false));
    CHECK_FALSE(periodic_wants_chain(ChainCause::denied, true, false));
    CHECK(periodic_wants_chain(ChainCause::denied, true, true));
}

TEST_CASE("Registry chain L8b: wait_missing is one definition (#9604)",
          "[spark][mechanism][7877][r3chain]") {
    // A chain of no node needs no wait; a chain with nodes and no wait cannot deliver them.
    // Mutation: `nodes >= 0` (always missing without a wait) or dropping `nodes > 0` makes the
    // zero-node rows red; answering false for the nodes+no-wait row makes the install cause
    // `complete` for a chain nothing can wake.
    CHECK_FALSE(wait_missing(0, false));
    CHECK_FALSE(wait_missing(0, true));
    CHECK(wait_missing(1, false));
    CHECK(wait_missing(7, false));
    CHECK_FALSE(wait_missing(1, true));
    CHECK_FALSE(wait_missing(7, true));
    // install_cause reads the same definition: no recorded degrade, nodes, no wait -> no_wait.
    CHECK(install_cause(ChainCause::off, 3, 3, /*has_wait=*/false, false) == ChainCause::no_wait);
    CHECK(install_cause(ChainCause::off, 3, 3, /*has_wait=*/true, false) == ChainCause::complete);
    // A recorded permanent degrade wins over the missing wait, which is the case the third input
    // of periodic_wants_chain exists for.
    CHECK(install_cause(ChainCause::top_unreadable, 2, 3, /*has_wait=*/false, false) ==
          ChainCause::top_unreadable);
}

// ---------------------------------------------------------------------------------------------
// L1: the chain-debt table (the ROWS legend in spark_registry_chain.hpp)
// ---------------------------------------------------------------------------------------------
//
// The model below is test code. It restates the rows of the transition table (the ROWS legend in
// the header) as functions over a `Watch` that holds a ChainDebt plus the fields a row reads or
// writes around it. Every write of a debt scalar goes through the header's functions (the
// production rule); everything else is the model's. Two limits, stated once: (1) it checks the
// table, not the statements in spark_registry.cpp, so a mutation of a production call site or of
// statement order is not caught here (that is review-only; the call sites are proven by the
// real-mechanism Windows cases); (2) the row 5c field order below is the model's own declared
// order. Two behaviours are modelled as the code has them: a conversion resets
// verify_admission_attempts, and every snapshot-consuming conversion goes through
// fire_converted_void.

namespace { // the L1 model: test-local helpers, internal linkage

using std::chrono::milliseconds;

constexpr milliseconds kFloor = kRegChainFloor;
constexpr milliseconds kSeed{50};       // the admission seed (a test value)
constexpr milliseconds kCadence{500};   // the sweep cadence (a test value)
constexpr milliseconds kBackend{30'000}; // the backend retry base

/// t(n): n milliseconds after an origin an hour past the clock's epoch, so that the default
/// `last_launch_at` (the epoch) plus the floor is always in the past.
ChainTime t(std::int64_t n) {
    return ChainTime{} + std::chrono::hours{1} + milliseconds{n};
}

enum class Probe { Idle, Deferred, Pending };

struct Watch {
    ChainDebt d;
    bool armed{true};
    Probe probe{Probe::Idle};
    bool backend{false};       // Deferred on the backend ladder (row 10e)
    bool verify_probe{false};
    bool called{false};        // Pending: the launch was admitted (row 4)
    bool pl_verify{false};     // the staged purpose, read at the Deferred build
    bool pl_event{false};
    ChainTime next_retry_at{};
    std::uint32_t verify_admission_attempts{0};
    bool grace_counted{false};
    bool needs_resync{false};
    std::uint32_t strike_streak{0};
    std::uint32_t verify_launched{0};
    std::uint32_t chain_verify_launched{0};
    std::uint32_t chain_verify_refused{0};
    std::uint32_t verify_admission_rejected{0};
    std::uint32_t probe_backend_failed{0};
    std::uint32_t synthetic_fires{0};
    std::uint32_t chain_same_resync{0};
    ChainCause chain_cause{ChainCause::off};
    std::uint8_t chain_nodes{0};
    std::uint8_t chain_armed_held{0}; // the held depth the installed chain was armed for
    std::uint32_t chain_kept_stale{0};
    /// spark_registry.cpp RegWatch::chain_partial_warned: the partial episode's ChainPartial warn
    /// has been claimed. Written only by install_replacement below (set when a staged warn is
    /// claimed, cleared by a complete or root replacement), read by periodic_wants_chain.
    bool chain_partial_warned{false};
    /// spark_registry.cpp RegWatch::chain_wait != nullptr: the watch's chain wait exists. Adopted
    /// by the first replacement whose arm created one (install_replacement's `wait_created`), kept
    /// for the life of the watch; read by wait_missing and so by periodic_wants_chain.
    bool chain_has_wait{false};
    std::vector<std::string> writes; // row 5c's field writes, in the model's declared order
};

/// The snapshot invariant (4.1): a snapshot exists only while an event verification is staged or
/// outstanding.
bool snapshot_invariant(const Watch& w) {
    return w.d.snap == 0 || w.verify_probe;
}

/// The scalar invariants of 4.4's L1.
bool invariants_hold(const Watch& w) {
    return w.d.settled <= w.d.gen && (w.d.snap == 0 || (w.d.settled < w.d.snap && w.d.snap <= w.d.gen)) &&
           w.d.owed() == (w.d.gen != w.d.settled) && snapshot_invariant(w);
}

/// The same, one CHECK each so a failure names the invariant.
void check_invariants(const Watch& w) {
    CHECK(w.d.settled <= w.d.gen);
    CHECK((w.d.snap == 0 || (w.d.settled < w.d.snap && w.d.snap <= w.d.gen)));
    CHECK(w.d.owed() == (w.d.gen != w.d.settled));
    CHECK(snapshot_invariant(w));
}

// -- Rows --------------------------------------------------------------------------------------

/// Row 1: a signal. (Preconditions `active && !stopping_` hold throughout the model.)
void row1_signal(Watch& w, ChainTime now) {
    note_signal(w.d, now, kFloor);
}

/// Row 2's preconditions (the room test is the caller's: row 3 is its failure).
bool row2_applies(const Watch& w, ChainTime now) {
    return w.armed && w.d.owed() && w.d.snap == 0 && w.probe == Probe::Idle && now >= w.d.due_at;
}

/// Row 2: stage an event verification.
void row2_stage(Watch& w, ChainTime now) {
    REQUIRE(row2_applies(w, now));
    stage(w.d, now, kSeed);
    w.verify_probe = true;
    w.probe = Probe::Deferred;
    w.backend = false;
    w.next_retry_at = now;
    w.grace_counted = true;
}

/// Row 3: due but no lane room.
void row3_no_room(Watch& w, ChainTime now) {
    REQUIRE(row2_applies(w, now));
    w.d.due_at = now + kCadence;
}

/// The PERIODIC due test on an Idle armed watch (row 2b, #9604): a plain periodic verification
/// that leaves every debt scalar alone, including debt that is owed and due (the periodic check
/// takes the visit and the debt is staged at a later Idle visit).
void periodic_stage(Watch& w, ChainTime now) {
    REQUIRE((w.armed && w.probe == Probe::Idle && w.d.snap == 0));
    w.verify_probe = true;
    w.probe = Probe::Deferred;
    w.backend = false;
    w.next_retry_at = now;
    w.grace_counted = true;
}

/// The Deferred branch of the next pass: the retry is built and staged for launch.
void build(Watch& w, ChainTime now) {
    REQUIRE((w.probe == Probe::Deferred && now >= w.next_retry_at));
    w.probe = Probe::Pending;
    w.called = false;
    w.backend = false;
    w.pl_verify = w.verify_probe;
    w.pl_event = w.verify_probe && w.d.snap != 0;
}

/// Row 4: launch admitted.
void row4_launch(Watch& w, ChainTime now) {
    REQUIRE((w.probe == Probe::Pending && !w.called));
    w.called = true;
    if (w.pl_verify && !w.pl_event)
        ++w.verify_launched;
    if (w.pl_event) {
        launched(w.d, now);
        ++w.chain_verify_launched;
    }
}

/// Rows 5, 5b and the plain re-arm refusal: a launch refused or never launched.
void row5_refuse(Watch& w, ChainTime now) {
    REQUIRE((w.probe == Probe::Pending && !w.called));
    if (w.verify_probe) {
        ++w.verify_admission_rejected;
        if (w.pl_event)
            ++w.chain_verify_refused;
        if (w.armed) {
            // Row 5: the snapshot survives (the retry relaunches the same purpose).
            ++w.verify_admission_attempts;
            w.probe = Probe::Deferred;
            w.next_retry_at = now + kSeed;
        } else {
            // Row 5b: the target fired meanwhile; CONVERT (E2-1: A0's helper resets the attempts).
            w.verify_probe = false;
            w.probe = Probe::Deferred;
            w.next_retry_at = now;
            w.verify_admission_attempts = 0;
            fire_converted_void(w.d, now, kFloor);
        }
    } else {
        w.probe = Probe::Deferred;
        w.next_retry_at = now + kSeed;
    }
}

/// `on_fire` (row 12 for Idle and Pending, row 5c for Deferred).
void on_fire(Watch& w, ChainTime now) {
    w.needs_resync = true;
    switch (w.probe) {
    case Probe::Idle:
        w.armed = false;
        w.probe = Probe::Pending; // the re-arm job
        w.called = false;
        w.verify_probe = false;
        w.pl_verify = w.pl_event = false;
        break;
    case Probe::Pending:
        w.armed = false;
        break;
    case Probe::Deferred:
        w.armed = false;
        if (w.verify_probe) {
            // Row 5c: the grace writes FIRST, then the purpose is cleared (the model's order).
            w.writes.clear();
            w.writes.emplace_back("accepted_at");
            w.writes.emplace_back("grace_counted");
            w.grace_counted = false;
            w.verify_probe = false;
            w.writes.emplace_back("verify_probe");
            w.verify_admission_attempts = 0;
            w.writes.emplace_back("verify_admission_attempts");
            w.next_retry_at = now;
            w.writes.emplace_back("next_retry_at");
            fire_converted_void(w.d, now, kFloor);
            w.writes.emplace_back("chain_debt");
        }
        break;
    }
}

/// The install (6.2): REPLACE on an attempted chain, KEEP otherwise, with the row-11 tripwire in
/// the KEEP branch.
void install_result(Watch& w, bool attempted, std::uint8_t held) {
    if (attempted) {
        w.chain_nodes = expected_nodes(held);
        w.chain_armed_held = held;
        w.chain_cause = install_cause(ChainCause::off, w.chain_nodes, expected_nodes(held), true, held == 0);
        return;
    }
    if (kept_chain_stale(w.chain_cause, w.chain_nodes, held, w.chain_armed_held)) {
        if (kept_chain_counts(w.chain_cause, w.chain_nodes, held, w.chain_armed_held))
            ++w.chain_kept_stale;
        w.chain_cause = ChainCause::stale;
    }
}

/// Whether finish_verify_locked hands a harvested result to the install (rows 6 and 7), as its
/// guard reads: the result is `ok`, its root outcome is admitted for this watch
/// (`root_outcome_admitted`), and it either DECIDED or attempted a chain.
bool harvest_installs(bool ok, bool decided, bool attempted, std::uint8_t held, bool watch_root_held) {
    return ok && root_outcome_admitted(held, watch_root_held) && (decided || attempted);
}

/// The install of a harvested result, behind the guard above (a result that does not pass it
/// leaves the watch's chain exactly as it was).
void install_harvest(Watch& w, bool ok, bool decided, bool attempted, std::uint8_t held,
                     bool watch_root_held) {
    if (harvest_installs(ok, decided, attempted, held, watch_root_held))
        install_result(w, attempted, held);
}

/// Row 11: `commit_locked`. No debt scalar is written.
void row11_commit(Watch& w, bool attempted, std::uint8_t held) {
    install_result(w, attempted, held);
    if (w.needs_resync) {
        w.needs_resync = false;
        ++w.synthetic_fires;
    }
    w.armed = true;
    w.probe = Probe::Idle;
    w.grace_counted = false;
    w.backend = false;
    w.called = false;
}

/// The start of every harvest: `resolve_probe_locked`'s exchange of the purpose flag.
bool begin_harvest(Watch& w) {
    const bool was_verification = std::exchange(w.verify_probe, false);
    w.called = false;
    w.pl_verify = w.pl_event = false;
    return was_verification;
}

/// Row 6 as DATA: the steps of the decided branch, in the planned order (4.2 row 6 (i) to (v)).
enum class Step { Install, Idle, Settle, Flag, Dead, Push, Clear };

std::vector<Step> planned_order() {
    return {Step::Install, Step::Idle, Step::Settle, Step::Flag, Step::Dead, Step::Push, Step::Clear};
}

/// Run row 6's steps in `order`. Returns false when `throw_at_push` made the Emit push throw (the
/// steps after it did not run). `installed` is the install's answer; `target` selects Target mode
/// (which stages the resync) over Ancestor mode (which never does).
bool run_row6(Watch& w, ChainTime now, const std::vector<Step>& order, bool installed, bool target,
              bool throw_at_push) {
    (void)begin_harvest(w);
    const bool event = w.d.snap != 0; // read at the harvest's entry
    // Row 6 (iii) stages the resync ONLY for a decided harvest of an EVENT verification on a
    // Target: the push below is that harvest's own, never a `needs_resync` restored by an earlier
    // Emit whose submit threw (that debt belongs to the Idle block and its backoff).
    const bool stage_resync = event && target;
    bool pushed = false;
    for (const Step s : order) {
        switch (s) {
        case Step::Install:
        case Step::Dead:
            break;
        case Step::Idle:
            w.probe = Probe::Idle;
            w.grace_counted = false;
            break;
        case Step::Settle:
            if (event) {
                if (installed)
                    settle_decided(w.d, now, kFloor);
                else
                    void_snapshot(w.d, now, kFloor);
            }
            break;
        case Step::Flag:
            if (stage_resync)
                w.needs_resync = true;
            break;
        case Step::Push:
            if (stage_resync) {
                if (throw_at_push)
                    return false;
                pushed = true;
            }
            break;
        case Step::Clear:
            if (pushed) {
                w.needs_resync = false;
                ++w.synthetic_fires;
                ++w.chain_same_resync;
            }
            break;
        }
    }
    return true;
}

/// Row 6 in the planned order, no throw.
void row6_decided(Watch& w, ChainTime now, bool installed = true, bool target = true) {
    REQUIRE((w.probe == Probe::Pending && w.called && w.verify_probe && w.armed));
    REQUIRE(run_row6(w, now, planned_order(), installed, target, false));
}

/// Row 7: a strike (`excused == false`) or an ExcusedDeleted, with or without a result.
void row7_strike(Watch& w, ChainTime now, bool excused = false) {
    REQUIRE((w.probe == Probe::Pending && w.called && w.verify_probe && w.armed));
    (void)begin_harvest(w);
    if (!excused)
        ++w.strike_streak;
    if (w.d.snap != 0)
        void_snapshot(w.d, now, kFloor);
    w.probe = Probe::Idle;
    w.grace_counted = false;
}

/// Row 8: an Ancestor Recommit or RecommitDeeper verdict. Nothing of the verification's result is
/// installed (it holds no notification): the snapshot is void and an ordinary re-arm is staged, at
/// once. The held notify stays armed; the re-arm's commit (row 11, through `harvest_plain`)
/// installs.
void row8_recommit(Watch& w, ChainTime now) {
    REQUIRE((w.probe == Probe::Pending && w.called && w.verify_probe && w.armed));
    (void)begin_harvest(w);
    if (w.d.snap != 0)
        void_snapshot(w.d, now, kFloor);
    w.probe = Probe::Deferred; // stage_ancestor_rearm_locked
    w.next_retry_at = now;
    w.grace_counted = false;
}

/// Row 9: a fault row or Appeared; the re-establishing commit follows through the retry.
void row9_fault(Watch& w, ChainTime now) {
    REQUIRE((w.probe == Probe::Pending && w.called && w.verify_probe && w.armed));
    (void)begin_harvest(w);
    if (w.d.snap != 0)
        void_snapshot(w.d, now, kFloor);
    w.armed = false;
    w.probe = Probe::Deferred;
    w.next_retry_at = now + kSeed;
}

/// The three fire-converted resolutions: an at-once re-arm (b), an at-once re-arm counted as a
/// confirmation retry (c) and a failed result on the backend ladder (e). A converted verification
/// is never committed (#9604), so there is no commit row (the former 10a and 10d).
enum class Sub { b, c, e };

/// Row 10: a fire-converted resolution. ONE common line first.
void row10_fire_converted(Watch& w, ChainTime now, Sub sub) {
    REQUIRE((w.probe == Probe::Pending && w.called && w.verify_probe && !w.armed));
    const bool was_verification = begin_harvest(w);
    if (was_verification && !w.armed)
        fire_converted_void(w.d, now, kFloor); // the shared guarded helper
    switch (sub) {
    case Sub::b:
    case Sub::c:
        w.probe = Probe::Deferred; // retry_rearm_now_locked / retry_fire_converted_locked
        w.next_retry_at = now;
        break;
    case Sub::e:
        w.probe = Probe::Deferred; // fail_backend_locked: the backend ladder
        w.backend = true;
        w.next_retry_at = now + kBackend;
        ++w.probe_backend_failed;
        break;
    }
}

/// A plain (non-verification) job's commit.
void harvest_plain(Watch& w, std::uint8_t held = 4) {
    REQUIRE((w.probe == Probe::Pending && w.called && !w.verify_probe));
    (void)begin_harvest(w);
    row11_commit(w, true, held);
}

// -- The chain_partial_warned flag (#9604) -----------------------------------------------------

/// What happens to the ChainPartial warn an install stages. `Discarded`: watch() destroys the
/// establishment's staged warn unread, so nothing is ever claimed for it (spark_registry.cpp,
/// the comment in watch()). `Claimed`: the sweeper's claim_warn took it (the usual case of a
/// re-arm or event install, claimed in the same sweep). `Refused`: claim_warn refused it inside
/// the per-watch hold-off (1 h, kRegWarnHoldOff) and left the flag clear.
enum class WarnClaim { Discarded, Claimed, Refused };

/// The REPLACEMENT branch of install_chain_locked as it touches the flag (spark_registry.cpp,
/// the cause assignment through the `else w.chain_partial_warned = false` arm, about :3095-3123):
/// the cause is install_cause(recorded degrade, nodes, expected, wait, root outcome); a partial
/// cause stages the warn only when the flag is clear (stage_warn_locked), and a claimed warn sets
/// it; a complete or root cause clears it, the ONLY place that does. Returns whether a warn was
/// claimed by this install. A KEEP (NotAttempted) never reaches the flag, so it is not modelled.
bool install_replacement(Watch& w, ChainCause degrade, std::uint8_t nodes, std::uint8_t held,
                         WarnClaim claim, bool wait_created = true) {
    w.chain_nodes = nodes;
    w.chain_armed_held = held;
    if (!w.chain_has_wait && wait_created)
        w.chain_has_wait = true; // "(a) an initial establishment brings its own never-armed wait"
    w.chain_cause =
        install_cause(degrade, nodes, expected_nodes(held), w.chain_has_wait, held == 0);
    if (!is_partial(w.chain_cause)) {
        w.chain_partial_warned = false;
        return false;
    }
    if (w.chain_partial_warned)
        return false; // stage_warn_locked stages nothing for a claimed episode
    if (claim != WarnClaim::Claimed)
        return false; // destroyed unread, or refused by the hold-off: the flag stays clear
    w.chain_partial_warned = true;
    return true;
}

/// A complete install at held depth 4 (every node armed) and a root install (held 0).
void install_complete(Watch& w) {
    (void)install_replacement(w, ChainCause::off, expected_nodes(4), 4, WarnClaim::Claimed);
}
void install_root(Watch& w) {
    (void)install_replacement(w, ChainCause::off, 0, 0, WarnClaim::Claimed);
}

/// A partial install at held depth 4 recording `degrade` with one node fewer than expected.
/// `wait_created` false is an arm whose chain wait could not be created (CreateThreadpoolWait
/// failed): the degrade recorded is then whatever arm_chain's refinement left, which for a
/// permanent unobservable cause OVERWRITES `no_wait` (spark_registry.cpp, the observability step
/// at the end of arm_chain).
bool install_partial(Watch& w, ChainCause degrade, WarnClaim claim, bool wait_created = true) {
    return install_replacement(w, degrade, static_cast<std::uint8_t>(expected_nodes(4) - 1), 4,
                               claim, wait_created);
}

/// One PERIODIC verification of a Target watch (no event debt): the chain is repaired only when
/// periodic_wants_chain says so (want_chain_locked), and the repair is a replacement install that
/// meets the same cause again (the path itself still causes it) with `claim` deciding the fate of
/// the warn it stages. Returns whether the check repaired the chain. `wait_available` is whether
/// the repair's arm can create a chain wait (false: the resource failure persists).
bool periodic_check(Watch& w, ChainCause persisting, WarnClaim claim, bool wait_available = true) {
    if (!periodic_wants_chain(w.chain_cause, w.chain_partial_warned,
                              wait_missing(w.chain_nodes, w.chain_has_wait)))
        return false;
    (void)install_partial(w, persisting, claim, wait_available);
    return true;
}

// -- Fixtures ----------------------------------------------------------------------------------

/// Stage an event verification and bring it to the launch: row 2, the build, row 4.
void stage_build_launch(Watch& w, ChainTime now, milliseconds launch_after = milliseconds{10}) {
    row2_stage(w, now);
    build(w, now);
    row4_launch(w, now + launch_after);
}

/// One complete event cycle that settles the first signal: gen == settled == 1, `last_launch_at`
/// == t(10), probe Idle, armed.
Watch after_one_cycle() {
    Watch w;
    row1_signal(w, t(0));
    stage_build_launch(w, t(0));
    row6_decided(w, t(20));
    return w;
}

} // namespace


TEST_CASE("Registry chain L1 scenario 1: a signal during Deferred admission",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M6 (a refusal zeroes snap, so the harvest settles 0) and M4 (debt settled at the
    // staging) turn this red.
    Watch w;
    row1_signal(w, t(0));
    CHECK(w.d.gen == 1);
    CHECK(w.d.settled == 0);
    CHECK(w.d.owed());

    row2_stage(w, t(0));
    CHECK(w.d.snap == 1);
    CHECK(w.d.owed()); // staging settles nothing
    CHECK(w.d.due_at == t(0) + kSeed);
    check_invariants(w);

    build(w, t(0));
    row5_refuse(w, t(1));
    CHECK(w.d.snap == 1); // NOT 0
    CHECK(w.probe == Probe::Deferred);
    check_invariants(w);

    build(w, t(1) + kSeed);
    row5_refuse(w, t(60));
    CHECK(w.d.snap == 1); // still not 0, after two refusals
    CHECK(w.verify_admission_attempts == 2);
    CHECK(w.d.settled == 0);
    CHECK(w.d.owed());
    check_invariants(w);

    build(w, t(60) + kSeed);
    row4_launch(w, t(200));
    CHECK(w.d.last_launch_at == t(200));
    CHECK(w.chain_verify_launched == 1);
    row6_decided(w, t(300));
    CHECK(w.d.settled == 1);
    CHECK(w.d.snap == 0);
    CHECK_FALSE(w.d.owed()); // no re-owed debt
    check_invariants(w);
}

// A watch that never launched an event verification (last_launch_at is the clock's epoch) is due at
// `now` even inside the first floor after the epoch (a steady_clock epoch is boot): without the
// never-launched guard in floor_due the anchor plus the floor sits in the future, so the first
// event verification after boot would wait up to a floor. The File mechanism's floored() has the
// same guard. Positive control: once a launch is recorded, the floor holds again. Mutation: remove
// the guard (due_at becomes epoch + floor), and the first check goes red.
TEST_CASE("Registry chain L1: a never-launched watch is due at once inside the first floor after the "
          "epoch (floor_due)",
          "[spark][mechanism][7877][r3chain]") {
    const ChainTime early = ChainTime{} + milliseconds{1'000}; // 1 s after the epoch, inside kFloor
    Watch w;
    row1_signal(w, early);
    CHECK(w.d.due_at == early);                // not epoch + kFloor
    CHECK(w.d.due_at < ChainTime{} + kFloor);  // so the guard, not the arithmetic, decided it
    row2_stage(w, early);
    build(w, early + kSeed);
    row4_launch(w, early + milliseconds{10});
    CHECK(w.d.last_launch_at == early + milliseconds{10});
    row6_decided(w, early + milliseconds{20});
    CHECK_FALSE(w.d.owed());
    row1_signal(w, early + milliseconds{30});
    CHECK(w.d.due_at == early + milliseconds{10} + kFloor); // the floor holds after a real launch
    check_invariants(w);
}

// L9: the transient/permanent classification of a partial cause (the pull-forward rule of
// install_chain_locked uses it). The table lists EVERY cause with its expected class, and the size
// check ties it to kChainCauseCount, so a new cause fails the build or this case until it is
// classified. A cause that is not partial is never transient. Mutations: flip any one row.
TEST_CASE("Registry chain L9: every cause is classified transient or not, and only partial ones can be",
          "[spark][mechanism][7877][r3chain]") {
    struct Row {
        ChainCause cause;
        bool transient;
    };
    constexpr std::array<Row, 14> table{{
        {ChainCause::off, false},
        {ChainCause::complete, false},
        {ChainCause::root, false},
        {ChainCause::denied, false},
        {ChainCause::denied_pair, false},
        {ChainCause::top_unreadable, false},
        {ChainCause::vanished, false},
        {ChainCause::notify_failed, false},
        {ChainCause::budget, true},
        {ChainCause::exhausted, true},
        {ChainCause::too_deep, false},
        {ChainCause::no_wait, true},
        {ChainCause::install_failed, false},
        {ChainCause::stale, false},
    }};
    static_assert(table.size() == kChainCauseCount, "classify every ChainCause");
    for (std::size_t i = 0; i < table.size(); ++i) {
        INFO("cause index " << i);
        CHECK(static_cast<std::size_t>(table[i].cause) == i); // the table is in enumerator order
        CHECK(is_transient_partial(table[i].cause) == table[i].transient);
        if (is_transient_partial(table[i].cause))
            CHECK(is_partial(table[i].cause)); // a non-partial cause is never transient
    }
}

TEST_CASE("Registry chain L1 scenario 2: settled never regresses",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M7 (`settled = snap` instead of the max).
    SECTION("the planned sequence from settled 5") {
        Watch w;
        w.d.gen = 5;
        w.d.settled = 5;
        row1_signal(w, t(0));
        CHECK(w.d.gen == 6);
        row2_stage(w, t(0));
        CHECK(w.d.snap == 6);
        build(w, t(0));
        row5_refuse(w, t(1));
        build(w, t(1) + kSeed);
        row4_launch(w, t(100));
        row6_decided(w, t(200));
        CHECK(w.d.settled == 6); // never 0
        check_invariants(w);
    }
    SECTION("a settle with no snapshot cannot lower settled (the max is what holds it)") {
        // Row 6 never settles a periodic harvest (snap == 0); this drives the function directly
        // with that value, the only state in which `settled = snap` and the max differ.
        ChainDebt d;
        d.gen = 5;
        d.settled = 5;
        d.snap = 0;
        settle_decided(d, t(0), kFloor);
        CHECK(d.settled == 5);
        CHECK(d.snap == 0);
    }
}

TEST_CASE("Registry chain L1 scenario 3: a signal during outstanding work",
          "[spark][mechanism][7877][r3chain]") {
    // Mutations M4 and M50 (no restamp at the settle).
    Watch w;
    for (int i = 0; i < 3; ++i)
        row1_signal(w, t(i));
    CHECK(w.d.gen == 3);
    row2_stage(w, t(10));
    CHECK(w.d.snap == 3);
    build(w, t(10));
    row4_launch(w, t(100));
    row1_signal(w, t(200)); // owed before: no restamp
    CHECK(w.d.gen == 4);
    CHECK(w.d.due_at == t(10) + kSeed);
    row6_decided(w, t(300));
    CHECK(w.d.settled == 3);
    CHECK(w.d.owed());
    CHECK(w.d.snap == 0);
    CHECK(w.d.due_at == t(100) + kFloor); // max(now, last_launch_at + floor)
    check_invariants(w);

    // The next row 2 captures the latest generation.
    CHECK_FALSE(row2_applies(w, t(300)));
    CHECK(row2_applies(w, w.d.due_at));
    row2_stage(w, w.d.due_at);
    CHECK(w.d.snap == 4);
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 4: a stale callback after replacement",
          "[spark][mechanism][7877][r3chain]") {
    Watch w = after_one_cycle();
    CHECK_FALSE(w.d.owed());
    // A callback from the replaced chain lands after the settle: a trailing recheck, row 1.
    row1_signal(w, t(30));
    CHECK(w.d.owed());
    CHECK(w.d.due_at == t(10) + kFloor);
    CHECK_FALSE(row2_applies(w, t(30)));
    // One extra event verification, and the debt settles at its harvest.
    stage_build_launch(w, w.d.due_at);
    CHECK(w.d.snap == 2);
    row6_decided(w, w.d.due_at + milliseconds{50});
    CHECK(w.d.settled == 2);
    CHECK_FALSE(w.d.owed());
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 5: strike, ExcusedDeleted, then a decided harvest",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M5 (debt settled on a strike) and M50.
    Watch w;
    row1_signal(w, t(0));
    stage_build_launch(w, t(0), milliseconds{100}); // last_launch_at = t(100)
    row7_strike(w, t(150));
    CHECK(w.d.settled == 0);
    CHECK(w.d.owed());
    CHECK(w.d.snap == 0);
    CHECK(w.d.last_launch_at == t(100));
    CHECK(w.d.due_at == t(100) + kFloor);
    CHECK(w.strike_streak == 1);
    check_invariants(w);

    const ChainTime due1 = w.d.due_at;
    stage_build_launch(w, due1, milliseconds{20}); // row 4 consumes the anchor again
    CHECK(w.d.last_launch_at == due1 + milliseconds{20});
    row7_strike(w, due1 + milliseconds{80}, /*excused=*/true);
    CHECK(w.d.settled == 0);
    CHECK(w.d.owed()); // still owed after both
    CHECK(w.d.due_at == due1 + milliseconds{20} + kFloor);
    check_invariants(w);

    const ChainTime due2 = w.d.due_at;
    stage_build_launch(w, due2);
    row6_decided(w, due2 + milliseconds{40});
    CHECK(w.d.settled == 1); // only at the decided harvest
    CHECK_FALSE(w.d.owed());
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 6: a worker exception is a strike, not a refusal",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M8: a no-result routed as a refusal restamps from the admission seed (t0 + 60 ms),
    // not from the floor anchor.
    Watch w;
    row1_signal(w, t(0));
    row2_stage(w, t(0));
    build(w, t(0));
    row4_launch(w, t(1000)); // t0
    const ChainTime t0 = t(1000);
    row7_strike(w, t0 + milliseconds{10}); // `!r.has_value()`: the debt side is the same as a strike
    CHECK(w.d.due_at >= t0 + kFloor);      // the floor holds
    CHECK(w.d.due_at == t0 + kFloor);
    CHECK(w.strike_streak == 1);           // advanced by one
    CHECK(w.d.owed());
    CHECK(w.d.snap == 0);
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 7: row 6's order under a throw at the Emit push",
          "[spark][mechanism][7877][r3chain]") {
    // The step sequence is data. After a throw at (v) the planned order leaves: probe Idle,
    // needs_resync set, settled advanced, snap zero. No order in which Idle or the settle follows
    // the push leaves that state. (The model pins the table's order; M9, the production statement
    // order of finish_verify_locked, is held by chain pin 14 of
    // tests/test_registry_root_guard_lexical.py, a lexical pin, not by this model.)
    auto good_after_throw = [](const std::vector<Step>& order) {
        Watch w;
        row1_signal(w, t(0));
        stage_build_launch(w, t(0));
        const bool completed = run_row6(w, t(100), order, true, true, /*throw_at_push=*/true);
        return !completed && w.probe == Probe::Idle && w.needs_resync && w.d.settled == 1 && w.d.snap == 0;
    };

    SECTION("the planned order") {
        Watch w;
        row1_signal(w, t(0));
        stage_build_launch(w, t(0));
        const bool completed = run_row6(w, t(100), planned_order(), true, true, true);
        CHECK_FALSE(completed);
        CHECK(w.probe == Probe::Idle);
        CHECK(w.needs_resync);
        CHECK(w.d.settled == 1);
        CHECK(w.d.snap == 0);
        CHECK(w.synthetic_fires == 0); // nothing was delivered
        CHECK(good_after_throw(planned_order()));
    }
    SECTION("every ordering that sets the flag before the push and pushes before the clear") {
        std::vector<Step> order{Step::Install, Step::Idle, Step::Settle, Step::Flag,
                                Step::Dead,    Step::Push, Step::Clear};
        std::sort(order.begin(), order.end());
        const auto pos = [](const std::vector<Step>& o, Step s) {
            return static_cast<int>(std::find(o.begin(), o.end(), s) - o.begin());
        };
        int considered = 0;
        int good = 0;
        do {
            if (!(pos(order, Step::Flag) < pos(order, Step::Push) && pos(order, Step::Push) < pos(order, Step::Clear)))
                continue;
            ++considered;
            const bool expected = pos(order, Step::Idle) < pos(order, Step::Push) &&
                                  pos(order, Step::Settle) < pos(order, Step::Push);
            const bool actual = good_after_throw(order);
            CHECK(actual == expected);
            if (actual)
                ++good;
        } while (std::next_permutation(order.begin(), order.end()));
        CHECK(considered == 840);
        CHECK(good > 0);
        CHECK(good < considered);
    }
}

TEST_CASE("Registry chain L1 scenario 8: an Ancestor recommit",
          "[spark][mechanism][7877][r3chain]") {
    Watch w = after_one_cycle();
    const std::uint32_t resyncs_before = w.chain_same_resync; // the first cycle's own (Target mode)
    row1_signal(w, t(30));
    stage_build_launch(w, w.d.due_at);
    const std::uint64_t settled_before = w.d.settled;
    const ChainTime at = w.d.due_at + milliseconds{500};
    row8_recommit(w, at);
    CHECK(w.d.snap == 0); // voided at the verdict
    CHECK(w.armed);       // the old shelter stays armed until the re-arm commits
    CHECK(w.probe == Probe::Deferred);
    CHECK_FALSE(w.verify_probe); // the re-arm is not a verification
    check_invariants(w);

    build(w, at);
    CHECK_FALSE(w.pl_event);
    row4_launch(w, at + milliseconds{5});
    harvest_plain(w, /*held=*/5);
    CHECK(w.d.settled == settled_before); // no settle at a commit
    CHECK(w.d.owed());                    // still owed after the re-arm
    CHECK(w.armed);
    CHECK(w.probe == Probe::Idle);
    CHECK(w.chain_nodes == 4);
    CHECK(w.d.due_at == w.d.last_launch_at + kFloor);
    check_invariants(w);

    // The first event verification on the new shelter settles with a Discard (no resync in
    // Ancestor mode).
    stage_build_launch(w, w.d.due_at);
    row6_decided(w, w.d.due_at + milliseconds{50}, /*installed=*/true, /*target=*/false);
    CHECK(w.d.settled == w.d.gen);
    CHECK_FALSE(w.d.owed());
    CHECK(w.chain_same_resync == resyncs_before); // Ancestor mode stages no resync
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 9: fire-converted, all three",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M43 (fire_converted_void does nothing: snap survives), M50 (no restamp), M52 (the
    // guard on snap removed: a fire-converted PERIODIC job restamps due_at).
    Watch base;
    row1_signal(base, t(0));
    row2_stage(base, t(0));
    build(base, t(0));
    row4_launch(base, t(100));
    CHECK(base.chain_verify_launched == 1); // counted at row 4 for the launched job
    on_fire(base, t(200));                  // the target fires while the verification is outstanding
    CHECK_FALSE(base.armed);
    const ChainTime at = t(300);
    const ChainTime anchor_due = t(100) + kFloor; // the row-4 anchor plus the floor

    for (const Sub sub : {Sub::b, Sub::c, Sub::e}) {
        INFO("sub-row " << static_cast<int>(sub));
        Watch w = base; // each from a copy of the state
        row10_fire_converted(w, at, sub);
        CHECK(w.probe == Probe::Deferred); // retried or backed off, never committed
        CHECK_FALSE(w.armed);
        CHECK(w.d.snap == 0);
        CHECK(w.d.owed());
        CHECK(w.d.gen == 1);
        CHECK(w.d.settled == 0);
        CHECK(w.d.due_at == anchor_due);
        CHECK(w.chain_verify_launched == 1);
        CHECK(w.verify_launched == 0);
        check_invariants(w);
        if (sub == Sub::e) {
            CHECK(w.probe == Probe::Deferred);
            CHECK(w.backend);
            CHECK_FALSE(w.verify_probe);
            CHECK(w.probe_backend_failed == 1);
        }
    }

    SECTION("a fire-converted PERIODIC job leaves every debt scalar untouched") {
        // Owed debt inside the floor; a periodic verification launched at 4010 ms (row 4 with
        // pl.event == false: the anchor does not move) is converted by a fire at 6000 ms. The
        // unguarded restamp would move due_at from the signal's t(10) + floor to 6000 ms.
        Watch w = after_one_cycle();
        row1_signal(w, t(30));
        const ChainDebt owed_debt = w.d;
        CHECK(owed_debt.due_at == t(10) + kFloor);
        periodic_stage(w, t(4000));
        CHECK(w.d == owed_debt);
        build(w, t(4000));
        row4_launch(w, t(4010));
        CHECK(w.verify_launched == 1);
        CHECK(w.chain_verify_launched == 1); // the earlier event cycle's only
        CHECK(w.d == owed_debt);             // the anchor did not move
        on_fire(w, t(5000));
        row10_fire_converted(w, t(6000), Sub::c);
        CHECK(w.d == owed_debt);
        CHECK(w.d.due_at == t(10) + kFloor);
        check_invariants(w);
    }
}

TEST_CASE("Registry chain L1 scenario 10: a successful Target re-arm while debt exists",
          "[spark][mechanism][7877][r3chain]") {
    Watch w;
    row1_signal(w, t(0)); // debt
    on_fire(w, t(10));    // row 12, the Idle arm: the re-arm job
    CHECK(w.probe == Probe::Pending);
    CHECK(w.needs_resync);
    row4_launch(w, t(20));
    harvest_plain(w); // row 11
    CHECK(w.d.owed());       // still owed after the commit
    CHECK(w.d.snap == 0);
    CHECK(w.d.settled == 0);
    CHECK(w.synthetic_fires == 1); // the commit's own resync
    CHECK(w.chain_same_resync == 0);
    check_invariants(w);

    CHECK(row2_applies(w, t(30)));
    stage_build_launch(w, t(30));
    row6_decided(w, t(100));
    CHECK(w.d.settled == 1);
    CHECK_FALSE(w.d.owed());
    CHECK(w.chain_same_resync == 1); // exactly one extra (the D17 cost)
    CHECK(w.synthetic_fires == 2);
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 11: the staged-Pending conversion",
          "[spark][mechanism][7877][r3chain]") {
    // Errata E2-1: the conversion resets verify_admission_attempts (A0's refuse_launch_locked), so
    // this asserts 0, not the baseline's "untouched".
    Watch w = after_one_cycle();
    row1_signal(w, t(30));
    const ChainTime due = w.d.due_at;
    row2_stage(w, due);
    build(w, due);
    row5_refuse(w, due); // an ordinary refusal first, so the reset is observable
    CHECK(w.verify_admission_attempts == 1);
    build(w, due + kSeed); // the staged-Pending window
    CHECK(w.probe == Probe::Pending);
    on_fire(w, due + kSeed + milliseconds{5}); // the fire during the window
    CHECK_FALSE(w.armed);
    const ChainTime now = due + kSeed + milliseconds{10};
    row5_refuse(w, now); // row 5b
    CHECK_FALSE(w.verify_probe);
    CHECK(w.d.snap == 0);
    CHECK(w.next_retry_at == now);
    CHECK(w.verify_admission_attempts == 0);
    CHECK(w.verify_admission_rejected == 2); // both refusals counted
    CHECK(w.chain_verify_refused == 2);
    CHECK(w.probe == Probe::Deferred);
    CHECK(w.d.owed());
    // Restamped from the anchor (t(10), which this job never advanced): the conversion happens
    // after the anchor's floor has passed, so the restamp is `now`, and last_launch_at is
    // unchanged.
    CHECK(w.d.last_launch_at == t(10));
    CHECK(w.d.due_at == std::max(now, t(10) + kFloor));
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 12: the Deferred conversion",
          "[spark][mechanism][7877][r3chain]") {
    Watch w = after_one_cycle();
    row1_signal(w, t(30));
    const ChainTime due = w.d.due_at;
    row2_stage(w, due);
    build(w, due);
    row5_refuse(w, due);
    CHECK(w.verify_admission_attempts == 1);
    CHECK(w.probe == Probe::Deferred);
    const ChainTime now = due + milliseconds{20};
    on_fire(w, now); // row 5c
    CHECK(w.verify_admission_attempts == 0);
    CHECK_FALSE(w.verify_probe);
    CHECK(w.next_retry_at == now);
    CHECK(w.d.snap == 0);
    CHECK(w.d.owed());
    CHECK(w.d.last_launch_at == t(10));
    CHECK(w.d.due_at == std::max(now, t(10) + kFloor));
    // The grace writes come before the purpose flag clears (the model's declared order).
    const auto idx = [&](const char* name) {
        return std::find(w.writes.begin(), w.writes.end(), name) - w.writes.begin();
    };
    CHECK(idx("accepted_at") < idx("verify_probe"));
    CHECK(idx("grace_counted") < idx("verify_probe"));
    CHECK_FALSE(w.grace_counted);
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 13: 10e, then a second signal during the backend ladder",
          "[spark][mechanism][7877][r3chain]") {
    Watch w;
    row1_signal(w, t(0));
    row2_stage(w, t(0));
    build(w, t(0));
    row4_launch(w, t(10));
    on_fire(w, t(20));
    row10_fire_converted(w, t(30), Sub::e);
    CHECK(w.probe == Probe::Deferred);
    CHECK(w.backend);
    CHECK(w.d.snap == 0);
    row1_signal(w, t(40)); // the second signal
    CHECK(w.d.gen == 2);
    CHECK(w.d.owed());
    CHECK(w.d.snap == 0);
    // Not Idle: row 2 cannot stage even once the due time has passed; the wake is the ladder's.
    CHECK_FALSE(row2_applies(w, w.d.due_at + milliseconds{100}));
    CHECK(w.next_retry_at == t(30) + kBackend);
    check_invariants(w);

    const ChainDebt before = w.d;
    build(w, w.next_retry_at);
    row4_launch(w, w.next_retry_at);
    harvest_plain(w); // the retry's commit (row 11)
    CHECK(w.d.gen == before.gen);
    CHECK(w.d.settled == before.settled);
    CHECK(w.d.owed());

    const ChainTime again = std::max(w.d.due_at, w.next_retry_at);
    CHECK(row2_applies(w, again));
    row2_stage(w, again);
    CHECK(w.d.snap == 2); // the latest gen
    build(w, again);
    row4_launch(w, again + milliseconds{10});
    row6_decided(w, again + milliseconds{50});
    CHECK(w.d.settled == 2); // one event verification settles both signals
    CHECK_FALSE(w.d.owed());
    check_invariants(w);
}

TEST_CASE("Registry chain row 2b: a periodic check takes the visit and owed due debt stays owed "
          "(#9604)",
          "[spark][mechanism][7877][r3chain]") {
    Watch w = after_one_cycle();
    row1_signal(w, t(30)); // owed debt
    REQUIRE(w.d.owed());
    const ChainDebt owed_debt = w.d;
    const ChainTime due_at = w.d.due_at;
    const std::uint32_t launched_before = w.chain_verify_launched;
    periodic_stage(w, due_at + kCadence); // the event is due too: row 2b, nothing staged for it
    CHECK(w.verify_probe);
    CHECK(w.d == owed_debt); // gen, settled, snap and due_at unchanged
    CHECK(w.d.due_at == due_at);
    CHECK(w.d.snap == 0);                              // no snapshot taken for the debt
    CHECK(w.chain_verify_launched == launched_before); // no event verification was staged
}

TEST_CASE("Registry chain L1 scenario 14: Ancestor RecommitDeeper from a periodic verification",
          "[spark][mechanism][7877][r3chain]") {
    // A complete chain is not re-armed by a periodic verification (#9604): the job carries no
    // chain, installs nothing, and the staged re-arm's commit REPLACES the chain at the new depth,
    // so the row-11 tripwire never fires.
    Watch w = after_one_cycle();
    w.chain_cause = ChainCause::complete; // a chain installed at the old shelter, depth 3
    w.chain_nodes = 2;
    row1_signal(w, t(30)); // owed debt, inside the floor
    const ChainDebt owed_debt = w.d;
    periodic_stage(w, t(1000)); // row 2b with snap == 0
    CHECK(w.d.snap == 0);
    build(w, t(1000));
    row4_launch(w, t(1010)); // pl.event == false
    CHECK(w.verify_launched == 1);
    CHECK(w.chain_verify_launched == 1); // the earlier event cycle's only: not incremented again

    CHECK_FALSE(periodic_wants_chain(w.chain_cause, /*warned=*/false, /*wait_is_missing=*/false));
    row8_recommit(w, t(1100));
    CHECK(w.chain_nodes == 2); // nothing of the verification's result is installed
    CHECK(w.d == owed_debt);
    build(w, t(1100));
    row4_launch(w, t(1105));
    harvest_plain(w, /*held=*/5);
    CHECK(w.d == owed_debt); // gen, settled, snap and due_at untouched
    CHECK(w.chain_kept_stale == 0);
    CHECK(w.chain_cause == ChainCause::complete);
    CHECK(w.chain_nodes == 4);
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 15: the snapshot invariant after a 10e",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M43: with row 10's call gone a fire-converted 10e leaves snap != 0 and
    // verify_probe false, and row 2 is unreachable for that watch for good.
    Watch w;
    row1_signal(w, t(0));
    row2_stage(w, t(0));
    CHECK(snapshot_invariant(w));
    build(w, t(0));
    row4_launch(w, t(10));
    on_fire(w, t(20));
    CHECK(snapshot_invariant(w));
    row10_fire_converted(w, t(30), Sub::e);
    CHECK(snapshot_invariant(w));
    CHECK(w.d.snap == 0);
    CHECK_FALSE(w.verify_probe);

    // And the watch recovers: the backend retry commits and the next event verification settles.
    build(w, w.next_retry_at);
    row4_launch(w, w.next_retry_at);
    harvest_plain(w);
    const ChainTime again = std::max(w.d.due_at, w.next_retry_at);
    REQUIRE(row2_applies(w, again));
    row2_stage(w, again);
    build(w, again);
    row4_launch(w, again);
    row6_decided(w, again + milliseconds{5});
    CHECK_FALSE(w.d.owed());
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 16: a KEEP by design never trips",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M47: the `off` exemption removed makes the first install count.
    Watch w;
    REQUIRE(w.chain_cause == ChainCause::off);
    REQUIRE(w.chain_nodes == 0);
    for (const std::uint8_t held : {std::uint8_t{6}, std::uint8_t{3}, std::uint8_t{0}}) {
        INFO("held " << static_cast<int>(held));
        CHECK_FALSE(kept_chain_stale(w.chain_cause, w.chain_nodes, held, w.chain_armed_held));
        install_result(w, /*attempted=*/false, held);
        CHECK(w.chain_kept_stale == 0);
        CHECK(w.chain_cause == ChainCause::off);
    }
}

TEST_CASE("Registry chain L1 scenario 17: a KEEP over an installed chain",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M48: a re-count on every KEEP over an already-stale chain. The depth-0 step is a
    // no-crash step only (it cannot discriminate M49; L8 does).
    Watch w;
    w.chain_cause = ChainCause::complete;
    w.chain_nodes = 5;
    w.chain_armed_held = 6;

    install_result(w, false, 6); // expected 5 == nodes: no trip
    CHECK(w.chain_kept_stale == 0);
    CHECK(w.chain_cause == ChainCause::complete);

    install_result(w, false, 4); // expected 3 != 5: stale, counted once
    CHECK(w.chain_kept_stale == 1);
    CHECK(w.chain_cause == ChainCause::stale);

    install_result(w, false, 2); // already stale: re-marked, NOT re-counted
    CHECK(w.chain_kept_stale == 1);
    CHECK(w.chain_cause == ChainCause::stale);

    install_result(w, false, 0); // the root-held depth: still one count in all
    CHECK(w.chain_kept_stale == 1);
    CHECK(w.chain_cause == ChainCause::stale);
}

TEST_CASE(
    "Registry chain L1 scenario 17b: a KEEP over a partial chain is measured by its armed depth",
    "[spark][mechanism][7877][r3chain]") {
    // A permanent partial chain (denied) holds fewer nodes than its depth calls for; the KEEP of a
    // periodic verification must not mistake that for staleness (#9604).
    Watch w;
    w.chain_cause = ChainCause::denied;
    w.chain_nodes = 2;
    w.chain_armed_held = 6; // expected_nodes(6) is 5, the chain holds 2

    for (int i = 0; i < 3; ++i) {
        install_result(w, false, 6); // the same depth, kept every check
        CHECK(w.chain_kept_stale == 0);
        CHECK(w.chain_cause == ChainCause::denied);
    }

    install_result(w, false, 4); // the held depth moved: armed for 6, now 4
    CHECK(w.chain_kept_stale == 1);
    CHECK(w.chain_cause == ChainCause::stale);

    install_result(w, false, 4); // already stale: re-marked, not re-counted
    CHECK(w.chain_kept_stale == 1);
    CHECK(w.chain_cause == ChainCause::stale);
}

TEST_CASE("Registry chain L8: kept_chain_counts is once per episode",
          "[spark][mechanism][7877][r3chain]") {
    // Counted when the tripwire holds and the chain is not already stale.
    CHECK(kept_chain_counts(ChainCause::complete, 5, 4, 6));
    CHECK(kept_chain_counts(ChainCause::denied, 2, 4, 6));
    CHECK_FALSE(kept_chain_counts(ChainCause::denied, 2, 6, 6)); // armed for this depth
    CHECK_FALSE(kept_chain_counts(ChainCause::complete, 5, 6, 6));
    CHECK_FALSE(kept_chain_counts(ChainCause::stale, 2, 6, 6)); // trips, but already stale
    CHECK_FALSE(kept_chain_counts(ChainCause::off, 2, 4, 6));
}

TEST_CASE("Registry chain L1 scenario 18: a decided harvest whose install failed",
          "[spark][mechanism][7877][r3chain]") {
    // Mutation M55: the settle made unconditional on the install.
    Watch w;
    for (int i = 0; i < 3; ++i)
        row1_signal(w, t(i));
    stage_build_launch(w, t(10));
    CHECK(w.d.snap == 3);
    const ChainTime at = t(100);
    row6_decided(w, at, /*installed=*/false);
    CHECK(w.d.settled == 0); // unchanged
    CHECK(w.d.snap == 0);
    CHECK(w.d.owed());
    CHECK(w.d.due_at == w.d.last_launch_at + kFloor); // max(now, last_launch_at + floor)
    check_invariants(w);

    // The retry captures the same generation again, and the settle follows only a good install.
    const ChainTime retry = w.d.due_at;
    stage_build_launch(w, retry);
    CHECK(w.d.snap == 3);
    row6_decided(w, retry + milliseconds{50}, /*installed=*/true);
    CHECK(w.d.settled == 3);
    CHECK_FALSE(w.d.owed());
    check_invariants(w);
}

TEST_CASE("Registry chain L1 scenario 19: a Deferred periodic verification with owed debt "
          "is converted",
          "[spark][mechanism][7877][r3chain]") {
    // Every debt scalar untouched, at BOTH conversion sites (row 5c, the Deferred arm of on_fire,
    // and row 5b, the reconcile branch) and for a periodic job (snap == 0). Mutation M52 (the guard
    // on snap removed from fire_converted_void): the restamp moves due_at from t(10) + floor to the
    // later conversion time.
    SECTION("row 5c: the target fires while the periodic verification is Deferred") {
        Watch w = after_one_cycle();
        row1_signal(w, t(30));
        const ChainDebt owed_debt = w.d;
        periodic_stage(w, t(4000));
        CHECK(w.d == owed_debt);
        on_fire(w, t(6000)); // Deferred and verify_probe: row 5c
        CHECK_FALSE(w.verify_probe);
        CHECK(w.verify_admission_attempts == 0);
        CHECK(w.d == owed_debt);
        CHECK(w.d.due_at == t(10) + kFloor);
        check_invariants(w);
    }
    SECTION("row 5b: the target fires while the periodic launch is staged and refused") {
        Watch w = after_one_cycle();
        row1_signal(w, t(30));
        const ChainDebt owed_debt = w.d;
        periodic_stage(w, t(4000));
        build(w, t(4000));
        CHECK_FALSE(w.pl_event);
        on_fire(w, t(5500));
        row5_refuse(w, t(6000));
        CHECK_FALSE(w.verify_probe);
        CHECK(w.chain_verify_refused == 0); // a periodic refusal is not an event refusal
        CHECK(w.verify_admission_rejected == 1);
        CHECK(w.d == owed_debt);
        CHECK(w.d.due_at == t(10) + kFloor);
        check_invariants(w);
    }
}

TEST_CASE("Registry chain L1 scenario 20: a periodic Same with a restored resync pending "
          "pushes no Emit",
          "[spark][mechanism][7877][r3chain]") {
    // Row 6 (v) pushes only the resync THAT harvest's (iii) set (`event && decided && Target`),
    // never a restored `needs_resync` left by an earlier Emit whose submit threw (A0-1): that debt
    // belongs to the Idle block and its own backoff, and a periodic Same (snap == 0) does (i), (ii)
    // and (iv) only. Mutation: the push condition dropped back to `needs_resync` alone, or the
    // `event` term removed from the staging condition, turns every section red.
    SECTION("a Target periodic Same, restored resync pending") {
        Watch w = after_one_cycle();
        row1_signal(w, t(30)); // owed debt that is not yet due: the next verification is periodic
        periodic_stage(w, t(4000));
        build(w, t(4000));
        row4_launch(w, t(4010));
        CHECK(w.d.snap == 0);
        w.needs_resync = true; // restored by an earlier Emit whose submit threw
        const ChainDebt before = w.d;
        const auto fires0 = w.synthetic_fires;
        const auto resync0 = w.chain_same_resync;
        row6_decided(w, t(4100));
        CHECK(w.needs_resync);                       // untouched: the Idle block owns it
        CHECK(w.synthetic_fires == fires0);          // no Emit pushed
        CHECK(w.chain_same_resync == resync0);
        CHECK(w.d == before);                        // anchor, floor stamp, gen, settled and snap untouched
        CHECK(w.probe == Probe::Idle);
        check_invariants(w);
    }
    SECTION("an Ancestor periodic Same, restored resync pending") {
        Watch w = after_one_cycle();
        row1_signal(w, t(30));
        periodic_stage(w, t(4000));
        build(w, t(4000));
        row4_launch(w, t(4010));
        w.needs_resync = true;
        const ChainDebt before = w.d;
        const auto fires0 = w.synthetic_fires;
        REQUIRE(run_row6(w, t(4100), planned_order(), true, /*target=*/false, false));
        CHECK(w.needs_resync);
        CHECK(w.synthetic_fires == fires0);
        CHECK(w.d == before);
        check_invariants(w);
    }
    SECTION("positive control: an EVENT Same on a Target still stages and pushes its own resync") {
        Watch w = after_one_cycle();
        row1_signal(w, t(5100));
        stage_build_launch(w, t(5100));
        const auto fires0 = w.synthetic_fires;
        row6_decided(w, t(5200));
        CHECK_FALSE(w.needs_resync); // set by (iii), pushed by (v), cleared
        CHECK(w.synthetic_fires == fires0 + 1);
        check_invariants(w);
    }
}

TEST_CASE("Registry chain L1 scenario 21: a root outcome installs only for a watch that holds the "
          "root", "[spark][mechanism][7877][r3chain]") {
    // Mutation M64: root_outcome_admitted answering true for every watch (the guard dropped, the
    // finding g4-up-1). Without it a strike or an excused delete whose fresh walk reached the hive
    // root (a zero-node result, cause `root`) replaces the chain of a watch that holds a real
    // ancestor with an empty chain that reads as complete for its depth.
    SECTION("a watch holding a real ancestor keeps its chain over a root outcome") {
        Watch w;
        row11_commit(w, true, 4); // a complete chain of 3 nodes
        REQUIRE(w.chain_cause == ChainCause::complete);
        REQUIRE(w.chain_nodes == 3);
        // The strike and the excused delete (both undecided) that attempted a chain: held == 0.
        install_harvest(w, /*ok=*/true, /*decided=*/false, /*attempted=*/true, /*held=*/0,
                        /*watch_root_held=*/false);
        CHECK(w.chain_cause == ChainCause::complete);
        CHECK(w.chain_nodes == 3);
        CHECK(w.chain_kept_stale == 0);
        // Not even a decided harvest of a root outcome is admitted for such a watch.
        install_harvest(w, true, /*decided=*/true, /*attempted=*/true, 0, false);
        CHECK(w.chain_cause == ChainCause::complete);
        CHECK(w.chain_nodes == 3);
    }
    SECTION("a watch holding the hive root installs the root outcome") {
        Watch w;
        install_harvest(w, true, /*decided=*/true, /*attempted=*/true, 0, /*watch_root_held=*/true);
        CHECK(w.chain_cause == ChainCause::root);
        CHECK(w.chain_nodes == 0);
        // And an undecided result that attempted one, the same.
        Watch u;
        install_harvest(u, true, /*decided=*/false, true, 0, true);
        CHECK(u.chain_cause == ChainCause::root);
    }
    SECTION("a result that holds a key is admitted for either kind of watch") {
        for (const bool root_held : {false, true}) {
            INFO("root_held " << root_held);
            Watch w;
            install_harvest(w, true, /*decided=*/false, /*attempted=*/true, /*held=*/3, root_held);
            CHECK(w.chain_nodes == 2);
            CHECK(w.chain_cause == ChainCause::complete);
        }
    }
    SECTION("the rest of the guard is unchanged") {
        // An undecided result that attempted nothing is not installed; a decided one is (a KEEP);
        // a result that is not ok never is.
        CHECK_FALSE(harvest_installs(true, false, false, 3, false));
        CHECK(harvest_installs(true, true, false, 3, false));
        CHECK_FALSE(harvest_installs(false, true, true, 3, true));
        CHECK(root_outcome_admitted(1, false));
        CHECK(root_outcome_admitted(255, false));
        CHECK_FALSE(root_outcome_admitted(0, false));
        CHECK(root_outcome_admitted(0, true));
    }
}

TEST_CASE("Registry chain L1: every row from every reachable state keeps the invariants",
          "[spark][mechanism][7877][r3chain]") {
    // A deterministic random walk over the whole table (a fixed-seed LCG, so a failure reproduces),
    // with the invariants of 4.4 checked after every step, and a drain at the end of each walk that
    // must settle all owed debt: a watch that can no longer stage (the V3C defect, M43) fails it.
    std::uint64_t rng = 0x9E3779B97F4A7C15ull;
    const auto next = [&rng](std::uint64_t n) {
        rng = rng * 6364136223846793005ull + 1442695040888963407ull;
        return static_cast<std::uint64_t>((rng >> 33) % n);
    };

    constexpr int kWalks = 1500;
    constexpr int kSteps = 60;
    int applied_acts = 0;

    for (int walk = 0; walk < kWalks; ++walk) {
        Watch w;
        ChainTime now = t(0);
        for (int step = 0; step < kSteps; ++step) {
            now += milliseconds{static_cast<std::int64_t>(next(4) == 0 ? next(12'000) : next(120))};
            const std::uint64_t prev_gen = w.d.gen;
            const std::uint64_t prev_settled = w.d.settled;
            const bool owed_before = w.d.owed();
            const ChainTime prev_due = w.d.due_at;
            bool signalled = false;
            const std::uint64_t act = next(17);
            const bool pending_called = w.probe == Probe::Pending && w.called;
            switch (act) {
            case 0:
                row1_signal(w, now);
                signalled = true;
                ++applied_acts;
                break;
            case 1:
                if (row2_applies(w, now)) {
                    if (next(3) == 0)
                        row3_no_room(w, now);
                    else
                        row2_stage(w, now);
                    ++applied_acts;
                }
                break;
            case 2:
                if (w.armed && w.probe == Probe::Idle && w.d.snap == 0) {
                    periodic_stage(w, now);
                    ++applied_acts;
                }
                break;
            case 3:
            case 4:
                if (w.probe == Probe::Deferred && now >= w.next_retry_at) {
                    build(w, now);
                    ++applied_acts;
                }
                break;
            case 5:
                if (w.probe == Probe::Pending && !w.called) {
                    row4_launch(w, now);
                    ++applied_acts;
                }
                break;
            case 6:
                if (w.probe == Probe::Pending && !w.called) {
                    row5_refuse(w, now);
                    ++applied_acts;
                }
                break;
            case 7:
            case 8:
                on_fire(w, now);
                ++applied_acts;
                break;
            case 9:
                if (pending_called && !w.verify_probe) {
                    harvest_plain(w);
                    ++applied_acts;
                }
                break;
            default:
                if (pending_called && w.verify_probe && w.armed) {
                    switch (act) {
                    case 10:
                        row6_decided(w, now, true, true);
                        break;
                    case 11:
                        row6_decided(w, now, true, false);
                        break;
                    case 12:
                        row6_decided(w, now, false, true);
                        break;
                    case 13:
                        row7_strike(w, now, next(2) == 0);
                        break;
                    case 14:
                        row8_recommit(w, now);
                        break;
                    default:
                        row9_fault(w, now);
                        break;
                    }
                    ++applied_acts;
                } else if (pending_called && w.verify_probe && !w.armed) {
                    row10_fire_converted(w, now, static_cast<Sub>(next(3)));
                    ++applied_acts;
                }
                break;
            }

            if (!invariants_hold(w))
                FAIL("walk " << walk << " step " << step << " act " << act << ": gen " << w.d.gen << " settled "
                             << w.d.settled << " snap " << w.d.snap << " verify_probe " << w.verify_probe);
            if (w.d.gen < prev_gen || w.d.settled < prev_settled)
                FAIL("walk " << walk << " step " << step << " act " << act << ": a counter moved backwards");
            if (signalled && owed_before && w.d.due_at != prev_due)
                FAIL("walk " << walk << " step " << step << ": a signal restamped owed debt");
            if (signalled && !owed_before && w.d.due_at < w.d.last_launch_at + kFloor)
                FAIL("walk " << walk << " step " << step << ": a fresh signal inside the floor");
        }

        // Drain: stop signalling and drive the happy path; all owed debt must settle.
        bool settled_out = false;
        for (int i = 0; i < 80 && !settled_out; ++i) {
            now += milliseconds{31'000};
            switch (w.probe) {
            case Probe::Deferred:
                if (now >= w.next_retry_at)
                    build(w, now);
                break;
            case Probe::Pending:
                if (!w.called)
                    row4_launch(w, now);
                else if (!w.verify_probe)
                    harvest_plain(w);
                else if (w.armed)
                    row6_decided(w, now, true, true);
                else
                    row10_fire_converted(w, now, Sub::c);
                break;
            case Probe::Idle:
                if (!w.d.owed())
                    settled_out = true;
                else if (row2_applies(w, now))
                    row2_stage(w, now);
                break;
            }
            if (!invariants_hold(w))
                FAIL("walk " << walk << " drain step " << i << ": an invariant broke");
        }
        if (!settled_out)
            FAIL("walk " << walk << " did not drain: gen " << w.d.gen << " settled " << w.d.settled
                         << " snap " << w.d.snap);
    }
    CHECK(applied_acts > kWalks * 10);
}

// ── The held check's pure decisions (#9604) ─────────────────────────────────────────────────
// Tagged WITHOUT [7877] and [r3chain] on purpose: shards D and F were over their split trigger
// when these were added, so they run through [mechanism].

// Eligibility is the one table: Target mode, a complete installed chain, a recorded name, and no
// unanswered held check on that chain. Mutations pinned: any one condition dropped.
TEST_CASE("Registry held check: eligible only for a named Target watch on a complete, intact chain "
          "(#9604)",
          "[spark][mechanism][9604]") {
    for (std::size_t c = 0; c < kChainCauseCount; ++c) {
        const auto cause = static_cast<ChainCause>(c);
        for (const bool target : {false, true})
            for (const bool named : {false, true})
                for (const bool intact : {false, true}) {
                    INFO("cause " << c << " target " << target << " named " << named << " intact "
                                  << intact);
                    CHECK(held_check_eligible(target, cause, named, intact) ==
                          (target && cause == ChainCause::complete && named && intact));
                }
    }
}

// Only nodes that exist are registered again. Mutation pinned: the mask returned unbounded.
TEST_CASE("Registry held check: the re-register mask keeps the fired nodes that exist (#9604)",
          "[spark][mechanism][9604]") {
    CHECK(held_reregister_mask(0, 4) == 0);
    CHECK(held_reregister_mask(0b0101, 4) == 0b0101);
    CHECK(held_reregister_mask(0b1111, 4) == 0b1111);
    CHECK(held_reregister_mask(0b11'0000, 4) == 0); // past the chain
    CHECK(held_reregister_mask(~std::uint64_t{0}, 0) == 0);
    CHECK(held_reregister_mask(~std::uint64_t{0}, 3) == 0b111);
    CHECK(held_reregister_mask(~std::uint64_t{0}, 63) == ~std::uint64_t{0} >> 1);
    CHECK(held_reregister_mask(std::uint64_t{1} << 63, 64) == std::uint64_t{1} << 63);
}

// Same needs every step; each other row names why it is not. Mutations pinned: "no fired node"
// read as Same, a partly refused re-registration read as Same, an unread name read as Same.
TEST_CASE("Registry held check: only a complete re-registration and the same name is Same (#9604)",
          "[spark][mechanism][9604]") {
    struct Row {
        bool has_result;
        std::uint64_t fired, registered;
        bool name_read, name_equal;
        HeldAnswer want;
    };
    static constexpr Row rows[] = {
        {true, 0b10, 0b10, true, true, HeldAnswer::Same},
        {true, 0b11, 0b11, true, true, HeldAnswer::Same},
        {false, 0b10, 0b10, true, true, HeldAnswer::NoResult},
        {false, 0, 0, false, false, HeldAnswer::NoResult},
        {true, 0, 0, true, true, HeldAnswer::NoFiredNode},
        {true, 0, 0, false, false, HeldAnswer::NoFiredNode},
        {true, 0b11, 0b01, true, true, HeldAnswer::RegisterFailed},
        {true, 0b10, 0, false, false, HeldAnswer::RegisterFailed},
        {true, 0b10, 0b10, false, true, HeldAnswer::NameUnreadable},
        {true, 0b10, 0b10, true, false, HeldAnswer::NameDiffers},
    };
    for (const Row& r : rows) {
        INFO("fired " << r.fired << " registered " << r.registered << " read " << r.name_read
                      << " equal " << r.name_equal);
        CHECK(held_answer(r.has_result, r.fired, r.registered, r.name_read, r.name_equal) ==
              r.want);
    }
}

// ---------------------------------------------------------------------------------------------
// L10: the partial-episode warn flag (#9604)
// ---------------------------------------------------------------------------------------------
//
// These cases pin the MODEL (install_replacement and periodic_check above restate the flag's
// writes in spark_registry.cpp) together with the production predicate periodic_wants_chain,
// which they call. They do NOT run the real wiring. The Windows mechanism cases in
// test_spark_mechanism.cpp cover that the flag is set at a claimed warn and read at the periodic
// check, and that a complete install clears it ("a permanent partial Target chain is repaired once
// per episode" and "a complete chain ends a partial episode and the next episode warns again"),
// and that a claim refused by the hold-off leaves it clear ("a second partial episode inside the
// warn hold-off keeps repairing at every check"). That a ROOT install clears it is covered by the
// model only (no Windows case). A mutation of the production site is caught in those cases for the
// parts they cover, not here.

TEST_CASE("Registry chain L10: a complete install ends a partial episode (#9604)",
          "[spark][mechanism][7877][r3chain]") {
    constexpr int kChecks = 6;
    const auto repairs_over = [](Watch& w, ChainCause persisting, WarnClaim claim) {
        int n = 0;
        for (int i = 0; i < kChecks; ++i)
            n += periodic_check(w, persisting, claim) ? 1 : 0;
        return n;
    };
    Watch w;
    // Establishment: a partial chain of a permanent cause whose staged warn watch() destroyed
    // unread, so the flag is clear and nothing was claimed.
    CHECK_FALSE(install_partial(w, ChainCause::denied, WarnClaim::Discarded));
    CHECK(w.chain_cause == ChainCause::denied);
    CHECK_FALSE(w.chain_partial_warned);
    // The first periodic check wants the chain (the repair); its install's warn is claimed.
    CHECK(periodic_check(w, ChainCause::denied, WarnClaim::Claimed));
    CHECK(w.chain_partial_warned);
    // Every later check keeps it: exactly one repair in the episode.
    CHECK(repairs_over(w, ChainCause::denied, WarnClaim::Claimed) == 0);
    CHECK(w.chain_cause == ChainCause::denied);

    SECTION("the next episode's install claims its warn again, and no check repairs it") {
        // The refusal clears and a re-arm installs a complete chain: the episode ends.
        install_complete(w);
        CHECK(w.chain_cause == ChainCause::complete);
        CHECK_FALSE(w.chain_partial_warned);
        CHECK(repairs_over(w, ChainCause::denied, WarnClaim::Claimed) ==
              0); // complete wants nothing
        // The refusal returns: this install stages its warn and the claim succeeds AGAIN. A flag
        // that survived the complete install would stage nothing and return false here.
        CHECK(install_partial(w, ChainCause::denied, WarnClaim::Claimed));
        CHECK(w.chain_partial_warned);
        CHECK(repairs_over(w, ChainCause::denied, WarnClaim::Claimed) == 0);
    }
    SECTION("a second episode whose warn was not claimed at its install repairs exactly once") {
        install_complete(w);
        CHECK_FALSE(install_partial(w, ChainCause::denied, WarnClaim::Discarded));
        CHECK_FALSE(w.chain_partial_warned);
        CHECK(periodic_check(w, ChainCause::denied, WarnClaim::Claimed)); // the one more repair
        CHECK(w.chain_partial_warned);
        CHECK(repairs_over(w, ChainCause::denied, WarnClaim::Claimed) == 0);
    }
    SECTION("a ROOT install ends the episode the same way") {
        install_root(w);
        CHECK(w.chain_cause == ChainCause::root);
        CHECK_FALSE(w.chain_partial_warned);
        CHECK_FALSE(periodic_wants_chain(w.chain_cause, w.chain_partial_warned,
                                         wait_missing(w.chain_nodes, w.chain_has_wait)));
        CHECK(install_partial(w, ChainCause::vanished, WarnClaim::Claimed));
        CHECK(w.chain_partial_warned);
        CHECK(repairs_over(w, ChainCause::vanished, WarnClaim::Claimed) == 0);
    }
}

TEST_CASE("Registry chain L10: a refused warn claim leaves every periodic check repairing (#9604)",
          "[spark][mechanism][7877][r3chain]") {
    // The second partial episode inside the per-watch hold-off: claim_warn refuses the claim and
    // leaves the flag clear, so the permanent cause is repaired at EVERY check (the cost the fix
    // removed, bounded by the one-hour hold-off). This pins the documented corner, not a wish.
    constexpr int kChecks = 9;
    Watch w;
    CHECK(install_partial(w, ChainCause::denied, WarnClaim::Claimed)); // episode one, claimed
    install_complete(w);
    CHECK_FALSE(
        install_partial(w, ChainCause::denied, WarnClaim::Refused)); // episode two, held off
    CHECK_FALSE(w.chain_partial_warned);
    int repairs = 0;
    for (int i = 0; i < kChecks; ++i) {
        INFO("check " << i);
        repairs += periodic_check(w, ChainCause::denied, WarnClaim::Refused) ? 1 : 0;
        CHECK_FALSE(w.chain_partial_warned);
    }
    CHECK(repairs == kChecks);
    // Once the hold-off has elapsed a claim succeeds, and the repairs stop after that one.
    CHECK(periodic_check(w, ChainCause::denied, WarnClaim::Claimed));
    CHECK(w.chain_partial_warned);
    for (int i = 0; i < kChecks; ++i)
        CHECK_FALSE(periodic_check(w, ChainCause::denied, WarnClaim::Claimed));
}

TEST_CASE("Registry chain L10 (characterisation): the warn flag is a latch across a re-arm into "
          "another cause (#9604)",
          "[spark][mechanism][7877][r3chain]") {
    // CHARACTERISATION of today's behaviour, not a statement of what is right. The model has no
    // fault step: each install_partial below is an install-to-install transition, as a fire or a
    // retry's re-arm produces, and no fault is modelled. The flag is cleared
    // ONLY by a complete or root install, so a re-arm into a DIFFERENT partial cause
    // inherits `warned == true`, stages no new warn, and is repaired or not by the new cause's
    // class alone. If a follow-up lands that retries a permanent cause (for instance on a slow
    // cadence), or resets the flag when the cause changes, these expectations flip on purpose.
    constexpr int kChecks = 5;
    Watch w;
    CHECK(install_partial(w, ChainCause::denied, WarnClaim::Claimed));
    REQUIRE(w.chain_partial_warned);

    SECTION("permanent -> another permanent cause: no new claim, never repaired") {
        CHECK_FALSE(install_partial(w, ChainCause::top_unreadable, WarnClaim::Claimed));
        CHECK(w.chain_cause == ChainCause::top_unreadable);
        CHECK(w.chain_partial_warned);
        for (int i = 0; i < kChecks; ++i)
            CHECK_FALSE(periodic_check(w, ChainCause::top_unreadable, WarnClaim::Claimed));
    }
    SECTION("permanent -> transient cause: repaired at every check, flag still set") {
        CHECK_FALSE(install_partial(w, ChainCause::budget, WarnClaim::Claimed));
        CHECK(w.chain_cause == ChainCause::budget);
        CHECK(w.chain_partial_warned);
        int repairs = 0;
        for (int i = 0; i < kChecks; ++i)
            repairs += periodic_check(w, ChainCause::budget, WarnClaim::Claimed) ? 1 : 0;
        CHECK(repairs == kChecks);
        CHECK(w.chain_partial_warned);
    }
    SECTION("transient -> permanent cause: the new cause is never repaired either") {
        CHECK_FALSE(install_partial(w, ChainCause::budget, WarnClaim::Claimed));
        CHECK_FALSE(install_partial(w, ChainCause::vanished, WarnClaim::Claimed));
        CHECK(w.chain_cause == ChainCause::vanished);
        for (int i = 0; i < kChecks; ++i)
            CHECK_FALSE(periodic_check(w, ChainCause::vanished, WarnClaim::Claimed));
    }
}

TEST_CASE(
    "Registry chain L10 (characterisation): a warned permanent cause is not re-attempted when it "
    "clears (#9604)",
    "[spark][mechanism][7877][r3chain]") {
    // CHARACTERISATION: once the episode's warn is claimed, no periodic check re-attempts a
    // permanent partial chain, so a cause that has since cleared (an ACL fixed, an ancestor back)
    // goes unnoticed by the periodic path: only an event verification, a target fire re-arm, a
    // retry after a fault or a new watch() installs a replacement. The model cannot see the path,
    // so the check is that the predicate stays false and the chain unchanged however many checks
    // pass. If a follow-up retries permanent causes, this flips on purpose.
    constexpr int kChecks = 25;
    for (const auto cause :
         {ChainCause::denied, ChainCause::denied_pair, ChainCause::top_unreadable,
          ChainCause::vanished, ChainCause::notify_failed, ChainCause::too_deep}) {
        INFO("cause " << static_cast<int>(cause));
        Watch w;
        CHECK(install_partial(w, cause, WarnClaim::Claimed));
        const auto nodes = w.chain_nodes;
        for (int i = 0; i < kChecks; ++i) {
            CHECK_FALSE(periodic_wants_chain(w.chain_cause, w.chain_partial_warned,
                                             wait_missing(w.chain_nodes, w.chain_has_wait)));
            CHECK_FALSE(periodic_check(w, cause, WarnClaim::Claimed));
        }
        CHECK(w.chain_cause == cause);
        CHECK(w.chain_nodes == nodes);
        CHECK(w.chain_partial_warned);
    }
}

TEST_CASE("Registry chain L11: a missing wait is repaired under a permanent cause (#9604)",
          "[spark][mechanism][7877][r3chain]") {
    // The compound arm: CreateThreadpoolWait failed (no_wait) AND the observability refinement at
    // the end of arm_chain recorded a permanent unobservable cause over it, so the install's
    // cause is the permanent one and `no_wait` is invisible to periodic_wants_chain. The third
    // input (wait_missing) is what still repairs it. The model restates the install's wait
    // adoption (install_replacement's `wait_created`); the production wiring is covered by the
    // Windows case "a permanent cause hides a failed wait creation (#9604)" in
    // test_spark_mechanism.cpp. Mutation: dropping the third input from periodic_wants_chain turns
    // the first two checks red here; dropping it from want_chain_locked is caught only by the
    // Windows case.
    constexpr int kChecks = 6;
    for (const auto cause : {ChainCause::top_unreadable, ChainCause::denied_pair}) {
        INFO("permanent cause " << static_cast<int>(cause));
        Watch w;
        // Establishment: permanent cause recorded, nodes armed, NO wait created; watch() destroys
        // the staged warn unread.
        CHECK_FALSE(install_partial(w, cause, WarnClaim::Discarded, /*wait_created=*/false));
        CHECK(w.chain_cause == cause);
        CHECK(w.chain_nodes > 0);
        CHECK_FALSE(w.chain_has_wait);
        CHECK_FALSE(w.chain_partial_warned);
        // The first check repairs it for the unwarned episode (as before), the wait cannot be
        // created again, and the warn is claimed at that install.
        CHECK(periodic_check(w, cause, WarnClaim::Claimed, /*wait_available=*/false));
        CHECK(w.chain_partial_warned);
        CHECK_FALSE(w.chain_has_wait);
        // WARNED, wait still missing, resources still failing: every check repairs again, like
        // any transient cause (the pre-fix model stopped here after the one repair).
        for (int i = 0; i < kChecks; ++i)
            CHECK(periodic_check(w, cause, WarnClaim::Claimed, /*wait_available=*/false));
        CHECK(w.chain_cause == cause);
        // Resources recover: the next check repairs once more, the wait exists, and the permanent
        // cause is then treated as before (warned, no more repairs).
        CHECK(periodic_check(w, cause, WarnClaim::Claimed, /*wait_available=*/true));
        CHECK(w.chain_has_wait);
        CHECK(w.chain_cause == cause);
        CHECK(w.chain_partial_warned);
        for (int i = 0; i < kChecks; ++i)
            CHECK_FALSE(periodic_check(w, cause, WarnClaim::Claimed));
    }
}

TEST_CASE("Registry chain L11: a permanent cause with its wait present is not repaired (#9604)",
          "[spark][mechanism][7877][r3chain]") {
    // The control for the case above: the third input is false for a watch whose wait exists, so
    // the owner-accepted permanent-cause behaviour (one repair, then none) is unchanged, and a
    // chain of no node is not "missing" a wait it does not need.
    constexpr int kChecks = 6;
    Watch w;
    CHECK_FALSE(install_partial(w, ChainCause::top_unreadable, WarnClaim::Discarded));
    CHECK(w.chain_has_wait);
    CHECK(periodic_check(w, ChainCause::top_unreadable, WarnClaim::Claimed));
    for (int i = 0; i < kChecks; ++i)
        CHECK_FALSE(periodic_check(w, ChainCause::top_unreadable, WarnClaim::Claimed));

    // A permanent cause that armed no node at all (a path too deep): nothing to deliver, so no
    // wait is needed and none is "missing", whether or not the arm could create one.
    Watch empty;
    CHECK(install_replacement(empty, ChainCause::too_deep, 0, 4, WarnClaim::Claimed,
                              /*wait_created=*/false));
    CHECK(empty.chain_cause == ChainCause::too_deep);
    CHECK(empty.chain_partial_warned);
    CHECK_FALSE(wait_missing(empty.chain_nodes, empty.chain_has_wait));
    for (int i = 0; i < kChecks; ++i)
        CHECK_FALSE(periodic_wants_chain(empty.chain_cause, empty.chain_partial_warned,
                                         wait_missing(empty.chain_nodes, empty.chain_has_wait)));
}

TEST_CASE("Registry chain L12: the decided-move budget allows a burst, then one per refill period "
          "(#10167)",
          "[spark][mechanism][7877][r3chain]") {
    using std::chrono::seconds;
    const ChainTime t0{seconds{1000}};
    const std::chrono::milliseconds refill{seconds{30}};
    MoveBudget b;
    // Burst: mutant "burst 2 or 4" fails here.
    CHECK(take_move(b, t0, refill));
    CHECK(take_move(b, t0 + seconds{1}, refill));
    CHECK(take_move(b, t0 + seconds{2}, refill));
    CHECK_FALSE(take_move(b, t0 + seconds{3}, refill));
    // One token per whole period, counted from the first spend.
    CHECK_FALSE(take_move(b, t0 + seconds{29}, refill));
    CHECK(take_move(b, t0 + seconds{30}, refill));
    CHECK_FALSE(take_move(b, t0 + seconds{31}, refill));
    // A long quiet spell refills the whole burst and no more.
    const ChainTime later = t0 + seconds{600};
    CHECK(take_move(b, later, refill));
    CHECK(take_move(b, later, refill));
    CHECK(take_move(b, later, refill));
    CHECK_FALSE(take_move(b, later, refill));
}

TEST_CASE("Registry chain L12: a rename loop gets no more than one re-arm per period once the "
          "burst is spent (#10167)",
          "[spark][mechanism][7877][r3chain]") {
    using std::chrono::seconds;
    const ChainTime t0{seconds{1000}};
    const std::chrono::milliseconds refill{seconds{30}};
    MoveBudget b;
    // One move a second for ten minutes. A refused move waits out the 30 s retry, during which
    // nothing moves the watch; hold_moves() is what stops that wait from also refilling.
    int at_once = 0;
    int delayed = 0;
    for (ChainTime now = t0; now < t0 + seconds{600}; now += seconds{1}) {
        if (take_move(b, now, refill)) {
            ++at_once;
        } else {
            ++delayed;
            hold_moves(b, now, now + refill, refill);
            now += refill;
        }
    }
    // Mutant "tokens accrue during the wait" gives about one at-once per delayed retry.
    CHECK(at_once == kRegMoveBurst);
    CHECK(delayed <= 600 / 30);
}

TEST_CASE("Registry chain L12: whole tokens earned before a retry delay survive it (#10167)",
          "[spark][mechanism][7877][r3chain]") {
    using std::chrono::seconds;
    const ChainTime t0{seconds{1000}};
    const std::chrono::milliseconds refill{seconds{30}};
    MoveBudget b;
    for (int i = 0; i < kRegMoveBurst; ++i)
        REQUIRE(take_move(b, t0, refill));
    // Hours quiet, then one backend failure: the whole burst is still there.
    const ChainTime fail = t0 + seconds{7200};
    const ChainTime until = fail + seconds{30};
    hold_moves(b, fail, until, refill);
    for (int i = 0; i < kRegMoveBurst; ++i)
        CHECK(take_move(b, until, refill));
    CHECK_FALSE(take_move(b, until, refill));

    // Two whole periods earned: two tokens, not three.
    MoveBudget two;
    for (int i = 0; i < kRegMoveBurst; ++i)
        REQUIRE(take_move(two, t0, refill));
    hold_moves(two, t0 + seconds{65}, t0 + seconds{95}, refill);
    CHECK(take_move(two, t0 + seconds{95}, refill));
    CHECK(take_move(two, t0 + seconds{95}, refill));
    CHECK_FALSE(take_move(two, t0 + seconds{95}, refill));

    // A take DURING a delay still sees the tokens earned before it.
    MoveBudget during;
    for (int i = 0; i < kRegMoveBurst; ++i)
        REQUIRE(take_move(during, t0, refill));
    hold_moves(during, t0 + seconds{65}, t0 + seconds{600}, refill);
    CHECK(take_move(during, t0 + seconds{70}, refill));
    CHECK(take_move(during, t0 + seconds{70}, refill));
    CHECK_FALSE(take_move(during, t0 + seconds{70}, refill));
}

TEST_CASE("Registry chain L12: a part period earned before a retry delay resumes after it (#10167)",
          "[spark][mechanism][7877][r3chain]") {
    using std::chrono::seconds;
    const ChainTime t0{seconds{1000}};
    const std::chrono::milliseconds refill{seconds{30}};
    MoveBudget b;
    for (int i = 0; i < kRegMoveBurst; ++i)
        REQUIRE(take_move(b, t0, refill));
    // 20 s earned, then a 30 s delay: 10 s are still owed after it.
    hold_moves(b, t0 + seconds{20}, t0 + seconds{50}, refill);
    CHECK_FALSE(take_move(b, t0 + seconds{59}, refill));
    CHECK(take_move(b, t0 + seconds{60}, refill));
    CHECK_FALSE(take_move(b, t0 + seconds{89}, refill));
    CHECK(take_move(b, t0 + seconds{90}, refill));
}

TEST_CASE("Registry chain L12: nothing accrues during a retry delay, overlapping or not (#10167)",
          "[spark][mechanism][7877][r3chain]") {
    using std::chrono::seconds;
    const ChainTime t0{seconds{1000}};
    const std::chrono::milliseconds refill{seconds{30}};
    MoveBudget b;
    for (int i = 0; i < kRegMoveBurst; ++i)
        REQUIRE(take_move(b, t0, refill));
    hold_moves(b, t0, t0 + seconds{600}, refill);
    CHECK_FALSE(take_move(b, t0 + seconds{599}, refill));
    CHECK_FALSE(take_move(b, t0 + seconds{629}, refill));
    CHECK(take_move(b, t0 + seconds{630}, refill));

    // A second hold inside the first adds only the time past it: held 20 s to 100 s.
    MoveBudget two;
    for (int i = 0; i < kRegMoveBurst; ++i)
        REQUIRE(take_move(two, t0, refill));
    hold_moves(two, t0 + seconds{20}, t0 + seconds{50}, refill);
    hold_moves(two, t0 + seconds{40}, t0 + seconds{100}, refill);
    hold_moves(two, t0 + seconds{45}, t0 + seconds{60}, refill); // ends sooner: no change
    CHECK_FALSE(take_move(two, t0 + seconds{109}, refill));
    CHECK(take_move(two, t0 + seconds{110}, refill));

    // A full budget spent inside a delay does not start refilling until the delay ends.
    MoveBudget full;
    hold_moves(full, t0, t0 + seconds{300}, refill);
    for (int i = 0; i < kRegMoveBurst; ++i)
        CHECK(take_move(full, t0 + seconds{10}, refill));
    CHECK_FALSE(take_move(full, t0 + seconds{329}, refill));
    CHECK(take_move(full, t0 + seconds{330}, refill));
}

TEST_CASE("Registry chain L12: holding an untouched budget changes nothing (#10167)",
          "[spark][mechanism][7877][r3chain]") {
    using std::chrono::seconds;
    MoveBudget b;
    hold_moves(b, ChainTime{seconds{4000}}, ChainTime{seconds{5000}},
               std::chrono::milliseconds{seconds{30}});
    CHECK(b.spent == 0);
    CHECK(take_move(b, ChainTime{seconds{1000}}, std::chrono::milliseconds{seconds{30}}));
}
