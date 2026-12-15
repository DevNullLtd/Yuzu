/**
 * component_cursor.hpp -- what binds a components walk to its resume token: the plan hash, and (further
 * down) the sealed cc1 token a slice hands back and the next slice presents.
 *
 * PURE: no OS header, no I/O. The key a token is sealed under, and what the plugin does with a refused one,
 * are the plugin's (components_plugin.cpp); everything here is a function of its arguments.
 *
 * THE PLAN. A walk is the same walk only when everything that decides what it covers is the same: the OS, the
 * action, the kinds and each kind's roots (or the one operator root), the refused mount lists, and the limits
 * that change a verdict (depth, rows, row bytes, directory size). The plan hash is the first 16 bytes of
 * SHA-256 over a domain-separated, length-prefixed serialisation of those inputs, as file_search's query hash
 * is. It binds a cursor to its plan; it is not a secret. The order the kinds are given in does not change it
 * (they are sorted by name), and neither does the order of the mount lists (they are sets). The per-slice
 * bounds (the wall clock and the entry budget of one slice) are not in it: a slice may be given a different
 * budget than the one before and the walk it resumes is still the same walk.
 */
#pragma once

#include <file_search_cursor.hpp> // QueryHash
#include <sha256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::components {

using PlanHash = yuzu::shared::file_search::QueryHash;

/// One requested kind in a plan: its name (java, native, python or node), its roots in walk order, and the
/// bounds that are its own.
struct PlanKind {
    std::string kind;
    std::vector<std::string> roots;
    std::size_t max_depth{0};
    std::size_t max_rows_per_anchor{0};
    std::size_t max_rows{0};
};

/// Everything that decides what a walk covers. `operator_root` is empty for the fixed machine roots.
struct WalkPlan {
    std::string os;
    std::string action;
    std::string operator_root;
    std::vector<PlanKind> kinds;           // in any order
    std::vector<std::string> network_mounts; // the refused mount lists, each a set
    std::vector<std::string> local_mounts;
    std::size_t max_dir_entries{0};
    std::size_t max_row_bytes{0};
};

namespace cursor_detail {

inline void put_num(std::string& buf, std::uint64_t v) {
    for (int i = 0; i < 8; ++i)
        buf.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
}

inline void put_str(std::string& buf, std::string_view s) {
    put_num(buf, s.size());
    buf += s;
}

inline void put_set(std::string& buf, std::vector<std::string> v) {
    std::ranges::sort(v);
    put_num(buf, v.size());
    for (const auto& s : v)
        put_str(buf, s);
}

} // namespace cursor_detail

/// First 16 bytes of SHA-256 over the plan (see the banner for what is and is not in it).
[[nodiscard]] inline PlanHash plan_hash(const WalkPlan& plan) {
    using namespace cursor_detail;
    std::string buf = "yuzu.components.plan.v1";
    put_str(buf, plan.os);
    put_str(buf, plan.action);
    put_str(buf, plan.operator_root);
    std::vector<const PlanKind*> kinds;
    kinds.reserve(plan.kinds.size());
    for (const auto& k : plan.kinds)
        kinds.push_back(&k);
    std::ranges::sort(kinds, [](const PlanKind* a, const PlanKind* b) { return a->kind < b->kind; });
    put_num(buf, kinds.size());
    for (const PlanKind* k : kinds) {
        put_str(buf, k->kind);
        put_num(buf, k->roots.size());
        for (const auto& r : k->roots)
            put_str(buf, r);
        put_num(buf, k->max_depth);
        put_num(buf, k->max_rows_per_anchor);
        put_num(buf, k->max_rows);
    }
    put_set(buf, plan.network_mounts);
    put_set(buf, plan.local_mounts);
    put_num(buf, plan.max_dir_entries);
    put_num(buf, plan.max_row_bytes);

    yuzu::shared::Sha256 sha;
    sha.update(buf.data(), buf.size());
    const auto digest = sha.raw_digest();
    PlanHash out{};
    std::copy_n(digest.begin(), out.size(), out.begin());
    return out;
}

} // namespace yuzu::components
