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

#include "component_walk.hpp" // Stop, WalkCarry

#include <base64.hpp>
#include <file_search_cursor.hpp> // the fs1 Cursor, QueryHash
#include <sealed_token.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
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

inline void put_le(std::string& buf, std::uint64_t v, int bytes) {
    for (int i = 0; i < bytes; ++i)
        buf.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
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

// ---- the cc1 token ----

inline constexpr std::string_view kCursorTokenPrefix = "cc1";
inline constexpr std::string_view kCursorTokenLabel = "yuzu.components.cursor";
inline constexpr std::uint8_t kCursorVersion = 1;
/// The most distinct roots a plan may carry in a token (the started bitmap's size).
inline constexpr std::size_t kMaxCursorRoots = 1024;

using CursorKey = yuzu::shared::sealed_token::Key;

/// An opened token: the carried pass state and the walker's cursor.
struct WalkCursor {
    WalkCarry carry;
    yuzu::shared::file_search::Cursor cursor;
    bool operator==(const WalkCursor&) const = default;
};

namespace cursor_detail {

/// The plaintext body of a cursor; empty when its fs1 cursor is not a valid position, or the carry is
/// not one a token can hold (too many roots or kinds).
[[nodiscard]] inline std::string encode_body(const WalkCursor& c) {
    namespace fsr = yuzu::shared::file_search;
    if (c.carry.started.size() > kMaxCursorRoots || c.carry.kind_count > kMaxWalkKinds)
        return {};
    const std::string fs1 = fsr::encode_cursor(c.cursor);
    if (fs1.empty())
        return {};
    const auto fs1_body = yuzu::shared::base64_decode(std::string_view(fs1).substr(fsr::kCursorPrefix.size()));
    if (!fs1_body)
        return {};
    std::string b;
    b.push_back(static_cast<char>(kCursorVersion));
    put_le(b, c.carry.order_pos, 4);
    put_le(b, c.carry.started.size(), 2);
    std::string bits((c.carry.started.size() + 7) / 8, '\0');
    for (std::size_t i = 0; i < c.carry.started.size(); ++i)
        if (c.carry.started[i])
            bits[i / 8] = static_cast<char>(static_cast<unsigned char>(bits[i / 8]) | (1u << (i % 8)));
    b += bits;
    b.push_back(static_cast<char>(c.carry.kind_count));
    for (std::size_t k = 0; k < c.carry.kind_count; ++k) {
        const KindCarry& kc = c.carry.kinds[k];
        b.push_back(static_cast<char>(kc.stop));
        b.push_back(static_cast<char>(kc.open ? 1 : 0));
        put_le(b, kc.rows, 8);
        put_le(b, kc.anchor_rows, 4);
    }
    b += *fs1_body;
    return b;
}

/// Bounds-checked reader over the body; every take fails once the input is short.
class Reader {
public:
    explicit Reader(std::string_view s) noexcept : s_(s) {}
    [[nodiscard]] bool uint(std::uint64_t& v, int bytes) noexcept {
        if (s_.size() - at_ < static_cast<std::size_t>(bytes))
            return false;
        v = 0;
        for (int i = 0; i < bytes; ++i)
            v |= static_cast<std::uint64_t>(static_cast<unsigned char>(s_[at_ + static_cast<std::size_t>(i)]))
                 << (8 * i);
        at_ += static_cast<std::size_t>(bytes);
        return true;
    }
    [[nodiscard]] bool take(std::string& out, std::size_t n) {
        if (s_.size() - at_ < n)
            return false;
        out.assign(s_.substr(at_, n));
        at_ += n;
        return true;
    }
    [[nodiscard]] std::string_view rest() const noexcept { return s_.substr(at_); }

private:
    std::string_view s_;
    std::size_t at_{0};
};

} // namespace cursor_detail

/// The token for `c` under `key`, or empty when it cannot be issued: an unset (all-zero) key, a position
/// that is not valid, a carry a token cannot hold, or a token that would pass kMaxCursorTokenBytes.
[[nodiscard]] inline std::string seal_cursor(const WalkCursor& c, const CursorKey& key) {
    const std::string body = cursor_detail::encode_body(c);
    if (body.empty())
        return {};
    std::string token =
        yuzu::shared::sealed_token::seal(kCursorTokenPrefix, kCursorTokenLabel, body, key);
    if (token.size() > yuzu::shared::file_search::kMaxCursorTokenBytes)
        return {};
    return token;
}

/// The cursor a token carries, or nullopt for anything the banner lists as refused. `plan` is the hash of
/// the walk being asked for: a token issued for another plan is refused.
[[nodiscard]] inline std::optional<WalkCursor> open_cursor(std::string_view token, const CursorKey& key,
                                                           const PlanHash& plan) {
    namespace fsr = yuzu::shared::file_search;
    const auto body = yuzu::shared::sealed_token::open(kCursorTokenPrefix, kCursorTokenLabel, token, key,
                                                       fsr::kMaxCursorTokenBytes);
    if (!body)
        return std::nullopt;
    cursor_detail::Reader r(*body);
    std::uint64_t v = 0;
    if (!r.uint(v, 1) || v != kCursorVersion)
        return std::nullopt;
    WalkCursor out;
    if (!r.uint(v, 4))
        return std::nullopt;
    out.carry.order_pos = static_cast<std::uint32_t>(v);
    std::uint64_t roots = 0;
    if (!r.uint(roots, 2) || roots > kMaxCursorRoots)
        return std::nullopt;
    std::string bits;
    if (!r.take(bits, static_cast<std::size_t>((roots + 7) / 8)))
        return std::nullopt;
    out.carry.started.assign(static_cast<std::size_t>(roots), false);
    for (std::size_t i = 0; i < roots; ++i)
        out.carry.started[i] = ((static_cast<unsigned char>(bits[i / 8]) >> (i % 8)) & 1u) != 0;
    if (roots % 8 != 0 && (static_cast<unsigned char>(bits.back()) >> (roots % 8)) != 0)
        return std::nullopt; // a bit past the last root is set: not the one canonical spelling
    if (!r.uint(v, 1) || v > kMaxWalkKinds)
        return std::nullopt;
    out.carry.kind_count = static_cast<std::uint8_t>(v);
    for (std::size_t k = 0; k < out.carry.kind_count; ++k) {
        KindCarry& kc = out.carry.kinds[k];
        std::uint64_t stop = 0;
        std::uint64_t open = 0;
        std::uint64_t rows = 0;
        std::uint64_t anchor = 0;
        if (!r.uint(stop, 1) || stop > static_cast<std::uint64_t>(Stop::archive_changed) || !r.uint(open, 1) ||
            open > 1 || !r.uint(rows, 8) || !r.uint(anchor, 4))
            return std::nullopt;
        kc.stop = static_cast<Stop>(stop);
        kc.open = open == 1;
        kc.rows = rows;
        kc.anchor_rows = static_cast<std::uint32_t>(anchor);
    }
    std::string fs1{fsr::kCursorPrefix};
    fs1 += yuzu::shared::base64_encode(r.rest());
    auto cursor = fsr::decode_cursor(fs1, plan);
    if (!cursor)
        return std::nullopt;
    out.cursor = std::move(*cursor);
    return out;
}

} // namespace yuzu::components
