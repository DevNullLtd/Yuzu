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
 *
 * THE REQUEST. A token is also bound to the request it answers: the same hash over the plan with no roots and
 * no mount lists, so it holds only what the request names (the OS, the action, the operator root's text, the
 * kinds asked for) and each kind's own bounds. It is checked at the first step, before the slot, the load or
 * any target is touched, so a token this request cannot have been issued for is refused with no boundary call.
 * What the disk made of the targets (the mount lists, the roots that were kept) is the plan, compared once the
 * targets are planned.
 */
#pragma once

#include "component_walk.hpp" // Stop, WalkCarry

#include <base64.hpp>
#include <file_search_cursor.hpp> // the fs1 Cursor, QueryHash
#include <file_search_governor.hpp> // record_slice
#include <sealed_token.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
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

inline void put_le(std::string& buf, std::uint64_t v, int bytes) {
    for (int i = 0; i < bytes; ++i)
        buf.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
}

inline void put_num(std::string& buf, std::uint64_t v) {
    put_le(buf, v, 8);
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

// ---- the cc1 token ----

inline constexpr std::string_view kCursorTokenPrefix = "cc1";
inline constexpr std::string_view kCursorTokenLabel = "yuzu.components.cursor";
inline constexpr std::uint8_t kCursorVersion = 1;
/// The most distinct roots a plan may carry in a token (the started bitmap's size).
inline constexpr std::size_t kMaxCursorRoots = 1024;

using CursorKey = yuzu::shared::sealed_token::Key;

/// An opened token: the carried pass state, the walker's cursor, and the request the token was issued for
/// (what a request names before any target is planned: request_of_action and request_of_sweep in component_slice.hpp).
struct WalkCursor {
    WalkCarry carry;
    yuzu::shared::file_search::Cursor cursor;
    PlanHash request{};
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
    b.append(reinterpret_cast<const char*>(c.request.data()), c.request.size());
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
    put_le(b, c.carry.pass_entries, 8);
    put_le(b, c.carry.pass_ms, 8);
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

/// The cursor a token carries, or nullopt for anything the banner lists as refused. `request` is the request
/// being served (what it names before any target is planned): a token issued for another request is refused.
/// The plan the position is bound to is NOT compared here, since the plan is built from the targets and the
/// token is refused before any target is planned: the caller compares `cursor.query_hash` with the plan once it
/// has it (run_slice).
[[nodiscard]] inline std::optional<WalkCursor> open_cursor(std::string_view token, const CursorKey& key,
                                                           const PlanHash& request) {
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
    std::string bound;
    if (!r.take(bound, request.size()) || std::memcmp(bound.data(), request.data(), request.size()) != 0)
        return std::nullopt;
    out.request = request;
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
        if (!r.uint(stop, 1) || stop > static_cast<std::uint64_t>(Stop::dir_changed) || !r.uint(open, 1) ||
            open > 1 || !r.uint(rows, 8) || !r.uint(anchor, 4))
            return std::nullopt;
        kc.stop = static_cast<Stop>(stop);
        kc.open = open == 1;
        kc.rows = rows;
        kc.anchor_rows = static_cast<std::uint32_t>(anchor);
    }
    if (!r.uint(out.carry.pass_entries, 8) || !r.uint(out.carry.pass_ms, 8))
        return std::nullopt;
    // The seal vouches for the body, so the plan the position claims is read from it (the byte after the fs1
    // version): decode_cursor then checks the rest of the position against it.
    PlanHash claimed{};
    if (r.rest().size() <= claimed.size())
        return std::nullopt;
    std::memcpy(claimed.data(), r.rest().data() + 1, claimed.size());
    std::string fs1{fsr::kCursorPrefix};
    fs1 += yuzu::shared::base64_encode(r.rest());
    auto cursor = fsr::decode_cursor(fs1, claimed);
    if (!cursor)
        return std::nullopt;
    out.cursor = std::move(*cursor);
    return out;
}

// ---- one slice's end: the next cursor, or the end of the pass ----

/// What follows a slice. `more`: the pass goes on with the token. `finished`: nothing is left. The others end
/// the pass with work left, and the answer says so (pass_cause): `stalled` (a slice that moved nothing: it is
/// not retried, the caller starts the pass again later), `unstable` (a directory was replaced on every slice
/// until the governor's restart bound) and `unissuable` (the position cannot be written to a token: names
/// that long at that depth do not fit).
enum class PassEnd { more, finished, stalled, unstable, unissuable };

struct PassStep {
    PassEnd what{PassEnd::finished};
    std::string token; // the cursor to hand the caller, when `what` is more
};

/// The slice governor's bounds for a components pass: one slice that moves nothing ends it (a retry would
/// meet the same bound), and the restart bound is the governor's own.
[[nodiscard]] inline yuzu::shared::file_search::GovernorLimits pass_limits() {
    yuzu::shared::file_search::GovernorLimits l;
    l.max_stalls = 1;
    return l;
}

/// One slice of a pass as the scan and the answer share it: the cursor it resumes from (empty on the first
/// slice), what binds a cursor to this plan, and the walk's own in/out state. WalkLimits::pass and
/// SweepLimits::pass point at it.
struct PassContext {
    std::optional<WalkCursor> previous;
    PlanHash plan{};    // what the targets planned: set by run_slice once they are
    PlanHash request{}; // what the request names before any target is planned
    CursorKey key{};
    SliceState state;
};

/// What the walk resumes from, for a cursor that was opened.
[[nodiscard]] inline WalkResume resume_of(const WalkCursor& c) { return {c.carry, c.cursor.position}; }

/// The step after `slice`, which resumed from `previous` (empty on the first). `gaps_this_slice` is the number
/// of places the slice could not read. The new cursor must strictly advance (file_search_cursor.hpp), or be the
/// move to a top-level root further on, or a restart; anything else is a stall.
[[nodiscard]] inline PassStep step_pass(const std::optional<WalkCursor>& previous, const PlanHash& plan,
                                        const PlanHash& request, const CursorKey& key, const SliceState& slice,
                                        std::size_t gaps_this_slice) {
    namespace fsr = yuzu::shared::file_search;
    if (!slice.more)
        return {PassEnd::finished, {}};
    const fsr::Cursor base = previous ? previous->cursor : fsr::Cursor{plan};
    WalkCursor next{slice.next.carry,
                    fsr::next_cursor(base, slice.next.position, slice.restarted, gaps_this_slice), request};
    const std::uint32_t was_at = previous ? previous->carry.order_pos : 0;
    const bool advanced = slice.next.carry.order_pos > was_at || fsr::strictly_advances(base, next.cursor);
    const fsr::GovernorState gov = fsr::record_slice({}, pass_limits(), advanced, slice.restarted, base.generation);
    if (gov.health == fsr::Health::stalled)
        return {PassEnd::stalled, {}};
    if (gov.health == fsr::Health::unstable)
        return {PassEnd::unstable, {}};
    std::string token = seal_cursor(next, key);
    if (token.empty())
        return {PassEnd::unissuable, {}};
    return {PassEnd::more, std::move(token)};
}

/// The cause a kind's answer reports at the end of a slice: `first` is the cause it has over the pass so far,
/// `work_left` whether it has roots left to read, `yielded` whether the device's load ended the slice
/// (SliceState::yielded). A kind that is done says what the pass found. One that is not says slice_end while the
/// pass goes on, or device_busy when the device ended the slice (its position and rows are kept, as for any
/// slice end), and otherwise its own cause, or the cause of the slice's end (device_busy, else budget_time) when
/// it has none: the pass was given up, so the kind is never complete.
[[nodiscard]] constexpr Stop pass_cause(Stop first, bool work_left, PassEnd what, bool yielded) noexcept {
    if (!work_left)
        return first;
    const Stop end = yielded ? Stop::device_busy : Stop::budget_time;
    if (what == PassEnd::more)
        return yielded ? Stop::device_busy : Stop::slice_end;
    return first != Stop::complete ? first : end;
}

} // namespace yuzu::components
