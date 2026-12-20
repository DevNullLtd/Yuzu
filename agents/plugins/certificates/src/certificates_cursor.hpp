// certificates_cursor.hpp -- the sealed cursor of the certificates actions: its shape, its state and the codec that
// seals a state into a token and opens a token back into a state. Pure: sealed_token.hpp and the standard library
// only, so the codec is tested and fuzzed with no source, no plan and no OS call (certificates_discover.hpp is the
// driver that fills and reads it).
#pragma once

#include <sealed_token.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::certificates_discover {

namespace st = ::yuzu::shared::sealed_token;

/// Bytes one cursor position may take (not a count of certificates).
inline constexpr std::size_t kMaxPositionBytes = 4096;
inline constexpr std::size_t kMaxCursorBytes = 12 * 1024;
inline constexpr std::string_view kCursorPrefix = "cd1";
inline constexpr std::string_view kCursorLabel = "yuzu.certificates.discover.cursor";
inline constexpr unsigned char kCursorVersion = 3;
/// The most bytes a source key takes (a source id is written to its coverage row at most this long).
inline constexpr std::size_t kMaxSourceKeyBytes = 256;

/// What an action seals its cursor under and how long a cursor may be: the label keeps one action's token from
/// opening as another's, the bounds are the action's own. discover and scan use the defaults.
struct CursorShape {
    std::string_view label = kCursorLabel;
    std::size_t max_position = kMaxPositionBytes;
    std::size_t max_token = kMaxCursorBytes;
};

struct CursorState {
    std::array<unsigned char, 16> query{};
    std::uint8_t stage = 0; ///< the stage the slice ended in
    /// false: the cursor stands at the start of a stage whose plan this process had not built when it issued the
    /// cursor (the slice ended between two stages). Its plan hash, source index, position and pending fields are
    /// zero or empty, and the next slice binds to the plan it builds.
    bool plan_set = true;
    std::array<unsigned char, 8> plan{};
    std::uint64_t sequence = 0;
    std::uint32_t generation = 0;
    /// Sources of earlier slices that ended with a gap (partial or inaccessible) and sources that were not attempted,
    /// each counted once: the trailer's `gaps` and `not_attempted` are these plus this slice's.
    std::uint32_t prior_gaps = 0;
    std::uint32_t prior_not_attempted = 0;
    /// The source the cursor stands in has already been counted, as a gap or as not attempted, so a later slice that finds
    /// another gap in it does not count it again.
    bool source_counted = false;
    /// The slice ended in this source on a read that did not answer (Chunk::unanswered): the source's first read of the
    /// next slice that does not answer either makes it `inaccessible`, and the cursor moves one source on.
    bool missed = false;
    std::uint32_t source_index = 0;
    std::string position;
    std::array<unsigned char, 16> pending_occ{}; ///< the occ_id (raw) of the occurrence being written; zero for none
    std::uint32_t pending_row = 0;
};

namespace detail {

inline void put_be(std::string& out, std::uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; --i)
        out += static_cast<char>((v >> (8 * i)) & 0xFF);
}

[[nodiscard]] inline std::optional<std::uint64_t> get_be(std::string_view in, std::size_t& at, int bytes) {
    if (in.size() - at < static_cast<std::size_t>(bytes))
        return std::nullopt;
    std::uint64_t v = 0;
    for (int i = 0; i < bytes; ++i)
        v = (v << 8) | static_cast<unsigned char>(in[at++]);
    return v;
}

[[nodiscard]] inline std::array<unsigned char, 16> occ_raw(const std::string& occ_hex) {
    std::array<unsigned char, 16> out{};
    for (std::size_t i = 0; i < 16 && 2 * i + 1 < occ_hex.size(); ++i) {
        unsigned v = 0; // occ_id is lowercase hex; from_chars never throws, and a non-digit reads as 0
        std::from_chars(occ_hex.data() + 2 * i, occ_hex.data() + 2 * i + 2, v, 16);
        out[i] = static_cast<unsigned char>(v);
    }
    return out;
}

[[nodiscard]] inline bool all_zero(const std::array<unsigned char, 16>& a) noexcept {
    return std::ranges::all_of(a, [](unsigned char c) { return c == 0; });
}

} // namespace detail

/// The plaintext body of a state, before the seal. Empty when the position is over the shape's bound.
[[nodiscard]] inline std::string encode_cursor_body(const CursorState& c, const CursorShape& shape = {}) {
    if (c.position.size() > shape.max_position)
        return {};
    std::string body;
    body += static_cast<char>(kCursorVersion);
    body += static_cast<char>(c.stage);
    body += static_cast<char>(c.plan_set ? 1 : 0);
    body += static_cast<char>((c.source_counted ? 1 : 0) | (c.missed ? 2 : 0));
    body.append(reinterpret_cast<const char*>(c.query.data()), c.query.size());
    body.append(reinterpret_cast<const char*>(c.plan.data()), c.plan.size());
    detail::put_be(body, c.sequence, 8);
    detail::put_be(body, c.generation, 4);
    detail::put_be(body, c.prior_gaps, 4);
    detail::put_be(body, c.prior_not_attempted, 4);
    detail::put_be(body, c.source_index, 4);
    detail::put_be(body, c.position.size(), 2);
    body += c.position;
    body.append(reinterpret_cast<const char*>(c.pending_occ.data()), c.pending_occ.size());
    detail::put_be(body, c.pending_row, 4);
    return body;
}

[[nodiscard]] inline std::string encode_cursor(const CursorState& c, const st::Key& key, const CursorShape& shape = {}) {
    const std::string body = encode_cursor_body(c, shape);
    if (body.empty())
        return {};
    std::string token = st::seal(kCursorPrefix, shape.label, body, key);
    if (token.size() > shape.max_token) // a token open() would refuse is never issued
        return {};
    return token;
}

/// The state a body carries, or nullopt for a body that is not one this build writes.
[[nodiscard]] inline std::optional<CursorState> decode_cursor_body(std::string_view body, const CursorShape& shape = {}) {
    std::size_t at = 0;
    if (body.empty() || static_cast<unsigned char>(body[at++]) != kCursorVersion)
        return std::nullopt;
    CursorState c;
    const auto stage = detail::get_be(body, at, 1);
    const auto plan_set = detail::get_be(body, at, 1);
    const auto counted = detail::get_be(body, at, 1);
    if (!stage || !plan_set || *plan_set > 1 || !counted || *counted > 3)
        return std::nullopt;
    c.stage = static_cast<std::uint8_t>(*stage);
    c.plan_set = *plan_set == 1;
    c.source_counted = (*counted & 1) != 0;
    c.missed = (*counted & 2) != 0;
    if (body.size() - at < c.query.size() + c.plan.size())
        return std::nullopt;
    std::copy_n(body.data() + at, c.query.size(), c.query.begin());
    at += c.query.size();
    std::copy_n(body.data() + at, c.plan.size(), c.plan.begin());
    at += c.plan.size();
    const auto seq = detail::get_be(body, at, 8);
    const auto gen = detail::get_be(body, at, 4);
    const auto gaps = detail::get_be(body, at, 4);
    const auto untried = detail::get_be(body, at, 4);
    const auto idx = detail::get_be(body, at, 4);
    const auto plen = detail::get_be(body, at, 2);
    if (!seq || !gen || !gaps || !untried || !idx || !plen || *plen > shape.max_position || body.size() - at < *plen + 16 + 4)
        return std::nullopt;
    c.sequence = *seq;
    c.generation = static_cast<std::uint32_t>(*gen);
    c.prior_gaps = static_cast<std::uint32_t>(*gaps);
    c.prior_not_attempted = static_cast<std::uint32_t>(*untried);
    c.source_index = static_cast<std::uint32_t>(*idx);
    c.position = std::string(body.substr(at, *plen));
    at += *plen;
    std::copy_n(body.data() + at, c.pending_occ.size(), c.pending_occ.begin());
    at += c.pending_occ.size();
    const auto row = detail::get_be(body, at, 4);
    if (!row || at != body.size())
        return std::nullopt;
    c.pending_row = static_cast<std::uint32_t>(*row);
    if (!c.plan_set && (c.source_counted || c.missed || !detail::all_zero(c.pending_occ) || c.pending_row != 0 || c.source_index != 0 ||
                        !c.position.empty() || std::ranges::any_of(c.plan, [](unsigned char b) { return b != 0; })))
        return std::nullopt; // a stage whose plan was not built has no hash, index, position or pending row
    return c;
}

/// The state a token carries, when it is a token this process issued (its mac). nullopt otherwise. The caller
/// checks the query hash, and the plan hash once the plan is built.
[[nodiscard]] inline std::optional<CursorState> decode_cursor(std::string_view token, const st::Key& key,
                                                              const CursorShape& shape = {}) {
    const auto body = st::open(kCursorPrefix, shape.label, token, key, shape.max_token);
    if (!body)
        return std::nullopt;
    return decode_cursor_body(*body, shape);
}

} // namespace yuzu::certificates_discover
