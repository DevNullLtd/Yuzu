/**
 * file_search_volumes.hpp -- the fsv1 cursor that carries a search across volumes and the mapping from a walk's
 * stop to the reason a row states. Pure: it reads a mount table the caller already parsed, never the filesystem.
 *
 * THE VOLUME PLAN (which mounts are searched, which are refused and why, which mount points each walk must
 * never enter) is agents/shared/file_search_volume_plan.hpp; this header re-exports its names so the plugin
 * spells them as it always has.
 *
 * THE FSV1 CURSOR wraps the unchanged fs1 cursor:  fsv1.<volume index>.<units hash>.<refused hash>.<dropped>.<fs1>.<mac>
 * The units hash covers the trees of the walk units, in search order: each tree's mount point, label, root and
 * fstype, the source of a tree that is not walked, and the verified firmlink prune of a tree that has one (a
 * disk container's further trees are covered like the first); the refused hash covers the refused rows (mount
 * point, reason). A changed units hash ends the search. A changed refused hash does not: refused mounts come
 * and go (overlays, snaps, automounts) and are only re-reported.
 * <dropped> is the most volumes any slice's plan could not list: they are never searched, so the count
 * is carried to every later slice and no later plan lowers it.
 * Decoding is strict: every accepted token re-encodes to itself.
 *
 * THE MAC. The verdict is cumulative through the cursor (its prior_gaps and dropped count, and the units
 * and refused sets it names), so a cursor an agent did not issue must never be believed: a forged last-unit token would read
 * `complete` over volumes never searched. The <mac> is the first 16 bytes (32 lowercase hex digits) of
 * HMAC-SHA-256, under a per-process key the agent draws once (file_search_shell.cpp), over every other
 * byte of the PLAINTEXT token (before the seal below). The inner fs1 token is not authenticated on its
 * own; this enclosing token is. Both codec calls take the key as a required parameter. The mac is compared
 * with no early exit, and a token whose mac is not exact is refused before its inner token is decoded. A
 * token is therefore valid only in the agent process that issued it: after an agent restart it is refused
 * and the search starts again.
 *
 * THE SEAL. The fs1 body names every directory of the walk position and the last entry, and a caller
 * sends the cursor back as a request parameter, and the server stores the token (the `cursor` result row, and
 * a request copy on the paths that do not erase it) where other principals can read it, so the
 * issued token never carries a readable name. The fs1 body is XORed with a keystream of HMAC-SHA-256
 * blocks, block n = HMAC(K_seal, <mac>.<n>), K_seal = HMAC(key, kCursorSealLabel); the field stays `fs1:`
 * and strict base64 of the same length, so every size bound stands. The mac is a function of the whole
 * plaintext token, so it is the nonce: equal cursors give equal tokens (every accepted token still
 * re-encodes to itself) and distinct ones never share a keystream. Decoding unseals with the token's own
 * mac, rebuilds the plaintext token and checks the mac before fsr::decode_cursor sees a byte, so a fault in
 * the seal can only refuse a token, never admit one. The seal hides names from a reader without the key;
 * it is not a second authenticator, and it protects nothing once the issuing process's key is known.
 *
 * The mac, the compare and the keystream live in agents/shared/sealed_token.hpp.
 */
#pragma once

#include <base64.hpp>
#include <file_search_coverage.hpp>
#include <file_search_cursor.hpp>
#include <file_search_governor.hpp>
#include <file_search_volume_plan.hpp>
#include <hmac_sha256.hpp>
#include <sealed_token.hpp>

#include "file_search_rows.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The walker's Stop vocabulary: the one stop the reason mapping below reads.
#include <fs_walk.hpp>

namespace yuzu::file_search {

// ---- the plan (agents/shared/file_search_volume_plan.hpp) ----

using yuzu::shared::file_search::UnitSource;
using yuzu::shared::file_search::Unit;
using yuzu::shared::file_search::Refused;
using yuzu::shared::file_search::VolumePlan;
using yuzu::shared::file_search::kNtfsEnumSource;
using yuzu::shared::file_search::kWindowsRemoteDrive;
using yuzu::shared::file_search::kUnreadableVolume;
using yuzu::shared::file_search::other_source_hash;
using yuzu::shared::file_search::refused_hash;
using yuzu::shared::file_search::strictly_under;
using yuzu::shared::file_search::units_hash;
using yuzu::shared::file_search::volume_for;
using yuzu::shared::file_search::build_plan;

// ---- the fsv1 cursor ----

struct VolumeCursor {
    std::size_t index{0}; // the unit being searched
    std::string units_hash;
    std::string refused_hash;
    fsr::Cursor inner; // the fs1 cursor of that unit's walk
    std::uint32_t volumes_dropped{0};
    bool operator==(const VolumeCursor&) const = default;
};

inline constexpr std::string_view kVolumeCursorPrefix = "fsv1";

/// The per-process key the cursor mac is made under. All zero means "never set": run_slice refuses it.
inline constexpr std::size_t kCursorKeyBytes = yuzu::shared::sealed_token::kKeyBytes;
using CursorKey = yuzu::shared::sealed_token::Key;

inline constexpr std::size_t kCursorMacHexBytes = yuzu::shared::sealed_token::kMacHexBytes;

namespace detail {

[[nodiscard]] inline bool is_lower_hex(std::string_view s, std::size_t n) noexcept {
    return s.size() == n && std::ranges::all_of(s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

[[nodiscard]] inline bool is_hash16(std::string_view s) noexcept {
    return is_lower_hex(s, 16);
}

/// A canonical decimal: digits only, no sign, no leading zero.
[[nodiscard]] inline std::optional<std::uint32_t> canonical_u32(std::string_view s) noexcept {
    std::uint32_t v = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size() || (s.size() > 1 && s[0] == '0'))
        return std::nullopt;
    return v;
}

[[nodiscard]] inline std::string cursor_mac(const CursorKey& key, std::string_view message) {
    return yuzu::shared::sealed_token::mac16_hex(key, message);
}

[[nodiscard]] inline bool mac_equal(std::string_view a, std::string_view b) noexcept {
    return yuzu::shared::sealed_token::mac_equal(a, b);
}

/// The label the sealing key is derived under. It never starts with the token prefix, so no token's mac
/// input can equal it.
inline constexpr std::string_view kCursorSealLabel = "yuzu.file_search.cursor.seal";

/// The inner fs1 token with its body XORed against a keystream, the same length. The keystream is
/// HMAC-SHA-256 blocks under a key derived from the cursor key, nonced by `mac`, which is a function of the
/// whole plaintext token: equal cursors seal to equal tokens and distinct ones never share a keystream.
/// Self-inverse. nullopt when the token is not `fs1:` and strict base64.
[[nodiscard]] inline std::optional<std::string> xor_inner_body(const CursorKey& key, std::string_view mac,
                                                               std::string_view inner) {
    if (!inner.starts_with(fsr::kCursorPrefix))
        return std::nullopt;
    auto body = yuzu::shared::base64_decode(inner.substr(fsr::kCursorPrefix.size()));
    if (!body)
        return std::nullopt;
    yuzu::shared::sealed_token::xor_keystream(key, kCursorSealLabel, mac, *body);
    return std::string(fsr::kCursorPrefix) + yuzu::shared::base64_encode(*body);
}

/// The token before sealing and without its mac: fsv1.<index>.<units hash>.<refused hash>.<dropped>.<fs1>.
[[nodiscard]] inline std::string plain_token(std::size_t index, std::string_view units_hash,
                                             std::string_view refused_hash, std::uint32_t dropped,
                                             std::string_view inner) {
    return std::string(kVolumeCursorPrefix) + "." + std::to_string(index) + "." + std::string(units_hash) + "." +
           std::string(refused_hash) + "." + std::to_string(dropped) + "." + std::string(inner);
}

} // namespace detail

/// Empty when the inner cursor has no spelling (an invalid position) or a field is not canonical. The mac
/// covers the plaintext token; the fs1 body inside the issued token is sealed (see THE SEAL).
[[nodiscard]] inline std::string encode_volume_cursor(const VolumeCursor& c, const CursorKey& key) {
    if (c.index >= kMaxVolumes || !detail::is_hash16(c.units_hash) || !detail::is_hash16(c.refused_hash))
        return {};
    const std::string inner = fsr::encode_cursor(c.inner);
    if (inner.empty())
        return {};
    const std::string mac = detail::cursor_mac(key, detail::plain_token(c.index, c.units_hash, c.refused_hash,
                                                                      c.volumes_dropped, inner));
    const auto sealed = detail::xor_inner_body(key, mac, inner);
    if (!sealed)
        return {};
    return detail::plain_token(c.index, c.units_hash, c.refused_hash, c.volumes_dropped, *sealed) + "." + mac;
}

/// The seven fields of a token, strictly: nullopt for any other spelling. The inner token is returned as
/// text; it is decoded by fsr::decode_cursor, and only after the mac has been checked.
struct VolumeTokenFields {
    std::size_t index{0};
    std::string units_hash;
    std::string refused_hash;
    std::uint32_t volumes_dropped{0};
    std::string inner;
    std::string mac;
};

[[nodiscard]] inline std::optional<VolumeTokenFields> split_volume_cursor(std::string_view token) {
    if (token.size() > fsr::kMaxCursorTokenBytes + 128)
        return std::nullopt;
    std::string_view rest = token;
    std::string_view f[6];
    for (auto& field : f) {
        const auto dot = rest.find('.');
        if (dot == std::string_view::npos)
            return std::nullopt;
        field = rest.substr(0, dot);
        rest = rest.substr(dot + 1);
    }
    if (f[0] != kVolumeCursorPrefix)
        return std::nullopt;
    // the volume index, below kMaxVolumes, and the dropped count: canonical decimals
    const auto index = detail::canonical_u32(f[1]);
    const auto dropped = detail::canonical_u32(f[4]);
    if (!index || *index >= kMaxVolumes || !dropped || !detail::is_hash16(f[2]) || !detail::is_hash16(f[3]))
        return std::nullopt;
    // the inner token is the sixth field and the mac is what is left, the seventh: 32 hex digits, no dot
    if (!f[5].starts_with(fsr::kCursorPrefix) || !detail::is_lower_hex(rest, kCursorMacHexBytes))
        return std::nullopt;
    return VolumeTokenFields{*index,  std::string(f[2]), std::string(f[3]),
                             *dropped, std::string(f[5]), std::string(rest)};
}

/// Decodes a token for the query whose hash is `expected`, issued under `key`. Nothing is opened. The fs1
/// body is unsealed with the token's own mac and the mac is checked over the rebuilt plaintext token: a
/// token whose mac is not exact is refused before its inner token is read. Every accepted token re-encodes
/// to itself.
[[nodiscard]] inline std::optional<VolumeCursor> decode_volume_cursor(std::string_view token,
                                                                      const fsr::QueryHash& expected,
                                                                      const CursorKey& key) {
    const auto fields = split_volume_cursor(token);
    if (!fields)
        return std::nullopt;
    const auto plain_inner = detail::xor_inner_body(key, fields->mac, fields->inner);
    if (!plain_inner)
        return std::nullopt;
    const std::string plain = detail::plain_token(fields->index, fields->units_hash, fields->refused_hash,
                                                  fields->volumes_dropped, *plain_inner);
    if (!detail::mac_equal(fields->mac, detail::cursor_mac(key, plain)))
        return std::nullopt;
    auto inner = fsr::decode_cursor(*plain_inner, expected);
    if (!inner)
        return std::nullopt;
    VolumeCursor c{fields->index, fields->units_hash, fields->refused_hash, std::move(*inner),
                   fields->volumes_dropped};
    if (encode_volume_cursor(c, key) != token)
        return std::nullopt;
    return c;
}

/// True for exactly two transitions, both with the same units hash: a step of the unit's own walk (the
/// fs1 rule, fsr::strictly_advances) or the move to the next unit (index + 1, a fresh position, sequence
/// + 1, the same generation and query, prior_gaps not smaller). A changed refused hash is not a change:
/// refused mounts are only re-reported. The dropped count never falls.
[[nodiscard]] inline bool volume_advances(const VolumeCursor& prev, const VolumeCursor& next) noexcept {
    if (prev.units_hash != next.units_hash || next.volumes_dropped < prev.volumes_dropped)
        return false;
    if (next.index == prev.index)
        return fsr::strictly_advances(prev.inner, next.inner);
    if (next.index != prev.index + 1)
        return false;
    return prev.inner.query_hash == next.inner.query_hash &&
           prev.inner.sequence != (std::numeric_limits<std::uint64_t>::max)() &&
           next.inner.sequence == prev.inner.sequence + 1 && next.inner.generation == prev.inner.generation &&
           next.inner.prior_gaps >= prev.inner.prior_gaps && next.inner.position == fsr::Position{};
}

// ---- stop and health to the reason a row states ----

/// The coverage reason of a slice that did not finish its unit: a sticky unhealthy state wins, else the
/// walk's own stop. The ordered walk only ever stops on a budget; any other stop reads `unsupported`.
[[nodiscard]] inline fsr::Reason reason_for(yuzu::shared::fs_walk::Stop stop, fsr::Health health) noexcept {
    using yuzu::shared::fs_walk::Stop;
    if (health == fsr::Health::stalled)
        return fsr::Reason::stalled;
    if (health == fsr::Health::unstable)
        return fsr::Reason::unstable;
    switch (stop) {
    case Stop::complete:
        return fsr::Reason::none;
    case Stop::budget_entries:
        return fsr::Reason::budget_entries;
    case Stop::budget_time:
        return fsr::Reason::budget_time;
    case Stop::section_rows:
        return fsr::Reason::budget_rows;
    default:
        return fsr::Reason::unsupported;
    }
}

} // namespace yuzu::file_search
