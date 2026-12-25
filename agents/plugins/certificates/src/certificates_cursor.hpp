// certificates_cursor.hpp -- the sealed cursor of the certificates actions: its shape, its state and the codec that
// seals a state into a token and opens a token back into a state, and the position of a file source, which the state
// carries as text. Pure: the shared sealed token, file search cursor and file stamp headers and the standard library
// only, so the codecs are tested and fuzzed with no source, no plan and no OS call (certificates_discover.hpp is the
// driver that fills and reads it).
#pragma once

#include <cert_budget.hpp>
#include <file_search_cursor.hpp>
#include <fs_read.hpp>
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
namespace fsr = ::yuzu::shared::file_search;
namespace rd = ::yuzu::shared::fs_read;

/// Bytes one cursor position may take (not a count of certificates).
inline constexpr std::size_t kMaxPositionBytes = 4096;
inline constexpr std::size_t kMaxCursorBytes = 12 * 1024;
inline constexpr std::string_view kCursorPrefix = "cd1";
inline constexpr std::string_view kCursorLabel = "yuzu.certificates.discover.cursor";
inline constexpr unsigned char kCursorVersion = 6;
/// The bytes of one piece of an object over 4 MiB, and the most an object delivered in pieces is: the row layer's kPieceBytes
/// and kMaxPiecedObjectBytes (cert_rows.hpp), pinned equal by static_asserts in certificates_discover.hpp, which the cursor
/// codec does not include.
inline constexpr std::size_t kCursorPieceBytes = 85u * 48 * 1024;
inline constexpr std::size_t kCursorMaxPiecedBytes = 16u * 1024 * 1024;
/// The most bytes a source key takes (a source id is written to its coverage row at most this long) and a source kind.
inline constexpr std::size_t kMaxSourceKeyBytes = 256;
inline constexpr std::size_t kMaxSourceKindBytes = 64;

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
    /// cursor (the slice ended between two stages). Its source, digest, position and pending fields are zero or
    /// empty, and the next slice starts the stage at its first source.
    bool plan_set = true;
    std::uint64_t sequence = 0;
    std::uint32_t generation = 0;
    /// The key-derivation work the scan has spent in the slices before this one, in exact iteration units
    /// (Budget::kdf_spent; at most kScanKdfBudget): the budget of one scan is one count, not one per slice.
    std::uint32_t kdf_spent = 0;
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
    /// The source the cursor stands in: its key and kind (cursor_key in certificates_discover.hpp), and a digest of the
    /// keys of the sources before it in the stage's key order.
    std::string key;
    std::string kind;
    std::array<unsigned char, 8> done_digest{};
    /// A digest of the keys of every source of the stage's plan the cursor was issued over. A plan read that does not
    /// answer on the next slice and gives another list than this one answers busy: what it did not answer is asked again.
    std::array<unsigned char, 8> plan_digest{};
    /// Consecutive slices that ended in this source with nothing moved: its key, position, pending row and miss flag
    /// as they were.
    std::uint8_t stalls = 0;
    /// Slices that rewrote the half-written object from row 0 because its value changed under the read. Progress inside the
    /// object does not clear it; the object finishing, or the source ending, does. Non-zero only while an object is held.
    std::uint8_t restarts = 0;
    std::string position;
    std::array<unsigned char, 16> pending_occ{}; ///< the pending key (raw: occ_id and the alias and property digest) of the occurrence being written; zero for none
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

template <std::size_t N>
[[nodiscard]] inline bool all_zero(const std::array<unsigned char, N>& a) noexcept {
    return std::ranges::all_of(a, [](unsigned char c) { return c == 0; });
}

inline constexpr unsigned kFlagPlanSet = 1, kFlagSourceCounted = 2, kFlagMissed = 4;

} // namespace detail

/// The bytes of a body whose key, kind and position take the given lengths: the fixed part is the version, stage and
/// flags (3), the query (16), the sequence (8), the generation, the derivation work and the two prior counts (16), the two
/// digests (8 + 8), the stall and restart counts (1 + 1), the three lengths (2 + 1 + 2) and the pending occurrence and row (16 + 4).
[[nodiscard]] constexpr std::size_t cursor_body_bytes(std::size_t key, std::size_t kind, std::size_t position) noexcept {
    return 86 + key + kind + position;
}

/// The bytes of the token that seals a body of `body` bytes: the prefix, a dot, the padded base64 of the sealed body, a
/// dot and the mac.
[[nodiscard]] constexpr std::size_t sealed_cursor_bytes(std::size_t body) noexcept {
    return kCursorPrefix.size() + 1 + 4 * ((body + 2) / 3) + 1 + st::kMacHexBytes;
}

/// The plaintext body of a state, before the seal. Empty when the key, the kind or the position is over its bound.
[[nodiscard]] inline std::string encode_cursor_body(const CursorState& c, const CursorShape& shape = {}) {
    if (c.position.size() > shape.max_position || c.key.size() > kMaxSourceKeyBytes || c.kind.size() > kMaxSourceKindBytes)
        return {};
    std::string body;
    body.reserve(cursor_body_bytes(c.key.size(), c.kind.size(), c.position.size()));
    body += static_cast<char>(kCursorVersion);
    body += static_cast<char>(c.stage);
    body += static_cast<char>((c.plan_set ? detail::kFlagPlanSet : 0) | (c.source_counted ? detail::kFlagSourceCounted : 0) |
                              (c.missed ? detail::kFlagMissed : 0));
    body.append(reinterpret_cast<const char*>(c.query.data()), c.query.size());
    detail::put_be(body, c.sequence, 8);
    detail::put_be(body, c.generation, 4);
    detail::put_be(body, c.kdf_spent, 4);
    detail::put_be(body, c.prior_gaps, 4);
    detail::put_be(body, c.prior_not_attempted, 4);
    body.append(reinterpret_cast<const char*>(c.done_digest.data()), c.done_digest.size());
    body.append(reinterpret_cast<const char*>(c.plan_digest.data()), c.plan_digest.size());
    body += static_cast<char>(c.stalls);
    body += static_cast<char>(c.restarts);
    detail::put_be(body, c.key.size(), 2);
    body += c.key;
    detail::put_be(body, c.kind.size(), 1);
    body += c.kind;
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

/// The state a body carries, or nullopt for a body that is not one this build writes: another version, a flag bit it does
/// not know, a length that does not fit what is left (each is checked before the bytes it names are copied), a trailing
/// byte, or a stage with no plan built that carries a source.
[[nodiscard]] inline std::optional<CursorState> decode_cursor_body(std::string_view body, const CursorShape& shape = {}) {
    std::size_t at = 0;
    const auto version = detail::get_be(body, at, 1);
    if (!version || *version != kCursorVersion)
        return std::nullopt;
    CursorState c;
    const auto stage = detail::get_be(body, at, 1);
    const auto flags = detail::get_be(body, at, 1);
    if (!stage || !flags || *flags > (detail::kFlagPlanSet | detail::kFlagSourceCounted | detail::kFlagMissed))
        return std::nullopt;
    c.stage = static_cast<std::uint8_t>(*stage);
    c.plan_set = (*flags & detail::kFlagPlanSet) != 0;
    c.source_counted = (*flags & detail::kFlagSourceCounted) != 0;
    c.missed = (*flags & detail::kFlagMissed) != 0;
    if (body.size() - at < c.query.size())
        return std::nullopt;
    std::copy_n(body.data() + at, c.query.size(), c.query.begin());
    at += c.query.size();
    const auto seq = detail::get_be(body, at, 8);
    const auto gen = detail::get_be(body, at, 4);
    const auto kdf = detail::get_be(body, at, 4);
    const auto gaps = detail::get_be(body, at, 4);
    const auto untried = detail::get_be(body, at, 4);
    if (!seq || !gen || !kdf || !gaps || !untried || *kdf > ::yuzu::shared::cert::kScanKdfBudget ||
        body.size() - at < c.done_digest.size() + c.plan_digest.size())
        return std::nullopt;
    c.sequence = *seq;
    c.generation = static_cast<std::uint32_t>(*gen);
    c.kdf_spent = static_cast<std::uint32_t>(*kdf);
    c.prior_gaps = static_cast<std::uint32_t>(*gaps);
    c.prior_not_attempted = static_cast<std::uint32_t>(*untried);
    std::copy_n(body.data() + at, c.done_digest.size(), c.done_digest.begin());
    at += c.done_digest.size();
    std::copy_n(body.data() + at, c.plan_digest.size(), c.plan_digest.begin());
    at += c.plan_digest.size();
    const auto stalls = detail::get_be(body, at, 1);
    const auto restarts = detail::get_be(body, at, 1);
    const auto key_len = detail::get_be(body, at, 2);
    if (!stalls || !restarts || !key_len || *key_len > kMaxSourceKeyBytes || body.size() - at < *key_len)
        return std::nullopt;
    c.stalls = static_cast<std::uint8_t>(*stalls);
    c.restarts = static_cast<std::uint8_t>(*restarts);
    c.key = std::string(body.substr(at, *key_len));
    at += *key_len;
    const auto kind_len = detail::get_be(body, at, 1);
    if (!kind_len || *kind_len > kMaxSourceKindBytes || body.size() - at < *kind_len)
        return std::nullopt;
    c.kind = std::string(body.substr(at, *kind_len));
    at += *kind_len;
    const auto pos_len = detail::get_be(body, at, 2);
    if (!pos_len || *pos_len > shape.max_position || body.size() - at < *pos_len + c.pending_occ.size() + 4)
        return std::nullopt;
    c.position = std::string(body.substr(at, *pos_len));
    at += *pos_len;
    std::copy_n(body.data() + at, c.pending_occ.size(), c.pending_occ.begin());
    at += c.pending_occ.size();
    const auto row = detail::get_be(body, at, 4);
    if (!row || at != body.size())
        return std::nullopt;
    c.pending_row = static_cast<std::uint32_t>(*row);
    if (!c.plan_set && (c.source_counted || c.missed || !c.key.empty() || !c.kind.empty() || !detail::all_zero(c.done_digest) ||
                        !detail::all_zero(c.plan_digest) || c.stalls != 0 || c.restarts != 0 || !c.position.empty() ||
                        !detail::all_zero(c.pending_occ) || c.pending_row != 0))
        return std::nullopt; // a stage whose plan was not built has no source, digest, position or pending row
    if (c.restarts != 0 && detail::all_zero(c.pending_occ))
        return std::nullopt; // a restart count belongs to a held object
    return c;
}

/// The state a token carries, when it is a token this process issued (its mac). nullopt otherwise. The caller
/// checks the query hash, and the stage's plan once it is built.
[[nodiscard]] inline std::optional<CursorState> decode_cursor(std::string_view token, const st::Key& key,
                                                              const CursorShape& shape = {}) {
    const auto body = st::open(kCursorPrefix, shape.label, token, key, shape.max_token);
    if (!body)
        return std::nullopt;
    return decode_cursor_body(*body, shape);
}

// ---- the position of a file source ----

/// One position is tried this often before what is in the way is given up: a read the action's stop cut is read again
/// by the next slice, and the third cut consumes the file with a gap.
inline constexpr std::uint32_t kMaxReadTries = 3;
/// The most the skip and the count of a file position hold, in digits six: a file gives far fewer objects (kMaxCertsPerSource),
/// and the text bound keeps a decoded position inside the sealed size the walk's cursor is sized for (certificates_walk.hpp:
/// it sizes the position with skip and count of seven digits and no piece field, which is the length of this one: the piece
/// field's separator and digit are the two digits the skip and the count give up).
inline constexpr std::size_t kMaxFilePosCount = 999'999;
/// Name-qualified candidates one walk of the file source passes before it ends at the walker's own position: the most
/// `passed` of a position holds (three digits).
inline constexpr std::size_t kBatchCandidates = 999;
/// Hex digits of the guard of a position: the first seven bytes of the SHA-256 of the path of the last candidate passed.
inline constexpr std::size_t kPosGuardHex = 14;
/// Slices in a row that spent a kept directory pass and moved nothing else: the sixteenth gives the directory up, so a
/// position holds `passes` below this (two digits).
inline constexpr std::uint32_t kMaxPassSlices = 16;

namespace detail {

/// An exact decimal of `T` and nothing else: no sign but a leading `-` for a signed type, no space, no trailing text.
template <class T>
[[nodiscard]] inline std::optional<T> parse_number(std::string_view s) noexcept {
    if (s.empty())
        return std::nullopt;
    T v{};
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size())
        return std::nullopt;
    return v;
}

struct FilePos {
    fsr::Position pos;
    std::size_t skip = 0;
    std::optional<rd::FileStamp> stamp;
    std::size_t count = 0; ///< the objects the file gave when its blocks were delivered; set exactly when `stamp` is
    /// Reads of this position the action's stop cut before anything else of the slice was read, and listings of it that
    /// stalled. A read cut after other files of the slice were read, and a walk that threw outside a listing, spend no
    /// try: the next slice walks to the same position again (a listing's own throw is that directory's gap, not a try).
    std::uint32_t tries = 0;
    /// The candidates of the walk that begins at `pos` this position is beyond (a name-qualified file, whatever it gave),
    /// and the guard of the last of them; both empty at the start of a walk. The walker gives one position a call, so a
    /// position inside a batch of candidates is the walk's start plus these two: a walk that finds the guard is not that
    /// candidate's path, or fewer candidates than `passed`, begins again at the start of its batch.
    std::size_t passed = 0;
    std::string guard{}; ///< kPosGuardHex lower-case hex, set exactly when `passed` is
    /// Slices in a row that spent a kept directory pass and moved nothing else (kMaxPassSlices).
    std::uint32_t passes = 0;
    /// The byte offset into the object at `skip` (the first object, for a skip of zero) that this position delivers next: a
    /// multiple of kCursorPieceBytes under kCursorMaxPiecedBytes, zero for a position at an object's start. Nonzero only with
    /// a stamp and a count: the file is the one the first piece was read from, or it is read again from its start. The text
    /// of a position carries it as the piece's index (offset / kCursorPieceBytes), one digit.
    std::size_t piece = 0;
};

inline constexpr fsr::QueryHash kZeroQuery{};

[[nodiscard]] inline std::string stamp_text(const rd::FileStamp& s) {
    return std::to_string(s.dev) + ":" + std::to_string(s.id) + ":" + std::to_string(s.size) + ":" +
           std::to_string(s.mtime_s) + ":" + std::to_string(s.mtime_ns) + ":" + std::to_string(s.ctime_s) + ":" +
           std::to_string(s.ctime_ns);
}

[[nodiscard]] inline std::optional<rd::FileStamp> parse_stamp(std::string_view t) {
    if (t.empty())
        return std::nullopt;
    // The device, id and size are unsigned (a volume serial can use all 64 bits); the four times are signed.
    std::uint64_t u[3];
    std::int64_t s[4];
    std::size_t at = 0;
    for (int i = 0; i < 7; ++i) {
        const std::size_t colon = t.find(':', at);
        const auto field = t.substr(at, (i == 6 ? t.size() : colon) - at);
        if (i < 6 && colon == std::string_view::npos)
            return std::nullopt;
        if (i < 3) {
            const auto v = parse_number<std::uint64_t>(field);
            if (!v)
                return std::nullopt;
            u[i] = *v;
        } else {
            const auto v = parse_number<std::int64_t>(field);
            if (!v)
                return std::nullopt;
            s[i - 3] = *v;
        }
        at = colon + 1;
    }
    return rd::FileStamp{u[0], u[1], u[2], s[0], s[1], s[2], s[3]};
}

[[nodiscard]] inline std::string encode_file_pos(const FilePos& p) {
    if (p.pos == fsr::Position{} && p.skip == 0 && !p.stamp && p.tries == 0 && p.passed == 0 && p.passes == 0 && p.piece == 0)
        return {};
    fsr::Cursor c;
    c.query_hash = kZeroQuery;
    c.position = p.pos;
    return fsr::encode_cursor(c) + "|" + std::to_string(p.skip) + "|" +
           (p.stamp ? stamp_text(*p.stamp) + "|" + std::to_string(p.count) : std::string{"|"}) + "|" +
           std::to_string(p.tries) + "|" + std::to_string(p.passed) + "|" + p.guard + "|" + std::to_string(p.passes) + "|" +
           std::to_string(p.piece / kCursorPieceBytes);
}

/// `<fs1 token>|<skip>|<file stamp>|<objects the file gave>|<tries>|<passed>|<guard>|<passes>|<piece>`, nine fields. The stamp
/// and the count are both set or both empty, the guard is empty exactly when `passed` is zero, and every number is an unsigned
/// decimal under its own bound: skip and count kMaxFilePosCount, tries kMaxReadTries, passed kBatchCandidates, passes
/// kMaxPassSlices, piece the index of a piece (its offset over kCursorPieceBytes, under kCursorMaxPiecedBytes) that needs the
/// stamp; the index is compared with the last piece's index before it is multiplied, which wraps at 2^50. Anything else, and a
/// tenth field, is refused.
[[nodiscard]] inline std::optional<FilePos> decode_file_pos(std::string_view t) {
    FilePos out;
    if (t.empty())
        return out;
    std::array<std::string_view, 9> f;
    std::size_t at = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        const std::size_t bar = t.find('|', at);
        if (bar == std::string_view::npos)
            return std::nullopt;
        f[i] = t.substr(at, bar - at);
        at = bar + 1;
    }
    f[8] = t.substr(at);
    const auto cursor = fsr::decode_cursor(f[0], kZeroQuery);
    const auto skip = parse_number<std::uint64_t>(f[1]);
    const auto tries = parse_number<std::uint64_t>(f[4]);
    const auto passed = parse_number<std::uint64_t>(f[5]);
    const auto passes = parse_number<std::uint64_t>(f[7]);
    const auto piece = parse_number<std::uint64_t>(f[8]);
    if (!cursor || !skip || *skip > kMaxFilePosCount || !tries || *tries >= kMaxReadTries || !passed ||
        *passed > kBatchCandidates || !passes || *passes >= kMaxPassSlices || !piece || *piece > (kCursorMaxPiecedBytes - 1) / kCursorPieceBytes ||
        (*piece != 0 && f[2].empty()))
        return std::nullopt;
    out.pos = cursor->position;
    out.skip = static_cast<std::size_t>(*skip);
    out.tries = static_cast<std::uint32_t>(*tries);
    out.passed = static_cast<std::size_t>(*passed);
    out.passes = static_cast<std::uint32_t>(*passes);
    out.piece = static_cast<std::size_t>(*piece) * kCursorPieceBytes;
    if (f[2].empty() != f[3].empty())
        return std::nullopt;
    if (!f[2].empty()) {
        const auto count = parse_number<std::uint64_t>(f[3]);
        out.stamp = parse_stamp(f[2]);
        if (!out.stamp || !count || *count > kMaxFilePosCount)
            return std::nullopt;
        out.count = static_cast<std::size_t>(*count);
    }
    const bool hex = std::ranges::all_of(f[6], [](char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); });
    if (f[6].empty() != (out.passed == 0) || (!f[6].empty() && (f[6].size() != kPosGuardHex || !hex)))
        return std::nullopt;
    out.guard = std::string(f[6]);
    return out;
}

/// A keyed or indexed position that stands inside an object delivered in pieces: the position the source would have had at the
/// object, then `+<offset>@<object id>`.
struct PiecePos {
    std::string_view position; ///< the position before the suffix (the whole text when there is none)
    std::size_t offset = 0;    ///< a canonical nonzero multiple of kCursorPieceBytes under kCursorMaxPiecedBytes; zero: no suffix
    std::string_view id;       ///< 64 lower-case hex digits; empty with no suffix
};

[[nodiscard]] inline std::string piece_suffix(std::size_t offset, std::string_view id) {
    return "+" + std::to_string(offset) + "@" + std::string(id);
}

/// Splits the piece suffix off a keyed or indexed position. Text with no `+` is returned whole. A suffix that is not exactly
/// `+<offset>@<id>` (an offset that is not canonical decimal, zero, not a multiple of the piece size or not under the ceiling,
/// an id that is not 64 lower-case hex digits) answers nullopt.
[[nodiscard]] inline std::optional<PiecePos> split_piece_suffix(std::string_view position) {
    const std::size_t plus = position.rfind('+');
    if (plus == std::string_view::npos)
        return PiecePos{position, 0, {}};
    const std::string_view rest = position.substr(plus + 1);
    const std::size_t at = rest.find('@');
    if (at == std::string_view::npos)
        return std::nullopt;
    const std::string_view digits = rest.substr(0, at), id = rest.substr(at + 1);
    const auto offset = parse_number<std::uint64_t>(digits);
    const bool hex = std::ranges::all_of(id, [](char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); });
    if (!offset || *offset == 0 || *offset >= kCursorMaxPiecedBytes || *offset % kCursorPieceBytes != 0 || digits.front() == '0' ||
        id.size() != 64 || !hex)
        return std::nullopt;
    return PiecePos{position.substr(0, plus), static_cast<std::size_t>(*offset), id};
}

} // namespace detail

} // namespace yuzu::certificates_discover
