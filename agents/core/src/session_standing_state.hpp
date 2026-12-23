#pragma once

// session_standing_state.hpp -- the pure state of the user-session bridge's standing collectors (a
// collector that no session action names: see session_bridge_route.hpp is_standing_collector). A
// standing collector is switched on and off by its cancel action; while on, the bridge runs it in
// every active session one SLICE at a time. A slice is one stream run: the collector accumulates
// until the slice's expires_at (at most kSliceSeconds, never past UTC midnight), emits its rows and
// ends DONE. The daemon takes the rows only as a whole slice, adds them to the day record of the
// session's proven user and starts the next slice. No OS call, no I/O, no clock, no thread: the
// bridge (session_bridge.cpp) owns those and feeds this header the facts.
//
// Everything a helper sends is untrusted (routed row: user-session bridge, clause 2): a slice is
// refused WHOLE, never truncated, on any row, frame or total that breaks a bound below.

#include <session_bridge_wire.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent::standing {

namespace wire = yuzu::shared::session_wire;

// ── Slice bounds ─────────────────────────────────────────────────────────────

inline constexpr std::int64_t kSliceSeconds = 300; ///< the longest a slice runs
/// What one row's value and a whole slice's total may reach: the slice plus two seconds of slack for
/// the helper's clock against the daemon's.
inline constexpr std::uint32_t kSliceCeilingMs = 302000;
/// Rows in one slice. A slice also fits the run's own budgets (wire::kStreamRowsPerRun rows); 62
/// leaves room for the foreground collector's 56 applications and its six unobserved reasons.
inline constexpr std::size_t kMaxSliceRows = 62;
inline constexpr std::size_t kMaxSubjectBytes = 128;
inline constexpr std::size_t kMaxKeyBytes = 32;
inline constexpr std::size_t kMaxValueDigits = 6;
static_assert(kMaxSliceRows <= wire::kStreamRowsPerRun);
/// The largest row (an escape doubles a pipe) times the most rows stays under the run's byte budget.
static_assert(kMaxSliceRows * (kMaxKeyBytes + 1 + 2 * kMaxSubjectBytes + 1 + kMaxValueDigits) <=
              wire::kStreamRowBytesPerRun);

/// One row of a slice: `<key>|<subject>|<milliseconds>`.
struct SliceRow {
    std::string key;
    std::string subject; ///< kept as sent, an escaped pipe included, so it is written back unchanged
    std::uint32_t ms{0};

    bool operator==(const SliceRow&) const = default;
};

/// One row, or nullopt. Exactly three fields split on pipes that no backslash precedes (the server's
/// rule, server/core/src/result_parsing.hpp): a fourth field, a bare pipe in the subject or a
/// trailing backslash that turns the separator into an escape all leave a count other than three.
/// The key is 1 to 32 printable ASCII bytes with no backslash and not one only the daemon writes;
/// the subject is 1 to 128 bytes with no control byte; the value is 1 to 6 digits, no sign, at most
/// kSliceCeilingMs.
[[nodiscard]] inline std::optional<SliceRow> parse_slice_row(std::string_view line) {
    std::string_view fields[4];
    std::size_t count = 0;
    std::size_t start = 0;
    for (std::size_t i = 0; i <= line.size(); ++i) {
        if (i < line.size() && (line[i] != '|' || (i > 0 && line[i - 1] == '\\')))
            continue;
        if (count == 3)
            return std::nullopt;
        fields[count++] = line.substr(start, i - start);
        start = i + 1;
    }
    if (count != 3)
        return std::nullopt;
    const std::string_view key = fields[0];
    const std::string_view subject = fields[1];
    const std::string_view value = fields[2];
    if (key.empty() || key.size() > kMaxKeyBytes || !wire::helper_row_key_allowed(line) ||
        std::ranges::any_of(key, [](char c) { return c == '\\'; }))
        return std::nullopt;
    if (subject.empty() || subject.size() > kMaxSubjectBytes ||
        std::ranges::any_of(subject, [](char c) {
            const auto u = static_cast<unsigned char>(c);
            return u < 0x20 || u == 0x7F;
        }))
        return std::nullopt;
    if (value.empty() || value.size() > kMaxValueDigits ||
        !std::ranges::all_of(value, [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    std::uint32_t ms = 0;
    for (const char c : value)
        ms = ms * 10 + static_cast<std::uint32_t>(c - '0');
    if (ms > kSliceCeilingMs)
        return std::nullopt;
    return SliceRow{std::string{key}, std::string{subject}, ms};
}

// ── Staging a slice ──────────────────────────────────────────────────────────

/// The rows of one slice as they arrive. One refusal poisons the whole slice and it stays poisoned
/// whatever follows, so rows staged before or after a bad one are never folded.
struct StagedSlice {
    std::vector<SliceRow> rows;
    std::uint64_t total_ms{0};
    bool poisoned{false};
};

/// Take one frame's rows (wire::sanitize_row of the frame). wire::sanitize_row returns the lines
/// the server would read and a count of the ones it refused, so a frame is taken only when it
/// reduced to exactly ONE line with nothing dropped: an embedded newline (two lines), a dropped line
/// (a reserved key behind a newline), an empty frame or an oversize one all poison the slice BEFORE
/// any surviving line is looked at.
inline void stage_frame(StagedSlice& slice, const wire::SanitizedRows& frame) {
    if (slice.poisoned)
        return;
    if (frame.dropped != 0 || frame.lines.size() != 1 || slice.rows.size() >= kMaxSliceRows) {
        slice.poisoned = true;
        return;
    }
    auto row = parse_slice_row(frame.lines.front());
    if (!row || slice.total_ms + row->ms > kSliceCeilingMs) {
        slice.poisoned = true;
        return;
    }
    slice.total_ms += row->ms;
    slice.rows.push_back(std::move(*row));
}

/// True when the slice may be folded: nothing refused it and it carries at least one row (a
/// collector that covers its slice always emits one).
[[nodiscard]] inline bool acceptable(const StagedSlice& slice) noexcept {
    return !slice.poisoned && !slice.rows.empty();
}

} // namespace yuzu::agent::standing
