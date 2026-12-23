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

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <map>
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

// ── The day record ───────────────────────────────────────────────────────────

/// What the day record is bounded by. The writer that stores one (the bridge's day-record writer)
/// admits nothing past these; refused, never evicted.
inline constexpr std::size_t kMaxSubjectsPerUserDay = 256;
inline constexpr std::size_t kMaxOpenPerRecord = 32; ///< the session limit: one slice a session
inline constexpr std::size_t kMaxDayRecordBytes = 96 * 1024;
inline constexpr std::uint64_t kDayMs = 86'400'000; ///< a sum never passes one UTC day
inline constexpr int kDayRecordVersion = 1;
/// The latest time a stored record may carry (9999-12-31T23:59:59Z), as the survey record's own.
inline constexpr std::int64_t kMaxStoredTime = 253402300799;

/// Why time of a signed-in session is not in the rows. A closed set: the reader names no other.
enum class GapReason { slice_lost, slice_refused, subject_cap, not_collected };
inline constexpr std::array<std::string_view, 4> kGapReasonNames{"slice_lost", "slice_refused",
                                                                   "subject_cap", "not_collected"};

[[nodiscard]] constexpr std::string_view name_of(GapReason r) noexcept {
    return kGapReasonNames[static_cast<std::size_t>(r)];
}

/// One user's time on one UTC day for one collector. `ms` is keyed "<key>|<subject>".
struct DayRecord {
    std::map<std::string, std::uint64_t> ms;
    std::map<std::string, std::uint64_t> gaps; ///< GapReason name to milliseconds
    /// Slices that started and are not settled: session id to the second the slice started.
    std::map<std::uint32_t, std::int64_t> open;

    bool operator==(const DayRecord&) const = default;
};

/// The most one entry adds to a record's JSON: key and subject at twice their size (a quote or a
/// pipe's escape doubles a byte; the rows reach a record only through stage_frame, so they are
/// well-formed UTF-8), the quotes, the colon, up to eight digits and the comma.
inline constexpr std::size_t kMaxEntryJsonBytes = 2 * (kMaxKeyBytes + 1 + kMaxSubjectBytes) + 13;
/// What the gaps, the markers and the envelope can add: five names of at most 13 bytes with their
/// digits, 32 markers of at most 20 bytes, and the fixed text.
inline constexpr std::size_t kRecordReserveBytes = 4 * 32 + kMaxOpenPerRecord * 20 + 64;
/// A fold can never write a record the reader would refuse: 256 largest subjects fit.
static_assert(kMaxSubjectsPerUserDay * kMaxEntryJsonBytes + kRecordReserveBytes <=
              kMaxDayRecordBytes);

[[nodiscard]] constexpr std::uint64_t sat_add(std::uint64_t a, std::uint64_t b) noexcept {
    return (std::min)(a + b, kDayMs); // both are at most kDayMs: no overflow
}

/// Add a slice's rows. A subject the record has not seen, past kMaxSubjectsPerUserDay, goes to the
/// gap subject_cap instead: the time is kept as a gap, never dropped and never evicting a subject.
inline void fold_slice(DayRecord& rec, const StagedSlice& slice) {
    for (const auto& row : slice.rows) {
        const std::string name = row.key + "|" + row.subject;
        auto it = rec.ms.find(name);
        if (it == rec.ms.end() && rec.ms.size() >= kMaxSubjectsPerUserDay) {
            auto& gap = rec.gaps[std::string{name_of(GapReason::subject_cap)}];
            gap = sat_add(gap, row.ms);
            continue;
        }
        if (it == rec.ms.end())
            it = rec.ms.emplace(name, 0).first;
        it->second = sat_add(it->second, row.ms);
    }
}

inline void add_gap(DayRecord& rec, GapReason reason, std::uint64_t ms) {
    auto& gap = rec.gaps[std::string{name_of(reason)}];
    gap = sat_add(gap, (std::min)(ms, kDayMs));
}

[[nodiscard]] inline std::string day_record_to_json(const DayRecord& rec) {
    using nlohmann::json;
    json j;
    j["v"] = kDayRecordVersion;
    j["ms"] = json::object();
    for (const auto& [name, ms] : rec.ms)
        j["ms"][name] = ms;
    j["gaps"] = json::object();
    for (const auto& [reason, ms] : rec.gaps)
        j["gaps"][reason] = ms;
    j["open"] = json::object();
    for (const auto& [session, start] : rec.open)
        j["open"][std::to_string(session)] = start;
    // `replace`: no byte a helper sent can make the writer throw.
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

namespace detail {

[[nodiscard]] inline bool entry_name_ok(std::string_view name) noexcept {
    const std::size_t bar = name.find('|');
    return bar != std::string_view::npos && bar >= 1 && bar <= kMaxKeyBytes &&
           name.size() - bar - 1 >= 1 && name.size() - bar - 1 <= kMaxSubjectBytes;
}

[[nodiscard]] inline bool gap_name_ok(std::string_view name) noexcept {
    return std::ranges::find(kGapReasonNames, name) != kGapReasonNames.end();
}

[[nodiscard]] inline std::optional<std::uint32_t> session_id_of(std::string_view s) noexcept {
    std::uint32_t id = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), id);
    if (s.empty() || ec != std::errc{} || end != s.data() + s.size() || (s.size() > 1 && s[0] == '0'))
        return std::nullopt;
    return id;
}

} // namespace detail

/// Strict read. Nothing but the exact shape is accepted: an unknown version, a wrong type, an
/// unknown gap name, a value past a bound, more entries than a cap or a text over
/// kMaxDayRecordBytes is unreadable, never repaired.
[[nodiscard]] inline std::optional<DayRecord> day_record_from_json(std::string_view text) {
    using nlohmann::json;
    if (text.size() > kMaxDayRecordBytes)
        return std::nullopt;
    const json j = json::parse(text, nullptr, false);
    if (!j.is_object() || j.size() != 4 || !j.contains("v") || !j["v"].is_number_integer() ||
        j["v"].get<int>() != kDayRecordVersion)
        return std::nullopt;
    const auto count_ok = [&j](const char* field, std::size_t max) {
        return j.contains(field) && j[field].is_object() && j[field].size() <= max;
    };
    if (!count_ok("ms", kMaxSubjectsPerUserDay) || !count_ok("gaps", kGapReasonNames.size()) ||
        !count_ok("open", kMaxOpenPerRecord))
        return std::nullopt;
    DayRecord rec;
    for (const auto& [name, v] : j["ms"].items()) {
        if (!detail::entry_name_ok(name) || !v.is_number_unsigned() ||
            v.get<std::uint64_t>() > kDayMs)
            return std::nullopt;
        rec.ms.emplace(name, v.get<std::uint64_t>());
    }
    for (const auto& [name, v] : j["gaps"].items()) {
        if (!detail::gap_name_ok(name) || !v.is_number_unsigned() ||
            v.get<std::uint64_t>() > kDayMs)
            return std::nullopt;
        rec.gaps.emplace(name, v.get<std::uint64_t>());
    }
    for (const auto& [name, v] : j["open"].items()) {
        const auto id = detail::session_id_of(name);
        if (!id || !v.is_number_integer() || v.get<std::int64_t>() < 0 ||
            v.get<std::int64_t>() > kMaxStoredTime)
            return std::nullopt;
        rec.open.emplace(*id, v.get<std::int64_t>());
    }
    return rec;
}

} // namespace yuzu::agent::standing
