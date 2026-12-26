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

#include "session_bridge_route.hpp" // SessionTarget
#include "session_stream_state.hpp" // the backoff schedule and the 30-day retention

#include <yuzu/plugin.h>

#include <session_bridge_wire.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <tuple>
#include <optional>
#include <set>
#include <span>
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
inline constexpr std::uint32_t kSliceCeilingMs = static_cast<std::uint32_t>(kSliceSeconds * 1000 + 2000);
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
    // `listing` is the key render() writes for a failed listing: a daemon key, so a helper may not
    // send it, whatever its case (the wire rule reserves the other daemon keys).
    const bool daemon_key = std::ranges::equal(key, std::string_view{"listing"}, [](char a, char b) {
        return (a >= 'A' && a <= 'Z' ? static_cast<char>(a - 'A' + 'a') : a) == b;
    });
    if (key.empty() || key.size() > kMaxKeyBytes || daemon_key || !wire::helper_row_key_allowed(line) ||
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

/// The row grammar of a collector the host knows by name, so the daemon refuses a row kind or a
/// subject the collector never writes instead of storing what a helper sends. A collector with no
/// entry is bounded only by parse_slice_row. The reasons are `unobserved` subjects of
/// `app_usage.foreground`; tests/unit/test_app_usage_foreground.cpp pins this list to the plugin's.
inline constexpr std::array<std::string_view, 6> kForegroundReasons{
    "no_foreground_window", "secure_desktop",           "access_denied",
    "process_gone",         "immersive_host_unresolved", "subject_cap"};

[[nodiscard]] inline bool row_allowed_for(std::string_view collector, const SliceRow& row) {
    if (collector != "app_usage.foreground")
        return true;
    if (row.key == "unobserved")
        return std::ranges::find(kForegroundReasons, row.subject) != kForegroundReasons.end();
    // An application is its executable's name: never a path, on either separator.
    return row.key == "foreground" && row.subject.find_first_of("/\\") == std::string::npos;
}

/// Take one frame's rows (wire::sanitize_row of the frame). wire::sanitize_row returns the lines
/// the server would read and a count of the ones it refused, so a frame is taken only when it
/// reduced to exactly ONE line with nothing dropped: an embedded newline (two lines), a dropped line
/// (a reserved key behind a newline), an empty frame or an oversize one all poison the slice BEFORE
/// any surviving line is looked at.
inline void stage_frame(StagedSlice& slice, const wire::SanitizedRows& frame,
                        std::string_view collector = {}) {
    if (slice.poisoned)
        return;
    if (frame.dropped != 0 || frame.lines.size() != 1 || slice.rows.size() >= kMaxSliceRows) {
        slice.poisoned = true;
        return;
    }
    auto row = parse_slice_row(frame.lines.front());
    if (!row || !row_allowed_for(collector, *row) || slice.total_ms + row->ms > kSliceCeilingMs) {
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
inline constexpr std::int64_t kMaxStoredTime = stream::kMaxStoredTime;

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
    if (ms == 0)
        return; // no time, no row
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
        j["v"] != kDayRecordVersion)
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

// ── The switch, the store keys and the slice clock ───────────────────────────

inline constexpr std::string_view kStandingPrefix = "standing/";
inline constexpr std::string_view kUsagePrefix = "usage/";
/// The purge anchor of the day records (the survey's own is "retention").
inline constexpr std::string_view kRetentionAnchorKey = "standing_retention";
inline constexpr std::size_t kMaxUserKeyBytes = 128;
inline constexpr std::int64_t kSecondsPerDay = 86400;

/// Standing collectors switched on at once on one device; one more is refused.
inline constexpr std::size_t kMaxStandingCollectors = 4;

/// What the switch action was asked for.
enum class Switch { on, off };

/// The one parameter a switch takes: state=on or state=off, and nothing else. A missing, repeated
/// or other parameter, or any other value, is nullopt.
[[nodiscard]] inline std::optional<Switch> parse_switch(std::span<const YuzuParam> params) {
    std::optional<Switch> state;
    for (const auto& p : params) {
        if (p.key == nullptr || std::string_view{p.key} != "state" || state)
            return std::nullopt;
        const std::string_view value{p.value ? p.value : ""};
        if (value == "on")
            state = Switch::on;
        else if (value == "off")
            state = Switch::off;
        else
            return std::nullopt;
    }
    return state;
}

/// The stored switch: present means on. Written as JSON {"since":<epoch seconds>}.
struct Wanted {
    std::int64_t since{0};
};

[[nodiscard]] inline std::string wanted_to_json(const Wanted& w) {
    return nlohmann::json{{"v", 1}, {"since", w.since}}.dump();
}

[[nodiscard]] inline std::optional<Wanted> wanted_from_json(std::string_view text) {
    const auto j = nlohmann::json::parse(text, nullptr, false);
    if (!j.is_object() || j.size() != 2 || !j.contains("v") || !j["v"].is_number_integer() ||
        j["v"] != 1 || !j.contains("since") || !j["since"].is_number_integer())
        return std::nullopt;
    const auto since = j["since"].get<std::int64_t>();
    if (since < 0 || since > kMaxStoredTime)
        return std::nullopt;
    return Wanted{since};
}

/// `<plugin>.<collector>`: both are identifiers, so the name has no slash.
[[nodiscard]] inline std::string collector_name(std::string_view plugin,
                                                std::string_view collector) {
    return std::string{plugin} + "." + std::string{collector};
}

/// A user key the daemon proved (a SID or `uid:<n>`) and that may sit inside a store key: 1 to 128
/// printable ASCII bytes with no slash, backslash or pipe.
[[nodiscard]] inline bool valid_user_key(std::string_view key) noexcept {
    return !key.empty() && key.size() <= kMaxUserKeyBytes &&
           std::ranges::all_of(key, [](char c) {
               const auto u = static_cast<unsigned char>(c);
               return u >= 0x21 && u <= 0x7E && c != '/' && c != '\\' && c != '|';
           });
}

/// `YYYYMMDD` of the UTC day a time falls in, clamped to 1970-01-01 .. 9999-12-31.
[[nodiscard]] inline std::string day_of(std::int64_t epoch) {
    using namespace std::chrono;
    const sys_days day = floor<days>(sys_seconds{seconds{std::clamp<std::int64_t>(epoch, 0, kMaxStoredTime)}});
    const year_month_day ymd{day};
    return std::format("{:04}{:02}{:02}", static_cast<int>(ymd.year()),
                       static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()));
}

/// The first second after the UTC day `day` (YYYYMMDD), or nullopt when `day` is not a date.
[[nodiscard]] inline std::optional<std::int64_t> day_end_epoch(std::string_view day) {
    using namespace std::chrono;
    if (day.size() != 8 || !std::ranges::all_of(day, [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    const auto num = [&day](std::size_t at, std::size_t n) {
        int v = 0;
        for (std::size_t i = at; i < at + n; ++i)
            v = v * 10 + (day[i] - '0');
        return v;
    };
    const year_month_day ymd{year{num(0, 4)}, month{static_cast<unsigned>(num(4, 2))},
                             std::chrono::day{static_cast<unsigned>(num(6, 2))}};
    if (!ymd.ok() || num(0, 4) < 1970)
        return std::nullopt;
    return duration_cast<seconds>((sys_days{ymd} + days{1}).time_since_epoch()).count();
}

[[nodiscard]] inline std::string standing_key(std::string_view name) {
    return std::string{kStandingPrefix} + std::string{name};
}

[[nodiscard]] inline std::string usage_key(std::string_view name, std::string_view day,
                                           std::string_view user_key) {
    return std::string{kUsagePrefix} + std::string{name} + "/" + std::string{day} + "/" +
           std::string{user_key};
}

struct UsageKey {
    std::string name; ///< `<plugin>.<collector>`
    std::string day;  ///< YYYYMMDD
    std::string user_key;
};

/// The parts of a usage key, or nullopt for a key that is not exactly `usage/<name>/<day>/<user>`
/// with a real date and a valid user key. Such a key is kept and counted by the bridge, never deleted.
[[nodiscard]] inline std::optional<UsageKey> parse_usage_key(std::string_view key) {
    if (!key.starts_with(kUsagePrefix))
        return std::nullopt;
    key.remove_prefix(kUsagePrefix.size());
    const std::size_t a = key.find('/');
    const std::size_t b = a == std::string_view::npos ? a : key.find('/', a + 1);
    if (b == std::string_view::npos)
        return std::nullopt;
    UsageKey out{std::string{key.substr(0, a)}, std::string{key.substr(a + 1, b - a - 1)},
                 std::string{key.substr(b + 1)}};
    const std::size_t dot = out.name.find('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 == out.name.size() ||
        std::ranges::any_of(out.name, [](char c) {
            return !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                     c == '_' || c == '.');
        }) ||
        out.name.find('.', dot + 1) != std::string::npos || !day_end_epoch(out.day) ||
        !valid_user_key(out.user_key))
        return std::nullopt;
    return out;
}

/// When a slice that starts at `now` (daemon wall seconds) must end: kSliceSeconds later, or at the
/// next UTC midnight when that is sooner. No exception: a slice never crosses midnight, so one
/// started a second before it is a one-second slice and the rows it carries all belong to one day.
[[nodiscard]] constexpr std::int64_t slice_end(std::int64_t now) noexcept {
    const std::int64_t midnight = (now / kSecondsPerDay + 1) * kSecondsPerDay;
    return (std::min)(now + kSliceSeconds, midnight);
}

// ── Unsettled-slice markers ──────────────────────────────────────────────────

/// How long a slice that started at `start_s` is allowed to run, in milliseconds.
[[nodiscard]] constexpr std::uint64_t slice_ms(std::int64_t start_s) noexcept {
    return static_cast<std::uint64_t>(slice_end(start_s) - start_s) * 1000;
}

/// Write that a slice started, in the same record the slice will fold into. The marker is stored
/// BEFORE the slice is sent, so a slice nobody settled (the agent was killed, a write was refused)
/// still reads as a gap. False, and nothing written, when the record already holds a marker for
/// another session at the limit.
[[nodiscard]] inline bool mark_open(DayRecord& rec, std::uint32_t session_id, std::int64_t start_s) {
    if (!rec.open.contains(session_id) && rec.open.size() >= kMaxOpenPerRecord)
        return false;
    rec.open[session_id] = start_s;
    return true;
}

/// Milliseconds a whole slice may fall short of its length before the rest is listed: the collector
/// starts after the helper does, and the helper's start-up is inside the slice's window.
inline constexpr std::uint64_t kSliceSlackMs = 2000;

/// The slice came back whole: add its rows and clear its marker in the same record. What its rows
/// do not cover of the time it ran (at most its length), past the slack, is gap not_collected. The
/// wait from its end to the next start is counted by owed_ms at that start, so the unrun rest of its
/// length is not counted here.
inline void settle_folded(DayRecord& rec, std::uint32_t session_id, const StagedSlice& slice,
                          std::uint64_t elapsed_ms) {
    fold_slice(rec, slice);
    if (const auto it = rec.open.find(session_id); it != rec.open.end()) {
        const std::uint64_t own = (std::min)(slice_ms(it->second), elapsed_ms);
        if (own > slice.total_ms + kSliceSlackMs)
            add_gap(rec, GapReason::not_collected, own - slice.total_ms);
    }
    rec.open.erase(session_id);
}

/// The slice ended another way: its elapsed time, at most the slice's own length, becomes a gap and
/// its marker is cleared in the same record.
inline void settle_lost(DayRecord& rec, std::uint32_t session_id, GapReason reason,
                        std::uint64_t elapsed_ms) {
    const auto it = rec.open.find(session_id);
    const std::uint64_t own = it != rec.open.end() ? slice_ms(it->second)
                                                   : static_cast<std::uint64_t>(kSliceSeconds) * 1000;
    add_gap(rec, reason, (std::min)(elapsed_ms, own));
    rec.open.erase(session_id);
}

/// A marker whose session has no live run was never settled: its whole slice is a gap.
[[nodiscard]] inline std::uint64_t unsettled_ms(const DayRecord& rec,
                                                const std::set<std::uint32_t>& live_sessions) {
    std::uint64_t ms = 0;
    for (const auto& [session, start] : rec.open)
        if (!live_sessions.contains(session))
            ms = sat_add(ms, slice_ms(start));
    return ms;
}

/// Turn every marker with no live run into gap slice_lost of its slice's length, and clear it.
/// Returns how many were settled.
inline std::size_t settle_stale(DayRecord& rec, const std::set<std::uint32_t>& live_sessions) {
    std::size_t settled = 0;
    for (auto it = rec.open.begin(); it != rec.open.end();) {
        if (live_sessions.contains(it->first)) {
            ++it;
            continue;
        }
        add_gap(rec, GapReason::slice_lost, slice_ms(it->second));
        it = rec.open.erase(it);
        ++settled;
    }
    return settled;
}

/// Time a session was a target with no slice covering it: from the second the last slice's cover
/// ended to now. Zero when the clock has not moved on or went back; at most one day.
[[nodiscard]] constexpr std::uint64_t owed_ms(std::int64_t covered_until_s, std::int64_t now_s) noexcept {
    if (now_s <= covered_until_s)
        return 0;
    const auto gap = static_cast<std::uint64_t>(now_s - covered_until_s);
    return (std::min)(gap * 1000, kDayMs);
}

// ── Which runs start and stop, and when the bridge must look again ───────────

namespace stream = yuzu::agent::stream;

/// A run is one collector in one session.
struct RunKey {
    std::string collector; ///< `<plugin>.<collector>`
    std::uint32_t session_id{0};

    auto operator<=>(const RunKey&) const = default;
};

/// What the bridge knows about one run that is not in the day record.
struct RunState {
    bool live{false};                 ///< a slice is running
    bool cancel_sent{false};          ///< and has been told to stop
    std::int64_t slice_end_w{0};      ///< wall second the live slice must end
    std::uint32_t attempts{0};        ///< slices in a row that did not end whole
    std::int64_t next_attempt_at{0};  ///< wall second a new slice may start
    bool start_failed{false};         ///< the last start did not reach the helper: waiting is not the whole story
};

/// Folds held at once. One more is dropped and counted; its marker stays, so it reads as slice_lost.
inline constexpr std::size_t kMaxHeldFolds = 64;

/// A fold the store did not take: held and tried again on the survey backoff schedule.
struct HeldFold {
    std::uint32_t attempts{0};
    std::int64_t next_attempt_at{0};
};

/// What a session reads as, per collector. A closed set (the read renders exactly these).
enum class SessionStatus { collecting, waiting, not_reachable, user_cap, store_full, store_failed };
inline constexpr std::array<std::string_view, 6> kSessionStatusNames{
    "collecting", "waiting", "not_reachable", "user_cap", "store_full", "store_failed"};

[[nodiscard]] constexpr std::string_view name_of(SessionStatus s) noexcept {
    return kSessionStatusNames[static_cast<std::size_t>(s)];
}

/// How a day-record write ended; the last of a session is what its status repeats.
enum class WriteResult { ok, user_cap, store_full, store_failed };

[[nodiscard]] constexpr SessionStatus status_of(WriteResult w) noexcept {
    switch (w) {
    case WriteResult::user_cap: return SessionStatus::user_cap;
    case WriteResult::store_full: return SessionStatus::store_full;
    case WriteResult::store_failed: return SessionStatus::store_failed;
    case WriteResult::ok: break;
    }
    return SessionStatus::waiting;
}

using Wants = std::map<std::string, Wanted>; ///< collector name to its switch
using Runs = std::map<RunKey, RunState>;
using Held = std::map<RunKey, HeldFold>;
/// The last write result of each run (kept apart so a run that ended can still show it).
using Writes = std::map<RunKey, WriteResult>;

/// A fold may be held when its run already has one (it replaces it) or the table has room.
[[nodiscard]] inline bool can_hold(const Held& held, const RunKey& key) {
    return held.contains(key) || held.size() < kMaxHeldFolds;
}

struct SessionRow {
    RunKey run;
    SessionStatus status{SessionStatus::waiting};
};

struct Plan {
    std::vector<RunKey> starts;
    std::vector<RunKey> stops;
    std::vector<SessionRow> sessions; ///< one per wanted collector and kept target, none left out
};

/// A collector wants sessions whenever it is switched on, also when every one of its runs is live:
/// a session that signs in later is found by the next listing.
[[nodiscard]] inline bool wants_sessions(const Wants& wanted) noexcept { return !wanted.empty(); }

/// The runs to start and stop given the switches and the targets of the last usable listing. A
/// start needs a wanted collector, a target with a proven user key, no live run, no held fold and an
/// elapsed backoff. A run whose collector is not wanted, or whose session is not among the targets, is
/// stopped. A target with no usable user key is `not_reachable`, never left out. A session reads
/// `collecting` only while its run is live: one still to start reads as its last write result (or
/// `waiting`). What is not decided here: the caps; the day-record writer is the authority and a
/// refusal sets the ordinary backoff.
[[nodiscard]] inline Plan plan_runs(const Wants& wanted, const std::vector<SessionTarget>& targets,
                                    const Runs& runs, const Held& held, const Writes& writes,
                                    std::int64_t now_w) {
    Plan plan;
    for (const auto& [name, w] : wanted) {
        for (const auto& target : targets) {
            const RunKey key{name, target.session_id};
            const auto run = runs.find(key);
            const auto last = writes.find(key);
            const SessionStatus failed =
                last == writes.end() ? SessionStatus::waiting : status_of(last->second);
            SessionStatus status = SessionStatus::waiting;
            if (!valid_user_key(target.user_key)) {
                status = SessionStatus::not_reachable;
            } else if (run != runs.end() && run->second.live) {
                status = SessionStatus::collecting;
            } else if (held.contains(key)) {
                status = SessionStatus::store_failed;
            } else if (run != runs.end() &&
                       !stream::attempt_due(run->second.next_attempt_at, now_w)) {
                // A start that did not reach the helper is not "waiting": the session is not being
                // collected, and the answer must not read whole while it is not.
                status = failed == SessionStatus::waiting && run->second.start_failed
                             ? SessionStatus::not_reachable
                             : failed;
            } else {
                // Not `collecting` yet: a start can be refused or fail, and a refusal reads as the
                // write result that caused it. The bridge plans again once the starts are done, and
                // a slice that did start is live by then.
                plan.starts.push_back(key);
                status = failed;
            }
            plan.sessions.push_back({key, status});
        }
    }
    for (const auto& [key, run] : runs) {
        if (!run.live || run.cancel_sent)
            continue;
        const bool want = wanted.contains(key.collector);
        const bool kept = std::ranges::any_of(
            targets, [&key](const SessionTarget& t) { return t.session_id == key.session_id; });
        if (!want || !kept)
            plan.stops.push_back(key);
    }
    return plan;
}

/// True when a run's backoff ended after the sessions were listed at `listed_at_w`: the listing did
/// not know it was due. A run that was due at that listing is the five-minute look's.
[[nodiscard]] inline bool backoff_ended_since(const Runs& runs, std::int64_t listed_at_w,
                                              std::int64_t now_w) {
    return std::ranges::any_of(runs, [&](const auto& entry) {
        const RunState& run = entry.second;
        return !run.live && run.next_attempt_at > listed_at_w &&
               stream::attempt_due(run.next_attempt_at, now_w);
    });
}

/// A live slice that is past its end by the grace it is given: it did not return, and is told to stop.
[[nodiscard]] constexpr bool is_overdue(const RunState& run, std::int64_t now_w,
                                        std::int64_t stop_grace_s) noexcept {
    return run.live && !run.cancel_sent && now_w >= run.slice_end_w + stop_grace_s;
}

/// The next wall second the bridge must act, or nullopt: a backoff end, a live slice's end plus the
/// grace it is given to stop, or a held fold's next try.
[[nodiscard]] inline std::optional<std::int64_t> next_wake(const Runs& runs, const Held& held,
                                                           std::int64_t now_w,
                                                           std::int64_t stop_grace_s) {
    std::optional<std::int64_t> next;
    const auto soonest = [&next](std::int64_t t) { next = next ? (std::min)(*next, t) : t; };
    for (const auto& [key, run] : runs) {
        if (run.live) {
            if (!run.cancel_sent)
                soonest(run.slice_end_w + stop_grace_s);
        } else if (!stream::attempt_due(run.next_attempt_at, now_w)) {
            soonest(run.next_attempt_at);
        }
    }
    for (const auto& [key, fold] : held)
        if (!stream::attempt_due(fold.next_attempt_at, now_w))
            soonest(fold.next_attempt_at);
    return next;
}

/// The seconds to wait after the nth failed slice: the survey schedule, 5, 15, 45, 135, then 300.
[[nodiscard]] constexpr std::int64_t next_attempt_at(std::uint32_t attempts, std::int64_t now_w) noexcept {
    return now_w + stream::backoff_seconds(attempts);
}

/// A slice that ends DONE more than two seconds before its end is a collector that returned early:
/// it counts as a failure for the backoff, so it can never be restarted in a tight loop. Never true
/// for a slice of two seconds or less.
[[nodiscard]] constexpr bool ended_early(std::int64_t slice_end_w, std::int64_t ended_w) noexcept {
    return ended_w < slice_end_w - 2;
}

// ── The result action ────────────────────────────────────────────────────────

inline constexpr std::size_t kMaxResultRows = 4096;
inline constexpr int kMaxDays = 31;

/// The `days` parameter: 1 to 31, default 1 when absent. Anything else (text, a sign, zero, 32, a
/// repeated or other parameter) is nullopt.
[[nodiscard]] inline std::optional<int> parse_days(std::span<const YuzuParam> params) {
    std::optional<int> days;
    for (const auto& p : params) {
        if (p.key == nullptr || std::string_view{p.key} != "days" || days)
            return std::nullopt;
        const std::string_view text{p.value ? p.value : ""};
        int v = 0;
        const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
        if (text.empty() || ec != std::errc{} || end != text.data() + text.size() || text[0] == '+' ||
            v < 1 || v > kMaxDays)
            return std::nullopt;
        days = v;
    }
    return days.value_or(1);
}

/// The UTC days a read of `days` days covers, today first, as YYYYMMDD.
[[nodiscard]] inline std::vector<std::string> window_days(std::int64_t now_w, int days) {
    std::vector<std::string> out;
    for (int i = 0; i < days; ++i)
        out.push_back(day_of(now_w - static_cast<std::int64_t>(i) * kSecondsPerDay));
    return out;
}

/// One stored day record as the read found it; `rec` is empty when it could not be read.
struct StoredDay {
    UsageKey key;
    std::optional<DayRecord> rec;
};

/// A slice that is running: the record it will fold into (its start day and user) and its session.
struct LiveRef {
    std::string day;
    std::string user_key;
    std::uint32_t session_id{0};

    auto operator<=>(const LiveRef&) const = default;
};

/// What the read says besides the stored days.
struct View {
    std::optional<Wanted> wanted;                    ///< the switch
    ListingState listing{ListingState::usable};      ///< the last listing
    std::vector<SessionRow> sessions;                ///< this collector's, from the last plan
    std::set<LiveRef> live;                          ///< slices running, by the record each folds into
};

[[nodiscard]] inline std::string dashed_day(std::string_view day) {
    return std::string{day.substr(0, 4)} + "-" + std::string{day.substr(4, 2)} + "-" +
           std::string{day.substr(6, 2)};
}

/// The rows of the result action. Flat and self-contained: every row names its day and its user, and
/// no field is a name or a title. Constrained, never an empty success, when anything is missing: a
/// gap, a marker nobody settled, an unreadable record, a failed listing, a session that is not
/// reachable or refused a write, or a capped answer. A session that is only waiting is not.
[[nodiscard]] inline RouteReply render(const View& view, std::vector<StoredDay> days) {
    RouteReply out;
    out.rc = 0;
    bool partial = false;
    bool capped = false;
    const auto push = [&](std::string line) {
        if (out.lines.size() >= kMaxResultRows) {
            capped = true;
            return false;
        }
        out.lines.push_back(std::move(line));
        return true;
    };
    push(view.wanted ? "state|on|" + std::to_string(view.wanted->since) : std::string{"state|off|0"});
    if (view.wanted && view.listing != ListingState::usable)
        push(view.listing == ListingState::too_many ? "listing|too_many" : "listing|unavailable");
    if (view.wanted)
        for (const auto& row : view.sessions) {
            push("session|" + std::to_string(row.run.session_id) + "|" + std::string{name_of(row.status)});
            partial = partial || (row.status != SessionStatus::collecting &&
                                  row.status != SessionStatus::waiting);
        }
    std::ranges::sort(days, [](const StoredDay& a, const StoredDay& b) {
        return std::tie(b.key.day, a.key.user_key) < std::tie(a.key.day, b.key.user_key);
    });
    for (const auto& stored : days) {
        const std::string day = dashed_day(stored.key.day);
        const auto gap = [&](std::string_view reason, std::uint64_t ms) {
            partial = true;
            return push("gap|" + day + "|" + stored.key.user_key + "|" + std::string{reason} + "|" +
                        std::to_string(ms / 1000));
        };
        if (!stored.rec) {
            gap("unreadable", 0);
            continue;
        }
        for (const auto& [name, ms] : stored.rec->ms) {
            const std::size_t bar = name.find('|'); // a stored name always has one
            if (!push(name.substr(0, bar) + "|" + day + "|" + stored.key.user_key + "|" +
                      name.substr(bar + 1) + "|" + std::to_string(ms / 1000)))
                break;
        }
        std::set<std::uint32_t> running; // a marker is lost only when no slice for ITS record is running
        for (const auto& ref : view.live)
            if (ref.day == stored.key.day && ref.user_key == stored.key.user_key)
                running.insert(ref.session_id);
        const std::uint64_t unsettled = unsettled_ms(*stored.rec, running);
        for (const auto reason : kGapReasonNames) {
            const auto it = stored.rec->gaps.find(std::string{reason});
            std::uint64_t ms = it == stored.rec->gaps.end() ? 0 : it->second;
            if (reason == name_of(GapReason::slice_lost))
                ms = sat_add(ms, unsettled);
            if (ms != 0 && !gap(reason, ms))
                break;
        }
    }
    if (capped) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = "bridge:result_capped";
        // The reason reaches the operator in the row shape the plugin's other constrained answers
        // use, in place of the last row so the answer stays within the cap.
        out.lines.back() = "constrained|result_capped";
    } else if (view.wanted && view.listing != ListingState::usable) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = view.listing == ListingState::too_many ? "bridge:too_many_sessions"
                                                                : "bridge:sessions_unavailable";
    } else if (partial) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = "bridge:rows_limited";
    } else {
        out.status = YUZU_RESULT_STATUS_OK;
        out.completeness = YUZU_RESULT_COMPLETENESS_FULL;
    }
    return out;
}

// ── The one day-record writer's admission ────────────────────────────────────

inline constexpr std::size_t kMaxUsersPerDay = 32; ///< users of one collector on one UTC day
inline constexpr std::uint64_t kMaxUsageBytes = 16ull * 1024 * 1024; ///< every day record together

/// One stored day record, by its parsed key and the byte size of its last successful write.
struct UsageEntry {
    UsageKey key;
    std::size_t bytes{0};
};
using UsageIndex = std::map<std::string, UsageEntry>; ///< by store key

/// What the one writer of a day record decides before it stores anything. A refusal changes nothing:
/// the data is refused, never evicted to make room.
enum class Admit { ok, record_cap, user_cap, store_full };

/// Whether `new_bytes` may be stored under `key`. A write that does not grow the record is always
/// admitted; otherwise the record must fit kMaxDayRecordBytes, a first record of a user must not be
/// the 33rd of that collector and day, and the total (`total_bytes` is every usage key in the store,
/// parsed or not) with this record at its new size must fit kMaxUsageBytes.
[[nodiscard]] inline Admit admit_write(const UsageIndex& index, std::uint64_t total_bytes,
                                       const UsageKey& key_parts, const std::string& key,
                                       std::size_t new_bytes) {
    const auto it = index.find(key);
    const std::size_t old_bytes = it == index.end() ? 0 : it->second.bytes;
    if (it != index.end() && new_bytes <= old_bytes)
        return Admit::ok;
    if (new_bytes > kMaxDayRecordBytes)
        return Admit::record_cap;
    if (it == index.end()) {
        const auto users = std::ranges::count_if(index, [&key_parts](const auto& entry) {
            return entry.second.key.name == key_parts.name && entry.second.key.day == key_parts.day;
        });
        if (static_cast<std::size_t>(users) >= kMaxUsersPerDay)
            return Admit::user_cap;
    }
    if (total_bytes - old_bytes + new_bytes > kMaxUsageBytes)
        return Admit::store_full;
    return Admit::ok;
}

} // namespace yuzu::agent::standing
