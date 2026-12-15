/// @file outbound_retry_after.cpp
/// Reading Retry-After (PR 1.1c-1). See outbound_retry_after.hpp for the rules.

#include "outbound_retry_after.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>

namespace yuzu::server::outbound {

namespace {

namespace chr = std::chrono;
using Clock = chr::system_clock;

constexpr std::size_t kMaxValueBytes = 128;

constexpr std::string_view kWeekdays[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
constexpr std::string_view kWeekdaysLong[] = {"Monday", "Tuesday",  "Wednesday", "Thursday",
                                              "Friday", "Saturday", "Sunday"};
constexpr std::string_view kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

std::string_view trim_sp_htab(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}

bool is_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

/// Exactly `n` ASCII digits at `pos`, as a number; nullopt when any of them is not a digit or the
/// text is too short.
std::optional<int> fixed_digits(std::string_view s, std::size_t pos, std::size_t n) noexcept {
    if (pos + n > s.size())
        return std::nullopt;
    int v = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!is_digit(s[pos + i]))
            return std::nullopt;
        v = v * 10 + (s[pos + i] - '0');
    }
    return v;
}

template <std::size_t N>
bool in_names(const std::string_view (&names)[N], std::string_view s) noexcept {
    return std::ranges::find(names, s) != std::end(names);
}

/// 1 to 12 for a month abbreviation, 0 when `s` is not one.
int month_number(std::string_view s) noexcept {
    for (std::size_t i = 0; i < std::size(kMonths); ++i) {
        if (kMonths[i] == s)
            return static_cast<int>(i) + 1;
    }
    return 0;
}

/// The fields of a date as read from text, before the calendar and the year pivot are applied.
struct DateFields {
    int day = 0;
    int month = 0;
    int year = 0;
    bool two_digit_year = false;
    int hour = 0;
    int minute = 0;
    int second = 0;
};

/// "HH:MM:SS" at `pos`; false when the shape or a range is wrong (a second of 60 is refused).
bool read_time(std::string_view s, std::size_t pos, DateFields& f) noexcept {
    if (pos + 8 > s.size() || s[pos + 2] != ':' || s[pos + 5] != ':')
        return false;
    const auto h = fixed_digits(s, pos, 2);
    const auto m = fixed_digits(s, pos + 3, 2);
    const auto sec = fixed_digits(s, pos + 6, 2);
    if (!h || !m || !sec || *h > 23 || *m > 59 || *sec > 59)
        return false;
    f.hour = *h;
    f.minute = *m;
    f.second = *sec;
    return true;
}

/// IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT", 29 bytes.
std::optional<DateFields> read_imf(std::string_view s) noexcept {
    if (s.size() != 29 || !in_names(kWeekdays, s.substr(0, 3)) || s.substr(3, 2) != ", " ||
        s[7] != ' ' || s[11] != ' ' || s[16] != ' ' || s.substr(25) != " GMT")
        return std::nullopt;
    DateFields f;
    const auto day = fixed_digits(s, 5, 2);
    const auto year = fixed_digits(s, 12, 4);
    f.month = month_number(s.substr(8, 3));
    if (!day || !year || f.month == 0 || !read_time(s, 17, f))
        return std::nullopt;
    f.day = *day;
    f.year = *year;
    return f;
}

/// RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT".
std::optional<DateFields> read_rfc850(std::string_view s) noexcept {
    const auto comma = s.find(',');
    if (comma == std::string_view::npos || !in_names(kWeekdaysLong, s.substr(0, comma)))
        return std::nullopt;
    const std::string_view rest = s.substr(comma + 1);
    if (rest.size() != 23 || rest[0] != ' ')
        return std::nullopt;
    // rest is " DD-Mon-YY HH:MM:SS GMT"
    const std::string_view d = rest.substr(1);
    if (d[2] != '-' || d[6] != '-' || d[9] != ' ' || d.substr(18) != " GMT")
        return std::nullopt;
    DateFields f;
    const auto day = fixed_digits(d, 0, 2);
    const auto year = fixed_digits(d, 7, 2);
    f.month = month_number(d.substr(3, 3));
    if (!day || !year || f.month == 0 || !read_time(d, 10, f))
        return std::nullopt;
    f.day = *day;
    f.year = *year;
    f.two_digit_year = true;
    return f;
}

/// asctime: "Sun Nov  6 08:49:37 1994", 24 bytes; the day is two digits or a space and a digit.
std::optional<DateFields> read_asctime(std::string_view s) noexcept {
    if (s.size() != 24 || !in_names(kWeekdays, s.substr(0, 3)) || s[3] != ' ' || s[7] != ' ' ||
        s[10] != ' ' || s[19] != ' ')
        return std::nullopt;
    DateFields f;
    f.month = month_number(s.substr(4, 3));
    std::optional<int> day;
    if (s[8] == ' ' && is_digit(s[9]))
        day = s[9] - '0';
    else
        day = fixed_digits(s, 8, 2);
    const auto year = fixed_digits(s, 20, 4);
    if (!day || !year || f.month == 0 || !read_time(s, 11, f))
        return std::nullopt;
    f.day = *day;
    f.year = *year;
    return f;
}

/// Seconds since the epoch of a calendar date and time; nullopt when the date does not exist.
std::optional<std::int64_t> epoch_seconds(int year, int month, int day, int hour, int minute,
                                          int second) noexcept {
    const chr::year_month_day ymd{chr::year{year}, chr::month{static_cast<unsigned>(month)},
                                  chr::day{static_cast<unsigned>(day)}};
    if (!ymd.ok())
        return std::nullopt;
    const chr::sys_days days{ymd};
    return static_cast<std::int64_t>(days.time_since_epoch().count()) * 86400 + hour * 3600LL +
           minute * 60LL + second;
}

/// `now` as whole seconds since the epoch, cut toward negative infinity.
std::int64_t floor_seconds(Clock::time_point t) noexcept {
    return chr::floor<chr::seconds>(t).time_since_epoch().count();
}

/// The epoch second of `f`, or nullopt when the date does not exist. A two-digit year is the
/// latest year with those two digits that is not more than 50 years after `now` (RFC 9110 section
/// 5.6.7), looked for in the next, the current and the previous century of `now`. A candidate year
/// later than the year 50 years after `now` is passed over without reading the date. For the first
/// candidate year that is not, a date that does not exist (29 Feb in a year without one) is
/// refused, except in the year 50 years after `now` when now + 50 years is before 1 Mar (the date
/// would be after the limit); a date later than now + 50 years moves the search to the year 100
/// earlier.
std::optional<std::int64_t> resolve(const DateFields& f, Clock::time_point now) noexcept {
    if (!f.two_digit_year)
        return epoch_seconds(f.year, f.month, f.day, f.hour, f.minute, f.second);
    const chr::sys_days today = chr::floor<chr::days>(now);
    const chr::year_month_day today_ymd{today};
    const int century = (static_cast<int>(today_ymd.year()) / 100) * 100;
    // now + 50 years, to the second: the same month and time of day, the day held to the month's
    // length (29 Feb becomes 28 Feb when the later year has none).
    const chr::year limit_year = today_ymd.year() + chr::years{50};
    const chr::day limit_day =
        std::min(today_ymd.day(), (limit_year / today_ymd.month() / chr::last).day());
    const chr::sys_days limit_days{limit_year / today_ymd.month() / limit_day};
    const std::int64_t limit =
        static_cast<std::int64_t>(limit_days.time_since_epoch().count()) * 86400 +
        (floor_seconds(now) - static_cast<std::int64_t>(today.time_since_epoch().count()) * 86400);
    // Latest candidate first. A year after limit_year is more than 50 years ahead whatever the
    // date. The previous century's candidate is before the year of `now`, so it is never past the
    // limit.
    for (int offset = 100; offset >= -100; offset -= 100) {
        const int year = century + offset + f.year;
        if (year > static_cast<int>(limit_year))
            continue;
        const auto date = epoch_seconds(year, f.month, f.day, f.hour, f.minute, f.second);
        if (!date) {
            // A date that does not exist is refused, except 29 Feb in the limit year when the
            // limit is before 1 Mar: that date would be after the limit, as for the year 100
            // earlier.
            const auto first_of_march = epoch_seconds(year, 3, 1, 0, 0, 0);
            if (f.month == 2 && f.day == 29 && year == static_cast<int>(limit_year) &&
                first_of_march && limit < *first_of_march)
                continue;
            return std::nullopt;
        }
        if (*date <= limit)
            return date;
    }
    return std::nullopt;
}

/// Delta-seconds, held at kMaxRetryAfterSaturation; nullopt when `s` is not all digits.
std::optional<std::int64_t> read_delta(std::string_view s) noexcept {
    if (s.empty())
        return std::nullopt;
    constexpr std::int64_t kCap = kMaxRetryAfterSaturation.count();
    std::int64_t v = 0;
    for (const char c : s) {
        if (!is_digit(c))
            return std::nullopt;
        v = std::min(kCap, v * 10 + (c - '0')); // v <= kCap before each step: no overflow
    }
    return v;
}

} // namespace

chr::seconds retry_horizon(const EvalContext& ctx) noexcept {
    constexpr chr::seconds kCap = kRetryAfterHorizonCap;
    if (ctx.expires_at <= ctx.now)
        return chr::seconds{0};
    // expires_at is later than now. now + kCap is formed only when it cannot overflow; when it
    // would, expires_at - now is less than kCap and cannot overflow either.
    if (ctx.now <= Clock::time_point::max() - kCap && ctx.expires_at >= ctx.now + kCap)
        return kCap;
    return std::min(kCap, chr::duration_cast<chr::seconds>(ctx.expires_at - ctx.now));
}

std::optional<RetryAfter> parse_retry_after(std::string_view value, const EvalContext& ctx) {
    const std::string_view v = trim_sp_htab(value);
    if (v.empty() || v.size() > kMaxValueBytes)
        return std::nullopt;
    std::optional<std::int64_t> delay = read_delta(v);
    if (!delay) {
        std::optional<DateFields> fields = read_imf(v);
        if (!fields)
            fields = read_rfc850(v);
        if (!fields)
            fields = read_asctime(v);
        if (!fields)
            return std::nullopt;
        const auto date = resolve(*fields, ctx.now);
        if (!date)
            return std::nullopt;
        // The time to the date, to the second, rounded up: with `now` between two whole seconds
        // the date is that many whole seconds after the second `now` falls in, less a fraction.
        const std::int64_t away = *date - floor_seconds(ctx.now);
        delay = std::clamp<std::int64_t>(away, 0, kMaxRetryAfterSaturation.count());
    }
    const chr::seconds horizon = retry_horizon(ctx);
    const chr::seconds d{*delay};
    return RetryAfter{d, horizon, d > horizon};
}

std::optional<RetryAfter> read_throttle(ThrottleSource source, HeaderView headers,
                                        const EvalContext& ctx) {
    switch (source) {
    case ThrottleSource::RetryAfter: {
        std::optional<RetryAfter> best;
        for (const auto& [name, value] : headers) {
            if (!detail::ascii_iequals(name, "Retry-After"))
                continue;
            const auto r = parse_retry_after(value, ctx);
            if (r && (!best || r->delay > best->delay))
                best = r;
        }
        return best;
    }
    case ThrottleSource::kCount:
        break;
    }
    return std::nullopt;
}

} // namespace yuzu::server::outbound
