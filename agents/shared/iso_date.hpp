// iso_date.hpp -- the `install_date` text form of the daily-sync inventory row, `YYYY-MM-DD`: the
// producers' converters and the agent's normal-form check (v3_normal_form). The server applies the
// same grammar with is_lifecycle_date (server/core/src/software_lifecycle_rules.hpp), so the two
// must accept exactly the same strings.
// Pure and header-only: no OS call, no locale, no time zone.
#pragma once

#include <charconv>
#include <chrono>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>
#include <system_error>

#include <protection_row_schema.hpp> // protection_date_ok, the strict YYYY-MM-DD validator

namespace yuzu::shared {

/// True for a real calendar date written `YYYY-MM-DD`, year 1970 to 2999, and nothing else.
[[nodiscard]] inline bool is_iso_date(std::string_view v) noexcept {
    return protection_date_ok(v) && v[0] <= '2'; // four digits, >= 1970: the year is <= 2999
}

/// The UTC calendar date of a UNIX time; empty below 0 or past year 2999.
[[nodiscard]] inline std::string iso_date_from_epoch_utc(std::int64_t t) {
    using namespace std::chrono;
    constexpr std::int64_t kYear3000 = 32503680000; // 3000-01-01T00:00:00Z
    if (t < 0 || t >= kYear3000)
        return {};
    const year_month_day ymd{floor<days>(sys_seconds{seconds{t}})};
    return std::format("{:04}-{:02}-{:02}", static_cast<int>(ymd.year()),
                       static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()));
}

/// iso_date_from_epoch_utc for a UNIX time written as digits; empty when `v` is not one whole number.
[[nodiscard]] inline std::string iso_date_from_epoch_digits(std::string_view v) {
    std::int64_t t = 0;
    const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), t);
    if (ec != std::errc{} || end != v.data() + v.size())
        return {};
    return iso_date_from_epoch_utc(t);
}

/// `YYYYMMDD` (exactly eight digits forming a real date) as `YYYY-MM-DD`; empty otherwise.
[[nodiscard]] inline std::string iso_date_from_yyyymmdd(std::string_view v) {
    if (v.size() != 8)
        return {};
    std::string out{v.substr(0, 4)};
    out += '-';
    out += v.substr(4, 2);
    out += '-';
    out += v.substr(6, 2);
    return is_iso_date(out) ? out : std::string{};
}

} // namespace yuzu::shared
