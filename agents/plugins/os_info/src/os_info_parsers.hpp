#pragma once

/**
 * os_info_parsers.hpp -- the os_info plugin's decisions, as pure functions.
 *
 * Header-only and free of any OS header (the network_config_parsers.hpp pattern), so every
 * decision is unit-tested on every host; os_info_plugin.cpp keeps only the OS calls.
 * win_registry_read.hpp is included for its result TYPES only.
 *
 * REGISTRY VALUES HAVE THREE STATES. The bounded reader reports a value it could not read on that
 * value's own win_error while the root result stays clean (win_registry_walk.hpp), so code that
 * checks only RegRead.win_error reads a refused value as an absent one. parse_current_version
 * is the one place that decides: `value`, `absent` (not present, ERROR_FILE_NOT_FOUND) or `failed`
 * (everything else, with its code). The four fact actions answer a failed field `-` with a
 * constrained status and never treat it as absent; os_name and os_build keep their fallback literal
 * for a failed field and carry the same constrained status.
 */

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <yuzu/agent/win_registry_read.hpp>
#include <yuzu/string_utils.hpp>

#include <protection_row_schema.hpp> // protection_date_ok: the strict YYYY-MM-DD check

namespace yuzu::os_info {

inline constexpr std::uint32_t kRegSz = 1;    // REG_SZ
inline constexpr std::uint32_t kRegDword = 4; // REG_DWORD
inline constexpr std::uint32_t kErrFileNotFound = 2;
inline constexpr std::uint32_t kErrInvalidData = 13;

// ---- registry fields ---------------------------------------------------------------------------

struct RegField {
    enum class State { value, absent, failed };
    State state = State::failed;
    std::uint32_t win_error = kErrInvalidData; ///< the code of a failed field
    bool wrong_type = false;                   ///< failed because the value had another type
    std::string text;                          ///< a REG_SZ value
    std::uint64_t number = 0;                  ///< a REG_DWORD value
};

struct WinCurrentVersion {
    RegField product_name, build_number, ubr, display_version, release_id, install_date;
};

namespace detail {

inline RegField make_field(const agent::win::RegRead& read, std::string_view name,
                           std::uint32_t expected_type) {
    RegField f;
    if (read.win_error != 0) { // the whole read failed: every field carries its code
        f.win_error = read.win_error;
        return f;
    }
    if (read.keys.empty())
        return f;
    for (const auto& v : read.keys.front().values) {
        if (v.name != name)
            continue;
        if (v.present && v.win_error == 0) {
            if (v.type != expected_type) {
                f.wrong_type = true;
                return f;
            }
            f.state = RegField::State::value;
            f.text = v.text;
            f.number = v.number;
        } else if (!v.present && v.win_error == kErrFileNotFound) {
            f.state = RegField::State::absent;
        } else if (v.win_error != 0) {
            f.win_error = v.win_error;
        }
        return f;
    }
    return f; // no entry for the name: failed
}

} // namespace detail

/// Reads the CurrentVersion request's result into the six fields the plugin uses.
[[nodiscard]] inline WinCurrentVersion parse_current_version(const agent::win::RegRead& read) {
    return {detail::make_field(read, "ProductName", kRegSz),
            detail::make_field(read, "CurrentBuildNumber", kRegSz),
            detail::make_field(read, "UBR", kRegDword),
            detail::make_field(read, "DisplayVersion", kRegSz),
            detail::make_field(read, "ReleaseId", kRegSz),
            detail::make_field(read, "InstallDate", kRegDword)};
}

/// The TimeZoneKeyName request's one field.
[[nodiscard]] inline RegField parse_time_zone_key_name(const agent::win::RegRead& read) {
    return detail::make_field(read, "TimeZoneKeyName", kRegSz);
}

// ---- os_name and os_build ------------------------------------------------------------------------

/// ProductName with the Windows 11 correction (ProductName still says "Windows 10" on build 22000
/// and later). An absent or failed ProductName reads `Windows`.
[[nodiscard]] inline std::string windows_os_name(const WinCurrentVersion& v) {
    std::string name =
        v.product_name.state == RegField::State::value ? v.product_name.text : std::string{};
    if (name.empty())
        return "Windows";
    if (v.build_number.state == RegField::State::value) {
        int build = 0;
        const auto& b = v.build_number.text;
        std::from_chars(b.data(), b.data() + b.size(), build);
        if (build >= 22000) {
            if (const auto pos = name.find("Windows 10"); pos != std::string::npos)
                name.replace(pos, 10, "Windows 11");
        }
    }
    return name;
}

/// `<build>.<ubr>`, or `unknown` when the build number is absent or failed. A missing UBR reads 0.
[[nodiscard]] inline std::string windows_os_build(const WinCurrentVersion& v) {
    if (v.build_number.state != RegField::State::value || v.build_number.text.empty())
        return "unknown";
    const auto ubr = v.ubr.state == RegField::State::value ? v.ubr.number : 0;
    return v.build_number.text + "." + std::to_string(ubr);
}

// ---- fact rows ---------------------------------------------------------------------------------

/// One fact: a value (empty = none), and a cause when the answer is constrained (empty = OK/FULL).
struct Fact {
    std::string value;
    std::string cause;
};

namespace detail {
/// The row key a fact answers under: the two time facts carry an `_epoch` suffix, every other fact
/// answers under its own name.
inline std::string_view fact_row_key(std::string_view fact) {
    if (fact == "last_boot")
        return "last_boot_epoch";
    if (fact == "install_date")
        return "install_date_epoch";
    return fact;
}
} // namespace detail

/// `<row key>|<value>` for a fact, `-` for no value; the value cannot add a column or a row.
/// `fact` is the name `fact_token` takes, so a row and its status token cannot name different facts.
[[nodiscard]] inline std::string fact_row(std::string_view fact, std::string_view value) {
    std::string row(detail::fact_row_key(fact));
    row += '|';
    const std::string safe = yuzu::util::safe_output_field(yuzu::util::sanitize_utf8(std::string{value}));
    row += safe.empty() ? std::string("-") : safe;
    return row;
}

/// `<os>:os_info:<fact>:<cause>`.
[[nodiscard]] inline std::string fact_token(std::string_view os, std::string_view fact,
                                            std::string_view cause) {
    std::string t(os);
    t += ":os_info:";
    t += fact;
    t += ':';
    t += cause;
    return t;
}

namespace detail {
inline std::string field_cause(const RegField& f) {
    return f.wrong_type ? "bad_value" : "win32_" + std::to_string(f.win_error);
}
} // namespace detail

namespace detail {
/// The cause of the first failed field. An absent field is not a failure.
inline std::string first_failed_cause(std::initializer_list<const RegField*> fields) {
    for (const RegField* f : fields) {
        if (f->state == RegField::State::failed)
            return field_cause(*f);
    }
    return {};
}
} // namespace detail

/// Why an os_name answer is constrained: ProductName or CurrentBuildNumber failed (refused, capped
/// or of the wrong type). The row still carries the fallback literal; empty when nothing failed.
[[nodiscard]] inline std::string windows_os_name_cause(const WinCurrentVersion& v) {
    return detail::first_failed_cause({&v.product_name, &v.build_number});
}

/// Why an os_build answer is constrained: CurrentBuildNumber or UBR failed. Empty when nothing failed.
[[nodiscard]] inline std::string windows_os_build_cause(const WinCurrentVersion& v) {
    return detail::first_failed_cause({&v.build_number, &v.ubr});
}

/// A string field as a fact: a value, `absent_cause` when not present, its code when failed.
[[nodiscard]] inline Fact string_field_fact(const RegField& f, std::string_view absent_cause) {
    if (f.state == RegField::State::value && !f.text.empty())
        return {f.text, {}};
    if (f.state == RegField::State::failed)
        return {{}, detail::field_cause(f)};
    return {{}, std::string(absent_cause)};
}

/// InstallDate (unix seconds) as a fact.
[[nodiscard]] inline Fact windows_install_date(const WinCurrentVersion& v) {
    const auto& f = v.install_date;
    if (f.state == RegField::State::value)
        return {std::to_string(f.number), {}};
    return {{}, f.state == RegField::State::failed ? detail::field_cause(f) : "value_absent"};
}

/// DisplayVersion, else ReleaseId. A failed DisplayVersion never falls through to ReleaseId; an OS
/// with neither answers no value with no cause.
[[nodiscard]] inline Fact windows_display_version(const WinCurrentVersion& v) {
    const auto& d = v.display_version;
    if (d.state == RegField::State::failed)
        return {{}, detail::field_cause(d)};
    if (d.state == RegField::State::value && !d.text.empty())
        return {d.text, {}};
    const auto& r = v.release_id;
    if (r.state == RegField::State::failed)
        return {{}, detail::field_cause(r)};
    if (r.state == RegField::State::value && !r.text.empty())
        return {r.text, {}};
    return {};
}

// ---- os-release --------------------------------------------------------------------------------

/// os-release(5): the file is /etc/os-release, and /usr/lib/os-release when that one is missing.
/// `read_at(path)` returns the read result and `is_missing(result)` says the file is not there; any
/// other failure is the answer, and the second file is not read.
template <typename ReadAt, typename IsMissing>
[[nodiscard]] auto read_os_release_file(ReadAt&& read_at, IsMissing&& is_missing) {
    auto result = read_at("/etc/os-release");
    if (is_missing(result))
        return read_at("/usr/lib/os-release");
    return result;
}

/// The value of `field` in /etc/os-release text, with a trailing CR and one matching pair of
/// surrounding single or double quotes removed. Empty when the field is absent.
[[nodiscard]] inline std::string os_release_field(std::string_view content, std::string_view field) {
    std::string prefix(field);
    prefix += '=';
    while (!content.empty()) {
        const auto line = content.substr(0, content.find('\n'));
        content.remove_prefix(std::min(content.size(), line.size() + 1));
        if (!line.starts_with(prefix))
            continue;
        auto val = line.substr(prefix.size());
        if (!val.empty() && val.back() == '\r')
            val.remove_suffix(1);
        if (val.size() >= 2 && (val.front() == '"' || val.front() == '\'') && val.back() == val.front())
            val = val.substr(1, val.size() - 2);
        return std::string(val);
    }
    return {};
}

/// What os-release declares about the end of support of this OS.
struct SupportEndFacts {
    std::string os_id;      ///< ID, empty when absent
    std::string version_id; ///< VERSION_ID, empty when absent
    Fact support_end;       ///< SUPPORT_END as YYYY-MM-DD; `bad_value` for any other text
};

/// An OS that declares no SUPPORT_END answers no value and no cause.
[[nodiscard]] inline SupportEndFacts support_end_facts(std::string_view content) {
    SupportEndFacts f{os_release_field(content, "ID"), os_release_field(content, "VERSION_ID"), {}};
    auto date = os_release_field(content, "SUPPORT_END");
    if (yuzu::shared::protection_date_ok(date))
        f.support_end.value = std::move(date);
    else if (!date.empty())
        f.support_end.cause = "bad_value";
    return f;
}

/// The three rows the `support_end` action writes. The `os_support` sync source reads them by key.
[[nodiscard]] inline std::array<std::string, 3> support_end_rows(const SupportEndFacts& f) {
    return {fact_row("os_id", f.os_id), fact_row("os_version_id", f.version_id),
            fact_row("support_end", f.support_end.value)};
}

// ---- time zone ---------------------------------------------------------------------------------

/// The zone name of an /etc/localtime link target: the text after the last `/zoneinfo/`. A
/// posix/ or right/ prefix is kept as written. Empty when there is no marker or no name.
[[nodiscard]] inline std::string zone_from_localtime_target(std::string_view target) {
    constexpr std::string_view kMarker = "/zoneinfo/";
    const auto at = target.rfind(kMarker);
    if (at == std::string_view::npos)
        return {};
    const auto name = target.substr(at + kMarker.size());
    if (name.find('\0') != std::string_view::npos)
        return {};
    return std::string(name);
}

/// The first line of /etc/timezone, trimmed. Empty when blank, holding more than one word or a NUL.
[[nodiscard]] inline std::string zone_from_etc_timezone(std::string_view content) {
    const auto line = content.substr(0, content.find('\n'));
    constexpr std::string_view kWs = " \t\r";
    const auto first = line.find_first_not_of(kWs);
    if (first == std::string_view::npos)
        return {};
    const auto trimmed = line.substr(first, line.find_last_not_of(kWs) - first + 1);
    if (trimmed.find_first_of(std::string_view(" \t\0", 3)) != std::string_view::npos)
        return {};
    return std::string(trimmed);
}

/// A zone name as a fact: the name, or `no_zone_name` when the source held none.
[[nodiscard]] inline Fact zone_fact(std::string zone) {
    if (zone.empty())
        return {{}, "no_zone_name"};
    return {std::move(zone), {}};
}

// ---- last boot ---------------------------------------------------------------------------------

/// The `btime` line of /proc/stat (unix seconds). Nullopt when missing, negative or not a number.
[[nodiscard]] inline std::optional<std::int64_t> parse_proc_stat_btime(std::string_view stat) {
    constexpr std::string_view kKey = "btime ";
    std::size_t at = 0;
    if (!stat.starts_with(kKey)) {
        at = stat.find("\nbtime ");
        if (at == std::string_view::npos)
            return std::nullopt;
        at += 1;
    }
    at += kKey.size();
    std::int64_t v = 0;
    const auto [end, ec] = std::from_chars(stat.data() + at, stat.data() + stat.size(), v);
    if (ec != std::errc{} || end == stat.data() + at || v < 0)
        return std::nullopt;
    return v;
}

/// A Windows FILETIME (100 ns ticks since 1601) as unix seconds. Nullopt before 1970.
[[nodiscard]] inline std::optional<std::int64_t> filetime_to_unix_seconds(std::int64_t filetime) {
    constexpr std::int64_t kUnixEpoch = 116444736000000000LL;
    if (filetime < kUnixEpoch)
        return std::nullopt;
    return (filetime - kUnixEpoch) / 10000000;
}

/// The boot time, in unix seconds, from the 48 bytes NtQuerySystemInformation returns for
/// SystemTimeOfDayInformation. Layout (little-endian): BootTime at 0, CurrentTime at 8,
/// TimeZoneBias at 16, TimeZoneId at 24, Reserved at 28, BootTimeBias at 32, SleepTimeBias at 40.
/// The boot time is BootTime less SleepTimeBias, so time spent suspended or hibernated is excluded
/// and the value is stable across a wake. Nullopt for a short buffer or a time before 1970.
[[nodiscard]] inline std::optional<std::int64_t> boot_time_from_timeofday(const unsigned char* info,
                                                                        std::size_t len) {
    constexpr std::size_t kBootTime = 0, kSleepTimeBias = 40, kSize = 48;
    if (info == nullptr || len < kSize)
        return std::nullopt;
    std::int64_t boot_time = 0, sleep_time_bias = 0;
    std::memcpy(&boot_time, info + kBootTime, sizeof(boot_time));
    std::memcpy(&sleep_time_bias, info + kSleepTimeBias, sizeof(sleep_time_bias));
    return filetime_to_unix_seconds(boot_time - sleep_time_bias);
}

} // namespace yuzu::os_info
