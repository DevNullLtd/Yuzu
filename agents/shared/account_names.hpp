#pragma once

/**
 * account_names.hpp -- the answer of an account-name lookup by id, the cause an OS answer without a
 * name is given, and the parsers of the two id texts a lookup takes: a decimal uid (Linux, macOS)
 * and an `S-1-...` SID (Windows). No OS call; the lookup itself is agent core's
 * `read_account_names`.
 */

#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <proc_perf.hpp> // parse_number

#include <yuzu/agent/passwd_lookup.hpp> // classify_getpwnam_rc

namespace yuzu::shared {

/// A name longer than this, in bytes, is not returned.
inline constexpr std::size_t kMaxAccountNameBytes = 256;

/// Why an id has no name.
enum class AccountNameCause {
    not_attempted, ///< the id was past the id cap, or the time budget was spent before it
    invalid_id,    ///< the text is not an id of this OS; no lookup was made
    not_found,     ///< the OS answered that no account has this id
    oversized,     ///< the name does not fit the lookup's buffers or kMaxAccountNameBytes
    lookup_failed  ///< the lookup failed; the entry's `os_error` is its code
};

constexpr std::string_view account_name_cause_token(AccountNameCause cause) {
    switch (cause) {
    case AccountNameCause::not_attempted:
        return "not_attempted";
    case AccountNameCause::invalid_id:
        return "invalid_id";
    case AccountNameCause::not_found:
        return "not_found";
    case AccountNameCause::oversized:
        return "oversized";
    case AccountNameCause::lookup_failed:
        return "lookup_failed";
    }
    return "lookup_failed";
}

/// The two `LookupAccountSidW` codes with a cause of their own, spelled here so that the
/// classifier runs on every host. The Windows lookup asserts them against the SDK.
inline constexpr unsigned long kWin32ErrorInsufficientBuffer = 122;
inline constexpr unsigned long kWin32ErrorNoneMapped = 1332;

/// Why a failed `LookupAccountSidW` gave no name, from its `GetLastError` code.
constexpr AccountNameCause account_name_cause_of_win32(unsigned long error) {
    if (error == kWin32ErrorNoneMapped)
        return AccountNameCause::not_found;
    if (error == kWin32ErrorInsufficientBuffer)
        return AccountNameCause::oversized;
    return AccountNameCause::lookup_failed;
}

/// Why a `getpwuid_r` call gave no name, from its return code and whether it answered an entry, or
/// nothing when it gave one. The return codes mean what they mean for `getpwnam_r`; ERANGE is an
/// entry that does not fit the buffer.
inline std::optional<AccountNameCause> account_name_cause_of_getpwuid(int rc, bool have_entry) {
    if (rc == ERANGE)
        return AccountNameCause::oversized;
    switch (yuzu::agent::classify_getpwnam_rc(rc, have_entry)) {
    case yuzu::agent::PasswdLookupStatus::kOk:
        return std::nullopt;
    case yuzu::agent::PasswdLookupStatus::kNotFound:
        return AccountNameCause::not_found;
    default:
        return AccountNameCause::lookup_failed;
    }
}

/// One id's answer. A default one was never looked up.
struct AccountName {
    std::expected<std::string, AccountNameCause> name{
        std::unexpected(AccountNameCause::not_attempted)};
    int os_error{0}; ///< with lookup_failed: errno, or the Win32 code
};

/// `names[i]` answers the i-th id asked for.
struct AccountNameList {
    std::vector<AccountName> names;
    bool cut_time_budget{false}; ///< the time budget was spent before every id was looked up
};

/// A uid from its text: decimal digits only, 0 to 2^32-1.
inline std::optional<std::uint32_t> parse_uid_text(std::string_view text) {
    return proc_perf::detail::parse_number<std::uint32_t>(text);
}

/// A SID from its `S-1-...` text, in the binary layout of MS-DTYP 2.4.2.2: the inverse of
/// `format_sid`. The authority is decimal below 2^32 and `0x` with 12 hex digits from there, and at
/// most 15 sub-authorities follow. Nothing when the text is anything else.
inline std::optional<std::vector<unsigned char>> parse_sid_text(std::string_view text) {
    if (!text.starts_with("S-1-"))
        return std::nullopt;
    text.remove_prefix(4);
    const auto number = [&text](auto& value, int base) {
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
        const auto digits = static_cast<std::size_t>(end - text.data());
        if (error != std::errc{} || digits == 0)
            return std::size_t{0};
        text.remove_prefix(digits);
        return digits;
    };
    std::uint64_t authority = 0;
    if (text.starts_with("0x")) {
        text.remove_prefix(2);
        if (number(authority, 16) != 12 || authority < (std::uint64_t{1} << 32))
            return std::nullopt;
    } else {
        std::uint32_t decimal = 0;
        if (number(decimal, 10) == 0)
            return std::nullopt;
        authority = decimal;
    }
    std::vector<unsigned char> sid{1, 0};
    for (int shift = 40; shift >= 0; shift -= 8)
        sid.push_back(static_cast<unsigned char>(authority >> shift));
    while (!text.empty()) {
        if (text.front() != '-' || sid[1] == 15)
            return std::nullopt;
        text.remove_prefix(1);
        std::uint32_t sub = 0;
        if (number(sub, 10) == 0)
            return std::nullopt;
        for (int shift = 0; shift < 32; shift += 8)
            sid.push_back(static_cast<unsigned char>(sub >> shift));
        ++sid[1];
    }
    return sid;
}

} // namespace yuzu::shared
