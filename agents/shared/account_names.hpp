#pragma once

/**
 * account_names.hpp -- the answer of an account-name lookup by id, and the parser of a decimal uid
 * text. No OS call.
 */

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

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
    std::uint32_t uid = 0;
    const char* const last = text.data() + text.size();
    const auto [end, error] = std::from_chars(text.data(), last, uid);
    if (text.empty() || error != std::errc{} || end != last)
        return std::nullopt;
    return uid;
}

} // namespace yuzu::shared
