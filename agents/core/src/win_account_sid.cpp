// win_account_sid.cpp -- bounded account-name to SID lookup. See yuzu/agent/win_account_sid.hpp for
// why this lives in agent-core.

#include <yuzu/agent/win_account_sid.hpp>

#include "bounded_run.hpp"

#include <algorithm>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <memory>

#include "win_str.hpp" // yuzu::win::to_wide / from_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one read in flight.
SingleFlightSlot& g_account_sid_slot = bounded_run::new_slot();

constexpr std::uint32_t kErrorInvalidParameter = 87;

/// The answer for a request that is refused or cannot be served on this OS: every name, one error.
AccountSidsRead answer_all(const std::vector<std::string>& accounts, std::uint32_t win_error) {
    AccountSidsRead out;
    out.entries.reserve(accounts.size());
    for (const auto& account : accounts)
        out.entries.push_back({account, {}, 0, win_error});
    return out;
}

/// What the request must be, before any lookup.
bool request_is_valid(const std::vector<std::string>& accounts) {
    return accounts.size() <= kMaxAccountSidNames &&
           std::ranges::none_of(accounts, [](const std::string& a) {
               return std::ranges::any_of(a, [](char c) { return c == '\0'; });
           });
}

#ifdef _WIN32

// The header names this as a plain number: a value that disagrees with the SDK fails this build.
static_assert(kSidTypeUser == static_cast<std::uint32_t>(SidTypeUser));

/// RAII owner of the string ConvertSidToStringSidW allocates.
struct LocalFreeString {
    void operator()(wchar_t* p) const noexcept { ::LocalFree(p); }
};

AccountSid lookup_one(const std::string& account) {
    AccountSid out;
    out.account = account;
    const std::wstring wide = yuzu::win::to_wide(account);
    if (wide.empty()) { // an empty name, or one that is not valid UTF-8
        out.win_error = kErrorInvalidParameter;
        return out;
    }
    // Two calls: the first reports the sizes the second needs. Both buffers are owned here, on the
    // worker.
    DWORD sid_bytes = 0;
    DWORD domain_chars = 0;
    SID_NAME_USE use = SidTypeUnknown;
    ::LookupAccountNameW(nullptr, wide.c_str(), nullptr, &sid_bytes, nullptr, &domain_chars, &use);
    if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || sid_bytes == 0) {
        out.win_error = ::GetLastError();
        return out;
    }
    std::vector<BYTE> sid(sid_bytes);
    std::wstring domain(domain_chars, L'\0');
    if (!::LookupAccountNameW(nullptr, wide.c_str(), sid.data(), &sid_bytes, domain.data(),
                              &domain_chars, &use)) {
        out.win_error = ::GetLastError();
        return out;
    }
    wchar_t* text = nullptr;
    if (!::ConvertSidToStringSidW(sid.data(), &text)) {
        out.win_error = ::GetLastError();
        return out;
    }
    const std::unique_ptr<wchar_t, LocalFreeString> owned{text};
    out.sid = yuzu::win::from_wide(owned.get());
    out.sid_use = static_cast<std::uint32_t>(use);
    return out;
}

AccountSidsRead read_raw(const std::vector<std::string>& accounts) {
    AccountSidsRead out;
    out.entries.reserve(accounts.size());
    for (const auto& account : accounts)
        out.entries.push_back(lookup_one(account));
    return out;
}

#else

AccountSidsRead read_raw(const std::vector<std::string>& accounts) {
    return answer_all(accounts, 120); // ERROR_CALL_NOT_IMPLEMENTED: no account database here
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

AccountSidsRead read_account_sids(const std::vector<std::string>& accounts,
                                  std::chrono::milliseconds deadline) {
    if (!request_is_valid(accounts)) { // one entry per requested name, none looked up
        AccountSidsRead refused = answer_all(accounts, kErrorInvalidParameter);
        refused.status = BoundedStatus::Completed;
        return refused;
    }
    // The worker owns a copy of the names: it can outlive this call.
    return bounded_run::run_bounded_read<AccountSidsRead>(
        g_account_sid_slot, deadline, "account_sids", [owned = accounts] { return read_raw(owned); });
}

AccountSidsRead read_account_sids_for_test(std::chrono::milliseconds deadline,
                                           const std::function<AccountSidsRead()>& reader) {
    return bounded_run::run_bounded_read<AccountSidsRead>(g_account_sid_slot, deadline, "account_sids",
                                                     reader);
}

} // namespace yuzu::agent::win
