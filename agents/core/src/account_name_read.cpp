/**
 * account_name_read.cpp -- read_account_names() (account_name_read.hpp): the bounded shell, with its
 * own single-flight slot, around one OS lookup per id. The worker owns the ids it was given and
 * every buffer it looks into, and the caller receives copied names.
 */

#include <yuzu/agent/account_name_read.hpp>

#include "account_name_read_seam.hpp"
#include "win_bounded_run.hpp"

#include <algorithm>
#include <functional>
#include <utility>

#include <process_detail.hpp> // time_budget_spent

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <iterator>

#include "win_str.hpp" // yuzu::win::from_wide (agents/shared)
#else
#include <cerrno>

#include <pwd.h>
#include <sys/types.h>

#include <yuzu/agent/passwd_lookup.hpp> // classify_getpwnam_rc
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one batch of lookups in flight.
SingleFlightSlot& g_account_name_slot = win::detail::new_slot();

namespace sh = yuzu::shared;

using LookupFn = std::function<sh::AccountName(const std::string& id)>;

sh::AccountName without_name(sh::AccountNameCause cause, int os_error = 0) {
    return {std::unexpected(cause), os_error};
}

#if defined(_WIN32)

bool id_is_valid(const std::string& id) { return sh::parse_sid_text(id).has_value(); }

/// `DOMAIN\name` in UTF-8, or the name alone where the OS answers no domain.
sh::AccountName look_up(const std::string& id) {
    auto sid = sh::parse_sid_text(id);
    if (!sid)
        return without_name(sh::AccountNameCause::invalid_id);
    // A part that does not fit these is longer than the whole answer may be.
    wchar_t name[sh::kMaxAccountNameBytes + 1]{};
    wchar_t domain[sh::kMaxAccountNameBytes + 1]{};
    DWORD name_length = static_cast<DWORD>(std::size(name));
    DWORD domain_length = static_cast<DWORD>(std::size(domain));
    SID_NAME_USE use{};
    if (!::LookupAccountSidW(nullptr, sid->data(), name, &name_length, domain, &domain_length,
                             &use)) {
        const DWORD error = ::GetLastError();
        if (error == ERROR_NONE_MAPPED)
            return without_name(sh::AccountNameCause::not_found);
        if (error == ERROR_INSUFFICIENT_BUFFER)
            return without_name(sh::AccountNameCause::oversized);
        return without_name(sh::AccountNameCause::lookup_failed, static_cast<int>(error));
    }
    // After a success the lengths exclude the terminator.
    if (name_length >= std::size(name) || domain_length >= std::size(domain))
        return without_name(sh::AccountNameCause::oversized);
    std::wstring qualified(domain, domain_length);
    if (!qualified.empty())
        qualified += L'\\';
    qualified.append(name, name_length);
    return {yuzu::win::from_wide(qualified.data(), static_cast<int>(qualified.size())), 0};
}

#else

bool id_is_valid(const std::string& id) { return sh::parse_uid_text(id).has_value(); }

/// The most memory one passwd entry may ask for.
constexpr std::size_t kMaxPasswdBufferBytes = 64 * 1024;

sh::AccountName look_up(const std::string& id) {
    const auto uid = static_cast<uid_t>(sh::parse_uid_text(id).value_or(0));
    std::vector<char> buffer(1024);
    for (;;) {
        passwd entry{};
        passwd* found = nullptr;
        const int rc = ::getpwuid_r(uid, &entry, buffer.data(), buffer.size(), &found);
        if (rc == ERANGE && buffer.size() < kMaxPasswdBufferBytes) {
            buffer.resize(buffer.size() * 4);
            continue;
        }
        if (rc == ERANGE)
            return without_name(sh::AccountNameCause::oversized);
        switch (classify_getpwnam_rc(rc, found != nullptr)) {
        case PasswdLookupStatus::kOk:
            return {std::string(found->pw_name), 0};
        case PasswdLookupStatus::kNotFound:
            return without_name(sh::AccountNameCause::not_found);
        default:
            return without_name(sh::AccountNameCause::lookup_failed, rc);
        }
    }
}

#endif

/// The batch: one entry per id, in order. A lookup that throws fails its own id only.
sh::AccountNameList look_up_all(const std::vector<std::string>& ids, const LookupFn& lookup,
                                const std::function<bool()>& out_of_time) {
    sh::AccountNameList out;
    out.names.resize(ids.size()); // every entry starts not_attempted
    const std::size_t asked = std::min(ids.size(), kMaxAccountNameIds);
    for (std::size_t i = 0; i < asked; ++i) {
        if (out_of_time()) {
            out.cut_time_budget = true;
            break;
        }
        sh::AccountName& answer = out.names[i];
        if (!id_is_valid(ids[i])) {
            answer = without_name(sh::AccountNameCause::invalid_id);
            continue;
        }
        try {
            answer = lookup(ids[i]);
        } catch (...) {
            answer = without_name(sh::AccountNameCause::lookup_failed);
        }
        if (answer.name && answer.name->size() > sh::kMaxAccountNameBytes)
            answer = without_name(sh::AccountNameCause::oversized);
    }
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text.
AccountNameRead run(std::vector<std::string> ids, std::chrono::milliseconds deadline, LookupFn lookup,
                    std::function<bool()> out_of_time) {
    return win::detail::run_bounded_read<AccountNameRead>(
        g_account_name_slot, deadline, "account_names",
        [owned_ids = std::move(ids), owned_lookup = std::move(lookup),
         owned_clock = std::move(out_of_time)] {
            AccountNameRead out;
            out.list = look_up_all(owned_ids, owned_lookup, owned_clock);
            return out;
        });
}

} // namespace

AccountNameRead read_account_names(const std::vector<std::string>& ids,
                                   std::chrono::milliseconds deadline) {
    // Read on the calling thread, so the wait for the slot counts against the budget as it does
    // against the deadline. The worker captures both values: it can outlive this frame.
    const auto started = std::chrono::steady_clock::now();
    auto owned = win::detail::contained_setup([&ids] { return ids; });
    if (!owned)
        return {}; // Rejected
    return run(std::move(*owned), deadline, look_up, [started, deadline] {
        return sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
    });
}

AccountNameRead
read_account_names_for_test(const std::vector<std::string>& ids, std::chrono::milliseconds deadline,
                            const std::function<sh::AccountName(const std::string& id)>& lookup,
                            const std::function<bool()>& out_of_time) {
    return run(ids, deadline, lookup, out_of_time);
}

} // namespace yuzu::agent
