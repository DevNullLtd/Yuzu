#pragma once

/**
 * win_account_sid.hpp -- bounded lookup of the SIDs of account names.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * LookupAccountNameW can reach a domain controller and has no deadline. Bounding the wait needs a
 * detached worker, whose code must not live in a plugin the agent can unload (see
 * bounded_single_flight.hpp). The session bridge calls the exported function only.
 *
 * WHAT IT IS FOR
 * --------------
 * The Terminal Services session list names each signed-in user as DOMAIN\name and carries no SID
 * (win_wts_sessions.hpp). The bridge needs the SID to name the user in the helper pipe's access
 * list. The session bridge passes names the session list gave it. The `processes` plugin passes
 * the one name an operator gave its `user` filter, to compare process owners by SID: the answer
 * is only compared with the SIDs the listing read, and grants no access and names no account in a
 * row.
 *
 * One read is in flight process-wide. A second caller waits for a healthy read inside its own
 * deadline; after a deadline hit, callers are answered Abandoned until the blocked worker returns.
 * `entries` is meaningful only when status == Completed, and then has one entry per requested
 * name, in order. An entry answers for itself: sid is meaningful only when its win_error is 0.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// The SID_NAME_USE value a signed-in user's account has (static_asserted against the SDK in
/// win_account_sid.cpp).
inline constexpr std::uint32_t kSidTypeUser = 1;

/// One looked-up name. Text is UTF-8.
struct AccountSid {
    std::string account;           ///< the name as asked
    std::string sid;               ///< S-1-... string form; empty unless win_error == 0
    std::uint32_t sid_use = 0;     ///< the SID_NAME_USE value
    std::uint32_t win_error = 0;   ///< Win32 error of this name's lookup; 87 for a refused request
};

struct AccountSidsRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::vector<AccountSid> entries;
};

inline constexpr std::chrono::milliseconds kAccountSidDeadline{5000};
inline constexpr std::size_t kMaxAccountSidNames = 64;

/// The SID of each name, in ONE bounded call. More than kMaxAccountSidNames names, or a NUL in any
/// name, answers every entry with win_error = 87 (ERROR_INVALID_PARAMETER) and looks nothing up.
/// Non-Windows builds answer Completed with win_error = 120 (ERROR_CALL_NOT_IMPLEMENTED) per
/// entry. Out-of-line (agent-core only).
YUZU_EXPORT AccountSidsRead read_account_sids(const std::vector<std::string>& accounts,
                                              std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader. The reader must own everything
/// it touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT AccountSidsRead read_account_sids_for_test(
    std::chrono::milliseconds deadline, const std::function<AccountSidsRead()>& reader);

} // namespace yuzu::agent::win
