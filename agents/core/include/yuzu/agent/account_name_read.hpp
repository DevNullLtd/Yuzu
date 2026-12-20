#pragma once

/**
 * account_name_read.hpp -- the account names behind process owner ids, in one bounded call
 * (ADR-3008). A name lookup can reach a directory service and has no timeout of its own, so
 * agent-core runs the batch on its own slot; a plugin calls the function and gets copied names. The
 * answer types, the causes and the id spellings are in account_names.hpp.
 *
 * Reading the result: names are meaningful only when status == Completed, and are then one entry
 * per id, in the order given. When status is not Completed the list is empty. An id past
 * kMaxAccountNameIds is not_attempted, and so is every id from the point where three quarters of the
 * deadline had passed (cut_time_budget). None of these says that an account does not exist: only
 * not_found does.
 */

#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

#include <account_names.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

struct AccountNameRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::AccountNameList list;
};

/// The longest one call may take, the wait for the one slot included.
inline constexpr std::chrono::milliseconds kAccountNameDeadline{5000};

/// The most ids one call looks up.
inline constexpr std::size_t kMaxAccountNameIds = 1024;

/// `ids` are owner ids as a process row spells them: a decimal uid on Linux and macOS, an `S-1-...`
/// SID on Windows.
YUZU_EXPORT AccountNameRead read_account_names(const std::vector<std::string>& ids,
                                               std::chrono::milliseconds deadline);

} // namespace yuzu::agent
