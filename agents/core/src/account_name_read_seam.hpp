#pragma once

/**
 * account_name_read_seam.hpp -- the test seam of read_account_names. No plugin may name it. Same
 * driver, the same process-wide slot and the same batch rules as the production function; the
 * injected lookup replaces the OS call for one id and the injected clock replaces the time budget.
 * Both must own everything they touch: the worker can outlive the call.
 */

#include <chrono>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/account_name_read.hpp>

namespace yuzu::agent {

YUZU_EXPORT AccountNameRead read_account_names_for_test(
    const std::vector<std::string>& ids, std::chrono::milliseconds deadline,
    const std::function<yuzu::shared::AccountName(const std::string& id)>& lookup,
    const std::function<bool()>& out_of_time);

} // namespace yuzu::agent
