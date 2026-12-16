#pragma once

/// #9402: a policy check on a Forensics-tier answer yields a verdict and nothing else.
///
/// The policy evaluator may read the stored answer of a check on an ungated Forensics-tier action
/// (`response_tier_filter.hpp`, `ResponseTierFilter::policy_verdict_read`) for one purpose, the
/// verdict. For such a row `policy_status.check_result` holds `kRestrictedCheckResult` and no byte
/// of the answer, and no log line, audit row or metric label carries any either.
///
/// Whether a row is restricted is decided from the plugin the SERVER recorded for the stored row
/// (`response_provenance.hpp`), never from the definition's plugin and never from the command id
/// the agent echoed. `~unverified` (a row with no server dispatch record) is a member of the
/// derived set (`forensics_plugin_set.hpp`), so it is restricted without a case of its own here.

#include <string_view>

#include "response_tier_filter.hpp"

namespace yuzu::server {

/// The one value `policy_status.check_result` holds for a restricted row, whatever the verdict.
inline constexpr std::string_view kRestrictedCheckResult = R"({"reason":"restricted_answer"})";

/// True when the stored row of `stored_plugin` is Forensics-tier. Fails closed: an unwired set and
/// an empty stored plugin are restricted.
[[nodiscard]] inline bool stored_row_is_restricted(const ForensicsPluginSet* set,
                                                   std::string_view stored_plugin) {
    return !set || stored_plugin.empty() || set->contains(stored_plugin);
}

} // namespace yuzu::server
