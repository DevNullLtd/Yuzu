/**
 * processes_open_files_answer.hpp -- what the processes plugin's `open_files` action decides from
 * what its two bounded reads returned: the descriptor listing and the hash of a file behind one
 * descriptor. Pure: no OS call and no clock, unit-tested on every OS.
 *
 * One action budget covers the listing, the Windows volume-names read and every hash. A hash has no
 * deadline of the plugin's own: it asks for the largest file the time left covers by agent-core's
 * rule (descriptor_hash_bytes_within) and passes the deadline that rule gives that limit
 * (descriptor_hash_deadline), so every call keeps the margin the core's constants carry (ADR-3008
 * D6). With no more than the base deadline left no hash starts.
 */
#pragma once

#include <chrono>
#include <string>

#include <helper_budget.hpp> // HelperBudget, hash_unavailable
#include <open_descriptors_hash.hpp>

#include <yuzu/agent/open_descriptor_hash.hpp>

namespace yuzu::processes {

/// The `sha256` cell of one file row, and whether the time left rather than the file decided it.
struct DescriptorHash {
    std::string field;       ///< the digest, or `hash_unavailable:<cause>`
    bool budget_cut{false};  ///< skipped for want of helper or time, or over the limit the time left set
};

/// Hashes one descriptor inside the helper budget and the core's deadline rule. `call(max_bytes,
/// deadline)` makes the bounded call and answers its DescriptorHashRead; `remaining` is the action
/// time left. With the helper cap spent, or no more than the base deadline left, nothing is called
/// and the row reads `hash_unavailable:skipped`. A call that did not complete is counted against
/// the cap. A file over a limit below the byte ceiling is `too_large` through the time left, not
/// through the file's own size, and is a budget cut.
template <typename Call>
[[nodiscard]] DescriptorHash hash_descriptor_within(yuzu::shared::HelperBudget& budget,
                                                    std::chrono::milliseconds remaining,
                                                    const Call& call) {
    const std::uint64_t limit = yuzu::agent::descriptor_hash_bytes_within(remaining);
    if (limit == 0 || !budget.may_start())
        return {yuzu::shared::kHashUnavailableSkipped, true};
    const yuzu::agent::DescriptorHashRead read =
        call(limit, yuzu::agent::descriptor_hash_deadline(limit));
    const bool completed = read.status == yuzu::agent::BoundedStatus::Completed;
    budget.note(completed ? yuzu::shared::BoundedCallStatus::Completed
                          : yuzu::shared::BoundedCallStatus::TimedOut);
    DescriptorHash out;
    out.field = yuzu::agent::descriptor_hash_field(read);
    out.budget_cut = completed && read.outcome == yuzu::shared::DescriptorHashOutcome::too_large &&
                     limit < yuzu::agent::kDescriptorHashByteCeiling;
    return out;
}

} // namespace yuzu::processes
