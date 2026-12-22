#pragma once

/**
 * process_detail_read.hpp -- the detail of every process on this host in one bounded call
 * (ADR-3008). Agent-core runs the read on its own slot; a plugin calls the function and gets copied
 * rows. The row types, every decision that builds a row, what each field is read from and what the
 * io fields count on each OS are in process_detail.hpp.
 *
 * Reading the result: rows are meaningful only when status == Completed and list.listed. When status
 * is not Completed the list is empty and list_error is 0. When it is Completed and the OS
 * enumeration did not finish or held no process, listed is false, fault says why and there are NO
 * rows. truncated means the row cap (kMaxProcessDetailRows) was reached and the rows are only the
 * first of them. cut_time_budget means three quarters of the deadline passed: the rows are those
 * read before that. refused counts reads the OS refused. None of these is an empty success.
 *
 * `pid` names one process: only that pid is read (on Windows the whole snapshot is still walked
 * for it, so the row cap never hides it). A named pid that is gone is no row and `exited` is 1;
 * where /proc (Linux) may hide other accounts' processes, the same answer is one unidentified
 * `unreadable` row. Without it every process is read.
 */

#include <chrono>
#include <cstdint>
#include <optional>

#include <process_detail.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

struct ProcessDetailRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::ProcessDetailList list;
};

/// The longest a listing may take, the wait for the one slot included.
inline constexpr std::chrono::milliseconds kProcessDetailDeadline{10000};

YUZU_EXPORT ProcessDetailRead read_process_details(std::optional<std::uint32_t> pid,
                                                   std::chrono::milliseconds deadline);

} // namespace yuzu::agent
