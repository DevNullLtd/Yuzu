#pragma once

/**
 * process_detail_read.hpp -- the detail of every process on this host in one bounded call
 * (ADR-3008). Agent-core runs the read on its own slot; a plugin calls the function and gets copied
 * rows. The row types, and every decision that builds a row, are process_detail.hpp.
 *
 * What each field is read from:
 *   Linux   /proc/<pid>/stat, status, io and the names under fd/. arch, integrity_rid and elevated
 *           are unsupported.
 *   Windows one SystemProcessInformation snapshot; integrity, elevation and arch need a limited
 *           handle and are attached only when its creation time equals the snapshot's. state,
 *           controlling_tty and the uids are unsupported. integrity_rid is the token integrity level.
 *   macOS   libproc: rusage and the task and BSD info; the handle count is the number of open
 *           descriptors, counted from the descriptor list and never taken from the table's allocated
 *           size. session_id, integrity_rid and elevated are unsupported. A caller that is not root
 *           is refused for other accounts' processes; a zombie is counted in `exited`.
 *
 * io_read_bytes and io_write_bytes measure different things per OS: Linux block I/O, macOS disk
 * I/O, Windows every transfer.
 *
 * Reading the result: rows are meaningful only when status == Completed and list.listed. A listing
 * that did not finish has listed == false, list_error set and NO rows. truncated means the row cap
 * (kMaxProcessDetailRows) was reached and the rows are only the first of them. refused counts reads
 * the OS refused. None of these is an empty success.
 */

#include <chrono>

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

YUZU_EXPORT ProcessDetailRead read_process_details(std::chrono::milliseconds deadline);

} // namespace yuzu::agent
