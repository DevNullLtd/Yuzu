#pragma once

/**
 * open_descriptor_read.hpp -- what one process, or every process, has open, in one bounded call
 * (ADR-3008, ADR-3012). Agent-core runs the read on its own slot; a plugin calls the function and
 * gets copied rows. The row types, every decision that builds a row, the outcomes and the limits of
 * the snapshot are in open_descriptors.hpp and docs/adr/3012-open-descriptors-of-a-process.md.
 *
 * Windows lists File-object handles only: files, directories, pipes, sockets, devices and, where
 * the queries cannot separate them, `other`. A row's number is the handle value, its name the NT
 * object name (\Device\...) and its object_id the file index of a regular disk file (0 for every other
 * kind, and for a file whose index query did not answer). A socket's endpoints are not joined to its row:
 * those of the process are in ProcessDescriptors::pid_endpoints, and the row says `pid_only`,
 * `not_in_tables` or `unavailable`. `error` is a Win32 code. Each query on a duplicated handle
 * runs on a probe thread: a handle that does not answer inside its stall wait, matches a query
 * still stuck, is a duplicate a probe holds or finds no probe thread is a row of kind `other` with
 * an unreadable name, counted in `stalled`. A stuck probe keeps its zero-access duplicate until the OS answers. A listing of
 * the agent's own process shows the reader's own handles too: the NUL handle it holds to read the
 * File type from the same snapshot, and any duplicate a stuck probe holds.
 *
 * Reading the result: the list is meaningful only when status == Completed. When status is not
 * Completed the list is empty, with outcome `failed` and list_error 0. When it is Completed and the
 * list outcome is `failed`, the process enumeration did not finish or held no process (on Windows
 * also: the handle snapshot could not be read or is malformed), list_error is set and there are NO
 * entries. `cut_*` outcomes keep the entries read and count the processes
 * not reached (not_read). Each entry ends in one ProcessOutcome and holds rows only for `complete`
 * and the partial outcomes. None of these is an empty success.
 *
 * `pid` names one process; without it every process is read, up to kMaxProcessDetailRows. The
 * deadline is held to [0, kOpenDescriptorsDeadline] (clamp_open_descriptors_deadline) and covers
 * the wait for the one slot and the read: the worker takes no new process or
 * descriptor after three quarters of it (on Windows one stall wait earlier) and answers what it
 * has.
 *
 * A named pid that /proc (Linux) answers "no such file" for is `exited` only when the agent's own
 * mount table shows /proc without hidepid=2 or above; where /proc hides other accounts' processes,
 * or the mount table cannot be read, the pid is `unreadable` with its errno.
 */

#include <chrono>
#include <cstdint>
#include <optional>

#include <open_descriptors.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

struct OpenDescriptorRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::OpenDescriptorList list;
};

/// The longest a listing may take, the wait for the one slot included.
inline constexpr std::chrono::milliseconds kOpenDescriptorsDeadline{30000};

/// The deadline a call runs under: the caller's, held to [0, kOpenDescriptorsDeadline]. A zero or
/// negative one starts nothing and answers TimedOut.
[[nodiscard]] constexpr std::chrono::milliseconds clamp_open_descriptors_deadline(
    std::chrono::milliseconds deadline) noexcept {
    return deadline < std::chrono::milliseconds{0} ? std::chrono::milliseconds{0}
           : deadline > kOpenDescriptorsDeadline   ? kOpenDescriptorsDeadline
                                                   : deadline;
}

YUZU_EXPORT OpenDescriptorRead read_open_descriptors(std::optional<std::uint32_t> pid,
                                                     std::chrono::milliseconds deadline);

} // namespace yuzu::agent
