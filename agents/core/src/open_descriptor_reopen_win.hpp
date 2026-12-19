#pragma once

/**
 * open_descriptor_reopen_win.hpp -- the one call that reaches into another process for the hash of the file
 * behind a handle of it (open_descriptor_read_win.cpp, ADR-3008 D6, ADR-3012 D8). Internal to agent-core; it
 * runs on the bounded worker of hash_open_descriptor.
 *
 * The call takes the one duplicate of the handle on a probe thread, asks that thread what it names, and makes ONE
 * attribute-only reopen of it. The handle it returns is the agent's own file object: it asks no data right, so
 * it can neither read nor delay another holder of the file, and the duplicate is closed on the probe thread
 * before the answer is posted. The hash is then made on that handle alone.
 */

#ifdef _WIN32

#include "guard_win_handle.hpp"

#include <open_descriptors_hash.hpp>

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstdint>

namespace yuzu::agent::detail {

/// One handle owner, closed by the thread that holds it when it is destroyed.
using ReopenedHandle = ScopedWinHandle<&close_handle_>;

/// What the reopen answered: `file` is set exactly when `outcome` is `ok`. `win32` is the code of the call
/// that failed, 0 when none is named.
struct ReopenedFile {
    yuzu::shared::DescriptorHashOutcome outcome{yuzu::shared::DescriptorHashOutcome::failed};
    std::uint32_t win32{0};
    ReopenedHandle file;
};

/// The attribute handle on the file that handle `handle_value` of process `pid` names, when that process is
/// still the one created at `created` (the listing's start token). Every refusal is an outcome with no file:
/// a handle that is not open, a process that is gone or replaced, a file that is not a regular local one, an
/// object a stuck probe holds (`stalled`), no answer by `stop_at` (`timeout`).
[[nodiscard]] YUZU_EXPORT ReopenedFile reopen_descriptor_file(std::uint32_t pid, std::uint64_t created,
                                                              std::uint64_t handle_value,
                                                              std::chrono::steady_clock::time_point stop_at);

} // namespace yuzu::agent::detail

#endif // _WIN32
