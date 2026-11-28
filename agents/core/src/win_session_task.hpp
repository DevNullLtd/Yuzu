#pragma once

/**
 * win_session_task.hpp -- bounded Task Scheduler calls for the session helper: start the
 * installer-registered task in one user's session, and register and remove that task.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * Task Scheduler is a COM server that can stall and has no deadline of the caller's. Bounding the
 * wait needs a detached worker, whose code must not live in a plugin the agent can unload (see
 * bounded_single_flight.hpp). The worker owns its COM apartment and every interface pointer.
 *
 * WHY THIS HEADER IS INTERNAL
 * ---------------------------
 * It is in src/, not in the public include directory: no plugin can include it, so no plugin can
 * start a task or register one. A plugin asks the bridge, which asks these.
 *
 * Every call is one bounded read on the shared driver. Run has its own slot; registration and
 * removal share another. A second caller waits for a healthy call inside its own deadline; after a
 * deadline hit, callers are answered Abandoned until the blocked worker returns. `hresult` is
 * meaningful only when status == Completed. A request refused before any call, and a non-Windows
 * build, answer Completed with E_INVALIDARG and E_NOTIMPL.
 */

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace yuzu::agent::win {

/// The one task the installer registers and the daemon starts.
inline constexpr std::string_view kSessionTaskName = "YuzuSessionHelper";

inline constexpr std::chrono::milliseconds kSessionTaskRunDeadline{10000};
inline constexpr std::chrono::milliseconds kSessionTaskRegisterDeadline{30000};

inline constexpr std::int32_t kHresultNotImpl = static_cast<std::int32_t>(0x80004001u);
inline constexpr std::int32_t kHresultInvalidArg = static_cast<std::int32_t>(0x80070057u);
inline constexpr std::int32_t kHresultFileNotFound = static_cast<std::int32_t>(0x80070002u);

struct SessionTaskResult {
    BoundedStatus status = BoundedStatus::Rejected;
    std::int32_t hresult = 0; ///< the HRESULT of the failing step, or S_OK
};

/// Run the helper task in `session_id`, with `pipe_suffix` and `idle_seconds` as its two arguments.
/// A suffix that is not 32 lower-case hex characters, or an idle time of 0, is refused (E_INVALIDARG)
/// before any call. Out-of-line (agent-core only).
YUZU_EXPORT SessionTaskResult run_session_task(std::uint32_t session_id,
                                               const std::string& pipe_suffix,
                                               std::uint32_t idle_seconds,
                                               std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected runner. The runner must own everything it
/// touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT SessionTaskResult run_session_task_for_test(
    std::chrono::milliseconds deadline, const std::function<SessionTaskResult()>& runner);

/// Test seam: the REAL runner on the same driver and slot, with a caller-chosen task name, so a
/// unit test never starts the production task (an installed host has it). Same validation as
/// run_session_task.
YUZU_EXPORT SessionTaskResult run_named_session_task_for_test(const std::string& task_name,
                                                              std::uint32_t session_id,
                                                              const std::string& pipe_suffix,
                                                              std::uint32_t idle_seconds,
                                                              std::chrono::milliseconds deadline);

/// Register (or replace) the helper task: principal group Users with a group logon at the least
/// privilege level, no triggers, started on demand only, hidden, parallel instances, no time limit,
/// the action `"<helper path>" $(Arg0) $(Arg1)`, and `task_sddl` as its security descriptor. An empty
/// or unquotable helper path, or a descriptor that is not the text session_bridge_win_rules.hpp's
/// task_sddl() makes, is refused (E_INVALIDARG) before any call.
YUZU_EXPORT SessionTaskResult register_session_task(const std::string& helper_exe_utf8,
                                                    const std::string& task_sddl,
                                                    std::chrono::milliseconds deadline);

/// Remove the helper task. A task that is not registered is already removed: S_OK.
YUZU_EXPORT SessionTaskResult unregister_session_task(std::chrono::milliseconds deadline);

} // namespace yuzu::agent::win
