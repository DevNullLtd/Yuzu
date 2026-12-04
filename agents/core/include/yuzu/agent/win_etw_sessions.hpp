#pragma once

/**
 * win_etw_sessions.hpp -- bounded read of the Windows ETW trace sessions (QueryAllTracesW).
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * QueryAllTracesW is a kernel query with no timeout parameter. It asks about every session on the
 * host, including other software's, and the repo already records it as a call that can hang while
 * ETW is unhealthy (tests/unit/test_echo_registry_source.cpp, issue #7491). Bounding the wait
 * needs a detached worker, whose code must not live in a plugin the agent can unload (see
 * bounded_single_flight.hpp). Plugins call the exported functions only.
 *
 * One read is in flight process-wide. A second caller waits for a healthy read inside its own
 * deadline; after a deadline hit, callers are answered Abandoned until the blocked worker returns.
 * Every other field of the result is meaningful only when status == Completed.
 *
 * NAMES ARE OTHER SOFTWARE'S IDENTIFIERS. `EtwSession::name` is whatever any program on the host
 * called its session. This read never logs one and never copies a log-file name, provider GUID or
 * thread id. A caller must filter before anything leaves the endpoint: the only consumer,
 * system_hardening, emits a name only through its allowlist (trace::listed_name).
 *
 * WHO SEES EVERY SESSION. The query answers with the sessions the calling token may query, and
 * says nothing when it hides some. `caller_unrestricted` is true only for LocalSystem or an
 * enabled BUILTIN\Administrators SID, the identities measured as complete. Microsoft's documented
 * query class (Performance Log Users and the service principals) is deliberately not in that
 * rule: a virtual service account in Performance Log Users (with Event Log Readers and
 * Performance Monitor Users) read a strict subset, and an account in no group read none, return
 * code 0. LocalService and NetworkService are unmeasured and read as restricted. The counts are
 * in the system_hardening README, "Privileges and prerequisites".
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// One session as the kernel reported it. Names are other software's: see the banner above.
struct EtwSession {
    std::string name; ///< the logger name, UTF-8
    std::uint32_t logger_mode = 0;       ///< EVENT_TRACE_PROPERTIES::LogFileMode, raw
    std::uint32_t events_lost = 0;       ///< EventsLost
    std::uint32_t rt_buffers_lost = 0;   ///< RealTimeBuffersLost
    std::uint32_t buffers = 0;           ///< NumberOfBuffers
};

struct EtwSessionsRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0;     ///< QueryAllTracesW's return; 0 or 234 (ERROR_MORE_DATA) carry sessions
    std::uint32_t session_count = 0; ///< LoggerCount: the sessions the caller may query, which can exceed sessions.size()
    std::vector<EtwSession> sessions;
    std::uint32_t max_loggers_error = 0; ///< the limit query's return; 0 means the query succeeded; max_loggers 0 is still no limit
    std::uint32_t max_loggers = 0;       ///< the kernel's logger limit (TraceMaxLoggersQuery)
    bool caller_unrestricted = false;    ///< token is LocalSystem or an enabled Administrators member
};

/// The documented ceiling of EtwMaxLoggers; the entry count is min(kernel limit, this).
inline constexpr std::uint32_t kMaxEtwSessions = 256;

inline constexpr std::chrono::milliseconds kEtwSessionsDeadline{5000};

/// The host's trace sessions, in one bounded call. Non-Windows builds answer Completed with
/// win_error = 120 (ERROR_CALL_NOT_IMPLEMENTED). Out-of-line (agent-core only).
YUZU_EXPORT EtwSessionsRead read_etw_sessions(std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader. The reader must own everything
/// it touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT EtwSessionsRead read_etw_sessions_for_test(
    std::chrono::milliseconds deadline, const std::function<EtwSessionsRead()>& reader);

} // namespace yuzu::agent::win
