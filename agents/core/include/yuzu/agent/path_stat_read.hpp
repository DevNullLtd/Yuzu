#pragma once

/**
 * path_stat_read.hpp -- bounded, abandonable stat() of one path.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * stat() has no deadline of its own, and on a third-party install path (which can sit on a hung
 * mount) it need not return. Bounding the WAIT needs a detached thread, and a detached thread whose
 * code lives in a plugin shared object is killed by dlclose() of that plugin, so the bounded body
 * lives here, in agent-core (ADR-3008 D1). Of ADR-3008's headers this one includes only
 * bounded_status.hpp.
 *
 * ONE CALL, ONE THREAD, ONE IN FLIGHT
 * -----------------------------------
 * A process-wide slot admits one stat at a time; a call that finds one in flight waits behind it
 * inside its own deadline (ADR-3008 D2). A stat that never returns keeps its worker, and every
 * later call answers Abandoned until it does. The worker owns a COPY of the path.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// A stat answers in microseconds on a healthy host; this only bounds a call that never returns.
/// ADR-3008 D6 records the measurement.
inline constexpr std::chrono::milliseconds kPathStatDeadline{2000};

struct PathStat {
    BoundedStatus status = BoundedStatus::Rejected;
    /// 0 when stat() succeeded, else its errno. Meaningful only for a Completed call.
    int err = 0;
    /// Modification time in epoch seconds, set when stat() succeeded.
    std::int64_t mtime = 0;
};

/// Stats `path`, following links, in ONE bounded call. On Windows a completed call answers ENOSYS.
/// Out-of-line (agent-core only). No default arguments (see keychain_read.hpp).
YUZU_EXPORT PathStat read_path_stat(const std::string& path, std::chrono::milliseconds deadline);

/// Test seam: same driver and a slot of its own, an injected reader of the whole OS side.
YUZU_EXPORT PathStat read_path_stat_for_test(
    const std::string& path, std::chrono::milliseconds deadline,
    const std::function<PathStat(const std::string&)>& reader);

} // namespace yuzu::agent
