#pragma once

/**
 * added_time_read.hpp -- the date each path was added to its folder (macOS ATTR_CMN_ADDEDTIME),
 * in one bounded pass (ADR-3008). getattrlist takes no timeout and the path may be on a slow or
 * network volume, so agent-core runs the whole batch on its own slot; a plugin calls the function
 * and gets copied answers.
 *
 * Reading the result: times are meaningful only when status == Completed, and are then one entry
 * per path, in the order given. When status is not Completed the list is empty. Off macOS every
 * entry is not_stored.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

struct AddedTime {
    enum class State {
        read,       ///< `seconds` holds the added time
        not_stored, ///< the call succeeded and returned no added time for this path
        failed,     ///< `error` holds the errno; E2BIG for a path past kMaxAddedTimePaths
    };
    State state = State::failed;
    std::int64_t seconds = 0; ///< UNIX seconds
    int error = 0;
};

struct AddedTimesRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::vector<AddedTime> times;
};

/// The longest one pass may take, the wait for the one slot included.
inline constexpr std::chrono::milliseconds kAddedTimeDeadline{10000};

/// The most paths one pass reads.
inline constexpr std::size_t kMaxAddedTimePaths = 5000;

/// The final component of a path is not followed.
YUZU_EXPORT AddedTimesRead read_added_times(const std::vector<std::string>& paths,
                                            std::chrono::milliseconds deadline);

/// read_added_times with the per-path read injected, on a slot of its own. For test binaries.
YUZU_EXPORT AddedTimesRead read_added_times_for_test(
    const std::vector<std::string>& paths, std::chrono::milliseconds deadline,
    const std::function<AddedTime(const std::string&)>& reader);

} // namespace yuzu::agent
