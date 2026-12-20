#pragma once

/**
 * win_profile_list_read.hpp -- bounded read of the Windows ProfileList and of the subkey names of
 * HKEY_USERS (the user hives that are loaded).
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * Registry reads have no deadline of their own, and a profile list can be long. Bounding the wait
 * needs a detached worker, whose code must not live in a plugin the agent can unload (see
 * bounded_single_flight.hpp). Plugins call the exported function only.
 *
 * One read is in flight process-wide. A second caller waits for a healthy read inside its own
 * deadline; after a deadline hit, callers are answered Abandoned until the blocked worker returns.
 * Every other field of the result is meaningful only when status == Completed.
 *
 * COMPLETENESS (what a consumer may rely on)
 * ------------------------------------------
 * The ProfileList half carries the codes of the walk (root_rc, last_rc, probe_rc), so a consumer
 * can tell the end of the list from a walk that failed part way, and `truncated` and `at_cap` say
 * whether the cap cut it. The HKEY_USERS half is a CHECKED listing: `hku_error` is empty exactly
 * when the walk reached the end of the list and two consecutive walks listed the same names; any
 * other answer is a failed read with no names, never a short list. A consumer refuses on a
 * non-empty `hku_error` and does not read it as "no one is logged on". A change to a field or to
 * this contract is made here, never worked around in a consumer.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

// Win32 codes a consumer compares (static_asserted against the SDK in win_profile_list_read.cpp).
inline constexpr std::int32_t kProfileListSuccess = 0;          // ERROR_SUCCESS
inline constexpr std::int32_t kProfileListNotImplemented = 120; // ERROR_CALL_NOT_IMPLEMENTED
inline constexpr std::int32_t kProfileListNoMoreItems = 259;    // ERROR_NO_MORE_ITEMS

/// One ProfileList entry. Text is UTF-8.
struct ProfileListRecord {
    std::string sid;
    std::string profile_image_path;             ///< environment-expanded; empty when the value is absent or unreadable
    bool profile_image_path_unreadable = false; ///< the value is there and could not be read or decoded
};

struct ProfileListRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::int32_t root_rc = kProfileListSuccess;     ///< opening the ProfileList key; anything but 0 and there is no list
    std::int32_t last_rc = kProfileListSuccess;     ///< the enumeration code that ended the walk (0: it stopped at the cap)
    std::int32_t probe_rc = kProfileListNoMoreItems; ///< the one extra enumeration made only at the cap
    bool at_cap = false;                            ///< the list holds as many records as the cap
    bool truncated = false;                         ///< a record was dropped: the cap was reached and more exist
    std::size_t record_failures = 0;                ///< SID keys and ProfileImagePath values that failed to read
    std::vector<ProfileListRecord> records;
    std::string hku_error;                          ///< empty: the HKEY_USERS listing is complete (see above)
    std::vector<std::string> hku_names;             ///< sorted; empty whenever hku_error is not
};

inline constexpr std::chrono::milliseconds kProfileListDeadline{10000};

/// The ProfileList and the HKEY_USERS subkey names, in ONE bounded call. Non-Windows builds answer
/// Completed with root_rc = 120 (ERROR_CALL_NOT_IMPLEMENTED), a non-empty hku_error and nothing
/// else. Out-of-line (agent-core only).
YUZU_EXPORT ProfileListRead read_profile_list(std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader. The reader must own everything
/// it touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT ProfileListRead read_profile_list_for_test(
    std::chrono::milliseconds deadline, const std::function<ProfileListRead()>& reader);

} // namespace yuzu::agent::win
