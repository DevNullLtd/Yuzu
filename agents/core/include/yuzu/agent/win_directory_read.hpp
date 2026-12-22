#pragma once

/**
 * win_directory_read.hpp -- bounded reads of the directory facts of a domain-joined Windows host:
 * the computer object's distinguished name and the Active Directory site.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * GetComputerObjectNameW and DsGetSiteNameW can contact a domain controller and carry no deadline
 * of their own. Bounding the wait needs a detached worker, whose code must not live in a plugin the
 * agent can unload (see bounded_single_flight.hpp). Plugins call the exported functions only.
 *
 * Each read has its own process-wide slot: one is in flight at a time. A second caller waits for a
 * healthy read inside its own deadline; after a deadline hit, callers are answered Abandoned until
 * the blocked worker returns. Every other field of a result is meaningful only when
 * status == Completed.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

struct ComputerDnRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0; ///< the Win32 error of the call; 0 means it answered
    std::string dn;              ///< the computer object's distinguished name, UTF-8, up to its NUL
};

struct DirectorySiteRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0; ///< the Win32 error of the call; 0 means it answered
    std::string site;            ///< the Active Directory site name, UTF-8
};

inline constexpr std::chrono::milliseconds kComputerDnDeadline{5000};
inline constexpr std::chrono::milliseconds kDirectorySiteDeadline{5000};

/// The computer object's fully qualified DN, in one bounded call. Non-Windows builds answer
/// Completed with win_error = 120 (ERROR_CALL_NOT_IMPLEMENTED). Out-of-line (agent-core only).
YUZU_EXPORT ComputerDnRead read_computer_dn(std::chrono::milliseconds deadline);

/// The Active Directory site of this host, in one bounded call. Same non-Windows answer.
YUZU_EXPORT DirectorySiteRead read_directory_site(std::chrono::milliseconds deadline);

/// Test seams: same driver, injected reader, a slot of their own (a blocked test reader never holds
/// the production slot). The reader must own everything it touches. No default arguments (see
/// keychain_read.hpp).
YUZU_EXPORT ComputerDnRead read_computer_dn_for_test(std::chrono::milliseconds deadline,
                                                     const std::function<ComputerDnRead()>& reader);
YUZU_EXPORT DirectorySiteRead
read_directory_site_for_test(std::chrono::milliseconds deadline,
                             const std::function<DirectorySiteRead()>& reader);

} // namespace yuzu::agent::win
