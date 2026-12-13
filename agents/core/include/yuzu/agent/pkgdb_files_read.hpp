#pragma once

/**
 * pkgdb_files_read.hpp -- the bounded read of the file lists of ONE package name from the Linux
 * package databases (dpkg and rpm): the only way a plugin reaches the file-list reader of
 * pkgdb_read.hpp, which has no wall-clock bound of its own (#9033).
 *
 * WHY THIS LIVES IN AGENT-CORE (ADR-3008): a database read on a wedged volume never returns, so
 * bounding the wait needs a detached thread, and a detached thread whose code lives in a plugin is a
 * use-after-unload. The plugin calls the exported function ONLY.
 *
 * One read in flight, process-wide (bounded_single_flight.hpp). A second caller waits for it inside
 * its own deadline. The answer is plain copied data and is never an empty success: whenever no read
 * completed, `failure` is set. `failure` is a "<source>:<cause>" token, the reader's own verbatim, or
 *   pkgdb:timeout      the deadline passed with no answer
 *   pkgdb:busy         no read was started: another one held the slot past this deadline, an earlier
 *                      one is still blocked, or the outstanding-call ceiling refused
 *   pkgdb:unreadable   the reader threw
 *   pkgdb:unsupported  this build has no reader (Windows)
 * With `failure` set there are no instances. With it empty, no instance and `database_found` set is
 * "not installed"; clear, it is "no package database".
 */

#include <chrono>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>

namespace yuzu::agent {

/// One instance of the name that has files on disk (pkgdb_read.hpp PackageInstance, as plain data).
struct PackageFilesInstance {
    std::string ecosystem; ///< "dpkg" or "rpm": the database it came from
    std::string version;   ///< dpkg: the Version field; rpm: [epoch:]version-release
    std::string arch;
    std::string state;     ///< the dpkg status state word; rpm: "installed"
    std::vector<std::string> files; ///< raw bytes as the database holds them: NOT validated paths
};

struct PackageFilesRead {
    BoundedStatus status = BoundedStatus::Rejected;
    bool database_found = false;
    std::string failure;
    std::vector<PackageFilesInstance> instances;
};

/// The longest read_package_files_bounded waits, whatever deadline it is given.
inline constexpr std::chrono::milliseconds kPackageFilesDeadline{9500};

/// Reads the instances of package `name` and their file lists from the databases under "/", in one
/// bounded call: the deadline covers the wait for the slot and the read, and the reader polls it.
/// `name` is only ever compared with names in the databases. Out-of-line (agent-core only).
YUZU_EXPORT PackageFilesRead read_package_files_bounded(const std::string& name,
                                                        std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader, which is handed the name and the
/// deadline's `expired`. No default arguments (see keychain_read.hpp).
YUZU_EXPORT PackageFilesRead read_package_files_bounded_for_test(
    const std::string& name, std::chrono::milliseconds deadline,
    const std::function<PackageFilesRead(const std::string&, const std::function<bool()>&)>& reader);

} // namespace yuzu::agent
