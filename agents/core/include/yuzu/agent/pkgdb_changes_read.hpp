#pragma once

/**
 * pkgdb_changes_read.hpp -- the bounded read of every installed package of the Linux package
 * databases (dpkg and rpm) with the time each last changed: the only way a plugin reaches
 * read_package_changes of pkgdb_read.hpp, which has no wall-clock bound of its own.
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
 * With `failure` set there are no packages. With it empty, `database_found` false is "no package
 * database" and otherwise every installed package of both databases is listed.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>

namespace yuzu::agent {

/// One installed package (pkgdb_read.hpp PackageChange, as plain data).
struct PackageChangeRow {
    std::string name;
    std::string version; ///< dpkg: the Version field; rpm: [epoch:]version-release
    std::string arch;
    std::optional<std::int64_t> changed_at; ///< Unix seconds of the package record time (dpkg: its list file modification time; rpm: INSTALLTIME); empty when unknown
    std::string source; ///< "dpkg" or "rpm", the database the package is in
};

struct PackageChangesRead {
    BoundedStatus status = BoundedStatus::Rejected;
    bool database_found = false;
    std::string failure;
    std::string degraded; ///< "<source>:<cause>" tokens, comma-joined, for rows that are listed but short
    std::vector<PackageChangeRow> packages;
};

/// The longest read_package_changes_bounded waits, whatever deadline it is given.
inline constexpr std::chrono::milliseconds kPackageChangesDeadline{20000};

/// Reads every installed package from the databases under "/", in one bounded call: the deadline
/// covers the wait for the slot and the read, and the reader polls it. Out-of-line (agent-core only).
YUZU_EXPORT PackageChangesRead read_package_changes_bounded(std::chrono::milliseconds deadline);

/// Test seam: its own process-wide slot (never the production one), injected reader, which is
/// handed the deadline's `expired`. No default arguments (see keychain_read.hpp).
YUZU_EXPORT PackageChangesRead read_package_changes_bounded_for_test(
    std::chrono::milliseconds deadline,
    const std::function<PackageChangesRead(const std::function<bool()>&)>& reader);

} // namespace yuzu::agent
