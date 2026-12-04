#pragma once

/**
 * installed_apps_pkgdb_read.hpp -- the wall-clock bound on the Linux package-database read.
 *
 * The readers themselves (dpkg and rpm detection, the sqlite, ndb and Berkeley DB containers, the
 * no-follow opens and the change stamps) live in agents/core/include/yuzu/agent/pkgdb_read.hpp so
 * another plugin can use them without depending on installed_apps; that header's comment is the
 * contract. What stays here is the ONE plugin-local bounded call (ADR-3008: frozen, one site, counted
 * by tests/test_bounded_os_call_lexical.py) and the re-export that keeps every moved name reachable
 * as yuzu::installed_apps::pkgdb::X, so the plugin and its tests are unchanged. POSIX only -- the whole
 * body is compiled out on Windows, where the plugin walks the registry.
 */

#if !defined(_WIN32)

#include <chrono>
#include <functional>
#include <string>
#include <utility>

#include <bounded_wait.hpp>
#include <yuzu/agent/pkgdb_read.hpp>

namespace yuzu::installed_apps::pkgdb {

using namespace yuzu::agent::pkgdb;
namespace detail = yuzu::agent::pkgdb::detail;

/// The reader the bounded form runs; a test injects its own (the boundary, so no real wedged volume).
using HostReader = std::function<HostPackages(const std::string&, const Limits&,
                                              const std::function<bool()>&)>;

/// read_host_packages under the wall clock: ONE bounded_call_ex of `lim.wall`, so a pread on a wedged
/// volume cannot park the caller. The reader's `expired` is `stop` OR the same deadline, so an
/// abandoned worker ends itself at its next poll. Every capture of the worker is by value (it may
/// outlive this call). Failures: pkgdb:timeout (the wall passed, no rows), pkgdb:busy (the process-wide
/// ceiling on abandoned workers refused the call; the reader never ran), pkgdb:unreadable (the reader
/// threw: bounded_call_ex would otherwise leave the caller waiting out the whole wall and report it as
/// a timeout, which points an operator at a slow disk).
[[nodiscard]] inline HostPackages read_host_packages_bounded(const std::string& root, const Limits& lim,
                                                             std::function<bool()> stop = {},
                                                             HostReader reader = read_host_packages) {
    const auto deadline = std::chrono::steady_clock::now() + lim.wall;
    auto call = yuzu::shared::bounded_call_ex(
        lim.wall, [root, lim, stop = std::move(stop), reader = std::move(reader), deadline]() -> HostPackages {
            try {
                return reader(root, lim, [&stop, deadline] {
                    return (stop && stop()) || std::chrono::steady_clock::now() >= deadline;
                });
            } catch (...) {
                HostPackages failed;
                failed.failure = detail::failure_token("pkgdb", PkgDbCause::unreadable);
                return failed;
            }
        });
    HostPackages out;
    switch (call.status) {
    case yuzu::shared::BoundedCallStatus::Completed: return std::move(*call.value);
    case yuzu::shared::BoundedCallStatus::TimedOut:
        out.failure = detail::failure_token("pkgdb", PkgDbCause::timeout);
        break;
    case yuzu::shared::BoundedCallStatus::Rejected:
        out.failure = detail::failure_token("pkgdb", PkgDbCause::busy);
        break;
    }
    return out;
}

} // namespace yuzu::installed_apps::pkgdb

#endif // !_WIN32
