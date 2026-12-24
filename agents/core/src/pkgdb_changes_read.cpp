// pkgdb_changes_read.cpp -- bounded read of every installed package and when it last changed. See
// pkgdb_changes_read.hpp for why this lives in agent-core rather than in the plugin that uses it.

#include <yuzu/agent/pkgdb_changes_read.hpp>

#include "bounded_run.hpp"

#include <algorithm>
#include <utility>

#if !defined(_WIN32)
#include <yuzu/agent/pkgdb_read.hpp>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one read in flight. Never destroyed, so an abandoned worker's releaser never
// touches a destroyed mutex. The seam has its own, so a blocked test reader never makes the
// production read answer Abandoned.
SingleFlightSlot& g_changes_slot = bounded_run::new_slot();
SingleFlightSlot& g_changes_test_slot = bounded_run::new_slot();

using Reader = std::function<PackageChangesRead(const std::function<bool()>&)>;

// The shell is instantiated here so every byte the detached thread runs is agent-core text; it also
// writes the late-return log line (ADR-3008 D2).
PackageChangesRead bounded_read(SingleFlightSlot& slot, std::chrono::milliseconds deadline,
                                Reader reader) {
    const auto until = std::chrono::steady_clock::now() + deadline;
    PackageChangesRead out = bounded_run::run_bounded_read<PackageChangesRead>(
        slot, deadline, "package_changes",
        // Every capture is by value: the worker can outlive this call.
        [until, reader = std::move(reader)]() -> PackageChangesRead {
            try {
                return reader([until] { return std::chrono::steady_clock::now() >= until; });
            } catch (...) {
                PackageChangesRead failed;
                failed.failure = "pkgdb:unreadable";
                return failed;
            }
        });
    if (out.status == BoundedStatus::TimedOut)
        out.failure = "pkgdb:timeout";
    else if (out.status != BoundedStatus::Completed)
        out.failure = "pkgdb:busy";
    if (!out.failure.empty())
        out.packages.clear();
    return out;
}

#if !defined(_WIN32)

PackageChangesRead read_live(const std::function<bool()>& expired) {
    namespace db = yuzu::agent::pkgdb;
    db::PackageChanges read = db::read_package_changes("/", db::Limits{}, expired);
    PackageChangesRead out;
    out.failure = std::move(read.failure);
    switch (read.ecosystem) {
    case db::HostPackages::Ecosystem::dpkg: out.ecosystem = "dpkg"; break;
    case db::HostPackages::Ecosystem::rpm: out.ecosystem = "rpm"; break;
    case db::HostPackages::Ecosystem::none: out.ecosystem = "none"; break;
    }
    out.packages.reserve(read.packages.size());
    for (auto& p : read.packages)
        out.packages.push_back(
            {std::move(p.name), std::move(p.version), std::move(p.arch), p.changed_at});
    return out;
}

#else

PackageChangesRead read_live(const std::function<bool()>&) {
    PackageChangesRead out;
    out.failure = "pkgdb:unsupported";
    return out;
}

#endif

} // namespace

PackageChangesRead read_package_changes_bounded(std::chrono::milliseconds deadline) {
    return bounded_read(g_changes_slot, (std::min)(deadline, kPackageChangesDeadline), read_live);
}

PackageChangesRead read_package_changes_bounded_for_test(std::chrono::milliseconds deadline,
                                                         const Reader& reader) {
    return bounded_read(g_changes_test_slot, deadline, reader);
}

} // namespace yuzu::agent
