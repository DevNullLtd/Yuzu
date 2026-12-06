// pkgdb_files_read.cpp -- bounded read of one package's file lists. See pkgdb_files_read.hpp for why
// this lives in agent-core rather than in the plugin that uses it.

#include <yuzu/agent/pkgdb_files_read.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>

#include <algorithm>
#include <utility>

#if !defined(_WIN32)
#include <yuzu/agent/pkgdb_read.hpp>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one read in flight. Never destroyed, so an abandoned worker's releaser never
// touches a destroyed mutex.
SingleFlightSlot& g_package_files_slot = *new SingleFlightSlot;

using Reader =
    std::function<PackageFilesRead(const std::string&, const std::function<bool()>&)>;

// The driver is instantiated here so every byte the detached thread runs is agent-core text.
PackageFilesRead bounded_read(const std::string& name, std::chrono::milliseconds deadline,
                              Reader reader) {
    const auto until = std::chrono::steady_clock::now() + deadline;
    auto flight = detail::bounded_single_flight(
        g_package_files_slot, deadline, SlotWait::within_deadline,
        // Every capture is by value: the worker can outlive this call. The init-capture drops the
        // const, so the closure moves without allocating.
        [name = std::string(name), until, reader = std::move(reader)]() -> PackageFilesRead {
            try {
                return reader(name, [until] { return std::chrono::steady_clock::now() >= until; });
            } catch (...) {
                PackageFilesRead failed;
                failed.failure = "pkgdb:unreadable";
                return failed;
            }
        });
    PackageFilesRead out;
    if (flight.value)
        out = std::move(*flight.value);
    out.status = flight.status;
    if (flight.status == BoundedStatus::TimedOut)
        out.failure = "pkgdb:timeout";
    else if (flight.status != BoundedStatus::Completed)
        out.failure = "pkgdb:busy";
    return out;
}

#if !defined(_WIN32)

PackageFilesRead read_live(const std::string& name, const std::function<bool()>& expired) {
    namespace db = yuzu::agent::pkgdb;
    db::PackageFiles read = db::read_package_files("/", name, db::Limits{}, expired);
    PackageFilesRead out;
    out.database_found = read.database_found;
    out.failure = std::move(read.failure);
    out.instances.reserve(read.instances.size());
    for (auto& i : read.instances)
        out.instances.push_back(
            {i.ecosystem == db::HostPackages::Ecosystem::dpkg ? "dpkg" : "rpm",
             std::move(i.version), std::move(i.arch), std::move(i.state), std::move(i.files)});
    return out;
}

#else

PackageFilesRead read_live(const std::string&, const std::function<bool()>&) {
    PackageFilesRead out;
    out.failure = "pkgdb:unsupported";
    return out;
}

#endif

} // namespace

PackageFilesRead read_package_files_bounded(const std::string& name,
                                            std::chrono::milliseconds deadline) {
    return bounded_read(name, (std::min)(deadline, kPackageFilesDeadline), read_live);
}

PackageFilesRead read_package_files_bounded_for_test(const std::string& name,
                                                     std::chrono::milliseconds deadline,
                                                     const Reader& reader) {
    return bounded_read(name, deadline, reader);
}

} // namespace yuzu::agent
