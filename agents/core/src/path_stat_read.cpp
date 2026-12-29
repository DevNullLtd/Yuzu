// path_stat_read.cpp -- bounded stat() of one path. See yuzu/agent/path_stat_read.hpp for why this
// lives in agent-core and what the worker owns.

#include <yuzu/agent/path_stat_read.hpp>

#include "bounded_run.hpp"

#include <cerrno>
#include <utility>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one stat in flight, and one for the test seam (it never stands in for the real
// slot). Never destroyed, so an abandoned worker's releaser never touches a destroyed mutex.
SingleFlightSlot& g_path_stat_slot = bounded_run::new_slot();
SingleFlightSlot& g_path_stat_test_slot = bounded_run::new_slot();

PathStat stat_now([[maybe_unused]] const std::string& path) { // unused on Windows
    PathStat out;
#ifndef _WIN32
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0)
        out.mtime = static_cast<std::int64_t>(st.st_mtime);
    else
        out.err = bounded_run::failed_errno();
#else
    out.err = ENOSYS;
#endif
    return out;
}

} // namespace

PathStat read_path_stat(const std::string& path, std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<PathStat>(g_path_stat_slot, deadline, "path stat",
                                                   [p = path] { return stat_now(p); });
}

PathStat read_path_stat_for_test(const std::string& path, std::chrono::milliseconds deadline,
                                 const std::function<PathStat(const std::string&)>& reader) {
    return bounded_run::run_bounded_read<PathStat>(g_path_stat_test_slot, deadline, "path stat",
                                                   [p = path, reader] { return reader(p); });
}

} // namespace yuzu::agent
