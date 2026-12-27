/**
 * process_image_path_read.cpp -- yuzu::agent::read_process_image_path (process_detail_read.hpp): one
 * proc_pidpath call on macOS, on the shared driver (ADR-3008).
 */

#include <yuzu/agent/process_detail_read.hpp>

#include "bounded_run.hpp"

#ifdef __APPLE__
#include <libproc.h>

#include <array>
#endif

namespace yuzu::agent {
namespace {

SingleFlightSlot& g_process_image_path_slot = bounded_run::new_slot();

} // namespace

ProcessImagePathRead read_process_image_path(std::uint32_t pid,
                                             std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<ProcessImagePathRead>(
        g_process_image_path_slot, deadline, "process_image_path", [pid] {
            ProcessImagePathRead out;
#ifdef __APPLE__
            std::array<char, PROC_PIDPATHINFO_MAXSIZE> path{};
            const int got = proc_pidpath(static_cast<int>(pid), path.data(),
                                         static_cast<std::uint32_t>(path.size()));
            if (got > 0)
                out.path.assign(path.data(), static_cast<std::size_t>(got));
#else
            static_cast<void>(pid);
#endif
            return out;
        });
}

} // namespace yuzu::agent
