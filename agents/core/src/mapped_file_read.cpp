/**
 * mapped_file_read.cpp -- read_mapped_files() (mapped_file_read.hpp): the bounded shell, with its
 * own single-flight slot, that binds each OS's calls to the pure assembly in
 * agents/shared/mapped_files_*.hpp. The worker owns every descriptor and the caller receives copied
 * rows.
 */

#include <yuzu/agent/mapped_file_read.hpp>

#include "bounded_run.hpp"
#include "mapped_file_read_seam.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>

namespace yuzu::agent {

namespace {

// Process-wide: one listing in flight.
SingleFlightSlot& g_mapped_files_slot = bounded_run::new_slot();

namespace sh = yuzu::shared;

/// An OS with no leg: a failed list, never an empty success.
sh::OpenDescriptorList read_all([[maybe_unused]] std::optional<std::uint32_t> only,
                                [[maybe_unused]] std::chrono::steady_clock::time_point started,
                                [[maybe_unused]] std::chrono::milliseconds deadline) {
    sh::OpenDescriptorList failed;
    failed.list_error = ENOSYS;
    return failed;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text. The
// worker owns the reader it is handed and nothing of the caller's frame is touched after it returns.
OpenDescriptorRead run(SingleFlightSlot& slot, std::chrono::milliseconds deadline,
                       std::function<sh::OpenDescriptorList()> reader) {
    return bounded_run::run_bounded_read<OpenDescriptorRead>(
        slot, deadline, "mapped_files", [owned = std::move(reader)] {
            OpenDescriptorRead out;
            out.list = owned();
            return out;
        });
}

/// The deadline a call runs under: the caller's, held to [0, kMappedFilesDeadline].
std::chrono::milliseconds clamped(std::chrono::milliseconds deadline) {
    return std::clamp(deadline, std::chrono::milliseconds{0}, kMappedFilesDeadline);
}

} // namespace

OpenDescriptorRead read_mapped_files(std::optional<std::uint32_t> pid,
                                     std::chrono::milliseconds requested) {
    const auto deadline = clamped(requested);
    // Read here, before the driver and its slot wait, so the time budget counts that wait.
    const auto started = std::chrono::steady_clock::now();
    return run(g_mapped_files_slot, deadline,
               [pid, started, deadline] { return read_all(pid, started, deadline); });
}

OpenDescriptorRead
read_mapped_files_for_test(SingleFlightSlot& slot,
                           const std::function<sh::OpenDescriptorList()>& reader,
                           std::chrono::milliseconds deadline) {
    return run(slot, clamped(deadline), reader);
}

} // namespace yuzu::agent
