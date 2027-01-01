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

#if defined(_WIN32)
#include "mapped_file_read_win.hpp"
#elif defined(__linux__)
#include "open_descriptor_proc_visibility.hpp" // detail::own_proc_visibility

#include <bounded_wait.hpp> // time_budget_spent (agents/shared)
#include <mapped_files_linux.hpp>
#include <posix_secure_read.hpp>

#include <string>
#elif defined(__APPLE__)
#include <bounded_wait.hpp> // time_budget_spent (agents/shared)
#include <mapped_files_macos.hpp>

#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/resource.h>

#include <cstring>
#include <vector>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one listing in flight.
SingleFlightSlot& g_mapped_files_slot = bounded_run::new_slot();

namespace sh = yuzu::shared;

#if defined(_WIN32)

sh::OpenDescriptorList read_all(std::optional<std::uint32_t> only,
                                std::chrono::steady_clock::time_point started,
                                std::chrono::milliseconds deadline) {
    return detail::read_windows_mapped(only, started, deadline);
}

#elif defined(__linux__)

sh::OpenDescriptorList read_all(std::optional<std::uint32_t> only,
                                std::chrono::steady_clock::time_point started,
                                std::chrono::milliseconds deadline) {
    const sh::DirOpen proc = sh::open_dir_no_follow("/proc");
    if (!proc.opened()) {
        sh::OpenDescriptorList failed;
        failed.list_error = proc.err;
        return failed;
    }
    const sh::PidEnumeration listed =
        only ? sh::single_pid_enumeration(*only)
             : sh::enumerate_proc_pids(proc.dir.get(), sh::kMaxProcessDetailRows);
    sh::DescriptorBudget budget;
    budget.out_of_time = [started, deadline] {
        return sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
    };
    return sh::assemble_descriptor_list(
        listed, {}, std::move(budget),
        [&](std::uint32_t pid, sh::DescriptorBudget& left, sh::EndpointJoin&) {
            // Everything below is read through this one descriptor, so a recycled pid cannot mix in.
            const sh::DirOpen dir =
                sh::open_dir_no_follow_at(proc.dir.fd(), std::to_string(pid).c_str());
            if (!dir.opened()) {
                // A named pid that /proc answers "no such file" for may be hidden: the mount
                // options say.
                const bool absent = sh::linux_errno_cause(dir.err) == sh::FieldCause::exited;
                return sh::settle_unopened_pid(pid, dir.err,
                                               only && absent ? detail::own_proc_visibility(proc.dir.fd())
                                                              : sh::ProcVisibility::visible);
            }
            return sh::assemble_linux_mapped(pid, {sh::bind_proc_dir(dir.dir.fd()).read}, left);
        });
}

#elif defined(__APPLE__)

/// The libproc reads. `info` is one buffer reused for every region of every pid. Every call clears
/// errno first and takes it straight after. No task port is asked for.
sh::MacRegionSource bind_libproc(proc_regionwithpathinfo& info) {
    sh::MacRegionSource source;
    source.rusage = [](std::uint32_t pid) {
        sh::MacLife out;
        rusage_info_v2 usage{};
        errno = 0;
        if (::proc_pid_rusage(static_cast<int>(pid), RUSAGE_INFO_V2,
                              reinterpret_cast<rusage_info_t*>(&usage)) != 0) {
            out.err = bounded_run::failed_errno();
            return out;
        }
        out.start_abstime = usage.ri_proc_start_abstime;
        out.exit_abstime = usage.ri_proc_exit_abstime;
        out.image_uuid = std::to_array(usage.ri_uuid);
        return out;
    };
    source.region = [&info](std::uint32_t pid, std::uint64_t address) {
        sh::MacRegion out;
        errno = 0;
        if (::proc_pidinfo(static_cast<int>(pid), PROC_PIDREGIONPATHINFO, address, &info,
                           sizeof info) < static_cast<int>(sizeof info)) {
            out.err = bounded_run::failed_errno();
            return out;
        }
        const auto& stat = info.prp_vip.vip_vi.vi_stat;
        out.address = info.prp_prinfo.pri_address;
        out.size = info.prp_prinfo.pri_size;
        out.protection = info.prp_prinfo.pri_protection;
        out.dev = stat.vst_dev;
        out.ino = stat.vst_ino;
        out.nlink = stat.vst_nlink;
        const std::size_t length = ::strnlen(info.prp_vip.vip_path, sizeof info.prp_vip.vip_path);
        // A path that leaves no room for its terminator may have been cut.
        out.path_full = length + 1 >= sizeof info.prp_vip.vip_path;
        out.path.assign(info.prp_vip.vip_path, length);
        return out;
    };
    return source;
}

sh::OpenDescriptorList read_all(std::optional<std::uint32_t> only,
                                std::chrono::steady_clock::time_point started,
                                std::chrono::milliseconds deadline) {
    sh::PidEnumeration listed;
    if (only) {
        listed.pids = {*only};
    } else {
        // One call, no size probe: a full buffer is then exactly the row cap.
        std::vector<int> pids(sh::kMaxProcessDetailRows + 1);
        errno = 0;
        const int returned =
            ::proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(int)));
        listed = sh::settle_mac_pid_list(returned, errno, pids, sh::kMaxProcessDetailRows);
    }
    sh::DescriptorBudget budget;
    budget.out_of_time = [started, deadline] {
        return sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
    };
    proc_regionwithpathinfo info{};
    const sh::MacRegionSource source = bind_libproc(info);
    return sh::assemble_descriptor_list(
        listed, {}, std::move(budget),
        [&](std::uint32_t pid, sh::DescriptorBudget& left, sh::EndpointJoin&) {
            return sh::assemble_macos_mapped(pid, source, left);
        });
}

#else

/// An OS with no leg: a failed list, never an empty success.
sh::OpenDescriptorList read_all([[maybe_unused]] std::optional<std::uint32_t> only,
                                [[maybe_unused]] std::chrono::steady_clock::time_point started,
                                [[maybe_unused]] std::chrono::milliseconds deadline) {
    sh::OpenDescriptorList failed;
    failed.list_error = ENOSYS;
    return failed;
}

#endif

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
    // A reader that cannot be built answers Rejected (ADR-3008 D2).
    auto reader = bounded_run::contained_setup([pid, started, deadline] {
        return std::function<sh::OpenDescriptorList()>{
            [pid, started, deadline] { return read_all(pid, started, deadline); }};
    });
    if (!reader)
        return {}; // Rejected
    return run(g_mapped_files_slot, deadline, std::move(*reader));
}

OpenDescriptorRead
read_mapped_files_for_test(SingleFlightSlot& slot,
                           const std::function<sh::OpenDescriptorList()>& reader,
                           std::chrono::milliseconds deadline) {
    return run(slot, clamped(deadline), reader);
}

} // namespace yuzu::agent
