/**
 * open_descriptor_read.cpp -- read_open_descriptors() (open_descriptor_read.hpp): the bounded
 * shell, with its own single-flight slot, that binds each OS's calls to the pure assembly in
 * open_descriptors.hpp. The worker owns every descriptor and the caller receives copied rows.
 *
 * A descriptor is described, never read: Linux asks for the text of its link and for the type,
 * inode and link count of what it names (readlinkat and statx on the fd directory, no open); macOS
 * asks libproc for the flavour of its type. Nothing of the target is opened, so a pipe keeps its
 * bytes and a file keeps its offset. A call on a descriptor of an unresponsive network or FUSE
 * filesystem can hold the worker: the caller is bounded by its deadline, and the worker stays
 * abandoned until the OS answers (docs/adr/3012-open-descriptors-of-a-process.md).
 *
 * The Windows calls are in open_descriptor_read_win.cpp: this file only forwards to them.
 */

#include <yuzu/agent/open_descriptor_read.hpp>

#include "open_descriptor_read_seam.hpp"
#include "bounded_run.hpp"
#include <bounded_wait.hpp> // time_budget_spent (agents/shared)

#include <spdlog/spdlog.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include "open_descriptor_read_win.hpp"
#elif defined(__APPLE__)
#include <algorithm>
#include <cerrno>
#include <cstring>

#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/resource.h>

#include <macos_socket_walk.hpp>
#else
#include "open_descriptor_proc_visibility.hpp"
#include <mount_table_read.hpp>

#include <cerrno>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one listing in flight.
SingleFlightSlot& g_open_descriptor_slot = bounded_run::new_slot();

namespace sh = yuzu::shared;
using bounded_run::failed_errno;

#if defined(_WIN32)

sh::OpenDescriptorList read_all(std::optional<std::uint32_t> only,
                                std::chrono::steady_clock::time_point started,
                                std::chrono::milliseconds deadline) {
    return detail::read_windows_descriptors(only, started, deadline);
}

#elif defined(__APPLE__)

static_assert(sh::kMacFdVnode == PROX_FDTYPE_VNODE);
static_assert(sh::kMacFdSocket == PROX_FDTYPE_SOCKET);
static_assert(sh::kMacFdPipe == PROX_FDTYPE_PIPE);
// Every other kind is a closed label keyed on its number (mac_fd_label): the build fails if one drifts.
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_ATALK) == "atalk");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_PSHM) == "pshm");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_PSEM) == "psem");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_KQUEUE) == "kqueue");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_FSEVENTS) == "fsevents");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_NETPOLICY) == "netpolicy");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_CHANNEL) == "channel");
static_assert(sh::detail::mac_fd_label(PROX_FDTYPE_NEXUS) == "nexus");

/// The libproc reads. `descriptors` is one buffer reused across pids. Every call clears errno first
/// and takes it straight after.
sh::MacFdSource bind_libproc(std::vector<proc_fdinfo>& descriptors) {
    sh::MacFdSource source;
    source.rusage = [](std::uint32_t pid) {
        sh::MacLife out;
        if (!sh::mac_pid_in_range(pid)) { // the first read of a process: no call takes the number
            out.err = ESRCH;
            return out;
        }
        rusage_info_v2 info{};
        errno = 0;
        if (::proc_pid_rusage(static_cast<int>(pid), RUSAGE_INFO_V2,
                              reinterpret_cast<rusage_info_t*>(&info)) != 0) {
            out.err = failed_errno();
            return out;
        }
        out.start_abstime = info.ri_proc_start_abstime;
        out.exit_abstime = info.ri_proc_exit_abstime;
        return out;
    };
    source.list_fds = [&descriptors](std::uint32_t pid, std::size_t capacity) {
        sh::MacFdListing out;
        descriptors.resize(capacity);
        // libproc answers 0 both for an error and for an empty list: errno tells them apart. A
        // negative answer is an error whatever errno holds.
        errno = 0;
        const int filled =
            ::proc_pidinfo(static_cast<int>(pid), PROC_PIDLISTFDS, 0, descriptors.data(),
                           static_cast<int>(capacity * PROC_PIDLISTFD_SIZE));
        if (filled <= 0) {
            out.err = filled < 0 ? failed_errno() : errno;
            return out;
        }
        const std::size_t count =
            std::min(static_cast<std::size_t>(filled) / PROC_PIDLISTFD_SIZE, capacity);
        out.entries.reserve(count);
        for (std::size_t i = 0; i < count; ++i)
            out.entries.push_back({static_cast<std::uint32_t>(descriptors[i].proc_fd),
                                   descriptors[i].proc_fdtype});
        return out;
    };
    source.vnode = [](std::uint32_t pid, std::uint32_t fd) {
        sh::MacVnodeFd out;
        vnode_fdinfowithpath info{};
        errno = 0;
        if (::proc_pidfdinfo(static_cast<int>(pid), static_cast<int>(fd),
                             PROC_PIDFDVNODEPATHINFO, &info, sizeof info) <
            static_cast<int>(sizeof info)) {
            out.err = failed_errno();
            return out;
        }
        const auto& stat = info.pvip.vip_vi.vi_stat;
        out.mode = stat.vst_mode;
        out.nlink = stat.vst_nlink;
        out.ino = stat.vst_ino;
        out.dev = sh::mac_device_identity(stat.vst_dev);
        const std::size_t length = ::strnlen(info.pvip.vip_path, sizeof info.pvip.vip_path);
        // A path that leaves no room for its terminator may have been cut.
        out.path_full = length + 1 >= sizeof info.pvip.vip_path;
        out.path.assign(info.pvip.vip_path, length);
        return out;
    };
    source.pipe = [](std::uint32_t pid, std::uint32_t fd) {
        sh::MacPipeFd out;
        pipe_fdinfo info{};
        errno = 0;
        if (::proc_pidfdinfo(static_cast<int>(pid), static_cast<int>(fd), PROC_PIDFDPIPEINFO,
                             &info, sizeof info) < static_cast<int>(sizeof info)) {
            out.err = failed_errno();
            return out;
        }
        out.handle = info.pipeinfo.pipe_handle;
        return out;
    };
    source.socket = [](std::uint32_t pid, std::uint32_t fd) {
        sh::MacSocketFd out;
        socket_fdinfo info{};
        errno = 0;
        if (::proc_pidfdinfo(static_cast<int>(pid), static_cast<int>(fd), PROC_PIDFDSOCKETINFO,
                             &info, sizeof info) < static_cast<int>(sizeof info)) {
            out.err = failed_errno();
            return out;
        }
        out.id = info.psi.soi_so;
        if (const auto decoded = sh::socket_info_of(static_cast<pid_t>(pid), info)) {
            out.ip = true;
            out.endpoint = {decoded->proto,       decoded->local_addr,  decoded->local_port,
                            decoded->remote_addr, decoded->remote_port, decoded->state};
        }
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
    std::vector<proc_fdinfo> descriptors;
    const sh::MacFdSource source = bind_libproc(descriptors);
    return sh::assemble_descriptor_list(
        listed, {}, std::move(budget),
        [&](std::uint32_t pid, sh::DescriptorBudget& left, sh::EndpointJoin& join) {
            return sh::assemble_macos_descriptors(pid, source, left, join);
        });
}

#else // Linux

// The kernel's names for the statx fields the assembly reads; a field is used only when its bit is
// set in the answer's mask.
static_assert(sh::kStatxType == STATX_TYPE);
static_assert(sh::kStatxNlink == STATX_NLINK);
static_assert(sh::kStatxIno == STATX_INO);

/// One /proc/<pid>, read through descriptors held here: the stat through the pid directory, the
/// descriptors through the fd directory opened by list_fds. Nothing is re-resolved from a path, so a
/// recycled pid or a planted link cannot redirect a read.
class PidBinding {
public:
    explicit PidBinding(int pid_dirfd) : pid_dirfd_(pid_dirfd) {}
    PidBinding(const PidBinding&) = delete;
    PidBinding& operator=(const PidBinding&) = delete;

    sh::LinuxFdSource source() {
        sh::LinuxFdSource out;
        out.read = sh::bind_proc_dir(pid_dirfd_).read;
        out.list_fds = [this](std::size_t cap) { return list_fds(cap); };
        out.readlink = [this](std::uint32_t fd) { return link_of(fd); };
        out.stat = [this](std::uint32_t fd) { return stat_of(fd); };
        return out;
    }

    /// Opens the fd directory without following a link: 0, or the errno of the refusal. The two
    /// halves of list_fds are public so the test seam can act between them.
    int open_fd_dir() {
        fd_dir_ = sh::open_dir_no_follow_at(pid_dirfd_, "fd");
        return fd_dir_.opened() ? 0 : fd_dir_.err;
    }

    /// The descriptor numbers of the directory open_fd_dir() opened, at most `cap` of them.
    sh::LinuxFdList walk_fd_dir(std::size_t cap) {
        sh::LinuxFdList out;
        const auto walk = sh::walk_dir_capped(fd_dir_.dir.get(), cap, [&out](const dirent* entry) {
            if (const auto number = sh::proc_perf::detail::parse_number<std::uint32_t>(entry->d_name))
                out.fds.push_back(*number);
            return true;
        });
        const int err = errno; // walk_dir_capped leaves the failing readdir()'s errno
        out.capped = walk.truncated;
        if (walk.enumeration_error) {
            out.enumeration_error = true;
            out.err = err != 0 ? err : EIO;
        }
        return out;
    }

private:
    sh::LinuxFdList list_fds(std::size_t cap) {
        if (const int err = open_fd_dir(); err != 0) {
            sh::LinuxFdList out;
            out.err = err;
            return out;
        }
        return walk_fd_dir(cap);
    }

    sh::LinuxFdLink link_of(std::uint32_t fd) {
        sh::LinuxFdLink out;
        out.target.resize(sh::kDescriptorNameCap);
        errno = 0;
        const ssize_t n = ::readlinkat(fd_dir_.dir.fd(), std::to_string(fd).c_str(),
                                       out.target.data(), out.target.size());
        if (n < 0) {
            out.err = failed_errno();
            out.target.clear();
            return out;
        }
        // readlinkat does not say whether the target was longer: a full buffer is a cut name.
        out.full = static_cast<std::size_t>(n) >= out.target.size();
        out.target.resize(static_cast<std::size_t>(n));
        return out;
    }

    sh::LinuxFdStat stat_of(std::uint32_t fd) {
        sh::LinuxFdStat out;
        struct statx stx{};
        errno = 0;
        // No AT_SYMLINK_NOFOLLOW: the entry is a link to the object, and the object is what is
        // described. AT_STATX_DONT_SYNC asks for cached attributes where the filesystem has them; it
        // is not a bound on the call. AT_NO_AUTOMOUNT: an entry that names an automount point is
        // described, never mounted.
        if (::statx(fd_dir_.dir.fd(), std::to_string(fd).c_str(),
                    AT_STATX_DONT_SYNC | AT_NO_AUTOMOUNT,
                    STATX_TYPE | STATX_INO | STATX_NLINK, &stx) != 0) {
            out.err = failed_errno();
            return out;
        }
        out.mask = stx.stx_mask;
        out.mode = stx.stx_mode;
        out.ino = stx.stx_ino;
        out.dev = makedev(stx.stx_dev_major, stx.stx_dev_minor); // st_dev, as fstat gives it
        out.nlink = stx.stx_nlink;
        return out;
    }

    int pid_dirfd_;
    sh::DirOpen fd_dir_;
};

/// The agent's own /proc/<pid>/net tables, once per call, through held directory descriptors.
sh::EndpointJoin read_own_endpoints(int proc_fd) {
    const sh::DirOpen self = sh::open_dir_no_follow_at(proc_fd, std::to_string(::getpid()).c_str());
    const sh::DirOpen net =
        self.opened() ? sh::open_dir_no_follow_at(self.dir.fd(), "net") : sh::DirOpen{};
    const int err = self.opened() ? net.err : self.err;
    return sh::read_endpoint_join([&](const char* table, std::size_t cap) {
        if (!net.opened())
            return sh::RawRead{sh::RawRead::Err::io, err != 0 ? err : EIO, {}};
        return sh::bind_proc_dir(net.dir.fd()).read(table, cap);
    });
}

sh::OpenDescriptorList read_all(std::optional<std::uint32_t> only,
                                std::chrono::steady_clock::time_point started,
                                std::chrono::milliseconds deadline) {
    const sh::DirOpen proc = sh::open_dir_no_follow("/proc");
    if (!proc.opened()) {
        sh::OpenDescriptorList failed;
        failed.list_error = proc.err;
        return failed;
    }
    sh::PidEnumeration listed;
    if (only)
        listed.pids = {*only};
    else
        listed = sh::enumerate_proc_pids(proc.dir.get(), sh::kMaxProcessDetailRows);

    sh::DescriptorBudget budget;
    budget.out_of_time = [started, deadline] {
        return sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
    };
    return sh::assemble_descriptor_list(
        listed, read_own_endpoints(proc.dir.fd()), std::move(budget),
        [&](std::uint32_t pid, sh::DescriptorBudget& left, sh::EndpointJoin& join) {
            // Everything below is read through this one descriptor, so a recycled pid cannot mix in.
            const sh::DirOpen dir =
                sh::open_dir_no_follow_at(proc.dir.fd(), std::to_string(pid).c_str());
            if (!dir.opened()) {
                // A listed pid was shown to the agent. A named pid that /proc answers "no such file"
                // for may be hidden: the mount options say.
                const bool absent = sh::linux_errno_cause(dir.err) == sh::FieldCause::exited;
                return sh::settle_unopened_pid(pid, dir.err,
                                               only && absent ? detail::own_proc_visibility(proc.dir.fd())
                                                              : sh::ProcVisibility::visible);
            }
            PidBinding binding(dir.dir.fd());
            return sh::assemble_linux_descriptors(pid, binding.source(), left, join);
        });
}

#endif

// The driver is instantiated here so every byte the detached thread runs is agent-core text. The
// worker owns the reader it is handed and nothing of the caller's frame is touched after it returns.
OpenDescriptorRead run(std::chrono::milliseconds deadline,
                       std::function<sh::OpenDescriptorList()> reader) {
    OpenDescriptorRead read = bounded_run::run_bounded_read<OpenDescriptorRead>(
        g_open_descriptor_slot, deadline, "open_descriptors", [owned = std::move(reader)] {
            OpenDescriptorRead out;
            out.list = owned();
            return out;
        });
    // Logged by the caller, and only for an answer it has. Count only: no pid, path, handle value
    // or object address leaves this line.
    if (read.status == BoundedStatus::Completed) {
        std::size_t stalled = 0;
        for (const sh::ProcessDescriptors& process : read.list.processes)
            stalled += process.stalled;
        if (stalled != 0)
            spdlog::warn("open_descriptors: {} handles were not described", stalled);
    }
    return read;
}

} // namespace

#if defined(__linux__)
namespace detail {

sh::ProcVisibility own_proc_visibility(int proc_fd) {
    return sh::fs_walk::read_proc_visibility(proc_fd, sh::kMountInfoCap);
}

} // namespace detail
#endif

OpenDescriptorRead read_open_descriptors(std::optional<std::uint32_t> pid,
                                         std::chrono::milliseconds requested) {
    const auto deadline = clamp_open_descriptors_deadline(requested);
    // Read here, before the driver and its slot wait, so the time budget counts that wait.
    const auto started = std::chrono::steady_clock::now();
    return run(deadline, [pid, started, deadline] { return read_all(pid, started, deadline); });
}

OpenDescriptorRead read_open_descriptors_for_test(
    std::chrono::milliseconds deadline, const std::function<sh::OpenDescriptorList()>& reader) {
    return run(deadline, reader);
}

#if defined(__linux__)
sh::ProcessDescriptors read_linux_descriptors_at_for_test(int pid_dirfd, std::uint32_t pid,
                                                          void (*after_open)()) {
    PidBinding binding(pid_dirfd);
    sh::LinuxFdSource source = binding.source();
    // The production order, with the caller's hook between the open and the walk.
    source.list_fds = [&binding, after_open](std::size_t cap) {
        if (const int err = binding.open_fd_dir(); err != 0) {
            sh::LinuxFdList refused;
            refused.err = err;
            return refused;
        }
        if (after_open)
            after_open();
        return binding.walk_fd_dir(cap);
    };
    sh::DescriptorBudget budget;
    return sh::assemble_linux_descriptors(pid, source, budget, sh::EndpointJoin{});
}
#endif

} // namespace yuzu::agent
