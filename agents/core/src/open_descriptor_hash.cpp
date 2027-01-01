/**
 * open_descriptor_hash.cpp -- hash_open_descriptor() (yuzu/agent/open_descriptor_hash.hpp): the bounded shell,
 * with its own single-flight slot, around the hash of the file behind one descriptor of another process. The
 * worker runs entirely on the agent-core thread: it owns copies of the request and every descriptor or handle it
 * opens, and returns copied values only.
 */

#include <yuzu/agent/open_descriptor_hash.hpp>

#include "open_descriptor_hash_internal.hpp"
#include "open_descriptor_hash_seam.hpp"
#include "bounded_run.hpp"

#include <image_hash_cache.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>

#if defined(__linux__)
#include "open_descriptor_proc_visibility.hpp"

#include <yuzu/agent/scoped_fd.hpp>

#include <open_descriptors_macos.hpp>
#include <open_descriptors_model.hpp>
#include <posix_secure_read.hpp>
#include <proc_stat.hpp>
#include <proc_visibility.hpp>
#include <process_detail.hpp>

#include <cerrno>
#include <cstdio>

#include <fcntl.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <fs_walk_posix.hpp>
#include <macos_dataless_off.hpp>
#include <posix_secure_read.hpp>

#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/resource.h>

#include <cerrno>
#include <climits>
#include <cstring>
#include <vector>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "open_descriptor_reopen_win.hpp"
#include "win_held_file.hpp"

#include <array>
#include <cstddef>
#endif

namespace yuzu::agent {

namespace {

namespace sh = yuzu::shared;

// Process-wide: one hash in flight.
SingleFlightSlot& g_descriptor_hash_slot = bounded_run::new_slot();

// The macOS test switch: the worker behaves as if switching dataless materialisation off had failed.
std::atomic<bool> g_dataless_guard_failure{false};

/// The digests of ONE action: the cache of agents/shared/image_hash_cache.hpp, keyed on the identity of the file
/// the data open returned, and the action token that owns it. Another token empties it before it is asked, and a
/// request with token 0 neither reads nor writes it. Core-owned, never destroyed (an abandoned worker can outlive
/// every static), and reached only from a worker; its own mutex covers workers of separate slots in a test.
class ActionCache {
public:
    void adopt(std::uint64_t token) {
        const std::lock_guard lock{mu_};
        if (token == 0 || token == token_)
            return;
        cache_.clear();
        token_ = token;
    }
    [[nodiscard]] std::optional<std::string> lookup(std::uint64_t token, const std::string& key) const {
        const std::lock_guard lock{mu_};
        return token != 0 && token == token_ ? cache_.get(key) : std::nullopt;
    }
    void remember(std::uint64_t token, const std::string& key, const std::string& hex) {
        const std::lock_guard lock{mu_};
        if (token != 0 && token == token_)
            cache_.put(key, hex);
    }

private:
    mutable std::mutex mu_;
    std::uint64_t token_ = 0;
    sh::ImageHashCache cache_;
};

ActionCache& g_action_cache = *new ActionCache;

// The next token of new_descriptor_hash_action_token. It starts at 1 and counts up, so it answers 0 never and
// repeats never in the life of the process (2^64 calls are not made).
std::atomic<std::uint64_t> g_next_action_token{1};

/// The flow of one request over a source, on the worker: the OS legs bind a source and call this. The cache is
/// asked inside the flow, after the data open and its checks and before the first read.
[[nodiscard]] DescriptorHashRead run_pinned(const sh::DescriptorHashSource& source, const DescriptorHashRequest& request,
                                            std::chrono::steady_clock::time_point stop_at) {
    const std::uint64_t token = request.action_token;
    const sh::DescriptorHashCache cache = detail::action_cache_hooks(token);
    const sh::StableHash hashed =
        sh::hash_pinned_descriptor(source, request.start_token, request.descriptor, request.expected_object_id,
                                   request.max_bytes, stop_at, token != 0 ? &cache : nullptr,
                                   request.expected_object_dev);
    DescriptorHashRead out;
    out.outcome = hashed.outcome;
    out.error = hashed.err;
    out.hex = hashed.hex;
    out.bytes = hashed.bytes;
    out.identity = sh::file_stamp_of(hashed.facts);
    out.from_cache = hashed.from_cache;
    return out;
}

[[nodiscard]] DescriptorHashRead refusal(sh::DescriptorHashOutcome outcome, int error = 0) {
    DescriptorHashRead out;
    out.outcome = outcome;
    out.error = error;
    return out;
}

#if defined(__linux__)

/// The calls of one request on Linux, over one /proc/<pid> held open. The descriptor is first PINNED: an `O_PATH`
/// descriptor on the object, which grants no right to read it, so every judgement is made on the object itself and
/// a device or FIFO is never opened. The one data open is then made through the pin, as a new open file
/// description with a position of its own, so the target's file position is never touched. Every descriptor is a
/// guard built straight after the call that returned it.
class LinuxHashBinding {
public:
    explicit LinuxHashBinding(sh::DirOpen pid_dir) : pid_dir_(std::move(pid_dir)) {}
    LinuxHashBinding(const LinuxHashBinding&) = delete;
    LinuxHashBinding& operator=(const LinuxHashBinding&) = delete;

    /// The source of the flow over this binding. It borrows the binding, which outlives the flow.
    sh::DescriptorHashSource source() {
        return {.start_token = [this] { return start_token(); },
                .pin = [this](std::uint64_t number) { return pin(number); },
                .wall_seconds = [] { return sh::wall_clock_seconds(); },
                .open_data = [this] { return open_data(); },
                .read = [this](std::span<unsigned char> buf) -> std::ptrdiff_t {
                    return static_cast<std::ptrdiff_t>(sh::posix_read_retrying(data_.get(), buf.data(), buf.size()));
                },
                .restat = [this] { return sh::posix_file_facts(data_.get()); }};
    }

private:
    /// The start ticks of the process, read through the held directory.
    sh::DescriptorHashSource::Token start_token() {
        sh::DescriptorHashSource::Token out;
        const sh::FileRead file = sh::read_file_no_follow_at(pid_dir_.dir.fd(), "stat", sh::kStatCap);
        if (!file.ok()) {
            out.err = file.error == sh::ReadError::io && file.err != 0 ? file.err : EIO;
            return out;
        }
        const auto started = sh::parse_stat_start_ticks(file.data);
        if (!started)
            out.err = EIO;
        else
            out.token = *started;
        return out;
    }

    sh::DescriptorHashSource::Pin pin(std::uint64_t number) {
        sh::DescriptorHashSource::Pin out;
        if (!fd_dir_.opened()) {
            fd_dir_ = sh::open_dir_no_follow_at(pid_dir_.dir.fd(), "fd");
            if (!fd_dir_.opened()) {
                // A process that is gone has no fd directory: that is not a closed descriptor.
                out.err = fd_dir_.err == ENOENT ? ESRCH : fd_dir_.err != 0 ? fd_dir_.err : EIO;
                return out;
            }
        }
        const std::string name = std::to_string(number);
        const int opened = sh::detail::openat_retry(fd_dir_.dir.fd(), name.c_str(), O_PATH | O_CLOEXEC);
        const int open_err = opened >= 0 ? 0 : errno;
        pin_.reset(opened);
        if (open_err != 0) {
            out.err = open_err;
            return out;
        }
        out.facts = sh::posix_file_facts(pin_.get());
        if (out.facts.err != 0) {
            out.err = out.facts.err;
            return out;
        }
        std::string target(4096, '\0');
        const ssize_t length = ::readlink(own_path().c_str(), target.data(), target.size());
        if (length < 0) {
            out.err = errno;
            return out;
        }
        target.resize(static_cast<std::size_t>(length));
        out.name = std::move(target);
        out.fs_trusted = sh::posix_fs_trusted(pin_.get());
        return out;
    }

    sh::DescriptorHashSource::Data open_data() {
        sh::DescriptorHashSource::Data out;
        int opened = -1;
        do {
            opened = ::open(own_path().c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        } while (opened < 0 && errno == EINTR);
        const int open_err = opened >= 0 ? 0 : errno;
        data_.reset(opened);
        if (open_err != 0) {
            out.err = open_err;
            return out;
        }
        out.facts = sh::posix_file_facts(data_.get());
        out.err = out.facts.err;
        return out;
    }

    /// The agent's own name for the pin: /proc/self/fd/<pin> reaches the object the pin holds.
    [[nodiscard]] std::string own_path() const { return "/proc/self/fd/" + std::to_string(pin_.get()); }

    sh::DirOpen pid_dir_;
    sh::DirOpen fd_dir_;
    ScopedFd pin_;
    ScopedFd data_;
};

/// The hash on Linux, until `stop_at`: /proc/<pid> held open (never followed through a link), then the flow.
[[nodiscard]] DescriptorHashRead hash_descriptor_os(const DescriptorHashRequest& request,
                                                    std::chrono::steady_clock::time_point stop_at,
                                                    [[maybe_unused]] bool dataless_guard_failed) {
    const sh::DirOpen proc = sh::open_dir_no_follow("/proc");
    if (!proc.opened())
        return refusal(sh::DescriptorHashOutcome::failed, proc.err != 0 ? proc.err : EIO);
    sh::DirOpen pid_dir = sh::open_dir_no_follow_at(proc.dir.fd(), std::to_string(request.pid).c_str());
    if (!pid_dir.opened()) {
        // "No such file" is a process that is gone and one that /proc hides from this account: it is `exited`
        // only where /proc shows every account's processes.
        const int err = pid_dir.err != 0 ? pid_dir.err : EIO;
        return refusal(err == ENOENT && detail::own_proc_visibility(proc.dir.fd()) != sh::ProcVisibility::visible
                           ? sh::DescriptorHashOutcome::exited_or_hidden
                           : sh::posix_hash_outcome(sh::HashStage::process, err),
                       err);
    }
    LinuxHashBinding binding(std::move(pid_dir));
    return run_pinned(binding.source(), request, stop_at);
}

#elif defined(__APPLE__)

/// The calls of one request on macOS, over libproc. libproc hands out no handle to a descriptor of another
/// process, so the pin is only an identity: the device, inode and type of the vnode record. The data open is
/// made by the path that record names, through the checked opener (no link followed at any component, the leaf
/// opened without blocking), and the flow compares what it opened with the pin by device and inode before it
/// reads. The process is held by its start stamp: read first, and again after the pin, so a pid that was
/// recycled between them is a process that is gone.
class MacHashBinding {
public:
    explicit MacHashBinding(int pid) : pid_(pid) {}
    MacHashBinding(const MacHashBinding&) = delete;
    MacHashBinding& operator=(const MacHashBinding&) = delete;

    /// The source of the flow over this binding. It borrows the binding, which outlives the flow.
    sh::DescriptorHashSource source() {
        return {.start_token = [this] { return start_token(); },
                .pin = [this](std::uint64_t number) { return pin(number); },
                .wall_seconds = [] { return sh::wall_clock_seconds(); },
                .open_data = [this] { return open_data(); },
                .read = [this](std::span<unsigned char> buf) -> std::ptrdiff_t {
                    return static_cast<std::ptrdiff_t>(sh::posix_read_retrying(data_fd(), buf.data(), buf.size()));
                },
                .restat = [this] { return sh::posix_file_facts(data_fd()); },
                .pin_is_identity_only = true,
                .data_fs_trusted = [this] { return sh::posix_fs_trusted(data_fd()); }};
    }

private:
    struct Life {
        int err{0};
        std::uint64_t start{0};
        std::uint64_t exit{0};
    };

    /// proc_pid_rusage: the start stamp, and the exit stamp, which is non-zero for a process that has exited and
    /// is not yet reaped.
    [[nodiscard]] Life life() const {
        rusage_info_v0 info{};
        errno = 0;
        if (::proc_pid_rusage(pid_, RUSAGE_INFO_V0, reinterpret_cast<rusage_info_t*>(&info)) != 0)
            return {bounded_run::failed_errno(), 0, 0};
        return {0, info.ri_proc_start_abstime, info.ri_proc_exit_abstime};
    }

    sh::DescriptorHashSource::Token start_token() {
        sh::DescriptorHashSource::Token out;
        const Life now = life();
        if (now.err != 0 || now.exit != 0) {
            out.err = now.err != 0 ? now.err : ESRCH;
            return out;
        }
        first_start_ = now.start;
        out.token = now.start;
        return out;
    }

    /// Whether the process lists `fd` as something other than a file (a pipe, a socket, a kqueue): that is a
    /// descriptor that cannot be hashed, not one that is closed.
    [[nodiscard]] bool lists_non_file(int fd) const {
        const int bytes = ::proc_pidinfo(pid_, PROC_PIDLISTFDS, 0, nullptr, 0);
        if (bytes <= 0)
            return false;
        // Room beyond the probe: the table can grow between the two calls.
        std::vector<proc_fdinfo> table(static_cast<std::size_t>(bytes) / PROC_PIDLISTFD_SIZE + 16);
        const int filled =
            ::proc_pidinfo(pid_, PROC_PIDLISTFDS, 0, table.data(), static_cast<int>(table.size() * PROC_PIDLISTFD_SIZE));
        if (filled <= 0)
            return false;
        const std::size_t count = (std::min)(static_cast<std::size_t>(filled) / PROC_PIDLISTFD_SIZE, table.size());
        return std::any_of(table.begin(), table.begin() + static_cast<std::ptrdiff_t>(count), [fd](const proc_fdinfo& e) {
            return e.proc_fd == fd && e.proc_fdtype != PROX_FDTYPE_VNODE;
        });
    }

    sh::DescriptorHashSource::Pin pin(std::uint64_t number) {
        sh::DescriptorHashSource::Pin out;
        if (number > static_cast<std::uint64_t>(INT_MAX)) {
            out.err = EBADF;
            return out;
        }
        const int fd = static_cast<int>(number);
        vnode_fdinfowithpath info{};
        errno = 0;
        const int got = ::proc_pidfdinfo(pid_, fd, PROC_PIDFDVNODEPATHINFO, &info, sizeof info);
        int err = got >= static_cast<int>(sizeof info) ? 0 : bounded_run::failed_errno();
        if (err == EBADF && lists_non_file(fd))
            err = ENXIO; // not a file: the flow answers `not_regular`
        const Life after = life();
        if (after.err != 0 || after.exit != 0 || after.start != first_start_) {
            out.err = after.err != 0 ? after.err : ESRCH;
            return out;
        }
        if (err != 0) {
            out.err = err;
            return out;
        }
        const auto& st = info.pvip.vip_vi.vi_stat;
        out.facts = {.err = 0,
                     .mode = st.vst_mode,
                     .dev = sh::mac_device_identity(st.vst_dev),
                     .ino = st.vst_ino,
                     .size = static_cast<std::uint64_t>(st.vst_size),
                     .mtime_s = st.vst_mtime,
                     .mtime_ns = st.vst_mtimensec,
                     .ctime_s = st.vst_ctime,
                     .ctime_ns = st.vst_ctimensec};
        // A path that fills the buffer may have been cut: it names no file to open.
        const std::size_t length = ::strnlen(info.pvip.vip_path, sizeof info.pvip.vip_path);
        if (length + 1 < sizeof info.pvip.vip_path)
            path_.assign(info.pvip.vip_path, length);
        out.name = path_;
        out.named_fork = sh::names_named_fork(path_);
        return out;
    }

    sh::DescriptorHashSource::Data open_data() {
        sh::DescriptorHashSource::Data out;
        auto opened = sh::fs_walk::PosixFs{}.open_checked_detail(path_);
        if (!opened) {
            out.err = opened.error().err;
            out.refused = sh::checked_open_outcome(opened.error().status);
            return out;
        }
        data_ = std::move(*opened);
        out.facts = sh::posix_file_facts(data_->file.fd());
        out.err = out.facts.err;
        return out;
    }

    [[nodiscard]] int data_fd() const noexcept { return data_ ? data_->file.fd() : -1; }

    int pid_;
    std::uint64_t first_start_{0};
    std::string path_;
    std::optional<sh::FileOpen> data_;
};

/// The hash on macOS, until `stop_at`. Dataless materialisation is switched OFF for this worker thread from
/// before the first libproc call until after the last read, because a dataless file could otherwise be downloaded
/// inside a read the deadline cannot interrupt: a guard that did not engage answers `failed` before anything is
/// asked or opened.
[[nodiscard]] DescriptorHashRead hash_descriptor_os(const DescriptorHashRequest& request,
                                                    std::chrono::steady_clock::time_point stop_at,
                                                    bool dataless_guard_failed) {
    const sh::DatalessMaterializationOff dataless;
    if (!dataless.engaged() || dataless_guard_failed)
        return refusal(sh::DescriptorHashOutcome::failed);
    if (request.pid > static_cast<std::uint32_t>(INT_MAX)) // no process has this number
        return refusal(sh::DescriptorHashOutcome::exited, ESRCH);
    MacHashBinding binding(static_cast<int>(request.pid));
    return run_pinned(binding.source(), request, stop_at);
}

#elif defined(_WIN32)

/// The cause a hash of the held file ended with, as a descriptor outcome. A refusal for rights or for another
/// holder keeps its own cause; the open and the read that failed for another reason are `read_failed` (the
/// caller keeps the code).
[[nodiscard]] constexpr sh::DescriptorHashOutcome descriptor_outcome_of(win::HandleHashOutcome why) noexcept {
    using H = win::HandleHashOutcome;
    using D = sh::DescriptorHashOutcome;
    switch (why) {
    case H::ok: return D::ok;
    case H::oversize: return D::too_large;
    case H::not_regular:
    case H::link: return D::not_regular;
    case H::placeholder: return D::placeholder;
    case H::changed: return D::changed;
    case H::sharing_violation: return D::sharing_violation;
    case H::access_denied: return D::permission_denied;
    case H::timeout: return D::timeout;
    case H::read_failed:
    case H::reopen_failed: return D::read_failed;
    case H::unsupported: return D::unsupported;
    case H::cancelled:
    case H::unknown: return D::failed;
    }
    return D::failed;
}

/// The longest name the OS can give a file, in UTF-16 units: the buffer for a name is this size and is never resized.
constexpr std::size_t kMaxNameUnits = 32768;

/// Why the agent's own handle (the attribute-only reopen) is not hashed, from what the handle says about itself
/// and before any data-right open or cache lookup; nothing when it may be. In this order: a request that carries
/// no file index or no volume serial (0), or a file whose index or volume is not the one the listing saw, is
/// `descriptor_reused`; a
/// name that is not the file's default data stream is `named_stream`; a volume that is not NTFS is
/// `unverifiable_filesystem` (a remote volume was refused by the reopen). A query that fails, or a name that does
/// not fit, is `failed` with its code.
[[nodiscard]] std::optional<DescriptorHashRead> refuse_own_handle(HANDLE own, std::uint64_t expected_object_id,
                                                         std::uint64_t expected_object_dev) {
    // A listing that read no file index or no volume serial names no file to compare (an index is unique on one
    // volume only): the handle is refused, never hashed unchecked.
    if (expected_object_id == 0 || expected_object_dev == 0)
        return refusal(sh::DescriptorHashOutcome::descriptor_reused);
    BY_HANDLE_FILE_INFORMATION file{};
    if (!::GetFileInformationByHandle(own, &file))
        return refusal(sh::DescriptorHashOutcome::failed, static_cast<int>(::GetLastError()));
    const std::uint64_t index = (std::uint64_t{file.nFileIndexHigh} << 32) | file.nFileIndexLow;
    if (!sh::same_listed_object(index, file.dwVolumeSerialNumber, expected_object_id, expected_object_dev))
        return refusal(sh::DescriptorHashOutcome::descriptor_reused);

    alignas(FILE_NAME_INFO) std::array<unsigned char, sizeof(FILE_NAME_INFO) + kMaxNameUnits * sizeof(WCHAR)> buffer{};
    if (!::GetFileInformationByHandleEx(own, FileNameInfo, buffer.data(), static_cast<DWORD>(buffer.size())))
        return refusal(sh::DescriptorHashOutcome::failed, static_cast<int>(::GetLastError()));
    const auto* info = reinterpret_cast<const FILE_NAME_INFO*>(buffer.data());
    if (info->FileNameLength % sizeof(WCHAR) != 0 || info->FileNameLength > kMaxNameUnits * sizeof(WCHAR))
        return refusal(sh::DescriptorHashOutcome::failed, static_cast<int>(ERROR_INSUFFICIENT_BUFFER));
    std::u16string name;
    for (std::size_t i = 0; i < info->FileNameLength / sizeof(WCHAR); ++i)
        name.push_back(static_cast<char16_t>(info->FileName[i]));
    if (!sh::names_default_stream(name))
        return refusal(sh::DescriptorHashOutcome::named_stream);

    wchar_t volume[MAX_PATH + 1] = {};
    if (!::GetVolumeInformationByHandleW(own, nullptr, 0, nullptr, nullptr, nullptr, volume,
                                         static_cast<DWORD>(std::size(volume))))
        return refusal(sh::DescriptorHashOutcome::failed, static_cast<int>(::GetLastError()));
    std::string volume_name;
    for (const wchar_t* c = volume; *c != L'\0'; ++c)
        volume_name.push_back(*c < 0x80 ? static_cast<char>(*c) : '?');
    if (!sh::stamp_trusted_windows_volume(volume_name))
        return refusal(sh::DescriptorHashOutcome::unverifiable_filesystem);

    return std::nullopt;
}

/// The hash on Windows, until `stop_at`: the attribute-only reopen of the listed handle is the one call that
/// reaches into the other process (it runs in open_descriptor_read_win.cpp); every decision after it is made on
/// the agent's own handle. The cache is asked inside the shared hash body, after the data-right open and its
/// checks, keyed on the identity of the file that open returned.
[[nodiscard]] DescriptorHashRead hash_descriptor_os(const DescriptorHashRequest& request,
                                                    std::chrono::steady_clock::time_point stop_at,
                                                    [[maybe_unused]] bool dataless_guard_failed) {
    const detail::ReopenedFile reopened =
        detail::reopen_descriptor_file(request.pid, request.start_token, request.descriptor, stop_at);
    if (reopened.outcome != sh::DescriptorHashOutcome::ok)
        return refusal(sh::identity_change_first(reopened.outcome, request.expected_object_id),
                       static_cast<int>(reopened.win32));
    const HANDLE own = reopened.file.get();
    return detail::hash_own_file_handle(own, request, stop_at);
}

#else

/// The worker's body on a platform with no leg: a refusal with its own cause, never an empty success.
[[nodiscard]] DescriptorHashRead hash_descriptor_os([[maybe_unused]] const DescriptorHashRequest& request,
                                                    [[maybe_unused]] std::chrono::steady_clock::time_point stop_at,
                                                    [[maybe_unused]] bool dataless_guard_failed) {
    return refusal(sh::DescriptorHashOutcome::unsupported);
}

#endif

// The driver is instantiated here so every byte the detached thread runs is agent-core text. The worker owns the
// request and the body; nothing of the caller's frame is touched after the call returns.
DescriptorHashRead run(SingleFlightSlot& slot, std::chrono::steady_clock::time_point started,
                       std::chrono::milliseconds deadline, DescriptorHashRequest request, DescriptorHashBody body) {
    // At most the longest deadline: the sum below cannot overflow the clock, whatever the caller passed.
    deadline = std::clamp(deadline, std::chrono::milliseconds{0}, kDescriptorHashDeadlineCeiling);
    request.max_bytes = (std::min)(request.max_bytes, kDescriptorHashByteCeiling);
    const auto stop_at = started + deadline;
    return bounded_run::run_bounded_read<DescriptorHashRead>(
        slot, deadline, "descriptor_hash",
        [request, stop_at, owned = std::move(body)] { return owned(request, stop_at); });
}

} // namespace

namespace detail {

DescriptorHashRead run_on_descriptor_hash_slot(std::chrono::steady_clock::time_point started,
                                               std::chrono::milliseconds deadline,
                                               const DescriptorHashRequest& request,
                                               DescriptorHashBody body) {
    return run(g_descriptor_hash_slot, started, deadline, request, std::move(body));
}

sh::DescriptorHashCache action_cache_hooks(std::uint64_t token) {
    g_action_cache.adopt(token);
    return {.lookup = [token](const sh::PosixFileFacts& data) {
                return g_action_cache.lookup(token, sh::descriptor_identity_key(data));
            },
            .remember = [token](const sh::PosixFileFacts& data, const std::string& hex) {
                g_action_cache.remember(token, sh::descriptor_identity_key(data), hex);
            }};
}

#if defined(_WIN32)
DescriptorHashRead hash_own_file_handle(HANDLE own, const DescriptorHashRequest& request,
                                        std::chrono::steady_clock::time_point stop_at) {
    if (auto refused = refuse_own_handle(own, request.expected_object_id, request.expected_object_dev))
        return *refused;

    g_action_cache.adopt(request.action_token);
    const std::uint64_t token = request.action_token;
    bool from_cache = false; // the hooks run on this thread, inside the call below
    const win::detail::HeldHashCache cache{
        .lookup = [token, &from_cache](const sh::fs_read::FileStamp& stamp) {
            auto hit = g_action_cache.lookup(token, sh::descriptor_identity_key(stamp));
            from_cache = hit.has_value();
            return hit;
        },
        .store = [token](const sh::fs_read::FileStamp& stamp, const std::string& hex) {
            g_action_cache.remember(token, sh::descriptor_identity_key(stamp), hex);
        }};
    const win::HandleHashResult hashed =
        win::detail::hash_held_file_on_worker(own, request.max_bytes, stop_at, nullptr, token != 0 ? &cache : nullptr);
    DescriptorHashRead out;
    out.outcome = descriptor_outcome_of(hashed.outcome);
    out.error = static_cast<int>(hashed.os_error);
    out.bytes = hashed.bytes_hashed;
    if (out.outcome == sh::DescriptorHashOutcome::ok) {
        out.hex = hashed.hex;
        out.identity = hashed.stamp;
        out.from_cache = from_cache;
    }
    return out;
}
#endif

} // namespace detail

DescriptorHashRead hash_open_descriptor(const DescriptorHashRequest& request, std::chrono::milliseconds deadline) {
    // Read here, before the driver and its slot wait, so the deadline counts that wait.
    const auto started = std::chrono::steady_clock::now();
    return run(g_descriptor_hash_slot, started, deadline, request,
               [guard_fails = g_dataless_guard_failure.load()](const DescriptorHashRequest& asked,
                                                               std::chrono::steady_clock::time_point stop_at) {
                   return hash_descriptor_os(asked, stop_at, guard_fails);
               });
}

namespace detail {

void set_descriptor_hash_dataless_guard_failure_for_test(bool fail) noexcept {
    g_dataless_guard_failure.store(fail);
}

} // namespace detail

DescriptorHashRead hash_open_descriptor_for_test(SingleFlightSlot& slot, const DescriptorHashBody& body,
                                                 const DescriptorHashRequest& request,
                                                 std::chrono::milliseconds deadline) {
    return run(slot, std::chrono::steady_clock::now(), deadline, request, body);
}

DescriptorHashRead hash_pinned_source_for_test(SingleFlightSlot& slot, const sh::DescriptorHashSource& source,
                                               const DescriptorHashRequest& request,
                                               std::chrono::milliseconds deadline) {
    return run(slot, std::chrono::steady_clock::now(), deadline, request,
               [source](const DescriptorHashRequest& asked, std::chrono::steady_clock::time_point stop_at) {
                   return run_pinned(source, asked, stop_at);
               });
}

std::uint64_t new_descriptor_hash_action_token() {
    return g_next_action_token.fetch_add(1, std::memory_order_relaxed);
}

} // namespace yuzu::agent
