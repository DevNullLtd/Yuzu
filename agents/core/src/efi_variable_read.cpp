/**
 * efi_variable_read.cpp -- read_efi_variable() (yuzu/agent/efi_variable_read.hpp): the bounded shell, with its own
 * single-flight slot, around one open and one whole read of a fixed efivarfs file. The worker runs entirely on the
 * agent-core thread: it owns the descriptor it opens (a ScopedFd built on the statement after the open) and returns
 * copied bytes only. The shell is the one win_bounded_run.hpp provides, as in file_content_read.cpp: portable, so
 * the verdict below is the same text on every OS.
 */

#include <yuzu/agent/efi_variable_read.hpp>

#include "win_bounded_run.hpp"

#if defined(__linux__)
#include <yuzu/agent/scoped_fd.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <cerrno>
#include <string>
#endif

#include <atomic>
#include <utility>

namespace yuzu::agent {

namespace {

using detail::EfiOsFacts;
using detail::EfiSyscalls;

// Process-wide: one variable read in flight.
SingleFlightSlot& g_efi_slot = win::detail::new_slot();

std::atomic<detail::EfiOsFn> g_test_efi{nullptr};
std::atomic<const EfiSyscalls*> g_test_syscalls{nullptr};

/// EFIVARFS_MAGIC (linux/magic.h): the filesystem a variable's file must be on.
constexpr std::uint32_t kEfivarfsMagic = 0xde5e81e4;
/// S_IFMT and S_IFREG, spelt out so the verdict compiles and is tested on every OS.
constexpr std::uint32_t kModeTypeMask = 0170000;
constexpr std::uint32_t kModeRegular = 0100000;
/// efivarfs puts the variable's u32 attributes in front of its data.
constexpr std::size_t kAttributeBytes = 4;

/// The two checks a descriptor must pass before a byte is read from it.
[[nodiscard]] bool is_efivarfs(std::uint32_t fs_type) noexcept {
    return fs_type == kEfivarfsMagic;
}
[[nodiscard]] bool is_regular(std::uint32_t mode) noexcept {
    return (mode & kModeTypeMask) == kModeRegular;
}

/// The verdict, drawn from the OS's facts in one place. Every path that is not a whole, checked read ends in a
/// status with no data. `status` is the driver's and is set by the caller of the bounded run.
[[nodiscard]] EfiVariableRead judge(EfiOsFacts&& f) {
    EfiVariableRead out;
    if (!f.opened) {
        out.variable = detail::classify_open_failure(f.open_errno, f.efi_dir_exists, f.efivars_is_efivarfs,
                                                     f.firmware_is_sysfs);
        return out;
    }
    if (!is_efivarfs(f.fs_type)) {
        out.variable = EfiVariableStatus::surface_unavailable;
        return out;
    }
    if (!is_regular(f.mode) || f.read_failed || f.raw.size() < kAttributeBytes) {
        // not a regular file, a failed read, or a file too short for the attributes an efivarfs file always holds
        out.variable = EfiVariableStatus::failed;
        return out;
    }
    if (f.raw.size() - kAttributeBytes > kMaxEfiVariableBytes) {
        out.variable = EfiVariableStatus::too_large;
        return out;
    }
    f.raw.erase(f.raw.begin(), f.raw.begin() + static_cast<std::ptrdiff_t>(kAttributeBytes));
    out.variable = EfiVariableStatus::ok;
    out.data = std::move(f.raw);
    return out;
}

#if defined(__linux__)

constexpr const char* kFirmwareDir = "/sys/firmware";
constexpr const char* kEfiDir = "/sys/firmware/efi";
constexpr const char* kEfivarsDir = "/sys/firmware/efi/efivars";
/// SYSFS_MAGIC (linux/magic.h): the filesystem /sys/firmware is when the kernel's own firmware tree is visible.
constexpr std::uint32_t kSysfsMagic = 0x62656572;

/// The real calls. A function writes through its out-parameter only when it succeeds.
const EfiSyscalls kRealSyscalls{
    [](const char* path, int flags) { return ::open(path, flags); },
    [](int fd, std::uint32_t* magic) {
        struct statfs fs{};
        if (::fstatfs(fd, &fs) != 0)
            return -1;
        *magic = static_cast<std::uint32_t>(fs.f_type);
        return 0;
    },
    [](int fd, std::uint32_t* st_mode) {
        struct stat st{};
        if (::fstat(fd, &st) != 0)
            return -1;
        *st_mode = static_cast<std::uint32_t>(st.st_mode);
        return 0;
    },
    [](int fd, void* buf, std::size_t n) { return static_cast<std::ptrdiff_t>(::read(fd, buf, n)); },
    [](const char* path, std::uint32_t* magic) {
        struct statfs fs{};
        if (::statfs(path, &fs) != 0)
            return -1;
        *magic = static_cast<std::uint32_t>(fs.f_type);
        return 0;
    },
};

/// One variable, read on the worker, through `test_sys` when a test installed one. Gathers the facts and judges
/// nothing: the verdict is judge().
[[nodiscard]] EfiOsFacts read_os(EfiVar var, const EfiSyscalls* test_sys) {
    const EfiSyscalls& sys = test_sys ? *test_sys : kRealSyscalls;
    EfiOsFacts f;
    const std::string path = std::string(kEfivarsDir) + '/' + std::string(detail::efivars_file_name(var));
    int raw;
    do {
        raw = sys.open_path(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    } while (raw < 0 && errno == EINTR);
    const ScopedFd fd{raw}; // the statement after the open: nothing below closes it by hand
    if (!fd) {
        f.open_errno = errno; // ScopedFd's constructor makes no call: this is the open's errno, taken before any probe
        if (f.open_errno == ENOENT) { // the only errno the probes matter for (classify_open_failure)
            std::uint32_t magic = 0;
            f.efi_dir_exists = sys.fs_type_of_path(kEfiDir, &magic) == 0;
            f.efivars_is_efivarfs =
                f.efi_dir_exists && sys.fs_type_of_path(kEfivarsDir, &magic) == 0 && is_efivarfs(magic);
            f.firmware_is_sysfs =
                !f.efi_dir_exists && sys.fs_type_of_path(kFirmwareDir, &magic) == 0 && magic == kSysfsMagic;
        }
        return f;
    }
    f.opened = true;
    if (sys.fs_type_of_fd(fd.get(), &f.fs_type) != 0)
        f.fs_type = 0;
    if (sys.mode_of_fd(fd.get(), &f.mode) != 0)
        f.mode = 0;
    if (!is_efivarfs(f.fs_type) || !is_regular(f.mode)) // nothing is read from a descriptor that is not an efivarfs file
        return f;
    // One octet past the cap, so a variable of exactly the cap reads whole and one octet more is seen as too large.
    f.raw.resize(kAttributeBytes + kMaxEfiVariableBytes + 1);
    std::size_t have = 0;
    while (have < f.raw.size()) {
        const std::ptrdiff_t n = sys.read_fd(fd.get(), f.raw.data() + have, f.raw.size() - have);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            f.read_failed = true;
            break;
        }
        if (n == 0)
            break;
        have += static_cast<std::size_t>(n);
    }
    f.raw.resize(have);
    return f;
}

#else

// Never reached: read_efi_variable answers `unsupported` before a worker starts, unless a test installed a function.
[[nodiscard]] EfiOsFacts read_os(EfiVar, const EfiSyscalls*) {
    return {};
}

#endif

} // namespace

namespace detail {

void set_efi_os_for_test(EfiOsFn fn, bool enable) noexcept {
    g_test_efi.store(enable ? fn : nullptr);
}

void set_efi_syscalls_for_test(const EfiSyscalls* sys, bool enable) noexcept {
    g_test_syscalls.store(enable ? sys : nullptr);
}

} // namespace detail

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

EfiVariableRead read_efi_variable(EfiVar which, std::chrono::milliseconds deadline) {
    const detail::EfiOsFn fn = g_test_efi.load();
    const EfiSyscalls* const sys = g_test_syscalls.load();
#if !defined(__linux__)
    if (!fn)
        return {BoundedStatus::Completed, EfiVariableStatus::unsupported, {}}; // no OS call, worker or privilege change
#endif
    // By value only: after the caller returns, the worker touches nothing but its own copies and the slot. The
    // bounded run sets `status` to the driver's own answer; a call that did not complete keeps the fail-closed
    // `variable` and no data (ADR-3008 D4).
    return win::detail::run_bounded_read<EfiVariableRead>(g_efi_slot, deadline, "efi_variable", [which, fn, sys]() {
        return judge(fn ? fn(which) : read_os(which, sys));
    });
}

} // namespace yuzu::agent
