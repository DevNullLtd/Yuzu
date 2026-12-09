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
[[nodiscard]] bool is_efivarfs_file(std::uint32_t fs_type, std::uint32_t mode) noexcept {
    return fs_type == kEfivarfsMagic && (mode & kModeTypeMask) == kModeRegular;
}

/// The verdict, drawn from the OS's facts in one place. Every path that is not a whole, checked read ends in a
/// status with no data.
[[nodiscard]] EfiVariableRead judge(EfiOsFacts&& f) {
    using Open = EfiOsFacts::Open;
    EfiVariableRead out;
    if (f.open == Open::not_found) {
        // No firmware interface at all, or a variable the firmware does not hold: absent. UEFI firmware whose efivars
        // directory is not efivarfs (a container's /sys, an unmounted one) never answered: not absent.
        out.status = f.efi_present && f.dir_fs_type != kEfivarfsMagic ? EfiReadStatus::not_efivarfs : EfiReadStatus::absent;
        return out;
    }
    if (f.open == Open::denied) {
        out.status = EfiReadStatus::permission_denied;
        return out;
    }
    if (f.open != Open::opened) {
        out.status = EfiReadStatus::io_error;
        return out;
    }
    if (!is_efivarfs_file(f.fs_type, f.mode)) {
        out.status = EfiReadStatus::not_efivarfs;
        return out;
    }
    if (f.read_failed) {
        out.status = EfiReadStatus::io_error;
        return out;
    }
    if (f.raw.size() < kAttributeBytes) { // an efivarfs file always holds its attributes
        out.status = EfiReadStatus::not_efivarfs;
        return out;
    }
    if (f.raw.size() - kAttributeBytes > kMaxEfiVariableBytes) {
        out.status = EfiReadStatus::too_large;
        return out;
    }
    f.raw.erase(f.raw.begin(), f.raw.begin() + static_cast<std::ptrdiff_t>(kAttributeBytes));
    out.status = EfiReadStatus::ok;
    out.data = std::move(f.raw);
    return out;
}

#if defined(__linux__)

constexpr const char* kEfiDir = "/sys/firmware/efi";
constexpr const char* kEfivarsDir = "/sys/firmware/efi/efivars";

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
[[nodiscard]] EfiOsFacts read_os(EfiVariable var, const EfiSyscalls* test_sys) {
    using Open = EfiOsFacts::Open;
    const EfiSyscalls& sys = test_sys ? *test_sys : kRealSyscalls;
    EfiOsFacts f;
    const std::string path = std::string(kEfivarsDir) + '/' + std::string(detail::efivars_file_name(var));
    int raw;
    do {
        raw = sys.open_path(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    } while (raw < 0 && errno == EINTR);
    const ScopedFd fd{raw}; // the statement after the open: nothing below closes it by hand
    if (!fd) {
        const int err = errno; // ScopedFd's constructor makes no call: this is the open's errno
        f.open = err == ENOENT ? Open::not_found : (err == EACCES || err == EPERM) ? Open::denied : Open::failed;
        if (f.open == Open::not_found) {
            std::uint32_t magic = 0;
            f.efi_present = sys.fs_type_of_path(kEfiDir, &magic) == 0;
            if (f.efi_present && sys.fs_type_of_path(kEfivarsDir, &magic) == 0)
                f.dir_fs_type = magic;
        }
        return f;
    }
    f.open = Open::opened;
    if (sys.fs_type_of_fd(fd.get(), &f.fs_type) != 0)
        f.fs_type = 0;
    if (sys.mode_of_fd(fd.get(), &f.mode) != 0)
        f.mode = 0;
    if (!is_efivarfs_file(f.fs_type, f.mode)) // nothing is read from a descriptor that is not an efivarfs file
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
[[nodiscard]] EfiOsFacts read_os(EfiVariable, const EfiSyscalls*) {
    return {};
}

#endif

struct Answer {
    BoundedStatus status = BoundedStatus::Rejected;
    EfiVariableRead read;
};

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

EfiVariableRead read_efi_variable(EfiVariable var, std::chrono::milliseconds deadline) {
    const detail::EfiOsFn fn = g_test_efi.load();
    const EfiSyscalls* const sys = g_test_syscalls.load();
#if !defined(__linux__)
    if (!fn)
        return {EfiReadStatus::unsupported, {}}; // no OS call, no worker, no privilege change
#endif
    // By value only: after the caller returns, the worker touches nothing but its own copies and the slot.
    Answer answer = win::detail::run_bounded_read<Answer>(g_efi_slot, deadline, "efi_variable", [var, fn, sys]() {
        Answer out;
        out.read = judge(fn ? fn(var) : read_os(var, sys));
        return out;
    });
    if (answer.status != BoundedStatus::Completed)
        return {EfiReadStatus::timed_out, {}}; // a call that did not complete is never an empty ok (ADR-3008 D4)
    return std::move(answer.read);
}

} // namespace yuzu::agent
