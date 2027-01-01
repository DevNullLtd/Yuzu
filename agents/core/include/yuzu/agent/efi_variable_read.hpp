#pragma once

/**
 * efi_variable_read.hpp -- agent core's bounded read of ONE UEFI firmware variable of a closed set (the Secure Boot
 * keys and databases and the shim's MOK lists): a variable in, its copied data out. The open and the read of an
 * efivarfs file go to the firmware's runtime services and have no timeout of their own (a wedged firmware or a
 * stalled kernel path), so they run on an agent-core worker behind the single-flight driver, with a process-wide
 * slot of its own, and the caller gets its thread back within the deadline it passes (ADR-3008 D1, D2).
 *
 * THE CLOSED SET. The caller names a variable by `EfiVar`; this call maps it to its fixed file under
 * /sys/firmware/efi/efivars. No caller passes a path or a name, so no caller-supplied text reaches the open. The
 * six names and their GUIDs are in detail::efivars_file_name.
 *
 * THE WORKER OWNS THE DESCRIPTOR (ADR-3008 D3). Linux: the file is opened O_RDONLY | O_NOFOLLOW | O_NONBLOCK |
 * O_NOCTTY | O_CLOEXEC (the flags of a read of a fixed path, posix_secure_read.hpp), the descriptor is owned by a
 * ScopedFd from the statement after the open, and the worker closes it on its own thread when it returns. The caller
 * receives copied bytes. The open is NOT closed by the caller, and nothing the worker opened outlives it. No privilege
 * is enabled or changed: the read is made with whatever the agent already holds.
 *
 * TWO ANSWERS. `status` is the single-flight driver's own BoundedStatus, unchanged (TimedOut, Busy, Abandoned and
 * Rejected are four causes, not one timeout: ADR-3008 D4). `variable` and `data` mean something only when `status`
 * is Completed; a call that did not complete carries `variable` failed and no data, never an empty ok.
 *
 * WHAT IS ANSWERED. A failed open is classified by detail::classify_open_failure from the open's errno and three
 * probes. A descriptor is judged before it is read: fstatfs must report efivarfs (a bind mount, a container's /sys or
 * another filesystem answering at that path is `surface_unavailable`) and fstat must report a regular file. The read
 * is one whole-variable read into a buffer capped at kMaxEfiVariableBytes of data (plus the four attribute octets
 * efivarfs puts first, which are removed): a larger variable is `too_large` with no data, never a truncated `ok`.
 *
 * macOS and Windows: Completed with `unsupported`, answered before any worker starts: no OS call is made and no
 * privilege changes.
 *
 * `variable`, when status is Completed:
 *   ok                  the whole variable, attribute octets removed (it may be empty)
 *   absent              no firmware interface (no `efi` directory under a sysfs /sys/firmware), or no such variable
 *   permission_denied   the open was refused (EACCES, EPERM)
 *   surface_unavailable variables this process cannot read as efivarfs: the efivars directory is not an efivarfs
 *                       mount (a container, an unmounted one), /sys/firmware is not sysfs (a container runtime that
 *                       masks it) or cannot be examined, or the descriptor is on another filesystem
 *   too_large           more than kMaxEfiVariableBytes of data
 *   failed              any other failure of the open, a descriptor that is not a regular file, a failed read, or a
 *                       file too short to hold the attribute octets. EAGAIN from the non-blocking open or read is this,
 *                       by intent: efivarfs does not answer it in normal operation and the call does not retry it
 *   unsupported         this OS has no read
 *
 * RESIDUALS. fstatfs judges the descriptor after the open, so an open that the filesystem itself blocks holds this
 * call's slot until the OS returns (the deadline frees the caller, not the worker); O_NONBLOCK keeps a planted node
 * such as a FIFO from blocking it. No stamp is taken: a variable rewritten between the open and the read reads as
 * whatever the read finds.
 */

#include <yuzu/agent/bounded_status.hpp> // types only: a plugin includes this header (ADR-3008 D5)
#include <yuzu/plugin.h>                 // YUZU_EXPORT

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace yuzu::agent {

/// The variables a caller may ask for. Closed: each maps to one fixed efivarfs file.
enum class EfiVar { pk, kek, db, dbx, mok_list, mok_list_x };

/// What the firmware surface said about one variable. Meaningful when the call's BoundedStatus is Completed.
enum class EfiVariableStatus { ok, absent, permission_denied, surface_unavailable, too_large, failed, unsupported };

/// What one call answered. `data` is set only when `variable` is `ok`. The default is the fail-closed answer.
struct EfiVariableRead {
    BoundedStatus status = BoundedStatus::Rejected; ///< the driver's own answer, never folded into one timeout
    EfiVariableStatus variable = EfiVariableStatus::failed;
    std::vector<unsigned char> data;
};

/// The most data one variable gives, after the attribute octets. A variable of more is `too_large`.
inline constexpr std::size_t kMaxEfiVariableBytes = 1024 * 1024;

/// Bounds one call: the wait for the slot, the open, the descriptor checks and one read of at most 1 MiB. ADR-3008 D6
/// sets a call's deadline at no less than 4x the worst healthy time measured on a real host, and the pull request
/// that sets this constant reports that measurement. 5000 ms holds only if the worst healthy read measures 1,250 ms or
/// less: this header measures nothing, and a host that measures more raises the constant.
inline constexpr std::chrono::milliseconds kEfiVariableDeadline{5000};

/// The variable `which`, waiting at most `deadline` (there is no default: a caller names it, ADR-3008 D6).
[[nodiscard]] YUZU_EXPORT EfiVariableRead read_efi_variable(EfiVar which, std::chrono::milliseconds deadline);

namespace detail {

/// The fixed file name of each variable under /sys/firmware/efi/efivars: `<name>-<vendor GUID>`. PK and KEK are in
/// the EFI global variable namespace, db and dbx in the image security database namespace, and the two MOK lists
/// in the shim's.
[[nodiscard]] constexpr std::string_view efivars_file_name(EfiVar var) noexcept {
    switch (var) {
    case EfiVar::pk: return "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    case EfiVar::kek: return "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    case EfiVar::db: return "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f";
    case EfiVar::dbx: return "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f";
    case EfiVar::mok_list: return "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23";
    case EfiVar::mok_list_x: return "MokListXRT-605dab50-e046-4300-abb6-3dd810dd8b23";
    }
    return {};
}

/// What a FAILED open means for the variable, from the open's errno (captured before any probe) and three probes
/// that matter for ENOENT only: whether /sys/firmware/efi exists, whether /sys/firmware/efi/efivars is mounted as
/// efivarfs, and whether /sys/firmware is sysfs (a failed statfs counts as no for each). EACCES and EPERM are
/// permission_denied. ENOENT with the efi directory present is absent when efivars is an efivarfs mount (that
/// variable is not set) and surface_unavailable when it is not: variables this process cannot see are not "no such
/// variable" (the defect platform_security_linux.cpp records). ENOENT with no efi directory is absent when
/// /sys/firmware is sysfs (the kernel shows no efi interface: no UEFI firmware as this process sees it) and
/// surface_unavailable when it is not or cannot be examined (a container runtime that masks /sys/firmware with its
/// own filesystem, or a system with no /sys/firmware at all: by intent the same answer, since nothing there shows that
/// the kernel has no efi interface). Any other errno is failed, EAGAIN included.
/// RESIDUAL: `absent` takes the kernel's word: a sysfs /sys/firmware with no `efi` directory.
[[nodiscard]] constexpr EfiVariableStatus classify_open_failure(int open_errno, bool efi_dir_exists,
                                                                bool efivars_is_efivarfs,
                                                                bool firmware_is_sysfs) noexcept {
    if (open_errno == EACCES || open_errno == EPERM)
        return EfiVariableStatus::permission_denied;
    if (open_errno == ENOENT) {
        const bool kernel_says_absent = efi_dir_exists ? efivars_is_efivarfs : firmware_is_sysfs;
        return kernel_says_absent ? EfiVariableStatus::absent : EfiVariableStatus::surface_unavailable;
    }
    return EfiVariableStatus::failed;
}

/// What the OS said about one variable, in the order the worker asks: the open, the descriptor, the bytes. Plain
/// facts: the verdict is drawn from them in one place (efi_variable_read.cpp), so a test that installs a function
/// returning these drives every status without firmware. A default value is an open that failed with no errno.
struct EfiOsFacts {
    bool opened = false;
    int open_errno = 0;               ///< not opened: the open's errno, taken before any probe (0: none given)
    bool efi_dir_exists = false;      ///< not opened with ENOENT: /sys/firmware/efi exists
    bool efivars_is_efivarfs = false; ///< ... and efivars is an efivarfs mount (a failed statfs: not mounted)
    bool firmware_is_sysfs = false;   ///< ... with no efi directory: /sys/firmware is sysfs (a failed statfs: not sysfs)
    std::uint32_t fs_type = 0;        ///< opened: the filesystem magic of the descriptor (0: not answered)
    std::uint32_t mode = 0;           ///< opened: st_mode of the descriptor (0: not answered)
    bool read_failed = false;         ///< opened: a read failed
    std::vector<unsigned char> raw;   ///< opened: the attribute octets then the data, at most kMaxEfiVariableBytes + 5 octets
};

using EfiOsFn = EfiOsFacts (*)(EfiVar var);

/// TEST SEAM: `enable=true` makes the bounded worker run `fn(var)` in place of the OS open and read, on agent core's
/// worker thread, and judge what it returns exactly as it judges the OS's; it also lets the call run on an OS that has
/// no read, so the verdict is tested everywhere. `enable=false` restores the real read (a null `fn` does too).
/// Test-only, never reachable by an operator. Callers MUST restore (`enable=false`) before the test ends. The
/// installed function must not throw and must touch only state that outlives the worker.
YUZU_EXPORT void set_efi_os_for_test(EfiOsFn fn, bool enable) noexcept;

/// The OS calls the Linux worker makes, in portable types, so a test can fake each one beneath the open and the read
/// (efi_variable_read.cpp builds the real table). A function returns 0 (or the count, or the descriptor) on success
/// and -1 with errno set on failure.
struct EfiSyscalls {
    int (*open_path)(const char* path, int flags);                  ///< open(2): the descriptor
    int (*fs_type_of_fd)(int fd, std::uint32_t* magic);             ///< fstatfs(2): f_type
    int (*mode_of_fd)(int fd, std::uint32_t* st_mode);              ///< fstat(2): st_mode
    std::ptrdiff_t (*read_fd)(int fd, void* buf, std::size_t n);    ///< read(2): the count, 0 at end
    int (*fs_type_of_path)(const char* path, std::uint32_t* magic); ///< statfs(2): f_type; 0 also means it exists
};

/// TEST SEAM: `enable=true` makes the Linux worker make its OS calls through `*sys` in place of the real ones, so a
/// test sees the open's flags, the path it reaches and every read it attempts, and can hand the worker a real
/// descriptor (a pipe's end) whose close it observes. Read by the Linux worker only (no other OS makes these calls),
/// and not by a call that a `set_efi_os_for_test` function answers. `enable=false` restores the real calls (a null
/// `sys` does too). Test-only, never reachable by an operator. Callers MUST restore before the test ends. `*sys` must be
/// in static storage (a worker can outlive the call that started it) and its functions must not throw.
YUZU_EXPORT void set_efi_syscalls_for_test(const EfiSyscalls* sys, bool enable) noexcept;

} // namespace detail

} // namespace yuzu::agent
