#pragma once

/**
 * efi_variable_read.hpp -- agent core's bounded read of ONE UEFI firmware variable of a closed set (the Secure Boot
 * keys and databases and the shim's MOK lists): a variable in, its copied data out. The open and the read of an
 * efivarfs file go to the firmware's runtime services and have no timeout of their own (a wedged firmware or a
 * stalled kernel path), so they run on an agent-core worker behind the single-flight driver, with a process-wide
 * slot of its own, and the caller gets its thread back within the deadline it passes (ADR-3008 D1, D2).
 *
 * THE CLOSED SET. The caller names a variable by `EfiVariable`; this call maps it to its fixed file under
 * /sys/firmware/efi/efivars. No caller passes a path or a name, so no caller-supplied text reaches the open. The
 * six names and their GUIDs are in detail::efivars_file_name.
 *
 * THE WORKER OWNS THE DESCRIPTOR (ADR-3008 D3). Linux: the file is opened O_RDONLY | O_NOFOLLOW | O_CLOEXEC, the
 * descriptor is owned by a ScopedFd from the statement after the open, and the worker closes it on its own thread
 * when it returns. The caller receives copied bytes. The open is NOT closed by the caller, and nothing the worker
 * opened outlives it. No privilege is enabled or changed: the read is made with whatever the agent already holds.
 *
 * WHAT IS ANSWERED. The descriptor is judged before it is read: fstatfs must report efivarfs (a bind mount, a
 * container's /sys or another filesystem answering at that path is `not_efivarfs`) and fstat must report a regular
 * file. The read is one whole-variable read into a buffer capped at kMaxEfiVariableBytes of data (plus the four
 * attribute octets efivarfs puts first, which are removed): a larger variable is `too_large` with no data, never
 * a truncated `ok`. A missing /sys/firmware/efi, or a variable the firmware does not hold, is `absent`; but UEFI
 * firmware whose efivars directory is not efivarfs (a container, an unmounted one) never answered, and reads
 * `not_efivarfs`, not `absent`. A call that did not complete in time (a deadline hit, a call already in flight past
 * its deadline, the outstanding-call ceiling) is `timed_out`: no data, and never an empty `ok` (ADR-3008 D4).
 *
 * macOS and Windows: `unsupported`, answered before any worker starts: no OS call is made and no privilege changes.
 *
 * STATUS, per variable:
 *   ok                the whole variable, attribute octets removed (it may be empty)
 *   absent            no firmware interface, or no such variable
 *   permission_denied the open was refused (EACCES, EPERM)
 *   too_large         more than kMaxEfiVariableBytes of data
 *   not_efivarfs      the surface is not efivarfs, or the file is not a regular file, or it is too short to hold
 *                     the attribute octets
 *   timed_out         no answer inside the deadline (see above)
 *   unsupported       this OS has no read
 *   io_error          any other failure of the open, or a failed read
 *
 * RESIDUALS. fstatfs judges the descriptor after the open, so an open that blocks inside a filesystem that is not
 * efivarfs holds this call's slot until the OS returns (the deadline frees the caller, not the worker). No stamp is
 * taken: a variable rewritten between the open and the read reads as whatever the read finds.
 */

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace yuzu::agent {

/// The variables a caller may ask for. Closed: each maps to one fixed efivarfs file.
enum class EfiVariable { pk, kek, db, dbx, mok_list, mok_list_x };

enum class EfiReadStatus { ok, absent, permission_denied, too_large, not_efivarfs, timed_out, unsupported, io_error };

/// What one call answered. `data` is set only when `status` is `ok`. The default is the fail-closed answer.
struct EfiVariableRead {
    EfiReadStatus status = EfiReadStatus::timed_out;
    std::vector<unsigned char> data;
};

/// The most data one variable gives, after the attribute octets. A variable of more is `too_large`.
inline constexpr std::size_t kMaxEfiVariableBytes = 1024 * 1024;

/// Bounds one call: the wait for the slot, the open, the descriptor checks and one read of at most 1 MiB. ADR-3008 D6
/// sets a call's deadline at no less than 4x the worst healthy time measured on a real host, and the pull request
/// that sets this constant reports that measurement. 5000 ms holds only if the worst healthy read measures 1,250 ms or
/// less: this header measures nothing, and a host that measures more raises the constant.
inline constexpr std::chrono::milliseconds kEfiVariableDeadline{5000};

/// The variable `var`, waiting at most `deadline` (there is no default: a caller names it, ADR-3008 D6).
[[nodiscard]] YUZU_EXPORT EfiVariableRead read_efi_variable(EfiVariable var, std::chrono::milliseconds deadline);

namespace detail {

/// The fixed file name of each variable under /sys/firmware/efi/efivars: `<name>-<vendor GUID>`. PK and KEK are in
/// the EFI global variable namespace, db and dbx in the image security database namespace, and the two MOK lists
/// in the shim's.
[[nodiscard]] constexpr std::string_view efivars_file_name(EfiVariable var) noexcept {
    switch (var) {
    case EfiVariable::pk: return "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    case EfiVariable::kek: return "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    case EfiVariable::db: return "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f";
    case EfiVariable::dbx: return "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f";
    case EfiVariable::mok_list: return "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23";
    case EfiVariable::mok_list_x: return "MokListXRT-605dab50-e046-4300-abb6-3dd810dd8b23";
    }
    return {};
}

/// What the OS said about one variable, in the order the worker asks: the open, the descriptor, the bytes. Plain
/// facts: the verdict is drawn from them in one place (efi_variable_read.cpp), so a test that installs a function
/// returning these drives every status without firmware. A default value is an open that failed.
struct EfiOsFacts {
    enum class Open { opened, not_found, denied, failed };
    Open open = Open::failed;
    bool efi_present = false;      ///< not_found only: /sys/firmware/efi exists
    std::uint32_t dir_fs_type = 0; ///< not_found with efi_present: the filesystem magic of the efivars directory (0: not answered)
    std::uint32_t fs_type = 0;     ///< opened: the filesystem magic of the descriptor (0: not answered)
    std::uint32_t mode = 0;        ///< opened: st_mode of the descriptor (0: not answered)
    bool read_failed = false;      ///< opened: a read failed
    std::vector<unsigned char> raw; ///< opened: the attribute octets then the data, at most kMaxEfiVariableBytes + 5 octets
};

using EfiOsFn = EfiOsFacts (*)(EfiVariable var);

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
