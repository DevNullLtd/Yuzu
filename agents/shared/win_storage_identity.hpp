/**
 * win_storage_identity.hpp -- what one physical drive says about itself: model, bus, seek penalty.
 *
 * Moved from disk_actions_win.cpp so disk_actions.smart and hardware.disks share ONE zero-access
 * open and ONE pair of storage property queries. It returns the raw facts; each caller keeps its
 * own token mapping.
 *
 * THE DEVICE HANDLE IS OPENED WITH ZERO ACCESS RIGHTS, deliberately, and this is not a typo for
 * GENERIC_READ. Measured (disk_actions spike, 2026-09-03): as NT AUTHORITY\LOCAL SERVICE,
 * CreateFileW with GENERIC_READ fails ERROR_ACCESS_DENIED, while a 0-access handle succeeds and
 * serves both queries (IOCTL_STORAGE_QUERY_PROPERTY is a FILE_ANY_ACCESS control). So the read
 * keeps working when #1442 moves the agent off LocalSystem. Do not "fix" this to GENERIC_READ.
 *
 * NOT BOUNDED. DeviceIoControl is synchronous here and has no deadline. A caller that cannot
 * afford to park its thread on a wedged device does not bound it in plugin text (ADR-3008 D5): it
 * calls an exported agent-core function, as hardware.disks does through read_physical_drives
 * (agents/core/include/yuzu/agent/win_physical_drives.hpp).
 *
 * Windows-only by construction (#ifdef _WIN32); the header is empty elsewhere. All-inline, so
 * every plugin compiles its own private copy (the build-isolation rationale of win_str.hpp).
 */
#pragma once

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <winioctl.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <optional>
#include <string>

namespace yuzu::win {

/// RAII owner for a device/volume HANDLE.
///
/// MOVABLE, not copyable, and the move operations are DECLARED rather than
/// defaulted for a reason: declaring the copy constructor (even as deleted)
/// suppresses the implicit move constructor, so a factory returning one of
/// these by value fails to compile with "attempting to reference a deleted
/// function". That is exactly what happened -- `open_physical_drive` was
/// changed to return by value and the whole TU is `#if defined(_WIN32)`, so no
/// macOS build compiled a line of it and only the Windows CI leg caught it.
///
/// A HANDLE is a VALUE, not a refcount: the moved-from object must be left
/// holding INVALID_HANDLE_VALUE so exactly one owner ever closes it. This is
/// the same reasoning that makes ScopedFd's same-identity early return correct
/// while ScopedCFRef's would be a leak -- do not "harmonise" them.
class ScopedFileHandle {
public:
    explicit ScopedFileHandle(HANDLE h) noexcept : h_(h) {}
    ~ScopedFileHandle() {
        if (valid()) ::CloseHandle(h_);
    }
    ScopedFileHandle(const ScopedFileHandle&) = delete;
    ScopedFileHandle& operator=(const ScopedFileHandle&) = delete;
    ScopedFileHandle(ScopedFileHandle&& other) noexcept : h_(other.h_) {
        other.h_ = INVALID_HANDLE_VALUE; // sole ownership transfers
    }
    ScopedFileHandle& operator=(ScopedFileHandle&& other) noexcept {
        if (this != &other) {
            if (valid()) ::CloseHandle(h_);
            h_ = other.h_;
            other.h_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }
    [[nodiscard]] HANDLE get() const noexcept { return h_; }
    [[nodiscard]] bool valid() const noexcept {
        return h_ != nullptr && h_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

/// The PhysicalDrive<n> index range that disk_actions.smart and hardware.disks probe.
inline constexpr int kMaxPhysicalDrives = 64;

/// Open \\.\PhysicalDriveN with ZERO access rights (see the file banner): this
/// is what an unprivileged service account may do, and it is sufficient for
/// every IOCTL_STORAGE_QUERY_PROPERTY query.
///
/// `err` receives the failing GetLastError() and is meaningful only when the
/// returned handle is invalid. It is captured HERE, immediately after
/// CreateFileW, because this function destroys a heap-allocated std::wstring
/// on the way out; that free can overwrite the thread's last error before the
/// caller ever reads it. The caller's classification depends on the exact code
/// -- ERROR_FILE_NOT_FOUND is the normal terminator on roughly 62 of 64
/// iterations, so a clobbered value would misclassify a HEALTHY host as a
/// degraded one.
inline ScopedFileHandle open_physical_drive(int index, DWORD& err) {
    err = 0;
    const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(index);
    ScopedFileHandle h{::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     nullptr, OPEN_EXISTING, 0, nullptr)};
    if (!h.valid()) err = ::GetLastError();
    return h;
}

/// A counted, offset-based field from STORAGE_DEVICE_DESCRIPTOR. The offsets
/// are device-supplied, so every one is bounds-checked against the returned
/// byte count before it is dereferenced -- this is untrusted data shaped by
/// firmware, not by us.
inline std::string storage_descriptor_field(const BYTE* buf, DWORD returned, DWORD offset) {
    if (offset == 0 || offset >= returned) return {};
    const char* p = reinterpret_cast<const char*>(buf) + offset;
    const std::size_t max = static_cast<std::size_t>(returned - offset);
    const std::size_t len = ::strnlen(p, max); // never runs past the reply
    std::string out(p, len);
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t')) out.pop_back();
    return out;
}

struct StorageIdentity {
    std::string model;
    STORAGE_BUS_TYPE bus_type{BusTypeUnknown};
    std::optional<bool> seek_penalty; ///< nullopt: the device would not answer
};

/// `err` receives the failing GetLastError() and is meaningful only when this
/// returns nullopt. It is captured HERE, at the syscall, because by the time
/// the caller formats its row the thread's last-error has already been
/// overwritten by the intervening calls -- the row used to print a stale code.
inline std::optional<StorageIdentity> query_storage_identity(HANDLE h, DWORD& err) {
    err = 0;
    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    // alignas: this byte array is read back through a STORAGE_DEVICE_DESCRIPTOR*
    // below. std::array<BYTE,N> carries only BYTE alignment, so the cast would
    // otherwise rest on incidental placement rather than a stated precondition
    // (adversarial review 2026-09-04; a MinGW probe found the buffers aligned in
    // practice, which is exactly the kind of accident that stops being true on
    // another supported compiler).
    alignas(STORAGE_DEVICE_DESCRIPTOR) std::array<BYTE, 1024> buf{};
    DWORD returned = 0;
    if (!::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf.data(),
                           static_cast<DWORD>(buf.size()), &returned, nullptr)) {
        err = ::GetLastError();
        return std::nullopt;
    }
    if (returned < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        err = ERROR_INVALID_DATA; // answered, but with less than the descriptor
        return std::nullopt;
    }

    const auto* d = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
    StorageIdentity id;
    id.bus_type = d->BusType;
    std::string product = storage_descriptor_field(buf.data(), returned, d->ProductIdOffset);
    std::string vendor = storage_descriptor_field(buf.data(), returned, d->VendorIdOffset);
    // NVMe puts the whole name in ProductId and leaves VendorId empty; SATA
    // often splits it. Join only when both are present, so a model never gains
    // a stray leading space.
    id.model = vendor.empty() ? product : (product.empty() ? vendor : vendor + " " + product);

    // Seek penalty is a separate query and its absence is not a failure -- a
    // device that will not answer is `unknown`, never guessed as either.
    STORAGE_PROPERTY_QUERY sq{};
    sq.PropertyId = StorageDeviceSeekPenaltyProperty;
    sq.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR sp{};
    DWORD sr = 0;
    if (::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &sq, sizeof sq, &sp, sizeof sp, &sr,
                          nullptr) &&
        sr >= sizeof sp)
        id.seek_penalty = sp.IncursSeekPenalty != FALSE;
    return id;
}

} // namespace yuzu::win

#endif // _WIN32
