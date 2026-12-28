// win_volumes.cpp -- bounded read of the Windows volumes. See yuzu/agent/win_volumes.hpp for why
// this lives in agent-core and what the worker owns.
//
// This is the one TU that issues IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, and the only place the
// disk_actions volume calls (FindFirstVolumeW, FindNextVolumeW, GetVolumePathNamesForVolumeNameW,
// GetVolumeInformationW) run. The volume handle is opened with
// ZERO access rights, deliberately: the extents control is FILE_ANY_ACCESS, so the open keeps
// working for an account that holds no read right on the volume. Every call is read-only.

#include <yuzu/agent/win_volumes.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#include "win_storage_identity.hpp"   // yuzu::win::ScopedFileHandle
#include "win_str.hpp"                // from_wide / to_wide
#include "win_thread_error_mode.hpp" // thread-scoped error mode (agents/shared)

#include <cwchar>

#endif

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent::win {

namespace {

// Process-wide: one walk in flight, and one names-only listing in flight (its own slot: a hung volume read of
// the walk must not stop a listing, and the listing opens no volume).
SingleFlightSlot& g_volumes_slot = bounded_run::new_slot();
SingleFlightSlot& g_names_slot = bounded_run::new_slot();

#ifdef _WIN32

/// RAII owner for a FindFirstVolumeW search handle (FindVolumeClose, a different API from
/// CloseHandle).
class ScopedVolumeFindHandle {
public:
    explicit ScopedVolumeFindHandle(HANDLE h) noexcept : h_(h) {}
    ~ScopedVolumeFindHandle() {
        if (valid())
            ::FindVolumeClose(h_);
    }
    ScopedVolumeFindHandle(const ScopedVolumeFindHandle&) = delete;
    ScopedVolumeFindHandle& operator=(const ScopedVolumeFindHandle&) = delete;
    [[nodiscard]] HANDLE get() const noexcept { return h_; }
    [[nodiscard]] bool valid() const noexcept {
        return h_ != nullptr && h_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

/// Phase 1: the volume names, at most one past kMaxVolumes (enough for the caller to say Capped).
/// Runs on the bounded worker, so the error mode is set here and the find handle is owned here.
Volumes list_volumes_raw() {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    Volumes out;
    wchar_t volume[MAX_PATH] = {};
    const ScopedVolumeFindHandle find{::FindFirstVolumeW(volume, MAX_PATH)};
    if (!find.valid()) {
        // ONE read of the error, before anything else can overwrite it.
        out.enum_end = VolumeEnumEnd::FirstFailed;
        out.enum_error = ::GetLastError();
        return out;
    }
    for (;;) {
        VolumeFacts f;
        f.name = yuzu::win::from_wide(volume);
        out.volumes.push_back(std::move(f));
        if (out.volumes.size() > kMaxVolumes)
            break; // one past the cap says the listing is capped; no further call
        if (!::FindNextVolumeW(find.get(), volume, MAX_PATH)) {
            const DWORD err = ::GetLastError();
            if (err != ERROR_NO_MORE_FILES) {
                out.enum_end = VolumeEnumEnd::NextFailed;
                out.enum_error = err;
            }
            break;
        }
    }
    return out;
}

/// The mount points of one volume (drive letters and folders), or the error that stopped the read, into `f`.
/// A successful sizing call on a volume with no mount point reports needed == 1 (the list terminator);
/// GetLastError is not set on success, so the sizing error is keyed off the return value.
void read_mount_points(const std::wstring& vol, VolumeFacts& f) {
    DWORD needed = 0;
    ::SetLastError(ERROR_SUCCESS);
    const BOOL sized = ::GetVolumePathNamesForVolumeNameW(vol.c_str(), nullptr, 0, &needed);
    const DWORD size_err = sized ? ERROR_SUCCESS : ::GetLastError();
    if (needed > 1) {
        std::vector<wchar_t> buf(needed, L'\0');
        if (::GetVolumePathNamesForVolumeNameW(vol.c_str(), buf.data(), needed, &needed)) {
            for (const wchar_t* p = buf.data(); *p; p += ::wcslen(p) + 1) {
                std::string mount = yuzu::win::from_wide(p);
                if (!mount.empty())
                    f.mount_points.push_back(std::move(mount));
            }
        } else {
            f.mounts_error = ::GetLastError();
        }
    } else if (!sized && size_err != ERROR_MORE_DATA) {
        f.mounts_error = size_err; // a FAILED sizing call, not an empty mount list
    }
}

/// Phase 2 for one volume: mount points, filesystem and backing drives. Every call's failure is
/// recorded as data, never swallowed. Runs on the bounded worker and owns the handle it opens.
VolumeFacts read_volume_raw(const std::string& name) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    VolumeFacts f;
    f.name = name;
    const std::wstring vol = yuzu::win::to_wide(name);
    if (vol.empty()) {
        f.unread = true; // a name that does not convert is not a volume this read can ask about
        return f;
    }

    read_mount_points(vol, f);

    // Filesystem type.
    {
        wchar_t fs_name[MAX_PATH] = {};
        ::SetLastError(ERROR_SUCCESS);
        if (::GetVolumeInformationW(vol.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs_name,
                                    MAX_PATH)) {
            f.fstype = yuzu::win::from_wide(fs_name);
        } else {
            f.fstype_error = ::GetLastError();
        }
    }

    // THE JOIN: which physical drives back this volume. CreateFileW wants the volume path WITHOUT
    // its trailing backslash.
    std::wstring root = vol;
    if (root.back() == L'\\')
        root.pop_back();
    const yuzu::win::ScopedFileHandle vh{::CreateFileW(
        root.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr)};
    if (!vh.valid()) {
        f.open_error = ::GetLastError();
        return f;
    }
    // A spanned or striped volume touches several drives, so the reply is variable-length.
    std::vector<BYTE> buf(sizeof(VOLUME_DISK_EXTENTS) +
                          (kMaxVolumeExtents - 1) * sizeof(DISK_EXTENT));
    DWORD returned = 0;
    ::SetLastError(ERROR_SUCCESS);
    const BOOL ok = ::DeviceIoControl(vh.get(), IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                                      buf.data(), static_cast<DWORD>(buf.size()), &returned,
                                      nullptr);
    if (!ok) {
        f.extents_error = ::GetLastError();
    } else if (returned < sizeof(VOLUME_DISK_EXTENTS)) {
        f.extents_short_reply = true; // succeeded, answered less than its own header
    } else {
        const auto* ext = reinterpret_cast<const VOLUME_DISK_EXTENTS*>(buf.data());
        f.extents_reported = ext->NumberOfDiskExtents;
        // NumberOfDiskExtents is device-supplied: bound it against what was actually returned
        // before indexing.
        const std::size_t max_fit =
            (returned - offsetof(VOLUME_DISK_EXTENTS, Extents)) / sizeof(DISK_EXTENT);
        for (DWORD e = 0; e < ext->NumberOfDiskExtents && e < max_fit; ++e)
            f.extents.push_back(
                {ext->Extents[e].DiskNumber,
                 static_cast<std::uint64_t>(ext->Extents[e].ExtentLength.QuadPart)});
    }
    return f;
}

/// The NT device name of one volume, or the error that stopped the read, into `f`. QueryDosDeviceW asks
/// the object manager for what a DOS device name points at; the volume's GUID name without its `\\?\`
/// prefix and trailing backslash is one. No volume is opened. A multi-string answer holds the device first.
void read_device_name(const std::wstring& vol, VolumeFacts& f) {
    constexpr std::size_t kDeviceNameChars = 1024;
    constexpr std::wstring_view kPrefix = L"\\\\?\\";
    std::wstring dos = vol;
    if (dos.starts_with(kPrefix))
        dos.erase(0, kPrefix.size());
    while (!dos.empty() && dos.back() == L'\\')
        dos.pop_back();
    std::vector<wchar_t> buf(kDeviceNameChars, L'\0');
    if (::QueryDosDeviceW(dos.c_str(), buf.data(), static_cast<DWORD>(buf.size())) == 0)
        f.device_error = ::GetLastError();
    else
        f.device_name = yuzu::win::from_wide(buf.data());
}

/// The names-only reader of one volume: its mount points and device name, nothing else. No volume is opened.
VolumeFacts read_volume_names_raw(const std::string& name) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    VolumeFacts f;
    f.name = name;
    const std::wstring vol = yuzu::win::to_wide(name);
    if (vol.empty()) {
        f.unread = true;
        return f;
    }
    read_mount_points(vol, f);
    read_device_name(vol, f);
    return f;
}

#else

Volumes list_volumes_raw() {
    return {}; // no volumes to read on this OS
}

VolumeFacts read_volume_raw(const std::string& name) {
    VolumeFacts f;
    f.name = name;
    return f;
}

VolumeFacts read_volume_names_raw(const std::string& name) {
    return read_volume_raw(name);
}

#endif

/// The two loops: list the names, then read each volume. A volume whose read throws is kept as
/// `unread` and the others still answer; a listing that throws keeps no volume.
Volumes read_each(const std::function<Volumes()>& list,
                  const std::function<VolumeFacts(const std::string&)>& read) {
    Volumes out;
    try {
        out = list();
    } catch (...) {
        out = Volumes{};
        out.enum_end = VolumeEnumEnd::Threw;
        return out;
    }
    if (out.volumes.size() > kMaxVolumes) {
        out.volumes.erase(out.volumes.begin() + static_cast<std::ptrdiff_t>(kMaxVolumes),
                          out.volumes.end());
        out.enum_end = VolumeEnumEnd::Capped;
        out.enum_error = 0;
    }
    for (auto& v : out.volumes) {
        std::string name = v.name;
        try {
            v = read(name);
            v.name = name;
        } catch (...) {
            v = VolumeFacts{};
            v.name = std::move(name);
            v.unread = true;
        }
    }
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text.
Volumes run(SingleFlightSlot& slot, std::string_view what, std::chrono::milliseconds deadline,
            std::function<Volumes()> list, std::function<VolumeFacts(const std::string&)> read) {
    // The worker owns its own copies: it can outlive this call.
    auto out = bounded_run::run_bounded_read<Volumes>(
        slot, deadline, what,
        [list = std::move(list), read = std::move(read)] { return read_each(list, read); });
    if (out.status != BoundedStatus::Completed)
        out.volumes.clear(); // none kept
    return out;
}

} // namespace

Volumes read_volumes(std::chrono::milliseconds deadline) {
    return run(g_volumes_slot, "volumes", deadline, list_volumes_raw, read_volume_raw);
}

Volumes read_volumes_for_test(std::chrono::milliseconds deadline,
                              const std::function<Volumes()>& list,
                              const std::function<VolumeFacts(const std::string&)>& read) {
    return run(g_volumes_slot, "volumes", deadline, list, read);
}

Volumes read_volume_names(std::chrono::milliseconds deadline) {
    return run(g_names_slot, "volume names", deadline, list_volumes_raw, read_volume_names_raw);
}

Volumes read_volume_names_for_test(std::chrono::milliseconds deadline,
                                   const std::function<Volumes()>& list,
                                   const std::function<VolumeFacts(const std::string&)>& read) {
    return run(g_names_slot, "volume names", deadline, list, read);
}

} // namespace yuzu::agent::win
