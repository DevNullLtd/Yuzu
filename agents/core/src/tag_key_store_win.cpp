// tag_key_store_win.cpp -- the Windows operations behind the device tag key (tag_key_store.hpp has the
// contract). Compiles to nothing elsewhere.
//
//  - read_file    opens `tag.key` through win_no_reparse_open.hpp (no reparse point followed below the
//                 drive root; a leaf link is opened as itself), then judges the OPEN handle: a regular file,
//                 exactly one link, owned by SYSTEM, Administrators or the agent's account (the probe of
//                 win_echo_db_owner_probe.hpp, which the Echo and KV files use). An owner that cannot be read
//                 refuses the file: no key rests on a file whose owner is unknown. Reads at most
//                 kMaxFileBytes. Writes, moves and deletes nothing.
//  - wrap/unwrap  DPAPI with the machine scope and no user interface. The wrap binds the file to this
//                 machine and stops it working on another; any process on this machine can unwrap it, so the
//                 DACL below is the access control.
//  - write_temp   creates a randomly named file beside the key with CREATE_NEW and the protected DACL of
//                 win_owner_only_db_dacl.hpp (SYSTEM, Administrators, the agent's account) from its first
//                 moment, applies the same DACL by handle, writes and flushes. It enables no privilege and
//                 asks for no backup semantics.
//  - publish      MoveFileExW; without MOVEFILE_REPLACE_EXISTING it refuses to replace an existing file.
//  - check_volume the volume must report FILE_PERSISTENT_ACLS: on one that does not, the DACL is not kept
//                 and no key is created.
//
// Not run on the machine that wrote it; the Windows real-host runs are the proof (docs/agent-privilege-model.md,
// "Device tag key custody").

#ifdef _WIN32

#include <yuzu/agent/tag_key_store.hpp>

#include <tag_key_format.hpp>
#include <win_no_reparse_open.hpp>
#include <win_owner_only_db_dacl.hpp>

#include <atomic_file_write.hpp>

#include <dpapi.h>
#pragma comment(lib, "crypt32.lib")

#include <string>
#include <string_view>

namespace yuzu::agent {

namespace {

namespace tk = yuzu::shared::tag_key;

constexpr NTSTATUS kStatusReparsePointEncountered = static_cast<NTSTATUS>(0xC000050BL);

/// Owns a DPAPI output buffer: wipes it, then frees it with LocalFree.
class DpapiBlob {
public:
    DpapiBlob() = default;
    DpapiBlob(const DpapiBlob&) = delete;
    DpapiBlob& operator=(const DpapiBlob&) = delete;
    ~DpapiBlob() {
        if (blob_.pbData != nullptr) {
            tk::wipe(blob_.pbData, blob_.cbData);
            ::LocalFree(blob_.pbData);
        }
    }
    DATA_BLOB* receive() noexcept { return &blob_; }
    [[nodiscard]] std::string copy() const {
        return std::string(reinterpret_cast<const char*>(blob_.pbData), blob_.cbData);
    }

private:
    DATA_BLOB blob_{};
};

/// A DATA_BLOB over `bytes`; DPAPI reads it and never writes through it.
DATA_BLOB input_blob(std::string_view bytes) noexcept {
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(bytes.size());
    in.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(bytes.data()));
    return in;
}

TagKeyReason check_volume(const std::filesystem::path& data_dir) {
    wchar_t root[MAX_PATH + 1] = {};
    if (!::GetVolumePathNameW(data_dir.c_str(), root, MAX_PATH))
        return TagKeyReason::io_error;
    DWORD flags = 0;
    if (!::GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0))
        return TagKeyReason::io_error;
    return (flags & FILE_PERSISTENT_ACLS) != 0 ? TagKeyReason::none
                                              : TagKeyReason::acl_unsupported_volume;
}

TagKeyFileRead read_file(const std::filesystem::path& file) {
    TagKeyFileRead out;
    yuzu::win::NoReparseOpenResult opened = yuzu::win::open_file_no_reparse(file.wstring());
    switch (opened.status) {
    case yuzu::win::NoReparseOpen::ok:
        break;
    case yuzu::win::NoReparseOpen::absent:
        out.absent = true;
        return out;
    case yuzu::win::NoReparseOpen::refused:
        out.reason = opened.nt_status == kStatusReparsePointEncountered ? TagKeyReason::not_regular
                                                                        : TagKeyReason::io_error;
        return out;
    case yuzu::win::NoReparseOpen::unsupported:
        out.reason = TagKeyReason::io_error;
        return out;
    }
    const HANDLE handle = opened.file.get();
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(handle, &info)) {
        out.reason = TagKeyReason::io_error;
        return out;
    }
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        out.reason = TagKeyReason::not_regular;
        return out;
    }
    if (yuzu::win::EchoDbOwnerProbe::extra_links(handle)) {
        out.reason = TagKeyReason::extra_links;
        return out;
    }
    const yuzu::win::EchoDbOwnerProbe probe;
    DWORD owner_rc = ERROR_SUCCESS;
    if (!probe.ok()) {
        out.reason = TagKeyReason::io_error;
        return out;
    }
    if (probe.foreign_owner(handle, &owner_rc)) {
        out.reason = TagKeyReason::foreign_owner;
        return out;
    }
    if (owner_rc != ERROR_SUCCESS) {
        out.reason = TagKeyReason::io_error;
        return out;
    }
    // One byte past the cap: a longer file is oversize without being read to its end.
    out.bytes.assign(tk::kMaxFileBytes + 1, '\0');
    std::size_t total = 0;
    while (total < out.bytes.size()) {
        DWORD got = 0;
        if (!::ReadFile(handle, out.bytes.data() + total, static_cast<DWORD>(out.bytes.size() - total),
                        &got, nullptr)) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
        if (got == 0)
            break;
        total += got;
    }
    if (total > tk::kMaxFileBytes) {
        out.reason = TagKeyReason::oversize;
        return out;
    }
    out.bytes.resize(total);
    return out;
}

std::optional<std::string> wrap(std::string_view payload) {
    DATA_BLOB in = input_blob(payload);
    DpapiBlob out;
    if (!::CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, out.receive()))
        return std::nullopt;
    return out.copy();
}

std::optional<std::string> unwrap(std::string_view blob) {
    DATA_BLOB in = input_blob(blob);
    DpapiBlob out;
    if (!::CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                              out.receive()))
        return std::nullopt;
    return out.copy();
}

TagKeyTempWrite write_temp(const std::filesystem::path& data_dir, std::string_view bytes) {
    TagKeyTempWrite out;
    yuzu::win::OwnerOnlyDbDacl dacl;
    if (!dacl.ok()) { // never create a key file without the protection
        out.reason = TagKeyReason::io_error;
        return out;
    }
    const std::filesystem::path temp =
        data_dir / (std::string(kTagKeyFileName) + ".tmp." + yuzu::shared::detail::temp_suffix());
    // The guard is declared first so it runs last: the handle closes before the file is removed.
    std::optional<yuzu::shared::detail::TempFileGuard> remove_on_failure;
    {
        const HANDLE raw = ::CreateFileW(temp.c_str(), FILE_GENERIC_WRITE | WRITE_DAC, 0, dacl.sa(),
                                         CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
        const yuzu::win::NoReparseHandle file{raw};
        remove_on_failure.emplace(temp);
        if (dacl.apply(file.get()) != ERROR_SUCCESS) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
        std::size_t written = 0;
        while (written < bytes.size()) {
            DWORD wrote = 0;
            if (!::WriteFile(file.get(), bytes.data() + written, static_cast<DWORD>(bytes.size() - written),
                             &wrote, nullptr) ||
                wrote == 0) {
                out.reason = TagKeyReason::io_error;
                return out;
            }
            written += wrote;
        }
        if (!::FlushFileBuffers(file.get())) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
    }
    remove_on_failure->dismiss();
    out.temp = temp;
    return out;
}

TagKeyPublish publish(const std::filesystem::path& temp, const std::filesystem::path& file, bool replace) {
    const DWORD flags = MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0);
    if (::MoveFileExW(temp.c_str(), file.c_str(), flags))
        return TagKeyPublish::published;
    const DWORD err = ::GetLastError();
    return !replace && (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) ? TagKeyPublish::exists
                                                                                 : TagKeyPublish::failed;
}

} // namespace

namespace detail {

TagKeyOps os_ops() {
    TagKeyOps ops;
    ops.check_volume = &check_volume;
    ops.read_file = &read_file;
    ops.unwrap = &unwrap;
    ops.wrap = &wrap;
    ops.write_temp = &write_temp;
    ops.publish = &publish;
    return ops;
}

} // namespace detail

} // namespace yuzu::agent

#endif // _WIN32
