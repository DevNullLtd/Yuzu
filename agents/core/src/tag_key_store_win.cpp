// tag_key_store_win.cpp -- the Windows operations behind the device tag key (tag_key_store.hpp has the
// contract). Compiles to nothing elsewhere.
//
//  - read_file    opens `tag.key` through win_no_reparse_open.hpp (no reparse point followed below the
//                 drive root; a leaf link is opened as itself), then judges the OPEN handle through
//                 detail::judge_open_file: a regular file, exactly one link, owned by SYSTEM, Administrators
//                 or the agent's account (the probe of win_echo_db_owner_probe.hpp, which the Echo and KV
//                 files use; its positive test, so an owner that is absent from the descriptor is refused
//                 too) and a protected DACL granting only those three, the DACL write_temp applies. An owner
//                 or DACL that cannot be read refuses the file as io_error: no key rests on a file whose
//                 protection is unknown. Nothing is repaired. Reads at most kMaxFileBytes. Writes, moves and
//                 deletes nothing.
//  - wrap/unwrap  DPAPI with the machine scope and no user interface. The wrap binds the file to this
//                 machine and stops it working on another; any process on this machine can unwrap it, so the
//                 DACL below is the access control.
//  - write_temp   creates a randomly named file beside the key with CREATE_NEW and the protected DACL of
//                 win_owner_only_db_dacl.hpp (SYSTEM, Administrators, the agent's account) from its first
//                 moment, applies the same DACL by handle, writes and flushes. Nothing in this file enables
//                 a privilege, adjusts a token or passes the backup-semantics flag: the key file is opened
//                 without backup intent. The one open that carries that flag is the shared opener's open of
//                 the drive-root directory (win_no_reparse_open.hpp), which every directory open needs and
//                 which grants nothing the account lacks.
//  - publish      MoveFileExW; without MOVEFILE_REPLACE_EXISTING it refuses to replace an existing file.
//  - check_volume the volume must report FILE_PERSISTENT_ACLS: on one that does not, the DACL is not kept
//                 and no key is created.

#ifdef _WIN32

#include <yuzu/agent/tag_key_store.hpp>

#include <tag_key_format.hpp>
#include <win_no_reparse_open.hpp>
#include <win_owner_only_db_dacl.hpp>

#include <atomic_file_write.hpp>

#include <dpapi.h>
#pragma comment(lib, "crypt32.lib")

#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::agent {

namespace {

namespace tk = yuzu::shared::tag_key;

constexpr NTSTATUS kStatusReparsePointEncountered = static_cast<NTSTATUS>(0xC000050BL);
// The open asks for a non-directory (FILE_NON_DIRECTORY_FILE), so a directory at the name is refused with this.
constexpr NTSTATUS kStatusFileIsADirectory = static_cast<NTSTATUS>(0xC00000BAL);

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
    [[nodiscard]] yuzu::shared::SecretBytes secret_copy() const {
        return yuzu::shared::SecretBytes(
            std::string_view(reinterpret_cast<const char*>(blob_.pbData), blob_.cbData));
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

/// Whether the DACL of the open `file` meets the rule: protected, allow entries only, and no trustee but SYSTEM,
/// Administrators and `agent`. It is a subset rule: a DACL that names fewer of the three passes, and a deny
/// entry, another trustee or an unprotected or NULL DACL does not. nullopt when the DACL cannot be read.
/// Reads, never repairs.
std::optional<bool> dacl_is_owner_only(HANDLE file, PSID agent) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    if (::GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
                          &raw) != ERROR_SUCCESS)
        return std::nullopt;
    const yuzu::win::detail::LocalPtr descriptor{raw, ::LocalFree}; // `dacl` points into it
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!::GetSecurityDescriptorControl(raw, &control, &revision))
        return std::nullopt;
    if (dacl == nullptr || (control & SE_DACL_PROTECTED) == 0) // a null DACL grants everyone
        return false;
    for (WORD i = 0; i < dacl->AceCount; ++i) {
        void* ace = nullptr;
        if (!::GetAce(dacl, i, &ace))
            return std::nullopt;
        if (static_cast<const ACE_HEADER*>(ace)->AceType != ACCESS_ALLOWED_ACE_TYPE)
            return false;
        PSID sid = reinterpret_cast<PSID>(&static_cast<ACCESS_ALLOWED_ACE*>(ace)->SidStart);
        if (!::EqualSid(sid, agent) && !::IsWellKnownSid(sid, WinLocalSystemSid) &&
            !::IsWellKnownSid(sid, WinBuiltinAdministratorsSid))
            return false;
    }
    return true;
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
    case yuzu::win::NoReparseOpen::refused: {
        const bool link_or_directory = opened.nt_status == kStatusReparsePointEncountered ||
                                       opened.nt_status == kStatusFileIsADirectory;
        out.reason = link_or_directory ? TagKeyReason::not_regular : TagKeyReason::io_error;
        return out;
    }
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
    const yuzu::win::EchoDbOwnerProbe probe;
    if (!probe.ok()) {
        out.reason = TagKeyReason::io_error;
        return out;
    }
    // foreign_owner is asked for its read error alone (an owner that cannot be read, or a volume that keeps no
    // ACLs, refuses the file as io_error); what an owner that did read is comes from the positive test.
    DWORD owner_rc = ERROR_SUCCESS;
    (void)probe.foreign_owner(handle, &owner_rc);
    const std::optional<bool> dacl_exact = dacl_is_owner_only(handle, probe.user_sid());
    if (owner_rc != ERROR_SUCCESS || !dacl_exact) {
        out.reason = TagKeyReason::io_error;
        return out;
    }
    out.reason = detail::judge_open_file(
        {(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0,
         info.nNumberOfLinks, probe.owner_accepted(handle), *dacl_exact});
    if (out.reason != TagKeyReason::none)
        return out;
    // One byte past the cap: a longer file is oversize without being read to its end.
    out.bytes.resize(tk::kMaxFileBytes + 1);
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

std::optional<yuzu::shared::SecretBytes> wrap(std::string_view payload) {
    DATA_BLOB in = input_blob(payload);
    DpapiBlob out;
    if (!::CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, out.receive()))
        return std::nullopt;
    return out.secret_copy();
}

std::optional<yuzu::shared::SecretBytes> unwrap(std::string_view blob) {
    DATA_BLOB in = input_blob(blob);
    DpapiBlob out;
    if (!::CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                              out.receive()))
        return std::nullopt;
    return out.secret_copy();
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
