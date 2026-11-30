#pragma once

/// @file win_acl_test_helpers.hpp
/// Windows ACL helpers for the unit tests that check a database's protected DACL
/// (test_echo_store.cpp and test_kv_store.cpp): read a file's DACL and owner, seed an inheritable
/// BUILTIN\Users ACE on a directory, hand a file to another owner, shut the test's own account out
/// of a file or of a link itself, give it back, and deny new files in a directory for a scope. The
/// body is Windows-only; the header is empty elsewhere.
///
/// Two ways to hand a file to another owner, both needing SeRestorePrivilege:
///  - `enable_restore_privilege` (echo's existing cases) leaves the privilege ON for the rest of
///    the process.
///  - `set_foreign_owner`, `shut_out`, `shut_out_link` and `hand_back` hold it only for the call.
///    New cases use these: with the privilege on while agent code runs, DeleteFileW opens with
///    backup intent and deletes what the agent cannot in production.
///
/// The launching shell can leave SeBackupPrivilege and SeRestorePrivilege on when a case starts,
/// and an earlier `enable_restore_privilege` leaves the latter on. A case that asserts what the
/// agent cannot do holds a `BackupRestoreOff`; the kv fixture holds one, so every kv case turns
/// both off itself.

#ifdef _WIN32

#include "test_helpers.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <aclapi.h> // GetNamedSecurityInfoW, SetNamedSecurityInfoW, SetEntriesInAclW
#include <sddl.h>   // ConvertSidToStringSidW, ConvertStringSidToSidW

#include <win_no_reparse_open.hpp> // yuzu::win::NoReparseHandle
#include <win_profiles.hpp>        // yuzu::win::PrivilegeScope
#include <win_str.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::test::win_acl {

namespace fs = std::filesystem;

using LocalPtr = std::unique_ptr<void, decltype(&::LocalFree)>;

inline constexpr const char* kUsers = "S-1-5-32-545";
inline constexpr const char* kSystem = "S-1-5-18";
inline constexpr const char* kAdministrators = "S-1-5-32-544";

inline std::string sid_string(PSID sid) {
    LPWSTR raw = nullptr;
    REQUIRE(::ConvertSidToStringSidW(sid, &raw));
    const LocalPtr guard{raw, ::LocalFree};
    return yuzu::win::from_wide(raw);
}

inline std::string token_user_sid() {
    HANDLE token = nullptr;
    REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token));
    DWORD len = 0;
    ::GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    std::vector<BYTE> buf(len);
    const BOOL got = ::GetTokenInformation(token, TokenUser, buf.data(), len, &len);
    ::CloseHandle(token);
    REQUIRE(got);
    // Aligned cast: vector<BYTE>::data() is a heap block aligned to the default new alignment.
    return sid_string(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid);
}

// What a file's DACL says: whether it is protected, and the SIDs of its ALLOW aces.
struct DaclFacts {
    bool dacl_protected{false};
    std::vector<std::string> allowed;
    [[nodiscard]] bool allows(const std::string& sid) const {
        return std::find(allowed.begin(), allowed.end(), sid) != allowed.end();
    }
};

inline DaclFacts dacl_facts(const fs::path& p) {
    DaclFacts out;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    REQUIRE(::GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                    nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS);
    const LocalPtr sd_guard{sd, ::LocalFree};
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    REQUIRE(::GetSecurityDescriptorControl(sd, &control, &revision));
    out.dacl_protected = (control & SE_DACL_PROTECTED) != 0;
    for (WORD i = 0; dacl != nullptr && i < dacl->AceCount; ++i) { // a NULL DACL lists nothing
        void* ace = nullptr;
        if (::GetAce(dacl, i, &ace) &&
            static_cast<const ACE_HEADER*>(ace)->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            auto* allow = static_cast<ACCESS_ALLOWED_ACE*>(ace);
            out.allowed.push_back(sid_string(reinterpret_cast<PSID>(&allow->SidStart)));
        }
    }
    return out;
}

inline std::string owner_sid(const fs::path& p) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    REQUIRE(::GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                    &owner, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS);
    const LocalPtr sd_guard{sd, ::LocalFree};
    return sid_string(owner);
}

inline void assert_owner_only(const fs::path& p) {
    INFO("file=" << p.filename().string());
    REQUIRE(fs::exists(p));
    const DaclFacts f = dacl_facts(p);
    CHECK(f.dacl_protected);
    for (const char* wide_group : {kUsers, "S-1-1-0" /*Everyone*/, "S-1-5-11" /*Authenticated*/})
        CHECK_FALSE(f.allows(wide_group));
    CHECK(f.allows(kSystem));
    CHECK(f.allows(kAdministrators));
    CHECK(f.allows(token_user_sid()));
}

// Adds an allow-read ACE for BUILTIN\Users and leaves the DACL UNPROTECTED -- which also strips
// a protected file back to the pre-upgrade shape. `inheritable` is for a directory.
inline void seed_users_ace(const fs::path& p, bool inheritable) {
    PSID users = nullptr;
    REQUIRE(::ConvertStringSidToSidW(L"S-1-5-32-545", &users));
    const LocalPtr users_guard{users, ::LocalFree};
    PACL old_dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    REQUIRE(::GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                    nullptr, &old_dacl, nullptr, &sd) == ERROR_SUCCESS);
    const LocalPtr sd_guard{sd, ::LocalFree};
    EXPLICIT_ACCESS_W ea{};
    ea.grfAccessPermissions = FILE_GENERIC_READ;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = inheritable ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(users);
    PACL new_dacl = nullptr;
    REQUIRE(::SetEntriesInAclW(1, &ea, old_dacl, &new_dacl) == ERROR_SUCCESS);
    const LocalPtr acl_guard{new_dacl, ::LocalFree};
    std::wstring name = p.wstring(); // SetNamedSecurityInfoW takes a mutable LPWSTR
    REQUIRE(::SetNamedSecurityInfoW(
                name.data(), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                nullptr, new_dacl, nullptr) == ERROR_SUCCESS);
    REQUIRE(dacl_facts(p).allows(kUsers)); // the seed took
}

// Lets this process hand a file to another owner; false when the privilege is not held. It leaves
// the privilege ON for the rest of the process, which echo's existing cases rely on. New cases use
// set_foreign_owner / shut_out below, which hold it only for the call: with it on, DeleteFileW
// opens with backup intent and deletes what the agent cannot in production.
inline bool enable_restore_privilege() {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    const bool ok =
        ::LookupPrivilegeValueW(nullptr, L"SeRestorePrivilege", &tp.Privileges[0].Luid) &&
        ::AdjustTokenPrivileges(token, FALSE, &tp, 0, nullptr, nullptr) &&
        ::GetLastError() != ERROR_NOT_ALL_ASSIGNED;
    ::CloseHandle(token);
    return ok;
}

// Turns SeBackupPrivilege and SeRestorePrivilege OFF for its scope, then puts the prior state
// back. For a case that asserts what the agent cannot do. Disabled, never SE_PRIVILEGE_REMOVED:
// set_foreign_owner, shut_out, shut_out_link and hand_back still enable SeRestorePrivilege. A
// privilege the token does not hold needs nothing done. It never REQUIREs. Of the premise checks,
// only the DeleteFileW one in the kv no-delete case would notice a privilege still on.
class BackupRestoreOff {
public:
    BackupRestoreOff() noexcept {
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                &token_)) {
            token_ = nullptr;
            return;
        }
        const wchar_t* const names[] = {L"SeBackupPrivilege", L"SeRestorePrivilege"};
        for (int i = 0; i < 2; ++i) {
            TOKEN_PRIVILEGES off{};
            off.PrivilegeCount = 1; // Attributes stays 0: disabled
            if (!::LookupPrivilegeValueW(nullptr, names[i], &off.Privileges[0].Luid))
                continue;
            TOKEN_PRIVILEGES was{}; // stays empty when nothing changed
            DWORD returned = 0;     // must be non-null when PreviousState is asked for
            if (::AdjustTokenPrivileges(token_, FALSE, &off, sizeof(was), &was, &returned))
                prior_[i] = was;
        }
    }
    BackupRestoreOff(const BackupRestoreOff&) = delete;
    BackupRestoreOff& operator=(const BackupRestoreOff&) = delete;
    ~BackupRestoreOff() {
        if (token_ == nullptr)
            return;
        for (TOKEN_PRIVILEGES& was : prior_)
            if (was.PrivilegeCount != 0)
                ::AdjustTokenPrivileges(token_, FALSE, &was, 0, nullptr, nullptr);
        ::CloseHandle(token_);
    }

private:
    HANDLE token_{nullptr};
    TOKEN_PRIVILEGES prior_[2]{};
};

inline void set_owner(const fs::path& p, const std::string& sid_text) {
    PSID sid = nullptr;
    REQUIRE(::ConvertStringSidToSidW(yuzu::win::to_wide(sid_text).c_str(), &sid));
    const LocalPtr sid_guard{sid, ::LocalFree};
    std::wstring name = p.wstring();
    REQUIRE(::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid,
                                    nullptr, nullptr, nullptr) == ERROR_SUCCESS);
    REQUIRE(owner_sid(p) == sid_text); // the owner change took
}

// A DACL granting `access_mask` (not inheritable) to each SID in `sids` and to nobody else; null
// when it cannot be built.
inline LocalPtr grant_only_acl(DWORD access_mask, const std::vector<std::string>& sids) {
    std::vector<LocalPtr> converted;
    std::vector<EXPLICIT_ACCESS_W> entries;
    converted.reserve(sids.size()); // so no emplace_back below can throw and leak a SID
    for (const std::string& text : sids) {
        PSID sid = nullptr;
        if (!::ConvertStringSidToSidW(yuzu::win::to_wide(text).c_str(), &sid))
            return {nullptr, ::LocalFree};
        converted.emplace_back(sid, ::LocalFree);
        EXPLICIT_ACCESS_W ea{};
        ea.grfAccessPermissions = access_mask;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid);
        entries.push_back(ea);
    }
    PACL acl = nullptr;
    if (::SetEntriesInAclW(static_cast<ULONG>(entries.size()), entries.data(), nullptr, &acl) !=
        ERROR_SUCCESS)
        return {nullptr, ::LocalFree};
    return {acl, ::LocalFree};
}

// Gives ONLY `sids` (by default the token user and SYSTEM) `access_mask` on `p` (protected, not
// inheritable). With FILE_GENERIC_READ | FILE_GENERIC_WRITE that is no WRITE_DAC and no DELETE:
// what a planting user would set so the service can use the file but not re-secure it. Call it
// while the test still holds WRITE_DAC on `p`.
inline void set_only_dacl(const fs::path& p, DWORD access_mask,
                          const std::vector<std::string>& sids = {kSystem, token_user_sid()}) {
    const LocalPtr acl = grant_only_acl(access_mask, sids);
    REQUIRE(acl.get() != nullptr);
    std::wstring name = p.wstring();
    REQUIRE(::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, static_cast<PACL>(acl.get()),
                                    nullptr) == ERROR_SUCCESS);
}

inline void set_read_write_only_dacl(const fs::path& p) {
    set_only_dacl(p, FILE_GENERIC_READ | FILE_GENERIC_WRITE);
}

// The error a CreateFileW of `p` with `access` answers (ERROR_SUCCESS when it opens), examined
// without following a link and with all share modes.
inline DWORD open_error(const fs::path& p, DWORD access) {
    const yuzu::win::NoReparseHandle h{::CreateFileW(
        p.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    return h.get() == INVALID_HANDLE_VALUE ? ::GetLastError() : ERROR_SUCCESS;
}

inline std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

inline constexpr const char* kFiles[] = {"", "-wal", "-shm", "-journal"};

// True when `dir` is on NTFS or ReFS. Hard links need one of them, so a hard-link case run from a
// temp dir on FAT/exFAT or a network share would fail at its set-up, not in the code it tests.
inline bool volume_has_hard_links(const fs::path& dir) {
    wchar_t root[MAX_PATH] = {};
    if (!::GetVolumePathNameW(dir.c_str(), root, MAX_PATH))
        return false;
    wchar_t fs_name[MAX_PATH] = {};
    DWORD flags = 0;
    if (!::GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, &flags, fs_name, MAX_PATH))
        return false;
    const std::wstring name = fs_name;
    return name == L"NTFS" || name == L"ReFS";
}

// A directory carrying the inheritable Users ACE (as C:\ProgramData does), and a database path
// inside it. A sidecar SQLite creates itself would inherit that ACE.
struct AclDbDir {
    yuzu::test::TempDir dir;
    fs::path db;
    AclDbDir(std::string_view prefix, const char* db_name) : dir{prefix} {
        fs::create_directories(dir.path);
        seed_users_ace(dir.path, true);
        db = dir.path / db_name;
    }
    [[nodiscard]] fs::path file(const char* suffix) const { return fs::path{db.string() + suffix}; }
};

// A SID held by no token (the made-up SID of test_echo_store.cpp's foreign-owner case). Used as
// BOTH owner and sole DACL entry of a file the test must be shut out of: an owner that is a group
// in the test's token (BUILTIN\Users, the Administrators group) gets READ_CONTROL and WRITE_DAC
// whatever the DACL says, and it is not the shape production meets, where a later agent account
// is neither the owner nor in the owner group.
inline constexpr const char* kOutsider = "S-1-5-21-1111111111-2222222222-3333333333-1001";

// Hands `p` to `sid_text` as owner, holding SeRestorePrivilege only for this call. False when the
// privilege is not held (the case then SKIPs). Call it while the file's DACL still grants the test
// READ_CONTROL (set_owner reads the owner back).
[[nodiscard]] inline bool set_foreign_owner(const fs::path& p, const std::string& sid_text) {
    yuzu::win::PrivilegeScope restore{L"SeRestorePrivilege"};
    if (!restore.ok())
        return false;
    set_owner(p, sid_text);
    return true;
}

// Shuts the test's own account out of `p`: owner and sole DACL entry are kOutsider, so the test's
// account, SYSTEM and the Administrators group have NO entry at all, not even SYNCHRONIZE. The
// owner goes FIRST, while the old DACL still grants READ_CONTROL for set_owner's read-back, then
// the DACL, while the old DACL still grants WRITE_DAC. False when SeRestorePrivilege is not held.
// Declare a ShutOutGuard so the temp directory can be removed afterwards.
[[nodiscard]] inline bool shut_out(const fs::path& p) {
    if (!set_foreign_owner(p, kOutsider))
        return false;
    set_only_dacl(p, FILE_ALL_ACCESS, {kOutsider});
    return true;
}

// Opens `p` ITSELF (backup semantics, no link followed) and in one call, by handle, makes
// `sid_text` its owner and the one FILE_ALL_ACCESS entry of a protected DACL. By handle because
// SetNamedSecurityInfoW would act on a link's target. The caller holds SeRestorePrivilege, so the
// open is granted READ_CONTROL | WRITE_OWNER | WRITE_DAC whatever the DACL says. Measured on a
// Windows host for a file before it was written (the hand-back sequence).
[[nodiscard]] inline bool set_sole_owner_by_handle(const fs::path& p, const std::string& sid_text) {
    PSID sid = nullptr;
    if (!::ConvertStringSidToSidW(yuzu::win::to_wide(sid_text).c_str(), &sid))
        return false;
    const LocalPtr sid_guard{sid, ::LocalFree};
    const LocalPtr acl = grant_only_acl(FILE_ALL_ACCESS, {sid_text});
    if (!acl)
        return false;
    const yuzu::win::NoReparseHandle file{::CreateFileW(
        p.c_str(), READ_CONTROL | WRITE_OWNER | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (file.get() == INVALID_HANDLE_VALUE)
        return false;
    return ::SetSecurityInfo(file.get(), SE_FILE_OBJECT,
                             OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                                 PROTECTED_DACL_SECURITY_INFORMATION,
                             sid, nullptr, static_cast<PACL>(acl.get()), nullptr) == ERROR_SUCCESS;
}

// Gives a file or a link back to the test: owner and sole entry become the token user, holding
// SeRestorePrivilege only for this call. Never throws: it runs in a destructor.
[[nodiscard]] inline bool hand_back(const fs::path& p) noexcept {
    try {
        yuzu::win::PrivilegeScope restore{L"SeRestorePrivilege"};
        // A failing REQUIRE in token_user_sid() throws: caught below.
        return restore.ok() && set_sole_owner_by_handle(p, token_user_sid());
    } catch (...) {
        return false;
    }
}

// shut_out for a link ITSELF, its target left alone. False when SeRestorePrivilege is not held (the
// case then SKIPs); any other failure fails the case. Declare a ShutOutGuard so the link is handed
// back and the temp directory can be removed.
[[nodiscard]] inline bool shut_out_link(const fs::path& link) {
    yuzu::win::PrivilegeScope restore{L"SeRestorePrivilege"};
    if (!restore.ok())
        return false;
    REQUIRE(set_sole_owner_by_handle(link, kOutsider));
    return true;
}

// Denies the token user FILE_ADD_FILE on `dir` for its scope, so no new file can be created there,
// then puts the DACL it read back. Not inheritable: on a file the same bit is write access. Declare
// it AFTER the AclDbDir, so the DACL is back before the temp directory is removed.
class AddFileDenied {
public:
    explicit AddFileDenied(const fs::path& dir) : dir_{dir.wstring()} {
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::GetNamedSecurityInfoW(dir_.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                        nullptr, nullptr, &before_, nullptr, &sd) == ERROR_SUCCESS);
        sd_.reset(sd);
        PSID user = nullptr;
        REQUIRE(::ConvertStringSidToSidW(yuzu::win::to_wide(token_user_sid()).c_str(), &user));
        const LocalPtr user_guard{user, ::LocalFree};
        EXPLICIT_ACCESS_W ea{};
        ea.grfAccessPermissions = FILE_ADD_FILE;
        ea.grfAccessMode = DENY_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user);
        PACL denied = nullptr;
        REQUIRE(::SetEntriesInAclW(1, &ea, before_, &denied) == ERROR_SUCCESS);
        const LocalPtr acl_guard{denied, ::LocalFree};
        REQUIRE(apply(denied) == ERROR_SUCCESS);
    }
    AddFileDenied(const AddFileDenied&) = delete;
    AddFileDenied& operator=(const AddFileDenied&) = delete;
    ~AddFileDenied() { (void)apply(before_); }

private:
    DWORD apply(PACL dacl) noexcept {
        return ::SetNamedSecurityInfoW(dir_.data(), SE_FILE_OBJECT,
                                       DACL_SECURITY_INFORMATION |
                                           UNPROTECTED_DACL_SECURITY_INFORMATION,
                                       nullptr, nullptr, dacl, nullptr);
    }

    std::wstring dir_;                  // SetNamedSecurityInfoW takes a mutable LPWSTR
    LocalPtr sd_{nullptr, ::LocalFree}; // before_ points into it
    PACL before_ = nullptr;
};

// Gives every file in `dir` back to the test at scope exit, so the temp directory can be removed:
// std::filesystem's remove opens a file with CreateFileW, which a shut-out file refuses. Declare it
// AFTER the AclDbDir, so it runs first, also when a REQUIRE throws. Best effort, never throws: the
// test owns `dir` (it holds WRITE_DAC there), so it gives itself full control of `dir` again, then
// hands each entry back.
struct ShutOutGuard {
    fs::path dir;
    ShutOutGuard(const ShutOutGuard&) = delete;
    ShutOutGuard& operator=(const ShutOutGuard&) = delete;
    explicit ShutOutGuard(fs::path d) : dir{std::move(d)} {}
    ~ShutOutGuard() {
        try {
            set_only_dacl(dir, FILE_ALL_ACCESS);
        } catch (...) {
        }
        std::error_code ec;
        for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
            (void)hand_back(it->path());
    }
};

} // namespace yuzu::test::win_acl

#endif // _WIN32
