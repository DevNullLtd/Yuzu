#pragma once

/**
 * win_owner_only_db_dacl.hpp -- the owner-only protected DACL for a SQLite database's four files
 * (<db>, <db>-wal, <db>-shm, <db>-journal) and the pass that creates, re-secures and judges them.
 * Shared by EchoDatabase::open (echo.db) and KvStore::open (kv_store.db). Windows-only and
 * header-only (empty elsewhere). It RETURNS notes and never logs (agents/shared convention): the
 * caller logs each note with its own prefix.
 *
 * MECHANISM. The state directory inherits C:\ProgramData's ACL (Users: read). The four files
 * SQLite reads for a database get a PROTECTED DACL (SYSTEM, Administrators and the agent's
 * account, FILE_ALL_ACCESS, no inheritance), built from one SDDL string as agents/core
 * temp_file.cpp and updater.cpp do (explicit SIDs, not the Owner Rights alias "OW":
 * execution_artifacts_win.cpp stores that one literally). The pass runs before each
 * sqlite3_open_v2 and once at the end of open():
 *  - a missing file is CREATED here with the protected DACL (no inheritance window; SQLite then
 *    creates nothing on an existing database, and a 0-byte file is a valid empty database);
 *  - an existing file is re-secured in place (an upgraded database on its first open);
 *  - the end pass exists because, on a FRESH (0-page) database, SQLite deletes the pre-created -wal
 *    and -journal and recreates each with the inherited ACL on the first write.
 * -journal is on the list because SQLite replays a HOT rollback journal found beside the database
 * BEFORE it looks at the WAL, as the agent: a journal planted by a local user would otherwise
 * rewrite the database (the #559 class). An empty journal is inert, so the one created here is.
 *
 * PLANTED FILES. A file owned by anyone but SYSTEM, Administrators or the agent account (an
 * individual administrator's own account is NOT one of them), or carrying more than one hard link,
 * is PLANTED: a foreign WAL or journal is replayed into the database, a foreign database is
 * attacker-controlled content, and a hard link shares its target's owner and security descriptor,
 * so re-securing or WAL-initialising it would rewrite the OTHER name's target (the owner test
 * cannot see that). A sidecar is therefore deleted and re-created (see SIDECARS). A main file that
 * is not ours is reported as `main_not_ours` (a refusal too): echo refuses the open; KvStore moves
 * the file aside unread through kv_store_quarantine.hpp and creates a fresh one. Only POSITIVE
 * evidence marks a main file as not ours; an owner that was not read (the read failed, or the
 * volume lacks FILE_PERSISTENT_ACLS: see VOLUMES) or a failed DACL apply yields a note, a
 * failed link-count query yields none, and none of the three by itself fails the open. The
 * tests are yuzu::win::EchoDbOwnerProbe's, shared with app_usage.
 *
 * SIDECARS. A sidecar is removed or replaced only beside a main file that is established as the
 * agent's own: created by this call, or one with no second hard link found whose owner read back as
 * accepted. A sidecar the agent cannot examine is replaced there, like any other sidecar that is
 * not the agent's own. An entry that cannot be removed fails the open with a refusal that names it.
 * A replaced sidecar that could be looked at and was not empty also gets a note with its size; none
 * of its data is read. Beside a main file that is not established, nothing is removed or replaced:
 * a sidecar that fails the owner or link test fails the open and is left in place, and one that
 * cannot be examined gets a note. A main file that cannot be opened to check it, for any answer but
 * the double access denied below, fails the open before any sidecar is looked at.
 *
 * ACCESS DENIED. A file that denies us WRITE_DAC (its owner can do that to dodge the checks) is
 * looked at through a READ_CONTROL-only handle and gets the same two tests; if it passes it keeps
 * its ACL, noted. A MAIN file that both opens answer ERROR_ACCESS_DENIED for sets
 * `main_access_denied`, and the owner could then not be read. Those opens ask no data and no delete
 * access, so no share mode can refuse them. Usually the cause is the file's own security, but a
 * directory at the name, a file pending delete or a filter driver can answer 5 too. It is never a
 * refusal here; it is a fact the caller may act on. Echo ignores it (its open then fails at SQLite,
 * as before); KvStore moves a regular file at such a name aside. Beside such a main file the pass
 * removes nothing and creates nothing (see the rule at the top of the loop).
 * FILE_FLAG_OPEN_REPARSE_POINT examines a planted symlink as the link, never its target.
 *
 * RESIDUALS (#1527): both this pass and the callers' link checks judge the directory ENTRY, and
 * SQLite's Windows VFS ignores SQLITE_OPEN_NOFOLLOW (CreateFileW follows a reparse point), so a
 * link swapped into the entry between the last check and SQLite's own CreateFileW is followed.
 * Recorded limits: outside WAL mode SQLite re-creates -journal per write with the inherited ACL;
 * the pass works on the wide path; Echo and Imprint hand SQLite the UTF-8 name of the path they
 * checked, and KvStore hands it path.string() (the ANSI code page, #9027).
 *
 * VOLUMES. Measured on a Windows host, on FAT32 and on exFAT, as an administrator and as SYSTEM:
 * the volume's flags lack FILE_PERSISTENT_ACLS, an owner read answers success with S-1-1-0 (also
 * for a file created a moment before), and applying the DACL answers success. Not measured: what
 * such a volume keeps of that DACL. Read from the code (an agent run on both logged the note
 * below for each existing kv_store.db file, opened that store and moved nothing): where
 * the flag is absent the probe reads no owner (win_echo_db_owner_probe.hpp), so every existing
 * file gets the "could not read the owner" note (error 50), no owner test applies, the link test
 * still does, and the DACL is applied all the same; an existing main file is not established as
 * the agent's own there (that test still reads the owner), so no sidecar beside it is removed or
 * replaced.
 * On a volume that has the flag, or whose flags cannot be queried, a file whose owner never reads
 * as an accepted one is not judged by the call of this pass that creates it and is judged foreign
 * by the next one. Echo and Imprint run the pass again at the end of open(), so both refuse such a
 * database from the FIRST open (read from the code; no such volume was measured). KvStore moves
 * nothing on either kind of volume: it moves a store only after a file it has just created beside
 * it reads back as its own (kv_store.cpp).
 */

#ifdef _WIN32

#include <win_echo_db_owner_probe.hpp> // windows.h, aclapi.h, sddl.h, win_str.hpp, the owner probe

#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::win {

namespace detail {

using LocalPtr = std::unique_ptr<void, decltype(&::LocalFree)>;
using HandlePtr = std::unique_ptr<void, decltype(&::CloseHandle)>;

inline constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
inline constexpr SECURITY_INFORMATION kDaclInfo =
    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;

} // namespace detail

class OwnerOnlyDbDacl {
public:
    OwnerOnlyDbDacl() { build(); }
    OwnerOnlyDbDacl(const OwnerOnlyDbDacl&) = delete;
    OwnerOnlyDbDacl& operator=(const OwnerOnlyDbDacl&) = delete;

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] DWORD build_error() const noexcept { return error_; } // set at the failing call
    // For CreateFileW: a file created with this SD has the protected DACL from creation.
    [[nodiscard]] SECURITY_ATTRIBUTES* sa() noexcept { return ok_ ? &sa_ : nullptr; }
    // Apply the protected DACL to `file`, a handle that carries WRITE_DAC: ERROR_SUCCESS or the
    // Win32 error. ERROR_INVALID_ACL when the DACL was not built: never hand SetSecurityInfo a
    // NULL DACL, which grants everyone.
    [[nodiscard]] DWORD apply(HANDLE file) const noexcept {
        if (!ok_)
            return ERROR_INVALID_ACL;
        return ::SetSecurityInfo(file, SE_FILE_OBJECT, detail::kDaclInfo, nullptr, nullptr, acl_,
                                 nullptr);
    }
    [[nodiscard]] const yuzu::win::EchoDbOwnerProbe& owner_probe() const noexcept { return probe_; }

private:
    void build() {
        if (!probe_.ok()) { // the token user could not be read
            error_ = probe_.error();
            return;
        }
        // "D:P" = SE_DACL_PROTECTED (a file created with it merges none of the parent's
        // inheritable ACEs); "FA" = FILE_ALL_ACCESS; an ACE with no flags is NO_INHERITANCE.
        LPWSTR raw_sid = nullptr;
        if (!::ConvertSidToStringSidW(probe_.user_sid(), &raw_sid)) {
            error_ = ::GetLastError();
            return;
        }
        const detail::LocalPtr sid_text{raw_sid, ::LocalFree};
        std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;";
        sddl += raw_sid;
        sddl += L')';
        PSECURITY_DESCRIPTOR raw_sd = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                                    &raw_sd, nullptr)) {
            error_ = ::GetLastError();
            return;
        }
        sd_.reset(raw_sd);
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        if (!::GetSecurityDescriptorDacl(sd_.get(), &present, &acl_, &defaulted)) {
            error_ = ::GetLastError();
            return;
        }
        if (!present || acl_ == nullptr) { // never hand SetSecurityInfo a NULL DACL (= everyone)
            error_ = ERROR_INVALID_ACL;
            return;
        }
        sa_.nLength = sizeof(sa_);
        sa_.lpSecurityDescriptor = sd_.get();
        sa_.bInheritHandle = FALSE;
        ok_ = true;
    }

    yuzu::win::EchoDbOwnerProbe probe_; // the token user the DACL names; also the owner test
    // The self-relative protected SD; acl_ points into it.
    detail::LocalPtr sd_{nullptr, ::LocalFree};
    PACL acl_ = nullptr;
    SECURITY_ATTRIBUTES sa_ = {};
    DWORD error_ = ERROR_SUCCESS;
    bool ok_ = false;
};

// Delete a planted sidecar THROUGH a handle opened for DELETE (#6362): POSIX semantics unlink the
// name at once even while another process holds the file open, and the read-only attribute does
// not stop it. A plain DeleteFileW fails (sharing violation / access denied) for exactly those two
// shapes, which is how a planted read-only or held-open sidecar would refuse the open. The handle
// is opened no-follow, so a link is deleted as the link. Returns ERROR_SUCCESS, or the Win32 error.
// An OS without FileDispositionInfoEx (before Windows 10 1809) answers ERROR_INVALID_PARAMETER or
// ERROR_NOT_SUPPORTED, and the old call is tried instead.
// Callers: secure_db_files below, and KvStore's remove op (agents/core/src/kv_store.cpp).
//
// The struct and constants are declared here rather than taken from winbase.h/winnt.h, whose
// definitions sit behind an NTDDI_VERSION guard this build does not set: FileDispositionInfoEx is
// FILE_INFO_BY_HANDLE_CLASS 21, and the flags are FILE_DISPOSITION_FLAG_DELETE (0x1),
// _POSIX_SEMANTICS (0x2) and _IGNORE_READONLY_ATTRIBUTE (0x10).
inline DWORD delete_planted_file(const std::filesystem::path& file) {
    struct DispositionInfoEx {
        DWORD Flags;
    };
    constexpr auto kFileDispositionInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(21);
    constexpr DWORD kDispositionFlags = 0x1 | 0x2 | 0x10;
    HANDLE raw = ::CreateFileW(file.c_str(), DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                               detail::kShareAll, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw != INVALID_HANDLE_VALUE) {
        const detail::HandlePtr h{raw, ::CloseHandle};
        DispositionInfoEx info{kDispositionFlags};
        if (::SetFileInformationByHandle(h.get(), kFileDispositionInfoEx, &info, sizeof(info)))
            return ERROR_SUCCESS;
        const DWORD err = ::GetLastError();
        if (err != ERROR_INVALID_PARAMETER && err != ERROR_NOT_SUPPORTED)
            return err;
    }
    return ::DeleteFileW(file.c_str()) ? ERROR_SUCCESS : ::GetLastError();
}

/// What `secure_db_files` found. `refusal` stops the open. `main_not_ours` (set with `refusal`) is
/// the bare reason the main file is foreign-owned or hard-linked. `main_access_denied` is true when
/// both opens of the main file answered ERROR_ACCESS_DENIED (see the banner); it is never a
/// refusal, and the pass then does nothing beside the main file. `hardening_incomplete` is true when
/// a file was left with the ACL it already had, or its owner could not be read, so the pass cannot
/// vouch that every file is owner-only; the callers that favour availability only log `notes`, and a
/// caller that fails closed refuses on it. `notes` are for the caller to log.
struct SecuredDbFiles {
    std::optional<std::string> refusal;
    std::optional<std::string> main_not_ours;
    bool main_access_denied = false;
    bool hardening_incomplete = false;
    /// The first note that made `hardening_incomplete` true: the cause a caller that refuses on it
    /// quotes (`notes` also holds notes of other kinds, so the first note need not be the cause).
    std::optional<std::string> incomplete_note;
    std::vector<std::string> notes;

    /// Records a file the pass could not vouch for: sets `hardening_incomplete`, keeps the first such
    /// note as `incomplete_note` and appends every one to `notes`.
    void note_incomplete(std::string note) {
        hardening_incomplete = true;
        if (!incomplete_note)
            incomplete_note = note;
        notes.push_back(std::move(note));
    }
};

/// Creates or re-secures `db`, `db`-wal, -shm and -journal (see the banner). `db_label` names the
/// database in the refusal text ("echo.db", "kv_store.db").
[[nodiscard]] inline SecuredDbFiles secure_db_files(const std::filesystem::path& db,
                                                  OwnerOnlyDbDacl& dacl,
                                                  std::string_view db_label) {
    SecuredDbFiles result;
    if (!dacl.ok())
        return result; // the caller warned once, when it built the DACL
    // FILE_READ_ATTRIBUTES is for the link count below. None of these asks for data or DELETE
    // access, so share arbitration never weighs the open: no holder's share mode can refuse it.
    constexpr DWORD kAccess = READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES;
    constexpr DWORD kLookOnly = READ_CONTROL | FILE_READ_ATTRIBUTES; // no WRITE_DAC
    constexpr DWORD kFlags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
    const yuzu::win::EchoDbOwnerProbe& probe = dacl.owner_probe();
    // The main file is the agent's own: created by this call, or opened and passed both tests.
    bool main_ours = false;
    for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
        // Beside a main file that is itself closed to the account, nothing is removed and nothing is
        // created. A caller goes on after such a file (KvStore moves it aside and runs this pass
        // again on a fresh one), so the rule is stated here: those sidecars belong to a store the
        // account cannot open, and removing one could destroy another account's uncheckpointed
        // data. They go with the main file when it is moved.
        if (result.main_access_denied)
            break;
        const bool is_main = suffix[0] == '\0';
        std::filesystem::path file = db;
        file += suffix;
        // from_wide, not path::string(): that narrows through the ANSI code page and would
        // mangle a non-ASCII state directory in the log text and the remedy.
        const std::string name = yuzu::win::from_wide(file.c_str());

        HANDLE raw = ::CreateFileW(file.c_str(), kAccess, detail::kShareAll, dacl.sa(),
                                   OPEN_ALWAYS, kFlags, nullptr);
        const DWORD open_err = ::GetLastError(); // ERROR_ALREADY_EXISTS when it pre-existed
        bool existed = open_err == ERROR_ALREADY_EXISTS;
        bool can_secure = true; // the handle carries WRITE_DAC
        DWORD look_err = ERROR_SUCCESS;
        if (raw == INVALID_HANDLE_VALUE && open_err == ERROR_ACCESS_DENIED) {
            // Either the file cannot be created, or it exists and its DACL withholds WRITE_DAC
            // from us. The second is how a planted file would dodge the checks below, so look
            // at it without WRITE_DAC; a file that is not there fails this open too.
            raw = ::CreateFileW(file.c_str(), kLookOnly, detail::kShareAll, nullptr,
                                OPEN_EXISTING, kFlags, nullptr);
            if (raw == INVALID_HANDLE_VALUE)
                look_err = ::GetLastError();
            else {
                existed = true;
                can_secure = false;
            }
        }
        detail::HandlePtr h{nullptr, ::CloseHandle}; // stays empty when there is no handle
        std::string why;
        std::string remedy;
        if (raw == INVALID_HANDLE_VALUE) {
            if (is_main) {
                // A MAIN file with any other answer was not checked, so it is not established as
                // the agent's own: the open is refused before any sidecar is looked at.
                if (look_err != ERROR_ACCESS_DENIED) {
                    result.refusal = std::format(
                        "{} at {} could not be opened to check it (error {}{}), and was not "
                        "opened: nothing beside it was changed; fix the cause, then restart the "
                        "agent",
                        db_label, name, open_err,
                        look_err == ERROR_SUCCESS ? std::string{}
                                                  : std::format(", then error {}", look_err));
                    return result;
                }
                // Both opens of the MAIN file answered access denied: usually the file's own
                // security, but not only that (see the header banner).
                result.main_access_denied = true;
            }
            // A sidecar the agent cannot examine is replaced, like any other sidecar that is not
            // the agent's own. An entry that cannot be removed fails the open with a refusal that
            // names it. Only beside a main file that is established as the agent's own.
            if (is_main || !main_ours || look_err != ERROR_ACCESS_DENIED) {
                result.note_incomplete(std::format(
                    "could not open {} to secure it (error {}); it keeps its current ACL", name,
                    open_err));
                continue;
            }
            why = std::format("could not be examined (error {})", look_err);
            remedy = "remove it as an administrator, then restart the agent";
        } else {
            h.reset(raw);
            if (!existed) {
                if (is_main)
                    main_ours = true;
                continue; // created just now WITH the protected DACL
            }

            // Positive evidence only: a foreign owner, or a second hard link (which shares the
            // target's owner and so passes the owner test). A failed owner read or link-count
            // query is no evidence.
            DWORD owner_rc = ERROR_SUCCESS;
            if (auto owned_by = probe.foreign_owner(h.get(), &owner_rc)) {
                why = std::move(*owned_by);
                remedy = std::format(
                    "move it aside or remove it{1}, then restart the agent; if its owner "
                    "SID is a former agent account's, check the files first, as the "
                    "upgrading guide describes, and only if its stop rule allows set the "
                    "owner of {0}, {0}-wal, {0}-shm and {0}-journal to the Administrators "
                    "group (an administrator's own account as owner is refused too) and "
                    "grant the agent account full access instead",
                    db_label, is_main ? ", together with its -wal, -shm and -journal files" : "");
            } else if (auto linked = yuzu::win::EchoDbOwnerProbe::extra_links(h.get())) {
                why = std::move(*linked);
                remedy = std::format("remove the other links (fsutil hardlink list \"{}\" names "
                                     "them) or remove it, then restart the agent",
                                     name);
            }
            if (owner_rc != ERROR_SUCCESS) {
                result.note_incomplete(std::format("could not read the owner of {} (error {}); the "
                                                   "owner test is skipped for it",
                                                   name, owner_rc));
            }
            if (is_main && why.empty() && probe.owner_accepted(h.get()))
                main_ours = true;
        }
        if (!why.empty()) {
            if (is_main) {
                result.refusal = std::format("{} at {} {}, and was not opened: {}", db_label, name,
                                             why, remedy);
                result.main_not_ours = why;
                return result;
            }
            if (!main_ours) {
                result.refusal = std::format(
                    "{0} {1}, and {2} could not be established as the agent's own, so it was left "
                    "in place and {2} was not opened: check the files first, as the upgrading "
                    "guide describes",
                    name, why, db_label);
                return result;
            }
            const bool examined = h != nullptr;
            // What is about to be discarded, from the handle already open: its size, no data.
            LARGE_INTEGER size{};
            const bool had_data = examined && ::GetFileSizeEx(h.get(), &size) && size.QuadPart > 0;
            h.reset(); // release our handle before deleting; a link loses only OUR name
            if (const DWORD del_err = delete_planted_file(file); del_err != ERROR_SUCCESS) {
                result.refusal = std::format("{} {}, and could not be removed (error {}): {}",
                                             name, why, del_err, remedy);
                return result;
            }
            if (had_data) {
                result.notes.push_back(std::format("{} was not empty ({} bytes): it was removed "
                                                   "unread, so nothing in it is replayed",
                                                   name, size.QuadPart));
            }
            raw = ::CreateFileW(file.c_str(), kAccess, detail::kShareAll, dacl.sa(), CREATE_NEW,
                                kFlags, nullptr);
            if (raw == INVALID_HANDLE_VALUE) {
                result.refusal = std::format(
                    "{} {}; it was removed but could not be re-created (error {}), so {} was not "
                    "opened{}",
                    name, why, ::GetLastError(), db_label,
                    examined ? ""
                             : ": check what is at that name now, and remove it as an "
                               "administrator, then restart the agent");
                return result;
            }
            h.reset(raw);
            result.notes.push_back(std::format("replaced {}, which {}", name, why));
            continue; // re-created WITH the protected DACL
        }
        if (!can_secure) {
            // Ours by owner and link count, but its DACL withholds WRITE_DAC: nothing to apply.
            result.note_incomplete(std::format(
                "could not open {} to secure it (error {}); it keeps its current ACL", name,
                open_err));
            continue;
        }
        // No owner was read (a failed read, or a volume without FILE_PERSISTENT_ACLS) or the owner
        // is ours: re-secure in place. Best-effort -- availability of a diagnostics DB over
        // confidentiality.
        if (const DWORD rc = dacl.apply(h.get()); rc != ERROR_SUCCESS) {
            result.note_incomplete(std::format("could not apply the owner-only DACL to {} (error "
                                               "{}); it keeps its current ACL",
                                               name, rc));
        }
    }
    return result;
}

// A sidecar that quarantine_corrupt_db could not rename was COPIED into the quarantine set
// (agents/shared/sqlite_quarantine.hpp), and a copy is created with the directory's inherited ACL,
// which can let Users read a corrupt database's WAL (process, network and registry capture) while
// the live files are protected. Re-apply the protected DACL to each sidecar that exists beside the
// quarantined file, by handle and without following a link, opened as secure_db_files opens
// the live names and judged by the same two tests first: the pass runs for every OCCUPIED derived
// name, and a local user who predicts the quarantine name (the current epoch second) can squat
// `<claimed>-wal` ahead of time with a hard link, which shares its target's security descriptor,
// so applying the DACL to it would rewrite the TARGET's. A name with a foreign owner or a second
// link is therefore left alone and noted (for echo, the live sidecar that could not take that name
// was removed by the quarantine: the first recorded limit in sqlite_quarantine.hpp, the
// squatted-sidecar name). A renamed sidecar keeps its DACL, so for echo's this repeats what it has.
// Not secure_db_files itself: its OPEN_ALWAYS would create empty sidecars beside the evidence.
// KvStore never has a sidecar copied (it sets a claim op, under which one that cannot be renamed
// stops the move). For it this pass protects a moved sidecar that passes the owner and link
// tests: secure_db_files judged no sidecar of a store that was then moved.
// Best effort and noted, the same availability-over-confidentiality posture as the live files.
/// `store_name` is the store's name in the notes ("Echo", "the KV store").
[[nodiscard]] inline std::vector<std::string>
secure_quarantined_sidecars(const std::filesystem::path& quarantined, const OwnerOnlyDbDacl& dacl,
                            std::string_view store_name) {
    std::vector<std::string> notes;
    if (!dacl.ok())
        return notes; // the caller warned once, when it built the DACL
    constexpr DWORD kAccess = READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES; // link count
    const yuzu::win::EchoDbOwnerProbe& probe = dacl.owner_probe();
    for (const char* suffix : {"-wal", "-shm", "-journal"}) {
        std::filesystem::path file = quarantined;
        file += suffix;
        const std::string name = yuzu::win::from_wide(file.c_str());
        HANDLE raw = ::CreateFileW(file.c_str(), kAccess, detail::kShareAll, nullptr,
                                   OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            const DWORD err = ::GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
                notes.push_back(std::format("could not open quarantined {} to secure it (error "
                                            "{}); it keeps its current ACL",
                                            name, err));
            }
            continue; // no such sidecar in this quarantine set
        }
        const detail::HandlePtr h{raw, ::CloseHandle};
        // Positive evidence only, as for the live names: a failed owner read is no evidence.
        DWORD owner_rc = ERROR_SUCCESS;
        std::optional<std::string> why = probe.foreign_owner(h.get(), &owner_rc);
        if (!why)
            why = yuzu::win::EchoDbOwnerProbe::extra_links(h.get());
        if (owner_rc != ERROR_SUCCESS) {
            notes.push_back(std::format("could not read the owner of quarantined {} (error {}); "
                                        "the owner test is skipped for it",
                                        name, owner_rc));
        }
        if (why) {
            notes.push_back(std::format("quarantined {} {} and is not {}'s; it keeps its current "
                                        "ACL",
                                        name, *why, store_name));
            continue;
        }
        if (const DWORD rc = dacl.apply(h.get()); rc != ERROR_SUCCESS) {
            notes.push_back(std::format("could not apply the owner-only DACL to quarantined {} "
                                        "(error {}); it keeps its current ACL",
                                        name, rc));
        }
    }
    return notes;
}

} // namespace yuzu::win

#endif // _WIN32
