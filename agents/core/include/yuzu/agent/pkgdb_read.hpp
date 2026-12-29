#pragma once

/**
 * pkgdb_read.hpp -- the thin POSIX shell that reads the Linux package databases in-process
 * (SAM-45), replacing the `dpkg-query` and `rpm -qa` subprocesses, and the file lists of one named
 * package (read_package_files).
 *
 * Moved from agents/plugins/installed_apps/src/installed_apps_pkgdb_read.hpp so a second plugin can
 * read the same databases with no dependency on installed_apps. It is in agent-core, not
 * agents/shared, because it links sqlite (docs/cpp-conventions.md: agents/shared is zero-dependency
 * header-only leaves only): a target that includes this header must carry sqlite itself (sqlite3_dep;
 * installed_apps/meson.build does), because the header is header-only and includes sqlite3.h. The
 * wall-clock bound on the whole read
 * (read_host_packages_bounded, the one frozen plugin-local bounded site, ADR-3008) stays in
 * installed_apps_pkgdb_read.hpp; every reader here takes `expired` and polls it. A new consumer
 * bounds its own call in agent-core; nothing here spawns a thread.
 *
 * The parsers are pure leaves in agents/shared (dpkg_status_parsers.hpp, dpkg_list_parsers.hpp,
 * rpmdb_parsers.hpp, pkgdb_budget.hpp) and tested without a filesystem; this
 * header is the part that touches one: no-follow opens under an injected root
 * (a unit test passes a temporary directory, production passes "/"), format
 * detection by file, the read-only sqlite connection, and the before/after
 * change stamp. POSIX only -- the whole body is compiled out on Windows, where
 * the plugin walks the registry.
 *
 * Detection order (the old tool-binary order, now by DATABASE file):
 *   1. dpkg    <root>/var/lib/dpkg/status (+ status.d/): the text database. An absent
 *              status is "not dpkg". It is the answer only when at least one stanza is
 *              `installed` (what inv_record_from_dpkg requires, and the least app_record_from_dpkg
 *              requires: it also wants flag ok and want install or deinstall, so a host whose
 *              installed stanzas are all flagged reinstreq is dpkg with inventory rows and no list
 *              row, as on the old path); one with none (empty, or only config-files, half-installed
 *              and other non-installed states) falls through, so an rpm host that carries a stale
 *              dpkg tree is still read as rpm. A pending update journal (a digits-named file in
 *              var/lib/dpkg/updates) is dpkg_updates:locked, with no rows and no fall-through: see
 *              read_dpkg.
 *   2. rpm     the first of usr/lib/sysimage/rpm, var/lib/rpm, usr/share/rpm that holds a database
 *              file (a symlinked candidate directory is never followed: on current Fedora, RHEL and
 *              SUSE /var/lib/rpm links to the sysimage copy, which is tried first), and in it the
 *              first of rpmdb.sqlite, Packages.db, Packages that exists. A database that was read
 *              and holds no package does not end detection: the next candidate directory is tried,
 *              and when none yields a package the answer is ecosystem none. A lone data.mdb (an LMDB
 *              rpmdb) is unsupported_format, not "no rpm". A skipped symlink that has a database file
 *              behind it (a stat, nothing opened) is rpmdb:symlink_refused unless it resolves to a
 *              directory whose database this reader read itself (an empty one counts): on current
 *              Fedora, RHEL and SUSE /var/lib/rpm links to the sysimage directory that is read, and
 *              on the older layout the sysimage link points at var/lib/rpm. A database that exists
 *              but was never read is never an empty list.
 *   3. nothing the plugin's pacman and apk legs run as before (ecosystem none, no failure).
 *
 * Every failure is a "<source>:<cause>" token (HostPackages::failure) and returns NO packages:
 * one unreadable record fails the whole read, so the caller reports a degraded answer
 * (CONSTRAINED, rows kept by the server) and never publishes a smaller roster as complete.
 *
 * Hardening that is not in the parsers:
 *   - the LEAF is opened O_NOFOLLOW relative to its directory descriptor, regular files only
 *     (posix_secure_read.hpp); the directories above it are reached by path and their symlinks ARE
 *     followed, as the old tools followed them. The sqlite leg then reopens the file BY PATH
 *     (sqlite needs the path to find its -wal/-shm siblings), a documented residual for root-owned
 *     directories;
 *   - the RPM database file's size, mtime and ctime are stamped from the OPENED descriptor before and
 *     after the read; a difference is changed_during_read whatever else happened. (read_host_packages's
 *     dpkg read has no stamp: text files read whole in one pass; read_package_files stamps the dpkg
 *     roster, see below.) For the ndb and Berkeley DB files the stamp is
 *     not enough on its own, because rpm rewrites them in place, so the reader also refuses to read
 *     while rpm's transaction lock is held: see rpm_transaction_refusal;
 *   - sqlite is opened read-only with the untrusted-database posture (defensive, no trusted
 *     schema, a length limit, a progress-handler deadline, query_only, cell_size_check);
 *   - a WAL-mode database whose -wal sidecar is absent or empty is opened immutable=1: an
 *     unprivileged account cannot create the -shm a plain read-only WAL open needs (measured on
 *     alma9 as `nobody`: mode=ro fails, immutable reads every row), and an empty WAL means every
 *     committed page is already in the main file. A rollback-journal database is NOT opened
 *     immutable: it is read under a shared lock, exactly as `rpm -qa` read it.
 *
 * read_package_files (the file lists of one package name): the answer is every instance of the name
 * that has files on disk, with its file list, all-or-nothing on any failure in either database.
 * Detection differs from read_host_packages in two respects: BOTH databases are queried, and dpkg
 * (read first) is consulted when any stanza is in a state with files; the rpm database is then ALWAYS
 * read, so a stray installed dpkg stanza on an rpm host cannot hide the rpm packages. Instances come back
 * dpkg's first, each naming its ecosystem, and `database_found` says whether a package database was found
 * (a dpkg roster with a stanza in a state with files, or an rpm database holding a package); no
 * instance with `database_found` set is "not installed" and with it clear is "no database".
 * max_instances counts across both.
 *   - rpm: the same containers and the same hostile-input rules; the list comes from the header
 *     blob that names the package (DIRNAMES, BASENAMES, DIRINDEXES), so it is as consistent as the
 *     name and version beside it and needs no second check. A header with no NAME, or an empty one, is
 *     corrupt, as in read_host_packages.
 *   - dpkg, which states: a stanza is an instance in every state in which dpkg -L lists files: installed,
 *     unpacked, half-configured, triggers-awaited, triggers-pending and half-installed (files are partly
 *     on disk). PackageInstance::state carries the state word, so nothing is passed off as installed.
 *     config-files is NOT an instance: the package is removed and only its leftover configuration remains.
 *     (read_host_packages' detection, the any_installed test, is unchanged and still wants an
 *     `installed` stanza; read_package_files takes the dpkg path for any stanza in a state with files.)
 *   - dpkg, which file: the package's list lives in a SEPARATE file from its status stanza. dpkg opens ONE
 *     path for it (lib/dpkg/db-ctrl-format.c, pkg_infodb_get_file): var/lib/dpkg/info/<pkg>:<arch>.list
 *     only for a package whose stanza says Multi-Arch: same in an info database of format 1 (the
 *     info/format file), else <pkg>.list, and never falls back to the other name. So does this reader: it
 *     reads info/format through the info directory (absent or 0 is the legacy layout, 1 multiarch; any other
 *     number, or a `format-new` beside it, which dpkg leaves while it upgrades the layout, is
 *     dpkg_list:unsupported_format), forms the one leaf, and a missing leaf is dpkg_list:unreadable.
 *   - dpkg, the bracket: because the list is a separate file from the status text, the two can disagree
 *     while dpkg runs. The read is therefore bracketed: the roster's identity (the status file, or its
 *     absence; the status.d directory itself, stamped from its own handle; and every entry its listing
 *     names, whatever its type, including one the status read then skips; each by a no-follow stat of dev,
 *     ino, size, mtime and ctime) is taken before the status read and again after the last list file, and
 *     the update journal (var/lib/dpkg/updates) is checked empty before and again after. A journal record
 *     at the end is dpkg_updates:locked; a different status identity is dpkg_status:changed_during_read,
 *     and a different status.d identity dpkg_status_d:changed_during_read; either way no instances are
 *     returned, never old status metadata beside new file lists. Why that is enough: dpkg notes a package
 *     in the update journal (lib/dpkg/dbmodify.c, modstatdb_note) BEFORE it replaces that package's list
 *     file (src/main/archives.c), and removes the record only when it rewrites the status file by rename
 *     (modstatdb_checkpoint). So a list file that changed after the first check leaves, at the second
 *     check, either a journal record or a new status identity. dpkg never writes status.d; it is
 *     bracketed anyway, because the roster read is the status file plus status.d and the bracket should
 *     hold the whole of it. Creating or removing an entry of any name changes the directory's own mtime
 *     and ctime, so an entry that appears and is gone again between the two stamps still changes the
 *     stamp; any change inside the roster directory refuses (a refusal, never a wrong list). That
 *     ordering is read from the dpkg source; the concurrent-upgrade run at the gates is its proof. A busy
 *     host fails the call (locked or changed_during_read); the caller reports it and the operator
 *     retries; no retry loop is built here. A change made inside one timestamp tick of the first
 *     stamp (a same-size rewrite, or an entry created and removed again) is the documented residual
 *     of every stamp in this file; the Linux directory clock is coarse.
 *   - dpkg diversions (dpkg-divert) are not applied: a diverted file is listed where dpkg recorded
 *     it for the package.
 */

#if !defined(_WIN32)

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <expected>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <dpkg_list_parsers.hpp>
#include <dpkg_status_parsers.hpp>
#include <pkgdb_budget.hpp>
#include <posix_dir_walk.hpp>
#include <posix_secure_read.hpp>
#include <rpmdb_parsers.hpp>

namespace yuzu::agent::pkgdb {

using yuzu::shared::DpkgPackage;
using yuzu::shared::PkgDbBudget;
using yuzu::shared::PkgDbCause;
using yuzu::shared::RpmPackage;

/// What one read may spend. `wall` is applied by the caller that bounds the read (the installed_apps
/// plugin's read_host_packages_bounded; the same deadline is the readers' `expired`).
struct Limits {
    std::size_t max_packages = 50000;
    /// 32 MiB of dpkg text IN TOTAL: the status file and every status.d file share one budget. A
    /// single file over it is `oversized`; files that each fit but sum over it are `byte_cap`.
    /// read_package_files reads its package list files under a second budget of the same size, each
    /// list read with this cap and then charged to that budget, so one file over it is `oversized`
    /// and lists that each fit but sum over it are `byte_cap`.
    std::uint64_t dpkg_max_bytes = 32ull * 1024 * 1024;
    std::uint64_t rpm_max_header_bytes = 32ull * 1024 * 1024; ///< one rpm header blob
    std::uint64_t rpm_max_total_bytes = 1ull << 30;           ///< all rpm headers of one read: bytes READ
    /// The strings the rpm readers KEEP, in total (PkgDbBudget::kept_left). Apart from the read bound
    /// because one stored string can be named by several fields: six copies of a 32 MiB header's
    /// text would otherwise be admitted under the 1 GiB read bound. 8 MiB is the old inner capture cap
    /// of the `rpm -qa` call (kToolOutputCap in installed_apps_plugin.cpp), above the collector's
    /// 3.5 MiB outer cap, so no host the old path could report is newly refused.
    std::uint64_t rpm_max_kept_bytes = 8ull * 1024 * 1024;
    /// The most text a FILE-LIST read (read_package_files) keeps, in total, across BOTH ecosystems: every
    /// path is charged its length plus sizeof(std::string) before it is copied. Larger than the rpm
    /// roster figure above, which was sized for a roster's strings: a package of 60,000 files at about 90
    /// bytes and the per-string charge is about 7 MiB, near that bound. The rpm read of
    /// read_package_files takes what the dpkg lists left of it; read_host_packages keeps 8 MiB.
    std::uint64_t file_list_max_kept_bytes = 32ull * 1024 * 1024;
    std::chrono::milliseconds wall{20000};                    ///< milliseconds so a test can use a short wall
    int sqlite_busy_ms = 2000;
    std::size_t max_files = 100000;   ///< files one package may list (read_package_files)
    /// Instances of one package name that have files on disk, in any state and across both databases
    /// (read_package_files).
    std::size_t max_instances = 64;
};

/// The answer for one host. `failure` set means NOTHING was returned (ecosystem none and both
/// vectors empty); `ecosystem == none` with no failure means no dpkg or rpm database exists.
struct HostPackages {
    enum class Ecosystem { none, dpkg, rpm };
    Ecosystem ecosystem = Ecosystem::none;
    std::vector<DpkgPackage> dpkg;
    std::vector<RpmPackage> rpm;
    std::string failure; ///< "<source>:<cause>", source in dpkg_status, dpkg_status_d, dpkg_updates, rpm_sqlite, rpm_ndb, rpm_bdb, rpmdb, pkgdb
};

namespace detail {

[[nodiscard]] inline std::string failure_token(std::string_view source, PkgDbCause cause) {
    std::string out{source};
    out += ':';
    out += yuzu::shared::pkgdb_cause_token(cause);
    return out;
}

[[nodiscard]] inline PkgDbCause cause_of(yuzu::shared::ReadError e) noexcept {
    switch (e) {
    case yuzu::shared::ReadError::symlink_refused: return PkgDbCause::symlink_refused;
    case yuzu::shared::ReadError::not_regular: return PkgDbCause::not_regular;
    case yuzu::shared::ReadError::oversized: return PkgDbCause::oversized;
    case yuzu::shared::ReadError::none:
    case yuzu::shared::ReadError::io: break;
    }
    return PkgDbCause::unreadable;
}

/// <root>/<rel>, with a trailing separator on root dropped ("/" joins as "/rel").
[[nodiscard]] inline std::string join(const std::string& root, std::string_view rel) {
    std::string base = root;
    while (!base.empty() && base.back() == '/')
        base.pop_back();
    base += '/';
    base += rel;
    return base;
}

/// Why a directory under the database tree could not be opened (the caller has already treated ENOENT
/// as "absent"): a link is refused by name, a non-directory is not_regular, anything else unreadable.
[[nodiscard]] inline PkgDbCause dir_open_cause(const std::string& path, int err) {
    struct stat st {};
    if (::lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode))
        return PkgDbCause::symlink_refused;
    return err == ENOTDIR ? PkgDbCause::not_regular : PkgDbCause::unreadable;
}

/// The most entries one directory listing may visit: twice max_packages (a status.d package is one
/// control file and one `.md5sums` sibling). Over it is row_cap.
[[nodiscard]] inline std::size_t dir_entry_bound(const Limits& lim) noexcept {
    return lim.max_packages > std::numeric_limits<std::size_t>::max() / 2
               ? std::numeric_limits<std::size_t>::max()
               : lim.max_packages * 2;
}

/// What identifies the opened file's state: taken from the descriptor before the first read and
/// again after the last. ctime moves on every write(2) and an unprivileged writer cannot restore
/// it, so a same-size, mtime-restoring in-place write still changes the stamp.
struct Stamp {
    std::uint64_t dev = 0;
    std::uint64_t ino = 0;
    std::int64_t size = 0;
    std::int64_t mtime_sec = 0;
    std::int64_t mtime_nsec = 0;
    std::int64_t ctime_sec = 0;
    std::int64_t ctime_nsec = 0;
    friend bool operator==(const Stamp&, const Stamp&) = default;
};

[[nodiscard]] inline Stamp stamp_from(const struct stat& st) noexcept {
    const struct timespec m = yuzu::shared::mtime_of(st);
    const struct timespec c = yuzu::shared::ctime_of(st);
    return Stamp{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino),
                 static_cast<std::int64_t>(st.st_size), static_cast<std::int64_t>(m.tv_sec),
                 static_cast<std::int64_t>(m.tv_nsec), static_cast<std::int64_t>(c.tv_sec),
                 static_cast<std::int64_t>(c.tv_nsec)};
}

[[nodiscard]] inline std::optional<Stamp> stamp_of(int fd) noexcept {
    struct stat st {};
    if (::fstat(fd, &st) != 0)
        return std::nullopt;
    return stamp_from(st);
}

/// Which directory, whatever path or link reached it: st_dev and st_ino, nothing else (a Stamp also
/// carries size and times, which a directory comparison must not).
struct DirId {
    std::uint64_t dev = 0;
    std::uint64_t ino = 0;
    friend bool operator==(const DirId&, const DirId&) = default;
};

[[nodiscard]] inline DirId dir_id_of(const struct stat& st) noexcept {
    return DirId{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)};
}

/// A ByteSource over an open descriptor: pread, EINTR retried, a short read (the file shrank under
/// us) is a failure. The descriptor must outlive the source.
[[nodiscard]] inline yuzu::shared::ByteSource fd_source(int fd, std::uint64_t size) {
    yuzu::shared::ByteSource s;
    s.size = size;
    s.read_at = [fd, size](std::uint64_t off, std::span<std::uint8_t> out) {
        if (off > size || out.size() > size - off)
            return false;
        std::size_t done = 0;
        while (done < out.size()) {
            const ssize_t n = ::pread(fd, out.data() + done, out.size() - done,
                                      static_cast<off_t>(off + done));
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                return false;
            }
            if (n == 0)
                return false;
            done += static_cast<std::size_t>(n);
        }
        return true;
    };
    return s;
}

// ── dpkg ────────────────────────────────────────────────────────────────────

struct DpkgRead {
    std::vector<DpkgPackage> packages;
    std::string failure;
};

/// Names in status.d that are not packages: hidden files and the `<package>.md5sums` file image
/// builders write beside each package's control file.
[[nodiscard]] inline bool status_d_skips(std::string_view name) noexcept {
    return name.empty() || name.front() == '.' || name.ends_with(".md5sums");
}

/// The names of the packages in an open status.d directory, sorted (readdir order is arbitrary; the answer
/// must not be): the capped listing read_dpkg_status_d reads from and the roster stamp walks, so both see
/// the same entries. Hidden files and `.md5sums` files are skipped; the walk is bounded in entries
/// (dir_entry_bound) and in names (max_packages, row_cap) and polls the deadline on every entry, skipped or
/// not. Returns why it stopped, or nothing when `names` is the whole listing.
template <typename ReadDirFn = yuzu::shared::detail::DefaultReadDirFn>
[[nodiscard]] inline std::optional<PkgDbCause>
list_status_d(DIR* dir, const Limits& lim, PkgDbBudget& budget, std::vector<std::string>& names,
              ReadDirFn&& readdir_fn = &yuzu::shared::detail::default_readdir) {
    std::optional<PkgDbCause> stopped; // why the callback ended the walk early
    const auto walk = yuzu::shared::walk_dir_capped(
        dir, dir_entry_bound(lim),
        [&](const struct dirent* e) {
            if (auto t = budget.check_time(); !t) {
                stopped = t.error();
                return false;
            }
            const std::string_view name{e->d_name};
            if (status_d_skips(name))
                return true;
            if (names.size() >= lim.max_packages) {
                stopped = PkgDbCause::row_cap;
                return false;
            }
            names.emplace_back(name);
            return true;
        },
        std::forward<ReadDirFn>(readdir_fn));
    if (stopped)
        return stopped;
    if (walk.enumeration_error)
        return PkgDbCause::unreadable;
    if (walk.truncated)
        return PkgDbCause::row_cap;
    std::sort(names.begin(), names.end());
    return std::nullopt;
}

/// status.d: a directory of single-stanza control files (the layout minimal images with no shell
/// and no package manager use in place of one status file; dpkg-query itself does not read it).
/// Each package is one control file named for it, plus a `<package>.md5sums` sibling that is
/// skipped. A real file has no Status field, so a stanza without one is read as
/// `install ok installed` (MissingStatus::installed); a stanza that does have one is held to the
/// three-word rule. One component per call through the dir-fd forms; regular files only. A symlink
/// entry fails the read (never followed), a directory, FIFO or device entry is skipped, an
/// oversized file fails it, and the number of packages is bounded by max_packages (row_cap). The
/// listing is bounded in entries too (twice max_packages: a package is one control file and one
/// .md5sums sibling; over it is row_cap) and polls the deadline on every entry, skipped or not. A
/// listing that fails part-way fails the read (unreadable), never a shorter list. A missing
/// directory is normal and benign. `readdir_fn` defaults to the real readdir and is overridable
/// only for tests.
template <typename ReadDirFn = yuzu::shared::detail::DefaultReadDirFn>
[[nodiscard]] inline DpkgRead
read_dpkg_status_d(const std::string& root, const Limits& lim, PkgDbBudget& budget,
                   ReadDirFn&& readdir_fn = &yuzu::shared::detail::default_readdir) {
    constexpr std::string_view kSource = "dpkg_status_d";
    DpkgRead out;
    const std::string path = join(root, "var/lib/dpkg/status.d");
    auto dir = yuzu::shared::open_dir_no_follow(path);
    if (!dir.opened()) {
        if (dir.err == ENOENT)
            return out; // benign absent
        out.failure = failure_token(kSource, dir_open_cause(path, dir.err));
        return out;
    }

    std::vector<std::string> names;
    if (const auto stopped = list_status_d(dir.dir.get(), lim, budget, names, std::forward<ReadDirFn>(readdir_fn))) {
        out.failure = failure_token(kSource, *stopped);
        return out;
    }

    // Merged once after the loop: the merge indexes every package already collected, so a per-file
    // merge is quadratic in the file count. A failure returns no rows (the readers' contract).
    std::vector<DpkgPackage> collected;
    for (const auto& name : names) {
        if (auto t = budget.check_time(); !t) {
            out.failure = failure_token(kSource, t.error());
            return out;
        }
        auto file = yuzu::shared::read_file_no_follow_at(dir.dir.fd(), name.c_str(), lim.dpkg_max_bytes);
        if (!file.ok()) {
            if (file.error == yuzu::shared::ReadError::not_regular)
                continue; // a directory, FIFO or device entry
            if (file.error == yuzu::shared::ReadError::io && file.err == ENOENT)
                continue; // removed between the listing and the open
            out.failure = failure_token(kSource, cause_of(file.error));
            return out;
        }
        if (auto r = budget.charge_bytes(file.data.size()); !r) {
            out.failure = failure_token(kSource, r.error());
            return out;
        }
        auto parsed = yuzu::shared::parse_dpkg_status(file.data, budget,
                                                      yuzu::shared::MissingStatus::installed);
        if (!parsed) {
            out.failure = failure_token(kSource, parsed.error());
            return out;
        }
        // A status.d control file holds exactly one INSTALLED stanza (one package). A zero-byte or
        // comment-only file, one that parses to nothing or to several stanzas, or whose one stanza is in
        // another state (config-files, half-installed, triggers-pending...: the mapper would drop it
        // silently), is a damaged record: carrying on would publish a roster one package short as
        // complete (ADR-0016, 2026-11-20: a package is never silently left out of a roster published as
        // complete). The status FILE may still be empty.
        if (parsed->size() != 1 || parsed->front().status != "installed") {
            out.failure = failure_token(kSource, PkgDbCause::corrupt);
            return out;
        }
        collected.insert(collected.end(), std::make_move_iterator(parsed->begin()),
                         std::make_move_iterator(parsed->end()));
    }
    // Two distinct control files claiming one (Package, Architecture) is an ambiguous roster: keeping the
    // first would hide the package whose own file went missing or was overwritten with another's record.
    if (yuzu::shared::has_duplicate_package(collected)) {
        out.failure = failure_token(kSource, PkgDbCause::corrupt);
        return out;
    }
    yuzu::shared::merge_dpkg_status_d(out.packages, std::move(collected));
    return out;
}

/// A name in var/lib/dpkg/updates that is an update-journal record: ASCII digits only. dpkg's own
/// rule (cleanupdates() in dbmodify.c); `tmp.i` and every other name is ignored.
[[nodiscard]] inline bool is_dpkg_journal_record(std::string_view name) noexcept {
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) { return c >= '0' && c <= '9'; });
}

/// Is a dpkg update journal pending? Returns the failure token, or "" when the directory holds no
/// record. `dpkg-query -W` printed the status file MERGED with these records (it replays them in
/// memory before it answers, whether or not it may write them back); this reader reads the status
/// file alone, so while a dpkg run is in progress, or after an interrupted one until dpkg next runs,
/// the status file alone is the PRE-journal roster. Merging means re-implementing dpkg's
/// record-replacement rules, a larger risk than the gap, so the answer is `dpkg_updates:locked` with
/// no rows. An absent directory means no journal; a link or non-directory in its place, or a listing
/// that fails, is a named failure and never "no journal". Nothing in the directory is opened or read:
/// only names are listed, through the same capped walk as status.d, the deadline polled per entry.
template <typename ReadDirFn = yuzu::shared::detail::DefaultReadDirFn>
[[nodiscard]] inline std::string
dpkg_updates_failure(const std::string& root, const Limits& lim, PkgDbBudget& budget,
                     ReadDirFn&& readdir_fn = &yuzu::shared::detail::default_readdir) {
    constexpr std::string_view kSource = "dpkg_updates";
    const std::string path = join(root, "var/lib/dpkg/updates");
    auto dir = yuzu::shared::open_dir_no_follow(path);
    if (!dir.opened())
        return dir.err == ENOENT ? std::string{} : failure_token(kSource, dir_open_cause(path, dir.err));

    std::optional<PkgDbCause> stopped; // why the callback ended the walk early
    const std::size_t entry_bound = dir_entry_bound(lim);
    const auto walk = yuzu::shared::walk_dir_capped(
        dir.dir.get(), entry_bound,
        [&](const struct dirent* e) {
            if (auto t = budget.check_time(); !t) {
                stopped = t.error();
                return false;
            }
            if (is_dpkg_journal_record(e->d_name)) {
                stopped = PkgDbCause::locked;
                return false;
            }
            return true;
        },
        std::forward<ReadDirFn>(readdir_fn));
    if (stopped)
        return failure_token(kSource, *stopped);
    if (walk.enumeration_error || walk.truncated)
        return failure_token(kSource, walk.enumeration_error ? PkgDbCause::unreadable : PkgDbCause::row_cap);
    return {};
}

[[nodiscard]] inline DpkgRead read_dpkg(const std::string& root, const Limits& lim,
                                        const std::function<bool()>& expired) {
    constexpr std::string_view kSource = "dpkg_status";
    DpkgRead out;
    PkgDbBudget budget{.rows_left = lim.max_packages,
                       .bytes_left = lim.dpkg_max_bytes,
                       .max_item_bytes = lim.dpkg_max_bytes,
                       .expired = expired};

    auto file = yuzu::shared::read_file_no_follow(join(root, "var/lib/dpkg/status"), lim.dpkg_max_bytes);
    if (file.ok()) {
        if (auto r = budget.charge_bytes(file.data.size()); !r) {
            out.failure = failure_token(kSource, r.error());
            return out;
        }
        auto parsed = yuzu::shared::parse_dpkg_status(file.data, budget,
                                                      yuzu::shared::MissingStatus::corrupt);
        if (!parsed) {
            out.failure = failure_token(kSource, parsed.error());
            return out;
        }
        out.packages = std::move(*parsed);
    } else if (!(file.error == yuzu::shared::ReadError::io && file.err == ENOENT)) {
        out.failure = failure_token(kSource, cause_of(file.error)); // present but unreadable
        return out;
    }

    auto status_d = read_dpkg_status_d(root, lim, budget);
    if (!status_d.failure.empty()) {
        // Deliberate: the status packages parsed above are discarded. Answering with them alone would
        // publish a roster without the status.d-only packages as the host's complete one (the server
        // would record those as removed); no partial result is the readers' contract (pkgdb_budget.hpp).
        out.packages.clear();
        out.failure = std::move(status_d.failure);
        return out;
    }
    // A pending update journal makes the status file alone an incomplete roster (see
    // dpkg_updates_failure): refuse, discarding what was parsed, exactly as the status.d failure does.
    // Checked whether or not a status file or status.d exists: a journal record with no status beside
    // it is a dpkg tree this reader cannot interpret, and a named refusal beats a guessed "not dpkg".
    if (auto journal = dpkg_updates_failure(root, lim, budget); !journal.empty()) {
        out.packages.clear();
        out.failure = std::move(journal);
        return out;
    }
    yuzu::shared::merge_dpkg_status_d(out.packages, std::move(status_d.packages));
    return out;
}

// ── rpm ─────────────────────────────────────────────────────────────────────

struct RpmRead {
    bool found = false; ///< a database file (or an unsupported marker) exists in this directory
    /// The directory this candidate was opened as (fstat of the descriptor); empty when that failed,
    /// which can only turn a link to it into a refusal.
    std::optional<DirId> opened;
    /// This candidate is a symlink (never followed) with a database file behind it: the directory the
    /// link resolves to. read_host_packages refuses unless that directory is one it read itself.
    std::optional<DirId> symlinked_db;
    std::size_t headers = 0; ///< header blobs the visitor was given (0: a database that holds no package)
    std::string failure;
};

/// One header blob -> one package, or the cause the whole read fails with. The strings the package
/// keeps are charged to `budget`'s kept-text bound (Limits::rpm_max_kept_bytes).
[[nodiscard]] inline std::expected<RpmPackage, PkgDbCause>
collect_header(std::span<const std::uint8_t> blob, PkgDbBudget& budget) {
    auto header = yuzu::shared::RpmHeader::parse(blob);
    if (!header)
        return std::unexpected(header.error());
    return yuzu::shared::rpm_package_from_header(*header, budget);
}

/// sqlite's URI for `path`: `%`, `?` and `#` are the only characters a URI path reads specially.
[[nodiscard]] inline std::string sqlite_uri(std::string_view path, bool immutable) {
    std::string out{"file:"};
    for (const char c : path) {
        switch (c) {
        case '%': out += "%25"; break;
        case '?': out += "%3F"; break;
        case '#': out += "%23"; break;
        default: out += c; break;
        }
    }
    out += immutable ? "?mode=ro&immutable=1" : "?mode=ro";
    return out;
}

[[nodiscard]] inline PkgDbCause cause_of_sqlite(int rc) noexcept {
    switch (rc & 0xFF) {
    case SQLITE_BUSY:
    case SQLITE_LOCKED: return PkgDbCause::locked;
    case SQLITE_CORRUPT:
    case SQLITE_NOTADB:
    case SQLITE_ERROR: return PkgDbCause::corrupt; // incl. a missing Packages table
    case SQLITE_TOOBIG: return PkgDbCause::oversized;
    case SQLITE_INTERRUPT: return PkgDbCause::timeout;
    default: return PkgDbCause::unreadable;
    }
}

struct SqliteCloser {
    void operator()(sqlite3* db) const noexcept { sqlite3_close(db); }
};
struct StmtFinalizer {
    void operator()(sqlite3_stmt* s) const noexcept { sqlite3_finalize(s); }
};

/// True when the sidecar `name` in `dir_fd` is absent or an empty regular file. Anything that
/// cannot be shown absent or empty (a link, a directory, an unreadable stat) is "not empty".
[[nodiscard]] inline bool sidecar_absent_or_empty(int dir_fd, const char* name) noexcept {
    struct stat st {};
    if (::fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    return S_ISREG(st.st_mode) && st.st_size == 0;
}

// A note on `fd`: it is the raw no-follow descriptor the caller keeps for the header read and the change
// stamp; sqlite opens the path itself. POSIX fcntl locks belong to the process per inode, so closing
// `fd` (when the caller's scope ends, after this connection is closed) would drop the main-file locks of
// any OTHER in-process connection to the same inode. The exposure is near nil: the only such connection is an
// overlapping read by this same reader (an abandoned bounded worker can outlive its call), every connection
// here is read-only, and the change stamp backstops a read torn by a writer.
template <typename Visit>
[[nodiscard]] inline yuzu::shared::PkgDbVoid
read_rpm_sqlite(const std::string& db_path, int dir_fd, const char* name, int fd, const Limits& lim,
                PkgDbBudget& budget, Visit&& visit) {
    // The first bytes decide the open mode and refuse a file that is not sqlite at all.
    std::array<std::uint8_t, 20> head{};
    for (std::size_t done = 0; done < head.size();) {
        const ssize_t n = ::pread(fd, head.data() + done, head.size() - done, static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR)
                continue; // an interrupted syscall is not a damaged database (compare fd_source)
            return std::unexpected(PkgDbCause::unreadable);
        }
        if (n == 0)
            return std::unexpected(PkgDbCause::truncated); // the file ends inside the header
        done += static_cast<std::size_t>(n);
    }
    if (std::memcmp(head.data(), "SQLite format 3\0", 16) != 0)
        return std::unexpected(PkgDbCause::corrupt);
    const bool wal_mode = head[18] == 2 && head[19] == 2;
    const std::string wal = std::string{name} + "-wal";
    const bool immutable = wal_mode && sidecar_absent_or_empty(dir_fd, wal.c_str());

    sqlite3* raw = nullptr;
    const int open_rc = sqlite3_open_v2(sqlite_uri(db_path, immutable).c_str(), &raw,
                                        SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX,
                                        nullptr);
    std::unique_ptr<sqlite3, SqliteCloser> db{raw}; // owns the handle even on a failed open
    if (open_rc != SQLITE_OK)
        return std::unexpected(cause_of_sqlite(open_rc));

    // Untrusted-database posture. The length limit bounds every blob and the schema text alike.
    sqlite3_limit(db.get(), SQLITE_LIMIT_LENGTH, static_cast<int>(lim.rpm_max_header_bytes));
    if (sqlite3_db_config(db.get(), SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr) != SQLITE_OK ||
        sqlite3_db_config(db.get(), SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr) != SQLITE_OK)
        return std::unexpected(PkgDbCause::unreadable);
    sqlite3_busy_timeout(db.get(), lim.sqlite_busy_ms);
    // The progress handler stops a statement as SQLITE_INTERRUPT; the cause is then the budget's own
    // (timeout, or unreadable when `expired` threw), never a guess from the sqlite code.
    const auto sqlite_cause = [&budget](int code) {
        if ((code & 0xFF) == SQLITE_INTERRUPT)
            if (const auto t = budget.check_time(); !t)
                return t.error();
        return cause_of_sqlite(code);
    };
    sqlite3_progress_handler(
        db.get(), 1000,
        +[](void* p) noexcept -> int {
            return static_cast<const PkgDbBudget*>(p)->check_time().has_value() ? 0 : 1;
        },
        &budget);
    if (const int rc = sqlite3_exec(db.get(), "PRAGMA query_only=1; PRAGMA cell_size_check=ON",
                                    nullptr, nullptr, nullptr);
        rc != SQLITE_OK)
        return std::unexpected(sqlite_cause(rc));

    sqlite3_stmt* raw_stmt = nullptr;
    if (const int rc = sqlite3_prepare_v2(db.get(), "SELECT blob FROM Packages", -1, &raw_stmt, nullptr);
        rc != SQLITE_OK)
        return std::unexpected(sqlite_cause(rc));
    std::unique_ptr<sqlite3_stmt, StmtFinalizer> stmt{raw_stmt};

    for (;;) {
        const int rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE)
            break;
        if (rc != SQLITE_ROW)
            return std::unexpected(sqlite_cause(rc));
        // The progress handler fires every 1000 VM steps, which a small table never reaches; poll
        // the deadline once per row as well so the cause is deterministic at any size.
        if (auto t = budget.check_time(); !t)
            return std::unexpected(t.error());
        if (sqlite3_column_type(stmt.get(), 0) != SQLITE_BLOB)
            return std::unexpected(PkgDbCause::corrupt);
        const int len = sqlite3_column_bytes(stmt.get(), 0);
        const void* data = sqlite3_column_blob(stmt.get(), 0);
        if (len <= 0 || data == nullptr)
            return std::unexpected(PkgDbCause::corrupt);
        if (static_cast<std::uint64_t>(len) > budget.max_item_bytes)
            return std::unexpected(PkgDbCause::oversized);
        if (auto r = budget.charge_row(); !r)
            return std::unexpected(r.error());
        if (auto r = budget.charge_bytes(static_cast<std::uint64_t>(len)); !r)
            return std::unexpected(r.error());
        if (auto r = visit(std::span<const std::uint8_t>(static_cast<const std::uint8_t*>(data),
                                                         static_cast<std::size_t>(len)),
                           budget);
            !r)
            return std::unexpected(r.error());
    }
    return {};
}

/// The lock query rpm_transaction_refusal makes: the real fcntl(F_GETLK). A function pointer type so a
/// test's own callable (a lambda with capture) overrides it through the template parameter.
using LockQueryFn = int (*)(int, struct flock*);
[[nodiscard]] inline int default_lock_query(int fd, struct flock* probe) noexcept {
    return ::fcntl(fd, F_GETLK, probe);
}

/// Is another process inside an rpm transaction? Answers the cause that refuses the read, or
/// nullopt when the database may be read. For the ndb and Berkeley DB files only: rpm rewrites them
/// IN PLACE (ndb clears a slot and zeroes its blob, moving neighbours; Berkeley DB pages reach the
/// file when a write cursor closes), and every writer holds rpm's transaction lock for the whole run
/// (rpmtsRun -> rpmtxnBegin(RPMTXN_WRITE): an fcntl write lock on `.rpm.lock`, created by rpm
/// beside the database). `rpm -qa` was isolated from a writer by the lock the library takes for it
/// (ndb: a shared flock on Packages.db; Berkeley DB: the shared environment), a read-only reader of
/// the raw file is not, and a read torn between a writer's steps can be a structurally valid, wrong
/// roster. So: ask fcntl(F_GETLK) whether a write lock would conflict, and read nothing if it would.
///
/// NEVER takes a lock (no flock, no F_SETLK): this reader must not delay rpm. The lock file is opened
/// through the database's own directory descriptor, the leaf not followed. ENOENT means no
/// transaction has ever run there: not locked. A link, a non-regular file or a failed fcntl is its own
/// cause, never "not locked". Residual: rpm's lock path is configurable (%_rpmlock_path); one moved
/// out of the database directory is not seen. The stamp stays as the second line of defence: with
/// the lock free after the first stamp, a writer already running has finished and a later one moves
/// the stamp. Second residual, of that second line: the stamp is size plus mtime and ctime, so it has
/// the filesystem's timestamp granularity; an in-place rewrite that keeps the size, starts after the
/// lock probe and lands in the same timestamp tick as the first stamp is not detected.
///
/// The probe is a WRITE lock on purpose, so it also reports a SHARED holder. rpm 4.14's rpmlock.c only
/// ever asks for a write lock on the file, but rpm 4.20's rpmts.c takes a read lock for a transaction
/// begun without RPMTXN_WRITE (rpmtsVerifyDB, `rpmdb --verifydb`); other rpm files may do the same.
/// No query (`rpm -qa`) begins a transaction, so what a read-lock holder costs is one degraded read
/// while it runs (no rows, stored rows kept; the next read succeeds). A read-lock probe would be
/// exact, but it changes the mechanism and its kernel semantics cannot be shown on every host; this
/// is the conservative side. The probe type is pinned by test.
///
/// `lock_query` is fcntl(fd, F_GETLK, probe) and is overridable only for tests: no real filesystem
/// can be made to refuse the query, and a failed query must read as `unreadable`, never as free.
template <typename LockQuery = LockQueryFn>
[[nodiscard]] inline std::optional<PkgDbCause>
rpm_transaction_refusal(int dir_fd, LockQuery&& lock_query = &default_lock_query) {
    const auto lock = yuzu::shared::open_file_no_follow_at(dir_fd, ".rpm.lock");
    if (!lock.opened()) {
        if (lock.error == yuzu::shared::ReadError::io && lock.err == ENOENT)
            return std::nullopt;
        return cause_of(lock.error);
    }
    struct flock probe {};
    probe.l_type = F_WRLCK;
    probe.l_whence = SEEK_SET;
    probe.l_start = 0;
    probe.l_len = 0; // the whole file
    if (lock_query(lock.file.fd(), &probe) != 0)
        return PkgDbCause::unreadable;
    if (probe.l_type != F_UNLCK)
        return PkgDbCause::locked;
    return std::nullopt;
}

/// What looking behind a skipped symlinked database directory showed.
struct LinkProbe {
    std::optional<DirId> hidden; ///< the directory the link resolves to, when a database file is behind it
    bool refused = false;        ///< the inspection itself was refused (EACCES and the like): unknown, not absent
};

/// An errno that says "nothing there" (a dangling link, a missing name, a link loop), the same set read_rpm_dir treats as absent. Any
/// other stat failure is a refusal: a database we cannot show absent (the rule read_rpm_dir states below).
[[nodiscard]] inline bool means_absent(int err) noexcept {
    return err == ENOENT || err == ENOTDIR || err == ELOOP;
}

/// Looks behind `dir_path` when it is a symlink: the directory it resolves to when a database file is behind
/// it, or `refused` when the agent's account cannot search the target, so that a refusal is never read as
/// "no database behind the link" (a different, populated directory would then be published as complete). Not a
/// link, a dangling one, or no database file behind it is neither. stat only, which follows the whole chain (a
/// link to a link resolves to the same directory): nothing is opened or read through it.
[[nodiscard]] inline LinkProbe symlink_hides_database(const std::string& dir_path) {
    LinkProbe out;
    struct stat st {};
    if (::lstat(dir_path.c_str(), &st) != 0 || !S_ISLNK(st.st_mode))
        return out;
    struct stat target {};
    if (::stat(dir_path.c_str(), &target) != 0) {
        out.refused = !means_absent(errno);
        return out;
    }
    for (const char* name : {"rpmdb.sqlite", "Packages.db", "Packages", "data.mdb"}) {
        if (::stat((dir_path + '/' + name).c_str(), &st) == 0) {
            out.hidden = dir_id_of(target);
            return out;
        }
        if (!means_absent(errno))
            out.refused = true; // keep looking: a later name may still show the database
    }
    return out;
}

/// Reads the rpm database in `rel_dir`, if there is one. `found == false` with no failure means this
/// directory holds no database (try the next); a link with a database behind it is remembered in
/// `symlinked_db`, a regular file where the directory belongs is `rpmdb:not_regular`, and a failure is final.
/// `visit(blob, budget)` receives each header blob in turn (valid for the call only) and returns a
/// PkgDbVoid; what it keeps is the caller's, and is meaningful only when the returned failure is empty.
template <typename Visit>
[[nodiscard]] inline RpmRead read_rpm_dir(const std::string& root, std::string_view rel_dir,
                                          const Limits& lim, const std::function<bool()>& expired,
                                          Visit&& visit) {
    RpmRead out;
    const std::string dir_path = join(root, rel_dir);
    auto dir = yuzu::shared::open_dir_no_follow(dir_path);
    if (!dir.opened()) {
        // Absent, or a symlink / non-directory (a symlinked var/lib/rpm is skipped on purpose, never
        // followed): the next location. A symlink with a database behind it is remembered by the
        // directory it resolves to, so that read_host_packages can refuse, rather than answer an empty
        // list, unless that directory's database was read. Anything else (a permission refusal) is a
        // database we cannot show absent.
        if (dir.err == ENOENT || dir.err == ENOTDIR || dir.err == ELOOP) {
            // A regular file (or any non-directory that is not a link) where the directory belongs is
            // not an absent database: say so, so that `list` never answers "no applications found" as
            // if that were authoritative. lstat tells it from a link (handled below) and from a path
            // that is simply missing (its lstat fails, an ancestor that is not a directory included).
            if (struct stat entry {}; ::lstat(dir_path.c_str(), &entry) == 0 && !S_ISDIR(entry.st_mode) &&
                                          !S_ISLNK(entry.st_mode)) {
                out.found = true;
                out.failure = failure_token("rpmdb", PkgDbCause::not_regular);
                return out;
            }
            const auto link = symlink_hides_database(dir_path);
            if (link.refused && !link.hidden) {
                out.found = true;
                out.failure = failure_token("rpmdb", PkgDbCause::unreadable);
                return out;
            }
            out.symlinked_db = link.hidden;
            return out;
        }
        out.found = true;
        out.failure = failure_token("rpmdb", PkgDbCause::unreadable);
        return out;
    }

    if (struct stat st {}; ::fstat(dir.dir.fd(), &st) == 0)
        out.opened = dir_id_of(st);

    using BlobReader = yuzu::shared::PkgDbVoid (*)(const yuzu::shared::ByteSource&, PkgDbBudget&,
                                                   const yuzu::shared::RpmBlobFn&);
    struct Candidate {
        const char* file;
        const char* source;
        BlobReader read_blobs; ///< null for sqlite, which needs a connection rather than a byte source
    };
    static constexpr Candidate kCandidates[] = {
        {"rpmdb.sqlite", "rpm_sqlite", nullptr},
        {"Packages.db", "rpm_ndb", &yuzu::shared::read_rpm_ndb},
        {"Packages", "rpm_bdb", &yuzu::shared::read_rpm_bdb}};

    for (const auto& c : kCandidates) {
        auto file = yuzu::shared::open_file_no_follow_at(dir.dir.fd(), c.file);
        if (!file.opened() && file.error == yuzu::shared::ReadError::io && file.err == ENOENT)
            continue;
        out.found = true;
        if (!file.opened()) {
            out.failure = failure_token(c.source, cause_of(file.error));
            return out;
        }
        const int fd = file.file.fd();
        const auto before = stamp_of(fd);
        // After the first stamp and before the first read: a writer already running has not finished,
        // and what it leaves is read by nobody. sqlite keeps its own isolation (a shared lock).
        if (c.read_blobs) {
            if (const auto refusal = rpm_transaction_refusal(dir.dir.fd())) {
                out.failure = failure_token(c.source, *refusal);
                return out;
            }
        }
        PkgDbBudget budget{.rows_left = lim.max_packages,
                           .bytes_left = lim.rpm_max_total_bytes,
                           .kept_left = lim.rpm_max_kept_bytes,
                           .max_item_bytes = lim.rpm_max_header_bytes,
                           .expired = expired};
        const auto counted = [&out, &visit](std::span<const std::uint8_t> blob,
                                            PkgDbBudget& b) -> yuzu::shared::PkgDbVoid {
            ++out.headers;
            return visit(blob, b);
        };
        yuzu::shared::PkgDbVoid result;
        if (!c.read_blobs) {
            result = read_rpm_sqlite(join(dir_path, c.file), dir.dir.fd(), c.file, fd, lim, budget, counted);
        } else {
            result = c.read_blobs(fd_source(fd, file.size), budget,
                                  [&counted, &budget](std::span<const std::uint8_t> blob) {
                                      return counted(blob, budget);
                                  });
        }
        // A rpm transaction that rewrote the file under the read wins over whatever the read made of it.
        const auto after = stamp_of(fd);
        if (!before || !after || *before != *after) {
            out.failure = failure_token(c.source, PkgDbCause::changed_during_read);
            return out;
        }
        if (!result) {
            out.failure = failure_token(c.source, result.error());
            return out;
        }
        return out;
    }

    // No known database file: a lone LMDB data file means a database this reader does not decode.
    struct stat st {};
    if (::fstatat(dir.dir.fd(), "data.mdb", &st, AT_SYMLINK_NOFOLLOW) == 0) {
        out.found = true;
        out.failure = failure_token("rpmdb", PkgDbCause::unsupported_format);
    }
    return out;
}

/// What read_rpm_host found: `has_packages` is true when a database that holds packages was read and
/// accepted (every header was given to the visitor); a failure means NOTHING the visitor kept may be
/// used.
struct RpmHostRead {
    bool found = false; ///< a database file was found, with or without a package in it
    bool has_packages = false;
    std::string failure;
};

/// The rpm half of host detection: the first of usr/lib/sysimage/rpm, var/lib/rpm, usr/share/rpm that
/// holds a database with at least one package, read through `visit` (see read_rpm_dir).
template <typename Visit>
[[nodiscard]] inline RpmHostRead read_rpm_host(const std::string& root, const Limits& lim,
                                               const std::function<bool()>& expired, Visit&& visit) {
    RpmHostRead out;
    static constexpr std::string_view kRpmDirs[] = {"usr/lib/sysimage/rpm", "var/lib/rpm",
                                                    "usr/share/rpm"};
    std::vector<DirId> read_dirs; // directories whose database was read, even an empty one
    std::vector<DirId> link_dirs; // directories behind the skipped links that hide a database
    // A database that exists behind a link this reader never follows is a refusal, not an empty list,
    // unless the link resolves to a directory whose database was read here: on current Fedora, RHEL and
    // SUSE /var/lib/rpm links to the sysimage directory just read, and on the older layout the sysimage
    // link points at var/lib/rpm, which is read AFTER the link is seen. So the comparison is made when
    // a database is about to be ACCEPTED (its own directory is then in read_dirs) and once more when
    // the loop ends with none: `rpm -qa` would have followed %_dbpath to the link's directory, so a
    // different, populated directory must not be published as the roster while a link hides another.
    // Only links recorded BEFORE the accepted directory count; a link on a later candidate is not
    // examined (#8574).
    const auto was_read = [&read_dirs](const DirId& id) {
        return std::find(read_dirs.begin(), read_dirs.end(), id) != read_dirs.end();
    };
    const auto a_link_is_unresolved = [&] {
        return !std::all_of(link_dirs.begin(), link_dirs.end(), was_read);
    };
    for (const auto dir : kRpmDirs) {
        auto rpm = read_rpm_dir(root, dir, lim, expired, visit);
        if (!rpm.failure.empty()) {
            out.failure = std::move(rpm.failure);
            return out;
        }
        if (rpm.found) {
            out.found = true;
            if (rpm.opened)
                read_dirs.push_back(*rpm.opened);
            if (rpm.headers != 0) {
                if (a_link_is_unresolved()) {
                    out.failure = failure_token("rpmdb", PkgDbCause::symlink_refused);
                    return out;
                }
                out.has_packages = true;
                return out;
            }
            continue; // a database with no package does not end detection
        }
        if (rpm.symlinked_db)
            link_dirs.push_back(*rpm.symlinked_db);
    }
    if (a_link_is_unresolved())
        out.failure = failure_token("rpmdb", PkgDbCause::symlink_refused);
    return out; // otherwise neither: the plugin's pacman and apk legs run
}

/// read_rpm_host collecting every header into `packages`.
[[nodiscard]] inline RpmHostRead read_rpm_packages(const std::string& root, const Limits& lim,
                                                   const std::function<bool()>& expired,
                                                   std::vector<RpmPackage>& packages) {
    return read_rpm_host(
        root, lim, expired,
        [&packages](std::span<const std::uint8_t> blob, PkgDbBudget& budget) -> yuzu::shared::PkgDbVoid {
            auto pkg = collect_header(blob, budget);
            if (!pkg)
                return std::unexpected(pkg.error());
            packages.push_back(std::move(*pkg));
            return {};
        });
}

/// dpkg is the answer only when a stanza is `installed`: what inv_record_from_dpkg requires, and the
/// least app_record_from_dpkg requires (it also wants flag ok and want install or deinstall). A
/// status holding only config-files, half-installed and other non-installed states (a stale tree on
/// an rpm host) would yield no row, so it falls through. One whose installed stanzas all fail the
/// list mapper's extra test is still dpkg: inventory rows, no list row, as on the old path.
[[nodiscard]] inline bool any_installed(const std::vector<DpkgPackage>& packages) {
    return std::any_of(packages.begin(), packages.end(),
                       [](const DpkgPackage& p) { return p.status == "installed"; });
}

} // namespace detail

/// Reads the dpkg or rpm database under `root` ("/" in production). `expired` is polled by every
/// reader (rows, pages and sqlite VM steps); it may be empty (no deadline).
[[nodiscard]] inline HostPackages read_host_packages(const std::string& root, const Limits& lim,
                                                     const std::function<bool()>& expired) {
    HostPackages out;

    auto dpkg = detail::read_dpkg(root, lim, expired);
    if (!dpkg.failure.empty()) {
        out.failure = std::move(dpkg.failure);
        return out;
    }
    if (detail::any_installed(dpkg.packages)) {
        out.ecosystem = HostPackages::Ecosystem::dpkg;
        out.dpkg = std::move(dpkg.packages);
        return out;
    }

    std::vector<RpmPackage> packages;
    const auto rpm = detail::read_rpm_packages(root, lim, expired, packages);
    if (!rpm.failure.empty())
        out.failure = rpm.failure;
    else if (rpm.has_packages) {
        out.ecosystem = HostPackages::Ecosystem::rpm;
        out.rpm = std::move(packages);
    }
    return out;
}

// ── the file list of one package ────────────────────────────────────────────

/// One instance of a package name that has files on disk, in one database.
struct PackageInstance {
    HostPackages::Ecosystem ecosystem = HostPackages::Ecosystem::none; ///< the database it came from
    std::string version; ///< dpkg: the Version field; rpm: [epoch:]version-release
    std::string arch;
    /// dpkg: the Status state word, which is `installed` or one of unpacked, half-configured,
    /// triggers-awaited, triggers-pending and half-installed (dpkg -L lists the files of all of them; in
    /// the last five the package is not fully installed). rpm: `installed`. A package whose files were
    /// removed (dpkg's config-files) is not an instance.
    std::string state;
    /// The paths as the database holds them: raw bytes, not validated as UTF-8 (a path is split on
    /// newline only, as dpkg splits it, so a CR or an odd byte is kept). A caller that puts them on a
    /// wire encodes them.
    std::vector<std::string> files;
};

/// The answer for one package name. `failure` set means NOTHING was returned (no instances,
/// `database_found` clear). Otherwise `database_found` says a package database exists (a dpkg roster
/// holding a stanza in a state with files, or an rpm database holding a package) and `instances` are
/// the name's instances in it, dpkg's first, empty when the package is not installed: found with no instances is
/// "not installed", not found is "no package database".
/// Which limit a `row_cap` failure names: dpkg, `dpkg_status:row_cap` is max_instances or the roster's own
/// row cap (max_packages) and `dpkg_list:row_cap` is max_files; rpm, `<container>:row_cap` (rpm_sqlite,
/// rpm_ndb or rpm_bdb) is max_instances (counted across both databases), max_files or the database's own
/// row cap, one token for all three because the container reader adds the source to the cause the visitor
/// returns. The remedy is the same, so no finer token exists.
struct PackageFiles {
    bool database_found = false;
    std::vector<PackageInstance> instances;
    std::string failure; ///< "<source>:<cause>"; dpkg_list, dpkg_status, dpkg_status_d, dpkg_updates and the HostPackages sources
};

namespace detail {

/// The identity of var/lib/dpkg/status, no-follow, taken from the path (a directory above it is followed
/// as for every read here). Absent is a valid stamp: a status.d-only tree has no status file, and one
/// that appears or vanishes between two stamps is a change.
struct StatusStamp {
    bool present = false;
    Stamp stamp;
    friend bool operator==(const StatusStamp&, const StatusStamp&) = default;
};

/// What read_dpkg reads, identified: the status file (or its absence), the status.d directory itself, and
/// every entry the status.d listing names, whatever its type (one the read then skips included), by name in
/// sorted order. The directory is stamped from its own handle before the listing: creating or removing an
/// entry of any name moves its mtime and ctime, so an entry that appears and is gone between two stamps
/// changes the stamp (unless both happen inside one timestamp tick of the first stamp: Linux directory
/// times come from a coarse clock), which two listings could not show. A list file that changed since the roster was
/// read leaves a journal record or a different roster identity (see the file comment).
struct RosterStamp {
    StatusStamp status;
    Stamp status_d_dir; ///< all zero when status.d is absent
    std::vector<std::pair<std::string, Stamp>> status_d;
    friend bool operator==(const RosterStamp&, const RosterStamp&) = default;
};

/// Takes the roster stamp, or the failure token of why it cannot be taken: only ENOENT is an absent
/// file or directory, any other stat error is a failure. An entry that vanishes between the listing and
/// its stat is left out (the directory stamp shows it).
[[nodiscard]] inline std::expected<RosterStamp, std::string>
stamp_dpkg_roster(const std::string& root, const Limits& lim, const std::function<bool()>& expired) {
    RosterStamp out;
    struct stat st {};
    if (::fstatat(AT_FDCWD, join(root, "var/lib/dpkg/status").c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
        out.status = StatusStamp{true, stamp_from(st)};
    else if (errno != ENOENT)
        return std::unexpected(failure_token("dpkg_status", PkgDbCause::unreadable));

    constexpr std::string_view kSource = "dpkg_status_d";
    const std::string path = join(root, "var/lib/dpkg/status.d");
    auto dir = yuzu::shared::open_dir_no_follow(path);
    if (!dir.opened()) {
        if (dir.err == ENOENT)
            return out;
        return std::unexpected(failure_token(kSource, dir_open_cause(path, dir.err)));
    }
    const auto dir_stamp = stamp_of(dir.dir.fd()); // before the listing
    if (!dir_stamp)
        return std::unexpected(failure_token(kSource, PkgDbCause::unreadable));
    out.status_d_dir = *dir_stamp;
    PkgDbBudget clock{.expired = expired};
    std::vector<std::string> names;
    if (const auto stopped = list_status_d(dir.dir.get(), lim, clock, names))
        return std::unexpected(failure_token(kSource, *stopped));
    for (const auto& name : names) {
        if (auto t = clock.check_time(); !t)
            return std::unexpected(failure_token(kSource, t.error()));
        if (::fstatat(dir.dir.fd(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT)
                continue;
            return std::unexpected(failure_token(kSource, PkgDbCause::unreadable));
        }
        out.status_d.emplace_back(name, stamp_from(st));
    }
    return out;
}

/// "<name>" or "<name>:<arch>" as a caller names a dpkg package. Names are compared exactly with the
/// roster's, with no case folding (dpkg stores them lowercase and the caller passes roster names). The
/// architecture is present only when the argument has a colon: `pkg:` carries an EMPTY architecture, which
/// matches only a stanza whose Architecture is empty (in practice no stanza).
struct DpkgQuery {
    std::string_view name;
    std::optional<std::string_view> arch;
};

[[nodiscard]] inline DpkgQuery split_dpkg_query(std::string_view arg) noexcept {
    const auto colon = arg.find(':');
    return colon == std::string_view::npos ? DpkgQuery{arg, std::nullopt}
                                           : DpkgQuery{arg.substr(0, colon), arg.substr(colon + 1)};
}

/// A package in this dpkg state has files on disk, so `dpkg -L` lists them: every state but config-files
/// (the package is removed and only configuration remains) and not-installed (which the status parser
/// never returns).
[[nodiscard]] inline bool dpkg_state_has_files(std::string_view state) noexcept {
    return state != "config-files" && state != "not-installed";
}

/// info/format is a number and a newline; this much is more than any real one.
inline constexpr std::size_t kInfodbFormatCap = 64;

/// Which layout the info directory `info_fd` is in: the `format` file (absent is the legacy layout),
/// refused with unsupported_format while a `format-new` entry exists (dpkg's marker for a layout upgrade
/// that has not committed). Read no-follow through the directory descriptor, outside the injected list
/// reader.
[[nodiscard]] inline std::expected<yuzu::shared::DpkgInfodbFormat, PkgDbCause> read_infodb_format(int info_fd) {
    auto format = yuzu::shared::DpkgInfodbFormat::legacy;
    auto file = yuzu::shared::read_file_no_follow_at(info_fd, "format", kInfodbFormatCap);
    if (file.ok()) {
        const auto parsed = yuzu::shared::parse_dpkg_infodb_format(file.data);
        if (!parsed)
            return std::unexpected(parsed.error());
        format = *parsed;
    } else if (!(file.error == yuzu::shared::ReadError::io && file.err == ENOENT)) {
        return std::unexpected(cause_of(file.error));
    }
    struct stat st {};
    if (::fstatat(info_fd, "format-new", &st, AT_SYMLINK_NOFOLLOW) == 0)
        return std::unexpected(PkgDbCause::unsupported_format);
    if (errno != ENOENT)
        return std::unexpected(PkgDbCause::unreadable);
    return format;
}

/// The dpkg branch of read_package_files: `status` is the roster read_dpkg returned for the roster
/// stamp `before`; the instances of the queried name are appended to `instances`. Returns the failure
/// token, empty on success (the caller then discards every instance on a failure). See the file comment
/// for the bracket.
template <typename ReadList>
[[nodiscard]] inline std::string
dpkg_package_files(const std::string& root, const DpkgQuery& query, const std::vector<DpkgPackage>& status,
                   const RosterStamp& before, const Limits& lim, const std::function<bool()>& expired,
                   ReadList& read_list, std::uint64_t& kept_left,
                   std::vector<PackageInstance>& instances) {
    constexpr std::string_view kSource = "dpkg_list";

    std::vector<const DpkgPackage*> selected;
    for (const auto& p : status) {
        if (!dpkg_state_has_files(p.status) || p.name != query.name ||
            (query.arch && p.architecture != *query.arch))
            continue;
        if (selected.size() >= lim.max_instances)
            return failure_token("dpkg_status", PkgDbCause::row_cap);
        selected.push_back(&p);
    }

    PkgDbBudget budget{.rows_left = lim.max_packages,
                       .bytes_left = lim.dpkg_max_bytes,
                       .kept_left = kept_left,
                       .max_item_bytes = lim.dpkg_max_bytes,
                       .expired = expired};
    if (auto t = budget.check_time(); !t)
        return failure_token(kSource, t.error());

    if (!selected.empty()) {
        const std::string info_path = join(root, "var/lib/dpkg/info");
        auto info = yuzu::shared::open_dir_no_follow(info_path);
        if (!info.opened())
            return failure_token(kSource, info.err == ENOENT ? PkgDbCause::unreadable
                                                             : dir_open_cause(info_path, info.err));
        const auto format = read_infodb_format(info.dir.fd());
        if (!format)
            return failure_token(kSource, format.error());
        for (const DpkgPackage* p : selected) {
            // The path is formed from the matched stanza's own text, so it is checked here.
            const auto leaf = yuzu::shared::dpkg_list_leaf(
                p->name, p->architecture,
                p->multi_arch_same && *format == yuzu::shared::DpkgInfodbFormat::multiarch);
            if (!leaf)
                return failure_token(kSource, PkgDbCause::corrupt);
            auto file = read_list(info.dir.fd(), leaf->c_str(), static_cast<std::size_t>(lim.dpkg_max_bytes));
            if (!file.ok()) // an absent leaf too: the status says the files are on disk
                return failure_token(kSource, cause_of(file.error));
            if (auto r = budget.charge_bytes(file.data.size()); !r)
                return failure_token(kSource, r.error());
            auto files = yuzu::shared::parse_dpkg_list(file.data, budget, lim.max_files);
            if (!files)
                return failure_token(kSource, files.error());
            instances.push_back(PackageInstance{HostPackages::Ecosystem::dpkg, p->version, p->architecture,
                                                p->status, std::move(*files)});
        }
    }

    kept_left = budget.kept_left;

    // The closing half of the bracket: a journal record, or a different roster identity, means dpkg ran
    // since the status read and a list above may not belong to it.
    if (auto journal = dpkg_updates_failure(root, lim, budget); !journal.empty())
        return journal;
    const auto after = stamp_dpkg_roster(root, lim, expired);
    if (!after)
        return after.error();
    if (after->status != before.status)
        return failure_token("dpkg_status", PkgDbCause::changed_during_read);
    if (after->status_d_dir != before.status_d_dir || after->status_d != before.status_d)
        return failure_token("dpkg_status_d", PkgDbCause::changed_during_read);
    return {};
}

} // namespace detail

/// The instances of package `name` that have files on disk, with their file lists, under `root` ("/" in
/// production). Unlike read_host_packages this queries BOTH databases: dpkg when a stanza has files
/// (every instance of the name, by exact comparison with the roster; `name` may carry a ":<arch>" suffix
/// there to select one architecture), then the rpm database always, so a stale installed dpkg stanza on
/// an rpm host hides nothing. `name` is only ever COMPARED with names in the databases (dpkg's roster, the
/// header's NAME); it forms no path, query or command, so a name that is empty or holds '/' or NUL, or is
/// in no grammar at all, is just a miss: found, no instances. The dpkg list path is formed from the matched
/// stanza and checked there (dpkg_list_leaf). Answers: no database found; database found and no instance of
/// that name; or a named failure (see PackageFiles). `read_list` reads one dpkg list leaf under the info
/// directory descriptor and is overridable only for tests (the consistency bracket is exercised by acting
/// between its calls).
template <typename ReadList = decltype(&yuzu::shared::read_file_no_follow_at)>
[[nodiscard]] inline PackageFiles
read_package_files(const std::string& root, std::string_view name, const Limits& lim,
                   const std::function<bool()>& expired, ReadList&& read_list = &yuzu::shared::read_file_no_follow_at) {
    PackageFiles out;
    const auto failed = [](std::string token) { return PackageFiles{.failure = std::move(token)}; };

    const auto before = detail::stamp_dpkg_roster(root, lim, expired);
    if (!before)
        return failed(before.error());
    auto dpkg = detail::read_dpkg(root, lim, expired);
    if (!dpkg.failure.empty())
        return failed(std::move(dpkg.failure));
    // One kept-bytes allowance for the whole answer: what the dpkg lists keep is not there for rpm.
    std::uint64_t kept_left = lim.file_list_max_kept_bytes;
    if (std::any_of(dpkg.packages.begin(), dpkg.packages.end(),
                    [](const auto& p) { return detail::dpkg_state_has_files(p.status); })) {
        out.database_found = true;
        if (auto failure = detail::dpkg_package_files(root, detail::split_dpkg_query(name), dpkg.packages,
                                                      *before, lim, expired, read_list, kept_left,
                                                      out.instances);
            !failure.empty())
            return failed(std::move(failure));
    }

    // rpm names may carry any character, ':' included, so the name is compared whole. The file-list kept
    // bound replaces the roster one for this read.
    Limits rpm_lim = lim;
    rpm_lim.rpm_max_kept_bytes = kept_left;
    const auto rpm = detail::read_rpm_host(
        root, rpm_lim, expired,
        [&](std::span<const std::uint8_t> blob, PkgDbBudget& budget) -> yuzu::shared::PkgDbVoid {
            auto header = yuzu::shared::RpmHeader::parse(blob);
            if (!header)
                return std::unexpected(header.error());
            const auto n = header->text(yuzu::shared::rpm_tag::kName);
            if (!n)
                return std::unexpected(n.error());
            // A header with no NAME, or an empty one, is a damaged record, as in rpm_package_from_header:
            // it is never "some other package".
            if (!*n || (*n)->empty())
                return std::unexpected(PkgDbCause::corrupt);
            // A header that does not name the package is parsed and its NAME read; its file tags are not
            // decoded.
            if (**n != name)
                return {};
            if (out.instances.size() >= lim.max_instances)
                return std::unexpected(PkgDbCause::row_cap);
            auto pkg = yuzu::shared::rpm_package_from_header(*header, budget);
            if (!pkg)
                return std::unexpected(pkg.error());
            auto files = yuzu::shared::rpm_file_list_from_header(*header, budget, lim.max_files);
            if (!files)
                return std::unexpected(files.error());
            std::string version = pkg->epoch ? std::to_string(*pkg->epoch) + ":" : std::string{};
            version += pkg->version + "-" + pkg->release;
            out.instances.push_back(PackageInstance{HostPackages::Ecosystem::rpm, std::move(version),
                                                    std::move(pkg->arch), "installed", std::move(*files)});
            return {};
        });
    if (!rpm.failure.empty())
        return failed(rpm.failure);
    if (rpm.has_packages)
        out.database_found = true;
    return out;
}

// ── what changed, and when ──────────────────────────────────────────────────

/// One installed package and when its installed state last changed.
struct PackageChange {
    std::string name;
    std::string version; ///< dpkg: the Version field; rpm: [epoch:]version-release
    std::string arch;
    std::optional<std::int64_t> changed_at; ///< Unix seconds; empty when the database gives none
    HostPackages::Ecosystem ecosystem = HostPackages::Ecosystem::none; ///< the database it came from
};

/// The installed packages of the host with the record time of each (see PackageChange::changed_at). `failure` set
/// means NOTHING was returned (the readers' tokens verbatim, or pkgdb:timeout). With no failure,
/// `database_found` false means no dpkg or rpm database exists. `degraded` names, comma-joined, what
/// the listed rows are short of; the list itself is whole.
struct PackageChanges {
    bool database_found = false;
    std::string failure;
    std::string degraded;
    std::vector<PackageChange> packages;
};

namespace detail {
/// `expired` is polled once per this many packages.
inline constexpr std::size_t kChangesPollEvery = 256;
} // namespace detail

/// Every installed package under `root` ("/" in production) with the time it last changed: rpm's own
/// install time, dpkg's list-file time. Like read_package_files this queries BOTH databases, so a
/// host that holds packages in both lists both; a failure of either passes through verbatim and
/// nothing is returned. `expired` is polled every kChangesPollEvery packages and a lapse is
/// pkgdb:timeout. dpkg's version comes from the status text and its time from a separate list file,
/// which can disagree while dpkg runs, so the whole read is bracketed (see the file comment): the
/// roster identity is taken before the status read and again after the rpm read, on every host,
/// and a journal record at the end is dpkg_updates:locked, a different status identity
/// dpkg_status:changed_during_read and a different status.d identity
/// dpkg_status_d:changed_during_read, with no packages on any of them. Not bounded by a wall clock on
/// its own: reach it through read_package_changes_bounded.
[[nodiscard]] inline PackageChanges read_package_changes(const std::string& root, const Limits& lim,
                                                         const std::function<bool()>& expired) {
    PackageChanges out;
    const auto failed = [](std::string token) { return PackageChanges{.failure = std::move(token)}; };
    const auto note = [&out](const std::string& token) {
        out.degraded += out.degraded.empty() ? token : "," + token;
    };
    const auto lapsed = [&expired](std::size_t n) {
        return n % detail::kChangesPollEvery == 0 && expired && expired();
    };
    const auto timed_out = [&failed] {
        return failed(detail::failure_token("pkgdb", PkgDbCause::timeout));
    };
    const auto before = detail::stamp_dpkg_roster(root, lim, expired);
    if (!before)
        return failed(before.error());
    auto dpkg = detail::read_dpkg(root, lim, expired);
    if (!dpkg.failure.empty())
        return failed(std::move(dpkg.failure));
    // A status.d directory is a dpkg database even with no entry in it.
    out.database_found = before->status.present || before->status_d_dir != detail::Stamp{};

    if (detail::any_installed(dpkg.packages)) {
        // dpkg rewrites a package's info/<leaf>.list on every install and upgrade, so that file's
        // mtime is the package's last change. The list is stat'ed relative to the opened info
        // directory and never followed: a link, a missing file or a non-file gives no date, never a
        // failure. An absent directory (an image that ships status.d alone) leaves every row undated
        // and is named in `degraded`; any other failure to open it fails the read.
        const std::string info_path = detail::join(root, "var/lib/dpkg/info");
        auto info = yuzu::shared::open_dir_no_follow(info_path);
        std::optional<yuzu::shared::DpkgInfodbFormat> format;
        if (info.opened()) {
            const auto read = detail::read_infodb_format(info.dir.fd());
            if (!read)
                return failed(detail::failure_token("dpkg_list", read.error()));
            format = *read;
        } else if (info.err == ENOENT) {
            note(detail::failure_token("dpkg_list", PkgDbCause::unreadable));
        } else {
            return failed(
                detail::failure_token("dpkg_list", detail::dir_open_cause(info_path, info.err)));
        }
        std::size_t n = 0;
        bool versionless = false;
        for (auto& p : dpkg.packages) {
            if (p.status != "installed")
                continue;
            if (lapsed(n++))
                return timed_out();
            versionless = versionless || p.version.empty();
            std::optional<std::int64_t> at;
            if (format) {
                if (const auto leaf = yuzu::shared::dpkg_list_leaf(
                        p.name, p.architecture,
                        p.multi_arch_same && *format == yuzu::shared::DpkgInfodbFormat::multiarch)) {
                    struct stat st {};
                    if (::fstatat(info.dir.fd(), leaf->c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISREG(st.st_mode))
                        at = static_cast<std::int64_t>(st.st_mtime);
                }
            }
            out.packages.push_back({std::move(p.name), std::move(p.version),
                                    std::move(p.architecture), at, HostPackages::Ecosystem::dpkg});
        }
        // An installed stanza always carries a Version; one without is a damaged record. The row is
        // kept, with its empty version, and the answer says so.
        if (versionless)
            note(detail::failure_token("dpkg_status", PkgDbCause::corrupt));
    }

    std::vector<RpmPackage> packages;
    const auto rpm = detail::read_rpm_packages(root, lim, expired, packages);
    if (!rpm.failure.empty())
        return failed(rpm.failure);
    // The closing half of the bracket, after both databases and whatever dpkg listed: a journal
    // record, or a different roster identity, means dpkg ran since the status read, so the dpkg
    // rows (or their absence) may not stand beside the rows read after them.
    PkgDbBudget clock{.expired = expired};
    if (auto journal = detail::dpkg_updates_failure(root, lim, clock); !journal.empty())
        return failed(std::move(journal));
    const auto after = detail::stamp_dpkg_roster(root, lim, expired);
    if (!after)
        return failed(after.error());
    if (after->status != before->status)
        return failed(detail::failure_token("dpkg_status", PkgDbCause::changed_during_read));
    if (after->status_d_dir != before->status_d_dir || after->status_d != before->status_d)
        return failed(detail::failure_token("dpkg_status_d", PkgDbCause::changed_during_read));
    out.database_found = out.database_found || rpm.found;
    if (!rpm.has_packages)
        return out;
    std::size_t n = 0;
    for (auto& p : packages) {
        if (lapsed(n++))
            return timed_out();
        std::string version = p.epoch ? std::to_string(*p.epoch) + ":" : std::string{};
        version += p.version + "-" + p.release;
        std::optional<std::int64_t> at;
        if (p.install_time)
            at = static_cast<std::int64_t>(*p.install_time);
        out.packages.push_back({std::move(p.name), std::move(version), std::move(p.arch), at,
                                HostPackages::Ecosystem::rpm});
    }
    return out;
}

} // namespace yuzu::agent::pkgdb

#endif // !_WIN32
