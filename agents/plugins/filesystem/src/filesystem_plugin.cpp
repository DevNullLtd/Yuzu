/**
 * filesystem_plugin.cpp — Filesystem operations plugin for Yuzu
 *
 * Actions:
 *   "exists"          — Check if a path exists, report type and size.
 *   "list_dir"        — List directory contents (max 1000 entries).
 *   "file_hash"       — Compute SHA-256 (or SHA-1) hash of a file.
 *   "create_temp"     — Create a secure temporary file (mode 0600 / owner-only DACL).
 *   "create_temp_dir" — Create a secure temporary directory (mode 0700 / owner-only DACL).
 *   "search_dir"      — Find directories/files by name pattern (glob/regex).
 *   "get_signature"   — Verify a code signature: Authenticode on Windows
 *                        (WinVerifyTrust), codesign on macOS.
 *   "get_version_info" — Extract version info: PE version resource on
 *                        Windows, Info.plist (CFBundleShortVersionString /
 *                        CFBundleVersion) via plutil on macOS.
 *   "search"          — Search file contents for a pattern.
 *   "replace"         — Find/replace text in a file (atomic write).
 *   "write_content"   — Write or overwrite file contents.
 *   "append"          — Append content to a file.
 *   "delete_lines"    — Delete a range of lines from a file.
 *
 * Security:
 *   - All paths are canonicalized via std::filesystem::canonical() to
 *     resolve symlinks and prevent traversal attacks.
 *   - An optional base_dir parameter restricts access to a subtree.
 *   - Temp files use mkstemps() (POSIX) / CreateFile+CREATE_NEW (Windows)
 *     with restrictive permissions to prevent TOCTOU races.
 *   - Write operations use atomic temp+rename to prevent partial writes.
 *   - This plugin requires admin role on the server side.
 *
 * Output is pipe-delimited via write_output():
 *   exists|true/false, type|file/directory/other, size|N
 *   entry|name|type|size
 *   hash|HEXSTRING, algorithm|sha256, size|N
 *   path|/tmp/yuzu-XXXXXX.tmp, persist|true/false
 */

#include <yuzu/agent/subprocess_runner.hpp> // run_bounded_subprocess, subprocess_cancel_requested
#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>

#include "filesystem_acl_parsers.hpp"
#include "filesystem_find_by_hash.hpp"
#include <agent_reserved_path_keys.hpp>
#include "filesystem_reserved_paths.hpp" // WP06 F55: refuse the agent's own secrets
#include "filesystem_reserved_walk_cache.hpp" // #8731: per-walk reuse of the reserved decision
#include "filesystem_stdio_identity.hpp"  // POSIX: the agent's own stdout/stderr when a regular file
#include "filesystem_posix_names.hpp"
#include "filesystem_search_dir.hpp"
#include <atomic_file_write.hpp> // yuzu::shared::write_file_atomic
#include <local_path_policy.hpp> // yuzu::shared::local_path: UNC / device / non-fixed-drive refusal
#include <network_fstype.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
// clang-format off
#include <windows.h>  // must precede bcrypt.h (defines NTSTATUS)
// clang-format on
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <softpub.h>
#include <wintrust.h>
#include <winver.h>
#include <win_str.hpp> // shared yuzu::win wide<->UTF-8 helpers (#1681)
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")
#else
#include <sys/stat.h>
#ifdef __linux__
#include <sys/xattr.h>
#endif
#ifdef __APPLE__
#include <sys/acl.h>
#endif
#include <cerrno>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <posix_secure_read.hpp>
#ifdef __APPLE__
#include <sys/mount.h> // getmntinfo_r_np
#include <sys/param.h>
#endif
#endif

#ifdef __APPLE__
#include "filesystem_macos_sig.hpp" // yuzu::filesystem_macos classifiers
#endif

namespace {

namespace fs = std::filesystem;

// Maximum file size for hashing (10 GB); shared with the find_by_hash walk core.
using yuzu::filesystem::find_by_hash::kMaxHashFileSize;

// ── Path validation ─────────────────────────────────────────────────────

// A path as UTF-8 bytes, NON-THROWING: path::string() throws on Windows for a name the active code
// page cannot represent and u8string() throws for a name with an unpaired UTF-16 surrogate (which
// Windows allows). The shared converter (find_by_hash::path_utf8, from_wide on Windows) does neither:
// such a unit becomes U+FFFD. Used for comparison and for the reserved Set; a path is rebuilt from
// those bytes only through path_from_bytes.
std::string path_bytes(const fs::path& p) { return yuzu::filesystem::find_by_hash::path_utf8(p); }

// The inverse of path_bytes for every name that has a UTF-8 form (a lone UTF-16 surrogate was already
// replaced by U+FFFD and cannot be rebuilt; invalid UTF-8 yields an empty path). The reserved Set is
// UTF-8 by construction: the narrow
// fs::path constructor would decode those bytes as the active code page on MSVC and name a different
// (mojibake) path, so the identity, hard-link and planted-link legs would compare against nothing.
fs::path path_from_bytes(const std::string& s) {
#ifdef _WIN32
    return fs::path{yuzu::win::to_wide(s)};
#else
    return fs::path{s};
#endif
}

// WP06 F55: the agent's own data dir, log file and TLS key/cert/CA paths, captured at init and
// refused by every validate_path* below (best effort, see filesystem_reserved_paths.hpp).
//
// FAIL CLOSED: the set STARTS as a compiled-in baseline (the agent's default data directories) and
// init() only ADDS to it; shutdown() does not clear it. A missing/empty `agent.data_dir`, a plugin
// whose init never ran, and a call racing shutdown therefore all still refuse the defaults.
yuzu::filesystem::reserved::Set baseline_reserved() {
    yuzu::filesystem::reserved::Set set;
    std::error_code ec;
    auto add = [&](const fs::path& p) {
        auto c = fs::weakly_canonical(p, ec);
        set.dirs.push_back(path_bytes(ec ? p.lexically_normal() : c));
        ec.clear();
    };
#ifdef _WIN32
    if (const char* v = std::getenv("LOCALAPPDATA"); v && *v) add(fs::path{v} / "yuzu");
    if (const char* v = std::getenv("ProgramData"); v && *v) add(fs::path{v} / "Yuzu");
#else
    if (const char* v = std::getenv("XDG_DATA_HOME"); v && *v) add(fs::path{v} / "yuzu");
    if (const char* v = std::getenv("HOME"); v && *v) {
#ifdef __APPLE__
        add(fs::path{v} / "Library" / "Application Support" / "yuzu");
#else
        add(fs::path{v} / ".local" / "share" / "yuzu");
#endif
    }
#ifdef __APPLE__
    add("/Library/Application Support/Yuzu");
#else
    add("/var/lib/yuzu");
#endif
#endif
    return set;
}

std::mutex g_reserved_mu;
// Built on first use (never at library load, where file I/O would run under the loader lock).
yuzu::filesystem::reserved::Set& g_reserved_set() {
    static yuzu::filesystem::reserved::Set set = baseline_reserved();
    return set;
}

long own_pid() {
#ifdef _WIN32
    return 0;
#else
    return static_cast<long>(::getpid());
#endif
}

// The caller's own spelling of a path, judged before any resolution: a kernel link under /proc
// (exe, cwd, root, fd/<n>) answers as its target once resolved, and a test of the resolved path
// cannot see it. Pure but for the working directory, which a relative spelling is read against.
bool raw_spells_proc_secret(std::string_view raw) {
#ifdef _WIN32
    (void)raw;
    return false;
#else
    std::error_code ec;
    const std::string cwd = raw.starts_with('/') ? std::string{} : path_bytes(fs::current_path(ec));
    return yuzu::filesystem::reserved::is_proc_secret_spelling(raw, cwd, own_pid());
#endif
}

// "No such file" is the only stat outcome that proves a name is a DIFFERENT object. Everything else
// (EACCES, ELOOP, EIO, ...) is undecidable and the callers REFUSE.
bool absent_error(const std::error_code& e) {
    return e == std::errc::no_such_file_or_directory || e == std::errc::not_a_directory;
}

// CandidateUnknown: the candidate's own stat failed, so what it is cannot be told: REFUSE.
// ReservedUnknown: the RESERVED object cannot be stat'ed (e.g. under a directory this uid cannot
// search). That alone says nothing about the candidate: a candidate that cannot be a hard link to
// it (a single-link file, a directory) is matched to it by PATH, which the string and
// re-canonicalised comparisons already decided; a bind mount or other alias that reaches it by
// neither is not detected (best effort, as everywhere in this guard). It must not deny every
// unrelated path.
constexpr int kMaxLinkHops = 40;

enum class Ident { Different, Same, CandidateUnknown, ReservedUnknown };

Ident identity_of(const fs::path& a, const fs::path& b) {
    std::error_code e;
    const bool ea = fs::exists(a, e);
    if (e)
        return Ident::CandidateUnknown;
    if (!ea)
        return Ident::Different;
    const bool eb = fs::exists(b, e);
    if (e)
        return Ident::ReservedUnknown;
    if (!eb)
        return Ident::Different;
    const bool same = fs::equivalent(a, b, e);
    if (e)
        return absent_error(e) ? Ident::Different : Ident::CandidateUnknown;
    return same ? Ident::Same : Ident::Different;
}

// Re-resolve one list of reserved paths in place (the original entries stay; each distinct resolved
// spelling is appended). Shared by the per-call decision and by the per-walk cache (#8731).
// Returns false when a link chain does not resolve within the hop cap: the decision then
// REFUSES (an unresolved link is a reserved name that may lead anywhere).
bool refresh_reserved_list(std::vector<std::string>& v) {
    const auto n = v.size();
    for (std::size_t i = 0; i < n; ++i) {
        // weakly_canonical does not follow a DANGLING link at the leaf (the link's target
        // does not exist, so it treats the name as a plain missing one): follow it by hand,
        // bounded, so a link planted at a not-yet-existing reserved name reaches its target.
        fs::path cur = path_from_bytes(v[i]);
        bool ok = true;
        bool resolved = false;
        for (int hop = 0; hop < kMaxLinkHops && ok; ++hop) {
            std::error_code rec;
            cur = fs::weakly_canonical(cur, rec);
            // FAIL CLOSED: only a failure that says the reserved entry cannot be reached by THIS
            // process (absent, or an unsearchable parent) skips it. Any other error, the
            // kernel's hop cap and MSVC's ERROR_CANT_RESOLVE_FILENAME (1921, a link chain past
            // the reparse limit, which has no errc mapping) included, is an unresolvable link
            // chain and REFUSES.
            if (rec) {
                if (absent_error(rec) || rec == std::errc::permission_denied ||
                    rec == std::errc::operation_not_permitted) {
                    ok = false;
                    break;
                }
                return false;
            }
            const auto st = fs::symlink_status(cur, rec);
            if (rec && !absent_error(rec))
                return false;
            if (rec || !fs::is_symlink(st)) {
                resolved = true;
                break;
            }
            auto t = fs::read_symlink(cur, rec);
            if (rec) {
                if (absent_error(rec) || rec == std::errc::permission_denied ||
                    rec == std::errc::operation_not_permitted) {
                    ok = false;
                    break;
                }
                return false;
            }
            cur = t.is_relative() ? cur.parent_path() / t : t;
        }
        if (ok && !resolved)
            return false; // the cap was hit on a link: do not push an unresolved path
        if (ok) {
            auto cstr = path_bytes(cur);
            if (cstr != v[i])
                v.push_back(std::move(cstr));
        }
    }
    return true;
}

#ifndef _WIN32
// #8731: the lister the per-walk hard-link index is built with. It mirrors the inline scan in
// path_is_reserved_unguarded: no skip_permission_denied, and every error other than "no such file"
// refuses (returns false). It also records a stamp for every directory it lists.
bool list_reserved_dir(const fs::path& dir, std::vector<yuzu::filesystem::reserved::ObjId>& ids,
                       std::vector<yuzu::filesystem::reserved::DirStamp>& stamps, std::size_t& entries,
                       bool& cacheable) {
    namespace rsv = yuzu::filesystem::reserved;
    if (auto st = rsv::dir_stamp(dir))
        stamps.push_back(std::move(*st));
    else
        return false;
    std::error_code e4;
    fs::recursive_directory_iterator it{dir, fs::directory_options::none, e4};
    if (e4)
        return false;
    const fs::recursive_directory_iterator end{};
    while (it != end) {
        if (++entries > rsv::kMaxLinkScanEntries)
            return false;
        std::error_code e5;
        if (it->is_symlink(e5)) // its target can move with no listed directory changing: never cache
            cacheable = false;
        e5.clear();
        if (it->is_directory(e5) && !it->is_symlink(e5)) {
            if (auto st = rsv::dir_stamp(it->path())) {
                stamps.push_back(std::move(*st));
            } else {
                // Gone between the listing and the stamp: the inline scan skips an absent entry, so
                // does this (never cached: the tree changed under the scan). Any other error refuses.
                struct stat gone{};
                if (::lstat(it->path().c_str(), &gone) == 0 || (errno != ENOENT && errno != ENOTDIR))
                    return false;
                cacheable = false;
            }
        }
        e5.clear();
        const bool reg = it->is_regular_file(e5);
        if (e5 && !absent_error(e5))
            return false;
        if (reg && !e5) {
            const auto r = rsv::stat_id(it->path());
            if (r.kind == rsv::StatKind::Error)
                return false;
            if (r.kind == rsv::StatKind::Present)
                ids.push_back(r.id);
        }
        it.increment(e4);
        if (e4)
            return false;
    }
    return true;
}

// The decision against the reserved set, using the per-walk cache. nullopt = the cache cannot answer
// (a fingerprint or an identity could not be read, or the set is empty): the caller runs the full
// decision below, which refuses on the same inputs. Same outcome as the full decision whenever it
// answers; the parts it skips are re-resolution of unchanged reserved paths, the per-reserved-object
// identity stats and the per-candidate rescan of the reserved trees.
std::optional<bool> decide_cached(yuzu::filesystem::reserved::WalkCache& wc, const fs::path& canon,
                                  const std::string& cs, const yuzu::filesystem::reserved::Set& original) {
    namespace rsv = yuzu::filesystem::reserved;
    const rsv::ResolvedReserved* r = wc.lookup(original, [](std::vector<std::string>& v) { return refresh_reserved_list(v); });
    if (!r)
        return std::nullopt;
    if (r->refused)
        return true;
    if (r->resolved.empty())
        return std::nullopt;
    if (rsv::is_agent_reserved_path(r->resolved, cs))
        return true;

    bool may_be_hard_link = false;
    {
        std::error_code e3;
        const bool regular = fs::is_regular_file(canon, e3);
        if (e3 && !absent_error(e3))
            return true;
        if (regular) {
            const auto links = fs::hard_link_count(canon, e3);
            may_be_hard_link = e3 || links > 1;
        }
    }
    // The candidate's own identity. A stat failure other than "no such file" refuses (CandidateUnknown).
    const rsv::StatResult cand = rsv::stat_id(canon);
    if (cand.kind == rsv::StatKind::Error)
        return true;
    if (cand.kind == rsv::StatKind::Present) {
        for (const auto& id : r->file_ids)
            if (id && *id == cand.id)
                return true;
    }
    if (may_be_hard_link) {
        const rsv::LinkIndex* idx = wc.link_index(*r, list_reserved_dir);
        if (!idx)
            return std::nullopt;
        if (idx->refuse)
            return true;
        if (cand.kind == rsv::StatKind::Present && idx->contains(cand.id))
            return true;
    }
    for (fs::path a = canon; !a.empty() && !r->dir_ids.empty(); a = a.parent_path()) {
        const rsv::StatResult ar = rsv::stat_id(a);
        if (ar.kind == rsv::StatKind::Error)
            return true;
        if (ar.kind == rsv::StatKind::Present) {
            for (const auto& id : r->dir_ids)
                if (id && *id == ar.id)
                    return true;
        }
        if (a == a.parent_path())
            break;
    }
    return false;
}
#else
std::optional<bool> decide_cached(yuzu::filesystem::reserved::WalkCache&, const fs::path&,
                                  const std::string&, const yuzu::filesystem::reserved::Set&) {
    return std::nullopt;
}
#endif

// Decide by IDENTITY, not spelling (a hard link, a bind mount, `..`, a case or Unicode alias all
// name the same object under a different string). `p` need not exist. Any error resolving the
// CANDIDATE refuses (fail closed). Best effort against a writer who controls a parent directory.
//
// A reserved path that does not exist yet is compared by STRING (its canonical spelling), not by
// identity: there is no object to compare. It is re-checked at every decision (re-resolved in full
// when its fingerprint changed, #8731) so a symlink
// planted at it after the snapshot is followed.
bool path_is_reserved_unguarded(const fs::path& p, yuzu::filesystem::reserved::WalkCache* wc = nullptr) {
    // path_bytes (UTF-8), never p.string(): on MSVC string() throws for a name the active code page
    // cannot hold, and the guard turns a throw into a refusal, so such a name would be refused as if it
    // were reserved.
    if (yuzu::filesystem::reserved::contains_nul(path_bytes(p)))
        return true;
#ifdef _WIN32
    // A spelling Win32 normalises to another name (an alternate data stream, a trailing space or dot)
    // is refused before any comparison: a not-yet-existing reserved file is compared by string only.
    if (yuzu::filesystem::reserved::is_windows_alias_spelling(path_bytes(p)))
        return true;
#endif
    if (raw_spells_proc_secret(path_bytes(p)))
        return true;
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(p, ec);
    if (ec)
        return true;
    const std::string cs = path_bytes(canon);
    if (yuzu::filesystem::reserved::contains_nul(cs))
        return true;
    if (yuzu::filesystem::reserved::is_proc_secret_path(cs, own_pid()))
        return true;
#ifndef _WIN32
    // launchd's StandardErrorPath and systemd's StandardOutput=file: make fd 1 or 2 a regular file the
    // log-file rule does not name: the same file (st_dev, st_ino) is the agent's own log.
    if (yuzu::filesystem::reserved::is_agent_stdio_file(canon))
        return true;
    // macOS has no /proc: the agent's own descriptors are /dev/fd/N, /dev/stdin|stdout|stderr.
    if (yuzu::filesystem::reserved::is_dev_fd_path(cs) ||
        yuzu::filesystem::reserved::is_dev_fd_path(path_bytes(p.lexically_normal())))
        return true;
#ifdef __APPLE__
    if (yuzu::filesystem::reserved::is_apple_vol_path(path_bytes(p.lexically_normal())) ||
        yuzu::filesystem::reserved::is_apple_vol_path(cs))
        return true;
#endif
#endif
    yuzu::filesystem::reserved::Set snapshot;
    {
        std::lock_guard lk(g_reserved_mu);
        snapshot = g_reserved_set();
    }
    // #8731: inside a walk, answer from the per-walk cache when it can; it falls through to the full
    // decision below on any doubt.
    if (wc) {
        if (const auto cached = decide_cached(*wc, canon, cs, snapshot)) {
#ifndef _WIN32
            yuzu::filesystem::reserved::totals().cached.fetch_add(1, std::memory_order_relaxed);
#endif
            return *cached;
        }
#ifndef _WIN32
        yuzu::filesystem::reserved::totals().full.fetch_add(1, std::memory_order_relaxed);
#endif
    }
    // Re-canonicalise every reserved path NOW: a symlink created after the snapshot at a reserved
    // name that did not exist then would otherwise hide the real target. (Inside a walk the per-walk
    // cache above re-resolves whenever a fingerprint changes, #8731.)
    if (!refresh_reserved_list(snapshot.files) || !refresh_reserved_list(snapshot.dirs))
        return true;
    if (yuzu::filesystem::reserved::is_agent_reserved_path(snapshot, cs))
        return true;

    // Can the candidate be a hard link to a reserved object? Only a regular file with more than one
    // link (or one whose link count cannot be read) can be one under another name.
    bool may_be_hard_link = false;
    {
        std::error_code e3;
        const bool regular = fs::is_regular_file(canon, e3);
        if (e3 && !absent_error(e3))
            return true;
        if (regular) {
            const auto links = fs::hard_link_count(canon, e3);
            may_be_hard_link = e3 || links > 1;
        }
    }

    // Identity: the candidate (or an ancestor of it) IS a reserved object. A candidate-side stat
    // failure REFUSES; a reserved-side one refuses only a candidate that could be a hard link to it.
    for (const auto& f : snapshot.files) {
        const auto id = identity_of(canon, path_from_bytes(f));
        if (id == Ident::Same || id == Ident::CandidateUnknown ||
            (id == Ident::ReservedUnknown && may_be_hard_link))
            return true;
    }
    // A HARD LINK to a file inside a reserved directory has no ancestor in it: enumerate the reserved
    // dirs (bounded) and compare identity. EVERY error other than "no such file" refuses.
    if (may_be_hard_link) {
        constexpr std::size_t kMaxScan = yuzu::filesystem::reserved::kMaxLinkScanEntries; // ONE cap (#8731)
        std::size_t seen = 0;
        for (const auto& d : snapshot.dirs) {
            std::error_code e4;
            const bool dir_exists = fs::exists(path_from_bytes(d), e4);
            if (e4)
                return true;
            if (!dir_exists)
                continue;
            // No skip_permission_denied: a subdirectory this process cannot read may hold the very
            // file this candidate links to, so an unreadable entry REFUSES.
            fs::recursive_directory_iterator it{path_from_bytes(d), fs::directory_options::none, e4};
            if (e4)
                return true;
            const fs::recursive_directory_iterator end{};
            while (it != end) {
                if (++seen > kMaxScan)
                    return true;
                std::error_code e5;
                const bool reg = it->is_regular_file(e5);
                if (e5 && !absent_error(e5))
                    return true;
                if (reg && !e5) {
                    std::error_code e6;
                    const bool same = fs::equivalent(it->path(), canon, e6);
                    if (e6 && !absent_error(e6))
                        return true;
                    if (same && !e6)
                        return true;
                }
                it.increment(e4);
                if (e4)
                    return true;
            }
        }
    }
    for (fs::path a = canon; !a.empty(); a = a.parent_path()) {
        for (const auto& d : snapshot.dirs) {
            const auto id = identity_of(a, path_from_bytes(d));
            if (id == Ident::Same || id == Ident::CandidateUnknown ||
                (id == Ident::ReservedUnknown && may_be_hard_link))
                return true;
        }
        if (a == a.parent_path())
            break;
    }
    return false;
}

// Any exception (an unrepresentable name, bad_alloc) REFUSES.
bool path_is_reserved(const fs::path& p, yuzu::filesystem::reserved::WalkCache* wc = nullptr) {
    try {
        return path_is_reserved_unguarded(p, wc);
    } catch (...) {
        return true;
    }
}

// The raw-spelling form: the fs::path is built INSIDE the guard, because MSVC can throw while
// converting a narrow string the active code page cannot represent, and a throw is a refusal.
bool path_is_reserved_raw(std::string_view raw) {
    try {
        return path_is_reserved_unguarded(fs::path(std::string{raw}));
    } catch (...) {
        return true;
    }
}

bool is_reserved_canonical(const std::string& canonical) {
    return path_is_reserved_raw(canonical);
}

void add_reserved(yuzu::filesystem::reserved::Set& set, std::string_view raw, bool is_dir) {
    if (raw.empty())
        return;
    std::error_code ec;
    // weakly_canonical: the key/log may not exist yet; resolves the existing prefix's symlinks.
    auto c = fs::weakly_canonical(fs::path{std::string{raw}}, ec);
    if (ec)
        c = fs::path{std::string{raw}}.lexically_normal(); // never drop a reserved entry
    (is_dir ? set.dirs : set.files).push_back(path_bytes(c));
}

// Windows network/device refusal. The agent runs as LocalSystem, so a `\\host\share\f` path would
// make the machine account authenticate to that host and read from it, outside the caller's
// per-device dispatch visibility. The shared predicate (agents/shared/local_path_policy.hpp;
// find_by_hash applies the same drive-type rule to its root) judges the LEXICAL spelling BEFORE any
// filesystem call, and again on the canonical result. RESIDUAL: the Windows decision is lexical, so
// a junction or directory symlink to a share is followed by the canonicalising call itself before
// the re-check can refuse it (follow-up: #8208); this plugin does not open handle-relative. POSIX: no mount-table
// check here -- validate_path runs several times per action and operators legitimately read NFS
// paths; find_by_hash keeps its own mount guard.
[[nodiscard]] yuzu::shared::local_path::Refusal path_refusal([[maybe_unused]] std::string_view p) {
#ifdef _WIN32
    return yuzu::shared::local_path::local_path_refusal(p);
#else
    return yuzu::shared::local_path::Refusal::none;
#endif
}

[[nodiscard]] bool path_refused_as_network(std::string_view p) {
    return yuzu::shared::local_path::refused(path_refusal(p));
}

// Canonicalize a path and optionally enforce a base directory restriction.
// Returns empty string on failure (path doesn't exist, escapes base_dir, etc.)
std::string validate_path_impl(std::string_view raw_path, std::string_view base_dir) {
    if (raw_path.empty())
        return {};
    // The caller's spelling first: resolution turns a /proc link into its target.
    if (raw_spells_proc_secret(raw_path))
        return {};
    if (path_refused_as_network(raw_path))
        return {};

    std::error_code ec;
    std::string path_str{raw_path};

    // First check the path exists (canonical requires it to exist)
    if (!fs::exists(path_str, ec))
        return {};
    // A route that spells no /proc name (a symlink elsewhere to /proc/<pid>/fd/<n>) still crosses the
    // link: refuse it. Linux 5.6 and later; elsewhere the spelling test above is the only guard.
    if (yuzu::shared::local_path::crosses_procfs_magic_link(path_str))
        return {};

    // Resolve all symlinks and normalize the path
    auto canonical = fs::canonical(path_str, ec);
    if (ec)
        return {};
    if (path_refused_as_network(canonical.string()))
        return {};

    // If a base_dir is configured, ensure the canonical path is within it
    if (!base_dir.empty()) {
        auto canonical_base = fs::canonical(std::string{base_dir}, ec);
        if (ec)
            return {};

        auto canon_str = canonical.string();
        auto base_str = canonical_base.string();

        // Ensure the canonical path starts with the base directory
        if (canon_str.size() < base_str.size() ||
            canon_str.compare(0, base_str.size(), base_str) != 0) {
            return {};
        }
        // Ensure it's not just a prefix match on a directory name
        // e.g., /var/log vs /var/logbackup
        if (canon_str.size() > base_str.size() && canon_str[base_str.size()] != '/' &&
            canon_str[base_str.size()] != '\\') {
            return {};
        }
    }

    // WP06 F55: the agent's own secrets are never readable through this plugin.
    if (is_reserved_canonical(canonical.string()))
        return {};

    return canonical.string();
}

// A refusal, never a throw: path::string() throws on MSVC for a canonical name the active code page
// cannot hold (a long name an 8.3 short name expands to included), and an exception here would leave
// the action half-run. Any throw is a clean refusal (an empty answer).
std::string validate_path(std::string_view raw_path, std::string_view base_dir) {
    try {
        return validate_path_impl(raw_path, base_dir);
    } catch (...) {
        return {};
    }
}

// For paths that might not exist yet (exists check), validate the parent
std::string validate_path_or_parent_impl(std::string_view raw_path, std::string_view base_dir) {
    if (raw_path.empty())
        return {};
    if (raw_spells_proc_secret(raw_path))
        return {};
    if (path_refused_as_network(raw_path))
        return {};

    std::error_code ec;
    std::string path_str{raw_path};

    // If it exists, do full validation (the _impl: a throw must reach this function's wrapper, which
    // tells `exists` a throw apart from "does not exist")
    if (fs::exists(path_str, ec)) {
        return validate_path_impl(raw_path, base_dir);
    }

    // A symlink leaf that does not resolve is a dangling link: a write through it would create
    // its target, wherever that is (possibly inside a reserved directory). Refuse it.
    {
        std::error_code lec;
        const auto st = fs::symlink_status(path_str, lec);
        if (lec ? (lec != std::errc::no_such_file_or_directory) : fs::is_symlink(st))
            return {};
#ifdef _WIN32
        // MSVC reports a dangling NTFS junction as file_type::junction (not symlink), and a write
        // through it follows the target. Refuse a junction and ANY reparse-point leaf (mount point,
        // other tag): a leaf that does not exist has no business carrying one.
        if (!lec && st.type() == fs::file_type::junction)
            return {};
        {
            const std::wstring wide = fs::path{path_str}.wstring();
            const DWORD attrs = ::GetFileAttributesW(wide.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                return {};
        }
#endif
    }

    // For non-existent paths, validate the parent directory
    auto parent = fs::path(path_str).parent_path();
    if (parent.empty() || !fs::exists(parent, ec))
        return {};
    if (yuzu::shared::local_path::crosses_procfs_magic_link(path_bytes(parent)))
        return {};

    auto canonical_parent = fs::canonical(parent, ec);
    if (ec)
        return {};
    if (path_refused_as_network(canonical_parent.string()))
        return {};

    if (!base_dir.empty()) {
        auto canonical_base = fs::canonical(std::string{base_dir}, ec);
        if (ec)
            return {};

        auto parent_str = canonical_parent.string();
        auto base_str = canonical_base.string();

        if (parent_str.size() < base_str.size() ||
            parent_str.compare(0, base_str.size(), base_str) != 0) {
            return {};
        }
        if (parent_str.size() > base_str.size() && parent_str[base_str.size()] != '/' &&
            parent_str[base_str.size()] != '\\') {
            return {};
        }
    }

    // WP06 F55: refuse creating/targeting a not-yet-existing name inside the agent's own dirs.
    if (is_reserved_canonical((canonical_parent / fs::path(path_str).filename()).string()))
        return {};

    // Return the original path (parent is validated, file just doesn't exist)
    return path_str;
}

// Same contract as validate_path: a throw is a clean refusal. `threw` (optional) lets a caller whose
// empty answer would otherwise read as "does not exist" (`exists`) tell a throw apart from absence.
std::string validate_path_or_parent_ex(std::string_view raw_path, std::string_view base_dir, bool* threw) {
    try {
        return validate_path_or_parent_impl(raw_path, base_dir);
    } catch (...) {
        if (threw)
            *threw = true;
        return {};
    }
}

std::string validate_path_or_parent(std::string_view raw_path, std::string_view base_dir) {
    return validate_path_or_parent_ex(raw_path, base_dir, nullptr);
}

#ifdef _WIN32

std::string compute_hash_win(const std::string& path, std::string_view algorithm) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    LPCWSTR alg_id = BCRYPT_SHA256_ALGORITHM;

    if (algorithm == "sha1") {
        alg_id = BCRYPT_SHA1_ALGORITHM;
    }

    if (BCryptOpenAlgorithmProvider(&alg, alg_id, nullptr, 0) != 0) {
        return {};
    }

    DWORD hash_length = 0;
    DWORD result_size = 0;
    BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_length),
                      sizeof(hash_length), &result_size, 0);

    DWORD object_length = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length),
                      sizeof(object_length), &result_size, 0);

    std::vector<UCHAR> hash_object(object_length);
    std::vector<UCHAR> hash_value(hash_length);

    if (BCryptCreateHash(alg, &hash, hash_object.data(), object_length, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }

    // Read file in chunks
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }

    std::array<char, 8192> buf{};
    while (ifs.read(buf.data(), static_cast<std::streamsize>(buf.size())) || ifs.gcount() > 0) {
        BCryptHashData(hash, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(ifs.gcount()),
                       0);
        if (ifs.eof())
            break;
    }

    BCryptFinishHash(hash, hash_value.data(), hash_length, 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);

    // Convert to hex
    std::string hex;
    hex.reserve(hash_length * 2);
    for (DWORD i = 0; i < hash_length; ++i) {
        hex += std::format("{:02x}", hash_value[i]);
    }
    return hex;
}

#else

std::string compute_hash_unix(const std::string& path, std::string_view algorithm) {
    // Route the hash through the shared bounded runner rather than a raw
    // fork/exec/pipe/waitpid here. The runner (yuzu_agent_core) owns the
    // BR-001 fork/pipe serialization lock, exec's argv[0] as an ABSOLUTE
    // path (no PATH search, no shell), enforces a hard wall-clock deadline
    // that SIGKILLs+reaps a wedged child (FIFO, stalled network mount, huge
    // adversarial file), and polls the process-wide shutdown-cancel latch --
    // none of which the old blocking `while(read>0)` drain + `waitpid(.,0)`
    // could do. This is called only by file_hash (find_by_hash hashes
    // in-process: filesystem_find_by_hash.hpp), so a single stalled hash must
    // never wedge agent shutdown.

    // Resolve the hash tool's ABSOLUTE path. macOS ships shasum at a fixed
    // location; Linux coreutils live in /usr/bin on glibc distros but in
    // /bin on Alpine/musl/busybox, so probe both and use whichever is
    // executable instead of hard-coding one (which regressed such endpoints).
    std::vector<std::string> argv;
#ifdef __APPLE__
    argv = {"/usr/bin/shasum", "-a", (algorithm == "sha1" ? std::string{"1"} : std::string{"256"}),
            path};
#else
    const char* candidates[2];
    if (algorithm == "sha1") {
        candidates[0] = "/usr/bin/sha1sum";
        candidates[1] = "/bin/sha1sum";
    } else {
        candidates[0] = "/usr/bin/sha256sum";
        candidates[1] = "/bin/sha256sum";
    }
    std::string tool;
    for (const char* candidate : candidates) {
        if (access(candidate, X_OK) == 0) {
            tool = candidate;
            break;
        }
    }
    if (tool.empty())
        return {}; // no coreutils hash tool present -> honest failure (empty)
    argv = {tool, path};
#endif

    // Deadline is generous enough for a legitimately large file
    // (kMaxHashFileSize is 10 GB) while still bounding a truly wedged read;
    // shutdown-cancel is honored regardless of its length via the runner's
    // cancel latch, so this is only the hard backstop.
    auto run = yuzu::agent::run_bounded_subprocess(
        argv, yuzu::agent::SubprocessOptions{.deadline = std::chrono::seconds(300)});

    // Surface a hung/truncated hash tool to operators (sre S1) -- otherwise a
    // wedged shasum/sha256sum is silent, visible only as an empty-hash error.
    if (run.timed_out || run.output_truncated) {
        spdlog::warn("filesystem file_hash: {} on '{}' (timed_out={}, output_truncated={})",
                     run.timed_out ? "timed out" : "output truncated", path, run.timed_out,
                     run.output_truncated);
        return {};
    }
    if (!run.tool_ran || run.exit_code != 0)
        return {};

    // Output format: "HASH  filename" or "HASH filename" -- take the leading
    // hex digest (identical output contract to the previous raw-fork parse).
    std::string_view out{run.output};
    while (!out.empty() && (out.front() == '\n' || out.front() == '\r' || out.front() == ' '))
        out.remove_prefix(1);
    auto space = out.find_first_of(" \t\r\n");
    if (space != std::string_view::npos)
        return std::string{out.substr(0, space)};
    return std::string{out};
}

#endif

// ── network-mount list of the bounded walk: find_by_hash (#5624) and search_dir (#6478) ──

// The mount points the bounded walk must not touch, acquired ONCE per dispatch BEFORE any call that
// names the caller's path: an open/stat/getdents on a dead hard-mounted server pins one of the
// agent's shared command workers with no deadline, so the guard has to decide from a source that
// never reads the target (the kernel's mount table; on Windows the raw path's own spelling).
// Stacked filesystems, a bare `fuse` mount over a dead server and a mount made mid-walk are
// disclosed residuals (#4875): this is a deny-list by filesystem name.
#if defined(_WIN32)

yuzu::filesystem::find_by_hash::MountList find_by_hash_network_mounts(const std::string& directory) {
    // The root as the pre-validation guard will judge it (absolute, lexically normalised: a
    // relative root lands on the drive of the agent's working directory; fs::absolute resolves
    // that lexically via GetFullPathNameW and never touches the target). If it cannot, refuse.
    // The refusal's "mount" is this same spelling, so root_lexically_under_mount matches it.
    std::error_code ec;
    const fs::path judged = yuzu::filesystem::find_by_hash::lexical_root(directory, ec);
    const std::string where = judged.string();
    // A UNC root IS the mount. A drive letter is judged by its drive type: anything but a fixed
    // disk (a mapped network drive, removable, optical, RAM disk, unknown) is refused; a
    // nonexistent drive falls through to the normal "directory is not accessible" error.
    if (ec || where.starts_with("\\\\") || where.starts_with("//"))
        return {{where}, true};
    if (judged.has_root_name()) {
        const std::wstring root = judged.root_name().wstring() + L"\\";
        if (yuzu::filesystem::find_by_hash::win_root_drive_refused(GetDriveTypeW(root.c_str())))
            return {{where}, true};
    }
    return {};
}

#elif defined(__linux__)

yuzu::filesystem::find_by_hash::MountList find_by_hash_network_mounts(const std::string&) {
    // /proc/self/mountinfo reports st_size 0, so the reader streams to the cap. The 16 MiB cap is
    // a bound (the remote_access_audit / runtimes precedent), not a claim to cover every possible
    // table: fs.mount-max can allow far more mounts than that. When the table cannot be read in
    // full the walk runs unguarded: the list is marked incomplete, so the result is reported
    // constrained, and the reason is logged once.
    constexpr std::size_t kMountinfoCap = 16 * 1024 * 1024;
    const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", kMountinfoCap);
    if (!table.ok()) {
        static std::once_flag warned;
        std::call_once(warned, [&] {
            spdlog::warn("filesystem walk: /proc/self/mountinfo unreadable ({}); the "
                         "network-mount guard is off",
                         table.error == yuzu::shared::ReadError::oversized
                             ? std::string{"larger than the 16 MiB read bound"}
                             : std::format("errno {}", table.err));
        });
    }
    return yuzu::filesystem::find_by_hash::mount_list_from(
        table.ok(), table.ok() ? yuzu::shared::network_mount_points(table.data)
                               : std::vector<std::string>{});
}

#elif defined(__APPLE__)

yuzu::filesystem::find_by_hash::MountList find_by_hash_network_mounts(const std::string&) {
    // getmntinfo_r_np(MNT_NOWAIT) answers from the kernel's cache and never calls into a server.
    struct statfs* raw = nullptr;
    const int n = ::getmntinfo_r_np(&raw, MNT_NOWAIT);
    const std::unique_ptr<struct statfs, decltype(&::free)> table{raw, &::free};
    // The table always holds at least the root mount, so zero entries is a failed read, not an
    // empty host (remote_access_audit_macos.cpp treats it the same way).
    if (n <= 0 || raw == nullptr) {
        static std::once_flag warned;
        std::call_once(warned, [] {
            spdlog::warn("filesystem walk: getmntinfo_r_np returned no mounts; the "
                         "network-mount guard is off");
        });
    }
    std::vector<std::string> out;
    for (int i = 0; i < n && raw != nullptr; ++i) {
        if (yuzu::shared::is_network_mount_fstype(table.get()[i].f_fstypename))
            out.emplace_back(table.get()[i].f_mntonname);
    }
    // A mount the system creates is listed as /System/Volumes/Data/<path> (autofs /home): refuse
    // the plain spelling too.
    yuzu::filesystem::find_by_hash::add_data_volume_aliases(out);
    return yuzu::filesystem::find_by_hash::mount_list_from(n > 0 && raw != nullptr, std::move(out));
}

#else

yuzu::filesystem::find_by_hash::MountList find_by_hash_network_mounts(const std::string&) {
    return {};
}

#endif

#ifdef _WIN32
// Can the directory be listed? The walker's can_enter probe on Windows, shared by find_by_hash and
// search_dir: a directory_iterator open, which is what the walk would do next.
bool can_enter_win(const fs::path& dir) {
    std::error_code probe_ec;
    fs::directory_iterator probe{dir, probe_ec};
    return !probe_ec;
}
#endif

// The one report of a finished (or refused) bounded walk, shared by find_by_hash and search_dir:
// the closing rows (the guard-off row, the trailer when anything was skipped or stopped short, then
// the count under `count_label`), then the typed CONSTRAINED/PARTIAL status when part of the tree
// was not examined.
int emit_walk_outcome(yuzu::CommandContext& ctx,
                      const yuzu::filesystem::find_by_hash::WalkOutcome& o,
                      std::string_view count_label) {
    namespace fbh = yuzu::filesystem::find_by_hash;
    for (const auto& row : fbh::format_outcome_rows(o, count_label))
        ctx.write_output(row);
    if (o.constrained())
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              fbh::constrained_reason(o));
    return 0;
}

// ── Regex subject SIZE limit (F9) ──────────────────────────────────────
// Operator-pattern regex runs only on subjects up to this size. This is a SIZE limit and nothing
// more: it does NOT prevent stack exhaustion. libstdc++'s std::regex executor recurses per matched
// character; measured with a subject of 'a' characters on an 8 MiB stack it overflowed the worker
// stack (SIGSEGV, not catchable by the dispatch try/catch): with g++ -O2 at roughly 20 to 24 KiB
// for `(a|b)*c` and 48 KiB for `a*b`; with -O0 at 12 KiB and 24 KiB (an independent probe saw -O0
// at 16 and 32 KiB); and at roughly 2 to 8 KiB on a 1 MiB stack (-O0). The threshold depends on
// pattern and flags;
// none is a safe bound. It also does not bound catastrophic backtracking time (see
// has_nested_quantifiers, a heuristic). The real fix is a
// linear-time, non-recursive engine (RE2); lowering this cap or running regex on a large-stack
// thread is an open owner decision. Issue #3866 stays open.
constexpr std::size_t kMaxRegexSubjectBytes = 64 * 1024;

// ── Regex safety check ─────────────────────────────────────────────────
// Reject patterns with nested quantifiers that cause catastrophic backtracking.
bool has_nested_quantifiers(std::string_view pattern) {
    // Detect (X+)+, (X*)+, (X+)*, (X*)* and similar nested quantifier patterns
    int paren_depth = 0;
    bool last_was_quantifier = false;
    for (size_t i = 0; i < pattern.size(); ++i) {
        char c = pattern[i];
        if (c == '\\' && i + 1 < pattern.size()) { ++i; last_was_quantifier = false; continue; }
        if (c == '(') { ++paren_depth; last_was_quantifier = false; continue; }
        if (c == ')') {
            --paren_depth;
            // If closing paren follows a quantifier and is itself followed by a quantifier
            if (i + 1 < pattern.size() && last_was_quantifier) {
                char next = pattern[i + 1];
                if (next == '+' || next == '*' || next == '?' || next == '{')
                    return true;
            }
            last_was_quantifier = false;
            continue;
        }
        last_was_quantifier = (c == '+' || c == '*' || c == '?' ||
                               (c == '}' && pattern.substr(0, i).rfind('{') != std::string_view::npos));
    }
    return false;
}

// ── Glob pattern matching ──────────────────────────────────────────────
// Simple glob matcher: * matches any chars, ? matches one char, [abc] char class.
bool glob_match(std::string_view pattern, std::string_view text) {
    size_t px = 0, tx = 0;
    size_t star_px = std::string_view::npos, star_tx = 0;

    while (tx < text.size()) {
        if (px < pattern.size() && (pattern[px] == '?' ||
            (pattern[px] != '*' && pattern[px] != '[' && (pattern[px] == text[tx])))) {
            ++px; ++tx;
        } else if (px < pattern.size() && pattern[px] == '[') {
            ++px;
            bool negate = (px < pattern.size() && pattern[px] == '!');
            if (negate) ++px;
            bool matched = false;
            while (px < pattern.size() && pattern[px] != ']') {
                if (px + 2 < pattern.size() && pattern[px + 1] == '-') {
                    if (text[tx] >= pattern[px] && text[tx] <= pattern[px + 2])
                        matched = true;
                    px += 3;
                } else {
                    if (text[tx] == pattern[px]) matched = true;
                    ++px;
                }
            }
            if (px < pattern.size()) ++px; // skip ']'
            if (matched == negate) {
                if (star_px != std::string_view::npos) { px = star_px + 1; tx = ++star_tx; }
                else return false;
            } else { ++tx; }
        } else if (px < pattern.size() && pattern[px] == '*') {
            star_px = px; star_tx = tx; ++px;
        } else if (star_px != std::string_view::npos) {
            px = star_px + 1; tx = ++star_tx;
        } else {
            return false;
        }
    }
    while (px < pattern.size() && pattern[px] == '*') ++px;
    return px == pattern.size();
}

// ── Atomic file write helper ───────────────────────────────────────────
// Delegates to the shared exclusive-create temp + fsync + rename helper.
bool atomic_write_file(const fs::path& target, std::string_view content) {
    // owner_only_mode=false: a new file is created at 0666 & ~umask; an existing
    // regular file keeps its rwx bits (POSIX).
    auto r = yuzu::shared::write_file_atomic(target, content, {.owner_only_mode = false});
    if (!r) {
        spdlog::warn("filesystem: atomic write failed: {}", r.error().message);
        return false;
    }
    if (*r) spdlog::warn("filesystem: atomic write: {}", (*r)->message);
    return true;
}

// ── ABI4 capability declarations (#2204) ─────────────────────────────────
//
// One row per entry in actions() above, same names/order. Legs reflect what
// this TU does TODAY, read directly off the #ifdef structure above:
//   - exists/list_dir/create_temp/create_temp_dir/read/search_dir/search/
//     replace/write_content/append/delete_lines are pure std::filesystem /
//     std::ifstream / std::ofstream / yuzu_create_temp_{file,dir} calls —
//     native, in-process, every OS (rung 1).
//   - file_hash: BCryptHashData in-process on Windows (rung 1,
//     compute_hash_win); on POSIX routed through
//     yuzu::agent::run_bounded_subprocess exec'ing an ABSOLUTE-path
//     shasum/sha256sum/sha1sum — argv, no shell (rung 2, compute_hash_unix).
//   - find_by_hash: hashes in-process on every OS (rung 1) through a no-follow
//     descriptor/handle — open(O_NOFOLLOW_ANY) on macOS, openat2
//     (RESOLVE_NO_SYMLINKS) on Linux, CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)
//     + BCrypt on Windows (filesystem_find_by_hash.hpp, #5624).
//   - get_acl: Windows uses GetNamedSecurityInfo/DACL enumeration (native,
//     rung 1). Linux reads the system.posix_acl_access/_default xattrs via
//     getxattr (no libacl); macOS reads ACL_TYPE_EXTENDED via acl_get_file —
//     both native in-process calls, rung 1, SUPPORTED.
//   - get_signature: Windows WinVerifyTrust (native, rung 1). macOS execs
//     /usr/bin/codesign via run_bounded_subprocess (argv, no shell — rung 2,
//     per the objective's reference point). Linux has no equivalent
//     verification surface at all (do_get_signature's final #else) —
//     UNSUPPORTED.
//   - get_version_info: Windows GetFileVersionInfoW/VerQueryValueW (native,
//     rung 1). macOS execs /usr/bin/plutil via run_bounded_subprocess (argv,
//     no shell — rung 2). Linux has no PE-resource/Info.plist equivalent
//     (final #else) — UNSUPPORTED.
namespace {

const YuzuActionDescriptor kActionDescriptors[] = {
    {
        "exists",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem", nullptr},
    },
    {
        "list_dir",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem", nullptr},
    },
    {
        "file_hash",
        {YUZU_SUPPORT_SUPPORTED, 2, "subprocess_runner:sha256sum/sha1sum", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 2, "subprocess_runner:shasum", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "bcrypt", nullptr},
    },
    {
        "create_temp",
        {YUZU_SUPPORT_SUPPORTED, 1, "yuzu_create_temp_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "yuzu_create_temp_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "yuzu_create_temp_file", nullptr},
    },
    {
        "create_temp_dir",
        {YUZU_SUPPORT_SUPPORTED, 1, "yuzu_create_temp_dir", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "yuzu_create_temp_dir", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "yuzu_create_temp_dir", nullptr},
    },
    {
        "read",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ifstream", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ifstream", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ifstream", nullptr},
    },
    {
        "get_acl",
        {YUZU_SUPPORT_SUPPORTED, 1, "posix_stat+getxattr(system.posix_acl_*)", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "posix_stat+acl_get_file(ACL_TYPE_EXTENDED)", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "win32_acl", nullptr},
    },
    {
        "get_signature",
        {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, nullptr},
        {YUZU_SUPPORT_SUPPORTED, 2, "subprocess_runner:codesign", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "wintrust", nullptr},
    },
    {
        "find_by_hash",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem+sha256_nofollow_fd", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem+sha256_nofollow_fd", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem+bcrypt", nullptr},
    },
    {
        "search_dir",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem+std::regex", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem+std::regex", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::filesystem+std::regex", nullptr},
    },
    {
        "get_version_info",
        {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, nullptr},
        {YUZU_SUPPORT_SUPPORTED, 2, "subprocess_runner:plutil", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "win32_version_info", nullptr},
    },
    {
        "search",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ifstream+std::regex", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ifstream+std::regex", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ifstream+std::regex", nullptr},
    },
    {
        "replace",
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
    },
    {
        "write_content",
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
    },
    {
        "append",
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ofstream", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ofstream", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "std::ofstream", nullptr},
    },
    {
        "delete_lines",
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
        {YUZU_SUPPORT_SUPPORTED, 1, "atomic_write_file", nullptr},
    },
};

} // namespace

#ifdef __APPLE__
// ── get_version_info (macOS): Info.plist path selection ────────────────
// `validated` is already base_dir-validated by the caller (validate_path
// above) and may be a .app bundle directory or a direct Info.plist file.
// Returns the FINAL path plutil will read, itself canonicalized and
// re-validated against base_dir (PLAN-08) -- the caller only validated the
// bundle directory, but the DERIVED Contents/Info.plist inside it can be a
// symlink that resolves outside base_dir, and that escape must be caught
// before plutil ever opens it. Empty return means "no plist to read"
// (honest not_available), never a fabricated path.
std::string select_info_plist(const std::string& validated, std::string_view base_dir) {
    fs::path vpath(validated);
    std::error_code ec;
    std::string candidate;
    if (fs::is_directory(vpath, ec) && vpath.extension() == ".app") {
        candidate = (vpath / "Contents" / "Info.plist").string();
    } else if (vpath.filename() == "Info.plist") {
        candidate = validated;
    } else {
        return {};
    }

    return validate_path(candidate, base_dir);
}
#endif // __APPLE__

} // namespace

class FilesystemPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "filesystem"; }
    std::string_view version() const noexcept override { return "0.4.0"; }
    std::string_view description() const noexcept override {
        return "Filesystem operations — exists, list_dir, file_hash, search_dir, text ops "
               "(admin-only)";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"exists",          "list_dir",        "file_hash",
                                     "create_temp",     "create_temp_dir", "read",
                                     "get_acl",         "get_signature",   "find_by_hash",
                                     "search_dir",      "get_version_info",
                                     "search",          "replace",         "write_content",
                                     "append",          "delete_lines",    nullptr};
        return acts;
    }

    [[nodiscard]] const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }

    [[nodiscard]] size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        // WP06 F55: capture the agent's own paths once; an absent key simply reserves nothing.
        yuzu::filesystem::reserved::Set set = baseline_reserved(); // init only ADDS to the baseline
        // Derived from the ONE authoritative list (agent_reserved_path_keys.hpp).
        for (auto key : yuzu::shared::agent_paths::kReservedDirKeys)
            add_reserved(set, ctx.get_config(key), /*is_dir=*/true);
        for (auto key : yuzu::shared::agent_paths::kReservedFileKeys)
            add_reserved(set, ctx.get_config(key), /*is_dir=*/false);
        std::lock_guard lk(g_reserved_mu);
        g_reserved_set() = std::move(set);
        return {};
    }

    // The reserved set is deliberately NOT cleared here: nothing is safer for it to be empty, and a
    // call racing shutdown must still refuse (fail closed).
    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        if (action == "exists") {
            return do_exists(ctx, params);
        }
        if (action == "list_dir") {
            return do_list_dir(ctx, params);
        }
        if (action == "file_hash") {
            return do_file_hash(ctx, params);
        }
        if (action == "create_temp") {
            return do_create_temp(ctx, params);
        }
        if (action == "create_temp_dir") {
            return do_create_temp_dir(ctx, params);
        }
        if (action == "read") {
            return do_read(ctx, params);
        }
        if (action == "get_acl") {
            return do_get_acl(ctx, params);
        }
        if (action == "get_signature") {
            return do_get_signature(ctx, params);
        }
        if (action == "find_by_hash") {
            return do_find_by_hash(ctx, params);
        }
        if (action == "search_dir") {
            return do_search_dir(ctx, params);
        }
        if (action == "get_version_info") {
            return do_get_version_info(ctx, params);
        }
        if (action == "search") {
            return do_search(ctx, params);
        }
        if (action == "replace") {
            return do_replace(ctx, params);
        }
        if (action == "write_content") {
            return do_write_content(ctx, params);
        }
        if (action == "append") {
            return do_append(ctx, params);
        }
        if (action == "delete_lines") {
            return do_delete_lines(ctx, params);
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }

private:
    int do_exists(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");

        // Refuse a network/device path UP FRONT. validate_path_or_parent answers "" both for
        // "refused" and for "does not exist", so the refusal is decided here, before it, and the action
        // never touches the raw caller path (a refused UNC path would be stat'ed as LocalSystem).
        if (const auto refusal = path_refusal(path); yuzu::shared::local_path::refused(refusal)) {
            ctx.write_output(std::format(
                "error|{}", yuzu::shared::local_path::refusal_token(refusal)));
            return 1;
        }

        // WP06 F55: existence, type and size of the agent's own secrets are refused too (an empty
        // base_dir would otherwise fall back to the raw path below).
        if (path_is_reserved_raw(path)) { // a refuse-only decision; the raw spelling reaches no other call
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        // For exists check, use validate_path_or_parent (path may not exist)
        bool validate_threw = false;
        auto validated = validate_path_or_parent_ex(path, base_dir, &validate_threw);
        if (validate_threw) {
            // A throw (a canonical name the code page cannot hold) is a refusal, never `exists|false`.
            ctx.write_output("error|path is not accessible or was refused");
            return 1;
        }
        if (validated.empty() && !base_dir.empty()) {
            ctx.write_output("error|path is outside allowed base directory");
            return 1;
        }

        // No fallback to the raw caller path: an empty `validated` (refused, or neither the path
        // nor its parent exists) answers "does not exist" without touching it.
        std::error_code ec;
        const std::string path_str = validated;
        const bool exists = !path_str.empty() && fs::exists(path_str, ec);

        // ONE consistent answer: when the path exists, the canonical re-check runs BEFORE any
        // result row, so a refusal is an error row alone and never `exists|true` followed by an
        // error (a first-row parser must not see a true that the action then retracts).
        std::string check_path;
        if (exists) {
            auto canon = validate_path(path, base_dir);
            if (canon.empty()) {
                ctx.write_output(base_dir.empty()
                                     ? "error|path is not accessible or was refused"
                                     : "error|path resolves outside allowed base directory");
                return 1;
            }
            check_path = std::move(canon);
        }

        ctx.write_output(std::format("exists|{}", exists ? "true" : "false"));
        if (exists) {
            if (fs::is_regular_file(check_path, ec)) {
                ctx.write_output("type|file");
                auto sz = fs::file_size(check_path, ec);
                ctx.write_output(std::format("size|{}", ec ? 0 : sz));
            } else if (fs::is_directory(check_path, ec)) {
                ctx.write_output("type|directory");
                ctx.write_output("size|0");
            } else {
                ctx.write_output("type|other");
                ctx.write_output("size|0");
            }
        }
        return 0;
    }

    int do_list_dir(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_directory(validated, ec)) {
            ctx.write_output("error|path is not a directory or does not exist");
            return 1;
        }

        int count = 0;
        constexpr int max_entries = 1000;

        for (auto it = fs::directory_iterator(validated, ec);
             it != fs::directory_iterator() && count < max_entries; it.increment(ec)) {
            if (ec)
                continue;

            const auto& entry = *it;
            // A reserved entry is not listed: its name and size are metadata of a refused object.
            if (path_is_reserved(entry.path()))
                continue;
            // UTF-8 and non-throwing: path::string() throws on MSVC for a name the active code page cannot hold.
            std::string entry_name = yuzu::filesystem::find_by_hash::path_utf8(entry.path().filename());
            std::string entry_type = "other";
            std::uintmax_t entry_size = 0;

            std::error_code entry_ec;
            if (entry.is_regular_file(entry_ec)) {
                entry_type = "file";
                entry_size = entry.file_size(entry_ec);
                if (entry_ec)
                    entry_size = 0;
            } else if (entry.is_directory(entry_ec)) {
                entry_type = "directory";
            } else if (entry.is_symlink(entry_ec)) {
                entry_type = "symlink";
            }

            ctx.write_output(std::format("entry|{}|{}|{}", yuzu::filesystem::acl::row_field(entry_name), entry_type, entry_size));
            ++count;
        }

        if (count >= max_entries) {
            ctx.write_output("warning|output truncated at 1000 entries");
        }
        return 0;
    }

    int do_file_hash(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        auto algorithm = params.get("algorithm", "sha256");
        std::string algo_str{algorithm};

        // Validate algorithm
        if (algo_str != "sha256" && algo_str != "sha1") {
            ctx.write_output(std::format("error|unsupported algorithm: {}", algo_str));
            return 1;
        }

        std::error_code ec;
        if (!fs::is_regular_file(validated, ec)) {
            ctx.write_output("error|path is not a regular file or does not exist");
            return 1;
        }

        auto file_size = fs::file_size(validated, ec);
        if (ec)
            file_size = 0;

        if (file_size > kMaxHashFileSize) {
            ctx.write_output(std::format("error|file too large for hashing ({} bytes, max {})",
                                         file_size, kMaxHashFileSize));
            return 1;
        }

#ifdef _WIN32
        auto hash = compute_hash_win(validated, algo_str);
#else
        auto hash = compute_hash_unix(validated, algo_str);
#endif

        if (hash.empty()) {
            ctx.write_output("error|failed to compute hash");
            return 1;
        }

        ctx.write_output(std::format("hash|{}", hash));
        ctx.write_output(std::format("algorithm|{}", algo_str));
        ctx.write_output(std::format("size|{}", file_size));
        return 0;
    }

    /// A temp-file prefix or suffix is spliced into `<directory>/<prefix>XXXXXX<suffix>`, so a
    /// separator in either would move the object out of the directory that was validated (and
    /// into a reserved one). Accept one filename component only: no separator, no NUL, and on
    /// Windows no ':' (an alternate data stream).
    static bool is_single_name_component(std::string_view v) {
        for (const char c : v) {
            if (c == '/' || c == '\\' || c == '\0')
                return false;
#ifdef _WIN32
            if (c == ':')
                return false;
#endif
        }
        return true;
    }

    int do_create_temp(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto prefix = params.get("prefix", "yuzu-");
        auto suffix = params.get("suffix", ".tmp");
        auto directory = params.get("directory");
        auto persist = params.get("persist", "true");

        if (!is_single_name_component(prefix) || !is_single_name_component(suffix)) {
            ctx.write_output("error|prefix and suffix must be a single file name component");
            return 1;
        }

        // Validate directory if provided
        if (!directory.empty()) {
            auto validated = validate_path(directory, {});
            if (validated.empty()) {
                ctx.write_output("error|directory does not exist or is not accessible");
                return 1;
            }
            std::error_code ec;
            if (!fs::is_directory(validated, ec)) {
                ctx.write_output("error|specified directory is not a directory");
                return 1;
            }
        }

        char path_buf[512]{};
        int rc = yuzu_create_temp_file(std::string{prefix}.c_str(), std::string{suffix}.c_str(),
                                       directory.empty() ? nullptr : std::string{directory}.c_str(),
                                       path_buf, sizeof(path_buf));

        if (rc != 0) {
            ctx.write_output("error|failed to create temporary file");
            return 1;
        }

        ctx.write_output(std::format("path|{}", path_buf));
        ctx.write_output(std::format("persist|{}", persist));

        // If not persistent, delete the file when this action completes
        if (persist != "true") {
            std::error_code ec;
            fs::remove(path_buf, ec);
            ctx.write_output("cleanup|deleted");
        }

        return 0;
    }

    int do_read(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_regular_file(validated, ec)) {
            ctx.write_output("error|path is not a regular file");
            return 1;
        }

        auto file_size = fs::file_size(validated, ec);
        if (ec)
            file_size = 0;

        // Cap at 100 MB
        constexpr std::uintmax_t kMaxReadSize = 100ULL * 1024 * 1024;
        if (file_size > kMaxReadSize) {
            ctx.write_output(
                std::format("error|file too large ({} bytes, max {})", file_size, kMaxReadSize));
            return 1;
        }

        // Parse offset and limit
        int offset = 1; // 1-based line number
        int limit = 100;
        constexpr int kMaxLimit = 10000;

        auto offset_str = params.get("offset");
        if (!offset_str.empty()) {
            try {
                offset = std::stoi(std::string{offset_str});
            } catch (...) {
                offset = 1;
            }
            if (offset < 1)
                offset = 1;
        }

        auto limit_str = params.get("limit");
        if (!limit_str.empty()) {
            try {
                limit = std::stoi(std::string{limit_str});
            } catch (...) {
                limit = 100;
            }
            if (limit < 1)
                limit = 1;
            if (limit > kMaxLimit)
                limit = kMaxLimit;
        }

        // Binary detection: probe first 512 bytes for NUL
        {
            std::ifstream probe(validated, std::ios::binary);
            char buf[512]{};
            probe.read(buf, sizeof(buf));
            auto bytes_read = probe.gcount();
            for (std::streamsize i = 0; i < bytes_read; ++i) {
                if (buf[i] == '\0') {
                    ctx.write_output("error|file appears to be binary");
                    return 1;
                }
            }
        }

        // Read lines with offset and limit
        std::ifstream f(validated);
        if (!f) {
            ctx.write_output("error|failed to open file");
            return 1;
        }

        std::string line;
        int line_num = 0;
        int collected = 0;
        int total_lines = 0;

        while (std::getline(f, line)) {
            ++line_num;
            ++total_lines;

            if (line_num < offset)
                continue;
            if (collected >= limit) {
                // Keep counting total lines
                while (std::getline(f, line))
                    ++total_lines;
                break;
            }

            // Strip trailing \r for CRLF
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            ctx.write_output(std::format("line|{}|{}", line_num, line));
            ++collected;
        }

        ctx.write_output(std::format("total_lines|{}", total_lines));
        ctx.write_output(std::format("file_size|{}", file_size));
        return 0;
    }

    int do_create_temp_dir(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto prefix = params.get("prefix", "yuzu-");
        auto directory = params.get("directory");
        auto persist = params.get("persist", "true");

        if (!is_single_name_component(prefix)) {
            ctx.write_output("error|prefix must be a single file name component");
            return 1;
        }

        if (!directory.empty()) {
            auto validated = validate_path(directory, {});
            if (validated.empty()) {
                ctx.write_output("error|directory does not exist or is not accessible");
                return 1;
            }
            std::error_code ec;
            if (!fs::is_directory(validated, ec)) {
                ctx.write_output("error|specified directory is not a directory");
                return 1;
            }
        }

        char path_buf[512]{};
        int rc = yuzu_create_temp_dir(std::string{prefix}.c_str(),
                                      directory.empty() ? nullptr : std::string{directory}.c_str(),
                                      path_buf, sizeof(path_buf));

        if (rc != 0) {
            ctx.write_output("error|failed to create temporary directory");
            return 1;
        }

        ctx.write_output(std::format("path|{}", path_buf));
        ctx.write_output(std::format("persist|{}", persist));

        if (persist != "true") {
            std::error_code ec;
            fs::remove_all(path_buf, ec);
            ctx.write_output("cleanup|deleted");
        }

        return 0;
    }

    // ── get_acl: Return file/directory ACL permissions ────────────────────

#ifdef _WIN32
    // DOMAIN\name via LookupAccountSidW (size query, then exact-size buffers);
    // falls back to the string SID.
    std::string win_account_for_sid(PSID sid) {
        DWORD name_len = 0, domain_len = 0;
        SID_NAME_USE use;
        LookupAccountSidW(nullptr, sid, nullptr, &name_len, nullptr, &domain_len, &use);
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && name_len > 0) {
            std::wstring name(name_len, L'\0'), domain(domain_len, L'\0');
            if (LookupAccountSidW(nullptr, sid, name.data(), &name_len, domain.data(), &domain_len,
                                  &use)) {
                return std::format("{}\\{}", yuzu::win::from_wide(domain.c_str()),
                                   yuzu::win::from_wide(name.c_str()));
            }
        }
        LPWSTR sid_str = nullptr;
        if (!ConvertSidToStringSidW(sid, &sid_str))
            return "-";
        std::unique_ptr<void, decltype(&LocalFree)> sid_str_guard{sid_str, LocalFree};
        return yuzu::win::from_wide(sid_str);
    }
#elif defined(__linux__)
    struct XattrRead {
        enum class Kind { present, absent, unsupported, error } kind = Kind::absent;
        std::vector<char> data;
        std::string error;
    };

    XattrRead read_acl_xattr(const std::string& path, const char* name) {
        XattrRead r;
        r.data.resize(64 * 1024);
        const ssize_t n = ::getxattr(path.c_str(), name, r.data.data(), r.data.size());
        if (n >= 0) {
            r.data.resize(static_cast<size_t>(n));
            r.kind = XattrRead::Kind::present;
            return r;
        }
        const int e = errno;
        r.data.clear();
        switch (e) {
        case ENODATA: r.kind = XattrRead::Kind::absent; break;
        case ENOTSUP: r.kind = XattrRead::Kind::unsupported; break;  // == EOPNOTSUPP on Linux
        case ERANGE: r.kind = XattrRead::Kind::error; r.error = "acl too large (over 64 KiB)"; break;
        case EACCES:
        case EPERM:
            r.kind = XattrRead::Kind::error;
            r.error = "getxattr failed (permission denied)";
            break;
        default:
            r.kind = XattrRead::Kind::error;
            r.error = std::format("getxattr failed ({})", std::generic_category().message(e));
            break;
        }
        return r;
    }

    // Name for a qualifier id, or the numeric id when unresolved. _r variants only.
    std::string posix_qualifier_name(std::uint16_t tag, std::uint32_t id) {
        std::array<char, 16384> buf;
        if (tag == yuzu::filesystem::acl::kAclUser) {
            passwd pw{};
            passwd* res = nullptr;
            if (getpwuid_r(static_cast<uid_t>(id), &pw, buf.data(), buf.size(), &res) == 0 && res)
                return res->pw_name;
        } else {
            group gr{};
            group* res = nullptr;
            if (getgrgid_r(static_cast<gid_t>(id), &gr, buf.data(), buf.size(), &res) == 0 && res)
                return res->gr_name;
        }
        return std::to_string(id);
    }

    // Appends the acl|... and ace|... rows; returns an error message on failure.
    // Both attributes are read before any row is produced.
    std::optional<std::string> collect_acl_rows(const std::string& path, bool is_dir,
                                                std::vector<std::string>& rows) {
        namespace acl = yuzu::filesystem::acl;
        auto access = read_acl_xattr(path, "system.posix_acl_access");
        if (access.kind == XattrRead::Kind::error)
            return access.error;
        if (access.kind == XattrRead::Kind::unsupported) {
            rows.emplace_back("acl|unsupported|-");
            return std::nullopt;
        }
        XattrRead def;
        if (is_dir) {
            def = read_acl_xattr(path, "system.posix_acl_default");
            if (def.kind == XattrRead::Kind::error)
                return def.error;
        }
        if (access.kind != XattrRead::Kind::present && def.kind != XattrRead::Kind::present) {
            rows.emplace_back("acl|none|-");
            return std::nullopt;
        }
        // Decode both before any NSS call: a malformed blob must not cost lookups.
        std::vector<acl::PosixAclEntry> access_entries, default_entries;
        for (auto [attr, out] : {std::pair{&access, &access_entries}, std::pair{&def, &default_entries}}) {
            if (attr->kind != XattrRead::Kind::present)
                continue;
            auto entries = acl::decode_posix_acl_xattr({attr->data.data(), attr->data.size()});
            if (!entries)
                return "acl xattr malformed";
            *out = std::move(*entries);
        }
        rows.emplace_back("acl|extended|-");
        // Name resolution is NSS, which has no deadline: each distinct (tag, id) is resolved once,
        // and only the first kMaxNameLookups are; the rest print the numeric id, so a planted
        // file with thousands of entries cannot pin the worker for N lookup timeouts.
        constexpr std::size_t kMaxNameLookups = 64;
        std::map<std::pair<std::uint16_t, std::uint32_t>, std::string> names;
        const auto qualifier = [&](const acl::PosixAclEntry& e) -> std::string {
            if (e.tag != acl::kAclUser && e.tag != acl::kAclGroup)
                return {};
            const auto key = std::make_pair(e.tag, e.id);
            if (const auto it = names.find(key); it != names.end())
                return it->second;
            if (names.size() >= kMaxNameLookups)
                return {};  // numeric id
            return names.emplace(key, posix_qualifier_name(e.tag, e.id)).first->second;
        };
        for (const auto& e : access_entries)
            rows.push_back(acl::format_posix_ace(e, qualifier(e), false));
        for (const auto& e : default_entries)
            rows.push_back(acl::format_posix_ace(e, qualifier(e), true));
        return std::nullopt;
    }
#elif defined(__APPLE__)
    using AclPtr = std::unique_ptr<std::remove_pointer_t<acl_t>, int (*)(void*)>;
    using AclTextPtr = std::unique_ptr<char, int (*)(void*)>;

    std::optional<std::string> collect_acl_rows(const std::string& path, bool /*is_dir*/,
                                                std::vector<std::string>& rows) {
        namespace acl = yuzu::filesystem::acl;
        AclPtr a{::acl_get_file(path.c_str(), ACL_TYPE_EXTENDED), ::acl_free};
        if (!a) {
            const int e = errno;
            if (e == ENOENT) {  // macOS: no extended ACL on the file (verified with a real call)
                rows.emplace_back("acl|none|-");
                return std::nullopt;
            }
            if (e == ENOTSUP || e == EOPNOTSUPP) {  // man acl_get_file: the file system has no ACL retrieval
                rows.emplace_back("acl|unsupported|-");
                return std::nullopt;
            }
            if (e == EACCES || e == EPERM)
                return "acl_get_file failed (permission denied)";
            return std::format("acl_get_file failed ({})", std::generic_category().message(e));
        }
        ssize_t len = 0;
        AclTextPtr text{::acl_to_text(a.get(), &len), ::acl_free};
        if (!text || len < 0)
            return "acl_to_text failed";
        auto parsed = acl::parse_acl_to_text({text.get(), static_cast<size_t>(len)});
        if (!parsed)
            return "acl text malformed";
        // The text is split on newlines, so a directory-service principal name that carried one
        // could forge an entry. The kernel's own entry count is the cross-check.
        std::size_t kernel_entries = 0;
        for (int which = ACL_FIRST_ENTRY;; which = ACL_NEXT_ENTRY) {
            acl_entry_t entry = nullptr;
            if (::acl_get_entry(a.get(), which, &entry) != 0)
                break;
            ++kernel_entries;
        }
        if (kernel_entries != parsed->entries.size())
            return "acl text malformed";
        rows.push_back("acl|extended|" + acl::detail::join_or_dash(parsed->acl_flags));
        for (const auto& e : parsed->entries)
            rows.push_back(acl::format_macos_ace(e));
        return std::nullopt;
    }
#else
    std::optional<std::string> collect_acl_rows(const std::string&, bool,
                                                std::vector<std::string>& rows) {
        rows.emplace_back("acl|unsupported|-");
        return std::nullopt;
    }
#endif

    int do_get_acl(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

#ifdef _WIN32
        // Windows: Use GetNamedSecurityInfo to retrieve the DACL
        namespace acl = yuzu::filesystem::acl;
        PSECURITY_DESCRIPTOR sd_raw = nullptr;
        PACL dacl = nullptr;
        const std::wstring wpath = yuzu::win::to_wide(validated); // (#1681) .c_str() consumer

        DWORD result = GetNamedSecurityInfoW(
            wpath.c_str(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, &dacl, nullptr, &sd_raw);

        if (result != ERROR_SUCCESS) {
            ctx.write_output(std::format("error|GetNamedSecurityInfo failed (error {})", result));
            return 1;
        }
        std::unique_ptr<void, decltype(&LocalFree)> sd{sd_raw, LocalFree};

        // Convert security descriptor to SDDL string for readable output
        LPSTR sddl_str = nullptr;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorA(
                sd.get(), SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &sddl_str, nullptr)) {
            ctx.write_output(std::format("sddl|{}", sddl_str));
            LocalFree(sddl_str);
        }

        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD sd_rev = 0;
        if (!GetSecurityDescriptorControl(sd.get(), &control, &sd_rev)) {
            ctx.write_output(
                std::format("error|GetSecurityDescriptorControl failed ({})", GetLastError()));
            return 1;
        }
        ctx.write_output(acl::format_control_row(control));

        // Enumerate individual ACEs
        if (dacl) {
            ACL_SIZE_INFORMATION acl_info{};
            if (GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
                for (DWORD i = 0; i < acl_info.AceCount; ++i) {
                    LPVOID ace = nullptr;
                    if (!GetAce(dacl, i, &ace)) {
                        ctx.write_output(
                            std::format("error|GetAce failed at index {} ({})", i, GetLastError()));
                        return 1;
                    }

                    auto* header = static_cast<ACE_HEADER*>(ace);
                    // Every field below is read only after the ACE is known to be long enough, and
                    // the SID is validated against AceSize before any API sees it.
                    const std::string_view ace_bytes{static_cast<const char*>(ace),
                                                     header->AceSize};
                    const auto malformed = [&] {
                        ctx.write_output(std::format("error|malformed ACE at index {}", i));
                        return 1;
                    };
                    PSID sid = nullptr;
                    std::optional<std::uint32_t> mask;  // nullopt: a type this plugin does not decode
                    switch (header->AceType) {
                    case ACCESS_ALLOWED_ACE_TYPE:
                    case ACCESS_DENIED_ACE_TYPE:
                    case ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
                    case ACCESS_DENIED_CALLBACK_ACE_TYPE: {
                        // Same leading layout; a callback ACE's condition blob follows the SID
                        // and is not decoded.
                        if (!acl::win_ace_sid_ok(ace_bytes, 8))
                            return malformed();
                        auto* a = static_cast<ACCESS_ALLOWED_ACE*>(ace);
                        sid = &a->SidStart;
                        mask = a->Mask;
                        break;
                    }
                    case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
                    case ACCESS_DENIED_OBJECT_ACE_TYPE: {
                        if (ace_bytes.size() < 12)
                            return malformed();
                        auto* a = static_cast<ACCESS_ALLOWED_OBJECT_ACE*>(ace);
                        auto off = acl::win_object_ace_sid_offset(a->Flags, header->AceSize);
                        if (!off || !acl::win_ace_sid_ok(ace_bytes, *off))
                            return malformed();
                        // ACEs are DWORD-aligned and the offset is a multiple of 4: this is a
                        // pointer into the live ACL, valid while `sd` is.
                        sid = reinterpret_cast<unsigned char*>(ace) + *off;
                        mask = a->Mask;
                        break;
                    }
                    default:
                        break;
                    }

                    ctx.write_output(acl::format_win_ace(
                        header->AceType, header->AceFlags,
                        sid ? win_account_for_sid(sid) : std::string{"-"}, mask));
                }
            } else {
                // Never report an unreadable ACL as an empty one.
                ctx.write_output(
                    std::format("error|GetAclInformation failed ({})", GetLastError()));
                return 1;
            }
        }

        return 0;

#else
        // Linux/macOS: stat() for the basic bits, then the extended ACL.
        struct stat st{};
        if (stat(validated.c_str(), &st) != 0) {
            ctx.write_output("error|stat failed");
            return 1;
        }

        // Acquire the whole ACL before emitting anything, so a failure is one error row.
        std::vector<std::string> acl_rows;
        if (auto err = collect_acl_rows(validated, S_ISDIR(st.st_mode), acl_rows)) {
            ctx.write_output("error|" + *err);
            return 1;
        }

        // Owner info
        // Reentrant lookups, names copied out at once, numeric id when unresolved (F63):
        // see filesystem_posix_names.hpp.
        const std::string owner_name = yuzu::filesystem::owner_name_or_numeric(st.st_uid);
        const std::string group_name = yuzu::filesystem::group_name_or_numeric(st.st_gid);
        ctx.write_output(std::format("owner|{}", owner_name));
        ctx.write_output(std::format("group|{}", group_name));

        // Permission string
        auto perm_char = [](mode_t mode, mode_t bit, char c) { return (mode & bit) ? c : '-'; };
        std::string perms;
        perms += perm_char(st.st_mode, S_IRUSR, 'r');
        perms += perm_char(st.st_mode, S_IWUSR, 'w');
        perms += perm_char(st.st_mode, S_IXUSR, 'x');
        perms += perm_char(st.st_mode, S_IRGRP, 'r');
        perms += perm_char(st.st_mode, S_IWGRP, 'w');
        perms += perm_char(st.st_mode, S_IXGRP, 'x');
        perms += perm_char(st.st_mode, S_IROTH, 'r');
        perms += perm_char(st.st_mode, S_IWOTH, 'w');
        perms += perm_char(st.st_mode, S_IXOTH, 'x');

        ctx.write_output(std::format("permissions|{}", perms));
        ctx.write_output(std::format("mode|{:04o}", st.st_mode & 07777));
        for (const auto& row : acl_rows)
            ctx.write_output(row);
        return 0;
#endif
    }

    // ── get_signature: Check Authenticode signature (Windows only) ────────

    int do_get_signature(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

#ifdef _WIN32
        // Convert path to wide string
        const std::wstring wpath = yuzu::win::to_wide(validated); // (#1681) .c_str() consumer

        // Set up WINTRUST_FILE_INFO
        WINTRUST_FILE_INFO file_info{};
        file_info.cbStruct = sizeof(file_info);
        file_info.pcwszFilePath = wpath.c_str();

        // Set up WINTRUST_DATA
        GUID action_id = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_DATA trust_data{};
        trust_data.cbStruct = sizeof(trust_data);
        trust_data.dwUIChoice = WTD_UI_NONE;
        trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust_data.dwUnionChoice = WTD_CHOICE_FILE;
        trust_data.pFile = &file_info;
        trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
        trust_data.dwProvFlags = WTD_SAFER_FLAG;

        LONG status = WinVerifyTrust(
            static_cast<HWND>(INVALID_HANDLE_VALUE), &action_id, &trust_data);

        std::string sig_status;
        switch (status) {
        case ERROR_SUCCESS:
            sig_status = "valid";
            break;
        case TRUST_E_NOSIGNATURE:
            sig_status = "unsigned";
            break;
        case TRUST_E_EXPLICIT_DISTRUST:
            sig_status = "distrusted";
            break;
        case TRUST_E_SUBJECT_NOT_TRUSTED:
            sig_status = "untrusted";
            break;
        case CRYPT_E_SECURITY_SETTINGS:
            sig_status = "security_settings_blocked";
            break;
        default:
            sig_status = std::format("error_0x{:08x}", static_cast<unsigned long>(status));
            break;
        }

        ctx.write_output(std::format("signature_status|{}", sig_status));

        // Clean up the trust state
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action_id, &trust_data);

        return 0;
#elif defined(__APPLE__)
        // BR-006: re-run validate_path on the exact path about to be handed
        // to codesign, immediately before building its argv. This narrows,
        // but does not eliminate, the check(validate_path above)-to-use
        // (codesign's own open()) TOCTOU window: an unprivileged writer
        // inside base_dir who swapped `validated` for a symlink to an
        // out-of-scope target between the earlier validate_path() call and
        // here is caught. A swap landing in the remaining gap -- between
        // this re-check and codesign's own open() -- is inherent to any
        // path-based external tool (codesign takes a path, not an fd) and
        // cannot be closed from here; base_dir must not be writable by
        // lower-privileged principals (docs/agent-privilege-model.md).
        if (validate_path(validated, base_dir) != validated) {
            ctx.write_output(std::format("signature_status|{}",
                yuzu::filesystem_macos::to_string(
                    yuzu::filesystem_macos::SignatureStatus::unknown)));
            return 0;
        }

        // codesign --verify --deep --strict is the macOS analogue of
        // WinVerifyTrust: it walks the whole bundle (or a lone Mach-O) and
        // fails on ANY broken seal, not just a missing top-level signature.
        // Its status vocabulary is deliberately its OWN honest enum (see
        // filesystem_macos_sig.hpp) -- reusing the Windows Authenticode
        // strings here would misrepresent a codesign verdict as a
        // WinVerifyTrust one.
        auto run = yuzu::agent::run_bounded_subprocess(
            {"/usr/bin/codesign", "--verify", "--deep", "--strict", validated},
            yuzu::agent::SubprocessOptions{.merge_stderr = true});

        // sre S1: surface a hung/truncated codesign to operators -- the
        // unknown verdict below is honest but indistinguishable from a
        // genuine unknown without this, so a wedged tool would otherwise be
        // silent in the agent log.
        if (run.timed_out || run.output_truncated) {
            spdlog::warn("filesystem get_signature: codesign {} on '{}' (timed_out={}, "
                         "output_truncated={})",
                         run.timed_out ? "timed out" : "output truncated", validated, run.timed_out,
                         run.output_truncated);
        }

        // PLAN-02: a codesign killed at the deadline can still have
        // tool_ran=true, a nonzero exit_code, and partial stderr diagnostics
        // captured before the SIGKILL -- classify_codesign_result would read
        // that as a genuine "invalid" verdict. Short-circuit to unknown
        // BEFORE classify so a timed-out run is never reported as a broken
        // signature. Same reasoning for output_truncated: a 1MB-truncated
        // capture is only a PREFIX of whatever codesign actually said, so
        // classify_codesign_result must never see it either.
        auto status = (run.timed_out || run.output_truncated)
            ? yuzu::filesystem_macos::SignatureStatus::unknown
            : yuzu::filesystem_macos::classify_codesign_result(run.tool_ran, run.exit_code,
                                                                run.output);
        ctx.write_output(
            std::format("signature_status|{}", yuzu::filesystem_macos::to_string(status)));
        return 0;
#else
        ctx.write_output("error|code signature verification is not supported on this platform");
        return 1;
#endif
    }

    // ── search_dir: Find directories/files by name pattern ────────────────

    //
    // A thin shell over the bounded walk (filesystem_search_dir.hpp, #6478). The ORDER is part of the
    // safety property, as in do_find_by_hash: validate the parameters without touching the
    // filesystem, read the mount list and refuse the RAW root (and base_dir) lexically under a
    // network mount, and only then validate_path, whose exists/canonical would block on a dead hard
    // mount.

    int do_search_dir(yuzu::CommandContext& ctx, yuzu::Params params) {
        namespace fbh = yuzu::filesystem::find_by_hash;
        namespace sd = yuzu::filesystem::search_dir;

        auto root = params.get("root");
        auto pattern = params.get("pattern");
        if (root.empty() || pattern.empty()) {
            ctx.write_output("error|missing required parameters: root, pattern");
            return 1;
        }
        if (pattern.size() > sd::kMaxPatternBytes) {
            ctx.write_output("error|pattern too long (max 256 chars)");
            return 1;
        }
        const auto match_type = sd::parse_match_type(params.get("match_type", "directories"));
        if (!match_type) {
            ctx.write_output("error|invalid match_type (expected directories, files or both)");
            return 1;
        }

        const bool use_regex = (params.get("regex", "false") == "true");
        std::regex re;
        if (use_regex) {
            std::string pat_str{pattern};
            if (has_nested_quantifiers(pat_str)) {
                ctx.write_output("error|regex contains nested quantifiers (potential ReDoS)");
                return 1;
            }
            // No standard library bounds a lookahead and one regex_match cannot be interrupted
            // by the walk's deadline (sd::has_lookahead), so it never reaches the engine.
            if (sd::has_lookahead(pat_str)) {
                ctx.write_output("error|regex lookahead is not supported (use (?: to group)");
                return 1;
            }
            auto flags = std::regex::ECMAScript | std::regex::optimize;
#if defined(__GLIBCXX__)
            // The GNU library's breadth-first executor does not backtrack: with no lookahead
            // (refused above) one match costs about the name's length times the compiled pattern's
            // size, which can far exceed its text (has_nested_quantifiers is a heuristic, not a
            // bound). Without the flag one name could outlive the walk deadline. A back-reference,
            // or a compiled pattern over the library's limit, fails the compile below.
            flags |= std::regex_constants::__polynomial;
#endif
            try {
                re = std::regex(pat_str, flags);
            } catch (const std::regex_error& e) {
                ctx.write_output(std::format("error|invalid regex: {}", e.what()));
                return 1;
            }
        }

        // Refuse a root (or base_dir) under a network mount on its spelling, before any call that
        // touches it.
        auto base_dir = params.get("base_dir");
        auto mounts = find_by_hash_network_mounts(std::string{root});
        bool refused = fbh::root_lexically_under_mount(root, mounts.mounts);
        if (!refused && !base_dir.empty()) {
#ifdef _WIN32
            // Windows judges a path by its own spelling, so base_dir gets its own answer.
            const auto base_mounts = find_by_hash_network_mounts(std::string{base_dir});
            refused = fbh::root_lexically_under_mount(base_dir, base_mounts.mounts);
#else
            // The table is host-wide: the one read above answers for base_dir too, and a second
            // read could fail where the first succeeded.
            refused = fbh::root_lexically_under_mount(base_dir, mounts.mounts);
#endif
        }
        if (refused) {
            fbh::WalkOutcome o;
            o.c.skipped_network_mount = 1;
            return emit_walk_outcome(ctx, o, sd::kCountLabel);
        }

        auto validated = validate_path(root, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|root is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_directory(validated, ec)) {
            ctx.write_output("error|root is not a directory");
            return 1;
        }

        int max_depth = 5;
        try { max_depth = std::stoi(std::string{params.get("max_depth", "5")}); } catch (...) {}
        if (max_depth < 1) max_depth = 1;
        if (max_depth > 20) max_depth = 20;

        int max_results = 100;
        try { max_results = std::stoi(std::string{params.get("max_results", "100")}); } catch (...) {}
        if (max_results < 1) max_results = 1;
        if (max_results > 1000) max_results = 1000;

        // Set by the name predicate when the regex library gives up on a name: the walk then ends
        // through env.cancelled and the shell ends the run with the regex-too-complex error row
        // (return code 1, no trailer and no count).
        bool regex_gave_up = false;
        yuzu::filesystem::reserved::WalkCache reserved_walk; // #8731: one per walk
        fbh::WalkEnv env;
        env.is_refused = [&reserved_walk](const fs::path& p) { return path_is_reserved(p, &reserved_walk); }; // WP06 F55, #8731
        env.cancelled = [&regex_gave_up] {
            return regex_gave_up || yuzu::agent::subprocess_cancel_requested();
        };
#ifdef _WIN32
        env.can_enter = can_enter_win;
        // The refusal was decided on the RAW root above; a canonical, real-cased path would not
        // string-match it, so the walk core is handed no mount list here.
#else
        env.can_enter = fbh::can_enter_posix;
        env.set_mounts(std::move(mounts));
#endif

        const std::function<bool(std::string_view)> name_matches =
            [&](std::string_view name) -> bool {
            if (!use_regex)
                return glob_match(pattern, name);
            try {
                return std::regex_match(std::string{name}, re);
            } catch (const std::regex_error&) {
                regex_gave_up = true; // a too-costly match on this library: stop, say so
                return false;
            }
        };

        try {
            const auto outcome = sd::walk_search_dir(
                validated, name_matches, *match_type, max_depth, sd::limits_for(max_results), env,
                [&](const std::string& row) { ctx.write_output(row); });
            if (regex_gave_up) {
                ctx.write_output("error|regex too complex for a file name (simplify the pattern)");
                return 1;
            }
            return emit_walk_outcome(ctx, outcome, sd::kCountLabel);
        } catch (const std::exception& e) {
            ctx.write_output("error|search_dir failed: " +
                             yuzu::filesystem::acl::row_field(e.what()));
            return 1;
        }
    }

    // ── get_version_info: Extract PE version resource (Windows) ─────────

    int do_get_version_info(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

#ifdef _WIN32
        // Convert to wide string
        const std::wstring wpath = yuzu::win::to_wide(validated); // (#1681) .c_str() consumer

        DWORD dummy = 0;
        DWORD size = GetFileVersionInfoSizeW(wpath.c_str(), &dummy);
        if (size == 0) {
            ctx.write_output("error|no version info found in file");
            return 1;
        }

        std::vector<BYTE> buf(size);
        if (!GetFileVersionInfoW(wpath.c_str(), 0, size, buf.data())) {
            ctx.write_output("error|failed to read version info");
            return 1;
        }

        // Extract fixed version info
        VS_FIXEDFILEINFO* ffi = nullptr;
        UINT ffi_len = 0;
        if (VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffi_len) && ffi) {
            ctx.write_output(std::format("file_version|{}.{}.{}.{}",
                HIWORD(ffi->dwFileVersionMS), LOWORD(ffi->dwFileVersionMS),
                HIWORD(ffi->dwFileVersionLS), LOWORD(ffi->dwFileVersionLS)));
            ctx.write_output(std::format("product_version|{}.{}.{}.{}",
                HIWORD(ffi->dwProductVersionMS), LOWORD(ffi->dwProductVersionMS),
                HIWORD(ffi->dwProductVersionLS), LOWORD(ffi->dwProductVersionLS)));
        }

        // Get translation table for string queries
        struct LangCodePage { WORD language; WORD code_page; };
        LangCodePage* trans = nullptr;
        UINT trans_len = 0;
        if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                           reinterpret_cast<LPVOID*>(&trans), &trans_len) && trans) {
            auto lang = trans[0].language;
            auto cp = trans[0].code_page;

            auto query_string = [&](const wchar_t* name) -> std::string {
                auto sub_block = std::format(L"\\StringFileInfo\\{:04x}{:04x}\\{}", lang, cp, name);
                wchar_t* val = nullptr;
                UINT val_len = 0;
                if (VerQueryValueW(buf.data(), sub_block.c_str(),
                                   reinterpret_cast<LPVOID*>(&val), &val_len) && val && val_len > 0) {
                    // (#1681) a -1 convert yields exactly one trailing NUL, which
                    // from_wide drops — equivalent to the old strip-all-trailing loop.
                    return yuzu::win::from_wide(val);
                }
                return {};
            };

            auto emit = [&](const char* key, const wchar_t* name) {
                auto val = query_string(name);
                if (!val.empty()) ctx.write_output(std::format("{}|{}", key, yuzu::filesystem::acl::row_field(val)));
            };

            emit("company_name", L"CompanyName");
            emit("file_description", L"FileDescription");
            emit("internal_name", L"InternalName");
            emit("original_filename", L"OriginalFilename");
            emit("product_name", L"ProductName");
            emit("legal_copyright", L"LegalCopyright");
        }

        return 0;
#elif defined(__APPLE__)
        // macOS has no PE version resource; the nearest equivalent is the
        // bundle's Info.plist, read via `plutil -extract ... raw -o -`.
        // plutil handles BOTH binary (bplist00) and XML plists natively, so
        // no bplist parsing is needed here. `validated` must resolve to
        // either a .app bundle directory or an Info.plist file directly --
        // anything else, or a bundle whose derived Info.plist escapes
        // base_dir (PLAN-08), honestly reports not_available rather than
        // fabricating a version.
        auto info_plist = select_info_plist(validated, base_dir);
        if (info_plist.empty()) {
            ctx.write_output("version_status|not_available");
            return 0;
        }

        // BR-006: re-run validate_path on the exact Info.plist path about to
        // be handed to plutil, immediately before building its argv. This
        // narrows, but does not eliminate, the check(select_info_plist
        // above)-to-use (plutil's own open()) TOCTOU window: an unprivileged
        // writer inside base_dir who swapped `info_plist` for a symlink to
        // an out-of-scope target between select_info_plist()'s validation
        // and here is caught. A swap landing in the remaining gap -- between
        // this re-check and plutil's own open() -- is inherent to any
        // path-based external tool (plutil takes a path, not an fd) and
        // cannot be closed from here; base_dir must not be writable by
        // lower-privileged principals (docs/agent-privilege-model.md).
        if (validate_path(info_plist, base_dir) != info_plist) {
            ctx.write_output("version_status|not_available");
            return 0;
        }

        // CFBundleShortVersionString is the user-visible "marketing"
        // version (n.n.n) -- the closest analogue of Windows ProductVersion.
        auto short_ver_run = yuzu::agent::run_bounded_subprocess(
            {"/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-",
             info_plist},
            yuzu::agent::SubprocessOptions{});

        // CFBundleVersion is the machine-readable, monotonically increasing
        // build number -- the closest analogue of Windows FileVersion.
        auto build_ver_run = yuzu::agent::run_bounded_subprocess(
            {"/usr/bin/plutil", "-extract", "CFBundleVersion", "raw", "-o", "-", info_plist},
            yuzu::agent::SubprocessOptions{});

        // sre S1: surface a hung/truncated plutil to operators -- either run
        // going honest-absent below is indistinguishable from a genuinely
        // absent key without this, so a wedged tool would otherwise be silent.
        if (short_ver_run.timed_out || short_ver_run.output_truncated) {
            spdlog::warn("filesystem get_version_info: plutil CFBundleShortVersionString {} on "
                         "'{}' (timed_out={}, output_truncated={})",
                         short_ver_run.timed_out ? "timed out" : "output truncated", info_plist,
                         short_ver_run.timed_out, short_ver_run.output_truncated);
        }
        if (build_ver_run.timed_out || build_ver_run.output_truncated) {
            spdlog::warn("filesystem get_version_info: plutil CFBundleVersion {} on '{}' "
                         "(timed_out={}, output_truncated={})",
                         build_ver_run.timed_out ? "timed out" : "output truncated", info_plist,
                         build_ver_run.timed_out, build_ver_run.output_truncated);
        }

        // PLAN-02: a plutil run killed at the deadline, or one whose capture
        // hit the 1MB output_truncated cap, is honest-absent, never handed
        // to classify_plutil_extract (which would otherwise trust a partial
        // exit_code/output as if the run had actually finished cleanly).
        yuzu::filesystem_macos::PlutilExtractResult short_ver;
        if (!short_ver_run.timed_out && !short_ver_run.output_truncated) {
            short_ver = yuzu::filesystem_macos::classify_plutil_extract(
                short_ver_run.tool_ran, short_ver_run.exit_code, short_ver_run.output);
        }
        yuzu::filesystem_macos::PlutilExtractResult build_ver;
        if (!build_ver_run.timed_out && !build_ver_run.output_truncated) {
            build_ver = yuzu::filesystem_macos::classify_plutil_extract(
                build_ver_run.tool_ran, build_ver_run.exit_code, build_ver_run.output);
        }

        if (!short_ver.available && !build_ver.available) {
            ctx.write_output("version_status|not_available");
            return 0;
        }

        // plutil hands back the plist value verbatim -- an untrusted
        // Info.plist can embed a pipe, a backslash, or a CR/LF into
        // CFBundleShortVersionString/CFBundleVersion, which would otherwise
        // corrupt the pipe-delimited output framing. This macOS leg still uses
        // yuzu::util::safe_output_field (the rest of the plugin uses row_field,
        // which keeps interior backslashes): it folds a literal '\' to '/' (the
        // shared server decoder only undoes "\|", so a raw backslash would
        // survive as ambiguous data), folds CR/LF to spaces, and escapes
        // pipes -- stronger than an inline pipe+CRLF-only escape.
        if (short_ver.available)
            ctx.write_output(
                std::format("product_version|{}", yuzu::util::safe_output_field(short_ver.value)));
        if (build_ver.available)
            ctx.write_output(
                std::format("file_version|{}", yuzu::util::safe_output_field(build_ver.value)));

        return 0;
#else
        ctx.write_output("error|version info extraction is not supported on this platform");
        return 1;
#endif
    }

    // ── search: Search file contents for a pattern ──────────────────────

    int do_search(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        auto pattern = params.get("pattern");
        if (path.empty() || pattern.empty()) {
            ctx.write_output("error|missing required parameters: path, pattern");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_regular_file(validated, ec)) {
            ctx.write_output("error|path is not a regular file");
            return 1;
        }

        auto file_size = fs::file_size(validated, ec);
        constexpr std::uintmax_t kMaxSearchSize = 100ULL * 1024 * 1024;
        if (file_size > kMaxSearchSize) {
            ctx.write_output(std::format("error|file too large ({} bytes, max {})", file_size, kMaxSearchSize));
            return 1;
        }

        bool use_regex = (params.get("regex", "false") == "true");
        bool case_sensitive = (params.get("case_sensitive", "true") == "true");
        int max_matches = 100;
        auto mm_str = params.get("max_matches", "100");
        try { max_matches = std::stoi(std::string{mm_str}); } catch (...) {}
        if (max_matches < 1) max_matches = 1;
        if (max_matches > 10000) max_matches = 10000;

        std::regex re;
        std::string pattern_str{pattern};
        if (pattern_str.size() > 256) {
            ctx.write_output("error|pattern too long (max 256 chars)");
            return 1;
        }

        if (use_regex) {
            if (has_nested_quantifiers(pattern_str)) {
                ctx.write_output("error|regex rejected: nested quantifiers risk catastrophic backtracking");
                return 1;
            }
            auto flags = std::regex::ECMAScript | std::regex::optimize;
            if (!case_sensitive) flags |= std::regex::icase;
            try {
                re = std::regex(pattern_str, flags);
            } catch (const std::regex_error& e) {
                ctx.write_output(std::format("error|invalid regex: {}", e.what()));
                return 1;
            }
        } else if (!case_sensitive) {
            std::transform(pattern_str.begin(), pattern_str.end(), pattern_str.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        }

        std::ifstream f(validated);
        if (!f) {
            ctx.write_output("error|failed to open file");
            return 1;
        }

        std::string line;
        int line_num = 0;
        int match_count = 0;
        while (std::getline(f, line) && match_count < max_matches) {
            ++line_num;
            if (!line.empty() && line.back() == '\r') line.pop_back();

            bool matched = false;
            if (use_regex) {
                if (line.size() > kMaxRegexSubjectBytes) {
                    // Typed skip, never a silent non-match: the caller must see lines went unsearched.
                    ctx.write_output(std::format("skipped|{}|line exceeds regex limit ({} bytes)",
                                                 line_num, kMaxRegexSubjectBytes));
                    continue;
                }
                matched = std::regex_search(line, re);
            } else {
                if (case_sensitive) {
                    matched = line.find(pattern_str) != std::string::npos;
                } else {
                    std::string lower = line;
                    std::transform(lower.begin(), lower.end(), lower.begin(),
                                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    matched = lower.find(pattern_str) != std::string::npos;
                }
            }

            if (matched) {
                ctx.write_output(std::format("match|{}|{}", line_num, line));
                ++match_count;
            }
        }

        ctx.write_output(std::format("total_matches|{}", match_count));
        return 0;
    }

    // ── replace: Find/replace text in a file ────────────────────────────

    int do_replace(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        auto search_str = params.get("search");
        auto replacement = params.get("replacement");
        if (path.empty() || search_str.empty()) {
            ctx.write_output("error|missing required parameters: path, search");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_regular_file(validated, ec)) {
            ctx.write_output("error|path is not a regular file");
            return 1;
        }

        auto file_size = fs::file_size(validated, ec);
        constexpr std::uintmax_t kMaxReplaceSize = 100ULL * 1024 * 1024;
        if (file_size > kMaxReplaceSize) {
            ctx.write_output(std::format("error|file too large ({} bytes, max {})", file_size, kMaxReplaceSize));
            return 1;
        }

        bool use_regex = (params.get("regex", "false") == "true");
        bool case_sensitive = (params.get("case_sensitive", "true") == "true");
        bool dry_run = (params.get("dry_run", "false") == "true");
        int max_replacements = 0; // 0 = unlimited
        auto mr_str = params.get("max_replacements", "0");
        try { max_replacements = std::stoi(std::string{mr_str}); } catch (...) {}

        // Read entire file
        std::ifstream f(validated, std::ios::binary);
        if (!f) { ctx.write_output("error|failed to open file"); return 1; }
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        f.close();

        auto size_before = content.size();
        int count = 0;
        std::string search_s{search_str};
        std::string replace_s{replacement};

        if (use_regex) {
            if (search_s.size() > 256) {
                ctx.write_output("error|pattern too long (max 256 chars)");
                return 1;
            }
            if (has_nested_quantifiers(search_s)) {
                ctx.write_output("error|regex rejected: nested quantifiers risk catastrophic backtracking");
                return 1;
            }
            if (content.size() > kMaxRegexSubjectBytes) {
                ctx.write_output(std::format(
                    "error|regex replace refused: file exceeds {} bytes (use a literal search)",
                    kMaxRegexSubjectBytes));
                return 1;
            }
            auto flags = std::regex::ECMAScript | std::regex::optimize;
            if (!case_sensitive) flags |= std::regex::icase;
            std::regex re;
            try { re = std::regex(search_s, flags); }
            catch (const std::regex_error& e) {
                ctx.write_output(std::format("error|invalid regex: {}", e.what()));
                return 1;
            }

            if (max_replacements <= 0) {
                // Count matches first
                auto it = std::sregex_iterator(content.begin(), content.end(), re);
                auto end = std::sregex_iterator();
                count = static_cast<int>(std::distance(it, end));
                content = std::regex_replace(content, re, replace_s);
            } else {
                std::string result;
                auto it = std::sregex_iterator(content.begin(), content.end(), re);
                auto end = std::sregex_iterator();
                size_t last_pos = 0;
                for (; it != end && count < max_replacements; ++it, ++count) {
                    auto& m = *it;
                    result.append(content, last_pos, static_cast<size_t>(m.position()) - last_pos);
                    result.append(replace_s);
                    last_pos = static_cast<size_t>(m.position() + m.length());
                }
                result.append(content, last_pos, content.size() - last_pos);
                content = std::move(result);
            }
        } else {
            // Literal replace
            std::string haystack;
            std::string needle = search_s;
            if (!case_sensitive) {
                std::transform(needle.begin(), needle.end(), needle.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                // Build lowercase copy for case-insensitive searching
                haystack = content;
                std::transform(haystack.begin(), haystack.end(), haystack.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            }

            std::string result;
            size_t pos = 0;
            while (pos < content.size()) {
                size_t found = std::string::npos;
                // Search from current position
                if (case_sensitive) {
                    found = content.find(needle, pos);
                } else {
                    found = haystack.find(needle, pos);
                }

                if (found == std::string::npos) {
                    result.append(content, pos, content.size() - pos);
                    break;
                }

                if (max_replacements > 0 && count >= max_replacements) {
                    result.append(content, pos, content.size() - pos);
                    break;
                }

                result.append(content, pos, found - pos);
                result.append(replace_s);
                pos = found + search_s.size();
                ++count;
            }
            content = std::move(result);
        }

        if (!dry_run && count > 0) {
            if (!atomic_write_file(fs::path(validated), content)) {
                ctx.write_output("error|failed to write file");
                return 1;
            }
        }

        ctx.write_output(std::format("replacements_made|{}", count));
        ctx.write_output(std::format("file_size_before|{}", size_before));
        ctx.write_output(std::format("file_size_after|{}", content.size()));
        if (dry_run) ctx.write_output("dry_run|true");
        return 0;
    }

    // ── write_content: Write or overwrite file contents ─────────────────

    int do_write_content(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        auto content = params.get("content");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        bool create = (params.get("create", "false") == "true");
        bool overwrite = (params.get("overwrite", "false") == "true");

        // Validate path FIRST (canonicalize + base_dir check) before
        // checking existence to prevent TOCTOU with symlinks.
        // Try validate_path (for existing files), fall back to
        // validate_path_or_parent (for new files).
        auto validated = validate_path(path, base_dir);
        bool exists = !validated.empty();
        if (!exists) {
            validated = validate_path_or_parent(path, base_dir);
            if (validated.empty()) {
                ctx.write_output("error|path is not accessible or outside allowed base directory");
                return 1;
            }
        }

        if (!exists && !create) {
            ctx.write_output("error|file does not exist and create=false");
            return 1;
        }
        if (exists && !overwrite) {
            ctx.write_output("error|file exists and overwrite=false");
            return 1;
        }

        constexpr size_t kMaxWriteSize = 100ULL * 1024 * 1024;
        if (content.size() > kMaxWriteSize) {
            ctx.write_output(std::format("error|content too large ({} bytes, max {})", content.size(), kMaxWriteSize));
            return 1;
        }

        if (exists) {
            if (!atomic_write_file(fs::path(validated), content)) {
                ctx.write_output("error|failed to write file");
                return 1;
            }
        } else {
            std::ofstream ofs(validated, std::ios::binary | std::ios::trunc);
            if (!ofs) { ctx.write_output("error|failed to create file"); return 1; }
            ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
            if (!ofs) { ctx.write_output("error|write failed"); return 1; }
        }

        ctx.write_output("status|ok");
        ctx.write_output(std::format("bytes_written|{}", content.size()));
        ctx.write_output(std::format("path|{}", validated));
        return 0;
    }

    // ── append: Append content to a file ────────────────────────────────

    int do_append(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        auto content = params.get("content");
        if (path.empty()) {
            ctx.write_output("error|missing required parameter: path");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_regular_file(validated, ec)) {
            ctx.write_output("error|path is not a regular file");
            return 1;
        }

        bool add_newline = (params.get("newline", "true") == "true");

        std::ofstream ofs(validated, std::ios::binary | std::ios::app);
        if (!ofs) {
            ctx.write_output("error|failed to open file for append");
            return 1;
        }

        size_t bytes = 0;

        // Check if file ends with newline
        if (add_newline) {
            auto file_size = fs::file_size(validated, ec);
            if (file_size > 0) {
                std::ifstream check(validated, std::ios::binary | std::ios::ate);
                check.seekg(-1, std::ios::end);
                char last = 0;
                check.get(last);
                if (last != '\n') {
                    ofs.put('\n');
                    ++bytes;
                }
            }
        }

        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        bytes += content.size();

        if (!ofs) {
            ctx.write_output("error|append failed");
            return 1;
        }

        auto total_size = fs::file_size(validated, ec);
        ctx.write_output("status|ok");
        ctx.write_output(std::format("bytes_appended|{}", bytes));
        ctx.write_output(std::format("total_size|{}", ec ? 0 : total_size));
        return 0;
    }

    // ── delete_lines: Delete a range of lines from a file ───────────────

    int do_delete_lines(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto path = params.get("path");
        auto start_str = params.get("start_line");
        auto end_str = params.get("end_line");
        if (path.empty() || start_str.empty() || end_str.empty()) {
            ctx.write_output("error|missing required parameters: path, start_line, end_line");
            return 1;
        }

        auto base_dir = params.get("base_dir");
        auto validated = validate_path(path, base_dir);
        if (validated.empty()) {
            ctx.write_output("error|path is not accessible or outside allowed base directory");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_regular_file(validated, ec)) {
            ctx.write_output("error|path is not a regular file");
            return 1;
        }

        auto file_size = fs::file_size(validated, ec);
        constexpr std::uintmax_t kMaxSize = 100ULL * 1024 * 1024;
        if (file_size > kMaxSize) {
            ctx.write_output(std::format("error|file too large ({} bytes, max {})", file_size, kMaxSize));
            return 1;
        }

        int start_line = 0, end_line = 0;
        try { start_line = std::stoi(std::string{start_str}); } catch (...) {}
        try { end_line = std::stoi(std::string{end_str}); } catch (...) {}
        if (start_line < 1 || end_line < start_line) {
            ctx.write_output("error|invalid line range (1-based, start <= end)");
            return 1;
        }

        // Read all lines
        std::ifstream f(validated);
        if (!f) { ctx.write_output("error|failed to open file"); return 1; }
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(f, line)) {
            lines.push_back(std::move(line));
        }
        f.close();

        int total_before = static_cast<int>(lines.size());
        if (start_line > total_before) {
            ctx.write_output("error|start_line beyond end of file");
            return 1;
        }

        // Clamp end_line
        if (end_line > total_before) end_line = total_before;

        int deleted = end_line - start_line + 1;
        lines.erase(lines.begin() + (start_line - 1), lines.begin() + end_line);

        // Rebuild content
        std::string content;
        for (size_t i = 0; i < lines.size(); ++i) {
            content += lines[i];
            if (i + 1 < lines.size()) content += '\n';
        }
        if (!lines.empty()) content += '\n'; // trailing newline

        if (!atomic_write_file(fs::path(validated), content)) {
            ctx.write_output("error|failed to write file");
            return 1;
        }

        ctx.write_output(std::format("lines_deleted|{}", deleted));
        ctx.write_output(std::format("total_lines_before|{}", total_before));
        ctx.write_output(std::format("total_lines_after|{}", static_cast<int>(lines.size())));
        return 0;
    }

    // ── find_by_hash: Search for a file by SHA256 hash ───────────────────
    //
    // A thin shell over the bounded walk in filesystem_find_by_hash.hpp (#5624). The ORDER here
    // is part of the safety property: the mount list is acquired and the raw root refused
    // BEFORE validate_path, whose exists/canonical would block on a dead hard mount.

    int do_find_by_hash(yuzu::CommandContext& ctx, yuzu::Params params) {
        namespace fbh = yuzu::filesystem::find_by_hash;

        auto directory = params.get("directory");
        auto target_hash = params.get("sha256");
        auto max_depth_str = params.get("max_depth", "3");

        if (directory.empty() || target_hash.empty()) {
            ctx.write_output("error|missing required parameters: directory, sha256");
            return 1;
        }

        auto mounts = find_by_hash_network_mounts(std::string{directory});
        if (fbh::root_lexically_under_mount(directory, mounts.mounts)) {
            fbh::WalkOutcome refused;
            refused.c.skipped_network_mount = 1;
            return emit_walk_outcome(ctx, refused, fbh::kCountLabel);
        }

        auto validated = validate_path(directory, {});
        if (validated.empty()) {
            ctx.write_output("error|directory is not accessible");
            return 1;
        }

        std::error_code ec;
        if (!fs::is_directory(validated, ec)) {
            ctx.write_output("error|path is not a directory");
            return 1;
        }

        int max_depth = 3;
        try { max_depth = std::stoi(std::string{max_depth_str}); }
        catch (...) { max_depth = 3; }
        if (max_depth < 1) max_depth = 1;
        if (max_depth > 10) max_depth = 10;

        // Normalize target hash to lowercase
        std::string target(target_hash);
        std::transform(target.begin(), target.end(), target.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        yuzu::filesystem::reserved::WalkCache reserved_walk; // #8731: one per walk
        fbh::WalkEnv env;
        env.is_refused = [&reserved_walk](const fs::path& p) { return path_is_reserved(p, &reserved_walk); }; // WP06 F55, #8731
        env.cancelled = [] {
            return yuzu::agent::subprocess_cancel_requested();
        };
#ifdef _WIN32
        env.hash_entry = fbh::hash_entry_win;
        env.can_enter = can_enter_win;
        // The refusal was decided on the RAW root above; a canonical, real-cased path would not
        // string-match it, so the walk core is handed no mount list here.
#else
        env.hash_entry = fbh::hash_entry_posix;
        env.can_enter = fbh::can_enter_posix;
        // the core re-checks the canonical root and every entry against this list
        env.set_mounts(std::move(mounts));
#endif

        const auto outcome =
            fbh::walk_find_by_hash(validated, target, max_depth, fbh::WalkLimits{}, env,
                                   [&](const std::string& row) { ctx.write_output(row); });

        return emit_walk_outcome(ctx, outcome, fbh::kCountLabel);
    }
};

#ifndef _WIN32
// Read-only diagnostic for the #8731 walk-cost tests (which: 0 resolves, 1 scans, 2 cached decisions,
// 3 full decisions made inside a walk). Not part of the plugin ABI; nothing in the agent calls it.
extern "C" __attribute__((visibility("default"))) unsigned long long yuzu_filesystem_reserved_totals(int which) noexcept {
    auto& t = yuzu::filesystem::reserved::totals();
    switch (which) {
    case 0: return t.resolves.load();
    case 1: return t.scans.load();
    case 2: return t.cached.load();
    case 3: return t.full.load();
    default: return 0;
    }
}
#endif

YUZU_PLUGIN_EXPORT(FilesystemPlugin)
