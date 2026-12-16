#pragma once

/// @file filesystem_reserved_walk_cache.hpp
/// #8731: what one `search_dir` / `find_by_hash` walk may REUSE across its reserved-path decisions,
/// and what it must re-check on every one. POSIX only: on Windows `lookup` and `link_index` answer
/// "not usable" and the plugin runs the full per-entry decision (the pre-#8731 behaviour).
///
/// The reserved-path decision (filesystem_plugin.cpp `path_is_reserved_unguarded`) re-resolves
/// every reserved path at each call, so a symlink planted at a reserved name, or a reserved file
/// created, after the walk began is still seen. That is a security property and it stays. What this
/// header removes is the REPEATED WORK when nothing has changed:
///
///  - `lookup` keeps the resolved reserved set and the (dev, ino) of each reserved object, and
///    re-validates it per call with one FINGERPRINT per configured reserved path: the object the
///    path names now (lstat follows every ancestor link, so a redirected ancestor changes it), a
///    symlink's target text, or, for an absent path, the deepest existing ancestor's fingerprint.
///    Any difference, and any fingerprint that cannot be read, drops the entry and the caller
///    re-resolves in full.
///  - `link_index` is the hard-link scan's result (the (dev, ino) of every regular file under the
///    reserved directories) built once and reused while every directory it listed keeps its
///    (dev, ino, mtime, ctime). A directory changed within `kRacyWindow` before the scan started,
///    or at any time after, is never trusted (the timestamp could not yet tell a later change from
///    none), so the index is rebuilt.
///
/// FAIL CLOSED: every doubt (an unreadable fingerprint, a stat error other than "no such file", an
/// over-cap scan) answers "not usable", and the caller falls back to the full decision, which
/// refuses on the same inputs. Nothing here decides a refusal on its own except an over-cap or
/// unreadable scan, which refuses exactly as the inline scan does. Confinement stays best effort
/// against a writer who controls a parent directory.

#include "filesystem_reserved_paths.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <system_error>
#endif

namespace yuzu::filesystem::reserved {

struct ObjId {
    std::uint64_t dev = 0;
    std::uint64_t ino = 0;
    friend bool operator==(const ObjId&, const ObjId&) = default;
    friend bool operator<(const ObjId& a, const ObjId& b) {
        return a.dev != b.dev ? a.dev < b.dev : a.ino < b.ino;
    }
};

/// How a stat of one path ended. `Error` is anything but "no such file" (EACCES, ELOOP, EIO, ...).
enum class StatKind { Present, Absent, Error };

struct StatResult {
    StatKind kind = StatKind::Error;
    ObjId id{};
};

/// THE cap: the inline scan in filesystem_plugin.cpp uses this constant too.
inline constexpr std::size_t kMaxLinkScanEntries = 20000;
/// A directory changed this recently at scan time cannot be trusted by its timestamps.
inline constexpr std::chrono::seconds kRacyWindow{2};
/// An index older than this is rebuilt whatever its directories' timestamps say.
inline constexpr std::chrono::seconds kIndexMaxAge{5};

/// The reserved set resolved once, plus the identity of each reserved object.
struct ResolvedReserved {
    bool refused = false; ///< the resolver could not resolve the set: every decision refuses
    Set resolved;         ///< the original entries plus every distinct resolved spelling
    std::vector<std::optional<ObjId>> file_ids; ///< parallel to resolved.files (nullopt: absent)
    std::vector<std::optional<ObjId>> dir_ids;  ///< parallel to resolved.dirs (nullopt: absent)
};

/// The result of the hard-link scan: refuse, or the set of regular-file identities.
struct LinkIndex {
    bool refuse = false;    ///< an unreadable entry, any error but "no such file", or over the cap
    std::vector<ObjId> ids; ///< sorted
    [[nodiscard]] bool contains(const ObjId& id) const {
        return std::binary_search(ids.begin(), ids.end(), id);
    }
};

#ifdef _WIN32

class WalkCache {
public:
    template <class Resolver> const ResolvedReserved* lookup(const Set&, Resolver&&) {
        return nullptr;
    }
    template <class Lister> const LinkIndex* link_index(const ResolvedReserved&, Lister&&) {
        return nullptr;
    }
    [[nodiscard]] std::size_t resolves() const noexcept { return 0; }
    [[nodiscard]] std::size_t scans() const noexcept { return 0; }
};

#else

[[nodiscard]] inline StatResult stat_id(const std::filesystem::path& p) {
    struct stat st{};
    if (::stat(p.c_str(), &st) == 0)
        return {StatKind::Present,
                {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)}};
    return {(errno == ENOENT || errno == ENOTDIR) ? StatKind::Absent : StatKind::Error, {}};
}

/// What every ancestor of `p` is, from its parent up to the root: a plain directory by identity, a
/// symlink by its target text and the identity it reaches. An ancestor renamed away and replaced by
/// a link changes this, though the leaf's own identity does not (#8731 review). nullopt = an
/// ancestor cannot be read, or is a dangling link, or the chain is deeper than the cap: not
/// cacheable.
[[nodiscard]] inline std::optional<std::string> ancestor_chain(const std::filesystem::path& p) {
    std::string out;
    std::filesystem::path cur = p;
    for (int i = 0; i <= 64; ++i) {
        const auto parent = cur.parent_path();
        if (parent.empty() || parent == cur)
            return out;
        struct stat st{};
        if (::lstat(parent.c_str(), &st) != 0)
            return std::nullopt;
        if (S_ISLNK(st.st_mode)) {
            std::error_code ec;
            const auto target = std::filesystem::read_symlink(parent, ec);
            if (ec)
                return std::nullopt;
            const StatResult followed = stat_id(parent);
            if (followed.kind != StatKind::Present)
                return std::nullopt;
            out += "|L:" + target.string() + ":" + std::to_string(followed.id.dev) + "/" +
                   std::to_string(followed.id.ino);
        } else {
            out += "|O:" + std::to_string(st.st_dev) + "/" + std::to_string(st.st_ino);
        }
        cur = parent;
    }
    return std::nullopt;
}

/// "" = cannot be fingerprinted (the caller must not cache). Bounded: a path deeper than the cap
/// yields "". The print covers the deepest existing object AND every ancestor above it.
///
/// `canon_out`, when given, receives the canonical spelling the print observed for the WHOLE path
/// (the canonical form of the deepest existing object plus the components below it) whenever a link
/// is on the path; it is left empty otherwise. `lookup` checks the resolver's answer against it.
/// `id_out`, when given, receives the identity the print observed for `p` itself (the followed
/// object for a link) when `p` exists; it is left empty when `p` is absent. `tail` is internal (the
/// components already walked up from `p`); callers omit it.
[[nodiscard]] inline std::string fingerprint(const std::filesystem::path& p, int up = 0,
                                             std::string* canon_out = nullptr,
                                             const std::filesystem::path& tail = {},
                                             std::optional<ObjId>* id_out = nullptr) {
    if (up > 64)
        return {};
    struct stat st{};
    if (::lstat(p.c_str(), &st) == 0) {
        std::string out = "A" + std::to_string(up) + ":";
        if (S_ISLNK(st.st_mode)) {
            std::error_code ec;
            const auto target = std::filesystem::read_symlink(p, ec);
            if (ec)
                return {};
            const StatResult followed = stat_id(p);
            if (followed.kind == StatKind::Error)
                return {};
            // A dangling chain cannot be fingerprinted hop by hop here, and an intermediate link
            // retargeted to another absent name would leave this text unchanged: not cacheable.
            if (followed.kind != StatKind::Present)
                return {};
            out += "L:" + target.string() + ":" + std::to_string(followed.id.dev) + "/" +
                   std::to_string(followed.id.ino);
            if (id_out && up == 0)
                *id_out = followed.id;
        } else {
            out += "O:" + std::to_string(st.st_dev) + "/" + std::to_string(st.st_ino);
            if (id_out && up == 0)
                *id_out = ObjId{static_cast<std::uint64_t>(st.st_dev),
                                static_cast<std::uint64_t>(st.st_ino)};
        }
        const auto chain = ancestor_chain(p);
        if (!chain)
            return {};
        out += *chain;

        // A link anywhere on the path (the leaf or an ancestor): the directories its TARGET lives
        // under can be swapped too, with the followed identity unchanged. Fingerprint where the
        // path really resolves and every ancestor of that.
        if (out.find("L:") != std::string::npos) {
            std::error_code ec;
            const auto canon = std::filesystem::canonical(p, ec);
            if (ec)
                return {};
            const auto cchain = ancestor_chain(canon);
            if (!cchain)
                return {};
            out += "|C:" + canon.string() + *cchain;
            if (canon_out)
                *canon_out = (tail.empty() ? canon : (canon / tail).lexically_normal()).string();
        }
        return out;
    }
    if (errno != ENOENT && errno != ENOTDIR)
        return {};
    const auto parent = p.parent_path();
    if (parent.empty() || parent == p)
        return {};
    return fingerprint(parent, up + 1, canon_out, tail.empty() ? p.filename() : p.filename() / tail,
                       nullptr);
}

/// One directory the scan listed, with what its timestamps said.
struct DirStamp {
    std::string path;
    ObjId id{};
    std::int64_t mtime_ns = 0;
    std::int64_t ctime_ns = 0;
};

[[nodiscard]] inline std::optional<DirStamp> dir_stamp(const std::filesystem::path& p) {
    struct stat st{};
    if (::lstat(p.c_str(), &st) != 0)
        return std::nullopt;
    DirStamp d;
    d.path = p.string();
    d.id = {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)};
#if defined(__APPLE__)
    d.mtime_ns =
        static_cast<std::int64_t>(st.st_mtimespec.tv_sec) * 1000000000 + st.st_mtimespec.tv_nsec;
    d.ctime_ns =
        static_cast<std::int64_t>(st.st_ctimespec.tv_sec) * 1000000000 + st.st_ctimespec.tv_nsec;
#else
    d.mtime_ns = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
    d.ctime_ns = static_cast<std::int64_t>(st.st_ctim.tv_sec) * 1000000000 + st.st_ctim.tv_nsec;
#endif
    return d;
}

/// The lister the per-walk hard-link index is built with (the plugin passes this one; a test drives
/// it directly). It mirrors the inline scan in `path_is_reserved_unguarded`: no
/// skip_permission_denied, and every error other than "no such file" refuses (returns false). It
/// records a stamp for every directory it lists, and clears `cacheable` for anything whose
/// staleness no stamp can show.
[[nodiscard]] inline bool list_reserved_dir(const std::filesystem::path& dir,
                                            std::vector<ObjId>& ids, std::vector<DirStamp>& stamps,
                                            std::size_t& entries, bool& cacheable) {
    namespace fs = std::filesystem;
    const auto absent = [](const std::error_code& e) {
        return e == std::errc::no_such_file_or_directory || e == std::errc::not_a_directory;
    };
    if (auto st = dir_stamp(dir))
        stamps.push_back(std::move(*st));
    else
        return false;
    std::error_code e4;
    fs::recursive_directory_iterator it{dir, fs::directory_options::none, e4};
    if (e4)
        return false;
    const fs::recursive_directory_iterator end{};
    while (it != end) {
        if (++entries > kMaxLinkScanEntries)
            return false;
        std::error_code e5;
        if (it->is_symlink(
                e5)) // its target can move with no listed directory changing: never cache
            cacheable = false;
        e5.clear();
        if (it->is_directory(e5) && !it->is_symlink(e5)) {
            if (auto st = dir_stamp(it->path())) {
                stamps.push_back(std::move(*st));
            } else {
                // Gone between the listing and the stamp: the inline scan skips an absent entry, so
                // does this (never cached: the tree changed under the scan). Any other error
                // refuses.
                struct stat gone{};
                if (::lstat(it->path().c_str(), &gone) == 0 ||
                    (errno != ENOENT && errno != ENOTDIR))
                    return false;
                cacheable = false;
            }
        }
        e5.clear();
        const bool reg = it->is_regular_file(e5);
        if (e5 && !absent(e5))
            return false;
        if (reg && !e5) {
            const auto r = stat_id(it->path());
            if (r.kind == StatKind::Error)
                return false;
            if (r.kind == StatKind::Present)
                ids.push_back(r.id);
        }
        it.increment(e4);
        if (e4)
            return false;
    }
    return true;
}

/// Process-wide totals, folded in when a WalkCache dies, plus the decisions the plugin answered
/// from a cache or by the full path. Read-only diagnostics: a test reads them to prove a walk did
/// not fall back to per-entry work (#8731 AC3). They gate nothing.
struct Totals {
    std::atomic<std::uint64_t> resolves{0};
    std::atomic<std::uint64_t> scans{0};
    std::atomic<std::uint64_t> cached{0};
    std::atomic<std::uint64_t> full{0};
};
[[nodiscard]] inline Totals& totals() noexcept {
    static Totals t;
    return t;
}

class WalkCache {
public:
    WalkCache(const WalkCache&) = delete;
    WalkCache& operator=(const WalkCache&) = delete;
    ~WalkCache() {
        totals().resolves += resolves_;
        totals().scans += scans_;
    }
    /// `racy_window` is a parameter so a test can use a short one; production uses kRacyWindow.
    explicit WalkCache(std::chrono::nanoseconds racy_window = kRacyWindow,
                       std::chrono::nanoseconds max_age = kIndexMaxAge)
        : racy_(racy_window), max_age_(max_age) {}

    /// `original` is the configured reserved set (not yet resolved). `resolve` takes a copy of its
    /// entries, appends each one's resolved spelling and returns false when any cannot be resolved
    /// (the decision then refuses). Returns nullptr when the entry cannot be cached or trusted: the
    /// caller runs the full decision. Otherwise the returned entry is valid for this one call.
    template <class Resolver>
    const ResolvedReserved* lookup(const Set& original, Resolver&& resolve) {
        std::vector<std::string> prints;
        prints.reserve(original.files.size() + original.dirs.size());
        // What each print saw as the path's canonical spelling (empty: no link on the path).
        std::vector<std::string> file_canon;
        std::vector<std::string> dir_canon;
        std::vector<std::optional<ObjId>> file_obs;
        std::vector<std::optional<ObjId>> dir_obs;
        for (const auto* list : {&original.files, &original.dirs}) {
            auto& canons = (list == &original.files) ? file_canon : dir_canon;
            auto& obs = (list == &original.files) ? file_obs : dir_obs;
            for (const auto& s : *list) {
                std::string canon;
                std::optional<ObjId> observed;
                std::string fp = fingerprint(std::filesystem::path{s}, 0, &canon, {}, &observed);
                if (fp.empty()) {
                    entry_.reset();
                    return nullptr;
                }
                prints.push_back(std::move(fp));
                canons.push_back(std::move(canon));
                obs.push_back(observed);
            }
        }
        if (entry_ && entry_->original.files == original.files &&
            entry_->original.dirs == original.dirs && entry_->prints == prints)
            return &entry_->value;
        entry_.reset();
        index_.reset();
        Entry e;
        e.original = original;
        e.prints = std::move(prints);
        e.value.resolved = original;
        ++resolves_;
        if (!resolve(e.value.resolved.files) || !resolve(e.value.resolved.dirs)) {
            // A refusal is never cached: the next decision resolves again (a transient error must
            // not refuse the rest of the walk), and this one refuses.
            refused_ = ResolvedReserved{};
            refused_.refused = true;
            return &refused_;
        } else {
            // The print was taken BEFORE the resolver ran. A link retargeted and restored around
            // the resolve leaves the next print equal to this one while `resolved` holds the other
            // target, so the print alone cannot vouch for it: every spelling the print saw must be
            // what the resolver produced, or this answer is not cached (the full decision runs).
            const auto agrees = [](const std::vector<std::string>& canons,
                                   const std::vector<std::string>& resolved) {
                for (const auto& c : canons)
                    if (!c.empty() &&
                        std::find(resolved.begin(), resolved.end(), c) == resolved.end())
                        return false;
                return true;
            };
            if (!agrees(file_canon, e.value.resolved.files) ||
                !agrees(dir_canon, e.value.resolved.dirs))
                return nullptr;
            // The identities are stat'ed AFTER the print too: an object swapped and restored around
            // that stat leaves the next print equal to the stored one with the wrong identity
            // cached. Each original spelling, and each canonical spelling the print saw, must stat
            // to the identity the print observed (absent where it saw nothing), or this answer is
            // not cached.
            const auto stat_all = [](const std::vector<std::string>& resolved,
                                     const std::vector<std::string>& originals,
                                     const std::vector<std::string>& canons,
                                     const std::vector<std::optional<ObjId>>& obs,
                                     std::vector<std::optional<ObjId>>& out) {
                for (const auto& f : resolved) {
                    const StatResult r = stat_id(std::filesystem::path{f});
                    if (r.kind == StatKind::Error)
                        return false; // a reserved object that cannot be stat'ed: the full
                                      // decision's rules
                    std::optional<ObjId> got =
                        r.kind == StatKind::Present ? std::optional<ObjId>{r.id} : std::nullopt;
                    for (std::size_t i = 0; i < originals.size() && i < obs.size(); ++i) {
                        if (f == originals[i] || (!canons[i].empty() && f == canons[i])) {
                            if (got != obs[i])
                                return false;
                        }
                    }
                    out.push_back(got);
                }
                return true;
            };
            if (!stat_all(e.value.resolved.files, original.files, file_canon, file_obs,
                          e.value.file_ids) ||
                !stat_all(e.value.resolved.dirs, original.dirs, dir_canon, dir_obs,
                          e.value.dir_ids))
                return nullptr;
        }
        entry_ = std::move(e);
        return &entry_->value;
    }

    /// The hard-link scan for `r`'s directories, reused while every directory it listed is
    /// unchanged. `list` is `bool(const std::filesystem::path& dir, std::vector<ObjId>& out,
    /// std::vector<DirStamp>& stamps, std::size_t& entries, bool& cacheable)` and returns false for
    /// "refuse" (any unreadable entry, any error but "no such file"); it clears `cacheable` when it
    /// meets a symlink (its target can change with no listed directory changing); `entries` counts
    /// EVERY entry it visited, files and directories alike, and the total over all directories
    /// above `kMaxLinkScanEntries` refuses.
    template <class Lister> const LinkIndex* link_index(const ResolvedReserved& r, Lister&& list) {
        if (index_ && index_valid()) {
            return &index_->value;
        }
        index_.reset();
        IndexEntry ie;
        const auto started = std::chrono::system_clock::now();
        const auto built_at =
            std::chrono::steady_clock::now(); // aged from the scan START, like the racy window
        std::size_t seen = 0;
        for (const auto& d : r.resolved.dirs) {
            const std::filesystem::path dp{d};
            std::error_code ec;
            const bool exists = std::filesystem::exists(dp, ec);
            if (ec) {
                ie.value.refuse = true;
                break;
            }
            if (!exists)
                continue;
            std::vector<ObjId> ids;
            std::vector<DirStamp> stamps;
            std::size_t entries = 0;
            bool cacheable = true;
            if (!list(dp, ids, stamps, entries, cacheable)) {
                ie.value.refuse = true;
                break;
            }
            if (!cacheable)
                ie.listed_symlink = true;
            seen += entries;
            if (seen > kMaxLinkScanEntries) {
                ie.value.refuse = true;
                break;
            }
            ie.value.ids.insert(ie.value.ids.end(), ids.begin(), ids.end());
            ie.stamps.insert(ie.stamps.end(), stamps.begin(), stamps.end());
        }
        std::sort(ie.value.ids.begin(), ie.value.ids.end());
        ++scans_;
        // A directory touched within the racy window of the scan start cannot be trusted later.
        const auto cutoff =
            std::chrono::duration_cast<std::chrono::nanoseconds>(started.time_since_epoch()) -
            racy_;
        ie.cacheable = !ie.value.refuse && !ie.listed_symlink;
        ie.built = built_at;
        for (const auto& s : ie.stamps)
            if (std::chrono::nanoseconds{s.mtime_ns} >= cutoff ||
                std::chrono::nanoseconds{s.ctime_ns} >= cutoff)
                ie.cacheable = false;
        index_ = std::move(ie);
        return &index_->value;
    }

    [[nodiscard]] std::size_t resolves() const noexcept { return resolves_; }
    [[nodiscard]] std::size_t scans() const noexcept { return scans_; }

private:
    struct Entry {
        Set original;
        std::vector<std::string> prints;
        ResolvedReserved value;
    };
    struct IndexEntry {
        LinkIndex value;
        std::vector<DirStamp> stamps;
        bool cacheable = false;
        bool listed_symlink = false;
        std::chrono::steady_clock::time_point built{};
    };

    [[nodiscard]] bool index_valid() const {
        if (!index_->cacheable)
            return false;
        // Directory timestamps are only as honest as the filesystem (NFS attribute caches, a clock
        // stepped backwards): bound how long any index is trusted, on the monotonic clock.
        if (std::chrono::steady_clock::now() - index_->built > max_age_)
            return false;
        for (const auto& s : index_->stamps) {
            const auto now = dir_stamp(std::filesystem::path{s.path});
            if (!now || !(now->id == s.id) || now->mtime_ns != s.mtime_ns ||
                now->ctime_ns != s.ctime_ns)
                return false;
        }
        return true;
    }

    std::chrono::nanoseconds racy_;
    std::chrono::nanoseconds max_age_;
    std::optional<Entry> entry_;
    ResolvedReserved refused_;
    std::optional<IndexEntry> index_;
    std::size_t resolves_ = 0;
    std::size_t scans_ = 0;
};

#endif

} // namespace yuzu::filesystem::reserved
