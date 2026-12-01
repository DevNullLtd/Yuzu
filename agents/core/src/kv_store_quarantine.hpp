#pragma once

/// @file kv_store_quarantine.hpp
/// Filesystem half of the KvStore recovery for a `kv_store.db` the agent must not open (Windows,
/// kv_store.cpp): move it aside UNREAD to `kv_store.db.planted-<epoch>[-n]`, sidecars with it, and
/// keep only the newest few aside files. The shared primitive
/// (agents/shared/sqlite_quarantine.hpp) owns the no-overwrite, sidecar and name-grammar contract;
/// this header only fixes the suffix and the bound, as command_dedup_quarantine.hpp does for the
/// dedup store.
///
/// Header-only, platform-neutral and with NO sqlite, windows.h or logging dependency, so the
/// branches are unit-tested without Windows (tests/unit/test_kv_store.cpp).
///
///  - It never reads the main file: its status, one move and, where the file has one name only, the
///    owner-only mode or read-only attribute change the shared primitive makes. The caller supplies
///    HOW files are moved and removed (`ops`): on Windows a rename and a delete that also work on a
///    file the account has no entry on (kv_store.cpp).
///  - `dest` nullopt means the caller must refuse the open; the notes say why. The file was then
///    NOT moved, except where the undo of a stopped move could not finish: the notes then name each
///    file still under an aside name. The file just moved is never pruned.
///  - The bound covers the new aside set and the ones whose names order below it. A name ordered
///    above it is neither counted nor removed (prune_old_quarantines, `ignore_newer`).
///  - Sidecars go with the main file or nothing moves: one that is not empty and cannot be moved
///    undoes the move (the primitive's rule for a rename claim, FsOps::claim).
///  - Crash semantics: the main file moves by ONE rename, so a crash leaves it under exactly one
///    name, the live one or the aside one. A crash after it moved and before a sidecar did leaves
///    that sidecar at its live name; `sidecar_left_by_a_move` finds a -wal or -journal that holds
///    data, or whose kind or size cannot be read, in a directory that holds an aside store
///    (`is_aside_main_name`), before the next open can remove it. It does not look for a -shm or
///    for an empty sidecar. Its result says whether the kind and size of `db` were read, and
///    `stopped_move_refusal` words the caller's refusal from it.

#include <sqlite_quarantine.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace yuzu::agent::kv_quarantine {

/// The aside name grammar: `<db filename>.planted-<epoch>[-<n>]` (the planted-file name already in
/// the primitive's grammar; never `.corrupt-`, which echo and command-dedup prune on their own).
inline constexpr std::string_view kRefusedSuffix = ".planted-";

/// Aside stores kept (the same bound as echo_db.cpp and command_dedup_quarantine.hpp): each can
/// hold a whole store, and a start that finds a foreign file every time would leave one per start.
inline constexpr std::size_t kKeepRefused = 3;

struct MovedAside {
    std::optional<std::filesystem::path> dest; ///< the aside main file; nullopt = refuse the open
    std::vector<std::filesystem::path> pruned; ///< old aside files removed to keep the newest few
    std::vector<std::string> notes;            ///< for the caller to log
};

/// A file or directory name in the platform's own characters.
using NativeName = std::basic_string_view<std::filesystem::path::value_type>;

/// True for exactly `<stem><digits>` or `<stem><digits>-<digits>`, with `stem` being
/// `<db filename>.planted-`: the name of an aside MAIN file, never of an aside sidecar. Decided
/// one native character at a time, so the name is never narrowed.
[[nodiscard]] inline bool is_aside_main_name(NativeName name, NativeName stem) {
    if (!name.starts_with(stem))
        return false;
    name.remove_prefix(stem.size());
    bool dashed = false;
    bool digit_last = false;
    for (const auto c : name) {
        if (c >= '0' && c <= '9') {
            digit_last = true;
        } else if (c == '-' && digit_last && !dashed) {
            dashed = true;
            digit_last = false;
        } else {
            return false;
        }
    }
    return digit_last;
}

/// How an entry's kind is read, without following a link. `ec` is what the read reported: it is
/// set when the read fails, and may also be set for a name that is not there, so it is only used
/// beside a kind that is `unexaminable`. A parameter so that a unit case can make the read fail.
using KindOf = std::filesystem::file_type (*)(const std::filesystem::path&, std::error_code&);

[[nodiscard]] inline std::filesystem::file_type kind_no_follow(const std::filesystem::path& p,
                                                               std::error_code& ec) {
    return std::filesystem::symlink_status(p, ec).type();
}

/// True for a kind that could not be read: `none` (the query failed) or `unknown`.
[[nodiscard]] constexpr bool unexaminable(std::filesystem::file_type kind) noexcept {
    return kind == std::filesystem::file_type::none || kind == std::filesystem::file_type::unknown;
}

/// What `sidecar_left_by_a_move` found.
struct LeftByAMove {
    std::filesystem::path sidecar; ///< the -wal or -journal at its live name
    bool db_unread = false;        ///< the kind or the size of `db` could not be read
    std::error_code db_error;      ///< set only with `db_unread`: what that read reported
};

/// A -wal or -journal that holds data at its live name beside no `db`, in a directory that already
/// has an aside store; else nullopt. An aside store here is a regular file, examined without
/// following a link, under an aside MAIN name (`is_aside_main_name`), or an entry under such a
/// name whose kind cannot be read; no other entry is one.
/// The main file moves first, so a stop between it and a sidecar
/// leaves that sidecar here, and the next open would lose it: the pass removes one that is not the
/// agent's own, and SQLite removes one beside a new, empty database. So this is asked BEFORE
/// anything can create `db`, and the caller refuses the open. An EMPTY `db` counts as none for the
/// -wal only: the first write of a new store puts its own -journal beside a still empty file. A
/// directory that cannot be listed reads as having an aside store. A sidecar whose kind or size
/// cannot be read counts as one that holds data, and a `db` whose kind or size cannot be read
/// counts as an empty one: the result then has `db_unread` set, and `db_error` is what that read
/// reported.
[[nodiscard]] inline std::optional<LeftByAMove>
sidecar_left_by_a_move(const std::filesystem::path& db, KindOf kind_of = kind_no_follow) {
    namespace fs = std::filesystem;
    LeftByAMove found;
    std::error_code ec;
    const auto db_kind = kind_of(db, ec);
    const bool absent = db_kind == fs::file_type::not_found;
    found.db_unread = unexaminable(db_kind);
    bool no_content = absent || found.db_unread;
    if (!no_content && db_kind == fs::file_type::regular) {
        const auto size = fs::file_size(db, ec);
        found.db_unread = static_cast<bool>(ec);
        no_content = found.db_unread || size == 0;
    }
    if (!no_content)
        return std::nullopt;
    if (found.db_unread)
        found.db_error = ec; // only then: a name with nothing at it can set `ec` as well
    for (const std::string_view suffix : {std::string_view{"-wal"}, std::string_view{"-journal"}}) {
        if (!absent && suffix == "-journal")
            continue;
        fs::path side = db;
        side += suffix;
        std::error_code sec;
        const auto side_kind = kind_of(side, sec);
        bool holds = unexaminable(side_kind);
        if (!holds && side_kind == fs::file_type::regular) {
            const auto size = fs::file_size(side, sec);
            holds = sec || size > 0;
        }
        if (holds) {
            found.sidecar = std::move(side);
            break;
        }
    }
    if (found.sidecar.empty())
        return std::nullopt;
    // Matched on native strings, so no directory entry's name is ever narrowed (a name the code
    // page cannot hold would throw).
    fs::path aside = db.filename();
    aside += kRefusedSuffix;
    std::error_code list_ec;
    const fs::path dir = db.has_parent_path() ? db.parent_path() : fs::path{"."};
    for (fs::directory_iterator it(dir, list_ec), end; !list_ec && it != end;
         it.increment(list_ec)) {
        if (!is_aside_main_name(it->path().filename().native(), aside.native()))
            continue;
        std::error_code kind_ec;
        const auto kind = kind_of(it->path(), kind_ec);
        if (kind == fs::file_type::regular || unexaminable(kind))
            return found;
    }
    if (list_ec)
        return found;
    return std::nullopt;
}

/// The refusal for what `sidecar_left_by_a_move` found. `db_shown` and `sidecar_shown` are `db`
/// and the found sidecar as UTF-8 text, made by the caller (on Windows from the wide form, never
/// by path::string()). Where `db` was not read the text says only that, with the error's number
/// and not its message text, which need not be UTF-8.
[[nodiscard]] inline std::string stopped_move_refusal(const LeftByAMove& found,
                                                      std::string_view db_shown,
                                                      std::string_view sidecar_shown) {
    if (found.db_unread) {
        const std::string error = found.db_error ? std::format("error {}", found.db_error.value())
                                                 : std::string{"no error number"};
        return std::format("kv_store.db at {} was not opened: its kind or size could not be read "
                           "({}). Nothing was changed. Do not move, rename or delete any file in "
                           "the data directory: fix what stops that read, then restart the agent",
                           db_shown, error);
    }
    return std::format("{} holds data, but kv_store.db is missing or empty and the directory "
                       "holds an aside store: a move aside may have stopped part way, and "
                       "this file may hold a store's latest changes. Nothing was changed: "
                       "move this file out of the data directory and keep it, then restart "
                       "the agent",
                       sidecar_shown);
}

/// Move `db` (and its non-empty sidecars) aside and prune the old aside sets.
[[nodiscard]] inline MovedAside
move_refused_store_aside(const std::filesystem::path& db, std::int64_t epoch_seconds,
                         const yuzu::shared::sqlite_quarantine::FsOps& ops) {
    namespace sq = yuzu::shared::sqlite_quarantine;
    MovedAside out;
    auto moved = sq::quarantine_corrupt_db(db, epoch_seconds, ops, std::nullopt, kRefusedSuffix);
    out.dest = std::move(moved.dest);
    out.notes = std::move(moved.notes);
    if (!out.dest)
        return out;
    auto pruned = sq::prune_old_quarantines(db, *out.dest, kKeepRefused, kRefusedSuffix,
                                            ops.remove, /*ignore_newer=*/true);
    out.pruned = std::move(pruned.removed);
    out.notes.insert(out.notes.end(), std::make_move_iterator(pruned.notes.begin()),
                     std::make_move_iterator(pruned.notes.end()));
    return out;
}

} // namespace yuzu::agent::kv_quarantine
