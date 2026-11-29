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
///  - It never reads the main file: status, one move, nothing else. The caller supplies HOW files
///    are moved and removed (`ops`): on Windows a rename and a delete that also work on a file the
///    account has no entry on (kv_store.cpp).
///  - `dest` nullopt means the file was NOT moved and the caller must refuse the open; the notes say
///    why. The file just moved is never pruned.
///  - Crash semantics: the main file moves by ONE rename, so a crash leaves it under exactly one
///    name, the live one or the aside one. A crash after it moved and before its sidecars did
///    leaves sidecars at the live names (kv_store.cpp states what the next open does with them).

#include <sqlite_quarantine.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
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
    std::optional<std::filesystem::path> dest; ///< the aside main file; nullopt = not moved
    std::vector<std::filesystem::path> pruned; ///< old aside files removed to keep the newest few
    std::vector<std::string> notes;            ///< for the caller to log
};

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
    auto pruned =
        sq::prune_old_quarantines(db, *out.dest, kKeepRefused, kRefusedSuffix, ops.remove);
    out.pruned = std::move(pruned.removed);
    out.notes.insert(out.notes.end(), std::make_move_iterator(pruned.notes.begin()),
                     std::make_move_iterator(pruned.notes.end()));
    return out;
}

} // namespace yuzu::agent::kv_quarantine
