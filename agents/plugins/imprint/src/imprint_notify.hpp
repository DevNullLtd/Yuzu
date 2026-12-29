#pragma once

/**
 * imprint_notify.hpp -- the pure rules of Imprint's change notifications: the stored position, the
 * directory a journal record asks to be listed again, and how far the position may move. No OS call,
 * no store, no clock: the reads are agent core's, the shell is imprint_fs_win.cpp and the drain is
 * imprint_baseline.cpp.
 *
 * A record is a lead, never a fact about a file: every directory it names is listed again through the
 * one walker.
 */

#include <yuzu/agent/win_ntfs_enum.hpp> // FileNameEntry, FileNames, NtfsFileId

#include <ntfs_usn_parsers.hpp> // agents/shared
#include <wtf8.hpp>             // agents/shared

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::imprint {

/// The source byte of a stored position: which reader wrote the rest of it.
inline constexpr char kNotifySourceNtfsJournal = 1;
inline constexpr std::size_t kNotifyPositionBytes = 1 + 8 + 8;
/// Consecutive drain steps on one volume that end unanswered or stalled before that is a gap.
inline constexpr int kNotifyStuckSteps = 4;
inline constexpr std::uint32_t kNotifyDirectoryAttribute = 0x10; // FILE_ATTRIBUTE_DIRECTORY

/// How far a volume's change journal has been read.
struct NotifyPosition {
    std::uint64_t journal_id = 0;
    std::uint64_t next_usn = 0;
    friend bool operator==(const NotifyPosition&, const NotifyPosition&) = default;
};

/// Byte 0 the source, then the journal id and the next USN, little-endian.
[[nodiscard]] inline std::string encode_notify_position(const NotifyPosition& at) {
    std::string blob(kNotifyPositionBytes, '\0');
    blob[0] = kNotifySourceNtfsJournal;
    for (std::size_t i = 0; i < 8; ++i) {
        blob[1 + i] = static_cast<char>((at.journal_id >> (8 * i)) & 0xFF);
        blob[9 + i] = static_cast<char>((at.next_usn >> (8 * i)) & 0xFF);
    }
    return blob;
}

/// nullopt for another source or another length: the position is lost, which is a gap.
[[nodiscard]] inline std::optional<NotifyPosition> decode_notify_position(std::string_view blob) {
    if (blob.size() != kNotifyPositionBytes || blob[0] != kNotifySourceNtfsJournal)
        return std::nullopt;
    using yuzu::shared::binary_header::load;
    return NotifyPosition{*load<std::uint64_t>(blob, 1, std::endian::little),
                          *load<std::uint64_t>(blob, 9, std::endian::little)};
}

/// A directory to list again, below the volume root with '/' separators ("" is the root). A subtree
/// scope lists everything under it.
struct NotifyScope {
    std::string dir;
    bool subtree = false;
    friend bool operator==(const NotifyScope&, const NotifyScope&) = default;
};

/// A directory as the names read spells it ("\a\b", the root "\") as a scope spells it ("a/b", "").
[[nodiscard]] inline std::string notify_dir_of(std::u16string_view path) {
    std::string dir = yuzu::shared::wtf8::wtf8_from_utf16(path);
    std::replace(dir.begin(), dir.end(), '\\', '/');
    if (dir.starts_with('/'))
        dir.erase(0, 1);
    return dir;
}

/// The record's own path below the volume root: the one the exclusion rules read.
[[nodiscard]] inline std::string notify_path_of(std::string_view parent, std::u16string_view name) {
    std::string path{parent};
    if (!path.empty())
        path += '/';
    return path + yuzu::shared::wtf8::wtf8_from_utf16(name);
}

/// What a record in `parent` asks to be listed again. A directory created or renamed into place is
/// listed with everything under it, because the files it brings have no record of their own; every
/// other record is served by listing its parent.
[[nodiscard]] inline NotifyScope notify_scope_of(const yuzu::shared::ntfs::UsnJournalRecord& r,
                                                 std::string_view parent) {
    namespace ntfs = yuzu::shared::ntfs;
    const bool arrived = (r.reason & (ntfs::kUsnReasonFileCreate | ntfs::kUsnReasonRenameNewName)) != 0;
    if ((r.attributes & kNotifyDirectoryAttribute) != 0 && arrived &&
        (r.reason & ntfs::kUsnReasonFileDelete) == 0)
        return {notify_path_of(parent, r.name), true};
    return {std::string{parent}, false};
}

// ---- the parent directory of a record ----------------------------------------------------------

/// What the names read said of a record's parent directory.
enum class ParentAnswer { resolved, unresolved, not_attempted };

struct NotifyParent {
    ParentAnswer answer = ParentAnswer::not_attempted;
    std::string dir; ///< set only when resolved
};

/// The one rule for one entry of a names answer. `index` is the entry's place in its batch,
/// `processed` the batch's count of attempted ids and `call_error` the whole call's code. No per-id
/// code is read by its value: none is reserved to one cause.
[[nodiscard]] inline NotifyParent notify_parent(const yuzu::agent::win::FileNameEntry& entry, std::size_t index,
                                                std::uint32_t processed, std::uint32_t call_error) {
    if (call_error != 0)
        return {ParentAnswer::unresolved, {}};
    if (index >= processed)
        return {ParentAnswer::not_attempted, {}};
    if (entry.win_error == 0 && entry.paths.size() == 1 && !entry.truncated)
        return {ParentAnswer::resolved, notify_dir_of(entry.paths.front())};
    return {ParentAnswer::unresolved, {}};
}

/// A file id as a key: the low half, then the high half.
using NotifyId = std::pair<std::uint64_t, std::uint64_t>;

/// The names answers of one drain, joined by parent id.
struct NotifyNames {
    std::map<NotifyId, NotifyParent> parents;
    std::optional<std::uint64_t> volume_serial; ///< of the first answer that read a volume

    /// Records the answer to a batch of ids (`asked`, in the order they were passed). False when it was
    /// read from another volume than the first answer: the drain is a gap.
    [[nodiscard]] bool add(const std::vector<yuzu::agent::win::NtfsFileId>& asked,
                           const yuzu::agent::win::FileNames& answer) {
        if (answer.win_error == 0) {
            if (volume_serial && *volume_serial != answer.volume_serial)
                return false;
            volume_serial = answer.volume_serial;
        }
        for (std::size_t i = 0; i < asked.size() && i < answer.entries.size(); ++i)
            parents[{asked[i].lo, asked[i].hi}] =
                notify_parent(answer.entries[i], i, answer.processed, answer.win_error);
        return true;
    }
};

// ---- what a batch asks for ---------------------------------------------------------------------

struct NotifyDisposal {
    std::vector<NotifyScope> scopes; ///< one per directory
    std::uint64_t advance_to = 0;    ///< the position may move to here and no further
    bool stalled = false;            ///< the first record is undisposed: nothing is listed or moves
};

/// A batch of journal records against what is known of their parents. A record is DISPOSED when it
/// changes nothing (an extended attribute write alone), when its parent is resolved, or when its
/// parent is unresolved and a LATER record of the same batch is that parent's own disposed delete
/// record, whose directory is then listed instead. advance_to is the USN of the first undisposed
/// record, else next_usn, and only records before it are listed. `excluded(path)` says whether a
/// path below the volume root is Imprint's own store or an operator's exclusion: such a record is
/// listed nowhere.
///
/// ponytail: the cover window is one batch. A directory deleted with more child records than one
/// journal read holds before its own delete record is a gap and a reconcile, never a silent loss;
/// hold undisposed parents across batches if that shows up in practice.
template <typename Excluded>
[[nodiscard]] NotifyDisposal dispose_notify(const std::vector<yuzu::shared::ntfs::UsnJournalRecord>& records,
                                            std::uint64_t next_usn,
                                            const std::map<NotifyId, NotifyParent>& parents,
                                            Excluded excluded) {
    namespace ntfs = yuzu::shared::ntfs;
    const auto parent_of = [&](const ntfs::UsnJournalRecord& r) -> const NotifyParent* {
        const auto it = parents.find({r.parent_lo, r.parent_hi});
        return it == parents.end() ? nullptr : &it->second;
    };
    // Backwards, so a parent's later delete record is known when its children are judged.
    std::vector<bool> disposed(records.size());
    std::set<NotifyId> deleted;
    for (std::size_t i = records.size(); i-- > 0;) {
        const ntfs::UsnJournalRecord& r = records[i];
        bool done = ntfs::usn_reason_is_ea_only(r.reason);
        if (!done)
            if (const NotifyParent* p = parent_of(r))
                done = p->answer == ParentAnswer::resolved ||
                       (p->answer == ParentAnswer::unresolved && deleted.contains({r.parent_lo, r.parent_hi}));
        disposed[i] = done;
        if (done && (r.reason & ntfs::kUsnReasonFileDelete) != 0)
            deleted.insert({r.frn_lo, r.frn_hi});
    }
    NotifyDisposal out;
    out.advance_to = next_usn;
    out.stalled = !records.empty() && !disposed[0];
    std::map<std::string, bool> dirs;
    for (std::size_t i = 0; i < records.size(); ++i) {
        const ntfs::UsnJournalRecord& r = records[i];
        if (!disposed[i]) {
            out.advance_to = r.usn;
            break;
        }
        if (ntfs::usn_reason_is_ea_only(r.reason))
            continue;
        const NotifyParent* p = parent_of(r);
        if (p->answer != ParentAnswer::resolved) // covered: the parent's delete record serves it
            continue;
        if (excluded(notify_path_of(p->dir, r.name)))
            continue;
        const NotifyScope scope = notify_scope_of(r, p->dir);
        dirs[scope.dir] |= scope.subtree;
    }
    for (const auto& [dir, subtree] : dirs)
        out.scopes.push_back({dir, subtree});
    return out;
}

} // namespace yuzu::imprint
