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
#include <functional>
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
/// record, else next_usn. What is listed is what the records before it ask for; a covered one asks
/// for its covering delete's directory, even where that delete lies past advance_to, so the
/// position never passes a record ahead of its removal. `excluded(path)` says whether a path below
/// the volume root is Imprint's own store or an operator's exclusion: such a record is listed
/// nowhere.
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
    std::vector<std::size_t> cover(records.size()); // of a covered record: the later delete record that serves it
    std::map<NotifyId, std::size_t> deleted;        // the disposed delete record of each id, later in the batch
    for (std::size_t i = records.size(); i-- > 0;) {
        const ntfs::UsnJournalRecord& r = records[i];
        bool done = ntfs::usn_reason_is_ea_only(r.reason);
        if (!done)
            if (const NotifyParent* p = parent_of(r)) {
                done = p->answer == ParentAnswer::resolved;
                if (p->answer == ParentAnswer::unresolved)
                    if (const auto by = deleted.find({r.parent_lo, r.parent_hi}); by != deleted.end()) {
                        cover[i] = by->second;
                        done = true;
                    }
            }
        disposed[i] = done;
        if (done && (r.reason & ntfs::kUsnReasonFileDelete) != 0)
            deleted[{r.frn_lo, r.frn_hi}] = i;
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
        std::size_t served = i; // up the chain of deletes to a record whose parent has a name
        while (parent_of(records[served])->answer != ParentAnswer::resolved)
            served = cover[served];
        const NotifyParent* p = parent_of(records[served]);
        if (excluded(notify_path_of(p->dir, records[served].name)))
            continue;
        const NotifyScope scope = notify_scope_of(records[served], p->dir);
        dirs[scope.dir] |= scope.subtree;
    }
    for (const auto& [dir, subtree] : dirs) {
        // A directory under one listed with its subtree is listed by that one: never twice in a batch.
        bool under = false;
        for (std::string_view up = dir; !under && !up.empty();) {
            const std::size_t cut = up.rfind('/');
            up = up.substr(0, cut == std::string_view::npos ? 0 : cut);
            const auto above = dirs.find(std::string{up});
            under = above != dirs.end() && above->second;
        }
        if (!under)
            out.scopes.push_back({dir, subtree});
    }
    return out;
}

// ---- the reads ---------------------------------------------------------------------------------

/// What a capture of a volume's journal answered.
struct NotifyCapture {
    enum class Kind { captured, unavailable, unanswered };
    Kind kind = Kind::unavailable;
    std::string position;   ///< encode_notify_position; set only when captured
    std::string_view cause; ///< a closed token; set only when unavailable
};

/// What a read of the journal since a stored position answered. A read never answers "no journal": a
/// journal that cannot be read from the stored position is a gap.
struct NotifyBatch {
    enum class Kind { changes, gap, unanswered, stalled };
    Kind kind = Kind::unanswered;
    std::vector<NotifyScope> scopes;
    std::string next_position; ///< where the position may move to once the scopes are listed
    bool more = false;         ///< the journal held records past this batch
    std::string_view cause;    ///< a closed token; set only when a gap
};

/// Whether a path below the volume root is one Imprint never lists.
using NotifyExcluded = std::function<bool(std::string_view)>;

/// The closed causes that are not a journal answer.
inline constexpr std::string_view kNotifyCauseVolume = "unsupported_volume";
inline constexpr std::string_view kNotifyCausePosition = "position_unreadable";
inline constexpr std::string_view kNotifyCauseReplaced = "volume_replaced";
inline constexpr std::string_view kNotifyCauseStalled = "stalled";
inline constexpr std::string_view kNotifyCauseUnanswered = "unanswered";

[[nodiscard]] constexpr std::string_view notify_cause(yuzu::agent::win::UsnJournalEnd end) noexcept {
    using End = yuzu::agent::win::UsnJournalEnd;
    switch (end) {
    case End::ok:
        break;
    case End::entry_deleted:
        return "entry_deleted";
    case End::delete_in_progress:
        return "delete_in_progress";
    case End::not_active:
        return "not_active";
    case End::id_mismatch:
        return "id_mismatch";
    case End::access_denied:
        return "access_denied";
    case End::failed:
        break;
    }
    return "failed";
}

/// The volume a journal read opens ("C:"): an NTFS volume walked from its drive letter. Journal reads are
/// proven for no other name, so any other volume is not captured.
[[nodiscard]] inline std::optional<std::string> notify_volume_of(std::string_view fs_type,
                                                                 std::string_view walk_root) {
    if (fs_type != "NTFS" || walk_root.size() != 3 || walk_root[1] != ':' || walk_root[2] != '/')
        return std::nullopt;
    return std::string{walk_root.substr(0, 2)};
}

/// What a journal position read means to a capture: no stored position yet, so a journal that cannot be
/// read is unavailable, never a gap.
[[nodiscard]] inline NotifyCapture notify_capture_of(const yuzu::agent::win::UsnJournalPosition& at) {
    if (at.status != yuzu::agent::BoundedStatus::Completed)
        return {NotifyCapture::Kind::unanswered, {}, {}};
    if (at.end != yuzu::agent::win::UsnJournalEnd::ok)
        return {NotifyCapture::Kind::unavailable, {}, notify_cause(at.end)};
    return {NotifyCapture::Kind::captured, encode_notify_position({at.journal_id, at.next_usn}), {}};
}

/// One drain read from `position`: the journal batch, the names of its records' parents and what they ask
/// for. `read(journal_id, start_usn)` and `names(ids)` are agent core's two reads. The names are asked in
/// batches, the first always, the rest only while `out_of_time()` says no; an id not reached leaves its
/// records for the next read.
template <typename Read, typename Names, typename Excluded, typename OutOfTime>
[[nodiscard]] NotifyBatch notify_read_of(std::string_view position, Read read, Names names, Excluded excluded,
                                         OutOfTime out_of_time) {
    namespace win = yuzu::agent::win;
    NotifyBatch out;
    const auto gap = [&out](std::string_view cause) {
        out = NotifyBatch{};
        out.kind = NotifyBatch::Kind::gap;
        out.cause = cause;
        return out;
    };
    const auto held = decode_notify_position(position);
    if (!held)
        return gap(kNotifyCausePosition);
    const win::UsnJournalBatch batch = read(held->journal_id, held->next_usn);
    if (batch.status != yuzu::agent::BoundedStatus::Completed)
        return out;
    if (batch.end != win::UsnJournalEnd::ok)
        return gap(notify_cause(batch.end));

    std::vector<win::NtfsFileId> wanted;
    std::set<NotifyId> seen;
    for (const auto& r : batch.records)
        if (!yuzu::shared::ntfs::usn_reason_is_ea_only(r.reason) && seen.insert({r.parent_lo, r.parent_hi}).second)
            wanted.push_back({r.parent_lo, r.parent_hi});
    NotifyNames answers;
    for (std::size_t at = 0; at < wanted.size() && (at == 0 || !out_of_time());) {
        const std::size_t count = std::min(wanted.size() - at, win::kMaxFileNameIds);
        const std::vector<win::NtfsFileId> asked(wanted.begin() + static_cast<std::ptrdiff_t>(at),
                                                 wanted.begin() + static_cast<std::ptrdiff_t>(at + count));
        const win::FileNames answer = names(asked);
        if (answer.status != yuzu::agent::BoundedStatus::Completed)
            return out;
        if (!answers.add(asked, answer))
            return gap(kNotifyCauseReplaced);
        // A call that failed whole has answered every id it was asked; else the next call starts at the
        // first id this one did not reach.
        at += answer.win_error != 0 ? count : std::max<std::size_t>(answer.processed, 1);
    }

    NotifyDisposal done = dispose_notify(batch.records, batch.next_usn, answers.parents, excluded);
    out.kind = done.stalled ? NotifyBatch::Kind::stalled : NotifyBatch::Kind::changes;
    out.scopes = std::move(done.scopes);
    out.next_position = encode_notify_position({held->journal_id, done.advance_to});
    out.more = batch.more;
    return out;
}

} // namespace yuzu::imprint
