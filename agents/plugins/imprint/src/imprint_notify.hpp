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

#include <ntfs_usn_parsers.hpp> // agents/shared
#include <wtf8.hpp>             // agents/shared

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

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

} // namespace yuzu::imprint
