/**
 * fs_walk_win_rules.hpp -- the pure rules of the Windows directory leg: what a listed entry is (attributes and
 * reparse tag), what the leg's ids mean, how a failed open or listing reads in the walker's vocabulary, and how a
 * `/C:/dir` label splits into a volume and components. No OS header and no I/O: attribute, tag and error values are
 * spelled here, so every rule is unit-tested on every OS. The one Windows leg (WinDirLeg, fs_walk_win.hpp) binds the
 * Win32 and NT calls to them and decides nothing; the file search plugin re-exports the names it uses.
 */
#pragma once

#include <fs_walk.hpp>
#include <file_search_position.hpp>

#include <yuzu/agent/confined_fs_rules.hpp> // Reason, ReparseDirs and the cloud tag family: one definition

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared::fs_walk::win_rules {

namespace cfs = yuzu::agent::confined_fs;
namespace fsw = yuzu::shared::fs_walk;
namespace fsr = yuzu::shared::file_search;

// ---- the values (spelled here: no OS header) ----

inline constexpr std::uint32_t kAttrCompressed = 0x00000800;
inline constexpr std::uint32_t kAttrEncrypted = 0x00004000;

inline constexpr std::uint32_t kTagSymlink = 0xA000000C;
inline constexpr std::uint32_t kTagMountPoint = 0xA0000003;
inline constexpr std::uint32_t kTagLxSymlink = 0xA000001D;
inline constexpr std::uint32_t kTagAfUnix = 0x80000023;
inline constexpr std::uint32_t kTagLxFifo = 0x80000024;
inline constexpr std::uint32_t kTagLxChr = 0x80000025;
inline constexpr std::uint32_t kTagLxBlk = 0x80000026;
inline constexpr std::uint32_t kTagWof = 0x80000017;
inline constexpr std::uint32_t kTagDedup = 0x80000013; // tag-driven and UNMEASURED: the feature is not on client Windows
inline constexpr std::uint32_t kTagAppExecLink = 0x8000001B;

inline constexpr std::uint32_t kErrorFileNotFound = 2;
inline constexpr std::uint32_t kErrorPathNotFound = 3;
inline constexpr std::uint32_t kErrorAccessDenied = 5;
inline constexpr std::uint32_t kErrorInvalidFunction = 1;
inline constexpr std::uint32_t kErrorNotSupported = 50;
inline constexpr std::uint32_t kErrorHandleEof = 38;
inline constexpr std::uint32_t kErrorInvalidParameter = 87;
inline constexpr std::uint32_t kErrorMoreData = 234;
inline constexpr std::uint32_t kErrorDirectory = 267;
inline constexpr std::uint32_t kErrorObjectNotExternallyBacked = 342;
inline constexpr std::uint32_t kErrorCloudFileProviderNotRunning = 362;

namespace detail {

[[nodiscard]] constexpr bool is_ascii_letter(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

} // namespace detail

// ---- the root label ----

/// A label split into its volume (`C:` or `Volume{guid}`) and the components below it.
struct Label {
    std::string volume;
    std::vector<std::string> components;
};

/// nullopt for anything that is not a label of the shape above.
[[nodiscard]] inline std::optional<Label> split_label(std::string_view label) {
    if (label.size() < 2 || label.front() != '/')
        return std::nullopt;
    label.remove_prefix(1);
    Label out;
    for (std::size_t at = 0;;) {
        const std::size_t slash = label.find('/', at);
        const std::string_view piece =
            label.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at);
        if (piece.empty())
            return std::nullopt;
        if (at == 0)
            out.volume = piece;
        else
            out.components.emplace_back(piece);
        if (slash == std::string_view::npos)
            return out;
        at = slash + 1;
    }
}

/// The root of a volume as the OS opens it: `C:\` for a drive, `\\?\Volume{guid}\` for a volume GUID path.
/// Empty for a string that is neither.
[[nodiscard]] inline std::string volume_root_path(std::string_view volume) {
    if (volume.size() == 2 && detail::is_ascii_letter(volume[0]) && volume[1] == ':')
        return std::string(volume) + "\\";
    if (volume.starts_with("Volume{") && volume.back() == '}')
        return "\\\\?\\" + std::string(volume) + "\\";
    return {};
}

/// The reparse family of an entry that a leg treats as a file-like object, for the extents decision.
enum class TagFamily : std::uint8_t { none, cloud, wof, dedup, app_exec };

/// What a listing record's attributes and tag say about an entry.
struct Listed {
    fsw::DirEntry::Type type{fsw::DirEntry::Type::file};
    std::optional<fsr::GapCause> gap; // the leg cannot search it: reported with this cause, never opened
    TagFamily family{TagFamily::none};
};

/// `recall`: any of RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS, OFFLINE.
[[nodiscard]] constexpr bool has_recall(std::uint32_t attributes) noexcept {
    return (attributes & cfs::kAttrRecallOrOffline) != 0;
}

/// What the attributes and the reparse tag of an entry say it is:
///  - no reparse attribute: a directory with a recall or offline bit is a dir with a `dataless` gap (never
///    opened: the listing, not a handle, reports recall-on-open); any other directory is a dir; else a file;
///  - reparse: SYMLINK, MOUNT_POINT and LX_SYMLINK are links; AF_UNIX and the WSL special files are other;
///  - the cloud tag FAMILY (the mask, never one value): a file is a file of family cloud; a directory
///    without a recall or offline bit is a dir of family cloud and is entered (measured: 0x410 and 0x430);
///    a directory with one is a `dataless` gap (measured 0x401410: not populated, and enumerating it is what
///    populates it);
///  - WOF, DEDUP and APPEXECLINK: a file is a file of that family; a directory is a `reparse_unknown` gap;
///  - any other tag: a `reparse_unknown` gap.
/// The WOF tag row stays for a volume that shows the tag, but it is NOT how a CompactOS file is found (that
/// file lists as a plain file with no tag, measured): see external_backing_of.
[[nodiscard]] constexpr Listed classify_attributes(std::uint32_t attributes, std::uint32_t reparse_tag) noexcept {
    using Type = fsw::DirEntry::Type;
    const bool dir = (attributes & cfs::kAttrDirectory) != 0;
    const bool recall = has_recall(attributes);
    Listed out;
    if ((attributes & cfs::kAttrReparsePoint) == 0) {
        out.type = dir ? Type::dir : Type::file;
        if (dir && recall)
            out.gap = fsr::GapCause::dataless;
        return out;
    }
    switch (reparse_tag) {
    case kTagSymlink:
    case kTagMountPoint:
    case kTagLxSymlink:
        out.type = Type::link;
        return out;
    case kTagAfUnix:
    case kTagLxFifo:
    case kTagLxChr:
    case kTagLxBlk:
        out.type = Type::other;
        return out;
    default:
        break;
    }
    out.type = dir ? Type::dir : Type::file;
    if (cfs::is_cloud_reparse_tag(reparse_tag)) {
        out.family = TagFamily::cloud;
        if (dir && recall)
            out.gap = fsr::GapCause::dataless;
        return out;
    }
    const TagFamily family = reparse_tag == kTagWof       ? TagFamily::wof
                             : reparse_tag == kTagDedup   ? TagFamily::dedup
                             : reparse_tag == kTagAppExecLink ? TagFamily::app_exec
                                                          : TagFamily::none;
    if (family == TagFamily::none || dir) {
        out.gap = fsr::GapCause::reparse_unknown;
        return out;
    }
    out.family = family;
    return out;
}

/// The one classification of a listed entry (the same function is applied to the attributes and tag read
/// from an opened handle). `name_invalid`: the entry's name cannot round-trip UTF-8 (its lossy form may equal
/// a real sibling's): whatever else it is, it is a `name_too_long` gap, and its type stays what the
/// attributes say.
[[nodiscard]] constexpr Listed classify(std::uint32_t attributes, std::uint32_t reparse_tag,
                                        bool name_invalid = false) noexcept {
    Listed out = classify_attributes(attributes, reparse_tag);
    if (name_invalid)
        out.gap = fsr::GapCause::name_too_long;
    return out;
}

/// Listing ids are stable on NTFS ONLY, decided by the filesystem NAME. ReFS ids are 128-bit; the FAT family's
/// listing ids are NON-ZERO, directory-position-derived and not stable (measured 0x400080 and 0x3b0a0, with
/// the root 0), so a zero test could never catch them.
[[nodiscard]] constexpr bool fs_has_stable_ids(std::string_view fs_name) noexcept {
    return fs_name == "NTFS";
}

/// The ONE id policy, for a listed directory's own id and every entry id: the low half when the filesystem
/// has stable ids, the high half is zero and the low half is neither 0 nor all ones; else 0 (unknown). On
/// NTFS the 64-bit listing id was measured equal to the low half of the 128-bit FileIdInfo, upper half zero
/// (11 of 11): that is the equality the walker's identity backstop relies on.
[[nodiscard]] constexpr std::uint64_t stable_id(bool stable_fs, std::uint64_t low, std::uint64_t high) noexcept {
    return stable_fs && high == 0 && low != 0 && low != ~std::uint64_t{0} ? low : 0;
}

/// What a failed open of the root path (or a hop) means. A cloud-family tag is no link (a sync-root folder on
/// the root path that is not populated: the walk's own root gap then says `dataless`); any other refused
/// reparse is a link; not found and not-a-directory come from the OS error; the rest is `other`.
[[nodiscard]] constexpr fsw::RootState root_state_of(cfs::Reason reason, std::uint32_t os_error,
                                                    std::uint32_t reparse_tag) noexcept {
    switch (reason) {
    case cfs::Reason::None:
        return fsw::RootState::ok;
    case cfs::Reason::ReparseRejected:
        return cfs::is_cloud_reparse_tag(reparse_tag) ? fsw::RootState::other : fsw::RootState::is_link;
    case cfs::Reason::OsError:
        if (os_error == kErrorFileNotFound || os_error == kErrorPathNotFound)
            return fsw::RootState::not_found;
        if (os_error == kErrorDirectory)
            return fsw::RootState::not_a_directory;
        return fsw::RootState::other;
    default:
        return fsw::RootState::other;
    }
}

/// What a failed listing means: a refused cloud directory, and the platform's own answer for a folder whose
/// provider is not running (measured: listing a not-populated folder with no provider), are `dataless`;
/// access denied is `permission_denied`; the rest is `unreadable`.
[[nodiscard]] constexpr fsw::ListError list_error_of(cfs::Reason reason, std::uint32_t os_error,
                                                    std::uint32_t reparse_tag) noexcept {
    if (reason == cfs::Reason::ReparseRejected && cfs::is_cloud_reparse_tag(reparse_tag))
        return fsw::ListError::dataless;
    if (os_error == kErrorCloudFileProviderNotRunning)
        return fsw::ListError::dataless;
    if (os_error == kErrorAccessDenied)
        return fsw::ListError::permission_denied;
    return fsw::ListError::unreadable;
}

/// What `classify` says under the leg's reparse policy. A leg that REFUSES reparse directories (ReparseDirs::refuse)
/// never opens, lists or reads anything a reparse point names, whatever kind it is: an entry with the reparse
/// attribute is a `link` (counted by the walk, never entered). Only a leg that admits populated cloud directories
/// reads the tag to tell a cloud file or folder from a link. A name no UTF-8 can spell is a gap either way.
[[nodiscard]] constexpr Listed classify_for(cfs::ReparseDirs policy, std::uint32_t attributes, std::uint32_t reparse_tag,
                                            bool name_invalid = false) noexcept {
    if (policy == cfs::ReparseDirs::refuse && (attributes & cfs::kAttrReparsePoint) != 0) {
        Listed out;
        out.type = fsw::DirEntry::Type::link;
        if (name_invalid)
            out.gap = fsr::GapCause::name_too_long;
        return out;
    }
    return classify(attributes, reparse_tag, name_invalid);
}

/// Why a hop or a directory could not be had, already read in the walk's two vocabularies.
struct OpenFailure {
    fsw::RootState root{fsw::RootState::other};
    fsw::ListError list{fsw::ListError::unreadable};
};

[[nodiscard]] constexpr OpenFailure failure_of(cfs::Reason reason, int os_error, std::uint32_t tag) noexcept {
    return {root_state_of(reason, static_cast<std::uint32_t>(os_error), tag),
            list_error_of(reason, static_cast<std::uint32_t>(os_error), tag)};
}

/// A directory the handle says is a placeholder (recall or offline bit): closed unread and a dataless gap.
[[nodiscard]] constexpr OpenFailure dataless_failure() noexcept {
    return {fsw::RootState::other, fsw::ListError::dataless};
}

} // namespace yuzu::shared::fs_walk::win_rules
