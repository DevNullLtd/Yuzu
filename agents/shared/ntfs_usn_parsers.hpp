#pragma once

/**
 * ntfs_usn_parsers.hpp -- pure decoders for the kernel buffers an NTFS metadata read returns, and
 * the grammar of the volume name that read may open. Leaf: STL only, no OS header, no I/O, no
 * logging, no throw by design (allocation aside).
 *
 *   parse_usn_enum_output        the output buffer of FSCTL_ENUM_USN_DATA: the next start file
 *                                reference number (8 bytes), then USN_RECORD_V2 / V3 records
 *   parse_usn_journal_output     the output buffer of FSCTL_READ_USN_JOURNAL: the next USN
 *                                (8 bytes), then the same records, each with its change fields
 *   parse_file_links_information the output of NtQueryInformationFile(FileHardLinkInformation)
 *   valid_volume_name            "X:" or "Volume{8-4-4-4-12 hex}", nothing else
 *
 * Every length and offset in those buffers is chosen by the volume, and a file name in them is
 * chosen by whoever created the file. Each decoder is all-or-nothing: a buffer that fails any
 * check returns its error and NO partial result, so a caller can never act on half a page.
 * Names are raw UTF-16 code units and are never transcoded, so an unpaired surrogate (legal in
 * an NTFS name) survives to the caller unchanged.
 *
 * The record layouts are pinned by the Windows TU that reads them (agents/core/src/win_ntfs_enum.cpp
 * static_asserts the USN record offsets against the SDK and mirrors the links layout) and by the
 * real-NTFS cases of tests/unit/test_win_ntfs_enum.cpp. All loads are byte-wise little-endian with
 * a bounds check (binary_header_reader.hpp), so no alignment or host byte order is assumed.
 */

#include <bit>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "binary_header_reader.hpp"

namespace yuzu::shared::ntfs {

enum class UsnParseError { truncated, malformed, unsupported_version, limit_exceeded };

struct Limits {
    std::size_t max_records = 32768;   ///< per page; a 1 MiB page holds at most 16,384 records
    std::size_t max_name_units = 255;  ///< UTF-16 units; the NTFS component limit
    std::size_t max_links = 64;        ///< hard-link names kept per file
};

/// One USN record. A V2 record's 64-bit ids are the low halves with the high halves 0.
struct UsnRecord {
    std::uint64_t frn_lo = 0;
    std::uint64_t frn_hi = 0;
    std::uint64_t parent_lo = 0;
    std::uint64_t parent_hi = 0;
    std::uint32_t attributes = 0; ///< FILE_ATTRIBUTE_*
    std::uint16_t major = 0;      ///< 2 or 3
    std::u16string name;
};

struct UsnPage {
    std::uint64_t next_frn = 0; ///< the start file reference number of the next call
    std::vector<UsnRecord> records;
};

/// One record of the change journal: the file record plus what happened to it, and when.
struct UsnJournalRecord : UsnRecord {
    std::uint64_t usn = 0;         ///< this record's position in the journal
    std::uint32_t reason = 0;      ///< USN_REASON_*
    std::uint32_t source_info = 0; ///< USN_SOURCE_*
    std::uint64_t timestamp = 0;   ///< FILETIME
};

struct UsnJournalPage {
    std::uint64_t next_usn = 0; ///< where the next read starts
    std::vector<UsnJournalRecord> records;
};

/// The USN_REASON_* bits this tree reads.
inline constexpr std::uint32_t kUsnReasonFileCreate = 0x00000100;
inline constexpr std::uint32_t kUsnReasonFileDelete = 0x00000200;
inline constexpr std::uint32_t kUsnReasonEaChange = 0x00000400;
inline constexpr std::uint32_t kUsnReasonRenameNewName = 0x00002000;
inline constexpr std::uint32_t kUsnReasonClose = 0x80000000;

/// Nothing but an extended attribute write (and its close) happened: Imprint's own tag write does this.
[[nodiscard]] inline constexpr bool usn_reason_is_ea_only(std::uint32_t reason) noexcept {
    return (reason & ~(kUsnReasonEaChange | kUsnReasonClose)) == 0;
}

/// One hard link of a file: its parent directory's id and its name there.
struct FileLink {
    std::uint64_t parent_id = 0;
    std::u16string name;
};

struct FileLinks {
    std::vector<FileLink> links;
    bool truncated = false; ///< the file has more links than Limits::max_links
};

// Offsets inside a record or entry. V2 first, then V3 (whose ids are 128-bit, low half first).
// The Windows TU static_asserts every one of them against the SDK's USN_RECORD and USN_RECORD_V3.
inline constexpr std::size_t kUsnLengthOffset = 0;
inline constexpr std::size_t kUsnMajorOffset = 4;
inline constexpr std::size_t kUsnV2FrnOffset = 8;
inline constexpr std::size_t kUsnV2ParentOffset = 16;
inline constexpr std::size_t kUsnV2AttributesOffset = 52;
inline constexpr std::size_t kUsnV2NameLengthOffset = 56;
inline constexpr std::size_t kUsnV2NameOffsetOffset = 58;
inline constexpr std::size_t kUsnV2HeaderSize = 60;
inline constexpr std::size_t kUsnV3FrnOffset = 8;
inline constexpr std::size_t kUsnV3ParentOffset = 24;
inline constexpr std::size_t kUsnV3AttributesOffset = 68;
inline constexpr std::size_t kUsnV3NameLengthOffset = 72;
inline constexpr std::size_t kUsnV3NameOffsetOffset = 74;
inline constexpr std::size_t kUsnV3HeaderSize = 76;
inline constexpr std::size_t kUsnV2UsnOffset = 24;
inline constexpr std::size_t kUsnV2TimeStampOffset = 32;
inline constexpr std::size_t kUsnV2ReasonOffset = 40;
inline constexpr std::size_t kUsnV2SourceInfoOffset = 44;
inline constexpr std::size_t kUsnV3UsnOffset = 40;
inline constexpr std::size_t kUsnV3TimeStampOffset = 48;
inline constexpr std::size_t kUsnV3ReasonOffset = 56;
inline constexpr std::size_t kUsnV3SourceInfoOffset = 60;
inline constexpr std::size_t kUsnIdHalf = 8; // the high half of a 128-bit id follows the low half
// FILE_LINKS_INFORMATION: { u32 BytesNeeded; u32 EntriesReturned; entry... }
inline constexpr std::size_t kLinksHeaderSize = 8;
inline constexpr std::size_t kLinkNextOffset = 0;
inline constexpr std::size_t kLinkParentOffset = 8;
inline constexpr std::size_t kLinkNameLengthOffset = 16;
inline constexpr std::size_t kLinkNameOffset = 20;

namespace detail {

using binary_header::load;

[[nodiscard]] inline std::string_view view_of(std::span<const std::byte> bytes) noexcept {
    // std::byte to char: char may alias any object, and the bytes are only read.
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

/// `units` UTF-16 units at `off`, verbatim. The caller has checked the range.
[[nodiscard]] inline std::u16string load_name(std::string_view b, std::size_t off,
                                              std::size_t units) {
    std::u16string name;
    name.reserve(units);
    for (std::size_t i = 0; i < units; ++i)
        name.push_back(static_cast<char16_t>(*load<std::uint16_t>(b, off + 2 * i,
                                                                    std::endian::little)));
    return name;
}

/// Checks and decodes the record at `off` into `rec` (both versions), and returns its RecordLength.
/// Refuses:
///   a record running past the buffer                                truncated
///   RecordLength under 8, not a multiple of 8, or under the header
///     of its version; a name offset inside the header or a name
///     running past RecordLength; an odd name length; a name over
///     max_name_units                                                malformed
///   a major version other than 2 or 3                               unsupported_version
[[nodiscard]] inline std::expected<std::uint32_t, UsnParseError>
decode_usn_record(std::string_view b, std::size_t off, const Limits& limits, UsnRecord& rec) {
    constexpr auto le = std::endian::little;
    const auto len = load<std::uint32_t>(b, off + kUsnLengthOffset, le);
    if (!len)
        return std::unexpected(UsnParseError::truncated);
    if (*len < 8 || *len % 8 != 0)
        return std::unexpected(UsnParseError::malformed);
    if (*len > b.size() - off)
        return std::unexpected(UsnParseError::truncated);
    const auto major = *load<std::uint16_t>(b, off + kUsnMajorOffset, le); // len >= 8
    if (major != 2 && major != 3)
        return std::unexpected(UsnParseError::unsupported_version);
    const bool v3 = major == 3;
    const std::size_t header = v3 ? kUsnV3HeaderSize : kUsnV2HeaderSize;
    if (*len < header)
        return std::unexpected(UsnParseError::malformed);

    // Within `len` bytes of the record from here on, so every load below is in range.
    const std::size_t attr_at = v3 ? kUsnV3AttributesOffset : kUsnV2AttributesOffset;
    const std::size_t name_len_at = v3 ? kUsnV3NameLengthOffset : kUsnV2NameLengthOffset;
    const std::size_t name_off_at = v3 ? kUsnV3NameOffsetOffset : kUsnV2NameOffsetOffset;
    const std::size_t name_bytes = *load<std::uint16_t>(b, off + name_len_at, le);
    const std::size_t name_off = *load<std::uint16_t>(b, off + name_off_at, le);
    if (name_bytes % 2 != 0 || name_bytes / 2 > limits.max_name_units || name_off < header ||
        name_off + name_bytes > *len)
        return std::unexpected(UsnParseError::malformed);

    rec.major = major;
    rec.attributes = *load<std::uint32_t>(b, off + attr_at, le);
    if (v3) {
        rec.frn_lo = *load<std::uint64_t>(b, off + kUsnV3FrnOffset, le);
        rec.frn_hi = *load<std::uint64_t>(b, off + kUsnV3FrnOffset + kUsnIdHalf, le);
        rec.parent_lo = *load<std::uint64_t>(b, off + kUsnV3ParentOffset, le);
        rec.parent_hi = *load<std::uint64_t>(b, off + kUsnV3ParentOffset + kUsnIdHalf, le);
    } else {
        rec.frn_lo = *load<std::uint64_t>(b, off + kUsnV2FrnOffset, le);
        rec.parent_lo = *load<std::uint64_t>(b, off + kUsnV2ParentOffset, le);
    }
    rec.name = load_name(b, off + name_off, name_bytes / 2);
    return *len;
}

} // namespace detail

/// Decodes the output of one FSCTL_ENUM_USN_DATA call. Refuses, with no records:
///   buffer under 8 bytes                                          truncated
///   any record `detail::decode_usn_record` refuses                its error
///   more than max_records records                                 limit_exceeded
[[nodiscard]] inline std::expected<UsnPage, UsnParseError>
parse_usn_enum_output(std::span<const std::byte> bytes, const Limits& limits = {}) {
    const std::string_view b = detail::view_of(bytes);
    const auto next = detail::load<std::uint64_t>(b, 0, std::endian::little);
    if (!next)
        return std::unexpected(UsnParseError::truncated);
    UsnPage page;
    page.next_frn = *next;
    for (std::size_t off = 8; off < b.size();) {
        UsnRecord rec;
        const auto len = detail::decode_usn_record(b, off, limits, rec);
        if (!len)
            return std::unexpected(len.error());
        if (page.records.size() >= limits.max_records)
            return std::unexpected(UsnParseError::limit_exceeded);
        page.records.push_back(std::move(rec));
        off += *len;
    }
    return page;
}

/// Decodes the output of one FSCTL_READ_USN_JOURNAL call, refusing as parse_usn_enum_output does:
/// one bad record fails the whole page, so a caller never advances past records it did not read.
[[nodiscard]] inline std::expected<UsnJournalPage, UsnParseError>
parse_usn_journal_output(std::span<const std::byte> bytes, const Limits& limits = {}) {
    using detail::load;
    constexpr auto le = std::endian::little;
    const std::string_view b = detail::view_of(bytes);
    const auto next = load<std::uint64_t>(b, 0, le);
    if (!next)
        return std::unexpected(UsnParseError::truncated);
    UsnJournalPage page;
    page.next_usn = *next;
    for (std::size_t off = 8; off < b.size();) {
        UsnJournalRecord rec;
        const auto len = detail::decode_usn_record(b, off, limits, rec);
        if (!len)
            return std::unexpected(len.error());
        if (page.records.size() >= limits.max_records)
            return std::unexpected(UsnParseError::limit_exceeded);
        // The record is at least its version's header long, so these loads are in range.
        const bool v3 = rec.major == 3;
        rec.usn = *load<std::uint64_t>(b, off + (v3 ? kUsnV3UsnOffset : kUsnV2UsnOffset), le);
        rec.timestamp = *load<std::uint64_t>(
            b, off + (v3 ? kUsnV3TimeStampOffset : kUsnV2TimeStampOffset), le);
        rec.reason = *load<std::uint32_t>(b, off + (v3 ? kUsnV3ReasonOffset : kUsnV2ReasonOffset), le);
        rec.source_info = *load<std::uint32_t>(
            b, off + (v3 ? kUsnV3SourceInfoOffset : kUsnV2SourceInfoOffset), le);
        page.records.push_back(std::move(rec));
        off += *len;
    }
    return page;
}

/// Decodes FILE_LINKS_INFORMATION. NextEntryOffset is relative to its entry and is 0 (the last
/// entry) or a multiple of 8 that lands inside the buffer; the entries walked must equal
/// EntriesReturned. More than max_links links keeps the first max_links and sets `truncated`.
/// Refuses, with no links: a buffer or entry that ends early or a NextEntryOffset past the
/// buffer (truncated); a NextEntryOffset that is not a multiple of 8 or that lands before the end
/// of its own entry's name (the next entry would start in this one's bytes), a name over
/// max_name_units or an entry count that is not EntriesReturned (malformed).
[[nodiscard]] inline std::expected<FileLinks, UsnParseError>
parse_file_links_information(std::span<const std::byte> bytes, const Limits& limits = {}) {
    using detail::load;
    constexpr auto le = std::endian::little;
    const std::string_view b = detail::view_of(bytes);
    const auto count = load<std::uint32_t>(b, 4, le);
    if (b.size() < kLinksHeaderSize || !count)
        return std::unexpected(UsnParseError::truncated);
    FileLinks out;
    if (*count == 0)
        return out;
    std::size_t off = kLinksHeaderSize;
    std::uint64_t walked = 0;
    for (;;) {
        const auto next = load<std::uint32_t>(b, off + kLinkNextOffset, le);
        const auto parent = load<std::uint64_t>(b, off + kLinkParentOffset, le);
        const auto units = load<std::uint32_t>(b, off + kLinkNameLengthOffset, le);
        if (!next || !parent || !units)
            return std::unexpected(UsnParseError::truncated);
        if (*units > limits.max_name_units)
            return std::unexpected(UsnParseError::malformed);
        const std::size_t name_at = off + kLinkNameOffset; // <= b.size(): `units` was loaded
        if (2 * std::size_t{*units} > b.size() - name_at)
            return std::unexpected(UsnParseError::truncated);
        if (++walked > *count)
            return std::unexpected(UsnParseError::malformed);
        if (out.links.size() < limits.max_links)
            out.links.push_back({*parent, detail::load_name(b, name_at, *units)});
        else
            out.truncated = true;
        if (*next == 0)
            break;
        if (*next % 8 != 0 || std::size_t{*next} < kLinkNameOffset + 2 * std::size_t{*units})
            return std::unexpected(UsnParseError::malformed);
        if (*next >= b.size() - off)
            return std::unexpected(UsnParseError::truncated);
        off += *next;
    }
    if (walked != *count)
        return std::unexpected(UsnParseError::malformed);
    return out;
}

/// True for exactly a drive letter and colon ("C:") or a volume GUID name
/// ("Volume{8-4-4-4-12 hex digits}"). The grammar is the whole check: no path, no device path, no
/// UNC name, no trailing separator. It proves the shape of the name, not what it resolves to: what
/// a caller names is a drive letter or a volume GUID name, or whatever an administrator mapped that
/// letter to (subst, DefineDosDevice).
[[nodiscard]] constexpr bool valid_volume_name(std::string_view s) noexcept {
    const auto ascii_letter = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
    if (s.size() == 2)
        return ascii_letter(s[0]) && s[1] == ':';
    constexpr std::string_view prefix = "Volume{";
    constexpr std::size_t guid_len = 36;
    if (s.size() != prefix.size() + guid_len + 1 || !s.starts_with(prefix) || s.back() != '}')
        return false;
    const std::string_view guid = s.substr(prefix.size(), guid_len);
    for (std::size_t i = 0; i < guid.size(); ++i) {
        const char c = guid[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-')
                return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

} // namespace yuzu::shared::ntfs
