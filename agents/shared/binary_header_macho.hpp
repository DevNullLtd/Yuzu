/**
 * binary_header_macho.hpp -- bounded Mach-O thin and universal (fat) header and load-command
 * reader. Leaf: binary_header_reader.hpp and the STL only, no OS header (every Mach-O constant is a
 * plain number with a comment naming it), no I/O of its own, nothing thrown by design.
 *
 * Every byte of the file is attacker-chosen. One Reader and one ReadBudget serve the whole file;
 * every slice read is first bounds-checked against the slice's own [offset, offset + size) and then
 * issued at slice offset + relative offset, so a slice can never be completed from its neighbour's
 * bytes. A thin file's parse failure is the function's error; a universal file's is the slice's, and
 * one slice fails the others only by spending the shared ReadBudget (they then end limit_exceeded).
 *
 * Decoded: the Mach-O header, LC_ID_DYLIB, LC_UUID, LC_BUILD_VERSION, the four
 * LC_VERSION_MIN_* commands and LC_SOURCE_VERSION. Every other command is skipped by its size.
 * When a command kind repeats, the first one wins. LC_BUILD_VERSION and the LC_VERSION_MIN_*
 * commands fill the one build_version, so the first of either kind wins.
 *
 * locate_macho_signatures reads one more command, LC_CODE_SIGNATURE, and only on that call (read_macho
 * skips it by size): it follows the command to the slice's embedded-signature SuperBlob and
 * returns the file range of the CMS SignedData in the blob's signature slot. Nothing is verified and
 * no digest is computed. The SuperBlob is big-endian whatever the slice's byte order.
 */

#pragma once

#include "binary_header_reader.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::binary_header {

struct MachoLimits {
    std::size_t max_fat_archs{16};
    std::size_t max_load_commands{1024};
    std::size_t max_commands_bytes{512 * 1024};
    std::size_t max_string_bytes{1024};
    std::size_t max_superblob_count{64}; // BlobIndex entries locate_macho_signatures reads per slice
};

struct MachoDylibId {
    // Not sanitised: the bytes of the file, control characters included.
    std::string name;
    std::uint32_t timestamp{0};
    std::uint32_t current_version{0};       // 16.8.8 packing, see format_dylib_version
    std::uint32_t compatibility_version{0}; // 16.8.8 packing
};

struct MachoBuildVersion {
    std::uint32_t platform{0}; // PLATFORM_* (1 macOS, 2 iOS, 3 tvOS, 4 watchOS, ...)
    std::uint32_t minos{0};    // 16.8.8 packing
    std::uint32_t sdk{0};      // 16.8.8 packing
};

struct MachoSlice {
    std::uint64_t offset{0};
    std::uint64_t size{0};
    std::optional<ParseError> error; // set: only the fat_arch fields hold (offset, size, cpu_type, cpu_subtype), plus file_type and header_read when the slice header was read; byte_order is the table's, the rest defaults
    bool is64{false};
    std::endian byte_order{std::endian::little};
    std::uint32_t cpu_type{0};
    std::uint32_t cpu_subtype{0};
    std::uint32_t file_type{0};
    bool header_read{false}; // the slice header was read, so file_type is what the file states
    std::uint32_t flags{0};
    std::uint32_t load_command_count{0};
    std::optional<MachoDylibId> id_dylib;
    std::optional<std::array<std::uint8_t, 16>> uuid;
    std::optional<MachoBuildVersion> build_version;
    std::optional<std::uint64_t> source_version; // raw A.B.C.D.E packing (24.10.10.10.10)
};

struct MachoInfo {
    bool fat{false};
    std::vector<MachoSlice> slices; // one for a thin file
};

// The CMS SignedData of one slice's code signature, as a range of the file.
struct MachoSignature {
    std::uint64_t offset{0}; // file offset of the SignedData bytes (past the wrapper blob's 8-byte header)
    std::uint64_t size{0};
};

// X.Y.Z from the 16.8.8 packing of a Mach-O version word.
[[nodiscard]] inline std::string format_dylib_version(std::uint32_t v) {
    return std::to_string(v >> 16) + '.' + std::to_string((v >> 8) & 0xFFu) + '.' +
           std::to_string(v & 0xFFu);
}

namespace macho_detail {

// Magics, read as a big-endian u32 of the file's first four bytes.
inline constexpr std::uint32_t kFatMagic = 0xCAFEBABEu;    // FAT_MAGIC
inline constexpr std::uint32_t kFatMagic64 = 0xCAFEBABFu;  // FAT_MAGIC_64
inline constexpr std::uint32_t kMhMagic = 0xFEEDFACEu;     // MH_MAGIC, file is big-endian
inline constexpr std::uint32_t kMhMagic64 = 0xFEEDFACFu;   // MH_MAGIC_64, file is big-endian
inline constexpr std::uint32_t kMhCigam = 0xCEFAEDFEu;     // MH_CIGAM, file is little-endian
inline constexpr std::uint32_t kMhCigam64 = 0xCFFAEDFEu;   // MH_CIGAM_64, file is little-endian

inline constexpr std::size_t kFatHeaderBytes = 8;   // struct fat_header: magic, nfat_arch
inline constexpr std::size_t kFatArchBytes = 20;    // struct fat_arch
inline constexpr std::size_t kFatArch64Bytes = 32;  // struct fat_arch_64
inline constexpr std::size_t kHeader32Bytes = 28;   // struct mach_header
inline constexpr std::size_t kHeader64Bytes = 32;   // struct mach_header_64 (the larger of the two)

inline constexpr std::uint32_t kLcIdDylib = 0x0D;           // LC_ID_DYLIB
inline constexpr std::uint32_t kLcUuid = 0x1B;              // LC_UUID
inline constexpr std::uint32_t kLcVersionMinMacosx = 0x24;  // LC_VERSION_MIN_MACOSX
inline constexpr std::uint32_t kLcVersionMinIphoneos = 0x25; // LC_VERSION_MIN_IPHONEOS
inline constexpr std::uint32_t kLcSourceVersion = 0x2A;     // LC_SOURCE_VERSION
inline constexpr std::uint32_t kLcVersionMinTvos = 0x2F;    // LC_VERSION_MIN_TVOS
inline constexpr std::uint32_t kLcVersionMinWatchos = 0x30; // LC_VERSION_MIN_WATCHOS
inline constexpr std::uint32_t kLcBuildVersion = 0x32;      // LC_BUILD_VERSION
inline constexpr std::uint32_t kLcCodeSignature = 0x1D;     // LC_CODE_SIGNATURE

inline constexpr std::size_t kMinDylibCmd = 24;       // dylib_command
inline constexpr std::size_t kMinUuidCmd = 24;        // uuid_command: 8 + 16
inline constexpr std::size_t kMinBuildVersionCmd = 24; // build_version_command (tools[] ignored)
inline constexpr std::size_t kMinVersionMinCmd = 16;  // version_min_command
inline constexpr std::size_t kMinSourceVersionCmd = 16; // source_version_command
inline constexpr std::size_t kMinLinkeditDataCmd = 16;  // linkedit_data_command: cmd, cmdsize, dataoff, datasize

inline constexpr std::uint32_t kCsMagicEmbeddedSignature = 0xFADE0CC0u; // CSMAGIC_EMBEDDED_SIGNATURE, a SuperBlob
inline constexpr std::uint32_t kCsMagicBlobWrapper = 0xFADE0B01u;       // CSMAGIC_BLOBWRAPPER, the CMS signature
inline constexpr std::uint32_t kCsSlotSignature = 0x10000u;             // CSSLOT_SIGNATURESLOT
inline constexpr std::size_t kSuperBlobHeaderBytes = 12; // magic, length, count
inline constexpr std::size_t kBlobIndexBytes = 8;        // type, offset
inline constexpr std::size_t kBlobHeaderBytes = 8;       // magic, length

// LC_CODE_SIGNATURE's data, relative to the start of its slice.
struct CodeSignature {
    std::uint32_t dataoff{0};
    std::uint32_t datasize{0};
};

[[nodiscard]] constexpr bool is_fat_magic(std::uint32_t m) noexcept {
    return m == kFatMagic || m == kFatMagic64;
}

[[nodiscard]] inline std::uint32_t u32(std::string_view b, std::size_t off, std::endian o) noexcept {
    return load<std::uint32_t>(b, off, o).value_or(0); // callers have checked the length
}

// Read [rel, rel + len) of the slice starting at `base`: bounded by the slice, then issued at
// base + rel on the shared Reader.
[[nodiscard]] inline std::expected<std::string, ParseError>
slice_read(Reader& r, std::uint64_t base, std::uint64_t slice_size, std::uint64_t rel,
           std::size_t len) {
    const auto end = checked_add(rel, len);
    const auto at = checked_add(base, rel);
    if (!end || !at || *end > slice_size)
        return std::unexpected(ParseError::truncated);
    return r.read(*at, len);
}

// The first min(size, 32) bytes of the slice, already read by the caller.
// `code_signature`, when given, receives the slice's first LC_CODE_SIGNATURE; a caller that passes
// none (read_macho) skips that command by its size like any other.
[[nodiscard]] inline std::expected<MachoSlice, ParseError>
parse_thin(Reader& r, std::uint64_t base, std::uint64_t size, std::string_view head,
           const MachoLimits& lim, std::optional<std::uint32_t>* header_file_type,
           std::optional<CodeSignature>* code_signature = nullptr) {
    if (head.size() < 4)
        return std::unexpected(ParseError::truncated);
    const std::uint32_t magic = u32(head, 0, std::endian::big);
    MachoSlice s;
    s.offset = base;
    s.size = size;
    switch (magic) {
    case kMhMagic: s.is64 = false; s.byte_order = std::endian::big; break;
    case kMhMagic64: s.is64 = true; s.byte_order = std::endian::big; break;
    case kMhCigam: s.is64 = false; s.byte_order = std::endian::little; break;
    case kMhCigam64: s.is64 = true; s.byte_order = std::endian::little; break;
    default:
        return std::unexpected(is_fat_magic(magic) ? ParseError::malformed
                                                   : ParseError::not_this_format);
    }
    const std::size_t hdr = s.is64 ? kHeader64Bytes : kHeader32Bytes;
    if (head.size() < hdr)
        return std::unexpected(ParseError::truncated);

    const std::endian o = s.byte_order;
    s.cpu_type = u32(head, 4, o);
    s.cpu_subtype = u32(head, 8, o);
    s.file_type = u32(head, 12, o);
    s.header_read = true;
    if (header_file_type)
        *header_file_type = s.file_type;
    const std::uint32_t ncmds = u32(head, 16, o);
    const std::uint32_t sizeofcmds = u32(head, 20, o);
    s.flags = u32(head, 24, o);
    s.load_command_count = ncmds;
    if (ncmds > lim.max_load_commands || sizeofcmds > lim.max_commands_bytes)
        return std::unexpected(ParseError::limit_exceeded);

    auto cmds_read = slice_read(r, base, size, hdr, sizeofcmds);
    if (!cmds_read)
        return std::unexpected(cmds_read.error());
    const std::string_view area = *cmds_read;

    std::size_t pos = 0;
    for (std::uint32_t i = 0; i < ncmds; ++i) {
        if (area.size() - pos < 8)
            return std::unexpected(ParseError::malformed);
        const std::uint32_t cmd = u32(area, pos, o);
        const std::size_t csz = u32(area, pos + 4, o);
        if (csz < 8 || csz % 4 != 0 || csz > area.size() - pos)
            return std::unexpected(ParseError::malformed);
        const std::string_view c = area.substr(pos, csz);
        pos += csz;

        switch (cmd) {
        case kLcIdDylib: {
            if (csz < kMinDylibCmd)
                return std::unexpected(ParseError::malformed);
            const std::size_t name_off = u32(c, 8, o);
            if (name_off < kMinDylibCmd || name_off >= csz)
                return std::unexpected(ParseError::malformed);
            const auto nul = c.find('\0', name_off);
            if (nul == std::string_view::npos)
                return std::unexpected(ParseError::malformed);
            if (nul - name_off > lim.max_string_bytes)
                return std::unexpected(ParseError::limit_exceeded);
            if (!s.id_dylib)
                s.id_dylib = MachoDylibId{std::string(c.substr(name_off, nul - name_off)),
                                          u32(c, 12, o), u32(c, 16, o), u32(c, 20, o)};
            break;
        }
        case kLcUuid: {
            if (csz < kMinUuidCmd)
                return std::unexpected(ParseError::malformed);
            if (!s.uuid) {
                std::array<std::uint8_t, 16> id{};
                for (std::size_t k = 0; k < id.size(); ++k)
                    id[k] = static_cast<std::uint8_t>(c[8 + k]);
                s.uuid = id;
            }
            break;
        }
        case kLcBuildVersion: {
            if (csz < kMinBuildVersionCmd)
                return std::unexpected(ParseError::malformed);
            // ntools 8-byte tool entries follow the fixed part; a command too small for them is one
            // the loader refuses.
            if (static_cast<std::uint64_t>(u32(c, 20, o)) * 8 > csz - kMinBuildVersionCmd)
                return std::unexpected(ParseError::malformed);
            if (!s.build_version)
                s.build_version = MachoBuildVersion{u32(c, 8, o), u32(c, 12, o), u32(c, 16, o)};
            break;
        }
        case kLcVersionMinMacosx:
        case kLcVersionMinIphoneos:
        case kLcVersionMinTvos:
        case kLcVersionMinWatchos: {
            if (csz < kMinVersionMinCmd)
                return std::unexpected(ParseError::malformed);
            // PLATFORM_MACOS 1, PLATFORM_IOS 2, PLATFORM_TVOS 3, PLATFORM_WATCHOS 4
            const std::uint32_t platform = cmd == kLcVersionMinMacosx      ? 1
                                           : cmd == kLcVersionMinIphoneos ? 2
                                           : cmd == kLcVersionMinTvos     ? 3
                                                                          : 4;
            if (!s.build_version)
                s.build_version = MachoBuildVersion{platform, u32(c, 8, o), u32(c, 12, o)};
            break;
        }
        case kLcSourceVersion: {
            if (csz < kMinSourceVersionCmd)
                return std::unexpected(ParseError::malformed);
            if (!s.source_version) {
                // u64 in the slice's byte order
                s.source_version = load<std::uint64_t>(c, 8, o).value_or(0);
            }
            break;
        }
        case kLcCodeSignature: {
            if (!code_signature)
                break;
            if (csz < kMinLinkeditDataCmd)
                return std::unexpected(ParseError::malformed);
            if (!*code_signature)
                *code_signature = CodeSignature{u32(c, 8, o), u32(c, 12, o)};
            break;
        }
        default: break; // skipped by its size
        }
    }
    return s;
}

// The thin or universal walk over a Reader the caller owns, so one budget can serve more than the
// slice headers. `thin_file_type` is cleared on entry, as read_macho documents. `code_signatures`,
// when given, receives one entry per slice, in slice order: its LC_CODE_SIGNATURE, or none.
[[nodiscard]] inline std::expected<MachoInfo, ParseError>
read_slices(Reader& r, const MachoLimits& lim, std::optional<std::uint32_t>* thin_file_type,
            std::vector<std::optional<CodeSignature>>* code_signatures = nullptr) {
    if (thin_file_type)
        thin_file_type->reset();
    if (r.size() < 4)
        return std::unexpected(ParseError::not_this_format);
    const std::uint64_t head_len = r.size() < kHeader64Bytes ? r.size() : kHeader64Bytes;
    auto head_read = r.read(0, static_cast<std::size_t>(head_len));
    if (!head_read)
        return std::unexpected(head_read.error());
    const std::string_view head = *head_read;
    const std::uint32_t magic = u32(head, 0, std::endian::big);

    MachoInfo info;
    if (!is_fat_magic(magic)) {
        std::optional<CodeSignature> code_signature;
        auto thin = parse_thin(r, 0, r.size(), head, lim, thin_file_type,
                               code_signatures ? &code_signature : nullptr);
        if (!thin)
            return std::unexpected(thin.error());
        info.slices.push_back(std::move(*thin));
        if (code_signatures)
            code_signatures->push_back(code_signature);
        return info;
    }

    // Universal. nfat_arch is the field a Java class file (same four magic bytes) fills with its
    // version word, at least 45: such a count is refused whatever max_fat_archs allows.
    if (head.size() < kFatHeaderBytes)
        return std::unexpected(ParseError::truncated);
    const bool is64 = magic == kFatMagic64;
    const std::uint32_t nfat = u32(head, 4, std::endian::big);
    if (nfat == 0 || nfat >= 45)
        return std::unexpected(ParseError::not_this_format);
    // A real universal binary over the caller's cap: a limit, as the PE and ELF readers report theirs.
    if (nfat > lim.max_fat_archs)
        return std::unexpected(ParseError::limit_exceeded);
    const std::size_t entry = is64 ? kFatArch64Bytes : kFatArchBytes;
    const auto table_len = checked_mul(nfat, entry);
    if (!table_len)
        return std::unexpected(ParseError::truncated);
    auto table_read = r.read(kFatHeaderBytes, static_cast<std::size_t>(*table_len));
    if (!table_read)
        return std::unexpected(table_read.error());
    const std::string_view table = *table_read;

    info.fat = true;
    info.slices.reserve(nfat); // so keeping a slice cannot fail after its type was read
    if (code_signatures)
        code_signatures->reserve(nfat);
    for (std::uint32_t i = 0; i < nfat; ++i) {
        const std::size_t at = static_cast<std::size_t>(i) * entry;
        MachoSlice s;
        s.byte_order = std::endian::big;
        s.cpu_type = u32(table, at, std::endian::big);
        s.cpu_subtype = u32(table, at + 4, std::endian::big);
        if (is64) {
            s.offset = load<std::uint64_t>(table, at + 8, std::endian::big).value_or(0);
            s.size = load<std::uint64_t>(table, at + 16, std::endian::big).value_or(0);
        } else {
            s.offset = u32(table, at + 8, std::endian::big);
            s.size = u32(table, at + 12, std::endian::big);
        }
        const auto end = checked_add(s.offset, s.size);
        std::optional<CodeSignature> code_signature;
        if (!end || *end > r.size() || s.size < 4) {
            s.error = ParseError::truncated;
        } else {
            const std::size_t n =
                s.size < kHeader64Bytes ? static_cast<std::size_t>(s.size) : kHeader64Bytes;
            std::optional<std::uint32_t> seen;
            // One slice's failure, a thrown read or allocation included, stays that slice's error,
            // so a type its header stated is not lost with it.
            try {
                auto sh = slice_read(r, s.offset, s.size, 0, n);
                if (!sh) {
                    s.error = sh.error();
                } else {
                    auto parsed = parse_thin(r, s.offset, s.size, *sh, lim, &seen,
                                             code_signatures ? &code_signature : nullptr);
                    if (parsed)
                        s = std::move(*parsed);
                    else
                        s.error = parsed.error();
                }
            } catch (...) {
                s.error = ParseError::io;
            }
            if (s.error && seen) {
                s.file_type = *seen;
                s.header_read = true;
            }
        }
        info.slices.push_back(std::move(s));
        if (code_signatures)
            code_signatures->push_back(code_signature);
    }
    return info;
}

// The CMS SignedData range of one slice's embedded signature, or none: no data, no signature slot,
// or an empty wrapper (what an ad hoc signature carries). Everything the SuperBlob names is checked
// against its own length, which is checked against the command's data, which is checked against the
// slice, before it is read.
[[nodiscard]] inline std::expected<std::optional<MachoSignature>, ParseError>
locate_in_slice(Reader& r, const MachoSlice& slice, const CodeSignature& cs, const MachoLimits& lim) {
    const std::endian big = std::endian::big;
    if (cs.datasize == 0)
        return std::optional<MachoSignature>{};
    const auto data_end = checked_add(cs.dataoff, cs.datasize);
    if (!data_end || *data_end > slice.size)
        return std::unexpected(ParseError::truncated);
    if (cs.datasize < kSuperBlobHeaderBytes)
        return std::unexpected(ParseError::malformed);
    auto head = slice_read(r, slice.offset, slice.size, cs.dataoff, kSuperBlobHeaderBytes);
    if (!head)
        return std::unexpected(head.error());
    if (u32(*head, 0, big) != kCsMagicEmbeddedSignature)
        return std::unexpected(ParseError::malformed);
    const std::uint64_t length = u32(*head, 4, big);
    const std::uint64_t count = u32(*head, 8, big);
    if (count > lim.max_superblob_count)
        return std::unexpected(ParseError::limit_exceeded);
    // The count is at most max_superblob_count, so the index size cannot overflow.
    const std::uint64_t index_end = kSuperBlobHeaderBytes + count * kBlobIndexBytes;
    if (length > cs.datasize || length < index_end)
        return std::unexpected(ParseError::malformed);
    if (count == 0)
        return std::optional<MachoSignature>{};
    auto index = slice_read(r, slice.offset, slice.size, cs.dataoff + kSuperBlobHeaderBytes,
                            static_cast<std::size_t>(count * kBlobIndexBytes));
    if (!index)
        return std::unexpected(index.error());
    std::optional<std::uint64_t> wrapper_at; // the first signature slot's blob, relative to the SuperBlob
    for (std::uint64_t i = 0; i < count; ++i) {
        const std::uint32_t type = u32(*index, i * kBlobIndexBytes, big);
        const std::uint64_t offset = u32(*index, i * kBlobIndexBytes + 4, big);
        if (offset > length || length - offset < kBlobHeaderBytes)
            return std::unexpected(ParseError::malformed); // a blob header must lie inside the SuperBlob
        if (type == kCsSlotSignature && !wrapper_at)
            wrapper_at = offset;
    }
    if (!wrapper_at)
        return std::optional<MachoSignature>{};
    auto blob = slice_read(r, slice.offset, slice.size, cs.dataoff + *wrapper_at, kBlobHeaderBytes);
    if (!blob)
        return std::unexpected(blob.error());
    if (u32(*blob, 0, big) != kCsMagicBlobWrapper)
        return std::unexpected(ParseError::malformed);
    const std::uint64_t blob_length = u32(*blob, 4, big);
    if (blob_length < kBlobHeaderBytes || blob_length > length - *wrapper_at)
        return std::unexpected(ParseError::malformed);
    if (blob_length == kBlobHeaderBytes)
        return std::optional<MachoSignature>{}; // an empty wrapper: an ad hoc signature
    // Inside the slice (checked above), which read_slices has put inside the file.
    const auto at = checked_add(slice.offset, cs.dataoff + *wrapper_at + kBlobHeaderBytes);
    if (!at)
        return std::unexpected(ParseError::malformed);
    return MachoSignature{*at, blob_length - kBlobHeaderBytes};
}

} // namespace macho_detail

// `thin_file_type`, when given, is cleared on entry and set to a THIN file's filetype as soon as its
// header is read, so a caller can still classify a file whose load commands do not parse. A universal
// file leaves it empty: each slice carries its own file_type.
[[nodiscard]] inline std::expected<MachoInfo, ParseError>
read_macho(const Source& src, const MachoLimits& lim = {}, ReadBudget budget = {},
           std::optional<std::uint32_t>* thin_file_type = nullptr) {
    Reader r(src, budget);
    return macho_detail::read_slices(r, lim, thin_file_type);
}

// The CMS SignedData of each slice's code signature, in slice order, as file ranges: one per slice
// that has a signature with a non-empty CMS blob. A slice with no LC_CODE_SIGNATURE, no data, no
// signature slot, or an ad hoc signature (an empty wrapper) adds nothing and is not an error. Errors
// are those of read_macho, plus: truncated for signature data outside its slice, malformed for an
// LC_CODE_SIGNATURE under 16 bytes, a SuperBlob or wrapper with the wrong magic or a length or
// offset outside its container, limit_exceeded for more than lim.max_superblob_count index
// entries. Unlike read_macho, a slice that fails fails the call: a signature is never reported as
// absent because its slice did not parse. A Source that throws, or an allocation that fails, reads
// as io: nothing escapes. One Reader serves the whole call.
[[nodiscard]] inline std::expected<std::vector<MachoSignature>, ParseError>
locate_macho_signatures(const Source& src, const MachoLimits& lim = {}, ReadBudget budget = {}) try {
    using namespace macho_detail;
    Reader r(src, budget);
    std::vector<std::optional<CodeSignature>> signatures;
    const auto info = read_slices(r, lim, nullptr, &signatures);
    if (!info)
        return std::unexpected(info.error());
    std::vector<MachoSignature> out;
    for (std::size_t i = 0; i < info->slices.size(); ++i) {
        const MachoSlice& slice = info->slices[i];
        if (slice.error)
            return std::unexpected(*slice.error);
        if (!signatures[i])
            continue;
        const auto found = locate_in_slice(r, slice, *signatures[i], lim);
        if (!found)
            return std::unexpected(found.error());
        if (*found)
            out.push_back(**found);
    }
    return out;
} catch (...) {
    return std::unexpected(ParseError::io); // a throwing Source, or an allocation failure
}

} // namespace yuzu::shared::binary_header
