/**
 * binary_version.hpp -- the version and product an executable's own header DECLARES, read through the
 * bounded PE, ELF and Mach-O readers (binary_header_*.hpp). Pure: STL plus those headers, no OS header, no
 * I/O of its own (every byte arrives through the caller's Source), nothing thrown out of it.
 *
 * Everything returned is declared by the file and its signature is never checked: a row built from it must
 * say so. The obligations the readers leave to their first consumer (#8264) are met here or by the one
 * caller (binary_version_read.cpp): a throwing or deadline-aware Source (below), one try/catch around the
 * reader call, a finite ReadBudget, the strings kept raw and bounded (the row formatter escapes them), a
 * reader error read as "unknown" and never as "none", and limit_exceeded kept apart from a malformed file.
 *
 * WHAT IS REPORTED. `version` and `product_name` are INDEPENDENT: each is present or absent on its own.
 * `outcome` ok means a recognised binary parsed, whatever it declares. A PE or Mach-O version of all zeros is
 * "none declared" (the linkers' default), never the version 0; an ELF SONAME tail of 0 (libfoo.so.0) is the
 * version 0.
 *   PE      version = the VS_FIXEDFILEINFO file version when the fixed block exists and is not 0.0.0.0, with
 *           the product version beside it; product_name = the first string table's ProductName whether or
 *           not a fixed block exists.
 *   Mach-O  version = the LC_ID_DYLIB current_version of the first slice that parsed, else its
 *           LC_SOURCE_VERSION; no product.
 *   ELF     version = the dotted-numeric tail of DT_SONAME after ".so." (libssl.so.3 gives 3); no product.
 *           An ELF with no numeric SONAME tail (every ordinary executable) declares none; e_type is not
 *           consulted, so any ELF that carries such a SONAME declares its tail.
 */
#pragma once

#include "binary_header_elf.hpp"
#include "binary_header_macho.hpp"
#include "binary_header_pe.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::binary_version {

namespace bh = yuzu::shared::binary_header;

/// Most components a declared version keeps (a Mach-O source version has five).
inline constexpr std::size_t kMaxVersionComponents = 5;
/// A product name over this is not kept: `product_name_over` records that the file declared one, so a caller
/// matching a product pattern reports the file as not judged instead of as a miss.
inline constexpr std::size_t kMaxProductNameBytes = 256;

/// How one read of one file ended. The adapter produces ok, not_binary, unreadable, limit_exceeded, malformed
/// and (extract_if_unchanged) changed; the rest are the opener's (binary_version_read.cpp).
enum class Outcome {
    ok,
    not_binary,
    not_regular,
    placeholder,
    absent,
    denied,
    changed,
    unreadable,
    limit_exceeded,
    malformed
};

enum class VersionSource { none, pe_fixed, pe_strings, macho_dylib, macho_source, elf_soname };

[[nodiscard]] constexpr std::string_view to_token(VersionSource s) noexcept {
    switch (s) {
    case VersionSource::none:
        return "none";
    case VersionSource::pe_fixed:
        return "pe_fixed";
    case VersionSource::pe_strings:
        return "pe_strings";
    case VersionSource::macho_dylib:
        return "macho_dylib";
    case VersionSource::macho_source:
        return "macho_source";
    case VersionSource::elf_soname:
        return "elf_soname";
    }
    return "none";
}

struct BinaryVersionFacts {
    Outcome outcome{Outcome::unreadable};
    VersionSource source{VersionSource::none}; ///< where `version` (or, with none, the product name) came from
    std::vector<std::uint32_t> version;         ///< empty: the file declares none
    std::vector<std::uint32_t> product_version; ///< empty: none (PE only)
    std::string product_name;                   ///< empty: none (PE only); raw, at most kMaxProductNameBytes
    bool product_name_over{false};              ///< a ProductName over kMaxProductNameBytes was declared, not kept
};

namespace detail {

[[nodiscard]] inline bool nonzero(const std::vector<std::uint32_t>& v) noexcept {
    return std::ranges::any_of(v, [](std::uint32_t c) { return c != 0; });
}

/// The components when they declare something, else none.
[[nodiscard]] inline std::vector<std::uint32_t> declared(std::vector<std::uint32_t> v) {
    return nonzero(v) ? std::move(v) : std::vector<std::uint32_t>{};
}

/// "3", "1.2.3": 1 to kMaxVersionComponents digit groups of at most nine digits, no empty group.
[[nodiscard]] inline std::vector<std::uint32_t> dotted_numeric(std::string_view s) {
    std::vector<std::uint32_t> out;
    std::size_t at = 0;
    while (at <= s.size()) {
        const std::size_t dot = (std::min)(s.find('.', at), s.size());
        const std::string_view group = s.substr(at, dot - at);
        if (group.empty() || group.size() > 9 || out.size() == kMaxVersionComponents ||
            !std::ranges::all_of(group, [](char c) { return c >= '0' && c <= '9'; }))
            return {};
        std::uint32_t n = 0;
        for (const char c : group)
            n = n * 10 + static_cast<std::uint32_t>(c - '0');
        out.push_back(n);
        at = dot + 1;
    }
    return out;
}

/// The version a shared object's SONAME declares: the dotted-numeric tail after ".so.".
[[nodiscard]] inline std::vector<std::uint32_t> soname_version(std::string_view soname) {
    const std::size_t at = soname.find(".so.");
    return at == std::string_view::npos ? std::vector<std::uint32_t>{} : dotted_numeric(soname.substr(at + 4));
}

/// X.Y.Z of the 16.8.8 packing of a Mach-O version word.
[[nodiscard]] inline std::vector<std::uint32_t> macho_dylib_version(std::uint32_t v) {
    return {v >> 16, (v >> 8) & 0xFFu, v & 0xFFu};
}

/// A.B.C.D.E of the 24.10.10.10.10 packing of LC_SOURCE_VERSION.
[[nodiscard]] inline std::vector<std::uint32_t> macho_source_version(std::uint64_t v) {
    return {static_cast<std::uint32_t>(v >> 40), static_cast<std::uint32_t>((v >> 30) & 0x3FFu),
            static_cast<std::uint32_t>((v >> 20) & 0x3FFu), static_cast<std::uint32_t>((v >> 10) & 0x3FFu),
            static_cast<std::uint32_t>(v & 0x3FFu)};
}

[[nodiscard]] inline Outcome outcome_of(bh::ParseError e) noexcept {
    switch (e) {
    case bh::ParseError::io:
        return Outcome::unreadable;
    case bh::ParseError::limit_exceeded:
        return Outcome::limit_exceeded;
    case bh::ParseError::truncated:
    case bh::ParseError::malformed:
        return Outcome::malformed;
    case bh::ParseError::not_this_format:
        return Outcome::not_binary;
    }
    return Outcome::unreadable;
}

enum class Kind { pe, elf, macho, other };

[[nodiscard]] inline Kind kind_of(std::string_view magic) noexcept {
    if (magic.starts_with("MZ"))
        return Kind::pe;
    if (magic.starts_with("\x7f"
                          "ELF"))
        return Kind::elf;
    if (magic.size() < 4)
        return Kind::other;
    const auto be = static_cast<std::uint32_t>(
        (static_cast<unsigned char>(magic[0]) << 24) | (static_cast<unsigned char>(magic[1]) << 16) |
        (static_cast<unsigned char>(magic[2]) << 8) | static_cast<unsigned char>(magic[3]));
    namespace md = bh::macho_detail;
    for (const std::uint32_t m : {md::kMhMagic, md::kMhMagic64, md::kMhCigam, md::kMhCigam64, md::kFatMagic,
                                  md::kFatMagic64})
        if (be == m)
            return Kind::macho;
    return Kind::other;
}

inline void from_pe(const bh::PeVersionInfo& pe, BinaryVersionFacts& out) {
    if (pe.has_fixed) {
        out.version = declared({pe.file_version.begin(), pe.file_version.end()});
        // The product version is kept beside a declared file version only: a pe_strings row carries neither.
        if (!out.version.empty())
            out.product_version = declared({pe.product_version.begin(), pe.product_version.end()});
    }
    if (!pe.string_tables.empty())
        for (const auto& [key, value] : pe.string_tables.front().strings)
            if (key == "ProductName") {
                if (value.size() <= kMaxProductNameBytes)
                    out.product_name = value;
                else
                    out.product_name_over = true;
                break;
            }
    out.source = !out.version.empty() ? VersionSource::pe_fixed
                                      : (!out.product_name.empty() ? VersionSource::pe_strings : VersionSource::none);
}

inline void from_elf(const bh::ElfInfo& elf, BinaryVersionFacts& out) {
    // No zero rule here, on purpose: a SONAME is text someone wrote, so libfoo.so.0 declares 0.
    out.version = soname_version(elf.soname);
    if (!out.version.empty())
        out.source = VersionSource::elf_soname;
}

/// False when every slice failed (a static archive, a damaged file): nothing was read from it.
[[nodiscard]] inline bool from_macho(const bh::MachoInfo& info, BinaryVersionFacts& out) {
    const auto slice = std::ranges::find_if(info.slices, [](const bh::MachoSlice& s) { return !s.error; });
    if (slice == info.slices.end())
        return false;
    if (slice->id_dylib)
        out.version = declared(macho_dylib_version(slice->id_dylib->current_version));
    if (!out.version.empty()) {
        out.source = VersionSource::macho_dylib;
    } else if (slice->source_version) {
        out.version = declared(macho_source_version(*slice->source_version));
        if (!out.version.empty())
            out.source = VersionSource::macho_source;
    }
    return true;
}

} // namespace detail

/// The version and product `src` declares. `src.size` is the opened file's own size and `budget` stays
/// finite. Never throws: a throw out of the Source or the reader is `unreadable`. A Source whose read_at
/// answers nullopt once a deadline has passed is how the caller bounds the time (the readers are clock-free).
[[nodiscard]] inline BinaryVersionFacts extract_binary_version(const bh::Source& src,
                                                               const bh::ReadBudget& budget = {}) {
    BinaryVersionFacts out;
    try {
        if (src.size < 2 || !src.read_at) {
            out.outcome = src.size < 2 ? Outcome::not_binary : Outcome::unreadable;
            return out;
        }
        const auto magic = src.read_at(0, static_cast<std::size_t>(std::min<std::uint64_t>(src.size, 4)));
        if (!magic) {
            out.outcome = Outcome::unreadable;
            return out;
        }
        out.outcome = Outcome::ok;
        switch (detail::kind_of(*magic)) {
        case detail::Kind::pe: {
            const auto pe = bh::read_pe_version(src, {}, budget);
            if (!pe)
                out.outcome = detail::outcome_of(pe.error());
            else
                detail::from_pe(*pe, out);
            break;
        }
        case detail::Kind::elf: {
            const auto elf = bh::read_elf(src, {}, budget);
            if (!elf)
                out.outcome = detail::outcome_of(elf.error());
            else if (elf->dynamic_unreadable) // never "declares none": the dynamic section was not read
                out.outcome = Outcome::unreadable;
            else
                detail::from_elf(*elf, out);
            break;
        }
        case detail::Kind::macho: {
            const auto macho = bh::read_macho(src, {}, budget);
            if (!macho)
                out.outcome = detail::outcome_of(macho.error());
            else if (!detail::from_macho(*macho, out))
                out.outcome = Outcome::malformed;
            break;
        }
        case detail::Kind::other:
            out.outcome = Outcome::not_binary;
            break;
        }
        if (out.outcome != Outcome::ok)
            out = BinaryVersionFacts{.outcome = out.outcome}; // nothing declared is kept from a failed parse
    } catch (...) {
        out = BinaryVersionFacts{.outcome = Outcome::unreadable};
    }
    return out;
}

/// extract_binary_version over a Source that records every range the parse consumed (so at most the default
/// ReadBudget of bytes is held), then the torn-read checks (#8264), in this order: (1) every recorded range is
/// read a second time through `src` (so under its deadline) and compared byte for byte, a differing byte
/// answers `changed` and a second read that fails answers `unreadable`; (2) ONE question to the caller, was the
/// file unchanged (its size and time) while it was read, false answers `changed`. A `changed` answer discards
/// everything: a torn read declares nothing. A throw from the Source or the question answers `unreadable`.
/// Both checks run whatever the parse said, so a file rewritten under a failing parse (a torn magic included,
/// which reads as not_binary) is `changed`, never `malformed` or a clean skip. Limit: two identical reads show
/// the bytes stood together at one instant. A file caught half-way through an in-place rewrite is reported as it
/// stood, and the next search corrects it; closing that needs a deny-write share mode, which would lock the file.
template <class Unchanged>
[[nodiscard]] BinaryVersionFacts extract_if_unchanged(const bh::Source& src, Unchanged&& unchanged) {
    struct Range {
        std::uint64_t offset;
        std::size_t len;
        std::string bytes;
    };
    std::vector<Range> ranges;
    const bh::Source recording{[&](std::uint64_t offset, std::size_t len) {
                                   auto got = src.read_at(offset, len);
                                   if (got)
                                       ranges.push_back({offset, len, *got});
                                   return got;
                               },
                               src.size};
    BinaryVersionFacts out = extract_binary_version(recording);
    try {
        for (const Range& r : ranges) {
            const auto again = src.read_at(r.offset, r.len);
            if (!again)
                return BinaryVersionFacts{.outcome = Outcome::unreadable};
            if (*again != r.bytes)
                return BinaryVersionFacts{.outcome = Outcome::changed};
        }
        if (!unchanged())
            return BinaryVersionFacts{.outcome = Outcome::changed};
    } catch (...) {
        return BinaryVersionFacts{.outcome = Outcome::unreadable};
    }
    return out;
}

} // namespace yuzu::shared::binary_version
