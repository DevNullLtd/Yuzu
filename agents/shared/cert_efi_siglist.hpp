/**
 * cert_efi_siglist.hpp -- the UEFI signature lists (EFI_SIGNATURE_LIST) that Secure Boot and the shim keep in the
 * variables PK, KEK, db, dbx, MokListRT and MokListXRT, framed into their X.509 certificates. Pure and portable:
 * no I/O, no library, no allocation beyond the result; the bytes are the variable's data with its four attribute
 * octets already removed (agents/core/include/yuzu/agent/efi_variable_read.hpp does that).
 *
 * FORMAT (UEFI specification, "EFI_SIGNATURE_LIST"; all integers little-endian). A variable is zero or more lists
 * back to back. A list starts with a 28-octet header: the 16-octet type GUID, then the u32 list size (which
 * INCLUDES the header), the u32 header size (octets of type-specific header after the 28) and the u32 signature
 * size (octets of each entry). The entries follow the type-specific header, each `signature size` octets long: a
 * 16-octet owner GUID, then the entry's data. The GUIDs are stored with their first three fields little-endian
 * and the last eight octets in text order.
 *
 * WHAT IS READ. A list whose type is EFI_CERT_X509_GUID gives one entry per certificate (the owner GUID as text
 * and the certificate's bytes, a span into the input: this header frames and does not decode, so the extractor
 * reads each one as any other certificate). A list of a hash type (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 and
 * the three X509_SHA hash-of-certificate types, the revocations of a dbx) is counted: `hashes` is the number of
 * entries in such lists and no entry is made of one. A list of any other type, the raw RSA-2048 key lists
 * included (they hold a key and no certificate), is counted in `unknown_lists` and nothing is read from it.
 *
 * TOTALITY. Every size is checked against the octets that are left BEFORE it is used, in 64 bits, and the first
 * that does not fit clears `ok` and stops the walk, keeping what the lists before it gave:
 *   S1 fewer octets left than a list header;
 *   S2 a list size below the header or past the end;
 *   S3 a header size past the end of the list;
 *   S4 a list that holds entries and a signature size below 16 (zero included), or an entry area that is not a
 *      whole number of entries; a list with no entry area is empty, whatever its signature size says;
 *   S5 an X.509 entry with no certificate octets after its owner GUID;
 * A list is read whole or not at all: a list that fails S2 to S5 gives no entry. Each list is at least 28 octets,
 * so the walk always advances; the work is bounded by the input, a hash list is counted and not walked, and an
 * X.509 list by the budget. An empty input is `ok` with nothing in it.
 *
 * THE BUDGET. Each list is one step and each certificate one admitted object of the caller's Budget (cert_budget.hpp),
 * so the cap on certificates is the budget's (kMaxCertsPerSource). A refusal (the cap, the action's stop) stops the walk:
 * the entries before it are kept and `capped` is set. `ok` stays true, because what was read is well formed; `capped`
 * says that the rest of the input was not read, so a caller never takes the answer for the whole variable, and the
 * budget's `stopped()` says why.
 *
 * NOT DONE. No signature, owner or hash is verified; nothing here says a certificate is trusted or that a hash
 * revokes anything. A signature list is a list of public objects (certificates and hashes of them): no private
 * key is ever framed here.
 */
#pragma once

#include <cert_budget.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace yuzu::shared::cert::efi {

/// One X.509 entry of a signature list: its owner GUID as text and its certificate bytes, a view into the input.
struct SigEntry {
    std::string owner;
    std::span<const unsigned char> der;
};

struct SigLists {
    std::vector<SigEntry> x509;
    std::size_t hashes{};        ///< entries in lists of a hash type
    std::size_t unknown_lists{}; ///< lists of any other type, never read
    bool capped{};               ///< the budget refused with input left unread (see THE BUDGET)
    bool ok{};                   ///< every list read was framed (see TOTALITY); stays true when `capped`
};

namespace detail {

using Guid = std::array<unsigned char, 16>;

inline constexpr std::size_t kListHeaderBytes = 28;
inline constexpr std::size_t kGuidBytes = 16;

/// A GUID as it lies in a variable, from its text fields `a-b-c-d` (`d` is the last eight octets as written).
[[nodiscard]] constexpr Guid make_guid(std::uint32_t a, std::uint16_t b, std::uint16_t c, std::uint64_t d) noexcept {
    Guid g{};
    for (int i = 0; i < 4; ++i)
        g[static_cast<std::size_t>(i)] = static_cast<unsigned char>(a >> (8 * i));
    for (int i = 0; i < 2; ++i) {
        g[static_cast<std::size_t>(4 + i)] = static_cast<unsigned char>(b >> (8 * i));
        g[static_cast<std::size_t>(6 + i)] = static_cast<unsigned char>(c >> (8 * i));
    }
    for (int i = 0; i < 8; ++i)
        g[static_cast<std::size_t>(8 + i)] = static_cast<unsigned char>(d >> (8 * (7 - i)));
    return g;
}

inline constexpr Guid kCertX509 = make_guid(0xa5c059a1, 0x94e4, 0x4aa7, 0x87b5ab155c2bf072ULL);

inline constexpr std::array<Guid, 8> kHashTypes = {
    make_guid(0x826ca512, 0xcf10, 0x4ac9, 0xb187be01496631bdULL), // SHA-1
    make_guid(0x0b6e5233, 0xa65c, 0x44c9, 0x9407d9ab83bfc8bdULL), // SHA-224
    make_guid(0xc1c41626, 0x504c, 0x4092, 0xaca941f936934328ULL), // SHA-256
    make_guid(0xff3e5307, 0x9fd0, 0x48c9, 0x85f18ad56c701e01ULL), // SHA-384
    make_guid(0x093e0fae, 0xa6c4, 0x4f50, 0x9f1bd41e2b89c19aULL), // SHA-512
    make_guid(0x3bd2a492, 0x96c0, 0x4079, 0xb420fcf98ef103edULL), // X509_SHA256
    make_guid(0x7076876e, 0x80c2, 0x4ee6, 0xaad228b349a6865bULL), // X509_SHA384
    make_guid(0x446dbf63, 0x2502, 0x4cda, 0xbcfa2465d2b0fe9dULL), // X509_SHA512
};

[[nodiscard]] inline bool is_guid(std::span<const unsigned char> bytes, const Guid& g) noexcept {
    return std::equal(g.begin(), g.end(), bytes.begin());
}

[[nodiscard]] inline std::uint64_t le32(std::span<const unsigned char> p) noexcept {
    return static_cast<std::uint64_t>(p[0]) | static_cast<std::uint64_t>(p[1]) << 8 | static_cast<std::uint64_t>(p[2]) << 16 |
           static_cast<std::uint64_t>(p[3]) << 24;
}

/// `8-4-4-4-12` lowercase hex, the first three fields from their little-endian octets. Needs 16 octets.
[[nodiscard]] inline std::string guid_text(std::span<const unsigned char> p) {
    static constexpr char kDigits[] = "0123456789abcdef";
    static constexpr std::array<std::size_t, 16> kOrder = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < kOrder.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out += '-';
        out += kDigits[p[kOrder[i]] >> 4];
        out += kDigits[p[kOrder[i]] & 0xFu];
    }
    return out;
}

} // namespace detail

/// Frames `data` (the variable's bytes after its attribute octets) into signature lists. Total: any input gives an
/// answer, never a throw, an out-of-range read or an unbounded walk. The entries' `der` views point into `data`.
/// `budget` is the variable's (one container).
[[nodiscard]] inline SigLists parse_signature_lists(std::span<const unsigned char> data, Budget& budget) {
    using namespace detail;
    SigLists out;
    std::size_t at = 0;
    while (at < data.size()) {
        if (!budget.step()) { // the budget ended the walk: what was read is well formed, the rest is unread
            out.capped = true;
            out.ok = true;
            return out;
        }
        const auto rest = data.subspan(at);
        if (rest.size() < kListHeaderBytes) // S1
            return out;
        const std::uint64_t list_size = le32(rest.subspan(16)), header_size = le32(rest.subspan(20)),
                            sig_size = le32(rest.subspan(24));
        if (list_size < kListHeaderBytes || list_size > rest.size()) // S2
            return out;
        if (header_size > list_size - kListHeaderBytes) // S3
            return out;
        const std::uint64_t area = list_size - kListHeaderBytes - header_size;
        if (area != 0 && (sig_size < kGuidBytes || area % sig_size != 0)) // S4
            return out;
        const std::uint64_t count = area == 0 ? 0 : area / sig_size;
        const auto entries = rest.subspan(static_cast<std::size_t>(kListHeaderBytes + header_size), static_cast<std::size_t>(area));
        const auto type = rest.first(kGuidBytes);
        if (is_guid(type, kCertX509)) {
            if (count != 0 && sig_size == kGuidBytes) // S5
                return out;
            for (std::uint64_t i = 0; i < count; ++i) {
                const auto entry = entries.subspan(static_cast<std::size_t>(i * sig_size), static_cast<std::size_t>(sig_size));
                if (!budget.admit_object(entry.size() - kGuidBytes)) { // the cap on certificates, or the stop
                    out.capped = true;
                    out.ok = true;
                    return out;
                }
                out.x509.push_back({guid_text(entry), entry.subspan(kGuidBytes)});
            }
        } else if (std::ranges::any_of(kHashTypes, [&](const Guid& g) { return is_guid(type, g); })) {
            out.hashes += static_cast<std::size_t>(count);
        } else {
            ++out.unknown_lists;
        }
        at += static_cast<std::size_t>(list_size);
    }
    out.ok = true;
    return out;
}

} // namespace yuzu::shared::cert::efi
