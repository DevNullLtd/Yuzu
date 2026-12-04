// certificates_win_blob.hpp -- the pure parser of a Windows serialized certificate store element (the blob a
// `SystemCertificates\<store>\Certificates\<thumbprint>` file holds on disk), and the mapping of a Windows
// certificate property onto the discover property rows, for the certificates `discover` action (ADR-3010).
//
// A blob is a series of elements: `DWORD property id`, `DWORD encoding` (1), `DWORD length`, `length` bytes,
// little-endian. The certificate element (id 32, CERT_CERT_PROP_ID) holds the DER; every other element is a
// property, read under the same readable rule as the live store (win_cert_store_read.hpp's cert_prop_readable:
// a key handle, a transfer or smart-card data is never returned) and the same bound (64 KiB; a larger one is
// returned with its real length and no value). The key provider information (id 2) is not copied raw; its
// presence is the key association. Every length is checked against what remains; a truncated element ends the
// parse and says so. Nothing here reads a file, opens a key or calls a Windows API.
#pragma once

#include <cert_object.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace yuzu::certificates_win {

namespace sc = ::yuzu::shared::cert;
namespace wcs = ::yuzu::agent::win;

inline constexpr std::uint32_t kCertElementId = 32; // CERT_CERT_PROP_ID
inline constexpr std::uint32_t kCrlElementId = 33;  // CERT_CRL_PROP_ID
inline constexpr std::uint32_t kCtlElementId = 34;  // CERT_CTL_PROP_ID
inline constexpr std::size_t kMaxBlobProps = 64;

struct BlobProp {
    std::uint32_t id = 0;
    std::uint32_t real_len = 0;
    bool over_bound = false;
    std::vector<unsigned char> bytes;
};

struct Blob {
    std::vector<unsigned char> der;      ///< the certificate element, when there is one
    std::vector<BlobProp> props;         ///< readable properties but the key provider information
    bool key_prov_info_present = false;
    bool truncated = false;              ///< an element ran past the end of the blob
    bool props_cut = false;              ///< more than kMaxBlobProps properties: the rest were not read
    bool has_cert = false;
};

[[nodiscard]] inline std::uint32_t le32(std::span<const unsigned char> b, std::size_t at) noexcept {
    return static_cast<std::uint32_t>(b[at]) | (static_cast<std::uint32_t>(b[at + 1]) << 8) |
           (static_cast<std::uint32_t>(b[at + 2]) << 16) | (static_cast<std::uint32_t>(b[at + 3]) << 24);
}

[[nodiscard]] inline Blob parse_blob(std::span<const unsigned char> bytes) {
    Blob out;
    std::size_t at = 0;
    while (bytes.size() - at >= 12) {
        const std::uint32_t id = le32(bytes, at);
        const std::uint32_t len = le32(bytes, at + 8);
        at += 12;
        if (len > bytes.size() - at) {
            out.truncated = true;
            return out;
        }
        const auto data = bytes.subspan(at, len);
        at += len;
        if (id == kCertElementId) {
            if (!out.has_cert) {
                out.der.assign(data.begin(), data.end());
                out.has_cert = true;
            }
        } else if (id == kCrlElementId || id == kCtlElementId) {
            continue; // not a certificate property
        } else if (id == wcs::prop_id::kKeyProvInfo) {
            out.key_prov_info_present = true;
        } else if (wcs::cert_prop_readable(id)) {
            if (out.props.size() >= kMaxBlobProps) {
                out.props_cut = true;
                continue;
            }
            BlobProp p;
            p.id = id;
            p.real_len = len;
            if (len > wcs::kMaxCertPropBytes)
                p.over_bound = true;
            else
                p.bytes.assign(data.begin(), data.end());
            out.props.push_back(std::move(p));
        }
    }
    if (at != bytes.size())
        out.truncated = true; // trailing bytes too short for an element header
    return out;
}

// ---- the property mapping (shared by the live store and the on-disk blob) ----

namespace detail {

/// UTF-16LE (a Windows string property) as UTF-8; a trailing NUL is dropped.
[[nodiscard]] inline std::string utf16le_text(std::span<const unsigned char> b) {
    std::vector<unsigned char> be;
    for (std::size_t i = 0; i + 1 < b.size(); i += 2) {
        be.push_back(b[i + 1]);
        be.push_back(b[i]);
    }
    while (be.size() >= 2 && be[be.size() - 1] == 0 && be[be.size() - 2] == 0)
        be.resize(be.size() - 2);
    const auto text = sc::der::to_utf8(sc::der::kBmp, be);
    return text ? *text : "#" + sc::der::hex(b);
}

[[nodiscard]] inline sc::Prop make_prop(std::string key, sc::FieldType t, std::string value) {
    const std::size_t n = value.size();
    return {std::move(key), t, std::move(value), n, false};
}

/// A FILETIME (100 ns ticks since 1601) as RFC 3339, or nothing.
[[nodiscard]] inline std::optional<std::string> filetime_text(std::span<const unsigned char> b) {
    if (b.size() != 8)
        return std::nullopt;
    std::uint64_t ticks = 0;
    for (int i = 7; i >= 0; --i)
        ticks = (ticks << 8) | b[static_cast<std::size_t>(i)];
    constexpr std::uint64_t kEpochDiff = 11644473600ull; // seconds from 1601 to 1970
    const std::uint64_t secs = ticks / 10000000ull;
    if (secs < kEpochDiff || secs - kEpochDiff > 253402300799ull)
        return std::nullopt;
    return sc::der::rfc3339_from_epoch(static_cast<std::int64_t>(secs - kEpochDiff));
}

} // namespace detail

/// One readable property as the prop row(s) it becomes: the listed ids by name, an unlisted id as
/// `win.prop.<id>` with its raw value as hex; an over-bound property with its real length and no value.
[[nodiscard]] inline std::vector<sc::Prop> map_property(std::uint32_t id, std::span<const unsigned char> bytes,
                                                        std::uint32_t real_len, bool over_bound) {
    std::vector<sc::Prop> out;
    const auto raw = [&](std::string key) {
        if (over_bound)
            return sc::Prop{std::move(key), sc::FieldType::bytes, {}, real_len, true};
        return sc::Prop{std::move(key), sc::FieldType::bytes, sc::der::hex(bytes), bytes.size(), false};
    };
    switch (id) {
    case 11: // CERT_FRIENDLY_NAME_PROP_ID
    case 13: // CERT_DESCRIPTION_PROP_ID
        if (over_bound)
            out.push_back({id == 11 ? "win.friendly_name" : "win.description", sc::FieldType::text, {}, real_len, true});
        else
            out.push_back(detail::make_prop(id == 11 ? "win.friendly_name" : "win.description", sc::FieldType::text,
                                            detail::utf16le_text(bytes)));
        break;
    case 19: // CERT_ARCHIVED_PROP_ID: present means archived
        out.push_back(detail::make_prop("win.archived", sc::FieldType::boolean, "true"));
        break;
    case 9: out.push_back(raw("win.eku_prop")); break;          // CERT_ENHKEY_USAGE_PROP_ID
    case 20: out.push_back(raw("win.key_identifier")); break;   // CERT_KEY_IDENTIFIER_PROP_ID
    case 21: out.push_back(raw("win.auto_enroll")); break;      // CERT_AUTO_ENROLL_PROP_ID
    case 27: // CERT_DATE_STAMP_PROP_ID: when the store recorded the certificate
        if (const auto t = over_bound ? std::nullopt : detail::filetime_text(bytes))
            out.push_back(detail::make_prop("occ.added", sc::FieldType::time, *t));
        else
            out.push_back(raw("win.prop.27"));
        break;
    default: out.push_back(raw("win.prop." + std::to_string(id))); break;
    }
    return out;
}

} // namespace yuzu::certificates_win
