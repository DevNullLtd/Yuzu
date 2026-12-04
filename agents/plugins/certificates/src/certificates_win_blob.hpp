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
//
// The second half is the Windows shell's decisions as pure functions over plain data, so they run in the unit
// suites of every OS: the mapping of one store context onto an occurrence, of a blob file onto an object, of a
// store-open error onto a coverage status, and the plan of the profile stores (which profile's `My` store is
// read from disk, and which profile is reported instead). certificates_discover_win.cpp reads the registry
// and the stores and hands the answers over.
#pragma once

#include "certificates_discover.hpp"

#include <cert_object.hpp>
#include <user_profile_model.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_win {

namespace sc = ::yuzu::shared::cert;
namespace wcs = ::yuzu::agent::win;
namespace cd = ::yuzu::certificates_discover;

inline constexpr std::uint32_t kCertElementId = 32; // CERT_CERT_PROP_ID
inline constexpr std::uint32_t kCrlElementId = 33;  // CERT_CRL_PROP_ID
inline constexpr std::uint32_t kCtlElementId = 34;  // CERT_CTL_PROP_ID
inline constexpr std::size_t kMaxBlobProps = wcs::kMaxCertProps; // the live store's cap: one number for both reads

// The agent-core reader and the row layer each state the same bounds; a change to one that is not made to the
// other must fail the build, not drift (a property over 64 KiB is a prop row with no value; an object over
// 4 MiB is reported skipped).
static_assert(wcs::kMaxCertPropBytes == sc::kMaxPropBytes, "the store reader and the row layer bound a property alike");
static_assert(wcs::kMaxCertObjectBytes == sc::kMaxObjectBytes, "the store reader and the row layer bound an object alike");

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

// ---- the shell's mappings ----

/// The properties and key answer of one live store context: every readable property, the flattened key provider
/// (`win.key_prov.*`, only when the context carries the key provider information), and one key answer,
/// `present` with its provider name or `none`.
inline void live_props(const wcs::CertStoreItem& item, sc::Occurrence& occ) {
    for (const wcs::CertStoreProp& p : item.props)
        for (auto& prop : map_property(p.id, p.bytes, p.real_len, p.over_bound))
            occ.props.push_back(std::move(prop));
    const auto text = [&](const char* key, std::string value) {
        const std::size_t n = value.size();
        occ.props.push_back({key, sc::FieldType::text, std::move(value), n, false});
    };
    const auto number = [&](const char* key, std::uint32_t v) {
        const std::string t = std::to_string(v);
        occ.props.push_back({key, sc::FieldType::integer, t, t.size(), false});
    };
    if (item.key_prov_info_present) {
        if (!item.key_provider.empty())
            text("win.key_prov.provider", item.key_provider);
        if (!item.key_container.empty())
            text("win.key_prov.container", item.key_container);
        if (item.key_type)
            number("win.key_prov.type", *item.key_type);
        if (item.key_spec)
            number("win.key_prov.key_spec", *item.key_spec);
    }
    for (auto& p : cd::key_answer(item.key_prov_info_present ? "present" : "none", item.key_provider))
        occ.props.push_back(std::move(p));
}

/// Where a system store sits: the columns every occurrence of it carries.
struct StoreIdentity {
    std::string kind;      ///< machine, user, service, policy or enterprise
    std::string source_id; ///< `win:<location>\\<store>`
    std::string store_id;  ///< `<location>\\<store>`, the canonical store id
    std::string user;      ///< the SID of a Users store
    std::string container; ///< the service of a Services store
};

[[nodiscard]] inline StoreIdentity store_identity(wcs::CertStoreLocation location, std::string_view kind,
                                                  const std::string& system_name) {
    const wcs::CertStoreName parts = wcs::split_cert_store_name(location, system_name);
    StoreIdentity id;
    id.kind = std::string(kind);
    id.store_id = std::string(wcs::cert_store_location_name(location)) + "\\" + system_name;
    id.source_id = "win:" + id.store_id;
    if (location == wcs::CertStoreLocation::Users)
        id.user = parts.principal;
    else if (location == wcs::CertStoreLocation::Services)
        id.container = parts.principal;
    return id;
}

/// One context of a system store as a keyed item.
[[nodiscard]] inline cd::KeyedItem store_item(const wcs::CertStoreItem& it, const StoreIdentity& where) {
    cd::KeyedItem k;
    k.id = it.id;
    k.der.assign(it.der.begin(), it.der.end());
    k.der_len = it.der_len;
    k.over_object_bound = it.over_object_bound;
    k.dup_index = it.dup_index;
    k.occ.source_kind = where.kind;
    k.occ.source_id = where.source_id;
    k.occ.store_id = where.store_id;
    k.occ.store_or_path = where.store_id;
    k.occ.discriminator = std::to_string(it.dup_index);
    k.occ.user = where.user;
    k.occ.container = where.container;
    live_props(it, k.occ);
    return k;
}

/// What a failed store open or enumeration is, as a coverage status. ERROR_FILE_NOT_FOUND (2) from the
/// existing-only open, or from the enumeration of a location with no stores, is the system saying there is
/// nothing there: complete, absent. 5 is a refusal. CryptoAPI answers some opens (a per-user SmartCardRoot
/// store, measured on Windows 11) as the HRESULT of the same code (0x80070005), which is read as the code.
[[nodiscard]] inline cd::SourceStatus open_status(std::uint32_t win_error) {
    if ((win_error & 0xFFFF0000u) == 0x80070000u) // HRESULT_FROM_WIN32
        win_error &= 0xFFFFu;
    if (win_error == 2)
        return {"complete", "absent"};
    return {"inaccessible", win_error == 5 ? "permission_denied" : "open_failed"};
}

/// An on-disk store element as an object with its properties and the ONE key answer the blob itself gives (the
/// key provider information is present in the element or it is not), and the gaps the parse met: a truncated
/// element, and properties cut at kMaxBlobProps.
[[nodiscard]] inline cd::ParsedFile parse_blob_file(std::span<const unsigned char> bytes) {
    cd::ParsedFile out;
    const Blob blob = parse_blob(bytes);
    if (blob.truncated)
        out.gaps.push_back({"partial", "unreadable_file"});
    if (blob.props_cut)
        out.gaps.push_back({"partial", "walk_budget"});
    if (!blob.has_cert)
        return out;
    cd::FileObject o;
    o.der = blob.der;
    for (const BlobProp& p : blob.props)
        for (auto& prop : map_property(p.id, p.bytes, p.real_len, p.over_bound))
            o.props.push_back(std::move(prop));
    for (auto& p : cd::key_answer(blob.key_prov_info_present ? "present" : "none"))
        o.props.push_back(std::move(p));
    out.objects.push_back(std::move(o));
    return out;
}

// ---- the profile plan ----

/// What the registry said about the profiles, as plain data.
struct ProfileFacts {
    bool list_ok = false;   ///< ProfileList opened
    bool truncated = false; ///< the cap dropped a profile
    struct Record {
        std::string sid;
        std::string image_path; ///< native form (`C:\\Users\\x`)
        bool path_unreadable = false;
    };
    std::vector<Record> records;
    std::vector<std::string> failed_sids; ///< a SID key that could not be opened
    std::vector<std::string> hku_names;   ///< the subkeys of HKEY_USERS, a listing known to be complete
    /// The SIDs that have a store in the Users location, from the names this plan itself read: the live Users
    /// sources cover exactly these profiles.
    std::vector<std::string> users_store_sids;
};

/// One thing the plan does for a profile: read its `My` store from disk (`native_root` set), or report why not
/// (`status`, a coverage row with no read).
struct ProfileStep {
    std::string id;
    std::string sid;
    std::string native_root; ///< the profile directory, native form; empty for a step that reads nothing
    cd::SourceStatus status;
};

/// A drive-letter path with no `..` component: the only shape a profile root may have (it is never resolved
/// again by the walker, so a planted `..` would walk outside the profile).
[[nodiscard]] inline bool plain_absolute_native_path(std::string_view p) {
    if (p.size() < 3 || !std::isalpha(static_cast<unsigned char>(p[0])) || p[1] != ':' || (p[2] != '\\' && p[2] != '/'))
        return false;
    std::size_t at = 0;
    while (at <= p.size()) {
        const std::size_t sep = p.find_first_of("\\/", at);
        const std::string_view part = p.substr(at, (sep == std::string_view::npos ? p.size() : sep) - at);
        if (part == "..")
            return false;
        if (sep == std::string_view::npos)
            break;
        at = sep + 1;
    }
    return true;
}

/// The profile stores of this host. A loaded hive's `My` store belongs to the live Users location, but only a
/// profile whose SID that location's names actually carry is skipped: a hive HKEY_USERS calls loaded that the
/// Users listing did not carry (a logon between the two reads) is read from disk and reported. Every profile
/// that is not read says why: no silent skip of a list that was cut, a key or path that could not be read, an
/// empty path, or a path that is not a plain absolute one.
[[nodiscard]] inline std::vector<ProfileStep> plan_profiles(const ProfileFacts& f) {
    std::vector<ProfileStep> out;
    const auto row = [&](std::string id, std::string sid, cd::SourceStatus st) {
        out.push_back({std::move(id), std::move(sid), {}, std::move(st)});
    };
    if (!f.list_ok) {
        row("win:profiles", {}, {"inaccessible", "read_failed"});
        return out;
    }
    if (f.truncated)
        row("win:profiles:names", {}, {"partial", "walk_budget"});
    for (const std::string& sid : f.failed_sids)
        row("win:profile:" + sid, sid, {"inaccessible", "read_failed"});
    for (const ProfileFacts::Record& rec : f.records) {
        if (yuzu::profiles::is_system_sid(rec.sid))
            continue; // a service account: the Services locations are its stores
        const std::string my = "win:profile:" + rec.sid + ":My";
        if (rec.path_unreadable) {
            row(my, rec.sid, {"inaccessible", "read_failed"});
            continue;
        }
        if (rec.image_path.empty()) { // the registry names no profile directory: nothing on disk to read
            row(my, rec.sid, {"complete", "absent"});
            continue;
        }
        if (!plain_absolute_native_path(rec.image_path)) {
            row(my, rec.sid, {"not_attempted", "unreadable_directory"});
            continue;
        }
        const auto state = yuzu::profiles::classify_hive_state(rec.sid, f.hku_names);
        const bool covered = state == yuzu::profiles::HiveState::loaded &&
                             std::ranges::find(f.users_store_sids, rec.sid) != f.users_store_sids.end();
        if (covered)
            continue; // the live Users location reads its stores
        out.push_back({my, rec.sid, rec.image_path, {}});
        row("win:profile:" + rec.sid + ":hive_stores", rec.sid,
            state == yuzu::profiles::HiveState::not_loaded ? cd::SourceStatus{"not_attempted", "profile_hive_not_loaded"}
                                                           : cd::SourceStatus{"partial", "store_changed_during_read"});
    }
    return out;
}

} // namespace yuzu::certificates_win
