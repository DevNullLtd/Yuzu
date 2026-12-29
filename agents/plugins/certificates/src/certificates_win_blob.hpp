// certificates_win_blob.hpp -- the Windows decisions of the certificates `discover` action (ADR-3010) as pure
// functions over plain data, so they run in the unit suites of every OS: the mapping of a Windows certificate
// property onto the discover property rows (map_property), of one live store context onto an occurrence
// (live_props, store_item, store_identity), of a store-open error onto a coverage status (open_status), and the
// plan of the profile sources (plan_profiles: which profile is reported and why). Nothing here reads a file,
// opens a key or calls a Windows API; certificates_discover_win.cpp reads the registry and the stores and hands
// the answers over.
#pragma once

#include "certificates_discover.hpp"

#include <cert_object.hpp>
#include <user_profile_model.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_win {

namespace sc = ::yuzu::shared::cert;
namespace wcs = ::yuzu::agent::win;
namespace cd = ::yuzu::certificates_discover;

// The agent-core reader and the row layer each state the same bounds; a change to one that is not made to the
// other must fail the build, not drift (a property over 64 KiB is kept whole while the certificate's long properties
// total at most 4 MiB; an object over 4 MiB is delivered in pieces up to 16 MiB).
static_assert(wcs::kMaxCertPropBytes == sc::kMaxPropBytes, "the store reader and the row layer bound a property alike");
static_assert(wcs::kMaxCertPiecedPropBytes == sc::kMaxPiecedPropBytes,
              "the store reader and the row layer bound the long properties of one certificate alike");
static_assert(wcs::kMaxCertObjectBytes == sc::kMaxObjectBytes, "the store reader and the row layer bound an object alike");
static_assert(wcs::kMaxCertPiecedBytes == sc::kMaxPiecedObjectBytes && wcs::kCertPieceBytes == sc::kPieceBytes,
              "the store reader and the row layer deliver an object in pieces of one size under one ceiling");

// ---- the property mapping ----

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
/// `win.prop.<id>` with its raw value as hex up to 64 KiB (sc::fitted_prop: a longer one is kept whole, as raw octets,
/// while `kept`, the bytes of long values the certificate already holds, leaves room); a property the reader refused
/// (`over_bound`) or that does not fit within the ceiling keeps its real length and no value. A text property is ruled on its UTF-8 text.
[[nodiscard]] inline std::vector<sc::Prop> map_property(std::uint32_t id, std::span<const unsigned char> bytes,
                                                        std::uint32_t real_len, bool over_bound, std::uint64_t& kept) {
    std::vector<sc::Prop> out;
    const auto raw = [&](std::string key) {
        if (over_bound)
            return sc::Prop{std::move(key), sc::FieldType::bytes, {}, real_len, true};
        return sc::fitted_prop(std::move(key), sc::FieldType::bytes,
                               {reinterpret_cast<const char*>(bytes.data()), bytes.size()}, kept);
    };
    switch (id) {
    case 11: // CERT_FRIENDLY_NAME_PROP_ID
    case 13: // CERT_DESCRIPTION_PROP_ID
        if (over_bound)
            out.push_back({id == 11 ? "win.friendly_name" : "win.description", sc::FieldType::text, {}, real_len, true});
        else
            out.push_back(sc::fitted_prop(id == 11 ? "win.friendly_name" : "win.description", sc::FieldType::text,
                                          detail::utf16le_text(bytes), kept));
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
    std::uint64_t kept = 0; // bytes of the long values of this certificate kept so far
    for (const wcs::CertStoreProp& p : item.props)
        for (auto& prop : map_property(p.id, p.bytes, p.real_len, p.over_bound, kept))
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
    cd::KeyedItem k = cd::keyed_item_of(it, where.kind, where.source_id, where.store_id);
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
        return {cd::CoverageState::complete, "absent"};
    return {cd::CoverageState::inaccessible, win_error == 5 ? cd::Reason{"permission_denied"} : cd::Reason{"open_failed"}};
}

/// The one coverage row a store location makes from its name listing, or nullopt when its stores are to be opened: a
/// listing the system failed (open_status), and a listing that ended with no store name and was not cut, whichever way the
/// API reported it (an error 2 or an empty answer): the system saying nothing is there, complete, absent. A cut listing
/// with no name is not that: it is the location's `:names` row alone.
[[nodiscard]] inline std::optional<cd::SourceStatus> location_status(std::uint32_t win_error, bool truncated,
                                                                      std::size_t name_count) {
    if (win_error != 0)
        return open_status(win_error);
    if (name_count == 0 && !truncated)
        return cd::SourceStatus{cd::CoverageState::complete, "absent"};
    return std::nullopt;
}

/// What one store location's name listing makes of the plan: the status-only sources it adds (a failed or empty
/// listing is one coverage row, a cut one a `:names` row beside its stores) and whether its stores are opened. The one
/// rule the discover plan and the delete lookup share, so the two never read a location differently.
struct LocationListing {
    std::vector<cd::Source> status;
    bool open_stores = false;
};

[[nodiscard]] inline LocationListing location_listing(const std::string& location_name, const std::string& kind,
                                                      const wcs::CertStoreNames& names) {
    LocationListing out;
    const std::string id = "win:" + location_name;
    if (const auto gap = cd::bounded_gap(names.status)) {
        out.status.push_back(cd::status_source(id, kind, *gap));
        return out;
    }
    if (const auto row = location_status(names.win_error, names.truncated, names.names.size())) {
        out.status.push_back(cd::status_source(id, kind, *row));
        return out;
    }
    if (names.truncated)
        out.status.push_back(cd::status_source(id + ":names", kind, {cd::CoverageState::partial, "walk_budget"}));
    out.open_stores = true;
    return out;
}

// ---- the profile plan ----

/// A ProfileList walk read every profile when it ended on ERROR_NO_MORE_ITEMS (259), or stopped at the cap
/// (last_rc 0) and the one extra probe found nothing further (probe_rc 259). Any other end is a registry
/// error mid-walk: the profiles after it were never listed. The echo plugin's rule without its root term,
/// which `list_ok` already carries.
[[nodiscard]] constexpr bool profile_walk_complete(long last_rc, long probe_rc) {
    return last_rc == 259 || (last_rc == 0 && probe_rc == 259);
}

/// What the registry said about the profiles, as plain data.
struct ProfileFacts {
    bool list_ok = false;       ///< ProfileList opened
    bool walk_complete = false; ///< the walk ended at the real end of the list (false fails closed)
    bool truncated = false;     ///< the cap dropped a profile
    struct Record {
        std::string sid;
    };
    std::vector<Record> records;
    std::vector<std::string> hku_names; ///< the subkeys of HKEY_USERS, a listing known to be complete
    /// The SIDs that have a store in the Users location, from the names this plan itself read: the live Users
    /// sources cover exactly these profiles.
    std::vector<std::string> users_store_sids;
};

/// One coverage row the plan reports (a source that reads nothing).
struct ProfileStep {
    std::string id;
    cd::SourceStatus status;
};

/// The profile rows of this host. A loaded hive's stores belong to the live Users location, but only a profile
/// whose SID that location's names actually carry is skipped. Every other profile is ONE row, `win:profile:<sid>`,
/// and nothing is read: a hive that is not loaded is `not_attempted` (no hive is mounted, so none of its stores
/// is read), and a hive HKEY_USERS calls loaded that the Users listing did not carry (a logon between the two
/// reads) is `partial` with `user_stores_absent`. A list that was cut, ended on a registry error or did not open is a
/// row too: no silent skip.
[[nodiscard]] inline std::vector<ProfileStep> plan_profiles(const ProfileFacts& f) {
    std::vector<ProfileStep> out;
    if (!f.list_ok) {
        out.push_back({"win:profiles", {cd::CoverageState::inaccessible, "read_failed"}});
        return out;
    }
    if (f.truncated)
        out.push_back({"win:profiles:names", {cd::CoverageState::partial, "walk_budget"}});
    else if (!f.walk_complete) // an error ended the walk: the profiles after it were never listed
        out.push_back({"win:profiles", {cd::CoverageState::inaccessible, "read_failed"}});
    for (const ProfileFacts::Record& rec : f.records) {
        if (yuzu::profiles::is_system_sid(rec.sid))
            continue; // a service account: the Services locations are its stores
        const auto state = yuzu::profiles::classify_hive_state(rec.sid, f.hku_names);
        const bool covered = state == yuzu::profiles::HiveState::loaded &&
                             std::ranges::find(f.users_store_sids, rec.sid) != f.users_store_sids.end();
        if (covered)
            continue; // the live Users location reads its stores
        out.push_back({"win:profile:" + rec.sid,
                       state == yuzu::profiles::HiveState::not_loaded
                           ? cd::SourceStatus{cd::CoverageState::not_attempted, "profile_hive_not_loaded"}
                           : cd::SourceStatus{cd::CoverageState::partial, "user_stores_absent"}});
    }
    return out;
}

} // namespace yuzu::certificates_win
