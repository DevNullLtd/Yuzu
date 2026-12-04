// certificates_discover_win.cpp -- the Windows shell of the certificates `discover` action (ADR-3010): every
// system store of every location, each a keyed source over the bounded store read, and the `My` store on disk
// of each profile whose hive is not loaded, a walk source over the blob parser. The loop, the keyed adapter,
// the walk and the cursor are in certificates_discover.hpp; the blob parser and the property mapping are in
// certificates_win_blob.hpp.
//
// Hive-backed stores of an unloaded profile are never read: no hive is mounted, and each such profile is one
// coverage row `not_attempted: profile_hive_not_loaded`.

#include "certificates_discover.hpp"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "certificates_win_blob.hpp"

#include <fs_walk_win.hpp>
#include <user_profile_model.hpp>
#include <win_profiles.hpp>

#include <yuzu/agent/file_content_read.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>

#include <array>
#include <memory>

namespace yuzu::certificates_discover {

namespace {

namespace wcs = ::yuzu::agent::win;

struct LocationInfo {
    wcs::CertStoreLocation location;
    const char* kind;
};

constexpr std::array<LocationInfo, 8> kLocations = {{
    {wcs::CertStoreLocation::LocalMachine, "machine"},
    {wcs::CertStoreLocation::LocalMachineGroupPolicy, "policy"},
    {wcs::CertStoreLocation::LocalMachineEnterprise, "enterprise"},
    {wcs::CertStoreLocation::Services, "service"},
    {wcs::CertStoreLocation::Users, "user"},
    {wcs::CertStoreLocation::CurrentUser, "user"},
    {wcs::CertStoreLocation::CurrentUserGroupPolicy, "policy"},
    {wcs::CertStoreLocation::CurrentService, "service"},
}};

Source failing_source(std::string id, std::string kind, SourceStatus status) {
    Source s;
    s.id = std::move(id);
    s.kind = std::move(kind);
    s.read = [status](const std::string&, std::size_t, std::size_t) {
        Chunk c;
        c.ok = false;
        c.failure = status;
        return c;
    };
    return s;
}

SourceStatus bounded_failure(yuzu::agent::BoundedStatus status) {
    return {"inaccessible", std::string(yuzu::agent::bounded_cause(status))};
}

SourceStatus os_failure(std::uint32_t win_error) {
    return {"inaccessible", win_error == 5 ? "permission_denied" : "open_failed"};
}

/// The properties and key answer of one live store context.
void fill_props(const wcs::CertStoreItem& item, sc::Occurrence& occ) {
    for (const wcs::CertStoreProp& p : item.props)
        for (auto& prop : yuzu::certificates_win::map_property(p.id, p.bytes, p.real_len, p.over_bound))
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
    for (auto& p : key_answer(item.key_prov_info_present ? "present" : "none", item.key_provider))
        occ.props.push_back(std::move(p));
}

Source store_source(const LocationInfo& loc, const std::string& system_name) {
    const std::string location_name = wcs::cert_store_location_name(loc.location);
    const wcs::CertStoreName parts = wcs::split_cert_store_name(loc.location, system_name);
    const std::string store_id = location_name + "\\" + system_name;
    Source s;
    s.id = "win:" + store_id;
    s.kind = loc.kind;
    s.read = keyed_reader([loc, system_name, parts, store_id, id = s.id](const std::string& floor, std::size_t items,
                                                                       std::size_t bytes) {
        KeyedPage page;
        const wcs::CertStorePage read = wcs::read_cert_store_page(loc.location, system_name, floor, items, bytes,
                                                                  wcs::kCertStorePageDeadline);
        if (read.status != yuzu::agent::BoundedStatus::Completed) {
            page.ok = false;
            page.failure = bounded_failure(read.status);
            return page;
        }
        if (read.win_error != 0) {
            page.ok = false;
            page.failure = os_failure(read.win_error);
            return page;
        }
        page.more = read.more;
        page.changed = read.changed;
        for (const wcs::CertStoreItem& it : read.items) {
            KeyedItem k;
            k.id = it.id;
            k.der.assign(it.der.begin(), it.der.end());
            k.der_len = it.der_len;
            k.over_object_bound = it.over_object_bound;
            k.dup_index = it.dup_index;
            k.occ.source_kind = std::string(loc.kind);
            k.occ.source_id = id;
            k.occ.store_id = store_id;
            k.occ.store_or_path = store_id;
            k.occ.discriminator = std::to_string(it.dup_index);
            if (loc.location == wcs::CertStoreLocation::Users)
                k.occ.user = parts.principal;
            else if (loc.location == wcs::CertStoreLocation::Services)
                k.occ.container = parts.principal;
            fill_props(it, k.occ);
            if (it.props_cut)
                page.gaps.push_back({"partial", "walk_budget"});
            page.items.push_back(std::move(k));
        }
        return page;
    });
    return s;
}

ParsedFile parse_blob_file(const std::string&, std::string& bytes) {
    ParsedFile out;
    const auto blob = yuzu::certificates_win::parse_blob(
        {reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()});
    if (!blob.has_cert) {
        if (blob.truncated)
            out.gaps.push_back({"partial", "unreadable_file"});
        return out;
    }
    FileObject o;
    o.der = blob.der;
    for (const auto& p : blob.props)
        for (auto& prop : yuzu::certificates_win::map_property(p.id, p.bytes, p.real_len, p.over_bound))
            o.props.push_back(std::move(prop));
    for (auto& p : key_answer(blob.key_prov_info_present ? "present" : "none"))
        o.props.push_back(std::move(p));
    if (blob.truncated)
        out.gaps.push_back({"partial", "unreadable_file"});
    out.objects.push_back(std::move(o));
    return out;
}

} // namespace

std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {
    namespace fsw = ::yuzu::shared::fs_walk;
    std::vector<Source> plan;

    for (const LocationInfo& loc : kLocations) {
        const std::string location_name = wcs::cert_store_location_name(loc.location);
        const wcs::CertStoreNames names = wcs::read_cert_store_names(loc.location, wcs::kCertStoreNamesDeadline);
        if (names.status != yuzu::agent::BoundedStatus::Completed) {
            plan.push_back(failing_source("win:" + location_name, loc.kind, bounded_failure(names.status)));
            continue;
        }
        if (names.win_error != 0) {
            plan.push_back(failing_source("win:" + location_name, loc.kind, os_failure(names.win_error)));
            continue;
        }
        if (names.truncated)
            plan.push_back(failing_source("win:" + location_name + ":names", loc.kind, {"partial", "walk_budget"}));
        for (const std::string& name : names.names)
            plan.push_back(store_source(loc, name));
    }

    // Profiles whose hive is not loaded: the `My` store on disk only.
    bool ok = false;
    const auto records = yuzu::win::enumerate_profile_records(ok);
    if (!ok) {
        plan.push_back(failing_source("win:profiles", "user", {"inaccessible", "read_failed"}));
        return plan;
    }
    const auto hku = yuzu::win::enumerate_hku_subkeys_checked();
    if (!hku.error.empty()) { // a listing that failed or moved is never read as "no profile is loaded"
        plan.push_back(failing_source("win:profiles", "user", {"inaccessible", "hku_list_incomplete"}));
        return plan;
    }
    const auto& loaded_hives = hku.names; // read at once: the HKU gate pins that no return lies between the check and this
    FileLeg leg;
    leg.fs = fsw::make_fs_ops(fsw::live_drive_class);
    leg.root_state = [fs = leg.fs](const std::string& path) {
        const auto r = fs.list(path, 1);
        if (!r.error)
            return fsw::RootState::ok;
        return (r.cause == fsw::ListError::permission_denied || r.cause == fsw::ListError::dataless) ? fsw::RootState::other
                                                                                                    : fsw::RootState::not_found;
    };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = ctx.stop;
    for (const auto& rec : records) {
        if (yuzu::profiles::is_system_sid(rec.sid) || rec.profile_image_path.empty())
            continue;
        if (yuzu::profiles::classify_hive_state(rec.sid, loaded_hives) != yuzu::profiles::HiveState::not_loaded)
            continue; // a loaded hive is the live Users location's
        const std::string root =
            fsw::walk_path_from_native(rec.profile_image_path) + "/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates";
        Source s;
        s.id = "win:profile:" + rec.sid + ":My";
        s.kind = "user";
        FileRoot fr{s.id, s.kind, root, "Profile\\" + rec.sid + "\\My", parse_blob_file};
        s.read = file_reader(std::move(fr), leg);
        plan.push_back(std::move(s));
        plan.push_back(failing_source("win:profile:" + rec.sid + ":hive_stores", "user",
                                      {"not_attempted", "profile_hive_not_loaded"}));
    }
    return plan;
}

} // namespace yuzu::certificates_discover

#endif // _WIN32
