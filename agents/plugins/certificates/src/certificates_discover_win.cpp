// certificates_discover_win.cpp -- the Windows shell of the certificates `discover` action (ADR-3010): every
// system store of every location, each a keyed source over the bounded store read, and the `My` store on disk
// of each profile whose hive is not loaded, a walk source over the blob parser. The loop, the keyed adapter,
// the walk and the cursor are in certificates_discover.hpp; the blob parser and the property mapping are in
// certificates_win_blob.hpp.
//
// Hive-backed stores of an unloaded profile are never read: no hive is mounted, and each such profile is one
// coverage row `not_attempted: profile_hive_not_loaded`. Which profile is read from disk and which is reported
// is decided by yuzu::certificates_win::plan_profiles (certificates_win_blob.hpp), a pure function this file
// feeds with what the registry said; so are the store and blob mappings.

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

Source store_source(const LocationInfo& loc, const std::string& system_name) {
    const yuzu::certificates_win::StoreIdentity where =
        yuzu::certificates_win::store_identity(loc.location, loc.kind, system_name);
    Source s;
    s.id = where.source_id;
    s.kind = loc.kind;
    s.read = keyed_reader([loc, system_name, where](const std::string& floor, std::size_t items, std::size_t bytes) {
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
            page.failure = yuzu::certificates_win::open_status(read.win_error);
            return page;
        }
        page.more = read.more;
        page.changed = read.changed;
        for (const wcs::CertStoreItem& it : read.items) {
            page.items.push_back(yuzu::certificates_win::store_item(it, where));
            if (it.props_cut)
                page.gaps.push_back({"partial", "walk_budget"});
        }
        return page;
    });
    return s;
}

ParsedFile parse_blob_bytes(const std::string&, std::string& bytes) {
    return yuzu::certificates_win::parse_blob_file({reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()});
}

} // namespace

std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {
    namespace fsw = ::yuzu::shared::fs_walk;
    std::vector<Source> plan;
    yuzu::certificates_win::ProfileFacts facts;

    for (const LocationInfo& loc : kLocations) {
        const std::string location_name = wcs::cert_store_location_name(loc.location);
        const wcs::CertStoreNames names = wcs::read_cert_store_names(loc.location, wcs::kCertStoreNamesDeadline);
        if (names.status != yuzu::agent::BoundedStatus::Completed) {
            plan.push_back(failing_source("win:" + location_name, loc.kind, bounded_failure(names.status)));
            continue;
        }
        if (names.win_error != 0) {
            plan.push_back(
                failing_source("win:" + location_name, loc.kind, yuzu::certificates_win::open_status(names.win_error)));
            continue;
        }
        if (names.truncated)
            plan.push_back(failing_source("win:" + location_name + ":names", loc.kind, {"partial", "walk_budget"}));
        for (const std::string& name : names.names) {
            plan.push_back(store_source(loc, name));
            if (loc.location == wcs::CertStoreLocation::Users) // the profiles the live Users sources cover
                facts.users_store_sids.push_back(wcs::split_cert_store_name(loc.location, name).principal);
        }
    }

    // Profiles whose hive is not loaded: the `My` store on disk only. The registry answers go to the pure
    // plan (certificates_win_blob.hpp), which decides what is read and what is reported instead.
    const auto listing = yuzu::win::enumerate_profile_list();
    facts.list_ok = listing.root_rc == ERROR_SUCCESS;
    facts.truncated = listing.truncated;
    for (const auto& rec : listing.records)
        facts.records.push_back({rec.sid, rec.profile_image_path, rec.profile_image_path_unreadable});
    for (const auto& failure : listing.record_failures)
        if (failure.key_open) // a failed ProfileImagePath read is flagged on its record
            facts.failed_sids.push_back(failure.sid);
    const auto hku = yuzu::win::enumerate_hku_subkeys_checked();
    if (!hku.error.empty()) { // a listing that failed or moved is never read as "no profile is loaded"
        plan.push_back(failing_source("win:profiles", "user", {"inaccessible", "hku_list_incomplete"}));
        return plan;
    }
    facts.hku_names = hku.names; // read at once: the HKU gate pins that no return lies between the check and this

    FileLeg leg;
    leg.fs = fsw::make_fs_ops(fsw::live_drive_class);
    // A directory is absent only when an attribute-level, no-reparse open of it says so; every other failure to
    // list it (a refusal, a cloud placeholder, a fault, a volume that is not fixed) reads as inaccessible, never
    // as a clean absent root. The probe is made only on a fixed volume, the walker's own rule for every open: a
    // profile path on a network drive that is down would block this open on the action thread.
    leg.root_state = [fs = leg.fs](const std::string& path) {
        if (!fs.list(path, 1).error)
            return fsw::RootState::ok;
        const auto wide = fsw::native_path_from_walk(path);
        if (wide && fsw::volume_is_fixed(path, fsw::live_drive_class)) {
            const auto probe = yuzu::win::open_dir_no_reparse(fsw::win_detail::to_wstring(*wide));
            if (probe.status == yuzu::win::NoReparseOpen::absent)
                return fsw::RootState::not_found;
        }
        return fsw::RootState::other;
    };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = ctx.stop;
    for (const auto& step : yuzu::certificates_win::plan_profiles(facts)) {
        if (step.native_root.empty()) {
            plan.push_back(failing_source(step.id, "user", step.status));
            continue;
        }
        const std::string root =
            fsw::walk_path_from_native(step.native_root) + "/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates";
        Source s;
        s.id = step.id;
        s.kind = "user";
        FileRoot fr{s.id, s.kind, root, "Profile\\" + step.sid + "\\My", parse_blob_bytes, step.sid};
        s.read = file_reader(std::move(fr), leg);
        plan.push_back(std::move(s));
    }
    return plan;
}

} // namespace yuzu::certificates_discover

#endif // _WIN32
