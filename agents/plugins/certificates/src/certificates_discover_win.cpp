// certificates_discover_win.cpp -- the Windows shell of the certificates `discover` action (ADR-3010): every
// system store of every location, each a keyed source over the bounded store read. The loop, the keyed adapter
// and the cursor are in certificates_discover.hpp; the property and store mappings and the profile plan are in
// certificates_win_blob.hpp.
//
// Hive-backed stores of an unloaded profile are never read: no hive is mounted, and each such profile is one
// coverage row `not_attempted: profile_hive_not_loaded`. Which profile is reported, and why, is decided by
// yuzu::certificates_win::plan_profiles (certificates_win_blob.hpp), a pure function this file feeds with what
// the registry said; so are the store mappings.

#include "certificates_discover.hpp"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "certificates_file_leg.hpp"
#include "certificates_firmware.hpp"
#include "certificates_ssh_openpgp.hpp"
#include "certificates_win_blob.hpp"

#include <yuzu/agent/win_cert_store_read.hpp>
#include <yuzu/agent/win_profile_list_read.hpp>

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
    s.unanswered = unanswered_cause(status);
    s.read = [status](const std::string&, std::size_t, std::size_t) {
        Chunk c;
        c.ok = false;
        c.failure = status;
        return c;
    };
    return s;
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
        if (const auto gap = bounded_gap(read.status)) {
            page.ok = false;
            page.failure = *gap;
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
                page.gaps.push_back({CoverageState::partial, "walk_budget"});
        }
        return page;
    });
    return s;
}

/// The stores and the profile rows. The HKU listing failing ends THIS function early, so nothing that must always be in
/// the plan is added here: the SSH source is appended by build_platform_plan, outside this function.
std::vector<Source> store_plan() {
    std::vector<Source> plan;
    yuzu::certificates_win::ProfileFacts facts;

    for (const LocationInfo& loc : kLocations) {
        const std::string location_name = wcs::cert_store_location_name(loc.location);
        const wcs::CertStoreNames names = wcs::read_cert_store_names(loc.location, wcs::kCertStoreNamesDeadline);
        if (const auto gap = bounded_gap(names.status)) {
            plan.push_back(failing_source("win:" + location_name, loc.kind, *gap));
            continue;
        }
        if (names.win_error != 0) {
            plan.push_back(
                failing_source("win:" + location_name, loc.kind, yuzu::certificates_win::open_status(names.win_error)));
            continue;
        }
        if (names.truncated)
            plan.push_back(failing_source("win:" + location_name + ":names", loc.kind, {CoverageState::partial, "walk_budget"}));
        for (const std::string& name : names.names) {
            plan.push_back(store_source(loc, name));
            if (loc.location == wcs::CertStoreLocation::Users) // the profiles the live Users sources cover
                facts.users_store_sids.push_back(wcs::split_cert_store_name(loc.location, name).principal);
        }
    }

    // Profiles the live Users sources do not cover: each is one coverage row, never a read. The registry answers go
    // to the pure plan (certificates_win_blob.hpp), which decides what is reported. One bounded call reads the
    // ProfileList and the HKEY_USERS names (ADR-3008); a call that did not answer is one failing source.
    const auto listing = yuzu::agent::win::read_profile_list(yuzu::agent::win::kProfileListDeadline);
    if (const auto gap = bounded_gap(listing.status)) {
        plan.push_back(failing_source("win:profiles", "user", *gap));
        return plan;
    }
    facts.list_ok = listing.root_rc == yuzu::agent::win::kProfileListSuccess;
    facts.walk_complete = yuzu::certificates_win::profile_walk_complete(listing.last_rc, listing.probe_rc);
    facts.truncated = listing.truncated;
    for (const auto& rec : listing.records)
        facts.records.push_back({rec.sid});
    if (!listing.hku_error.empty()) { // a listing that failed or moved is never read as "no profile is loaded"
        plan.push_back(failing_source("win:profiles", "user", {CoverageState::inaccessible, "hku_list_incomplete"}));
        return plan;
    }
    facts.hku_names = listing.hku_names; // read at once: the HKU gate pins that no return lies between the check and this

    for (const auto& step : yuzu::certificates_win::plan_profiles(facts))
        plan.push_back(failing_source(step.id, "user", step.status));
    return plan;
}

/// The machine's SSH directory under ProgramData: the system known_hosts and the host public keys. A lookup that failed
/// leaves no leg and no root: one failing source, never "no SSH directory" (key_source).
Source ssh_source(const PlatformCtx& ctx) {
    namespace ko = ::yuzu::certificates_ssh_openpgp;
    const auto program_data = known_folder_program_data();
    const std::string root = program_data ? *program_data + "/ssh" : std::string{};
    return ko::key_source(program_data ? "win:ssh:" + root : "win:ssh", "machine", root, ko::kKeyDirDepth,
                          ko::ssh_machine_dir_admit, true,
                          program_data ? std::optional<FileLeg>(paced(make_win_file_leg(ctx.stop), ctx.pace)) : std::nullopt);
}

} // namespace

std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {
    std::vector<Source> plan = store_plan();
    plan.push_back(ssh_source(ctx));
    // Windows has no firmware variable read: the two firmware sources and the TPM source each say so.
    namespace fw = ::yuzu::certificates_firmware;
    for (Source& s : fw::unsupported_firmware_sources())
        plan.push_back(std::move(s));
    plan.push_back(fw::tpm_source());
    return plan;
}

} // namespace yuzu::certificates_discover

#endif // _WIN32
