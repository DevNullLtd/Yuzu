// win_profile_list_read.cpp -- bounded read of the ProfileList and of the HKEY_USERS subkey names.
// See yuzu/agent/win_profile_list_read.hpp for why this lives in agent-core.

#include <yuzu/agent/win_profile_list_read.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <win_profiles.hpp> // yuzu::win::enumerate_profile_list, enumerate_hku_subkeys_checked (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one read in flight.
SingleFlightSlot& g_profile_list_slot = bounded_run::new_slot();

#ifdef _WIN32

// The header names these as plain numbers: a value that disagrees with the SDK fails this build.
static_assert(kProfileListSuccess == static_cast<std::int32_t>(ERROR_SUCCESS));
static_assert(kProfileListNotImplemented == static_cast<std::int32_t>(ERROR_CALL_NOT_IMPLEMENTED));
static_assert(kProfileListNoMoreItems == static_cast<std::int32_t>(ERROR_NO_MORE_ITEMS));

ProfileListRead read_raw() {
    ProfileListRead out;
    const auto listing = yuzu::win::enumerate_profile_list();
    out.root_rc = static_cast<std::int32_t>(listing.root_rc);
    out.last_rc = static_cast<std::int32_t>(listing.last_rc);
    out.probe_rc = static_cast<std::int32_t>(listing.probe_rc);
    out.at_cap = listing.records.size() >= yuzu::win::kMaxProfiles;
    out.truncated = listing.truncated;
    out.record_failures = listing.record_failures.size();
    out.records.reserve(listing.records.size());
    for (const auto& rec : listing.records)
        out.records.push_back({rec.sid, rec.profile_image_path, rec.profile_image_path_unreadable});
    const auto hku = yuzu::win::enumerate_hku_subkeys_checked();
    out.hku_error = hku.error;
    if (hku.error.empty())
        out.hku_names = hku.names; // a failed or unsettled listing hands back no names
    return out;
}

#else

ProfileListRead read_raw() {
    ProfileListRead out;
    out.root_rc = kProfileListNotImplemented; // no registry on this OS
    out.hku_error = "not_implemented";
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

ProfileListRead read_profile_list(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<ProfileListRead>(g_profile_list_slot, deadline, "profile_list",
                                                     [] { return read_raw(); });
}

ProfileListRead read_profile_list_for_test(std::chrono::milliseconds deadline,
                                           const std::function<ProfileListRead()>& reader) {
    return bounded_run::run_bounded_read<ProfileListRead>(g_profile_list_slot, deadline, "profile_list", reader);
}

} // namespace yuzu::agent::win
