#pragma once

/**
 * windows_software.hpp — portable decisions for the Windows software enumeration.
 *
 * Pure code (no <windows.h>, no registry call) so the walk and every coverage decision run under
 * test on every host. The Win32 calls live in vuln_scan_plugin.cpp behind the `Ops` seam of
 * walk_uninstall_key; the per-user rules feed CoverageState (macos_software.hpp).
 *
 * Coverage contract: the machine-wide Uninstall keys are read from HKLM; per-user installs are read
 * from the Uninstall key of every user whose registry hive is loaded. A profile with no loaded hive
 * is counted and not read, and a hive (or the listing of hives) that could not be read completely
 * is reported as UNREADABLE, never as a clean scan.
 */

#include <cstddef>
#include <string>
#include <utility>

#include "macos_software.hpp"

namespace yuzu::vuln {

// Win32 codes the decisions compare against (static_assert-ed in vuln_scan_plugin.cpp under _WIN32).
inline constexpr long kWinSuccess = 0;       // ERROR_SUCCESS
inline constexpr long kWinFileNotFound = 2;  // ERROR_FILE_NOT_FOUND
inline constexpr long kWinNoMoreItems = 259; // ERROR_NO_MORE_ITEMS

/// What one walk of an Uninstall key learned about its own completeness.
struct UninstallWalkFacts {
    long open_rc = kWinSuccess;           // opening the Uninstall key itself
    long enum_end_rc = kWinNoMoreItems;   // the first enumeration answer that was not success
    std::size_t entries_unread = 0;       // entries whose own key could not be opened
};

/// True when nothing was left unread. A key that does not exist is complete only when the caller
/// allows it (`absent_ok`: a user hive often has no Uninstall key); an opened key is complete only
/// when the enumeration ended at the end of the list and every entry opened.
constexpr bool uninstall_walk_complete(const UninstallWalkFacts& f, bool absent_ok) {
    if (f.open_rc != kWinSuccess)
        return f.open_rc == kWinFileNotFound && absent_ok;
    return f.enum_end_rc == kWinNoMoreItems && f.entries_unread == 0;
}

enum class UninstallValue { display_name, system_component, display_version };

/// One walk of an Uninstall key. `Ops` supplies:
///   Key                                  move-only, default-constructible, closes itself
///   Name                                 default-constructible holder of one subkey name
///   long open_root(Key& out)             open the Uninstall key
///   long enum_key(const Key& root, unsigned idx, Name& out)   Win32 code of one enumeration step
///   long open_app(const Key& root, const Name& name, Key& out)
///   std::string read_str(const Key& app, UninstallValue which) empty when absent or not a string
/// A failed root open ends the walk. The first enumeration answer that is not success ends the loop
/// and is recorded (kWinNoMoreItems is the only clean end; the apps already read are kept). An entry
/// that vanished between the listing and the open is skipped; any other open failure counts as unread.
/// `on_app(std::string name, std::string version)` receives each application with a display name that
/// is not a system component.
template <class Ops, class OnApp>
UninstallWalkFacts walk_uninstall_key(Ops& ops, OnApp&& on_app) {
    UninstallWalkFacts facts;
    typename Ops::Key root;
    facts.open_rc = ops.open_root(root);
    if (facts.open_rc != kWinSuccess)
        return facts;

    typename Ops::Name name;
    for (unsigned idx = 0;; ++idx) {
        const long rc = ops.enum_key(root, idx, name);
        if (rc != kWinSuccess) {
            facts.enum_end_rc = rc;
            break;
        }
        typename Ops::Key app;
        const long open_rc = ops.open_app(root, name, app);
        if (open_rc == kWinFileNotFound)
            continue;
        if (open_rc != kWinSuccess) {
            ++facts.entries_unread;
            continue;
        }
        auto display_name = ops.read_str(app, UninstallValue::display_name);
        if (display_name.empty() || ops.read_str(app, UninstallValue::system_component) == "1")
            continue;
        on_app(std::move(display_name), ops.read_str(app, UninstallValue::display_version));
    }
    return facts;
}

enum class UserHiveOutcome { read, signed_out, unreadable };

/// How one profile's per-user read ended. `live_open_rc` is the code of the open of the live user
/// hive (HiveAccessReport::live_open_rc): its status alone cannot tell an unloaded hive from a
/// denied one. A profile not listed as loaded is never opened.
constexpr UserHiveOutcome classify_user_hive(bool listed_loaded, long live_open_rc,
                                             const UninstallWalkFacts& walk) {
    if (!listed_loaded || live_open_rc == kWinFileNotFound)
        return UserHiveOutcome::signed_out;
    if (live_open_rc != kWinSuccess)
        return UserHiveOutcome::unreadable;
    return uninstall_walk_complete(walk, true) ? UserHiveOutcome::read : UserHiveOutcome::unreadable;
}

/// True when the list of user hives is known complete: the HKEY_USERS listing succeeded, ProfileList
/// opened, and its walk ended at the end of the list or stopped at the cap with the probe past the
/// cap finding nothing. The same rule as classify_profile_list_end (virtualization_wsl_parsers.hpp),
/// written here so this plugin includes no other plugin's header.
constexpr bool user_hive_listing_complete(long root_rc, long last_rc, long probe_rc,
                                          bool hku_listing_ok) {
    if (!hku_listing_ok || root_rc != kWinSuccess)
        return false;
    return last_rc == kWinNoMoreItems || (last_rc == kWinSuccess && probe_rc == kWinNoMoreItems);
}

/// True when no ProfileList record failed to read and none was dropped at the cap.
constexpr bool profile_records_complete(std::size_t record_failures, bool truncated) {
    return record_failures == 0 && !truncated;
}

inline void note_user_hive(CoverageState& c, UserHiveOutcome o) {
    if (o == UserHiveOutcome::signed_out)
        ++c.windows_user_hives_signed_out;
    else if (o == UserHiveOutcome::unreadable)
        ++c.windows_user_hives_unreadable;
}

} // namespace yuzu::vuln
