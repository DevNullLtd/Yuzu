// certificates_walk.hpp -- the pure plan of the certificates `walk` action (ADR-3010 D12): find certificates anywhere
// on the local disks, after the likely places. No OS call, no file, no process: the shells
// (certificates_walk_{linux,macos,win}.cpp) read the mount table or the drive list and build the leg of each unit, and
// everything they hand over is judged here, on every OS.
//
// THE STAGES, in this order, one cursor, one sealed token under its own label:
//   1. `discover`'s plan, 2. `scan`'s plan (both bound: the cursor carries their plan hash), 3. the notes (unbound: a
//   mount the walk refuses, a user directory it leaves, a disk list it could not read), 4. one `disk` unit per local
//   mount, or per fixed drive on Windows (bound). A stage's plan is built when a slice reaches it.
//
// GUARDRAILS, each by reuse of what `file_search` already has:
//   - the volume allow-list, the network and pseudo mount refusals and the prune sets are agents/shared/
//     file_search_volume_plan.hpp's build_plan (volumes_of reads its answer, never repeats its rules);
//   - ADR-3010 D10a: Windows and macOS user profile directories are not walked (a note says so); Linux homes are.
//     On macOS the rule is a path rule (/Users/<name>, /private/var/root and the same paths below /Volumes/<volume>):
//     a macOS home kept anywhere else is read.
//     The rule is applied to every entry of a listing, to every unit root and to every refused mount (in_user_dir);
//   - one walk at a time per device (with_walk_slot), a busy device or walk answered before any plan is built
//     (walk_busy), the slice governor's pace before every listing and read of every stage (cd::paced for a file leg,
//     paced_sources for the discover and scan sources, whose store and keychain reads have no leg).
//
// WHAT IS WALKED IS BOUNDED: depth kWalkDiskDepth, pinned to the 64 KiB instruction-parameter limit the cursor must
// fit; a directory over the walker's entry cap is read in pages, and only this root sets FileRoot::paged_dirs.
#pragma once

#include "certificates_scan.hpp"

#include <file_search_cursor.hpp>
#include <file_search_governor.hpp>
#include <file_search_volume_plan.hpp>
#include <fs_walk_win.hpp> // pure above its Windows guard: is_drive_root_walk_path, the one drive-root rule
#include <user_profile_model.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_walk {

namespace cd = ::yuzu::certificates_discover;
namespace scan = ::yuzu::certificates_scan;
namespace fsr = ::yuzu::shared::file_search;
namespace fsw = ::yuzu::shared::fs_walk;

// ---- vocabulary and bounds ----

/// The kinds of source a walk reads: `discover`'s seven, `scan`'s `file`, and `disk`, the unit and note sources of the
/// walk itself. `source_kinds` is a closed vocabulary per action: `discover` and `scan` refuse `disk`.
inline constexpr std::array<std::string_view, 9> kWalkSourceKinds = {"machine", "user",  "service", "policy", "enterprise",
                                                                     "trust",   "firmware", "file",  "disk"};
inline constexpr std::string_view kDiskKind = "disk";

/// Directory levels walked below a unit's root. Pinned to the cursor: the deepest position of 765-byte names at this
/// depth seals to a token that fits one instruction parameter (see the static_asserts below).
inline constexpr std::size_t kWalkDiskDepth = 45;
inline constexpr std::size_t kWalkMaxPositionBytes = 65'408;
inline constexpr std::size_t kWalkMaxCursorBytes = 65'408;
inline constexpr cd::CursorShape kWalkCursor{"yuzu.certificates.walk.cursor", kWalkMaxPositionBytes, kWalkMaxCursorBytes};

/// The walk's whole action budget: the time one slice may run before it ends with a cursor.
inline constexpr std::chrono::seconds kWalkActionBudget{60};
/// A floor, not a proof: one listing and one read each fit a slice. A file read in more than one chunk makes three
/// reads (the sniff, the read and the second read), each under its own deadline, so what bounds a file is the
/// three-tries rule of the file source (certificates_discover.hpp, kMaxReadTries).
static_assert(cd::kListDeadline + cd::kFileReadDeadline <= kWalkActionBudget,
              "one listing and one read must fit the walk's action budget");

/// The slice governor's limits for one walk slice: the action budget as the slice, a half duty cycle, and the file
/// search's defaults for the device load check. The governor paces and yields only; its listing back-off acts on
/// what the leg tells it, and the walk's legs do not.
[[nodiscard]] inline fsr::GovernorLimits walk_governor_limits() {
    fsr::GovernorLimits limits;
    limits.slice = std::chrono::duration_cast<std::chrono::milliseconds>(kWalkActionBudget);
    limits.duty_percent = 50;
    return limits;
}

/// The walk's stop for one slice, asked between two objects, two reads and two listings: the governor's deadline has
/// passed at `now`, or the device has stayed busy (the governor's yield). Either ends the slice with a cursor.
[[nodiscard]] inline bool walk_stop(const fsr::SliceGovernor& governor, fsr::Clock::time_point now) noexcept {
    return now >= governor.deadline() || governor.yield_due();
}

/// A mount point, and so a source id `walk:<mount point>`, over this is not walked or named: one note says so.
inline constexpr std::size_t kMaxWalkPathBytes = 240;

/// The sealed token of the deepest position of `depth` directories of the longest names: the file position
/// `<walker token>|<skip>|<stamp>|<count>|<tries>` (skip and count at most 20 digits, a stamp of seven 64-bit fields at
/// most 20 characters each and six colons, tries one digit below kMaxReadTries) inside the cursor body, sealed and
/// encoded. Mirrors the layouts in file_search_cursor.hpp and certificates_discover.hpp; the walk tests seal the real
/// thing.
[[nodiscard]] constexpr std::size_t sealed_bytes_of_deepest_position(std::size_t depth) noexcept {
    const std::size_t walker_token =
        4 + 4 * ((50 + depth * (2 + fsr::kMaxNameBytes + 16) + 2 + fsr::kMaxNameBytes + 2) / 3);
    const std::size_t position = walker_token + 1 + 20 + 1 + (7 * 20 + 6) + 1 + 20 + 1 + 1;
    const std::size_t body = 3 + 16 + 8 + 8 + 4 + 4 + 4 + 2 + position + 16 + 4;
    return 4 + 4 * ((body + 2) / 3) + 1 + 32;
}
static_assert(kWalkMaxPositionBytes <= 0xFFFF, "the position length is two bytes of the cursor body");
static_assert(fsr::kMaxCursorTokenBytes == kWalkMaxCursorBytes, "the walk cursor is the parameter limit");
static_assert(sealed_bytes_of_deepest_position(kWalkDiskDepth) <= kWalkMaxCursorBytes,
              "the deepest position of the walk's depth must seal within the cursor bound");
static_assert(sealed_bytes_of_deepest_position(kWalkDiskDepth + 1) > kWalkMaxCursorBytes,
              "kWalkDiskDepth is the deepest the cursor holds");

// ---- the plan of the disks ----

struct WalkUnit {
    std::string path;      ///< the mount point (`X:/` on Windows): the source id is `walk:<path>`
    std::string walk_root; ///< where the walk starts
    std::vector<std::string> prune; ///< mount points strictly below walk_root, never entered
};

struct WalkNote {
    std::string id;
    cd::SourceStatus status;
};

struct WalkVolumes {
    fsr::Os os = fsr::Os::linux_os;
    std::vector<WalkUnit> units;
    std::vector<WalkNote> notes;
    std::vector<std::string> user_roots; ///< Windows: the labels of the profile directories (`/D:/Profiles/alice`)
};

/// A macOS path below a volume mounted at `/Volumes/<name>`, spelled as that volume spells it (its own root is `/`):
/// `/Volumes/X/Users/jsmith` is `/Users/jsmith`. The path itself when it is not below such a volume, or is the volume's
/// own root.
[[nodiscard]] constexpr std::string_view without_volume(std::string_view path) noexcept {
    constexpr std::string_view kVolumes = "/Volumes/";
    if (!path.starts_with(kVolumes))
        return path;
    const std::size_t slash = path.find('/', kVolumes.size());
    return slash == std::string_view::npos || slash == kVolumes.size() ? path : path.substr(slash);
}

/// ADR-3010 D10a: a path in a user profile directory of Windows or macOS. Linux homes are read, so false there. On
/// macOS the shared rule (`/Users/<name>`, `/private/var/root`) is applied to the path and to the path below its
/// `/Volumes/<name>` volume, so a home on a mounted volume is left too (`/Volumes/X/Users/alice`; the volume itself and
/// `/Volumes/X/Users/Shared` are read). The rule is a path rule: a macOS home kept anywhere else is read. On Windows the
/// walker's path `D:/Profiles/alice` is the label `/D:/Profiles/alice` (one helper builds it), compared with the
/// `/<volume>/Users/<name>` rule and with the profile directories the profile list named (`user_roots`).
[[nodiscard]] inline bool in_user_dir(std::string_view path, fsr::Os os, std::span<const std::string> user_roots) {
    switch (os) {
    case fsr::Os::linux_os: return false;
    case fsr::Os::macos: return fsr::is_user_profile_path(path, os) || fsr::is_user_profile_path(without_volume(path), os);
    case fsr::Os::windows: {
        const std::string label = "/" + std::string(path);
        return fsr::is_user_profile_path(label, os) || fsr::under_user_root(label, user_roots);
    }
    }
    return false;
}

[[nodiscard]] inline bool in_user_dir(std::string_view path, const WalkVolumes& v) {
    return in_user_dir(path, v.os, v.user_roots);
}

/// The directory entry `name` of `dir` lies in a user directory: the walk never visits or enters it.
[[nodiscard]] inline bool user_dir_pruned(const std::string& dir, const std::string& name, const WalkVolumes& v) {
    return in_user_dir(fsw::walk_detail::join(dir, name), v);
}

/// The units and notes of a POSIX mount table, read through the shared plan. A unit whose root is in a user directory
/// is no unit and a refused mount there gets no note (build_plan gives a local volume mounted at /Users/jsmith/Documents
/// a unit of its own, and pruning entries cannot stop a root): the one `walk:user_directories` note covers both.
/// nullopt, or a table that describes no root: one note and no unit.
[[nodiscard]] inline WalkVolumes volumes_of(const std::optional<fsr::VolumePlan>& plan, fsr::Os os) {
    WalkVolumes v;
    v.os = os;
    if (!plan || !plan->valid) {
        v.notes.push_back({"walk:mounts", {"inaccessible", "read_failed"}});
    } else {
        bool dropped = plan->volumes_dropped != 0;
        for (const fsr::Unit& u : plan->units) {
            if (in_user_dir(u.walk_root, v))
                continue;
            if (u.mount_point.size() > kMaxWalkPathBytes) {
                dropped = true;
                continue;
            }
            v.units.push_back({u.mount_point, u.walk_root, u.prune});
        }
        for (const fsr::Refused& r : plan->refused) {
            if (in_user_dir(r.mount_point, v))
                continue;
            if (r.mount_point.size() > kMaxWalkPathBytes) {
                dropped = true;
                continue;
            }
            v.notes.push_back({"walk:" + r.mount_point,
                               {r.reason == fsr::Reason::firmlinks_only ? "partial" : "not_attempted", fsr::to_token(r.reason)}});
        }
        if (dropped)
            v.notes.push_back({"walk:volumes", {"partial", "walk_budget"}});
    }
    if (os != fsr::Os::linux_os)
        v.notes.push_back({"walk:user_directories", {"not_attempted", "user_dir_unmeasured"}});
    return v;
}

// ---- Windows: the drives and the profile list, judged whole ----

/// Win32 codes of the profile list walk (the shell static_asserts them against the SDK values).
inline constexpr long kErrorSuccess = 0;
inline constexpr long kErrorNoMoreItems = 259;

enum class DriveClass { fixed, not_fixed, unknown };
struct WinDrive {
    char letter = 'C'; ///< upper case, 'A' to 'Z': windows_volumes compares it with the upper-cased letter of a profile path
    DriveClass cls = DriveClass::unknown;
};

/// What the shell found when it opened one profile's directory without following a reparse point and listed nothing.
enum class ProfileRoot { ok, absent, link, unknown };

struct ProfileFact {
    std::string sid;
    std::string path;      ///< ProfileImagePath, expanded; empty when the value is absent
    bool unreadable = false;
    ProfileRoot root = ProfileRoot::unknown;
};

/// The ProfileList read as the shell made it, copied whole with no filter: the registry codes (win_profiles.hpp,
/// ProfileListEnumeration), the cap and truncated flags, the count of failed SID-key or ProfileImagePath reads, and
/// every record.
struct ProfileListFacts {
    long root_rc = kErrorSuccess;
    long last_rc = kErrorNoMoreItems;
    long probe_rc = kErrorNoMoreItems;
    bool at_cap = false;
    bool truncated = false;
    std::size_t record_failures = 0;
    std::vector<ProfileFact> records;
};

/// `C:\Users\jsmith` as the label `/C:/Users/jsmith`, the spelling the walker gives the same directory. nullopt for a path
/// with no drive letter or no component, and for one with an empty, `.` or `..` component (`C:\Users\\jsmith`,
/// `C:\Users\.\jsmith`): such a label is not the walker's, so the profile it names would be walked while a note says it is
/// not. A trailing separator is trimmed.
[[nodiscard]] inline std::optional<std::string> profile_label(std::string_view path) {
    std::string label = "/";
    for (const char c : path)
        label += c == '\\' ? '/' : c;
    while (label.size() > 1 && label.back() == '/')
        label.pop_back();
    const bool drive = label.size() >= 5 && ((label[1] >= 'A' && label[1] <= 'Z') || (label[1] >= 'a' && label[1] <= 'z')) &&
                       label[2] == ':' && label[3] == '/';
    if (!drive)
        return std::nullopt;
    for (std::size_t at = 4; at <= label.size();) { // the components below the drive: each one a name
        const std::size_t end = (std::min)(label.find('/', at), label.size());
        const std::string_view part = std::string_view(label).substr(at, end - at);
        if (part.empty() || part == "." || part == "..")
            return std::nullopt;
        at = end + 1;
    }
    return label;
}

/// The units and notes of a Windows device. The profile list is judged WHOLE, before any record is dropped: a list that
/// could not be read in full, or one whose profile directory is, or is reached through, a link or a mount point (its
/// label does not name where it is, so another drive would walk it), walks no drive. Otherwise each fixed drive is a
/// unit, and the profile directories are the user roots the walk leaves.
[[nodiscard]] inline WalkVolumes windows_volumes(std::span<const WinDrive> drives, const ProfileListFacts& facts) {
    WalkVolumes v;
    v.os = fsr::Os::windows;
    bool failed = facts.root_rc != kErrorSuccess || facts.record_failures != 0 ||
                  (!facts.at_cap && facts.last_rc != kErrorNoMoreItems) ||
                  (facts.at_cap && facts.probe_rc != kErrorNoMoreItems && facts.probe_rc != kErrorSuccess) ||
                  std::ranges::any_of(facts.records, [](const ProfileFact& r) { return r.unreadable; });
    const bool cut = facts.truncated || (facts.at_cap && facts.probe_rc == kErrorSuccess);
    bool linked = false;
    std::vector<std::string> roots;
    for (const ProfileFact& rec : facts.records) {
        if (yuzu::profiles::is_system_sid(rec.sid) || rec.path.empty())
            continue; // a `.bak` entry is not dropped: its folder can hold a user's data
        const auto label = profile_label(rec.path);
        if (!label) {
            failed = true;
            continue;
        }
        const char letter = static_cast<char>(std::toupper(static_cast<unsigned char>((*label)[1])));
        if (!std::ranges::any_of(drives, [&](const WinDrive& d) { return d.cls == DriveClass::fixed && d.letter == letter; }))
            continue; // no unit of this plan reaches it
        switch (rec.root) {
        case ProfileRoot::ok: roots.push_back(*label); break;
        case ProfileRoot::absent: break;
        case ProfileRoot::link: linked = true; break;
        case ProfileRoot::unknown: failed = true; break;
        }
    }
    if (drives.empty()) // a running Windows device has a system drive: no letter is a drive list that could not be read
        v.notes.push_back({"walk:disks", {"inaccessible", "read_failed"}});
    if (failed) {
        v.notes.push_back({"walk:profiles", {"inaccessible", "read_failed"}});
    } else if (linked) {
        v.notes.push_back({"walk:profiles", {"not_attempted", "root_is_link"}});
    } else if (cut) {
        v.notes.push_back({"walk:profiles", {"partial", "walk_budget"}});
    } else {
        v.user_roots = std::move(roots);
        for (const WinDrive& d : drives) {
            const std::string root = std::string(1, d.letter) + ":/";
            switch (d.cls) {
            case DriveClass::fixed: v.units.push_back({root, root, {}}); break;
            case DriveClass::not_fixed: v.notes.push_back({"walk:" + root, {"not_attempted", "fstype_not_allowed"}}); break;
            case DriveClass::unknown: v.notes.push_back({"walk:" + root, {"inaccessible", "read_failed"}}); break;
            }
        }
    }
    v.notes.push_back({"walk:user_directories", {"not_attempted", "user_dir_unmeasured"}});
    return v;
}

// ---- the leg of a unit ----

/// Retypes to `other` every entry a plan reports itself (a refused or pruned mount point, typed network_mount by the
/// leg from its path alone) and every entry in a user directory. Never erased: the walker completes an `other` entry by
/// name with no visit, no gap and no mount count, takes the next page's floor from the page's last entry and reads an
/// empty truncated page as dir_truncated, so a page that lost entries could drop what follows. An entry that carries a
/// gap of its own is left as it is.
inline void retype_pruned(const std::string& dir, std::vector<fsw::DirEntry>& entries, const WalkVolumes& v) {
    for (fsw::DirEntry& e : entries) {
        if (e.gap)
            continue;
        if (e.type == fsw::DirEntry::Type::network_mount || user_dir_pruned(dir, e.name, v))
            e.type = fsw::DirEntry::Type::other;
    }
}

[[nodiscard]] inline cd::FileLeg pruned(cd::FileLeg leg, std::shared_ptr<const WalkVolumes> volumes) {
    if (leg.fs.list)
        leg.fs.list = [inner = std::move(leg.fs.list), volumes](const std::string& dir, std::size_t cap) {
            fsw::ListResult r = inner(dir, cap);
            retype_pruned(dir, r.entries, *volumes);
            return r;
        };
    if (leg.fs.list_page)
        leg.fs.list_page = [inner = std::move(leg.fs.list_page), volumes](const std::string& dir, const fsw::ListFloor& floor,
                                                                         std::size_t cap, const std::function<bool()>& stop) {
            fsw::ListResult r = inner(dir, floor, cap, stop);
            retype_pruned(dir, r.entries, *volumes);
            return r;
        };
    return leg;
}

// ---- the sources ----

/// A source that answers with a coverage status of the walk itself: a note.
[[nodiscard]] inline cd::Source note_source(const WalkNote& note) {
    cd::Source s = scan::status_source(note.id, note.status);
    s.kind = std::string(kDiskKind);
    return s;
}

/// One unit: the walk of its root with the scan's candidate rule, key-directory rule, sniff, parser and integrity
/// control, the disk depth, and paged directories (the one root that sets them). A root that is neither a valid root nor a bare drive root
/// (`C:/`, fsw::is_drive_root_walk_path: scan::valid_root refuses its trailing slash) opens nothing.
[[nodiscard]] inline cd::Source disk_source(const WalkUnit& unit, const cd::FileLeg& leg, bool links_are_gaps) {
    const std::string id = "walk:" + unit.path;
    if (!fsw::is_drive_root_walk_path(unit.walk_root) && !scan::valid_root(unit.walk_root))
        return note_source({id, {"inaccessible", "read_failed"}});
    cd::FileRoot fr;
    fr.id = id;
    fr.kind = std::string(kDiskKind);
    fr.root = unit.walk_root;
    fr.store_id = unit.walk_root;
    fr.parse = scan::scan_parser(leg.stop, nullptr); // the walk names no secret (only `scan` declares keystore_secret_ref)
    fr.depth = kWalkDiskDepth;
    fr.admit = scan::candidate;
    // a `.ssh` or `.gnupg` directory on a disk, the unit's root included (a disk mounted in or below one), is read by
    // file name only, under the owner and one-link rule (ADR-3010 D4), the rule a `scan` root applies: no owner of its
    // own, so the owner is that of the file's own directory
    fr.dir_rule = scan::scan_dir_rule({unit.walk_root, kWalkDiskDepth}, leg.stop, nullptr, nullptr);
    fr.sniff_hit = scan::sniff_hit;
    fr.parse_signature = scan::signature_parser(); // a signed image on a disk is read by range, as a `scan` root reads it
    fr.verify_multi_chunk = true;
    fr.paged_dirs = true;
    fr.links_are_gaps = links_are_gaps;
    cd::Source s;
    s.id = id;
    s.kind = fr.kind;
    s.read = cd::file_reader(std::move(fr), leg);
    return s;
}

struct WalkCtx {
    cd::PlatformCtx platform;      ///< the slice's stop predicate and pace hook
    bool view_ok = true;           ///< the thread's view of the disks (placeholders, error mode) is in place
    bool links_are_gaps = false;   ///< Windows: a reparse point the walk skipped is a gap
};

/// `plan` with `pace` run before every read of every source. A store or a keychain has no leg to pace, and a file source
/// also paces its own listings and reads (its shell builds its leg through `cd::paced`).
[[nodiscard]] inline std::vector<cd::Source> paced_sources(std::vector<cd::Source> plan, const std::function<void()>& pace) {
    if (!pace)
        return plan;
    for (cd::Source& s : plan)
        if (s.read)
            s.read = [inner = std::move(s.read), pace](const std::string& position, std::size_t max_items, std::size_t max_bytes) {
                pace();
                return inner(position, max_items, max_bytes);
            };
    return plan;
}

using PlanFn = std::function<std::vector<cd::Source>()>;
using VolumesFn = std::function<WalkVolumes()>;
using LegFn = std::function<cd::FileLeg(const WalkUnit&, const std::function<bool()>& stop)>;

/// The stages of one walk slice. `discover_plan` and `scan_plan` are those actions' own plans; `read_volumes` reads the
/// mount table or the drive list once per slice, and `leg_for` builds the shell's leg of one unit. A plan is built only
/// when the slice reaches its stage, so a slice that ends early reads nothing it did not need.
[[nodiscard]] inline std::vector<cd::Stage> walk_stages(const WalkCtx& ctx, PlanFn discover_plan, PlanFn scan_plan,
                                                        VolumesFn read_volumes, LegFn leg_for) {
    // one read of the disks per slice, shared by the notes and the units
    const auto volumes = [read = std::move(read_volumes), cache = std::make_shared<std::shared_ptr<const WalkVolumes>>()] {
        if (!*cache)
            *cache = std::make_shared<const WalkVolumes>(read());
        return *cache;
    };
    std::vector<cd::Stage> stages;
    const auto paced_plan = [pace = ctx.platform.pace](PlanFn plan) -> PlanFn {
        return [pace, plan = std::move(plan)] { return paced_sources(plan(), pace); };
    };
    stages.push_back({paced_plan(std::move(discover_plan)), true});
    stages.push_back({paced_plan(std::move(scan_plan)), true});
    stages.push_back({[ctx, volumes] {
                          std::vector<cd::Source> plan;
                          if (!ctx.view_ok)
                              return plan;
                          for (const WalkNote& note : volumes()->notes)
                              plan.push_back(note_source(note));
                          return plan;
                      },
                      false});
    stages.push_back({[ctx, volumes, leg_for = std::move(leg_for)] {
                          std::vector<cd::Source> plan;
                          if (!ctx.view_ok) { // the thread's view of the disks is not in place: nothing is walked
                              plan.push_back(note_source({"walk:disks", {"inaccessible", "read_failed"}}));
                              return plan;
                          }
                          const auto all = volumes();
                          for (const WalkUnit& unit : all->units)
                              plan.push_back(disk_source(unit, cd::paced(pruned(leg_for(unit, ctx.platform.stop), all), ctx.platform.pace),
                                                         ctx.links_are_gaps));
                          return plan;
                      },
                      true});
    return stages;
}

// ---- one walk at a time, and the busy answers ----

/// Runs `fn(in_progress)` holding the one walk slot of the process when it is free. The slot is only tried, never
/// waited on, and a guard releases it on every exit, a throw included.
template <class Fn>
[[nodiscard]] auto with_walk_slot(std::mutex& slot, Fn&& fn) {
    std::unique_lock<std::mutex> lock(slot, std::try_to_lock);
    return std::forward<Fn>(fn)(!lock.owns_lock());
}

/// The walk's busy answer, asked before any plan is built: another walk holds the slot (no load reading is taken), or
/// the device says it is busy. Empty: the slice runs.
[[nodiscard]] inline std::string_view walk_busy(bool in_progress, const std::function<bool()>& device_busy) {
    if (in_progress)
        return "walk_in_progress";
    if (device_busy && device_busy())
        return "device_busy";
    return {};
}

// ---- the shells ----
//
// Defined by the one shell compiled for this OS (certificates_walk_{linux,macos,win}.cpp); no unit test links them.

/// The disks of this device, read once per slice: the mount table (POSIX) or the drive list and the profile list
/// (Windows), judged by volumes_of or windows_volumes.
[[nodiscard]] WalkVolumes read_walk_volumes();

/// The leg of one unit: the shell's listing, content read and clock, with `stop` as the slice's stop predicate.
[[nodiscard]] cd::FileLeg make_walk_leg(const WalkUnit& unit, const std::function<bool()>& stop);

} // namespace yuzu::certificates_walk
