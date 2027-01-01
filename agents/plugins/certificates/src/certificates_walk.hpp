// certificates_walk.hpp -- the pure plan of the certificates `walk` action (ADR-3010 D12): find certificates anywhere
// on the local disks, after the likely places. No OS call, no file, no process: the shells
// (certificates_walk_{linux,macos,win}.cpp) read the mount table or the drive list and build the leg of each unit, and
// everything they hand over is judged here, on every OS.
//
// THE STAGES, in this order, one cursor, one sealed token under its own label:
//   1. `discover`'s plan, 2. `scan`'s plan (both bound: read in key order, the cursor names the source it stands in), 3. the notes (unbound: a
//   mount the walk refuses, a user directory it leaves, a disk list it could not read), 4. one `disk` unit per local
//   mount, or per fixed drive on Windows (bound). A stage's plan is built when a slice reaches it.
//
// GUARDRAILS, each by reuse of what the files search already has:
//   - the volume allow-list, the network and pseudo mount refusals and the prune sets are agents/shared/
//     file_search_volume_plan.hpp's build_plan (volumes_of reads its answer, never repeats its rules);
//   - ADR-3010 D10a: Windows and macOS user profile directories are not walked (a note says so); Linux homes are.
//     On macOS the rule is a path rule (/Users/<name>, /private/var/root and the same paths below /Volumes/<volume>):
//     a macOS home kept anywhere else is read.
//     The rule is applied to every entry of a listing, to every unit root and to every refused mount (in_user_dir);
//   - one walk at a time (the walk family's action slot) and a busy device, answered before any plan is built through
//     the shared admission rule (certificates_governor.hpp), the slice governor's pace before every listing and read of
//     every stage (cd::paced for a file leg, paced_sources for the discover and scan sources, whose store and keychain
//     reads have no leg).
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
#include <set>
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

/// The longest source id of the disks stage, `walk:<mount point>`: the key the cursor of a unit names it by.
inline constexpr std::size_t kMaxWalkUnitIdBytes = 5 + kMaxWalkPathBytes;

/// The sealed token of the deepest position of `depth` directories of the longest names, in a unit of the longest id: the
/// file position `<walker token>|<skip>|<stamp>|<count>|<tries>|<passed>|<guard>|<passes>|<piece>` (skip and count at most six
/// digits, a stamp of seven 64-bit fields at most 20 characters each and six colons, tries one digit below kMaxReadTries,
/// passed at most three digits, the guard fourteen hex digits, passes two digits, the piece index one digit) inside the cursor
/// body, sealed and encoded. The sum below gives skip and count seven digits and has no piece field: the piece field's
/// separator and digit are the two digits skip and count give up. Mirrors the layout in file_search_cursor.hpp and the
/// bounds of decode_file_pos (certificates_cursor.hpp); the walk tests seal the real thing.
[[nodiscard]] constexpr std::size_t sealed_bytes_of_deepest_walk_cursor(std::size_t depth) noexcept {
    const std::size_t walker_token =
        4 + 4 * ((57 + depth * (2 + fsr::kMaxNameBytes + 23) + 2 + fsr::kMaxNameBytes + 2) / 3);
    const std::size_t position = walker_token + 1 + 7 + 1 + (7 * 20 + 6) + 1 + 7 + 1 + 1 + 1 + 3 + 1 + cd::kPosGuardHex + 1 + 2;
    return cd::sealed_cursor_bytes(cd::cursor_body_bytes(kMaxWalkUnitIdBytes, kDiskKind.size(), position));
}
static_assert(kMaxWalkUnitIdBytes <= cd::kMaxSourceKeyBytes, "a unit id is its own cursor key");
static_assert(kWalkMaxPositionBytes <= 0xFFFF, "the position length is two bytes of the cursor body");
static_assert(fsr::kMaxCursorTokenBytes == kWalkMaxCursorBytes, "the walk cursor is the parameter limit");
static_assert(sealed_bytes_of_deepest_walk_cursor(kWalkDiskDepth) <= kWalkMaxCursorBytes,
              "the deepest position of the walk's depth must seal within the cursor bound");
static_assert(sealed_bytes_of_deepest_walk_cursor(kWalkDiskDepth + 1) > kWalkMaxCursorBytes,
              "kWalkDiskDepth is the deepest the cursor holds");

// ---- the plan of the disks ----

struct WalkUnit {
    std::string path;      ///< the mount point (`X:/` on Windows): the source id is `walk:<path>`
    std::string walk_root; ///< where the walk starts
    std::vector<std::string> prune; ///< mount points strictly below walk_root, never entered
    /// The network spellings strictly below walk_root (Unit::network): the leg compares them in the plan's folded spelling,
    /// so a share met in another case or normalisation is still refused.
    std::vector<std::string> network{};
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
    /// Windows: the drives and ProfileList these volumes were judged from, so a scan stage of the same slice judges the same
    /// facts (read_once) instead of reading the list again.
    std::optional<scan::WindowsFacts> windows;
    /// The cause of a read that did not answer, which leaves no unit: Windows' ProfileList or volume listing
    /// (ProfileListFacts::cause), or a POSIX mount plan the slice's stop ended. The disk stage says so and carries it
    /// (cd::Source::unanswered). Empty: the reads answered.
    std::string unanswered{};
    /// POSIX: no plan was made of a read that answered: the status of the `walk:mounts` note, which the disk stage
    /// writes as `walk:disks`, because a slice parked before the disks reads no note.
    std::optional<cd::SourceStatus> unplanned{};
};

using scan::without_volume;

/// ADR-3010 D10a: a path in a user profile directory of Windows or macOS. Linux homes are read, so false there. On
/// macOS the shared rule (`/Users/<name>`, `/private/var/root`) is applied to the path and to the path below its
/// `/Volumes/<name>` volume, so a home on a mounted volume is left too (`/Volumes/X/Users/alice`; the volume itself and
/// `/Volumes/X/Users/Shared` are read). The rule is a path rule: a macOS home kept anywhere else is read. On Windows the
/// walker's path `D:/Profiles/alice` is the label `/D:/Profiles/alice` (one helper builds it), compared with the
/// `/<volume>/Users/<name>` rule and with the profile directories the profile list named (`user_roots`).
[[nodiscard]] inline bool in_user_dir(std::string_view path, fsr::Os os, std::span<const std::string> user_roots) {
    return scan::in_user_profile(path, os, user_roots); // the classifier's user rule: one rule for the scan and the walk
}

[[nodiscard]] inline bool in_user_dir(std::string_view path, const WalkVolumes& v) {
    return in_user_dir(path, v.os, v.user_roots);
}

/// The directory entry `name` of `dir` lies in a user directory: the walk never visits or enters it.
[[nodiscard]] inline bool user_dir_pruned(const std::string& dir, const std::string& name, const WalkVolumes& v) {
    return in_user_dir(fsw::walk_detail::join(dir, name), v);
}

/// The mount points a unit's walk never enters, in the spelling the walk builds. The system lists a mount it creates on
/// macOS (autofs's `/home`) under the Data volume (`/System/Volumes/Data/home`), and a walk that starts outside the Data
/// volume meets the same directory as `/home` through its firmlink, so such an entry is pruned as `/home`. The walk of the
/// Data volume itself builds the Data spelling, and the volume's own mount point has no other spelling.
[[nodiscard]] inline std::vector<std::string> walked_prune(const fsr::Unit& u, fsr::Os os) {
    const bool fold = os == fsr::Os::macos && !yuzu::shared::on_macos_data_volume(u.walk_root);
    std::vector<std::string> out;
    out.reserve(u.prune.size());
    for (const std::string& mount : u.prune) {
        auto alias = fold ? yuzu::shared::macos_data_volume_alias(mount) : std::nullopt;
        out.push_back(alias ? std::move(*alias) : mount);
    }
    std::ranges::sort(out);
    const auto twice = std::ranges::unique(out);
    out.erase(twice.begin(), twice.end());
    return out;
}

/// The units and notes of a POSIX mount table, read through the shared plan. A unit whose root is in a user directory
/// is no unit and a refused mount there gets no note (build_plan gives a local volume mounted at /Users/jsmith/Documents
/// a unit of its own, and pruning entries cannot stop a root): the one `walk:user_directories` note covers both.
/// nullopt, or a table that describes no root: one note and no unit. `cut`: the planning was stopped or passed its step
/// bound, so the note says a bound of the walk and not an unread table.
[[nodiscard]] inline WalkVolumes volumes_of(const std::optional<fsr::VolumePlan>& plan, fsr::Os os, bool cut = false) {
    WalkVolumes v;
    v.os = os;
    if (!plan || !plan->valid) {
        v.unplanned = cut ? cd::SourceStatus{cd::CoverageState::partial, "walk_budget"}
                          : cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"};
        v.notes.push_back({"walk:mounts", *v.unplanned});
    } else {
        const fsr::RefusedRows refused = fsr::refused_with_respelled(*plan);
        bool dropped = refused.volumes_dropped != 0;
        for (const fsr::Unit* tree : fsr::trees(*plan)) { // every tree of a container is a disk source of its own
            const fsr::Unit& u = *tree;
            if (in_user_dir(u.walk_root, v))
                continue;
            if (u.mount_point.size() > kMaxWalkPathBytes) {
                dropped = true;
                continue;
            }
            v.units.push_back({u.mount_point, u.walk_root, walked_prune(u, os), u.network});
        }
        for (const fsr::Refused& r : refused.rows) {
            if (in_user_dir(r.mount_point, v))
                continue;
            if (r.mount_point.size() > kMaxWalkPathBytes) {
                dropped = true;
                continue;
            }
            v.notes.push_back({"walk:" + r.mount_point,
                               {r.reason == fsr::Reason::firmlinks_only ? cd::CoverageState::partial : cd::CoverageState::not_attempted,
                                cd::reason_of(fsr::to_token(r.reason))}});
        }
        if (dropped)
            v.notes.push_back({"walk:volumes", {cd::CoverageState::partial, "walk_budget"}});
    }
    if (os != fsr::Os::linux_os)
        v.notes.push_back({"walk:user_directories", {cd::CoverageState::not_attempted, "user_dir_unmeasured"}});
    return v;
}

/// The units and notes of one mount-table read, on a POSIX host: a table that was not read (nullopt: a failed or capped
/// read, more mount points than the reader keeps) or one holding a line that yielded no entry is no table, since a
/// mount the walk did not see could be a network mount, so it plans nothing and volumes_of gives the one failed note;
/// otherwise the plan is built from "/" and judged by volumes_of. Both POSIX shells make this one call over
/// fsw::read_mount_table.
///
/// On Linux a bind mount of one FILE (a container's /etc/hosts, a CA bundle mounted into it) is no volume: it would be a
/// unit whose root is no directory, and its mount point would be pruned from the unit that holds it, so the file is read by
/// nobody. `is_file_mount` (the shell's answer for a mount point, by the walk's own root state) opens the mount point, so
/// it is asked only about the mount points of the plan's units: such a mount leaves the table, the plan is built again
/// until it holds none, and the unit that holds the file reads it like any other file. A mount the plan refuses is never
/// asked about and stays in the table: its note and its prune are what keep the walk off it.
///
/// `stop` (when set) ends the planning and is asked before each `is_file_mount` call too, so a plan not wholly probed
/// is a stopped one; `steps` bounds the overlay judging of one slice's plan, every rebuild together. A stopped or
/// over-budget plan is no plan, so the one note and no unit. A plan the stop ended is also a read that did not answer
/// (`deadline_exceeded`: the stop turns true while a plan is built only by the slice's deadline), so a resumed disk
/// slice asks again.
[[nodiscard]] inline WalkVolumes volumes_of_table(const std::optional<yuzu::shared::MountTable>& table, fsr::Os os,
                                                  const std::function<bool(const std::string& mount_point)>& is_file_mount = {},
                                                  const std::function<bool()>& stop = {},
                                                  std::uint64_t steps = yuzu::shared::kMaxOverlayJudgeSteps) {
    std::optional<fsr::VolumePlan> plan;
    yuzu::shared::OverlayJudgeBudget budget{.steps_left = steps, .stop = stop};
    if (table && table->malformed == 0) {
        plan = fsr::build_plan(*table, "/", os, budget);
        if (os == fsr::Os::linux_os && is_file_mount) {
            yuzu::shared::MountTable kept = *table;
            std::set<std::string> asked;
            for (bool dropped = true; dropped;) {
                dropped = false;
                for (const fsr::Unit* tree : fsr::trees(*plan))
                    if (asked.insert(tree->mount_point).second) {
                        if (!budget.take(0)) // one stop poll before each probe
                            break;
                        if (is_file_mount(tree->mount_point)) {
                            std::erase_if(kept.entries, [&](const yuzu::shared::MountEntry& e) {
                                return e.mount_point == tree->mount_point &&
                                       yuzu::shared::is_searchable_local_fstype(e.fstype);
                            });
                            dropped = true;
                        }
                    }
                if (budget.cut) { // a unit left unprobed can be a file mount
                    plan.reset();
                    break;
                }
                if (dropped)
                    plan = fsr::build_plan(kept, "/", os, budget);
            }
        }
    }
    WalkVolumes v = volumes_of(plan, os, budget.cut);
    if (budget.cut && stop && stop())
        v.unanswered = "deadline_exceeded";
    return v;
}

// ---- Windows: the drives and the profile list, judged whole ----

using scan::DriveClass;
using scan::kErrorNoMoreItems;
using scan::kErrorSuccess;
using scan::ProfileFact;
using scan::ProfileListFacts;
using scan::ProfileRoot;
using scan::profile_label;
using scan::WinDrive;

/// The units and notes of a Windows device. The profile list is judged WHOLE, before any record is dropped: a list that
/// could not be read in full, a volume listing that did not answer (`volumes_cause`), or a list whose profile directory is,
/// or is reached through, a link or a mount point (its label does not name where it is, so another drive would walk it),
/// walks no drive. Otherwise a volume is one unit, walked from the first fixed letter that names it (a later letter of the
/// same volume is a `duplicate_mount` note, and a fixed letter no volume names is `volume_unidentified`), and the profile
/// directories, spelled onto their unit's letter, are the user roots the walk leaves.
[[nodiscard]] inline WalkVolumes windows_volumes(std::span<const WinDrive> drives, const ProfileListFacts& facts,
                                                 std::string_view volumes_cause = {}) {
    WalkVolumes v;
    v.os = fsr::Os::windows;
    scan::ProfileJudgement judged = scan::judge_profile_list(drives, facts, volumes_cause);
    v.unanswered = facts.cause.empty() ? std::string(volumes_cause) : facts.cause;
    // a running Windows device has a system drive: no letter is a drive list that could not be read (when the list's
    // own read did not answer, the disk stage's `walk:disks` row carries that cause instead)
    if (drives.empty() && v.unanswered.empty())
        v.notes.push_back({"walk:disks", {cd::CoverageState::inaccessible, "read_failed"}});
    if (const auto status = judged.status()) {
        v.notes.push_back({"walk:profiles", *status});
    } else {
        v.user_roots = std::move(judged.roots);
        for (const WinDrive& d : drives) {
            const std::string root = std::string(1, d.letter) + ":/";
            switch (d.cls) {
            case DriveClass::fixed: {
                const char unit = scan::unit_letter_of(drives, d);
                if (unit == '\0')
                    v.notes.push_back({"walk:" + root, {cd::CoverageState::not_attempted, "volume_unidentified"}});
                else if (unit != d.letter)
                    v.notes.push_back({"walk:" + root, {cd::CoverageState::not_attempted, "duplicate_mount"}});
                else
                    v.units.push_back({root, root, {}});
                break;
            }
            case DriveClass::not_fixed: v.notes.push_back({"walk:" + root, {cd::CoverageState::not_attempted, "fstype_not_allowed"}}); break;
            case DriveClass::unknown: v.notes.push_back({"walk:" + root, {cd::CoverageState::inaccessible, "read_failed"}}); break;
            }
        }
    }
    v.notes.push_back({"walk:user_directories", {cd::CoverageState::not_attempted, "user_dir_unmeasured"}});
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
    return scan::retyped_listings(std::move(leg), [volumes = std::move(volumes)](const std::string& dir, std::vector<fsw::DirEntry>& entries) {
        retype_pruned(dir, entries, *volumes);
    });
}

// ---- the sources ----

/// A source that answers with a coverage status of the walk itself: a note.
[[nodiscard]] inline cd::Source note_source(const WalkNote& note) {
    return cd::status_source(note.id, std::string(kDiskKind), note.status);
}

/// One unit: the walk of its root with the scan's candidate rule, key-directory rule, sniff, parser and integrity
/// control, the disk depth, and paged directories (the one root that sets them). A root that is neither a valid root nor a bare drive root
/// (`C:/`, fsw::is_drive_root_walk_path: scan::valid_root refuses its trailing slash) opens nothing.
[[nodiscard]] inline cd::Source disk_source(const WalkUnit& unit, const cd::FileLeg& leg, bool links_are_gaps) {
    const std::string id = "walk:" + unit.path;
    if (!fsw::is_drive_root_walk_path(unit.walk_root) && !scan::valid_root(unit.walk_root))
        return note_source({id, {cd::CoverageState::inaccessible, "read_failed"}});
    cd::FileRoot fr;
    fr.id = id;
    fr.kind = std::string(kDiskKind);
    fr.root = unit.walk_root;
    fr.store_id = unit.walk_root;
    fr.parse = scan::scan_parser(nullptr); // the walk names no secret (only `scan` declares keystore_secret_ref)
    fr.reader = cd::Reader::scan;
    fr.depth = kWalkDiskDepth;
    fr.admit = scan::candidate;
    // a `.ssh` or `.gnupg` directory on a disk, the unit's root included (a disk mounted in or below one), is read by
    // file name only, under the owner and one-link rule (ADR-3010 D4), the rule a `scan` root applies: no owner of its
    // own, so the owner is that of the file's own directory
    fr.dir_rule = scan::scan_dir_rule({unit.walk_root, kWalkDiskDepth}, nullptr, nullptr);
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
    cd::PlatformCtx platform;      ///< the slice's stop predicate, pace hook and load-cut predicate
    bool view_ok = true;           ///< the thread's view of the disks (placeholders, error mode) is in place
    bool links_are_gaps = false;   ///< Windows: a reparse point the walk skipped is a gap
};

/// `plan` with `pace` run before every read of every source. A store or a keychain has no leg to pace, and a file source
/// also paces its own listings and reads (its shell builds its leg through `cd::paced`). A read the stop cuts after the pace
/// is not made, and one whose pace threw is not made either: both answer an interrupted chunk at the position they were
/// asked for, so the slice ends there and the next one reads it (#9682). The plan shares one latch: a hook that threw is
/// not run again by any source of it.
[[nodiscard]] inline std::vector<cd::Source> paced_sources(std::vector<cd::Source> plan, const std::function<void()>& pace,
                                                           const std::function<bool()>& stop) {
    if (!pace)
        return plan;
    const auto halted = std::make_shared<bool>(false);
    for (cd::Source& s : plan)
        if (s.read) {
            s.read = [inner = std::move(s.read), pace, stop, halted](const std::string& position, std::size_t max_items,
                                                                    std::size_t max_bytes) {
                if (*halted || !cd::pace_allows(pace, stop, *halted)) {
                    cd::Chunk cut;
                    cut.finished = false;
                    cut.interrupted = true;
                    cut.end_position = position;
                    return cut;
                }
                return inner(position, max_items, max_bytes);
            };
        }
    return plan;
}

using PlanFn = std::function<std::vector<cd::Source>()>;
using VolumesFn = std::function<WalkVolumes()>;

/// `read` wrapped so it runs once: the scan stage and the volume stage of one slice share one read of the disks and, on
/// Windows, one ProfileList.
[[nodiscard]] inline VolumesFn read_once(VolumesFn read) {
    return [read = std::move(read), cache = std::make_shared<std::shared_ptr<const WalkVolumes>>()] {
        if (!*cache)
            *cache = std::make_shared<const WalkVolumes>(read());
        return **cache;
    };
}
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
    const auto paced_plan = [pace = ctx.platform.pace, stop = ctx.platform.stop](PlanFn plan) -> PlanFn {
        return [pace, stop, plan = std::move(plan)] { return paced_sources(plan(), pace, stop); };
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
                          // no disk is walked: one row says why, whatever the stop says
                          const auto not_walked = [](cd::SourceStatus why) {
                              std::vector<cd::Source> plan{note_source({"walk:disks", std::move(why)})};
                              plan.front().written_past_stop = true;
                              return plan;
                          };
                          if (!ctx.view_ok) // the thread's view of the disks is not in place
                              return not_walked({cd::CoverageState::inaccessible, "read_failed"});
                          const auto all = volumes();
                          if (!all->unanswered.empty())
                              return not_walked({cd::CoverageState::inaccessible, cd::reason_of(all->unanswered)});
                          if (all->unplanned)
                              return not_walked(*all->unplanned);
                          std::vector<cd::Source> plan;
                          for (const WalkUnit& unit : all->units)
                              plan.push_back(disk_source(unit, cd::paced(pruned(leg_for(unit, ctx.platform.stop), all), ctx.platform.pace, ctx.platform.yielding),
                                                         ctx.links_are_gaps));
                          return plan;
                      },
                      true});
    return stages;
}

// ---- the shells ----
//
// Defined by the one shell compiled for this OS (certificates_walk_{linux,macos,win}.cpp); no unit test links them.

/// The disks of this device, read once per slice: the mount table (POSIX) or the drive list and the profile list
/// (Windows), judged by volumes_of or windows_volumes. `stop` ends the planning of the mount table (POSIX).
[[nodiscard]] WalkVolumes read_walk_volumes(const std::function<bool()>& stop);

/// The leg of one unit: the shell's listing, content read and clock, with `stop` as the slice's stop predicate.
[[nodiscard]] cd::FileLeg make_walk_leg(const WalkUnit& unit, const std::function<bool()>& stop);

} // namespace yuzu::certificates_walk
