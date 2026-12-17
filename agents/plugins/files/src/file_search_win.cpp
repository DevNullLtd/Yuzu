/**
 * file_search_win.cpp -- the Windows shell of the files plugin: the one volume that holds the root, the
 * leg of the searched unit over confined_fs, the facts of a matched file with the two ioctls, the NTFS reads
 * bound to the volume, the name rule, the cursor key and the worker environment, bound to the neutral shell
 * through file_search_os.hpp. It binds Win32 and NT calls to the pure rules of file_search_win_rules.hpp and
 * DECIDES NOTHING itself: every classification, status reading and mapping is a function there, unit-tested on
 * every OS. Self-gated to Windows (empty elsewhere, where file_search_posix.cpp binds the same names).
 *
 * ONE VOLUME, TWO SOURCES. A Windows search never crosses a volume (to the walk a mount point is a reparse entry
 * and is skipped; the file records are one volume's), so a named root's plan holds ONE unit, the volume of the
 * root; the all-volumes root `*` plans one unit per volume the host lists, each searched on its own. A unit is
 * walked unless the one rule (enum_source_token) picks the NTFS file records for it. This TU spells agent
 * core's three NTFS reads once each (the volume's facts, inside the volume query; a page of records and the
 * names of a batch of ids, on the slice's worker), each by the volume GUID name, and decides nothing about
 * their answers (file_search_ntfs_source.hpp does). Agent core opens the volume and sends those control codes;
 * this TU does neither. A match from the records gets its facts and extents from the same leg facts as a
 * walk's match, which also answers kNoteDatalessFolder when a folder on its way is one the walk never lists.
 *
 * ONE WINDOWS LEG. The WinFs of this file lists through the shared directory leg (WinDirLeg in
 * agents/shared/fs_walk_win.hpp), which every consumer of the walker uses: it opens the volume root and each
 * directory below it through agent-core confined_fs and carries the cloud rules below. What is this plugin's
 * own is the cloud policy it hands that leg (a populated cloud folder is listed) and the facts of a matched
 * file: the attribute-only open and the two ioctls.
 *
 * THE PLUGIN OPENS NOTHING BY PATH. The shared leg opens the volume root by its GUID path with
 * confined_fs::open_root (so a drive letter re-pointed between slices cannot move it) and every directory
 * below it, every hop of the root path included, with confined_fs::open_dir_at: parent-handle-relative, no
 * reparse followed, long paths work. The only file open this TU makes is confined_fs::open_file_attributes_at.
 * No label is ever handed to the OS.
 *
 * A MATCHED FILE IS READ ONLY WHEN A FILTER ASKS, and not here: with a `version` or `product` filter the leg
 * hands the unit's volume root, the directory's label components and the entry's name to one bounded agent-core
 * call (yuzu::agent::read_binary_version, made once, in WinFs::version), which re-opens the file itself
 * (attribute-only first, then the one data open) and reads its header. This plugin spells no data right.
 *
 * WHAT KEEPS A SEARCH FROM RECALLING A CLOUD PLACEHOLDER (measured; the invariant, stated once). No open flag
 * is relied on: FILE_OPEN_NO_RECALL was measured to protect nothing (a read on such a handle hydrated the
 * file, and enumerating such a directory handle populated it) and is sent on no open. Safety rests on four
 * rules. (i) Every file handle is attribute-only, so it can neither read nor hydrate. (ii) The LISTING
 * attributes decide before any open: nothing marked recall-on-open, recall-on-data-access or offline is
 * opened, enumerated or read (a file reads unsupported:placeholder, a folder is a dataless gap). (iii) A
 * directory's attributes and tag are re-read on the OPENED handle before any enumeration (inside confined_fs
 * for a tagged directory, here for an untagged one), and a handle that fails is closed unread. (iv) Every
 * directory, cloud or ordinary, is opened in the one existing form. An open alone was measured to cause no
 * provider callback of any kind. THE WINDOW THAT IS LEFT: between the recheck and the first enumeration call
 * on one handle, a provider can turn a populated folder back into a not-populated one, and no enumeration
 * mode refuses population. Its worst case is that the provider fills in that ONE folder's entries (names and
 * metadata, never file content: no file handle carries a data right), or, with no provider running, that the
 * listing fails with ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING, which reads dataless. A provider that never
 * answers the population callback blocks that one enumeration: the slice runs to its bound, the worker is
 * abandoned and the volume reads stalled until the call returns (the driver's abandon path). A recall-on-open
 * folder named on the ROOT PATH is opened (never listed) because no listing precedes a root hop and a handle does
 * not report that bit; opening was measured harmless for a recall-on-data-access folder, a recall-on-open one
 * was not measured. THE NTFS SOURCE keeps these outcomes with one stated difference: agent core's names read
 * opens the parent folder of a matched, locally present file by id (attributes only, as itself, never listed)
 * with no recall check, a recall-marked or offline cloud folder included (#8755). A matched record that is itself
 * marked is never passed to it, and the facts of a match go only through the hops above, which refuse such a
 * folder. Those hops have no listing before them either, so a recall-on-open folder on a resolved path is not
 * seen.
 *
 * THE TWO IOCTLS, both on the attribute-only handle, once per matched file whose decision says `ioctl`:
 * FSCTL_GET_EXTERNAL_BACKING first (a CompactOS/WOF file lists as a plain file and its retrieval pointers
 * read as ONE hole, so backing is ruled out before any extent is trusted), then
 * FSCTL_GET_RETRIEVAL_POINTERS (one call, no paging). The shell passes GetLastError() verbatim and the pure
 * rules decide the status.
 *
 * NOTHING BEFORE THE WORKER. os_make_leg is allocation only; its handles and the cluster size are opened
 * lazily on first use. The driver builds the leg, and reads the profile roots, on the slice's worker. The
 * bounded volume queries below, and for the all-volumes root the one bounded listing of the host's volumes,
 * are the only filesystem or registry calls made before the worker: they run on the pool thread after the
 * cursor is authenticated and the slot is taken, the all-volumes root under one budget (kVolumeDiscoveryDeadline).
 */
#include "file_search_execute.hpp"

#if defined(_WIN32)

#include "file_search_win_rules.hpp"

#include <bounded_wait.hpp>
#include <fs_walk_win.hpp>
#include <user_profile_model.hpp>
#include <win_profiles.hpp>
#include <win_placeholder_view.hpp>
#include <win_str.hpp>
#include <win_thread_error_mode.hpp>

#include <yuzu/agent/confined_fs.hpp>
#include <yuzu/agent/win_ntfs_enum.hpp>
#include <yuzu/agent/win_volumes.hpp>

#include <winioctl.h> // after <windows.h>: the control codes and the retrieval-pointer structures

#include <bcrypt.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#pragma comment(lib, "bcrypt")

namespace yuzu::file_search {

namespace wr = win_rules;
namespace cfs = yuzu::agent::confined_fs;

// ---- the platform ----

const Os kOs = Os::windows;
// A literal: the catch-all must answer without allocating outside its own guarded calls.
const std::string_view kExceptionProvenance = "windows:files:exception";

std::expected<std::string, RequestError> os_normalise_root(std::string_view raw) {
    return wr::normalise_windows_root(raw);
}

// ---- the cursor key ----

bool os_draw_cursor_key(CursorKey& key) noexcept {
    if (::BCryptGenRandom(nullptr, key.data(), static_cast<ULONG>(key.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        return true;
    key.fill(0); // never leave a partial draw behind
    return false;
}

// ---- the worker ----

/// Runs inside the worker thread for the whole call of `body`: hard-error dialogs suppressed for this thread
/// (a not-ready volume would otherwise block it), background priority for the thread's CPU and I/O, and the
/// thread's cloud-files view set to exposed (never the process-wide switch, which the source tripwire forbids).
/// All three end when `body` returns (the error mode by its guard, background mode by the END call below, the
/// view by restoring the mode the first call returned), so the environment lasts exactly as long as `body` on
/// any thread, pooled or fresh.
void os_in_worker_environment(const std::function<void()>& body) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    struct BackgroundMode {
        bool begun;
        BackgroundMode() : begun(::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0) {}
        BackgroundMode(const BackgroundMode&) = delete; // a copy would end the mode twice
        BackgroundMode& operator=(const BackgroundMode&) = delete;
        ~BackgroundMode() {
            if (begun)
                (void)::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
        }
    } background;
    const yuzu::win::ScopedExposedPlaceholderView view;
    body();
}

// ---- names ----

namespace {

[[nodiscard]] std::string windows_upcase(std::string_view name) {
    if (std::ranges::all_of(name, [](unsigned char c) { return c < 0x80; })) {
        std::string out(name);
        for (auto& c : out)
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - 'a' + 'A');
        return out;
    }
    // Not ASCII: UTF-8 to UTF-16 through win_str.hpp, the invariant locale's upper-casing, back to UTF-8. Any
    // failure leaves the bytes as they are (a name that cannot be converted compares as the bytes it is). The
    // shared conversion replaces an invalid sequence rather than failing, so strictness is the round trip: a
    // name that does not convert back to its own bytes was not valid UTF-8.
    const std::wstring wide = yuzu::win::to_wide(name);
    if (wide.empty() || yuzu::win::from_wide(wide.data(), static_cast<int>(wide.size())) != name)
        return std::string(name);
    const int wide_len = static_cast<int>(wide.size());
    const int up_len = ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, wide.data(), wide_len, nullptr, 0, nullptr,
                                       nullptr, 0);
    if (up_len <= 0)
        return std::string(name);
    std::wstring upper(static_cast<std::size_t>(up_len), L'\0');
    if (::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, wide.data(), wide_len, upper.data(), up_len, nullptr,
                        nullptr, 0) != up_len)
        return std::string(name);
    std::string out = yuzu::win::from_wide(upper.data(), up_len);
    return out.empty() ? std::string(name) : out;
}

} // namespace

fsr::NameSemantics os_name_semantics() {
    return {"windows_upcase_v1", [](std::string_view s) { return windows_upcase(s); }};
}

// ---- the volume ----

namespace {

/// What one bounded query learns about a volume: the shared record, strings and numbers only, because the closure
/// that fills it owns copies and outlives its caller when the bound passes.
using VolumeFacts = wr::VolumeFacts;

/// The bound of the whole volume query, and of the NTFS volume facts asked inside it.
constexpr std::chrono::milliseconds kVolumeQueryDeadline{5'000};
constexpr std::chrono::milliseconds kNtfsFactsDeadline{4'000};
static_assert(kNtfsFactsDeadline < kVolumeQueryDeadline, "the facts read must end inside the query that asks it");

/// The one budget of an all-volumes discovery: the listing of the volumes and every query about them. It is above
/// one query's bound so that a volume that blocks leaves time to say so.
constexpr std::chrono::milliseconds kVolumeDiscoveryDeadline{10'000};
static_assert(kVolumeDiscoveryDeadline > kVolumeQueryDeadline, "a blocked query must end inside the discovery budget");
static_assert(yuzu::agent::win::kVolumeNamesDeadline < kVolumeDiscoveryDeadline,
              "the listing must end inside the discovery budget");

/// Asks the OS about `volume` (`C:` or `Volume{guid}`). Never the process-wide error mode: a thread-scoped
/// guard holds for the whole closure.
[[nodiscard]] VolumeFacts query_volume(const std::string& volume, bool root_is_volume_root, bool depth_limited) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    VolumeFacts v;
    const std::string root_utf8 = wr::volume_root_path(volume);
    const std::wstring root = yuzu::win::to_wide(root_utf8);
    if (root.empty())
        return v; // unknown drive type: refused by the plan
    if (volume.starts_with("Volume{")) {
        v.has_guid = true;
        v.guid_path = root_utf8;
    } else {
        wchar_t guid[64] = {};
        if (::GetVolumeNameForVolumeMountPointW(root.c_str(), guid, 64) != 0) {
            v.has_guid = true;
            v.guid_path = yuzu::win::from_wide(guid);
        }
    }
    const std::wstring typed_root = v.has_guid ? yuzu::win::to_wide(v.guid_path) : root;
    v.drive_type = ::GetDriveTypeW(typed_root.c_str());
    if (v.drive_type == DRIVE_FIXED && v.has_guid) {
        wchar_t fs_name[MAX_PATH + 1] = {};
        DWORD serial = 0;
        if (::GetVolumeInformationW(typed_root.c_str(), nullptr, 0, &serial, nullptr, nullptr, fs_name, MAX_PATH) != 0) {
            v.info_ok = true;
            v.serial = serial;
            v.fs_name = yuzu::win::from_wide(fs_name);
        }
    }
    if (wr::ntfs_source_candidate(v.drive_type, v.fs_name, root_is_volume_root, depth_limited)) {
        const auto facts = yuzu::agent::win::read_ntfs_volume(wr::ntfs_volume_name(v.guid_path), kNtfsFactsDeadline);
        v.source = std::string(
            wr::enum_source_token(v.drive_type, v.fs_name, root_is_volume_root, depth_limited, facts));
    }
    return v;
}

/// The volume queries that timed out and have not returned, one per volume spelling. Touched only by the pool
/// thread that holds the slice slot (the driver reads the mount table at its step 4); a blocked query thread
/// sets only its own done flag.
BlockedQueries g_blocked_queries;

/// The module's bounded call as the driver's runner: the same three outcomes, spelled in the driver's terms.
[[nodiscard]] RunOutcome<VolumeFacts> run_bounded_volume_query(std::chrono::milliseconds timeout,
                                                               std::function<VolumeFacts()> work) {
    auto ran = yuzu::shared::bounded_call_ex(timeout, std::move(work));
    RunOutcome<VolumeFacts> out;
    switch (ran.status) {
    case yuzu::shared::BoundedCallStatus::Completed:
        out.status = RunStatus::completed;
        out.value = std::move(ran.value);
        break;
    case yuzu::shared::BoundedCallStatus::TimedOut:
        out.status = RunStatus::timed_out;
        break;
    case yuzu::shared::BoundedCallStatus::Rejected:
        out.status = RunStatus::rejected;
        break;
    }
    return out;
}

/// One volume's facts under `allowance`, in a bounded call. A query that timed out is not asked again until it
/// returns: each retry would leave one more thread, and one more of the module's bounded-call slots, behind.
/// Another volume is unaffected. The rule is driver_detail::bounded_blockable_query, pinned by a portable test.
/// `blocked` tells a query that is stuck in the system from one that could not be asked at all (no worker).
[[nodiscard]] wr::Asked ask_volume(const std::string& volume, std::chrono::milliseconds allowance, bool whole,
                                  bool depth_limited) {
    auto ran = driver_detail::bounded_blockable_query<VolumeFacts>(
        g_blocked_queries, volume, allowance, &run_bounded_volume_query,
        [volume, whole, depth_limited] { return query_volume(volume, whole, depth_limited); });
    if (ran)
        return {wr::AskStatus::answered, std::move(*ran)};
    return {ran.error() == driver_detail::QueryFailure::blocked ? wr::AskStatus::blocked : wr::AskStatus::not_asked, {}};
}

} // namespace

/// The mount table of a Windows search. A named root: the ONE entry of the volume that holds it; a timeout or a
/// refused worker reads as an unreadable table. The all-volumes root: an entry per volume of the host, from one
/// bounded listing and one bounded query per volume, all inside kVolumeDiscoveryDeadline (win_rules).
std::optional<yuzu::shared::MountTable> os_read_mounts(const std::string& root, const std::function<bool()>& stop,
                                                       bool depth_limited) {
    if (root == fsr::kAllVolumesRoot) {
        const auto until = wr::Clock::now() + kVolumeDiscoveryDeadline;
        // The ONE read of the volume names; the lexical gate allows this file to call it and no other.
        const auto listing = yuzu::agent::win::read_volume_names(yuzu::agent::win::kVolumeNamesDeadline);
        return wr::windows_mount_table(
            listing,
            [depth_limited](const std::string& volume, std::chrono::milliseconds allowance) {
                // every unit is walked from its own mount point
                return ask_volume(volume, allowance, true, depth_limited);
            },
            kVolumeQueryDeadline, &wr::Clock::now, until, stop);
    }
    const auto label = wr::split_label(root);
    if (!label)
        return std::nullopt;
    const wr::Asked asked =
        ask_volume(label->volume, kVolumeQueryDeadline, label->components.empty(), depth_limited);
    if (asked.status != wr::AskStatus::answered)
        return std::nullopt;
    yuzu::shared::MountTable table;
    table.entries.push_back(wr::mount_entry_of(label->volume, asked.facts));
    return table;
}

// ---- the leg of one unit ----

namespace {

/// The components of `dir` below the walk root, which the shared leg opens hop by hop; nullopt for a directory
/// that is not under it or whose label does not split.
[[nodiscard]] std::optional<std::vector<std::string>> below_walk_root(const std::string& dir, const std::string& walk_root) {
    if (!under(dir, walk_root))
        return std::nullopt;
    auto d = wr::split_label(dir);
    const auto w = wr::split_label(walk_root);
    if (!d || !w)
        return std::nullopt;
    // under() put the walk root's components first in the directory's.
    d->components.erase(d->components.begin(), d->components.begin() + static_cast<std::ptrdiff_t>(w->components.size()));
    return std::move(d->components);
}

/// The walk root's hops below the volume root; none for a label that does not split (the leg then refuses).
[[nodiscard]] std::vector<std::string> walk_root_components(const std::string& walk_root) {
    auto label = wr::split_label(walk_root);
    return label ? std::move(label->components) : std::vector<std::string>{};
}

/// How the shared leg is built for this unit: the plugin's cloud policy (a populated cloud folder is listed, a
/// recall-marked one never), the unit's own filesystem name (so the leg asks the volume nothing more), and a
/// refusal of every call when the walk root's label does not split.
[[nodiscard]] fsw::WinDirLegOptions leg_options(const std::string& walk_root, const std::string& fstype) {
    fsw::WinDirLegOptions options;
    options.reparse = cfs::ReparseDirs::allow_populated_cloud;
    options.fs_name = fstype;
    options.admit = [splits = wr::split_label(walk_root).has_value()] { return splits; };
    return options;
}

/// One unit's filesystem: the shared Windows leg for the walk (agents/shared/fs_walk_win.hpp, the ONE leg every
/// consumer lists through), and the facts of a matched file, which are this plugin's own. NOT thread-safe: one
/// walk per leg, as the POSIX leg. Everything it opens, it opens lazily, on first use, on the thread that walks.
class WinFs {
public:
    WinFs(std::string walk_root, std::string root_field, std::string fstype)
        : root_field_(root_field), stable_(wr::fs_has_stable_ids(fstype)),
          leg_(std::move(root_field), walk_root_components(walk_root),
               [walk_root](const std::string& dir) { return below_walk_root(dir, walk_root); },
               leg_options(walk_root, fstype)) {}

    [[nodiscard]] fsw::RootState root_state() { return leg_.root_state(); }

    [[nodiscard]] fsw::ListResult list(const std::string& dir, std::size_t cap) { return leg_.list(dir, cap); }

    [[nodiscard]] FileFacts facts(const std::string& dir, const fsw::DirEntry& entry) {
        FileFacts f;
        f.extents.state = ExtentsState::failed;
        if (leg_.root_state() != fsw::RootState::ok)
            return f;
        const auto attributes = static_cast<std::uint32_t>(entry.leg_hint >> 32);
        const auto tag = static_cast<std::uint32_t>(entry.leg_hint & 0xFFFFFFFFu);
        // Decided from the listing BEFORE any open: a placeholder is never opened.
        const wr::ExtentsDecision listed = wr::extents_decision(attributes, wr::classify(attributes, tag).family);
        if (!listed.open) {
            f.extents.state = ExtentsState::unsupported;
            f.extents.note = listed.note;
            return f;
        }
        const auto a = leg_.acquire(dir);
        if (a.failure) {
            // A folder on the way that the walk would never list, said apart: for a match from the file
            // records the driver reports that folder's gap instead of the match.
            if (a.failure->list == fsw::ListError::dataless) {
                f.extents.state = ExtentsState::unsupported;
                f.extents.note = wr::kNoteDatalessFolder;
            }
            return f;
        }
        if (entry.type == fsw::DirEntry::Type::dir)
            return f; // asked about the hops alone (the file records' source): nothing is opened for a folder
        const cfs::OpenFileResult opened = cfs::open_file_attributes_at(a.handle, entry.name, leg_.identity());
        if (!opened.h.valid())
            return f;
        // The same decision again from the HANDLE: an entry that became a link, a directory, an entry the leg
        // cannot search or a placeholder since it was listed is read as failed, with no ioctl.
        const auto now = wr::handle_decision(opened.attributes, opened.reparse_tag);
        if (!now || !now->open)
            return f;
        f.facts = wr::opened_facts(opened);
        if (!now->ioctl) {
            f.extents.state = ExtentsState::unsupported;
            f.extents.note = now->note;
            return f;
        }

        // The FIRST of the two DeviceIoControl calls: is the file externally backed (CompactOS, WOF)?
        BYTE backing[128] = {};
        DWORD bytes = 0;
        const BOOL backing_ok = ::DeviceIoControl(opened.h.get(), FSCTL_GET_EXTERNAL_BACKING, nullptr, 0, backing,
                                                  sizeof(backing), &bytes, nullptr);
        switch (wr::external_backing_of(backing_ok != 0 ? 0 : ::GetLastError())) {
        case wr::Backing::backed:
            f.extents.state = ExtentsState::unsupported;
            f.extents.note = wr::kNoteWofBacking;
            return f;
        case wr::Backing::unknown:
            return f; // backing could not be ruled out: an extent list is never reported
        case wr::Backing::not_backed:
            break;
        }

        // The SECOND: the retrieval pointers, one call, no paging. A buffer under 32 bytes answers
        // ERROR_INSUFFICIENT_BUFFER, not ERROR_MORE_DATA: the static_assert keeps it above that.
        constexpr std::size_t kHeader = offsetof(RETRIEVAL_POINTERS_BUFFER, Extents);
        constexpr std::size_t kRun = sizeof(RETRIEVAL_POINTERS_BUFFER::Extents[0]);
        alignas(8) BYTE buffer[kHeader + kMaxExtents * kRun] = {};
        static_assert(sizeof(buffer) >= 32, "a smaller buffer answers ERROR_INSUFFICIENT_BUFFER");
        STARTING_VCN_INPUT_BUFFER start{};
        start.StartingVcn.QuadPart = 0;
        bytes = 0;
        const BOOL pointers_ok = ::DeviceIoControl(opened.h.get(), FSCTL_GET_RETRIEVAL_POINTERS, &start, sizeof(start),
                                                   buffer, sizeof(buffer), &bytes, nullptr);
        const DWORD error = pointers_ok != 0 ? 0 : ::GetLastError();

        // The shell decides nothing about the status: on success or ERROR_MORE_DATA it takes the runs that lie
        // inside the bytes returned, on any other error none, and hands the code over verbatim.
        std::vector<wr::Run> runs;
        std::uint64_t starting_vcn = 0;
        if ((error == 0 || error == wr::kErrorMoreData) && bytes >= kHeader) {
            // `buffer` is a local alignas(8) BYTE array that the call above filled and that outlives this
            // read. It is read, const, through the system's own structure type, and only the header and the
            // runs that lie inside `bytes` are touched (retrieval_runs_to_read holds the count to that).
            const auto* out = reinterpret_cast<const RETRIEVAL_POINTERS_BUFFER*>(buffer);
            starting_vcn = static_cast<std::uint64_t>(out->StartingVcn.QuadPart);
            const std::size_t n = wr::retrieval_runs_to_read(bytes, kHeader, kRun, out->ExtentCount, kMaxExtents);
            for (std::size_t i = 0; i < n; ++i)
                runs.push_back({static_cast<std::uint64_t>(out->Extents[i].NextVcn.QuadPart), out->Extents[i].Lcn.QuadPart});
        }
        // now->note is a fully local cloud file's `cloud`: the mapper attaches it to an answered list only.
        f.extents = wr::map_retrieval_pointers(
            {error, starting_vcn, runs, cluster_bytes(), opened.size, opened.attributes, now->note});
        return f;
    }

    /// The header read of a name match, when the search carries a filter. Decided from the LISTING first, as
    /// `facts` is: a placeholder is never handed to the reader (it answers placeholder here, with no call). The
    /// reader gets the unit's volume root exactly as this leg holds it, the label components of the directory
    /// and the entry's name, and re-opens the file itself through confined_fs: this plugin builds no native
    /// path and hands no label to the OS. The identity is passed only where ids are stable (NTFS).
    [[nodiscard]] VersionFacts version(const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id) const {
        const auto attributes = static_cast<std::uint32_t>(entry.leg_hint >> 32);
        const auto tag = static_cast<std::uint32_t>(entry.leg_hint & 0xFFFFFFFFu);
        VersionFacts out;
        if (!wr::extents_decision(attributes, wr::classify(attributes, tag).family).open) {
            out.completed = true;
            out.facts.outcome = yuzu::shared::binary_version::Outcome::placeholder;
            return out;
        }
        auto label = wr::split_label(dir);
        if (!label)
            return out; // not a label of this unit: no answer, so a gap
        yuzu::agent::BinaryVersionRequest request;
        request.volume_root = root_field_;
        request.components = std::move(label->components);
        request.leaf = entry.name;
        if (stable_) {
            request.expected_dev = id.dev;
            request.expected_id = id.file_id;
        }
        return version_facts_of(yuzu::agent::read_binary_version(request, yuzu::agent::kBinaryVersionDeadline));
    }

    /// The digest of a candidate. Decided from the LISTING first, as `version` is: a placeholder is never handed to
    /// the reader. The content read opens a drive-letter path only, so a file of a volume with no letter is not
    /// read. It is held to the listing's file id where ids are stable (NTFS); the stamp's volume serial is 32 bits,
    /// so the volume is not compared (no hop crosses one: the reader refuses a reparse point).
    [[nodiscard]] DigestFacts digest(const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id,
                                     const std::vector<std::string>& network, const ReservedCheck& reserved,
                                     const std::function<bool()>& stop) const {
        const auto attributes = static_cast<std::uint32_t>(entry.leg_hint >> 32);
        const auto tag = static_cast<std::uint32_t>(entry.leg_hint & 0xFFFFFFFFu);
        DigestFacts out;
        if (!wr::extents_decision(attributes, wr::classify(attributes, tag).family).open) {
            out.digest.read.cause = yuzu::shared::fs_read::ReadStatus::placeholder;
            return out;
        }
        // The walk label `/C:/dir/name` without its leading slash is the reader's path form.
        const std::string path = fsw::walk_detail::join(dir, entry.name).substr(1);
        out = search_digest(path, {}, reserved, stop, [&](std::uint64_t offset, std::size_t max_bytes) {
            return yuzu::agent::read_file_content_chunk(path, network, offset, max_bytes,
                                                        yuzu::agent::kFileContentDeadline);
        });
        auto& read = out.digest.read;
        read.end = wr::digest_end(read.end, stable_, id.file_id, read.stamp);
        return out;
    }

private:
    /// Bytes per cluster, read once on the first file that reaches the ioctl; 0 when it cannot be read (the
    /// mapper then fails the file rather than guess).
    [[nodiscard]] std::uint64_t cluster_bytes() {
        if (!cluster_read_) {
            cluster_read_ = true;
            const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
            DWORD sectors = 0, bytes = 0, free_clusters = 0, total_clusters = 0;
            if (::GetDiskFreeSpaceW(yuzu::win::to_wide(root_field_).c_str(), &sectors, &bytes, &free_clusters,
                                    &total_clusters) != 0)
                cluster_ = static_cast<std::uint64_t>(sectors) * bytes;
        }
        return cluster_;
    }

    std::string root_field_;
    bool stable_{false}; // listing ids are stable on NTFS only
    fsw::WinDirLeg leg_;
    bool cluster_read_{false};
    std::uint64_t cluster_{0};
};

} // namespace

/// ALLOCATION ONLY: copies the unit's strings into one shared WinFs and returns the three closures. It makes
/// no system call; the driver already calls it on the worker, and the leg does not lean on that.
UnitLeg os_make_leg(const Unit& unit) {
    const auto fs = std::make_shared<WinFs>(unit.walk_root, unit.root_field, unit.fstype);
    UnitLeg leg;
    leg.ops.list = [fs](const std::string& dir, std::size_t cap) { return fs->list(dir, cap); };
    leg.ops.open_file = [](const std::string&) -> std::optional<fsw::FileView> { return std::nullopt; }; // never read
    leg.ops.now = [] { return std::chrono::steady_clock::now(); };
    leg.facts = [fs](const std::string& dir, const fsw::DirEntry& entry) { return fs->facts(dir, entry); };
    leg.version = [fs](const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id) {
        return fs->version(dir, entry, id);
    };
    leg.digest = [fs, network = unit.network](const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id,
                                              const ReservedCheck& reserved, const std::function<bool()>& stop) {
        return fs->digest(dir, entry, id, network, reserved, stop);
    };
    leg.reserved_entry = [](const std::string& dir, const fsw::DirEntry& entry, const ReservedCheck& reserved) {
        // Decided from the listing first: a placeholder is never resolved.
        const auto attributes = static_cast<std::uint32_t>(entry.leg_hint >> 32);
        const auto tag = static_cast<std::uint32_t>(entry.leg_hint & 0xFFFFFFFFu);
        if (!wr::extents_decision(attributes, wr::classify(attributes, tag).family).open)
            return false;
        // The walk label `/C:/dir/name` without its leading slash is the check's path form. A label with no
        // drive letter is no path the check can resolve.
        const std::string path = fsw::walk_detail::join(dir, entry.name).substr(1);
        if (path.size() < 2 || path[1] != ':')
            return false;
        return !reserved || reserved(path);
    };
    leg.root_state = [fs](const std::string&) { return fs->root_state(); };
    return leg;
}

// ---- the NTFS reads of one unit ----

/// The two reads of file_search_ntfs_source.hpp, bound to the unit's volume by its GUID name (the unit's root
/// field), which a re-pointed drive letter cannot move. A name that is not one is refused by agent core, which
/// the source reads as a failed read. No system call here: each runs when the slice calls it, on its worker.
NtfsOps os_ntfs_ops(const Unit& unit) {
    const std::string volume = wr::ntfs_volume_name(unit.root_field);
    NtfsOps ops;
    ops.page = [volume](std::uint64_t start_frn, std::chrono::milliseconds deadline) {
        return yuzu::agent::win::read_usn_enum_page(volume, start_frn, deadline);
    };
    ops.names = [volume](const std::vector<yuzu::agent::win::NtfsFileId>& ids, std::chrono::milliseconds deadline) {
        return yuzu::agent::win::read_file_names_by_id(volume, ids, deadline);
    };
    return ops;
}

// ---- the user directories of a unit ----

/// The ProfileList profiles that live on the unit's volume, as labels in the unit's own namespace, so a
/// profile reads `user` whether its volume was searched by drive letter or by volume GUID path. A profile on
/// another volume is no root of this unit, one that cannot be resolved is skipped, and a failed enumeration
/// returns none (the built-in /Users rule still tags). Called by the driver on the worker.
std::vector<std::string> os_user_roots(const Unit& unit) {
    std::vector<std::string> roots;
    const auto listing = yuzu::win::enumerate_profile_list();
    if (listing.root_rc != ERROR_SUCCESS)
        return roots;
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    for (const auto& rec : listing.records) {
        if (yuzu::profiles::is_system_sid(rec.sid) || yuzu::profiles::is_profile_backup_entry(rec.sid) ||
            rec.profile_image_path.empty())
            continue;
        const std::wstring path = yuzu::win::to_wide(rec.profile_image_path);
        if (path.empty())
            continue;
        std::vector<wchar_t> mount_root(path.size() + 8, L'\0');
        if (::GetVolumePathNameW(path.c_str(), mount_root.data(), static_cast<DWORD>(mount_root.size())) == 0)
            continue;
        const std::wstring mount(mount_root.data());
        wchar_t guid[64] = {};
        if (mount.empty() || ::GetVolumeNameForVolumeMountPointW(mount.c_str(), guid, 64) == 0)
            continue;
        if (!ascii_ieq(yuzu::win::from_wide(guid), unit.root_field))
            continue;
        // The mount root must be the path's own prefix (profile_root_label): a path that crosses a junction
        // to another volume is answered with that volume's root and is skipped, tagged by the built-in rule only.
        if (const auto label = wr::profile_root_label(unit.mount_point, yuzu::win::from_wide(mount.c_str()),
                                                      rec.profile_image_path))
            roots.push_back(*label);
    }
    return roots;
}

// ---- the package probe ----

PackageProbeFactory os_make_package_probe() {
    return {}; // package_files is Linux only
}

/// A PE declares a product name: a Windows search can answer a product filter.
bool os_product_filter_supported() noexcept {
    return true;
}

} // namespace yuzu::file_search

#endif // _WIN32
