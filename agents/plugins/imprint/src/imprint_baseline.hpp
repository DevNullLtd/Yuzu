/**
 * imprint_baseline.hpp -- the first complete index of a device (ADR-3019 D7 to D9): how a walk's
 * answers become rows in the store, and the steps that walk, hash and keep the position durable.
 *
 * The top of this header is the pure half: the mappings from what a walk or a stamp reports to what the
 * store keeps, and the Boundary the steps ask for the operating system and the clock. The steps themselves
 * (enumerate_slice, digest_batch, sync_volumes, apply_policy_change, baseline_step) are declared below it
 * and defined in imprint_baseline.cpp: they read and write the store, and reach a file or a clock only
 * through the Boundary.
 */
#pragma once

#include "imprint_db.hpp"
#include "imprint_evidence.hpp"
#include "imprint_exclusions.hpp"
#include "imprint_maintenance.hpp"
#include "imprint_notify.hpp"
#include "imprint_verdict.hpp"
#include "imprint_volumes.hpp"

#include <yuzu/agent/walk_read.hpp>     // WalkHashKind, TagKey
#include <yuzu/agent/win_file_hash.hpp> // handle_hash_deadline: the one deadline rule for a hash

#include <file_search_governor.hpp>
#include <file_search_load.hpp>
#include <file_search_position.hpp>
#include <fs_read.hpp>
#include <fs_walk.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <format>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::imprint {

// ---- what a walk gap means for coverage ----

/// A walk gap as a coverage row: its kind and its reason token.
struct GapCoverage {
    CoverageKind kind;
    const char* reason;
};

/// The coverage row of a walk gap. A mount the walk is told not to enter and a cloud placeholder are
/// excluded, and so is the agent's own secret (a policy, not a fault); every other cause is a failure to read
/// what the walk wanted.
/// No default: a cause added to the walker fails to compile here until it is mapped.
[[nodiscard]] constexpr GapCoverage coverage_of(yuzu::shared::file_search::GapCause cause) noexcept {
    using yuzu::shared::file_search::GapCause;
    using yuzu::shared::file_search::to_token;
    switch (cause) {
    case GapCause::network_mount:
    case GapCause::private_namespace:
    case GapCause::reserved:
        return {CoverageKind::excluded, to_token(cause)};
    case GapCause::dataless:
        return {CoverageKind::excluded, kReasonPlaceholder.data()}; // a literal: NUL-terminated
    case GapCause::depth:
    case GapCause::dir_unreadable:
    case GapCause::dir_truncated:
    case GapCause::other_device:
    case GapCause::memory_cap:
    case GapCause::permission_denied:
    case GapCause::name_too_long:
    case GapCause::match_cap:
    case GapCause::reparse_unknown:
    case GapCause::version_unreadable:
    case GapCause::hash_unreadable:
    case GapCause::hash_too_large:
    case GapCause::hash_timed_out:
    case GapCause::hash_busy:
        return {CoverageKind::failed, to_token(cause)};
    }
    return {CoverageKind::failed, "unknown"};
}

// ---- what a stamp means for a row ----

namespace detail {

constexpr int64_t kNsPerSecond = 1'000'000'000;

/// seconds * 1e9 + ns, saturating at the int64 range (year 2262): a clock that far out is not a time
/// worth keeping exact, but it must not wrap into the past.
[[nodiscard]] constexpr int64_t saturating_ns(int64_t seconds, int64_t ns) noexcept {
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    constexpr int64_t kMin = std::numeric_limits<int64_t>::min();
    if (seconds > kMax / kNsPerSecond - 1)
        return kMax;
    if (seconds < kMin / kNsPerSecond + 1)
        return kMin;
    return seconds * kNsPerSecond + ns;
}

constexpr void put_le(std::vector<uint8_t>& out, uint64_t value) {
    for (int i = 0; i < 8; ++i)
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

} // namespace detail

/// The 16-byte file id a filesystem's 64-bit id is stored under: little-endian in the first eight bytes.
[[nodiscard]] constexpr FileId file_id_of(uint64_t id) noexcept {
    FileId out{};
    for (int i = 0; i < 8; ++i)
        out[static_cast<std::size_t>(i)] = static_cast<uint8_t>(id >> (8 * i));
    return out;
}

/// What a digest is recorded against: the size, the modification time and the change time the hash
/// started under. A version byte leads, so a later layout is told from this one.
inline constexpr uint8_t kContinuityVersion = 1;

[[nodiscard]] inline std::vector<uint8_t> continuity_of(const yuzu::shared::fs_read::FileStamp& stamp) {
    std::vector<uint8_t> out;
    out.reserve(41);
    out.push_back(kContinuityVersion);
    detail::put_le(out, stamp.size);
    detail::put_le(out, static_cast<uint64_t>(stamp.mtime_s));
    detail::put_le(out, static_cast<uint64_t>(stamp.mtime_ns));
    detail::put_le(out, static_cast<uint64_t>(stamp.ctime_s));
    detail::put_le(out, static_cast<uint64_t>(stamp.ctime_ns));
    return out;
}

/// Whether two continuity values differ in the change time alone (the last two fields of the layout above): the one
/// thing a tag write moves.
[[nodiscard]] inline bool differ_in_change_time_only(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    constexpr std::size_t kChangeTimeBytes = 16; // ctime_s, ctime_ns
    return a.size() == b.size() && a.size() > kChangeTimeBytes && a != b &&
           std::equal(a.begin(), a.end() - kChangeTimeBytes, b.begin());
}

/// The row a stamped file is stored as. The incarnation is the birth time in seconds when the filesystem
/// reports one, and unknown otherwise (never a stand-in such as the modification time).
[[nodiscard]] inline FileInfo file_info_of(int64_t volume_id, const yuzu::shared::fs_read::FileStamp& stamp) {
    FileInfo info;
    info.volume_id = volume_id;
    info.file_id = file_id_of(stamp.id);
    if (stamp.birth_s) {
        info.incarnation = *stamp.birth_s;
        info.incarnation_known = true;
    }
    info.size = static_cast<int64_t>(std::min<uint64_t>(stamp.size, std::numeric_limits<int64_t>::max()));
    info.mtime_ns = detail::saturating_ns(stamp.mtime_s, stamp.mtime_ns);
    info.changed_at = stamp.ctime_s;
    info.continuity = continuity_of(stamp);
    return info;
}

// ---- pacing ----

/// `inner` with the governor in front of every directory listing. Each listing, a page included, first
/// asks the governor to pace (it naps once a work quantum has passed and reads the device load); the
/// time the listing took is handed to the governor's back-off while `time_listings` is set. The walker
/// itself never sleeps. The stop hook of a paged listing and an interrupted page pass through unchanged,
/// and an interrupted page is not a latency worth judging. `gov` and `time_listings` must outlive the
/// result.
/// DELIBERATE: this decorator stays beside the walk it paces. The file search, the certificates and the
/// components plugins pace their own legs in the shapes those legs have (a leg struct, a pacing closure, the
/// governor called from the driver), so one shared copy would take a parameter for each difference.
[[nodiscard]] inline yuzu::shared::fs_walk::FsOps paced(yuzu::shared::fs_walk::FsOps inner,
                                                        yuzu::shared::file_search::SliceGovernor& gov,
                                                        std::function<yuzu::shared::file_search::Clock::time_point()> now,
                                                        const bool& time_listings) {
    namespace fsw = yuzu::shared::fs_walk;
    const auto timed = [&gov, now, &time_listings](auto&& listing) {
        gov.pace();
        const auto before = now();
        fsw::ListResult r = listing();
        const auto took = now() - before;
        if (time_listings && !(r.error && r.cause == fsw::ListError::interrupted))
            gov.note_listing(took);
        return r;
    };
    fsw::FsOps out = inner;
    out.list = [list = std::move(inner.list), timed](const std::string& dir, std::size_t cap) {
        return timed([&] { return list(dir, cap); });
    };
    if (inner.list_page)
        out.list_page = [page = std::move(inner.list_page), timed](const std::string& dir, const fsw::ListFloor& floor,
                                                                   std::size_t cap, const std::function<bool()>& stop) {
            return timed([&] { return page(dir, floor, cap, stop); });
        };
    out.now = std::move(now);
    return out;
}

// ---- the boundary: everything the baseline asks of the operating system ----

/// What the shell answers about one directory entry it was asked to stamp: the identity and times of a
/// regular file read from the object the leg opened, a cloud placeholder (decided from the listing's
/// attributes or the held handle, with no data read), or an entry that could not be stamped.
struct StampAnswer {
    using Kind = yuzu::agent::WalkStampKind;
    Kind kind{Kind::unreadable};
    yuzu::shared::fs_read::FileStamp stamp;
    /// The digest a tag that verified for this file names: a lead to look for, never a proof (ADR-3019 D10).
    std::optional<Sha256Digest> lead;
};

/// How a hash ended: agent core's answer (walk_read.hpp).
using HashKind = yuzu::agent::WalkHashKind;

/// A hash answer: the digest and the stamps taken before and after the read (meaningful for `ok` and
/// for the kinds that carry a stamp), so the caller proves the file did not change under it.
struct HashAnswer {
    HashKind kind{HashKind::read_failure};
    Sha256Digest sha256{};
    yuzu::shared::fs_read::FileStamp before;
    yuzu::shared::fs_read::FileStamp after;
    /// How the tag call after the hash ended, as the `tag_state` token the row keeps (`tag_state_of`). Only a
    /// state a stored digest can carry: a hash that was `changed` or `interrupted` has no digest and no tag.
    std::string_view tag{"none"};
};

/// A listing or stamp that did not complete: never started (another call held the slot), or past its deadline.
/// DELIBERATE: an enum of its own, read at the walk and the digest by name, because a never-started read and a
/// timed-out one are counted differently and a bool would hide which.
enum class Unanswered { none, not_asked, timed_out };

/// The filesystem one unit is read through, for the length of one slice or batch. Nothing here is held
/// between ticks.
struct UnitFs {
    yuzu::shared::fs_walk::FsOps ops;
    std::function<StampAnswer(const std::string& dir, const yuzu::shared::fs_walk::DirEntry&)> stamp;
    /// Hashes the file at `path`; the shell's worker paces its own reads, and the plugin's cancel flag ends it as
    /// `interrupted`.
    std::function<HashAnswer(const std::string& path, std::chrono::milliseconds deadline)> hash;
    /// What the first listing or stamp of this unit that did not complete was: what the walk saw is then no
    /// statement about the disk. Null: every read answers.
    std::function<Unanswered()> unanswered;
};

/// A guard whose destruction restores what the shell set for filesystem work (I/O priority, the
/// cloud-placeholder view). It is held around a walk or a hash only, never across a store write.
using ScopeGuard = std::shared_ptr<void>;

/// The tag legs a unit's filesystem carries (ADR-3019 D10). `key` set: a hash of a file also writes its tag.
/// `read` (only with `key`): a stamp also reads and verifies the tag. Empty: no tag call of any kind is made.
/// It has no default where a unit is opened: each site says what it asks for.
struct UnitTags {
    std::shared_ptr<const yuzu::agent::TagKey> key;
    bool read{false};
};

/// The device tag key as one bounded open answered it: `key` is set only with `state` `ready`; the token is the
/// closed vocabulary of `imprint.status`: ready, unsupported, unavailable:<reason>, timeout or busy.
struct TagKeyOpened {
    std::shared_ptr<const yuzu::agent::TagKey> key;
    std::string state;
};

/// Rows one slice walks at most; the store bounds it sits under are asserted at enumerate_slice.
inline constexpr std::size_t kSliceEntries = 400;
/// Names one write holds or removes at most, so a stop is read between batches.
inline constexpr int64_t kPurgeBatchRows = 500;

struct Boundary {
    std::function<ImprintPlan()> plan;
    std::function<UnitFs(const ImprintUnit&, const UnitTags&)> open_unit;
    /// The change journal of a unit's volume (imprint_notify.hpp), before it is walked: the position to read it
    /// from. Both seams null: no change notifications are read, and `current` rests on a reconcile pass.
    std::function<NotifyCapture(const ImprintUnit&)> notify_capture;
    /// The records since `position` as the directories to list again. `excluded(path)` is asked of a path below the
    /// volume root; `out_of_time` ends the wait for more parent names.
    std::function<NotifyBatch(const ImprintUnit&, const std::string& position, const NotifyExcluded&,
                              const std::function<bool()>& out_of_time)>
        notify_read;
    /// Opens (or creates) the device tag key: one bounded call, never made while tags are off. Null: this build
    /// keeps no key.
    std::function<TagKeyOpened()> open_tag_key;
    yuzu::shared::file_search::LoadReader load;
    std::function<yuzu::shared::file_search::Clock::time_point()> now;
    std::function<void(std::chrono::milliseconds)> nap;
    std::function<std::optional<int64_t>()> free_disk;
    std::function<ScopeGuard()> fs_scope;
    /// The directory holding imprint.db in every spelling the store is reached by, in the walk's spelling:
    /// the baseline never indexes the store's own directory.
    std::vector<std::string> store_dirs;
    /// Rows one slice walks, and names one write holds or removes; only a test sets them, so that a few
    /// files fill a slice or a batch.
    std::size_t slice_entries{kSliceEntries};
    int64_t purge_batch_rows{kPurgeBatchRows};
};

// ---- what a hash answer means ----

/// What one hash answer means for the file's row. `refresh` carries the stamp the file holds at the end of the read: the row
/// describes other bytes than the ones hashed, so the file is stamped again (which re-arms it) and
/// hashed on a later pass. `interrupted` and `busy` store nothing at all: a hash that never started leaves every row
/// as it was.
struct Verdict {
    enum class Kind { hashed, pending, skipped, unreadable, refresh, interrupted, busy };
    Kind kind{Kind::interrupted};
    std::string reason; // pending, skipped and unreadable: the token the row keeps
    yuzu::shared::fs_read::FileStamp stamp; // refresh
};

/// What one file's turn in a digest step found out, for a caller that reports it (a lookup's rehash): the verdict, and
/// the digest the file hashed to when it was read to the end. `judged` is false when the turn ended before a verdict
/// (the filesystem scope could not be made).
struct DigestOutcome {
    int64_t file_row{0};
    bool judged{false};
    Verdict::Kind kind{Verdict::Kind::interrupted};
    std::string reason;
    Sha256Digest sha256{};
};

/// The one decision of whether `stamp`, a file's stamp taken now, is the file the pending `row` describes: the row's
/// stored evidence against the stamp's, by `judge_unchanged`, so the stamp before a hash and the answer after it can
/// not disagree. `expected_dev` is the device the volume's root listing named in the step that hashes (0: the
/// listing named none, nothing to compare).
[[nodiscard]] inline Unchanged judge_row(const PendingFile& row, const yuzu::shared::fs_read::FileStamp& stamp,
                                         std::uint64_t expected_dev) {
    const FileInfo now = file_info_of(row.volume_id, stamp);
    Evidence seen;
    seen.dev = stamp.dev;
    seen.file_id = now.file_id;
    if (now.incarnation_known)
        seen.incarnation = now.incarnation;
    seen.continuity = continuity_of(stamp);
    Evidence stored;
    stored.dev = expected_dev != 0 ? expected_dev : seen.dev;
    stored.file_id = row.file_id;
    if (row.incarnation_known)
        stored.incarnation = row.incarnation;
    stored.continuity = row.continuity;
    return judge_unchanged(stored, seen).result;
}

/// `expected_dev` is the device the volume's root listing named in the step that hashes: a file read from another
/// device is not the one the walk saw, whatever its id says (0: the listing named none, nothing to compare).
[[nodiscard]] inline Verdict classify(const PendingFile& row, const HashAnswer& answer, std::uint64_t expected_dev) {
    using Kind = Verdict::Kind;
    switch (answer.kind) {
    case HashKind::interrupted:
        return {Kind::interrupted, {}, {}};
    case HashKind::changed:
        return {Kind::pending, "changed", {}};
    case HashKind::timeout:
        return {Kind::pending, "timeout", {}};
    case HashKind::busy:
        return {Kind::busy, {}, {}};
    case HashKind::sharing_violation:
        return {Kind::pending, "sharing_violation", {}};
    case HashKind::placeholder:
        return {Kind::skipped, "placeholder", {}};
    case HashKind::link:
        return {Kind::skipped, "link", {}};
    case HashKind::not_regular:
        return {Kind::skipped, "not_regular", {}};
    case HashKind::mount_refused:
        return {Kind::skipped, "mount_refused", {}};
    case HashKind::access_denied:
        return {Kind::unreadable, "access_denied", {}};
    case HashKind::read_failure:
        return {Kind::unreadable, "read_failure", {}};
    case HashKind::ok:
        break;
    }
    // A digest counts only when the file was the same object, with the same bytes' metadata, before and
    // after the read, and is the row the digest is for.
    const Unchanged judged = judge_row(row, answer.after, expected_dev);
    if (judged == Unchanged::other_volume)
        return {Kind::pending, "volume_mismatch", {}};
    if (!(answer.before == answer.after))
        return {Kind::pending, "changed", {}};
    switch (judged) {
    case Unchanged::same:
        return {Kind::hashed, {}, {}};
    case Unchanged::changed:
        // A tag this hash set moved the change time and nothing else: the digest is the row's, recorded under the
        // stamp the confirming hash held stable. Any other difference is the file's own change.
        if (answer.tag == "written" && differ_in_change_time_only(row.continuity, continuity_of(answer.after)))
            return {Kind::hashed, {}, {}};
        return {Kind::refresh, {}, answer.after};
    case Unchanged::other_volume:
    case Unchanged::other_object:
    case Unchanged::no_evidence:
        break;
    }
    return {Kind::pending, "identity_mismatch", {}};
}

/// What the stamp taken just before a hash says of a pending row (ADR-3019 D6): the verdict that ends the file's turn
/// in this step, or nothing when its evidence equals what an earlier step stored and the file may be read. A row the
/// stamp finds changed is refreshed and read at a later step; another object or another volume is told by its token and
/// asks nothing of the disk. A stamp that did not answer as a regular file is left to the hash, which meets the same
/// file and names it. `expected_dev` is as in `classify`.
[[nodiscard]] inline std::optional<Verdict> judge_before_hash(const PendingFile& row, const StampAnswer& answer,
                                                              std::uint64_t expected_dev) {
    using Kind = Verdict::Kind;
    if (answer.kind != StampAnswer::Kind::stamped)
        return std::nullopt;
    switch (judge_row(row, answer.stamp, expected_dev)) {
    case Unchanged::same:
        return std::nullopt;
    case Unchanged::changed:
        return Verdict{Kind::refresh, {}, answer.stamp};
    case Unchanged::other_volume:
        return Verdict{Kind::pending, "volume_mismatch", {}};
    case Unchanged::other_object:
    case Unchanged::no_evidence:
        break;
    }
    return Verdict{Kind::pending, "identity_mismatch", {}};
}

/// A digest batch ends between files after this long, and holds at most this many files.
inline constexpr std::chrono::milliseconds kDigestBatchWindow{10'000};
inline constexpr int64_t kDigestBatchFiles = 32;
/// The files a cut lookup batch leaves waiting that a step keeps to hash at its next free turn: no more than a batch
/// holds, so the list is bounded like every queue of this plugin (ADR-3019 D6). A file past it waits for the pass.
inline constexpr std::size_t kRehashLeftMax = static_cast<std::size_t>(kDigestBatchFiles);
static_assert(kDigestBatchWindow < yuzu::shared::file_search::kMaxSlice);

/// The one pacing value of this plugin's reads: the listing governor, the hash worker's pacer and the stretch of a
/// hash's deadline all read it, so they cannot disagree about the duty or the busy pause.
[[nodiscard]] inline yuzu::shared::file_search::GovernorLimits pace_limits() { return {}; }

/// The bytes agent core's hash reads between two paces: the pacer is asked once before each of them.
inline constexpr std::uint64_t kHashPaceBytes = 64 * 1024;

/// The deadline of one hash. `handle_hash_deadline`, agent core's rule for the file's size, stretched by
/// 100/duty (the hash worker naps between its reads, and the nap must not eat the budget), plus the busy pause the
/// pacer adds before each read while the device is busy (a negative pause counts as none), and kept inside what the
/// batch's governor can pace.
[[nodiscard]] constexpr std::chrono::milliseconds
paced_hash_deadline(uint64_t size, const yuzu::shared::file_search::GovernorLimits& limits) noexcept {
    using std::chrono::milliseconds;
    const milliseconds cap = yuzu::shared::file_search::kMaxSlice - kDigestBatchWindow;
    const milliseconds scaled =
        yuzu::agent::win::handle_hash_deadline(size) * 100 / std::max(limits.duty_percent, 1u);
    if (scaled >= cap)
        return cap;
    const auto pause = std::max(limits.load.busy_pause.count(), milliseconds::rep{0});
    const auto reads = static_cast<milliseconds::rep>(std::min<std::uint64_t>(size / kHashPaceBytes + 1,
                                                                             static_cast<std::uint64_t>(cap.count())));
    // reads is at most the cap in milliseconds and pause is checked against the room left, so the product cannot overflow
    if (pause > 0 && reads > (cap - scaled).count() / pause)
        return cap;
    return scaled + milliseconds{pause * reads};
}

// ---- which volume this is ----

/// Whether the volume a stored index was built from is the one the device shows now.
/// DELIBERATE: three answers, not two: `unknown` (the root could not be read) leaves the stored rows and position
/// standing and the volume unwalked, which neither `same` nor `replaced` does.
enum class Continuity { same, replaced, unknown };

/// The identity a volume is stored under: its root directory's file id and creation time (microseconds, 0
/// when the volume records none). The device number is left out: it changes from one boot to the next.
[[nodiscard]] inline std::string volume_identity_of(const yuzu::shared::fs_walk::ListResult& root) {
    return std::format("{}:{}", root.file_id, root.birth);
}

/// Compares the stored identity with what a listing of the volume's root shows. A listing that failed, or
/// that names no id, says nothing (`unknown`). A different id is another volume, and so are two creation
/// times that are both known and differ; an unknown creation time on either side is no evidence of change.
/// An empty stored identity is a volume seen for the first time. Text that does not parse as an identity
/// is treated as another volume.
[[nodiscard]] inline Continuity volume_continuity(std::string_view stored,
                                                  const yuzu::shared::fs_walk::ListResult& root) {
    if (root.error || root.file_id == 0)
        return Continuity::unknown;
    if (stored.empty())
        return Continuity::same;
    const std::size_t colon = stored.find(':');
    std::uint64_t id = 0;
    std::uint64_t birth = 0;
    if (colon == std::string_view::npos)
        return Continuity::replaced;
    const auto parsed_id = std::from_chars(stored.data(), stored.data() + colon, id);
    const auto parsed_birth = std::from_chars(stored.data() + colon + 1, stored.data() + stored.size(), birth);
    if (parsed_id.ec != std::errc{} || parsed_id.ptr != stored.data() + colon || parsed_birth.ec != std::errc{} ||
        parsed_birth.ptr != stored.data() + stored.size())
        return Continuity::replaced;
    if (id != root.file_id)
        return Continuity::replaced;
    if (birth != 0 && root.birth != 0 && birth != root.birth)
        return Continuity::replaced;
    return Continuity::same;
}

// ---- one step's context ----

/// Why the baseline is not indexing, as the latest step found it. It is a diagnostic for `imprint.status` and an input
/// to nothing: a verdict is read from the stored counts (ADR-3019 D13), never from this.
enum class BaselineNote : std::uint8_t {
    starting,            ///< no step has run since the plugin loaded
    running,             ///< the latest step went through
    off,                 ///< the switch is off
    store_dir_unnamed,   ///< the store's own directory cannot be named, so no volume is walked
    fs_scope_unavailable, ///< the shell could not make filesystem work safe, so nothing was read
    plan_unreadable,     ///< the device's volumes could not be read
    plan_partial,        ///< the device's mount table was read in part
    store_error,         ///< the store failed
};

[[nodiscard]] constexpr const char* to_string(BaselineNote n) noexcept {
    switch (n) {
    case BaselineNote::starting:
        return "starting";
    case BaselineNote::running:
        return "running";
    case BaselineNote::off:
        return "off";
    case BaselineNote::store_dir_unnamed:
        return "store_dir_unnamed";
    case BaselineNote::fs_scope_unavailable:
        return "fs_scope_unavailable";
    case BaselineNote::plan_unreadable:
        return "plan_unreadable";
    case BaselineNote::plan_partial:
        return "plan_partial";
    case BaselineNote::store_error:
        return "store_error";
    }
    return "store_error";
}

// ---- the change journal of one volume ----

/// A noise-only batch moves the stored position at most this often: each write is itself a change the journal holds.
inline constexpr std::chrono::hours kNotifyPersistInterval{1};
/// Lost change records start a pass of a volume at most this often.
inline constexpr std::chrono::hours kNotifyGapPassInterval{1};

/// How far a change listing counts each directory it has partway, by the walker's path of it: the names up to and
/// including the one held, every name with none held, no name with an empty one.
using CountedThrough = std::map<std::string, std::optional<std::string>>;

/// One directory the batch in hand still has to list.
struct NotifyListing {
    NotifyScope scope;
    yuzu::shared::file_search::Position resume; ///< where the listing goes on; empty: from its start
    /// Set: `scope.dir` is listed to learn whether its directory `child`, which could not be listed, still stands.
    std::string child;
    yuzu::shared::file_search::GapCause child_cause{}; ///< why `child` could not be listed
    bool child_seen{false};
    CountedThrough counts_to{}; ///< set by the page that replaces a directory's counts
    int restarts{0}; ///< times a directory replaced under it began it again: kNotifyStuckSteps of them are lost records
    bool drop_held{false}; ///< it begins again: the names it held go before it is listed
};

/// Lost change records whose coverage row the store would not take.
struct UnrecordedLoss {
    int64_t volume_id{0};
    std::string_view cause; ///< the closed token the row carries (static storage)
};

/// A volume's change notifications between steps, in memory only: after a restart the stored position is read again
/// and the same directories are listed again.
struct NotifyState {
    std::string_view cause; ///< why they are not available, as last logged (a closed token); empty when they are
    std::string stored;     ///< the stored position the rest was built on
    std::string ahead;      ///< how far the journal has been read, at or past `stored`
    std::vector<NotifyListing> pending; ///< the directories of the batch in hand, the last listed next
    std::string pending_position;       ///< where the position moves once `pending` is empty
    bool more{false};                   ///< the journal held records past the batch in hand
    bool in_hand{false};                ///< a batch with listings is in hand until its position is stored
    std::optional<yuzu::shared::file_search::Clock::time_point> persisted_at;
    int stuck{0};           ///< drain steps in a row that ended unanswered or stalled
    bool pass_owed{false};  ///< records were lost and the pass for it waits for a walk or for the interval
    bool debt_read{false};  ///< `pass_owed` was read back from the store once
    std::optional<UnrecordedLoss> unrecorded; ///< written before the volume is read or listed again
    std::optional<yuzu::shared::file_search::Clock::time_point> gap_pass_at; ///< when lost records last started a pass
};
using NotifyStates = std::map<std::string /*volume_key*/, NotifyState>;

class LookupQueue; // imprint_find.hpp: the lookups waiting for the worker

/// What every baseline step reads and writes through: the store, the boundary, the settings fence it holds, the
/// clock reading it began at and its stop test. It lives for one step and owns nothing.
struct StepCtx {
    ImprintDb& db;
    const Boundary& boundary;
    const WriteFence& fence;
    int64_t now;
    const std::function<bool()>& stop;
    BaselineNote* note{nullptr}; ///< where a step that cannot go on says why (diagnostic only); null records nothing
    LookupQueue* lookups{nullptr}; ///< the lookups this step serves ahead of its own work; null serves none
    /// The device tag key while the tag switch is on and the key opened; empty otherwise, and every unit this step
    /// opens then carries no tag leg (D14).
    std::shared_ptr<const yuzu::agent::TagKey> tag_key;
    NotifyStates* notify{nullptr}; ///< what the change notifications keep between steps; null keeps nothing
};

/// Records why a step could not go on, when the step has somewhere to record it.
inline void note_stop(const StepCtx& ctx, BaselineNote note) {
    if (ctx.note != nullptr)
        *ctx.note = note;
}

// ---- enumerating one volume ----

/// One slice walks at most this many rows or this many estimated store bytes, whichever comes first.
/// A slice's own buffer plus the transaction it makes must stay inside the maintenance headroom. A slice is
/// one transaction, so the row bound also bounds its write-ahead log, which must fit the log allowance, or an
/// admitted slice could take the database and its log past the byte budget. kLogBytesPerEntry is what one
/// entry with a 765-byte name wrote at most on a store of 4 million files.
inline constexpr int64_t kSliceBytes = kMiB / 2;
inline constexpr int64_t kLogBytesPerEntry = 34 * 1024;
static_assert(4 * kSliceBytes <= kMaintenanceHeadroomBytes);
static_assert(static_cast<int64_t>(kSliceEntries) * kLogBytesPerEntry <= kWalAllowanceBytes);
/// Consecutive slices that move the position no further before the volume's walk is ended with a gap row.
inline constexpr int64_t kMaxStalls = 3;

enum class SliceOutcome {
    more,        // the position moved; more of the volume remains
    removing,    // a batch of names the listings lacked was removed; the position stands and the range is listed again
    finished,    // the walk reached its end: the volume is enumerated
    yielded,     // the device is busy: the position is committed and the step ends
    stalled,     // the position would not move: the walk was ended with a gap row
    stale,       // the settings changed under the slice: nothing was stored
    no_space,    // the store's page ceiling: nothing was stored, the position stands
    store_error, // the store failed: nothing was stored, the position stands
    unanswered,  // a read of the volume did not answer: nothing but its stall count was stored
};

/// Walks one slice of `unit`, from the position the store holds, and stores its entries, coverage rows
/// and next position in ONE transaction after the filesystem work is done (the scope guard is released
/// first, so no store write runs at throttled priority). `whole` is the sync's answer that the operator's list holds
/// the unit whole: it is never opened, listed or stamped, and its pass ends over an empty walk. `dev` is the device
/// the sync's listing of the root named (0: none): a root listing that names another stores nothing and answers
/// `stale`. `notify` is the volume's change notifications: a stored slice takes the counts of the directories it listed
/// from their start over from the change listings partway through them.
[[nodiscard]] SliceOutcome enumerate_slice(const StepCtx& ctx, int64_t volume_id, const ImprintUnit& unit,
                                           const ExclusionPolicy& policy,
                                           yuzu::shared::file_search::SliceGovernor& governor, bool whole,
                                           std::uint64_t dev, NotifyState& notify);

// ---- keeping the volumes ----

/// Child directories read per page when a list entry is matched against the stored directories.
inline constexpr int64_t kChildPage = 256;

enum class SyncOutcome {
    synced,      // every volume the plan names is stored
    more,        // a stop arrived: what was stored stands and the next sync carries on
    idle,        // the device's volumes could not be read: nothing was changed
    stale,       // the settings changed under the sync: the last write stored nothing
    store_error, // the store failed
};

/// A unit the sync stored and left walkable this step.
struct SyncedUnit {
    const ImprintUnit* unit{nullptr};
    int64_t volume_id{0};
    std::uint64_t dev{0}; ///< the device this step's listing of the volume's root named (0: not listed)
    bool whole{false};    ///< the operator's list holds the unit whole: nothing of it is opened, listed or stamped
};

struct SyncResult {
    SyncOutcome outcome{SyncOutcome::idle};
    std::vector<SyncedUnit> units;
    bool marked{false}; ///< a volume's old tree was marked for removal in this sync: the step does not walk
};

/// Brings the store's volumes to the plan's: each unit is added or refreshed, with the walk position
/// and coverage rows its situation calls for (a volume seen again under another root is emptied by row
/// and restarted; one the operator's list covers whole reads enumerated with nothing listed); an
/// unsupported volume gets its own row; a mount the plan refuses becomes an excluded row on the unit that
/// holds it; a partial plan is a gap row on the first unit. A unit whose root cannot be read is stored,
/// with a failed `root_unreadable` row and no walk position of its own; a stored one keeps its position and
/// rows. A stored volume the plan does not name is detached only when the plan's inventory is
/// complete. A plan that is not ok changes nothing.
[[nodiscard]] SyncResult sync_volumes(const StepCtx& ctx, const ImprintPlan& plan,
                                      const std::vector<std::string>& excluded_dirs, const FoldFn& fold);


// ---- hashing what was enumerated ----

enum class BatchOutcome {
    more,        // pending files remain, or a stop arrived: nothing was lost
    pass_done,   // the pass ran off the end of the pending files and the position went back to the start
    yielded,     // the device is busy: what was recorded stands and the step ends
    stale,       // the settings changed under the batch: the last write stored nothing
    store_error, // the store failed: the position stands
};

/// Hashes the next pending files, smallest first, from the position the store holds: up to
/// kDigestBatchFiles of them, for at most kDigestBatchWindow. ONE governor paces the batch and is asked before
/// each file, so a busy device ends the batch after the file in hand; inside a hash the shell's worker paces
/// its own reads. A file the policy excludes, or whose volume is not in `synced`
/// (the units this step confirmed against their stored identity), is passed over and stays pending. Every
/// result is stored with the position in one fenced transaction after the filesystem scope is released; a hash
/// a stop interrupted stores nothing. `load` may be null. `pass_began` is set when this call stamped a pass's start.
[[nodiscard]] BatchOutcome digest_batch(const StepCtx& ctx, const std::vector<SyncedUnit>& synced,
                                        const ExclusionPolicy& policy,
                                        const yuzu::shared::file_search::GovernorLimits& limits,
                                        yuzu::shared::file_search::LoadTracker* load, bool& pass_began);

// ---- an exclusion change ----

enum class PolicyChange {
    applied,     // the new list is stored, what it covers is marked for removal and the walk starts again under it
    more,        // a stop arrived, or a removal has batches left: the next step carries on
    stale,       // the settings changed under the change: nothing more was stored
    store_error, // the store failed
};

/// Applies a changed exclusion list to one volume whose walk position holds the old list's text. What the new
/// list covers is found by row (the volume's root for a list entry that holds the whole volume; for one below it,
/// every stored directory its components name, a case-folding volume's several spellings included), with a stop
/// read between pages. Then ONE fenced write stores the new text as the volume's position (the walk starts again
/// under it), replaces its operator-exclusion rows with the new list's, one per entry in the operator's spelling,
/// and marks each found directory for removal. The removal itself runs from the step, a bounded batch at a time.
/// A directory the list drops keeps no row of its own. A volume holding nothing marks nothing.
[[nodiscard]] PolicyChange apply_policy_change(const StepCtx& ctx, const SyncedUnit& volume,
                                               const BaselineProgress& held,
                                               const std::vector<std::string>& excluded_dirs, const FoldFn& fold);

/// Brings every stored volume whose walk position holds an older list's text to the fence's list, by row:
/// nothing is opened or listed, so a volume the plan does not name (detached) and one whose root cannot be
/// read are brought up like the rest. A unit the plan names reports its coverage rows with its nested
/// mounts and purges everything stored below its walk root; any other stored volume is taken to span
/// everything below its mount. `applied` when none is left; a stop, a settings change or a store error ends
/// it with the volumes done so far brought up.
[[nodiscard]] PolicyChange apply_policy_changes(const StepCtx& ctx, const ImprintPlan& plan,
                                                const std::vector<std::string>& excluded_dirs, const FoldFn& fold);

// ---- one step of the baseline ----

/// A digest pass that ended with files still pending is not begun again for this long, unless entries
/// were stored after it began.
inline constexpr std::chrono::hours kDigestRetryInterval{1};

/// What the baseline keeps between steps, in memory only: the device-load hysteresis, when a digest
/// pass last ended, and why the latest step could not go on. A restart begins with a pass due.
/// The latest state of the device tag key, for `imprint.status`: written by the worker, read by any thread.
class TagKeyCell {
public:
    void set(std::string state) {
        std::lock_guard lock(mu_);
        state_ = std::move(state);
    }
    [[nodiscard]] std::string get() const {
        std::lock_guard lock(mu_);
        return state_;
    }

private:
    mutable std::mutex mu_;
    std::string state_{"pending"};
};

/// The volumes whose lost change records are not stored yet, for the answers: written by the worker, read by any
/// thread.
class LossCell {
public:
    void set(std::vector<int64_t> volumes) {
        std::lock_guard lock(mu_);
        volumes_ = std::move(volumes);
    }
    [[nodiscard]] std::vector<int64_t> get() const {
        std::lock_guard lock(mu_);
        return volumes_;
    }

private:
    mutable std::mutex mu_;
    std::vector<int64_t> volumes_;
};

/// The tag key the baseline holds (ADR-3019 D10, D14). Opened on the worker at the first step whose settings have
/// tags on, held while the plugin lives, and tried again only after a committed configure (a new settings
/// generation) when the open gave no key.
struct TagKeyHold {
    std::shared_ptr<const yuzu::agent::TagKey> key;
    std::optional<int64_t> tried_generation; ///< the settings generation of the open that gave no key
};

struct StepState {
    yuzu::shared::file_search::LoadSignals latched{0};
    bool entries_since_pass{true};
    std::optional<yuzu::shared::file_search::Clock::time_point> pass_ended_at;
    BaselineNote note{BaselineNote::starting};
    LookupQueue* lookups{nullptr}; ///< set by the owner of the queue; the step only reads from it
    /// The file rows a cut lookup batch ended on, each waiting for a hash and listed once, in memory only: a restart
    /// leaves them to the digest pass, which a fresh load runs at once. Never longer than kRehashLeftMax.
    std::vector<int64_t> rehash_left;
    TagKeyHold tag_key;
    TagKeyCell* tag_key_cell{nullptr}; ///< set by the owner; where the key's state is published (null: nowhere)
    LossCell* loss_cell{nullptr};      ///< set by the owner; where unstored losses are published (null: nowhere)
    NotifyStates notify;
};

/// One step of the baseline, run after the budget's own maintenance: reads the settings (off means nothing
/// at all), asks whether the device is busy (a busy device ends the step with nothing listed), syncs the
/// volumes to the device's plan, brings a volume to a changed exclusion list, asks the store whether it
/// may take more, makes room while it is capped, and then runs ONE slice of the first volume still being
/// walked, or else ONE batch of digests. There is no pace setting: the device's load is the only pace.
/// `more` when work remains or the step was cut short by a stop or a settings change (the next step reads
/// the new settings); `idle` when there is nothing to do, the device is busy, or a digest pass is not yet due.
[[nodiscard]] TickOutcome baseline_step(ImprintDb& db, const Boundary& boundary, StepState& state,
                                        const std::function<bool()>& stop, int64_t now);

} // namespace yuzu::imprint
