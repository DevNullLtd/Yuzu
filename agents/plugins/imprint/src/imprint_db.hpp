/**
 * imprint_db.hpp -- Imprint's own store, <agent.data_dir>/imprint.db (ADR-3019 "Where it sits").
 *
 * One SQLite file with owner-only permissions, opened the way EchoDatabase::open opens its own: the
 * identity of the file SQLite opened is read at once, the file is checked, and ONLY positive
 * evidence of corruption (an explicit integrity failure, SQLITE_CORRUPT or SQLITE_NOTADB) sets it
 * aside and builds a fresh one. Every other failure to open or read it (busy, an I/O error, a
 * permission refusal, a planted link) refuses the open and moves nothing: the index is derived
 * state, but a database that could not be READ says nothing about its health, and moving it would
 * discard a healthy index (ADR-3019 "Durability").
 *
 * The store has one writer, this plugin. ImprintDb serialises its callers (the maintenance worker
 * and the configure action) on one mutex.
 */
#pragma once

#include "imprint_budget.hpp"
#include "imprint_verdict.hpp"

#include <sqlite_progress.hpp> // ScopedProgressHandler, the statement interrupt guard

#include <sqlite_quarantine.hpp> // FsOps, the quarantine's filesystem seam carried by OpenSeams

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <vector>

struct sqlite3;

namespace yuzu::imprint {

/// The store's schema version, in the config table. The store is derived state with one build per
/// deployment: a file carrying another version is refused, not migrated.
inline constexpr int kSchemaVersion = 4;
/// How long a statement waits for another connection to release the file.
inline constexpr int kBusyTimeoutMs = 2000;
/// Quarantined copies kept beside the store: the newest three.
inline constexpr std::size_t kKeepQuarantined = 3;

/// What an integrity check says about the file. Only `corrupt` is evidence against it.
enum class IntegrityVerdict { ok, corrupt, busy, unreadable };

/// Classifies the sqlite rc of a failed check: SQLITE_CORRUPT and SQLITE_NOTADB are `corrupt`,
/// SQLITE_BUSY and SQLITE_LOCKED are `busy`, every other failure (I/O, permission, cannot-open,
/// space, a protocol fault) is `unreadable` and says nothing about the file's health.
[[nodiscard]] IntegrityVerdict classify_integrity_rc(int rc) noexcept;

/// The operator's settings, stored in the config table. Defaults are the ruled ones: Imprint on,
/// tags on, a 4 GiB budget, a 1 GiB free-disk floor, no excluded directory.
struct Settings {
    bool enabled{true};
    bool tags_enabled{true};
    int64_t budget_bytes{kDefaultBudgetBytes};
    int64_t free_disk_floor_bytes{kDefaultFreeDiskFloorBytes};
    /// Directories the baseline never enters (imprint_exclusions.hpp): normalised, sorted.
    std::vector<std::string> excluded_dirs;
    bool operator==(const Settings&) const = default;
};

/// The settings one configure request names. A key left empty is not written, so a request never
/// puts back a value it did not read in the same transaction.
struct SettingsChange {
    std::optional<bool> enabled;
    std::optional<bool> tags_enabled;
    std::optional<int64_t> budget_bytes;
    std::optional<int64_t> free_disk_floor_bytes;
    /// A list the caller parsed with parse_excluded_dirs; the store parses it again before it keeps it.
    std::optional<std::vector<std::string>> excluded_dirs;
    [[nodiscard]] bool any() const noexcept {
        return enabled || tags_enabled || budget_bytes || free_disk_floor_bytes || excluded_dirs;
    }
};

/// How long one store call may wait for the store and run its statements, and how long the integrity check of
/// an open may run (store_open_deadline). Past it the statement is interrupted and the call answers an error. A
/// system call that itself blocks inside SQLite or the file system is not ended by either.
inline constexpr std::chrono::milliseconds kStoreCallDeadline{30'000};
inline constexpr std::chrono::milliseconds kStoreOpenDeadline{120'000};
inline constexpr std::chrono::milliseconds kStoreOpenDeadlinePerGiB{120'000};

/// The integrity check reads the whole file, so its deadline grows with the file: a healthy large store on a slow
/// disk is not refused at every start. The base, plus kStoreOpenDeadlinePerGiB for each GiB and part of one.
[[nodiscard]] constexpr std::chrono::milliseconds store_open_deadline(std::uint64_t file_bytes) noexcept {
    constexpr std::uint64_t per_ms = (1ull << 30) / static_cast<std::uint64_t>(kStoreOpenDeadlinePerGiB.count());
    return kStoreOpenDeadline + std::chrono::milliseconds{static_cast<std::int64_t>(file_bytes / per_ms)};
}

/// Fault points and clocks for the open path. Every member defaults to the production behaviour;
/// production never sets one.
struct OpenSeams {
    /// Called right before every sqlite3_open_v2 on the database name (a link swapped in after the
    /// last name check, which SQLITE_OPEN_NOFOLLOW closes).
    std::function<void()> before_sqlite_open;
    /// Called after the open and the identity read, right before the integrity check (a name
    /// swapped while the check runs: the quarantine must then refuse).
    std::function<void()> before_integrity_check;
    /// Called after a corrupt file was set aside, before the names are checked for a link again.
    std::function<void()> after_quarantine;
    /// Replaces the sqlite rc of the integrity check when it returns a value (SQLITE_OK = healthy).
    std::function<std::optional<int>()> integrity_rc;
    /// The filesystem steps of the quarantine (the hard-link claim, a sidecar move, a copy, a remove).
    yuzu::shared::sqlite_quarantine::FsOps quarantine_ops;
    /// Busy timeout of the connection. 0 means kBusyTimeoutMs.
    int busy_timeout_ms{0};
    /// Size of the log file beside the store, nullopt when it cannot be read. Empty = stat it.
    std::function<std::optional<int64_t>(const std::filesystem::path&)> wal_bytes;
    /// Coverage rows kept per volume before siblings are coalesced. 0 means kMaxCoverageRows.
    int64_t max_coverage_rows{0};
    /// Windows: makes the owner-only DACL read as not built, with this Win32 error (the fault point
    /// of the refusal made before anything is touched). Consulted only on Windows. Production
    /// never sets it.
    std::optional<unsigned long> dacl_build_error;
    /// Makes one store file owner-only (POSIX; Windows has its own DACL pass). Empty = mode 0600 by
    /// `fs::permissions`, replacing the mode and refusing to follow a link.
    std::function<std::error_code(const std::filesystem::path&)> set_owner_only;
    /// Replaces kStoreCallDeadline.
    std::optional<std::chrono::milliseconds> call_deadline;
    /// Replaces the integrity check's deadline.
    std::optional<std::chrono::milliseconds> open_deadline;
    /// Told the deadline each integrity check runs under.
    std::function<void(std::chrono::milliseconds)> on_open_deadline;
    /// Called each time a statement of an opened store finds another connection holding the file, before the
    /// wait.
    std::function<void()> on_busy_wait;
    /// Called between the transactions of a coverage-row merge, after each commit and checkpoint.
    std::function<void()> between_merge_parts;
};

[[nodiscard]] std::optional<VolumeState> parse_volume_state(std::string_view text) noexcept;

/// The refusal text for the mode `PRAGMA journal_mode=WAL` answered, or nullopt when it answered `wal`.
/// SQLite answers `delete` or `memory` without an error where WAL cannot be used, and a store that
/// is not in WAL mode has neither the log the budget measures nor the crash behaviour the open relies on.
[[nodiscard]] std::optional<std::string> wal_mode_refusal(std::string_view answered);

struct VolumeRecord {
    int64_t volume_id{0};
    std::string volume_key;
    std::string mount_path;
    std::string fs_type;
    bool tag_capable{false};
    /// What the tag work did on this volume (ADR-3019 D10), counted as digests are recorded: `tag_writes` the tags
    /// written (a tag already right is not counted), `tag_hits` the tags a hash confirmed (a lead it matched, or a
    /// tag already right), `tag_misses` the leads a hash refuted, and `tag_refusals` the tag writes that set no tag
    /// (refused by the file or volume, failed, timed out or busy).
    int64_t tag_writes{0};
    int64_t tag_hits{0};
    int64_t tag_misses{0};
    int64_t tag_refusals{0};
    VolumeState state{VolumeState::building};
    /// The volume's identity was established; 0 is a valid identity value, so this flag, not the
    /// value, says "unset".
    bool identity_established{false};
    bool notify_position_set{false};
    std::string notify_position; ///< the change-journal position, opaque bytes here; empty when none is stored
    int64_t coverage_generation{0};
    int64_t last_reconcile_at{0};
    int64_t state_changed_at{0};
};

struct CoverageRow {
    std::string scope_path;
    std::string kind;
    std::string reason;
    int64_t entries{0};
    int64_t recorded_at{0};
    int64_t pass{0}; ///< 0 a standing row (policy or plan); N written in reconcile pass N
};

/// How far one volume's baseline walk has got: walking, or walked to the end.
enum class BaselinePhase { enumerating, enumerated };

/// One volume's stored walk position. `walk_cursor` is the walker's own resume token (empty before
/// the first slice), `policy` the canonical excluded_dirs text the walk was planned under and
/// `volume_identity` the identity the volume had when it began. `stalls` counts slices whose read ran
/// past its deadline, `updated_at` is the store's own stamp: a value passed in is ignored.
struct BaselineProgress {
    BaselinePhase phase{BaselinePhase::enumerating};
    std::string walk_cursor;
    std::string policy;
    std::string volume_identity;
    int64_t stalls{0};
    int64_t updated_at{0};
    int64_t pass{1};        ///< 1 is the baseline, N the Nth reconcile pass
    int64_t idle_slices{0}; ///< slices of this pass that moved nothing without a deadline stall, or never started a read
    bool operator==(const BaselineProgress&) const = default;
};

/// The store-wide digest position: the next pending file is the first one after (after_size,
/// after_row) in size then row order. The pass stamps are epoch seconds, 0 meaning never.
struct DigestCursor {
    int64_t after_size{0};
    int64_t after_row{0};
    int64_t pass_started_at{0};
    int64_t pass_completed_at{0};
    bool operator==(const DigestCursor&) const = default;
};

/// The settings a baseline write was planned under: the canonical excluded_dirs text and the settings
/// generation, a counter every configure that changes a setting raises. Every baseline write re-reads
/// the stored settings inside its own transaction and stores nothing when the switch is off, the list
/// differs from `policy` or the generation differs, so work planned before a configure that has
/// answered never lands after it, whatever it changed and even when it was changed back.
struct WriteFence {
    std::string policy;
    int64_t generation{0};
};

/// The settings and the fence they were read under, from one read under one lock.
struct FencedSettings {
    Settings settings;
    WriteFence fence;
};

/// The answer of a fenced write that has one outcome beside `stale`.
enum class FencedWrite { stored, stale };

/// What make_room did. `nothing_to_evict`: no directory below a volume root holds an entry, or the
/// coverage ceiling blocks the next eviction (the volume reads capped); `not_capped`: the store is
/// not at its admission target now (the switch is off, the budget is under the minimum, a size
/// measurement failed, the disk is under its floor, or room already exists), so nothing was evicted;
/// `checkpointed`: the used pages are under the target and only the log has outgrown the budget, so the
/// log was checkpointed and nothing was evicted.
enum class MakeRoom { evicted, nothing_to_evict, not_capped, checkpointed, stale };

/// A SHA-256 digest: 32 raw bytes.
using Sha256Digest = std::array<std::uint8_t, 32>;

/// The 32 bytes a 64-character hex digest names; nullopt when the text is not 64 characters long. The characters
/// themselves are not checked and are taken as lower case: the bounded hasher's own text is, and a caller's text
/// is checked before it gets here.
[[nodiscard]] inline std::optional<Sha256Digest> digest_of_hex(const std::string& hex) noexcept {
    if (hex.size() != 2 * std::tuple_size_v<Sha256Digest>)
        return std::nullopt;
    const auto nibble = [](char c) { return c >= 'a' ? c - 'a' + 10 : c - '0'; };
    Sha256Digest out{};
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
    return out;
}

/// Where the digest pass stands: the next pending file is the first after (after_size, after_row).
struct DigestPosition {
    int64_t after_size{0};
    int64_t after_row{0};
};

/// What the tag call after a file's hash ended in, recorded with its digest (ADR-3019 D10). `state` is the file's
/// `tag_state` token: none, written, kept, timeout, busy, access_denied, read_only, ea_limit, unsupported or failed
/// (`changed` and `interrupted` store no digest, so they are never recorded). `capable`: a tag write succeeded
/// (written or kept), which marks the volume.
struct TagRecord {
    std::string state{"none"};
    bool capable{false};
};

/// Whether a tag state is a tag write that set no tag: refused by the file or volume, failed, timed out or busy.
/// The volume's `tag_refusals` counts it (ADR-3019 D10: a failure to write a tag is reported).
[[nodiscard]] inline bool is_tag_refusal(std::string_view state) noexcept {
    return state == "access_denied" || state == "read_only" || state == "ea_limit" || state == "unsupported" ||
           state == "failed" || state == "timeout" || state == "busy";
}

/// What record_digest did. `not_matching`: the row does not read pending with the size and time
/// that were hashed (a refresh re-armed it), so the digest describes other bytes and is not kept.
enum class DigestRecord { recorded, not_matching, stale };

/// What rearm_hashed did. `not_matching`: the row does not read hashed under the digest asked (it was hashed
/// again, evicted or changed since the lookup read it), so nothing was written.
enum class Rearm { rearmed, not_matching, stale };

/// The two stamps of a digest pass: when it began and when it ran off the end of the pending files.
enum class DigestPass { started, completed };

/// A hash outcome that stores no digest: the file waits (`pending`, with the reason it could not be
/// read yet), is passed over for good (`skipped`) or could not be read (`unreadable`).
enum class DigestState { pending, skipped, unreadable };

/// A file's 16-byte identity on its volume. Sixteen zero bytes is a valid identity.
using FileId = std::array<std::uint8_t, 16>;

/// One content stream of a file. `incarnation_known` is false when the filesystem reports none;
/// the value is then meaningless and 0 is not "unset".
struct FileInfo {
    int64_t volume_id{0};
    FileId file_id{};
    int64_t incarnation{0};
    bool incarnation_known{false};
    std::string stream; ///< empty for the default data stream
    int64_t size{0};
    int64_t mtime_ns{0};
    int64_t changed_at{0};
    /// The size and times the stamp carried (`continuity_of`); empty when the sighting has no stamp.
    std::vector<std::uint8_t> continuity;
    /// The digest a verified tag on the file names (ADR-3019 D10): a lead that orders the hashing, never a digest.
    /// Stored on a new or re-armed pending row and cleared by the hash.
    std::optional<std::array<std::uint8_t, 32>> lead;
};

/// A name a directory listing holds, for `ImprintDb::absent_in_range`: whether the entry is a file and whether
/// it is a directory. An entry the walk could not search is both, so its rows stay.
struct ListedName {
    std::string name;
    bool file{false};
    bool dir{false};
};

/// The names of a directory a range covers: above `floor` (at it, when `floor_inclusive`) up to `through`,
/// inclusive; no `through` runs to the end of the directory.
struct NameRange {
    std::string floor;
    bool floor_inclusive{false};
    std::optional<std::string> through;
};

/// A stored name (`row` is its path row) or child directory (`row` is its directory row) that a listing lacks, in the
/// directory `parent_row`. A removal matches all three: the store gives the row id a delete freed to a later insert,
/// so `row` alone can name another directory's entry by the time the removal is applied.
struct AbsentName {
    bool is_dir{false};
    int64_t row{0};
    std::string name;
    int64_t parent_row{0};
};

/// A file waiting for its digest, with one name to read it by (`path`, '/'-separated, in the walk's
/// own spelling: the volume's mount path followed by the names under it).
struct PendingFile {
    int64_t file_row{0};
    int64_t volume_id{0};
    FileId file_id{};
    int64_t incarnation{0};
    bool incarnation_known{false};
    int64_t size{0};
    int64_t mtime_ns{0};
    std::vector<std::uint8_t> continuity; ///< what its last sighting stored (`continuity_of`); empty: none
    std::string path;
};

/// One stored name of a file whose stored digest is one asked for, from a file the store holds as `hashed`.
struct DigestMatch {
    Sha256Digest digest{};
    int64_t file_row{0};
    int64_t path_row{0};
    int64_t size{0};
    int64_t hashed_at{0};
    int64_t volume_id{0};
    std::string path; ///< the mount path followed by the names under it, in the walk's spelling
};

/// Stored coverage rows an answer reads for one volume: one past the gap rows it can state (kMaxGapRows,
/// imprint_rows.hpp, asserts it), so the answer can tell the volume holds more.
inline constexpr std::size_t kStoredRemainderRows = 25;

/// The stored coverage rows of one volume, the first kStoredRemainderRows (the remainder an answer states), and how
/// many the volume holds.
struct VolumeRemainder {
    std::vector<CoverageRow> rows;
    int64_t total{0};
};

/// What an answer reads from the store besides the digests: how many matches each digest may show.
struct AnswerRead {
    std::size_t quota{0}; ///< a digest's read stops one past it, so the answer can tell that it was cut
    int64_t after_file{0}; ///< each digest's read resumes after the name at (after_file, after_path): 0 and 0 start
    int64_t after_path{0};
    /// Also read the paths the operator's exclusions have been met at (`AnswerSnapshot::seen_exclusions`).
    bool seen_exclusions{false};
};

/// Everything an answer is built from, read in ONE store call, so the rows, the verdict, the switch and the
/// trailer all come from the same facts.
struct AnswerSnapshot {
    Settings settings;
    WriteFence fence;
    std::vector<VolumeRecord> volumes;
    std::vector<VolumeRemainder> remainders; ///< one per volume, in the same order
    DeviceFacts facts;
    std::vector<std::vector<DigestMatch>> matches; ///< one list per digest asked for, in the same order
    /// A pending file holds one of the digests asked for as its tag lead. Read only while the switch for tags is on
    /// (`settings.tags_enabled`), else false whatever the store holds.
    bool leads_pending{false};
    /// Each distinct scope a walk recorded as `operator_excluded`, in order: read only when `AnswerRead::seen_exclusions`.
    /// A walk records one per excluded directory it met on a volume (a whole-volume exclusion is the mount), so the
    /// count is bounded by the exclusion list's 256 directories for each volume.
    std::vector<std::string> seen_exclusions;
    /// Volumes shown `reconciling` because their lost change records are not stored yet (`show_unrecorded_loss`);
    /// not a stored fact.
    int64_t loss_unrecorded{0};
};

/// A stored directory below a parent.
struct ChildDir {
    int64_t dir_row{0};
    std::string name;
};

/// One bounded step of purge_dir. `stale`: the settings changed and nothing was removed. `done`: the
/// directory is gone, or, when its row is kept, holds no name and no directory.
struct PurgeStep {
    bool stale{false};
    int64_t removed{0};
    bool done{false};
};

/// One entry a baseline slice reached, ready to store. `dir` is its directory's path below the
/// volume's mount, '/'-separated with no leading or trailing separator ("" is the volume root).
/// `skipped_reason` is set for an entry the walk met and could not read (a cloud placeholder):
/// nothing about the file was read, so `file` carries what the listing knew and the row reads skipped.
struct EnumeratedFile {
    std::string dir;
    std::string name;
    FileInfo file;
    std::string skipped_reason;
};

/// One scope a slice could not cover, for the coverage table.
struct CoverageNote {
    std::string scope_path;
    CoverageKind kind{CoverageKind::gap};
    std::string reason;
    int64_t entries{0};
    /// Written under the pass the volume is in, not standing: a note a sync stores for the plan is standing (pass 0)
    /// unless it says so. A walk's notes are always of the pass that walked.
    bool in_pass{false};
};

/// What a volume is to the baseline: a unit it walks, a volume it cannot follow file by file, or one
/// the device does not report.
enum class VolumeRole { unit, unsupported, detached };

/// What one volume's sync stores, together. A unit is added (state `building`) or refreshed, and
/// returns to `building` from `detached` or `unsupported`; an unsupported volume reads `unsupported`;
/// a detached one reads `detached` and is not added. `progress`, when set, becomes the volume's walk
/// position; `retract_plan_partial` deletes the volume's `plan_partial` gap row.
struct VolumeSync {
    VolumeRole role{VolumeRole::unit};
    std::string volume_key;
    std::string mount_path;
    std::string fs_type;
    std::optional<BaselineProgress> progress;
    std::vector<CoverageNote> notes;
    bool retract_plan_partial{false};
    bool retract_root_unreadable{false}; ///< the root was read: its failed row goes
    bool recount{false};                 ///< the walk starts again from the root: per-directory counts go
    bool reset_tags{false};              ///< another volume answers to this key: what the tag work proved here goes
    std::vector<int64_t> doomed;         ///< directory rows marked as the top of a subtree to remove
    std::optional<std::string> notify_position; ///< when set, replaces the stored position; empty clears it
};

/// What apply_volume_sync did: `stale` stored nothing; `volume_id` is 0 for a detached volume the
/// store does not hold.
struct VolumeSynced {
    bool stale{false};
    int64_t volume_id{0};
};

/// What makes a write a change batch's rather than a walk's: it ends no pass.
struct NotifyWrite {
    std::string position; ///< stored with the batch; empty leaves the stored one (more of the batch is to be listed)
    /// Set: the write's removals are not applied but held for this listing of the batch in hand. Unset: each removal
    /// is applied, and a held name goes with it.
    std::optional<int64_t> hold_for{};
};

/// What apply_enumeration did. `no_space` is the store's own page ceiling (SQLITE_FULL): nothing was
/// stored and the position did not move.
enum class EnumerationStore { stored, stale, no_space };

/// Result of one eviction batch.
struct EvictResult {
    bool evicted{false}; ///< false when no directory below the volume root holds an entry, or `blocked`
    /// The coverage ceiling is reached and no sibling group can be merged without a row for the
    /// whole volume: nothing was evicted, the volume reads capped.
    bool blocked{false};
    std::string scope;   ///< the directory whose entries were removed
    int64_t entries{0};  ///< names removed in this batch
};

/// The selections eviction runs. Each is an index scan in order, so it needs no temporary b-tree
/// (the unit suite pins that with EXPLAIN QUERY PLAN): the coldest directory below the volume root
/// that still holds an entry, and a bounded batch of one directory's entries. The root row (no
/// parent) is never selected: a coverage row for it would name the whole volume (ADR-3019 D8 item 3),
/// so a name directly in a volume's root is never evicted.
inline constexpr const char* kColdestDirSql =
    "SELECT d.dir_row, d.newest_change_at FROM dirs d WHERE d.volume_id = ?1 AND "
    "d.parent_dir_row IS NOT NULL AND EXISTS "
    "(SELECT 1 FROM paths p WHERE p.dir_row = d.dir_row) "
    "ORDER BY d.newest_change_at, d.dir_row LIMIT 1";
inline constexpr const char* kEvictBatchSql =
    "SELECT path_row FROM paths WHERE dir_row = ?1 LIMIT ?2";
/// The selections coalescing runs: a volume's evicted scopes in path order, and a directory's names
/// counted up to a limit (`?2`), so a group over the names budget is refused before any is deleted.
inline constexpr const char* kCoalesceEvictedSql =
    "SELECT scope_path FROM coverage WHERE volume_id = ?1 AND kind = 'evicted' ORDER BY scope_path";
inline constexpr const char* kCoalesceNameCountSql =
    "SELECT count(*) FROM (SELECT 1 FROM paths WHERE dir_row = ?1 LIMIT ?2)";

/// The digest selection: pending files in size order (smallest first), resumed from the last file
/// read by (size, file row). An index scan in order on files_pending_by_size, so it needs no
/// temporary b-tree. ?1 and ?2 are the position, ?3 the limit.
inline constexpr const char* kPendingBatchSql =
    "SELECT file_row, volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, continuity FROM files "
    "WHERE hash_state = 'pending' AND (size, file_row) > (?1, ?2) ORDER BY size, file_row LIMIT ?3";
/// The pending files of one size past a file row, in file row order: the same columns as kPendingBatchSql. ?1 the
/// size, ?2 the file row to read after, ?3 the limit. The pending index holds each size's files in file row order,
/// so no temporary b-tree is built.
inline constexpr const char* kPendingOfSizeSql =
    "SELECT file_row, volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, continuity FROM files "
    "WHERE hash_state = 'pending' AND size = ?1 AND file_row > ?2 ORDER BY file_row LIMIT ?3";
/// The pending files whose stored lead is one digest, past a file row, in file row order: the same columns. ?1 the
/// digest, ?2 the file row to read after, ?3 the limit. The partial lead index holds each digest's pending files in
/// file row order, so no temporary b-tree is built.
inline constexpr const char* kPendingOfLeadSql =
    "SELECT file_row, volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, continuity FROM files "
    "WHERE hash_state = 'pending' AND lead_sha256 = ?1 AND file_row > ?2 ORDER BY file_row LIMIT ?3";
/// Whether any file reads pending with the lead asked for (an index probe): ?1 the digest.
inline constexpr const char* kLeadPendingSql =
    "SELECT EXISTS (SELECT 1 FROM files WHERE hash_state = 'pending' AND lead_sha256 = ?1)";
/// One file by row, when it reads pending: the same columns. ?1 the file row.
inline constexpr const char* kPendingOfRowSql =
    "SELECT file_row, volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, continuity FROM files "
    "WHERE file_row = ?1 AND hash_state = 'pending'";
/// The names of the files the store holds as `hashed` under one digest, in (file row, path row) order: an index
/// scan on files_by_sha256 and paths_by_file, resumed after a position by keyset (the file row bounds the index range,
/// the pair orders the rest; there is no OFFSET). ?1 the digest, ?2 the limit, ?3 and ?4 the file row and path row
/// of the last name already read (0 and 0 read from the start).
inline constexpr const char* kDigestMatchSql =
    "SELECT f.file_row, p.path_row, f.size, f.hashed_at, f.volume_id, p.dir_row, p.name "
    "FROM files f JOIN paths p ON p.file_row = f.file_row "
    "WHERE f.sha256 = ?1 AND f.hash_state = 'hashed' AND f.file_row >= ?3 AND (f.file_row, p.path_row) > (?3, ?4) "
    "ORDER BY f.file_row, p.path_row LIMIT ?2";
/// One page of a directory's child directories in name order, resumed after the last name read: an
/// index scan on the dirs table's UNIQUE (volume_id, parent_dir_row, name). ?1 volume, ?2 parent
/// row, ?3 the name to resume after (empty for the first page), ?4 the limit.
inline constexpr const char* kChildDirsPageSql =
    "SELECT dir_row, name FROM dirs WHERE volume_id = ?1 AND parent_dir_row = ?2 AND name > ?3 "
    "ORDER BY name LIMIT ?4";
/// One name of a file, the oldest first: an index scan on paths_by_file.
inline constexpr const char* kFirstNameSql =
    "SELECT dir_row, name FROM paths WHERE file_row = ?1 ORDER BY path_row LIMIT 1";

/// One bounded step toward the budget (see enforce_budget).
struct BudgetStep {
    bool pending{false};       ///< the file is still larger than the budget allows
    int64_t evicted_names{0};  ///< names removed from the coldest directory in this step
    int64_t freed_pages{0};    ///< free pages returned to the filesystem in this step
    bool stuck{false};         ///< pending, with nothing left to evict or free
};

struct DbCloser {
    void operator()(sqlite3* db) const;
};

class ImprintDb {
public:
    /// Opens (or creates) the store at `path`. The error text names what was refused and why;
    /// nothing is moved, pruned or recreated unless the file is positively corrupt.
    static std::expected<std::unique_ptr<ImprintDb>, std::string>
    open(const std::filesystem::path& path, const OpenSeams& seams = {});

    ~ImprintDb();
    ImprintDb(const ImprintDb&) = delete;
    ImprintDb& operator=(const ImprintDb&) = delete;

    /// A shutdown: the running statement is interrupted, a wait for another connection's lock ends, a caller
    /// waiting for the store stops waiting, every later call answers an error, and the store closes without
    /// folding its log back (the next open reads it).
    void request_stop() noexcept;

    /// The store's file with every link in its directory resolved at open: the one name SQLite was given, so the
    /// log's size, the store's size and the free-space probe all measure the files that are open, whatever a link
    /// in the data directory points at later.
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    /// The data directory with every link in it resolved. The store is checked and opened through it, and it is
    /// excluded from the walk: the walk reaches the store's files under this spelling.
    [[nodiscard]] std::filesystem::path resolved_dir() const { return path_.parent_path(); }

    /// The data directory in the spelling the store was configured under, which the walk may reach it by too.
    [[nodiscard]] const std::filesystem::path& configured_dir() const noexcept { return configured_dir_; }

    /// The stored settings. A missing or unparseable row is an error, never a default.
    [[nodiscard]] std::expected<Settings, std::string> settings();
    /// The settings and the write fence that goes with them, read together.
    [[nodiscard]] std::expected<FencedSettings, std::string> fenced_settings();
    /// Writes the settings `change` names and answers the four settings as they stand after it, all
    /// in ONE transaction under one lock: two concurrent changes each keep their own keys, and the
    /// answer is what was stored, not a stale read. Nothing is written when the stored rows cannot be
    /// read. A change that names nothing writes nothing.
    [[nodiscard]] std::expected<Settings, std::string> update_settings(const SettingsChange& change);

    /// The number of entries: names (one row per name of a file), the unit coverage rows count.
    [[nodiscard]] std::expected<int64_t, std::string> entry_count();
    /// How many statements the entry writes have prepared since the store opened: a slice prepares
    /// each once, however many entries it holds.
    [[nodiscard]] int64_t slice_prepares() const noexcept { return slice_prepares_.load(); }
    /// The store's page and log figures in one pass. `ok` is false when any could not be read.
    [[nodiscard]] StorageBytes storage_bytes();
    /// Sets the hard page ceiling for `budget_bytes` (`PRAGMA max_page_count`) and answers the limit
    /// SQLite holds: it never goes below the current page count.
    [[nodiscard]] std::expected<int64_t, std::string> apply_budget(int64_t budget_bytes);
    /// One of a short list of lower-case pragmas of the store's own connection (per-connection pragmas
    /// cannot be read from another one), for the status answer and the tests: auto_vacuum,
    /// foreign_keys, journal_size_limit, max_page_count, page_count, page_size, temp_store.
    [[nodiscard]] std::expected<int64_t, std::string> pragma_value(std::string_view name);

    /// May `volume_id` admit one more entry? The budget decision (imprint_budget.hpp) for the
    /// store's bytes now, under the settings stored now, `free_disk_bytes` being the injected probe
    /// of the volume holding the store (nullopt when it failed). A refusal at the admission target
    /// sets the volume `capped`, in the same transaction behind the fence; the floor pauses
    /// admission only and never sets a state. Answers none, and writes nothing, when `fence` no
    /// longer describes the stored settings (the switch is off or the list changed). Eviction and
    /// trim never ask this.
    [[nodiscard]] std::expected<std::optional<IndexingState>, std::string>
    admit(const WriteFence& fence, int64_t volume_id, std::optional<int64_t> free_disk_bytes,
          int64_t now);

    /// Removes up to `batch_rows` names of the coldest directory of `volume_id` (the smallest
    /// newest_change_at, ties by directory row), drops a file with its last name, and writes or grows
    /// that directory's `evicted` coverage row in the same transaction. Call it again for the
    /// remainder of a directory larger than one batch.
    [[nodiscard]] std::expected<EvictResult, std::string>
    evict_coldest(int64_t volume_id, int64_t batch_rows, int64_t now);

    /// Makes room for the baseline's next entries: evicts one batch from the coldest directory of any
    /// volume, but only while the store reads `capped` under the settings stored NOW (the decision
    /// admit() makes, with `free_disk_bytes` the injected probe of the volume holding the store), all
    /// in one transaction behind the fence. A switch turned off, a budget moved under the minimum, a
    /// failed measurement or low disk since the caller's own admit evicts nothing here.
    [[nodiscard]] std::expected<MakeRoom, std::string>
    make_room(const WriteFence& fence, std::optional<int64_t> free_disk_bytes, int64_t batch_rows,
              int64_t now);

    /// The state the plugin reports for its indexing: the budget decision for the store's bytes now
    /// (see imprint_budget.hpp). Reads only.
    [[nodiscard]] IndexingState indexing_state_now(const Settings& settings,
                                                   std::optional<int64_t> free_disk_bytes);
    /// Returns up to `batch_pages` free pages to the filesystem (`PRAGMA incremental_vacuum`) and
    /// answers how many it released.
    [[nodiscard]] std::expected<int64_t, std::string> trim(int64_t batch_pages);
    /// One bounded step toward the stored budget: apply the page ceiling; if the file is still larger
    /// than it allows (a lowered budget), return free pages (trim) or, with none to return, evict one
    /// batch from the coldest directory of any volume; apply the ceiling again. Call it until
    /// `pending` clears. The settings are read under the same lock that runs the step, so a switch
    /// turned off or a budget changed by a configure that has answered is seen by the very next step:
    /// switched off, the step does nothing and is never pending. Never asks the free-disk floor:
    /// eviction and trim are what make room.
    [[nodiscard]] std::expected<BudgetStep, std::string>
    enforce_budget(int64_t batch_rows, int64_t batch_pages, int64_t now);

    /// Adds a volume (state `building`) or refreshes what the operating system reports about a
    /// known one, and answers its id. `now` is epoch seconds.
    [[nodiscard]] std::expected<int64_t, std::string>
    upsert_volume(std::string_view volume_key, std::string_view mount_path,
                  std::string_view fs_type, bool tag_capable, int64_t now);
    [[nodiscard]] std::expected<void, std::string>
    set_volume_state(int64_t volume_id, VolumeState state, int64_t now);
    /// Every stored volume, in the order they were added.
    [[nodiscard]] std::expected<std::vector<VolumeRecord>, std::string> volumes();
    /// The row of the volume's root directory, or none when the store holds no entry of the volume yet.
    [[nodiscard]] std::expected<std::optional<int64_t>, std::string> root_dir(int64_t volume_id);
    /// Stores what one volume's sync found, in ONE transaction behind the fence (see VolumeSync).
    [[nodiscard]] std::expected<VolumeSynced, std::string>
    apply_volume_sync(const WriteFence& fence, const VolumeSync& sync, int64_t now);
    [[nodiscard]] std::expected<VolumeRecord, std::string> volume(int64_t volume_id);

    /// The volume's stored walk position, or none when no walk has begun.
    [[nodiscard]] std::expected<std::optional<BaselineProgress>, std::string>
    progress(int64_t volume_id);
    /// Starts the volume's next pass in one transaction: pass + 1 (the first is 1), phase `enumerating`, an empty
    /// cursor, no stall and no idle slice, under `fence.policy` and `volume_identity`, with the coverage rows the
    /// walk wrote under that pass number deleted. `stale` stores nothing and leaves the row as it was.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    begin_pass(const WriteFence& fence, int64_t volume_id, std::string_view volume_identity, int64_t now,
               std::string_view notify_position = {}); ///< empty leaves the stored position

    /// Change records of one volume were lost, in one transaction behind the fence: a `notify_gap` row of the
    /// volume's current pass on `mount_path`, and no stored position. The names its batch held stay: `drop_held`
    /// takes them before another batch is read.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    record_notify_gap(const WriteFence& fence, int64_t volume_id, std::string_view mount_path, int64_t now);
    /// Stores one slice in ONE transaction: the entries (each name a paths row, a hard link has
    /// several, its directories created as needed), the coverage notes and the volume's next walk
    /// position. `removals` (from `absent_in_range`) go in the same transaction: each absent name is deleted
    /// with the file it leaves without a name, and each absent child directory is marked for removal. A removal
    /// whose row does not hold that name in that directory removes nothing.
    /// `recount` names scopes (a scope and everything under it) whose count rows of this pass are deleted first,
    /// because the slice lists them again from their start. `listed` names single directories (not what is under them)
    /// whose count rows of this pass are deleted first the same way. `fence` is checked first and `next.policy` must equal it. Every failure keeps
    /// nothing, the earlier position included. A volume that already holds the coverage ceiling
    /// takes a note that would add a row as one `coverage_full` gap row on its mount instead.
    [[nodiscard]] std::expected<EnumerationStore, std::string>
    apply_enumeration(const WriteFence& fence, int64_t volume_id,
                      std::span<const EnumeratedFile> entries, std::span<const CoverageNote> notes,
                      const BaselineProgress& next, int64_t now, std::span<const AbsentName> removals = {},
                      std::span<const std::string> recount = {}, std::span<const std::string> listed = {},
                      const NotifyWrite* notify = nullptr);
    /// Up to `limit` pending files after (`after_size`, `after_row`), smallest first. A file with
    /// several names answers one path. A pending row with no name is passed over.
    [[nodiscard]] std::expected<std::vector<PendingFile>, std::string>
    pending_batch(int64_t after_size, int64_t after_row, int64_t limit);
    /// Up to `limit` pending files of exactly the sizes named, smallest size first, resumed after the position
    /// (`after_size`, `after_row`) as pending_batch is. Each size reads the pending index in file row order, so a
    /// lookup's files are found without reading any other. A pending row with no name is passed over.
    [[nodiscard]] std::expected<std::vector<PendingFile>, std::string>
    pending_of_sizes(std::span<const int64_t> sizes, int64_t after_size, int64_t after_row, int64_t limit);
    /// Up to `limit` pending files whose lead is one of `digests`, in file row order, after `after_lead_row`: its
    /// own position, which no other read moves. A pending row with no name is passed over.
    [[nodiscard]] std::expected<std::vector<PendingFile>, std::string>
    pending_of_leads(std::span<const Sha256Digest> digests, int64_t after_lead_row, int64_t limit);
    /// The files named by row that read pending, in the order asked, each with its name; a row that is not pending,
    /// is gone or has no name is left out.
    [[nodiscard]] std::expected<std::vector<PendingFile>, std::string>
    pending_of_rows(std::span<const int64_t> file_rows);
    /// Keeps the digest of the file as it was hashed, and moves the digest position, in one
    /// transaction. Only a row that still reads pending with this `size` and `mtime_ns` takes it
    /// (`not_matching` otherwise, and the position moves all the same so the pass goes on); a stale
    /// fence stores nothing and leaves the position. A row that takes it also takes the tag outcome: its
    /// `tag_state`, no lead any more, and its volume's counts (`tag_writes` a written tag; `tag_hits` a lead
    /// the hash confirmed, or a tag kept with no lead; `tag_misses` a lead the hash refuted; `tag_refusals` a
    /// tag call a file refused) and, for a written or kept tag, `tag_capable`.
    [[nodiscard]] std::expected<DigestRecord, std::string>
    record_digest(const WriteFence& fence, int64_t file_row, int64_t size, int64_t mtime_ns,
                  const Sha256Digest& sha256, std::span<const std::uint8_t> continuity, const TagRecord& tag,
                  const DigestPosition& next, int64_t now);
    /// Records why a pending file stored no digest and moves the digest position, in one
    /// transaction. `reason` is a token, never empty text for a skipped or unreadable file; sha256
    /// stays NULL. A file that stays pending keeps the evidence its row was stored with (the next
    /// pass judges it again); a skipped or unreadable one holds none. Only a row that still reads
    /// pending changes; a stale fence stores nothing.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    set_hash_state(const WriteFence& fence, int64_t file_row, DigestState state,
                   std::string_view reason, const DigestPosition& next);
    /// Stores the stamp a pending file holds now, because its row described other bytes than the ones
    /// that were hashed (what put_file does for a file seen again), and moves the digest position, in
    /// one transaction. A stale fence stores nothing and leaves the position.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    refresh_file(const WriteFence& fence, const FileInfo& file, const DigestPosition& next);
    /// Returns a file the store holds as `hashed` under `sha256` to `pending`, so the next hash of it is read again
    /// from the file (ADR-3019 D12). Its stamp is kept, so the hash is judged against what the row last saw, and the
    /// digest position is not touched. A row that holds another digest, or none, is left as it is; a stale fence
    /// stores nothing.
    [[nodiscard]] std::expected<Rearm, std::string> rearm_hashed(const WriteFence& fence, int64_t file_row,
                                                                  const Sha256Digest& sha256);
    /// Stamps the digest pass with `now` (epoch seconds), behind the fence. `completed` also returns
    /// the position to the start, so the next pass begins at the smallest pending file.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    mark_digest_pass(const WriteFence& fence, DigestPass which, int64_t now);
    /// Ends an exclusion change on one volume, in ONE transaction behind the fence: the volume's rows for
    /// directories the operator excluded are replaced by `excluded` (one per entry of the list that falls
    /// on the volume), its walk starts again from `fresh`, the position under the new list, and each row in
    /// `doomed` is marked as the top of a subtree still to be removed. A stale fence stores nothing and
    /// leaves the volume as it was.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    apply_exclusion_change(const WriteFence& fence, int64_t volume_id, const BaselineProgress& fresh,
                           std::span<const CoverageNote> excluded, std::span<const int64_t> doomed, int64_t now);
    /// Up to `limit` stored directories directly below `parent_dir_row` whose names sort after
    /// `after_name`, in name order. Names are stored byte for byte: a caller that matches under a
    /// folding rule pages through them and compares folded names itself.
    [[nodiscard]] std::expected<std::vector<ChildDir>, std::string>
    child_dirs_page(int64_t volume_id, int64_t parent_dir_row, std::string_view after_name,
                    int64_t limit);
    /// The stored names and child directories of `rel_dir` (the volume's own directories, '/'-separated, empty for
    /// the root) inside `range` that `listed` (sorted by name bytes) does not hold, in name order within each
    /// kind, at most `limit + 1` of them: one more than `limit` says the range holds more. A stored name is
    /// absent when the listing holds no file of that name, a stored child directory when it holds no directory of
    /// that name; a directory already marked as being removed is not answered. With `skip_held`, a name already held
    /// (`held_names`) is not answered either. Reads only.
    [[nodiscard]] std::expected<std::vector<AbsentName>, std::string>
    absent_in_range(int64_t volume_id, std::string_view rel_dir, const NameRange& range,
                    std::span<const ListedName> listed, std::size_t limit, bool skip_held = false);
    /// Up to `limit` of the names held for the volume's change batch.
    [[nodiscard]] std::expected<std::vector<AbsentName>, std::string> held_names(int64_t volume_id, std::size_t limit);
    /// Drops up to `batch_rows` of the volume's held names, or of those of one listing of the batch in hand, in one
    /// transaction; `done` says none of them is left, so call it until then. Nothing is written when the volume holds
    /// none. A stale fence drops nothing.
    [[nodiscard]] std::expected<PurgeStep, std::string> drop_held(const WriteFence& fence, int64_t volume_id,
                                                                  int64_t batch_rows,
                                                                  std::optional<int64_t> listing = std::nullopt);
    /// Removes what the store holds in `dir_row` and everything below it, by row, a bounded batch per
    /// call in one transaction: it descends to a directory with no directory below it, removes up to
    /// `batch_rows` of its names (a file goes with its last name, a file with a name outside the scope
    /// keeps that one) and deletes the directory row once it is empty, except `dir_row` itself when
    /// `keep_row` is set (a volume root is emptied, never deleted). Call it until `done`.
    [[nodiscard]] std::expected<PurgeStep, std::string>
    purge_dir(const WriteFence& fence, int64_t volume_id, int64_t dir_row, bool keep_row,
              int64_t batch_rows);
    /// Marks each directory row as the top of a removal in progress: one write per row, however large the
    /// subtree below it. A marked volume is not walked and cannot read `current` until purge_doomed has
    /// removed every marked subtree; its state is settled in the same transaction.
    [[nodiscard]] std::expected<FencedWrite, std::string>
    doom_dirs(const WriteFence& fence, int64_t volume_id, std::span<const int64_t> dir_rows, int64_t now);
    /// Removes at most `max_rows` names of the volume's first doomed subtree (purge_dir's batch), and the mark
    /// with it. `done` once the volume holds no doomed directory, and its state is settled in the transaction that
    /// removed the last mark; a stale fence removes nothing.
    [[nodiscard]] std::expected<PurgeStep, std::string>
    purge_doomed(const WriteFence& fence, int64_t volume_id, int64_t max_rows, int64_t now);
    /// The store-wide digest position. A missing or negative key is an error, never a default.
    [[nodiscard]] std::expected<DigestCursor, std::string> digest_cursor();

    /// The facts that decide the volume's state (imprint_verdict.hpp), counted from the store in one read.
    /// `capped` is the stored state reading capped.
    [[nodiscard]] std::expected<VolumeFacts, std::string> volume_facts(int64_t volume_id);
    /// Reads the volume's facts, writes the state and last clean pass they say wherever those differ from the stored
    /// ones, in one transaction, and answers what it read. None when the fence is stale: nothing was written.
    [[nodiscard]] std::expected<std::optional<VolumeFacts>, std::string>
    settle_volume_state(const WriteFence& fence, int64_t volume_id, int64_t now);
    /// What the whole device holds, for an answer's verdict (`verdict_of`): every volume by state, and the coverage
    /// rows and file states of the volumes the index walks, each under its D13 reason.
    [[nodiscard]] std::expected<DeviceFacts, std::string> device_facts();

    /// What an answer to a lookup is built from, read in one store call: for each digest the names of the files the
    /// store holds as `hashed` under it, in (file row, path row) order and up to `read.quota + 1` of them; the
    /// volumes; each walked volume's stored coverage rows; the device facts; and the settings with their write
    /// fence.
    [[nodiscard]] std::expected<AnswerSnapshot, std::string>
    answer_snapshot(std::span<const Sha256Digest> digests, const AnswerRead& read);

    /// Records (or refreshes) one uncovered scope. One row per volume, scope, kind and reason. `pass` stamps the row
    /// (0 is a standing row, written by the policy or the plan, which a row of a pass never takes over); a count
    /// reason adds to a row of the same pass and replaces one of another.
    [[nodiscard]] std::expected<void, std::string>
    record_coverage(int64_t volume_id, std::string_view scope_path, CoverageKind kind,
                    std::string_view reason, int64_t entries, int64_t now, int64_t pass = 0);
    [[nodiscard]] std::expected<std::vector<CoverageRow>, std::string> coverage(int64_t volume_id);

    /// The directory `name` under `parent_dir_row` (none for a volume root), added when absent;
    /// its newest_change_at only moves forward. Answers its row.
    [[nodiscard]] std::expected<int64_t, std::string>
    ensure_dir(int64_t volume_id, std::optional<int64_t> parent_dir_row, std::string_view name,
               int64_t depth, int64_t newest_change_at);
    /// Adds a content stream (hash state `pending`) or refreshes the stream already stored under the
    /// same volume, file id, incarnation and stream name. Answers its row.
    [[nodiscard]] std::expected<int64_t, std::string> put_file(const FileInfo& f);
    /// Adds one name of a file: a hard-linked file has one per link.
    [[nodiscard]] std::expected<int64_t, std::string>
    add_path(int64_t file_row, int64_t dir_row, std::string_view name);
    /// Drops one name. The file goes with its last name.
    [[nodiscard]] std::expected<void, std::string> remove_path(int64_t path_row);

private:
    /// One store call: the store lock, taken within the call deadline and given up on a stop, and the interrupt
    /// guard for the statements run under it.
    class StoreCall {
    public:
        explicit StoreCall(ImprintDb& db);
        [[nodiscard]] explicit operator bool() const noexcept { return progress_.has_value(); }
        [[nodiscard]] std::string refusal() const;

    private:
        ImprintDb& db_;
        std::unique_lock<std::timed_mutex> lock_;
        std::optional<yuzu::shared::ScopedProgressHandler> progress_; // destroyed before the lock is released
    };
    ImprintDb(std::unique_ptr<sqlite3, DbCloser> db, std::filesystem::path path,
              std::filesystem::path configured_dir);

    /// The connection's busy handler: waits for another connection's lock for up to busy_ms_, and not at all
    /// once a stop is asked. SQLite's own busy timeout does not see a stop.
    static int wait_while_busy(void* self, int waits) noexcept;

    /// Runs `body` (which assumes the lock and an open transaction) as one BEGIN IMMEDIATE
    /// transaction under mu_: committed when it answers a value, dropped unwritten when it answers an
    /// error, so the `_locked` entry writers below compose into one transaction.
    template <class Body>
    auto in_write_txn(Body&& body) -> decltype(body());
    std::expected<void, std::string> record_coverage_locked(int64_t volume_id,
                                                            std::string_view scope_path,
                                                            CoverageKind kind,
                                                            std::string_view reason,
                                                            int64_t entries, int64_t now, int64_t pass);
    std::expected<int64_t, std::string>
    ensure_dir_locked(int64_t volume_id, std::optional<int64_t> parent_dir_row, std::string_view name,
                      int64_t depth, int64_t newest_change_at);
    /// The row a sighting of `f` is stored under: a sighting with no incarnation of a file that has
    /// exactly one known row takes that row's incarnation, and a known sighting re-keys the unknown
    /// row of the same file.
    struct SliceStmts; ///< the statements the entry helpers use, prepared once per slice
    std::expected<FileInfo, std::string> resolve_sighting_locked(const FileInfo& f, SliceStmts& stmts);
    std::expected<int64_t, std::string> put_file_locked(const FileInfo& f, SliceStmts& stmts);
    /// The row of a file the walk met as a cloud placeholder: new, it is stored skipped with
    /// `reason`; pending, it becomes skipped; any other state (a digest included) is left alone.
    std::expected<int64_t, std::string> put_placeholder_locked(const FileInfo& f,
                                                               std::string_view reason,
                                                               SliceStmts& stmts);
    std::expected<void, std::string> write_digest_position_locked(const DigestPosition& next);
    std::expected<void, std::string> write_notify_position_locked(int64_t volume_id, std::string_view position);
    std::expected<void, std::string> write_progress_locked(int64_t volume_id,
                                                           const BaselineProgress& progress,
                                                           int64_t now);
    std::expected<int64_t, std::string> add_path_locked(int64_t file_row, int64_t dir_row,
                                                        std::string_view name, SliceStmts& stmts);
    /// The stored settings when `fence` still describes them (the switch is on and the list spells
    /// the fence's policy), else none. Reads them inside the caller's transaction.
    std::expected<std::optional<Settings>, std::string> fenced_settings_locked(const WriteFence& fence);
    std::expected<bool, std::string> fence_holds_locked(const WriteFence& fence);
    /// The coldest directory of the volume whose coldest directory is coldest overall, evicted for
    /// one batch; none when no volume holds an entry to evict. Runs inside the caller's transaction.
    std::expected<std::optional<EvictResult>, std::string>
    evict_globally_coldest_locked(int64_t batch_rows, int64_t now);
    std::expected<Settings, std::string> settings_locked();
    StorageBytes storage_bytes_locked();
    std::expected<void, std::string> set_volume_state_locked(int64_t volume_id, VolumeState state,
                                                             int64_t now);
    /// The facts of a volume; `cap_holds` overrides the stored state's reading of the cap.
    std::expected<VolumeFacts, std::string> volume_facts_locked(int64_t volume_id,
                                                                std::optional<bool> cap_holds = std::nullopt);
    /// volume_state_after and coverage_generation_after applied, writing only what differs; answers the facts read.
    std::expected<VolumeFacts, std::string> settle_volume_locked(int64_t volume_id, int64_t now,
                                                                 std::optional<bool> cap_holds = std::nullopt);
    std::expected<int64_t, std::string> upsert_volume_locked(std::string_view volume_key,
                                                             std::string_view mount_path,
                                                             std::string_view fs_type, bool tag_capable,
                                                             int64_t now);
    std::expected<std::optional<VolumeRecord>, std::string> find_volume_locked(std::string_view volume_key);
    std::expected<VolumeRecord, std::string> volume_locked(int64_t volume_id);
    /// The bodies of volumes(), coverage() and device_facts(), for a caller that holds the store call.
    std::expected<std::vector<VolumeRecord>, std::string> volumes_locked();
    std::expected<std::vector<CoverageRow>, std::string> coverage_locked(int64_t volume_id);
    std::expected<DeviceFacts, std::string> device_facts_locked();
    std::expected<FencedSettings, std::string> fenced_read_locked();
    std::expected<std::vector<DigestMatch>, std::string>
    digest_matches_locked(const Sha256Digest& digest, std::size_t limit, const AnswerRead& read,
                          const std::map<int64_t, std::string>& mounts);
    std::expected<VolumeRemainder, std::string> volume_remainder_locked(int64_t volume_id);
    /// Gives each selected file its first name's path; a file with no name is dropped.
    std::expected<std::vector<PendingFile>, std::string> name_pending_locked(std::vector<PendingFile> selected);
    IndexingState indexing_state_locked(const Settings& settings,
                                        std::optional<int64_t> free_disk_bytes);
    std::expected<int64_t, std::string> apply_budget_locked(int64_t budget_bytes);
    std::expected<int64_t, std::string> trim_locked(int64_t batch_pages);
    std::expected<std::optional<int64_t>, std::string> coldest_volume_locked();
    std::expected<EvictResult, std::string> evict_coldest_locked(const VolumeRecord& volume,
                                                                 int64_t batch_rows, int64_t now);
    std::expected<std::string, std::string> dir_scope_locked(int64_t dir_row,
                                                             const std::string& mount_path);
    std::expected<int64_t, std::string> evict_batch_locked(int64_t dir_row, int64_t batch_rows);
    std::expected<PurgeStep, std::string> purge_dir_locked(int64_t volume_id, int64_t dir_row, bool keep_row,
                                                           int64_t batch_rows);
    std::expected<void, std::string> doom_dirs_locked(int64_t volume_id, std::span<const int64_t> dir_rows);
    std::expected<void, std::string> add_evicted_locked(int64_t volume_id, std::string_view scope,
                                                        int64_t entries, int64_t now);
    std::expected<bool, std::string> make_room_locked(const VolumeRecord& volume,
                                                      const std::string& scope, int64_t now);
    /// Inside a merge's write transaction: commits it, folds the log back and begins the next one, which the
    /// caller's commit then ends.
    std::expected<void, std::string> commit_merge_part_locked();
    std::expected<bool, std::string> coalesce_group_locked(const VolumeRecord& volume,
                                                           const std::string& parent, int64_t now,
                                                           int64_t& names_left);

    std::timed_mutex mu_;
    std::atomic<bool> stop_{false};
    std::chrono::milliseconds call_deadline_{kStoreCallDeadline};
    int busy_ms_{kBusyTimeoutMs};                // read by the busy handler: declared before db_
    std::function<void()> on_busy_wait_;         // as above
    std::function<void()> between_merge_parts_;
    std::unique_ptr<sqlite3, DbCloser> db_;
    std::filesystem::path path_;           // resolved at open
    std::filesystem::path configured_dir_;
    std::function<std::optional<int64_t>(const std::filesystem::path&)> wal_bytes_;
    int64_t max_coverage_rows_{kMaxCoverageRows};
    std::atomic<int64_t> slice_prepares_{0};
};

} // namespace yuzu::imprint
