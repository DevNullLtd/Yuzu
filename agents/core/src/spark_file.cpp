/**
 * spark_file.cpp — the File spark mechanism (ADR-0021 Stage 1 PR 1b; watch
 * establishment moved off the engine's per-type lock in #2012/#3840 PR-B2).
 *
 * Windows: one IOCP + one worker thread multiplexing ReadDirectoryChangesW
 * across every watched PARENT DIRECTORY — O(mechanism) threads, never O(rules);
 * since #5719 item 5 the steady state also costs one short-lived detached
 * verification thread per watched directory per verify interval (O(watched
 * directories), see the verification block below). Two
 * file sparks in the same directory share one ReadDirectoryChangesW
 * registration; a raw directory notification is routed back to the matching
 * spark key(s) by changed filename. IOCP (not WaitForMultipleObjects) is
 * deliberate: the 64-handle MAXIMUM_WAIT_OBJECTS cap is exactly the O(rules)
 * ceiling the SparkEngine exists to remove (the trigger_engine registry-poll
 * mistake).
 *
 * This mechanism PORTS THE WATCH, NOT THE ASSERTION. Unlike guard_file.cpp it
 * does NO expected-value compare, NO hashing, NO write-back — a fired spark is
 * a raw "this path changed" fact (the old TriggerEngine FileChange trigger
 * shape). The compare + enforce move to Guardian as an inline consumer in
 * Stage 2. It DOES port guard_file's watch-resilience: the nearest-existing-
 * ancestor watch that survives a deleted+recreated parent, and arm-before-check
 * ordering (ReadDirectoryChangesW issued before anything reads state). That order is
 * strict for the directory's OWN read. The parent watch (below) is relaxed on purpose: the
 * worker opens the directory first, the commit then issues the
 * parent's read, and only then the directory's own read, so a rename between the worker's
 * open and the parent's read is not heard by the parent watch; a confirming identity check
 * is owed from the arm and covers it.
 *
 * Since #7877 F2 it also ports guard_file's watch on the PARENT of each held
 * directory (a watched directory, or an ancestor shelter): one shared,
 * refcounted ParentSentinel per distinct parent, a directory-name-only read
 * whose records owe the named directory an identity check. The worker owns
 * that I/O, its cancel and its drain (sentinel_retiring_, and stop() after the
 * join); see the "parent-directory watch" block below. The mechanism is still
 * one IOCP and one worker; a third detached lane carries the re-arm jobs.
 *
 * WHY THE PR-B2 SHAPE (issues #2012/#3840). Before this PR, watch() ran
 * blocking OS calls (fs::is_directory / CreateFileW, and on absence an
 * unbounded nearest-ancestor walk) directly under mu_ — and since the engine
 * serialises every watch()/unwatch() of one SparkType under
 * SparkEngine::mech_ops_mu_by_type_[type] for the FULL duration of that call,
 * a single slow/dead filesystem path (a hung network share) stalled every
 * other File arm/disarm for as long as the OS call took. spark_registry.cpp
 * (PR-B1, merged #4225) established the shared shape this PR ports to File's
 * own resource model:
 *   - watch(): reserve under mu_ -> release -> launch the discovery probe on
 *     a detached, F3-counted worker (`probe_lane_`) -> wait at most
 *     kFileCallerWaitBudget -> relock, re-validate, commit; a probe still
 *     outstanding is PUBLISHED to the worker's own sweep and watch() returns
 *     success-with-pending. Per-type lock hold is <= budget + microseconds,
 *     never an OS-call duration.
 *   - run()'s own IOCP loop is now ALSO the sweeper: after every
 *     GetQueuedCompletionStatus return (a real completion, a control wake, or
 *     a scheduled timeout), it sweeps outstanding probes, due retries, and
 *     health grace — File has ONE mechanism-owned thread already (unlike
 *     Registry, which needed a second `sweeper_` thread because a TP_WAIT
 *     callback is not an owner loop), so sweeping is folded into the existing
 *     loop rather than adding a second thread. A completion that ITSELF needs
 *     re-discovery (the dir vanished, an ancestor died) now STAGES a probe
 *     reservation instead of blocking run() with a synchronous open/walk.
 *   - Unlike Registry, File does NOT need a second "disposal lane": a
 *     discovery probe carries an UNASSOCIATED DirHandle (CreateFileW only —
 *     no ReadDirectoryChangesW is ever issued on it), so closing a discarded
 *     probe result's handle (CancelIo on a handle with nothing queued +
 *     CloseHandle) is always fast/non-blocking, unlike Registry's TP_WAIT
 *     drain (WaitForThreadpoolWaitCallbacks can genuinely block on a running
 *     callback). Only an ESTABLISHED, IOCP-associated, read-issued DirWatch
 *     needs the (pre-existing, unchanged) retiring_/push_retiring/drop_watch
 *     discipline that defers its destruction until the aborted completion
 *     drains — a probe result never reaches that state before commit.
 *
 * OWNERSHIP / DISPATCH PROTOCOL (same rules PR-B1 established for Registry):
 *   1. Reserve the obligation under mu_ (probe state + a mechanism-global
 *      generation stamped on the watch), release, launch off-lock.
 *   2. Only the initiating control-path caller (watch()) performs a bounded
 *      wait; run()'s own sweep only polls (try_take), never blocks for D.
 *   3. Reacquire mu_, re-validate the DirWatch by POINTER IDENTITY (found at
 *      the same dirkey) + generation + not-removing, then commit, hand off
 *      (publish as Pending) or discard.
 *   4. Neither watch() nor unwatch() calls emit()/fault() synchronously on ANY
 *      path, immediate success included.
 *   5. `needs_resync` carries an epoch, mirroring Registry's; File's is
 *      scoped PER DIRECTORY (not per spark key) and fans a synthetic fire out
 *      to every key currently in that directory's `keys` map — the shared
 *      obligation is ALWAYS retried as one batch on a submit failure (Dave's
 *      decision #4: accept a bounded number of duplicate invalidations to
 *      already-succeeded keys rather than track per-key debt).
 *   6. Unlike Registry, a DEFINITE establishment failure resolved while the
 *      caller is still inside watch() (the common case for a fast, doomed
 *      probe — e.g. #1927's nonexistent-drive-root walk, where the ancestor
 *      walk reaches a fixed point in microseconds) is NEVER rejected: Dave's
 *      decision #3 accepts a valid-path obligation into observable retry
 *      state, exactly like every OTHER establishment failure this mechanism
 *      can hit (a still-outstanding probe, an admission refusal, a later
 *      async resolution). watch() cannot stage a health-fault notice for
 *      this specific case the way fail_backend_locked normally would — its
 *      own local `discards` never reaches run_off_lock (rule 4 above), so a
 *      notice staged there would be lost, not merely delayed — it defers
 *      instead to the health-grace timer already running from `accepted_at`,
 *      and calls nudge_locked() so that timer's very next sweep pass
 *      actually happens promptly rather than waiting on an unrelated
 *      completion (this mechanism's only timer is run()'s own
 *      GetQueuedCompletionStatus wait).
 *
 * D (50 ms) is the #2012/#3840 series' chosen initial policy value for every
 * one of File's five named constants, including the discovery-probe traversal
 * budget (a deliberate change from the OLD 500 ms ancestor-walk-abandon
 * threshold: since a failed walk is now ALWAYS retried on a schedule — it
 * never was before — a short internal circuit-breaker plus automatic retry is
 * a better trade than a long internal wait with no retry at all). Not a
 * proven statistical bound; see spark_registry.cpp's own header comment for
 * the measured-inputs caveat, which applies here too.
 *
 * Off Windows the factory returns nullptr → SparkEngine rejects arm(File).
 */

#include "spark_mechanism.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "guard_win_handle.hpp" // detail::DirHandle, detail::EventHandle
#include "spark_detached_call.hpp"
#include "spark_worker_pulse.hpp"
#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <functional> // #2839 retire fault hook
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace yuzu::agent {
namespace {

namespace fs = std::filesystem;

using detail::DirHandle;
using Clock = std::chrono::steady_clock;
namespace fsn = file_sentinel; // the pure half of the parent-directory watch (#7877 F2)
static_assert(std::is_same_v<Clock::time_point, fsn::TimePoint>,
              "the pure sentinel header and this file must use the same clock");

/// Sentinel slots destroyed while their read was still outstanding (#7877 F2). Process-global
/// because the destructor that counts it has no mechanism to reach; expected 0, and the only
/// detector of a shutdown path that frees a slot the kernel may still write into.
inline std::atomic<std::uint64_t> g_sentinel_freed_with_read_outstanding{0};

constexpr DWORD kFilter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                          FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE |
                          FILE_NOTIFY_CHANGE_CREATION;

// Completion-key sentinels distinguish a directory completion (key == the
// DirWatch pointer) from a control wake (watch/unwatch/stop posted the queue).
constexpr ULONG_PTR kControlKey = 0;

// ── D and its five meanings (PR-B2 initial policy: all 50 ms, tuned apart) ──
/// How long watch() waits for its own discovery probe before publishing it to
/// run()'s own sweep and returning success-with-pending. The per-type lock
/// hold bound (#2012/#3840's whole reason to exist).
constexpr std::chrono::milliseconds kFileCallerWaitBudget{50};
/// How long an accepted obligation (initial establishment or re-discovery)
/// may stay unestablished before the watch is reported Faulted and
/// slow_op_total bumps.
constexpr std::chrono::milliseconds kFileHealthGrace{50};
/// Ceiling on how long a completed probe waits to be committed while nothing
/// else wakes run()'s loop sooner — every launch/state-change already causes
/// a real IOCP event soon in the common case, so this is a worst-case poll
/// cadence, not an added latency for the typical path.
constexpr std::chrono::milliseconds kFileSweepCadence{50};
/// First delay after an admission refusal (probe lane cap / launch failure):
/// D, 2D, 4D, ... capped at kFileAdmissionBackoffCap, never counted as a
/// backend attempt. Also the schedule a submit-failed resync obligation is
/// re-staged on.
constexpr std::chrono::milliseconds kFileAdmissionBackoffSeed{50};
/// Elapsed budget for one discovery probe's ancestor walk once the target
/// itself is confirmed absent: a dead/unresponsive filesystem path costs
/// ~one OS timeout plus this, not depth × per-probe timeout.
constexpr std::chrono::milliseconds kFileProbeTraversalBudget{50};

/// Cap on the admission-refusal backoff above; also the cap on the worker's
/// pass-failure retry backoff (#4658), exactly as spark_registry.cpp reuses its
/// own admission cap for its sweeper.
constexpr std::chrono::milliseconds kFileAdmissionBackoffCap{30'000};
/// Genuine backend failure (open/associate/read refused, probe threw): 30 s
/// doubling to a 300 s cap, attempts reset on a successful establishment.
constexpr std::chrono::milliseconds kFileBackendRetryBase{30'000};
constexpr std::chrono::milliseconds kFileBackendRetryCap{300'000};
// flat_retry_interval() (ten times the backend retry base) is the same figure at production
// values: the flat arm retry and the shelter re-confirmation are the cap, not a second number.
static_assert(10 * kFileBackendRetryBase == kFileBackendRetryCap,
              "the flat parent-watch retry (10 x the retry base) must equal the backend retry cap");
/// Consecutive failed worker passes after which the mechanism reports itself
/// inert on the heartbeat (the existing capability-gap signal, see
/// SparkMechanismStats::inert). Mirrors spark_registry.cpp's
/// kSweeperInertAfterFailures (an anonymous-namespace constant there, so it
/// cannot be shared). The intent (#4658; governance sre6-1's rule for
/// Registry, applied to File): a worker whose passes keep failing must not
/// read as an idle one with nothing wrong. Only a pass that THROWS counts here: a failure a
/// pass catches itself becomes state and counts as a success. A worker that does
/// not return from a pass is a different cause with its own signal (#8985): once
/// it has been inside one pass past the stall deadline (pulse_) stats() reads
/// `stalled` and `inert`, and it clears when that pass ends. That does not cover
/// a worker parked in its idle wait (owner ruling 67: an idle-parked or deaf
/// worker reads not stalled and not inert, #2084's armed-but-deaf liveness; that is
/// not proof it is serving), nor the three detached lanes (probe_lane_, verify_lane_,
/// rearm_lane_).
constexpr unsigned kFileWorkerInertAfterFailures = 3;

constexpr std::size_t kProbeLaneCap = 16; ///< concurrent detached discovery-probe workers

/// How often an idle, healthy watch re-opens its directory path to confirm the
/// path still names the directory its handle was opened on (#5719 item 5). A
/// SAMPLED check: a rename is noticed up to one interval late (at up to a few hundred
/// watched directories; beyond that the lag grows with the directory count,
/// docs/spark-flip-gate.md, cost item), and a rename away
/// and back between two samples is not noticed BY THIS CHECK (the parent-directory
/// watch, #7877 F2, notices it where that watch is armed). This is
/// the DEFAULT (kFilePathVerifyDefault, spark_mechanism.hpp), not a measured value.
/// The operator sets it at boot with --spark-file-path-verify-interval (#7877 item
/// 48) and 0 turns the PERIODIC check off: verify_scheduled() is its one gate. Zero does
/// not switch off the checks the parent-directory watch drives, which have their own
/// predicate and never read this interval. The test
/// control FileMechanismTestControls::path_verify_interval can still raise it from off
/// to a positive value but never switches it off (zero there means "leave unchanged").
constexpr std::chrono::milliseconds kFilePathVerifyInterval = kFilePathVerifyDefault;
/// Concurrent detached verification workers. A separate lane from the discovery
/// probes so a verification can neither consume a probe slot nor be counted as
/// a probe; the same F3 counter covers both.
constexpr std::size_t kVerifyLaneCap = 4;
/// Consecutive harvested verification results of "could not decide" after which
/// the watch is reported faulted. Only a RESULT counts: a refused launch, a launch
/// failure and a verification that never returns are not results (a hung one
/// leaves the watch unverified and is not covered). A directory that stays
/// unverifiable but openable re-faults about every (this many intervals + the
/// ordinary retry), and that retry doubles from 30 s to its 300 s cap across repeated
/// losses with no decided (Same) verify between them and no failed re-establishment or
/// shelter commit in between (DirWatch::lost_flaps; the exact scope is in the banner).
/// "In a row" means no DECIDED result (Same) and no re-establishment in between; it is
/// NOT time-bounded: results separated by refused launches or by a long quiet stretch
/// still add up. Every open error other than not-found counts, including resource
/// exhaustion (handle or memory pressure), so after this many such results a watch whose
/// handle may still be working is cancelled and dropped and re-established on the ordinary
/// retry (30 s, doubling to a 300 s cap on repeated failure); excluding resource errors
/// from the streak is tracked in #7874.
constexpr unsigned kVerifyUnverifiableFaultStreak = 3;
/// A due verification that has not been LAUNCHED for this many path_verify_interval()s is
/// counted (verify_starved) and warned once per episode. Observation only: no fault, no
/// verdict. Scales with the interval control, so it needs no seam of its own.
constexpr unsigned kVerifyStarvedIntervals = 3;
/// Ceiling on DirWatch::lost_flaps (the 300 s retry cap is reached well before it).
constexpr unsigned kMaxLostFlaps = 8;
/// How long a cancelled read may stay outstanding before it is treated as stuck
/// (#7875). For a lost path: the wait is counted (path_lost_stuck) and warned once,
/// and the read is then parked (escalate_stuck_read_locked) so a fresh watch can
/// retry, within the per-directory and stuck_read_cap() bounds. For a retired watch:
/// the read is moved out of retiring_ (sweep_stuck_reads_locked), same bounds.
constexpr std::chrono::milliseconds kPathLostStuckDeadline{30'000};
/// The two fault reasons of a watch whose path stopped naming its directory.
/// Literals with static storage: DirWatch::fault_reason holds the pointer.
constexpr const char* kReasonPathLost = "file watch parent directory renamed or replaced";
constexpr const char* kReasonUnverifiable = "file watch parent directory unverifiable";

// The caller wait budget is the only one of the five that a Guardian control-path
// caller can be made to wait through under the per-type lock; it must sit inside
// Guardian's backend_op deadline. Mirrors spark_registry.cpp's identical check.
static_assert(spark_deadline_below_guardian_backend_op(kFileCallerWaitBudget),
              "kFileCallerWaitBudget must be strictly below Guardian's backend_op deadline");

// Locale-INDEPENDENT case fold for directory + filename matching (sec-M1).
// NTFS is case-insensitive via an upcase table; guard_file.cpp matches changed
// names with CompareStringOrdinal(...,TRUE). A per-wchar ::towlower is
// C-locale (ASCII-only), so a non-ASCII filename differing only in case between
// the spark's watched name and the FILE_NOTIFY_INFORMATION name would MISS — a
// silently dropped spark (fail-open detection, worse than a crash for a Stage-2
// enforce consumer). LCMapStringEx with the INVARIANT locale folds the full
// Unicode range deterministically, matching NTFS case-insensitive semantics.
std::wstring fold_ci(std::wstring_view s) {
    if (s.empty())
        return {};
    const int n = ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(),
                                  static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr, 0);
    if (n <= 0)
        return std::wstring(s); // fold unavailable → exact match (safe; only over-strict on case)
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(), static_cast<int>(s.size()),
                    out.data(), n, nullptr, nullptr, 0);
    return out;
}

std::wstring parent_of(const std::wstring& p) {
    // fs::path::parent_path() of a root (drive root, UNC share root) returns
    // itself — a fixed point, not empty (#1927 review finding, unchanged from
    // the pre-PR-B2 ancestor walk).
    return fs::path(p).parent_path().wstring();
}

[[nodiscard]] std::chrono::milliseconds doubled(std::chrono::milliseconds base, unsigned attempts,
                                                 std::chrono::milliseconds cap) {
    // base * 2^(attempts-1), saturating at cap (attempts >= 1).
    std::chrono::milliseconds d = base;
    for (unsigned i = 1; i < attempts && d < cap; ++i)
        d *= 2;
    return std::min(d, cap);
}

/// Pending-operation state of one real-directory watch — INDEPENDENT of its
/// health (a watch can be Faulted with a retry in flight, or healthy/sheltered
/// with nothing outstanding). Ancestor-map entries never use this field (see
/// this file's header comment: an ancestor slot is bootstrapped directly from
/// a dependent's own probe result and torn down on death — it never runs an
/// independent probe of its own).
enum class ProbeState : std::uint8_t {
    Idle,     ///< nothing outstanding
    Pending,  ///< a probe is reserved or in flight (call engaged once published)
    Deferred, ///< a probe will be relaunched at next_retry_at
};

enum class WatchMode : std::uint8_t { Target, Ancestor };

/// Identity of the directory a handle was opened on: volume serial number plus
/// the 128-bit file id (GetFileInformationByHandleEx FileIdInfo). `valid` is
/// false when the filesystem gave no usable id (the call failed, or the id is all
/// zero); a watch whose identity is not valid is never verified. Plain scalars,
/// so copying it can never throw.
struct DirIdentity {
    std::uint64_t volume{0};
    std::array<std::uint8_t, 16> file{};
    bool valid{false};
    [[nodiscard]] bool same_as(const DirIdentity& o) const noexcept {
        return valid && o.valid && volume == o.volume && file == o.file;
    }
};

/// Read the identity of the object `h` is open on. On failure `valid` is false
/// and `err` is the Win32 error; on success `err` is untouched.
[[nodiscard]] DirIdentity read_dir_identity(HANDLE h, DWORD& err) noexcept {
    DirIdentity id;
    FILE_ID_INFO info{};
    if (!::GetFileInformationByHandleEx(h, FileIdInfo, &info, sizeof(info))) {
        err = ::GetLastError();
        return id;
    }
    id.volume = info.VolumeSerialNumber;
    std::memcpy(id.file.data(), info.FileId.Identifier, id.file.size());
    id.valid = std::any_of(id.file.begin(), id.file.end(), [](std::uint8_t b) { return b != 0; });
    if (!id.valid)
        err = ERROR_NOT_SUPPORTED; // an all-zero id names nothing
    return id;
}

/// What one detached discovery probe produced. Every OS resource it opened is
/// owned here (RAII) so a discarded result closes itself on whichever thread
/// drops it — never under mu_ by construction of the call sites. The handle is
/// UNASSOCIATED (no CreateIoCompletionPort, no ReadDirectoryChangesW issued):
/// only the owner thread, inside commit_probe_locked()/attach_*_locked(),
/// associates it and issues the first read, using the stable DirWatch (or
/// fresh ancestor slot) address as the IOCP completion key. nothrow-move by
/// construction (launch() static_asserts it).
struct FileProbeResult {
    DirHandle handle;          ///< unassociated; engaged iff ok
    std::wstring resolved_dir; ///< the directory actually opened — the ORIGINAL (non-folded) casing
                               ///< of the target (Target mode) or the found candidate
                               ///< (Ancestor mode), matching what CreateFileW/GetFileAttributesW
                               ///< were called with
    WatchMode mode{WatchMode::Target};
    bool ok{false};
    DWORD err{0};
    const char* stage{""}; ///< which step failed, for the log / fault reason
    DirIdentity id;        ///< Target mode: identity of `handle`'s directory (valid=false when the
                           ///< filesystem gave none). A verification result: identity of whatever
                           ///< the path named when it was re-opened. An `ok` Target result whose
                           ///< identity is not valid carries the failed identity read in
                           ///< `err`/`stage` (diagnostic only: `ok` still decides the commit).
    // Parent-directory watch (#7877 F2). The probe opens the PARENT of the directory it is
    // about to open, BEFORE that directory, and returns the parent handle here, UNASSOCIATED
    // like `handle`: only the owner associates it and issues its read, at commit.
    DirHandle parent_handle; ///< engaged iff the parent was opened AND has a usable identity
    DirIdentity parent_id;   ///< identity of `parent_handle`'s directory
    fsn::UnarmedReason parent_reason{fsn::UnarmedReason::None}; ///< why parent_handle is empty
    DWORD parent_err{0};     ///< Win32 error behind parent_reason, when there is one
    bool parent_tried{false}; ///< a parent open was attempted for the directory in `handle`
};
static_assert(std::is_nothrow_move_constructible_v<FileProbeResult>);

/// Stage name a verification result carries when re-opening the path failed, so
/// the owner can tell "the path names nothing" (a lost watch) from "the identity
/// could not be read" (undecided).
constexpr std::string_view kVerifyOpenStage = "CreateFileW(verify)";

/// The detached discovery probe: try to open `dir` as a directory; on genuine
/// absence, walk up for the nearest existing, openable ancestor. Run on a
/// counted worker off every lock — nothing that can block, and no IOCP
/// association or read issue (those need the owner-stable DirWatch address),
/// happens on the control path.
struct FileProbeJob {
    std::wstring dir; ///< the base path to try (a real dir's fixed target — reserve_probe_locked()
                      ///< always starts from the ORIGINAL target, never the current shelter)
    std::shared_ptr<const std::function<void(std::wstring_view)>> hook; ///< test seam; may be null
    std::chrono::milliseconds traversal_budget{kFileProbeTraversalBudget};
    /// Identity re-check of an established watch (#5719 item 5): open `dir`, read
    /// the identity of what it names, close the handle HERE on the worker, and
    /// return. No ancestor walk, no probe_hook, no handle in the result.
    bool verify_only{false};
    /// Test seam for a verification (a null shared_ptr in production): returns 0
    /// to run the real check, or a Win32 error to fail the open step with. May park.
    std::shared_ptr<const std::function<DWORD(std::wstring_view)>> verify_hook;
    // Parent-directory watch (#7877 F2).
    bool want_parent{true}; ///< false: no parent is opened and the reason reads `disabled`
    /// Test seam for the parent open (null in production): 0 runs the real open, anything
    /// else fails it with that Win32 error. May park.
    std::shared_ptr<const std::function<DWORD(std::wstring_view)>> sentinel_open_hook;
    /// Test seam (null in production): runs after this probe's opens, before it returns.
    std::shared_ptr<const std::function<void(std::wstring_view)>> post_open_hook;
    /// A verification staged for sentinel debt, for a watch attached to a sentinel slot: also
    /// re-open the PARENT by path and return its identity (parent_id / parent_reason; the
    /// handle is closed here on the worker), so the owner can tell a slot that is no longer on
    /// the directory's parent. One more open per sentinel-driven check, and per periodic check
    /// that finds debt owed (a periodic check that covers owed debt re-opens the parent too).
    bool verify_parent{false};
    /// The standalone re-arm of a watched directory's sentinel: open the PARENT of `dir`, read
    /// its identity and return the handle. Nothing else: `dir` itself is not opened, no walk,
    /// no probe hook. The result is never `ok` (it carries no directory handle).
    bool parent_only{false};

    /// Whether `p` is on a remote filesystem: a UNC path, or a drive whose type is remote.
    /// A remote parent is not armed (named not covered). Runs on the detached worker:
    /// GetDriveTypeW can be slow on a mapped drive that has gone away.
    static bool is_remote_path(const fs::path& p) {
        const std::wstring root = p.root_path().wstring();
        const auto sep = [](wchar_t c) { return c == L'\\' || c == L'/'; };
        if (root.size() >= 4 && sep(root[0]) && sep(root[1]) && (root[2] == L'?' || root[2] == L'.') &&
            sep(root[3])) {
            // \\?\ or \\.\ : a device path. \\?\UNC\server\share is remote.
            if (root.size() >= 8 && (root[4] == L'U' || root[4] == L'u') &&
                (root[5] == L'N' || root[5] == L'n') && (root[6] == L'C' || root[6] == L'c') &&
                sep(root[7]))
                return true;
        } else if (root.size() >= 2 && sep(root[0]) && sep(root[1])) {
            return true; // \\server\share
        }
        return !root.empty() && ::GetDriveTypeW(root.c_str()) == DRIVE_REMOTE;
    }

    /// Open the parent of `child` and read its identity, into `r`. Never throws and never
    /// fails the probe: every outcome is a reason on the result. Called BEFORE `child` itself
    /// is opened, so the parent handle exists before the child's.
    void open_parent(const std::wstring& child, FileProbeResult& r) const noexcept {
        r.parent_handle.reset();
        r.parent_id = {};
        r.parent_err = 0;
        r.parent_tried = true;
        r.parent_reason = fsn::UnarmedReason::Error;
        try {
            if (!want_parent) {
                r.parent_reason = fsn::UnarmedReason::Disabled;
                return;
            }
            const fs::path cp(child);
            const std::wstring parent = cp.parent_path().wstring();
            if (parent.empty() || parent == child || cp.filename().empty()) {
                r.parent_reason = fsn::UnarmedReason::Root; // a volume root has no parent
                return;
            }
            if (is_remote_path(cp)) {
                r.parent_reason = fsn::UnarmedReason::Remote;
                return;
            }
            DWORD err = 0;
            if (sentinel_open_hook && *sentinel_open_hook)
                err = (*sentinel_open_hook)(parent);
            DirHandle h;
            if (err != 0 || !open_dir(parent, h, err)) {
                r.parent_err = err;
                r.parent_reason = err == ERROR_ACCESS_DENIED ? fsn::UnarmedReason::Denied
                                  : (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                                      ? fsn::UnarmedReason::NotFound
                                      : fsn::UnarmedReason::Error;
                return;
            }
            DWORD id_err = 0;
            r.parent_id = read_dir_identity(h.get(), id_err);
            if (!r.parent_id.valid) {
                r.parent_err = id_err;
                r.parent_reason = fsn::UnarmedReason::NoIdentity;
                return; // `h` closes here, on this worker
            }
            r.parent_handle = std::move(h);
            r.parent_reason = fsn::UnarmedReason::None;
        } catch (...) {
            r.parent_handle.reset();
            r.parent_reason = fsn::UnarmedReason::Error;
        }
    }
    /// Forget a parent open whose child was then NOT opened (the handle closes on the worker).
    static void drop_parent(FileProbeResult& r) noexcept {
        r.parent_handle.reset();
        r.parent_id = {};
        r.parent_err = 0;
        r.parent_tried = false;
        r.parent_reason = fsn::UnarmedReason::None;
    }

    static bool open_dir(const std::wstring& path, DirHandle& out, DWORD& err) {
        DirHandle h(::CreateFileW(
            path.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr));
        if (!h) {
            err = ::GetLastError();
            return false;
        }
        out = std::move(h);
        return true;
    }

    /// Existence classification for one candidate path:
    ///   1  - confirmed existing directory
    ///   0  - confirmed absent (FILE_NOT_FOUND / PATH_NOT_FOUND)
    ///  -1  - exists but is not a directory, or the attributes call failed for
    ///        any OTHER reason (access denied, a network error, ...) — an
    ///        access-or-backend condition, never treated as absence (Open
    ///        Decision #2: an inaccessible EXISTING target must not be
    ///        silently certified via ancestor shelter — the same rule
    ///        spark_registry.cpp already applies to RegOpenKeyExW's
    ///        non-NOT_FOUND errors).
    static int classify(const std::wstring& path, DWORD& err) {
        const DWORD attrs = ::GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            err = ::GetLastError();
            return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 0 : -1;
        }
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            err = ERROR_DIRECTORY;
            return -1;
        }
        return 1;
    }

    FileProbeResult verify() const {
        FileProbeResult r;
        r.mode = WatchMode::Target;
        DirHandle h;
        DWORD err = 0;
        if (verify_hook && *verify_hook)
            err = (*verify_hook)(dir);
        if (err != 0 || !open_dir(dir, h, err)) {
            r.err = err;
            r.stage = kVerifyOpenStage.data();
            return r;
        }
        r.id = read_dir_identity(h.get(), err);
        r.ok = r.id.valid;
        r.err = r.ok ? 0 : err;
        r.stage = r.ok ? "" : "FileIdInfo(verify)";
        if (verify_parent) {
            open_parent(dir, r);
            r.parent_handle.reset(); // identity and reason stay; the handle closes on this worker
        }
        return r; // `h` closes here, on this worker, before the result is published
    }

    FileProbeResult operator()() {
        if (verify_only)
            return verify();
        if (parent_only) {
            FileProbeResult r;
            r.mode = WatchMode::Target;
            r.stage = "parent-only";
            open_parent(dir, r);
            return r;
        }
        FileProbeResult r;
        if (hook && *hook)
            (*hook)(dir); // test seam: may park (a hung/unresponsive path) or throw

        DWORD err = 0;
        const int cls = classify(dir, err);
        if (cls == 1) {
            open_parent(dir, r); // the parent first: its handle exists before the directory's
            DirHandle h;
            if (open_dir(dir, h, err)) {
                DWORD id_err = 0;
                r.id = read_dir_identity(h.get(), id_err); // from the exact handle that is returned
                if (!r.id.valid) { // diagnostic only (the attach logs it); `ok` still commits
                    r.err = id_err;
                    r.stage = "FileIdInfo(target)";
                }
                r.handle = std::move(h);
                r.resolved_dir = dir;
                r.mode = WatchMode::Target;
                r.ok = true;
                if (post_open_hook && *post_open_hook)
                    (*post_open_hook)(dir); // test seam: may park a probe that has already looked
                return r;
            }
            drop_parent(r); // the directory was not opened: nothing for this parent to guard
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
                r.err = err;
                r.stage = "CreateFileW(target)";
                r.mode = WatchMode::Target;
                return r;
            }
            // else: deleted between the attributes check and the open (a
            // narrow TOCTOU) — fall through to the ancestor walk exactly like
            // a genuine absence.
        } else if (cls == -1) {
            r.err = err;
            r.stage = "GetFileAttributesW(target)";
            r.mode = WatchMode::Target;
            return r;
        }

        // Target absent (or just-deleted): walk up for the nearest existing,
        // openable ancestor. Fixed-point AND deadline guarded — checked
        // before EACH additional potentially-blocking operation (the
        // candidate's own attributes check, then again before its open), not
        // once per iteration after the fact (#1927 review: the pre-PR-B2 walk
        // only checked its elapsed budget after fs::is_directory, leaving the
        // final candidate's is_directory call AND the CreateFileW open that
        // follows it completely unguarded).
        const auto t0 = Clock::now();
        std::wstring anc = dir;
        for (;;) {
            const std::wstring parent = parent_of(anc);
            if (parent == anc) {
                r.err = err; // last classify() error seen, if any
                r.stage = "ancestor walk reached a fixed point with nothing openable";
                r.mode = WatchMode::Ancestor;
                return r;
            }
            anc = parent;
            if (Clock::now() - t0 > traversal_budget) {
                r.err = ERROR_TIMEOUT;
                r.stage = "ancestor walk exceeded its traversal budget";
                r.mode = WatchMode::Ancestor;
                return r;
            }
            const int acls = classify(anc, err);
            if (acls != 1)
                continue; // not found / not usable here — keep walking up
            if (Clock::now() - t0 > traversal_budget) {
                r.err = ERROR_TIMEOUT;
                r.stage = "ancestor walk exceeded its traversal budget (found, before open)";
                r.mode = WatchMode::Ancestor;
                return r;
            }
            // The shelter's PARENT first, like the Target branch (#7877 F2), unless the walk has
            // no budget left for one more open: then the shelter is reported unarmed (`budget`)
            // and a dependent's later re-confirmation tries again.
            if (Clock::now() - t0 > traversal_budget) {
                drop_parent(r);
                r.parent_tried = true;
                r.parent_reason = fsn::UnarmedReason::Budget;
            } else {
                open_parent(anc, r);
            }
            DirHandle h;
            if (open_dir(anc, h, err)) {
                // The shelter's identity, from the exact handle that is returned (#7877 F2):
                // what lets the owner tell a shelter that was REPLACED at the same path from
                // the one it already holds. Diagnostic-free: an unusable identity only means
                // the old path-string rule applies for this shelter.
                DWORD id_err = 0;
                r.id = read_dir_identity(h.get(), id_err);
                r.handle = std::move(h);
                r.resolved_dir = anc;
                r.mode = WatchMode::Ancestor;
                r.ok = true;
                if (post_open_hook && *post_open_hook)
                    (*post_open_hook)(dir); // test seam: may park a probe that has already looked
                return r;
            }
            // Found a real, existing directory but couldn't open it (a race /
            // permissions): a backend failure for THIS attempt, retried from
            // scratch (a fresh walk) on the next scheduled probe — never a
            // silent give-up (the pre-PR-B2 arm_ancestor() used to erase the
            // candidate slot and return false here with no further recovery).
            drop_parent(r); // the shelter was not opened: nothing for this parent to guard
            r.err = err;
            r.stage = "CreateFileW(ancestor)";
            r.mode = WatchMode::Ancestor;
            return r;
        }
    }
};
static_assert(std::is_nothrow_move_constructible_v<FileProbeJob>);

/// key_index_'s value: which (dirkey, fname) a spark key currently maps to,
/// plus the registration generation it was stamped with (#2012/#3840 review
/// finding 8 — see key_gen_'s own doc comment on WindowsFileMechanism).
struct KeyBinding {
    std::wstring dirkey;
    std::wstring fname;
    std::uint64_t gen{0};
    /// Establishment-signal identity for THIS key (rung 9c PR-6 item 1) — per
    /// key, not per directory, since several keys can share one DirWatch.
    /// Forward-only rebind everywhere it is written (never decreases); see
    /// watch_incarnation()'s two `key_index_[key] = {...}` sites for why the
    /// prior value must be read BEFORE that whole-struct aggregate assignment.
    SparkIncarnation incarnation{kNoSparkIncarnation};
    [[nodiscard]] bool same_target(const std::wstring& d, const std::wstring& f) const {
        return dirkey == d && fname == f;
    }
};

/// A never-reused watch identity. The test-control completion stash names a watch by this,
/// never by address: an address can be freed and reused, an id cannot.
inline std::uint64_t next_watch_id() noexcept {
    static std::atomic<std::uint64_t> counter{0};
    return counter.fetch_add(1, std::memory_order_relaxed) + 1;
}

/// ReadDirectoryChangesExW (Windows 10 1709 and later), resolved once at run time. With the
/// extended information class each record carries the 64-bit file id of the object it names,
/// which is what lets the parent watch match a record by IDENTITY as well as by name: a rename
/// made through a directory's 8.3 short name is reported under that alias only (measured), and
/// name matching alone would miss it. Without the function a slot reads plain records and
/// matches by name only. The last argument is READ_DIRECTORY_NOTIFY_INFORMATION_CLASS;
/// 2 = ReadDirectoryNotifyExtendedInformation (the same resolution guard_file.cpp does).
using ReadDirChangesExFn = BOOL(WINAPI*)(HANDLE, LPVOID, DWORD, BOOL, DWORD, LPDWORD, LPOVERLAPPED,
                                         LPOVERLAPPED_COMPLETION_ROUTINE, int);
constexpr int kNotifyExtendedClass = 2;

// The pure walker (spark_file_sentinel.hpp) reads the notify records at fixed offsets through
// memcpy and includes no Windows header. These are the places that tie those numbers to the
// layouts the system declares: a change in either layout stops the build here.
static_assert(fsn::kPlainNameLenOff == offsetof(FILE_NOTIFY_INFORMATION, FileNameLength),
              "plain notify record: name length offset");
static_assert(fsn::kPlainNameOff == offsetof(FILE_NOTIFY_INFORMATION, FileName),
              "plain notify record: name offset");
static_assert(fsn::kExFileIdOff == offsetof(FILE_NOTIFY_EXTENDED_INFORMATION, FileId),
              "extended notify record: file id offset");
static_assert(fsn::kExNameLenOff == offsetof(FILE_NOTIFY_EXTENDED_INFORMATION, FileNameLength),
              "extended notify record: name length offset");
static_assert(fsn::kExNameOff == offsetof(FILE_NOTIFY_EXTENDED_INFORMATION, FileName),
              "extended notify record: name offset");

/// One parent-directory watch (#7877 F2): a non-recursive, directory-name-only read on the
/// PARENT of one or more held directories (the members). One slot per distinct parent
/// directory, shared and refcounted through `members`. Deliberately NOT a DirWatch: its buffer
/// is small and heap-allocated, and its completion key is the tagged id (fsn::sentinel_key),
/// never its address, so a completion for a slot that no longer exists resolves to nothing.
/// Heap-owned and kept alive until its outstanding read drains: it lives in sentinels_, then
/// in sentinel_retiring_, and is destroyed only with io_pending false (the destructor counts
/// any violation). Every field is guarded by the mechanism's mu_.
///
/// Where the handle is closed: unlike a DirWatch's, it is NOT handed off-lock. It is closed
/// under mu_, by the owner of the moment: on a failed associate or issue (nothing was ever
/// queued, so the close cannot wait on I/O), when a completed-in-error or unreissuable read
/// kills the slot, and when the freed slot's destructor runs. `handle` is declared AFTER `ov`
/// and `buf` so that it is destroyed BEFORE the buffer and the OVERLAPPED the kernel would
/// write into. That order is a margin, not the protection: DirHandle closes through
/// cancel_and_close_ (guard_win_handle.hpp), whose CancelIo cancels only I/O issued by the
/// CALLING thread, and the thread that destroys a slot is not always the one that issued its
/// read. What actually keeps a read from landing in freed memory is the io_pending invariant (a
/// slot is destroyed only with no read outstanding: retired slots wait in sentinel_retiring_
/// for their cancelled read to drain), the id-keyed completion lookup (a stray completion
/// resolves to nothing), and the quarantine of a slot whose read never drains. A violation of
/// the invariant is detected by counter (g_sentinel_freed_with_read_outstanding), not
/// prevented here.
struct ParentSentinel {
    const std::uint64_t id{next_watch_id()}; ///< never reused; the completion key is derived from it
    OVERLAPPED ov{};
    std::unique_ptr<std::byte[]> buf;  ///< the kernel writes here until the read completes
    DWORD buf_bytes{0};
    std::wstring dir;                  ///< the parent directory, original casing
    std::wstring map_key;              ///< fold_ci(dir): the key in sentinels_
    DirIdentity dir_id;                ///< identity `handle` was opened on (always valid)
    bool io_pending{false};
    bool removing{false};              ///< retired; freed when its cancelled read drains
    bool extended{false};              ///< the read uses the extended record layout (file ids)
    fsn::SentinelMemberIndex<std::wstring> members;
    DirHandle handle;                  ///< IOCP-associated once armed; declared last: see above
    ~ParentSentinel() {
        if (io_pending)
            g_sentinel_freed_with_read_outstanding.fetch_add(1, std::memory_order_relaxed);
    }
};

/// The logical state of a DirWatch: everything except the read it holds (the handle, the
/// OVERLAPPED, the buffer, and the two flags about that read). Split out (#7875) so a watch
/// whose cancelled read never completes can hand ALL of it to a fresh DirWatch in one
/// move-assignment (escalate_stuck_read_locked): a field added here moves with the rest and
/// cannot be missed. A field about the read itself belongs on DirWatch, below.
struct DirWatchState {
    std::wstring dir;               ///< original-casing path this watch is FOR
    std::wstring map_key;           ///< the fold_ci'd key this entry is stored under (dirs_ or
                                    ///< ancestors_) — stored directly (mirrors spark_registry.cpp's
                                    ///< RegWatch::spark_key) so a completion callback holding only a
                                    ///< DirWatch* can re-find its own map entry without a linear scan

    // Fan-out (real dirs only).
    std::unordered_map<std::wstring, std::unordered_set<std::string>> keys; ///< fname → spark keys

    // Ancestor bookkeeping (real dirs only, when currently absent/sheltered).
    int refcount{0};             ///< ancestor entries only: # of dependents relying on this slot
    std::wstring ancestor_key;   ///< real dirs only: which ancestor currently shelters this dir
    /// Ancestor entries only: this slot's own read is known dead (handle
    /// already reset) but invalidate_ancestor_locked() — which reassigns
    /// every dependent and allocates to do it — could not run at the point
    /// this was discovered (unwind_pass_locked's noexcept recovery path;
    /// #2012/#3840 review finding 2). A pure scalar write, so it can always
    /// be stamped even when nothing may allocate; sweep_probes_locked()
    /// finishes the invalidation on the mechanism's next normal (allocating)
    /// pass. Never set on a real-dir (dirs_) entry.
    bool dead_pending_invalidate{false};

    // Health (real dirs only — ancestor entries never fault to any key
    // directly; a dependent's own health tracks whether IT is sheltered, not
    // whether the shelter itself is "healthy").
    bool health_desired_faulted{false};
    bool health_reported_faulted{false};
    const char* fault_reason{""};

    // Discovery-probe state (real dirs only — see this file's header comment
    // on why ancestor entries never run their own probe).
    ProbeState probe{ProbeState::Idle};
    std::uint64_t probe_gen{0}; ///< mechanism-global gen stamped at reservation
    std::optional<DetachedCall<FileProbeResult>> call; ///< engaged once a launch is PUBLISHED
    /// Obligation acceptance — grace runs from here and a retry never resets it.
    Clock::time_point accepted_at{};
    Clock::time_point next_retry_at{};
    unsigned backend_attempts{0};
    unsigned admission_attempts{0};
    bool grace_counted{false};

    // Resync / synthetic fire (real dirs only). Scoped per DIRECTORY, not per
    // key: an observation gap fans a synthetic fire out to every key
    // currently in `keys`, and a submit failure restores the WHOLE batch
    // (Dave's decision #4 — never per-key debt).
    bool needs_resync{false};
    std::uint64_t resync_epoch{0};
    unsigned resync_attempts{0};
    Clock::time_point resync_retry_at{};
    /// True from the moment stage_resync_emit_locked() stages a batch (which
    /// clears needs_resync as part of staging) until that batch's outcome is
    /// reconciled (Submitted, Failed, or restored-Unattempted) — the window
    /// during which `needs_resync == false` does NOT mean "nothing
    /// outstanding" (#2012/#3840 review round-3, CDEX-P1-3): a key that
    /// joins during this off-lock dispatch window is absent from the
    /// already-staged notices (staging snapshotted the OLD w.keys) and, if
    /// that batch simply succeeds, would otherwise never get its own
    /// obligation. watch()'s join path checks this alongside needs_resync.
    /// Benign known gap (Kimi, round-3 closure-pass scoped review): cleared
    /// on Submitted/Failed/Unattempted but not on Stale (the registration
    /// this batch was staged for no longer exists by dispatch time). If an
    /// entire epoch's batch goes Stale while the DIRECTORY survives, this
    /// stays true until the next batch stages — a later join just takes the
    /// conservative fresh-epoch branch above rather than the fast path, not
    /// a coverage loss (the re-watch that made the batch Stale already
    /// bumped its own epoch while this was in flight).
    bool resync_dispatch_in_flight{false};

    /// The outstanding probe was launched WHILE this dir was absent (a
    /// reresolve_absent_locked() reappearance attempt, triggered by an
    /// ancestor's own fire) — if it commits in Target mode, the target
    /// APPEARED, which needs a synthetic fire (mirrors
    /// spark_registry.cpp's rearm_from_ancestor). Survives a failed probe
    /// attempt; cleared only by a successful Target-mode commit.
    bool probe_is_reappearance{false};

    /// Sheltered by an ancestor and still owed one confirmation re-probe (the
    /// discover/attach race: an intermediate directory may have appeared
    /// between the walk and this shelter's own establishment) — cleared once
    /// that confirmation lands, whatever its outcome, so this never becomes a
    /// permanent poll loop.
    bool confirmation_due{false};

    /// Establishment-signal coverage (rung 9c PR-6 item 1), per DIRECTORY —
    /// real dirs only, like the health fields above; never set on an
    /// ancestors_ entry (a dependent's own coverage reflects whether IT is
    /// sheltered, None while sheltered, not whether the shelter itself is
    /// healthy). Written by every coverage-transition site via
    /// mark_coverage_locked() — three scalar writes, unconditional, never
    /// gated on the prior value. `coverage_report_due` is drained at the
    /// sweep visit, staging one PendingEstablished entry per key currently in
    /// `keys` (each carrying that key's own KeyBinding::incarnation).
    SparkCoverage coverage{SparkCoverage::None};
    Clock::time_point coverage_at{};
    bool coverage_report_due{false};

    // Directory-identity verification (#5719 item 5). Real directories in Target
    // mode only: an ancestor shelter entry is never verified this way (since #7877 F2
    // it is guarded by the watch on ITS parent, an identity compare at attach, and a
    // slow re-confirmation while that watch is unarmed). A watch
    // whose directory was renamed or replaced keeps a healthy-looking read
    // outstanding on a handle that follows the OLD directory; nothing completes
    // and nothing faults. The owner therefore re-opens the PATH periodically on
    // a detached worker and compares identities. SAMPLED, not continuous: see
    // kFilePathVerifyInterval. Plain scalars (attach_dir_locked's identity write,
    // the verification bookkeeping) except verify_call, whose reset cannot throw;
    // mark_path_lost_locked stamps its scalars first and stages the health edge
    // (check_health_edge_locked, which allocates and can throw) last.
    DirIdentity dir_id;                  ///< identity `handle` was opened on; valid=false => never verified
    std::optional<DetachedCall<FileProbeResult>> verify_call; ///< engaged once a verify launch is published
    std::uint64_t verify_gen{0};         ///< mechanism-global gen stamped at staging and at every commit
    Clock::time_point last_verify_at{};  ///< the RETRY clock: restamped at staging and at harvest, so a
                                         ///< failure to stage is never a hot retry loop; a launch that
                                         ///< never started (LaunchFailed) moves it back to retry after
                                         ///< the admission seed; also orders the admission queue (least
                                         ///< recently attempted first). NOT the age of the last decided verify
    Clock::time_point verified_at{};     ///< AGE: stamped at commit and at a harvested Same only (never
                                         ///< at Unverifiable or a restamp). Not the admission-queue key:
                                         ///< that is last_verify_at (#8187 item 13)
    Clock::time_point verify_wait_since{}; ///< first pass this watch was due and not launched; {} = idle
    /// That wait passed kVerifyStarvedIntervals (counted + warned once per episode). The flag is
    /// cleared only at a decided Same or at a commit: an episode that ends Unverifiable does not
    /// re-arm the warn or the count until the next Same or commit. The warn is per WATCH (a
    /// pinned lane or a post-resume queue can emit one per queued watch in a single pass) and
    /// the count is a debug counter, also surfaced on SparkMechanismStats::file_verify as
    /// verify_starved_total (#7658); no per-watch gauge.
    bool verify_starved{false};
    /// Path-loss damping (#5719 item 5). A loss is a FLAP when this watch was just
    /// re-established from a path-loss fault and no verify has decided Same since that commit.
    /// The run is lost_flaps = 0 at the first loss, 1 at the second: it counts REPEATS, and it
    /// is restarted (the next loss is a first loss, 30 s) by the routes listed in the banner.
    unsigned lost_flaps{0};              ///< repeat flaps (capped); seeds backend_attempts at the loss
    /// The last commit re-established a path-lost watch. Read at commit_probe_locked from the
    /// fault_reason stamped at detection: a re-establishment that failed first
    /// (fail_backend_locked overwrites fault_reason) or a retry that committed Ancestor shelter
    /// mode (health cleared there) leaves this false at the eventual commit, which restarts the
    /// damping run. Under-damps only.
    bool after_loss_commit{false};
    bool verified_since_commit{false};   ///< a verify decided Same since the last commit
    /// Verification found the path no longer names this watch's directory. The
    /// watch is already faulted (desired + reported) and its read has been
    /// cancelled; the handle and buffer stay owned here until that read's
    /// completion is consumed, which then hands the watch to the ordinary retry.
    /// The primary clear is process_completion_locked()'s drain; commit_probe_locked()
    /// also clears it (the failed-completion unwind route resets the handle without
    /// clearing it, so the later probe commit does).
    bool path_lost{false};
    Clock::time_point path_lost_since{}; ///< stamped by mark_path_lost_locked
    bool path_lost_stuck_warned{false};  ///< the stuck-drain observation was already made
    unsigned unverifiable_streak{0};     ///< consecutive harvested could-not-decide results

    // Parent-directory watch membership (#7877 F2). Scalars, plus one string assigned only at
    // attach. A member stays attached through a path loss or a failed read of its OWN
    // directory; it leaves at the sites listed at detach_sentinel_locked.
    std::uint64_t sentinel_id{0};        ///< the ParentSentinel this watch is a member of; 0 = none.
                                         ///< An id, never a pointer or a path: resolved at use
    std::wstring sentinel_leaf;          ///< the folded leaf it is attached under
    fsn::UnarmedReason sentinel_reason{fsn::UnarmedReason::None}; ///< why it has no sentinel
    Clock::time_point sentinel_retry_at{}; ///< next timed re-arm; epoch = none scheduled
    unsigned sentinel_attempts{0};       ///< failed arms in a row (seeds the doubling retry)
    bool sentinel_warned{false};         ///< the unarmed episode was already logged
    unsigned extended_strikes{0};        ///< consecutive retried resource-class refusals of the first
                                         ///< extended read (fsn::kSentinelExtendedTransientStrikes);
                                         ///< a Target only (a shelter is never retried). Zeroed on arm
                                         ///< and by attach_sentinel_locked's refuse(), except a retried
                                         ///< resource-class refusal, which restores prior+1 after it
    /// Reconciliation debt (see spark_file_sentinel.hpp): owed from a record naming this
    /// directory, an overflow, a dead sentinel read or an arm, until a DECIDED identity check
    /// covers it. Plain scalars on the watch, so it survives loss, drain, retry and commit.
    fsn::SentinelDebt debt;
    bool verify_is_sentinel{false};      ///< the outstanding check was staged for debt, not periodically
    bool verify_attached{false};         ///< this watch was a sentinel member when that check was staged
    std::uint64_t verify_slot_id{0};     ///< ... of this slot
    bool verify_parent_staged{false};    ///< that check also re-opened the PARENT, so its Same can
                                         ///< revalidate the slot: staged for debt, OR periodically
                                         ///< while debt was owed (SG-6: the periodic check that
                                         ///< covers owed, not yet due, debt owns that revalidation)
    Clock::time_point debt_wait_since{}; ///< first pass the debt was due and not launched; {} = none
    bool debt_starved{false};            ///< that wait passed three floors (counted and warned once)
    // Shelter side of the parent watch (#7877 F2). An ancestor shelter is a sentinel MEMBER
    // too (kind Shelter, of the watch on ITS parent): a shelter that is renamed away gets no
    // completion on its own read and nothing ever verifies it. A record naming it, an overflow
    // or a dead sentinel read sets `shelter_debt`; when due the sweep INVALIDATES the shelter,
    // which makes every dependent re-probe from its original path. Floor-bounded, because the
    // response tears a live read down and a rename loop would otherwise be a probe storm.
    bool shelter_gate_warned{false};       ///< ancestor entries: the retiring half-cap holding this
                                           ///< shelter's invalidation was logged (cleared when one is staged)
    bool shelter_debt{false};              ///< ancestor entries: an invalidation is owed
    Clock::time_point shelter_due_at{};    ///< ancestor entries: when it may run
    Clock::time_point shelter_floor_until{}; ///< ancestor entries: floor carried in from dependents
    unsigned shelter_fail_attempts{0};     ///< ancestor entries: caught invalidation failures in a row
    /// Ancestor entries: next slow re-confirmation, only while this shelter has NO sentinel
    /// (epoch = none). An unarmed shelter has no other rename protection at any interval.
    Clock::time_point shelter_reconfirm_at{};
    /// Real dirs: when this dependent's shelter was last invalidated by the sentinel. The floor
    /// anchor has to live HERE: the invalidation destroys the shelter slot itself.
    Clock::time_point shelter_inval_at{};
    /// The outstanding standalone re-arm job, engaged once its launch is published. Watched
    /// directories only: a shelter's sentinel is re-armed through a dependent's probe.
    std::optional<DetachedCall<FileProbeResult>> sentinel_call;
    std::uint64_t sentinel_gen{0};       ///< mechanism-global gen stamped when a re-arm is staged
    /// From a path loss until the next successful commit. While set, a record naming this
    /// directory pulls its retry forward (bounded by the sentinel floor). Its own scalar: the
    /// fault_reason pointer cannot serve, a failed re-establishment overwrites it.
    bool loss_episode{false};
    Clock::time_point committed_at{};    ///< the last successful commit (ends a flap run on age)
    bool stuck_refused_warned{false};    ///< #7875: this episode's refused escalation was counted
};
// escalate_stuck_read_locked moves the whole state between two live objects between its
// throwing steps and its pointer swap: that move must not throw.
static_assert(std::is_nothrow_move_assignable_v<DirWatchState>);

/// One watched directory: its overlapped read and its buffer, plus (through
/// DirWatchState) the set of spark keys interested in each (lower-cased)
/// filename inside it. Heap-owned and kept alive until its outstanding I/O drains —
/// the IOCP teardown contract. Every field is guarded by the mechanism's mu_
/// EXCEPT that a retired watch (removing=true, moved into retiring_ or stuck_reads_) is owned
/// by whichever code eventually reaps it (run(): drop_watch() under mu_ for a retiring_
/// watch, off-lock for a parked read once its completion is dequeued; or stop()'s reap loop) — touched only for its OS handles from that point on.
struct DirWatch : DirWatchState {
    const std::uint64_t id{next_watch_id()}; ///< stash identity only (see next_watch_id)
    DirHandle handle;               ///< CreateFileW(FILE_LIST_DIRECTORY, OVERLAPPED), IOCP-associated
    OVERLAPPED ov{};                ///< distinct per dir — the IOCP key back to this struct
    alignas(DWORD) std::byte buf[32 * 1024]; ///< FILE_NOTIFY_INFORMATION landing buffer
    bool io_pending{false};         ///< a ReadDirectoryChangesW is outstanding
    bool removing{false};           ///< unwatch/teardown drained this dir; free once the last I/O returns
    /// #7875: when this object stopped being live (moved to retiring_ or parked as a stuck
    /// read); a retired read still outstanding after the stuck deadline is parked.
    Clock::time_point retired_at{};
};

/// Everything one pass wants to do OUTSIDE mu_: launches, dispatch, and the
/// disposal of anything whose destructor closes an OS handle or abandons a
/// call. Destroyed only with mu_ released.
struct FilePassWork {
    struct ProbeLaunch {
        std::wstring dirkey;
        std::uint64_t gen{0};
        std::optional<FileProbeJob> job;
        DetachedLaunch status{DetachedLaunch::LaunchFailed};
        std::optional<DetachedCall<FileProbeResult>> call;
        /// An identity verification (launched on verify_lane_, `gen` is the
        /// watch's verify_gen), not a discovery probe. Placed after the first five
        /// members because every discovery staging site aggregate-initialises those
        /// five positionally; `rearm` and `sentinel` follow for the same reason.
        bool verify{false};
        /// A standalone sentinel re-arm (launched on rearm_lane_, `gen` is the watch's
        /// sentinel_gen). After `verify`, for the same positional-initialisation reason.
        bool rearm{false};
        /// An identity verification staged for sentinel debt rather than periodically (only
        /// meaningful with `verify`). Recorded at staging so reconcile counts the launch in its
        /// own class even when its watch was removed or restaged before reconcile (#7658).
        bool sentinel{false};
    };
    struct Notice {
        enum class Kind : std::uint8_t { Emit, Fault } kind{Kind::Emit};
        std::string key;
        bool faulted{false};
        const char* reason{""};
        std::uint64_t resync_epoch{0}; ///< Emit notices only, when is_resync
        std::wstring dirkey;           ///< the watch this notice was staged FOR, re-found by key at
                                       ///< dispatch time — never dereference `watch` without this
        DirWatch* watch{nullptr};      ///< identity check only, never dereferenced without a fresh
                                       ///< dirs_.find(dirkey) confirming it is still the SAME object
                                       ///< (UP-1: a Fault staged for W1 must not land on a re-created
                                       ///< W1' at the same key)
        bool is_resync{false};
        /// `key`'s key_index_ registration generation at STAGING time
        /// (#2012/#3840 review finding 8) — revalidated against key_index_'s
        /// CURRENT generation for `key` at dispatch (notice_still_current),
        /// same short mu_ acquisition as the existing identity check. Closes
        /// the gap directory-identity-alone cannot: unwatch(key); watch(key)
        /// racing the off-lock dispatch window, for a directory kept alive
        /// by a still-live sibling key, must not deliver a notice staged for
        /// the OLD registration to the REPLACEMENT one.
        std::uint64_t key_gen{0};
        /// Per-notice dispatch outcome (#2012/#3840 review finding 3):
        /// replaces three separately-allocated copied-key vectors
        /// (succeeded_resync/failed_resync/failed_ordinary_emit) with one
        /// allocation-free enum written IN PLACE on the already-reserved
        /// `work.notices` element itself — run_off_lock() never needs its
        /// own reserve() calls for outcome bookkeeping (there's nothing left
        /// to reserve), which is what closed the control-wake branch's
        /// missing-reserve half of this finding along with the
        /// allocating-outcome-tuple half. Deliberately the LAST member: this
        /// type is aggregate-initialized by positional brace-init at every
        /// staging call site (check_health_edge_locked/stage_fire_locked/
        /// stage_resync_emit_locked), none of which name `outcome` — putting
        /// it last lets every one of those keep working unchanged, filled by
        /// its own default member initializer. `Stale` (notice_still_
        /// current() returned false — the registration this notice was
        /// staged for no longer exists) is a DISTINCT terminal state from
        /// `Unattempted` (round-3 table opine): unwind_pass_locked must
        /// restore every still-Unattempted notice regardless of
        /// `dispatched` (a throw INSIDE run_off_lock, e.g. its own test
        /// hook, after `dispatched` is already true but before the dispatch
        /// loop reached a given notice, must not silently drop it) — Stale
        /// notices are correctly dropped either way, so they must not be
        /// reconciled as if lost.
        enum class Outcome : std::uint8_t { Unattempted, Submitted, Failed, Stale } outcome{
            Outcome::Unattempted};
    };
    /// A staged establishment-signal report (rung 9c PR-6 item 1) — one per
    /// spark KEY currently in the staging watch's `keys` map (not one per
    /// directory: several keys can share a DirWatch, and each carries its own
    /// KeyBinding::incarnation). `dirkey` is used only by unwind_pass_locked
    /// to re-find the watch and re-mark `coverage_report_due`; dispatch itself
    /// needs no staleness re-check (the staged incarnation IS the identity —
    /// SparkEngine::report_established drops a report whose incarnation no
    /// longer names the key's current watch), unlike Notice above.
    struct PendingEstablished {
        std::string key;
        SparkIncarnation incarnation{kNoSparkIncarnation};
        Clock::time_point at{};
        SparkCoverage coverage{SparkCoverage::None};
        std::wstring dirkey;
    };
    std::vector<ProbeLaunch> probe_launches;
    std::vector<Notice> notices; ///< in recorded order — per-key ordering matters
    std::vector<PendingEstablished> established; ///< staged coverage reports, dispatch-first order
    // discards (destroyed off-lock)
    std::vector<DirHandle> old_handles;
    std::vector<FileProbeResult> dead_results;
    std::vector<DetachedCall<FileProbeResult>> stale_calls;
    std::vector<std::unique_ptr<DirWatch>> dead_watches;

    /// Consumed-completion recovery (#2012/#3840 gap-1 fix): `consumed`, if
    /// non-null, is the DirWatch whose IOCP completion run() just dequeued
    /// for THIS pass — already gone from the queue and never redelivered,
    /// whatever process_completion_locked/sweep_probes_locked does or fails
    /// to do with it. Stamped by run() itself, under mu_, BEFORE entering the
    /// try block that may throw anywhere inside — three preallocated scalars
    /// (a raw, non-owning pointer + two bools), so unwind_pass_locked can
    /// always recover from them with no allocation, regardless of exactly
    /// where inside that try the throw landed (the "consumed completion" File
    /// has that Registry doesn't — see this file's header comment rule 6 and
    /// the PR-B2 plan's function-split item 8).
    DirWatch* consumed{nullptr};
    bool consumed_ok{false};
    bool consumed_is_anc{false};
};
/// stage_probe_locked() relies on this: with capacity pre-reserved by every
/// caller (the existing discipline every work.probe_launches.reserve() call
/// site already follows), its own push_back is non-throwing only if this
/// holds (#2012/#3840 review, round-3 table opine — "prove insertion
/// capacity and moves are non-throwing, or placement belongs before the
/// stamp").
static_assert(std::is_nothrow_move_constructible_v<FilePassWork::ProbeLaunch>);
// The parent-watch completion key (#7877 F2) is told apart from a DirWatch address by its low
// bit, so a DirWatch address must have that bit clear and a key must hold a shifted 63-bit id.
static_assert(alignof(DirWatch) > 1, "a DirWatch address must have its low bit clear");
static_assert(sizeof(ULONG_PTR) >= 8, "the tagged sentinel key needs a 64-bit completion key");

/// Windows file-change mechanism. Thread-safe: watch/unwatch (engine threads)
/// and the worker all take `mu_`. Discovery (CreateFileW / GetFileAttributesW,
/// and the ancestor walk) runs on a detached, F3-counted worker off every
/// lock (#2012/#3840 PR-B2); only IOCP association and the first
/// ReadDirectoryChangesW happen under mu_, on the owner thread, and neither
/// can block.
class WindowsFileMechanism final : public ISparkMechanism {
public:
    /// Bounds retiring_ growth under re-arm churn faster than the single
    /// worker thread can drain (#1979). ~256 * sizeof(DirWatch) (dominated by
    /// the 32 KiB notify buffer) is worst-case ~8.5 MiB pinned — generous
    /// against real churn, small against unbounded growth. UNCHANGED by
    /// PR-B2 — this gate is about I/O TEARDOWN backlog, orthogonal to the new
    /// discovery-probe machinery below.
    static constexpr std::size_t kRetiringCap = 256;
    /// #7875: cap on reads parked as stuck (stuck_reads_), apart from kRetiringCap so a dead
    /// share can never block new arms through it. At most one per directory key. ~32 *
    /// sizeof(DirWatch) is about 1 MiB pinned while they stay stuck.
    static constexpr std::size_t kStuckReadCap = 32;

    /// `path_verify` is the periodic identity-verification interval; zero is OFF (no
    /// verification is ever scheduled, see verify_scheduled), a negative value is the
    /// default. Stored before start() creates the worker, so the worker's first read
    /// sees it.
    WindowsFileMechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter,
                         std::chrono::milliseconds path_verify)
        : probe_lane_(f3_counter, kProbeLaneCap), verify_lane_(f3_counter, kVerifyLaneCap),
          rearm_lane_(std::move(f3_counter), fsn::kSentinelArmConcurrency) {
        path_verify_ms_.store(path_verify.count() < 0 ? kFilePathVerifyDefault.count()
                                                      : path_verify.count(),
                              std::memory_order_relaxed);
    }

    ~WindowsFileMechanism() override { stop(); }

    void start(SparkEmitFn emit, SparkFaultFn fault) override {
        std::lock_guard lk(mu_);
        // One-way seal (rung 9c PR-6 item 1): start() being CALLED is what seals
        // the establishment sink, whether or not this call does anything else —
        // set first, before the idempotent early-return, so a repeat start()
        // can never re-open the window (mirrors spark_service.cpp /
        // spark_registry.cpp). Never cleared by stop(): SparkEngine is
        // single-shot, so no production caller ever re-arms the sink after a
        // stop().
        sink_sealed_ = true;
        if (iocp_)
            return; // idempotent
        // Resolved HERE, once, before the worker exists: never under mu_ on a caller thread
        // at arm time. A kernel32 export, never unloaded; null on a system without it.
        read_ex_ = reinterpret_cast<ReadDirChangesExFn>(reinterpret_cast<void*>(
            ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "ReadDirectoryChangesExW")));
        emit_ = std::move(emit);
        fault_ = std::move(fault);
        iocp_.reset(::CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, kControlKey, 1));
        if (!iocp_) {
            spdlog::error("spark_file: CreateIoCompletionPort failed (err={}) — file sparks inert",
                          ::GetLastError());
            boot_inert_.store(true, std::memory_order_release);
            return;
        }
        // Clear BOTH flags on a successful bind (#4685): a restart after a runtime-degraded
        // episode must boot clean, and a start() success is definitionally not a boot-time
        // refusal either way.
        boot_inert_.store(false, std::memory_order_release);
        degraded_.store(false, std::memory_order_release);
        // #8985: after the idempotent `if (iocp_) return` above (a live worker's pulse is never
        // parked) and before the thread exists.
        pulse_.reset();
        stop_.store(false, std::memory_order_release);
        try {
            worker_ = std::thread([this] { run(); });
        } catch (...) {
            // No worker => no dispatch, no sweep, no completions ever drained:
            // refuse to run half-alive, and leave iocp_ reset so a RETRIED
            // start() is a real retry rather than the silent `if (iocp_)
            // return` no-op the pre-PR-B2 code would have hit here (mirrors
            // spark_registry.cpp start()'s identical fix).
            iocp_.reset();
            boot_inert_.store(true, std::memory_order_release);
            throw;
        }
    }

    std::expected<void, std::string> watch(const std::string& key,
                                           const SparkParams& params) override {
        // The engine never calls this overload in production (it always calls
        // watch_incarnation() below) — kept for direct/test callers that predate
        // the establishment signal. kNoSparkIncarnation is a valid, harmless
        // identity: nothing rejects it, it simply never matches a real engine
        // incarnation.
        return watch_incarnation(key, params, kNoSparkIncarnation);
    }

    std::expected<void, std::string> watch_incarnation(const std::string& key,
                                                        const SparkParams& params,
                                                        SparkIncarnation incarnation) override {
        const auto* fp = std::get_if<FileSparkParams>(&params);
        if (!fp)
            return std::unexpected("file mechanism: params are not FileSparkParams");
        fs::path target = fs::path(fp->path);
        fs::path parent = target.has_parent_path() ? target.parent_path() : fs::current_path();
        const std::wstring fname = fold_ci(target.filename().wstring());
        const std::wstring dirkey = fold_ci(parent.wstring());

        std::unique_lock lk(mu_);
        if (!iocp_)
            return std::unexpected("file mechanism not started");
        // #1979: refuse NEW work while too many cancelled watches are still
        // awaiting their drained IOCP completion. UNCHANGED by PR-B2 — this
        // is about I/O teardown backlog, orthogonal to the new probe lane
        // (whose own admission refusal defers+retries rather than rejecting
        // watch() outright — see reserve_probe_locked()'s callers below,
        // matching spark_registry.cpp's identical choice for its own lane).
        if (retiring_.size() >= retiring_cap()) {
            watch_rejected_.fetch_add(1, std::memory_order_relaxed);
            return std::unexpected(
                std::string("file mechanism: ") + std::to_string(retiring_.size()) +
                " watch(es) awaiting IOCP teardown (cap " + std::to_string(retiring_cap()) +
                ") — arm refused");
        }
        // #1981: a re-arm of THIS key against a DIFFERENT (dirkey, fname) —
        // implicitly clear the stale registration first, exactly as if the
        // caller had unwatch()'d it. UNCHANGED in intent from the pre-PR-B2
        // code; unwatch_locked() now takes a disposal sink.
        if (auto ki = key_index_.find(key);
            ki != key_index_.end() && !ki->second.same_target(dirkey, fname)) {
            FilePassWork discards;
            reserve_discard_capacity(discards);
            unwatch_locked(key, discards);
            // `discards` destructs here, with mu_ still held. This is SAFE
            // for File specifically (a discarded, not-yet-established
            // DetachedCall<FileProbeResult>/FileProbeResult never carries a
            // live, IOCP-associated I/O — see this file's header comment),
            // but kept off-lock anyway below is not possible here since this
            // whole re-arm must complete before `slot` is (re)created a few
            // lines down — accepted as a narrow, documented exception to the
            // "always dispose off-lock" discipline used everywhere else in
            // this file, matching the bounded, always-fast cost argued above.
        }
        auto& slot = dirs_[dirkey];
        if (slot && slot->removing)
            push_retiring(slot);
        const bool fresh = !slot;
        if (fresh) {
            // Transactional registration (#2012/#3840 review finding 4): if
            // ANYTHING below throws, erase the just-inserted `dirkey` entry
            // before propagating, so a LATER watch() call for the same
            // directory sees `fresh == true` again and gets a clean retry —
            // never a permanently-deaf slot a defensive unwatch() can't
            // reach (key_index_ was never populated for THIS key, since
            // nothing below has committed yet). watch_guarded()
            // (spark_engine.cpp) already converts an escaping throw from
            // watch() into a returned failure and defensively unwatch()es
            // this key, so rethrowing (rather than hand-building a
            // std::unexpected here — itself an allocation on this same
            // failure path) is safe and matches this mechanism's existing
            // contract.
            try {
                // Implementation trap (rung 9c PR-6 item 1): the aggregate
                // assignment below is a WHOLE-STRUCT
                // overwrite. Read the prior incarnation (if any) BEFORE it, or
                // this registration would silently reset a key that somehow
                // already had one back to kNoSparkIncarnation.
                SparkIncarnation prior_inc = kNoSparkIncarnation;
                if (auto pi = key_index_.find(key); pi != key_index_.end())
                    prior_inc = pi->second.incarnation;
                if (watch_register_fail_hook_)
                    watch_register_fail_hook_(dirkey); // test seam: may throw to model an
                                                        // allocation failing anywhere below
                slot = std::make_unique<DirWatch>();
                slot->dir = parent.wstring();
                slot->map_key = dirkey;
                slot->keys[fname].insert(key);
                key_index_[key] = {dirkey, fname, ++key_gen_}; // #2012/#3840 review finding 8:
                                                               // gen bumped on every registration
                                                               // - see key_gen_'s doc comment
                key_index_[key].incarnation = std::max(prior_inc, incarnation); // forward-only rebind
            } catch (...) {
                dirs_.erase(dirkey); // nothing was ever armed/probed — safe to discard whole
                throw;
            }
        } else {
            try {
                // See the `fresh` branch's identical comment above.
                SparkIncarnation prior_inc = kNoSparkIncarnation;
                if (auto pi = key_index_.find(key); pi != key_index_.end())
                    prior_inc = pi->second.incarnation;
                slot->keys[fname].insert(key);
                key_index_[key] = {dirkey, fname, ++key_gen_};
                key_index_[key].incarnation = std::max(prior_inc, incarnation); // forward-only rebind
            } catch (...) {
                // Existing, already-armed dir: roll back a partial key-
                // membership add so a later watch()/unwatch() for this key
                // is never split between w.keys and key_index_ (a narrower
                // leak than the fresh-dir case above, since the underlying
                // directory watch is already healthy regardless of this one
                // key — closed here for the same "never ride along on a
                // broken half-state" reason).
                auto fi = slot->keys.find(fname);
                if (fi != slot->keys.end()) {
                    fi->second.erase(key);
                    if (fi->second.empty())
                        slot->keys.erase(fi);
                }
                key_index_.erase(key);
                throw;
            }
        }

        // #7658: a registration has now COMMITTED, so stats().file_verify engages. Set under mu_,
        // after either branch above has finished (a throw in either branch rolls back and
        // rethrows before this line). Covers a fresh registration, a key joining an existing
        // directory, the #1981 re-arm path and a watch whose establishment is deferred. NOT
        // reached by a wrong-parameter call, a not-started mechanism or the retiring_ cap
        // refusal (all return earlier). A throw LATER in this same call still leaves it set. It
        // is never reset: not by the last unwatch(), not by stop().
        file_engaged_.store(true, std::memory_order_relaxed);

        if (!fresh) {
            // #2012/#3840 review finding 9: a key joining an EXISTING watch
            // that is CURRENTLY faulted, with that fault already reported to
            // every OTHER member (desired == reported == true), is otherwise
            // invisible to every future health-edge check — those are all
            // "did anything CHANGE" guards, not "does every CURRENT member
            // already know" guards, so the new key would be reported healthy
            // for the entire remaining fault duration. Force a fresh
            // mismatch so the (now-unconditional, finding 5) health-edge
            // check re-fans-out to every CURRENT member, including the one
            // that just joined.
            //
            // Deliberately NOT bumping needs_resync for the ordinary
            // (healthy, settled, nothing in flight) case: a resync fire
            // covers an EXISTING member's own observation gap, and a
            // brand-new (or rejoining) key never had a gap to begin with —
            // its coverage starts now, live, under this same mu_ hold. An
            // unconditional bump on every ordinary join was tried and
            // reverted (round-3 DGRHP): it fired a spurious synthetic
            // resync to every sibling key on every join, breaking existing
            // behavior for the common case. An ALREADY-outstanding resync
            // (needs_resync already true — not yet staged) still correctly
            // covers the new member once it stages, since staging always
            // snapshots the CURRENT w.keys. A batch already STAGED and
            // currently off-lock mid-dispatch (resync_dispatch_in_flight)
            // is DIFFERENT — its notices were built from the OLD w.keys
            // before this join, so a join landing in that exact window
            // needs its own fresh epoch (#2012/#3840 review round-3,
            // CDEX-P1-3) — an earlier version of this comment claimed
            // that window was already covered; it was not.
            bool needs_prompt_sweep = false;
            if (slot->health_desired_faulted && slot->health_reported_faulted) {
                slot->health_reported_faulted = false;
                needs_prompt_sweep = true;
            }
            if (slot->resync_dispatch_in_flight) {
                // NOT an invariant that needs_resync is false here (Astra,
                // round-3 opine): a second join landing in the same
                // in-flight window can find it already true (e.g. a prior
                // join already bumped it, or an unrelated outstanding
                // resync predates the flight). Either way this branch's
                // job is the same — unconditionally force a fresh epoch so
                // the just-joined key is covered by the NEXT batch, not the
                // one already off-lock with stale w.keys.
                slot->needs_resync = true;
                slot->resync_epoch = ++resync_epoch_;
                needs_prompt_sweep = true;
            }
            if (needs_prompt_sweep)
                nudge_locked();
            // Establishment-signal join / adoption / coalesce report (rung 9c
            // PR-6 item 1): the engine
            // skips unwatch() on a renewed SAME key (SparkEngine::disarm() /
            // unregister_consumer()), and a genuinely NEW key joining an
            // already-established directory (coalesce) also needs its own
            // report — its own KeyBinding::incarnation was just stamped
            // above. Mark the directory's CURRENT coverage (whatever it is)
            // due, re-stamped `now()` so a first-wins established_at can
            // never predate the joining/adopting incarnation's own armed_at.
            // The sweep stages ONE entry per key currently in `keys`
            // (stage_established_locked), so every sibling key gets a
            // redundant identical report too — the engine assigns coverage
            // unconditionally and latches established_at first-wins, so a
            // repeat is harmless. The whole directory's coverage_at is
            // re-stamped, so a sibling not yet latched takes the later time.
            slot->coverage_at = Clock::now();
            slot->coverage_report_due = true;
            nudge_locked(); // unconditional: needs_prompt_sweep above is conditional on
                            // unrelated health/resync state and must not gate this report
            return {}; // rides along with whatever obligation this dir already has
        }

        // Brand-new DirWatch: reserve + launch its FIRST discovery probe,
        // with a bounded caller wait (the whole reason this PR exists).
        auto job = reserve_probe_locked(*slot);
        if (!job)
            return {}; // cannot happen for a fresh watch (starts Idle); defensive

        DirWatch* w = slot.get();
        const std::uint64_t gen = w->probe_gen;

        // Launch off-lock and wait AT MOST the caller budget — the ENTIRE
        // reason this PR exists (#2012/#3840): mu_ (and, at the engine layer,
        // SparkEngine::mech_ops_mu_by_type_[File]) must be RELEASED for this
        // whole section, or every other same-type arm/disarm queues behind
        // this call for up to kFileCallerWaitBudget regardless of how the
        // probe itself is bounded. The deadline is computed BEFORE unlocking
        // so lock-release/launch overhead cannot silently extend the wait.
        const auto deadline = Clock::now() + caller_wait_budget();
        lk.unlock();
        auto lr = probe_lane_.launch(std::move(*job));
        std::optional<DetachedCall<FileProbeResult>> call;
        std::optional<DetachedResult<FileProbeResult>> taken;
        if (lr.status == DetachedLaunch::Launched) {
            probe_launched_.fetch_add(1, std::memory_order_relaxed);
            call = std::move(lr.call);
            taken = call->wait_take(deadline); // the ONE bounded wait — control-path caller only
        }
        lk.lock();

        FilePassWork discards;
        reserve_discard_capacity(discards);
        {
            auto it = dirs_.find(dirkey);
            const bool live = it != dirs_.end() && it->second.get() == w && w->probe_gen == gen &&
                              !w->removing;
            if (!live) {
                if (call)
                    discards.stale_calls.push_back(std::move(*call));
                if (taken && taken->has_value())
                    discards.dead_results.push_back(std::move(**taken));
                probe_discarded_.fetch_add(1, std::memory_order_relaxed);
                // The DirWatch was already retired from under us (a
                // concurrent unwatch()/#1981 re-arm/stop() raced this call) —
                // its own teardown path already handled disposal.
            } else if (lr.status != DetachedLaunch::Launched) {
                // Admission refused for this watch's very first probe: the
                // obligation is kept and retried on the admission schedule,
                // but coverage never even started — cover the gap with a
                // resync fire once it eventually establishes (#2012/#3840
                // gap-2 trigger: admission refusal; mirrors
                // spark_registry.cpp watch()'s identical site).
                defer_admission_locked(*w, lr.status);
                w->needs_resync = true;
                w->resync_epoch = ++resync_epoch_;
            } else if (taken) {
                // Decision #3 (Dave, PR-B2 plan): a definite establishment
                // failure resolved this fast — including "no discoverable
                // ancestor anywhere" (#1927's nonexistent-drive-root case,
                // where the walk reaches its fixed point in microseconds) —
                // is accepted into observable retry state, never rejected;
                // this is File's OWN historical behavior, deliberately NOT
                // Registry's immediate-rejection policy (spark_registry.cpp's
                // watch() erases + returns unexpected here — do not copy
                // that shape onto File). report_health=false: see this
                // file's header comment, OWNERSHIP/DISPATCH PROTOCOL rule 6.
                resolve_probe_locked(*w, std::move(*taken), discards, /*report_health=*/false);
                if (w->probe == ProbeState::Deferred) {
                    // The fast resolution was a failure, not a success: this
                    // obligation was accepted but has never observed
                    // anything yet — cover the eventual establishment with a
                    // resync fire (#2012/#3840 gap-2 trigger). Registry has
                    // no analogous site: it rejects on this path instead of
                    // accepting into retry (see Decision #3 above).
                    w->needs_resync = true;
                    w->resync_epoch = ++resync_epoch_;
                }
            } else {
                // Still outstanding past the caller budget: publish to
                // run()'s own sweep, success-with-pending. From here the
                // watch is armed-from-the-caller's-view but not yet
                // watching — a change in this window is caught by the
                // synthetic fire the sweep emits on commit (#2012/#3840
                // gap-2 trigger: published-pending establishment; mirrors
                // spark_registry.cpp watch()'s identical site).
                //
                // Establishment signal: this obligation is accepted but not yet watching, so it has
                // NO coverage yet — report None explicitly, exactly as
                // spark_registry.cpp's identical branch does. The engine's
                // armed-entry cache already defaults to None, so the pull
                // query alone cannot tell this mark from its absence; a
                // direct mechanism-level sink observer can. Under mu_, so the
                // mark lands in the same lock hold that publishes w->call: the
                // first sweep visit that sees the pending call also sees the
                // due marker. The shared nudge_locked() below (this branch is
                // `live`) wakes the sweeper — no second nudge here.
                mark_coverage_locked(*w, SparkCoverage::None);
                w->call = std::move(call);
                w->needs_resync = true;
                w->resync_epoch = ++resync_epoch_;
            }
            if (live)
                nudge_locked(); // this mechanism's only timer is run()'s own
                                // GetQueuedCompletionStatus wait — whatever this
                                // call just staged (Deferred retry, admission
                                // backoff, still-outstanding grace, or an
                                // Ancestor-mode confirmation_due) needs a prompt
                                // sweep pass, not a wait for an unrelated dir's
                                // completion to happen to wake the loop.
        }
        return {};
    }

    bool set_established_sink(SparkEstablishedFn sink) override {
        std::lock_guard lk(mu_);
        if (sink_sealed_)
            return false;
        established_ = std::move(sink);
        return true;
    }

    void unwatch(const std::string& key) override {
        std::lock_guard lk(mu_);
        // Deliberately NOT reported: the engine has
        // already erased armed_[key] before calling unwatch() (or skipped the
        // call entirely on adoption — watch_incarnation()'s join branch
        // above), so a report from here would be dropped by
        // SparkEngine::report_established's identity check by construction.
        // unwatch() also must not call established_() synchronously
        // (spark_mechanism.hpp's mechanism contract, the same reentrancy
        // prohibition as emit()/fault()). A remaining sibling key's own
        // coverage is unchanged — the directory's watch itself is untouched
        // unless `keys` becomes empty, in which case there is no DirWatch
        // left to report against.
        FilePassWork discards;
        reserve_discard_capacity(discards);
        unwatch_locked(key, discards);
        // `discards` destructs here, mu_ still held — see watch()'s #1981
        // path for why this is an accepted, bounded exception for File.
    }

    void stop() override {
        {
            std::lock_guard lk(mu_);
            if (!iocp_)
                return;
        }
        stop_.store(true, std::memory_order_release);
        ::PostQueuedCompletionStatus(iocp_.get(), 0, kControlKey, nullptr);
        if (worker_.joinable())
            worker_.join();

        std::lock_guard lk(mu_);
        // Abandon every independent (not-yet-reconciled) discovery probe:
        // never let a late result commit into a DirWatch after stop().
        for (auto& [dirkey, slot] : dirs_) {
            if (slot && slot->call) {
                if (!slot->call->done())
                    quarantined_.fetch_add(1, std::memory_order_relaxed); // sg-6 parity
                slot->call.reset(); // destructs here, under mu_ — see note below
                probe_discarded_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        // A verification worker holds no OS handle past its own return (it closes
        // its temporary handle itself) and its result is scalars only, so
        // abandoning its call here is non-blocking; not counted as quarantined.
        for (auto& [dirkey, slot] : dirs_)
            if (slot)
                slot->verify_call.reset();
        // A re-arm job may be parked in its parent open. Abandoning its call is the same narrow
        // shutdown exception: the result owns at most an UNASSOCIATED handle, which the worker
        // closes when it finishes. Counted like an abandoned probe.
        for (auto& [dirkey, slot] : dirs_)
            if (slot && slot->sentinel_call) {
                if (!slot->sentinel_call->done())
                    quarantined_.fetch_add(1, std::memory_order_relaxed);
                slot->sentinel_call.reset();
            }
        // NOTE: destroying an abandoned DetachedCall<FileProbeResult> under
        // mu_ here (rather than staging it off-lock like every other path in
        // this file) is a deliberate, narrow exception at shutdown only: a
        // FileProbeResult never carries a live, IOCP-associated I/O (this
        // file's header comment), so its disposal is always fast/non-blocking
        // regardless of lock context, and stop() is not a hot/contended path.

        // F2: the worker is joined, but a ReadDirectoryChangesW may still be
        // outstanding — the kernel writes into buf/ov until it completes, so a
        // bare CloseHandle+free races that write (UAF). Cancel every
        // outstanding read across ALL three containers (dirs_, ancestors_,
        // retiring_) and then REAP the cancelled completions from the IOCP
        // before freeing. UNCHANGED from the pre-PR-B2 shutdown drain.
        std::size_t pending = 0;
        auto cancel = [&](const std::unique_ptr<DirWatch>& w) -> bool {
            if (!w)
                return false;
            if (w->handle && w->io_pending) {
                bool block = false; // #7875 test seam: model a cancel the OS never completes
                if (cancel_block_in_stop_ && cancel_block_hook_) {
                    try {
                        block = cancel_block_hook_(w->dir);
                    } catch (...) {
                    }
                }
                if (!block)
                    ::CancelIoEx(w->handle.get(), &w->ov);
                ++pending; // counted even when blocked: an uncounted read could end the reap early
                return true;
            }
            return false;
        };
        for (auto& [k, w] : dirs_)
            cancel(w);
        for (auto& [k, w] : ancestors_)
            cancel(w);
        for (auto& w : retiring_)
            cancel(w);
        // #7875: parked stuck reads are outstanding too and MUST be counted. The reap below
        // decrements `pending` for any non-control completion without identifying it, so an
        // uncounted stuck read that drains here would end the loop one completion early, and
        // the clears after it would free a watch whose read is still outstanding.
        for (auto& w : stuck_reads_) {
            if (cancel(w))
                stuck_read_reaped_in_stop_.fetch_add(1, std::memory_order_relaxed);
        }
        // The parent watches (#7877 F2) drain in the SAME loop: cancel every outstanding read
        // in both sentinel containers, count it, and let the reap below clear each slot's
        // io_pending by id. A slot is then destroyed only with no read outstanding.
        auto cancel_sentinel = [&](const std::unique_ptr<ParentSentinel>& s) {
            if (s && s->handle && s->io_pending) {
                ::CancelIoEx(s->handle.get(), &s->ov);
                ++pending;
            }
        };
        for (auto& [k, s] : sentinels_)
            cancel_sentinel(s);
        for (auto& s : sentinel_retiring_)
            cancel_sentinel(s);
        bool lost_completion = false;
        while (pending > 0) {
            DWORD bytes = 0;
            ULONG_PTR ckey = 0;
            LPOVERLAPPED ov = nullptr;
            const BOOL ok = ::GetQueuedCompletionStatus(iocp_.get(), &bytes, &ckey, &ov, 2000);
            if (!ok && ov == nullptr) {
                lost_completion = true;
                break;
            }
            if (ckey == kControlKey)
                continue;
            if (fsn::is_sentinel_key(static_cast<std::uint64_t>(ckey))) {
                // Resolved by id, never by a cast: an unknown id is simply not ours to clear.
                if (ParentSentinel* s = sentinel_by_id_.resolve_key(static_cast<std::uint64_t>(ckey)))
                    s->io_pending = false;
            }
            --pending;
        }
        if (lost_completion) {
            static std::vector<std::unique_ptr<DirWatch>> s_quarantine;
            std::size_t leaked = 0;
            for (auto it = dirs_.begin(); it != dirs_.end();) {
                if (it->second && it->second->io_pending) {
                    s_quarantine.push_back(std::move(it->second));
                    it = dirs_.erase(it);
                    ++leaked;
                } else {
                    ++it;
                }
            }
            for (auto it = ancestors_.begin(); it != ancestors_.end();) {
                if (it->second && it->second->io_pending) {
                    s_quarantine.push_back(std::move(it->second));
                    it = ancestors_.erase(it);
                    ++leaked;
                } else {
                    ++it;
                }
            }
            for (auto& w : retiring_)
                if (w && w->io_pending) {
                    s_quarantine.push_back(std::move(w));
                    ++leaked;
                }
            for (auto& w : stuck_reads_) // #7875: same rule
                if (w && w->io_pending) {
                    s_quarantine.push_back(std::move(w));
                    ++leaked;
                    stuck_read_quarantined_.fetch_add(1, std::memory_order_relaxed);
                }
            // Sentinel slots whose completion never came: same rule, process lifetime.
            static std::vector<std::unique_ptr<ParentSentinel>> s_sentinel_quarantine;
            for (auto& [k, s] : sentinels_)
                if (s && s->io_pending) {
                    s_sentinel_quarantine.push_back(std::move(s));
                    ++leaked;
                }
            for (auto& s : sentinel_retiring_)
                if (s && s->io_pending) {
                    s_sentinel_quarantine.push_back(std::move(s));
                    ++leaked;
                }
            spdlog::error("spark_file: shutdown drain lost a completion — quarantined {} "
                          "outstanding watch(es) to process lifetime to avoid a UAF",
                          leaked);
            quarantined_.fetch_add(leaked, std::memory_order_relaxed);
        }
        suppressed_.clear(); // test-seam stash: ids only, nothing was ever posted to the IOCP
        replay_.clear();
        dirs_.clear();
        ancestors_.clear();
        retiring_gauge_.fetch_sub(retiring_.size(), std::memory_order_relaxed);
        retiring_.clear();
        stuck_reads_gauge_.fetch_sub(stuck_reads_.size(), std::memory_order_relaxed);
        stuck_reads_.clear();
        sentinel_by_id_ = {};
        sentinels_.clear();
        sentinel_retiring_.clear();
        sentinel_retiring_cap_latched_ = false;
        key_index_.clear();
        iocp_.reset();
        pulse_.reset(); // #8985: after the join above, never before it
        emit_ = nullptr;
        fault_ = nullptr;
        established_ = nullptr; // after the worker is joined, like emit_/fault_ above
    }

    /// Takes no lock: callable from any thread without coordinating with mu_. Three cause
    /// reads plus the deadline load, each taken exactly ONCE into a local (#4685 / governance
    /// Gate-8 risk-7, #8985): the two flag atomics and the stall pulse (pulse_, one acquire
    /// load of its word plus a monotonic clock read: owner ruling 65 amended "atomics-only"
    /// to "atomics plus a monotonic clock read"), and `stall_deadline_ns_` as a fourth, relaxed
    /// load. `.inert`, `.boot_inert` and `.stalled` are all derived from those SAME three
    /// cause locals, so the `boot_inert => inert` and `stalled => inert` implications hold
    /// within this one returned snapshot without a lock or a cross-field runtime assert across
    /// independently-sampled atomics. A runtime cause (`degraded_`, a stalled pass) NEVER sets
    /// `.boot_inert`: Guardian arms against `!boot_inert`, so a stalled worker is still treated
    /// as armable (a rule is not reclassified Unsupported) and its `inert` clears when the pass
    /// ends. If mu_ is held across the stalled interval (the lock-wedge case), either by the
    /// worker's own pass or by a caller thread the worker is waiting on, watch() waits for it
    /// rather than failing: neither refused nor completed until it is released. `worker_dead`
    /// and `backend_down` stay false: this worker only leaves run() under stop_.
    /// `inert == false` means only: bound at start, no failed-pass episode, and no pass seen
    /// past the stall deadline. It is not proof the worker is serving. A worker deaf in its
    /// idle wait (owner ruling 67) and a worker whose passes keep completing but starve an
    /// obligation (the pulse measures an interval, not progress: repeated passes just under
    /// the deadline, or a storm of short passes) both read not inert.
    [[nodiscard]] SparkMechanismStats stats() const override {
        const bool boot = boot_inert_.load(std::memory_order_acquire);
        const bool degraded = degraded_.load(std::memory_order_acquire);
        const bool stalled = pulse_.stalled(
            std::chrono::nanoseconds{stall_deadline_ns_.load(std::memory_order_relaxed)});
        // #7658: engaged once a watch registration has committed (file_engaged_); nullopt means
        // "not measured", never zero. Seven more relaxed loads, not one coherent snapshot.
        // Lock-free like every other line here: no mu_, no allocation, no OS call, no
        // debug_counters() (which takes mu_). SparkEngine::stats_by_type() holds the engine's
        // mu_ across this call, so a lock here would close an ABBA cycle.
        std::optional<SparkFileVerifyStats> fv;
        if (file_engaged_.load(std::memory_order_relaxed)) {
            fv = SparkFileVerifyStats{
                .verify_launched_total = verify_launched_.load(std::memory_order_relaxed),
                .verify_unverifiable_total = verify_unverifiable_.load(std::memory_order_relaxed),
                .verify_refused_total = verify_refused_.load(std::memory_order_relaxed),
                .verify_launch_failed_total = verify_launch_failed_.load(std::memory_order_relaxed),
                .path_lost_stuck_total = path_lost_stuck_.load(std::memory_order_relaxed),
                .verify_starved_total = verify_starved_.load(std::memory_order_relaxed),
            };
        }
        return {
            .retiring = retiring_gauge_.load(std::memory_order_relaxed),
            .retiring_cap = kRetiringCap,
            .watch_rejected_total = watch_rejected_.load(std::memory_order_relaxed),
            .quarantined_total = quarantined_.load(std::memory_order_relaxed),
            .slow_op_total = slow_op_.load(std::memory_order_relaxed),
            .inert = boot || degraded || stalled,
            .boot_inert = boot,
            .stalled = stalled,
            .file_verify = fv,
        };
    }

    // ── test seams ────────────────────────────────────────────────────────
    void apply_test_controls(FileMechanismTestControls c) {
        std::lock_guard lk(mu_);
        if (c.probe_hook)
            probe_hook_ = std::make_shared<const std::function<void(std::wstring_view)>>(
                std::move(c.probe_hook));
        else
            probe_hook_.reset();
        if (c.emit_bookkeeping_hook)
            test_emit_bookkeeping_hook_ =
                std::make_shared<const std::function<void()>>(std::move(c.emit_bookkeeping_hook));
        else
            test_emit_bookkeeping_hook_.reset();
        if (c.verify_launch_hook)
            test_verify_launch_hook_ =
                std::make_shared<const std::function<void()>>(std::move(c.verify_launch_hook));
        else if (test_verify_launch_hook_) // a null-to-null reset would race run_off_lock's read
            test_verify_launch_hook_.reset();
        // Assigned on every control call (sticky until a later call clears it): the lane then
        // answers every verification launch LaunchFailed (#7658).
        verify_lane_.set_fail_launch_for_test(c.verify_lane_fail_launch);
        // Both of the following are read only under mu_ (route_noop_rearm /
        // process_completion_locked run exclusively on run()'s owner thread,
        // which always holds mu_) and only ever written here, also under
        // mu_ - unlike probe_hook_/test_emit_bookkeeping_hook_ above, which
        // must be readable from a DETACHED worker thread with no lock of its
        // own, a plain std::function member (no shared_ptr indirection) is
        // sufficient and simpler.
        ancestor_rearm_fail_hook_ = std::move(c.ancestor_rearm_fail_hook);
        notify_fail_hook_ = std::move(c.notify_fail_hook);
        ancestor_invalidate_fail_hook_ = std::move(c.ancestor_invalidate_fail_hook);
        real_rearm_fail_hook_ = std::move(c.real_rearm_fail_hook);
        completion_hook_ = std::move(c.completion_hook);
        reserve_probe_fail_hook_ = std::move(c.reserve_probe_fail_hook);
        resolve_log_fail_hook_ = std::move(c.resolve_log_fail_hook);
        ancestor_insert_fail_hook_ = std::move(c.ancestor_insert_fail_hook);
        watch_register_fail_hook_ = std::move(c.watch_register_fail_hook);
        attach_fail_hook_ = std::move(c.attach_fail_hook);
        commit_attach_fail_hook_ = std::move(c.commit_attach_fail_hook);
        pass_fail_hook_ = std::move(c.pass_fail_hook);
        if (c.probe_lane_cap)
            probe_lane_.set_cap_for_test(c.probe_lane_cap);
        if (c.retiring_cap)
            retiring_cap_override_.store(c.retiring_cap, std::memory_order_relaxed);
        if (c.caller_wait_budget.count() > 0)
            caller_wait_ms_.store(c.caller_wait_budget.count(), std::memory_order_relaxed);
        if (c.health_grace.count() > 0)
            health_grace_ms_.store(c.health_grace.count(), std::memory_order_relaxed);
        if (c.sweep_cadence.count() > 0)
            sweep_cadence_ms_.store(c.sweep_cadence.count(), std::memory_order_relaxed);
        // #8985: a positive value applies, zero leaves the deadline unchanged (the house rule,
        // like the fields around it). stats() reads it relaxed.
        if (c.stall_deadline.count() > 0)
            stall_deadline_ns_.store(
                std::chrono::duration_cast<std::chrono::nanoseconds>(c.stall_deadline).count(),
                std::memory_order_relaxed);
        if (c.backend_retry_base.count() > 0)
            backend_retry_base_ms_.store(c.backend_retry_base.count(), std::memory_order_relaxed);
        if (c.admission_backoff_seed.count() > 0)
            admission_seed_ms_.store(c.admission_backoff_seed.count(), std::memory_order_relaxed);
        if (c.traversal_budget.count() > 0)
            traversal_budget_ms_.store(c.traversal_budget.count(), std::memory_order_relaxed);
        if (c.path_verify_interval.count() > 0)
            path_verify_ms_.store(c.path_verify_interval.count(), std::memory_order_relaxed);
        if (c.path_lost_stuck_deadline.count() > 0)
            path_lost_stuck_ms_.store(c.path_lost_stuck_deadline.count(), std::memory_order_relaxed);
        // Verification seam: a shared_ptr so the detached verify worker reads it with no lock.
        if (c.verify_hook)
            verify_hook_ = std::make_shared<const std::function<DWORD(std::wstring_view)>>(
                [h = std::move(c.verify_hook)](std::wstring_view d) { return static_cast<DWORD>(h(d)); });
        else
            verify_hook_.reset();
        // #7875: the stuck-read seams.
        cancel_block_hook_ = std::move(c.cancel_block_hook);
        cancel_block_in_stop_ = c.cancel_block_in_stop;
        if (c.stuck_read_cap != 0)
            stuck_read_cap_override_.store(c.stuck_read_cap, std::memory_order_relaxed);
        // Completion suppression: reserve up front so the worker never allocates to stash.
        completion_suppress_hook_ = std::move(c.completion_suppress_hook);
        if (completion_suppress_hook_) {
            suppressed_.reserve(8);
            replay_.reserve(8);
        }
        // Parent-directory watch, the "sentinel" (#7877 F2).
        parent_sentinel_off_ = c.parent_sentinel_off; // replaced on every call, like the hooks
        if (c.sentinel_floor.count() > 0) // zero or negative: unchanged, so the floor is never zero
            sentinel_floor_ms_.store(c.sentinel_floor.count(), std::memory_order_relaxed);
        if (c.sentinel_buffer_bytes != 0)
            sentinel_buffer_bytes_.store((std::max)(c.sentinel_buffer_bytes, fsn::kSentinelBufMinBytes),
                                         std::memory_order_relaxed);
        // Read by detached workers with no lock, hence shared_ptrs (the verify_hook pattern).
        if (c.sentinel_open_hook)
            sentinel_open_hook_ = std::make_shared<const std::function<DWORD(std::wstring_view)>>(
                [h = std::move(c.sentinel_open_hook)](std::wstring_view d) {
                    return static_cast<DWORD>(h(d));
                });
        else
            sentinel_open_hook_.reset();
        if (c.probe_post_open_hook)
            probe_post_open_hook_ = std::make_shared<const std::function<void(std::wstring_view)>>(
                std::move(c.probe_post_open_hook));
        else
            probe_post_open_hook_.reset();
        sentinel_fail_hook_ = std::move(c.sentinel_fail_hook); // only under mu_
        if (c.verify_lane_cap)
            verify_lane_.set_cap_for_test(c.verify_lane_cap);
        shelter_gate_retiring_bias_ = c.shelter_gate_retiring_bias; // replaced on every call
        health_edge_fail_hook_ = std::move(c.health_edge_fail_hook); // only under mu_
        sentinel_extended_fail_err_ = static_cast<DWORD>(c.sentinel_extended_read_fail); // replaced
        sentinel_extended_fail_left_ = c.sentinel_extended_read_fail != 0
                                           ? c.sentinel_extended_read_fail_count
                                           : 0u;
        if (c.release_suppressed_completions) {
            // Hand every stashed completion back. Nothing is posted to the IOCP and no
            // pointer is kept: run() synthesizes each completion from this owned state
            // (the nudge below wakes it) and drops one whose watch is gone, so a release
            // is safe at any time, including after an unwatch or a stop.
            for (const auto& e : suppressed_)
                replay_.push_back(e);
            suppressed_.clear();
        }
        if (iocp_)
            ::PostQueuedCompletionStatus(iocp_.get(), 0, kControlKey, nullptr); // nudge — control changed
    }

    [[nodiscard]] FileMechanismDebugCounters debug_counters() const {
        FileMechanismDebugCounters d;
        d.probe_launched = probe_launched_.load(std::memory_order_relaxed);
        d.probe_admission_rejected = probe_admission_rejected_.load(std::memory_order_relaxed);
        d.probe_launch_failed = probe_launch_failed_.load(std::memory_order_relaxed);
        d.probe_backend_failed = probe_backend_failed_.load(std::memory_order_relaxed);
        d.probe_discarded = probe_discarded_.load(std::memory_order_relaxed);
        d.synthetic_fires = synthetic_fires_.load(std::memory_order_relaxed);
        d.health_edges = health_edges_.load(std::memory_order_relaxed);
        d.emit_failed = emit_failed_.load(std::memory_order_relaxed);
        d.fault_failed = fault_failed_.load(std::memory_order_relaxed);
        d.resync_retries = resync_retries_.load(std::memory_order_relaxed);
        d.established_failed = established_failed_.load(std::memory_order_relaxed);
        d.pass_failed = pass_failed_.load(std::memory_order_relaxed);
        d.verify_same = verify_same_.load(std::memory_order_relaxed);
        d.verify_lost = verify_lost_.load(std::memory_order_relaxed);
        d.verify_unverifiable = verify_unverifiable_.load(std::memory_order_relaxed);
        d.verify_launched = verify_launched_.load(std::memory_order_relaxed);
        d.path_verify_ms = path_verify_ms_.load(std::memory_order_relaxed);
        d.verify_refused = verify_refused_.load(std::memory_order_relaxed);
        d.verify_launch_failed = verify_launch_failed_.load(std::memory_order_relaxed);
        d.path_lost_stuck = path_lost_stuck_.load(std::memory_order_relaxed);
        d.path_lost_escalated = path_lost_escalated_.load(std::memory_order_relaxed);
        d.stuck_read_refused = stuck_read_refused_.load(std::memory_order_relaxed);
        d.stuck_read_from_retiring = stuck_read_from_retiring_.load(std::memory_order_relaxed);
        d.stuck_read_drained = stuck_read_drained_.load(std::memory_order_relaxed);
        d.stuck_read_reaped_in_stop = stuck_read_reaped_in_stop_.load(std::memory_order_relaxed);
        d.stuck_read_quarantined = stuck_read_quarantined_.load(std::memory_order_relaxed);
        d.stuck_reads = stuck_reads_gauge_.load(std::memory_order_relaxed);
        d.path_lost_drained_ok = path_lost_drained_ok_.load(std::memory_order_relaxed);
        d.path_lost_flaps = path_lost_flaps_.load(std::memory_order_relaxed);
        d.verify_starved = verify_starved_.load(std::memory_order_relaxed);
        d.sweep_passes = sweep_passes_.load(std::memory_order_relaxed);
        d.stash_dropped = stash_dropped_.load(std::memory_order_relaxed);
        d.probe_workers_active = probe_lane_.active_workers();
        d.sentinel_rearm_workers = rearm_lane_.active_workers();
        // Parent-directory watch, the "sentinel" (#7877 F2).
        const auto ld = [](const std::atomic<std::uint64_t>& a) {
            return a.load(std::memory_order_relaxed);
        };
        d.sentinel_armed = ld(sentinel_armed_);
        for (std::size_t i = 0; i < d.sentinel_unarmed.size(); ++i)
            d.sentinel_unarmed[i] = ld(sentinel_unarmed_[i]);
        d.sentinel_gate_deferred = ld(sentinel_gate_deferred_);
        d.sentinel_shelter_reconfirms = ld(sentinel_shelter_reconfirms_);
        d.sentinel_freed_with_read_outstanding = ld(g_sentinel_freed_with_read_outstanding);
        d.sentinel_records = ld(sentinel_records_);
        d.sentinel_records_matched = ld(sentinel_records_matched_);
        d.sentinel_records_matched_id_only = ld(sentinel_records_matched_id_only_);
        d.sentinel_overflows = ld(sentinel_overflows_);
        d.sentinel_debt_created = ld(sentinel_debt_created_);
        d.sentinel_debt_starved = ld(sentinel_debt_starved_);
        d.sentinel_verify_launched = ld(sentinel_verify_launched_);
        d.sentinel_verify_same = ld(sentinel_verify_same_);
        d.sentinel_verify_lost = ld(sentinel_verify_lost_);
        d.sentinel_verify_unverifiable = ld(sentinel_verify_unverifiable_);
        d.sentinel_same_resync = ld(sentinel_same_resync_);
        d.sentinel_retry_pulled = ld(sentinel_retry_pulled_);
        d.sentinel_shelter_invalidations = ld(sentinel_shelter_invalidations_);
        d.sentinel_shelter_live_teardowns = ld(sentinel_shelter_live_teardowns_);
        d.sentinel_completion_failed = ld(sentinel_completion_failed_);
        d.sentinel_rearm_launched = ld(sentinel_rearm_launched_);
        d.sentinel_rearm_failed = ld(sentinel_rearm_failed_);
        d.sentinel_stale_slot = ld(sentinel_stale_slot_);
        d.sentinel_stray_completion = ld(sentinel_stray_completion_);
        d.sentinel_maintenance_forced = ld(sentinel_maintenance_forced_);
        d.sentinel_local_failures = ld(sentinel_local_failures_);
        d.sentinel_extended_downgraded = ld(sentinel_extended_downgraded_);
        d.sentinel_extended_transient = ld(sentinel_extended_transient_);
        d.sentinel_verify_hung_warned = ld(sentinel_verify_hung_warned_);
        d.sentinel_shelter_gate_warned = ld(sentinel_shelter_gate_warned_);
        d.sentinel_retiring_cap_warned = ld(sentinel_retiring_cap_warned_);
        std::lock_guard lk(mu_);
        d.pass_failures_consecutive = pass_failures_;
        d.pass_backoff_ms = pass_backoff_.count();
        d.live_dirs = dirs_.size();
        d.live_ancestors = ancestors_.size();
        d.retiring = retiring_.size();
        d.sentinel_retiring = sentinel_retiring_.size();
        for (const auto& [k, s] : sentinels_) {
            if (!s)
                continue;
            if (s->removing) {
                ++d.sentinel_retiring;
                continue;
            }
            ++d.live_sentinels;
            d.sentinel_members += s->members.refcount();
            if (!s->extended)
                ++d.sentinel_name_only;
            // The recount: how many watches say they are a member of this slot.
            std::size_t recount = 0;
            for (const auto& [dk, w] : dirs_)
                if (w && w->sentinel_id == s->id)
                    ++recount;
            for (const auto& [ak, a] : ancestors_)
                if (a && a->sentinel_id == s->id)
                    ++recount;
            if (recount != s->members.refcount())
                ++d.sentinel_refcount_mismatch;
        }
        const auto dangling = [&](const std::unique_ptr<DirWatch>& w) {
            if (!w || w->sentinel_id == 0)
                return false;
            const ParentSentinel* s = sentinel_by_id_.find(w->sentinel_id);
            return s == nullptr || s->removing;
        };
        for (const auto& [dk, w] : dirs_) {
            if (dangling(w))
                ++d.sentinel_refcount_mismatch; // a member pointing at no live slot
            if (w && w->handle && !w->removing && w->sentinel_id == 0)
                ++d.sentinel_unarmed_now_target;
        }
        for (const auto& [ak, a] : ancestors_) {
            if (dangling(a))
                ++d.sentinel_refcount_mismatch;
            if (a && a->handle && !a->removing && a->sentinel_id == 0)
                ++d.sentinel_unarmed_now_shelter;
        }
        return d;
    }

    /// #2839: install the retire fault hook (unchanged from pre-PR-B2 — the
    /// hazard it targets, push_retiring()'s own allocating statement, is
    /// untouched by this PR).
    void set_retire_fault_hook_for_test(std::function<void()> hook) {
        std::lock_guard lk(mu_);
        retire_fault_hook_for_test_ = std::move(hook);
    }

private:
    // ── tunables (atomics so the test seam can override without a rebuild) ──
    [[nodiscard]] std::chrono::milliseconds caller_wait_budget() const {
        return std::chrono::milliseconds(caller_wait_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds health_grace() const {
        return std::chrono::milliseconds(health_grace_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds sweep_cadence() const {
        return std::chrono::milliseconds(sweep_cadence_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds backend_retry_base() const {
        return std::chrono::milliseconds(backend_retry_base_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds admission_seed() const {
        return std::chrono::milliseconds(admission_seed_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds traversal_budget() const {
        return std::chrono::milliseconds(traversal_budget_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds path_verify_interval() const {
        return std::chrono::milliseconds(path_verify_ms_.load(std::memory_order_relaxed));
    }
    /// The sentinel floor. Its own atomic, seeded from the pure header's constant and changed
    /// only by the test control (positive values only). It reads NOTHING else: in particular
    /// not the periodic check's interval, which can be zero (a lexical test pins this body).
    [[nodiscard]] std::chrono::milliseconds sentinel_floor() const {
        return std::chrono::milliseconds(sentinel_floor_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds path_lost_stuck_deadline() const {
        return std::chrono::milliseconds(path_lost_stuck_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::size_t stuck_read_cap() const {
        const auto ov = stuck_read_cap_override_.load(std::memory_order_relaxed);
        return ov ? ov : kStuckReadCap;
    }
    [[nodiscard]] std::size_t retiring_cap() const {
        const auto ov = retiring_cap_override_.load(std::memory_order_relaxed);
        return ov ? ov : kRetiringCap;
    }

    static void reserve_discard_capacity(FilePassWork& w) {
        // A local, inline commit (watch()'s own first-probe path, or a plain
        // unwatch()) touches at most a small, fixed number of entries — cheap
        // headroom, not a derived bound (mirrors spark_registry.cpp watch()'s
        // own local `discards` reservation).
        w.stale_calls.reserve(3); // a probe call, a verify call and a sentinel re-arm call
        w.dead_results.reserve(2);
        w.dead_watches.reserve(2);
        w.old_handles.reserve(4); // a commit may discard a parent handle as well as the old one
        w.notices.reserve(8);
        w.probe_launches.reserve(2);
    }

    /// Wake run()'s loop so its very next GetQueuedCompletionStatus wait is
    /// recomputed against wait_timeout_locked() — this mechanism's only
    /// timer. Needed after watch() stages any obligation that has no live
    /// I/O of its own to eventually produce a completion (a Deferred retry,
    /// an admission backoff, or a first-ever probe that found nothing at all
    /// to arm — #1927's nonexistent-drive-root case): without a nudge,
    /// run() could otherwise sit blocked — up to INFINITE, if dirs_/
    /// ancestors_ was previously empty — until some UNRELATED watch's
    /// completion happens to wake it. A no-op before start()/after stop()
    /// (iocp_ unengaged). Under mu_.
    void nudge_locked() {
        if (iocp_)
            ::PostQueuedCompletionStatus(iocp_.get(), 0, kControlKey, nullptr);
    }

    /// Coverage-transition marker (rung 9c PR-6 item 1):
    /// every coverage-transition site calls this and nothing else — three
    /// scalar writes, unconditional, never gated on the watch's prior
    /// coverage (there is no "edge" logic anywhere in this mechanism).
    /// Staging into FilePassWork::established happens exactly once, later, at
    /// the sweep visit (sweep_probes_locked() via stage_established_locked());
    /// dispatch happens exactly once, later still, in run_off_lock() with mu_
    /// released (established_ is never called from here, or from any of this
    /// function's callers). noexcept: reached from noexcept call sites
    /// (defer_admission_locked() via reconcile_probe_launches_locked()) where
    /// an escaping exception is process death; std::chrono::steady_clock::now()
    /// is itself noexcept, so three scalar writes is all this may ever be.
    static void mark_coverage_locked(DirWatch& w, SparkCoverage c) noexcept {
        w.coverage = c;
        w.coverage_at = Clock::now();
        w.coverage_report_due = true;
    }

    /// Reserve a discovery/establishment obligation for real dir `w`: no I/O,
    /// single-flight (a no-op if `w.probe == Pending` already). Promotes
    /// Idle -> Pending or a due Deferred -> Pending. `reappearance` marks this
    /// specific obligation as triggered by an ancestor's own fire (an absent
    /// target that might now exist) — consumed at commit to decide whether a
    /// Target-mode result needs a synthetic resync fire.
    std::optional<FileProbeJob> reserve_probe_locked(DirWatch& w, bool reappearance = false) {
        if (w.probe == ProbeState::Pending)
            return std::nullopt;
        const bool fresh = (w.probe == ProbeState::Idle);
        // Build the job FIRST (#2012/#3840 review finding 5): `job.dir = w.dir`
        // is the one allocating statement in this function. Stamp NO state on
        // `w` until `job` is fully, non-throwingly constructed - a throw here
        // (six run()-thread call sites feed this function) must leave `w`
        // exactly as it was (Idle, or a due Deferred still due), never
        // Pending with no call and no launch record; sweep_probes_locked's
        // Pending case is a no-op without a call, so that state is otherwise
        // unrescuable.
        if (reserve_probe_fail_hook_)
            reserve_probe_fail_hook_(w.dir); // test seam: may throw to model job.dir's
                                             // own allocation failing
        FileProbeJob job;
        job.dir = w.dir;
        job.hook = probe_hook_;
        job.traversal_budget = traversal_budget();
        job.want_parent = !parent_sentinel_off_;
        job.sentinel_open_hook = sentinel_open_hook_;
        job.post_open_hook = probe_post_open_hook_;
        // Non-throwing tail: scalar/generation writes only.
        w.probe = ProbeState::Pending;
        w.probe_gen = ++gen_;
        if (fresh) {
            w.accepted_at = Clock::now();
            w.grace_counted = false;
        }
        if (reappearance)
            w.probe_is_reappearance = true;
        return job;
    }

    /// Reserve `w`'s obligation AND stage a complete FilePassWork::ProbeLaunch
    /// for it, as one operation (#2012/#3840 review finding 2). Every caller
    /// that used to do `if (auto job = reserve_probe_locked(w))
    /// work.probe_launches.push_back({w.map_key, w.probe_gen, std::move(job),
    /// ...})` copied `w.map_key` into ProbeLaunch::dirkey AFTER
    /// reserve_probe_locked() had already stamped Pending — a throw during
    /// that copy left Pending with no call and no launch record, at five
    /// separate call sites (a sixth, inside invalidate_ancestor_locked, is
    /// closed instead by removing the reservation call there entirely — see
    /// its own doc comment). Copying `dirkey` HERE, before calling
    /// reserve_probe_locked at all, means a throw during the copy leaves `w`
    /// completely untouched; a throw inside reserve_probe_locked itself is
    /// already safe per its own doc comment. Caller must have pre-reserved
    /// work.probe_launches' capacity (same discipline every call site
    /// already follows). Returns false (no-op, `w` untouched) if `w` is
    /// already Pending — single-flight, watch()'s own dedicated
    /// reserve_probe_locked() caller is unaffected by this wrapper.
    bool stage_probe_locked(DirWatch& w, FilePassWork& work, bool reappearance = false) {
        if (w.probe == ProbeState::Pending)
            return false;
        std::wstring dirkey_copy = w.map_key; // the throwing copy — now strictly before any
                                              // Pending stamp, not after
        auto job = reserve_probe_locked(w, reappearance);
        if (!job)
            return false; // defensive only — w.probe cannot have raced to Pending under mu_
        work.probe_launches.push_back({std::move(dirkey_copy), w.probe_gen, std::move(*job),
                                       DetachedLaunch::LaunchFailed, std::nullopt});
        return true;
    }

    /// Admission refused (probe lane cap / launch failure): keep the
    /// obligation, retry on the admission schedule. Never counts as a backend
    /// attempt. Under mu_. noexcept-safe (scalar/atomic only).
    void defer_admission_locked(DirWatch& w, DetachedLaunch status) {
        if (status == DetachedLaunch::Rejected)
            probe_admission_rejected_.fetch_add(1, std::memory_order_relaxed);
        else
            probe_launch_failed_.fetch_add(1, std::memory_order_relaxed);
        w.probe = ProbeState::Deferred;
        w.call.reset();
        ++w.admission_attempts;
        w.next_retry_at =
            Clock::now() + doubled(admission_seed(), w.admission_attempts, kFileAdmissionBackoffCap);
        // No coverage established on this path, in every calling context
        // (watch_incarnation's admission-refused branch, reconcile_probe_
        // launches_locked's noexcept recovery, unwind_pass_locked's consumed-
        // completion recovery) - mark unconditionally.
        mark_coverage_locked(w, SparkCoverage::None);
    }

    /// key_index_'s CURRENT registration generation for `k` (0 if `k` is
    /// somehow not registered — cannot legitimately happen for a key drawn
    /// from a live DirWatch's own `keys` map, but a lookup miss must never
    /// crash a staging pass). Under mu_.
    [[nodiscard]] std::uint64_t key_gen_for(const std::string& k) const {
        auto it = key_index_.find(k);
        return it != key_index_.end() ? it->second.gen : 0;
    }

    /// key_index_'s CURRENT SparkIncarnation for `k` (rung 9c PR-6 item 1) —
    /// kNoSparkIncarnation if `k` is somehow not registered, same defensive
    /// shape as key_gen_for() above. Under mu_.
    [[nodiscard]] SparkIncarnation key_incarnation_for(const std::string& k) const {
        auto it = key_index_.find(k);
        return it != key_index_.end() ? it->second.incarnation : kNoSparkIncarnation;
    }

    /// Fan a Fault (or recovered) edge out to every key currently in `w.keys`
    /// — only if `health_desired_faulted != health_reported_faulted` (an
    /// actual edge, never every completion). Under mu_.
    void check_health_edge_locked(DirWatch& w, FilePassWork& work) {
        if (w.health_desired_faulted == w.health_reported_faulted)
            return;
        if (health_edge_fail_hook_)
            health_edge_fail_hook_(w.dir); // test seam: may throw to model the reserve below failing
        std::size_t n = 0;
        for (auto& [fname, keys] : w.keys)
            n += keys.size();
        // Reserve BEFORE staging (governance sg-7/cs-3 shape): a throw
        // mid-fan-out must not leave a PARTIAL edge staged that this
        // function's own diff-check would then never re-attempt
        // (health_reported_faulted is only stamped AFTER the loop below).
        work.notices.reserve(work.notices.size() + n);
        for (auto& [fname, keys] : w.keys)
            for (const auto& k : keys)
                work.notices.push_back({FilePassWork::Notice::Kind::Fault, k,
                                        w.health_desired_faulted, w.fault_reason, 0, w.map_key, &w,
                                        false, key_gen_for(k)});
        w.health_reported_faulted = w.health_desired_faulted;
        health_edges_.fetch_add(1, std::memory_order_relaxed);
    }

    /// Drain `w`'s coverage marker into `work.established` — one entry per
    /// spark key currently in `w.keys`, each carrying that key's OWN KeyBinding::
    /// incarnation, not a shared per-directory value. Mirrors check_health_
    /// edge_locked's shape: reserve BEFORE staging (a throw mid-fan-out must
    /// not leave a partial batch staged that this function's own `due` check
    /// would then never re-attempt — `coverage_report_due` is cleared only
    /// AFTER the loop below, same "push before flip" ordering rule 2 as
    /// Fault-edge staging). No-op if nothing is due. Under mu_.
    void stage_established_locked(DirWatch& w, FilePassWork& work) {
        if (!w.coverage_report_due)
            return;
        std::size_t n = 0;
        for (auto& [fname, keys] : w.keys)
            n += keys.size();
        work.established.reserve(work.established.size() + n);
        for (auto& [fname, keys] : w.keys)
            for (const auto& k : keys)
                work.established.push_back(
                    {k, key_incarnation_for(k), w.coverage_at, w.coverage, w.map_key});
        w.coverage_report_due = false;
    }

    /// Bookkeeping-only half of a genuine backend failure: transitions the
    /// probe to Deferred and schedules a retry on the 30 s doubling
    /// schedule. Deliberately does NOT touch health state or stage any
    /// notice — fail_backend_locked (below) adds that for every call site
    /// that runs inside a pass an owner thread will actually flush through
    /// run_off_lock. watch()'s own immediate-result branch (Decision #3,
    /// this file's header comment rule 6) calls this directly instead: its
    /// local `discards` never reaches run_off_lock, so a notice staged there
    /// would be staged and then silently LOST, not merely delayed — the
    /// health-grace timer (already running from `accepted_at`) reports the
    /// same edge correctly, through run()'s own dispatch, if establishment
    /// is still unhealthy by its next sweep pass. State changes are ordered
    /// BEFORE the log line so a throwing spdlog::warn can never leave the
    /// watch un-deferred. Under mu_.
    void defer_backend_retry_locked(DirWatch& w, const char* reason, DWORD err, bool log = true) {
        probe_backend_failed_.fetch_add(1, std::memory_order_relaxed);
        w.probe = ProbeState::Deferred;
        w.call.reset();
        ++w.backend_attempts;
        w.next_retry_at =
            Clock::now() + doubled(backend_retry_base(), w.backend_attempts, kFileBackendRetryCap);
        // Genuine backend failure - no coverage, in every calling context
        // (fail_backend_locked, commit_probe_locked's/attach_*_locked's catch
        // and failure branches, watch()'s Decision #3 fast-resolve path) -
        // mark unconditionally.
        mark_coverage_locked(w, SparkCoverage::None);
        if (log) // false only for the path-lost drain, which logs its own (drain-specific) line
            spdlog::warn("spark_file: establishing '{}' failed ({}, err={}) - watch is deaf until the "
                         "retry",
                         ::yuzu::log_key_token(fs::path(w.dir).string()), reason, err);
    }

    /// Genuine backend failure with a dispatch pass behind it: the
    /// bookkeeping above, plus the health-edge report. Under mu_.
    void fail_backend_locked(DirWatch& w, const char* reason, DWORD err, FilePassWork& work) {
        defer_backend_retry_locked(w, reason, err);
        w.health_desired_faulted = true;
        w.fault_reason = reason;
        check_health_edge_locked(w, work);
    }

    void grace_check_locked(DirWatch& w, Clock::time_point now, FilePassWork& work) {
        if (w.grace_counted || now - w.accepted_at <= health_grace())
            return;
        w.grace_counted = true;
        slow_op_.fetch_add(1, std::memory_order_relaxed);
        w.health_desired_faulted = true;
        w.fault_reason = "file watch establishment pending past grace";
        check_health_edge_locked(w, work);
    }

    // ── directory-identity verification (#5719 item 5) ─────────────────────
    //
    // Why: a watch holds a handle, and a handle follows its directory when the
    // directory itself is renamed (measured on local NTFS). The outstanding
    // ReadDirectoryChangesW then keeps reporting on the OLD directory under the
    // OLD name, the watch stays Healthy, and a change at the watched PATH is never
    // seen. Nothing completes, so the completion path cannot notice. The owner
    // therefore re-opens the path on a detached worker every
    // path_verify_interval() (OFF when that is zero, #7877 item 48: no PERIODIC
    // verification is then scheduled; the parent-directory watch below still drives a
    // check at each establishment and after each record naming the directory) and
    // compares identities. One detached thread per
    // verification per interval, per watched directory: steady state is
    // O(watched directories), not O(rules).
    //
    // What it covers: the watched directory renamed or moved away, or replaced by
    // another directory/file at the same path, on a filesystem that gives a file
    // id; and a watch whose check could not decide kVerifyUnverifiableFaultStreak
    // times in a row (reported faulted, kReasonUnverifiable). What it does NOT
    // cover (documented residuals, not claims): an ANCESTOR SHELTER entry is never
    // verified by this periodic check (the parent-directory watch covers it where it
    // is armed); a rename of an ancestor of a HELD directory is refused by Windows
    // while the handle is open (measured on one build of local NTFS, four rename
    // APIs, #7877 F2 probe P2), so one level of parent watch is enough there; a watch
    // whose directory gave no usable identity (never verified); a rename away and
    // back between two samples (not seen by this check; seen by the parent-directory
    // watch where armed); and a
    // verification that hangs (it pins one of kVerifyLaneCap slots and that watch
    // stays unverified). Detection is sampled: up to one interval deaf (at up to a few
    // hundred watched directories; beyond that the lag grows with the directory count,
    // docs/spark-flip-gate.md, cost item), then Faulted until the ordinary retry shelters
    // or re-attaches the watch.
    //
    // Damping: a loss is a FLAP when the watch was just re-established from a
    // path-loss fault and no verify decided Same since that commit (so a genuine
    // rename after any Same, or the first loss, is not one). Each flap seeds
    // backend_attempts at the loss, so the drain's retry doubles 30 s, 60, 120,
    // 240, then the 300 s cap. It adds no fault edge and changes no verdict; the
    // watch is already Faulted in the same episode. It is NOT reset at commit (that
    // reset is what made every cycle 30 s).
    //
    // Exact damping scope: it covers the loop loss -> drain -> re-establishment commit
    // -> loss with no decided Same between. The run is restarted (the next loss is
    // treated as a first loss, 30 s) when (i) the re-establishment itself fails first
    // (fail_backend_locked overwrites fault_reason before the eventual commit, so
    // after_loss_commit reads false); (ii) the retry finds the target absent and commits
    // Ancestor shelter mode (health is cleared there, so the later reappearance commit
    // sees health clear); or (iii) an unwind recovery of the drain runs (a
    // completion_hook throw or an allocation failure, on EITHER the failed-completion
    // arm or the OK-completion arm's failed reissue): both use defer_admission_locked's
    // 50 ms seed and skip the seeded retry. All three only under-damp. A replace loop
    // faster than the verify interval is blind up to 300 s per cycle by design: the
    // Faulted state stays reported and the resync Fired on re-establishment covers the
    // net state (a change made and reverted inside that window is missed).
    //
    // Admission: a due verification is launched only into a free lane slot, the
    // least-recently-attempted (last_verify_at) first (#8187 item 13: not verified_at, which
    // moves only at a decided Same or a commit, so a watch whose checks keep ending undecided
    // would keep the oldest stamp and be re-picked first). A watch that stays due and
    // unlaunched for kVerifyStarvedIntervals is counted (verify_starved) and
    // warned once per episode (the flag clears at a decided Same or a commit; the warn is
    // per watch, the count a debug counter, also surfaced on SparkMechanismStats::file_verify as
    // verify_starved_total, #7658); verify_refused stays 0 in
    // steady state (it is a tripwire).
    // LRU turns starvation into lag, it does not remove it. A verify that stays in flight is
    // flagged once per episode, after fsn::kSentinelDebtStarvedFloors floors (the parent
    // watch's floor, whether or not the periodic check is on; sentinel_verify_hung_warned),
    // but it is not ended: it keeps its lane slot until its worker returns. The attempt
    // ordering does not change that: four verifications that never return still hold all
    // four slots.

    /// A watch is verifiable only while it holds a live read on a directory whose
    /// identity is known. Under mu_.
    [[nodiscard]] static bool verify_eligible(const DirWatch& w) noexcept {
        return w.handle && w.io_pending && !w.removing && w.dir_id.valid;
    }

    /// The periodic schedule applies to `w`: verification is switched on (interval > 0,
    /// #7877 item 48) and the watch is verifiable. The ONLY gate for the due test and the
    /// wake clause in the sweep; zero is OFF, so neither launches a verification, counts
    /// it starved, nor wakes the worker for it. Deliberately NOT folded into
    /// verify_eligible: that one guards harvest and publish and is pure watch state.
    /// Under mu_ (reads the atomic interval, relaxed).
    [[nodiscard]] bool verify_scheduled(const DirWatch& w) const noexcept {
        return path_verify_ms_.load(std::memory_order_relaxed) > 0 && verify_eligible(w);
    }

    /// Cancel `w`'s outstanding read, if it has one. Every cancel of a DirWatch read outside
    /// stop() goes through here, so the #7875 test seam (cancel_block_hook) can hold a read
    /// outstanding the way a redirector that never completes a cancel would. Under mu_.
    void cancel_read_locked(DirWatch& w) {
        if (!w.handle || !w.io_pending)
            return;
        if (cancel_block_hook_) {
            bool block = false;
            try {
                block = cancel_block_hook_(w.dir);
            } catch (...) {
            }
            if (block)
                return;
        }
        ::CancelIoEx(w.handle.get(), &w.ov);
    }

    /// #7875: this directory key already has a parked stuck read (the one-per-key bound).
    [[nodiscard]] bool stuck_key_parked(const std::wstring& map_key) const noexcept {
        for (const auto& p : stuck_reads_)
            if (p && p->map_key == map_key)
                return true;
        return false;
    }

    /// #7875, each sweep: re-cancel every parked stuck read (idempotent; a cancel that raced
    /// the read's own completion posting converges; no pass is scheduled for the re-cancel;
    /// with nothing else to do it waits for the next pass), then park any retired watch whose
    /// cancelled read has outlasted the stuck deadline, so a read that never drains holds no
    /// retiring_ slot and cannot bring watch() to its refusal. Same bounds as the escalation:
    /// one parked read per directory key and stuck_read_cap() in all; a retired watch that
    /// cannot be parked stays in retiring_ (the pre-#7875 behaviour). Allocates through the
    /// emplace_back, before the move, and in the caught log line. Under mu_.
    void sweep_stuck_reads_locked(Clock::time_point now) {
        for (auto& p : stuck_reads_)
            if (p)
                cancel_read_locked(*p);
        const auto deadline = path_lost_stuck_deadline();
        for (std::size_t i = 0; i < retiring_.size() && stuck_reads_.size() < stuck_read_cap();) {
            DirWatch* r = retiring_[i].get();
            if (!r || !r->io_pending || r->retired_at == Clock::time_point{} ||
                now - r->retired_at < deadline) {
                ++i;
                continue;
            }
            if (stuck_key_parked(r->map_key)) {
                ++i;
                continue;
            }
            stuck_reads_.emplace_back(); // may throw: nothing moved yet, the next sweep retries
            stuck_reads_.back() = std::move(retiring_[i]);
            retiring_.erase(retiring_.begin() + static_cast<std::ptrdiff_t>(i));
            retiring_gauge_.fetch_sub(1, std::memory_order_relaxed);
            stuck_reads_gauge_.fetch_add(1, std::memory_order_relaxed);
            stuck_read_from_retiring_.fetch_add(1, std::memory_order_relaxed);
            try {
                spdlog::warn("spark_file: retired watch of '{}' has a cancelled read that has not "
                             "drained after {} ms; set aside ({} of {} parked); it no longer counts "
                             "against the retiring cap",
                             ::yuzu::log_key_token(fs::path(stuck_reads_.back()->dir).string()),
                             deadline.count(), stuck_reads_.size(), stuck_read_cap());
            } catch (...) {
            }
        }
    }

    /// A lost path's read is no longer this object's problem: either it drained
    /// (process_completion_locked) or it was parked as stuck and this is the fresh object that
    /// took over (escalate_stuck_read_locked). Enter the ordinary retry. The retry is not a
    /// slow establishment: counting its wait as one would bump slow_op_total and overwrite the
    /// reason on the next sweep (accepted_at is from the original establishment), so the grace
    /// is marked spent. The fault reason is the one detection stamped. The caller has already
    /// released or never had a handle. Under mu_; nothing here allocates.
    void enter_loss_retry_locked(DirWatch& w) {
        w.path_lost = false;
        w.path_lost_stuck_warned = false;
        w.stuck_refused_warned = false;
        defer_backend_retry_locked(w, w.fault_reason, 0, /*log=*/false);
        w.grace_counted = true;
        if (w.debt.pull_pending) {
            // A record named this directory while its cancelled read was still draining:
            // apply the pull now that the retry it moves exists (#7877 F2).
            w.debt.pull_pending = false;
            if (fsn::pull_retry(w.debt, Clock::now(), sentinel_floor(), w.next_retry_at))
                sentinel_retry_pulled_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// #7875: `slot` (a dirs_ entry) is a lost path whose cancelled read has outlasted the stuck
    /// deadline. Hand its whole state to a fresh DirWatch, which enters the ordinary retry, and
    /// park the old object, still holding its read, OVERLAPPED, buffer and handle, in
    /// stuck_reads_ until that read completes (run() then frees it off the lock) or stop()
    /// quarantines it. The handle is NOT closed here: closing does not release the buffer (the
    /// kernel may write it until the completion is dequeued), and a close that blocks in a dead
    /// redirector would stall the one worker. The completion key is the old object, so its
    /// late completion, ok or not and whatever its buffer holds, lands on a `removing` object
    /// and is discarded unread; the gap is covered by the resync fire owed since detection
    /// (needs_resync moves with the state).
    ///
    /// Bounded: refused while this directory key already has a parked read, or while the
    /// parked set is at stuck_read_cap(); the watch then stays faulted, counted and warned once
    /// per episode, and the next sweep tries again. Every step that can throw runs before the
    /// first write; from the state move on nothing throws. Returns true when `slot` now holds
    /// the fresh object: the caller must not touch the old reference again. Under mu_.
    bool escalate_stuck_read_locked(std::unique_ptr<DirWatch>& slot, FilePassWork& work,
                                    Clock::time_point now) {
        DirWatch& old = *slot;
        const bool key_parked = stuck_key_parked(old.map_key);
        if (key_parked || stuck_reads_.size() >= stuck_read_cap()) {
            if (!old.stuck_refused_warned) {
                old.stuck_refused_warned = true;
                stuck_read_refused_.fetch_add(1, std::memory_order_relaxed);
                try {
                    spdlog::warn("spark_file: '{}' lost-path read is stuck and cannot be set aside "
                                 "({}); the watch stays faulted and it is retried every sweep",
                                 ::yuzu::log_key_token(fs::path(old.dir).string()),
                                 key_parked ? "this directory already has a stuck read"
                                            : "the stuck-read cap is reached");
                } catch (...) {
                }
            }
            return false;
        }
        // Throwing steps, before any write. A failure leaves everything as it was: the watch
        // stays faulted and the next sweep tries again (no counter: an allocation failure).
        std::unique_ptr<DirWatch> fresh;
        std::wstring keep_dir; // the parked object still names its directory
        std::wstring keep_key; // ... and its key (the one-per-key bound)
        try {
            fresh = std::make_unique<DirWatch>();
            keep_dir = old.dir;
            keep_key = old.map_key;
            stuck_reads_.emplace_back();
        } catch (...) {
            return false;
        }
        // No-throw from here.
        DirWatch* const old_ptr = &old;
        static_cast<DirWatchState&>(*fresh) = std::move(static_cast<DirWatchState&>(old));
        old.dir = std::move(keep_dir);
        old.map_key = std::move(keep_key);
        old.call.reset(); // a moved-from optional stays engaged; leave nothing on the old object
        old.verify_call.reset();
        old.sentinel_call.reset();
        old.keys.clear();
        old.removing = true;
        old.retired_at = now;
        stuck_reads_.back() = std::move(slot);
        slot = std::move(fresh);
        stuck_reads_gauge_.fetch_add(1, std::memory_order_relaxed);
        path_lost_escalated_.fetch_add(1, std::memory_order_relaxed);
        // A notice this pass staged for the old object names it by pointer (identity only):
        // re-point it, or dispatch would drop it as staged for a different watch.
        DirWatch* const fresh_ptr = slot.get();
        for (auto& n : work.notices)
            if (n.watch == old_ptr)
                n.watch = fresh_ptr;
        enter_loss_retry_locked(*slot);
        try {
            spdlog::warn("spark_file: '{}' stuck lost-path read set aside ({} of {} parked); "
                         "re-establishing the watch will be retried",
                         ::yuzu::log_key_token(fs::path(slot->dir).string()), stuck_reads_.size(),
                         stuck_read_cap());
        } catch (...) {
        }
        return true;
    }

    /// The path named by `w` no longer names the directory `w.handle` is open on
    /// (`reason`: kReasonPathLost or kReasonUnverifiable). Order is load-bearing:
    /// every scalar fault stamp lands BEFORE anything that can throw or log
    /// (defer_backend_retry_locked/fail_backend_locked log BEFORE stamping health,
    /// which is why neither is used here), and the health edge, which allocates
    /// and can throw, is staged LAST: a throw propagates to the pass unwind with
    /// every stamp already in place and the sweep's per-visit edge reconciliation
    /// re-staging it. Deliberately does NOT enter Deferred and does NOT touch the
    /// handle: the outstanding read still owns w.buf/w.ov until its completion is
    /// consumed, so the cancelled read's completion (process_completion_locked,
    /// path_lost) is what hands the watch to the ordinary retry. The damping seed
    /// (lost_flaps -> backend_attempts, see the banner) is one more scalar stamp. Under mu_.
    void mark_path_lost_locked(DirWatch& w, FilePassWork& work, const char* reason) {
        w.path_lost = true;
        w.path_lost_since = Clock::now();
        w.path_lost_stuck_warned = false;
        // A flap run also ends on AGE (#7877 F2): the confirming check after an arm does not
        // count as the decided check that ends a run, so with the periodic check off and no
        // further record every later loss would otherwise be a flap for good.
        const bool flap = fsn::is_flap(w.after_loss_commit, w.verified_since_commit, w.path_lost_since,
                                       w.committed_at, kFileBackendRetryCap);
        w.loss_episode = true;
        w.lost_flaps = flap ? std::min(w.lost_flaps + 1, kMaxLostFlaps) : 0;
        if (flap)
            path_lost_flaps_.fetch_add(1, std::memory_order_relaxed);
        w.backend_attempts = w.lost_flaps; // the drain's ++ makes it flaps + 1: 30 s, 60, 120, ...
        w.needs_resync = true; // cover the gap once coverage (or a shelter) resumes
        w.resync_epoch = ++resync_epoch_;
        mark_coverage_locked(w, SparkCoverage::None);
        w.health_desired_faulted = true;
        w.fault_reason = reason;
        cancel_read_locked(w); // the completion is delivered either way
        check_health_edge_locked(w, work);
        try {
            spdlog::warn("spark_file: '{}' watch is deaf and reported faulted: {}",
                         ::yuzu::log_key_token(fs::path(w.dir).string()), reason);
        } catch (...) {
            // diagnostic only; every state write above already landed
        }
    }

    /// Stage an identity verification for `w`. last_verify_at is restamped FIRST
    /// so a throw below (the path copy, the vector insert) can never become a hot
    /// retry loop; the next attempt is a full interval away. Caller has verified
    /// eligibility and that no verify call is outstanding, and has pre-reserved
    /// work.probe_launches' capacity like every other staging site. Under mu_.
    void stage_verify_locked(DirWatch& w, FilePassWork& work, Clock::time_point now,
                             bool for_sentinel_debt) {
        w.last_verify_at = now;
        // The debt's due time is stamped FIRST too, then the snapshot (#7877 F2): a check staged
        // by EITHER path covers every fact dequeued before this instant. A throw below leaves
        // the debt owed and due after the admission seed, never at once.
        // Read BEFORE the snapshot is taken (stage_verify leaves gen and settled alone, so the
        // order is not load-bearing; it only keeps the question next to its answer): a check
        // whose snapshot covers owed debt is what settles it, so it is also what must notice a
        // slot gone deaf. Without this a PERIODIC check that covers debt the floor still holds
        // back finds the directory Same, settles the debt, and leaves the slot armed but deaf
        // (SG-6).
        const bool covers_debt = fsn::owed(w.debt);
        fsn::stage_verify(w.debt, now, admission_seed());
        w.verify_is_sentinel = for_sentinel_debt;
        w.verify_attached = w.sentinel_id != 0;
        w.verify_slot_id = w.sentinel_id;
        w.verify_parent_staged = w.verify_attached && (for_sentinel_debt || covers_debt);
        w.debt_wait_since = {};
        std::wstring dirkey_copy = w.map_key;
        FileProbeJob job;
        job.dir = w.dir;
        job.verify_only = true;
        job.verify_hook = verify_hook_;
        job.verify_parent = w.verify_parent_staged; // revalidate the slot at a Same
        job.sentinel_open_hook = sentinel_open_hook_;
        w.verify_gen = ++gen_;
        work.probe_launches.push_back({std::move(dirkey_copy), w.verify_gen, std::move(job),
                                       DetachedLaunch::LaunchFailed, std::nullopt,
                                       /*verify=*/true, /*rearm=*/false,
                                       /*sentinel=*/for_sentinel_debt});
    }

    /// Consume a finished verification, if any. Same resets the could-not-decide
    /// streak; Unverifiable counts it (one warn on the first of each RUN of undecided
    /// results, re-armed whenever a Same or a re-establishment resets the streak; a
    /// fault at kVerifyUnverifiableFaultStreak in a row); Lost faults the watch. Under
    /// mu_.
    void harvest_verify_locked(DirWatch& w, FilePassWork& work) {
        if (!w.verify_call)
            return;
        auto r = w.verify_call->try_take();
        if (!r)
            return; // still running
        w.verify_call.reset();
        w.last_verify_at = Clock::now();
        const bool for_debt = w.verify_is_sentinel;
        const bool revalidate_parent = w.verify_parent_staged; // whether the job re-opened the parent
        w.verify_is_sentinel = false;
        w.verify_parent_staged = false;
        // A result is only meaningful for the handle it was launched against;
        // every commit resets verify_call, so an engaged handle here is that one.
        if (!verify_eligible(w) || w.path_lost) {
            fsn::harvest_dropped(w.debt); // the debt stays; the loss route or a commit takes over
            return;
        }
        enum class Verdict { Same, Lost, Unverifiable } v = Verdict::Unverifiable;
        // What the warn below reports for an undecided result; the worker-threw path has
        // no result to read (`stage` is a string literal either way).
        const char* undecided_stage = "verification worker failure or lost result";
        DWORD undecided_err = 0;
        if (r->has_value()) {
            const FileProbeResult& res = **r;
            undecided_stage = res.stage;
            undecided_err = res.err;
            if (res.ok)
                v = w.dir_id.same_as(res.id) ? Verdict::Same : Verdict::Lost;
            else if (std::string_view(res.stage) == kVerifyOpenStage &&
                     (res.err == ERROR_FILE_NOT_FOUND || res.err == ERROR_PATH_NOT_FOUND))
                v = Verdict::Lost;
        }
        switch (v) {
        case Verdict::Same: {
            (for_debt ? sentinel_verify_same_ : verify_same_).fetch_add(1, std::memory_order_relaxed);
            w.unverifiable_streak = 0;
            // The decided check settles every fact its snapshot covered. A Same that covers a
            // resync-worthy fact (a record, an overflow, a dead read, a re-arm) stages ONE
            // resync fire through the ordinary machinery: the same directory is back at the
            // path, and its contents may have changed while the name pointed elsewhere. The
            // confirming check after an arm alone stages nothing.
            const fsn::SameOutcome out = fsn::harvest_same(w.debt, sentinel_floor(), !for_debt);
            if (out.ends_flap_run)
                w.verified_since_commit = true; // a decided Same ends any flap run
            w.verified_at = w.last_verify_at;
            w.verify_starved = false;
            w.debt_starved = false;
            if (out.stage_resync) {
                w.needs_resync = true;
                w.resync_epoch = ++resync_epoch_;
                sentinel_same_resync_.fetch_add(1, std::memory_order_relaxed);
            }
            // Slot revalidation: only for a member still attached to the slot it was staged
            // on, and only for a check that re-opened the parent (sentinel-driven, or periodic
            // with debt owed at staging). The check re-opened the PARENT by path; if that is
            // not the directory the slot watches (the parent was renamed and replaced while
            // this directory was moved out and back), or it could not be opened, the slot is
            // deaf to this directory. Detach ONCE, with an immediate retry, and create NO
            // debt: the Same above already staged whatever fire was owed.
            if (revalidate_parent && r->has_value() &&
                fsn::revalidation_applies(w.verify_attached, w.verify_slot_id,
                                          w.sentinel_id != 0
                                              ? std::optional<std::uint64_t>(w.sentinel_id)
                                              : std::nullopt)) {
                const FileProbeResult& res = **r;
                const ParentSentinel* s = sentinel_by_id_.find(w.sentinel_id);
                if (s == nullptr || res.parent_reason != fsn::UnarmedReason::None ||
                    !s->dir_id.same_as(res.parent_id)) {
                    detach_sentinel_locked(w, fsn::MemberKind::Target);
                    sentinel_stale_slot_.fetch_add(1, std::memory_order_relaxed);
                    set_sentinel_unarmed_locked(w, fsn::UnarmedReason::Stale, res.parent_err,
                                                w.last_verify_at);
                }
            }
            break;
        }
        case Verdict::Unverifiable:
            (for_debt ? sentinel_verify_unverifiable_ : verify_unverifiable_)
                .fetch_add(1, std::memory_order_relaxed);
            fsn::harvest_undecided(w.debt, sentinel_floor()); // the debt stays owed
            if (++w.unverifiable_streak == 1) { // the first of a run: one warn per RUN, not per sample
                try {
                    spdlog::warn("spark_file: '{}' directory identity check undecided at {} "
                                 "(err={}), streak 1/{}; the watch is not faulted unless it stays "
                                 "undecided",
                                 ::yuzu::log_key_token(fs::path(w.dir).string()), undecided_stage,
                                 undecided_err, kVerifyUnverifiableFaultStreak);
                } catch (...) {
                }
            }
            if (w.unverifiable_streak >= kVerifyUnverifiableFaultStreak)
                mark_path_lost_locked(w, work, kReasonUnverifiable);
            break;
        case Verdict::Lost:
            (for_debt ? sentinel_verify_lost_ : verify_lost_).fetch_add(1, std::memory_order_relaxed);
            fsn::harvest_lost(w.debt); // the loss route below and the next commit cover it
            mark_path_lost_locked(w, work, kReasonPathLost);
            break;
        }
    }

    // ── parent-directory watch, the "sentinel" (#7877 F2) ────────────────────
    //
    // Why: a watch holds a handle, and a handle follows its directory through a rename of
    // that directory. Nothing completes on the watch's own read, so the watch cannot notice
    // (the periodic identity check above is the sampled fallback). The parent directory,
    // though, receives a directory-name record for every rename, removal or arrival of the
    // name. So every held directory gets a non-recursive, directory-name-only read on its
    // parent: one ParentSentinel per distinct parent, shared by the members under it.
    //
    // Ownership. The parent is opened by the detached discovery probe, BEFORE the directory
    // itself, and arrives here unassociated in the probe result. The owner (the worker, or
    // the caller thread on watch()'s fast path) associates it and issues its read inside the
    // commit, before the directory's own read, under one mu_ hold; both calls are
    // non-blocking. Cancel and drain owner: the worker, through sentinel_retiring_, and stop()
    // after the join. No new resident thread and no new lock; but a THIRD detached lane
    // (rearm_lane_, the F3-counted shape probe_lane_ and verify_lane_ use) launches one detached
    // worker per standalone re-arm job, capped by fsn::kSentinelArmConcurrency.
    //
    // A failing sentinel is STATE, never a failed pass: the member is left unarmed with a
    // reason (DirWatch::sentinel_reason) and its directory commits and works exactly as it did
    // before this watch existed. No sentinel path writes degraded_ or boot_inert_ or changes
    // coverage. What throws, and where it lands: the arm, detach, record and completion paths
    // are noexcept (a failed allocation inside the arm is caught there and read as an unarmed
    // member); stage_verify_locked (the path copy, the vector insert) and the
    // dead_pending_invalidate call in sweep_probes_locked can still throw out of a pass. The pass
    // unwinds with state consistent: the debt's due time is stamped before anything allocates,
    // so the debt stays owed and is retried, never lost and never a hot loop. The completion
    // handler is noexcept and, apart from the one warning per member its kill path logs inside a
    // try/catch (set_sentinel_unarmed_locked), allocates nothing.
    //
    // Detach sites (debug_counters() recounts membership to check the list is complete). A
    // member leaves its slot at: the last key leaving a watch (unwatch_locked, the drop of a
    // watch); a commit in Ancestor mode, a commit that installed no directory handle, and a
    // failed attach inside it (commit_probe_locked; attach_sentinel_locked's refuse, its move
    // from another slot and its replacement of a slot); a stale slot found at a Same
    // (harvest_verify_locked); a shelter released or invalidated (release_ancestor_locked,
    // invalidate_ancestor_locked, and the failed-attach and zombie branches of
    // attach_ancestor_locked); and a slot dying under its members (orphan_sentinel_members_locked,
    // from kill_sentinel_locked and the replace decision), plus stop()'s bulk clear. NOT a
    // detach site, on purpose: a path loss, a failed read or a failed reissue of the member's
    // own directory. The slot may go stale in that window; the identity compare at the next
    // attach, or at the next check that re-opens the parent, handles it.

    /// Test seam: whether the named stage of a sentinel slot is made to fail. The hook must
    /// not throw (it is also consulted from the noexcept completion handler). Under mu_.
    [[nodiscard]] bool sentinel_stage_fails(FileSentinelStage stage, const std::wstring& parent) noexcept {
        return sentinel_fail_hook_ && sentinel_fail_hook_(stage, parent);
    }

    /// Issue (or reissue) a slot's read: directory names only, not recursive, in the layout the
    /// slot was armed with. Under mu_.
    [[nodiscard]] bool issue_sentinel_read(ParentSentinel& s) noexcept {
        if (s.extended && read_ex_ != nullptr)
            return read_ex_(s.handle.get(), s.buf.get(), s.buf_bytes, FALSE,
                            FILE_NOTIFY_CHANGE_DIR_NAME, nullptr, &s.ov, nullptr,
                            kNotifyExtendedClass) != 0;
        return ::ReadDirectoryChangesW(s.handle.get(), s.buf.get(), s.buf_bytes, FALSE,
                                       FILE_NOTIFY_CHANGE_DIR_NAME, nullptr, &s.ov, nullptr) != 0;
    }

    /// A slot armed in the plain record layout because the extended read was refused with a
    /// non-transient error `err`, with a resource-class one on a shelter (never retried), or
    /// with a resource-class one on a watched directory's fourth consecutive such refusal (the
    /// first three were retried; kSentinelExtendedTransientStrikes), or any shelter's first: it
    /// matches by NAME only, for the life of the slot, and a rename of a member through its 8.3
    /// short name is reported under the alias alone (rig probe P3), so it is not seen on this
    /// slot. One counted, logged line per slot, because a slot is armed once. The log call is
    /// caught. Under mu_.
    void note_extended_downgrade_locked(const ParentSentinel& s, DWORD err) noexcept {
        sentinel_extended_downgraded_.fetch_add(1, std::memory_order_relaxed);
        try {
            spdlog::warn("spark_file: the parent-directory watch on '{}' reads names only (the "
                         "extended read was refused, err={}): a rename of a watched directory "
                         "made through its 8.3 short name is not matched on this slot",
                         ::yuzu::log_key_token(fs::path(s.dir).string()), err);
        } catch (...) {
        }
    }

    /// Ten times the backend retry base: the flat retry of a denied parent open, the slow
    /// re-confirmation of a shelter that has no sentinel, and the first stamp of that clock. At
    /// the production base it equals kFileBackendRetryCap (the static_assert beside the
    /// constants); a test that shortens the base shortens all of them together, which is why
    /// they share this one helper.
    [[nodiscard]] std::chrono::milliseconds flat_retry_interval() const noexcept {
        return 10 * backend_retry_base();
    }

    /// The ONE decision of when a member's timed re-arm is next due. `at_staging` is false when
    /// the member has just been marked unarmed (the schedule starts) and true when a re-arm job
    /// is being staged (the attempt is restamped before it runs, so a hung job or a failed
    /// staging is retried on the schedule and never at once). `attempts` is the count of failed
    /// arms in a row that the doubling reads. The class-to-kind mapping is the pure
    /// fsn::rearm_when, which names every RearmRetry class and is tested for each, at both
    /// moments, on every platform: this file is built by MSVC only, where a switch that misses an
    /// enumerator is not diagnosed at warning level 3, so the total mapping lives where a test
    /// can see it. An unscheduled member is not staged at all (its retry time is unset).
    [[nodiscard]] Clock::time_point rearm_retry_at(fsn::RearmRetry cls, bool at_staging,
                                                   unsigned attempts, Clock::time_point now) const {
        // The switch below names five kinds. MSVC at this warning level does not diagnose a
        // kind added without a case, so the count is pinned: add the case, then raise this.
        static_assert(fsn::kRearmWhenCount == 5, "rearm_retry_at must handle every RearmWhen kind");
        switch (fsn::rearm_when(cls, at_staging)) {
        case fsn::RearmWhen::Unscheduled:
            return {};
        case fsn::RearmWhen::Now:
            return now;
        case fsn::RearmWhen::Flat:
            return now + flat_retry_interval();
        case fsn::RearmWhen::Doubling:
            return now + doubled(backend_retry_base(), attempts, kFileBackendRetryCap);
        case fsn::RearmWhen::Admission:
            return fsn::gate_restamp(now, sweep_cadence());
        case fsn::RearmWhen::Count_:
            break; // not a kind
        }
        return {};
    }

    /// Record that `w` has no sentinel, why, and when a timed re-arm may try again. Scalars,
    /// one counter and one caught log line per unarmed episode. Under mu_.
    void set_sentinel_unarmed_locked(DirWatch& w, fsn::UnarmedReason reason, DWORD err,
                                     Clock::time_point now,
                                     fsn::MemberKind kind = fsn::MemberKind::Target) noexcept {
        w.sentinel_reason = reason;
        sentinel_unarmed_[static_cast<std::size_t>(reason)].fetch_add(1, std::memory_order_relaxed);
        const fsn::RearmRetry cls = fsn::rearm_retry_class(reason);
        if (cls == fsn::RearmRetry::Doubling)
            ++w.sentinel_attempts; // only a real failed arm lengthens the doubling
        w.sentinel_retry_at = rearm_retry_at(cls, false, w.sentinel_attempts, now);
        // Quiet by design: a volume root has no parent (nothing to watch), `disabled` is a test
        // control (spark_file_sentinel.hpp; the operator's switch is --spark-disable, which
        // removes the mechanism and so never reaches here), and `backlog` is reported once for
        // the whole mechanism (note_sentinel_retiring_size_locked), not once per member.
        const bool quiet = reason == fsn::UnarmedReason::Root ||
                           reason == fsn::UnarmedReason::Disabled ||
                           reason == fsn::UnarmedReason::Backlog;
        if (w.sentinel_warned || quiet)
            return;
        w.sentinel_warned = true; // one line per unarmed episode, cleared when it arms
        try {
            if (kind == fsn::MemberKind::Shelter)
                // A shelter is never covered by the periodic check (it is not a held target).
                spdlog::warn("spark_file: the shelter '{}' has no parent-directory watch ({}, "
                             "err={}); a rename of it is noticed only when one of its dependents "
                             "is re-probed, about every {} s, and no periodic check covers it",
                             ::yuzu::log_key_token(fs::path(w.dir).string()),
                             fsn::unarmed_reason_token(reason), err,
                             std::chrono::duration_cast<std::chrono::seconds>(flat_retry_interval())
                                 .count());
            else
                spdlog::warn("spark_file: '{}' has no parent-directory watch ({}, err={}); a rename "
                             "of this directory is noticed only by the periodic check, if that is on and the "
                             "directory has a file id",
                             ::yuzu::log_key_token(fs::path(w.dir).string()),
                             fsn::unarmed_reason_token(reason), err);
        } catch (...) {
        }
    }

    /// The edge warning of the sentinel retiring list (SR2-4): at the bound NEW parent watches
    /// are refused as `backlog`, which is quiet per member by design, so the mechanism says so
    /// once when the list REACHES the bound (admission resumes below it) and again only after it
    /// has fallen below half of it (the latch's re-arm point, not the admission point).
    /// Called after every change of the list. Scalars plus one caught log line. Under mu_.
    void note_sentinel_retiring_size_locked() noexcept {
        const std::size_t n = sentinel_retiring_.size();
        const fsn::RetiringEdge edge = fsn::retiring_cap_edge(sentinel_retiring_cap_latched_, n);
        sentinel_retiring_cap_latched_ = edge.latched;
        if (edge.warn) {
            sentinel_retiring_cap_warned_.fetch_add(1, std::memory_order_relaxed);
            try {
                spdlog::warn("spark_file: {} parent-directory watch slots are waiting for a "
                             "cancelled read to drain (the bound): no new parent-directory watch "
                             "is armed while {} or more are, and this line is not repeated until "
                             "the number has fallen below {} (a watched directory that needs one "
                             "rests on the periodic check, if that is on, and a shelter on its "
                             "slow re-confirmation)",
                             n, fsn::kSentinelRetiringCap, fsn::kSentinelRetiringCap / 2);
            } catch (...) {
            }
        }
    }

    /// Free a slot whose read is no longer outstanding. Under mu_.
    void drop_sentinel(ParentSentinel* s) noexcept {
        sentinel_by_id_.erase(s->id);
        if (auto it = sentinels_.find(s->map_key); it != sentinels_.end() && it->second.get() == s) {
            sentinels_.erase(it);
            return;
        }
        for (auto it = sentinel_retiring_.begin(); it != sentinel_retiring_.end(); ++it)
            if (it->get() == s) {
                sentinel_retiring_.erase(it);
                note_sentinel_retiring_size_locked();
                return;
            }
    }

    /// Retire a slot nobody is a member of any more. With a read outstanding it is cancelled
    /// and kept alive (in sentinel_retiring_, or in place if that move throws) until the
    /// completion frees it; with none it is freed now. Never waits. Under mu_.
    void retire_sentinel_locked(ParentSentinel& s) noexcept {
        if (!(s.handle && s.io_pending)) {
            drop_sentinel(&s);
            return;
        }
        s.removing = true;
        ::CancelIoEx(s.handle.get(), &s.ov);
        auto it = sentinels_.find(s.map_key);
        if (it == sentinels_.end() || it->second.get() != &s)
            return; // already in the retiring list
        try {
            sentinel_retiring_.emplace_back();                   // may throw: slot untouched
            sentinel_retiring_.back() = std::move(it->second);   // noexcept
            sentinels_.erase(it);
            note_sentinel_retiring_size_locked();
        } catch (...) {
            // Left whole in sentinels_, marked removing and cancelled; its completion frees it.
        }
    }

    /// End `w`'s membership of its sentinel slot, if it has one; retire the slot at refcount 0.
    /// Idempotent, scalar and non-throwing. Under mu_.
    void detach_sentinel_locked(DirWatch& w, fsn::MemberKind kind) noexcept {
        if (w.sentinel_id == 0)
            return;
        ParentSentinel* s = sentinel_by_id_.find(w.sentinel_id);
        w.sentinel_id = 0;
        if (!s)
            return;
        s->members.detach(w.sentinel_leaf, kind, w.map_key);
        if (s->members.empty() && !s->removing)
            retire_sentinel_locked(*s);
    }

    /// Every watch that says it is a member of slot `id` loses that membership and is marked
    /// unarmed with `reason`. Used when a slot dies or is replaced under its members. A linear
    /// scan with scalar writes only: no lookup by string, so nothing can allocate. Under mu_.
    void orphan_sentinel_members_locked(std::uint64_t id, fsn::UnarmedReason reason,
                                        Clock::time_point now) noexcept {
        for (auto& [k, w] : dirs_)
            if (w && w->sentinel_id == id) {
                w->sentinel_id = 0;
                set_sentinel_unarmed_locked(*w, reason, 0, now);
                // The slot went away under this member: whatever it would have reported from
                // here on is lost, so the directory is owed a check (and a resync on Same).
                note_sentinel_debt_locked(*w, fsn::DebtCause::Failed, now);
            }
        for (auto& [k, a] : ancestors_)
            if (a && a->sentinel_id == id) {
                a->sentinel_id = 0;
                set_sentinel_unarmed_locked(*a, reason, 0, now, fsn::MemberKind::Shelter);
                note_shelter_debt_locked(*a, now); // same reasoning, shelter side
                stamp_shelter_reconfirm_locked(*a, now);
            }
    }

    /// A slot's read is dead (it completed in error, or could not be reissued). The handle has
    /// already been reset by the caller and no I/O is outstanding, so the slot is freed here;
    /// every member becomes unarmed with a timed retry. Under mu_.
    void kill_sentinel_locked(ParentSentinel& s, Clock::time_point now) noexcept {
        sentinel_completion_failed_.fetch_add(1, std::memory_order_relaxed);
        orphan_sentinel_members_locked(s.id, fsn::UnarmedReason::ReadFailed, now);
        drop_sentinel(&s); // `s` is gone after this
    }

    /// `w` is a watched directory with a live read, no sentinel, and a timed re-arm scheduled.
    /// The wake clause uses exactly this; the launch adds the time test. Under mu_.
    [[nodiscard]] bool rearm_pending_locked(const DirWatch& w) const noexcept {
        return w.sentinel_id == 0 && !w.sentinel_call && w.sentinel_retry_at != Clock::time_point{} &&
               verify_eligible(w) && !w.path_lost && w.probe == ProbeState::Idle;
    }
    [[nodiscard]] bool rearm_due_locked(const DirWatch& w, Clock::time_point now) const noexcept {
        return rearm_pending_locked(w) && now >= w.sentinel_retry_at;
    }

    /// Stage the standalone re-arm job for `w`: a parent-only open on the re-arm lane. The retry
    /// time is restamped FIRST, on the attempt and before anything allocates, so a job that
    /// hangs or a staging that throws is retried on the schedule and never at once (the timed
    /// retry the legacy file guard lacks). Caller has pre-reserved work.probe_launches. Under mu_.
    void stage_rearm_locked(DirWatch& w, FilePassWork& work, Clock::time_point now) {
        w.sentinel_retry_at = rearm_retry_at(fsn::rearm_retry_class(w.sentinel_reason), true,
                                             w.sentinel_attempts + 1, now);
        std::wstring dirkey_copy = w.map_key;
        FileProbeJob job;
        job.dir = w.dir;
        job.parent_only = true;
        job.sentinel_open_hook = sentinel_open_hook_;
        w.sentinel_gen = ++gen_;
        work.probe_launches.push_back({std::move(dirkey_copy), w.sentinel_gen, std::move(job),
                                       DetachedLaunch::LaunchFailed, std::nullopt, false, true});
    }

    /// Consume a finished re-arm job, if any: attach the sentinel from the parent handle it
    /// brought. A successful re-arm owes the directory a check whose Same stages a resync (the
    /// directory went unwatched from above for a while); a failed one leaves the watch unarmed
    /// with its reason and its next retry, set by the attach. Under mu_.
    void harvest_rearm_locked(DirWatch& w, FilePassWork& work, Clock::time_point now) {
        if (!w.sentinel_call)
            return;
        auto r = w.sentinel_call->try_take();
        if (!r)
            return; // still running (possibly parked in its open)
        w.sentinel_call.reset();
        if (!r->has_value()) {
            sentinel_rearm_failed_.fetch_add(1, std::memory_order_relaxed);
            if (w.sentinel_id == 0)
                set_sentinel_unarmed_locked(w, fsn::UnarmedReason::Error, 0, now);
            return;
        }
        FileProbeResult res = std::move(**r);
        if (w.sentinel_id == 0 && verify_eligible(w) && !w.path_lost) {
            res.id = w.dir_id; // the identity this watch HOLDS: what a record's file id is matched to
            if (attach_sentinel_locked(w, fsn::MemberKind::Target, res, work))
                note_sentinel_debt_locked(w, fsn::DebtCause::Rearm, now);
            else
                sentinel_rearm_failed_.fetch_add(1, std::memory_order_relaxed);
        }
        if (res.parent_handle) { // not consumed: dispose off-lock when there is room
            try {
                work.old_handles.push_back(std::move(res.parent_handle));
            } catch (...) {
            }
        }
    }

    /// The 64-bit file id a notify record can carry for the object `id` names, or nullopt
    /// when the id is wider than 64 bits (matching is then by name only for that member).
    [[nodiscard]] static std::optional<std::uint64_t> member_file_id(const DirIdentity& id) noexcept {
        if (!id.valid)
            return std::nullopt;
        std::uint64_t lo = 0, hi = 0;
        std::memcpy(&lo, id.file.data(), sizeof lo);
        std::memcpy(&hi, id.file.data() + sizeof lo, sizeof hi);
        return hi == 0 ? std::optional<std::uint64_t>(lo) : std::nullopt;
    }

    /// Make `w` a member of the sentinel on its parent directory, from the parent handle the
    /// probe result `res` brought. Runs inside the commit, BEFORE the directory's own read is
    /// issued. Reuses a live slot whose identity equals the fresh parent's, replaces one whose
    /// identity differs, or arms a new slot: insert, reserve the id entry, then associate and
    /// issue, with nothing that can throw once the read is live. Any failure leaves `w` unarmed
    /// with a reason; none can fail the caller's commit (noexcept, with its own catch). Stages
    /// nothing into `work` but the disposal of the unused parent handle, so it is safe on the
    /// caller thread too. Returns whether `w` is a member of an armed slot afterwards. Under mu_.
    bool attach_sentinel_locked(DirWatch& w, fsn::MemberKind kind, FileProbeResult& res,
                                FilePassWork& work) noexcept {
        const auto now = Clock::now();
        const auto discard_parent = [&]() noexcept {
            if (!res.parent_handle)
                return;
            try {
                work.old_handles.push_back(std::move(res.parent_handle)); // closed off-lock
            } catch (...) {
                res.parent_handle.reset(); // unassociated, nothing queued: a fast close
            }
        };
        const auto refuse = [&](fsn::UnarmedReason reason, DWORD err) noexcept {
            // "consecutive": a refusal through this path for another reason ends the run. The
            // other set_sentinel_unarmed_locked callers (a failed re-arm job, a stale or an
            // orphan unarmed) do not touch the count; only an arm or this lambda zeroes it.
            w.extended_strikes = 0;
            detach_sentinel_locked(w, kind);
            discard_parent();
            set_sentinel_unarmed_locked(w, reason, err, now, kind);
            return false;
        };
        std::uint64_t reserved_id = 0;
        const std::wstring* inserted_key = nullptr;
        std::wstring pkey;
        try {
            if (!res.parent_tried || res.parent_reason != fsn::UnarmedReason::None || !res.parent_handle)
                return refuse(res.parent_reason != fsn::UnarmedReason::None ? res.parent_reason
                                                                           : fsn::UnarmedReason::Error,
                              res.parent_err);
            // A member must be verifiable: debt on a watch with no identity could never launch.
            if (kind == fsn::MemberKind::Target && !res.id.valid)
                return refuse(fsn::UnarmedReason::NoIdentity, res.err);
            const fs::path dp(w.dir);
            std::wstring pdir = dp.parent_path().wstring();
            std::wstring leaf = fold_ci(dp.filename().wstring());
            if (leaf.empty() || pdir.empty())
                return refuse(fsn::UnarmedReason::Root, 0);
            pkey = fold_ci(pdir);
            auto it = sentinels_.find(pkey);
            ParentSentinel* existing =
                (it != sentinels_.end() && it->second) ? it->second.get() : nullptr;
            const fsn::AttachDecision dec = fsn::attach_decision(
                {res.parent_id.valid, existing != nullptr, existing != nullptr && existing->removing,
                 existing != nullptr && existing->dir_id.same_as(res.parent_id),
                 !fsn::sentinel_arm_admitted(sentinel_retiring_.size())});
            if (dec.action == fsn::AttachAction::Refuse)
                return refuse(dec.reason, 0);
            const std::optional<std::uint64_t> fid = member_file_id(res.id);
            if (dec.action == fsn::AttachAction::Reuse) {
                if (w.sentinel_id != existing->id)
                    detach_sentinel_locked(w, kind); // leaving another slot (existing is not it)
                existing->members.attach(leaf, kind, w.map_key, fid);
                w.sentinel_leaf = std::move(leaf); // noexcept
                w.sentinel_id = existing->id;
                discard_parent(); // the live slot already holds this directory
            } else {
                // Read BEFORE the detach: leaving `existing` can retire it, and a slot with no
                // read outstanding is freed on the spot, so `existing` must not be dereferenced
                // after this point (CS-2). Only its id is kept, and the slot is looked up again
                // by that id below.
                const std::uint64_t old_id = existing != nullptr ? existing->id : 0;
                detach_sentinel_locked(w, kind);
                if (dec.action == fsn::AttachAction::Replace) {
                    // The slot at this path is on a DIFFERENT directory: the parent was renamed
                    // and replaced while nothing below it was held. Its remaining members are
                    // on the wrong parent too; they re-attach through their own retry.
                    orphan_sentinel_members_locked(old_id, fsn::UnarmedReason::Error, now);
                    // Still ours to retire only when the detach above did not already free it
                    // (this member was its last one and no read was outstanding) or move it to
                    // the retiring list (then retire_sentinel_locked finds it already there).
                    if (ParentSentinel* old = sentinel_by_id_.find(old_id); old != nullptr)
                        retire_sentinel_locked(*old);
                    if (auto again = sentinels_.find(pkey); again != sentinels_.end())
                        return refuse(fsn::UnarmedReason::Backlog, 0); // retired in place
                }
                if (sentinel_stage_fails(FileSentinelStage::Allocate, pdir))
                    throw std::bad_alloc();
                auto slot = std::make_unique<ParentSentinel>();
                slot->buf_bytes =
                    static_cast<DWORD>(sentinel_buffer_bytes_.load(std::memory_order_relaxed));
                slot->buf = std::make_unique<std::byte[]>(slot->buf_bytes);
                slot->dir = std::move(pdir);
                slot->map_key = pkey;
                slot->dir_id = res.parent_id;
                slot->members.attach(leaf, kind, w.map_key, fid);
                ParentSentinel* sp = slot.get();
                // Insert, then reserve the id entry, then arm: nothing below the read can throw.
                auto ins = sentinels_.try_emplace(pkey).first;
                inserted_key = &ins->first;
                if (!sentinel_by_id_.reserve_entry(sp->id, sp))
                    throw std::bad_alloc();
                reserved_id = sp->id;
                unsigned strikes_after = 0; // the member's strike count if this arm is refused
                const bool associated =
                    !sentinel_stage_fails(FileSentinelStage::Associate, sp->dir) &&
                    ::CreateIoCompletionPort(res.parent_handle.get(), iocp_.get(),
                                             static_cast<ULONG_PTR>(fsn::sentinel_key(sp->id)),
                                             0) != nullptr;
                DWORD err = associated ? 0 : ::GetLastError();
                bool queued = false;
                if (associated) {
                    sp->handle = std::move(res.parent_handle); // noexcept
                    const bool hooked = sentinel_stage_fails(FileSentinelStage::Issue, sp->dir);
                    sp->extended = read_ex_ != nullptr; // file ids when the system has them
                    DWORD first_err = 0; // the error of the failed extended issue, read BEFORE the retry
                    if (!hooked && sp->extended && sentinel_extended_fail_err_ != 0 &&
                        sentinel_extended_fail_left_ != 0) {
                        // Test seam: the extended read is refused with this error and never
                        // issued, so exactly one read is ever outstanding on this OVERLAPPED.
                        first_err = sentinel_extended_fail_err_;
                        if (--sentinel_extended_fail_left_ == 0)
                            sentinel_extended_fail_err_ = 0;
                    } else {
                        queued = !hooked && issue_sentinel_read(*sp);
                        if (!queued && !hooked && sp->extended)
                            first_err = ::GetLastError();
                    }
                    if (!queued && !hooked && sp->extended) {
                        if (kind == fsn::MemberKind::Target &&
                            fsn::extended_refusal_is_retried(first_err, w.extended_strikes)) {
                            // A resource-class refusal (memory, quota, system resources) says
                            // nothing about the filesystem, only about this moment. A plain slot
                            // is for the life of the slot and cannot see an alias rename (UP-8),
                            // so this is an ordinary failed arm: the member stays unarmed with
                            // the error and the timed retry asks for the extended read again.
                            // TARGETS ONLY: that timed re-arm is a watched directory's. A shelter
                            // has none of its own (only the slow re-confirmation while a dependent
                            // is idle, about every 300 s), and its strikes live on the shared
                            // shelter, burned by each dependent's commit with no schedule between
                            // attempts; so a shelter takes the downgrade below at once, as it did
                            // before this retry existed: a shelter has no timed re-arm of its
                            // own and its strike count is shared by every dependent's commit, so
                            // a retried refusal would leave a single-dependent shelter unarmed
                            // for the 300 s re-confirmation and let four dependents strike it
                            // out in one pass.
                            // Known residual: a watched directory A that shares the parent slot
                            // with a shelter below it is not retried if the SHELTER's attach
                            // creates the slot first (the shelter downgrades the slot to plain
                            // and the Target then reuses it): A is name-only for the life of the
                            // slot, counted by sentinel_name_only.
                            sentinel_extended_transient_.fetch_add(1, std::memory_order_relaxed);
                            err = first_err;
                            strikes_after = w.extended_strikes + 1;
                        } else {
                            // The extended read was refused (a filesystem that does not support
                            // it): fall back to plain records and name-only matching.
                            sp->extended = false;
                            queued = issue_sentinel_read(*sp);
                            if (queued)
                                note_extended_downgrade_locked(*sp, first_err);
                            else
                                err = ::GetLastError();
                        }
                    } else if (!queued) {
                        err = ::GetLastError();
                    }
                }
                if (!queued) {
                    // Nothing is outstanding: the slot (and its handle) can be dropped whole.
                    sentinel_by_id_.erase(reserved_id);
                    sentinels_.erase(ins);
                    sentinel_rearm_failed_.fetch_add(1, std::memory_order_relaxed);
                    const bool armed = refuse(fsn::UnarmedReason::Error, err); // zeroes the strikes
                    w.extended_strikes = strikes_after; // only a retried refusal keeps its count
                    return armed;
                }
                sp->io_pending = true;
                ins->second = std::move(slot); // noexcept: the live read is now map-owned
                w.sentinel_leaf = std::move(leaf);
                w.sentinel_id = sp->id;
                sentinel_armed_.fetch_add(1, std::memory_order_relaxed);
            }
        } catch (...) {
            // Allocation failed somewhere above, always BEFORE a read was issued. Undo the
            // half-made slot, make sure the member index and the watch agree, and degrade.
            if (reserved_id != 0)
                sentinel_by_id_.erase(reserved_id);
            if (inserted_key != nullptr) {
                if (auto it = sentinels_.find(*inserted_key); it != sentinels_.end() && !it->second)
                    sentinels_.erase(it);
            } else if (!pkey.empty()) {
                if (auto it = sentinels_.find(pkey); it != sentinels_.end() && !it->second)
                    sentinels_.erase(it);
            }
            sentinel_rearm_failed_.fetch_add(1, std::memory_order_relaxed);
            return refuse(fsn::UnarmedReason::Error, 0);
        }
        if (w.sentinel_reason != fsn::UnarmedReason::None && w.sentinel_warned) {
            try {
                spdlog::info("spark_file: '{}' parent-directory watch armed",
                             ::yuzu::log_key_token(fs::path(w.dir).string()));
            } catch (...) {
            }
        }
        w.sentinel_reason = fsn::UnarmedReason::None;
        w.sentinel_attempts = 0;
        w.sentinel_retry_at = {};
        w.sentinel_warned = false;
        w.extended_strikes = 0;
        return true;
    }

    /// A shelter is owed an invalidation: its name changed in its parent, or records about it
    /// may have been lost. Due at once, or when the floor carried from its dependents ends.
    /// Scalars only. Under mu_.
    void note_shelter_debt_locked(DirWatch& anc, Clock::time_point now) noexcept {
        if (!anc.shelter_debt) {
            anc.shelter_debt = true;
            anc.shelter_due_at = (std::max)(now, anc.shelter_floor_until);
        }
        sentinel_debt_created_.fetch_add(1, std::memory_order_relaxed);
    }

    /// Start (or keep) the slow re-confirmation clock of a shelter that has no sentinel. A
    /// volume root has no parent and cannot be renamed, so it needs none. Under mu_.
    void stamp_shelter_reconfirm_locked(DirWatch& anc, Clock::time_point now) noexcept {
        if (anc.sentinel_id != 0 || anc.sentinel_reason == fsn::UnarmedReason::Root) {
            anc.shelter_reconfirm_at = {};
            return;
        }
        if (anc.shelter_reconfirm_at == Clock::time_point{})
            anc.shelter_reconfirm_at = now + flat_retry_interval();
    }

    /// Attach the sentinel of shelter `anc` from the parent handle a dependent's probe result
    /// `res` brought, inside that dependent's commit. A shelter's sentinel is armed ONLY here:
    /// it never runs a job of its own. Returns whether this call took the shelter's sentinel
    /// from unarmed to armed, or onto a different slot: the caller then owes one more probe of
    /// the committing dependent, because the shelter may have been renamed between the probe's
    /// opens and this arm, and a shelter found "the same" by path and by a stale identity gets
    /// no confirmation otherwise. Under mu_.
    [[nodiscard]] bool attach_shelter_sentinel_locked(DirWatch& anc, FileProbeResult& res,
                                                      FilePassWork& work) noexcept {
        const std::uint64_t before = anc.sentinel_id;
        const bool armed = attach_sentinel_locked(anc, fsn::MemberKind::Shelter, res, work);
        stamp_shelter_reconfirm_locked(anc, Clock::now());
        return armed && anc.sentinel_id != before;
    }

    /// A debt-creating fact for a watched directory. Scalars only. Under mu_.
    void note_sentinel_debt_locked(DirWatch& w, fsn::DebtCause cause, Clock::time_point now) noexcept {
        fsn::note_debt(w.debt, cause, now, sentinel_floor());
        sentinel_debt_created_.fetch_add(1, std::memory_order_relaxed);
    }

    /// The watched directory that is member {Target, map_key} of slot `id`, or null. A linear
    /// scan on purpose: dirs_ is keyed by std::wstring, and a lookup by a borrowed view would
    /// have to build a string (an allocation the noexcept completion handler may not make).
    /// Reached only for a record that names a member, which is rare. Under mu_.
    [[nodiscard]] DirWatch* sentinel_target_locked(std::uint64_t id, std::wstring_view map_key) noexcept {
        for (auto& [k, w] : dirs_)
            if (w && w->sentinel_id == id && std::wstring_view(w->map_key) == map_key)
                return w.get();
        return nullptr;
    }

    /// One record read from a slot's buffer: every member it names (by folded leaf, or by file
    /// id when the record carries one) is owed a check. Returns whether the record gave a sweep
    /// pass something new to do (see the comment at the match): not merely whether it named a
    /// member. A record naming no member changes nothing. Under mu_.
    [[nodiscard]] bool note_sentinel_record_locked(ParentSentinel& s, std::wstring_view folded_leaf,
                                                   std::optional<std::uint64_t> file_id,
                                                   Clock::time_point now) noexcept {
        bool changed = false;
        const fsn::MatchCount m = s.members.for_match(
            folded_leaf, file_id, [&](fsn::MemberKind kind, std::wstring_view map_key) noexcept {
                // `changed` means a sweep pass has something NEW to do: debt that was not owed
                // before (its due time is a new wake), or a retry that moved. A record for a
                // member that is already owed adds a generation the check in flight or the next
                // one covers, and moves no wake: a pass for it is pure cost, and anyone with
                // create or rename rights in the parent can send such records (PF-1, SG-4).
                if (kind == fsn::MemberKind::Shelter) {
                    for (auto& [k, a] : ancestors_)
                        if (a && a->sentinel_id == s.id && std::wstring_view(a->map_key) == map_key) {
                            if (!a->shelter_debt)
                                changed = true;
                            note_shelter_debt_locked(*a, now);
                        }
                    return;
                }
                if (DirWatch* w = sentinel_target_locked(s.id, map_key)) {
                    if (!fsn::owed(w->debt))
                        changed = true;
                    note_sentinel_debt_locked(*w, fsn::DebtCause::Event, now);
                    // A record naming a LOST directory: something happened at its name, so the
                    // re-establishment retry is pulled forward instead of waiting out its 30 s
                    // (or damped) schedule. At most one pulled retry per floor per watch, and
                    // each pull needs a new record, so it is not self-sustaining.
                    if (w->loss_episode) {
                        if (w->probe == ProbeState::Deferred) {
                            if (fsn::pull_retry(w->debt, now, sentinel_floor(), w->next_retry_at)) {
                                sentinel_retry_pulled_.fetch_add(1, std::memory_order_relaxed);
                                changed = true; // the retry's due time moved: the wake changes
                            }
                        } else if (w->path_lost) {
                            if (!w->debt.pull_pending)
                                changed = true; // work for the drain's completion to serve
                            w->debt.pull_pending = true; // the cancelled read has not drained yet
                        }
                    }
                }
            });
        if (m.total != 0)
            sentinel_records_matched_.fetch_add(1, std::memory_order_relaxed);
        if (m.id_only != 0) // reached by identity under another name (an alias report)
            sentinel_records_matched_id_only_.fetch_add(m.id_only, std::memory_order_relaxed);
        return changed;
    }

    /// Records may have been lost for slot `s` (an overflow, a malformed buffer, a record that
    /// could not be attributed): every member is owed a check. Returns whether any member's
    /// state changed. Scalar writes only. Under mu_.
    [[nodiscard]] bool note_sentinel_overflow_locked(ParentSentinel& s, Clock::time_point now) noexcept {
        sentinel_overflows_.fetch_add(1, std::memory_order_relaxed);
        bool changed = false;
        for (auto& [k, w] : dirs_)
            if (w && w->sentinel_id == s.id) {
                note_sentinel_debt_locked(*w, fsn::DebtCause::Overflow, now);
                changed = true;
            }
        for (auto& [k, a] : ancestors_)
            if (a && a->sentinel_id == s.id) {
                note_shelter_debt_locked(*a, now);
                changed = true;
            }
        return changed;
    }

    /// Handle one dequeued completion of a sentinel slot, named by its tagged key. Runs before
    /// any FilePassWork exists and cannot throw: the leaf of each record is folded into a fixed
    /// stack buffer and looked up through a transparent hash, with no allocation on that path.
    /// The one exception is the kill path (a read that completed in error or could not be
    /// reissued), which logs one warning PER MEMBER of the slot through spdlog inside a
    /// try/catch (set_sentinel_unarmed_locked, from orphan_sentinel_members_locked): that call may
    /// allocate, and a throw from it is swallowed. Parse always
    /// precedes the reissue, because the reissue hands the same buffer back to the kernel.
    /// Returns whether a sweep pass has something new to do (false: back to the wait, no pass):
    /// debt that newly became owed, a retry that moved, a slot that died, or a failed reissue; a
    /// record for a member that was already owed does not count. Under mu_.
    [[nodiscard]] bool handle_sentinel_completion_locked(std::uint64_t key, bool ok,
                                                         DWORD bytes) noexcept {
        ParentSentinel* s = sentinel_by_id_.resolve_key(key);
        if (s == nullptr) {
            // No such slot: counted and dropped. With a pointer key this would be a stale cast.
            sentinel_stray_completion_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        s->io_pending = false; // consumed, whatever happens next (stop() must not wait for it)
        if (s->removing) {
            drop_sentinel(s); // its cancelled read drained: free it now
            return false;
        }
        if (stop_.load(std::memory_order_acquire))
            return false; // stop() cancels, reaps and clears what is left
        const auto now = Clock::now();
        if (!ok) {
            s->handle.reset(); // the completion WAS the outstanding I/O
            kill_sentinel_locked(*s, now);
            return true;
        }
        bool changed = false;
        if (bytes == 0) {
            changed = note_sentinel_overflow_locked(*s, now); // the kernel dropped records
        } else {
            const auto layout = s->extended ? fsn::NotifyLayout::Extended : fsn::NotifyLayout::Plain;
            const std::span<const std::byte> buf(s->buf.get(), (std::min)(bytes, s->buf_bytes));
            bool unattributable = false;
            const fsn::WalkResult wr =
                fsn::walk_notify_records(buf, layout, [&](const fsn::NotifyRecord& rec) noexcept {
                    sentinel_records_.fetch_add(1, std::memory_order_relaxed);
                    std::array<wchar_t, fsn::kMaxLeafUnits> raw;
                    std::array<wchar_t, fsn::kMaxLeafUnits * 2> folded;
                    const std::size_t n = fsn::copy_name_units(rec.name, std::span<wchar_t>(raw));
                    int m = 0;
                    if (n != fsn::kNameDoesNotFit && n != 0)
                        m = ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, raw.data(),
                                            static_cast<int>(n), folded.data(),
                                            static_cast<int>(folded.size()), nullptr, nullptr, 0);
                    if (m <= 0) {
                        unattributable = true; // too long, empty, or the fold failed
                        return;
                    }
                    const std::optional<std::uint64_t> fid =
                        rec.has_file_id ? std::optional<std::uint64_t>(rec.file_id) : std::nullopt;
                    if (note_sentinel_record_locked(
                            *s, std::wstring_view(folded.data(), static_cast<std::size_t>(m)), fid,
                            now))
                        changed = true;
                });
            if (wr.end != fsn::WalkEnd::Clean || unattributable)
                changed = note_sentinel_overflow_locked(*s, now) || changed; // records may be lost
        }
        const bool reissued =
            !sentinel_stage_fails(FileSentinelStage::Reissue, s->dir) && issue_sentinel_read(*s);
        if (!reissued) {
            s->handle.reset(); // no I/O outstanding
            kill_sentinel_locked(*s, now);
            return true;
        }
        s->io_pending = true;
        return changed;
    }

    /// Walk the FILE_NOTIFY_INFORMATION records in `bytes` and stage an Emit
    /// notice for each spark key whose filename changed. `bytes == 0` =
    /// buffer overflow: fire EVERY key in the dir (never miss one). Under mu_.
    void stage_fire_locked(DirWatch& w, DWORD bytes, FilePassWork& work) {
        std::size_t n = 0;
        for (auto& [fname, keys] : w.keys)
            n += keys.size();
        work.notices.reserve(work.notices.size() + n);
        if (bytes == 0) {
            for (auto& [fname, keys] : w.keys)
                for (const auto& k : keys)
                    work.notices.push_back({FilePassWork::Notice::Kind::Emit, k, false, "", 0,
                                            w.map_key, &w, false, key_gen_for(k)});
            return;
        }
        std::size_t off = 0;
        for (;;) {
            if (off + offsetof(FILE_NOTIFY_INFORMATION, FileName) > bytes)
                break;
            const auto* info = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(w.buf + off);
            const std::size_t name_bytes = info->FileNameLength;
            if (off + offsetof(FILE_NOTIFY_INFORMATION, FileName) + name_bytes > bytes)
                break;
            const std::wstring fname =
                fold_ci(std::wstring_view(info->FileName, name_bytes / sizeof(WCHAR)));
            auto fi = w.keys.find(fname);
            if (fi != w.keys.end())
                for (const auto& k : fi->second)
                    work.notices.push_back({FilePassWork::Notice::Kind::Emit, k, false, "", 0,
                                            w.map_key, &w, false, key_gen_for(k)});
            if (info->NextEntryOffset == 0)
                break;
            off += info->NextEntryOffset;
        }
    }

    /// Stage a synthetic (resync) Emit for every key currently in `w.keys`,
    /// clearing needs_resync (restored later, on the same epoch, only if the
    /// submit itself throws — see publish_pass_locked()). Under mu_.
    void stage_resync_emit_locked(DirWatch& w, FilePassWork& work) {
        std::size_t n = 0;
        for (auto& [fname, keys] : w.keys)
            n += keys.size();
        work.notices.reserve(work.notices.size() + n);
        for (auto& [fname, keys] : w.keys)
            for (const auto& k : keys)
                work.notices.push_back({FilePassWork::Notice::Kind::Emit, k, false, "",
                                        w.resync_epoch, w.map_key, &w, true, key_gen_for(k)});
        w.needs_resync = false;
        w.resync_dispatch_in_flight = true; // cleared by reconcile_notice_outcomes_locked/
                                            // restore_unattempted_notices_locked once this
                                            // batch's outcome is known
        synthetic_fires_.fetch_add(1, std::memory_order_relaxed);
    }

    /// Drop `dependent`'s dependency on its current ancestor shelter (if
    /// any); tear the ancestor down when no absent dir still needs it (S1).
    /// Unchanged in SHAPE from the pre-PR-B2 release_ancestor() — every
    /// ancestor slot this mechanism creates always has a live read issued at
    /// creation, so the `handle && io_pending` guard below is the ordinary
    /// case, not defensive dead code. Under mu_.
    void release_ancestor_locked(DirWatch& dependent) {
        if (dependent.ancestor_key.empty())
            return;
        auto it = ancestors_.find(dependent.ancestor_key);
        dependent.ancestor_key.clear();
        if (it == ancestors_.end())
            return;
        if (--it->second->refcount > 0)
            return;
        detach_sentinel_locked(*it->second, fsn::MemberKind::Shelter); // before the retire below
        if (it->second->handle && it->second->io_pending) {
            it->second->removing = true;
            cancel_read_locked(*it->second);
            try {
                push_retiring(it->second);
            } catch (...) {
                return; // left whole in ancestors_ (already removing+cancelled) for
                       // drop_watch() to reclaim when the aborted completion drains
            }
        }
        ancestors_.erase(it);
    }

    /// `w` (a real dir) probed to Target mode. Install the new handle only
    /// AFTER both the IOCP association and the first read succeed — every
    /// risky OS call runs against a LOCAL handle first; nothing that can
    /// throw runs between a successfully-issued read and this dir taking
    /// ownership of it (so a throw can never leave a live, kernel-owned read
    /// pointing at storage this function is about to abandon). Returns false
    /// if it degraded into a scheduled retry instead (already routed through
    /// fail_backend_locked/defer_backend_retry_locked, per `report_health` —
    /// the caller must not also touch backend_attempts/grace on that path).
    /// `report_health` (default true): false for exactly one caller — watch()'s
    /// own fast-resolve-inside-the-caller-window branch (Decision #3), whose
    /// local FilePassWork is never flushed through run_off_lock, so a Fault
    /// notice staged here would be silently lost, not merely delayed, AND
    /// would wrongly pre-stamp health_reported_faulted == health_desired_
    /// faulted, permanently suppressing the real edge once a dispatched pass
    /// finally does observe it (#2012/#3840 review finding 7). Under mu_.
    [[nodiscard]] bool attach_dir_locked(DirWatch& w, FileProbeResult& res, FilePassWork& work,
                                         bool report_health = true) {
        // Installing a new handle over one with a read still outstanding would
        // free storage the kernel may still write into. Every path that reaches a
        // commit has already consumed the old read's completion (and reset the
        // handle); a path-lost watch is drained by process_completion_locked
        // BEFORE its Deferred probe can commit (#5719 item 5).
        assert(!(w.handle && w.io_pending));
        if (attach_fail_hook_ && attach_fail_hook_(w.dir)) {
            // Test seam: model the real CreateIoCompletionPort/
            // ReadDirectoryChangesW calls failing without making them, with
            // no handle ever associated — leaves exactly the state the
            // first `if` below would on a genuine failure. `res` still holds
            // a real, valid (if now-unwanted) unassociated handle — stage it
            // through work.dead_results like every other failure branch
            // below, rather than relying on implicit stack-unwind timing.
            work.dead_results.push_back(std::move(res));
            if (report_health)
                fail_backend_locked(w, "IOCP associate failed (test)", 0, work);
            else
                defer_backend_retry_locked(w, "IOCP associate failed (test)", 0);
            return false;
        }
        DirHandle new_handle = std::move(res.handle);
        if (!::CreateIoCompletionPort(new_handle.get(), iocp_.get(), reinterpret_cast<ULONG_PTR>(&w),
                                      0)) {
            const DWORD err = ::GetLastError();
            work.dead_results.push_back(std::move(res));
            if (report_health)
                fail_backend_locked(w, "IOCP associate failed", err, work);
            else
                defer_backend_retry_locked(w, "IOCP associate failed", err);
            return false; // new_handle destructs here — never associated, safe
        }
        const bool queued = ::ReadDirectoryChangesW(new_handle.get(), w.buf, sizeof(w.buf), FALSE,
                                                    kFilter, nullptr, &w.ov, nullptr) != 0;
        if (!queued) {
            const DWORD err = ::GetLastError();
            work.dead_results.push_back(std::move(res));
            if (report_health)
                fail_backend_locked(w, "ReadDirectoryChangesW failed", err, work);
            else
                defer_backend_retry_locked(w, "ReadDirectoryChangesW failed", err);
            return false; // associated but no I/O was ever queued — safe
        }
        // Live I/O now outstanding against w.ov/w.buf under new_handle's
        // value — nothing below may throw before ownership transfers to `w`
        // (capacity pre-reserved by the per-pass top-of-loop reserve() calls;
        // see run()'s own comment).
        if (w.handle)
            work.old_handles.push_back(std::move(w.handle)); // nothrow given the reservation
        w.handle = std::move(new_handle);
        w.io_pending = true;
        w.dir_id = res.id; // scalars: the identity this handle was opened on (#5719 item 5)
        if (!w.dir_id.valid) {
            try {
                spdlog::info("spark_file: '{}' path verification unavailable: no usable directory "
                             "identity ({}, err={}); a rename of this directory will not be detected",
                             ::yuzu::log_key_token(fs::path(w.dir).string()), res.stage, res.err);
            } catch (...) {
            }
        }
        release_ancestor_locked(w); // drop the (no longer needed) shelter dependency, if any —
                                    // never touches w.handle/w.ov/w.buf, so safe to run after
        w.confirmation_due = false;
        return true;
    }

    /// `w` (a real dir) probed to Ancestor mode: `res` carries an
    /// already-opened, unassociated handle for `res.resolved_dir`. Reuse a
    /// live ancestor slot for that exact path if one exists; otherwise
    /// associate + arm `res.handle` as a new slot. `report_health`: threaded
    /// through to create_ancestor_from_probe_locked — see attach_dir_locked's
    /// doc comment for the one caller that passes false. Under mu_.
    [[nodiscard]] bool attach_ancestor_locked(DirWatch& w, FileProbeResult& res, FilePassWork& work,
                                              bool report_health = true) {
        if (w.handle)
            work.old_handles.push_back(std::move(w.handle)); // defensive; shouldn't normally be
                                                              // engaged here
        std::wstring akey = fold_ci(res.resolved_dir);
        // Captured BEFORE any reassignment below (Gap-3 fix): true iff `w`
        // was ALREADY sheltered by this exact ancestor before this commit —
        // the STABLE case. invalidate_ancestor_locked/release_ancestor_locked
        // always clear a dependent's ancestor_key on teardown, so a stale key
        // surviving a real slot recreation is not reachable here — plain
        // string identity is sufficient.
        bool same_shelter = (w.ancestor_key == akey);
        // The identity guard (#7877 F2). A shelter slot is found by its PATH, but its handle
        // follows the directory through a rename: after the shelter is renamed away and another
        // directory is created at its path, the slot at this key watches the WRONG directory,
        // and the path alone would say "same shelter" and discard the fresh handle. When the
        // slot's identity and the fresh handle's identity are both known and DIFFER, the slot is
        // stale: invalidate it (every dependent re-probes) and build a fresh slot from the
        // handle in hand. When either identity is unknown the path-string rule stands.
        if (auto stale = ancestors_.find(akey);
            stale != ancestors_.end() && stale->second && !stale->second->removing &&
            stale->second->dir_id.valid && res.id.valid && !stale->second->dir_id.same_as(res.id)) {
            invalidate_ancestor_locked(*stale->second); // clears w.ancestor_key too, if it pointed here
            same_shelter = false;
        }
        if (w.ancestor_key != akey)
            release_ancestor_locked(w);
        bool shelter_newly_armed = false;
        const auto carry_floor = [&](DirWatch& anc) noexcept {
            // A dependent whose last shelter was invalidated by the sentinel carries the floor
            // into whichever shelter it lands on.
            if (w.shelter_inval_at != Clock::time_point{})
                anc.shelter_floor_until =
                    (std::max)(anc.shelter_floor_until, w.shelter_inval_at + sentinel_floor());
        };
        if (w.ancestor_key == akey) {
            // Already sheltered here. The fresh probe still brought a parent handle: arm (or
            // re-check) this shelter's sentinel from it before the duplicate is discarded.
            if (auto same = ancestors_.find(akey); same != ancestors_.end() && same->second) {
                shelter_newly_armed = attach_shelter_sentinel_locked(*same->second, res, work);
                carry_floor(*same->second);
            }
            work.dead_results.push_back(std::move(res)); // duplicate handle — already sheltered here
        } else {
            auto ait = ancestors_.find(akey);
            if (ait != ancestors_.end() && ait->second && !ait->second->removing &&
                ait->second->io_pending) {
                // Move-assign (nothrow — `akey` is a local, owned value) BEFORE
                // bumping refcount: a copy-assign here could throw and leave the
                // refcount incremented with no dependent actually pointing at it
                // (the same trap-table line-626 hazard create_ancestor_from_
                // probe_locked's own ordering closes — this reuse path had it
                // open).
                shelter_newly_armed = attach_shelter_sentinel_locked(*ait->second, res, work);
                carry_floor(*ait->second);
                work.dead_results.push_back(std::move(res));
                w.ancestor_key = std::move(akey);
                ait->second->refcount++;
            } else {
                if (ait != ancestors_.end() && ait->second) {
                    if (ait->second->dead_pending_invalidate) {
                        // This ancestor is marked dead (unwind_pass_locked's
                        // allocation-free recovery marker, #2012/#3840
                        // review finding 2) but hasn't been swept yet.
                        // Invalidate it NOW instead of bare-erasing below: a
                        // bare erase would leave every OTHER dependent still
                        // pointing at `akey` (not just `w`, which is about
                        // to get a fresh slot below) aliasing whatever fresh
                        // ancestor create_ancestor_from_probe_locked creates
                        // at the same key string, silently corrupting ITS
                        // refcount the next time one of them calls
                        // release_ancestor_locked/invalidate_ancestor_locked
                        // (review finding 2's race-window addendum).
                        // invalidate_ancestor_locked erases `ait` itself
                        // (dead_pending_invalidate implies no live I/O, so
                        // its own torn_down path erases unconditionally).
                        invalidate_ancestor_locked(*ait->second);
                    } else {
                        // A zombie, or an unexpected live-but-idle slot: drain it
                        // via the same path any other cancelled watch uses, free
                        // the key, and create a fresh one below.
                        bool erase_now = true;
                        detach_sentinel_locked(*ait->second, fsn::MemberKind::Shelter);
                        if (ait->second->removing || ait->second->io_pending) {
                            try {
                                push_retiring(ait->second);
                            } catch (...) {
                                // MUST NOT erase below on this path: push_retiring's
                                // own contract leaves `ait->second` UNTOUCHED on a
                                // throw (still owning a possibly-live-I/O DirWatch) —
                                // erasing it here would be exactly the
                                // destroy-while-the-kernel-may-still-write-into-it
                                // hazard #2839 exists to prevent. Leave it whole,
                                // already removing+cancelled if it was live, for
                                // drop_watch() to reclaim when the completion drains.
                                erase_now = false;
                            }
                        }
                        if (erase_now)
                            ancestors_.erase(ait);
                    }
                }
                if (!create_ancestor_from_probe_locked(w, akey, res, work, report_health))
                    return false; // already routed through fail_backend_locked/
                                  // defer_backend_retry_locked, per report_health
            }
        }
        if (shelter_newly_armed) {
            // "Same shelter" and "sentinel newly armed" are two separate facts (#7877 F2). This
            // commit just armed (or replaced) the shelter's sentinel AFTER the probe opened the
            // shelter: a rename in between is on no record, and the path and a stale identity
            // both still say "same". One more probe, started now that the read is live, sees
            // it; the reappearance latch makes a resulting Target commit fire. It cannot
            // perpetuate: the follow-up probe finds the slot armed with an equal identity, which
            // is a reuse and no transition.
            w.confirmation_due = true;
            w.probe_is_reappearance = true;
        }
        if (!same_shelter)
            w.confirmation_due = true; // re-probe the target once more shortly, independent
                                       // of health — the shelter-confirmation loop
                                       // (sweep_probes_locked) clears this flag right before
                                       // staging that one probe; a NEW or CHANGED shelter
                                       // (same_shelter == false) re-arms it here, a STABLE one
                                       // (same_shelter == true — this commit IS the owed
                                       // confirmation landing, or a routine re-attach with
                                       // nothing new) leaves it cleared, so a stable
                                       // relationship confirms once and stops rather than
                                       // re-arming every pass (#2012/#3840 gap-3 fix — this
                                       // used to be unconditional).
        return true;
    }

    /// Bootstrap a brand-new ancestor slot directly from a dependent's own
    /// probe result. Insert-then-arm (#2012/#3840 review finding 1): `akey`
    /// is reserved a STABLE map slot in `ancestors_` FIRST — before ANY OS
    /// call — so `slot` below is a reference into the map from the moment it
    /// exists, address-stable regardless of a LATER rehash. This restores
    /// the pre-PR-B2 shape (`auto& slot = ancestors_[akey];`, armed in
    /// place) and matches attach_dir_locked()'s reasoning: nothing that can
    /// throw ever runs between a successfully-issued read and the object it
    /// was issued against taking stable ownership. The OLD shape (build
    /// `slot` fully off-map, `ancestors_.emplace()` it LAST, after the read
    /// was already live) relied on the standard's unordered-map "insertion
    /// has no effect on failure" guarantee to mean "slot is safely
    /// reclaimable on a throw" — that guarantee actually means the opposite:
    /// a failed emplace destroys the moved-from node, including a DirWatch
    /// the kernel may still be writing into (the exact #2839 UAF class).
    /// `report_health`: see attach_dir_locked's doc comment for the one
    /// caller that passes false. Under mu_.
    [[nodiscard]] bool create_ancestor_from_probe_locked(DirWatch& w, const std::wstring& akey,
                                                         FileProbeResult& res, FilePassWork& work,
                                                         bool report_health = true) {
        auto fail = [&](const char* reason, DWORD err) {
            work.dead_results.push_back(std::move(res));
            if (report_health)
                fail_backend_locked(w, reason, err, work);
            else
                defer_backend_retry_locked(w, reason, err);
            return false;
        };
        std::wstring akey_for_dependent;
        try {
            akey_for_dependent = akey; // throwing string work — nothing committed yet
        } catch (...) {
            return fail("ancestor bookkeeping allocation failed", 0);
        }
        // Reserve the map slot BEFORE any OS call — see this function's own
        // doc comment above.
        std::unique_ptr<DirWatch>* slot_ptr = nullptr;
        try {
            if (ancestor_insert_fail_hook_)
                ancestor_insert_fail_hook_(res.resolved_dir); // test seam: models try_emplace's
                                                               // own bad_alloc/rehash failure
            auto [it, inserted] = ancestors_.try_emplace(akey);
            if (!inserted && it->second) {
                // Caller contract defense: attach_ancestor_locked() must
                // already have invalidated/erased any stale entry for
                // `akey` (including a dead_pending_invalidate-marked one —
                // see its own doc comment) before calling here. A live slot
                // surviving to this point means something upstream didn't —
                // refuse rather than silently clobber a possibly-live
                // registration.
                return fail("ancestor bookkeeping: unexpected live slot", 0);
            }
            slot_ptr = &it->second;
        } catch (...) {
            return fail("ancestor bookkeeping allocation failed", 0);
        }
        auto& slot = *slot_ptr; // reference into the map; address-stable across rehash
        try {
            slot = std::make_unique<DirWatch>();
            slot->dir = res.resolved_dir;
            slot->map_key = akey;
            slot->dir_id = res.id; // scalars: the identity this shelter's handle was opened on
        } catch (...) {
            ancestors_.erase(akey); // nothing armed yet — safe to discard whole
            return fail("ancestor bookkeeping allocation failed", 0);
        }
        // The shelter's sentinel first (#7877 F2): its read is issued before the shelter's own.
        // A new shelter always owes its dependent a confirmation probe (below, via
        // attach_ancestor_locked), which runs after both reads are live.
        (void)attach_shelter_sentinel_locked(*slot, res, work);
        if (w.shelter_inval_at != Clock::time_point{})
            slot->shelter_floor_until = w.shelter_inval_at + sentinel_floor();
        DirHandle new_handle = std::move(res.handle);
        if (!::CreateIoCompletionPort(new_handle.get(), iocp_.get(),
                                      reinterpret_cast<ULONG_PTR>(slot.get()), 0)) {
            const DWORD err = ::GetLastError();
            detach_sentinel_locked(*slot, fsn::MemberKind::Shelter);
            ancestors_.erase(akey); // handle never associated — nothing live; safe
            return fail("ancestor IOCP associate failed", err);
        }
        const bool queued = ::ReadDirectoryChangesW(new_handle.get(), slot->buf, sizeof(slot->buf),
                                                    FALSE, kFilter, nullptr, &slot->ov, nullptr) != 0;
        if (!queued) {
            const DWORD err = ::GetLastError();
            detach_sentinel_locked(*slot, fsn::MemberKind::Shelter);
            ancestors_.erase(akey); // associated but no I/O was ever queued — safe
            return fail("ancestor ReadDirectoryChangesW failed", err);
        }
        // Live I/O now outstanding against slot->ov/slot->buf — `slot` is
        // already map-owned and address-stable, so nothing below can destroy
        // it out from under the kernel.
        slot->handle = std::move(new_handle);
        slot->io_pending = true;
        slot->refcount = 1;
        w.ancestor_key = std::move(akey_for_dependent);
        return true;
    }

    /// A probe result for a LIVE real dir `w` (already matched by pointer
    /// identity + generation by the caller). Routes to attach_dir_locked()
    /// (Target) or attach_ancestor_locked() (Ancestor). `report_health`
    /// (default true): false for exactly one caller — see attach_dir_locked's
    /// doc comment (#2012/#3840 review finding 7). Under mu_.
    void commit_probe_locked(DirWatch& w, FileProbeResult res, FilePassWork& work,
                             bool report_health = true) {
        w.probe = ProbeState::Idle;
        w.call.reset();
        // A commit supersedes everything a verification knew: any outstanding or
        // staged verify belonged to the previous handle (verify_gen), a lost path
        // has been drained (or abandoned with the old handle), and the next
        // verification is due a full interval after this establishment.
        w.verify_call.reset();
        w.verify_gen = ++gen_;
        w.path_lost = false;
        w.unverifiable_streak = 0;
        w.last_verify_at = Clock::now();
        w.verified_at = w.last_verify_at;  // age of a fresh establishment
        w.verify_wait_since = {};
        w.verify_starved = false;
        w.verify_is_sentinel = false;
        w.debt_wait_since = {};
        w.debt_starved = false;
        fsn::harvest_dropped(w.debt);      // the dropped check settles nothing: a commit never settles debt
        w.verified_since_commit = false;   // lost_flaps (the damping seed) is deliberately NOT reset here
        const bool was_reappearance = w.probe_is_reappearance;
        bool committed = false;
        try {
            if (commit_attach_fail_hook_)
                commit_attach_fail_hook_(w.dir); // test seam: may throw to model an allocation
                                                  // failing inside attach_*_locked's own early,
                                                  // pre-OS-call work
            // The parent watch first (#7877 F2): its read is issued BEFORE the directory's own
            // read below. A failure there is state on the watch (unarmed, with a reason) and
            // never fails this commit. An Ancestor-mode commit holds no directory of its own.
            if (res.mode == WatchMode::Target)
                attach_sentinel_locked(w, fsn::MemberKind::Target, res, work);
            else {
                detach_sentinel_locked(w, fsn::MemberKind::Target);
                fsn::settle_detached(w.debt); // no directory handle of its own left to check
            }
            committed = res.mode == WatchMode::Target
                           ? attach_dir_locked(w, res, work, report_health)
                           : attach_ancestor_locked(w, res, work, report_health);
        } catch (...) {
            detach_sentinel_locked(w, fsn::MemberKind::Target); // no directory handle was installed
            // w.probe/w.call were already reset to Idle/empty above, before
            // attach_*_locked's OWN fallible work (e.g. attach_ancestor_
            // locked's fold_ci(res.resolved_dir)) had a chance to run — a
            // throw here would otherwise leave the watch looking fully at
            // rest with the just-consumed discovery result silently
            // dropped and no owner left for establishment (#2012/#3840
            // review, round-3 table opine). Route it through the same
            // graceful-degrade path attach_*_locked's own internal
            // OS-failure branches already use, so establishment keeps a
            // scheduled retry instead of vanishing. `res` is disposed
            // off-lock like every other discard in this file, not
            // destroyed here under mu_.
            work.dead_results.push_back(std::move(res));
            if (report_health)
                fail_backend_locked(w, "commit allocation failed", 0, work);
            else
                defer_backend_retry_locked(w, "commit allocation failed", 0);
            return;
        }
        if (!committed) {
            detach_sentinel_locked(w, fsn::MemberKind::Target); // no directory handle was installed
            return; // attach_*_locked already routed this through fail_backend_locked
        }
        w.loss_episode = false; // the episode ends at a successful commit, in either mode
        w.debt.pull_pending = false;
        w.committed_at = Clock::now();
        w.backend_attempts = 0;
        w.admission_attempts = 0;
        w.grace_counted = false;
        // The one positive coverage site: Target mode has live OS-level
        // notification coverage, Ancestor mode does not (it watches an
        // ancestor for the target's appearance, not the target itself) -
        // unconditional gate on res.mode alone, never special-cased
        // away for Ancestor: a Target -> Ancestor transition (the target was
        // deleted; the re-probe resolved to a shelter) is a real coverage
        // loss that must overwrite whatever Notification the engine has
        // cached. Also covers the "already sheltered here" duplicate-handle
        // branch inside attach_ancestor_locked (still Ancestor mode, still
        // correctly None) and an Ancestor -> Ancestor shelter CHANGE.
        mark_coverage_locked(w, res.mode == WatchMode::Target ? SparkCoverage::Notification
                                                               : SparkCoverage::None);
        if (res.mode == WatchMode::Target) {
            w.probe_is_reappearance = false;
            if (was_reappearance) {
                w.needs_resync = true;
                w.resync_epoch = ++resync_epoch_;
            }
        }
        // The confirming check (#7877 F2). The sentinel read was issued before this directory's
        // own read, but the detached probe opened the directory earlier still: a rename in
        // between is on no record. So every arm inside a commit owes ONE identity check,
        // launched after both reads are live. It is noted BEFORE every call below that can
        // throw (the health edge and the resync staging both allocate), so a throw in either
        // leaves the debt owed and the sweep serves it (UP-1: it used to sit after the health
        // edge, and a throw there left a committed, armed directory with no debt). Its inputs
        // are final here: `needs_resync` was set just above for a reappearance and nothing
        // below changes it before the resync is staged. A resync this commit owes is
        // dispatched after every earlier record either way, by this commit or by the sweep's
        // retry, so it covers them.
        if (res.mode == WatchMode::Target && w.sentinel_id != 0) {
            fsn::note_establish(w.debt, Clock::now(), sentinel_floor(), w.needs_resync);
            sentinel_debt_created_.fetch_add(1, std::memory_order_relaxed);
        }
        // fault_reason is still the reason stamped at detection here (static literals, so a
        // pointer compare); read BEFORE the clear below overwrites it. Damping scope: a failed
        // re-establishment (fail_backend_locked replaced the reason) or an Ancestor shelter
        // commit (health cleared here, so the later reappearance commit finds it clear) makes
        // the NEXT commit read false and restarts the run; that only under-damps (see the
        // banner at the verification section).
        w.after_loss_commit = w.health_desired_faulted && (w.fault_reason == kReasonPathLost ||
                                                           w.fault_reason == kReasonUnverifiable);
        if (w.health_desired_faulted) {
            w.health_desired_faulted = false;
            w.fault_reason = "recovered";
            check_health_edge_locked(w, work);
        }
        if (w.needs_resync)
            stage_resync_emit_locked(w, work);
    }

    /// Classify a resolved probe result and commit/defer accordingly.
    /// `report_health` (default true): whether a failure here also stages +
    /// reports a health-fault edge via fail_backend_locked. false is used
    /// exactly once — by watch()'s own immediate-result branch (Decision #3,
    /// this file's header comment rule 6) — whose local FilePassWork is
    /// never flushed through run_off_lock, so a notice staged there would be
    /// silently lost rather than merely delayed; the health-grace timer
    /// (already running from `accepted_at`) reports the same edge correctly,
    /// through run()'s own dispatch, if establishment is still unhealthy by
    /// its next sweep pass. Under mu_.
    void resolve_probe_locked(DirWatch& w, DetachedResult<FileProbeResult> r, FilePassWork& work,
                              bool report_health = true) {
        if (r.has_value() && r->ok) {
            commit_probe_locked(w, std::move(*r), work, report_health);
            return;
        }
        const char* reason = "file establishment failed";
        DWORD err = 0;
        const bool has_result = r.has_value();
        const char* stage_for_log = "";
        if (!has_result) {
            reason = r.error() == DetachedCallError::WorkerThrew ? "file discovery probe threw"
                                                                 : "file probe result could not be "
                                                                   "boxed";
        } else {
            // `r->stage` is always a string literal (see every `.stage = "..."`
            // assignment in FileProbeJob::open_dir/walk above) - copying the
            // pointer, not the string, survives moving `*r` below regardless.
            reason = (r->stage && r->stage[0]) ? r->stage : "file establishment failed";
            err = r->err;
            stage_for_log = r->stage;
        }
        // State transition BEFORE any logging (#2012/#3840 review finding 6 -
        // this file's own rule, stated at defer_backend_retry_locked's doc
        // comment: "so a throwing spdlog::warn can never leave the watch
        // un-deferred" - resolve_probe_locked used to violate that rule
        // itself, via its OWN separate log line below). `dead_results.
        // push_back` is an allocation too, not just the log call - both run
        // strictly after the Deferred stamp, which is the first scalar write
        // inside fail_backend_locked/defer_backend_retry_locked.
        if (report_health)
            fail_backend_locked(w, reason, err, work);
        else
            defer_backend_retry_locked(w, reason, err);
        if (has_result) {
            work.dead_results.push_back(std::move(*r));
            if (resolve_log_fail_hook_)
                resolve_log_fail_hook_(w.dir); // test seam: may throw to model the log
                                               // call's own allocation failing
            spdlog::warn("spark_file: probe for '{}' failed at {} (err={})",
                         ::yuzu::log_key_token(fs::path(w.dir).string()), stage_for_log, err);
        }
    }

    /// The ancestor `anc` (found by completion key or by its own reissue
    /// failing) can no longer be trusted. Mark it unusable, tear it down via
    /// the same retiring_ path any other cancelled watch uses, and reassign
    /// every dependent to redo its own probe from scratch — never rely on
    /// another notification arriving from the now-dead ancestor.
    ///
    /// The dependents loop is scalar-only (#2012/#3840 review finding 1): it
    /// used to reserve+launch a fresh probe for each non-Pending dependent
    /// directly, via a throwing ProbeLaunch construction that ran AFTER this
    /// ancestor's own map entry was already erased — a mid-loop throw left
    /// the tail dependents with a stale ancestor_key pointing at a
    /// now-nonexistent entry, and no marker anywhere for a later sweep to
    /// rediscover them (the erase itself wasn't the bug — moving it after
    /// the loop still leaves the CURRENT dependent's ancestor_key cleared
    /// with no reservation attempted). Instead, every dependent's release is
    /// now pure scalar/atomic writes that cannot throw, so this loop always
    /// completes for every dependent regardless of allocation pressure: a
    /// non-Pending dependent is marked confirmation_due, which
    /// sweep_probes_locked's Idle branch picks up and turns into an actual
    /// probe reservation — that pass runs immediately after this function
    /// returns in every calling context except watch()'s own immediate-
    /// result branch, which instead relies on the nudge_locked() call it
    /// already makes right after to wake run()'s loop promptly. A Pending
    /// dependent is left alone: single-flight, its own in-flight probe
    /// revalidates shelter at its own commit (attach_ancestor_locked's
    /// same_shelter gate). Under mu_.
    void invalidate_ancestor_locked(DirWatch& anc) {
        if (ancestor_invalidate_fail_hook_)
            ancestor_invalidate_fail_hook_(anc.dir); // test seam: may throw to model
                                                      // dependents.reserve()'s own
                                                      // allocation failing — see
                                                      // FileMechanismTestControls::
                                                      // ancestor_invalidate_fail_hook's
                                                      // doc comment
        const std::wstring dead_key = anc.map_key;
        // Collect dependents FIRST (a pure read, no allocation risk beyond
        // the vector's own growth, reserved against an upper bound) so the
        // reassignment loop below cannot be left half-done by a later throw.
        std::vector<DirWatch*> dependents;
        dependents.reserve(dirs_.size());
        for (auto& [dirkey, slot] : dirs_)
            if (slot && slot->ancestor_key == dead_key)
                dependents.push_back(slot.get());

        // After the throwing work above and before the teardown: a throw leaves the shelter a
        // member, so the retry still has its sentinel.
        detach_sentinel_locked(anc, fsn::MemberKind::Shelter);
        anc.shelter_debt = false;
        bool torn_down = true;
        auto ait = ancestors_.find(dead_key);
        if (ait != ancestors_.end() && ait->second.get() == &anc) {
            if (anc.handle && anc.io_pending) {
                // A shelter torn down while its read is still live. Reached since
                // #7877 F2: the identity guard in attach_ancestor_locked (and the
                // sentinel-driven invalidation) invalidate a shelter that is still
                // armed. The read is cancelled and the slot is kept alive in
                // retiring_ until its completion drains, so the kernel never
                // writes into freed buf/ov.
                anc.removing = true;
                cancel_read_locked(anc);
                sentinel_shelter_live_teardowns_.fetch_add(1, std::memory_order_relaxed);
                try {
                    push_retiring(ait->second);
                } catch (...) {
                    torn_down = false; // left whole (already removing+cancelled) for
                                       // drop_watch() to reclaim when the completion drains
                }
            }
            if (torn_down)
                ancestors_.erase(ait);
        }

        for (DirWatch* dep : dependents) {
            dep->ancestor_key.clear();
            // Loss of shelter: every current dependent just lost whatever
            // coverage this ancestor provided (its own watch for the
            // target's reappearance) — independent of whether ITS OWN probe
            // happens to already be in flight for some unrelated reason.
            // Cover the gap with a resync fire once shelter (or the target
            // itself) is re-established (#2012/#3840 gap-2 trigger:
            // loss/change of shelter creating a coverage gap).
            dep->needs_resync = true;
            dep->resync_epoch = ++resync_epoch_;
            if (dep->probe != ProbeState::Pending)
                dep->confirmation_due = true; // picked up by sweep_probes_locked's Idle
                                              // branch — see this function's own doc comment
        }
    }

    /// Reissue the read on an ancestor watch (they carry no spark keys —
    /// nothing to fire, just stay armed). Returns false if the reissue itself
    /// failed: the caller must then invalidate this ancestor (#829's
    /// pre-existing bug — the old code discarded this exact signal, leaving
    /// no future ancestor event to ever trigger recovery for its dependents).
    [[nodiscard]] bool route_noop_rearm(DirWatch& w) {
        if (ancestor_rearm_fail_hook_ && ancestor_rearm_fail_hook_(w.dir)) {
            // Test seam: model a synchronous ReadDirectoryChangesW reissue
            // failure without making the real OS call, leaving exactly the
            // state a genuine failure would (see FileMechanismTestControls::
            // ancestor_rearm_fail_hook's doc comment).
            w.io_pending = false;
            w.handle.reset();
            return false;
        }
        w.io_pending = ::ReadDirectoryChangesW(w.handle.get(), w.buf, sizeof(w.buf), FALSE, kFilter,
                                               nullptr, &w.ov, nullptr) != 0;
        if (!w.io_pending)
            w.handle.reset(); // reissue failed synchronously — no I/O outstanding, safe to drop
        return w.io_pending;
    }

    /// An ancestor fired (something changed under it) — a previously-absent
    /// target may now exist. Stage a fresh discovery probe for every real dir
    /// currently depending on THIS ancestor and not already mid-probe
    /// (single-flight, Idle case). A dependent that IS already mid-probe
    /// (Pending) cannot be raced with a second probe, but its in-flight one
    /// was necessarily launched BEFORE this event and may have already read
    /// the target's absence stale — dropping the event here would silently
    /// strand it under the wrong shelter with no future trigger, since a
    /// stable same-shelter commit (attach_ancestor_locked's gap-3 gate)
    /// never re-arms confirmation_due on its own (#2012/#3840 gap-4: this
    /// used to just skip a Pending dependent outright). Queue the
    /// confirmation it owes instead: confirmation_due=true survives that
    /// stale commit untouched (the gap-3 gate only ever SETS it, on a
    /// changed shelter, never clears it), so the very next Idle sweep
    /// re-probes with fresh disk state — wait_timeout_locked() already wakes
    /// promptly for a due-immediately confirmation, so this is not a poll.
    /// probe_is_reappearance is set for the same reason: it is a one-way
    /// latch (reserve_probe_locked only ever sets it true, commit_probe_
    /// locked only clears it on a Target-mode commit) so it survives the
    /// same stale intermediate commit and still earns the eventual Target
    /// commit its resync fire, even though the probe that actually observes
    /// the change was not the one this function launched. Bounded: at most
    /// one extra owed re-probe per ancestor event, never a self-perpetuating
    /// loop — a re-probe that finds nothing new lands back on the same
    /// shelter and stops, exactly like the ordinary confirmation case. Under
    /// mu_.
    void reresolve_absent_locked(const std::wstring& akey, FilePassWork& work) {
        std::vector<DirWatch*> candidates;
        candidates.reserve(dirs_.size());
        for (auto& [dirkey, slot] : dirs_) {
            if (!slot || slot->ancestor_key != akey)
                continue;
            if (slot->probe == ProbeState::Idle) {
                candidates.push_back(slot.get());
            } else if (slot->probe == ProbeState::Pending) {
                slot->confirmation_due = true;
                slot->probe_is_reappearance = true;
            } else {
                // Deferred (#2012/#3840 review finding 4): this dependent's
                // own scheduled retry will eventually re-probe and usually
                // find the target, but without this latch it would commit
                // Target-mode with probe_is_reappearance == false, silently
                // dropping the ancestor-to-target appearance signal for
                // whatever changed during the gap window. Scalar-only:
                // survives untouched until that eventual commit consumes it.
                slot->probe_is_reappearance = true;
            }
        }
        work.probe_launches.reserve(work.probe_launches.size() + candidates.size());
        for (DirWatch* dep : candidates)
            stage_probe_locked(*dep, work, /*reappearance=*/true);
    }

    /// Allocation-free mirror of reresolve_absent_locked's dependent-marking
    /// half, for use inside noexcept recovery (unwind_pass_locked) where a
    /// throwing reserve/stage call cannot run. Marks every live dependent of
    /// `akey` for a fresh probe attempt — Idle/Deferred get confirmation_due
    /// (picked up by the next sweep_probes_locked pass, same allocation-free
    /// recovery path finding 1's fix uses), Pending gets nothing extra (its
    /// own eventual commit revalidates) — plus probe_is_reappearance on
    /// every one of them, so a Target-mode commit reporting the ancestor's
    /// fire still earns its resync fire (#2012/#3840 review finding 8: the
    /// successful-rearm half of the consumed-ancestor-completion recovery,
    /// which unlike the normal process_completion_locked path cannot call
    /// reserve_probe_locked/stage_probe_locked directly). Under mu_.
    void mark_reappearance_locked(const std::wstring& akey) noexcept {
        for (auto& [dirkey, slot] : dirs_) {
            if (!slot || slot->ancestor_key != akey)
                continue;
            slot->probe_is_reappearance = true;
            if (slot->probe != ProbeState::Pending)
                slot->confirmation_due = true;
        }
    }

    /// Handle one dequeued IOCP completion for `w` (a real dir or an ancestor
    /// entry, found by completion key). Never blocks: every discovery/open
    /// call is now staged as a probe reservation instead of run synchronously.
    /// Under mu_.
    void process_completion_locked(DirWatch& w, BOOL ok, DWORD bytes, FilePassWork& work) {
        if (completion_hook_)
            completion_hook_(w.dir); // test seam: may throw to model an allocation failure
                                     // landing immediately after this completion was dequeued,
                                     // before anything (reissue, probe reservation, fire notice)
                                     // has happened for it — see FileMechanismTestControls::
                                     // completion_hook's doc comment.
        const bool is_anc = is_ancestor_watch(&w);
        if (w.removing) {
            drop_watch(&w); // its aborted completion drained — free it now; do NOT touch w after
            return;
        }
        if (w.path_lost && !is_anc) {
            // The read mark_path_lost_locked() cancelled has now drained (run()
            // already cleared io_pending). Whatever it carries, `ok` or not, is
            // dropped: never fired and never reissued here (the OK-completion route
            // in unwind_pass_locked DOES reissue on this handle; it converges
            // through the sweep's re-cancel). Only now is it safe to drop the handle
            // and enter the ordinary retry; the fault was stamped and staged at
            // detection. Why dropping is safe depends on the reason:
            //  - kReasonPathLost: the completion is evidence about the OLD
            //    directory under its OLD name, so firing it would report a change
            //    at the watched path that did not happen there.
            //  - kReasonUnverifiable: the handle may be open on the RIGHT
            //    directory, so an `ok` completion dropped here can be a real
            //    change. It is recovered only by the resync fire (needs_resync,
            //    set at detection) once the re-established watch commits.
            // The fault reason is the one detection stamped (nothing else writes
            // it in between). The retry is not a slow establishment: counting its
            // wait as one would bump slow_op_total and overwrite the reason on the
            // next sweep (accepted_at is from the original establishment), so the
            // grace is marked spent.
            if (ok)
                path_lost_drained_ok_.fetch_add(1, std::memory_order_relaxed);
            w.handle.reset();
            enter_loss_retry_locked(w);
            try {
                spdlog::info("spark_file: '{}' stale read drained after path loss ({}); "
                             "re-establishment retry scheduled (repeat losses without a "
                             "decided check: {})",
                             ::yuzu::log_key_token(fs::path(w.dir).string()), w.fault_reason,
                             w.lost_flaps);
            } catch (...) {
            }
            return;
        }
        if (!ok) {
            w.handle.reset();
            if (!is_anc) {
                // Loss of target coverage: the previously-armed read itself
                // failed — this watch stops observing until it
                // re-establishes. Cover the gap with a resync fire on commit
                // (#2012/#3840 gap-2 trigger: loss of target coverage).
                w.needs_resync = true;
                w.resync_epoch = ++resync_epoch_;
                // Genuine coverage loss, unconditional, regardless of
                // whether staging the retry probe below succeeds or falls
                // back to defer_backend_retry_locked's own (redundant) mark
                // in its catch.
                mark_coverage_locked(w, SparkCoverage::None);
                try {
                    stage_probe_locked(w, work);
                } catch (...) {
                    // #2012/#3840 review round-3: w.handle was ALREADY reset
                    // above — if this throws, unwind_pass_locked's
                    // consumed-completion guard (which requires
                    // found->handle) cannot help, since the handle is
                    // already gone. A bare propagating throw would leave
                    // this watch Idle with no probe, no confirmation, no
                    // grace check (sweep_probes_locked's Idle case
                    // `continue`s past grace) — permanently deaf while
                    // needs_resync's own one-shot fire falsely reports
                    // coverage restored. Fall back to the SAME scalar,
                    // non-throwing Deferred transition the ordinary OS-call
                    // failure path already uses, matching this file's own
                    // "never strand, always Deferred-with-schedule"
                    // discipline (Kimi/Codex round-3, independently
                    // converged).
                    defer_backend_retry_locked(w, "coverage-loss probe staging failed", 0);
                }
            } else {
                try {
                    invalidate_ancestor_locked(w);
                } catch (...) {
                    // Same reasoning as above, ancestor side: w.handle was
                    // already reset by the caller (the !ok branch, above);
                    // invalidate_ancestor_locked's own dependents.reserve()
                    // is the modeled throw point. Stamp the existing
                    // allocation-free recovery marker directly rather than
                    // relying on unwind's consumed-completion guard, which
                    // excludes a handle-less entry.
                    w.dead_pending_invalidate = true;
                }
            }
            return;
        }
        if (is_anc) {
            if (!route_noop_rearm(w)) {
                try {
                    invalidate_ancestor_locked(w);
                } catch (...) {
                    w.dead_pending_invalidate = true; // see the !ok branch's identical catch, above
                }
            } else {
                try {
                    reresolve_absent_locked(w.map_key, work);
                } catch (...) {
                    // #2012/#3840 review finding 8's own incompleteness note
                    // (round-2 synthesis, confirmed by round-3 opine): a
                    // throw here lands with w.io_pending already true
                    // (route_noop_rearm already succeeded) — unwind_pass_
                    // locked's consumed-completion guard requires
                    // !io_pending, so it cannot recover this. Fall back to
                    // the same allocation-free marker the noexcept recovery
                    // path uses: every dependent still gets its
                    // reappearance latch, just deferred to the next sweep
                    // pass instead of reresolve_absent_locked's immediate
                    // launch.
                    mark_reappearance_locked(w.map_key);
                }
            }
            return;
        }
        // Ordinary real-dir notification: fire first (arm-before-check for
        // THIS read already happened when it was issued), then reissue.
        // stage_fire_locked allocates (notices.reserve, a string copy per
        // changed key) and can throw; reissuing into the same buffer before
        // its content is extracted would let the kernel overwrite w.buf out
        // from under an in-progress parse — a different race than the one
        // below — so the reissue must still happen regardless of whether
        // staging succeeded. On a throw, fall back to a coarse resync
        // covering every key in this directory (scalar-only, cannot itself
        // throw) instead of the lost per-file notice — the "preserve first,
        // still reissue" discipline this file's PR-B2 plan documents for
        // rearm (#2012/#3840 gap-1 fix). A throw landing BEFORE this call is
        // reached at all (e.g. completion_hook_'s own test seam, which fires
        // as process_completion_locked's very first statement) is a broader
        // case this local catch cannot help with — see unwind_pass_locked's
        // own consumed-completion recovery, which covers it; this catch only
        // closes the narrower, more common window where staging itself is
        // what throws, so that common case stays cheap (no full-pass
        // unwind).
        try {
            stage_fire_locked(w, bytes, work);
        } catch (...) {
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
        }
        if (real_rearm_fail_hook_ && real_rearm_fail_hook_(w.dir)) {
            // Test seam: model a synchronous ReadDirectoryChangesW reissue failure without
            // making the real OS call — see FileMechanismTestControls::real_rearm_fail_hook's
            // doc comment. Leaves exactly the state the real call's failure branch below would.
            w.io_pending = false;
        } else {
            w.io_pending = ::ReadDirectoryChangesW(w.handle.get(), w.buf, sizeof(w.buf), FALSE,
                                                   kFilter, nullptr, &w.ov, nullptr) != 0;
        }
        if (!w.io_pending) {
            w.handle.reset();
            // Loss of target coverage: the reissue itself failed — cover the
            // gap the same way the !ok branch above does (#2012/#3840 gap-2
            // trigger: loss of target coverage).
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
            // Genuine coverage loss, unconditional — see the !ok branch's
            // identical mark, above.
            mark_coverage_locked(w, SparkCoverage::None);
            try {
                stage_probe_locked(w, work);
            } catch (...) {
                // See the !ok branch's identical catch, above — w.handle is
                // already reset by this point, so a bare propagating throw
                // would be unrecoverable via unwind_pass_locked's
                // consumed-completion guard.
                defer_backend_retry_locked(w, "coverage-loss probe staging failed", 0);
            }
        }
    }

    /// One pass' worth of sweep work under mu_: poll outstanding probes,
    /// promote due Deferred retries, check health grace, re-stage due resync
    /// debt. Runs after EVERY run() loop iteration, regardless of what woke
    /// it (a packet, a control wake, or a scheduled timeout) — plain
    /// full-map iteration, no bounded cursor/time-budget rotation (File's
    /// typical directory count is far below Registry's typical key count; a
    /// future scale concern, not addressed by this PR — see this file's
    /// final status notes).
    void sweep_probes_locked(FilePassWork& work, Clock::time_point now) {
        sweep_stuck_reads_locked(now); // #7875, ahead of everything: it only moves parked objects
        // Finish any ancestor invalidation unwind_pass_locked's noexcept
        // recovery path could only MARK, not perform (DirWatch::
        // dead_pending_invalidate's doc comment; #2012/#3840 review finding
        // 2) — invalidate_ancestor_locked allocates (its dependents vector),
        // which is why the noexcept unwind path can only stamp the marker.
        // This runs from the normal (non-noexcept) pass, where allocation is
        // fine; a throw here just means this entry retries on the NEXT
        // sweep pass (the marker is only cleared by invalidate_ancestor_
        // locked's own successful erase of the entry, so nothing is lost).
        // Ahead of the dirs_ loop below: an invalidated ancestor's
        // dependents may themselves need a fresh probe reserved this same
        // pass.
        std::size_t shelters_invalidated = 0;
        for (auto it = ancestors_.begin(); it != ancestors_.end();) {
            if (it->second && it->second->dead_pending_invalidate) {
                DirWatch& anc = *it->second;
                ++it; // advance past this entry FIRST — invalidate_ancestor_locked may erase it,
                     // and unordered_map only invalidates iterators to the ERASED element
                invalidate_ancestor_locked(anc);
                continue;
            }
            if (!it->second || it->second->removing) {
                ++it;
                continue;
            }
            DirWatch& anc = *it->second;
            ++it; // as above: the invalidation below may erase this entry
            if (anc.shelter_debt && now >= anc.shelter_due_at) {
                // Sentinel-driven invalidation (#7877 F2). It retires the shelter's live read
                // into retiring_, whose cap gates new File watches, so it is held while that
                // list is at half its cap and capped per pass. A refusal restamps this item's
                // OWN due time (never a zero-timeout spin) and is counted.
                const auto gate = fsn::shelter_invalidation_gate(
                    shelters_invalidated, retiring_.size() + shelter_gate_retiring_bias_,
                    retiring_cap());
                if (gate != fsn::ShelterGate::Admit) {
                    anc.shelter_due_at = fsn::gate_restamp(now, sweep_cadence());
                    sentinel_gate_deferred_.fetch_add(1, std::memory_order_relaxed);
                    // The hold on the retiring half-cap is otherwise silent, and a stuck list
                    // (a cancelled read that never completes) keeps it for good: one warning per
                    // hold, cleared when an invalidation is staged. The per-pass cap is a pause
                    // of one pass, not worth a line.
                    if (gate == fsn::ShelterGate::RetiringHalfFull && !anc.shelter_gate_warned) {
                        anc.shelter_gate_warned = true;
                        sentinel_shelter_gate_warned_.fetch_add(1, std::memory_order_relaxed);
                        try {
                            spdlog::warn("spark_file: sentinel-driven invalidation of the ancestor "
                                         "shelter '{}' is paused: the retiring list holds {} of {} "
                                         "entries (half its cap or more); a rename of the shelter "
                                         "is not acted on until it drains",
                                         ::yuzu::log_key_token(fs::path(anc.dir).string()),
                                         retiring_.size() + shelter_gate_retiring_bias_,
                                         retiring_cap());
                        } catch (...) {
                        }
                    }
                    continue;
                }
                anc.shelter_gate_warned = false; // an invalidation is staged: the hold is over
                // The floor anchor goes on each dependent first (scalars): the slot is destroyed.
                for (auto& [dk, dep] : dirs_)
                    if (dep && dep->ancestor_key == anc.map_key)
                        dep->shelter_inval_at = now;
                try {
                    invalidate_ancestor_locked(anc); // `anc` is gone after this
                    ++shelters_invalidated;
                    sentinel_shelter_invalidations_.fetch_add(1, std::memory_order_relaxed);
                } catch (...) {
                    // Caught HERE, so the pass succeeds and its backoff never engages: the
                    // debt is kept and its due time restamped with a doubling backoff, or an
                    // expired due time would be a zero-timeout spin. (The throw points are all
                    // before the teardown, so `anc` is intact and still a sentinel member.)
                    anc.shelter_due_at = fsn::failure_restamp(now, admission_seed(),
                                                              ++anc.shelter_fail_attempts,
                                                              kFileAdmissionBackoffCap);
                    sentinel_local_failures_.fetch_add(1, std::memory_order_relaxed);
                }
                continue;
            }
            if (anc.sentinel_id == 0 && anc.shelter_reconfirm_at != Clock::time_point{} &&
                now >= anc.shelter_reconfirm_at) {
                // The slow re-confirmation of a shelter with NO sentinel: mark ONE idle
                // dependent to re-probe. That probe brings a fresh parent handle (so the
                // sentinel is armed if the parent can now be opened), re-opens the shelter by
                // path (so the identity guard replaces one that was swapped), and commits
                // Target mode WITH a resync if the target is there (the reappearance latch).
                // Nothing fires when nothing changed. Not run at all while armed.
                DirWatch* idle = nullptr;
                for (auto& [dk, dep] : dirs_)
                    if (dep && dep->ancestor_key == anc.map_key && dep->probe == ProbeState::Idle) {
                        idle = dep.get();
                        break;
                    }
                if (idle != nullptr) {
                    idle->confirmation_due = true;
                    idle->probe_is_reappearance = true;
                    anc.shelter_reconfirm_at = now + flat_retry_interval();
                    sentinel_shelter_reconfirms_.fetch_add(1, std::memory_order_relaxed);
                } else {
                    anc.shelter_reconfirm_at = fsn::gate_restamp(now, sweep_cadence());
                    sentinel_gate_deferred_.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
        sweep_passes_.fetch_add(1, std::memory_order_relaxed);
        // Fair admission of verifications: only as many launches as the lane has free slots,
        // chosen least-recently-attempted first; nothing in this pass erases dirs_ entries,
        // so the pointers stay valid under mu_. Offered below, staged after the loop.
        // Two classes share the lane (#7877 F2): watches with sentinel debt due, earliest due
        // first, and periodic candidates, least recently attempted first. Each keeps its `room`
        // best; fsn::pick_quota then splits the room so neither class starves the other.
        std::array<DirWatch*, kVerifyLaneCap> picks{};  // periodic
        std::array<DirWatch*, kVerifyLaneCap> spicks{}; // sentinel debt
        std::size_t npick = 0, nspick = 0, due_periodic = 0, due_sentinel = 0;
        std::array<DirWatch*, fsn::kSentinelArmConcurrency> rearm_picks{};
        std::size_t nrearm = 0;
        const std::size_t active = verify_lane_.active_workers();
        const std::size_t room = active < kVerifyLaneCap ? kVerifyLaneCap - active : 0;
        for (auto& [dirkey, slot] : dirs_) {
            if (!slot)
                continue;
            DirWatch& w = *slot;
            // Unconditional health-edge reconciliation on every visit
            // (#2012/#3840 review finding 5), matching spark_registry.cpp's
            // own per-watch pattern — closes the gap where a fault-staging
            // throw upstream (grace_check_locked/fail_backend_locked's own
            // check_health_edge_locked call) could otherwise leave a hung
            // probe permanently reported healthy (the dangerous direction),
            // or a recovery-edge unwind leave a healthy watch permanently
            // reported faulted. No-ops when desired already equals
            // reported — see check_health_edge_locked's own guard.
            check_health_edge_locked(w, work);
            // Drain the coverage marker BEFORE the switch: if the switch
            // below commits Notification in this SAME visit (the Pending
            // case's resolve_probe_locked -> commit_probe_locked path),
            // draining after would overwrite the just-staged None and it would
            // never be reported. The commit re-marks `due`, and
            // wait_timeout_locked's own `due -> now` clause lands the
            // Notification on the very next pass.
            stage_established_locked(w, work);
            switch (w.probe) {
            case ProbeState::Pending:
                if (w.call) {
                    if (auto r = w.call->try_take()) {
                        w.call.reset();
                        resolve_probe_locked(w, std::move(*r), work);
                    } else {
                        grace_check_locked(w, now, work);
                    }
                }
                break;
            case ProbeState::Deferred:
                if (now >= w.next_retry_at) {
                    stage_probe_locked(w, work);
                } else {
                    grace_check_locked(w, now, work);
                }
                break;
            case ProbeState::Idle:
                if (w.path_lost) {
                    // Lost path, waiting for the cancelled read's completion (the
                    // drain). Nothing else may run: a resync here would be retired
                    // before coverage resumed. Re-cancel in case the first cancel
                    // raced the read's own completion posting (idempotent). This
                    // also converges the OK-completion unwind route that reissued
                    // a read on the invalidated handle (unwind_pass_locked).
                    cancel_read_locked(w);
                    if (now - w.path_lost_since >= path_lost_stuck_deadline()) {
                        // A completion that has not come (a driver or redirector that does
                        // not complete the cancelled read promptly). Observed once per
                        // episode, then escalated (#7875): the read is set aside on the old
                        // object and a fresh one retries re-establishment. While the escalation is
                        // refused (bounded) the 20 Hz re-cancel stands and the next sweep
                        // tries again.
                        if (!w.path_lost_stuck_warned) {
                            w.path_lost_stuck_warned = true;
                            path_lost_stuck_.fetch_add(1, std::memory_order_relaxed);
                            try {
                                spdlog::warn("spark_file: '{}' lost-path read has not drained after {} ms",
                                             ::yuzu::log_key_token(fs::path(w.dir).string()),
                                             path_lost_stuck_deadline().count());
                            } catch (...) {
                            }
                        }
                        if (!w.removing && w.handle && w.io_pending &&
                            escalate_stuck_read_locked(slot, work, now))
                            break; // `w` is the parked old object now: never touch it again
                    }
                    break;
                }
                harvest_verify_locked(w, work);
                if (w.path_lost)
                    break; // harvest just found the path lost: same rule as above
                // A check that has been in flight for more than three floors is the one
                // starvation the debt warning below cannot see (it needs NO check outstanding),
                // so the member that is hung never said so: one counted warning per episode,
                // on the SAME latch as the debt warning, cleared at a decided Same or a commit.
                if (w.verify_call && !w.debt_starved && w.debt.last_launch_at != Clock::time_point{} &&
                    now - w.debt.last_launch_at >= fsn::kSentinelDebtStarvedFloors * sentinel_floor()) {
                    w.debt_starved = true;
                    sentinel_verify_hung_warned_.fetch_add(1, std::memory_order_relaxed);
                    try {
                        spdlog::warn("spark_file: '{}' directory identity check has been in "
                                     "flight for {} ms and has not returned; the directory is not "
                                     "being verified and whatever it is owed stays owed ({} of {} "
                                     "verification slots busy)",
                                     ::yuzu::log_key_token(fs::path(w.dir).string()),
                                     std::chrono::duration_cast<std::chrono::milliseconds>(
                                         now - w.debt.last_launch_at).count(),
                                     active, kVerifyLaneCap);
                    } catch (...) {
                    }
                }
                harvest_rearm_locked(w, work, now);
                if (rearm_due_locked(w, now)) {
                    // The gate: at most kSentinelArmConcurrency re-arm WORKERS alive (the lane's
                    // physical count, plus what this pass has already picked). A due re-arm the
                    // gate refuses restamps its OWN due time before the wake is computed, so it
                    // can never be a zero-timeout spin.
                    if (parent_sentinel_off_) {
                        w.sentinel_retry_at = {};
                        w.sentinel_reason = fsn::UnarmedReason::Disabled;
                    } else if (fsn::rearm_admitted(rearm_lane_.active_workers() + nrearm)) {
                        rearm_picks[nrearm++] = &w;
                    } else {
                        w.sentinel_retry_at = fsn::gate_restamp(now, sweep_cadence());
                        sentinel_gate_deferred_.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                if (w.confirmation_due) {
                    // Shelter confirmation (discover/attach race): an
                    // intermediate directory may have appeared between the
                    // walk that found this shelter and the shelter's own
                    // establishment. This IS the one confirmation attempt
                    // owed; a later Ancestor-mode commit
                    // (attach_ancestor_locked) re-arms it only if the
                    // shelter itself changes, so a STABLE relationship
                    // confirms once and stops (never a permanent poll
                    // loop). A commit landing on THIS same watch earlier in
                    // this very pass (the Pending case, above) cannot also
                    // reach this branch in the same switch dispatch —
                    // wait_timeout_locked() schedules a prompt next wake
                    // for exactly that case. Cleared only AFTER a
                    // successful stage (#2012/#3840 review finding 10): the
                    // old code cleared it FIRST, so a throw during staging
                    // lost the owed confirmation with no future trigger —
                    // now a failed attempt leaves it set, and this same
                    // Idle branch retries it on the very next sweep pass.
                    //
                    // Handled BEFORE the resync check below (round-3 table
                    // opine): finding 1's redesign can hand a freshly
                    // shelterless dependent BOTH needs_resync and
                    // confirmation_due in the same scalar pass. Firing the
                    // resync notice first would report the gap covered
                    // before this watch has actually re-established
                    // anything — the same "resync retired before coverage
                    // resumed" hole the original immediate-reservation
                    // design avoided by making the watch Pending in the
                    // SAME step it recorded the debt. Staging the probe
                    // first (and re-checking w.probe below) restores that
                    // ordering without reintroducing a throwing call inside
                    // invalidate_ancestor_locked itself.
                    if (stage_probe_locked(w, work))
                        w.confirmation_due = false;
                }
                if (w.probe == ProbeState::Idle && w.needs_resync && now >= w.resync_retry_at) {
                    stage_resync_emit_locked(w, work);
                    resync_retries_.fetch_add(1, std::memory_order_relaxed);
                }
                if (w.probe == ProbeState::Idle && !w.verify_call && verify_eligible(w) &&
                    fsn::sentinel_due(w.debt, now)) {
                    // Sentinel debt is due. Its own predicate: it never consults the periodic
                    // interval, so it works with the periodic check off. A wait of three floors
                    // unlaunched is counted and warned once per episode (observation only: a
                    // check lane pinned by hung checks is not escalated here either).
                    ++due_sentinel;
                    if (w.debt_wait_since == Clock::time_point{}) {
                        w.debt_wait_since = now;
                    } else if (!w.debt_starved &&
                               now - w.debt_wait_since >=
                                   fsn::kSentinelDebtStarvedFloors * sentinel_floor()) {
                        w.debt_starved = true;
                        sentinel_debt_starved_.fetch_add(1, std::memory_order_relaxed);
                        try {
                            spdlog::warn("spark_file: '{}' is owed a directory identity check that "
                                         "has not been launched for {} ms ({} of {} verification "
                                         "slots busy)",
                                         ::yuzu::log_key_token(fs::path(w.dir).string()),
                                         std::chrono::duration_cast<std::chrono::milliseconds>(
                                             now - w.debt_wait_since).count(),
                                         active, kVerifyLaneCap);
                        } catch (...) {
                        }
                    }
                    const auto before = [](const DirWatch* a, const DirWatch* b) {
                        return fsn::pick_before({true, a->debt.due_at, {}}, {true, b->debt.due_at, {}});
                    };
                    if (nspick < room)
                        spicks[nspick++] = &w;
                    else if (nspick != 0 && before(&w, spicks[nspick - 1]))
                        spicks[nspick - 1] = &w;
                    for (auto i = nspick; i-- > 1 && before(spicks[i], spicks[i - 1]);)
                        std::swap(spicks[i], spicks[i - 1]);
                } else if (w.probe == ProbeState::Idle && !w.verify_call && verify_scheduled(w) &&
                    now - w.last_verify_at >= path_verify_interval()) {
                    ++due_periodic;
                    // Due. The wait is anchored to the first pass it was due and unlaunched
                    // (not to wall age since the last verify), so a clock jump never
                    // mass-flags. One counted warn per episode.
                    if (w.verify_wait_since == Clock::time_point{}) {
                        w.verify_wait_since = now;
                    } else if (!w.verify_starved &&
                               now - w.verify_wait_since >=
                                   kVerifyStarvedIntervals * path_verify_interval()) {
                        w.verify_starved = true;
                        verify_starved_.fetch_add(1, std::memory_order_relaxed);
                        try {
                            spdlog::warn("spark_file: '{}' directory identity check starved: not "
                                         "launched for {} ms ({} of {} verification slots busy)",
                                         ::yuzu::log_key_token(fs::path(w.dir).string()),
                                         std::chrono::duration_cast<std::chrono::milliseconds>(
                                             now - w.verify_wait_since).count(),
                                         active, kVerifyLaneCap);
                        } catch (...) {
                        }
                    }
                    // Keep the `room` least-recently-ATTEMPTED due watches, ordered ascending
                    // (#8187 item 13: keyed on last_verify_at, the retry clock, not on
                    // verified_at, so a watch whose checks keep ending undecided goes to the
                    // back instead of being re-picked ahead of every healthy watch).
                    const auto pbefore = [](const DirWatch* a, const DirWatch* b) {
                        return fsn::pick_before({false, {}, a->last_verify_at},
                                                {false, {}, b->last_verify_at});
                    };
                    if (npick < room)
                        picks[npick++] = &w;
                    else if (npick != 0 && pbefore(&w, picks[npick - 1]))
                        picks[npick - 1] = &w;
                    for (auto i = npick; i-- > 1 && pbefore(picks[i], picks[i - 1]);)
                        std::swap(picks[i], picks[i - 1]);
                }
                break;
            }
        }
        // Re-arm jobs are staged AFTER the loop, so the discovery probes of this pass launch
        // first. A failure to stage one is caught HERE: the pass itself succeeds, so the
        // pass-failure backoff would never engage, and the due time was already restamped
        // (stage_rearm_locked stamps before it allocates).
        for (std::size_t i = 0; i < nrearm; ++i) {
            try {
                stage_rearm_locked(*rearm_picks[i], work, now);
            } catch (...) {
                DirWatch& rw = *rearm_picks[i];
                rw.sentinel_retry_at = fsn::failure_restamp(now, admission_seed(), rw.sentinel_attempts + 1,
                                                            kFileAdmissionBackoffCap);
                sentinel_local_failures_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        const fsn::PickQuota quota = fsn::pick_quota(room, due_sentinel, due_periodic, sentinel_turn_);
        sentinel_turn_ = quota.sentinel_turn;
        for (std::size_t i = 0; i < nspick && i < quota.sentinel; ++i) {
            DirWatch& p = *spicks[i];
            if (verify_eligible(p) && !p.verify_call && !p.path_lost && p.probe == ProbeState::Idle)
                stage_verify_locked(p, work, now, /*for_sentinel_debt=*/true);
        }
        for (std::size_t i = 0; i < npick && i < quota.periodic; ++i) {
            DirWatch& p = *picks[i];
            // Re-checked: nothing above may have changed these for a picked watch, but this
            // is the only place a verification is staged.
            if (verify_eligible(p) && !p.verify_call && !p.path_lost && p.probe == ProbeState::Idle) {
                p.verify_wait_since = {};
                stage_verify_locked(p, work, now, /*for_sentinel_debt=*/false);
            }
        }
    }

    /// Earliest deadline across every outstanding obligation, as a GQCS
    /// timeout in milliseconds (INFINITE if nothing is scheduled — block
    /// purely on real completions/control wakes).
    [[nodiscard]] DWORD wait_timeout_locked(Clock::time_point now) const {
        auto wake = now + std::chrono::hours(1);
        bool any = false;
        const auto cadence = sweep_cadence();
        const auto grace = health_grace();
        for (const auto& [dirkey, slot] : dirs_) {
            if (!slot)
                continue;
            const DirWatch& w = *slot;
            // A stranded health-edge mismatch (#2012/#3840 review finding 5's
            // own wake half, round-3 table opine): sweep_probes_locked's
            // unconditional check_health_edge_locked call can only fire if
            // something actually wakes the loop to run it. An Idle watch
            // whose desired/reported health disagree (e.g. a health-notice
            // allocation that threw right after a recovery commit) has no
            // other outstanding obligation to schedule that wake — without
            // this, `any` could stay false and the loop block INFINITE with
            // the mismatch never reconciled.
            if (w.health_desired_faulted != w.health_reported_faulted) {
                wake = std::min(wake, now);
                any = true;
            }
            // A marked-but-not-yet-dispatched coverage report — same
            // stranded-wake reasoning as the health-edge
            // mismatch clause above: a watch already Idle with nothing else
            // outstanding would otherwise leave this report parked for up to
            // an hour.
            if (w.coverage_report_due) {
                wake = std::min(wake, now);
                any = true;
            }
            switch (w.probe) {
            case ProbeState::Pending:
                wake = std::min(wake, now + cadence);
                any = true;
                break;
            case ProbeState::Deferred:
                wake = std::min(wake, w.next_retry_at);
                any = true;
                break;
            case ProbeState::Idle:
                if (w.path_lost) {
                    // Waiting for the cancelled read's completion; its own IOCP
                    // packet wakes the loop, this cadence only re-issues the
                    // cancel. No resync/verify clause may run: needs_resync is
                    // deliberately held back until the watch has drained.
                    wake = std::min(wake, now + cadence);
                    any = true;
                    continue;
                }
                if (w.verify_call) {
                    // An outstanding check is polled on the sweep cadence WHATEVER staged it
                    // and whatever the periodic interval is (#7877 F2): its worker posts
                    // nothing to the IOCP, and a check staged for sentinel debt can be in
                    // flight with the periodic check off.
                    wake = std::min(wake, now + cadence);
                    any = true;
                } else if (fsn::owed(w.debt) && verify_eligible(w)) {
                    // Sentinel debt that can launch: wake at its own due time. The same
                    // predicate as the launch, minus the time test, so a state that cannot
                    // launch produces no wake. Due while every lane slot is taken waits on a
                    // slot, not on the clock (a zero timeout there would spin the sweep).
                    auto due = w.debt.due_at;
                    if (due <= now && verify_lane_.active_workers() >= kVerifyLaneCap)
                        due = now + cadence;
                    wake = std::min(wake, due);
                    any = true;
                }
                if (verify_scheduled(w)) {
                    // An idle healthy watch otherwise waits INFINITE: this is the
                    // wake that lets the verification run at all. A finished
                    // verify is polled on the sweep cadence (its worker posts
                    // nothing to the IOCP).
                    // Gated on the interval being non-zero (#7877 item 48): at zero
                    // the due time below is always <= now, which would be a zero
                    // timeout (a hot sweep spin), so with the periodic check off this
                    // clause adds no deadline and does not set `any`. An outstanding
                    // check is polled by the clause ABOVE, whatever the interval is
                    // (#7877 F2: a check staged for sentinel debt can be in flight at
                    // zero).
                    // A watch already due while every lane slot is taken waits on a slot,
                    // not on the clock: a zero timeout here would spin the sweep. (Due
                    // with a free slot but more due than slots keeps the zero timeout:
                    // the next pass admits the rest.)
                    auto due = w.last_verify_at + path_verify_interval();
                    if (!w.verify_call && due <= now &&
                        verify_lane_.active_workers() >= kVerifyLaneCap)
                        due = now + cadence;
                    wake = std::min(wake, w.verify_call ? now + cadence : due);
                    any = true;
                }
                if (w.needs_resync) {
                    wake = std::min(wake, w.resync_retry_at);
                    any = true;
                }
                if (w.sentinel_call) {
                    wake = std::min(wake, now + cadence); // a re-arm job posts nothing either
                    any = true;
                } else if (rearm_pending_locked(w)) {
                    wake = std::min(wake, w.sentinel_retry_at); // restamped by every refusal
                    any = true;
                }
                if (w.confirmation_due) {
                    // Due immediately - sweep_probes_locked's own Idle branch
                    // stages the confirmation probe on the very next pass
                    // (never this one: a commit that just set this flag ran
                    // from the Pending case earlier in the SAME switch
                    // dispatch, which cannot also reach Idle this pass).
                    wake = std::min(wake, now);
                    any = true;
                }
                continue; // no grace check for a fully Idle watch
            }
            if (!w.grace_counted) {
                wake = std::min(wake, w.accepted_at + grace);
                any = true;
            }
        }
        // A dead-marked ancestor (#2012/#3840 review finding 2) needs a
        // prompt sweep too — sweep_probes_locked's own ancestor loop is what
        // actually invalidates it; without this, the marker could sit unseen
        // for up to an hour (or forever, if dirs_ is empty and nothing else
        // ever wakes the loop).
        for (const auto& [akey, aslot] : ancestors_) {
            if (aslot && aslot->dead_pending_invalidate) {
                wake = std::min(wake, now);
                any = true;
            }
            if (!aslot || aslot->removing)
                continue;
            // Both stamps are restamped by the sweep whenever it serves OR refuses them, so
            // neither can return a zero timeout twice.
            if (aslot->shelter_debt) {
                wake = std::min(wake, aslot->shelter_due_at);
                any = true;
            }
            if (aslot->sentinel_id == 0 && aslot->shelter_reconfirm_at != Clock::time_point{}) {
                wake = std::min(wake, aslot->shelter_reconfirm_at);
                any = true;
            }
        }
        // #7875: a retired read still outstanding is parked once it outlasts the stuck deadline
        // (sweep_stuck_reads_locked), and that needs a pass even when nothing else is watched.
        // Only entries the sweep could park: with the parked set full, or this key already
        // parked, the move is refused, and waking for it would spin.
        if (stuck_reads_.size() < stuck_read_cap()) {
            const auto dl = path_lost_stuck_deadline();
            for (const auto& r : retiring_)
                if (r && r->io_pending && r->retired_at != Clock::time_point{} &&
                    !stuck_key_parked(r->map_key)) {
                    wake = std::min(wake, r->retired_at + dl);
                    any = true;
                }
        }
        // Pass-failure backoff (#4658): an open failure episode always has a
        // retry scheduled, and the wake IS that retry, so `any` is set: an
        // otherwise idle worker still retries and `inert` can clear with no
        // external wake. The retry is scheduled for the backoff deadline, even
        // when every other obligation is later (a Deferred watch's 30 s backend
        // retry, say), or immediately when that deadline has already passed: the
        // deadline is stamped in note_pass_outcome_locked(), before the failed
        // pass's off-lock tail (the log line, FilePassWork destruction), which
        // can outlast a 50 ms backoff, and run() samples the clock twice (its
        // absorb check, then here). The retry cannot busy-loop: run()'s absorb
        // check only holds a pass back while the deadline is still in the future,
        // every failed pass stamps a fresh future deadline and every successful
        // pass ends the episode. The only polling left is under 1 ms per retry,
        // from the millisecond truncation of the timeout (a wake that lands just
        // before the deadline is absorbed and re-waits). Due-now producers above
        // (health edge, coverage marker, confirmation, dead ancestor, a past
        // Deferred/resync/grace deadline) are therefore deferred to the deadline,
        // and obligations later than it are recomputed by the first wait after
        // the retry pass. One assignment on the FINAL value, never per clause.
        if (pass_failures_ != 0) {
            wake = std::max(pass_backoff_until_, now);
            any = true;
        }
        if (!any)
            return INFINITE;
        const auto delta = wake - now;
        if (delta <= Clock::duration::zero())
            return 0;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(delta).count();
        constexpr auto kMax = static_cast<std::int64_t>((std::numeric_limits<DWORD>::max)() - 1);
        return ms > kMax ? (std::numeric_limits<DWORD>::max)() - 1 : static_cast<DWORD>(ms);
    }

    /// Resolve every staged probe launch, under mu_. Shared by the
    /// normal-pass path (publish_pass_locked, where run_off_lock() ran its
    /// launch loop to completion so every entry's `pl.job` is already reset)
    /// and the threw-mid-pass recovery path (unwind_pass_locked, where the
    /// launch loop may have been aborted partway through). noexcept: every
    /// operation here is scalar/atomic or a noexcept optional move, and
    /// `work.stale_calls`' capacity is guaranteed sufficient by the per-pass
    /// top-of-loop reserve() in run() — see its own comment.
    void reconcile_probe_launches_locked(FilePassWork& work) noexcept {
        for (auto& pl : work.probe_launches) {
            if (pl.rearm) {
                // A standalone sentinel re-arm. A launch that did not start (refused, failed,
                // or the pass threw first) is an admission refusal, NOT an attempt: the retry
                // is re-seeded on the admission schedule.
                auto rit = dirs_.find(pl.dirkey);
                DirWatch* rw = (rit != dirs_.end() && rit->second) ? rit->second.get() : nullptr;
                const bool current = rw && rw->sentinel_gen == pl.gen && !rw->sentinel_call;
                if (pl.job || pl.status != DetachedLaunch::Launched || !pl.call) {
                    if (current)
                        rw->sentinel_retry_at = fsn::gate_restamp(Clock::now(), admission_seed());
                    continue;
                }
                sentinel_rearm_launched_.fetch_add(1, std::memory_order_relaxed);
                if (current && rw->sentinel_id == 0)
                    rw->sentinel_call = std::move(pl.call);
                else
                    work.stale_calls.push_back(std::move(*pl.call));
                continue;
            }
            if (pl.verify) {
                // An identity verification: no Pending/Deferred bookkeeping. A
                // launched one is published only if its watch is still the one it
                // was staged for (verify_gen is mechanism-global and restamped by
                // every commit and every staging).
                auto vit = dirs_.find(pl.dirkey);
                DirWatch* vw = (vit != dirs_.end() && vit->second) ? vit->second.get() : nullptr;
                if (pl.job || pl.status != DetachedLaunch::Launched || !pl.call) {
                    // Count only an entry whose launch RETURNED: run_off_lock resets
                    // `pl.job` once a launch returns, so an engaged job means no launch
                    // outcome was recorded (the pass threw before or inside the launch
                    // call) and `status` is only its LaunchFailed default; counting that
                    // would overstate real launch failures.
                    if (!pl.job)
                        (pl.status == DetachedLaunch::Rejected ? verify_refused_
                                                               : verify_launch_failed_)
                            .fetch_add(1, std::memory_order_relaxed);
                    // Safety net for a launch that did not start (LaunchFailed, or a
                    // pass that threw): retry after the admission seed instead of a
                    // full interval. A REFUSAL (lane full) is not expected in
                    // production: the sweep stages only into free slots (picks,
                    // sweep_probes_locked), so verify_refused staying 0 is the tripwire
                    // that admission and the lane agree. (A test reaches it by lowering
                    // the lane's own cap, the verify_lane_cap control.)
                    if (vw && vw->verify_gen == pl.gen) {
                        const auto t = Clock::now();
                        vw->last_verify_at = t - path_verify_interval() + admission_seed();
                        // The debt is untouched: only the snapshot and the due time move.
                        fsn::launch_not_started(vw->debt, t, admission_seed());
                        vw->verify_is_sentinel = false;
                    }
                    continue;
                }
                // The launch started a worker. Counted here, before the publish-or-stale
                // decision below, so a launched-but-stale verification is counted too: a
                // test of "verification off" asserts this stays 0 (it cannot rely on the
                // verify hook alone, because the launch returns before the worker runs).
                // A check staged for sentinel debt is counted apart, so verify_launched keeps
                // meaning "periodic" (it stays 0 with the periodic check off). The class is the
                // one recorded at staging (pl.sentinel), so a launch whose watch was removed or
                // restaged before this point is still counted in its own class (#7658).
                const bool current = vw && vw->verify_gen == pl.gen;
                (pl.sentinel ? sentinel_verify_launched_ : verify_launched_)
                    .fetch_add(1, std::memory_order_relaxed);
                if (current && !vw->verify_call && verify_eligible(*vw) && !vw->path_lost) {
                    vw->verify_call = std::move(pl.call);
                    fsn::launch_started(vw->debt, Clock::now()); // the floor anchor
                } else {
                    work.stale_calls.push_back(std::move(*pl.call));
                    if (current) { // launched but stale: nothing will be harvested for it
                        fsn::launch_not_started(vw->debt, Clock::now(), admission_seed());
                        vw->verify_is_sentinel = false;
                    }
                }
                continue;
            }
            if (pl.job) {
                // Never reached run_off_lock's launch call for this entry.
                auto it = dirs_.find(pl.dirkey);
                if (it != dirs_.end() && it->second->probe == ProbeState::Pending &&
                    it->second->probe_gen == pl.gen && !it->second->call)
                    defer_admission_locked(*it->second, DetachedLaunch::LaunchFailed);
                continue;
            }
            auto it = dirs_.find(pl.dirkey);
            DirWatch* w = it != dirs_.end() ? it->second.get() : nullptr;
            const bool live =
                w && w->probe == ProbeState::Pending && w->probe_gen == pl.gen && !w->call;
            if (!live) {
                if (pl.call)
                    work.stale_calls.push_back(std::move(*pl.call));
                probe_discarded_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (pl.status == DetachedLaunch::Launched) {
                probe_launched_.fetch_add(1, std::memory_order_relaxed);
                w->call = std::move(pl.call);
            } else {
                defer_admission_locked(*w, pl.status);
            }
        }
        work.probe_launches.clear();
    }

    /// Off-lock half of a pass: launches, then dispatch in recorded order.
    void run_off_lock(FilePassWork& work) {
        bool had_probe_launches = false; // discovery probes only: the test hook below models a probe
        bool had_verify_launches = false;
        for (auto& pl : work.probe_launches) {
            if (!pl.verify && !pl.rearm)
                had_probe_launches = true;
            if (pl.verify)
                had_verify_launches = true;
            auto lr = (pl.rearm ? rearm_lane_ : pl.verify ? verify_lane_ : probe_lane_)
                          .launch(std::move(*pl.job));
            pl.job.reset();
            pl.status = lr.status;
            pl.call = std::move(lr.call);
        }
        if (had_verify_launches && test_verify_launch_hook_ && *test_verify_launch_hook_)
            (*test_verify_launch_hook_)(); // test seam (#7658): holds a launched verification
                                           // before its reconcile
        if (had_probe_launches && test_emit_bookkeeping_hook_ && *test_emit_bookkeeping_hook_)
            (*test_emit_bookkeeping_hook_)(); // test seam (mirrors PR #4225's fix): models an
                                              // allocation failure landing right after a probe in
                                              // this same pass already launched

        // Dispatch establishment reports before this pass's notices (rung 9c
        // PR-6 item 1; same order as spark_service.cpp and
        // spark_registry.cpp). What that order guarantees: within ONE dispatch
        // pass, `work.established` is delivered before that pass's own
        // notices. It does NOT cover a commit's own Notification: the commit
        // stages its notice in this visit but re-marks coverage after the
        // visit's drain, so the Notification is staged one pass AFTER that
        // notice. established_ is read by
        // reference, no copy, no mu_ - the write happens-before this thread
        // exists (set_established_sink(), pre-seal, under mu_) and the only
        // later write is stop()'s null-out, after this thread has been
        // joined. A throw on one report is counted (established_failed_; the
        // first one is also logged) and the report is dropped, NOT re-staged:
        // the engine's cache keeps the last delivered value until the next
        // transition of that key, and a persistent throw would otherwise spin
        // the worker. This DIVERGES
        // from spark_service.cpp by design: Service has no per-call catch, so
        // a throw there reaches its run() catch, which invalidates every key
        // to None; here the worker never exits on an exception, so no such
        // invalidation exists. (A throw elsewhere in the pass is different:
        // unwind_pass_locked re-marks every staged report.) No key_gen/
        // staleness re-check is needed here (unlike Notice's
        // notice_still_current): the staged incarnation IS the identity, and
        // SparkEngine::report_established drops any report whose incarnation
        // no longer names the key's current watch.
        if (established_) {
            for (const auto& e : work.established) {
                try {
                    established_(e.key, e.incarnation, e.at, e.coverage);
                } catch (...) {
                    // Log only the FIRST drop; the rest are counted. The log
                    // itself must never throw out of this handler.
                    if (established_failed_.fetch_add(1, std::memory_order_relaxed) == 0) {
                        try {
                            spdlog::warn("spark_file: an establishment report for '{}' was "
                                         "dropped (sink threw); further drops are not logged",
                                         ::yuzu::log_key_token(e.key));
                        } catch (...) {
                        }
                    }
                }
            }
        }

        for (auto& n : work.notices) {
            try {
                // #2012/#3840 review finding 8: revalidate EVERY notice
                // (Emit included — see notice_still_current's own doc
                // comment for why the "Emit has no idempotent state to
                // corrupt" argument no longer holds) before dispatch. A
                // dropped notice here — Emit or Fault — is marked Stale, not
                // Unattempted (#2012/#3840 review finding 3's Notice::
                // Outcome, round-3 opine): the registration it was staged
                // for no longer exists, so neither "restore this epoch's
                // debt" nor "clear it" means anything for whatever replaced
                // it, and publish_pass_locked/unwind_pass_locked must be
                // able to tell this apart from a notice that never got a
                // chance to try at all.
                if (!notice_still_current(n)) {
                    n.outcome = FilePassWork::Notice::Outcome::Stale;
                    continue;
                }
                if (n.kind == FilePassWork::Notice::Kind::Fault) {
                    if (fault_)
                        fault_(n.key, n.faulted, n.reason);
                } else if (emit_) {
                    emit_(n.key, SparkData{std::monostate{}});
                }
                n.outcome = FilePassWork::Notice::Outcome::Submitted;
            } catch (...) {
                n.outcome = FilePassWork::Notice::Outcome::Failed;
                if (n.kind == FilePassWork::Notice::Kind::Emit)
                    emit_failed_.fetch_add(1, std::memory_order_relaxed);
                else
                    fault_failed_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    /// A staged notice is dispatched only if (1) its key is STILL registered
    /// to the very watch it was recorded for, at the SAME registration
    /// generation (#2012/#3840 review finding 8 — key_gen_'s own doc
    /// comment: directory identity alone cannot distinguish a key that was
    /// unwatch()'d then watch()'d again, sharing that directory with a
    /// still-live sibling key, from its own earlier registration), and (2)
    /// for a Fault, the watch still wants that health state reported (UP-1:
    /// a re-arm between staging and dispatch must not inherit the old
    /// edge). A short mu_ acquisition off the caller's own lock; never
    /// blocks. Applied to Emit notices too as of finding 8 — the previous
    /// "Emit has no idempotent state to corrupt" argument (matching
    /// spark_registry.cpp's fault_action_still_current precedent, which has
    /// no directory-sharing/key-reuse hazard to begin with) is disproven by
    /// the key-reuse case: a stale Emit landing on a replacement
    /// registration misattributes a change under the OLD target to whatever
    /// the key is now watching. The extra mu_ acquisition per Emit is the
    /// accepted cost — see this PR's own review for the trade.
    [[nodiscard]] bool notice_still_current(const FilePassWork::Notice& n) {
        std::lock_guard lk(mu_);
        auto ki = key_index_.find(n.key);
        if (ki == key_index_.end() || ki->second.gen != n.key_gen)
            return false;
        auto it = dirs_.find(n.dirkey);
        if (it == dirs_.end() || it->second.get() != n.watch)
            return false;
        if (n.kind != FilePassWork::Notice::Kind::Fault)
            return true;
        return it->second->health_reported_faulted == n.faulted &&
              it->second->health_desired_faulted == n.faulted;
    }

    /// Relock half: publish launched probes with re-validation; reconcile
    /// every notice's dispatch outcome (#2012/#3840 review finding 3,
    /// structural change: replaces three copied-key outcome vectors with an
    /// allocation-free per-Notice Outcome enum, iterated here in two passes
    /// over the already-stable work.notices — Submitted first, then Failed —
    /// rather than dispatch-recorded order. This preserves the pre-existing
    /// "a failure always wins over a sibling success in the same resync
    /// batch" guarantee the original two-separate-loops code produced as a
    /// side effect of loop order; a single dispatch-order pass would let a
    /// LATER Submitted sibling reset resync_attempts back to 0 after an
    /// EARLIER Failed sibling had already re-armed it. Only reached when
    /// run_off_lock() completed normally — every notice already has a
    /// determinate Submitted/Failed/Stale outcome, never Unattempted (an
    /// exception escaping run_off_lock itself routes to unwind_pass_locked
    /// instead, which handles Unattempted notices on its own).
    void publish_pass_locked(FilePassWork& work) {
        reconcile_probe_launches_locked(work);
        reconcile_notice_outcomes_locked(work);
    }

    /// Reconcile every notice with a DETERMINATE dispatch outcome
    /// (Submitted or Failed) against current watch state — Submitted pass
    /// first, then Failed pass, preserving the pre-existing "a failure
    /// always wins over a sibling success in the same resync batch"
    /// guarantee the original two-separate-vectors code produced as a side
    /// effect of loop order (a single dispatch-order pass would let a LATER
    /// Submitted sibling reset resync_attempts back to 0 after an EARLIER
    /// Failed sibling had already re-armed it). Notices still Outcome::
    /// Unattempted (never dispatched at all) or Outcome::Stale (dropped by
    /// notice_still_current) are untouched here — see
    /// restore_unattempted_notices_locked for the former. Shared by
    /// publish_pass_locked (the normal path, where every notice is already
    /// determinate) and unwind_pass_locked (#2012/#3840 review, round-3
    /// table opine: one unconditional reconciliation function on both
    /// paths, matching every other recovery surface in this file).
    /// noexcept: every op is scalar/lookup/clock-read, and the one
    /// known-throwing diagnostic (spdlog::warn/fs::path::string(),
    /// #2012/#3840 review finding 6) is locally caught.
    void reconcile_notice_outcomes_locked(FilePassWork& work) noexcept {
        using Outcome = FilePassWork::Notice::Outcome;
        for (auto& n : work.notices) {
            if (n.kind != FilePassWork::Notice::Kind::Emit || !n.is_resync ||
                n.outcome != Outcome::Submitted)
                continue;
            auto it = dirs_.find(n.dirkey);
            if (it != dirs_.end() && it->second.get() == n.watch &&
                it->second->resync_epoch == n.resync_epoch) {
                it->second->resync_attempts = 0;
                it->second->resync_dispatch_in_flight = false; // this epoch's flight is over
                                                                // (#2012/#3840 review round-3,
                                                                // CDEX-P1-3)
            }
        }
        for (auto& n : work.notices) {
            if (n.kind != FilePassWork::Notice::Kind::Emit) {
                // A Failed Fault (#2012/#3840 review round-3, K-R3-2): staging already
                // optimistically stamped health_reported_faulted before dispatch; force it back
                // to a mismatch on a submit failure, same as an Unattempted Fault already does
                // in restore_unattempted_notices_locked, so the next sweep's unconditional
                // health-edge check re-attempts it rather than silently accepting the drop.
                // Defensive depth only — SparkEngine::report_fault() swallows every failure mode
                // before it reaches this callback (round-2 finding-7 correction), so this path
                // is not known to be reachable in production.
                if (n.kind == FilePassWork::Notice::Kind::Fault && n.outcome == Outcome::Failed) {
                    auto it = dirs_.find(n.dirkey);
                    if (it != dirs_.end() && it->second.get() == n.watch)
                        it->second->health_reported_faulted = !it->second->health_desired_faulted;
                }
                continue;
            }
            if (n.outcome != Outcome::Failed)
                continue;
            auto it = dirs_.find(n.dirkey);
            if (it == dirs_.end() || it->second.get() != n.watch)
                continue;
            DirWatch& w = *it->second;
            if (n.is_resync) {
                if (w.resync_epoch != n.resync_epoch)
                    continue;
                w.needs_resync = true;
                w.resync_dispatch_in_flight = false; // this epoch's flight is over, restored to
                                                      // a fresh (still-outstanding) obligation
                ++w.resync_attempts;
                w.resync_retry_at = Clock::now() +
                                    doubled(admission_seed(), w.resync_attempts,
                                            kFileAdmissionBackoffCap);
                try {
                    spdlog::warn("spark_file: synthetic fire for '{}' threw on submit (attempt "
                                 "{}) - retrying",
                                 ::yuzu::log_key_token(fs::path(w.dir).string()), w.resync_attempts);
                } catch (...) {
                    // Diagnostic only — every state write above already
                    // landed; losing this log line must never abort the
                    // remaining notices' reconciliation in this pass
                    // (#2012/#3840 review finding 6).
                }
            } else {
                // Failed ordinary-emit submission: the change this notice carried is gone
                // (SparkEmitFn returns void — no redelivery) — cover it with a fresh resync
                // obligation, no epoch to match (an ordinary notice never carried one).
                w.needs_resync = true;
                w.resync_epoch = ++resync_epoch_;
            }
        }
    }

    /// Restore every notice this pass never got a chance to attempt
    /// (Outcome::Unattempted — either the whole pass aborted before
    /// run_off_lock(), or run_off_lock() itself threw before reaching this
    /// notice) as if it had never been staged: an is_resync Emit notice's
    /// debt is put back (matching epoch only); an ORDINARY Emit notice gets
    /// a fresh resync obligation (#2012/#3840 review round-3 closure pass —
    /// this notice carried a real, now-lost SparkEmitFn call with no
    /// redelivery path, the exact same loss reconcile_notice_outcomes_locked
    /// already covers for a Failed ordinary Emit; leaving Unattempted
    /// uncovered here was the gap the original round-3 test for this exact
    /// scenario failed to actually exercise — see that test's own history).
    /// A Fault notice's health_reported_faulted is forced back to a
    /// mismatch so the next sweep's unconditional health-edge check
    /// (finding 5) re-attempts it. Stale and determinate (Submitted/Failed)
    /// outcomes are untouched — see reconcile_notice_outcomes_locked for
    /// those. noexcept, called only from unwind_pass_locked.
    void restore_unattempted_notices_locked(FilePassWork& work) noexcept {
        for (const auto& n : work.notices) {
            if (n.outcome != FilePassWork::Notice::Outcome::Unattempted)
                continue;
            auto it = dirs_.find(n.dirkey);
            if (it == dirs_.end() || it->second.get() != n.watch)
                continue;
            DirWatch& w = *it->second;
            if (n.kind == FilePassWork::Notice::Kind::Emit) {
                if (n.is_resync) {
                    if (w.resync_epoch == n.resync_epoch) {
                        w.needs_resync = true;
                        w.resync_dispatch_in_flight = false; // this epoch's flight never even
                                                              // started (#2012/#3840 review round-3)
                    }
                } else {
                    w.needs_resync = true;
                    w.resync_epoch = ++resync_epoch_;
                }
            } else {
                w.health_reported_faulted = !w.health_desired_faulted; // re-stage next pass
            }
        }
    }

    /// Test seam (#4658): top of EVERY worker pass, under mu_, after the pass
    /// reserved its FilePassWork containers and before
    /// process_completion_locked()/sweep_probes_locked(). In the completion
    /// branch the dequeue bookkeeping (io_pending cleared, work.consumed
    /// stamped) precedes it: that is what unwind_pass_locked() recovers when
    /// this throws. A throw here models an allocation failure at that point.
    /// The hook runs under mu_, so it must not call any member that takes mu_
    /// (watch(), watch_incarnation(), unwatch(), stop(), apply_test_controls(),
    /// debug_counters(): self-deadlock). One helper, two call sites (both run()
    /// branches) so they cannot drift.
    void run_pass_hook_locked() {
        if (pass_fail_hook_)
            pass_fail_hook_();
    }

    /// What the caller logs once mu_ is released (never log under mu_ from the
    /// worker: the log I/O would extend the per-type-lock hold watch() sees).
    struct PassOutcome {
        unsigned failures{0};
        std::int64_t delay_ms{0};
        bool flipped_inert{false};
        bool recovered{false};
    };

    /// Per-pass outcome bookkeeping (#4658), under mu_, noexcept. Mirrors
    /// spark_registry.cpp's sweeper_main() success/failure arms (N = 3, backoff
    /// doubling from sweep_cadence capped at 30 s, the 1/2/4/8 log gate, cleared
    /// by the next success). Differences from it:
    ///  - the retry deadline is the wake wait_timeout_locked() returns (this
    ///    mechanism's only timer), not a separate stop-only wait, because run()
    ///    is also the IOCP consumer;
    ///  - the deadline is stamped HERE, before the pass's off-lock tail (the
    ///    log line, FilePassWork destruction), where Registry stamps after its
    ///    tail; wait_timeout_locked() therefore treats a deadline that has
    ///    already passed as "retry due now";
    ///  - logging happens off-lock, after this returns - Registry's sweeper_main()
    ///    does the same since #4704, but keeps its failure count as a sweeper-local
    ///    and captures its PassOutcome inline rather than through a helper;
    ///  - a real completion's pass counts toward the three like any other pass;
    ///  - clearing degraded_ has no `if (core_)` guard: run() is the only writer
    ///    while it executes (see the pass-failure member comment). This is the
    ///    RUNTIME half of the boot/runtime split (#4685) - only degraded_ is
    ///    written here, never boot_inert_.
    [[nodiscard]] PassOutcome note_pass_outcome_locked(bool ok) noexcept {
        PassOutcome out;
        if (ok) {
            if (pass_failures_ != 0) {
                out.recovered = true;
                out.failures = pass_failures_;
                pass_failures_ = 0;
                // MUST reset the deadline: a stale one would pin the next wake and
                // absorb the next nudge.
                pass_backoff_until_ = {};
                pass_backoff_ = {};
                degraded_.store(false, std::memory_order_release);
            }
            return out;
        }
        pass_failed_.fetch_add(1, std::memory_order_relaxed);
        if (pass_failures_ != (std::numeric_limits<unsigned>::max)())
            ++pass_failures_;
        pass_backoff_ = doubled(sweep_cadence(), pass_failures_, kFileAdmissionBackoffCap);
        pass_backoff_until_ = Clock::now() + pass_backoff_;
        out.failures = pass_failures_;
        out.delay_ms = pass_backoff_.count();
        if (pass_failures_ >= kFileWorkerInertAfterFailures &&
            !degraded_.load(std::memory_order_acquire)) {
            degraded_.store(true, std::memory_order_release);
            out.flipped_inert = true;
        }
        return out;
    }

    /// Off-lock, noexcept with an internal catch: an ordinary formatting/
    /// allocation failure is already handled inside spdlog's own logging
    /// pipeline and does not reach here (verified against spdlog's
    /// SPDLOG_TRY/CATCH machinery, #4704 review). This catch(...) is a
    /// last-resort backstop for a genuinely exceptional failure surviving
    /// that pipeline, so the worker cannot be brought down by a diagnostic
    /// log call - run() has NO outer catch of its own. Same wrapping rule as
    /// every other diagnostic in a recovery path in this file.
    static void log_pass_outcome(const PassOutcome& o) noexcept {
        try {
            if (o.recovered) {
                spdlog::info("spark_file: worker pass recovered after {} failure(s)", o.failures);
                return;
            }
            if (o.failures != 0 && (o.failures & (o.failures - 1)) == 0) // 1, 2, 4, 8, ...
                spdlog::error(
                    "spark_file: worker pass failed (consecutive #{}) - retrying in {} ms",
                    o.failures, o.delay_ms);
            if (o.flipped_inert)
                spdlog::error("spark_file: worker failing persistently - file sparks reported "
                              "inert until a pass succeeds");
        } catch (...) {
        }
    }

    /// Undo a pass that threw, under mu_, noexcept: retirements/launches this
    /// pass staged are reconciled the same way publish_pass_locked() would
    /// have (reconcile_probe_launches_locked is unconditional on both paths —
    /// this is the exact PR #4225 defect class spark_registry.cpp's own
    /// review found and fixed: skipping an already-launched entry here on the
    /// assumption the success path will handle it permanently strands that
    /// watch, since nothing else ever relaunches from Pending). If nothing
    /// was dispatched at all (the pass never reached run_off_lock), staged
    /// notices are unwound too so the next pass re-attempts them, and the
    /// completion run() dequeued for this pass (if any) is recovered from
    /// FilePassWork's own preallocated scalars — see their doc comment
    /// (#2012/#3840 gap-1 fix, the "consumed completion" recovery surface
    /// this file's header comment/the PR-B2 plan's item 8 call out as a
    /// File-specific extra Registry didn't need).
    void unwind_pass_locked(FilePassWork& work, bool dispatched) noexcept {
        reconcile_probe_launches_locked(work);
        // Notice-outcome reconciliation runs UNCONDITIONALLY, keyed off each
        // notice's own Outcome rather than the pass-wide `dispatched` flag
        // (#2012/#3840 review, round-3 table opine): `dispatched == true`
        // only means mu_ was released and run_off_lock() was ENTERED, not
        // that every notice inside it was reached — the per-pass test hook
        // (or, in principle, the probe-launch loop) can throw between
        // entering run_off_lock() and the notices loop, leaving every
        // notice still Outcome::Unattempted even though dispatched is
        // already true. reconcile_notice_outcomes_locked handles whatever
        // DID reach a determinate Submitted/Failed outcome (shared with
        // publish_pass_locked — one unconditional reconciliation function
        // on both paths, matching every other recovery surface in this
        // file); restore_unattempted_notices_locked handles whatever never
        // got a chance, exactly as the old `if (!dispatched)` block used to
        // for every notice, since every notice was Unattempted in that case
        // too. Stale notices (a registration that no longer exists) are
        // untouched by both — nothing to reconcile.
        reconcile_notice_outcomes_locked(work);
        restore_unattempted_notices_locked(work);
        work.notices.clear();
        // Re-mark every staged establishment report REGARDLESS of
        // `dispatched` (same reasoning as the notice
        // reconciliation above: `dispatched == true` only means run_off_lock()
        // was ENTERED, not that its established-dispatch loop was reached
        // before the throw that brought us here). Do NOT restore the staged
        // value: the next pass re-stages the watch's CURRENT coverage, which
        // is at least as fresh as what was lost here. dirs_.find on a const
        // std::wstring& does not allocate, so this stays safe for the
        // noexcept contract.
        for (const auto& e : work.established) {
            auto it = dirs_.find(e.dirkey);
            if (it != dirs_.end() && it->second)
                it->second->coverage_report_due = true;
        }
        work.established.clear();
        if (!dispatched) {
            // Consumed-completion recovery: `dispatched == false` here means mu_ was NEVER
            // released between run()'s dequeue (which already cleared consumed->io_pending) and
            // this catch — no other thread could have touched dirs_/ancestors_ in between, so a
            // plain pointer-identity re-scan is exact, not merely defensive. Re-validate anyway
            // (never trust a stored raw pointer without it), matching every other reconciliation
            // site in this file. Only acts if the completion's aftermath was never reached at all
            // (handle still set, io_pending still false, not mid-teardown) — idempotent-safe
            // against a throw landing AFTER process_completion_locked already finished its own
            // handling (reissued, or reset the handle and staged its own retry) for this exact
            // watch, since that leaves nothing matching the guard below.
            if (work.consumed) {
                DirWatch* found = nullptr;
                if (work.consumed_is_anc) {
                    for (auto& [k, slot] : ancestors_)
                        if (slot.get() == work.consumed) {
                            found = slot.get();
                            break;
                        }
                } else {
                    for (auto& [k, slot] : dirs_)
                        if (slot.get() == work.consumed) {
                            found = slot.get();
                            break;
                        }
                }
                if (found && !found->removing && found->handle && !found->io_pending) {
                    DirWatch& w = *found;
                    if (!work.consumed_ok) {
                        // The completion itself was a FAILURE (ok == false) — the read the OS
                        // just reported broken must never be reissued (matches
                        // process_completion_locked's own !ok branch, which resets the handle
                        // before doing anything else). Real dir: cover the gap with a resync
                        // fire, same as that branch, and fall back to the existing, already-
                        // noexcept-proven admission-deferral bookkeeping (no fresh probe
                        // reservation here — that allocates — the next normal pass relaunches it
                        // from Deferred). Ancestor: defer_admission_locked's Deferred/probe-retry
                        // bookkeeping is meaningless for an ancestor entry (never swept for its
                        // own probe) — stamp the allocation-free dead marker instead
                        // (#2012/#3840 review finding 2) so sweep_probes_locked's own ancestor
                        // loop finishes the (allocating) invalidation on the next normal pass,
                        // reassigning every dependent rather than leaving them permanently
                        // sheltered behind a handle-less, un-invalidated ancestor.
                        w.handle.reset();
                        if (work.consumed_is_anc) {
                            w.dead_pending_invalidate = true;
                        } else {
                            w.needs_resync = true;
                            w.resync_epoch = ++resync_epoch_;
                            defer_admission_locked(w, DetachedLaunch::LaunchFailed);
                            // A lost path's retry wait is not a slow establishment: the
                            // drain in process_completion_locked marks the grace spent
                            // for the same reason (accepted_at is from the original
                            // establishment, so the next sweep would count slow_op_total
                            // and overwrite fault_reason). Scalar write, noexcept-safe.
                            if (w.path_lost)
                                w.grace_counted = true;
                        }
                    } else if (work.consumed_is_anc) {
                        // Ancestors carry no keys/resync — best effort is keeping it armed.
                        // route_noop_rearm() is the existing, allocation-free reissue path (a
                        // syscall + two scalar writes). A failure here has no allocation-free
                        // invalidation available (invalidate_ancestor_locked() allocates) —
                        // stamp the dead marker instead (#2012/#3840 review finding 2), same as
                        // the !consumed_ok branch above; route_noop_rearm() itself already reset
                        // the handle on failure, matching every other dead_pending_invalidate
                        // site's precondition.
                        if (!route_noop_rearm(w))
                            w.dead_pending_invalidate = true;
                        else
                            // Successful rearm still means this ancestor
                            // fired (#2012/#3840 review finding 8): every
                            // dependent owes a fresh discovery attempt for
                            // the possible appearance the consumed
                            // completion represented. reresolve_absent_
                            // locked() allocates (a candidates vector +
                            // stage_probe_locked's own job) and cannot run
                            // from this noexcept recovery function directly
                            // — mark_reappearance_locked is its
                            // allocation-free equivalent, deferring the
                            // actual probe to sweep_probes_locked's Idle
                            // branch on the next pass instead of launching
                            // it immediately.
                            mark_reappearance_locked(w.map_key);
                    } else {
                        // Real dir, and the completion itself succeeded: whatever notification it
                        // carried is unrecoverable (never parsed) — cover it with a coarse resync,
                        // scalar-only, matching the local catch in process_completion_locked's
                        // real-dir branch. Try to keep the watch armed by reissuing directly — the
                        // IDENTICAL ReadDirectoryChangesW call process_completion_locked's own
                        // real-dir branch makes, NOT route_noop_rearm() (documented as the
                        // ancestor-only reissue path, and it additionally consults
                        // ancestor_rearm_fail_hook_ — a test seam scoped to ancestor watches that
                        // must not be able to interfere with a real-dir reissue). On failure, fall
                        // back to the existing, already-noexcept-proven admission-deferral
                        // bookkeeping (no fresh probe reservation here — that allocates — the next
                        // normal pass relaunches it from Deferred).
                        w.needs_resync = true;
                        w.resync_epoch = ++resync_epoch_;
                        w.io_pending = ::ReadDirectoryChangesW(w.handle.get(), w.buf, sizeof(w.buf),
                                                               FALSE, kFilter, nullptr, &w.ov,
                                                               nullptr) != 0;
                        if (!w.io_pending) {
                            w.handle.reset();
                            defer_admission_locked(w, DetachedLaunch::LaunchFailed);
                            // Same guard as the failed-completion arm above: a lost path's
                            // retry wait is not a slow establishment, so mark the grace
                            // spent (else the next sweep counts slow_op_total and overwrites
                            // fault_reason). Scalar write, noexcept-safe.
                            if (w.path_lost)
                                w.grace_counted = true;
                        }
                    }
                }
            }
        }
        // Everything else this pass staged for off-lock disposal
        // (dead_watches/old_handles/dead_results/stale_calls) was already
        // FULLY removed from dirs_/ancestors_ (or never inserted at all)
        // before being staged — see attach_*_locked's/create_ancestor_from_
        // probe_locked's own comments — so there is nothing to "put back"
        // for them; they simply finish disposing, off-lock, when `work` is
        // destroyed by the caller after this function returns.
    }

    void unwatch_locked(const std::string& key, FilePassWork& work) {
        auto ki = key_index_.find(key);
        if (ki == key_index_.end())
            return;
        const std::wstring dirkey = ki->second.dirkey;
        const std::wstring fname = ki->second.fname;
        key_index_.erase(ki);
        auto di = dirs_.find(dirkey);
        if (di == dirs_.end())
            return;
        DirWatch& w = *di->second;
        auto fi = w.keys.find(fname);
        if (fi != w.keys.end()) {
            fi->second.erase(key);
            if (fi->second.empty())
                w.keys.erase(fi);
        }
        if (!w.keys.empty())
            return;
        // No spark cares about this dir any more: cancel any outstanding
        // discovery obligation first (never let a late probe commit into a
        // DirWatch nobody references), then tear it down.
        if (w.call) {
            work.stale_calls.push_back(std::move(*w.call));
            w.call.reset();
            probe_discarded_.fetch_add(1, std::memory_order_relaxed);
        }
        if (w.verify_call) {
            work.stale_calls.push_back(std::move(*w.verify_call)); // capacity: reserve_discard_capacity
            w.verify_call.reset();
        }
        if (w.sentinel_call) {
            work.stale_calls.push_back(std::move(*w.sentinel_call)); // capacity: as above
            w.sentinel_call.reset();
        }
        w.probe = ProbeState::Idle; // no further retry is meaningful once retired
        detach_sentinel_locked(w, fsn::MemberKind::Target); // before the retire below (#7877 F2)
        release_ancestor_locked(w);
        if (w.io_pending && w.handle) {
            w.removing = true;
            cancel_read_locked(w);
            push_retiring(di->second); // may throw — see push_retiring's own contract; on a throw
                                       // di->second stays whole (already removing+cancelled) for
                                       // drop_watch() to reclaim, matching every other call site
            dirs_.erase(di);
        } else {
            work.dead_watches.push_back(std::move(di->second));
            dirs_.erase(di);
        }
    }

    /// If `t0` (a caller's entry time, unused as of PR-B2 — kept only as the
    /// note_if_slow name is gone) ... [removed; slow_op_total is now produced
    /// exclusively by grace_check_locked(), mirroring spark_registry.cpp — no
    /// blocking OS call ever runs under mu_ any more, so the pre-PR-B2
    /// "wall-clock a call held under the lock" meaning no longer applies].

    /// Move a cancelled-but-still-io_pending DirWatch into retiring_, bumping
    /// the gauge and warning once per cap/2 crossing (#1979). UNCHANGED from
    /// the pre-PR-B2 code (#2839's own hardening) — the exact-order contract
    /// this function documents is untouched by this PR.
    void push_retiring(std::unique_ptr<DirWatch>& w) {
        if (retire_fault_hook_for_test_) {
            auto hook = std::move(retire_fault_hook_for_test_);
            retire_fault_hook_for_test_ = nullptr;
            hook();
        }
        retiring_.emplace_back();        // MAY THROW — `w` untouched, caller keeps ownership
        if (w && w->retired_at == Clock::time_point{})
            w->retired_at = Clock::now(); // #7875: the stuck-deadline anchor (sweep_stuck_reads_locked)
        retiring_.back() = std::move(w); // noexcept: unique_ptr move-assign
        // #7875: the worker's wait must be recomputed to include this entry's stuck deadline
        // (wait_timeout_locked); a caller-thread unwatch otherwise leaves an idle worker in a
        // wait computed before the entry existed, possibly unbounded.
        nudge_locked();
        const auto prev = retiring_gauge_.fetch_add(1, std::memory_order_relaxed);
        if (prev + 1 == retiring_cap() / 2) {
            try {
                spdlog::warn("spark_file: retiring_ crossed {} of {} pending IOCP teardowns; "
                             "sentinel-driven shelter invalidation is paused while it stays at or "
                             "above this level",
                             retiring_cap() / 2, retiring_cap());
            } catch (...) {
            }
        }
    }

    bool is_ancestor_watch(DirWatch* w) const {
        for (const auto& [k, slot] : ancestors_)
            if (slot.get() == w)
                return true;
        return false;
    }

    /// Test seam only (the completion stash), under mu_: the armed watch with this id that can
    /// accept a handed-back completion, or null. A watch qualifies only when it is in dirs_ or
    /// ancestors_, is not `removing` and has no read outstanding (`io_pending`): a swallowed
    /// completion leaves exactly that state. One already retired to retiring_ is deliberately
    /// not found (its read is cancelled and owned by the drain), and one re-armed since the
    /// swallow is not either (a second completion for it would be a second one in flight). In
    /// both cases the handed-back completion is dropped, never replayed. By-construction
    /// hardening: the removing and io_pending predicates have no test observer (a mutation
    /// to id-only keeps every case green).
    static bool can_take_replay(const std::unique_ptr<DirWatch>& slot, std::uint64_t id) noexcept {
        return slot && slot->id == id && !slot->removing && !slot->io_pending;
    }
    DirWatch* find_watch_by_id_locked(std::uint64_t id) const {
        for (const auto& [k, slot] : dirs_)
            if (can_take_replay(slot, id))
                return slot.get();
        for (const auto& [k, slot] : ancestors_)
            if (can_take_replay(slot, id))
                return slot.get();
        return nullptr;
    }

    void drop_watch(DirWatch* w) {
        for (auto it = dirs_.begin(); it != dirs_.end(); ++it)
            if (it->second.get() == w) {
                dirs_.erase(it);
                return;
            }
        for (auto it = ancestors_.begin(); it != ancestors_.end(); ++it)
            if (it->second.get() == w) {
                ancestors_.erase(it);
                return;
            }
        for (auto it = retiring_.begin(); it != retiring_.end(); ++it)
            if (it->get() == w) {
                retiring_.erase(it);
                retiring_gauge_.fetch_sub(1, std::memory_order_relaxed);
                return;
            }
        // A parked stuck read is destroyed here, under mu_, only on a path that did not take it
        // first: run() takes a drained one (take_stuck_read_locked) and frees it off the lock
        // before reaching any drop_watch call, in both its removing and its stop_ branch.
        (void)take_stuck_read_locked(w);
    }

    /// #7875: if `w` is a parked stuck read, remove it from stuck_reads_ and hand it back (its
    /// completion has been dequeued, so nothing outstanding refers to its buffer); else null.
    /// Under mu_; never throws.
    std::unique_ptr<DirWatch> take_stuck_read_locked(DirWatch* w) noexcept {
        for (auto it = stuck_reads_.begin(); it != stuck_reads_.end(); ++it)
            if (it->get() == w) {
                std::unique_ptr<DirWatch> out = std::move(*it);
                stuck_reads_.erase(it);
                stuck_reads_gauge_.fetch_sub(1, std::memory_order_relaxed);
                stuck_read_drained_.fetch_add(1, std::memory_order_relaxed);
                return out;
            }
        return nullptr;
    }

    void run() {
        // #8985: the pulse brackets every stretch of this loop that is not the one wait below.
        // First statement, so the first lock acquisition is inside the interval and `lk` is
        // destroyed before the Scope closes. Inside the interval: the whole pass under mu_,
        // run_off_lock, publish/unwind, and the off-lock tail (log_pass_outcome and the
        // FilePassWork destruction). Outside it: the three detached lanes (probe_lane_,
        // verify_lane_, rearm_lane_) and their workers, caller-thread paths in
        // watch()/unwatch()/stop() (including stop()'s own post-join completion wait), and a
        // worker parked in this idle wait (owner ruling 67).
        // There is no `worker_dead` writer for this worker (#8985): this function has no outer
        // try, so an exception that escapes it ends the process rather than leaving a silent
        // dead worker, and it returns only when stop_ is set. Any future death path must
        // publish `worker_dead` and must not bypass the pulse.
        const SparkWorkerPulse::Scope pulse_scope(pulse_);
        std::unique_lock lk(mu_);
        while (!stop_.load(std::memory_order_acquire)) {
            // The wake is recomputed by every iteration EXCEPT one that follows a skipped
            // parent-watch completion (#7877 F2). Such a completion changed nothing, so it must
            // not push back what is already owed: the wait then runs to the ABSOLUTE deadline
            // the last recomputation stored, and once that has passed the next completion is
            // no longer skipped (see below). Otherwise completions arriving faster than one
            // cadence would keep a finished check from ever being harvested.
            DWORD timeout_ms = 0;
            if (replay_.empty()) {
                const auto wait_now = Clock::now();
                if (sentinel_skipped_) {
                    timeout_ms = INFINITE;
                    if (maintenance_due_at_) {
                        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                            *maintenance_due_at_ - wait_now).count();
                        timeout_ms = left <= 0 ? 0 : static_cast<DWORD>(left);
                    }
                } else {
                    timeout_ms = wait_timeout_locked(wait_now);
                    if (timeout_ms == INFINITE)
                        maintenance_due_at_.reset(); // nothing is owed
                    else
                        maintenance_due_at_ = wait_now + std::chrono::milliseconds(timeout_ms);
                }
            }
            sentinel_skipped_ = false;
            lk.unlock();
            // No mechanism lock is held here. If the interval that is ending ran past the stall
            // deadline, the mechanism read inert from the deadline until now: say so once, off
            // every lock, BEFORE closing the interval (if the logger itself wedged, the worker
            // then still reads stalled, which is true). This is reached when a pass ends and the
            // worker returns to its wait; if stop_ is set when the pass ends, the loop exits
            // first and nothing is logged (`stalled` still clears). A stuck worker cannot log
            // its own onset. try/catch: run() has no outer try, so an escaping logger exception
            // would leave the thread function.
            {
                const auto ran = pulse_.active_for();
                const auto deadline =
                    std::chrono::nanoseconds{stall_deadline_ns_.load(std::memory_order_relaxed)};
                if (ran > deadline) {
                    // The text says "one pass", but `ran` is the whole stretch the pulse brackets:
                    // it also counts any wait for mu_ and the previous pass's off-lock tail
                    // (log_pass_outcome, FilePassWork destruction), not only the pass body.
                    try {
                        spdlog::warn(
                            "spark_file: worker ran one pass for {} ms (stall deadline {} ms): "
                            "the file mechanism read inert from the deadline until the pass "
                            "ended",
                            std::chrono::duration_cast<std::chrono::milliseconds>(ran).count(),
                            std::chrono::duration_cast<std::chrono::milliseconds>(deadline)
                                .count());
                    } catch (...) {
                    }
                }
            }
            pulse_.end();
            DWORD bytes = 0;
            ULONG_PTR ckey = 0;
            LPOVERLAPPED ov = nullptr;
            BOOL gqcs_ok =
                ::GetQueuedCompletionStatus(iocp_.get(), &bytes, &ckey, &ov, timeout_ms);
            // Before the relock: a worker that wakes and then blocks on mu_ is inside a pass
            // (a caller thread holding mu_ is the wedge this catches). No other stamp exists:
            // every `continue` below returns to the same end()/wait/begin() triple.
            pulse_.begin();
            lk.lock();

            // Test seam: a released stash entry becomes the completion of the watch it
            // names, when that watch is still armed. An entry whose watch is gone is dropped.
            StashedCompletion rep{};
            bool replayed = false;
            while (ov == nullptr && !replayed && !replay_.empty()) {
                rep = replay_.front();
                replay_.erase(replay_.begin());
                if (DirWatch* rw = find_watch_by_id_locked(rep.id)) {
                    ckey = reinterpret_cast<ULONG_PTR>(rw);
                    ov = &rw->ov;
                    replayed = true;
                } else {
                    stash_dropped_.fetch_add(1, std::memory_order_relaxed);
                }
            }
            // A parent-watch completion is classified FIRST, by its tagged key, and never reaches
            // the pointer cast below (#7877 F2): its key is an id, not a DirWatch address. It is
            // fully handled here, before any FilePassWork exists, by a noexcept handler, so there
            // is nothing for a failed pass to recover. A completion that changed no member goes
            // straight back to the wait; one that did falls through to an ordinary sweep pass.
            if (ov != nullptr && !replayed && fsn::is_sentinel_key(static_cast<std::uint64_t>(ckey))) {
                const bool changed = handle_sentinel_completion_locked(
                    static_cast<std::uint64_t>(ckey), gqcs_ok != FALSE, bytes);
                if (stop_.load(std::memory_order_acquire))
                    break;
                if (!changed) {
                    if (fsn::maintenance_skip_allowed(Clock::now(), maintenance_due_at_)) {
                        sentinel_skipped_ = true; // back to the wait; the deadline stands
                        continue;
                    }
                    // The owed deadline has passed while unrelated completions kept arriving:
                    // this one runs the full pass.
                    sentinel_maintenance_forced_.fetch_add(1, std::memory_order_relaxed);
                }
                ov = nullptr; // serve it as a sweep pass (the control-wake branch below)
            }
            const bool real_completion = (ov != nullptr);
            if (real_completion) {
                // Consume it BEFORE checking stop_, regardless of whether we
                // are about to stop: a packet dequeued right before stop() is
                // observed must have its DirWatch's io_pending cleared here,
                // or stop()'s own cancel/reap loop would wait for a
                // completion that can never arrive again (the pre-PR-B2
                // file.cpp:750 trap).
                auto* w = reinterpret_cast<DirWatch*>(ckey);
                w->io_pending = false;
                if (notify_fail_hook_ && notify_fail_hook_(w->dir))
                    gqcs_ok = FALSE; // test seam: override the kernel's own result; see
                                     // FileMechanismTestControls::notify_fail_hook's doc comment
                if (replayed) { // a stashed completion handed back: restore what it carried
                    gqcs_ok = rep.ok;
                    bytes = rep.bytes;
                }
                if (!replayed && completion_suppress_hook_ && !w->removing &&
                    !stop_.load(std::memory_order_acquire) &&
                    suppressed_.size() < suppressed_.capacity() &&
                    completion_suppress_hook_(w->dir, gqcs_ok != FALSE, bytes)) {
                    suppressed_.push_back({w->id, gqcs_ok, bytes}); // test seam: swallow this completion
                    continue;
                }
                if (stop_.load(std::memory_order_acquire)) {
                    if (w->removing) {
                        // #7875: a parked stuck read is freed off the lock, as in the
                        // ordinary removing branch below: closing a handle on a slow
                        // redirector can block. stop() is waiting in join(), not on mu_.
                        if (auto dead = take_stuck_read_locked(w)) {
                            lk.unlock();
                            dead.reset();
                            lk.lock();
                        } else {
                            drop_watch(w);
                        }
                    }
                    break;
                }
                if (w->removing) {
                    // A cancelled watch's completion drained (#2012/#3840
                    // review, round-3 table opine): free it immediately,
                    // before this pass's own scratch reserve() calls below
                    // get a chance to throw. Without this, a reserve()
                    // failure landing here would leave `w` permanently
                    // orphaned — unwind_pass_locked's consumed-completion
                    // recovery explicitly excludes a `removing` watch (never
                    // reissues a cancelled read), and nothing else will ever
                    // call drop_watch() for it again (no more I/O can
                    // complete once io_pending is false and removing is
                    // true). Matches process_completion_locked's own
                    // (now-redundant for this exact path, still needed for
                    // its other callers) removing check.
                    if (auto dead = take_stuck_read_locked(w)) {
                        // #7875: a parked stuck read has finally drained. Its handle may be on a
                        // redirector whose close blocks, so it is destroyed with mu_ released
                        // (#4278). Nothing else refers to it any more. The close still runs on
                        // this, the only worker thread: a close that blocks stalls the worker
                        // (outside mu_; the stall detector reports it).
                        lk.unlock();
                        dead.reset();
                        lk.lock();
                        continue;
                    }
                    drop_watch(w);
                    continue;
                }
                FilePassWork work;
                // Consumed-completion recovery scalars (#2012/#3840 gap-1 fix): stamped FIRST,
                // unconditionally, BEFORE this pass's own scratch reserve() calls below — this
                // dequeue can never be redelivered regardless of what happens next, so these
                // three preallocated scalars must already be correct before ANY fallible
                // operation in this pass, not merely before process_completion_locked. See
                // FilePassWork's own doc comment.
                work.consumed = w;
                work.consumed_ok = static_cast<bool>(gqcs_ok);
                work.consumed_is_anc = is_ancestor_watch(w);
                bool dispatched = false;
                bool ok = true;
                try {
                    // Reserves moved inside the try (#2012/#3840 review,
                    // round-3 table opine): they used to run BEFORE this
                    // block, so an escaping bad_alloc was uncaught —
                    // std::terminate, not a contained failed pass. work.
                    // consumed is already valid above regardless of where a
                    // throw lands from here on, so unwind_pass_locked's
                    // consumed-completion recovery still applies correctly
                    // even if the very first reserve() call is what throws.
                    // + kSentinelArmConcurrency: at most that many re-arm jobs are staged,
                    // launched and reconciled per pass.
                    const std::size_t cap =
                        dirs_.size() + ancestors_.size() + 1 + fsn::kSentinelArmConcurrency;
                    work.probe_launches.reserve(cap);
                    work.stale_calls.reserve(cap);
                    work.dead_results.reserve(cap);
                    work.dead_watches.reserve(cap);
                    work.old_handles.reserve(2 * cap); // a commit may also discard a parent handle
                    run_pass_hook_locked();
                    process_completion_locked(*w, gqcs_ok, bytes, work);
                    sweep_probes_locked(work, Clock::now());
                    lk.unlock();
                    dispatched = true;
                    run_off_lock(work);
                    lk.lock();
                    publish_pass_locked(work);
                } catch (...) {
                    if (!lk.owns_lock())
                        lk.lock();
                    ok = false;
                    unwind_pass_locked(work, dispatched);
                }
                const PassOutcome po = note_pass_outcome_locked(ok);
                // FilePassWork's own doc comment: "Destroyed only with mu_
                // released" (#2012/#3840 review finding 3) — publish_pass_
                // locked()/unwind_pass_locked() both need mu_ HELD while
                // they run (they touch dirs_/ancestors_), but `work` itself
                // (old_handles/dead_results/stale_calls/dead_watches — every
                // one of which can call CloseHandle/CancelIo on destruction,
                // with no proven Win32 latency bound for a handle to an
                // unresponsive remote share) must not destruct until AFTER
                // mu_ is released, on EITHER path — matches spark_registry.
                // cpp's `dead = std::move(work)` pattern.
                lk.unlock();
                log_pass_outcome(po);
                { FilePassWork dead = std::move(work); }
                lk.lock();
                continue;
            }
            if (stop_.load(std::memory_order_acquire))
                break;
            // Pass-failure backoff (#4658): a control wake (watch()/unwatch()/
            // apply_test_controls() nudge, or a timeout that landed a tick
            // early) while the retry deadline is still in the future is ABSORBED, as
            // spark_registry.cpp's stop-only backoff predicate absorbs
            // nudged_: what the nudge announced is durable state in dirs_/
            // ancestors_ and is served by the retry pass at the deadline. Sits
            // after the stop_ check above, so stop() never waits on a backoff.
            // A real completion (the branch above) is never absorbed: its
            // io_pending bookkeeping was consumed at dequeue.
            if (pass_backoff_until_ > Clock::now())
                continue;
            // Control wake (ckey == kControlKey, posted by watch()/unwatch()/
            // apply_test_controls()/stop() — though stop() already checked
            // above) or a scheduled timeout (WAIT_TIMEOUT) — either way,
            // sweep: something new may be due, or this IS the nudge telling
            // us to look now.
            FilePassWork work;
            bool dispatched = false;
            bool ok = true;
            try {
                // Reserves moved inside the try (#2012/#3840 review,
                // round-3 table opine) — same reasoning as the
                // real_completion branch above; `work.consumed` stays
                // nullptr here regardless (no completion to recover on
                // this branch), so no ordering concern.
                const std::size_t cap = dirs_.size() + 1 + fsn::kSentinelArmConcurrency;
                work.probe_launches.reserve(cap);
                work.stale_calls.reserve(cap);
                work.dead_results.reserve(cap);
                work.dead_watches.reserve(cap);
                work.old_handles.reserve(2 * cap); // a commit may also discard a parent handle
                run_pass_hook_locked();
                sweep_probes_locked(work, Clock::now());
                lk.unlock();
                dispatched = true;
                run_off_lock(work);
                lk.lock();
                publish_pass_locked(work);
            } catch (...) {
                if (!lk.owns_lock())
                    lk.lock();
                ok = false;
                unwind_pass_locked(work, dispatched);
            }
            const PassOutcome po = note_pass_outcome_locked(ok);
            // See the identical comment on the real_completion branch above
            // (#2012/#3840 review finding 3).
            lk.unlock();
            log_pass_outcome(po);
            { FilePassWork dead = std::move(work); }
            lk.lock();
        }
    }

    mutable std::mutex mu_;
    detail::EventHandle iocp_; ///< IOCP handle (closed via CloseHandle)
    SparkEmitFn emit_;
    SparkFaultFn fault_;
    /// Establishment-signal sink (rung 9c PR-6 item 1) - written once by
    /// set_established_sink() before start(), read only by run_off_lock() on
    /// the worker thread with mu_ released (same happens-before argument as
    /// emit_/fault_ above: the write happens-before the worker thread spawns
    /// in start(), and stop() nulls it only after the worker has been
    /// joined).
    SparkEstablishedFn established_;
    /// One-way latch (rung 9c PR-6 item 1): set as the FIRST statement of
    /// start(), never cleared by stop() - SparkEngine itself is single-shot,
    /// so no production caller ever needs to re-arm the sink after a stop().
    bool sink_sealed_{false};
    std::thread worker_;
    std::atomic<bool> stop_{true};
    std::unordered_map<std::wstring, std::unique_ptr<DirWatch>> dirs_;      ///< real watched dirs
    std::unordered_map<std::wstring, std::unique_ptr<DirWatch>> ancestors_; ///< recreate-recovery
    std::vector<std::unique_ptr<DirWatch>> retiring_; ///< watches awaiting a drained completion
    /// #7875: reads whose cancel outlasted the stuck deadline: a lost path's old object after
    /// escalate_stuck_read_locked handed its state to a fresh watch, or a retired watch moved
    /// out of retiring_ (sweep_stuck_reads_locked). Each is `removing`, keeps its handle,
    /// OVERLAPPED and buffer, is re-cancelled every sweep, and is freed only once its own
    /// completion is dequeued: off the lock in run(), or at stop() after the reap saw it
    /// (under mu_, like retiring_); stop() quarantines one whose completion never came. Never
    /// counted against kRetiringCap; bounded by stuck_read_cap() and one per map_key.
    std::vector<std::unique_ptr<DirWatch>> stuck_reads_;
    std::unordered_map<std::string, KeyBinding> key_index_; ///< key→(dir,fname,gen,incarnation)
    /// Mechanism-global: bumped every time a key is (re-)registered via
    /// watch() (#2012/#3840 review finding 8) — a Notice staged for one
    /// registration of a key must not land on a REPLACEMENT registration of
    /// the SAME key string (unwatch(K); watch(K) racing run()'s off-lock
    /// dispatch window, for a directory kept alive by a still-live sibling
    /// key) — directory identity alone cannot distinguish the two.
    std::uint64_t key_gen_{0};
    /// Mechanism-global (never per-watch, so a stale pointer cannot alias a
    /// fresh watch): bumped at every probe reservation.
    std::uint64_t gen_{0};
    /// Mechanism-global: bumped whenever an observation gap is recorded.
    std::uint64_t resync_epoch_{0};

    SparkDetachedLane probe_lane_;
    SparkDetachedLane verify_lane_; ///< identity verifications only (#5719 item 5)
    /// Standalone sentinel re-arm jobs only (#7877 F2). A lane of its own so that its
    /// active_workers() is the PHYSICAL count of re-arm workers, abandoned ones included (an
    /// abandoned call's worker is still parked in its open), and so that a hung parent open can
    /// never take one of the discovery lane's slots. Same F3 counter as the other two lanes.
    SparkDetachedLane rearm_lane_;

    // Parent-directory watches (#7877 F2). All under mu_.
    /// Live slots by folded parent path. A slot retired in place (its move to the retiring
    /// list threw) stays here marked `removing` until its completion frees it.
    std::unordered_map<std::wstring, std::unique_ptr<ParentSentinel>> sentinels_;
    /// Slots awaiting their cancelled read's completion. Its own list and its own bound
    /// (fsn::kSentinelRetiringCap), which refuses only NEW sentinel arms: a File watch is never
    /// refused because of sentinels (retiring_ and its cap are untouched by them).
    std::vector<std::unique_ptr<ParentSentinel>> sentinel_retiring_;
    /// id -> slot, covering both containers above. Non-owning; what a completion key and a
    /// member's back-reference are resolved through.
    fsn::SentinelIdTable<ParentSentinel> sentinel_by_id_;
    ReadDirChangesExFn read_ex_{nullptr}; ///< resolved in start(); null: plain records only
    bool sentinel_turn_{true}; ///< whose turn it is when one lane slot is contended (pick_quota)
    /// The absolute wake the worker's last recomputation stored (nullopt: nothing owed), and
    /// whether the last iteration skipped a parent-watch completion. Worker only, under mu_.
    std::optional<Clock::time_point> maintenance_due_at_;
    bool sentinel_skipped_{false};

    /// Pass-failure episode (#4658). Written only by run() (the sole worker),
    /// under mu_; read under mu_ by wait_timeout_locked() and debug_counters().
    /// pass_backoff_until_ is the retry deadline of the open episode
    /// (pass_failures_ != 0; epoch = no episode): while it is in the future no
    /// timer-driven pass runs, and wait_timeout_locked() returns it as the wake
    /// (or "now" once it has passed). Not atomic: every reader holds mu_.
    /// degraded_ (below) is the RUNTIME half of the boot/runtime split (#4685):
    /// while run() executes it is the ONLY writer of degraded_ (boot_inert_'s two
    /// `true` stores sit on paths in start() where the worker never runs, its
    /// `false` store precedes the spawn), so a runtime recovery can never clear a
    /// boot-time refusal and vice versa. A runtime-flipped degraded_ survives
    /// stop() until the next start() clears it (alongside boot_inert_);
    /// SparkEngine is single-shot, so nothing reads it in between.
    unsigned pass_failures_{0};                 ///< consecutive failed passes; 0 = last pass ok
    Clock::time_point pass_backoff_until_{};    ///< epoch = no active backoff
    std::chrono::milliseconds pass_backoff_{0}; ///< last computed delay; 0 outside an episode
    std::atomic<std::uint64_t> pass_failed_{0}; ///< all-time failed passes (mirrors Registry's
                                                ///< sweep_pass_failed_)

    /// BOOT-TIME refusal (#4685): start() could not bind the IOCP or spawn the
    /// worker - every watch() is refused. Written only from start() (see above).
    std::atomic<bool> boot_inert_{false};
    /// RUNTIME degradation (#4685): the worker's pass-failure episode above has
    /// crossed kFileWorkerInertAfterFailures. watch() is still accepted while
    /// this is true - the obligation is served once a pass next succeeds. (A stalled pass,
    /// pulse_ below, is a separate cause that never sets this flag.)
    /// Written from both start() (cleared on a successful bind) and run() (see
    /// note_pass_outcome_locked above).
    std::atomic<bool> degraded_{false};
    /// "Inside a pass" for the worker thread (spark_worker_pulse.hpp, #8985). Stamped only by
    /// run() (Scope first, end() before the one worker wait, begin() right after it); reset in
    /// start() before the thread exists and in stop() after the join. NO sentinel path and NO
    /// pass-outcome path writes it or the deadline below: `stalled` is a third, derived cause
    /// that adds no writer to degraded_ or boot_inert_. Coverage limits: the interval covers
    /// the whole pass under mu_, run_off_lock, publish/unwind and the off-lock tail
    /// (log_pass_outcome, FilePassWork destruction); it does NOT cover the detached lanes
    /// (probe_lane_, verify_lane_, rearm_lane_) and their workers, caller-thread paths in
    /// watch()/unwatch()/stop(), or a worker parked in its idle wait (owner ruling 67).
    SparkWorkerPulse pulse_;
    /// Stall deadline in nanoseconds; a test control may lower it (zero leaves it unchanged).
    std::atomic<std::int64_t> stall_deadline_ns_{
        std::chrono::duration_cast<std::chrono::nanoseconds>(kSparkWorkerStallDeadline).count()};
    std::atomic<std::uint64_t> retiring_gauge_{0};
    std::atomic<std::uint64_t> watch_rejected_{0};
    std::atomic<std::uint64_t> quarantined_{0};
    std::atomic<std::uint64_t> slow_op_{0}; ///< an accepted obligation missed its health grace
                                            ///< (PR-B2: no longer "a blocking call held mu_ too
                                            ///< long" — nothing blocks under mu_ any more)
    std::atomic<std::uint64_t> probe_launched_{0};
    std::atomic<std::uint64_t> probe_admission_rejected_{0};
    std::atomic<std::uint64_t> probe_launch_failed_{0};
    std::atomic<std::uint64_t> probe_backend_failed_{0};
    std::atomic<std::uint64_t> probe_discarded_{0};
    std::atomic<std::uint64_t> synthetic_fires_{0};
    std::atomic<std::uint64_t> health_edges_{0};
    std::atomic<std::uint64_t> emit_failed_{0};
    std::atomic<std::uint64_t> fault_failed_{0};
    std::atomic<std::uint64_t> resync_retries_{0};
    std::atomic<std::uint64_t> established_failed_{0}; ///< established() threw when invoked
    // #7658: verify_launched_, verify_unverifiable_, verify_refused_, verify_launch_failed_,
    // path_lost_stuck_ and verify_starved_ are also surfaced on stats().file_verify.
    std::atomic<std::uint64_t> verify_same_{0};         ///< #5719 item 5 verification outcomes
    std::atomic<std::uint64_t> verify_lost_{0};
    std::atomic<std::uint64_t> verify_unverifiable_{0};
    std::atomic<std::uint64_t> verify_launched_{0};      ///< verify launches that started a worker
    std::atomic<std::uint64_t> verify_refused_{0};       ///< verify launch refused by a full lane
    std::atomic<std::uint64_t> verify_launch_failed_{0}; ///< verify launch failed (thread creation)
    std::atomic<std::uint64_t> path_lost_stuck_{0};      ///< lost paths whose drain exceeded the deadline
    std::atomic<std::uint64_t> path_lost_escalated_{0};  ///< #7875: see FileMechanismDebugCounters
    std::atomic<std::uint64_t> stuck_read_refused_{0};
    std::atomic<std::uint64_t> stuck_read_from_retiring_{0};
    std::atomic<std::uint64_t> stuck_read_drained_{0};
    std::atomic<std::uint64_t> stuck_read_reaped_in_stop_{0}; ///< parked reads stop() cancelled and counted
    std::atomic<std::uint64_t> stuck_read_quarantined_{0};    ///< parked reads stop() quarantined
    std::atomic<std::size_t> stuck_reads_gauge_{0};
    std::atomic<std::size_t> stuck_read_cap_override_{0}; ///< 0 = use kStuckReadCap
    std::atomic<std::uint64_t> path_lost_drained_ok_{0}; ///< drains whose completion carried `ok`
    std::atomic<std::uint64_t> path_lost_flaps_{0};      ///< losses counted as flaps (backoff seeded)
    std::atomic<std::uint64_t> verify_starved_{0};       ///< due verifications unlaunched past the threshold
    std::atomic<std::uint64_t> sweep_passes_{0};         ///< sweep_probes_locked passes (debug: spin check)
    std::atomic<std::uint64_t> stash_dropped_{0};        ///< handed-back stash entries dropped, not replayed
    /// A watch registration has been committed (#7658). Stored (true, idempotent) under mu_ on
    /// every committed watch_incarnation; never reset, so it outlives the last unwatch and stop().
    /// Gates stats().file_verify only.
    std::atomic<bool> file_engaged_{false};

    // Parent-directory watch, the "sentinel" (#7877 F2): counters (test surface only) and the
    // test-control state. See FileMechanismDebugCounters for what each counter means.
    std::atomic<std::uint64_t> sentinel_armed_{0};
    std::array<std::atomic<std::uint64_t>, fsn::kUnarmedReasonCount> sentinel_unarmed_{};
    std::atomic<std::uint64_t> sentinel_gate_deferred_{0};
    std::atomic<std::uint64_t> sentinel_shelter_reconfirms_{0};
    std::atomic<std::uint64_t> sentinel_records_{0};
    std::atomic<std::uint64_t> sentinel_records_matched_{0};
    std::atomic<std::uint64_t> sentinel_records_matched_id_only_{0};
    std::atomic<std::uint64_t> sentinel_overflows_{0};
    std::atomic<std::uint64_t> sentinel_debt_created_{0};
    std::atomic<std::uint64_t> sentinel_debt_starved_{0};
    std::atomic<std::uint64_t> sentinel_verify_launched_{0};
    std::atomic<std::uint64_t> sentinel_verify_same_{0};
    std::atomic<std::uint64_t> sentinel_verify_lost_{0};
    std::atomic<std::uint64_t> sentinel_verify_unverifiable_{0};
    std::atomic<std::uint64_t> sentinel_same_resync_{0};
    std::atomic<std::uint64_t> sentinel_retry_pulled_{0};
    std::atomic<std::uint64_t> sentinel_shelter_invalidations_{0};
    std::atomic<std::uint64_t> sentinel_shelter_live_teardowns_{0};
    std::atomic<std::uint64_t> sentinel_completion_failed_{0};
    std::atomic<std::uint64_t> sentinel_rearm_launched_{0};
    std::atomic<std::uint64_t> sentinel_rearm_failed_{0};
    std::atomic<std::uint64_t> sentinel_stale_slot_{0};
    std::atomic<std::uint64_t> sentinel_stray_completion_{0};
    std::atomic<std::uint64_t> sentinel_maintenance_forced_{0};
    std::atomic<std::uint64_t> sentinel_local_failures_{0};
    std::atomic<std::uint64_t> sentinel_extended_downgraded_{0};
    std::atomic<std::uint64_t> sentinel_extended_transient_{0};
    std::atomic<std::uint64_t> sentinel_verify_hung_warned_{0};
    std::atomic<std::uint64_t> sentinel_shelter_gate_warned_{0};
    std::atomic<std::uint64_t> sentinel_retiring_cap_warned_{0};
    std::atomic<std::int64_t> sentinel_floor_ms_{fsn::kSentinelFloor.count()};
    std::atomic<std::size_t> sentinel_buffer_bytes_{fsn::kSentinelBufBytes};
    bool sentinel_retiring_cap_latched_{false}; ///< the retiring-at-cap warning was logged; only under mu_
    bool parent_sentinel_off_{false};          ///< test control; only under mu_
    std::size_t shelter_gate_retiring_bias_{0}; ///< test control; only under mu_
    /// Test seams read by detached workers with no lock (hence shared_ptrs, set under mu_).
    std::shared_ptr<const std::function<DWORD(std::wstring_view)>> sentinel_open_hook_;
    std::shared_ptr<const std::function<void(std::wstring_view)>> probe_post_open_hook_;
    /// Test seam; only under mu_.
    std::function<bool(FileSentinelStage, std::wstring_view)> sentinel_fail_hook_;
    std::function<void(std::wstring_view)> health_edge_fail_hook_; ///< test seam; only under mu_
    /// Test seam; only under mu_. Nonzero: the next extended first read of a slot fails with
    /// this error without being issued (then cleared).
    DWORD sentinel_extended_fail_err_{0};
    unsigned sentinel_extended_fail_left_{0}; ///< how many more extended first reads it fails

    std::atomic<std::size_t> retiring_cap_override_{0}; ///< 0 = use kRetiringCap
    std::atomic<std::int64_t> caller_wait_ms_{kFileCallerWaitBudget.count()};
    std::atomic<std::int64_t> health_grace_ms_{kFileHealthGrace.count()};
    std::atomic<std::int64_t> sweep_cadence_ms_{kFileSweepCadence.count()};
    std::atomic<std::int64_t> backend_retry_base_ms_{kFileBackendRetryBase.count()};
    std::atomic<std::int64_t> admission_seed_ms_{kFileAdmissionBackoffSeed.count()};
    std::atomic<std::int64_t> traversal_budget_ms_{kFileProbeTraversalBudget.count()};
    std::atomic<std::int64_t> path_verify_ms_{kFilePathVerifyInterval.count()};
    std::atomic<std::int64_t> path_lost_stuck_ms_{kPathLostStuckDeadline.count()};

    std::shared_ptr<const std::function<void(std::wstring_view)>> probe_hook_; ///< test seam
    std::shared_ptr<const std::function<void()>> test_emit_bookkeeping_hook_;  ///< test seam
    std::shared_ptr<const std::function<void()>> test_verify_launch_hook_;     ///< test seam (#7658)
    /// test seam; read/written only under mu_ (see apply_test_controls's comment).
    std::function<bool(std::wstring_view)> ancestor_rearm_fail_hook_;
    std::function<void(std::wstring_view)> completion_hook_; ///< test seam; only under mu_
    /// Test seam, read by detached verify workers with no lock (hence a shared_ptr, set under mu_).
    std::shared_ptr<const std::function<DWORD(std::wstring_view)>> verify_hook_;
    /// Test seam, only under mu_: a dequeued completion the hook swallowed, and one handed back.
    /// It names its watch by `id`, never by address (see next_watch_id), so an entry can outlive
    /// its watch without anything dereferencing it; stop() clears both vectors.
    struct StashedCompletion {
        std::uint64_t id;
        BOOL ok;
        DWORD bytes;
    };
    std::function<bool(std::wstring_view, bool, unsigned long)> completion_suppress_hook_;
    std::function<bool(std::wstring_view)> cancel_block_hook_; ///< #7875 test seam, under mu_
    bool cancel_block_in_stop_{false};                         ///< #7875 test seam, under mu_
    std::vector<StashedCompletion> suppressed_;
    std::vector<StashedCompletion> replay_;
    std::function<void()> pass_fail_hook_; ///< test seam (#4658); only under mu_
    /// Test seams added for #2012/#3840 PR-B2 review findings 1/4/5/6/7 - all
    /// read/written only under mu_, same contract as ancestor_rearm_fail_hook_/
    /// completion_hook_ above (every call site they fire from runs under mu_).
    std::function<void(std::wstring_view)> reserve_probe_fail_hook_;
    std::function<void(std::wstring_view)> resolve_log_fail_hook_;
    std::function<void(std::wstring_view)> ancestor_insert_fail_hook_;
    std::function<void(std::wstring_view)> watch_register_fail_hook_;
    std::function<bool(std::wstring_view)> attach_fail_hook_;
    std::function<void(std::wstring_view)> commit_attach_fail_hook_; ///< round-3 table opine
    std::function<bool(std::wstring_view)> notify_fail_hook_;        ///< round-3 closure pass
    std::function<void(std::wstring_view)> ancestor_invalidate_fail_hook_; ///< round-3 closure pass
    std::function<bool(std::wstring_view)> real_rearm_fail_hook_;    ///< round-3 closure pass

    /// #2839 test seam; null = no-op. Set-then-use, single-shot: push_retiring
    /// consumes it.
    std::function<void()> retire_fault_hook_for_test_;
};

} // namespace

std::unique_ptr<ISparkMechanism> make_file_mechanism() {
    // no shared F3 counter (tests); the default interval, NEVER zero (zero is off).
    return std::make_unique<WindowsFileMechanism>(nullptr, kFilePathVerifyDefault);
}

std::unique_ptr<ISparkMechanism>
make_file_mechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter,
                    std::chrono::milliseconds path_verify) {
    return std::make_unique<WindowsFileMechanism>(std::move(f3_counter), path_verify);
}

bool set_file_retire_fault_hook_for_test(ISparkMechanism& mech, std::function<void()> hook) {
    auto* file = dynamic_cast<WindowsFileMechanism*>(&mech);
    if (file == nullptr)
        return false;
    file->set_retire_fault_hook_for_test(std::move(hook));
    return true;
}

bool set_file_test_controls_for_test(ISparkMechanism& mech, FileMechanismTestControls controls) {
    auto* real = dynamic_cast<WindowsFileMechanism*>(&mech);
    if (!real)
        return false;
    real->apply_test_controls(std::move(controls));
    return true;
}

std::optional<FileMechanismDebugCounters> file_debug_counters_for_test(const ISparkMechanism& mech) {
    const auto* real = dynamic_cast<const WindowsFileMechanism*>(&mech);
    if (!real)
        return std::nullopt;
    return real->debug_counters();
}

} // namespace yuzu::agent

#else // ── Non-Windows: file-change spark is Windows-only for the MVP ──────────

namespace yuzu::agent {

std::unique_ptr<ISparkMechanism> make_file_mechanism() {
    return nullptr; // no mechanism → SparkEngine rejects arm(File) off Windows
}

std::unique_ptr<ISparkMechanism>
make_file_mechanism(std::shared_ptr<std::atomic<std::size_t>> /*f3_counter*/,
                    std::chrono::milliseconds /*path_verify*/) {
    return nullptr; // same platform contract as the zero-argument form; interval ignored
}

bool set_file_retire_fault_hook_for_test(ISparkMechanism&, std::function<void()>) {
    // #2839: nothing to hook. make_file_mechanism() returns nullptr here, so no file
    // mechanism can exist on this platform. Defined rather than omitted so the
    // declaration links everywhere and a cross-platform test can call it and branch on
    // the result, instead of every caller needing its own #ifdef.
    return false;
}

bool set_file_test_controls_for_test(ISparkMechanism&, FileMechanismTestControls) {
    return false; // nothing to control off Windows
}

std::optional<FileMechanismDebugCounters> file_debug_counters_for_test(const ISparkMechanism&) {
    return std::nullopt;
}

} // namespace yuzu::agent

#endif // _WIN32
