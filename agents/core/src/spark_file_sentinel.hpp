/**
 * spark_file_sentinel.hpp - the pure half of the File mechanism's parent-directory watch
 * (#7877 step F2: a watch on the parent of every held directory handle, the "sentinel").
 *
 * WHAT THIS IS. spark_file.cpp (Windows only) owns the sentinel slots, their I/O and their
 * lifetime. This header holds only the parts of that work that are functions of plain values:
 * the policy constants, the tagged completion key, a bounds-checked walker over a directory
 * change-notification buffer, the reconciliation-debt state machine with its retry pull-forward
 * and flap-run predicate, the check-lane pick order, the admission gates, the unarmed reasons, the
 * attach decision, the failure restamp, the maintenance-deadline rule, the parent-revalidation
 * rule, and the member index and id table of a sentinel slot. It names no OS type,
 * takes no lock and makes no OS call, so it compiles on every platform and is exercised on Linux
 * and macOS by tests/unit/test_spark_file_sentinel.cpp (cases tagged [f2sentinel]). The same shape
 * as spark_registry_verdict.hpp: a header the Windows-only translation unit includes inside
 * `#ifdef _WIN32`, and a test that includes it everywhere.
 *
 * WHAT IT IS NOT. It issues no read, owns no handle and decides no lifetime. The tests of this
 * header prove the arithmetic and the bounds. They do not prove that spark_file.cpp calls these
 * functions at the right sites: that wiring is covered only by the Windows mechanism cases.
 *
 * INDEPENDENCE FROM THE PERIODIC CHECK. Nothing here reads the periodic identity check's
 * interval. The sentinel's floor is its own positive constant, so the design holds when that
 * interval is zero. A lexical test pins that this file never names that setting.
 *
 * WINDOWS MACROS. spark_mechanism.hpp includes this header, so it is compiled in translation
 * units that include windows.h without NOMINMAX. Every min and max call is therefore written
 * (std::min)(...) / (std::max)(...), the form the rest of agents/core/src uses in headers.
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::agent::file_sentinel {

// ── Policy constants ─────────────────────────────────────────────────────────────────────────

/// The minimum spacing between two sentinel-driven identity checks of one watched directory, and
/// between two sentinel-driven invalidations of one shelter. A compile-time positive constant.
/// spark_file.cpp holds a copy in an atomic only so a test control can shorten it; no control
/// can make it zero.
inline constexpr std::chrono::milliseconds kSentinelFloor{5'000};
static_assert(kSentinelFloor.count() > 0, "the sentinel floor must be positive");

/// Size of a sentinel's notify buffer. A policy value, not a measured one: a four-record rename
/// round trip of 255-unit names is about 2.5 KiB in the extended layout.
inline constexpr std::size_t kSentinelBufBytes = 8 * 1024;
/// The smallest buffer a test control may ask for (used to force an overflow).
inline constexpr std::size_t kSentinelBufMinBytes = 512;

/// Sentinel slots that may wait for their cancelled read to drain. At this bound NEW sentinel
/// arms are refused; a File watch itself is never refused because of sentinels.
inline constexpr std::size_t kSentinelRetiringCap = 64;
/// Standalone re-arm jobs that may be outstanding across the mechanism.
inline constexpr std::size_t kSentinelArmConcurrency = 4;
/// Sentinel-driven shelter invalidations allowed in one sweep pass.
inline constexpr std::size_t kShelterInvalidatePerPass = 8;
/// Floors a due debt may stay unlaunched, or a check may stay in flight, before it is counted as
/// starved (observation only). Signed on purpose: it multiplies a floor and is compared with a
/// signed time difference, and an unsigned factor would turn that comparison unsigned.
inline constexpr std::int64_t kSentinelDebtStarvedFloors = 3;

/// The longest leaf name, in UTF-16 units, the completion handler folds on its stack.
inline constexpr std::size_t kMaxLeafUnits = 255;

// ── Tagged completion key ────────────────────────────────────────────────────────────────────
//
// A directory watch associates with the completion port under its own address, which is at
// least 2-aligned, so its low bit is 0; the control key is 0. A sentinel associates under
// (id << 1) | 1, where id is never reused. The worker classifies the low bit BEFORE it casts a
// key to a watch pointer, and finds the slot through an id lookup, so a completion for a slot
// that no longer exists is a counted no-op and never a stale pointer.

/// The largest id that survives the shift.
inline constexpr std::uint64_t kMaxSentinelId = (std::uint64_t{1} << 63) - 1;

[[nodiscard]] constexpr std::uint64_t sentinel_key(std::uint64_t id) noexcept {
    return (id << 1) | std::uint64_t{1};
}
[[nodiscard]] constexpr bool is_sentinel_key(std::uint64_t key) noexcept {
    return (key & std::uint64_t{1}) != 0;
}
[[nodiscard]] constexpr std::uint64_t sentinel_id_of(std::uint64_t key) noexcept {
    return key >> 1;
}

// ── Notify-record walker ─────────────────────────────────────────────────────────────────────
//
// Two record layouts, both little-endian and both chained by a byte offset to the next record
// (0 on the last one):
//
//   Plain    (FILE_NOTIFY_INFORMATION):          next u32 @0, action u32 @4, name byte count
//                                                u32 @8, name @12.
//   Extended (FILE_NOTIFY_EXTENDED_INFORMATION): next u32 @0, action u32 @4, file id u64 @64,
//                                                name byte count u32 @80, name @84.
//
// The extended offsets are the ones guard_file.cpp already reads. Every field is read through
// memcpy at a checked offset: no struct is laid over the buffer, so alignment and the platform's
// wchar_t width do not matter.

enum class NotifyLayout : std::uint8_t { Plain, Extended };

inline constexpr std::size_t kPlainNameLenOff = 8;
inline constexpr std::size_t kPlainNameOff = 12;
inline constexpr std::size_t kExFileIdOff = 64;
inline constexpr std::size_t kExNameLenOff = 80;
inline constexpr std::size_t kExNameOff = 84;

/// One record. `name` borrows the walked buffer (UTF-16LE bytes, an even count) and is valid
/// only inside the callback.
struct NotifyRecord {
    std::uint32_t action{0};
    bool has_file_id{false};  ///< true only in the extended layout
    std::uint64_t file_id{0}; ///< the 64-bit file id of the object the record names
    std::span<const std::byte> name;
};

/// How a walk ended. The caller must treat anything but Clean as "records may have been lost".
enum class WalkEnd : std::uint8_t {
    Clean,    ///< the last record's next offset was 0 and every record was in bounds
    Empty,    ///< zero bytes: the kernel's overflow signal, no record to read
    Malformed ///< a truncated, overlapping or out-of-range record stopped the walk
};

struct WalkResult {
    WalkEnd end{WalkEnd::Empty};
    std::size_t records{0}; ///< records yielded before the walk ended
};

namespace detail {
[[nodiscard]] inline std::uint32_t read_u32(std::span<const std::byte> b,
                                            std::size_t off) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, b.data() + off, sizeof v);
    return v;
}
[[nodiscard]] inline std::uint64_t read_u64(std::span<const std::byte> b,
                                            std::size_t off) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, b.data() + off, sizeof v);
    return v;
}
} // namespace detail

/// Walk the records in `buf`, calling `on_record(const NotifyRecord&)` for each one that lies
/// wholly inside the buffer. A record is yielded only after its header, its name and its next
/// offset have all been checked; the walk stops at the first record that fails a check and
/// reports Malformed, with the earlier records already yielded. A next offset must be 0 or must
/// step past this record's own header and name and land on another full record's start, so the
/// walk always terminates. `on_record` must not throw. Allocates nothing.
template <class Fn>
[[nodiscard]] WalkResult walk_notify_records(std::span<const std::byte> buf, NotifyLayout layout,
                                             Fn&& on_record) noexcept {
    if (buf.empty())
        return {WalkEnd::Empty, 0};
    const bool extended = layout == NotifyLayout::Extended;
    const std::size_t name_len_off = extended ? kExNameLenOff : kPlainNameLenOff;
    const std::size_t name_off = extended ? kExNameOff : kPlainNameOff;

    std::size_t off = 0;
    std::size_t count = 0;
    for (;;) {
        // Invariant: off < buf.size().
        const std::span<const std::byte> rec = buf.subspan(off);
        if (rec.size() < name_off)
            return {WalkEnd::Malformed, count}; // not even a header
        const std::size_t next = detail::read_u32(rec, 0);
        const std::size_t name_bytes = detail::read_u32(rec, name_len_off);
        if (name_bytes % 2 != 0 || name_bytes > rec.size() - name_off)
            return {WalkEnd::Malformed, count}; // half a unit, or a name past the end
        const std::size_t extent = name_off + name_bytes;
        if (next != 0 && (next < extent || next >= rec.size()))
            return {WalkEnd::Malformed, count}; // overlaps this record, or starts past the end

        NotifyRecord out;
        out.action = detail::read_u32(rec, 4);
        out.has_file_id = extended;
        out.file_id = extended ? detail::read_u64(rec, kExFileIdOff) : 0;
        out.name = rec.subspan(name_off, name_bytes);
        on_record(static_cast<const NotifyRecord&>(out));
        ++count;

        if (next == 0)
            return {WalkEnd::Clean, count};
        off += next;
    }
}

/// UTF-16 units in a record's name.
[[nodiscard]] constexpr std::size_t name_units(const NotifyRecord& r) noexcept {
    return r.name.size() / 2;
}

/// Returned by copy_name_units when the name has more units than the output holds.
inline constexpr std::size_t kNameDoesNotFit = (std::numeric_limits<std::size_t>::max)();

/// Decode a record's UTF-16LE name bytes into `out` (a 16-bit unit type: wchar_t on Windows,
/// char16_t in the tests). Returns the number of units written, or kNameDoesNotFit with `out`
/// untouched when the name is longer than `out`. Never truncates: a truncated leaf could equal a
/// different member's leaf, so the caller treats "does not fit" as a record it cannot attribute.
template <class Unit>
    requires(sizeof(Unit) == 2)
[[nodiscard]] std::size_t copy_name_units(std::span<const std::byte> name,
                                          std::span<Unit> out) noexcept {
    const std::size_t units = name.size() / 2;
    if (units > out.size())
        return kNameDoesNotFit;
    for (std::size_t i = 0; i < units; ++i) {
        const auto lo = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(name[2 * i]));
        const auto hi = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(name[2 * i + 1]));
        out[i] = static_cast<Unit>(static_cast<std::uint16_t>(lo | (hi << 8)));
    }
    return units;
}

// ── Reconciliation debt ──────────────────────────────────────────────────────────────────────
//
// A sentinel record never fires and never faults directly. For a watched directory it creates
// DEBT: plain scalars on the watch, owed until a DECIDED identity check covers them. Debt is
// durable because only a decided harvest moves `settled`: staging, launching, a refused or
// failed launch, a pass that throws and a commit never clear it.
//
// The snapshot rule. A record bumps `gen` when the worker DEQUEUES it, which is later than the
// rename itself. A check staged afterwards opens the path later still. So every fact with
// gen <= snap was already true when the check looked, and a fact dequeued after staging
// (gen > snap) stays owed: the trailing recheck, one floor after the launch.
//
// Why the LOWEST unsettled resync-worthy generation is tracked. A finished check is harvested
// at the next pass, up to one cadence later. Keyed on the highest generation, a second record
// dequeued in that window would sit above the snapshot and the Same would stage nothing,
// although the check re-opened the path after the first record; a stream of brief rename blips
// could defer the fire for as long as it lasted. Keyed on the lowest, every Same whose snapshot
// covers ANY worthy record stages one fire. The re-seed to snap + 1 is conservative: at most
// one extra fire, one floor later.
//
// Every function takes `now` and the floor as parameters and reads no clock. All times are on
// the steady clock, the clock spark_file.cpp uses.

using TimePoint = std::chrono::steady_clock::time_point;
using Millis = std::chrono::milliseconds;

struct SentinelDebt {
    std::uint64_t gen{0};           ///< bumped by every debt-creating fact
    std::uint64_t settled{0};       ///< highest gen proven covered by a DECIDED check
    std::uint64_t resync_low{0};    ///< LOWEST unsettled resync-worthy gen (0 = none)
    std::uint64_t resync_high{0};   ///< highest resync-worthy gen (0 exactly when resync_low is)
    std::uint64_t establish_gen{0}; ///< gen of the last Establish debt
    std::uint64_t snap{0};          ///< gen captured when the outstanding check was STAGED
    TimePoint due_at{};             ///< earliest next sentinel-driven launch
    TimePoint last_launch_at{};     ///< floor anchor: the last check launch that STARTED
    TimePoint last_pull_at{};       ///< pull-forward floor anchor (never reset at a commit)
    bool pull_pending{false};       ///< a matching record arrived before the lost read drained
};

/// The resync-worthy causes: after a Same that covers one of these, the directory's contents
/// may have changed while its name pointed elsewhere, so a resync fire is owed.
enum class DebtCause : std::uint8_t {
    Event,    ///< a record naming this member (by leaf or by file id)
    Overflow, ///< the sentinel's buffer overflowed, or a record could not be attributed
    Failed,   ///< the sentinel's read completed in error or could not be reissued
    /// A standalone re-arm attached a sentinel after a gap with none. Noted ONLY when a re-arm
    /// attaches. Never noted at a stale-slot detach: the Same that found the slot stale has
    /// already staged whatever fire was owed, and debt at the detach would make a parent that
    /// stays refused produce a new episode and a new fire every floor.
    Rearm
};

[[nodiscard]] constexpr bool owed(const SentinelDebt& d) noexcept {
    return d.gen != d.settled;
}

/// `now + d`, and always strictly later than `now`: a due item that a gate refused, and a check
/// that was just staged, must never be due again in the same instant (that is a zero-timeout
/// spin). Used for every restamp: the admission seed after staging or a refused launch, and the
/// sweep cadence after any gate outside the check lane.
[[nodiscard]] constexpr TimePoint gate_restamp(TimePoint now, Millis d) noexcept {
    return now + (std::max)(d, Millis{1});
}

namespace detail {
/// Due time for debt that becomes owed at `now`: at once, or one floor after the last launch.
[[nodiscard]] constexpr TimePoint floored(TimePoint anchor, TimePoint now, Millis floor) noexcept {
    return anchor == TimePoint{} ? now : (std::max)(now, anchor + floor);
}
constexpr void bump(SentinelDebt& d, TimePoint now, Millis floor) noexcept {
    const bool was_owed = owed(d);
    ++d.gen;
    if (!was_owed)
        d.due_at = floored(d.last_launch_at, now, floor);
}
} // namespace detail

/// A matching record, an overflow, a dead sentinel read or a standalone re-arm.
constexpr void note_debt(SentinelDebt& d, DebtCause /*cause*/, TimePoint now,
                         Millis floor) noexcept {
    detail::bump(d, now, floor);
    d.resync_high = d.gen;
    if (d.resync_low == 0)
        d.resync_low = d.gen;
}

/// An in-commit arm. The confirming check it owes is NOT resync-worthy on its own (otherwise
/// every establishment would fire a spurious re-read). `commit_staged_resync` says the commit
/// itself staged a resync fire: that fire is dispatched after every earlier record, so it covers
/// them and the worthy range is cleared.
constexpr void note_establish(SentinelDebt& d, TimePoint now, Millis floor,
                              bool commit_staged_resync) noexcept {
    detail::bump(d, now, floor);
    d.establish_gen = d.gen;
    if (commit_staged_resync)
        d.resync_low = d.resync_high = 0;
}

/// A check is staged, sentinel-driven OR periodic. The due time is stamped FIRST, before the
/// caller allocates anything, so a failure to stage can never be a hot loop.
constexpr void stage_verify(SentinelDebt& d, TimePoint now, Millis admission_seed) noexcept {
    d.due_at = gate_restamp(now, admission_seed);
    d.snap = d.gen;
}

/// The launch started a worker.
constexpr void launch_started(SentinelDebt& d, TimePoint now) noexcept {
    d.last_launch_at = now;
}

/// The launch was refused, failed, was found stale at the publish check, or the pass threw
/// before it. The debt is untouched; only the snapshot and the due time move.
constexpr void launch_not_started(SentinelDebt& d, TimePoint now, Millis admission_seed) noexcept {
    d.snap = 0;
    d.due_at = gate_restamp(now, admission_seed);
}

struct SameOutcome {
    bool stage_resync{false}; ///< the caller sets needs_resync and takes a resync epoch
    /// The caller may record that the commit was verified. False only when a sentinel-driven
    /// check's snapshot ended on the Establish debt, so the confirming check after a
    /// re-establishment cannot end a flap run and the retry damping keeps its meaning.
    bool ends_flap_run{true};
};

/// The check found the same directory at the path. `periodic_launch` says the check was staged
/// by the periodic path rather than by sentinel debt.
[[nodiscard]] constexpr SameOutcome harvest_same(SentinelDebt& d, Millis floor,
                                                 bool periodic_launch) noexcept {
    SameOutcome out;
    out.stage_resync = d.resync_low != 0 && d.resync_low <= d.snap;
    out.ends_flap_run = periodic_launch || d.establish_gen == 0 || d.snap != d.establish_gen;
    d.settled = (std::max)(d.settled, d.snap);
    if (d.resync_high > d.snap)
        d.resync_low = d.snap + 1;
    else
        d.resync_low = d.resync_high = 0;
    d.snap = 0;
    if (owed(d))
        d.due_at = d.last_launch_at + floor; // the trailing recheck
    return out;
}

/// The check found a different object, or nothing, at the path. The caller takes the existing
/// path-lost route (which owes its own resync); the snapshot is settled because the loss and
/// the commit that follows it cover those facts.
constexpr void harvest_lost(SentinelDebt& d) noexcept {
    d.settled = (std::max)(d.settled, d.snap);
    d.snap = 0;
}

/// The check could not decide, its worker threw, or its result was lost. Debt stays.
constexpr void harvest_undecided(SentinelDebt& d, Millis floor) noexcept {
    d.snap = 0;
    d.due_at = d.last_launch_at + floor;
}

/// The harvest dropped the result because the watch is path-lost or no longer eligible. Debt
/// stays; the loss route or the next commit takes over.
constexpr void harvest_dropped(SentinelDebt& d) noexcept {
    d.snap = 0;
}

/// The member has no directory handle to check any more (it committed in Ancestor mode, or was
/// unwatched): nothing is owed. The pull anchor is deliberately left alone.
constexpr void settle_detached(SentinelDebt& d) noexcept {
    d.settled = d.gen;
    d.resync_low = d.resync_high = 0;
}

/// The time half of the launch predicate. The caller ANDs the watch-state half (eligible, no
/// check outstanding, probe idle, not path-lost); the wake clause uses the same predicate
/// without the time test, so a state that cannot launch never produces a wake.
[[nodiscard]] constexpr bool sentinel_due(const SentinelDebt& d, TimePoint now) noexcept {
    return owed(d) && now >= d.due_at;
}

// ── Pull-forward of the retry for a lost directory ───────────────────────────────────────────

/// A matching record arrived for a watch that is in a loss episode and waiting for its retry.
/// Pulls `next_retry_at` forward to one floor after the last pull (or to `now`), never later
/// than it already is. Returns whether it moved. Bound: at most one pulled retry per floor per
/// watch, and each pull needs a new record, so it is not self-sustaining. `last_pull_at` is
/// never reset at a commit, so a loop of commits cannot beat the floor.
[[nodiscard]] constexpr bool pull_retry(SentinelDebt& d, TimePoint now, Millis floor,
                                        TimePoint& next_retry_at) noexcept {
    const TimePoint t = detail::floored(d.last_pull_at, now, floor);
    if (t < next_retry_at) {
        next_retry_at = t;
        d.last_pull_at = t;
        return true;
    }
    return false;
}

// ── Flap run ─────────────────────────────────────────────────────────────────────────────────

/// Whether a loss right now continues a flap run (and so lengthens the retry). A run needs a
/// commit that followed a loss and has not been verified since. Because the confirming check
/// after an arm does not count as that verification, a run also ends on age: a commit that has
/// stood for `retry_cap` is no longer a flap. Without the age term, a watch with no periodic
/// check and no further record would treat every later loss as a flap for good.
[[nodiscard]] constexpr bool is_flap(bool after_loss_commit, bool verified_since_commit,
                                     TimePoint now, TimePoint committed_at,
                                     Millis retry_cap) noexcept {
    return after_loss_commit && !verified_since_commit && (now - committed_at) < retry_cap;
}

// ── Check-lane pick order ────────────────────────────────────────────────────────────────────

/// What the sweep knows about one watch that is due for a check.
struct PickKey {
    bool sentinel_due{false};    ///< due because of sentinel debt (else: due periodically)
    TimePoint due_at{};          ///< SentinelDebt::due_at (sentinel class only)
    TimePoint last_attempt_at{}; ///< last check staged or harvested, whatever its verdict
                                 ///< (DirWatch::last_verify_at; periodic class only)
};

/// Strict order of admission to the check lane: sentinel-due watches first, earliest due first;
/// then periodic candidates, least recently ATTEMPTED first (#8187 item 13). The periodic key
/// is the last attempt, not the last decided check: a watch whose checks keep ending undecided
/// would otherwise keep the oldest stamp and be re-picked ahead of every healthy watch. The
/// sentinel class needs no such change: an undecided check moves its due_at to one floor after
/// its launch (harvest_undecided).
[[nodiscard]] constexpr bool pick_before(const PickKey& a, const PickKey& b) noexcept {
    if (a.sentinel_due != b.sentinel_due)
        return a.sentinel_due;
    return a.sentinel_due ? a.due_at < b.due_at : a.last_attempt_at < b.last_attempt_at;
}

/// How many free lane slots each class takes in one pass.
struct PickQuota {
    std::size_t sentinel{0};
    std::size_t periodic{0};
    bool sentinel_turn{true}; ///< whose turn is next when one slot is contended
};

/// Split `room` free slots between `sentinel_due` and `periodic_due` candidates. A periodic
/// check must not starve under a sustained overflow fan-out: when both classes are due, the
/// sentinel class takes at most room - 1 slots, and with a single slot the two alternate
/// (`sentinel_turn` in, the next turn out; it moves only when the slot was contended).
[[nodiscard]] constexpr PickQuota pick_quota(std::size_t room, std::size_t sentinel_due,
                                             std::size_t periodic_due,
                                             bool sentinel_turn) noexcept {
    PickQuota q;
    q.sentinel_turn = sentinel_turn;
    if (room == 0)
        return q;
    if (sentinel_due == 0 || periodic_due == 0) {
        q.sentinel = (std::min)(room, sentinel_due);
        q.periodic = (std::min)(room, periodic_due);
        return q;
    }
    if (room == 1) {
        (sentinel_turn ? q.sentinel : q.periodic) = 1;
        q.sentinel_turn = !sentinel_turn;
        return q;
    }
    q.sentinel = (std::min)(sentinel_due, room - 1);
    q.periodic = (std::min)(periodic_due, room - q.sentinel);
    return q;
}

// ── Admission gates outside the check lane ───────────────────────────────────────────────────
//
// The rule for every one of them: an item that is due and is refused by a gate restamps its OWN
// due time with gate_restamp(now, sweep cadence) in that pass, before the wake is computed.

/// A new sentinel arm (a new slot) is refused while this many slots wait for their drain.
[[nodiscard]] constexpr bool sentinel_arm_admitted(std::size_t sentinel_retiring) noexcept {
    return sentinel_retiring < kSentinelRetiringCap;
}

/// A standalone re-arm job is refused while this many re-arm WORKERS are alive.
/// `rearm_workers_alive` MUST be the physical worker count of the re-arm lane (its
/// active_workers()), never a count of attached calls: an abandoned call's worker is still
/// parked in its open and still holds its slot, so counting attached calls would free the
/// allowance on an unwatch while the parked opens are all still there.
[[nodiscard]] constexpr bool rearm_admitted(std::size_t rearm_workers_alive) noexcept {
    return rearm_workers_alive < kSentinelArmConcurrency;
}

/// Due time after a sentinel failure that was CAUGHT LOCALLY (the pass itself succeeds, so the
/// pass-failure backoff never engages): now + min(seed * 2^(attempts - 1), cap), and always
/// strictly after `now`. The rule: every locally caught sentinel failure restamps its own due
/// time with this before the wake is computed, keeps its debt, and is counted. `attempts`
/// counts this failure (0 is read as 1).
[[nodiscard]] constexpr TimePoint failure_restamp(TimePoint now, Millis seed, unsigned attempts,
                                                  Millis cap) noexcept {
    const Millis limit = (std::max)(cap, Millis{1});
    Millis delay = (std::max)(seed, Millis{1});
    for (unsigned i = 1; i < attempts && delay < limit; ++i)
        delay *= 2; // delay < limit here, so this cannot overflow for any cap a clock can hold
    return now + (std::min)(delay, limit);
}

// ── Maintenance deadline ─────────────────────────────────────────────────────────────────────

/// Whether a sentinel completion that changed no member may return to the wait without a sweep
/// pass. `maintenance_due_at` is the ABSOLUTE wake the last pass that swept computed (nullopt
/// when it had nothing to wake for). The caller stores it only in a pass that swept and never
/// recomputes it on a skip, so completions arriving faster than one cadence cannot push a
/// harvest, a retry or an invalidation past the deadline already owed: once `now` reaches it,
/// the next completion falls through to a full pass.
[[nodiscard]] constexpr bool
maintenance_skip_allowed(TimePoint now, std::optional<TimePoint> maintenance_due_at) noexcept {
    return !maintenance_due_at || now < *maintenance_due_at;
}

// ── Parent revalidation ──────────────────────────────────────────────────────────────────────

/// Whether the harvest of a sentinel-driven check compares the parent identity the check
/// brought with the slot's. Only for a member that was attached when the check was staged AND
/// is still attached to that same slot id. A detached member is never revalidated; on a
/// mismatch the caller detaches the member once, with an immediate retry for that first
/// transition only, and creates no debt.
[[nodiscard]] constexpr bool
revalidation_applies(bool attached_at_staging, std::uint64_t slot_id_at_staging,
                     std::optional<std::uint64_t> slot_id_now) noexcept {
    return attached_at_staging && slot_id_at_staging != 0 && slot_id_now &&
           *slot_id_now == slot_id_at_staging;
}

enum class ShelterGate : std::uint8_t {
    Admit,
    PerPassCap,      ///< this pass already invalidated kShelterInvalidatePerPass shelters
    RetiringHalfFull ///< the mechanism's retiring list is at half its cap or more
};

/// Whether a due sentinel-driven shelter invalidation may run now. An invalidation retires the
/// shelter's own read into the list whose cap gates new File watches, so it is deferred while
/// that list is at half its cap, and capped per pass.
[[nodiscard]] constexpr ShelterGate shelter_invalidation_gate(std::size_t done_this_pass,
                                                              std::size_t retiring,
                                                              std::size_t retiring_cap) noexcept {
    if (retiring >= retiring_cap / 2)
        return ShelterGate::RetiringHalfFull;
    if (done_this_pass >= kShelterInvalidatePerPass)
        return ShelterGate::PerPassCap;
    return ShelterGate::Admit;
}

// ── Unarmed reasons ──────────────────────────────────────────────────────────────────────────
//
// A sentinel that cannot be armed is state on the member, never a failed pass: a reason and a
// retry time. The enum's values index the per-reason counter array.

enum class UnarmedReason : std::uint8_t {
    None,       ///< armed, or never asked
    Denied,     ///< the parent could not be opened: access refused
    NotFound,   ///< the parent vanished between the classify and the open
    NoIdentity, ///< the parent, or the member's own directory, has no usable identity
    Root,       ///< the directory is a volume root: it has no parent
    Remote,     ///< the parent is on a remote filesystem: not armed, named not covered
    Budget,     ///< the ancestor walk ran out of budget before the parent open
    Backlog,    ///< too many sentinel slots wait for their drain, or one still holds the path key
    ReadFailed, ///< the sentinel's read completed in error or could not be reissued
    Stale,      ///< a check found the slot is no longer on the member's parent
    Error,      ///< association, first read or allocation failed at the attach
    Disabled    ///< a test control forced the unarmed state
};
inline constexpr std::size_t kUnarmedReasonCount = 12;
static_assert(static_cast<std::size_t>(UnarmedReason::Disabled) + 1 == kUnarmedReasonCount);

[[nodiscard]] constexpr std::string_view unarmed_reason_token(UnarmedReason r) noexcept {
    switch (r) {
    case UnarmedReason::None:
        return "none";
    case UnarmedReason::Denied:
        return "denied";
    case UnarmedReason::NotFound:
        return "not_found";
    case UnarmedReason::NoIdentity:
        return "no_identity";
    case UnarmedReason::Root:
        return "root";
    case UnarmedReason::Remote:
        return "remote";
    case UnarmedReason::Budget:
        return "budget";
    case UnarmedReason::Backlog:
        return "backlog";
    case UnarmedReason::ReadFailed:
        return "read_failed";
    case UnarmedReason::Stale:
        return "stale";
    case UnarmedReason::Error:
        return "error";
    case UnarmedReason::Disabled:
        return "disabled";
    }
    return "none";
}

/// How a Target member's standalone re-arm is scheduled after each reason. (A shelter member is
/// never re-armed by a job of its own: only through a dependent's re-confirmation probe.)
enum class RearmRetry : std::uint8_t {
    Never,                 ///< structural; decided again at the next establishment
    FlatTenBase,           ///< every ten times the backend retry base, flat
    Doubling,              ///< the backend retry base, doubling to its cap
    ImmediateThenDoubling, ///< at once, then the doubling schedule
    Admission,             ///< the admission schedule: a refusal, not an attempt
    Count_                 ///< NOT a class: the number of classes. Add every new class BEFORE it
};

/// The number of retry classes, derived from the trailing enumerator so that a class added
/// before it is counted without anyone remembering to bump a literal. The Linux case iterates
/// every ordinal below it and requires a table row for each.
inline constexpr std::size_t kRearmRetryCount = static_cast<std::size_t>(RearmRetry::Count_);

[[nodiscard]] constexpr RearmRetry rearm_retry_class(UnarmedReason r) noexcept {
    switch (r) {
    case UnarmedReason::Denied:
        return RearmRetry::FlatTenBase;
    case UnarmedReason::NotFound:
    case UnarmedReason::Budget:
    case UnarmedReason::ReadFailed:
    case UnarmedReason::Error:
        return RearmRetry::Doubling;
    case UnarmedReason::Stale:
        return RearmRetry::ImmediateThenDoubling;
    case UnarmedReason::Backlog:
        return RearmRetry::Admission;
    case UnarmedReason::None:
    case UnarmedReason::NoIdentity:
    case UnarmedReason::Root:
    case UnarmedReason::Remote:
    case UnarmedReason::Disabled:
        return RearmRetry::Never;
    }
    return RearmRetry::Never;
}

// ── Extended-read refusal ────────────────────────────────────────────────────────────────────

/// Whether a refused FIRST extended read of a slot (the layout that carries file ids) was refused
/// for a reason that is about the moment and not about the filesystem: out of memory, quota or
/// system resources. Such a refusal must not downgrade the slot to names only, because a slot is
/// armed once and a plain slot cannot see a rename made through a member's 8.3 short name for
/// its whole life. The Win32 values are written out (this header includes no platform header):
/// ERROR_NOT_ENOUGH_MEMORY 8, ERROR_OUTOFMEMORY 14, ERROR_NO_SYSTEM_RESOURCES 1450,
/// ERROR_NOT_ENOUGH_QUOTA 1816. Every other error keeps the downgrade, because the codes a
/// filesystem that lacks the extended record answers with were not measured and are not guessed.
[[nodiscard]] constexpr bool extended_refusal_is_transient(std::uint32_t win32_error) noexcept {
    return win32_error == 8 || win32_error == 14 || win32_error == 1450 || win32_error == 1816;
}

/// How many CONSECUTIVE resource-class refusals of the first extended read a watched directory (a
/// Target) is retried after, before the next one (the fourth) downgrades the slot to names
/// anyway. A shelter is never retried, so it never holds a strike. A filesystem that persistently
/// answers the first extended issue with one of the four resource-class codes where the plain
/// read would succeed would otherwise leave the member unarmed for good: no protection at
/// interval 0, and a parent open on every retry. After this many, the slot is armed in the plain
/// layout with its one warning, the same outcome as any other refusal. The count is per member,
/// reset when the member arms and by a refusal that goes through the attach path's refuse()
/// (spark_file.cpp), except a retried resource-class refusal, which restores prior+1 after
/// refuse() zeroes it; it is NOT reset by the callers of set_sentinel_unarmed_locked that do not
/// go through refuse() (a failed re-arm job, a stale or an orphan unarmed).
inline constexpr unsigned kSentinelExtendedTransientStrikes = 3;

/// Whether this refusal of the first extended read is retried as an ordinary failed arm (true)
/// or falls through to the plain-layout downgrade (false): it must be resource-class AND the
/// member must have fewer than kSentinelExtendedTransientStrikes such refusals already. The
/// caller applies it to a Target only (a shelter has no timed re-arm of its own to retry on).
/// `prior_strikes` is the number of consecutive resource-class refusals before this one.
[[nodiscard]] constexpr bool extended_refusal_is_retried(std::uint32_t win32_error,
                                                         unsigned prior_strikes) noexcept {
    return extended_refusal_is_transient(win32_error) &&
           prior_strikes < kSentinelExtendedTransientStrikes;
}

// ── Timed re-arm schedule ────────────────────────────────────────────────────────────────────

/// What kind of time a member's next timed re-arm is stamped with (the pure half of
/// spark_file.cpp's rearm_retry_at, which turns it into a time point). `at_staging` is false when
/// the member has just been marked unarmed and true when its re-arm job is being staged: two
/// classes differ between the two moments, the rest do not. A class this function does not know
/// (a value added to RearmRetry without a row here) is Unscheduled, never a guess at doubling;
/// the Linux case lists every class and both moments, so adding one fails it until it is named.
enum class RearmWhen : std::uint8_t {
    Unscheduled, ///< no timed re-arm
    Now,         ///< due at once
    Flat,        ///< ten times the backend retry base
    Doubling,    ///< the backend retry base, doubling to its cap
    Admission,   ///< the sweep cadence: an admission refusal, not an attempt
    Count_       ///< NOT a kind: the number of kinds. Add every new kind BEFORE it
};

/// The number of kinds, derived like kRearmRetryCount. spark_file.cpp's rearm_retry_at switches
/// over every kind and static_asserts that this equals its own count of cases, so a kind added
/// without a case there is a build break on MSVC, where the switch itself is not diagnosed.
inline constexpr std::size_t kRearmWhenCount = static_cast<std::size_t>(RearmWhen::Count_);

[[nodiscard]] constexpr RearmWhen rearm_when(RearmRetry cls, bool at_staging) noexcept {
    switch (cls) {
    case RearmRetry::Never:
        return RearmWhen::Unscheduled;
    case RearmRetry::FlatTenBase:
        return RearmWhen::Flat;
    case RearmRetry::Doubling:
        return RearmWhen::Doubling;
    case RearmRetry::ImmediateThenDoubling:
        return at_staging ? RearmWhen::Doubling : RearmWhen::Now;
    case RearmRetry::Admission:
        return at_staging ? RearmWhen::Doubling : RearmWhen::Admission;
    case RearmRetry::Count_:
        break; // not a class
    }
    return RearmWhen::Unscheduled;
}

// ── Retiring-list edge ───────────────────────────────────────────────────────────────────────

struct RetiringEdge {
    bool latched{false}; ///< the "list is at its bound" state after this observation
    bool warn{false};    ///< log the one line now
};

/// The latched edge of the sentinel retiring list: warn once when it REACHES the bound, and
/// re-arm only when it has fallen below half of it, so a list that hovers at the bound cannot
/// warn per change. Backlog stays quiet per member; this is its one mechanism-wide line.
[[nodiscard]] constexpr RetiringEdge retiring_cap_edge(bool latched, std::size_t retiring) noexcept {
    if (!latched && retiring >= kSentinelRetiringCap)
        return {true, true};
    if (latched && retiring < kSentinelRetiringCap / 2)
        return {false, false};
    return {latched, false};
}

// ── Attach decision ──────────────────────────────────────────────────────────────────────────
//
// One slot per distinct parent directory, keyed by the folded parent path AND carrying the
// identity of the directory its handle was opened on. Every attach brings a parent handle opened
// fresh on the detached worker, with its identity. The path alone is not enough: while nothing
// below the parent is held, the parent can be renamed and replaced at the same path, and a
// path-keyed slot would then watch the moved directory.

struct AttachInputs {
    bool fresh_identity_valid{false}; ///< the freshly opened parent has a usable identity
    bool has_slot{false};             ///< a slot occupies the folded parent path
    bool slot_removing{false};        ///< that slot is retired in place, waiting for its drain
    bool same_identity{false};        ///< slot identity and fresh identity are both valid and equal
    bool backlog{false};              ///< !sentinel_arm_admitted(retiring slots)
};

enum class AttachAction : std::uint8_t {
    Reuse,   ///< join the live slot; the fresh parent handle is discarded
    Replace, ///< retire the slot at this path and arm a new one from the fresh handle
    Create,  ///< arm a new slot from the fresh handle
    Refuse   ///< the member stays unarmed, with `reason`
};

struct AttachDecision {
    AttachAction action{AttachAction::Refuse};
    UnarmedReason reason{UnarmedReason::None};
};

[[nodiscard]] constexpr AttachDecision attach_decision(const AttachInputs& in) noexcept {
    if (!in.fresh_identity_valid)
        return {AttachAction::Refuse, UnarmedReason::NoIdentity};
    if (in.has_slot && in.slot_removing)
        return {AttachAction::Refuse, UnarmedReason::Backlog};
    if (in.has_slot && in.same_identity)
        return {AttachAction::Reuse, UnarmedReason::None}; // arms nothing new: no backlog test
    if (in.backlog)
        return {AttachAction::Refuse, UnarmedReason::Backlog};
    return {in.has_slot ? AttachAction::Replace : AttachAction::Create, UnarmedReason::None};
}

// ── Member index ─────────────────────────────────────────────────────────────────────────────
//
// The members of one slot, indexed by folded leaf name and by 64-bit file id. A member is a
// watched directory (Target) or an ancestor shelter (Shelter) directly under the slot's parent;
// both kinds can share one leaf. A member is named by {leaf, kind, map key}, where the map key
// is the member's key in the mechanism's own container.
//
// Lookups allocate nothing and cannot throw (the completion handler that calls them is
// noexcept): the leaf lookup is a transparent find by string view. attach() allocates and may
// throw; detach() cannot.
//
// The index compares leaves exactly. Folding to the mechanism's case-insensitive form is the
// caller's job, on both the attach side and the lookup side.

enum class MemberKind : std::uint8_t { Target, Shelter };

/// What one record matched.
struct MatchCount {
    std::size_t total{0};   ///< members visited
    std::size_t id_only{0}; ///< of those, members reached by file id and not by leaf name
};

template <class Str> class SentinelMemberIndex {
public:
    using Char = typename Str::value_type;
    using View = std::basic_string_view<Char>;

    /// Add a member, or refresh the file id of one already present. Returns true when a member
    /// was added (the refcount moved). `file_id` is the member's held 64-bit file id, or nullopt
    /// when there is none to match by (an id wider than 64 bits, or records without ids).
    /// May throw std::bad_alloc. A throw while ADDING leaves the index unchanged; a throw while
    /// refreshing an id leaves the member detached. Either way the caller records the member as
    /// unarmed.
    bool attach(View leaf, MemberKind kind, View map_key, std::optional<std::uint64_t> file_id) {
        if (auto lit = by_leaf_.find(leaf); lit != by_leaf_.end()) {
            for (const Entry& e : lit->second) {
                if (e.kind != kind || View(e.map_key) != map_key)
                    continue;
                if (e.has_id == file_id.has_value() && (!e.has_id || e.id == *file_id))
                    return false; // already a member, same id
                detach(leaf, kind, map_key);
                add(leaf, kind, map_key, file_id);
                return false; // same member, new id: the refcount is where it was
            }
        }
        add(leaf, kind, map_key, file_id);
        return true;
    }

    /// Remove a member. Idempotent: returns false when it was not a member.
    bool detach(View leaf, MemberKind kind, View map_key) noexcept {
        const auto lit = by_leaf_.find(leaf);
        if (lit == by_leaf_.end())
            return false;
        auto& entries = lit->second;
        for (auto it = entries.begin(); it != entries.end(); ++it) {
            if (it->kind != kind || View(it->map_key) != map_key)
                continue;
            const bool has_id = it->has_id;
            const std::uint64_t id = it->id;
            entries.erase(it);
            if (entries.empty())
                by_leaf_.erase(lit); // `leaf` may alias the erased key: not used below
            if (has_id)
                erase_id(id, kind, map_key);
            --count_;
            return true;
        }
        return false;
    }

    /// Members attached. The slot retires when this reaches 0.
    [[nodiscard]] std::size_t refcount() const noexcept { return count_; }
    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }

    [[nodiscard]] bool contains(View leaf, MemberKind kind, View map_key) const noexcept {
        const auto lit = by_leaf_.find(leaf);
        if (lit == by_leaf_.end())
            return false;
        for (const Entry& e : lit->second)
            if (e.kind == kind && View(e.map_key) == map_key)
                return true;
        return false;
    }

    /// Call `fn(MemberKind, View map_key)` for each member under `leaf`. Returns the count.
    /// `fn` must not throw and must not modify the index.
    template <class Fn> std::size_t for_leaf(View leaf, Fn&& fn) const noexcept {
        const auto lit = by_leaf_.find(leaf);
        if (lit == by_leaf_.end())
            return 0;
        for (const Entry& e : lit->second)
            fn(e.kind, View(e.map_key));
        return lit->second.size();
    }

    /// The same for each member whose held file id is `id`.
    template <class Fn> std::size_t for_file_id(std::uint64_t id, Fn&& fn) const noexcept {
        const auto iit = by_id_.find(id);
        if (iit == by_id_.end())
            return 0;
        for (const IdEntry& e : iit->second)
            fn(e.kind, View(e.map_key));
        return iit->second.size();
    }

    /// The members one record names: by leaf, OR by file id when the record carries one. Each
    /// member is visited once even when both match. Returns how many were visited, and how
    /// many of those were reached by the id alone (a record that named the member under
    /// another name, for example a short-name alias).
    template <class Fn>
    MatchCount for_match(View leaf, std::optional<std::uint64_t> id, Fn&& fn) const noexcept {
        MatchCount n;
        n.total = for_leaf(leaf, fn);
        if (!id)
            return n;
        const auto iit = by_id_.find(*id);
        if (iit == by_id_.end())
            return n;
        for (const IdEntry& e : iit->second) {
            if (View(e.leaf) == leaf)
                continue; // already visited through the leaf
            fn(e.kind, View(e.map_key));
            ++n.total;
            ++n.id_only;
        }
        return n;
    }

    /// Every member (an overflow, a dead read, a record that could not be attributed).
    template <class Fn> std::size_t for_each(Fn&& fn) const noexcept {
        for (const auto& bucket : by_leaf_)
            for (const Entry& e : bucket.second)
                fn(e.kind, View(e.map_key));
        return count_;
    }

private:
    struct Entry {
        MemberKind kind;
        Str map_key;
        bool has_id;
        std::uint64_t id;
    };
    struct IdEntry {
        MemberKind kind;
        Str map_key;
        Str leaf;
    };
    struct Hash {
        using is_transparent = void;
        [[nodiscard]] std::size_t operator()(View v) const noexcept { return std::hash<View>{}(v); }
    };
    struct Eq {
        using is_transparent = void;
        [[nodiscard]] bool operator()(View a, View b) const noexcept { return a == b; }
    };

    void add(View leaf, MemberKind kind, View map_key, std::optional<std::uint64_t> file_id) {
        // Build everything that allocates before the index is touched.
        Entry entry{kind, Str(map_key), file_id.has_value(), file_id.value_or(0)};
        IdEntry id_entry{kind, Str(map_key), Str(leaf)};
        const auto [lit, leaf_new] = by_leaf_.try_emplace(Str(leaf));
        try {
            lit->second.push_back(std::move(entry));
        } catch (...) {
            if (leaf_new)
                by_leaf_.erase(lit);
            throw;
        }
        if (file_id) {
            try {
                by_id_[*file_id].push_back(std::move(id_entry));
            } catch (...) {
                if (const auto iit = by_id_.find(*file_id);
                    iit != by_id_.end() && iit->second.empty())
                    by_id_.erase(iit);
                lit->second.pop_back();
                if (lit->second.empty())
                    by_leaf_.erase(lit);
                throw;
            }
        }
        ++count_;
    }

    void erase_id(std::uint64_t id, MemberKind kind, View map_key) noexcept {
        const auto iit = by_id_.find(id);
        if (iit == by_id_.end())
            return;
        auto& entries = iit->second;
        for (auto it = entries.begin(); it != entries.end(); ++it) {
            if (it->kind == kind && View(it->map_key) == map_key) {
                entries.erase(it);
                break;
            }
        }
        if (entries.empty())
            by_id_.erase(iit);
    }

    std::unordered_map<Str, std::vector<Entry>, Hash, Eq> by_leaf_;
    std::unordered_map<std::uint64_t, std::vector<IdEntry>> by_id_;
    std::size_t count_{0};
};

// ── Id table ─────────────────────────────────────────────────────────────────────────────────
//
// Sentinel id -> slot, covering live and retiring slots. Non-owning. This is what makes a
// completion for a slot that no longer exists, and a member's back-reference to a slot that was
// freed, resolve to nothing instead of to a stale pointer: ids are never reused, and an entry is
// erased where its slot is freed. An entry is reserved BEFORE the slot's read is issued, so
// nothing that can throw runs once the read is live.

template <class Slot> class SentinelIdTable {
public:
    /// Reserve the entry for a new slot. Returns false (and changes nothing) for id 0, a null
    /// slot, an id past the largest that survives the key shift, or an id already present.
    /// May throw std::bad_alloc, with the table unchanged.
    bool reserve_entry(std::uint64_t id, Slot* slot) {
        if (id == 0 || id > kMaxSentinelId || slot == nullptr)
            return false;
        return map_.try_emplace(id, slot).second;
    }

    void erase(std::uint64_t id) noexcept { map_.erase(id); }

    /// The slot for `id`, or null. Id 0 is a member's "no slot" and never resolves.
    [[nodiscard]] Slot* find(std::uint64_t id) const noexcept {
        const auto it = map_.find(id);
        return it == map_.end() ? nullptr : it->second;
    }

    /// The slot a completion key names, or null when the key is not a sentinel key or its id is
    /// unknown (a stray completion: counted and dropped by the caller).
    [[nodiscard]] Slot* resolve_key(std::uint64_t completion_key) const noexcept {
        return is_sentinel_key(completion_key) ? find(sentinel_id_of(completion_key)) : nullptr;
    }

    [[nodiscard]] std::size_t size() const noexcept { return map_.size(); }

private:
    std::unordered_map<std::uint64_t, Slot*> map_;
};

} // namespace yuzu::agent::file_sentinel
