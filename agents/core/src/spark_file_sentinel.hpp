/**
 * spark_file_sentinel.hpp - the pure half of the File mechanism's parent-directory watch
 * (#7877 step F2: a watch on the parent of every held directory handle, the "sentinel").
 *
 * WHAT THIS IS. spark_file.cpp (Windows only) owns the sentinel slots, their I/O and their
 * lifetime. This header holds only the parts of that work that are functions of plain values:
 * the policy constants, the tagged completion key, a bounds-checked walker over a directory
 * change-notification buffer, the reconciliation-debt state machine with its retry pull-forward
 * and flap-run predicate, the check-lane pick order, and the admission gates. It names no OS type,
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
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>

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
/// Floors a due debt may stay unlaunched before it is counted as starved (observation only).
inline constexpr std::size_t kSentinelDebtStarvedFloors = 3;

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
inline constexpr std::size_t kNameDoesNotFit = std::numeric_limits<std::size_t>::max();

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
    Rearm     ///< a standalone re-arm attached a sentinel after a gap with none
};

[[nodiscard]] constexpr bool owed(const SentinelDebt& d) noexcept {
    return d.gen != d.settled;
}

/// `now + d`, and always strictly later than `now`: a due item that a gate refused, and a check
/// that was just staged, must never be due again in the same instant (that is a zero-timeout
/// spin). Used for every restamp: the admission seed after staging or a refused launch, and the
/// sweep cadence after any gate outside the check lane.
[[nodiscard]] constexpr TimePoint gate_restamp(TimePoint now, Millis d) noexcept {
    return now + std::max(d, Millis{1});
}

namespace detail {
/// Due time for debt that becomes owed at `now`: at once, or one floor after the last launch.
[[nodiscard]] constexpr TimePoint floored(TimePoint anchor, TimePoint now, Millis floor) noexcept {
    return anchor == TimePoint{} ? now : std::max(now, anchor + floor);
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
    d.settled = std::max(d.settled, d.snap);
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
    d.settled = std::max(d.settled, d.snap);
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
    bool sentinel_due{false}; ///< due because of sentinel debt (else: due periodically)
    TimePoint due_at{};       ///< SentinelDebt::due_at (sentinel class only)
    TimePoint verified_at{};  ///< last decided check (periodic class only)
};

/// Strict order of admission to the check lane: sentinel-due watches first, earliest due first;
/// then periodic candidates, least recently verified first.
[[nodiscard]] constexpr bool pick_before(const PickKey& a, const PickKey& b) noexcept {
    if (a.sentinel_due != b.sentinel_due)
        return a.sentinel_due;
    return a.sentinel_due ? a.due_at < b.due_at : a.verified_at < b.verified_at;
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
        q.sentinel = std::min(room, sentinel_due);
        q.periodic = std::min(room, periodic_due);
        return q;
    }
    if (room == 1) {
        (sentinel_turn ? q.sentinel : q.periodic) = 1;
        q.sentinel_turn = !sentinel_turn;
        return q;
    }
    q.sentinel = std::min(sentinel_due, room - 1);
    q.periodic = std::min(periodic_due, room - q.sentinel);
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

/// A standalone re-arm job is refused while this many are outstanding.
[[nodiscard]] constexpr bool rearm_admitted(std::size_t rearm_outstanding) noexcept {
    return rearm_outstanding < kSentinelArmConcurrency;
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

} // namespace yuzu::agent::file_sentinel
