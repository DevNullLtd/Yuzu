/**
 * spark_file_sentinel.hpp - the pure half of the File mechanism's parent-directory watch
 * (#7877 step F2: a watch on the parent of every held directory handle, the "sentinel").
 *
 * WHAT THIS IS. spark_file.cpp (Windows only) owns the sentinel slots, their I/O and their
 * lifetime. This header holds only the parts of that work that are functions of plain values:
 * the policy constants, the tagged completion key, and a bounds-checked walker over a directory
 * change-notification buffer. It names no OS type, takes no lock and makes no OS call, so it
 * compiles on every platform and is exercised on Linux and macOS by
 * tests/unit/test_spark_file_sentinel.cpp (cases tagged [f2sentinel]). The same shape as
 * spark_registry_verdict.hpp: a header the Windows-only translation unit includes inside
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

} // namespace yuzu::agent::file_sentinel
