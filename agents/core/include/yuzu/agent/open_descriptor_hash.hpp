#pragma once

/**
 * open_descriptor_hash.hpp -- the SHA-256 of the regular file behind ONE descriptor of ANOTHER process, in one
 * bounded call (ADR-3008 D6, ADR-3012). The process, its start stamp and the descriptor come from a listing
 * (read_open_descriptors); the answer is a digest or the one cause it has none, never both. Agent-core runs the
 * hash on a worker behind a slot of its own and the caller gets copies, so a stuck read holds one worker and
 * never the caller's thread.
 *
 * ONE DEADLINE covers the wait for the slot and the whole hash: `started` is taken before the driver, so a call
 * queued behind another hash spends its own deadline. The deadline is clamped to [0, kDescriptorHashDeadlineCeiling]
 * (a zero or negative one starts nothing and answers TimedOut), and descriptor_hash_deadline(size) is the deadline
 * a caller that knows the file's size should pass: a fixed base plus the time the byte count takes at a floor
 * rate. The byte limit of a request is clamped to kDescriptorHashByteCeiling, so one hash holds the slot for at
 * most the longest deadline.
 *
 * READING THE RESULT. `status` says whether the call completed; only a Completed call has an `outcome`, and a
 * digest is given only with `ok`. Every other outcome is a refusal whose cause is the whole answer
 * (descriptor_hash_cause), shown by a caller through descriptor_hash_field as `hash_unavailable:<cause>`. A call
 * that did not complete is never an empty success. `identity` is the stamp of the file as it was hashed and
 * `from_cache` says the digest came from the identity-keyed cache and no byte was read.
 *
 * WHAT IS HASHED. The file's default data stream through a NEW open of its own, never the target's open file
 * description, so the target's file position and descriptor flags are untouched. A descriptor that is not a
 * regular file, names another stream or fork of its file, lives on a filesystem whose stamp does not move with
 * every write, is over the request's limit, or was swapped for another object since the listing is a refusal
 * before any byte is read; the object the listing saw is its object_id (an inode, or on Windows a file index),
 * and a Windows request that carries none (0) is refused as `descriptor_reused`; on the other systems it is not checked for a swap. A file that changes while it is read is `changed` and has no digest: the stamp is
 * taken before and after the read and the bytes read must be the size it had.
 *
 * RESIDUALS. The stamp is the file's device, id, size, modification and change time: a same-size rewrite inside
 * one timestamp tick of the volume, and a mapped write whose times have not moved yet, are not seen, and a
 * digest taken inside that window stays in the cache under the unchanged stamp and is served for the life of the
 * action token. The filesystems the stamp is trusted on are listed in agents/shared/open_descriptors_hash.hpp.
 */

#include <fs_read.hpp>
#include <helper_budget.hpp>
#include <open_descriptors_hash.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstdint>
#include <string>

namespace yuzu::agent {

/// The most bytes one hash reads, whatever a request asks for: the image-hash cap already in use.
inline constexpr std::uint64_t kDescriptorHashByteCeiling = std::uint64_t{512} * 1024 * 1024;

/// What a hash may take before its first byte: the slot, the process and the descriptor, the open.
inline constexpr std::chrono::milliseconds kDescriptorHashBaseDeadline{2000};

/// The slowest rate a healthy read is assumed to run at, in bytes per second.
inline constexpr std::uint64_t kDescriptorHashFloorBytesPerSecond = std::uint64_t{4} * 1024 * 1024;

/// The longest any hash may take, the wait for the slot included.
inline constexpr std::chrono::milliseconds kDescriptorHashDeadlineCeiling{130000};

static_assert(kDescriptorHashBaseDeadline.count() > 0, "a hash needs time to open the file");
static_assert(kDescriptorHashFloorBytesPerSecond > 0, "the floor rate divides");
static_assert(kDescriptorHashDeadlineCeiling.count() >=
                  kDescriptorHashBaseDeadline.count() +
                      static_cast<std::int64_t>(kDescriptorHashByteCeiling * 1000 /
                                                kDescriptorHashFloorBytesPerSecond),
              "the longest deadline must cover the byte ceiling at the floor rate");

/// The deadline for a file of `size` bytes: the base plus the time `size` takes at the floor rate (rounded up to
/// the millisecond), at most kDescriptorHashDeadlineCeiling. A size above the byte ceiling is that ceiling's.
[[nodiscard]] constexpr std::chrono::milliseconds descriptor_hash_deadline(std::uint64_t size) noexcept {
    if (size > kDescriptorHashByteCeiling)
        size = kDescriptorHashByteCeiling;
    const std::uint64_t ms = (size * 1000 + kDescriptorHashFloorBytesPerSecond - 1) / kDescriptorHashFloorBytesPerSecond;
    const auto total = kDescriptorHashBaseDeadline + std::chrono::milliseconds{static_cast<std::int64_t>(ms)};
    return total < kDescriptorHashDeadlineCeiling ? total : kDescriptorHashDeadlineCeiling;
}

/// The largest file a caller with `remaining` time can ask a hash for and still pass the deadline the rule
/// above gives that file: descriptor_hash_deadline(descriptor_hash_bytes_within(d)) <= d. 0 when `remaining` is
/// at or under the base deadline (nothing starts), else the bytes the time past the base covers at the floor
/// rate, at most kDescriptorHashByteCeiling. The inverse of descriptor_hash_deadline, so a caller that has only
/// the time left passes the byte limit this answers and the deadline the rule gives that limit, and every call
/// keeps the margin the core's constants carry (ADR-3008 D6).
[[nodiscard]] constexpr std::uint64_t descriptor_hash_bytes_within(std::chrono::milliseconds remaining) noexcept {
    if (remaining > kDescriptorHashDeadlineCeiling)
        remaining = kDescriptorHashDeadlineCeiling;
    if (remaining <= kDescriptorHashBaseDeadline)
        return 0;
    const auto past_base = static_cast<std::uint64_t>((remaining - kDescriptorHashBaseDeadline).count());
    const std::uint64_t bytes = past_base * kDescriptorHashFloorBytesPerSecond / 1000;
    return bytes < kDescriptorHashByteCeiling ? bytes : kDescriptorHashByteCeiling;
}

static_assert(descriptor_hash_bytes_within(kDescriptorHashBaseDeadline) == 0, "at the base nothing starts");
static_assert(descriptor_hash_bytes_within(std::chrono::milliseconds{0}) == 0, "no time covers no byte");
static_assert(descriptor_hash_bytes_within(std::chrono::milliseconds{-5}) == 0, "negative time covers no byte");
static_assert(descriptor_hash_bytes_within(kDescriptorHashDeadlineCeiling) == kDescriptorHashByteCeiling,
              "the longest deadline covers the byte ceiling");
static_assert(descriptor_hash_bytes_within(std::chrono::milliseconds::max()) == kDescriptorHashByteCeiling,
              "a time past the longest deadline covers the ceiling and does not overflow");
static_assert(descriptor_hash_deadline(descriptor_hash_bytes_within(kDescriptorHashBaseDeadline +
                                                                      std::chrono::milliseconds{1})) <=
                  kDescriptorHashBaseDeadline + std::chrono::milliseconds{1},
              "one millisecond over the base is within the time");
static_assert(descriptor_hash_deadline(descriptor_hash_bytes_within(std::chrono::milliseconds{30000})) <=
                  std::chrono::milliseconds{30000},
              "30 s");
static_assert(descriptor_hash_deadline(descriptor_hash_bytes_within(std::chrono::milliseconds{120000})) <=
                  std::chrono::milliseconds{120000},
              "120 s");
static_assert(descriptor_hash_deadline(descriptor_hash_bytes_within(kDescriptorHashDeadlineCeiling)) <=
                  kDescriptorHashDeadlineCeiling,
              "the ceiling");

/// The descriptor to hash, as the listing named it.
struct DescriptorHashRequest {
    std::uint32_t pid = 0;
    std::uint64_t start_token = 0;        ///< the listing's ProcessDescriptors::start_token: a different one is pid_reused
    std::uint64_t descriptor = 0;         ///< the descriptor number (Windows: the handle value)
    std::uint64_t expected_object_id = 0; ///< the listing's object_id (the inode, on Windows the file index); 0 = not checked on macOS and Linux, refused as `descriptor_reused` on Windows
    std::uint64_t expected_object_dev = 0; ///< the listing's object_dev (the device, on Windows the volume serial); 0 = not checked on macOS and Linux, refused as `descriptor_reused` on Windows
    std::uint64_t max_bytes = kDescriptorHashByteCeiling; ///< clamped to kDescriptorHashByteCeiling
    std::uint64_t action_token = 0; ///< scopes the digest cache to one action; 0 = no cache
};

/// What one call answered. Unless `status` is Completed, `outcome` is `failed` and nothing else is set.
struct DescriptorHashRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::DescriptorHashOutcome outcome = yuzu::shared::DescriptorHashOutcome::failed;
    int error = 0;            ///< the errno or Win32 code of the call that failed, 0 when none is named
    std::string hex;          ///< 64 lower-case hex digits, only with `ok`
    std::uint64_t bytes = 0;  ///< the bytes this call read (0 from the cache)
    yuzu::shared::fs_read::FileStamp identity; ///< the file as it was hashed, when a stamp was taken
    bool from_cache = false;
};

/// A token for ONE action's digest cache (DescriptorHashRequest::action_token): never 0, and never one this
/// process has answered before, so the cache that outlives an action is emptied by the next action's first call.
/// A caller takes its token here, once for each action, and never makes one up: a constant or a reused token would
/// serve one action's digests to the next. No argument.
[[nodiscard]] YUZU_EXPORT std::uint64_t new_descriptor_hash_action_token();

/// The SHA-256 of the file behind `request`'s descriptor, waiting at most `deadline` (clamped as above). No
/// default argument and no callable parameter: a plugin never supplies code the worker runs.
[[nodiscard]] YUZU_EXPORT DescriptorHashRead hash_open_descriptor(const DescriptorHashRequest& request,
                                                                  std::chrono::milliseconds deadline);

/// The `hash` field of a row: the digest, or `hash_unavailable:<cause>`. A call that did not complete carries the
/// cause the driver names (bounded_cause); an `ok` answer without a digest is not one and reads `failed`.
[[nodiscard]] inline std::string descriptor_hash_field(const DescriptorHashRead& read) {
    if (read.status != BoundedStatus::Completed)
        return yuzu::shared::hash_unavailable(bounded_cause(read.status));
    if (read.outcome == yuzu::shared::DescriptorHashOutcome::ok && !read.hex.empty())
        return read.hex;
    if (read.outcome == yuzu::shared::DescriptorHashOutcome::ok)
        return yuzu::shared::hash_unavailable(
            yuzu::shared::descriptor_hash_cause(yuzu::shared::DescriptorHashOutcome::failed));
    return yuzu::shared::hash_unavailable(yuzu::shared::descriptor_hash_cause(read.outcome));
}

} // namespace yuzu::agent
