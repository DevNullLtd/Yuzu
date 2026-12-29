// certificates_login_keychain.hpp -- the pure parts of certificates.login_keychain (ADR-3010), the read of the
// calling user's own login keychain inside that user's session: the limits one slice runs under. Nothing here
// touches the OS.
#pragma once

#include "certificates_discover.hpp"

#include <session_bridge_wire.hpp> // the capture one session call has

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string_view>

namespace yuzu::certificates_discover {

inline constexpr CursorShape kLoginKeychainCursor{.label = "yuzu.certificates.login_keychain.cursor"};

/// One slice's rows and the part of them kept for the cursor row and the trailer. A session call captures at most
/// session_wire::kCallCaptureCap bytes, far under the 8 MiB a slice of the daemon writes.
inline constexpr std::size_t kLoginSliceBytes = 896u * 1024;
inline constexpr std::size_t kLoginTailReserve = 64u * 1024;
static_assert(kLoginSliceBytes <= ::yuzu::shared::session_wire::kCallCaptureCap, "a slice must fit one call's capture");
static_assert(sc::kMaxRowBytes + kLoginTailReserve <= kLoginSliceBytes, "a fresh slice must write at least one row");
static_assert(kLoginKeychainCursor.max_token + sc::kCoverageRowBytes <= kLoginTailReserve,
              "the tail holds the cursor row and the trailer");

/// The limits of one slice under a session call that leaves `time_left_ms` (-1: no deadline). The budget ends the slice
/// 2 s before the call's own deadline and at 60 s at the latest, so a late slice still answers with its cursor.
[[nodiscard]] inline SliceLimits login_slice_limits(std::int64_t time_left_ms) {
    constexpr std::chrono::milliseconds kCeiling{60'000};
    constexpr std::chrono::milliseconds kMargin{2'000};
    std::chrono::milliseconds budget = kCeiling;
    if (time_left_ms >= 0)
        budget = std::clamp(std::chrono::milliseconds{time_left_ms} - kMargin, std::chrono::milliseconds{0}, kCeiling);
    return {budget, kLoginSliceBytes, kLoginTailReserve};
}

} // namespace yuzu::certificates_discover
