// certificates_login_keychain.hpp -- the pure parts of certificates.login_keychain (ADR-3010), the read of the
// calling user's own login keychain inside that user's session: the limits one slice runs under and the plan of one
// source. The macOS shell resolves the account and reads the keychain; nothing here touches the OS.
#pragma once

#include "certificates_discover.hpp"
#include "certificates_file_leg.hpp"

#include <macos_console_user.hpp>  // login_keychain_path
#include <session_bridge_wire.hpp> // the capture one session call has

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_discover {

inline constexpr std::string_view kLoginSourceId = "mac:login";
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

/// The account whose login keychain a call reads: the process's own, as the shell resolved it.
struct LoginTarget {
    enum class Kind { account, unresolved, superuser, other_os };
    Kind kind = Kind::unresolved;
    std::string home; ///< the account's home directory from the password database
};

/// The plan of one login_keychain slice: the account's login keychain (`make_source(path)`), or the one coverage row
/// that says why it is not read. Root has no login keychain session of its own and is not read.
template <class MakeSource>
[[nodiscard]] std::vector<Source> login_plan(const LoginTarget& target, const MakeSource& make_source) {
    const auto not_read = [](SourceStatus status) {
        return std::vector<Source>{status_source(std::string(kLoginSourceId), "user", std::move(status))};
    };
    switch (target.kind) {
    case LoginTarget::Kind::superuser:
        return not_read({CoverageState::not_attempted, "needs_user_session"});
    case LoginTarget::Kind::other_os:
        return not_read({CoverageState::unsupported, "not_supported_here"});
    case LoginTarget::Kind::account:
        // the path is written into rows: a home that could forge one is not read
        if (target.home.find_first_of("\n\r|\\") == std::string::npos)
            if (const auto path = yuzu::macos::login_keychain_path(target.home))
                return {make_source(*path)};
        break;
    case LoginTarget::Kind::unresolved:
        break;
    }
    return not_read({CoverageState::inaccessible, "read_failed"});
}

/// The rest of the read a login_keychain slice ended inside of, for the slice that continues it.
[[nodiscard]] inline CarryHolder& login_keychain_carry() {
    static CarryHolder held{kWalkHeldIdleLimit};
    return held;
}

/// The plan of this process's own login keychain read: the macOS shell resolves the account
/// (certificates_discover_macos.cpp); another OS has no login keychain.
#if defined(__APPLE__)
[[nodiscard]] std::vector<Source> build_login_keychain_plan();
#else
[[nodiscard]] inline std::vector<Source> build_login_keychain_plan() {
    return login_plan({LoginTarget::Kind::other_os, {}}, [](const std::string&) { return Source{}; });
}
#endif

} // namespace yuzu::certificates_discover
