#pragma once

// session_bridge_linux_rules.hpp -- the pure rules of the Linux session backend: the names, the bounds,
// where the per-start socket is published, which logind session a call reaches and how its id is
// encoded, the kernel gate for SO_PEERPIDFD, how a peer's control group proves it is the helper's unit,
// what the helper checks of the daemon, and the closed set of provenance tokens. No socket, /proc or
// sd-login call and no clock: it compiles and is tested on every OS. The calls are in
// session_bridge_linux.cpp and linux_login_sessions.cpp.

#include "linux_login_sessions.hpp"
#include "session_bridge_route.hpp"

#include <session_bridge_wire.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent {

// ── Names ────────────────────────────────────────────────────────────────────

/// The directory the daemon publishes its per-start sockets in: systemd's `RuntimeDirectory=` of
/// yuzu-agent.service. Not `/run/yuzu-agent`, which is the root-owned proxy directory of the
/// container-runtime contract.
inline constexpr std::string_view kLinuxRendezvousDir = "/run/yuzu-agent-session";
/// The user units that start the helper, and the directories the packages install them in.
inline constexpr std::string_view kLinuxHelperUnit = "yuzu-session-helper.service";
inline constexpr std::string_view kLinuxHelperPathUnit = "yuzu-session-helper.path";
inline constexpr std::array<std::string_view, 2> kLinuxUserUnitDirs{"/usr/lib/systemd/user",
                                                                    "/etc/systemd/user"};

// ── Bounds ───────────────────────────────────────────────────────────────────

/// How long a start waits for the helper to dial in after the socket is published. Stand-in measurements on
/// systemd 255.4, 249.11, 247.3, 245.4 and 239 (containers on a 7.0 kernel): an idle start connected in a
/// median 25 to 29 ms (280 ms on 245.4; n=20 each); the one second hold after every helper exit adds to a
/// start asked for while the previous helper is leaving (at most 1,237 ms after it exits).
inline constexpr std::chrono::seconds kLinuxConnectBound{10};
/// How long the helper waits for a connect to the daemon's socket to complete.
inline constexpr std::chrono::seconds kLinuxHelperConnectBound{5};
/// The hold every helper exit is followed by (`ExecStopPost=/bin/sleep 1` in the service unit): the
/// start rate of a helper that dies before it dials is at most one a second.
inline constexpr std::chrono::seconds kLinuxHelperExitHold{1};
/// While a start waits, the published name is taken away this often, for this long, and given back. A
/// user's manager that looks at a path unit's name again only when it sees the name appear (systemd 239
/// and 245, measured with stand-ins) is so given an appearance.
inline constexpr std::chrono::milliseconds kLinuxRepublishEvery{250};
inline constexpr std::chrono::milliseconds kLinuxRepublishGap{5};
/// How long the helper goes on dialling a name that is not there before it ends quietly.
inline constexpr std::chrono::milliseconds kLinuxHelperDialSettle{50};
static_assert(kLinuxConnectBound >= 4 * (kLinuxHelperExitHold + kLinuxRepublishEvery + kLinuxRepublishGap +
                                         std::chrono::milliseconds{250}));
static_assert(kLinuxHelperDialSettle >= 4 * kLinuxRepublishGap);
/// The most /proc/<pid>/cgroup text read.
inline constexpr std::size_t kMaxCgroupBytes = 4096;
inline constexpr std::size_t kMaxLinuxUserBytes = 256;
/// sockaddr_un::sun_path holds 108 bytes; one is the terminator.
inline constexpr std::size_t kMaxSunPathBytes = 107;

// ── The rendezvous socket ────────────────────────────────────────────────────

[[nodiscard]] inline std::string rendezvous_path(std::string_view dir, std::uint32_t uid) {
    return std::format("{}/{}.sock", dir, uid);
}

/// The name the socket is bound under until it listens and is mode 0666, then renamed onto
/// rendezvous_path, and the name it goes back to for the gap of a re-publish: the published name never
/// refuses a connect.
[[nodiscard]] inline std::string rendezvous_staging_path(std::string_view dir, std::uint32_t uid) {
    return std::format("{}/.{}.sock.new", dir, uid);
}

[[nodiscard]] inline bool fits_sun_path(std::string_view path) noexcept {
    return !path.empty() && path.size() <= kMaxSunPathBytes;
}

// ── Sessions ─────────────────────────────────────────────────────────────────

/// logind ids are text. Decimal digits (no leading zero, at most nine) are the number; `c` and such
/// digits are 2^31 plus the number (the id logind gives a session it counts for itself); any other text
/// has no encoding.
[[nodiscard]] inline std::optional<std::uint32_t> encode_session_id(std::string_view id) {
    constexpr std::uint32_t kCounted = 0x80000000U;
    const bool counted = id.starts_with('c');
    const std::string_view digits = counted ? id.substr(1) : id;
    if (digits.empty() || digits.size() > 9 || digits.front() == '0' ||
        !std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    std::uint32_t n = 0;
    for (const char c : digits)
        n = n * 10 + static_cast<std::uint32_t>(c - '0');
    return counted ? (kCounted | n) : n;
}

/// The sessions a call reaches, from one logind read.
///
/// A target is a logind session of class `user` AND a graphical type (`x11` or `wayland`: a user whose
/// display session is a `tty` has none) AND state `active` AND an account other than root AND the one
/// logind names as its user's display session: at most one per user. A read that did not complete, or a
/// target-shaped row whose id does not encode or whose account name is empty, over 256 bytes or not
/// printable, makes the whole list unavailable: a session left out would be a user a survey never
/// reaches, so nothing starts. More targets than kMaxCallSessions is too_many.
[[nodiscard]] inline SessionListing resolve_linux_sessions(const LoginSessionsRead& read) {
    SessionListing out;
    if (read.status != BoundedStatus::Completed || !read.well_formed)
        return out;
    std::vector<SessionTarget> targets;
    for (const auto& s : read.sessions) {
        if (s.cls != "user" || !is_graphical_type(s.type) || s.state != "active" || s.uid == 0 ||
            !s.is_display)
            continue;
        const auto id = encode_session_id(s.id);
        if (!id || s.user.empty() || s.user.size() > kMaxLinuxUserBytes ||
            yuzu::shared::session_wire::printable_text(s.user) != s.user)
            return out;
        targets.push_back({*id, s.user, user_key_of_uid(s.uid)});
    }
    if (targets.size() > kMaxCallSessions) {
        out.state = ListingState::too_many;
        return out;
    }
    out.state = ListingState::usable;
    out.targets = std::move(targets);
    return out;
}

/// The session id of a user's target: the display session read again when the helper connects, through
/// the same filter. Nullopt for a user with none.
[[nodiscard]] inline std::optional<std::uint32_t> display_session_of(const SessionListing& listing,
                                                                      std::string_view user_key) {
    if (listing.state != ListingState::usable)
        return std::nullopt;
    for (const auto& t : listing.targets)
        if (t.user_key == user_key)
            return t.session_id;
    return std::nullopt;
}

// ── The kernel gate ──────────────────────────────────────────────────────────

enum class PidfdProbe { supported, unsupported };

/// The result of `getsockopt(SO_PEERPIDFD)` on a socket pair: supported only when it answered 0 (kernel
/// 6.5 and later). ENOPROTOOPT and every other failure are unsupported: the gate is a feature probe,
/// never a version text.
[[nodiscard]] inline PidfdProbe classify_pidfd_probe(int rc) noexcept {
    return rc == 0 ? PidfdProbe::supported : PidfdProbe::unsupported;
}

// ── The peer ─────────────────────────────────────────────────────────────────

/// Whether the text of /proc/<pid>/cgroup places a process in the helper's unit of user `uid`'s
/// manager. Exactly one line starts `0::` and its path is
/// `<prefix>/user.slice/user-<uid>.slice/user@<uid>.service<mid>/yuzu-session-helper.service`: the uid is
/// decimal with no leading zero in both places; <prefix> is empty or components that are not
/// `user.slice` (a container's placement; the leftmost `user.slice` is the anchor, so the manager matched
/// is the outermost, which only root places); <mid> is empty or components (`app.slice`). No component is
/// empty, `.` or `..`, and the unit name is the last component and no other. A text over the cap, no
/// such line, two, or any other shape is false.
[[nodiscard]] inline bool is_helper_unit_cgroup(std::string_view text, std::uint32_t uid) {
    if (text.size() > kMaxCgroupBytes)
        return false;
    std::string_view path;
    bool found = false;
    for (std::size_t pos = 0; pos <= text.size();) {
        std::size_t end = text.find('\n', pos);
        if (end == std::string_view::npos)
            end = text.size();
        const std::string_view line = text.substr(pos, end - pos);
        if (line.starts_with("0::")) {
            if (found)
                return false;
            found = true;
            path = line.substr(3);
        }
        pos = end + 1;
    }
    if (!found || !path.starts_with('/'))
        return false;

    std::vector<std::string_view> parts;
    for (std::string_view rest = path.substr(1);;) {
        const std::size_t slash = rest.find('/');
        const std::string_view part = rest.substr(0, slash);
        if (part.empty() || part == "." || part == "..")
            return false;
        parts.push_back(part);
        if (slash == std::string_view::npos)
            break;
        rest.remove_prefix(slash + 1);
    }

    const auto anchor = std::ranges::find(parts, "user.slice");
    if (parts.end() - anchor < 4)
        return false;
    const std::size_t i = static_cast<std::size_t>(anchor - parts.begin());
    const std::string u = std::to_string(uid);
    if (parts[i + 1] != std::format("user-{}.slice", u) ||
        parts[i + 2] != std::format("user@{}.service", u) || parts.back() != kLinuxHelperUnit)
        return false;
    return std::ranges::none_of(parts.begin() + static_cast<std::ptrdiff_t>(i + 3), parts.end() - 1,
                                [](std::string_view part) { return part == kLinuxHelperUnit; });
}

/// What the daemon learned of a peer it accepted.
struct PeerFacts {
    bool cred_ok{false};          ///< SO_PEERCRED answered
    std::uint32_t uid{0};         ///< SO_PEERCRED's uid
    bool pidfd_ok{false};         ///< SO_PEERPIDFD answered
    std::optional<std::string> cgroup; ///< /proc/<pid>/cgroup, read while the pidfd showed it alive
    bool alive_after_read{false}; ///< the pidfd still showed the process alive after the read
};

enum class PeerVerdict { other_user, pidfd_unavailable, gone, unreadable, not_helper_unit, helper };

/// What a peer is. Anything not proved is a refusal. The kernel's uid is checked first: a peer of
/// another user is `other_user` whatever else holds, and the start goes on waiting for its own user's
/// helper.
[[nodiscard]] inline PeerVerdict classify_peer(const PeerFacts& facts, std::uint32_t expected_uid) {
    if (!facts.cred_ok)
        return PeerVerdict::unreadable;
    if (facts.uid != expected_uid)
        return PeerVerdict::other_user;
    if (!facts.pidfd_ok)
        return PeerVerdict::pidfd_unavailable;
    if (!facts.alive_after_read)
        return PeerVerdict::gone;
    if (!facts.cgroup)
        return PeerVerdict::unreadable;
    return is_helper_unit_cgroup(*facts.cgroup, expected_uid) ? PeerVerdict::helper
                                                              : PeerVerdict::not_helper_unit;
}

// ── The helper's check of the daemon ─────────────────────────────────────────

/// What the helper reads of the socket's directory and of the listener it connected to.
struct DirFacts {
    bool is_directory{false};
    std::uint32_t mode{0};  ///< the permission bits of st_mode
    std::uint32_t owner{0}; ///< st_uid
};

/// The directory is a directory no group or other can write in, and the listener (SO_PEERCRED on the
/// helper's end of the connection) is the directory's owner. /run is root's, so only root, which is
/// systemd making the unit's RuntimeDirectory, can have made it: a socket of any other process is
/// refused.
[[nodiscard]] inline bool helper_trusts_daemon(const DirFacts& dir, std::uint32_t listener_uid) {
    return dir.is_directory && (dir.mode & 022U) == 0 && listener_uid == dir.owner;
}

enum class HelperDial { connected, nobody_listening, failed };

/// A connect that left no socket to talk to (the daemon is not waiting) is not a failure the helper
/// reports: it ends quietly.
[[nodiscard]] inline HelperDial classify_helper_connect(int err) noexcept {
    if (err == 0)
        return HelperDial::connected;
    return err == ENOENT || err == ECONNREFUSED ? HelperDial::nobody_listening : HelperDial::failed;
}

// ── Provenance ───────────────────────────────────────────────────────────────

inline constexpr std::string_view kLinuxNoUserKey = "linux:no_user_key";
inline constexpr std::string_view kLinuxPeerPidfdUnavailable = "linux:peer_pidfd_unavailable";
inline constexpr std::string_view kLinuxHelperNotInstalled = "linux:helper_not_installed";
inline constexpr std::string_view kLinuxStartInProgress = "linux:start_in_progress";
inline constexpr std::string_view kLinuxRendezvousUnavailable = "linux:rendezvous_unavailable";
inline constexpr std::string_view kLinuxConnectTimeout = "linux:helper_connect_timeout";
inline constexpr std::string_view kLinuxPeerNotHelperUnit = "linux:peer_not_helper_unit";
inline constexpr std::string_view kLinuxPeerGone = "linux:peer_gone";
inline constexpr std::string_view kLinuxPeerUnreadable = "linux:peer_unreadable";

/// The token of a start a peer ended. `other_user` and `helper` end nothing and have none.
[[nodiscard]] inline std::string_view peer_refusal_token(PeerVerdict verdict) noexcept {
    switch (verdict) {
    case PeerVerdict::pidfd_unavailable:
        return kLinuxPeerPidfdUnavailable;
    case PeerVerdict::gone:
        return kLinuxPeerGone;
    case PeerVerdict::not_helper_unit:
        return kLinuxPeerNotHelperUnit;
    case PeerVerdict::unreadable:
        return kLinuxPeerUnreadable;
    default:
        return {};
    }
}

} // namespace yuzu::agent
