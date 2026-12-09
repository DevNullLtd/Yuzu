#pragma once

// session_bridge_mac_rules.hpp -- the pure rules of the macOS session backend: the names, the account key
// of a user, which graphical session a call reaches, the code-signing requirement a helper must meet,
// how an XPC message or reply is classified, the launchctl command lines that start the helper and what
// their exit codes mean, and the closed set of provenance tokens. No XPC, CoreFoundation or launchctl
// call and no clock: it compiles and is tested on every OS. The calls are in session_bridge_mac.mm and
// mac_session_trigger.cpp.

#include "mac_gui_sessions.hpp"
#include "session_bridge_route.hpp"

#include <yuzu/agent/subprocess_runner.hpp> // TerminationReason

#include <session_bridge_wire.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace yuzu::agent {

// ── Names ────────────────────────────────────────────────────────────────────

/// The Mach service the daemon listens on, in the system domain. The helper dials it.
inline constexpr std::string_view kMacBridgeService = "com.yuzu.agent.session-bridge";
/// The LaunchAgent that starts the helper in a user's session, and the file that defines it.
inline constexpr std::string_view kMacHelperLabel = "com.yuzu.session-helper";
inline constexpr std::string_view kMacHelperPlist =
    "/Library/LaunchAgents/com.yuzu.session-helper.plist";
/// The code-signing identifier of the helper binary.
inline constexpr std::string_view kMacHelperSigningId = "com.yuzu.session-helper";
inline constexpr std::string_view kLaunchctlPath = "/bin/launchctl";
/// The one key of an XPC message that carries a frame.
inline constexpr std::string_view kMacFrameKey = "f";

// ── Bounds ───────────────────────────────────────────────────────────────────

/// How long a start waits for the helper to dial in after launchd was told to start it. A start that
/// replaces a running instance took 1.04 s with the helper's launchd throttle set to one second (stand-in
/// measurement on one Mac, memo outcome 6), a first start 28 ms; the bound is ten times the slower.
inline constexpr std::chrono::seconds kMacConnectBound{10};
/// How long a received frame may wait for room in the inbox. A reader that does not drain two frames in
/// this time is wedged: the channel is closed rather than hold the connection's queue for ever.
inline constexpr std::chrono::seconds kMacInboxPushBound{10};

// ── The account key ──────────────────────────────────────────────────────────

[[nodiscard]] inline std::string user_key_of_uid(std::uint32_t uid) {
    return std::format("uid:{}", uid);
}

/// The uid a key names: `uid:` and then decimal digits only (no sign, no leading zero, no trailing
/// byte) that fit in 32 bits. Anything else, a stored or hostile text included, names no uid.
[[nodiscard]] inline std::optional<std::uint32_t> uid_of_user_key(std::string_view key) {
    constexpr std::string_view prefix = "uid:";
    if (!key.starts_with(prefix))
        return std::nullopt;
    const std::string_view digits = key.substr(prefix.size());
    if (digits.empty() || (digits.size() > 1 && digits.front() == '0') ||
        !std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    std::uint32_t uid = 0;
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), uid);
    if (ec != std::errc{} || end != digits.data() + digits.size())
        return std::nullopt;
    return uid;
}

// ── Sessions ─────────────────────────────────────────────────────────────────

inline constexpr std::size_t kMaxMacUserBytes = 256;

/// The sessions a call reaches, from one read of the dynamic store.
///
/// A target is a session that is on the console and past the login window, of an account other than
/// root: its session id is the audit session id and its key is `uid:<n>`. A read that did not complete,
/// or any row that is malformed (a key missing, or an account name that is empty, over 256 bytes or not
/// printable), makes the whole list unavailable: a session left out would be a user a survey never
/// reaches, so nothing starts. More on-console rows than kMaxCallSessions is too_many.
[[nodiscard]] inline SessionListing resolve_mac_sessions(const GuiSessionsRead& read) {
    SessionListing out;
    if (read.status != BoundedStatus::Completed || !read.well_formed)
        return out;
    std::size_t on_console = 0;
    std::vector<SessionTarget> targets;
    for (const auto& s : read.sessions) {
        if (s.user.empty() || s.user.size() > kMaxMacUserBytes ||
            yuzu::shared::session_wire::printable_text(s.user) != s.user)
            return out;
        if (!s.on_console)
            continue;
        ++on_console;
        if (!s.login_done || s.uid == 0)
            continue;
        targets.push_back({s.asid, s.user, user_key_of_uid(s.uid)});
    }
    if (on_console > kMaxCallSessions) {
        out.state = ListingState::too_many;
        return out;
    }
    out.state = ListingState::usable;
    out.targets = std::move(targets);
    return out;
}

// ── The peer requirement ─────────────────────────────────────────────────────

/// The requirement a release helper meets: Apple-issued, Developer ID Application, the helper's own
/// signing identifier, one Team ID. release.yml verifies the same text with `codesign -R`; the route
/// gate pins that the two are one.
inline constexpr std::string_view kMacPeerRequirementHead =
    "anchor apple generic and identifier \"com.yuzu.session-helper\" and certificate "
    "1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and "
    "certificate leaf[subject.OU] = \"";
/// The build option value that selects the identifier-only requirement (development builds).
inline constexpr std::string_view kMacPeerAdhoc = "adhoc";

/// The requirement string for the build option `macos_session_peer_identity`. Empty (the default) and
/// anything that is neither `adhoc` nor exactly ten upper-case letters or digits (a Team ID) answer
/// nullopt: the daemon then refuses every helper. `adhoc` is the identifier alone, for a build that is
/// not a release; it can never be a Team ID, which is upper case.
[[nodiscard]] inline std::optional<std::string> peer_requirement(std::string_view option) {
    if (option == kMacPeerAdhoc)
        return std::format("identifier \"{}\"", kMacHelperSigningId);
    if (option.size() != 10 ||
        !std::ranges::all_of(option, [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        }))
        return std::nullopt;
    return std::format("{}{}\"", kMacPeerRequirementHead, option);
}

// ── XPC messages and replies ─────────────────────────────────────────────────

enum class MessageClass { knock, frame, reject };

/// One whole wire frame: a length prefix inside the limits that names exactly the bytes present.
[[nodiscard]] inline bool is_whole_frame(std::span<const std::byte> bytes) noexcept {
    const auto length = yuzu::shared::session_wire::body_length(bytes);
    return length && bytes.size() - yuzu::shared::session_wire::kLengthBytes == *length;
}

/// What a message from a peer is. The first message of a peer is the knock: a dictionary with no key.
/// Every later message is one key, kMacFrameKey, holding data that is one whole frame. `frame` is that
/// data, or nullopt when the key is absent or its value is not data. Everything else is rejected, and
/// the channel is closed on a rejection.
[[nodiscard]] inline MessageClass classify_message(bool first, std::size_t key_count,
                                                   std::optional<std::span<const std::byte>> frame) {
    if (first)
        return key_count == 0 ? MessageClass::knock : MessageClass::reject;
    if (key_count != 1 || !frame || !is_whole_frame(*frame))
        return MessageClass::reject;
    return MessageClass::frame;
}

enum class ReplyClass { ack, closed, reject };

/// What the reply to a sent frame is. An empty dictionary is the receiver's acknowledgement that the
/// frame is in its inbox. An XPC error object (the peer went away, or the connection was cancelled) is
/// closed. Anything else is a reply the peer may not send.
[[nodiscard]] inline ReplyClass classify_reply(bool is_error, bool is_dictionary,
                                               std::size_t key_count) noexcept {
    if (is_error)
        return ReplyClass::closed;
    return is_dictionary && key_count == 0 ? ReplyClass::ack : ReplyClass::reject;
}

// ── The launchctl trigger ────────────────────────────────────────────────────

/// `launchctl kickstart -k gui/<uid>/<label>`: start the job in the user's session, replacing a running
/// instance. The bridge asks for a start only when it holds no live channel to that session, so the
/// instance this ends serves nobody; a plain kickstart of a running job starts nothing, and a start
/// asked for inside the goodbye window of an idle helper would then end in not_reachable.
[[nodiscard]] inline std::vector<std::string> kick_argv(std::uint32_t uid) {
    return {std::string{kLaunchctlPath}, "kickstart", "-k",
            std::format("gui/{}/{}", uid, kMacHelperLabel)};
}

/// `launchctl bootstrap gui/<uid> <plist>`: load the LaunchAgent into the user's session when it is not
/// loaded there (a user signed in before the install, or a job booted out).
[[nodiscard]] inline std::vector<std::string> bootstrap_argv(std::uint32_t uid) {
    return {std::string{kLaunchctlPath}, "bootstrap", std::format("gui/{}", uid),
            std::string{kMacHelperPlist}};
}

enum class KickOutcome { started, not_loaded, no_gui_domain, deadline, failed };

/// launchctl exit codes measured on one Mac (stand-ins; see docs/user-session-bridge.md): 0 started;
/// 113 "Could not find service ... in domain for user gui"; 112 "Could not find domain for user gui".
inline constexpr int kLaunchctlNoDomain = 112;
inline constexpr int kLaunchctlNoService = 113;

[[nodiscard]] inline KickOutcome classify_kick(TerminationReason termination,
                                               int exit_code) noexcept {
    if (termination == TerminationReason::deadline)
        return KickOutcome::deadline;
    if (termination != TerminationReason::exited)
        return KickOutcome::failed;
    if (exit_code == 0)
        return KickOutcome::started;
    if (exit_code == kLaunchctlNoService)
        return KickOutcome::not_loaded;
    if (exit_code == kLaunchctlNoDomain)
        return KickOutcome::no_gui_domain;
    return KickOutcome::failed;
}

// ── Provenance ───────────────────────────────────────────────────────────────

inline constexpr std::string_view kMacPeerIdentityUnset = "macos:peer_identity_unset";
inline constexpr std::string_view kMacServiceUnavailable = "macos:mach_service_unavailable";
inline constexpr std::string_view kMacNoGuiSession = "macos:no_gui_session";
inline constexpr std::string_view kMacHelperNotInstalled = "macos:helper_not_installed";
inline constexpr std::string_view kMacBootstrapFailed = "macos:bootstrap_failed";
inline constexpr std::string_view kMacTriggerDeadline = "macos:trigger:deadline_exceeded";
inline constexpr std::string_view kMacTriggerFailed = "macos:trigger_failed";
inline constexpr std::string_view kMacConnectTimeout = "macos:helper_connect_timeout";
inline constexpr std::string_view kMacNoUserKey = "macos:no_user_key";
inline constexpr std::string_view kMacStartInProgress = "macos:start_in_progress";

/// The closed set of not_reachable provenance tokens the macOS backend produces.
inline constexpr std::string_view kMacProvenance[] = {
    kMacPeerIdentityUnset, kMacServiceUnavailable, kMacNoGuiSession,  kMacHelperNotInstalled,
    kMacBootstrapFailed,   kMacTriggerDeadline,    kMacTriggerFailed, kMacConnectTimeout,
    kMacNoUserKey,         kMacStartInProgress};

[[nodiscard]] inline bool is_mac_provenance(std::string_view token) noexcept {
    return std::ranges::find(kMacProvenance, token) != std::end(kMacProvenance);
}

// ── The start sequence ───────────────────────────────────────────────────────

struct KickRun {
    TerminationReason termination{TerminationReason::spawn_error};
    int exit_code{-1};
};
using KickRunner = std::function<KickRun(const std::vector<std::string>& argv)>;

namespace mac_detail {

/// The token of a start that did not happen, for the outcomes every step shares.
[[nodiscard]] inline std::string_view refused_token(KickOutcome outcome) noexcept {
    switch (outcome) {
    case KickOutcome::no_gui_domain:
        return kMacNoGuiSession;
    case KickOutcome::deadline:
        return kMacTriggerDeadline;
    default:
        return kMacTriggerFailed;
    }
}

} // namespace mac_detail

/// The commands that start the helper for `uid`, in order: `kick`, which runs the kickstart; when the
/// job is not loaded, `bootstrap`, which runs the one bootstrap; and `kick` again. Each runner owns the
/// time left for its command. Nothing is remembered between calls. Empty result: the job was started.
/// Otherwise the provenance token. A bootstrap that failed is not the end: the job may be loaded
/// already (another start got there first), so the kickstart still runs, and the bootstrap's failure
/// is named only when that fails too.
[[nodiscard]] inline std::string trigger_plan(std::uint32_t uid, const KickRunner& kick,
                                              const KickRunner& bootstrap) {
    const auto outcome_of = [](const KickRunner& run, const std::vector<std::string>& argv) {
        const KickRun r = run(argv);
        return classify_kick(r.termination, r.exit_code);
    };
    const KickOutcome first = outcome_of(kick, kick_argv(uid));
    if (first == KickOutcome::started)
        return {};
    if (first != KickOutcome::not_loaded)
        return std::string{mac_detail::refused_token(first)};

    const KickOutcome boot = outcome_of(bootstrap, bootstrap_argv(uid));
    if (boot == KickOutcome::no_gui_domain || boot == KickOutcome::deadline)
        return std::string{mac_detail::refused_token(boot)};

    const KickOutcome second = outcome_of(kick, kick_argv(uid));
    if (second == KickOutcome::started)
        return {};
    if (second == KickOutcome::not_loaded || second == KickOutcome::failed)
        return std::string{boot == KickOutcome::started ? kMacTriggerFailed : kMacBootstrapFailed};
    return std::string{mac_detail::refused_token(second)};
}

} // namespace yuzu::agent
