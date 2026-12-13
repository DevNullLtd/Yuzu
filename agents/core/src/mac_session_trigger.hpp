#pragma once

// mac_session_trigger.hpp -- how the agent daemon starts the user-session helper in a user's session on
// macOS. The daemon runs as root in the system domain and no public call reaches another user's login
// session, so it asks launchd, with `launchctl kickstart -k gui/<uid>/<label>`, to start the helper's
// LaunchAgent there; the helper then dials the daemon's Mach service (the daemon listens, the OS
// starts, the helper dials: the same shape as the Windows pipe and task). When the job is not loaded in
// that session (a user who signed in before the install, or a job that was booted out) the daemon
// loads it once with `launchctl bootstrap` and starts it again. Nothing is remembered between calls.
//
// Why the kickstart replaces a running instance (-k). A launchd job is one instance. The bridge asks
// for a start only when it holds no live channel to that session (SessionBridge::acquire), and does
// so at once after an idle helper said goodbye, while the process that said it may still be exiting. A
// plain kickstart of a running job starts nothing: no helper would dial, and the call would end
// not_reachable. -k ends that instance and starts one that dials. An instance the daemon holds no
// channel to serves nobody, so ending it costs no call.
//
// This is the only file that runs launchctl for the helper (two spawn sites, each in
// docs/agent-spawn-sink-manifest.md), through the shared bounded runner. The command lines and what
// their exit codes mean are in session_bridge_mac_rules.hpp, tested on every OS.

#include <chrono>
#include <cstdint>
#include <string>

namespace yuzu::agent {

/// The time one start may take, all launchctl runs together. A kickstart that replaces a running
/// instance returned in about one second with the helper's launchd throttle set to one second
/// (stand-in measurement on one Mac); the bound is five times that.
inline constexpr std::chrono::milliseconds kSessionKickDeadline{5000};

/// Start the helper in the graphical session of `uid`, within `deadline`. Empty: launchd was told to
/// start it (the helper has yet to dial in). Otherwise the provenance token of the failure (the
/// `macos:` constants of session_bridge_mac_rules.hpp).
[[nodiscard]] std::string kick_session_helper(std::uint32_t uid, std::chrono::milliseconds deadline);

} // namespace yuzu::agent
