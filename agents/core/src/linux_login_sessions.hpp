#pragma once

// linux_login_sessions.hpp -- the login sessions of a Linux host: the signed-in users the user-session
// bridge may reach, as logind lists them. One bounded read of sd-login and the passwd database on the
// shared single-flight driver (bounded_single_flight.hpp), so a stalled logind or a name service that
// does not answer costs the caller its deadline and nothing else. Internal to agent-core (not a plugin
// header).
//
// A read returns copied data only. `sessions` is meaningful when status == Completed and well_formed is
// true; any other result is "the list is unknown", never an empty list. The rules that turn a read into
// the sessions a call reaches are in session_bridge_linux_rules.hpp (tested on every OS).

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::agent {

/// The session types a call may reach: the read keeps only these and the rules filter on them again.
[[nodiscard]] inline bool is_graphical_type(std::string_view type) noexcept {
    return type == "x11" || type == "wayland";
}

/// One logind session of class `user` with a graphical type, as logind states it.
struct LoginSession {
    std::string id;       ///< sd_get_sessions: logind's session id, text
    std::uint32_t uid{0}; ///< sd_session_get_uid
    std::string cls;      ///< sd_session_get_class: `user`, `greeter`, ...
    std::string type;     ///< sd_session_get_type: `x11`, `wayland`, `tty`, ...
    std::string state;    ///< sd_session_get_state: `active`, `online`, `closing`
    bool is_display{false}; ///< sd_uid_get_display(uid) names this session
    std::string user;     ///< the account's login name, resolved by the daemon; empty when unresolved
};

struct LoginSessionsRead {
    BoundedStatus status{BoundedStatus::Rejected};
    /// Every id and row was read and fitted the limits.
    bool well_formed{false};
    std::vector<LoginSession> sessions;
};

/// sd_get_sessions lists at most this many ids; more is not a well-formed read.
inline constexpr std::size_t kMaxLoginIds = 4096;
/// At most this many class-`user` graphical sessions are kept; more is not a well-formed read.
inline constexpr std::size_t kMaxLoginRows = 256;
/// A read answers in tens of microseconds (stand-in measurement: median 0.058 ms for the list and the
/// per-session reads, n=100, two sessions, a container with systemd 255); the bound only covers a logind
/// or a name service that does not answer.
inline constexpr std::chrono::milliseconds kLoginSessionsDeadline{5000};

/// The login sessions, in ONE bounded call. A build without libsystemd answers Rejected. Out-of-line
/// (agent-core only).
YUZU_EXPORT LoginSessionsRead read_login_sessions(std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader. The reader must own everything it
/// touches. No default arguments.
YUZU_EXPORT LoginSessionsRead read_login_sessions_for_test(
    std::chrono::milliseconds deadline, const std::function<LoginSessionsRead()>& reader);

} // namespace yuzu::agent
