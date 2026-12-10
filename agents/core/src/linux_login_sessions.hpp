#pragma once

// linux_login_sessions.hpp -- the login sessions of a Linux host: the signed-in users the user-session
// bridge may reach, as logind lists them. Internal to agent-core (not a plugin header).
//
// A read returns copied data only. `sessions` is meaningful when status == Completed and well_formed is
// true; any other result is "the list is unknown", never an empty list. The rules that turn a read into
// the sessions a call reaches are in session_bridge_linux_rules.hpp (tested on every OS).

#include <yuzu/agent/bounded_status.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace yuzu::agent {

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

} // namespace yuzu::agent
