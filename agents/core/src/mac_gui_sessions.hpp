#pragma once

// mac_gui_sessions.hpp -- the graphical sessions of a macOS host: the signed-in users the user-session
// bridge may reach. One bounded read of the SystemConfiguration dynamic store (`State:/Users/ConsoleUser`, // personal-data-ok: a SystemConfiguration key name, not a home path
// its `SessionInfo` array), on the shared single-flight driver (bounded_single_flight.hpp), so a stalled
// configd costs the caller its deadline and nothing else. Internal to agent-core (not a plugin header).
//
// The read returns copied data only. `sessions` is meaningful when status == Completed and
// well_formed is true; any other result is "the list is unknown", never an empty list. The rules that turn
// a read into the sessions a call reaches are in session_bridge_mac_rules.hpp (tested on every OS).

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace yuzu::agent {

/// One entry of `SessionInfo`.
struct GuiSession {
    std::uint32_t uid{0};  ///< kCGSSessionUserIDKey
    std::uint32_t asid{0}; ///< kCGSSessionAuditIDKey: the audit session id, the bridge's session id
    std::string user;      ///< kCGSSessionUserNameKey: the short account name, UTF-8
    bool on_console{false}; ///< kCGSSessionOnConsoleKey
    bool login_done{false}; ///< kCGSessionLoginDoneKey
};

struct GuiSessionsRead {
    BoundedStatus status{BoundedStatus::Rejected};
    /// Every row carried every key above with its type, and the array held at most kMaxGuiRows rows.
    bool well_formed{false};
    std::vector<GuiSession> sessions;
};

inline constexpr std::size_t kMaxGuiRows = 256;
/// A read answers in microseconds (stand-in measurement, one Mac: 18-70 us); the bound only covers a
/// configd that does not answer.
inline constexpr std::chrono::milliseconds kGuiSessionsDeadline{5000};

/// The graphical sessions, in ONE bounded call. A non-Apple build answers Rejected. Out-of-line
/// (agent-core only).
YUZU_EXPORT GuiSessionsRead read_gui_sessions(std::chrono::milliseconds deadline);

/// Test seam: the row parse alone, over a CFArrayRef passed as `const void*` (this header stays free of
/// Core Foundation). Anything that is not an array, and a non-Apple build, answers the default struct.
/// No default arguments.
YUZU_EXPORT GuiSessionsRead parse_gui_sessions_for_test(const void* cf_array);

/// Test seam: same driver and process-wide slot, injected reader. The reader must own everything it
/// touches. No default arguments.
YUZU_EXPORT GuiSessionsRead read_gui_sessions_for_test(
    std::chrono::milliseconds deadline, const std::function<GuiSessionsRead()>& reader);

} // namespace yuzu::agent
