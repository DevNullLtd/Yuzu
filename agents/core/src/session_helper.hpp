#pragma once

// session_helper.hpp -- the user-session helper's loop: the process the agent daemon starts in a
// signed-in user's session. It loads the plugin files the daemon names (by path and SHA-256),
// serves calls and collector runs from the daemon over one HelperChannel, and leaves when it has had
// nothing to do for a while or the channel closes. The channel is the OS part (session_bridge_win.cpp);
// this loop is portable, so it is tested in-process over an in-memory channel.

#include "session_bridge.hpp"

#include <yuzu/plugin.h>

#include <chrono>
#include <string_view>
#include <thread>
#include <vector>

namespace yuzu::agent {

struct HelperTimes {
    /// With no active work for this long the helper says Bye and leaves. Daemon and helper are one
    /// library, so the default is the one idle time; a test shortens it.
    std::chrono::steady_clock::duration idle{kHelperIdle};
    /// A call still running this long past its deadline makes the helper leave (a wedged plugin
    /// cannot be stopped from outside its own thread).
    std::chrono::steady_clock::duration call_grace{std::chrono::seconds{5}};
};

enum class HelperEnd {
    idle,           ///< HelperBye sent after the idle time
    channel_closed, ///< the daemon closed the channel or said Bye
    protocol_error, ///< a frame that may not come, or one that does not decode: channel closed
    wedged,         ///< a call outlived its deadline by call_grace
};

struct HelperExit {
    HelperEnd end{HelperEnd::channel_closed};
    /// Worker threads still running when the loop ended. The helper process ends with its loop and
    /// takes them with it (a form on screen goes with the process); an in-process caller joins them
    /// before it destroys the channel.
    std::vector<std::thread> workers;
};

/// Serve one daemon over `channel` until it ends. The first frame must be Hello, once. The channel
/// must outlive the returned workers.
[[nodiscard]] YUZU_EXPORT HelperExit run_session_helper(HelperChannel& channel,
                                                        const HelperTimes& times);

#ifdef __APPLE__
/// The session loop of the macOS helper process (yuzu-session-helper): dial the daemon's Mach service,
/// knock, and serve the connection with run_session_helper() until the loop ends. Returns the process
/// exit code. It runs on a thread the program owns, because the program's main thread runs
/// NSApplication's event loop, which is what delivers mouse and keyboard events to the panels a plugin
/// draws (session_helper_mac_main.mm). When workers are still running at the end (a form on screen, a
/// wedged plugin call) it ends the process itself and does not return. Defined in
/// session_bridge_mac.mm.
[[nodiscard]] YUZU_EXPORT int run_mac_session_helper();
#endif

#ifdef __linux__
/// The whole of the Linux helper process (yuzu-session-helper): dial the daemon's per-start socket for the
/// helper's own user, check that the listener is the daemon, and serve the connection with
/// run_session_helper() until the loop ends. Returns the process exit code: 0 when the loop ends or when
/// nobody is waiting on the socket, 3 when the listener is refused, 4 and 5 as the other helpers'. When
/// workers are still running at the end (a form on screen, a wedged plugin call) it ends the process
/// itself and does not return. Defined in session_bridge_linux.cpp.
[[nodiscard]] YUZU_EXPORT int run_linux_session_helper();
#endif

#ifdef _WIN32
/// The whole of the Windows helper process (yuzu-session-helper.exe): open the pipe the daemon made
/// (its name is `pipe_suffix`), check that it is the daemon's, and serve it with run_session_helper()
/// until the loop ends. Returns the process exit code. When workers are still running at the end (a
/// form on screen, a wedged plugin call) it ends the process itself and does not return. Defined in
/// session_bridge_win.cpp.
[[nodiscard]] YUZU_EXPORT int run_windows_session_helper(std::string_view pipe_suffix);
#endif

} // namespace yuzu::agent
