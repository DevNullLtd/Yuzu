// session_helper_win_main.cpp -- yuzu-session-helper.exe: the program the installer-registered task
// starts in a signed-in user's session. It is a stub over yuzu_agent_core.dll: everything it does
// is run_windows_session_helper() (session_bridge_win.cpp). GUI subsystem, so no console window;
// no log file. Its one argument is the pipe name suffix, put there by the daemon through the task
// ($(Arg0)); anything else is refused.

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h> // CommandLineToArgvW

#include "session_helper.hpp"

#include <win_str.hpp> // yuzu::win::from_wide (agents/shared)

#include <memory>

namespace {

constexpr int kExitBadArguments = 2; // as run_windows_session_helper()'s own

struct LocalFreeDeleter {
    void operator()(void* p) const noexcept { ::LocalFree(p); }
};

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    // Before any window: the forms the plugins draw are laid out at the monitor's DPI, and per-monitor
    // v2 is what lets them follow a window dragged to another monitor. A failure (already set) is no
    // reason to stop.
    ::SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    int argc = 0;
    const std::unique_ptr<LPWSTR, LocalFreeDeleter> argv{::CommandLineToArgvW(::GetCommandLineW(), &argc)};
    if (argv == nullptr || argc != 2)
        return kExitBadArguments;
    return yuzu::agent::run_windows_session_helper(yuzu::win::from_wide(argv.get()[1]));
}

#endif // _WIN32
