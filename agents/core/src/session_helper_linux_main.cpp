// session_helper_linux_main.cpp -- yuzu-session-helper: the program a user's own systemd manager starts
// (the helper's service unit, deploy/systemd/user) when the daemon publishes that user's socket. It
// takes no argument. Everything it does is run_linux_session_helper() (session_bridge_linux.cpp), which
// dials the socket, checks that the listener is the daemon and serves the connection until the loop ends.
// Built on Linux only (agents/core/meson.build).

#include "session_helper.hpp"

namespace {
constexpr int kExitBadArguments = 2; // as the other helpers'
} // namespace

int main(int argc, char** /*argv*/) {
    if (argc != 1)
        return kExitBadArguments;
    return yuzu::agent::run_linux_session_helper();
}
