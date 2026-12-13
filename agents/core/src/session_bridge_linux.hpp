#pragma once

// session_bridge_linux.hpp -- the internal seam of the Linux session backend (session_bridge_linux.cpp),
// so the unit tests can inject the directory, the kernel gate, the peer probe and the session read. Not
// a plugin header. Nothing here has a default argument.
//
// This file and session_bridge_linux.cpp are the only text under agents/ that names the socket, the
// peer-credential and the /proc calls of the backend (the lexical gates pin it).

#if defined(__linux__)

#include "linux_login_sessions.hpp"
#include "session_bridge.hpp"
#include "session_bridge_linux_rules.hpp"

#include <yuzu/agent/scoped_fd.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::agent {

/// What the kernel says of an accepted connection's peer: the credential, the pidfd, and the peer's
/// control group read while the pidfd shows it alive.
using PeerProbe = std::function<PeerFacts(int fd)>;
/// Whether this kernel gives out SO_PEERPIDFD.
using PidfdGate = std::function<bool()>;
using SessionReader = std::function<LoginSessionsRead(std::chrono::milliseconds)>;
/// What dial_rendezvous does between two connects to a name that is not there.
using DialPause = std::function<void()>;

/// How often a waiting start takes its published name away, and for how long (kLinuxRepublishEvery and
/// kLinuxRepublishGap). `every` must be positive.
struct RepublishTimes {
    std::chrono::milliseconds every;
    std::chrono::milliseconds gap;
};

/// The kernel gate: `getsockopt(SO_PEERPIDFD)` on a socket pair, classified by classify_pidfd_probe. A
/// feature probe, never a version text: it answers false below Linux 6.5.
[[nodiscard]] YUZU_EXPORT bool peer_pidfd_supported();

/// What the kernel says of the peer of the connected socket `fd`, in the order the route gate pins:
/// SO_PEERCRED, SO_PEERPIDFD into an owned descriptor, the peer's /proc/<pid>/cgroup, then a zero-timeout
/// poll of the pidfd, which must still show the process alive (so the pid was not reused for the read).
/// Every step that fails leaves its field false or empty: classify_peer refuses what is not proved.
[[nodiscard]] YUZU_EXPORT PeerFacts probe_peer(int fd);

/// Publish this start's socket for `uid` in `dir` and wait for the helper to dial it. The socket is bound
/// under a staging name, made mode 0666, put to listen and then renamed onto rendezvous_path, so the
/// published name never refuses a connect; it is removed on every outcome, before the listener closes.
/// Each accepted peer goes to `probe`: a peer of another user is dropped and the wait goes on until `until`;
/// a peer of `uid` that is not proved to be the helper ends the start. The error is the provenance token of
/// the refusal. `dir` must exist: it is systemd's RuntimeDirectory.
/// While it waits, every `times.every` it renames the published name to the staging name and `times.gap`
/// later back (see kLinuxRepublishEvery); a rename that fails ends the start.
[[nodiscard]] YUZU_EXPORT std::expected<ScopedFd, std::string>
rendezvous_accept(std::string_view dir, std::uint32_t uid, std::chrono::steady_clock::time_point until,
                  const PeerProbe& probe, const RepublishTimes& times);

/// The helper's side: connect to `uid`'s socket in `dir` and prove the listener is the daemon. The directory
/// is read first (lstat: a link is not a directory), the socket is blocking with a send timeout of `bound`
/// (which also bounds a connect to a listener whose queue is full), and the listener's uid is read with
/// SO_PEERCRED on the connected end; the socket is returned only when helper_trusts_daemon accepts both.
/// `nobody_listening`: no directory, no socket, or a refused connect: the daemon is not waiting.
/// `failed`: anything else, a listener that is not the daemon's included. `bound` must be positive.
/// A connect that finds no such name is tried again after `pause`, for kLinuxHelperDialSettle (inside
/// `bound`): a waiting daemon takes the name away for kLinuxRepublishGap at a time.
[[nodiscard]] YUZU_EXPORT std::expected<ScopedFd, HelperDial>
dial_rendezvous(std::string_view dir, std::uint32_t uid, std::chrono::milliseconds bound,
                const DialPause& pause);

/// The backend with its seams: `gate` is asked before any socket is bound, `dir` is where sockets are
/// published, `unit_dirs` are where the helper's path unit must be installed, `probe` judges each peer
/// and `read_sessions` lists logind's sessions.
[[nodiscard]] YUZU_EXPORT std::unique_ptr<SessionBackend>
make_linux_session_backend_for_test(PidfdGate gate, std::string dir,
                                    std::vector<std::string> unit_dirs, PeerProbe probe,
                                    SessionReader read_sessions);

} // namespace yuzu::agent

#endif // __linux__
