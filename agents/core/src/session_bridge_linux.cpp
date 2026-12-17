// session_bridge_linux.cpp -- the Linux user-session backend: the daemon publishes one listening socket
// per start, a user's own systemd manager starts the helper when that socket appears (the helper's path
// unit, deploy/systemd/user), and the helper dials the socket back.
//
// The daemon never enters /run/user/<uid> and holds no capability for the start: the socket is both the
// rendezvous and the trigger. It is published under a staging name, made mode 0666, put to listen and
// only then renamed to its published name, so a connect to the published name is never refused; while a
// start waits, the name is taken away for a few milliseconds every quarter second and given back, so a
// user's manager that looks again only when it sees the name appear is given an appearance; it is removed
// on every outcome (Rendezvous::~Rendezvous is the one unlink), so a start that ends leaves nothing for a
// user's manager to start a helper for.
//
// The peer is proved by the kernel, never by a process id from a frame: SO_PEERCRED gives its uid,
// SO_PEERPIDFD gives a descriptor that names the process (kernel 6.5 and later; below that the backend
// answers `linux:peer_pidfd_unavailable` before it binds anything), and the peer's control group, read
// while that descriptor shows the process alive, must be the helper's unit in its user's manager
// (is_helper_unit_cgroup). A peer of another user is dropped and the wait goes on; a peer of the expected
// user that is not the helper ends the start.
//
// The backend registers no callback with any library and starts no thread of its own. The list of
// sessions is read by the bounded driver's worker thread (linux_login_sessions.cpp, ADR-3008), which is
// left to finish by itself when logind or the passwd database does not answer in time.

#if defined(__linux__)

#include "session_bridge_linux.hpp"

#include "hard_exit.hpp"
#include "session_helper.hpp"
#include "session_unix_channel.hpp"

#include <spdlog/spdlog.h>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <filesystem>
#include <format>
#include <mutex>
#include <optional>
#include <set>
#include <system_error>
#include <thread>
#include <utility>

// The release floor's headers (glibc 2.28) do not define the option; its value is the same on both
// release architectures.
#ifndef SO_PEERPIDFD
#if defined(__x86_64__) || defined(__aarch64__)
#define SO_PEERPIDFD 77
#else
#error "SO_PEERPIDFD is 77 on x86_64 and arm64 only: name its value for this architecture"
#endif
#endif

namespace yuzu::agent {

namespace {

using Clock = std::chrono::steady_clock;
using SteadyTime = Clock::time_point;

std::chrono::milliseconds time_left(SteadyTime until) {
    return (std::max)(std::chrono::milliseconds::zero(),
                      std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now()));
}

std::unexpected<StartError> start_error(std::string_view token) {
    return std::unexpected{StartError{std::string{token}}};
}

std::string errno_text(int err) {
    return std::generic_category().message(err);
}

// ── The published socket ─────────────────────────────────────────────────────

/// The socket of one start and the name it is under. Its destructor is the only unlink, and it runs before
/// the listener's ScopedFd closes: a name that is published never refuses a connect.
class Rendezvous {
public:
    /// Owns `path`: a file at that name when this ends is removed. Constructed over a staging name before
    /// the bind, it also removes a staging file an earlier start left.
    explicit Rendezvous(std::string path) : path_{std::move(path)} {}
    Rendezvous(const Rendezvous&) = delete;
    Rendezvous& operator=(const Rendezvous&) = delete;
    ~Rendezvous() {
        if (!path_.empty())
            ::unlink(path_.c_str());
    }

    /// Bind the staging name, make it connectable by any user, listen and rename it onto `published`.
    /// Empty: published. Otherwise the call that failed and its errno.
    [[nodiscard]] std::string publish(const std::string& published, const RepublishTimes& times) {
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path_.data(), path_.size()); // the caller checked fits_sun_path
        listener_.reset(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
        if (!listener_)
            return failure("socket");
        // sockaddr_un is passed as a sockaddr for the call only: the kernel copies sizeof(addr) bytes
        // and nothing here reads through the cast (docs/cpp-conventions.md, aliasing).
        if (::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
            return failure("bind");
        if (::chmod(path_.c_str(), 0666) != 0)
            return failure("chmod");
        if (::listen(listener_.get(), 8) != 0)
            return failure("listen");
        staging_ = path_; // the longer name, so path_ never allocates again
        published_ = published;
        if (::rename(path_.c_str(), published.c_str()) != 0)
            return failure("rename");
        path_ = published_;
        times_ = times;
        next_republish_ = Clock::now() + times.every;
        return {};
    }

    /// The next connection, or the provenance token of the end: the deadline, a listener that failed, or a
    /// name that could not be moved.
    [[nodiscard]] std::expected<ScopedFd, std::string> accept(SteadyTime until) {
        for (;;) {
            const auto now = Clock::now();
            if (now >= until)
                return std::unexpected{std::string{kLinuxConnectTimeout}};
            // At the top of every call and every turn, on a fixed schedule from the publish: peers that
            // keep dialling cannot put it off.
            if (now >= next_republish_) {
                if (const std::string failed = republish(); !failed.empty()) {
                    spdlog::warn("session bridge: the rendezvous socket {} could not be published again ({})",
                                 published_, failed);
                    return std::unexpected{std::string{kLinuxRendezvousUnavailable}};
                }
                next_republish_ = (std::max)(next_republish_ + times_.every, now);
            }
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(
                (std::min)(until, next_republish_) - Clock::now());
            pollfd pfd{listener_.get(), POLLIN, 0};
            // clamped: a negative timeout is unbounded to poll(), and one above INT_MAX milliseconds must
            // not wrap into a negative one
            const int ready = ::poll(
                &pfd, 1, static_cast<int>(std::clamp<std::chrono::milliseconds::rep>(left.count(), 0, INT_MAX)));
            if (ready < 0 && errno != EINTR) {
                spdlog::warn("session bridge: waiting on the rendezvous socket failed ({})",
                             errno_text(errno));
                return std::unexpected{std::string{kLinuxRendezvousUnavailable}};
            }
            if (ready <= 0)
                continue;
            ScopedFd peer{::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC)};
            if (peer)
                return peer;
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNABORTED)
                continue;
            spdlog::warn("session bridge: accepting on the rendezvous socket failed ({})",
                         errno_text(errno));
            return std::unexpected{std::string{kLinuxRendezvousUnavailable}};
        }
    }

private:
    static std::string failure(std::string_view call) {
        return std::format("{}: {}", call, errno_text(errno));
    }

    /// The published name leaves and returns. path_ names the file at every step, for the one unlink.
    [[nodiscard]] std::string republish() {
        if (::rename(published_.c_str(), staging_.c_str()) != 0)
            return failure("rename");
        path_ = staging_;
        std::this_thread::sleep_for(times_.gap);
        if (::rename(staging_.c_str(), published_.c_str()) != 0)
            return failure("rename");
        path_ = published_;
        return {};
    }

    std::string path_; ///< the name the socket file is under now
    std::string staging_;
    std::string published_;
    RepublishTimes times_{};
    SteadyTime next_republish_{};
    ScopedFd listener_;
};

/// The peer's control group, as /proc/<pid>/cgroup holds it, up to one byte past the cap (the rules
/// refuse a text over the cap). Nullopt when the file cannot be opened or read.
std::optional<std::string> read_cgroup_of(pid_t pid) {
    const ScopedFd file{::open(std::format("/proc/{}/cgroup", pid).c_str(), O_RDONLY | O_CLOEXEC)};
    if (!file)
        return std::nullopt;
    std::string text;
    char buffer[1024];
    while (text.size() <= kMaxCgroupBytes) {
        const ssize_t n = ::read(file.get(), buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return std::nullopt;
        if (n == 0)
            break;
        text.append(buffer, static_cast<std::size_t>(n));
    }
    return text;
}

/// What the helper process answers with when its loop does not end cleanly. The argument refusal, 2, is
/// the program's own (session_helper_linux_main.cpp), as the other helpers'.
constexpr int kExitDaemonRefused = 3;
constexpr int kExitProtocolError = 4;
constexpr int kExitWedged = 5;

// ── The backend ──────────────────────────────────────────────────────────────

/// The users that have a start in progress: one start per uid.
class StartSet {
public:
    [[nodiscard]] bool try_add(std::uint32_t uid) {
        const std::lock_guard lock(mu_);
        return uids_.insert(uid).second;
    }
    void erase(std::uint32_t uid) {
        const std::lock_guard lock(mu_);
        uids_.erase(uid);
    }

private:
    std::mutex mu_;
    std::set<std::uint32_t> uids_;
};

/// A start's place in the set; the destructor gives it up.
class StartGuard {
public:
    StartGuard(StartSet& set, std::uint32_t uid) : set_{set}, uid_{uid}, owns_{set.try_add(uid)} {}
    StartGuard(const StartGuard&) = delete;
    StartGuard& operator=(const StartGuard&) = delete;
    ~StartGuard() {
        if (owns_)
            set_.erase(uid_);
    }
    [[nodiscard]] bool owns() const noexcept { return owns_; }

private:
    StartSet& set_;
    const std::uint32_t uid_;
    const bool owns_;
};

struct Seams {
    PidfdGate peer_pidfd_supported;
    std::string dir;
    std::vector<std::string> unit_dirs;
    PeerProbe probe;
    SessionReader read_sessions;
};

class LinuxSessionBackend final : public SessionBackend {
public:
    explicit LinuxSessionBackend(Seams seams) : seams_{std::move(seams)} {}
    LinuxSessionBackend(const LinuxSessionBackend&) = delete;
    LinuxSessionBackend& operator=(const LinuxSessionBackend&) = delete;

    SessionListing list_sessions(SteadyTime until) override {
        const auto bound = (std::min)(kLoginSessionsDeadline, time_left(until));
        if (bound.count() <= 0)
            return {}; // no time left: the list is unknown, which no rule trusts
        return resolve_linux_sessions(seams_.read_sessions(bound));
    }

    std::expected<std::unique_ptr<HelperChannel>, StartError>
    start_helper(const SessionTarget& target, SteadyTime until) override {
        const auto uid = uid_of_user_key(target.user_key);
        if (!uid)
            return start_error(kLinuxNoUserKey);
        // Before any socket is bound: a kernel without SO_PEERPIDFD answers here and creates nothing.
        if (!seams_.peer_pidfd_supported())
            return start_error(kLinuxPeerPidfdUnavailable);
        if (!helper_installed())
            return start_error(kLinuxHelperNotInstalled);
        const StartGuard guard{starting_, *uid};
        if (!guard.owns())
            return start_error(kLinuxStartInProgress);
        auto socket = rendezvous_accept(seams_.dir, *uid, (std::min)(until, Clock::now() + kLinuxConnectBound),
                                        seams_.probe, {kLinuxRepublishEvery, kLinuxRepublishGap});
        if (!socket) {
            spdlog::warn("session bridge: no helper of user {} was started ({})", *uid, socket.error());
            return start_error(socket.error());
        }
        // The helper's own service belongs to no login session, so the session it is in is its user's
        // display session, read again now through the same filter as the list. The portable check then
        // refuses a helper whose user signed out and in between the list and this connect.
        const auto session = display_session_of(list_sessions(until), target.user_key);
        return std::unique_ptr<HelperChannel>{
            std::make_unique<UnixChannel>(std::move(*socket), session)};
    }

private:
    /// The helper's path unit is installed in one of the user unit directories.
    [[nodiscard]] bool helper_installed() const {
        return std::ranges::any_of(seams_.unit_dirs, [](const std::string& dir) {
            std::error_code ec;
            return std::filesystem::exists(std::filesystem::path{dir} / kLinuxHelperPathUnit, ec);
        });
    }

    const Seams seams_;
    StartSet starting_;
};

} // namespace

bool peer_pidfd_supported() {
    int pair[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0)
        return false;
    const ScopedFd first{pair[0]};
    const ScopedFd second{pair[1]};
    int raw = -1;
    socklen_t length = sizeof(raw);
    const int rc = ::getsockopt(first.get(), SOL_SOCKET, SO_PEERPIDFD, &raw, &length);
    const ScopedFd pidfd{rc == 0 ? raw : -1}; // owned at once, so the descriptor never leaks
    return classify_pidfd_probe(rc) == PidfdProbe::supported;
}

PeerFacts probe_peer(int fd) {
    PeerFacts facts;
    ucred cred{};
    socklen_t cred_length = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_length) != 0 ||
        cred_length != sizeof(cred))
        return facts;
    facts.cred_ok = true;
    facts.uid = cred.uid;

    int raw = -1;
    socklen_t raw_length = sizeof(raw);
    const int rc = ::getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &raw, &raw_length);
    const ScopedFd pidfd{rc == 0 ? raw : -1}; // owned at once
    if (!pidfd)
        return facts;
    facts.pidfd_ok = true;

    facts.cgroup = read_cgroup_of(cred.pid);
    // The descriptor becomes readable when the process exits: still unreadable after the read, the
    // process was alive for all of it, so its pid was not reused and the text is its own.
    pollfd pfd{pidfd.get(), POLLIN, 0};
    facts.alive_after_read = ::poll(&pfd, 1, 0) == 0;
    return facts;
}

std::expected<ScopedFd, std::string> rendezvous_accept(std::string_view dir, std::uint32_t uid,
                                                       SteadyTime until, const PeerProbe& probe,
                                                       const RepublishTimes& times) {
    const std::string staging = rendezvous_staging_path(dir, uid);
    const std::string published = rendezvous_path(dir, uid);
    if (!fits_sun_path(staging) || !fits_sun_path(published)) {
        spdlog::warn("session bridge: the rendezvous path {} does not fit a socket address", published);
        return std::unexpected{std::string{kLinuxRendezvousUnavailable}};
    }
    { const Rendezvous stale{staging}; } // its destructor removes a staging file an earlier start left
    Rendezvous rendezvous{staging};
    if (const std::string failed = rendezvous.publish(published, times); !failed.empty()) {
        spdlog::warn("session bridge: the rendezvous socket {} could not be published ({})", published,
                     failed);
        return std::unexpected{std::string{kLinuxRendezvousUnavailable}};
    }

    bool warned = false;
    for (;;) {
        auto peer = rendezvous.accept(until);
        if (!peer)
            return std::unexpected{std::move(peer.error())};
        PeerFacts facts;
        try {
            facts = probe(peer->get());
        } catch (...) {
            return std::unexpected{std::string{kLinuxPeerUnreadable}};
        }
        const PeerVerdict verdict = classify_peer(facts, uid);
        if (verdict == PeerVerdict::helper)
            return peer;
        if (verdict != PeerVerdict::other_user)
            return std::unexpected{std::string{peer_refusal_token(verdict)}};
        // A connection of another user is not this start's helper: drop it and wait on. Only the deadline
        // ends the wait, however many dial.
        if (!std::exchange(warned, true))
            spdlog::warn("session bridge: a peer of another user dialled the socket of user {}", uid);
    }
}

std::expected<ScopedFd, HelperDial> dial_rendezvous(std::string_view dir, std::uint32_t uid,
                                                    std::chrono::milliseconds bound,
                                                    const DialPause& pause) {
    const std::string path = rendezvous_path(dir, uid);
    if (bound.count() <= 0 || !fits_sun_path(path))
        return std::unexpected{HelperDial::failed};
    // The directory is read before the connect, and a link is not a directory.
    struct stat dir_stat{};
    if (::lstat(std::string{dir}.c_str(), &dir_stat) != 0)
        return std::unexpected{errno == ENOENT ? HelperDial::nobody_listening : HelperDial::failed};
    const DirFacts dir_facts{S_ISDIR(dir_stat.st_mode) != 0, static_cast<std::uint32_t>(dir_stat.st_mode & 07777),
                             static_cast<std::uint32_t>(dir_stat.st_uid)};

    ScopedFd sock{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    if (!sock)
        return std::unexpected{HelperDial::failed};
    // A blocking connect to a listener whose queue is full waits for room; the send timeout is the bound
    // on that wait (a zero timeval would mean no bound, which is why `bound` is positive).
    timeval timeout{};
    timeout.tv_sec = static_cast<time_t>(bound.count() / 1000);
    timeout.tv_usec = static_cast<suseconds_t>((bound.count() % 1000) * 1000);
    if (::setsockopt(sock.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        return std::unexpected{HelperDial::failed};

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.data(), path.size()); // fits_sun_path checked
    const auto connect_errno = [&] {
        const int rc = ::connect(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        return rc == 0 ? 0 : errno;
    };
    // A name that is not there may be one the waiting daemon has taken away for the gap of a re-publish,
    // so it is dialled again for a short settle. A connect that finds no name leaves the socket
    // unconnected, so the same socket is used.
    const auto settle_until = Clock::now() + (std::min)(bound, kLinuxHelperDialSettle);
    int err = connect_errno();
    while (err == ENOENT) {
        pause();
        err = connect_errno();
        if (Clock::now() >= settle_until)
            break;
    }
    if (const HelperDial dial = classify_helper_connect(err); dial != HelperDial::connected)
        return std::unexpected{dial};

    ucred cred{};
    socklen_t cred_length = sizeof(cred);
    if (::getsockopt(sock.get(), SOL_SOCKET, SO_PEERCRED, &cred, &cred_length) != 0 ||
        cred_length != sizeof(cred))
        return std::unexpected{HelperDial::failed};
    if (!helper_trusts_daemon(dir_facts, cred.uid))
        return std::unexpected{HelperDial::failed};
    return sock;
}

int run_linux_session_helper() {
    try {
        auto dialed = dial_rendezvous(kLinuxRendezvousDir, ::getuid(),
                                      std::chrono::ceil<std::chrono::milliseconds>(kLinuxHelperConnectBound),
                                      [] { std::this_thread::sleep_for(kLinuxRepublishGap); });
        if (!dialed) {
            // Nobody waiting is how a path unit that fired for a start that has ended finds things: it is
            // not a failure. A listener that is not the daemon is refused, and the unit shows the code.
            if (dialed.error() == HelperDial::nobody_listening)
                return 0;
            spdlog::warn("session helper: the socket of user {} was refused", ::getuid());
            return kExitDaemonRefused;
        }
        UnixChannel channel{std::move(*dialed), std::nullopt};
        HelperExit ended = run_session_helper(channel, HelperTimes{});
        int code = 0;
        switch (ended.end) {
        case HelperEnd::idle:
        case HelperEnd::channel_closed:
            code = 0;
            break;
        case HelperEnd::protocol_error:
            code = kExitProtocolError;
            break;
        case HelperEnd::wedged:
            code = kExitWedged;
            break;
        }
        // A worker still running (a form on screen, a wedged plugin call) cannot be stopped from outside
        // its own thread, and a std::thread destroyed while joinable ends the process badly. The helper's
        // whole job is over: end the process, which takes the workers with it (hard_exit.hpp).
        if (!ended.workers.empty())
            hard_exit(code);
        return code;
    } catch (...) {
        return kExitProtocolError;
    }
}

std::unique_ptr<SessionBackend>
make_linux_session_backend_for_test(PidfdGate gate, std::string dir, std::vector<std::string> unit_dirs,
                                    PeerProbe probe, SessionReader read_sessions) {
    return std::make_unique<LinuxSessionBackend>(Seams{std::move(gate), std::move(dir),
                                                       std::move(unit_dirs), std::move(probe),
                                                       std::move(read_sessions)});
}

std::unique_ptr<SessionBackend> make_platform_session_backend() {
#if defined(YUZU_HAVE_LIBSYSTEMD)
    std::vector<std::string> unit_dirs;
    for (const std::string_view dir : kLinuxUserUnitDirs)
        unit_dirs.emplace_back(dir);
    return std::make_unique<LinuxSessionBackend>(Seams{peer_pidfd_supported,
                                                       std::string{kLinuxRendezvousDir},
                                                       std::move(unit_dirs), probe_peer,
                                                       read_login_sessions});
#else
    return nullptr; // no libsystemd: no logind to ask, so no backend (bridge:no_backend)
#endif
}

} // namespace yuzu::agent

#endif // __linux__
