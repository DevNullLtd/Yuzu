/**
 * test_session_bridge_linux.cpp -- the Linux session backend (agents/core/src/session_bridge_linux.cpp):
 * the rendezvous socket, the accept and its peer verdicts, the kernel probe and the backend's start
 * order, through the internal seam of session_bridge_linux.hpp. Linux only: an empty translation unit
 * elsewhere.
 *
 * TEST-EFFICIENCY JUSTIFICATION (a socket file in a unit test): the rules that the socket is made mode
 * 0666 before it listens, is renamed into place only then, and is removed on every outcome are file
 * system behaviour no fake shows. Everything the rules decide (the verdicts, the cgroup text, the
 * ordering of the checks) is tested without a socket in test_session_bridge_linux_rules.cpp; the peer
 * probe is injected here, so no case reads another process. Temp directories carry the yuzu_test_
 * prefix. The waits that are under test go through yuzu::test::must_return_within; a client waits for
 * the socket to be published with spin_until, which is liveness only.
 */

#if defined(__linux__)

#include <catch2/catch_test_macros.hpp>

#include "session_bridge_linux.hpp"
#include "session_unix_channel.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <format>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77 // the same value session_bridge_linux.cpp uses on the two release architectures
#endif

namespace {

constexpr std::uint32_t kUid = 1000;

std::string cgroup_of(std::uint32_t uid) {
    return std::format("0::/user.slice/user-{0}.slice/user@{0}.service/app.slice/{1}\n", uid,
                       kLinuxHelperUnit);
}

constexpr RepublishTimes kTimes{kLinuxRepublishEvery, kLinuxRepublishGap};
/// A re-publish a test can watch several of.
constexpr RepublishTimes kFast{20ms, 1ms};

PeerFacts helper_facts(std::uint32_t uid) {
    return {true, uid, true, cgroup_of(uid), true};
}

/// A probe that answers the same facts to every peer.
PeerProbe always(PeerFacts facts) {
    return [facts](int) { return facts; };
}

struct Dir {
    yuzu::test::TempDir tmp{"yuzu_test_linux_bridge_"};
    Dir() {
        fs::create_directories(tmp.path);
        // A socket address holds 107 bytes: a long TMPDIR would fail every case below with the wrong
        // cause, so it is checked first.
        REQUIRE(fits_sun_path(rendezvous_staging_path(tmp.path.string(), 4294967295U)));
    }
    [[nodiscard]] std::string path() const { return tmp.path.string(); }
    [[nodiscard]] std::string socket(std::uint32_t uid) const { return rendezvous_path(path(), uid); }
    [[nodiscard]] bool empty() const { return fs::is_empty(tmp.path); }
};

sockaddr_un address_of(const std::string& path) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    REQUIRE(path.size() < sizeof(addr.sun_path));
    std::memcpy(addr.sun_path, path.data(), path.size());
    return addr;
}

/// A client that dials `path` once it is published. Until then the connect answers ENOENT; any other
/// answer (ECONNREFUSED above all: a name that exists before it listens) is kept in `refused`.
struct Client {
    ScopedFd socket;
    int refused{0};
};

Client dial_when_published(const std::string& path) {
    Client client;
    const auto addr = address_of(path);
    const bool done = yuzu::test::spin_until([&] {
        ScopedFd s{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        if (!s)
            return true;
        if (::connect(s.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
            client.socket = std::move(s);
            return true;
        }
        if (errno == ENOENT)
            return false; // not published yet
        client.refused = errno;
        return true;
    });
    CHECK(done);
    return client;
}

using Accepted = std::expected<ScopedFd, std::string>;

Accepted unset() { return std::unexpected{std::string{"unset"}}; }

std::string provenance(const Accepted& accepted) {
    return accepted ? std::string{"accepted"} : accepted.error();
}

/// Runs rendezvous_accept on its own thread and the client dials from this one.
struct Accept {
    Accepted result{unset()};
    std::jthread thread;
    Accept(const Dir& dir, std::uint32_t uid, const PeerProbe& probe, std::chrono::milliseconds bound = 30s,
           RepublishTimes times = kTimes)
        : thread{[this, path = dir.path(), uid, probe, bound, times] {
              result = rendezvous_accept(path, uid, Clock::now() + bound, probe, times);
          }} {}
    void join() {
        yuzu::test::must_return_within(60s, "rendezvous_accept", [&] { thread.join(); });
    }
};

bool has_pidfd_option() {
    int pair[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
    const ScopedFd a{pair[0]};
    const ScopedFd b{pair[1]};
    int raw = -1;
    socklen_t length = sizeof(raw);
    const int rc = ::getsockopt(a.get(), SOL_SOCKET, SO_PEERPIDFD, &raw, &length);
    const ScopedFd pidfd{rc == 0 ? raw : -1};
    return rc == 0;
}

/// The moves of `uid`'s published name, as inotify saw them in `dir`: `T` it arrived, `F` it left.
struct Moves {
    ScopedFd watch{::inotify_init1(IN_CLOEXEC | IN_NONBLOCK)};
    std::string name;
    std::string seen;
    Moves(const std::string& dir, std::uint32_t uid) : name{std::format("{}.sock", uid)} {
        REQUIRE(watch);
        REQUIRE(::inotify_add_watch(watch.get(), dir.c_str(), IN_MOVED_FROM | IN_MOVED_TO) >= 0);
    }
    /// Take what has arrived, waiting at most `wait` for the first of it.
    void read(std::chrono::milliseconds wait) {
        pollfd pfd{watch.get(), POLLIN, 0};
        if (::poll(&pfd, 1, static_cast<int>(wait.count())) <= 0)
            return;
        std::array<char, 4096> buffer{};
        const ssize_t n = ::read(watch.get(), buffer.data(), buffer.size());
        for (ssize_t at = 0; at < n;) {
            inotify_event event{};
            std::memcpy(&event, buffer.data() + at, sizeof(event));
            if (event.len > 0 && name == buffer.data() + at + sizeof(event))
                seen += (event.mask & IN_MOVED_TO) != 0 ? 'T' : 'F';
            at += static_cast<ssize_t>(sizeof(event) + event.len);
        }
    }
};

std::vector<std::byte> bytes_of(std::string_view s) {
    std::vector<std::byte> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
}

} // namespace

TEST_CASE("linux backend: rendezvous_accept hands over the socket of a peer the probe calls the helper",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    Accept accept{dir, kUid, always(helper_facts(kUid))};
    auto client = dial_when_published(dir.socket(kUid));
    CHECK(client.refused == 0);
    REQUIRE(client.socket);
    accept.join();
    REQUIRE(accept.result.has_value());

    // The dialled end and the accepted end exchange a frame through the channel.
    UnixChannel daemon{std::move(*accept.result), 7U};
    UnixChannel helper{std::move(client.socket), std::nullopt};
    const auto hello = bytes_of("hello");
    REQUIRE(helper.send(hello, Clock::now() + 5s) == ChannelStatus::ok);
    std::array<std::byte, 16> buffer{};
    const auto read = daemon.recv(buffer, Clock::now() + 5s);
    REQUIRE(read.status == ChannelStatus::ok);
    CHECK(read.bytes == hello.size());
    CHECK(dir.empty()); // the socket was removed when the start ended
}

TEST_CASE("linux backend: rendezvous_accept leaves no file behind on every outcome",
          "[session_bridge][linux_backend]") {
    SECTION("a helper") {
        const Dir dir;
        Accept accept{dir, kUid, always(helper_facts(kUid))};
        auto client = dial_when_published(dir.socket(kUid));
        accept.join();
        CHECK(accept.result.has_value());
        CHECK(dir.empty());
    }
    SECTION("a refusal") {
        const Dir dir;
        PeerFacts facts = helper_facts(kUid);
        facts.cgroup = "0::/user.slice/user-1000.slice/session-3.scope\n";
        Accept accept{dir, kUid, always(facts)};
        auto client = dial_when_published(dir.socket(kUid));
        accept.join();
        CHECK(provenance(accept.result) == "linux:peer_not_helper_unit");
        CHECK(dir.empty());
    }
    SECTION("the deadline") {
        const Dir dir;
        const auto result = rendezvous_accept(dir.path(), kUid, Clock::now() + 100ms, always({}), kTimes);
        CHECK(provenance(result) == "linux:helper_connect_timeout");
        CHECK(dir.empty());
    }
    SECTION("a missing directory") {
        const Dir dir;
        const auto result = rendezvous_accept((dir.tmp.path / "absent").string(), kUid,
                                              Clock::now() + 5s, always({}), kTimes);
        CHECK(provenance(result) == "linux:rendezvous_unavailable");
        CHECK(dir.empty());
    }
    SECTION("a probe that throws") {
        const Dir dir;
        Accept accept{dir, kUid, [](int) -> PeerFacts { throw std::runtime_error{"probe"}; }};
        auto client = dial_when_published(dir.socket(kUid));
        accept.join();
        CHECK(provenance(accept.result) == "linux:peer_unreadable");
        CHECK(dir.empty());
    }
}

TEST_CASE("linux backend: rendezvous_accept returns at the deadline when no helper dials",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    Accepted result = unset();
    yuzu::test::must_return_within(30s, "rendezvous_accept with no helper", [&] {
        result = rendezvous_accept(dir.path(), kUid, Clock::now() + 100ms, always(helper_facts(kUid)),
                                   kTimes);
    });
    CHECK(provenance(result) == "linux:helper_connect_timeout");
}

TEST_CASE("linux backend: a peer of another user is dropped and the wait goes on to the helper",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    auto calls = std::make_shared<std::atomic<int>>(0);
    const PeerProbe probe = [calls](int) {
        return calls->fetch_add(1) == 0 ? helper_facts(kUid + 1) : helper_facts(kUid);
    };
    Accept accept{dir, kUid, probe};
    auto stranger = dial_when_published(dir.socket(kUid));
    auto helper = dial_when_published(dir.socket(kUid)); // the socket stays published until the end
    accept.join();
    REQUIRE(accept.result.has_value());
    CHECK(calls->load() == 2);
    CHECK(dir.empty());
}

TEST_CASE("linux backend: a peer of the expected user that is not the helper unit ends the start at once",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    PeerFacts facts = helper_facts(kUid);
    facts.cgroup = cgroup_of(kUid + 1); // the uid is this user's, the unit is another user's
    Accept accept{dir, kUid, always(facts)};
    auto first = dial_when_published(dir.socket(kUid));
    accept.join();
    CHECK(provenance(accept.result) == "linux:peer_not_helper_unit");
}

TEST_CASE("linux backend: peers of another user never end the wait", "[session_bridge][linux_backend]") {
    const Dir dir;
    // More than twice the listen backlog: only the deadline may end the wait.
    constexpr int kStrangers = 17;
    auto calls = std::make_shared<std::atomic<int>>(0);
    const PeerProbe probe = [calls](int) {
        return calls->fetch_add(1) < kStrangers ? helper_facts(kUid + 1) : helper_facts(kUid);
    };
    Accept accept{dir, kUid, probe};
    std::vector<Client> clients;
    for (int i = 0; i <= kStrangers; ++i)
        clients.push_back(dial_when_published(dir.socket(kUid)));
    accept.join();
    CHECK(accept.result.has_value());
    CHECK(calls->load() == kStrangers + 1);
    CHECK(dir.empty());
}

TEST_CASE("linux backend: a start after a failed start binds again", "[session_bridge][linux_backend]") {
    const Dir dir;
    const auto failed = rendezvous_accept(dir.path(), kUid, Clock::now() + 50ms, always({}), kTimes);
    CHECK(provenance(failed) == "linux:helper_connect_timeout");
    Accept accept{dir, kUid, always(helper_facts(kUid))};
    auto client = dial_when_published(dir.socket(kUid));
    accept.join();
    CHECK(accept.result.has_value());
}

TEST_CASE("linux backend: a staging file an earlier start left is removed before the bind",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    { std::ofstream{rendezvous_staging_path(dir.path(), kUid)} << "stale"; }
    const auto result = rendezvous_accept(dir.path(), kUid, Clock::now() + 50ms, always({}), kTimes);
    CHECK(provenance(result) == "linux:helper_connect_timeout"); // it bound, so it waited
    CHECK(dir.empty());
}

TEST_CASE("linux backend: the published socket is mode 0666 and appears only after it listens",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    Accept accept{dir, kUid, always(helper_facts(kUid))};
    struct stat st{};
    CHECK(yuzu::test::spin_until([&] { return ::stat(dir.socket(kUid).c_str(), &st) == 0; }));
    CHECK(S_ISSOCK(st.st_mode));
    CHECK((st.st_mode & 0777) == 0666);
    // The name is there, so a connect to it must find a listener: it is never refused.
    auto client = dial_when_published(dir.socket(kUid));
    CHECK(client.refused == 0);
    CHECK(client.socket);
    accept.join();
}

TEST_CASE("linux backend: the published name leaves and returns while a start waits",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    Moves moves{dir.path(), kUid}; // watched before the publish
    Accept accept{dir, kUid, always(helper_facts(kUid)), 30s, kFast};
    // Published, then away and back twice.
    CHECK(yuzu::test::spin_until([&] {
        moves.read(10ms);
        return moves.seen.starts_with("TFTFT");
    }));
    auto client = dial_when_published(dir.socket(kUid));
    CHECK(client.refused == 0);
    accept.join();
    CHECK(accept.result.has_value());
    CHECK(dir.empty());
}

TEST_CASE("linux backend: peers that keep dialling do not put the re-publish off",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    Moves moves{dir.path(), kUid};
    // A stranger closes without a word; the helper says one byte.
    const PeerProbe probe = [](int fd) {
        char said = 0;
        return helper_facts(::recv(fd, &said, 1, 0) == 1 ? kUid : kUid + 1);
    };
    Accept accept{dir, kUid, probe, 30s, kFast};
    CHECK(yuzu::test::spin_until([&] {
        (void)dial_when_published(dir.socket(kUid)); // one more stranger, closed at once
        moves.read(0ms);
        return moves.seen.starts_with("TFTFT");
    }));
    auto helper = dial_when_published(dir.socket(kUid));
    REQUIRE(::send(helper.socket.get(), "h", 1, MSG_NOSIGNAL) == 1);
    accept.join();
    CHECK(accept.result.has_value());
    CHECK(dir.empty());
}

TEST_CASE("linux backend: a published name that cannot be moved ends the start",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    Accept accept{dir, kUid, always(helper_facts(kUid)), 30s, kFast};
    CHECK(yuzu::test::spin_until([&] { return ::unlink(dir.socket(kUid).c_str()) == 0; }));
    accept.join();
    CHECK(provenance(accept.result) == "linux:rendezvous_unavailable");
    CHECK(dir.empty());
}

TEST_CASE("linux backend: probe_peer on a socket pair reads this process", "[session_bridge][linux_backend]") {
    int pair[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
    const ScopedFd a{pair[0]};
    const ScopedFd b{pair[1]};
    const PeerFacts facts = probe_peer(a.get());
    CHECK(facts.cred_ok);
    CHECK(facts.uid == static_cast<std::uint32_t>(::geteuid()));
    if (has_pidfd_option()) {
        WARN("SO_PEERPIDFD branch: this kernel gives the descriptor, so the cgroup was read through it");
        CHECK(facts.pidfd_ok);
        CHECK(facts.alive_after_read);
        REQUIRE(facts.cgroup.has_value());
        std::ifstream self{"/proc/self/cgroup"};
        const std::string expected{std::istreambuf_iterator<char>{self}, std::istreambuf_iterator<char>{}};
        CHECK(*facts.cgroup == expected);
    } else {
        WARN("no-SO_PEERPIDFD branch: this kernel is older than 6.5, so nothing is proved of the peer");
        CHECK_FALSE(facts.pidfd_ok);
        CHECK_FALSE(facts.cgroup.has_value());
        CHECK(classify_peer(facts, facts.uid) == PeerVerdict::pidfd_unavailable);
    }
}

TEST_CASE("linux backend: the pidfd a socket hands out is close-on-exec",
          "[session_bridge][linux_backend]") {
    int pair[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
    const ScopedFd a{pair[0]};
    const ScopedFd b{pair[1]};
    int raw = -1;
    socklen_t length = sizeof(raw);
    if (::getsockopt(a.get(), SOL_SOCKET, SO_PEERPIDFD, &raw, &length) != 0)
        SKIP("this kernel has no SO_PEERPIDFD (older than 6.5)");
    const ScopedFd pidfd{raw};
    const int flags = ::fcntl(pidfd.get(), F_GETFD);
    REQUIRE(flags >= 0);
    // The daemon starts tool processes: a pidfd that survived an exec would reach them.
    CHECK((flags & FD_CLOEXEC) != 0);
}

TEST_CASE("linux backend: peer_pidfd_supported agrees with a direct getsockopt on this kernel",
          "[session_bridge][linux_backend]") {
    CHECK(peer_pidfd_supported() == has_pidfd_option());
}

namespace {

constexpr std::string_view kPathUnit = "yuzu-session-helper.path";

struct BackendFixture {
    Dir dir;
    yuzu::test::TempDir units{"yuzu_test_linux_bridge_units_"};
    BackendFixture() {
        fs::create_directories(units.path);
        std::ofstream{units.path / kPathUnit}; // an installed path unit: the file is all that is read
    }
    std::unique_ptr<SessionBackend> backend(PidfdGate gate, PeerProbe probe) const {
        return make_linux_session_backend_for_test(
            std::move(gate), dir.path(), {units.path.string()}, std::move(probe),
            [](std::chrono::milliseconds) {
                LoginSessionsRead read;
                read.status = BoundedStatus::Completed;
                read.well_formed = true;
                read.sessions.push_back({"2", kUid, "user", "wayland", "active", true, "user1"});
                return read;
            });
    }
};

const SessionTarget kTarget{2, "user1", "uid:1000"};

/// The provenance of a start whose one peer the probe describes as `facts`: the start must be refused and
/// leave no file.
std::string refused_start(const PeerFacts& facts) {
    const BackendFixture fixture;
    auto backend = fixture.backend([] { return true; }, always(facts));
    std::expected<std::unique_ptr<HelperChannel>, StartError> started{std::unexpected{StartError{"unset"}}};
    std::jthread starter{[&] { started = backend->start_helper(kTarget, Clock::now() + 30s); }};
    auto client = dial_when_published(fixture.dir.socket(kUid));
    yuzu::test::must_return_within(60s, "start_helper", [&] { starter.join(); });
    REQUIRE_FALSE(started.has_value());
    CHECK(fixture.dir.empty());
    return started.error().provenance;
}

} // namespace

TEST_CASE("linux backend: start_helper with a pidfd gate that answers ENOPROTOOPT is "
          "linux:peer_pidfd_unavailable and creates nothing",
          "[session_bridge][linux_backend]") {
    const BackendFixture fixture;
    // getsockopt(SO_PEERPIDFD) answered -1 with ENOPROTOOPT: a kernel below 6.5.
    auto backend = fixture.backend(
        [] { return classify_pidfd_probe(-1) == PidfdProbe::supported; }, always(helper_facts(kUid)));
    const auto started = backend->start_helper(kTarget, Clock::now() + 5s);
    REQUIRE_FALSE(started.has_value());
    CHECK(started.error().provenance == "linux:peer_pidfd_unavailable");
    CHECK(fixture.dir.empty());
}

TEST_CASE("linux backend: start_helper answers the other causes before it publishes anything",
          "[session_bridge][linux_backend]") {
    const BackendFixture fixture;
    auto backend = fixture.backend([] { return true; }, always(helper_facts(kUid)));
    const auto no_key = backend->start_helper({2, "user1", "uid:x"}, Clock::now() + 5s);
    REQUIRE_FALSE(no_key.has_value());
    CHECK(no_key.error().provenance == "linux:no_user_key");

    const yuzu::test::TempDir empty_units{"yuzu_test_linux_bridge_units_"};
    fs::create_directories(empty_units.path);
    auto bare = make_linux_session_backend_for_test([] { return true; }, fixture.dir.path(),
                                                    {empty_units.path.string()},
                                                    always(helper_facts(kUid)),
                                                    [](std::chrono::milliseconds) { return LoginSessionsRead{}; });
    const auto not_installed = bare->start_helper(kTarget, Clock::now() + 5s);
    REQUIRE_FALSE(not_installed.has_value());
    CHECK(not_installed.error().provenance == "linux:helper_not_installed");
    CHECK(fixture.dir.empty());
}

TEST_CASE("linux backend: a peer whose pidfd cannot be read ends the start with "
          "linux:peer_pidfd_unavailable and leaves no file",
          "[session_bridge][linux_backend]") {
    PeerFacts facts = helper_facts(kUid);
    facts.pidfd_ok = false;
    facts.cgroup.reset();
    facts.alive_after_read = false;
    CHECK(refused_start(facts) == "linux:peer_pidfd_unavailable");
}

TEST_CASE("linux backend: a peer that exited before its control group was read ends the start with "
          "linux:peer_gone and leaves no file",
          "[session_bridge][linux_backend]") {
    PeerFacts facts = helper_facts(kUid); // the right user and the right unit, read from a pid that was gone
    facts.alive_after_read = false;
    CHECK(refused_start(facts) == "linux:peer_gone");
}

TEST_CASE("linux backend: a second start for one uid while the first waits is linux:start_in_progress "
          "and the first socket stays",
          "[session_bridge][linux_backend]") {
    const BackendFixture fixture;
    auto backend = fixture.backend([] { return true; }, always(helper_facts(kUid)));
    std::expected<std::unique_ptr<HelperChannel>, StartError> first{
        std::unexpected{StartError{"unset"}}};
    std::jthread starter{[&] { first = backend->start_helper(kTarget, Clock::now() + 60s); }};

    struct stat st{};
    REQUIRE(yuzu::test::spin_until([&] { return ::stat(fixture.dir.socket(kUid).c_str(), &st) == 0; }));
    const auto second = backend->start_helper(kTarget, Clock::now() + 5s);
    REQUIRE_FALSE(second.has_value());
    CHECK(second.error().provenance == "linux:start_in_progress");
    // The first start's socket was not touched (its own re-publish takes the name away for a moment).
    CHECK(yuzu::test::spin_until([&] { return ::stat(fixture.dir.socket(kUid).c_str(), &st) == 0; }));

    // The first start still gets its helper, and its channel names the helper's session.
    auto client = dial_when_published(fixture.dir.socket(kUid));
    yuzu::test::must_return_within(60s, "start_helper", [&] { starter.join(); });
    REQUIRE(first.has_value());
    CHECK((*first)->peer_session_id() == 2U);
    CHECK(fixture.dir.empty());
}

TEST_CASE("linux backend: list_sessions gives the display session of each graphical user",
          "[session_bridge][linux_backend]") {
    const BackendFixture fixture;
    auto backend = fixture.backend([] { return true; }, always(helper_facts(kUid)));
    const auto listing = backend->list_sessions(Clock::now() + 5s);
    REQUIRE(listing.state == ListingState::usable);
    REQUIRE(listing.targets.size() == 1);
    CHECK(listing.targets[0].session_id == 2U);
    CHECK(listing.targets[0].user_key == "uid:1000");
    // No time left: the list is unknown, never an empty usable one.
    CHECK(backend->list_sessions(Clock::now() - 1s).state == ListingState::unavailable);
}

// ── The helper's dial ────────────────────────────────────────────────────────

namespace {

/// A listening socket at `path`, as the daemon's rendezvous makes one (the directory is the caller's).
ScopedFd listen_at(const std::string& path) {
    ScopedFd listener{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    REQUIRE(listener);
    const auto addr = address_of(path);
    REQUIRE(::bind(listener.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(::chmod(path.c_str(), 0666) == 0);
    REQUIRE(::listen(listener.get(), 8) == 0);
    return listener;
}

/// A directory the helper may trust: nobody but its owner can write in it.
void trusted(const Dir& dir) {
    REQUIRE(::chmod(dir.path().c_str(), 0755) == 0);
}

HelperDial refusal(const std::expected<ScopedFd, HelperDial>& dialed) {
    return dialed ? HelperDial::connected : dialed.error();
}

const DialPause kNoPause = [] {};

} // namespace

TEST_CASE("linux backend: dial_rendezvous finds nobody listening with no directory, no socket or no listener",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    trusted(dir);
    CHECK(refusal(dial_rendezvous(dir.path() + "/absent", kUid, 5s, kNoPause)) == HelperDial::nobody_listening);
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 5s, kNoPause)) == HelperDial::nobody_listening);
    {
        // A name left behind by a daemon that stopped: bound, never listening, so the connect is refused.
        ScopedFd stale{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        REQUIRE(stale);
        const auto addr = address_of(dir.socket(kUid));
        REQUIRE(::bind(stale.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    }
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 5s, kNoPause)) == HelperDial::nobody_listening);
}

TEST_CASE("linux backend: dial_rendezvous dials a name that is away again",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    trusted(dir);
    ScopedFd listener;
    int pauses = 0;
    const auto dialed = dial_rendezvous(dir.path(), kUid, 5s, [&] {
        if (++pauses == 1)
            listener = listen_at(dir.socket(kUid)); // the name is back after the first pause
    });
    CHECK(dialed.has_value());
    CHECK(pauses == 1);
}

TEST_CASE("linux backend: dial_rendezvous gives up on a name that never appears",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    trusted(dir);
    int pauses = 0;
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 5s, [&] { ++pauses; })) == HelperDial::nobody_listening);
    CHECK(pauses > 0);
}

TEST_CASE("linux backend: dial_rendezvous connects to the listener of the directory's owner",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    trusted(dir);
    const ScopedFd listener = listen_at(dir.socket(kUid));
    auto dialed = dial_rendezvous(dir.path(), kUid, 5s, kNoPause);
    REQUIRE(dialed.has_value());

    // The two ends are one stream: what the helper sends, the daemon's accepted end reads.
    ScopedFd accepted{::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
    REQUIRE(accepted);
    UnixChannel helper{std::move(*dialed), std::nullopt};
    UnixChannel daemon{std::move(accepted), 7U};
    const auto hello = bytes_of("hi");
    REQUIRE(helper.send(hello, Clock::now() + 5s) == ChannelStatus::ok);
    std::array<std::byte, 8> buffer{};
    const auto read = daemon.recv(buffer, Clock::now() + 5s);
    REQUIRE(read.status == ChannelStatus::ok);
    CHECK(read.bytes == hello.size());
}

TEST_CASE("linux backend: dial_rendezvous refuses a directory another user can write in, a link and "
          "no time",
          "[session_bridge][linux_backend]") {
    const Dir dir;
    const ScopedFd listener = listen_at(dir.socket(kUid));

    REQUIRE(::chmod(dir.path().c_str(), 0775) == 0); // group-writable
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 5s, kNoPause)) == HelperDial::failed);
    REQUIRE(::chmod(dir.path().c_str(), 0757) == 0); // other-writable
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 5s, kNoPause)) == HelperDial::failed);

    trusted(dir);
    REQUIRE(dial_rendezvous(dir.path(), kUid, 5s, kNoPause).has_value()); // the same listener, once the mode is right
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 0ms, kNoPause)) == HelperDial::failed);
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, -1ms, kNoPause)) == HelperDial::failed);

    // A link to the directory is not the directory: the path is read without following it.
    yuzu::test::TempDir links{"yuzu_test_linux_bridge_link_"};
    fs::create_directories(links.path);
    const fs::path link = links.path / "run";
    fs::create_symlink(dir.tmp.path, link);
    CHECK(refusal(dial_rendezvous(link.string(), kUid, 5s, kNoPause)) == HelperDial::failed);
}

TEST_CASE("linux backend: dial_rendezvous refuses a listener that is not the directory's owner",
          "[session_bridge][linux_backend]") {
    if (::geteuid() != 0)
        SKIP("needs root to make a directory owned by another user");
    const Dir dir;
    trusted(dir);
    const ScopedFd listener = listen_at(dir.socket(kUid)); // this process's uid is 0 ...
    REQUIRE(::chown(dir.path().c_str(), 65534, 65534) == 0); // ... and the directory is nobody's
    CHECK(refusal(dial_rendezvous(dir.path(), kUid, 5s, kNoPause)) == HelperDial::failed);
    REQUIRE(::chown(dir.path().c_str(), 0, 0) == 0);
    CHECK(dial_rendezvous(dir.path(), kUid, 5s, kNoPause).has_value());
}

#endif // __linux__
