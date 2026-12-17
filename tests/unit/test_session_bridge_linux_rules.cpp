/**
 * test_session_bridge_linux_rules.cpp -- the pure rules of the Linux session backend
 * (session_bridge_linux_rules.hpp). No socket, /proc or sd-login call is used, so every case runs on
 * every OS; the shells that make the calls are session_bridge_linux.cpp and linux_login_sessions.cpp.
 */

#include <catch2/catch_test_macros.hpp>

#include "session_bridge_linux_rules.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::agent;

namespace {

LoginSession graphical(std::string id, std::uint32_t uid, std::string user,
                       std::string type = "x11") {
    return {std::move(id), uid, "user", std::move(type), "active", true, std::move(user)};
}

LoginSessionsRead read_of(std::vector<LoginSession> sessions) {
    LoginSessionsRead r;
    r.status = BoundedStatus::Completed;
    r.well_formed = true;
    r.sessions = std::move(sessions);
    return r;
}

constexpr std::string_view kHelperCgroup =
    "0::/user.slice/user-1000.slice/user@1000.service/app.slice/yuzu-session-helper.service\n";

PeerFacts helper_facts(std::uint32_t uid = 1000) {
    return {true, uid, true, std::string{kHelperCgroup}, true};
}

} // namespace

// The figures the ruling names. A change to one is a change to the unit file or the guide.
static_assert(kLinuxConnectBound == std::chrono::seconds{10});
static_assert(kLinuxHelperConnectBound == std::chrono::seconds{5});
static_assert(kLinuxHelperExitHold == std::chrono::seconds{1});

TEST_CASE("linux rules: encode_session_id", "[session_bridge][linux_backend]") {
    CHECK(encode_session_id("1") == 1U);
    CHECK(encode_session_id("42") == 42U);
    CHECK(encode_session_id("999999999") == 999999999U);
    CHECK(encode_session_id("c1") == 0x80000001U);
    CHECK(encode_session_id("c999999999") == (0x80000000U | 999999999U));
    for (const std::string_view bad : {"", "c", "0", "01", "c0", "c01", "1234567890", "c1234567890",
                                       "-1", "+1", "1 ", " 1", "1a", "C1", "cc1", "session-1",
                                       "x11"})
        CHECK_FALSE(encode_session_id(bad).has_value());
}

TEST_CASE("linux rules: a read that did not complete or is not well formed is unavailable",
          "[session_bridge][linux_backend]") {
    const auto sessions = std::vector{graphical("2", 1000, "user1")};
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Rejected}) {
        auto read = read_of(sessions);
        read.status = status;
        const auto listing = resolve_linux_sessions(read);
        CHECK(listing.state == ListingState::unavailable);
        CHECK(listing.targets.empty());
    }
    auto malformed = read_of(sessions);
    malformed.well_formed = false;
    CHECK(resolve_linux_sessions(malformed).state == ListingState::unavailable);
    // A completed read of no sessions is a usable list of none.
    const auto none = resolve_linux_sessions(read_of({}));
    CHECK(none.state == ListingState::usable);
    CHECK(none.targets.empty());
}

TEST_CASE("linux rules: one uid with a graphical and an ssh session gives one target",
          "[session_bridge][linux_backend]") {
    LoginSession ssh{"3", 1000, "user", "tty", "active", false, "user1"};
    const auto listing = resolve_linux_sessions(
        read_of({graphical("2", 1000, "user1"), ssh, graphical("c4", 1001, "user2", "wayland")}));
    REQUIRE(listing.state == ListingState::usable);
    REQUIRE(listing.targets.size() == 2);
    CHECK(listing.targets[0].session_id == 2U);
    CHECK(listing.targets[0].account == "user1");
    CHECK(listing.targets[0].user_key == "uid:1000");
    CHECK(listing.targets[1].session_id == 0x80000004U);
    CHECK(listing.targets[1].user_key == "uid:1001");
}

TEST_CASE("linux rules: a session that is not a target is not one", "[session_bridge][linux_backend]") {
    auto online = graphical("2", 1000, "user1");
    online.state = "online";
    auto closing = graphical("3", 1000, "user1");
    closing.state = "closing";
    auto greeter = graphical("4", 1000, "user1");
    greeter.cls = "greeter";
    auto root = graphical("5", 0, "root");
    auto not_display = graphical("6", 1001, "user2");
    not_display.is_display = false;
    const auto listing =
        resolve_linux_sessions(read_of({online, closing, greeter, root, not_display}));
    CHECK(listing.state == ListingState::usable);
    CHECK(listing.targets.empty());
}

TEST_CASE("linux rules: a tty session that is its user's display session is not a target",
          "[session_bridge][linux_backend]") {
    const auto listing = resolve_linux_sessions(read_of({graphical("7", 1001, "user2", "tty"),
                                                         graphical("8", 1001, "user2", "mir")}));
    CHECK(listing.state == ListingState::usable);
    CHECK(listing.targets.empty());
}

TEST_CASE("linux rules: an id that does not encode or an unresolved or unprintable name makes the "
          "list unavailable",
          "[session_bridge][linux_backend]") {
    CHECK(resolve_linux_sessions(read_of({graphical("2", 1000, "")})).state ==
          ListingState::unavailable);
    CHECK(resolve_linux_sessions(read_of({graphical("2", 1000, std::string(257, 'a'))})).state ==
          ListingState::unavailable);
    CHECK(resolve_linux_sessions(read_of({graphical("2", 1000, "user\n1")})).state ==
          ListingState::unavailable);
    CHECK(resolve_linux_sessions(read_of({graphical("02", 1000, "user1")})).state ==
          ListingState::unavailable);
    CHECK(resolve_linux_sessions(read_of({graphical("x2", 1000, "user1")})).state ==
          ListingState::unavailable);
    // 256 bytes is the longest name; a row that is not a target is not checked.
    CHECK(resolve_linux_sessions(read_of({graphical("2", 1000, std::string(256, 'a'))})).state ==
          ListingState::usable);
    LoginSession other{"x2", 1001, "user", "tty", "active", false, ""};
    CHECK(resolve_linux_sessions(read_of({other})).state == ListingState::usable);
}

TEST_CASE("linux rules: more targets than the call limit is too_many",
          "[session_bridge][linux_backend]") {
    std::vector<LoginSession> rows;
    for (std::uint32_t i = 0; i < kMaxCallSessions; ++i)
        rows.push_back(graphical(std::to_string(i + 1), 1000 + i, "user" + std::to_string(i)));
    CHECK(resolve_linux_sessions(read_of(rows)).state == ListingState::usable);
    rows.push_back(graphical("99", 5000, "user99"));
    const auto listing = resolve_linux_sessions(read_of(rows));
    CHECK(listing.state == ListingState::too_many);
    CHECK(listing.targets.empty());
}

TEST_CASE("linux rules: display_session_of is the session of a user key", "[session_bridge][linux_backend]") {
    const auto listing = resolve_linux_sessions(
        read_of({graphical("2", 1000, "user1"), graphical("5", 1001, "user2", "wayland")}));
    CHECK(display_session_of(listing, "uid:1000") == 2U);
    CHECK(display_session_of(listing, "uid:1001") == 5U);
    CHECK_FALSE(display_session_of(listing, "uid:1002").has_value());
    CHECK_FALSE(display_session_of(listing, "").has_value());
    // A user whose display session is a tty has none, and an unavailable list names no one.
    CHECK_FALSE(display_session_of(
                    resolve_linux_sessions(read_of({graphical("7", 1001, "user2", "tty")})),
                    "uid:1001")
                    .has_value());
    CHECK_FALSE(display_session_of(SessionListing{}, "uid:1000").has_value());
}

TEST_CASE("linux rules: classify_pidfd_probe", "[session_bridge][linux_backend]") {
    CHECK(classify_pidfd_probe(0) == PidfdProbe::supported);
    CHECK(classify_pidfd_probe(-1) == PidfdProbe::unsupported);
    CHECK(classify_pidfd_probe(1) == PidfdProbe::unsupported);
}

TEST_CASE("linux rules: is_helper_unit_cgroup accepts the helper unit of the user's manager",
          "[session_bridge][linux_backend]") {
    // The stand-in measurement shape, a container's placement in front and app.slice in the middle.
    CHECK(is_helper_unit_cgroup(
        "0::/docker/0123456789ab/user.slice/user-1000.slice/user@1000.service/app.slice/"
        "yuzu-session-helper.service\n",
        1000));
    CHECK(is_helper_unit_cgroup(kHelperCgroup, 1000));
    CHECK(is_helper_unit_cgroup(
        "0::/user.slice/user-1000.slice/user@1000.service/yuzu-session-helper.service\n", 1000));
    // No trailing newline, and other lines (a v1 hierarchy) around the unified one.
    CHECK(is_helper_unit_cgroup(
        "12:cpu:/\n0::/user.slice/user-1000.slice/user@1000.service/yuzu-session-helper.service", 1000));
    CHECK(is_helper_unit_cgroup(
        "0::/user.slice/user-1000.slice/user@1000.service/a.slice/b.slice/yuzu-session-helper.service",
        1000));
}

TEST_CASE("linux rules: the uid in the slice, in the manager and of the peer must agree",
          "[session_bridge][linux_backend]") {
    const auto path = [](std::string_view slice, std::string_view manager) {
        return std::string{"0::/user.slice/user-"} + std::string{slice} + ".slice/user@" +
               std::string{manager} + ".service/app.slice/yuzu-session-helper.service\n";
    };
    CHECK(is_helper_unit_cgroup(path("1000", "1000"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(path("1000", "1000"), 1001));
    CHECK_FALSE(is_helper_unit_cgroup(path("1001", "1000"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(path("1000", "1001"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(path("01000", "01000"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(path("1000", "1000"), 100));
}

TEST_CASE("linux rules: is_helper_unit_cgroup refuses every other shape",
          "[session_bridge][linux_backend]") {
    const std::string unit = "yuzu-session-helper.service";
    const std::string mgr = "/user.slice/user-1000.slice/user@1000.service";
    const auto line = [](const std::string& path) { return "0::" + path + "\n"; };
    // A login session scope, the manager's own init scope and another user's manager.
    CHECK_FALSE(is_helper_unit_cgroup(line("/user.slice/user-1000.slice/session-6.scope"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/init.scope"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(
        line("/user.slice/user-1001.slice/user@1001.service/app.slice/" + unit), 1000));
    // A prefix that holds user.slice puts another user's manager first.
    CHECK_FALSE(is_helper_unit_cgroup(
        line("/user.slice/user-1001.slice/user@1001.service/app.slice/" + mgr + "/" + unit), 1000));
    // A path that only contains the unit name, or has it as a middle component.
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/x-" + unit), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/" + unit + ".d"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/" + unit + "/" + unit), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/" + unit + "/other.service"), 1000));
    // A deleted cgroup, empty and dotted components, and a relative path.
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/" + unit + " (deleted)"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "//" + unit), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/./" + unit), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/../" + unit), 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/" + unit + "/"), 1000));
    CHECK_FALSE(is_helper_unit_cgroup("0::user.slice/user-1000.slice/user@1000.service/" + unit, 1000));
    // No unified line, two of them, and nothing at all.
    CHECK_FALSE(is_helper_unit_cgroup("1:name=systemd:" + mgr + "/" + unit + "\n", 1000));
    CHECK_FALSE(is_helper_unit_cgroup(line(mgr + "/" + unit) + line(mgr + "/" + unit), 1000));
    CHECK_FALSE(is_helper_unit_cgroup("", 1000));
    CHECK_FALSE(is_helper_unit_cgroup("0::", 1000));
    CHECK_FALSE(is_helper_unit_cgroup("0::/" + unit, 1000));
}

TEST_CASE("linux rules: is_helper_unit_cgroup refuses text over the cap",
          "[session_bridge][linux_backend]") {
    const std::string good{kHelperCgroup};
    const std::string pad(kMaxCgroupBytes - good.size(), '\n');
    CHECK(is_helper_unit_cgroup(good + pad, 1000)); // exactly at the cap
    CHECK_FALSE(is_helper_unit_cgroup(good + pad + "\n", 1000));
}

TEST_CASE("linux rules: classify_peer refuses anything not proved", "[session_bridge][linux_backend]") {
    CHECK(classify_peer(helper_facts(), 1000) == PeerVerdict::helper);

    auto f = helper_facts();
    f.cred_ok = false;
    CHECK(classify_peer(f, 1000) == PeerVerdict::unreadable);

    f = helper_facts();
    f.pidfd_ok = false;
    CHECK(classify_peer(f, 1000) == PeerVerdict::pidfd_unavailable);

    f = helper_facts();
    f.alive_after_read = false;
    CHECK(classify_peer(f, 1000) == PeerVerdict::gone);

    f = helper_facts();
    f.cgroup.reset();
    CHECK(classify_peer(f, 1000) == PeerVerdict::unreadable);

    f = helper_facts();
    f.cgroup = "0::/user.slice/user-1000.slice/session-6.scope\n";
    CHECK(classify_peer(f, 1000) == PeerVerdict::not_helper_unit);

    // A process gone after the read is gone even when its text reads as the helper's: the pid may
    // belong to someone else by now.
    f = helper_facts();
    f.alive_after_read = false;
    f.cgroup = "0::/user.slice/user-1000.slice/session-6.scope\n";
    CHECK(classify_peer(f, 1000) == PeerVerdict::gone);
}

TEST_CASE("linux rules: classify_peer calls a peer of another user other_user whatever else holds",
          "[session_bridge][linux_backend]") {
    CHECK(classify_peer(helper_facts(1001), 1000) == PeerVerdict::other_user);
    PeerFacts nothing;
    nothing.cred_ok = true;
    nothing.uid = 1001;
    CHECK(classify_peer(nothing, 1000) == PeerVerdict::other_user);
    // The other user's own helper reads as another user's, not as this user's helper.
    CHECK(classify_peer({true, 1001, true,
                         "0::/user.slice/user-1001.slice/user@1001.service/yuzu-session-helper.service\n",
                         true},
                        1000) == PeerVerdict::other_user);
    CHECK(classify_peer({true, 1000, true,
                         "0::/user.slice/user-1001.slice/user@1001.service/yuzu-session-helper.service\n",
                         true},
                        1000) == PeerVerdict::not_helper_unit);
}

TEST_CASE("linux rules: peer_refusal_token names each refusal and nothing else",
          "[session_bridge][linux_backend]") {
    CHECK(peer_refusal_token(PeerVerdict::pidfd_unavailable) == "linux:peer_pidfd_unavailable");
    CHECK(peer_refusal_token(PeerVerdict::gone) == "linux:peer_gone");
    CHECK(peer_refusal_token(PeerVerdict::unreadable) == "linux:peer_unreadable");
    CHECK(peer_refusal_token(PeerVerdict::not_helper_unit) == "linux:peer_not_helper_unit");
    CHECK(peer_refusal_token(PeerVerdict::other_user).empty());
    CHECK(peer_refusal_token(PeerVerdict::helper).empty());
}

TEST_CASE("linux rules: helper_trusts_daemon", "[session_bridge][linux_backend]") {
    CHECK(helper_trusts_daemon({true, 0755, 995}, 995));
    CHECK(helper_trusts_daemon({true, 0700, 995}, 995));
    CHECK(helper_trusts_daemon({true, 040755, 995}, 995)); // st_mode with the file type bits
    CHECK_FALSE(helper_trusts_daemon({true, 0775, 995}, 995));  // group-writable
    CHECK_FALSE(helper_trusts_daemon({true, 0757, 995}, 995));  // other-writable
    CHECK_FALSE(helper_trusts_daemon({true, 01777, 995}, 995)); // sticky and world-writable
    CHECK_FALSE(helper_trusts_daemon({false, 0755, 995}, 995)); // not a directory
    CHECK_FALSE(helper_trusts_daemon({true, 0755, 995}, 1000)); // the listener is not the owner
    CHECK_FALSE(helper_trusts_daemon({true, 0755, 995}, 0));
}

TEST_CASE("linux rules: classify_helper_connect", "[session_bridge][linux_backend]") {
    CHECK(classify_helper_connect(0) == HelperDial::connected);
    CHECK(classify_helper_connect(ENOENT) == HelperDial::nobody_listening);
    CHECK(classify_helper_connect(ECONNREFUSED) == HelperDial::nobody_listening);
    CHECK(classify_helper_connect(EACCES) == HelperDial::failed);
    CHECK(classify_helper_connect(ETIMEDOUT) == HelperDial::failed);
    CHECK(classify_helper_connect(EINTR) == HelperDial::failed);
}

TEST_CASE("linux rules: the rendezvous paths", "[session_bridge][linux_backend]") {
    CHECK(rendezvous_path(kLinuxRendezvousDir, 1000) == "/run/yuzu-agent-session/1000.sock");
    CHECK(rendezvous_staging_path(kLinuxRendezvousDir, 1000) ==
          "/run/yuzu-agent-session/.1000.sock.new");
    CHECK(fits_sun_path(rendezvous_path(kLinuxRendezvousDir, 4294967295U)));
    CHECK(fits_sun_path(std::string(107, 'a')));
    CHECK_FALSE(fits_sun_path(std::string(108, 'a')));
    CHECK_FALSE(fits_sun_path(""));
    CHECK_FALSE(fits_sun_path(rendezvous_path(std::string(100, 'd'), 4294967295U)));
}

TEST_CASE("linux rules: the names the unit files carry", "[session_bridge][linux_backend]") {
    CHECK(kLinuxHelperUnit == "yuzu-session-helper.service");
    CHECK(kLinuxHelperPathUnit == "yuzu-session-helper.path");
    CHECK(kLinuxUserUnitDirs[0] == "/usr/lib/systemd/user");
    CHECK(kLinuxUserUnitDirs[1] == "/etc/systemd/user");
}

TEST_CASE("linux rules: Linux provenance tokens are the closed set", "[session_bridge][linux_backend]") {
    // The nine literal spellings, written out here so the production constants are not their own oracle.
    const std::array<std::pair<std::string_view, std::string_view>, 9> tokens{{
        {kLinuxNoUserKey, "linux:no_user_key"},
        {kLinuxPeerPidfdUnavailable, "linux:peer_pidfd_unavailable"},
        {kLinuxHelperNotInstalled, "linux:helper_not_installed"},
        {kLinuxStartInProgress, "linux:start_in_progress"},
        {kLinuxRendezvousUnavailable, "linux:rendezvous_unavailable"},
        {kLinuxConnectTimeout, "linux:helper_connect_timeout"},
        {kLinuxPeerNotHelperUnit, "linux:peer_not_helper_unit"},
        {kLinuxPeerGone, "linux:peer_gone"},
        {kLinuxPeerUnreadable, "linux:peer_unreadable"},
    }};
    std::set<std::string_view> seen;
    for (const auto& [constant, literal] : tokens) {
        CHECK(constant == literal);
        CHECK(seen.insert(literal).second);
    }
    // Every token a peer can end a start with is in the set.
    for (const auto verdict : {PeerVerdict::pidfd_unavailable, PeerVerdict::gone,
                               PeerVerdict::unreadable, PeerVerdict::not_helper_unit}) {
        const auto token = peer_refusal_token(verdict);
        CHECK(std::ranges::any_of(tokens, [&](const auto& t) { return t.second == token; }));
    }
}
