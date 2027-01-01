/**
 * test_session_bridge_mac_rules.cpp -- the pure rules of the macOS session backend
 * (session_bridge_mac_rules.hpp). No XPC, CoreFoundation or launchctl call is used, so every case runs
 * on every OS; the shells that make the calls are session_bridge_mac.mm and mac_session_trigger.cpp.
 */

#include <catch2/catch_test_macros.hpp>

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <yuzu/agent/scoped_cfref.hpp>
#endif

#include "mac_session_trigger.hpp"
#include "session_bridge.hpp"
#include "session_bridge_mac_rules.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::agent;
namespace wire = yuzu::shared::session_wire;

namespace {

GuiSession session(std::uint32_t uid, std::uint32_t asid, std::string user, bool on_console = true,
                   bool login_done = true) {
    return {uid, asid, std::move(user), on_console, login_done};
}

GuiSessionsRead read_of(std::vector<GuiSession> sessions) {
    GuiSessionsRead r;
    r.status = BoundedStatus::Completed;
    r.well_formed = true;
    r.sessions = std::move(sessions);
    return r;
}

/// The background sessions of `account`: what a call naming it reaches beyond the console targets.
std::vector<SessionTarget> background_of(const SessionListing& listing, std::string_view account) {
    const auto all = select_targets(listing, account, true);
    const auto console = select_targets(listing, account);
    REQUIRE(all.has_value());
    REQUIRE(console.has_value());
    return {all->begin() + static_cast<std::ptrdiff_t>(console->size()), all->end()};
}

std::vector<std::byte> bytes_of(const std::string& s) {
    std::vector<std::byte> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
}

std::string frame_of(std::uint32_t id = 7) {
    auto encoded = wire::encode_frame({id, wire::HelperBye{}});
    REQUIRE(encoded.has_value());
    return *encoded;
}

} // namespace

// The figures an accepted clause names. A change to one is a change to the clause, so it stops the build
// here until the ADR text moves with it. ADR-3003, macOS Update: the helper leaves after 60 s idle.
// ADR-3008 D6, the user-session bridge table: read_gui_sessions 5000 ms, the launchctl start 5000 ms,
// and the helper's connect wait, 10 s. The inbox bound is the channel's own: a reader that does not drain
// two frames in 10 s is wedged.
static_assert(kHelperIdle == std::chrono::seconds{60});
static_assert(kGuiSessionsDeadline == std::chrono::milliseconds{5000});
static_assert(kSessionKickDeadline == std::chrono::milliseconds{5000});
static_assert(kMacConnectBound == std::chrono::seconds{10});
static_assert(kMacInboxPushBound == std::chrono::seconds{10});

TEST_CASE("mac rules: the user key round trips and is strict", "[session_bridge][mac_rules]") {
    CHECK(user_key_of_uid(501) == "uid:501");
    CHECK(user_key_of_uid(0) == "uid:0");
    for (const std::uint32_t uid : {1u, 501u, 4294967295u})
        CHECK(uid_of_user_key(user_key_of_uid(uid)) == uid);
    // Root is spelled, never parsed: a key naming uid 0 reaches no session.
    CHECK_FALSE(uid_of_user_key("uid:0").has_value());
    // Delete the strict parse and a hostile key selects a uid.
    for (const char* bad :
         {"", "uid:", "uid:-1", "uid:+5", "uid:05", "uid:00", "uid:4294967296", "uid:99999999999",
          "uid:12x", "uid:12 ", " uid:12", "uid:1 2", "UID:501", "S-1-5-21-1", "gid:501", "uid"})
        CHECK_FALSE(uid_of_user_key(bad).has_value());
}

TEST_CASE("mac rules: one on-console login-done user is the one target", "[session_bridge][mac_rules]") {
    const auto r = resolve_mac_sessions(read_of({session(501, 100015, "kim")}));
    REQUIRE(r.state == ListingState::usable);
    REQUIRE(r.targets.size() == 1);
    CHECK(r.targets[0].session_id == 100015);
    CHECK(r.targets[0].account == "kim");
    CHECK(r.targets[0].user_key == "uid:501");
}

TEST_CASE("mac rules: a session that is not a target is not one", "[session_bridge][mac_rules]") {
    const auto r = resolve_mac_sessions(read_of({
        session(501, 100015, "kim", /*on_console=*/false),
        session(502, 100016, "sam", true, /*login_done=*/false),
        session(0, 100017, "root"),
        session(503, 100018, "kit"),
    }));
    REQUIRE(r.state == ListingState::usable);
    REQUIRE(r.targets.size() == 1);
    CHECK(r.targets[0].account == "kit");
    CHECK(r.targets[0].user_key == "uid:503");
    // kim is signed in off the console: a background target, never a target.
    REQUIRE(background_of(r, "kim").size() == 1);
    CHECK(background_of(r, "kim")[0].account == "kim");
}

TEST_CASE("mac rules: a signed-in user off the console is a background target",
          "[session_bridge][mac_rules]") {
    SECTION("the account key is uid:<decimal> and the session id is the audit session id") {
        const auto r = resolve_mac_sessions(read_of({session(501, 100015, "kim", false)}));
        REQUIRE(r.state == ListingState::usable);
        CHECK(r.targets.empty());
        const auto off = background_of(r, "kim");
        REQUIRE(off.size() == 1);
        CHECK(off[0].session_id == 100015);
        CHECK(off[0].account == "kim");
        CHECK(off[0].user_key == "uid:501");
    }
    SECTION("login not done, or root, is in neither list") {
        const auto r = resolve_mac_sessions(read_of({
            session(502, 100016, "sam", /*on_console=*/false, /*login_done=*/false),
            session(0, 100017, "root", false),
        }));
        REQUIRE(r.state == ListingState::usable);
        CHECK(r.targets.empty());
        CHECK(background_of(r, "sam").empty());
        CHECK(background_of(r, "root").empty());
    }
    SECTION("a uid with a console row and a background row is one console target") {
        const auto r = resolve_mac_sessions(
            read_of({session(501, 100015, "kim", true), session(501, 100099, "kim", false)}));
        REQUIRE(r.state == ListingState::usable);
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].session_id == 100015);
        CHECK(background_of(r, "kim").empty());
    }
    SECTION("a uid is one background target however many rows it has") {
        const auto r = resolve_mac_sessions(
            read_of({session(501, 100015, "kim", false), session(501, 100099, "kim", false)}));
        const auto off = background_of(r, "kim");
        REQUIRE(off.size() == 1);
        CHECK(off[0].session_id == 100015);
    }
    SECTION("a malformed account name in a background row makes the whole list unavailable") {
        for (const auto& name : {std::string{}, std::string(257, 'a'), std::string{"a\nb"}}) {
            const auto r = resolve_mac_sessions(
                read_of({session(501, 100015, "kim", true), session(502, 100016, name, false)}));
            CHECK(r.state == ListingState::unavailable);
            CHECK(r.targets.empty());
            CHECK(background_of(r, "kim").empty());
        }
    }
    SECTION("the limit counts on-console rows only") {
        std::vector<GuiSession> rows{session(500, 100000, "u0", true)};
        for (std::uint32_t i = 0; i <= kMaxCallSessions; ++i)
            rows.push_back(session(600 + i, 200000 + i, "b" + std::to_string(i), false));
        const auto r = resolve_mac_sessions(read_of(rows));
        REQUIRE(r.state == ListingState::usable);
        CHECK(r.targets.size() == 1);
        for (std::uint32_t i = 0; i <= kMaxCallSessions; ++i)
            CHECK(background_of(r, "b" + std::to_string(i)).size() == 1);
    }
    SECTION("too many on-console rows leaves no background target") {
        std::vector<GuiSession> rows{session(900, 300000, "bg", false)};
        for (std::uint32_t i = 0; i <= kMaxCallSessions; ++i)
            rows.push_back(session(500 + i, 100000 + i, "u" + std::to_string(i), true));
        const auto r = resolve_mac_sessions(read_of(rows));
        CHECK(r.state == ListingState::too_many);
        CHECK_FALSE(select_targets(r, "bg", true).has_value());
    }
}

TEST_CASE("mac rules: an unknown list is unavailable, never an empty usable one",
          "[session_bridge][mac_rules]") {
    SECTION("a read that did not complete") {
        for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                                  BoundedStatus::Rejected}) {
            auto read = read_of({session(501, 100015, "kim")});
            read.status = status;
            const auto r = resolve_mac_sessions(read);
            CHECK(r.state == ListingState::unavailable);
            CHECK(r.targets.empty());
        }
    }
    SECTION("a row with a key missing") {
        auto read = read_of({session(501, 100015, "kim")});
        read.well_formed = false;
        const auto r = resolve_mac_sessions(read);
        CHECK(r.state == ListingState::unavailable);
        CHECK(r.targets.empty());
    }
    SECTION("an account name that is empty, too long or not printable") {
        for (const auto& name : {std::string{}, std::string(257, 'a'), std::string{"a\nb"},
                                 std::string{"a\x01"}}) {
            const auto r = resolve_mac_sessions(read_of({session(501, 100015, name)}));
            CHECK(r.state == ListingState::unavailable);
            CHECK(r.targets.empty());
        }
    }
}

TEST_CASE("mac rules: too many on-console rows is too_many; no target has an empty key",
          "[session_bridge][mac_rules]") {
    std::vector<GuiSession> many;
    for (std::uint32_t i = 0; i <= kMaxCallSessions; ++i)
        many.push_back(session(500 + i, 100000 + i, "u" + std::to_string(i)));
    CHECK(resolve_mac_sessions(read_of(many)).state == ListingState::too_many);

    many.pop_back(); // exactly the limit is usable
    const auto r = resolve_mac_sessions(read_of(many));
    REQUIRE(r.state == ListingState::usable);
    REQUIRE(r.targets.size() == kMaxCallSessions);
    CHECK(std::ranges::none_of(r.targets, [](const SessionTarget& t) { return t.user_key.empty(); }));
}

TEST_CASE("mac rules: the peer requirement follows the build option", "[session_bridge][mac_rules]") {
    CHECK_FALSE(peer_requirement("").has_value());
    CHECK(peer_requirement("adhoc") == std::string{"identifier \"com.yuzu.session-helper\""});

    const auto team = peer_requirement("ABCDE12345");
    REQUIRE(team.has_value());
    CHECK(*team ==
          "anchor apple generic and identifier \"com.yuzu.session-helper\" and certificate "
          "1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and "
          "certificate leaf[subject.OU] = \"ABCDE12345\"");

    // Lower case (also `adhoc` spelled otherwise), a short or long Team ID, and any character that
    // could leave the quoted text all refuse every helper.
    for (const char* bad : {"abcde12345", "Adhoc", "ADHOC", "ABCDE1234", "ABCDE123456", "ABCDE1234\"",
                            "ABCDE\"2345", "ABCDE 2345", "ABCDE-2345", "ABCDE1234\n"})
        CHECK_FALSE(peer_requirement(bad).has_value());
}

TEST_CASE("mac rules: classify_message", "[session_bridge][mac_rules]") {
    const auto frame = bytes_of(frame_of());
    const std::span<const std::byte> whole{frame};

    SECTION("the first message is the knock, an empty dictionary") {
        CHECK(classify_message(true, 0, std::nullopt) == MessageClass::knock);
        CHECK(classify_message(true, 1, whole) == MessageClass::reject); // a frame cannot come first
    }
    SECTION("a later empty message") {
        CHECK(classify_message(false, 0, std::nullopt) == MessageClass::reject);
    }
    SECTION("one key holding one whole frame") {
        CHECK(classify_message(false, 1, whole) == MessageClass::frame);
    }
    SECTION("two keys, a wrong key or a value that is not data") {
        CHECK(classify_message(false, 2, whole) == MessageClass::reject);
        CHECK(classify_message(false, 1, std::nullopt) == MessageClass::reject);
    }
    SECTION("a short frame, a frame with trailing bytes and an over-long frame") {
        for (std::size_t cut = 0; cut < frame.size(); ++cut)
            CHECK(classify_message(false, 1, whole.first(cut)) == MessageClass::reject);
        auto longer = frame;
        longer.push_back(std::byte{0});
        CHECK(classify_message(false, 1, std::span<const std::byte>{longer}) == MessageClass::reject);

        std::string over(wire::kLengthBytes + wire::kMaxFrameBody + 1, '\0');
        const std::uint32_t announced = wire::kMaxFrameBody + 1;
        std::memcpy(over.data(), &announced, sizeof(announced)); // little-endian hosts only
        const auto big = bytes_of(over);
        CHECK(classify_message(false, 1, std::span<const std::byte>{big}) == MessageClass::reject);
    }
}

TEST_CASE("mac rules: classify_reply", "[session_bridge][mac_rules]") {
    CHECK(classify_reply(false, true, 0) == ReplyClass::ack);
    CHECK(classify_reply(true, false, 0) == ReplyClass::closed);
    CHECK(classify_reply(true, true, 0) == ReplyClass::closed);
    CHECK(classify_reply(false, true, 1) == ReplyClass::reject);  // a dictionary with a key
    CHECK(classify_reply(false, false, 0) == ReplyClass::reject); // any other type
}

TEST_CASE("mac rules: is_whole_frame agrees with the wire codec", "[session_bridge][mac_rules]") {
    const std::vector<wire::Frame> frames = {
        {1, wire::HelperBye{}},
        {2, wire::Bye{}},
        {3, wire::Cancel{}},
        {4, wire::Hello{{{"/opt/yuzu/a.dylib", std::string(64, 'a')}}}},
        {5, wire::Call{"interaction", "notify", 30, {{"title", "a|b\n"}}, {}}},
    };
    for (const auto& f : frames) {
        const auto encoded = wire::encode_frame(f);
        REQUIRE(encoded.has_value());
        const auto bytes = bytes_of(*encoded);
        const std::span<const std::byte> all{bytes};
        CHECK(is_whole_frame(all));
        CHECK(wire::body_length(all).has_value());
        for (std::size_t cut = 0; cut < bytes.size(); ++cut)
            CHECK_FALSE(is_whole_frame(all.first(cut)));
        auto longer = bytes;
        longer.push_back(std::byte{0});
        CHECK_FALSE(is_whole_frame(std::span<const std::byte>{longer}));
    }
}

TEST_CASE("mac rules: the launchctl command lines", "[session_bridge][mac_rules]") {
    const auto kick = kick_argv(501);
    // Drop -k and a start asked for inside the goodbye window of an idle helper starts nothing.
    CHECK(kick == std::vector<std::string>{"/bin/launchctl", "kickstart", "-k",
                                           "gui/501/com.yuzu.session-helper"});
    CHECK(bootstrap_argv(501) ==
          std::vector<std::string>{"/bin/launchctl", "bootstrap", "gui/501",
                                   "/Library/LaunchAgents/com.yuzu.session-helper.plist"});
    CHECK(kick_argv(4294967295u).back() == "gui/4294967295/com.yuzu.session-helper");
    for (const auto& argv : {kick_argv(0), kick_argv(501), bootstrap_argv(501)})
        CHECK(argv.front().starts_with('/')); // absolute: never a PATH search
}

TEST_CASE("mac rules: classify_kick and trigger_plan", "[session_bridge][mac_rules]") {
    using TR = TerminationReason;
    SECTION("exit codes") {
        CHECK(classify_kick(TR::exited, 0) == KickOutcome::started);
        CHECK(classify_kick(TR::exited, 113) == KickOutcome::not_loaded);
        CHECK(classify_kick(TR::exited, 112) == KickOutcome::no_gui_domain);
        CHECK(classify_kick(TR::exited, 125) == KickOutcome::failed);
        CHECK(classify_kick(TR::exited, 1) == KickOutcome::failed);
        CHECK(classify_kick(TR::deadline, -1) == KickOutcome::deadline);
        for (const auto t : {TR::signaled, TR::cancelled, TR::line_limit, TR::spawn_error})
            CHECK(classify_kick(t, 0) == KickOutcome::failed);
    }

    // A runner that answers from a script and records the command lines it was given.
    struct Script {
        std::vector<KickRun> answers;
        std::vector<std::vector<std::string>> seen;
        KickRunner runner() {
            return [this](const std::vector<std::string>& argv) {
                seen.push_back(argv);
                REQUIRE(seen.size() <= answers.size());
                return answers[seen.size() - 1];
            };
        }
    };
    const KickRun ok{TR::exited, 0};
    const KickRun not_loaded{TR::exited, 113};
    const KickRun no_domain{TR::exited, 112};
    const KickRun late{TR::deadline, -1};
    const KickRun other{TR::exited, 5};

    SECTION("started at once") {
        Script s{{ok}, {}};
        CHECK(trigger_plan(501, s.runner(), s.runner()).empty());
        REQUIRE(s.seen.size() == 1);
        CHECK(s.seen[0] == kick_argv(501));
    }
    SECTION("not_loaded leads to bootstrap then kickstart, and nothing is remembered") {
        Script s{{not_loaded, ok, ok, ok}, {}};
        CHECK(trigger_plan(501, s.runner(), s.runner()).empty());
        REQUIRE(s.seen.size() == 3);
        CHECK(s.seen[0] == kick_argv(501));
        CHECK(s.seen[1] == bootstrap_argv(501));
        CHECK(s.seen[2] == kick_argv(501));
        // The next start begins again at the kickstart.
        CHECK(trigger_plan(501, s.runner(), s.runner()).empty());
        REQUIRE(s.seen.size() == 4);
        CHECK(s.seen[3] == kick_argv(501));
    }
    SECTION("no gui domain, at either step") {
        Script a{{no_domain}, {}};
        CHECK(trigger_plan(501, a.runner(), a.runner()) == kMacNoGuiSession);
        Script b{{not_loaded, no_domain}, {}};
        CHECK(trigger_plan(501, b.runner(), b.runner()) == kMacNoGuiSession);
        CHECK(b.seen.size() == 2);
    }
    SECTION("the runner's deadline, at any step") {
        Script a{{late}, {}};
        CHECK(trigger_plan(501, a.runner(), a.runner()) == kMacTriggerDeadline);
        Script b{{not_loaded, late}, {}};
        CHECK(trigger_plan(501, b.runner(), b.runner()) == kMacTriggerDeadline);
        Script c{{not_loaded, ok, late}, {}};
        CHECK(trigger_plan(501, c.runner(), c.runner()) == kMacTriggerDeadline);
    }
    SECTION("an unknown exit") {
        Script a{{other}, {}};
        CHECK(trigger_plan(501, a.runner(), a.runner()) == kMacTriggerFailed);
        Script b{{not_loaded, ok, other}, {}};
        CHECK(trigger_plan(501, b.runner(), b.runner()) == kMacTriggerFailed);
        Script c{{not_loaded, ok, not_loaded}, {}};
        CHECK(trigger_plan(501, c.runner(), c.runner()) == kMacTriggerFailed);
    }
    SECTION("a failed bootstrap still gets the kickstart: the job may be loaded already") {
        Script started{{not_loaded, other, ok}, {}};
        CHECK(trigger_plan(501, started.runner(), started.runner()).empty());
        CHECK(started.seen.size() == 3);
        Script still_not{{not_loaded, other, not_loaded}, {}};
        CHECK(trigger_plan(501, still_not.runner(), still_not.runner()) == kMacBootstrapFailed);
    }
}

TEST_CASE("mac rules: macOS provenance tokens are the closed set", "[session_bridge][mac_rules]") {
    // The ten literal spellings, written out here so the production constants are not their own oracle.
    const std::array<std::pair<std::string_view, std::string_view>, 10> tokens{{
        {kMacPeerIdentityUnset, "macos:peer_identity_unset"},
        {kMacServiceUnavailable, "macos:mach_service_unavailable"},
        {kMacNoGuiSession, "macos:no_gui_session"},
        {kMacHelperNotInstalled, "macos:helper_not_installed"},
        {kMacBootstrapFailed, "macos:bootstrap_failed"},
        {kMacTriggerDeadline, "macos:trigger:deadline_exceeded"},
        {kMacTriggerFailed, "macos:trigger_failed"},
        {kMacConnectTimeout, "macos:helper_connect_timeout"},
        {kMacNoUserKey, "macos:no_user_key"},
        {kMacStartInProgress, "macos:start_in_progress"},
    }};
    const auto in_set = [&](std::string_view token) {
        return std::ranges::any_of(tokens, [&](const auto& t) { return t.second == token; });
    };
    for (const auto& [constant, literal] : tokens)
        CHECK(constant == literal);
    CHECK_FALSE(in_set(""));
    CHECK_FALSE(in_set("macos:"));
    CHECK_FALSE(in_set("macos:trigger:other"));
    CHECK_FALSE(in_set("windows:no_user_sid"));

    // Every token the start sequence can produce is in the set.
    using TR = TerminationReason;
    const std::vector<KickRun> all = {{TR::exited, 0},  {TR::exited, 113}, {TR::exited, 112},
                                      {TR::exited, 5},  {TR::deadline, -1}, {TR::spawn_error, -1}};
    for (const auto& a : all)
        for (const auto& b : all)
            for (const auto& c : all) {
                std::size_t n = 0;
                const std::array<KickRun, 3> script{a, b, c};
                const KickRunner runner = [&](const std::vector<std::string>&) { return script[n++ % 3]; };
                const auto token = trigger_plan(501, runner, runner);
                CHECK((token.empty() || in_set(token)));
            }
}

// ── Both requirement strings compile under Security ──────────────────────────
//
// The pure rules above only build the text. The daemon hands it to SecRequirementCreateWithString at
// run time, and a malformed head would answer "no helper is trusted" on a real host only. This case
// compiles the text a build option selects, so a typo in either form fails here.

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)
namespace {
OSStatus compile_requirement(const std::string& text) {
    const yuzu::agent::ScopedCFRef<CFStringRef> cf{
        CFStringCreateWithCString(kCFAllocatorDefault, text.c_str(), kCFStringEncodingUTF8)};
    if (!cf)
        return errSecParam;
    SecRequirementRef raw = nullptr;
    const OSStatus st = SecRequirementCreateWithString(cf.get(), kSecCSDefaultFlags, &raw);
    const yuzu::agent::ScopedCFRef<SecRequirementRef> req{raw};
    return st;
}
} // namespace
#endif

TEST_CASE("both peer requirement strings compile under Security", "[session_bridge][mac_rules]") {
#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)
    const auto dev = peer_requirement("adhoc");
    REQUIRE(dev.has_value());
    CHECK(compile_requirement(*dev) == errSecSuccess);

    const auto release = peer_requirement("ABCDE12345");
    REQUIRE(release.has_value());
    CHECK(compile_requirement(*release) == errSecSuccess);

    // The compiler is not vacuous: a malformed head is refused.
    CHECK(compile_requirement("anchor apple generic and and identifier") != errSecSuccess);
#else
    SKIP("the Security framework is not available in this build");
#endif
}
