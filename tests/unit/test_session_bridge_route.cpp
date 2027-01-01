// test_session_bridge_route.cpp -- the pure decisions of the user-session bridge: which session
// tables a plugin may declare, where an action runs, which sessions a call reaches and what the
// answer says. No OS call.

#include "session_bridge_route.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <ranges>
#include <string>
#include <vector>

using namespace yuzu::agent;

namespace {

constexpr std::uint32_t kLin = YUZU_SESSION_OS_LINUX;
constexpr std::uint32_t kWin = YUZU_SESSION_OS_WINDOWS;
constexpr std::uint32_t kAll =
    YUZU_SESSION_OS_LINUX | YUZU_SESSION_OS_MACOS | YUZU_SESSION_OS_WINDOWS;

int collect(YuzuPluginContext*, YuzuStreamContext*, const YuzuParam*, size_t) { return 0; }

/// A descriptor built from editable tables; get() points it at their current contents.
struct Tables {
    std::vector<const char*> actions{"ask",  "local",      "ask_result", "ask_cancel",
                                     "ask2", "ask_result2", nullptr};
    std::vector<YuzuSessionAction> session_actions{{"ask", kAll, 30, "survey"}};
    std::vector<YuzuSessionCollector> collectors{
        {"survey", kAll, collect, "ask_result", "ask_cancel"}};
    std::vector<const char*> keys{"pref", nullptr};
    YuzuPluginDescriptor descriptor{};

    const YuzuPluginDescriptor* get() {
        descriptor.abi_version = 5;
        descriptor.actions = actions.data();
        descriptor.session_actions = session_actions.data();
        descriptor.session_action_count = session_actions.size();
        descriptor.session_collectors = collectors.data();
        descriptor.session_collector_count = collectors.size();
        descriptor.session_storage_keys = keys.data();
        return &descriptor;
    }
};

/// The refusal a mutated table gets, or "" when it is accepted.
template <typename Mutate> std::string refusal(Mutate mutate) {
    Tables t;
    mutate(t);
    return validate_session_declarations(t.get()).value_or("");
}

bool says(const std::string& text, std::string_view fragment) {
    return text.find(fragment) != std::string::npos;
}

TargetReport answered(std::uint32_t session, YuzuResultStatus status,
                      YuzuResultCompleteness completeness, int rc = 0) {
    TargetReport r;
    r.target = {session, "CORP\\jsmith", "S-1-5-21-1111111111-2222222222-3333333333-1001"};
    r.outcome = TargetOutcome::result;
    r.rc = rc;
    r.status = status;
    r.completeness = completeness;
    r.provenance = "plugin:ok";
    r.lines = {"response|ok"};
    return r;
}

TargetReport missed(std::uint32_t session, TargetOutcome outcome, std::string provenance) {
    TargetReport r;
    r.target = {session, "CORP\\adoe", "S-1-5-21-1111111111-2222222222-3333333333-1002"};
    r.outcome = outcome;
    r.provenance = std::move(provenance);
    r.error = "agent store unavailable";
    return r;
}

RouteReply compose(std::vector<TargetReport> reports) { return compose_call_output(reports); }

SessionListing listing_of(std::size_t n) {
    SessionListing l;
    l.state = ListingState::usable;
    for (std::size_t i = 0; i < n; ++i)
        l.targets.push_back({static_cast<std::uint32_t>(i + 1),
                             "CORP\\user" + std::to_string(i),
                             "S-1-5-21-1111111111-2222222222-3333333333-" +
                                 std::to_string(2000 + i)});
    return l;
}

} // namespace

TEST_CASE("session route: no table is read below ABI v5", "[session_bridge][route]") {
    YuzuPluginDescriptor d{};
    d.abi_version = 4;
    // What lies past an ABI4 descriptor is not the host's to read: make it unreadable.
    d.session_actions = reinterpret_cast<const YuzuSessionAction*>(std::uintptr_t{1});
    d.session_action_count = SIZE_MAX;
    d.session_collectors = reinterpret_cast<const YuzuSessionCollector*>(std::uintptr_t{1});
    d.session_collector_count = SIZE_MAX;
    d.session_storage_keys = reinterpret_cast<const char* const*>(std::uintptr_t{1});
    const auto decl = session_declarations(&d);
    CHECK(decl.actions.empty());
    CHECK(decl.collectors.empty());
    CHECK(decl.storage_keys.empty());
    CHECK_FALSE(validate_session_declarations(&d).has_value());
    CHECK_FALSE(has_host_session_entry(decl));
    CHECK(session_declarations(nullptr).actions.empty());
}

TEST_CASE("session route: declaration validation", "[session_bridge][route]") {
    CHECK(refusal([](Tables&) {}).empty());
    CHECK(refusal([](Tables& t) { t.collectors[0].cancel_action = nullptr; }).empty());

    CHECK(says(refusal([](Tables& t) { t.session_actions[0].action = "absent"; }),
               "not in actions[]"));
    CHECK(says(refusal([](Tables& t) { t.session_actions[0].action = "bad name"; }),
               "not an identifier"));
    CHECK(says(refusal([](Tables& t) { t.session_actions[0].deferred_collector = "nobody"; }),
               "names no declared collector"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].result_action = "ask"; }),
               "result action"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].result_action = nullptr; }),
               "result action"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].result_action = "absent"; }),
               "result action"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].cancel_action = "ask_result"; }),
               "cancel action"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].cancel_action = "ask"; }),
               "cancel action"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].run = nullptr; }), "no run function"));
    CHECK(says(refusal([](Tables& t) { t.session_actions[0].os_mask = 0x8; }), "os_mask"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].os_mask = kAll | 0x8; }), "os_mask"));
    CHECK(says(refusal([](Tables& t) { t.session_actions[0].deadline_seconds = 3601; }),
               "3600"));
    CHECK(refusal([](Tables& t) { t.session_actions[0].deadline_seconds = 3600; }).empty());
    CHECK(says(refusal([](Tables& t) {
                   const auto first = t.session_actions[0];  // not a reference into the vector
                   t.session_actions.assign(33, first);
               }),
               "32 session actions"));
    CHECK(says(refusal([](Tables& t) {
                   const auto first = t.collectors[0];  // not a reference into the vector
                   t.collectors.assign(9, first);
               }),
               "8 session collectors"));
    CHECK(says(refusal([](Tables& t) {
                   t.keys.assign(17, "pref");
                   t.keys.push_back(nullptr);
               }),
               "16 session storage keys"));
    CHECK(says(refusal([](Tables& t) { t.keys[0] = "bad key"; }), "storage key"));

    Tables null_table;
    null_table.get();
    null_table.descriptor.session_actions = nullptr;
    CHECK(says(validate_session_declarations(&null_table.descriptor).value_or(""), "null"));
}

TEST_CASE("session route: a collector no action names is a standing collector",
          "[session_bridge][route][standing]") {
    Tables t;
    const auto d = session_declarations(t.get());
    CHECK_FALSE(is_standing_collector(d, d.collectors[0])); // "survey" is named by action "ask"

    // A standing collector: one no session action names, with its switch and its read action.
    Tables s;
    s.actions = {"ask", "local", "ask_result", "ask_cancel", "tick_result", "tick_switch", nullptr};
    s.collectors.push_back({"tick", kWin, collect, "tick_result", "tick_switch"});
    const auto sd = session_declarations(s.get());
    CHECK_FALSE(validate_session_declarations(s.get()).has_value());
    CHECK_FALSE(is_standing_collector(sd, sd.collectors[0]));
    CHECK(is_standing_collector(sd, sd.collectors[1]));

    // Without a switch action it is refused with the fixed text.
    CHECK(says(refusal([](Tables& x) {
                   x.actions = {"ask", "local", "ask_result", "ask_cancel", "tick_result", nullptr};
                   x.collectors.push_back({"tick", kWin, collect, "tick_result", nullptr});
               }),
               "a standing collector needs a switch action"));

    // A named collector may still go without a cancel action (the first case of the validation test).
    CHECK(refusal([](Tables& x) { x.collectors[0].cancel_action = nullptr; }).empty());
}

TEST_CASE("session route: a standing collector's actions route to the bridge",
          "[session_bridge][route][standing]") {
    Tables s;
    s.actions = {"ask", "local", "ask_result", "ask_cancel", "tick_result", "tick_switch", nullptr};
    s.collectors.push_back({"tick", kWin, collect, "tick_result", "tick_switch"});
    const auto* desc = s.get();
    const auto d = session_declarations(desc);
    CHECK(decide_route(desc, "tick_result", false, kWin, RouteMode::daemon) ==
          RouteKind::stream_result);
    CHECK(decide_route(desc, "tick_switch", false, kWin, RouteMode::daemon) ==
          RouteKind::stream_cancel);
    // Another OS gives them no role.
    CHECK(decide_route(desc, "tick_switch", false, kLin, RouteMode::daemon) ==
          RouteKind::in_process);
    CHECK(find_collector_for_action(d, "tick_result", kWin) == &d.collectors[1]);
    CHECK(find_collector_for_action(d, "tick_switch", kWin) == &d.collectors[1]);
    CHECK(find_collector_for_action(d, "tick_switch", kLin) == nullptr);
    CHECK(find_collector_for_action(d, "local", kWin) == nullptr);
}

TEST_CASE("session route: ABI 3 and 4 descriptors never read a standing table",
          "[session_bridge][route][standing]") {
    // A standing collector is read only where the session tables are (ABI 5 and above).
    Tables s;
    s.collectors.push_back({"tick", kWin, collect, "tick_result", nullptr});
    for (const std::uint32_t abi : {3u, 4u}) {
        const auto* desc = s.get();
        YuzuPluginDescriptor old = *desc;
        old.abi_version = abi;
        CHECK_FALSE(validate_session_declarations(&old).has_value());
        CHECK(session_declarations(&old).collectors.empty());
    }
}

TEST_CASE("session route: one routing role per action and OS", "[session_bridge][route]") {
    CHECK(says(refusal([](Tables& t) {
                   t.session_actions.push_back({"ask", kWin, 30, nullptr});
               }),
               "same OS"));
    CHECK(says(refusal([](Tables& t) {
                   t.collectors.push_back({"survey", 0, collect, "ask_result2", nullptr});
               }),
               "share a name"));
    CHECK(says(refusal([](Tables& t) {
                   t.collectors.push_back({"other", kWin, collect, "ask_result", nullptr});
               }),
               "share a result or cancel action"));
    CHECK(says(refusal([](Tables& t) {
                   t.collectors.push_back({"other", kWin, collect, "ask_cancel", nullptr});
               }),
               "share a result or cancel action"));
    CHECK(says(refusal([](Tables& t) {
                   t.collectors.push_back(
                       {"other", kWin, collect, "ask_result2", "ask_result"});
               }),
               "share a result or cancel action"));
    CHECK(says(refusal([](Tables& t) { t.collectors[0].os_mask = kWin; }),
               "does not cover"));

    // The same action, result and cancel names on disjoint OS bits are one role each.
    Tables split;
    split.session_actions = {{"ask", kLin, 30, "linux_survey"},
                             {"ask", kWin, 60, "windows_survey"}};
    split.collectors = {{"linux_survey", kLin, collect, "ask_result", "ask_cancel"},
                        {"windows_survey", kWin, collect, "ask_result", "ask_cancel"}};
    REQUIRE_FALSE(validate_session_declarations(split.get()).has_value());
    Tables reversed = split;
    std::ranges::reverse(reversed.session_actions);
    std::ranges::reverse(reversed.collectors);
    for (const auto os : {kLin, kWin})
        for (const char* action : {"ask", "ask_result", "ask_cancel", "local"})
            for (const bool window : {false, true})
                for (const auto mode : {RouteMode::daemon, RouteMode::helper})
                    CHECK(decide_route(split.get(), action, window, os, mode) ==
                          decide_route(reversed.get(), action, window, os, mode));
    CHECK(find_session_action(session_declarations(split.get()), "ask", kWin)->deadline_seconds ==
          60);
}

TEST_CASE("session route: where an action runs", "[session_bridge][route]") {
    Tables t;
    t.actions = {"ask", "local", "ask_result", "ask_cancel", "linux_only", "now", nullptr};
    t.session_actions = {{"ask", kWin, 30, "survey"},
                         {"linux_only", kLin, 30, nullptr},
                         {"now", kWin, 30, nullptr}};
    t.collectors = {{"survey", kWin, collect, "ask_result", "ask_cancel"}};
    const auto* d = t.get();
    const auto daemon = [d](const char* action, bool window) {
        return decide_route(d, action, window, kWin, RouteMode::daemon);
    };
    CHECK(daemon("local", false) == RouteKind::in_process);
    CHECK(daemon("local", true) == RouteKind::in_process);
    CHECK(daemon("linux_only", false) == RouteKind::in_process);
    CHECK(daemon("ask", false) == RouteKind::session_call);
    CHECK(daemon("ask", true) == RouteKind::session_defer);
    CHECK(daemon("now", true) == RouteKind::bad_request);
    CHECK(daemon("ask_result", false) == RouteKind::stream_result);
    CHECK(daemon("ask_cancel", false) == RouteKind::stream_cancel);
    // A collector of another OS gives its actions no role here.
    CHECK(decide_route(d, "ask_result", false, kLin, RouteMode::daemon) == RouteKind::in_process);

    // The helper runs session actions of its OS and nothing else, in the same process.
    CHECK(decide_route(d, "ask", false, kWin, RouteMode::helper) == RouteKind::in_process);
    CHECK(decide_route(d, "ask", true, kWin, RouteMode::helper) == RouteKind::in_process);
    CHECK(decide_route(d, "local", false, kWin, RouteMode::helper) == RouteKind::refuse_unflagged);
    CHECK(decide_route(d, "ask_result", false, kWin, RouteMode::helper) ==
          RouteKind::refuse_unflagged);

    CHECK(refusal_for(RouteKind::bad_request)->rc == 1);
    CHECK(refusal_for(RouteKind::refuse_unflagged)->lines ==
          std::vector<std::string>{"status|error|not a session action"});
    CHECK_FALSE(refusal_for(RouteKind::session_call).has_value());
}

TEST_CASE("session route: target selection", "[session_bridge][route]") {
    const auto three = listing_of(3);
    CHECK(select_targets(three, "")->size() == 3);
    const auto named = select_targets(three, "corp\\USER1");
    REQUIRE(named);
    REQUIRE(named->size() == 1);
    CHECK(named->front().session_id == 2);
    CHECK(select_targets(three, "CORP\\nobody")->empty());
    CHECK(select_targets(three, "CORP\\user")->empty()); // a prefix is not the account

    CHECK(select_targets(listing_of(32), "")->size() == 32);
    const auto crowd = select_targets(listing_of(33), "");
    REQUIRE_FALSE(crowd);
    CHECK(crowd.error() == "too many sessions (limit 32)");
    // Naming one user reaches that user however crowded the host is.
    CHECK(select_targets(listing_of(33), "CORP\\user32")->size() == 1);
    auto unreadable = listing_of(2);
    unreadable.state = ListingState::too_many;
    CHECK_FALSE(select_targets(unreadable, ""));
    CHECK_FALSE(select_targets(unreadable, "CORP\\user0"));

    // An account whose SID is unknown is a target like any other: it counts to the limit.
    auto with_unresolved = listing_of(32);
    with_unresolved.targets.push_back({40, "CORP\\late", ""});
    CHECK_FALSE(select_targets(with_unresolved, ""));
}

TEST_CASE("select_targets: session_user matches the macOS short name by ASCII fold and reaches no other key",
          "[session_bridge][route]") {
    // macOS: the account name is the short name and the key is uid:<n>. session_user selects by the
    // name (ASCII case folded) and nothing else: not a prefix, not another account's key.
    SessionListing mac;
    mac.state = ListingState::usable;
    mac.targets = {{100015, "kim", "uid:501"}, {100031, "sam", "uid:502"}};
    for (const char* spelling : {"KIM", "kIm", "kim"}) { // case fold: the rule the code states
        const auto named = select_targets(mac, spelling);
        REQUIRE(named);
        REQUIRE(named->size() == 1);
        CHECK(named->front().session_id == 100015);
        CHECK(named->front().user_key == "uid:501");
    }
    CHECK(select_targets(mac, "ki")->empty());       // a real prefix of `kim` is not the account
    CHECK(select_targets(mac, "kimm")->empty());     // nor is a longer name that starts with it
    CHECK(select_targets(mac, "im")->empty());       // nor a suffix
    CHECK(select_targets(mac, "uid:501")->empty());  // the key is not a name
    CHECK(select_targets(mac, "501")->empty());
    CHECK(select_targets(mac, "")->size() == 2);
}

namespace {
template <class T>
concept ReadableSessions = std::ranges::range<T> || requires(T t) { t.items_; };
} // namespace
// The background sessions have one reader, select_targets.
static_assert(!ReadableSessions<BackgroundTargets>);

TEST_CASE("select_targets: a background session is reached only by a call that names its account",
          "[session_bridge][route]") {
    SessionListing mac;
    mac.state = ListingState::usable;
    mac.targets = {{100015, "kim", "uid:501"}};
    mac.background.add({100031, "sam", "uid:502"});
    mac.background.add({100040, "lee", "uid:503"});

    SECTION("an empty session_user reads the console targets only") {
        const auto all = select_targets(mac, "", true);
        REQUIRE(all);
        REQUIRE(all->size() == 1);
        CHECK(all->front().user_key == "uid:501");
    }
    SECTION("naming a background account reaches that one target, ASCII case folded") {
        const auto named = select_targets(mac, "SAM", true);
        REQUIRE(named);
        REQUIRE(named->size() == 1);
        CHECK(named->front().session_id == 100031);
        CHECK(named->front().user_key == "uid:502");
    }
    SECTION("a call that does not allow background targets reaches console targets only") {
        CHECK(select_targets(mac, "sam")->empty());
        CHECK(select_targets(mac, "SAM", false)->empty());
        const auto console = select_targets(mac, "kim", false);
        REQUIRE(console);
        REQUIRE(console->size() == 1);
        CHECK(console->front().user_key == "uid:501");
    }
    SECTION("naming a console account adds no other account's background target") {
        const auto named = select_targets(mac, "kim", true);
        REQUIRE(named);
        REQUIRE(named->size() == 1);
        CHECK(named->front().user_key == "uid:501");
    }
    SECTION("an account in neither list, a prefix and a key reach nothing") {
        CHECK(select_targets(mac, "nobody", true)->empty());
        CHECK(select_targets(mac, "sa", true)->empty());
        CHECK(select_targets(mac, "uid:502", true)->empty());
    }
    SECTION("a listing that is not usable never yields a background target") {
        for (const auto state : {ListingState::unavailable, ListingState::too_many}) {
            auto bad = mac;
            bad.state = state;
            const auto named = select_targets(bad, "sam", true);
            CHECK((!named || named->empty()));
        }
    }
    SECTION("the limit applies to the selected set") {
        auto crowd = mac;
        crowd.background = {};
        for (std::uint32_t i = 0; i <= 32; ++i)
            crowd.background.add({200000 + i, "same", "uid:" + std::to_string(600 + i)});
        const auto named = select_targets(crowd, "same", true);
        REQUIRE_FALSE(named);
        CHECK(named.error() == "too many sessions (limit 32)");
        CHECK(select_targets(crowd, "", true)->size() == 1); // the 33 background rows are never selected
    }
}

TEST_CASE("session route: each target is named in the output", "[session_bridge][route]") {
    const auto reply = compose({answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
                                missed(2, TargetOutcome::not_reachable, "bridge:wrong_session")});
    CHECK(reply.lines == std::vector<std::string>{"user|CORP\\jsmith", "session|1", "response|ok",
                                                  "user|CORP\\adoe", "session|2",
                                                  "status|not_reachable"});
    const auto others = compose({missed(1, TargetOutcome::busy, "bridge:busy"),
                                 missed(2, TargetOutcome::timeout, "bridge:call_timeout"),
                                 missed(3, TargetOutcome::failed, "bridge:store_unavailable")});
    CHECK(others.lines[2] == "status|busy");
    CHECK(others.lines[5] == "status|timeout");
    CHECK(others.lines[8] == "status|error|agent store unavailable");
    // An account name cannot add a row.
    auto sly = answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
    sly.target.account = "CORP\\a\nstate|done";
    CHECK(compose({sly}).lines.front() == "user|CORP\\astate|done");
    CHECK(compose({}).rc == 1);
}

TEST_CASE("session route: the aggregate keeps every adverse flag", "[session_bridge][route]") {
    SECTION("one answering target passes through") {
        const auto reply = compose({answered(1, YUZU_RESULT_STATUS_UNDECLARED,
                                             YUZU_RESULT_COMPLETENESS_UNKNOWN, 7)});
        CHECK(reply.rc == 7);
        CHECK(reply.status == YUZU_RESULT_STATUS_UNDECLARED);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
        CHECK(reply.provenance == "plugin:ok");
    }
    SECTION("lost output is never OK") {
        auto truncated = answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
        truncated.truncated = true;
        auto filtered = answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
        filtered.dropped_lines = 1;
        filtered.provenance.clear();
        for (const auto& r : {truncated, filtered}) {
            const auto reply = compose({r});
            CHECK(reply.rc == 0);
            CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
            CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        }
        CHECK(compose({filtered}).provenance == "bridge:output_dropped");
        auto denied =
            answered(1, YUZU_RESULT_STATUS_PERMISSION_DENIED, YUZU_RESULT_COMPLETENESS_FULL);
        denied.truncated = true;
        CHECK(compose({denied}).status == YUZU_RESULT_STATUS_PERMISSION_DENIED);
        CHECK(compose({denied}).completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }
    SECTION("OK with a timeout") {
        const auto reply =
            compose({answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
                     missed(2, TargetOutcome::timeout, "bridge:call_timeout")});
        CHECK(reply.rc == 1);
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(reply.provenance == "bridge:mixed");
    }
    SECTION("nobody reachable") {
        const auto reply =
            compose({missed(1, TargetOutcome::not_reachable, "bridge:wrong_session"),
                     missed(2, TargetOutcome::not_reachable, "bridge:hello_failed")});
        CHECK(reply.rc == 1);
        CHECK(reply.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(reply.provenance.empty());
    }
    SECTION("clean targets") {
        const auto same =
            compose({answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
                     answered(2, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL)});
        CHECK(same.rc == 0);
        CHECK(same.status == YUZU_RESULT_STATUS_OK);
        CHECK(same.completeness == YUZU_RESULT_COMPLETENESS_FULL);
        const auto mixed =
            compose({answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
                     answered(2, YUZU_RESULT_STATUS_UNDECLARED, YUZU_RESULT_COMPLETENESS_FULL)});
        CHECK(mixed.status == YUZU_RESULT_STATUS_UNDECLARED);
        CHECK(mixed.completeness == YUZU_RESULT_COMPLETENESS_FULL);
        const auto unknown =
            compose({answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
                     answered(2, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_UNKNOWN)});
        CHECK(unknown.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
        const auto failed_rc =
            compose({answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL),
                     answered(2, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, 3)});
        CHECK(failed_rc.rc == 1);
    }
}

TEST_CASE("session route: no pair of targets hides a bad one", "[session_bridge][route]") {
    struct Case {
        TargetReport report;
        bool clean;
    };
    std::vector<Case> cases;
    for (int s = 0; s <= 4; ++s)
        for (int c = 0; c <= 2; ++c)
            for (const bool truncated : {false, true})
                for (const std::size_t dropped : {0u, 2u}) {
                    auto r = answered(1, static_cast<YuzuResultStatus>(s),
                                      static_cast<YuzuResultCompleteness>(c));
                    r.truncated = truncated;
                    r.dropped_lines = dropped;
                    const bool good_status = s == YUZU_RESULT_STATUS_OK ||
                                             s == YUZU_RESULT_STATUS_UNDECLARED;
                    cases.push_back({r, good_status && c != YUZU_RESULT_COMPLETENESS_PARTIAL &&
                                            !truncated && dropped == 0});
                }
    for (const auto outcome : {TargetOutcome::not_reachable, TargetOutcome::busy,
                               TargetOutcome::timeout, TargetOutcome::failed})
        cases.push_back({missed(2, outcome, "bridge:x"), false});

    std::size_t wrong = 0;
    for (const auto& a : cases)
        for (const auto& b : cases) {
            const auto reply = compose({a.report, b.report});
            const bool reads_clean =
                (reply.status == YUZU_RESULT_STATUS_OK ||
                 reply.status == YUZU_RESULT_STATUS_UNDECLARED) &&
                reply.completeness != YUZU_RESULT_COMPLETENESS_PARTIAL;
            if (reads_clean && !(a.clean && b.clean))
                ++wrong;
        }
    CHECK(wrong == 0);
}

TEST_CASE("session route: a user with no SID is reported, never left out",
          "[session_bridge][route]") {
    auto unresolved = missed(2, TargetOutcome::not_reachable, "bridge:sid_unresolved");
    unresolved.target = {2, "CORP\\late", ""};
    const auto alone = compose({unresolved});
    CHECK(alone.lines == std::vector<std::string>{"user|CORP\\late", "session|2",
                                                  "status|not_reachable"});
    CHECK(alone.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(alone.provenance == "bridge:sid_unresolved");
    const auto reply = compose(
        {answered(1, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL), unresolved});
    CHECK(reply.rc == 1);
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(reply.provenance == "bridge:mixed");
}
