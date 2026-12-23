// test_session_stream_state.cpp -- the pure state of the user-session bridge's surveys: the record and
// its JSON, who is asked, what a run may send, what is kept, the open set and admission, the
// reducer that decides what to start and stop, the clock-guarded purge, and what the result action
// says. No clock, no store, no thread: every time is an argument.

#include "session_stream_state.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <initializer_list>
#include <limits>
#include <map>
#include <string>
#include <tuple>
#include <vector>

using namespace yuzu::agent;
namespace stream = yuzu::agent::stream;
namespace wire = yuzu::shared::session_wire;

namespace {

constexpr const char* kSidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr const char* kSidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
constexpr const char* kSidC = "S-1-5-21-1111111111-2222222222-3333333333-1003";
constexpr std::int64_t kNow = 1'800'000'000;
constexpr std::int64_t kDay = 86400;

stream::Member pending(std::string account, std::string sid = {}) {
    stream::Member m;
    m.account = std::move(account);
    m.user_key = std::move(sid);
    return m;
}

stream::Record survey(std::vector<stream::Member> members, std::int64_t now = kNow,
                      std::int64_t minutes = 10) {
    return stream::make_record(std::string(32, 'a'), "cmd-1", "survey_plugin", "ask", "ask_collector",
                               {{"title", "Hello"}}, std::move(members), now, minutes);
}

std::vector<stream::MemberRuntime> idle(const stream::Record& r) {
    return std::vector<stream::MemberRuntime>(r.members.size());
}

std::vector<stream::ActiveSession> sessions_of(
    std::initializer_list<std::tuple<std::uint32_t, const char*, const char*>> list) {
    std::vector<stream::ActiveSession> out;
    for (const auto& [id, account, sid] : list)
        out.push_back({id, account, sid});
    return out;
}

/// A run that sent `rows` and ended.
stream::StagedRun run_with(std::uint32_t generation, std::initializer_list<const char*> rows,
                           std::int64_t started_at = kNow) {
    stream::StagedRun run;
    run.generation = generation;
    run.started_at = started_at;
    for (const char* row : rows)
        (void)stream::accept_row(run, row);
    return run;
}

bool has_line(const RouteReply& reply, const std::string& line) {
    return std::ranges::find(reply.lines, line) != reply.lines.end();
}

stream::IndexEntry entry(const std::string& id, std::int64_t created, std::int64_t expires,
                         std::size_t pending_members = 1, std::size_t bytes = 1000) {
    stream::IndexEntry e;
    e.id = id;
    e.created_at = created;
    e.expires_at = expires;
    e.pending_members = pending_members;
    e.stored_bytes = bytes;
    return e;
}

stream::Index index_of(std::initializer_list<stream::IndexEntry> entries) {
    stream::Index index;
    for (const auto& e : entries)
        index.emplace(e.id, e);
    return index;
}

std::map<std::string, bool> open_ids(const stream::OpenSet& set) {
    std::map<std::string, bool> out;
    for (const auto& id : set.open)
        out[id] = false;
    return out;
}

} // namespace

// ── The record ───────────────────────────────────────────────────────────────

TEST_CASE("survey state: a record survives its JSON, and a bad one is refused",
          "[session_bridge][stream_state]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA), pending("CORP\\adoe")});
    rec.cancelled_at = kNow + 5;
    rec.members[0].rows = {"answer|caf\xC3\xA9 \xE2\x9C\x93", "answer|a\\|b"}; // non-ASCII stays
    rec.members[0].state = stream::MemberState::answered;
    rec.members[0].generation = 3;
    rec.members[0].attempts = 2;
    rec.members[0].next_attempt_at = kNow + 45;
    stream::add_gap(rec.members[0], {kNow, kNow + 1, "retry"});
    stream::add_trail(rec.members[0], "requested", "", kNow + 2);

    const std::string json = stream::record_to_json(rec);
    const auto back = stream::record_from_json(json);
    REQUIRE(back);
    CHECK(back->id == rec.id);
    CHECK(back->command_id == "cmd-1");
    CHECK(back->cancelled_at == kNow + 5);
    CHECK(back->members[0].user_key == kSidA);
    CHECK(back->members[0].rows == rec.members[0].rows);
    CHECK(back->members[0].gap_count == 1);
    CHECK(back->members[0].trail.front().event == "requested");
    CHECK(back->members[1].user_key.empty());
    CHECK(back->params == rec.params);
    CHECK(stream::record_to_json(*back) == json);

    SECTION("an unknown version, a bad id and malformed members are refused") {
        auto edited = [&](auto change) {
            auto j = nlohmann::json::parse(json);
            change(j);
            return j.dump();
        };
        CHECK_FALSE(stream::record_from_json(edited([](auto& j) { j["v"] = 2; })));
        CHECK_FALSE(stream::record_from_json(edited([](auto& j) { j["id"] = "XYZ"; })));
        CHECK_FALSE(stream::record_from_json(edited([](auto& j) { j["members"] = nlohmann::json::array(); })));
        CHECK_FALSE(stream::record_from_json(edited([](auto& j) { j["members"][0]["state"] = "done"; })));
        CHECK_FALSE(stream::record_from_json(edited([](auto& j) { j["members"][0]["rows"] = 5; })));
        CHECK_FALSE(stream::record_from_json("{not json"));
        CHECK_FALSE(stream::record_from_json(""));
    }
    SECTION("a record that does not parse still gives the purge a date when it has one") {
        CHECK(stream::salvage_expires_at(R"({"expires_at": 42, "v": 9})") == 42);
        CHECK_FALSE(stream::salvage_expires_at("garbage"));
    }
    SECTION("a time outside 0..9999-12-31 is refused wherever a record keeps one") {
        // 253402300799 s is already 2.5e20 ns: a later time would overflow the steady clock's count
        // when it is turned into a deadline, and in a signed sum it is undefined behaviour.
        constexpr std::int64_t kLast = 253'402'300'799;
        const auto stored = [&](auto change) {
            auto j = nlohmann::json::parse(stream::record_to_json([&] {
                auto r = survey({pending("CORP\\jsmith", kSidA)});
                stream::add_gap(r.members[0], {kNow, kNow + 1, "retry"});
                stream::add_trail(r.members[0], "requested", "", kNow + 2);
                return r;
            }()));
            change(j);
            return j.dump();
        };
        CHECK(stream::record_from_json(stored([&](auto& j) { j["expires_at"] = kLast; })));
        CHECK(stream::record_from_json(stored([](auto& j) { j["cancelled_at"] = 0; })));
        for (const std::int64_t bad : {kLast + 1, std::int64_t{-1},
                                       std::numeric_limits<std::int64_t>::max(),
                                       std::numeric_limits<std::int64_t>::min()}) {
            INFO(bad);
            CHECK_FALSE(stream::record_from_json(stored([&](auto& j) { j["created_at"] = bad; })));
            CHECK_FALSE(stream::record_from_json(stored([&](auto& j) { j["expires_at"] = bad; })));
            CHECK_FALSE(stream::record_from_json(stored([&](auto& j) { j["cancelled_at"] = bad; })));
            CHECK_FALSE(stream::record_from_json(
                stored([&](auto& j) { j["members"][0]["next_attempt_at"] = bad; })));
            CHECK_FALSE(stream::record_from_json(
                stored([&](auto& j) { j["members"][0]["gaps"][0]["from"] = bad; })));
            CHECK_FALSE(stream::record_from_json(
                stored([&](auto& j) { j["members"][0]["gaps"][0]["to"] = bad; })));
            CHECK_FALSE(stream::record_from_json(
                stored([&](auto& j) { j["members"][0]["trail"][0]["t"] = bad; })));
            CHECK_FALSE(stream::salvage_expires_at("{\"expires_at\": " + std::to_string(bad) + "}"));
        }
        CHECK(stream::salvage_expires_at("{\"expires_at\": 253402300799}") == kLast);
    }
}

TEST_CASE("survey state: the budgets add up", "[session_bridge][stream_state]") {
    // The trail is part of what a member can add after a record was first written.
    CHECK(stream::kMemberGrowthMax ==
          2 * wire::kStreamRowBytesPerRun + 4 * wire::kStreamRowsPerRun + 1536 +
              stream::kTrailPerMember * stream::kTrailEntryBytes);
    CHECK(stream::kRecordMaxBytes ==
          stream::kFirstRecordMax + stream::kMaxMembers * stream::kMemberGrowthMax);
    CHECK(stream::kHorizonSeconds == 32 * kDay);
    CHECK(stream::kMaxRetainedBytes == std::size_t{32} * 1024 * 1024); // the owner's 32 MiB, as a literal

    // The worst record the budgets allow really fits inside kRecordMaxBytes.
    auto rec = survey({});
    for (std::size_t i = 0; i < stream::kMaxMembers; ++i) {
        auto m = pending(std::string(256, 'n'), std::string(184, 's'));
        m.state = stream::MemberState::answered;
        for (std::size_t r = 0; r < wire::kStreamRowsPerRun; ++r)
            m.rows.push_back(std::string(wire::kStreamRowBytesPerRun / wire::kStreamRowsPerRun, '"'));
        for (std::size_t g = 0; g < stream::kMaxGaps; ++g)
            m.gaps.push_back({kNow, kNow, "row_dropped"});
        for (std::size_t t = 0; t < stream::kTrailPerMember; ++t)
            m.trail.push_back({"re_requested", "", kNow});
        rec.members.push_back(std::move(m));
    }
    CHECK(stream::record_to_json(rec).size() <= stream::kRecordMaxBytes);
}

TEST_CASE("survey state: the window is a whole number of minutes from 1 to 1440",
          "[session_bridge][stream_state]") {
    CHECK(stream::parse_window_minutes("1") == 1);
    CHECK(stream::parse_window_minutes("1440") == 1440);
    for (const char* bad : {"0", "1441", "", "abc", "1.5", "-5", " 5", "5 ", "+5", "00000"})
        CHECK_FALSE(stream::parse_window_minutes(bad));
}

// ── Who is asked ─────────────────────────────────────────────────────────────

TEST_CASE("survey state: the audience is fixed when the survey is sent",
          "[session_bridge][stream_state]") {
    const std::vector<SessionTarget> active{{2, "CORP\\jsmith", kSidA}, {5, "CORP\\adoe", kSidB},
                                            {7, "CORP\\jsmith", kSidA}};
    SECTION("one member per user, and a user in two sessions is one") {
        const auto members = stream::plan_audience(active, "");
        REQUIRE(members);
        REQUIRE(members->size() == 2);
        CHECK((*members)[0].account == "CORP\\jsmith");
        CHECK((*members)[0].user_key == kSidA);
        CHECK((*members)[1].user_key == kSidB);
    }
    SECTION("a user who signs in later is not in the record") {
        auto rec = survey(stream::plan_audience(active, "").value());
        const std::size_t before = rec.members.size();
        // The reducer only ever starts members that are in the record.
        const auto later = sessions_of({{9, "CORP\\newcomer", "S-1-5-21-1-2-3-1999"}});
        CHECK(stream::reconcile(rec, idle(rec), &later, kNow + 1).empty());
        CHECK(rec.members.size() == before);
    }
    SECTION("nobody signed in and no name: nobody") {
        const auto members = stream::plan_audience({}, "");
        REQUIRE(members);
        CHECK(members->empty());
    }
    SECTION("a named user is kept even when signed out, and unbound") {
        const auto members = stream::plan_audience(active, "corp\\JSMITH");
        REQUIRE(members);
        REQUIRE(members->size() == 1);
        CHECK((*members)[0].user_key == kSidA); // seen: bound at once
        const auto absent = stream::plan_audience(active, "CORP\\nobody");
        REQUIRE(absent);
        REQUIRE(absent->size() == 1);
        CHECK((*absent)[0].account == "CORP\\nobody");
        CHECK((*absent)[0].user_key.empty());
    }
    SECTION("a name that is not a name is refused") {
        CHECK_FALSE(stream::plan_audience(active, std::string(257, 'x')));
        CHECK_FALSE(stream::plan_audience(active, "bad\nname"));
    }
    SECTION("more than 32 users is refused") {
        std::vector<SessionTarget> many;
        for (std::uint32_t i = 0; i < 33; ++i)
            many.push_back({i + 1, "CORP\\u" + std::to_string(i), "S-1-5-21-1-2-3-" + std::to_string(i)});
        CHECK_FALSE(stream::plan_audience(many, ""));
    }
}

TEST_CASE("plan_audience: two audit sessions of one uid key give one member",
          "[session_bridge][stream_state]") {
    // macOS: the session id is the audit session id and the account key is uid:<n>. A user id seen in
    // two audit sessions is one member (delete the one-member-per-key rule and the survey is asked twice).
    const std::vector<SessionTarget> active{{100015, "kim", "uid:501"}, {100022, "kim", "uid:501"},
                                            {100031, "sam", "uid:502"}};
    const auto members = stream::plan_audience(active, "");
    REQUIRE(members);
    REQUIRE(members->size() == 2);
    CHECK((*members)[0].user_key == "uid:501");
    CHECK((*members)[0].account == "kim");
    CHECK((*members)[1].user_key == "uid:502");
}

TEST_CASE("reconcile: a member bound to uid:501 starts only in a session with that key",
          "[session_bridge][stream_state][reconcile]") {
    auto rec = survey({pending("kim", "uid:501")});
    // Another uid under the same short name is no one: the key decides, never the name.
    const auto other = sessions_of({{100031, "kim", "uid:502"}});
    CHECK(stream::reconcile(rec, idle(rec), &other, kNow + 1).empty());
    // The lowest audit session id of the bound uid is the one that starts.
    const auto in = sessions_of({{100022, "kim", "uid:501"}, {100015, "kim", "uid:501"}});
    const auto actions = stream::reconcile(rec, idle(rec), &in, kNow + 1);
    REQUIRE(actions.size() == 1);
    CHECK(actions[0].session_id == 100015);
    CHECK(actions[0].bind_key.empty()); // already bound
}

TEST_CASE("survey state: a user whose SID could not be found is asked as soon as it is",
          "[session_bridge][stream_state]") {
    // Two sessions of one account, SID unknown: ONE member, by account.
    const std::vector<SessionTarget> active{{2, "CORP\\jsmith", ""}, {3, "CORP\\JSmith", ""},
                                            {5, "CORP\\adoe", kSidB}};
    auto members = stream::plan_audience(active, "");
    REQUIRE(members);
    REQUIRE(members->size() == 2);
    CHECK((*members)[0].user_key.empty());
    auto rec = survey(std::move(*members));

    SECTION("it is never started while its SID is unknown") {
        const auto listing = sessions_of({{2, "CORP\\jsmith", ""}});
        CHECK(stream::reconcile(rec, idle(rec), &listing, kNow + 1).empty());
    }
    SECTION("the first listing that resolves it binds the SID and starts it") {
        const auto listing = sessions_of({{4, "CORP\\jsmith", kSidA}});
        const auto actions = stream::reconcile(rec, idle(rec), &listing, kNow + 1);
        REQUIRE(actions.size() == 1);
        CHECK(actions[0].member == 0);
        CHECK(actions[0].bind_key == kSidA);
        CHECK(actions[0].session_id == 4);
    }
    SECTION("once bound, only that SID matches: the same name with another SID is no one") {
        rec.members[0].user_key = kSidA;
        const auto listing = sessions_of({{6, "CORP\\jsmith", kSidC}});
        CHECK(stream::reconcile(rec, idle(rec), &listing, kNow + 1).empty());
    }
    SECTION("one answered and one never resolved reads pending, then expired, never complete") {
        rec.members[1].state = stream::MemberState::answered;
        CHECK(stream::state_of(rec, kNow + 1) == stream::RecordState::pending);
        CHECK(stream::state_of(rec, rec.expires_at) == stream::RecordState::expired);
        CHECK(stream::status_of(rec.members[0], rec, rec.expires_at) == "expired");
    }
}

// ── The reducer: what to start and stop (the roadmap's case (k)) ─────────────

TEST_CASE("survey state: a pending member is started when its user is there",
          "[session_bridge][stream_state][reconcile]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)});

    SECTION("enabled before logon: nothing, then the sign-in (or an unlock poke) starts it") {
        const auto nobody = sessions_of({});
        CHECK(stream::reconcile(rec, idle(rec), &nobody, kNow + 1).empty());
        const auto in = sessions_of({{4, "CORP\\jsmith", kSidA}});
        const auto actions = stream::reconcile(rec, idle(rec), &in, kNow + 60);
        REQUIRE(actions.size() == 1);
        CHECK(actions[0].kind == stream::Action::Kind::start);
        CHECK(actions[0].session_id == 4);
        CHECK(actions[0].bind_key.empty()); // already bound
    }
    SECTION("no listing, no guess") {
        CHECK(stream::reconcile(rec, idle(rec), nullptr, kNow + 1).empty());
    }
    SECTION("two sessions of one SID: the lowest id") {
        const auto in = sessions_of({{9, "CORP\\jsmith", kSidA}, {4, "CORP\\jsmith", kSidA}});
        const auto actions = stream::reconcile(rec, idle(rec), &in, kNow + 1);
        REQUIRE(actions.size() == 1);
        CHECK(actions[0].session_id == 4);
    }
    SECTION("not while a collector is live, an outcome waits for a write, or the window is over") {
        const auto in = sessions_of({{4, "CORP\\jsmith", kSidA}});
        auto rt = idle(rec);
        rt[0].live = true;
        CHECK(stream::reconcile(rec, rt, &in, kNow + 1).empty());
        rt[0] = {false, false, true};
        CHECK(stream::reconcile(rec, rt, &in, kNow + 1).empty());
        CHECK(stream::reconcile(rec, idle(rec), &in, rec.expires_at).empty());
        rec.cancelled_at = kNow + 1;
        CHECK(stream::reconcile(rec, idle(rec), &in, kNow + 2).empty());
    }
    SECTION("an answered, declined, suppressed or cancelled member is never started again") {
        const auto in = sessions_of({{4, "CORP\\jsmith", kSidA}});
        for (const auto state :
             {stream::MemberState::answered, stream::MemberState::declined,
              stream::MemberState::suppressed, stream::MemberState::cancelled}) {
            rec.members[0].state = state;
            CHECK(stream::reconcile(rec, idle(rec), &in, kNow + 1).empty());
        }
    }
    SECTION("sign-out then sign-in shows a pending member again, never an answered one") {
        const auto in = sessions_of({{4, "CORP\\jsmith", kSidA}});
        stream::add_requested(rec.members[0], kNow + 1);
        stream::add_requested(rec.members[0], kNow + 100);
        CHECK(rec.members[0].trail[0].event == "requested");
        CHECK(rec.members[0].trail[1].event == "re_requested");
        CHECK(stream::reconcile(rec, idle(rec), &in, kNow + 200).size() == 1);
        rec.members[0].state = stream::MemberState::answered;
        CHECK(stream::reconcile(rec, idle(rec), &in, kNow + 200).empty());
    }
}

TEST_CASE("survey state: a collector that fails is started again after 5, 15, 45 ... 300 seconds",
          "[session_bridge][stream_state][reconcile]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)}, kNow, 120); // room for every backoff
    const auto in = sessions_of({{4, "CORP\\jsmith", kSidA}});
    std::int64_t now = kNow + 1;

    CHECK(stream::backoff_seconds(1) == 5);
    CHECK(stream::backoff_seconds(2) == 15);
    CHECK(stream::backoff_seconds(3) == 45);
    CHECK(stream::backoff_seconds(4) == 135);
    CHECK(stream::backoff_seconds(5) == 300);
    CHECK(stream::backoff_seconds(40) == 300);

    for (const std::int64_t wait : {5, 15, 45, 135, 300, 300}) {
        REQUIRE(stream::reconcile(rec, idle(rec), &in, now).size() == 1);
        stream::fail_run(rec.members[0], run_with(rec.members[0].generation, {"answer|x"}, now),
                         "disconnect", now);
        CHECK(rec.members[0].next_attempt_at == now + wait);
        CHECK(rec.members[0].rows.empty()); // what the run sent is gone
        CHECK(stream::reconcile(rec, idle(rec), &in, now + wait - 1).empty());
        now += wait;
    }
    CHECK(rec.members[0].gap_count == 6);
    CHECK(rec.members[0].gaps.size() == 6);
    CHECK(rec.members[0].generation == 6);

    SECTION("a daemon restart reloads the record and starts the member again") {
        const auto reloaded = stream::record_from_json(stream::record_to_json(rec));
        REQUIRE(reloaded);
        CHECK(stream::reconcile(*reloaded, idle(*reloaded), &in, now).size() == 1);
    }
    SECTION("the window ending during a backoff starts nothing") {
        CHECK(stream::reconcile(rec, idle(rec), &in, rec.expires_at).empty());
    }
    SECTION("a clock that went back cannot hold a member for longer than the longest backoff") {
        rec.members[0].next_attempt_at = now + 3 * kDay;
        CHECK(stream::reconcile(rec, idle(rec), &in, now).size() == 1);
    }
    SECTION("cancelling a member in backoff means it is never started again") {
        CHECK(stream::cancel_record(rec, now) == 1);
        for (std::int64_t t = now; t < now + 2000; t += 60)
            CHECK(stream::reconcile(rec, idle(rec), &in, t).empty());
    }
}

TEST_CASE("survey state: a live collector of a record that ended is told to stop",
          "[session_bridge][stream_state][reconcile]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)});
    auto rt = idle(rec);
    rt[0].live = true;
    const auto in = sessions_of({{4, "CORP\\jsmith", kSidA}});

    CHECK(stream::reconcile(rec, rt, &in, kNow + 1).empty());
    SECTION("at the end of the window") {
        const auto actions = stream::reconcile(rec, rt, &in, rec.expires_at);
        REQUIRE(actions.size() == 1);
        CHECK(actions[0].kind == stream::Action::Kind::cancel_run);
    }
    SECTION("on a cancel, once") {
        rec.cancelled_at = kNow + 1;
        rec.members[0].state = stream::MemberState::cancelled;
        CHECK(stream::reconcile(rec, rt, &in, kNow + 2).size() == 1);
        rt[0].cancel_sent = true;
        CHECK(stream::reconcile(rec, rt, &in, kNow + 3).empty());
    }
}

TEST_CASE("survey state: the next time the bridge must look", "[session_bridge][stream_state]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)});
    CHECK(stream::next_wake(rec, idle(rec), kNow + 1) == rec.expires_at);
    rec.members[0].next_attempt_at = kNow + 100;
    CHECK(stream::next_wake(rec, idle(rec), kNow + 1) == kNow + 100);
    CHECK(stream::wants_session(rec, idle(rec), kNow + 101));
    CHECK_FALSE(stream::wants_session(rec, idle(rec), kNow + 1)); // in backoff
    CHECK_FALSE(stream::wants_session(rec, idle(rec), rec.expires_at));
    rec.cancelled_at = kNow;
    CHECK_FALSE(stream::next_wake(rec, idle(rec), kNow + 1));
    CHECK(stream::kRelistSeconds == 300);
}

TEST_CASE("survey state: a backoff that ran out since the last listing asks for a new one",
          "[session_bridge][stream_state]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)});
    rec.members[0].next_attempt_at = kNow + 5; // a start failed at kNow: retry in 5 s
    const std::int64_t listed = kNow;           // the last listing
    const auto since = [&](std::int64_t now, const stream::Record& r, auto runtime) {
        return stream::backoff_ended_since(r, runtime, listed, now);
    };
    CHECK_FALSE(since(kNow + 4, rec, idle(rec))); // still in backoff
    CHECK(since(kNow + 5, rec, idle(rec)));       // over, and nobody has looked since
    CHECK(since(kNow + 50, rec, idle(rec)));

    SECTION("a backoff that was already over at the listing is the five-minute look's") {
        rec.members[0].next_attempt_at = kNow - 1;
        CHECK_FALSE(since(kNow + 50, rec, idle(rec)));
    }
    SECTION("nothing is asked for a member that is running, staged, answered or past its window") {
        auto live = idle(rec);
        live[0].live = true;
        CHECK_FALSE(since(kNow + 5, rec, live));
        auto staged = idle(rec);
        staged[0].staged = true;
        CHECK_FALSE(since(kNow + 5, rec, staged));
        rec.members[0].state = stream::MemberState::answered;
        CHECK_FALSE(since(kNow + 5, rec, idle(rec)));
        rec.members[0].state = stream::MemberState::pending;
        CHECK_FALSE(since(rec.expires_at, rec, idle(rec)));
        rec.cancelled_at = kNow;
        CHECK_FALSE(since(kNow + 5, rec, idle(rec)));
    }
}

// ── What a run sends and how it ends ─────────────────────────────────────────

TEST_CASE("survey state: a run ends in an answer, a refusal or a retry",
          "[session_bridge][stream_state][end]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)});
    auto& m = rec.members[0];

    SECTION("DONE, SUPPRESSED and DECLINED commit the rows and the state together") {
        struct Case {
            std::int32_t rc;
            stream::MemberState state;
            const char* outcome;
        };
        for (const auto& c : {Case{YUZU_COLLECT_DONE, stream::MemberState::answered, "answered"},
                              Case{YUZU_COLLECT_SUPPRESSED, stream::MemberState::suppressed,
                                   "suppressed"},
                              Case{YUZU_COLLECT_DECLINED, stream::MemberState::declined,
                                   "declined"}}) {
            auto r = survey({pending("CORP\\jsmith", kSidA)});
            CHECK(stream::commit_final(r.members[0], stream::outcome_of(c.rc),
                                       run_with(0, {"answer|yes"}), kNow + 5));
            CHECK(r.members[0].state == c.state);
            CHECK(r.members[0].rows == std::vector<std::string>{"answer|yes"});
            CHECK(r.members[0].trail.back().event == "closed");
            CHECK(r.members[0].trail.back().reason == c.outcome);
            // A second end is ignored.
            CHECK_FALSE(stream::commit_final(r.members[0], stream::Outcome::done,
                                             run_with(0, {"answer|no"}), kNow + 6));
            CHECK(r.members[0].rows == std::vector<std::string>{"answer|yes"});
        }
    }
    SECTION("a code the helper made up, and RETRY, mean run it again") {
        for (const std::int32_t rc : {1, 4, -1, 99})
            CHECK(stream::outcome_of(wire::clamp_collect_rc(rc)) == stream::Outcome::retry);
        CHECK_FALSE(stream::commit_final(m, stream::Outcome::retry, run_with(0, {"x|1"}), kNow));
        CHECK(m.state == stream::MemberState::pending);
    }
    SECTION("an end for a member that is not pending is ignored") {
        m.state = stream::MemberState::cancelled;
        CHECK_FALSE(stream::commit_final(m, stream::Outcome::done, run_with(0, {"x|1"}), kNow));
        CHECK(m.rows.empty());
    }
}

TEST_CASE("survey state: rows past a budget are dropped and the run says so",
          "[session_bridge][stream_state][budget]") {
    SECTION("the row past kStreamRowsPerRun") {
        stream::StagedRun run;
        for (std::size_t i = 0; i < wire::kStreamRowsPerRun; ++i)
            CHECK(stream::accept_row(run, "r|" + std::to_string(i)) == 0);
        CHECK(stream::accept_row(run, "r|over") == 1);
        CHECK(run.rows.size() == wire::kStreamRowsPerRun);
        CHECK(run.row_limit);
        CHECK_FALSE(run.row_dropped);
    }
    SECTION("a frame that leaves no line still takes a row of the budget") {
        stream::StagedRun run;
        for (std::size_t i = 0; i < wire::kStreamRowsPerRun; ++i) // empty, then control bytes only
            CHECK(stream::accept_row(run, i % 2 == 0 ? "" : "\x01\n\x02") == 0);
        CHECK(run.rows.empty());
        CHECK(run.budget.rows == wire::kStreamRowsPerRun);
        CHECK(run.budget.bytes == 0);
        CHECK_FALSE(run.row_limit);
        CHECK(stream::accept_row(run, "") == 1); // the next is cut, as a row with text is
        CHECK(run.row_limit);
        CHECK(stream::accept_row(run, "r|over") == 1);
        CHECK(run.rows.empty());
    }
    SECTION("the row that passes kStreamRowBytesPerRun") {
        stream::StagedRun run;
        const std::string row = "k|" + std::string(3998, 'x'); // 4000 bytes
        std::size_t kept = 0;
        for (int i = 0; i < 10; ++i)
            kept += stream::accept_row(run, row) == 0 ? 1 : 0;
        CHECK(kept == 8); // 8 x 4000 fits in 32768, the ninth does not
        CHECK(run.row_limit);
    }
    SECTION("the commit carries one row_limit gap and the result is CONSTRAINED + PARTIAL") {
        auto rec = survey({pending("CORP\\jsmith", kSidA)});
        stream::StagedRun run;
        run.started_at = kNow;
        for (std::size_t i = 0; i <= wire::kStreamRowsPerRun; ++i)
            (void)stream::accept_row(run, "r|" + std::to_string(i));
        REQUIRE(stream::commit_final(rec.members[0], stream::Outcome::done, std::move(run), kNow + 1));
        REQUIRE(rec.members[0].gaps.size() == 1);
        CHECK(rec.members[0].gaps[0].reason == "row_limit");
        const auto reply = stream::render_result(rec, false, kNow + 2);
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(has_line(reply, "gap|" + std::to_string(kNow) + "/" + std::to_string(kNow + 1) +
                                  " row_limit"));
    }
    SECTION("a row the sanitiser dropped from: counted, the run goes on, the commit says so") {
        auto rec = survey({pending("CORP\\jsmith", kSidA)});
        stream::StagedRun run;
        run.started_at = kNow;
        CHECK(stream::accept_row(run, "user|forged\nanswer|yes") == 1); // the reserved key is gone
        REQUIRE(run.rows == std::vector<std::string>{"answer|yes"});
        CHECK(run.row_dropped);
        REQUIRE(stream::commit_final(rec.members[0], stream::Outcome::done, std::move(run), kNow + 1));
        CHECK(rec.members[0].gaps.back().reason == "row_dropped");
        CHECK(stream::render_result(rec, false, kNow + 2).status == YUZU_RESULT_STATUS_CONSTRAINED);
    }
    SECTION("the same run without a drop reads OK + FULL") {
        auto rec = survey({pending("CORP\\jsmith", kSidA)});
        REQUIRE(stream::commit_final(rec.members[0], stream::Outcome::done,
                                     run_with(0, {"answer|yes"}), kNow + 1));
        const auto reply = stream::render_result(rec, false, kNow + 2);
        CHECK(reply.status == YUZU_RESULT_STATUS_OK);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    }
    SECTION("a row over kStreamRowMax is dropped whole") {
        stream::StagedRun run;
        CHECK(stream::accept_row(run, "k|" + std::string(wire::kStreamRowMax, 'x')) == 1);
        CHECK(run.rows.empty());
    }
    SECTION("the gaps keep the newest eight and the total") {
        stream::Member m;
        for (std::int64_t i = 0; i < 12; ++i)
            stream::add_gap(m, {i, i + 1, "retry"});
        CHECK(m.gap_count == 12);
        REQUIRE(m.gaps.size() == stream::kMaxGaps);
        CHECK(m.gaps.front().from == 4);
        CHECK(m.gaps.back().from == 11);
    }
}

TEST_CASE("survey state: the delivery trail is bounded and never loses its first entry",
          "[session_bridge][stream_state][trail]") {
    stream::Member m;
    stream::add_requested(m, 100);
    for (int i = 0; i < 40; ++i)
        stream::add_requested(m, 200 + i);
    REQUIRE(m.trail.size() == stream::kTrailPerMember);
    CHECK(m.trail.front().event == "requested");
    CHECK(m.trail.front().at == 100);
    CHECK(m.trail.back().at == 239);
    CHECK(m.trail_elided == 41 - stream::kTrailPerMember);

    SECTION("the result carries it, with what was left out") {
        auto rec = survey({});
        rec.members.push_back(std::move(m));
        rec.members[0].account = "CORP\\jsmith";
        const auto reply = stream::render_result(rec, false, kNow);
        CHECK(has_line(reply, "trail|elided " + std::to_string(41 - stream::kTrailPerMember)));
        CHECK(has_line(reply, "trail|requested " + stream::utc_text(100)));
        CHECK(has_line(reply, "trail|re_requested " + stream::utc_text(239)));
    }
    SECTION("a member whose form never draws: requested, then closed at the window's end, and never shown") {
        stream::Member n;
        stream::add_requested(n, 1'700'000'000);
        stream::add_trail(n, "closed", "window_end", 1'700'000'600);
        auto rec = survey({n});
        const auto reply = stream::render_result(rec, false, kNow);
        CHECK(has_line(reply, "trail|requested 2023-11-14T22:13:20Z"));
        CHECK(has_line(reply, "trail|closed window_end 2023-11-14T22:23:20Z"));
        CHECK(std::ranges::none_of(reply.lines, [](const auto& l) { return l.find("shown") != std::string::npos; }));
    }
    SECTION("a closed entry names its reason") {
        stream::Member n;
        stream::add_trail(n, "closed", "declined", 1'700'000'000);
        auto rec = survey({n});
        CHECK(has_line(stream::render_result(rec, false, kNow),
                       "trail|closed declined 2023-11-14T22:13:20Z"));
    }
}

TEST_CASE("survey state: utc_text spells a time and clamps one outside 1970..9999",
          "[session_bridge][stream_state][trail]") {
    CHECK(stream::utc_text(0) == "1970-01-01T00:00:00Z");
    CHECK(stream::utc_text(1'700'000'000) == "2023-11-14T22:13:20Z");
    CHECK(stream::utc_text(1'709'164'800) == "2024-02-29T00:00:00Z"); // a leap day
    CHECK(stream::utc_text(253'402'300'799) == "9999-12-31T23:59:59Z");
    // A stored record has no range check: a value past the last second of year 9999, or before the
    // epoch, is held at the edge instead of overflowing the conversion.
    CHECK(stream::utc_text(253'402'300'800) == "9999-12-31T23:59:59Z");
    CHECK(stream::utc_text(std::numeric_limits<std::int64_t>::max()) == "9999-12-31T23:59:59Z");
    CHECK(stream::utc_text(-1) == "1970-01-01T00:00:00Z");
    CHECK(stream::utc_text(std::numeric_limits<std::int64_t>::min()) == "1970-01-01T00:00:00Z");
}

TEST_CASE("survey state: a collector stopped at the window end is closed in the trail, nothing else",
          "[session_bridge][stream_state][trail]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA)});
    stream::close_at_window_end(rec.members[0], rec.expires_at);
    CHECK(rec.members[0].state == stream::MemberState::pending);
    CHECK(rec.members[0].trail.back().reason == "window_end");
}

// ── Expiry is derived ────────────────────────────────────────────────────────

TEST_CASE("survey state: expiry is read from the clock and writes nothing",
          "[session_bridge][stream_state][expiry]") {
    const auto rec = survey({pending("CORP\\jsmith", kSidA)}, kNow, 10);
    const std::string before = stream::record_to_json(rec);

    CHECK(stream::state_of(rec, kNow + 599) == stream::RecordState::pending);
    CHECK(stream::status_of(rec.members[0], rec, kNow + 599) == "pending");
    CHECK(stream::state_of(rec, kNow + 600) == stream::RecordState::expired);
    CHECK(stream::status_of(rec.members[0], rec, kNow + 600) == "expired");
    // The clock comes back before the end: pending again, and the record never changed.
    CHECK(stream::state_of(rec, kNow + 100) == stream::RecordState::pending);
    CHECK(stream::record_to_json(rec) == before);
}

// ── Cancel ───────────────────────────────────────────────────────────────────

TEST_CASE("survey state: cancel withdraws what is pending and keeps what was answered",
          "[session_bridge][stream_state][cancel]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA), pending("CORP\\adoe", kSidB)});
    REQUIRE(stream::commit_final(rec.members[0], stream::Outcome::done, run_with(0, {"answer|yes"}),
                                 kNow + 1));

    CHECK(stream::cancel_record(rec, kNow + 5) == 1);
    CHECK(rec.cancelled_at == kNow + 5);
    CHECK(rec.members[0].state == stream::MemberState::answered);
    CHECK(rec.members[0].rows == std::vector<std::string>{"answer|yes"});
    CHECK(rec.members[1].state == stream::MemberState::cancelled);
    CHECK(rec.members[1].trail.back().reason == "cancelled");
    CHECK(stream::state_of(rec, kNow + 6) == stream::RecordState::cancelled);

    SECTION("a second cancel changes nothing") {
        const std::string before = stream::record_to_json(rec);
        CHECK(stream::cancel_record(rec, kNow + 9) == 0);
        CHECK(stream::record_to_json(rec) == before);
    }
    SECTION("a complete record, or an expired one, changes nothing") {
        auto done = survey({pending("CORP\\jsmith", kSidA)});
        REQUIRE(stream::commit_final(done.members[0], stream::Outcome::done, run_with(0, {}), kNow));
        CHECK(stream::cancel_record(done, kNow + 1) == 0);
        CHECK(done.cancelled_at == 0);
        auto late = survey({pending("CORP\\jsmith", kSidA)});
        CHECK(stream::cancel_record(late, late.expires_at) == 0);
        CHECK(late.cancelled_at == 0);
        CHECK(late.members[0].state == stream::MemberState::pending);
    }
    SECTION("a StreamEnd that comes after the cancel is ignored") {
        CHECK_FALSE(stream::commit_final(rec.members[1], stream::Outcome::done,
                                         run_with(0, {"answer|late"}), kNow + 7));
        CHECK(rec.members[1].rows.empty());
    }
}

TEST_CASE("survey state: a survey is picked by its stream id or its command id, one of them",
          "[session_bridge][stream_state][selector]") {
    const auto pick = [](std::vector<YuzuParam> params) {
        return stream::parse_selector(params);
    };
    const std::string id(32, 'a');
    const auto by_id = pick({{"stream_id", id.c_str()}});
    REQUIRE(by_id);
    CHECK(by_id->stream_id == id);
    const auto by_command = pick({{"survey_command_id", "cmd-1"}});
    REQUIRE(by_command);
    CHECK(by_command->command_id == "cmd-1");

    CHECK_FALSE(pick({}));
    CHECK_FALSE(pick({{"stream_id", id.c_str()}, {"survey_command_id", "cmd-1"}}));
    CHECK_FALSE(pick({{"stream_id", "short"}}));
    CHECK_FALSE(pick({{"stream_id", "ABCDEFABCDEFABCDEFABCDEFABCDEFAB"}}));
    CHECK_FALSE(pick({{"survey_command_id", ""}}));
    CHECK_FALSE(pick({{"survey_command_id", "bad\x01id"}}));
    const std::string long_id(257, 'x');
    CHECK_FALSE(pick({{"survey_command_id", long_id.c_str()}}));
    CHECK(pick({{"survey_command_id", std::string(256, 'x').c_str()}}));
}

// ── Reading a survey ─────────────────────────────────────────────────────────

TEST_CASE("survey state: the result says where each member stands", "[session_bridge][stream_state][render]") {
    auto rec = survey({pending("CORP\\jsmith", kSidA), pending("CORP\\adoe", kSidB),
                       pending("CORP\\bsmith", "S-1-5-21-1-2-3-4")});
    REQUIRE(stream::commit_final(rec.members[0], stream::Outcome::done, run_with(0, {"answer|yes"}),
                                 kNow + 1));
    stream::add_gap(rec.members[1], {kNow, kNow + 2, "disconnect"});

    SECTION("pending") {
        const auto reply = stream::render_result(rec, false, kNow + 3);
        CHECK(reply.rc == 0);
        CHECK(reply.lines[0] == "stream_id|" + rec.id);
        CHECK(reply.lines[1] == "state|pending");
        CHECK(reply.lines[2] == "expires_at|" + std::to_string(rec.expires_at));
        CHECK(has_line(reply, "user|CORP\\jsmith"));
        CHECK(has_line(reply, "status|answered"));
        CHECK(has_line(reply, "answer|yes"));
        CHECK(has_line(reply, "status|pending"));
        CHECK(has_line(reply, "gap|" + std::to_string(kNow) + "/" + std::to_string(kNow + 2) +
                                  " disconnect"));
        CHECK(reply.status == YUZU_RESULT_STATUS_OK);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }
    SECTION("expired") {
        const auto reply = stream::render_result(rec, false, rec.expires_at);
        CHECK(reply.lines[1] == "state|expired");
        CHECK(has_line(reply, "status|expired"));
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }
    SECTION("cancelled") {
        REQUIRE(stream::cancel_record(rec, kNow + 4) == 2);
        const auto reply = stream::render_result(rec, false, kNow + 5);
        CHECK(reply.lines[1] == "state|cancelled");
        CHECK(has_line(reply, "status|cancelled"));
        CHECK(has_line(reply, "status|answered")); // kept
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }
    SECTION("complete: each member's own status, OK + FULL") {
        REQUIRE(stream::commit_final(rec.members[1], stream::Outcome::declined, run_with(0, {}), kNow + 4));
        REQUIRE(stream::commit_final(rec.members[2], stream::Outcome::suppressed, run_with(0, {}), kNow + 5));
        const auto reply = stream::render_result(rec, false, kNow + 6);
        CHECK(reply.lines[1] == "state|complete");
        CHECK(has_line(reply, "status|declined"));
        CHECK(has_line(reply, "status|suppressed"));
        CHECK(reply.status == YUZU_RESULT_STATUS_OK);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    }
    SECTION("a survey waiting for room reads pending, CONSTRAINED + PARTIAL, and says why") {
        const auto reply = stream::render_result(rec, true, kNow + 3);
        CHECK(reply.lines[1] == "state|pending");
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(reply.provenance == "bridge:capacity_deferred");
    }
    SECTION("the rows a defer answers with") {
        CHECK(stream::handle_rows(rec) ==
              std::vector<std::string>{"status|pending", "stream_id|" + rec.id,
                                       "expires_at|" + std::to_string(rec.expires_at),
                                       "user|CORP\\jsmith", "user|CORP\\adoe", "user|CORP\\bsmith"});
    }
    SECTION("nothing a reader sees can be forged by a stored account name") {
        rec.members[0].account = "CORP\\x\nstatus|answered";
        for (const auto& line : stream::render_result(rec, false, kNow).lines)
            CHECK(line.find('\n') == std::string::npos);
    }
}

// ── The open set and admission ───────────────────────────────────────────────

TEST_CASE("survey state: a survey that does not fit is refused, naming the limit",
          "[session_bridge][stream_state][admission]") {
    SECTION("the 17th open survey") {
        stream::Index index;
        for (int i = 0; i < 16; ++i)
            index.emplace("o" + std::to_string(i),
                          entry("o" + std::to_string(i), 100 + i, kNow + 1000));
        const auto open = stream::select_open(index, {}, kNow);
        REQUIRE(open.open.size() == 16);
        CHECK(stream::admit(index, open, 2000, 1) == "too many pending surveys (limit 16)");
    }
    SECTION("the 501st retained survey") {
        stream::Index index;
        for (int i = 0; i < 500; ++i)
            index.emplace("c" + std::to_string(i), entry("c" + std::to_string(i), 100, 200, 0));
        const auto open = stream::select_open(index, {}, kNow);
        CHECK(open.open.empty());
        CHECK(stream::admit(index, open, 2000, 1) == "survey store full (limit 500 surveys)");
        index.erase("c0");
        CHECK_FALSE(stream::admit(index, stream::select_open(index, {}, kNow), 2000, 1));
    }
    SECTION("a survey whose worst case passes 32 MiB, while the same one fits once an open one closes") {
        stream::Index index;
        // Each open record reserves its stored bytes plus the worst growth of its pending members.
        for (int i = 0; i < 6; ++i)
            index.emplace("o" + std::to_string(i),
                          entry("o" + std::to_string(i), 100 + i, kNow + 1000, 32, 100'000));
        const auto open = stream::select_open(index, {}, kNow);
        REQUIRE(open.open.size() == 6);
        const std::size_t reserved = stream::reserved_bytes(index, open);
        CHECK(reserved == 6 * (100'000 + 32 * stream::kMemberGrowthMax));
        // 5 more members' worst growth on top would pass 32 MiB, one more member's would not.
        const std::size_t room = stream::kMaxRetainedBytes - reserved;
        const std::size_t members_that_fit = room / stream::kMemberGrowthMax;
        CHECK(stream::admit(index, open, 1000, members_that_fit + 1) ==
              "survey store full (limit 32 MiB)");
        CHECK_FALSE(stream::admit(index, open, 1000, members_that_fit - 1));

        // One open record completes: it holds its stored bytes and no worst case any more.
        index.at("o0").pending_members = 0;
        const auto after = stream::select_open(index, open_ids(open), kNow);
        CHECK(after.open.size() == 5);
        CHECK_FALSE(stream::admit(index, after, 1000, members_that_fit + 1));
    }
    SECTION("an expired, unpurged record still counts") {
        stream::Index index;
        for (int i = 0; i < 500; ++i)
            index.emplace("e" + std::to_string(i), entry("e" + std::to_string(i), 100, 200, 1));
        CHECK(stream::admit(index, stream::select_open(index, {}, kNow), 100, 1) ==
              "survey store full (limit 500 surveys)");
    }
    SECTION("a record of any kind counts its stored bytes") {
        stream::Index index;
        index.emplace("big", entry("big", 100, 200, 0, stream::kMaxRetainedBytes - 100));
        CHECK(stream::admit(index, stream::select_open(index, {}, kNow), 5000, 1) ==
              "survey store full (limit 32 MiB)");
    }
    SECTION("a record that did not parse is never a candidate, and still counts") {
        stream::Index index;
        auto bad = entry("bad", 0, kNow + 1000, 1, 5000);
        bad.unreadable = true;
        index.emplace("bad", bad);
        const auto open = stream::select_open(index, {}, kNow);
        CHECK(open.open.empty());
        CHECK(stream::reserved_bytes(index, open) == 5000);
    }
}

TEST_CASE("survey state: a clock that jumps and returns cannot put more than 16 surveys in play",
          "[session_bridge][stream_state][admission]") {
    stream::Index index;
    const auto ids = [](const char* prefix) {
        std::vector<std::string> v;
        for (int i = 0; i < 16; ++i)
            v.push_back(std::string{prefix} + (i < 10 ? "0" : "") + std::to_string(i));
        return v;
    };
    const auto old_ids = ids("a");
    const auto new_ids = ids("b");
    for (std::size_t i = 0; i < 16; ++i)
        index.emplace(old_ids[i], entry(old_ids[i], 100 + i, 1000));

    // 16 are open.
    auto open = stream::select_open(index, {}, 500);
    REQUIRE(open.open.size() == 16);

    // The clock jumps past their end: none is a candidate, the set empties, nothing is deleted.
    open = stream::select_open(index, open_ids(open), 2000);
    CHECK(open.open.empty());
    CHECK(index.size() == 16);

    // 16 new surveys are admitted, one after another.
    for (std::size_t i = 0; i < 16; ++i) {
        REQUIRE_FALSE(stream::admit(index, open, 1000, 1));
        index.emplace(new_ids[i], entry(new_ids[i], 1900 + i, 5000));
        open = stream::select_open(index, open_ids(open), 2000);
        CHECK(open.open.size() == i + 1);
    }
    CHECK(stream::admit(index, open, 1000, 1) == "too many pending surveys (limit 16)");

    // The clock returns: the 16 new ones stay, the 16 revived wait, all 32 are still stored.
    open = stream::select_open(index, open_ids(open), 500);
    CHECK(open.open.size() == 16);
    CHECK(open.deferred.size() == 16);
    CHECK(index.size() == 32);
    for (const auto& id : open.open)
        CHECK(id.starts_with("b"));
    for (const auto& d : open.deferred) {
        CHECK(d.id.starts_with("a"));
        CHECK(d.limit == stream::Limit::open_streams);
    }
    CHECK(stream::reserved_bytes(index, open) <= stream::kMaxRetainedBytes);
    // A new survey is refused while any waits.
    CHECK(stream::admit(index, open, 1000, 1) == "too many pending surveys (limit 16)");

    // One open survey completes: the oldest waiting one is taken.
    index.at("b00").pending_members = 0;
    open = stream::select_open(index, open_ids(open), 500);
    CHECK(open.open.size() == 16);
    CHECK(std::ranges::find(open.open, "a00") != open.open.end());
    CHECK(open.deferred.size() == 15);

    // A load at start applies the same selection: nothing is open, and the oldest 16 are taken.
    const auto fresh = stream::select_open(index, {}, 500);
    CHECK(fresh.open.size() == 16);
    CHECK(fresh.open.front().starts_with("a")); // by creation time, then id
}

TEST_CASE("survey state: the same holds against the byte limit",
          "[session_bridge][stream_state][admission]") {
    stream::Index index;
    for (int i = 0; i < 16; ++i) { // 32 pending members each: about 2.2 MB of worst growth
        const std::string id = "w" + std::string(i < 10 ? "0" : "") + std::to_string(i);
        index.emplace(id, entry(id, 100 + i, 1000, 32, 100'000));
    }
    auto open = stream::select_open(index, {}, 500);
    CHECK(open.open.size() < 16);
    CHECK_FALSE(open.deferred.empty());
    for (const auto& d : open.deferred)
        CHECK(d.limit == stream::Limit::store_bytes);
    CHECK(stream::reserved_bytes(index, open) <= stream::kMaxRetainedBytes);
    CHECK(stream::admit(index, open, 1000, 1) == "survey store full (limit 32 MiB)");

    // The clock jumps past the end and back: what was open stays open, and room is never made by
    // evicting it.
    const auto before = open.open;
    open = stream::select_open(index, open_ids(open), 500);
    CHECK(open.open == before);
}

// ── Purge ────────────────────────────────────────────────────────────────────

TEST_CASE("survey state: the purge is clock-guarded", "[session_bridge][stream_state][purge]") {
    using Plan = stream::PurgePlan;
    const std::int64_t end = kNow;               // a window that ended now
    const std::int64_t eligible_at = end + 30 * kDay;

    stream::RetentionMeta fresh_meta; // present, usable
    fresh_meta.present = true;
    fresh_meta.anchor_s = eligible_at - 100;

    // A recent survey, so the pass can never read as "everything is going".
    const auto recent = entry("recent", eligible_at - 10 * kDay, eligible_at - 5 * kDay, 0);

    SECTION("nothing is eligible before 30 days after the window") {
        const auto index = index_of({entry("old", 1, end)});
        const auto plan = stream::plan_purge(eligible_at - 1, fresh_meta, index);
        CHECK(plan.kind == Plan::Kind::purge);
        CHECK(plan.ids.empty());
        CHECK(plan.meta.anchor_s == eligible_at - 1); // the reading moves on
        CHECK_FALSE(plan.meta.declined);
    }
    SECTION("an eligible record goes, once the reading is stored") {
        const auto index = index_of({entry("old", 1, end), recent});
        const auto plan = stream::plan_purge(eligible_at, fresh_meta, index);
        CHECK(plan.kind == Plan::Kind::purge);
        CHECK(plan.ids == std::vector<std::string>{"old"});
        CHECK(plan.meta.anchor_s == eligible_at);
    }
    SECTION("no reading yet and something to delete: declined, and the reading is taken") {
        const auto index = index_of({entry("old", 1, end), recent});
        const auto plan = stream::plan_purge(eligible_at, stream::RetentionMeta{}, index);
        CHECK(plan.kind == Plan::Kind::decline);
        CHECK(plan.ids.empty());
        CHECK(plan.facts.no_anchor);
        CHECK(plan.meta.anchor_s == eligible_at);
        CHECK(plan.meta.declined == plan.facts);
    }
    SECTION("a reading from the future, or one that cannot be read, is declined") {
        const auto index = index_of({entry("old", 1, end), recent});
        auto ahead = fresh_meta;
        ahead.anchor_s = eligible_at + 5;
        auto plan = stream::plan_purge(eligible_at, ahead, index);
        CHECK(plan.kind == Plan::Kind::decline);
        CHECK(plan.facts.prev_unusable);
        const auto garbled = stream::meta_from_json("not json");
        plan = stream::plan_purge(eligible_at, garbled, index);
        CHECK(plan.kind == Plan::Kind::decline);
        CHECK(plan.facts.prev_unusable);
        auto negative = fresh_meta;
        negative.anchor_s = -4;
        CHECK(stream::plan_purge(eligible_at, negative, index).facts.prev_unusable);
    }
    SECTION("a step of a day or more since the last pass is declined") {
        const auto index = index_of({entry("old", 1, end), recent});
        auto stepped = fresh_meta;
        stepped.anchor_s = eligible_at - kDay;
        auto plan = stream::plan_purge(eligible_at, stepped, index);
        CHECK(plan.kind == Plan::Kind::decline);
        CHECK(plan.facts.big_step);
        stepped.anchor_s = eligible_at - kDay + 1; // just under
        CHECK(stream::plan_purge(eligible_at, stepped, index).kind == Plan::Kind::purge);
        stepped.anchor_s = eligible_at + kDay; // a reading from the future
        CHECK(stream::plan_purge(eligible_at, stepped, index).kind == Plan::Kind::decline);
    }
    SECTION("a pass that would delete everything is declined, and the same facts next time go ahead") {
        const auto index = index_of({entry("old1", 1, end), entry("old2", 2, end + 5)});
        auto plan = stream::plan_purge(eligible_at + 10, fresh_meta, index);
        REQUIRE(plan.kind == Plan::Kind::decline);
        CHECK(plan.facts.would_wipe);
        CHECK(plan.meta.anchor_s == fresh_meta.anchor_s); // a usable reading is kept
        CHECK(plan.ids.empty());

        // An hour later, the same facts.
        const auto again = stream::plan_purge(eligible_at + 10 + 3600, plan.meta, index);
        CHECK(again.kind == Plan::Kind::purge);
        CHECK(again.ids == std::vector<std::string>{"old1", "old2"});
        CHECK_FALSE(again.meta.declined); // a clean pass clears it
        CHECK(again.meta.anchor_s == eligible_at + 10 + 3600);

        // A different anomaly after a decline declines again.
        auto stepped = plan.meta;
        stepped.anchor_s = eligible_at - 3 * kDay;
        const auto other = stream::plan_purge(eligible_at + 10, stepped, index);
        CHECK(other.kind == Plan::Kind::decline);
        CHECK(other.facts.big_step);
        CHECK(other.meta.declined == other.facts);
    }
    SECTION("at most 16 go in a pass, oldest window first") {
        stream::Index index;
        for (int i = 0; i < 20; ++i)
            index.emplace("r" + std::to_string(100 + i), entry("r" + std::to_string(100 + i), 1, end - 20 + i));
        index.emplace(recent.id, recent);
        const auto plan = stream::plan_purge(eligible_at, fresh_meta, index);
        REQUIRE(plan.kind == Plan::Kind::purge);
        REQUIRE(plan.ids.size() == stream::kPurgeBatch);
        CHECK(plan.ids.front() == "r100");
        CHECK(plan.ids.back() == "r115");
    }
    SECTION("a record dated far in the future does not hide a wipe") {
        const auto index =
            index_of({entry("old", 1, end), entry("future", 1, eligible_at + 60 * kDay)});
        const auto plan = stream::plan_purge(eligible_at, fresh_meta, index);
        CHECK(plan.facts.would_wipe);
        CHECK(plan.kind == Plan::Kind::decline);
        // ... whereas a record within the horizon that is not yet due does.
        const auto soon = index_of({entry("old", 1, end), entry("soon", 1, eligible_at - 20 * kDay)});
        CHECK_FALSE(stream::plan_purge(eligible_at, fresh_meta, soon).facts.would_wipe);
    }
    SECTION("the reading round-trips") {
        stream::RetentionMeta meta;
        meta.present = true;
        meta.anchor_s = 12345;
        meta.declined = stream::retention::Facts{.has_expired = true, .big_step = true};
        const auto back = stream::meta_from_json(stream::meta_to_json(meta));
        CHECK(back.anchor_s == 12345);
        CHECK(back.declined == meta.declined);
        CHECK_FALSE(stream::meta_from_json(stream::meta_to_json({true, 7, std::nullopt})).declined);
    }
}
