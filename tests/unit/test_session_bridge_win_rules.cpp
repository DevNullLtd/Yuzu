/**
 * test_session_bridge_win_rules.cpp -- the pure rules of the Windows session backend
 * (session_bridge_win_rules.hpp, service_sid in session_bridge.cpp). No Windows type is used, so
 * every case runs on every OS; the shell that makes the OS calls is session_bridge_win.cpp.
 */

#include <catch2/catch_test_macros.hpp>

#include "session_bridge_win_rules.hpp"

#include <string>
#include <utility>

using namespace yuzu::agent;
using yuzu::agent::win::AccountSid;
using yuzu::agent::win::AccountSidsRead;
using yuzu::agent::win::RegKeyValues;
using yuzu::agent::win::RegRead;
using yuzu::agent::win::RegValue;
using yuzu::agent::win::WtsSession;
using yuzu::agent::win::WtsSessionsRead;

namespace {

constexpr const char* kSidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr const char* kSidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
constexpr const char* kSidC = "S-1-5-21-1111111111-2222222222-3333333333-1003";

WtsSession active(std::uint32_t id, std::string domain, std::string user) {
    return {id, win::kWtsActive, "Console", std::move(user), std::move(domain), {}};
}

WtsSessionsRead wts_of(std::vector<WtsSession> sessions) {
    WtsSessionsRead r;
    r.status = BoundedStatus::Completed;
    r.enumerated = true;
    r.sessions = std::move(sessions);
    return r;
}

AccountSidsRead sids_of(std::vector<AccountSid> entries) {
    AccountSidsRead r;
    r.status = BoundedStatus::Completed;
    r.entries = std::move(entries);
    return r;
}

AccountSid sid_entry(std::string account, std::string sid, std::uint32_t use = win::kSidTypeUser,
                     std::uint32_t error = 0) {
    return {std::move(account), std::move(sid), use, error};
}

RegValue reg_value(std::string_view name, std::string text) {
    RegValue v;
    v.name = std::string{name};
    v.present = true;
    v.type = 1; // REG_SZ
    v.text = std::move(text);
    return v;
}

RegValue reg_absent(std::string_view name) {
    RegValue v;
    v.name = std::string{name};
    v.win_error = 2;
    return v;
}

RegKeyValues reg_child(std::string name, std::string sid, std::string sam) {
    RegKeyValues k;
    k.child = std::move(name);
    k.values.push_back(reg_value(kRegValueUserSid, std::move(sid)));
    k.values.push_back(reg_value(kRegValueSamUser, std::move(sam)));
    return k;
}

RegKeyValues reg_empty_child(std::string name) {
    RegKeyValues k;
    k.child = std::move(name);
    k.values.push_back(reg_absent(kRegValueUserSid));
    k.values.push_back(reg_absent(kRegValueSamUser));
    return k;
}

RegRead reg_of(std::vector<RegKeyValues> keys) {
    RegRead r;
    r.status = BoundedStatus::Completed;
    r.keys = std::move(keys);
    return r;
}

const WtsSessionsRead kWtsRefused = [] {
    WtsSessionsRead r;
    r.status = BoundedStatus::TimedOut;
    return r;
}();

} // namespace

TEST_CASE("valid_sid_string accepts SIDs and refuses anything that could add an ACE",
          "[session_bridge][win_rules]") {
    CHECK(valid_sid_string(kSidA));
    CHECK(valid_sid_string("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
    CHECK(valid_sid_string("S-1-5-18"));
    CHECK_FALSE(valid_sid_string(""));
    CHECK_FALSE(valid_sid_string("S-1-"));
    CHECK_FALSE(valid_sid_string("S-1-5-18)"));
    CHECK_FALSE(valid_sid_string("S-1-5-18;"));
    CHECK_FALSE(valid_sid_string("S-1-5-18)(A;;GA;;;WD"));
    CHECK_FALSE(valid_sid_string("S-1-5-ab"));
    CHECK_FALSE(valid_sid_string("S-1-5--18"));
    CHECK_FALSE(valid_sid_string("S-1-5-18-"));
    CHECK_FALSE(valid_sid_string("s-1-5-18"));
    CHECK_FALSE(valid_sid_string("S-1-5-18 "));
    CHECK(valid_sid_string("S-1-" + std::string(kMaxSidStringBytes - 4, '7')));
    CHECK_FALSE(valid_sid_string("S-1-" + std::string(kMaxSidStringBytes - 3, '7')));
}

TEST_CASE("pipe_sddl: the daemon owns the pipe and the user cannot add an instance",
          "[session_bridge][win_rules]") {
    const auto sddl = pipe_sddl(kSidA, kSidB);
    REQUIRE(sddl.has_value());
    CHECK(*sddl == std::string{"O:"} + kSidA + "D:P(A;;GA;;;" + kSidA + ")(A;;0x12008b;;;" + kSidB +
                       ")");
    // FILE_CREATE_PIPE_INSTANCE is FILE_APPEND_DATA (0x4): the user's mask must not carry it.
    CHECK((kPipeUserAccess & 0x4u) == 0);
    CHECK(kPipeUserAccess == 0x12008bu);
    CHECK_FALSE(pipe_sddl(kSidA, "S-1-5-21-1)(A;;GA;;;WD").has_value());
    CHECK_FALSE(pipe_sddl("not a sid", kSidB).has_value());
    CHECK_FALSE(pipe_sddl(kSidA, "").has_value());
}

TEST_CASE("task_sddl grants SYSTEM and Administrators full control and the service read and execute",
          "[session_bridge][win_rules]") {
    const auto sddl = task_sddl(kSidC);
    REQUIRE(sddl.has_value());
    CHECK(*sddl == std::string{"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;"} + kSidC + ")");
    CHECK(valid_task_sddl(*sddl));
    CHECK_FALSE(task_sddl("S-1-5-80-1;").has_value());
    CHECK_FALSE(valid_task_sddl(""));
    CHECK_FALSE(valid_task_sddl("D:P(A;;FA;;;SY) "));
    CHECK_FALSE(valid_task_sddl("D:P(A;;FA;;;\"SY)"));
    CHECK_FALSE(valid_task_sddl("O:SYD:P(A;;FA;;;SY)")); // not a descriptor that starts with a DACL
}

TEST_CASE("valid_pipe_suffix takes exactly 32 lower-case hex characters",
          "[session_bridge][win_rules]") {
    CHECK(valid_pipe_suffix("0123456789abcdef0123456789abcdef"));
    CHECK_FALSE(valid_pipe_suffix("0123456789ABCDEF0123456789ABCDEF"));
    CHECK_FALSE(valid_pipe_suffix("0123456789abcdef0123456789abcde"));
    CHECK_FALSE(valid_pipe_suffix("0123456789abcdef0123456789abcdef0"));
    CHECK_FALSE(valid_pipe_suffix("..\\0123456789abcdef0123456789abcd"));
    CHECK_FALSE(valid_pipe_suffix("0123456789abcdef0123456789abcd/f"));
    CHECK_FALSE(valid_pipe_suffix("0123456789abcdef0123456789abcd.f"));
    CHECK_FALSE(valid_pipe_suffix(""));
}

TEST_CASE("accepted_pipe_owner is LocalSystem or the service SID and nothing else",
          "[session_bridge][win_rules]") {
    const std::string service = service_sid("YuzuAgent");
    REQUIRE(valid_sid_string(service));
    CHECK(accepted_pipe_owner("S-1-5-18", service));
    CHECK(accepted_pipe_owner(service, service));
    CHECK_FALSE(accepted_pipe_owner("S-1-5-32-544", service)); // Administrators
    CHECK_FALSE(accepted_pipe_owner(kSidA, service));          // a user
    CHECK_FALSE(accepted_pipe_owner("", service));
    CHECK_FALSE(accepted_pipe_owner(service, "")); // no service SID known: LocalSystem only
    CHECK(accepted_pipe_owner("S-1-5-18", ""));
}

TEST_CASE("service_sid derives the well-known value and ignores case",
          "[session_bridge][win_rules]") {
    constexpr const char* kTrustedInstaller =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    CHECK(service_sid("TrustedInstaller") == kTrustedInstaller);
    CHECK(service_sid("trustedinstaller") == kTrustedInstaller);
    CHECK(service_sid("TRUSTEDINSTALLER") == kTrustedInstaller);
    CHECK(service_sid("YuzuAgent") == "S-1-5-80-2903474840-3696217461-2845822497-241647029-1415359529");
    CHECK(service_sid("").empty());
    CHECK(service_sid("Dienst\xC3\xA4").empty()); // not ASCII: not derived
}

TEST_CASE("resolve_sessions with a usable session list keeps every active user",
          "[session_bridge][win_rules]") {
    SECTION("active sessions only; a disconnected one is skipped") {
        WtsSession disconnected = active(3, "CORP", "kdoe");
        disconnected.state = win::kWtsDisconnected;
        const auto r = resolve_sessions(
            wts_of({active(1, "CORP", "jsmith"), disconnected, {0, win::kWtsActive, "Services", "", "", {}}}),
            sids_of({sid_entry("CORP\\jsmith", kSidA)}), RegRead{});
        CHECK(r.state == ListingState::usable);
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].session_id == 1);
        CHECK(r.targets[0].account == "CORP\\jsmith");
        CHECK(r.targets[0].user_sid == kSidA);
    }

    SECTION("a truncated list is too many, with no target") {
        auto wts = wts_of({active(1, "CORP", "jsmith")});
        wts.truncated = true;
        const auto r = resolve_sessions(wts, sids_of({sid_entry("CORP\\jsmith", kSidA)}), RegRead{});
        CHECK(r.state == ListingState::too_many);
        CHECK(r.targets.empty());
    }

    SECTION("a session without a lookup answer takes the SID of its registry row") {
        const auto r = resolve_sessions(
            wts_of({active(1, "CORP", "jsmith")}), sids_of({sid_entry("CORP\\jsmith", "", 0, 1332)}),
            reg_of({reg_child("1", kSidA, "corp\\JSMITH")}));
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].user_sid == kSidA);
    }

    SECTION("V2-P1: a user whose lookup failed and who has no registry row stays, unresolved") {
        const auto r = resolve_sessions(
            wts_of({active(1, "CORP", "jsmith"), active(2, "CORP", "kdoe")}),
            sids_of({sid_entry("CORP\\jsmith", kSidA), sid_entry("CORP\\kdoe", "", 0, 1332)}),
            RegRead{});
        CHECK(r.state == ListingState::usable);
        REQUIRE(r.targets.size() == 2);
        CHECK(r.targets[0].user_sid == kSidA);
        CHECK(r.targets[1].account == "CORP\\kdoe");
        CHECK(r.targets[1].user_sid.empty());
    }

    SECTION("a SID of another kind does not resolve the account, the registry row does") {
        const auto r = resolve_sessions(
            wts_of({active(1, "CORP", "jsmith")}),
            sids_of({sid_entry("CORP\\jsmith", kSidB, /*SidTypeGroup*/ 2)}),
            reg_of({reg_child("1", kSidA, "CORP\\jsmith")}));
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].user_sid == kSidA);
    }

    SECTION("a registry row for another account does not resolve this one") {
        const auto r = resolve_sessions(
            wts_of({active(1, "CORP", "jsmith")}), sids_of({sid_entry("CORP\\jsmith", "", 0, 1332)}),
            reg_of({reg_child("1", kSidB, "CORP\\kdoe")}));
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].user_sid.empty());
    }

    SECTION("a SID read that did not complete resolves nobody by lookup") {
        AccountSidsRead sids = sids_of({sid_entry("CORP\\jsmith", kSidA)});
        sids.status = BoundedStatus::TimedOut;
        const auto r = resolve_sessions(wts_of({active(1, "CORP", "jsmith")}), sids, RegRead{});
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].user_sid.empty());
    }

    SECTION("a registry row that is not usable is not used, though the list still is") {
        RegRead reg = reg_of({reg_child("1", kSidA, "CORP\\jsmith")});
        reg.win_error = 5;
        const auto r = resolve_sessions(wts_of({active(1, "CORP", "jsmith")}), AccountSidsRead{}, reg);
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].user_sid.empty());
    }

    SECTION("a SID that fails the SDDL check is not taken from the lookup") {
        const auto r = resolve_sessions(wts_of({active(1, "CORP", "jsmith")}),
                                        sids_of({sid_entry("CORP\\jsmith", "S-1-5-18)(A;;GA;;;WD")}),
                                        RegRead{});
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].user_sid.empty());
    }

    SECTION("a session with no domain is named by its user alone") {
        const auto r = resolve_sessions(wts_of({active(1, "", "jsmith")}),
                                        sids_of({sid_entry("jsmith", kSidA)}), RegRead{});
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].account == "jsmith");
        CHECK(r.targets[0].user_sid == kSidA);
    }
}

TEST_CASE("resolve_sessions without a session list uses the registry only when it is whole",
          "[session_bridge][win_rules]") {
    const AccountSidsRead no_sids;

    SECTION("usable rows become targets, named by their own user") {
        const auto r = resolve_sessions(kWtsRefused, no_sids,
                                        reg_of({reg_child("2", kSidB, "CORP\\kdoe"),
                                                reg_child("1", kSidA, "CORP\\jsmith")}));
        CHECK(r.state == ListingState::usable);
        REQUIRE(r.targets.size() == 2);
        CHECK(r.targets[0].session_id == 2);
        CHECK(r.targets[0].user_sid == kSidB);
        CHECK(r.targets[1].account == "CORP\\jsmith");
    }

    SECTION("a child with a name that is not a session id is skipped") {
        const auto r = resolve_sessions(kWtsRefused, no_sids,
                                        reg_of({reg_child("Default", kSidB, "CORP\\kdoe"),
                                                reg_child("1", kSidA, "CORP\\jsmith")}));
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].session_id == 1);
    }

    SECTION("a child whose values are absent is a session with nobody signed in") {
        const auto r = resolve_sessions(kWtsRefused, no_sids,
                                        reg_of({reg_empty_child("0"), reg_child("1", kSidA, "CORP\\jsmith")}));
        CHECK(r.state == ListingState::usable);
        REQUIRE(r.targets.size() == 1);
        CHECK(r.targets[0].session_id == 1);
    }

    SECTION("an unreadable child makes the whole listing unavailable") {
        auto bad_sid = reg_child("2", "S-1-5-21-1)(A;;GA;;;WD", "CORP\\kdoe");
        auto bad_name = reg_child("3", kSidB, std::string{"CORP\\k\x01"} + "doe");
        auto long_name = reg_child("4", kSidB, std::string(kMaxSamUserBytes + 1, 'k'));
        auto child_error = reg_child("5", kSidB, "CORP\\kdoe");
        child_error.win_error = 5;
        auto value_error = reg_child("6", kSidB, "CORP\\kdoe");
        value_error.values[0].present = false;
        value_error.values[0].win_error = 5;
        auto half_absent = reg_child("7", kSidB, "CORP\\kdoe");
        half_absent.values[1] = reg_absent(kRegValueSamUser);
        for (auto* bad : {&bad_sid, &bad_name, &long_name, &child_error, &value_error, &half_absent}) {
            const auto r = resolve_sessions(
                kWtsRefused, no_sids, reg_of({reg_child("1", kSidA, "CORP\\jsmith"), *bad}));
            CHECK(r.state == ListingState::unavailable);
            CHECK(r.targets.empty());
        }
    }

    SECTION("a registry read that failed, was cut or did not complete is unavailable") {
        RegRead cut = reg_of({reg_child("1", kSidA, "CORP\\jsmith")});
        cut.truncated = true;
        RegRead errored = reg_of({reg_child("1", kSidA, "CORP\\jsmith")});
        errored.win_error = 5;
        RegRead timed_out = reg_of({reg_child("1", kSidA, "CORP\\jsmith")});
        timed_out.status = BoundedStatus::TimedOut;
        for (const auto& reg : {cut, errored, timed_out})
            CHECK(resolve_sessions(kWtsRefused, no_sids, reg).state == ListingState::unavailable);
    }

    SECTION("both sources empty is unavailable, never an empty list that reads as nobody") {
        CHECK(resolve_sessions(kWtsRefused, no_sids, RegRead{}).state == ListingState::unavailable);
        CHECK(resolve_sessions(kWtsRefused, no_sids, reg_of({})).state == ListingState::unavailable);
        CHECK(resolve_sessions(kWtsRefused, no_sids, reg_of({reg_empty_child("1")})).state ==
              ListingState::unavailable);
    }

    SECTION("a session list that completed without enumerating is not usable either") {
        WtsSessionsRead not_enumerated;
        not_enumerated.status = BoundedStatus::Completed;
        not_enumerated.win_error = 120;
        const auto r = resolve_sessions(not_enumerated, no_sids,
                                        reg_of({reg_child("1", kSidA, "CORP\\jsmith")}));
        CHECK(r.state == ListingState::usable);
        REQUIRE(r.targets.size() == 1); // from the registry
    }

    SECTION("a stale row still yields a target whose pipe access list names that user") {
        const auto r = resolve_sessions(kWtsRefused, no_sids,
                                        reg_of({reg_child("1", kSidA, "CORP\\jsmith")}));
        REQUIRE(r.targets.size() == 1);
        const auto sddl = pipe_sddl(kSidC, r.targets[0].user_sid);
        REQUIRE(sddl.has_value());
        CHECK(sddl->ends_with(std::string{";;;"} + kSidA + ")"));
    }
}

TEST_CASE("registry_needed asks for the registry only when the lookup left someone out",
          "[session_bridge][win_rules]") {
    const auto wts = wts_of({active(1, "CORP", "jsmith"), active(2, "CORP", "kdoe")});
    const auto both = sids_of({sid_entry("CORP\\jsmith", kSidA), sid_entry("CORP\\kdoe", kSidB)});

    CHECK_FALSE(registry_needed(wts, both));
    CHECK(registry_needed(wts, sids_of({sid_entry("CORP\\jsmith", kSidA)})));
    CHECK(registry_needed(wts, sids_of({sid_entry("CORP\\jsmith", kSidA),
                                        sid_entry("CORP\\kdoe", "", 0, 1332)})));
    CHECK(registry_needed(wts, sids_of({sid_entry("CORP\\jsmith", kSidA),
                                        sid_entry("CORP\\kdoe", kSidB, /*SidTypeGroup*/ 2)})));
    AccountSidsRead timed_out = both;
    timed_out.status = BoundedStatus::TimedOut;
    CHECK(registry_needed(wts, timed_out));
    CHECK(registry_needed(kWtsRefused, both)); // no session list: the registry is the source

    auto cut = wts;
    cut.truncated = true;
    CHECK_FALSE(registry_needed(cut, AccountSidsRead{})); // too many, whatever the registry says

    // Nobody signed in: nothing to look up, nothing to read.
    CHECK_FALSE(registry_needed(wts_of({{0, win::kWtsActive, "Services", "", "", {}}}), AccountSidsRead{}));
}
