/**
 * test_system_hardening_trace_parsers.cpp -- the PURE layer of system_hardening's `trace_sessions`
 * action (system_hardening_trace_parsers.hpp): the closed name allowlist, the row grammar and the
 * status decision. Runs on every OS; no OS call, no process, no disk beyond one committed sample.
 *
 * The central property is privacy: a session name is other software's identifier, and only a name
 * on the allowlist may reach a row or the status provenance.
 */
#include <catch2/catch_test_macros.hpp>

#include "system_hardening_trace_parsers.hpp"

#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::EtwSession;
using yuzu::agent::win::EtwSessionsRead;
using namespace yuzu::system_hardening::trace;

namespace {

EtwSession session(std::string name, std::uint32_t mode = 0, std::uint32_t lost = 0,
                   std::uint32_t rt_lost = 0, std::uint32_t buffers = 0) {
    EtwSession s;
    s.name = std::move(name);
    s.logger_mode = mode;
    s.events_lost = lost;
    s.rt_buffers_lost = rt_lost;
    s.buffers = buffers;
    return s;
}

/// A successful read by an unrestricted caller on a host whose limit is 128.
EtwSessionsRead ok_read(std::vector<EtwSession> sessions) {
    EtwSessionsRead r;
    r.status = BoundedStatus::Completed;
    r.session_count = static_cast<std::uint32_t>(sessions.size());
    r.sessions = std::move(sessions);
    r.max_loggers = 128;
    r.caller_unrestricted = true;
    return r;
}

std::vector<std::string> split(const std::string& row) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : row) {
        if (c == '|') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    out.push_back(cur);
    return out;
}

bool mentions(const TraceReport& r, std::string_view text) {
    for (const auto& row : r.rows)
        if (row.find(text) != std::string::npos)
            return true;
    return r.status.provenance.find(text) != std::string::npos;
}

} // namespace

TEST_CASE("listed_name: a built-in matches in any ASCII case and returns the table spelling",
          "[system_hardening][trace_sessions]") {
    for (const auto b : kBuiltinSessions)
        CHECK(listed_name(b) == std::string{b});
    CHECK(listed_name("EventLog-Security") == "Eventlog-Security");
    CHECK(listed_name("EVENTLOG-SECURITY") == "Eventlog-Security");
    CHECK(listed_name("nt kernel logger") == "NT Kernel Logger");
}

TEST_CASE("listed_name: a Yuzu session is its prefix and 1 to 10 digits", "[system_hardening][trace_sessions]") {
    for (const auto prefix : kYuzuSessionPrefixes) {
        const std::string name = std::string{prefix} + "4242";
        CHECK(listed_name(name) == name);
    }
    CHECK(listed_name("YuzuEchoProcEtw-1234567890") == "YuzuEchoProcEtw-1234567890");
}

TEST_CASE("listed_name refuses look-alikes", "[system_hardening][trace_sessions]") {
    for (const char* n : {"EventLog-Acme", "NT Kernel Logger2", " EventLog-System", "YuzuEchoProcEtw-",
                          "YuzuEchoProcEtw-12a", "YuzuEchoProcEtw-12345678901", "NotYuzuEchoProcEtw-1",
                          "yuzuechoprocetw-1", "YuzuAcmeEtw-1", "", "\xD0\x94iagLog"}) {
        INFO("name: " << n);
        CHECK_FALSE(listed_name(n));
    }
    CHECK_FALSE(listed_name(std::string(1024, 'a')));
}

TEST_CASE("unlisted names never reach a row or the provenance", "[system_hardening][trace_sessions]") {
    const std::vector<std::string> unlisted{"AcmeEdrTrace", "Evil|session\nrow", "EventLog-Acme",
                                            "YuzuEchoProcEtw-12a"};
    std::vector<EtwSession> sessions{session("EventLog-System", 0x98800180, 0, 0, 2),
                                     session("YuzuEchoModuleEtw-77", 0x1, 5, 6, 7)};
    for (const auto& n : unlisted)
        sessions.push_back(session(n));
    const auto r = build_trace_report(ok_read(sessions));
    for (const auto& n : unlisted)
        CHECK_FALSE(mentions(r, n));
    REQUIRE(r.rows.size() == 3); // two session rows and the summary
    CHECK(split(r.rows.back())[6] == "4"); // other_sessions == the unlisted count
}

TEST_CASE("every session row's name round-trips through listed_name; name is '-' elsewhere",
          "[system_hardening][trace_sessions]") {
    const auto r = build_trace_report(
        ok_read({session("EVENTLOG-SYSTEM"), session("Other"), session("YuzuEchoRegistryEtw-9")}));
    for (const auto& row : r.rows) {
        const auto f = split(row);
        REQUIRE(f.size() == 9);
        if (f[0] == "session")
            CHECK(listed_name(f[1]) == f[1]);
        else
            CHECK(f[1] == "-");
    }
}

TEST_CASE("golden rows: a listed session and the summary", "[system_hardening][trace_sessions]") {
    // Mode and buffers are EventLog-System as LocalSystem on the reference host (2026-11-28); 128
    // is the measured kernel limit. The counts 3 and 12 are synthetic. The mode carries
    // EVENT_TRACE_SECURE_MODE (0x80) and the top bit on purpose: it is reported unchanged, and a
    // value above 0x7fffffff must not sign-extend.
    std::vector<EtwSession> sessions{session("EventLog-System", 0x98800180u, 0, 0, 2)};
    for (int i = 0; i < 3; ++i)
        sessions.push_back(session("Other" + std::to_string(i)));
    auto read = ok_read(sessions);
    read.session_count = 12;
    const auto r = build_trace_report(read);
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[0] == "session|EventLog-System|0x98800180|0|0|2|-|-|-");
    CHECK(r.rows[1] == "summary|-|-|-|-|-|3|12|128");
    CHECK(r.status.status == YUZU_RESULT_STATUS_OK);
    CHECK(r.status.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(r.status.provenance.empty());
}

TEST_CASE("zero sessions: one summary row, OK/FULL", "[system_hardening][trace_sessions]") {
    auto read = ok_read({});
    read.max_loggers = 64;
    const auto r = build_trace_report(read);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "summary|-|-|-|-|-|0|0|64");
    CHECK(r.status.status == YUZU_RESULT_STATUS_OK);
}

TEST_CASE("ERROR_MORE_DATA: the sessions the array could not hold are never counted as unlisted",
          "[system_hardening][trace_sessions]") {
    std::vector<EtwSession> sessions;
    for (int i = 0; i < 256; ++i)
        sessions.push_back(session(i < 10 ? "YuzuEchoProcEtw-" + std::to_string(i)
                                          : "Other" + std::to_string(i)));
    auto read = ok_read(sessions);
    read.win_error = kErrorMoreData;
    read.session_count = 300;
    const auto r = build_trace_report(read);
    REQUIRE(r.rows.size() == 11);
    CHECK(r.rows.back() == "summary|-|-|-|-|-|246|300|128"); // 256 - 10, never 300 - 10
    CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(r.status.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(r.status.provenance == "trace_sessions:session_array_full");
}

TEST_CASE("a successful but restricted read is CONSTRAINED restricted_view with slots_used '-'",
          "[system_hardening][trace_sessions]") {
    // Measured shape 1: 25 sessions of which only Eventlog-Security is allowlisted.
    std::vector<EtwSession> sessions{session("Eventlog-Security", 0x188001c0, 0, 0, 2)};
    for (int i = 0; i < 24; ++i)
        sessions.push_back(session("Other" + std::to_string(i)));
    auto read = ok_read(sessions);
    read.caller_unrestricted = false;
    auto r = build_trace_report(read);
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[1] == "summary|-|-|-|-|-|24|-|128");
    CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(r.status.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(r.status.provenance == "trace_sessions:restricted_view");

    // Measured shape 2: the silent empty answer, return code 0 and no sessions.
    auto empty = ok_read({});
    empty.caller_unrestricted = false;
    r = build_trace_report(empty);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "summary|-|-|-|-|-|0|-|128");
    CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(r.status.provenance == "trace_sessions:restricted_view");

    // A full array as well: both tokens, and slots_used stays '-' whatever session_count says.
    read.win_error = kErrorMoreData;
    read.session_count = 300;
    r = build_trace_report(read);
    CHECK(split(r.rows.back())[7] == "-");
    CHECK(r.status.provenance == "trace_sessions:session_array_full,trace_sessions:restricted_view");

    // A completed successful read with the flag at its default is never OK.
    EtwSessionsRead dflt;
    dflt.status = BoundedStatus::Completed;
    CHECK(build_trace_report(dflt).status.status == YUZU_RESULT_STATUS_CONSTRAINED);
}

TEST_CASE("restricted_view is absent when a stronger cause stands", "[system_hardening][trace_sessions]") {
    auto read = ok_read({});
    read.caller_unrestricted = false;
    read.win_error = 5;
    CHECK(build_trace_report(read).status.provenance == "trace_sessions:access_denied");
    read.win_error = 0;
    read.status = BoundedStatus::TimedOut;
    CHECK(build_trace_report(read).status.provenance == "trace_sessions:deadline_exceeded");
}

TEST_CASE("ERROR_ACCESS_DENIED: one dashed summary row, PERMISSION_DENIED", "[system_hardening][trace_sessions]") {
    auto read = ok_read({session("EventLog-System")});
    read.win_error = 5;
    const auto r = build_trace_report(read);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "summary|-|-|-|-|-|-|-|-");
    CHECK(r.status.status == YUZU_RESULT_STATUS_PERMISSION_DENIED);
    CHECK(r.status.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(r.status.provenance == "trace_sessions:access_denied");
}

TEST_CASE("any other Win32 error is CONSTRAINED with its number", "[system_hardening][trace_sessions]") {
    for (const std::uint32_t err : {87u, 120u}) {
        auto read = ok_read({});
        read.win_error = err;
        const auto r = build_trace_report(read);
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "summary|-|-|-|-|-|-|-|-");
        CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(r.status.provenance == "trace_sessions:win32_" + std::to_string(err));
    }
}

TEST_CASE("a read that did not complete gives no session row even when sessions is populated",
          "[system_hardening][trace_sessions]") {
    const std::pair<BoundedStatus, std::string_view> cases[] = {
        {BoundedStatus::TimedOut, "trace_sessions:deadline_exceeded"},
        {BoundedStatus::Rejected, "trace_sessions:deadline_exceeded"},
        {BoundedStatus::Busy, "trace_sessions:call_in_progress"},
        {BoundedStatus::Abandoned, "trace_sessions:abandoned_call_pending"},
    };
    for (const auto& [status, token] : cases) {
        auto read = ok_read({session("EventLog-System")});
        read.status = status;
        const auto r = build_trace_report(read);
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "summary|-|-|-|-|-|-|-|-");
        CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(r.status.provenance == token);
    }
}

TEST_CASE("a failed limit query leaves slots_max '-' and adds its token", "[system_hardening][trace_sessions]") {
    auto read = ok_read({session("DiagLog")});
    read.max_loggers_error = 1;
    read.max_loggers = 0;
    auto r = build_trace_report(read);
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[1] == "summary|-|-|-|-|-|0|1|-");
    CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(r.status.provenance == "slots_max:win32_1");

    read.win_error = kErrorMoreData;
    r = build_trace_report(read);
    CHECK(r.status.provenance == "trace_sessions:session_array_full,slots_max:win32_1");

    // A query that answered a zero limit is no limit: same dash, same token with n == 0.
    read = ok_read({session("DiagLog")});
    read.max_loggers = 0;
    r = build_trace_report(read);
    CHECK(r.rows[1] == "summary|-|-|-|-|-|0|1|-");
    CHECK(r.status.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(r.status.provenance == "slots_max:win32_0");
}

TEST_CASE("slots_used is never below the sessions returned", "[system_hardening][trace_sessions]") {
    auto read = ok_read({session("Other0"), session("Other1"), session("DiagLog")});
    read.session_count = 1;
    const auto r = build_trace_report(read);
    CHECK(r.rows.back() == "summary|-|-|-|-|-|2|3|128");
}

TEST_CASE("the committed Windows sample names only allowlisted sessions",
          "[system_hardening][trace_sessions]") {
    // Never skips on a missing sample. The trace_sessions block is absent until the Windows
    // capture is committed; once present it must hold exactly one summary row.
    const fs::path p = fs::path(YUZU_PLUGIN_SRC_DIR) / "system_hardening" / "docs" / "samples" / "windows.txt";
    REQUIRE(fs::exists(p));
    std::ifstream in(p);
    std::string line;
    bool in_block = false;
    int summaries = 0;
    int sessions = 0;
    while (std::getline(in, line)) {
        if (line.rfind("== action=", 0) == 0) {
            in_block = (line == "== action=trace_sessions");
            continue;
        }
        if (line.rfind("[result_status]", 0) == 0) {
            in_block = false;
            continue;
        }
        if (!in_block)
            continue;
        const auto f = split(line);
        REQUIRE(f.size() == 9);
        if (f[0] == "session") {
            ++sessions;
            INFO("name: " << f[1]);
            CHECK(listed_name(f[1]) == f[1]);
        } else if (f[0] == "summary") {
            ++summaries;
        }
    }
    CHECK((sessions == 0 || summaries == 1));
    CHECK(summaries <= 1);
}
