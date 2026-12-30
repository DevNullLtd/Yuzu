/**
 * test_windows_updates_parsers.cpp — pure windows_updates parse/format
 * helpers (windows_updates_parsers.hpp, Wave 2/3 windows_updates migration).
 *
 * The run_bounded_subprocess calls and the Windows COM/WMI plumbing are the
 * impure shell; the shell-output text formats and the WMI/WUA result shapes
 * are header-pure and pinned here on every host (the discovery_parsers.hpp
 * pattern).
 */

#include "windows_updates_parsers.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::windows_updates;

// ── format_update_rows ──────────────────────────────────────────────────────

TEST_CASE("format_update_rows: empty input yields empty output", "[windows_updates]") {
    CHECK(format_update_rows({}).empty());
}

TEST_CASE("format_update_rows: populated severity", "[windows_updates]") {
    auto out = format_update_rows({UpdateRow{"2026-08 Cumulative Update", "Critical"}});
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|2026-08 Cumulative Update|Critical");
}

TEST_CASE("format_update_rows: empty severity still emits a trailing field",
          "[windows_updates]") {
    auto out = format_update_rows({UpdateRow{"Definition Update for Windows Defender", ""}});
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|Definition Update for Windows Defender|");
}

TEST_CASE("format_update_rows: several updates, mixed severities", "[windows_updates]") {
    auto out = format_update_rows({
        UpdateRow{"Update A", "Important"},
        UpdateRow{"Update B", ""},
        UpdateRow{"Update C", "Moderate"},
    });
    REQUIRE(out.size() == 3);
    CHECK(out[0] == "available|Update A|Important");
    CHECK(out[1] == "available|Update B|");
    CHECK(out[2] == "available|Update C|Moderate");
}

// ── classify_wmi_error ───────────────────────────────────────────────────────

TEST_CASE("classify_wmi_error: com_init_failed is UNAVAILABLE", "[windows_updates]") {
    auto s = classify_wmi_error("com_init_failed");
    CHECK(s.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(s.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(s.provenance == "wmi_bounded:com_init_failed");
}

TEST_CASE("classify_wmi_error: wbem_locator_failed is UNAVAILABLE", "[windows_updates]") {
    CHECK(classify_wmi_error("wbem_locator_failed").status == YUZU_RESULT_STATUS_UNAVAILABLE);
}

TEST_CASE("classify_wmi_error: wmi_connect_failed_<hr> is UNAVAILABLE", "[windows_updates]") {
    auto s = classify_wmi_error("wmi_connect_failed_0x80041002");
    CHECK(s.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(s.provenance == "wmi_bounded:wmi_connect_failed_0x80041002");
}

TEST_CASE("classify_wmi_error: wmi_query_failed_<hr> is CONSTRAINED", "[windows_updates]") {
    auto s = classify_wmi_error("wmi_query_failed_0x80041017");
    CHECK(s.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(s.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}

TEST_CASE("classify_wmi_error: wmi_next_timeout is CONSTRAINED", "[windows_updates]") {
    CHECK(classify_wmi_error("wmi_next_timeout").status == YUZU_RESULT_STATUS_CONSTRAINED);
}

TEST_CASE("classify_wmi_error: wmi_deadline_exceeded is CONSTRAINED", "[windows_updates]") {
    CHECK(classify_wmi_error("wmi_deadline_exceeded").status == YUZU_RESULT_STATUS_CONSTRAINED);
}

TEST_CASE("classify_wmi_error: wmi_next_failed_<hr> is CONSTRAINED", "[windows_updates]") {
    CHECK(classify_wmi_error("wmi_next_failed_0x8004100e").status ==
          YUZU_RESULT_STATUS_CONSTRAINED);
}

TEST_CASE("classify_wmi_error: an unrecognised token falls to the CONSTRAINED middle ground",
          "[windows_updates]") {
    auto s = classify_wmi_error("some_future_error_shape");
    CHECK(s.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(s.provenance == "wmi_bounded:some_future_error_shape");
}

TEST_CASE("parse_apt_list_line: standard apt list row", "[windows_updates]") {
    auto e = parse_apt_list_line("bash/stable 5.1-2+b3 amd64 [installed]");
    REQUIRE(e.has_value());
    CHECK(e->name == "bash");
    CHECK(e->version == "5.1-2+b3");
}

TEST_CASE("parse_apt_list_line: Listing header is rejected", "[windows_updates]") {
    CHECK_FALSE(parse_apt_list_line("Listing... Done").has_value());
}

TEST_CASE("parse_apt_list_line: no slash or no space is rejected", "[windows_updates]") {
    CHECK_FALSE(parse_apt_list_line("garbage").has_value());
}

TEST_CASE("parse_apt_upgradable: only matching rows are emitted, no fallback",
          "[windows_updates]") {
    auto out = parse_apt_upgradable({
        "Listing... Done",
        "curl/stable 7.88.1-2 amd64 [upgradable from: 7.87.0-1]",
        "not-a-normal-line",
    });
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|curl|7.88.1-2");
}

TEST_CASE("parse_apt_upgradable: nothing matching yields empty (triggers the yum fallback)",
          "[windows_updates]") {
    CHECK(parse_apt_upgradable({"Listing... Done"}).empty());
}

// ── parse_yum_checkupdate ────────────────────────────────────────────────────

TEST_CASE("parse_yum_checkupdate: Loaded/Loading banner lines are dropped",
          "[windows_updates]") {
    auto out = parse_yum_checkupdate({
        "Loaded plugins: fastestmirror",
        "Loading mirror speeds from cached hostfile",
        "bash.x86_64  4.4.20-4.el8  BaseOS",
    });
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|bash.x86_64  4.4.20-4.el8  BaseOS");
}

TEST_CASE("parse_yum_checkupdate: empty input", "[windows_updates]") {
    CHECK(parse_yum_checkupdate({}).empty());
}

// ── parse_softwareupdate_list ────────────────────────────────────────────────

TEST_CASE("parse_softwareupdate_list: bullet-trimmed data line", "[windows_updates]") {
    auto out = parse_softwareupdate_list({"   * Label: macOS Update-1.0"});
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|Label: macOS Update-1.0");
}

TEST_CASE("parse_softwareupdate_list: banner and status lines are dropped",
          "[windows_updates]") {
    auto out = parse_softwareupdate_list({
        "Software Update Tool",
        "Finding available software",
        "No new software available.",
        "   * Label: macOS Update-1.0",
    });
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|Label: macOS Update-1.0");
}

TEST_CASE("parse_softwareupdate_list: an all-whitespace/asterisk line is not cleared "
          "(verbatim legacy quirk)",
          "[windows_updates]") {
    // find_first_not_of(" \t*") returns npos for this line, so the original
    // parser left `trimmed` as the full input line unchanged rather than
    // clearing it -- it is neither empty nor prefix-matched by any of the
    // skip checks, so it survives to the output as-is. Preserved verbatim by
    // this migration, not introduced by it.
    auto out = parse_softwareupdate_list({"   ***   "});
    REQUIRE(out.size() == 1);
    CHECK(out[0] == "available|   ***   ");
}

TEST_CASE("parse_softwareupdate_list: empty input", "[windows_updates]") {
    CHECK(parse_softwareupdate_list({}).empty());
}

// ── ISO dates ───────────────────────────────────────────────────────────────

TEST_CASE("iso_utc: a fixed instant, the epoch and the out-of-range cases", "[windows_updates]") {
    CHECK(iso_utc(1796126400) == "2026-12-01T12:00:00Z");
    CHECK(iso_utc(0) == "1970-01-01T00:00:00Z");
    CHECK(iso_utc(kMaxIsoUnix) == "9999-12-31T23:59:59Z");
    CHECK(iso_utc(-1) == "-");
    CHECK(iso_utc(kMaxIsoUnix + 1) == "-");
}

TEST_CASE("ole_date_to_unix: the 1899-12-30 epoch, a fractional day, out-of-range values",
          "[windows_updates]") {
    // 46357 days after 1899-12-30 is 2026-12-01; a 1900-01-01 epoch would read it as 2026-12-03.
    REQUIRE(ole_date_to_unix(46357.0).has_value());
    CHECK(iso_utc(*ole_date_to_unix(46357.0)) == "2026-12-01T00:00:00Z");
    CHECK(iso_utc(*ole_date_to_unix(46357.5)) == "2026-12-01T12:00:00Z");
    CHECK(*ole_date_to_unix(25569.0) == 0);
    CHECK_FALSE(ole_date_to_unix(0.0).has_value());
    CHECK_FALSE(ole_date_to_unix(-5.0).has_value());
    CHECK_FALSE(ole_date_to_unix(1e12).has_value());
    CHECK_FALSE(ole_date_to_unix(std::nan("")).has_value());
}

TEST_CASE("qfe_date_iso: M/D/YYYY is month first, an impossible day is refused",
          "[windows_updates]") {
    CHECK(qfe_date_iso("9/1/2026") == "2026-09-01");
    CHECK(qfe_date_iso("12/31/2026") == "2026-12-31");
    CHECK(qfe_date_iso("13/1/2026") == "-");
    CHECK(qfe_date_iso("2/30/2026") == "-");
    CHECK(qfe_date_iso("0/5/2026") == "-");
    CHECK(qfe_date_iso("9/1/26") == "-");
    CHECK(qfe_date_iso("9/1/1969") == "-");
}

TEST_CASE("qfe_date_iso: a 16-digit hex FILETIME, a trailing CR, free text and empty",
          "[windows_updates]") {
    CHECK(qfe_date_iso("01DCAB949BB34980") == "2026-03-04T05:06:07Z");
    CHECK(qfe_date_iso("9/1/2026\r") == "2026-09-01");
    CHECK(qfe_date_iso("0000000000000000") == "-");
    CHECK(qfe_date_iso("01DCAB949BB3498G") == "-");
    CHECK(qfe_date_iso("yesterday") == "-");
    CHECK(qfe_date_iso("") == "-");
}

TEST_CASE("kb_from_title: present, absent, at the end of the text, KB without digits",
          "[windows_updates]") {
    CHECK(kb_from_title("2026-09 Cumulative Update for Windows 11 (KB5043080)") == "KB5043080");
    CHECK(kb_from_title("Definition Update") == "");
    CHECK(kb_from_title("Update KB123") == "KB123");
    CHECK(kb_from_title("Update kb123") == "KB123"); // the form the QFE ids are compared in
    CHECK(kb_from_title("KB then KB777 and KB888") == "KB777");
    CHECK(kb_from_title("Tools SDKB2019 update").empty()); // inside a word
    CHECK(kb_from_title("SDKB2019 servicing (KB7)") == "KB7");
    CHECK(kb_from_title("abc_kb123xyz").empty()); // the digits run into a word
    CHECK(kb_from_title("KB12a then KB34") == "KB34");
    CHECK(kb_from_title("") == "");
}

// ── installed rows, Windows merge ───────────────────────────────────────────

namespace {

using yuzu::agent::BoundedStatus;
using yuzu::agent::win::UpdateHistoryEntry;
using yuzu::agent::win::UpdateHistoryRead;
using yuzu::agent::win::UpdateHistoryStage;

/// An answer that is OK and complete, so the plugin sets no status for it.
void check_plain(const InstalledAnswer& a) {
    CHECK(a.status == YUZU_RESULT_STATUS_OK);
    CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_FULL);
}

// 46357 = 2026-12-01 in OLE days; operation 1 = installation, result 2 = succeeded.
UpdateHistoryEntry entry(std::string title, std::string id, double date = 46357.5,
                         std::uint32_t op = 1, std::uint32_t result = 2) {
    return {std::move(title), std::move(id), date, op, result};
}

UpdateHistoryRead history_of(std::vector<UpdateHistoryEntry> entries) {
    UpdateHistoryRead h;
    h.status = BoundedStatus::Completed;
    h.entries = std::move(entries);
    return h;
}

UpdateHistoryRead history_failed(UpdateHistoryStage stage, std::int32_t hr) {
    UpdateHistoryRead h;
    h.status = BoundedStatus::Completed;
    h.stage = stage;
    h.hresult = hr;
    return h;
}

QfeRead qfe_of(std::vector<HotfixRow> rows) {
    QfeRead q;
    q.rows = std::move(rows);
    return q;
}

} // namespace

TEST_CASE("history_rows keeps successful installations only and falls back to the update id",
          "[windows_updates]") {
    const auto rows = history_rows({
        entry("Cumulative Update (KB5043080)", "id-a"),
        entry("Defender definitions", "id-b", 46357.0, 1, 3),      // succeeded with errors: kept
        entry("Failed Update (KB1)", "id-c", 46357.0, 1, 4),       // failed
        entry("Aborted Update (KB2)", "id-d", 46357.0, 1, 5),      // aborted
        entry("Removed Update (KB3)", "id-e", 46357.0, 2, 2),      // uninstallation
        entry("", "", 0.0),                                         // no title, no id, no date
    });
    REQUIRE(rows.size() == 3);
    CHECK(format_installed_row(rows[0]) ==
          "update|KB5043080|Cumulative Update (KB5043080)|2026-12-01T12:00:00Z|wua_history");
    CHECK(format_installed_row(rows[1]) ==
          "update|id-b|Defender definitions|2026-12-01T00:00:00Z|wua_history");
    CHECK(format_installed_row(rows[2]) == "update|-||-|wua_history");
}

TEST_CASE("installed_answer_windows: a QFE row whose KB the history carries is dropped",
          "[windows_updates]") {
    const auto a = installed_answer_windows(
        history_of({entry("Update (KB1)", "id-1")}),
        qfe_of({HotfixRow{"kb1", "Update", "9/1/2026"}, HotfixRow{"KB2", "Security Update", "9/2/2026"}}));
    check_plain(a);
    REQUIRE(a.lines.size() == 2);
    CHECK(a.lines[0] == "update|KB1|Update (KB1)|2026-12-01T12:00:00Z|wua_history");
    CHECK(a.lines[1] == "update|KB2|Security Update|2026-09-02|qfe");
}

TEST_CASE("installed_answer_windows: one failed source keeps the other's rows and names the failure",
          "[windows_updates]") {
    const auto hist_down = installed_answer_windows(
        history_failed(UpdateHistoryStage::query, static_cast<std::int32_t>(0x80070005u)),
        qfe_of({HotfixRow{"KB2", "Security Update", "9/2/2026"}}));
    CHECK(hist_down.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(hist_down.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(hist_down.provenance == "windows_updates:wua_history:query_hresult_80070005");
    REQUIRE(hist_down.lines.size() == 1);
    CHECK(hist_down.lines[0] == "update|KB2|Security Update|2026-09-02|qfe");

    QfeRead qfe_down;
    qfe_down.error = "wmi_next_timeout";
    const auto wmi_down = installed_answer_windows(history_of({entry("Update (KB1)", "id-1")}), qfe_down);
    CHECK(wmi_down.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(wmi_down.provenance == "wmi_bounded:wmi_next_timeout");
    REQUIRE(wmi_down.lines.size() == 1);
    CHECK(wmi_down.lines[0].ends_with("|wua_history"));
}

TEST_CASE("installed_answer_windows: a history that did not complete names its bounded cause",
          "[windows_updates]") {
    UpdateHistoryRead timed_out;
    timed_out.status = BoundedStatus::TimedOut;
    const auto a = installed_answer_windows(timed_out, qfe_of({HotfixRow{"KB2", "S", "9/2/2026"}}));
    CHECK(a.provenance == "windows_updates:wua_history:deadline_exceeded");
    CHECK(a.lines.size() == 1);
}

TEST_CASE("installed_answer_windows: neither source coming up is one sentinel row and UNAVAILABLE",
          "[windows_updates]") {
    QfeRead qfe_down;
    qfe_down.error = "com_init_failed";
    const auto a = installed_answer_windows(history_failed(UpdateHistoryStage::com_init, 0), qfe_down);
    CHECK(a.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    REQUIRE(a.lines.size() == 1);
    CHECK(a.lines[0].starts_with("status|none|update history unavailable: "));
    CHECK(std::ranges::count(a.lines[0], '|') == 2);
    CHECK(a.provenance ==
          "windows_updates:wua_history:com_init,wmi_bounded:com_init_failed");
}

TEST_CASE("installed_answer_windows: both failed with one read that did not come up whole is CONSTRAINED",
          "[windows_updates]") {
    // The history read timed out, so the update service may be fine; the WMI plumbing failed.
    UpdateHistoryRead timed_out;
    timed_out.status = BoundedStatus::TimedOut;
    QfeRead plumbing_down;
    plumbing_down.error = "com_init_failed";
    const auto a = installed_answer_windows(timed_out, plumbing_down);
    CHECK(a.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    REQUIRE(a.lines.size() == 1);
    CHECK(a.lines[0].starts_with("status|none|update history unavailable: "));
    CHECK(a.provenance ==
          "windows_updates:wua_history:deadline_exceeded,wmi_bounded:com_init_failed");

    // The history stage failed, and the WMI connection worked but the query timed out.
    QfeRead query_down;
    query_down.error = "wmi_next_timeout";
    const auto b = installed_answer_windows(history_failed(UpdateHistoryStage::query, 0), query_down);
    CHECK(b.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(b.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(b.provenance == "windows_updates:wua_history:query,wmi_bounded:wmi_next_timeout");
}

TEST_CASE("installed_answer_windows: a history or a QFE cut at its cap is CONSTRAINED and "
          "PARTIAL; an empty answer is a sentinel",
          "[windows_updates]") {
    auto cut = history_of({entry("Update (KB1)", "id-1")});
    cut.truncated = true;
    const auto a = installed_answer_windows(cut, qfe_of({}));
    CHECK(a.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.provenance == "windows_updates:wua_history:row_cap");
    REQUIRE(a.lines.size() == 1);

    // A collection shorter than the service's count keeps its rows and says so, ahead of the cap.
    auto shorter = history_of({entry("Update (KB1)", "id-1")});
    shorter.short_collection = true;
    shorter.truncated = true;
    const auto s = installed_answer_windows(shorter, qfe_of({}));
    CHECK(s.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(s.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(s.provenance == "windows_updates:wua_history:short_collection");
    REQUIRE(s.lines.size() == 1);

    auto qfe_cut = qfe_of({HotfixRow{"KB2", "Security Update", "9/2/2026"}});
    qfe_cut.truncated = true;
    const auto q = installed_answer_windows(history_of({entry("Update (KB1)", "id-1")}), qfe_cut);
    CHECK(q.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(q.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(q.provenance == "wmi_bounded:row_cap_truncated");
    CHECK(q.lines.size() == 2);

    const auto empty = installed_answer_windows(history_of({}), qfe_of({}));
    check_plain(empty);
    REQUIRE(empty.lines.size() == 1);
    CHECK(empty.lines[0] == "status|none|no update history reported");
}

TEST_CASE("format_installed_row: a pipe in any cell is escaped", "[windows_updates]") {
    const auto row = format_installed_row({"update", "KB1", "a|b", "-", "qfe"});
    CHECK(row == "update|KB1|a\\|b|-|qfe");
}

TEST_CASE("format_installed_row: a NUL becomes a space and a long cell is cut on a character",
          "[windows_updates]") {
    using namespace std::string_literals;
    CHECK(format_installed_row({"update", "KB1", "a\0b"s, "-", "qfe"}) == "update|KB1|a b|-|qfe");

    // At the cap the cell is whole; one byte over, the two-byte character it splits goes with the cut.
    const std::string at_cap(kMaxCellBytes, 'x');
    CHECK(installed_cell(at_cap) == at_cap);
    const std::string split = std::string(kMaxCellBytes - 1, 'x') + "\xc3\xa9";
    CHECK(installed_cell(split) == std::string(kMaxCellBytes - 1, 'x') + "...");
    CHECK(installed_cell(at_cap + "y") == at_cap + "...");
}

TEST_CASE("installed answers: a cut cell is CONSTRAINED and PARTIAL on every OS, a cell at the cap "
          "is not",
          "[windows_updates]") {
    const std::string at_cap(kMaxCellBytes, 'x');
    const std::string over = at_cap + "y";
    const std::string token = "windows_updates:installed:cell_cut";
    const auto check_cut = [](const InstalledAnswer& a, const std::string& provenance) {
        CHECK(a.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(a.provenance == provenance);
    };

    const auto windows = [&](const std::string& title) {
        return installed_answer_windows(history_of({entry(title, "id-1")}), qfe_of({}));
    };
    check_plain(windows(at_cap));
    check_cut(windows(over), token);
    // A source that already degraded the answer keeps its token ahead of this one.
    auto capped = history_of({entry(over, "id-1")});
    capped.truncated = true;
    check_cut(installed_answer_windows(capped, qfe_of({})),
              "windows_updates:wua_history:row_cap," + token);

    const auto linux_read = [](const std::string& name) {
        yuzu::agent::PackageChangesRead read;
        read.status = yuzu::agent::BoundedStatus::Completed;
        read.database_found = true;
        read.packages = {{name, "1", "all", std::nullopt, "dpkg"}};
        return installed_answer_linux(read);
    };
    check_plain(linux_read(at_cap));
    check_cut(linux_read(over), token);

    const auto macos = [](const std::string& name) {
        return installed_answer_macos(
            "", {R"({"SPInstallHistoryDataType":[{"_name":")" + name + R"("}]})"});
    };
    check_plain(macos(at_cap));
    check_cut(macos(over), token);
}

// ── installed rows, Linux ───────────────────────────────────────────────────

namespace {

yuzu::agent::PackageChangesRead packages_of(std::vector<yuzu::agent::PackageChangeRow> rows,
                                            bool database_found = true) {
    yuzu::agent::PackageChangesRead r;
    r.status = BoundedStatus::Completed;
    r.database_found = database_found;
    r.packages = std::move(rows);
    return r;
}

} // namespace

TEST_CASE("package_change_rows: newest first, then by name, undated last", "[windows_updates]") {
    const auto rows = package_change_rows(
        {{"zlib", "1.3", "arm64", 1796126400, "dpkg"},
         {"acl", "2.3", "arm64", 1796126400, "dpkg"},
         {"old", "1.0", "all", 86400, "dpkg"},
         {"nodate", "9", "all", std::nullopt, "rpm"},
         {"alpha", "1", "all", std::nullopt, "dpkg"}});
    REQUIRE(rows.size() == 5);
    CHECK(rows[0] == "package|acl|2.3|2026-12-01T12:00:00Z|dpkg");
    CHECK(rows[1] == "package|zlib|1.3|2026-12-01T12:00:00Z|dpkg");
    CHECK(rows[2] == "package|old|1.0|1970-01-02T00:00:00Z|dpkg");
    CHECK(rows[3] == "package|alpha|1|-|dpkg");
    CHECK(rows[4] == "package|nodate|9|-|rpm"); // each row names its own database
}

TEST_CASE("package_change_rows: a pipe in a name is escaped and an empty list is empty", "[windows_updates]") {
    const auto rows = package_change_rows({{"a|b", "1", "all", 0, "rpm"}});
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "package|a\\|b|1|1970-01-01T00:00:00Z|rpm");
    CHECK(package_change_rows({}).empty());
}

TEST_CASE("installed_answer_linux: rows, a failed read, no database", "[windows_updates]") {
    const auto ok = installed_answer_linux(packages_of({{"bash", "5.2-1", "x86_64", 100, "rpm"}}));
    check_plain(ok);
    REQUIRE(ok.lines.size() == 1);
    CHECK(ok.lines[0] == "package|bash|5.2-1|1970-01-01T00:01:40Z|rpm");

    yuzu::agent::PackageChangesRead failed;
    failed.status = BoundedStatus::Completed;
    failed.failure = "dpkg_list:unreadable";
    const auto bad = installed_answer_linux(failed);
    CHECK(bad.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(bad.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(bad.provenance == "windows_updates:dpkg_list:unreadable");
    REQUIRE(bad.lines.size() == 1);
    CHECK(bad.lines[0] == "status|none|package database unavailable: dpkg_list:unreadable");

    // A read that did not complete names its bounded cause, whatever token the unit wrote beside it.
    struct Incomplete {
        BoundedStatus status;
        const char* cause;
    };
    const Incomplete incomplete_reads[] = {{BoundedStatus::TimedOut, "deadline_exceeded"},
                                           {BoundedStatus::Busy, "call_in_progress"},
                                           {BoundedStatus::Abandoned, "abandoned_call_pending"},
                                           {BoundedStatus::Rejected, "deadline_exceeded"}};
    for (const auto& c : incomplete_reads) {
        yuzu::agent::PackageChangesRead incomplete;
        incomplete.status = c.status;
        incomplete.failure = "pkgdb:busy";
        const auto a = installed_answer_linux(incomplete);
        CHECK(a.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(a.provenance == std::string("windows_updates:pkgdb:") + c.cause);
        CHECK(yuzu::agent::carries_bounded_cause(a.provenance));
        REQUIRE(a.lines.size() == 1);
        CHECK(a.lines[0] ==
              std::string("status|none|package database unavailable: pkgdb:") + c.cause);
    }

    // Rows that are short of something are kept, and the answer names what is missing.
    auto undated = packages_of({{"bash", "5.2-1", "x86_64", std::nullopt, "dpkg"}});
    undated.degraded = "dpkg_list:unreadable";
    const auto short_rows = installed_answer_linux(undated);
    CHECK(short_rows.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(short_rows.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(short_rows.provenance == "windows_updates:dpkg_list:unreadable");
    REQUIRE(short_rows.lines.size() == 1);
    CHECK(short_rows.lines[0] == "package|bash|5.2-1|-|dpkg");

    // A completed read that lists no package is a sentinel row, never zero rows, and never a
    // definite answer about the device.
    const auto empty = installed_answer_linux(packages_of({}));
    CHECK(empty.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(empty.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(empty.provenance == "windows_updates:pkgdb:empty");
    REQUIRE(empty.lines.size() == 1);
    CHECK(empty.lines[0] == "status|none|no packages reported");

    // A read that never ran (the default answer) is a failed read, never "no database".
    const auto unset = installed_answer_linux(yuzu::agent::PackageChangesRead{});
    CHECK(unset.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(unset.provenance == "windows_updates:pkgdb:deadline_exceeded");

    const auto none = installed_answer_linux(packages_of({}, false));
    CHECK(none.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(none.provenance == "windows_updates:pkgdb:no_database");
    REQUIRE(none.lines.size() == 1);
    CHECK(none.lines[0] == "status|none|no dpkg or rpm database found");
}

// ── installed rows, macOS ───────────────────────────────────────────────────

TEST_CASE("parse_install_history_json: the verified shape, newest first, then by name", "[windows_updates]") {
    const auto got = parse_install_history_json(R"({
      "SPInstallHistoryDataType" : [
        { "_name" : "macOS 26.5.1", "install_date" : "2026-07-18T00:41:38Z",
          "install_version" : "26.5.1", "package_source" : "package_source_apple" },
        { "_name" : "XProtect", "install_date" : "2026-12-01T10:00:00Z", "install_version" : "5300" },
        { "_name" : "Gatekeeper", "install_date" : "2026-12-01T10:00:00Z", "install_version" : "9" }
      ]
    })");
    REQUIRE(got.has_value());
    CHECK_FALSE(got->truncated);
    REQUIRE(got->lines.size() == 3);
    CHECK(got->lines[0] == "update|Gatekeeper|9|2026-12-01T10:00:00Z|install_history");
    CHECK(got->lines[1] == "update|XProtect|5300|2026-12-01T10:00:00Z|install_history");
    CHECK(got->lines[2] == "update|macOS 26.5.1|26.5.1|2026-07-18T00:41:38Z|install_history");
}

TEST_CASE("parse_install_history_json: a cut or foreign document is a failure, an empty array is not",
          "[windows_updates]") {
    CHECK_FALSE(parse_install_history_json(R"({"SPInstallHistoryDataType":[{"_name":"a","install_da)").has_value());
    CHECK_FALSE(parse_install_history_json("").has_value());
    CHECK_FALSE(parse_install_history_json("[]").has_value());
    CHECK_FALSE(parse_install_history_json(R"({"SPSoftwareDataType":[]})").has_value());
    CHECK_FALSE(parse_install_history_json(R"({"SPInstallHistoryDataType":{}})").has_value());
    const auto empty = parse_install_history_json(R"({"SPInstallHistoryDataType":[]})");
    REQUIRE(empty.has_value());
    CHECK(empty->lines.empty());
}

TEST_CASE("parse_install_history_json: a non-ISO date is `-`, an entry without a name is no row",
          "[windows_updates]") {
    const auto got = parse_install_history_json(R"({"SPInstallHistoryDataType":[
        {"_name":"a","install_date":"Sat Jul 18 2026","install_version":"1"},
        {"_name":"b","install_version":"2"},
        {"install_date":"2026-07-18T00:41:38Z"},
        {"_name":"c","install_date":"2026-07-18T00:41:38Z"},
        "text", 5 ]})");
    REQUIRE(got.has_value());
    REQUIRE(got->lines.size() == 3);
    CHECK(got->lines[0] == "update|c||2026-07-18T00:41:38Z|install_history");
    CHECK(got->lines[1] == "update|a|1|-|install_history");
    CHECK(got->lines[2] == "update|b|2|-|install_history");
    CHECK(got->unreadable == 3); // no name, a string, a number
}

TEST_CASE("parse_install_history_json: the row cap keeps the newest and says so", "[windows_updates]") {
    std::string doc = R"({"SPInstallHistoryDataType":[)";
    for (std::size_t i = 0; i < kMaxInstallHistoryRows + 5; ++i)
        doc += std::format(R"({}{{"_name":"p{:05}","install_date":"2026-01-01T00:{:02}:{:02}Z"}})", i ? "," : "",
                           i, (i / 60) % 60, i % 60);
    doc += "]}";
    const auto got = parse_install_history_json(doc);
    REQUIRE(got.has_value());
    CHECK(got->truncated);
    CHECK(got->lines.size() == kMaxInstallHistoryRows);
    const auto answer = installed_answer_macos("", {doc});
    CHECK(answer.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(answer.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(answer.provenance == "windows_updates:install_history:row_cap");
    CHECK(answer.lines.size() == kMaxInstallHistoryRows);
}

TEST_CASE("installed_answer_macos: rows, a failed run, an unreadable document, an empty history",
          "[windows_updates]") {
    const std::vector<std::string> doc = {
        R"({"SPInstallHistoryDataType":[)",
        R"({"_name":"XProtect","install_date":"2026-12-01T10:00:00Z","install_version":"5300"})",
        "]}"};
    const auto ok = installed_answer_macos("", doc);
    check_plain(ok);
    REQUIRE(ok.lines.size() == 1);
    CHECK(ok.lines[0] == "update|XProtect|5300|2026-12-01T10:00:00Z|install_history");

    const auto failed = installed_answer_macos("subprocess_runner:deadline", doc);
    CHECK(failed.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(failed.provenance == "subprocess_runner:deadline");
    REQUIRE(failed.lines.size() == 1);
    CHECK(failed.lines[0] == "status|none|install history unavailable: subprocess_runner:deadline");

    const auto cut = installed_answer_macos("", {doc[0], doc[1]});
    CHECK(cut.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(cut.provenance == "windows_updates:system_profiler:unreadable_json");
    REQUIRE(cut.lines.size() == 1);
    CHECK(cut.lines[0].starts_with("status|none|install history unavailable: "));

    // An entry that is not a row is named; the readable rows stay.
    const auto partial = installed_answer_macos(
        "", {R"({"SPInstallHistoryDataType":[{"_name":"a","install_version":"1"},{"install_version":"2"}]})"});
    CHECK(partial.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(partial.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(partial.provenance == "windows_updates:install_history:unreadable_entry");
    REQUIRE(partial.lines.size() == 1);
    CHECK(partial.lines[0] == "update|a|1|-|install_history");

    // With no readable entry it is a failed read, never "no update history".
    const auto none = installed_answer_macos("", {R"({"SPInstallHistoryDataType":[{"_name":""},7]})"});
    CHECK(none.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(none.provenance == "windows_updates:install_history:unreadable_entry");
    REQUIRE(none.lines.size() == 1);
    CHECK(none.lines[0] ==
          "status|none|install history unavailable: windows_updates:install_history:unreadable_entry");

    const auto empty = installed_answer_macos("", {R"({"SPInstallHistoryDataType":[]})"});
    check_plain(empty);
    REQUIRE(empty.lines.size() == 1);
    CHECK(empty.lines[0] == "status|none|no update history reported");
}
