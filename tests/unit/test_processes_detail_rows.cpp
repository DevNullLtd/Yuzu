/**
 * test_processes_detail_rows.cpp -- the row text of the processes plugin's `detail` action
 * (processes_detail_rows.hpp).
 */

#include <catch2/catch_test_macros.hpp>

#include <processes_detail_rows.hpp>

#include <yuzu/agent/bounded_status.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace pd = yuzu::processes;
using yuzu::shared::FieldCause;
using yuzu::shared::ProcArch;
using yuzu::shared::ProcessDetail;
using yuzu::shared::ProcState;

namespace {

constexpr std::array kCauses{
    FieldCause::unsupported, FieldCause::permission_denied, FieldCause::resource_exhausted,
    FieldCause::exited,      FieldCause::oversized,         FieldCause::budget_exhausted,
    FieldCause::unreadable};

/// The fields of one row as the server splits them: on every '|' that is not escaped.
std::vector<std::string> fields_of(std::string_view row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|')
            out.back() += row[++i];
        else if (row[i] == '|')
            out.emplace_back();
        else
            out.back() += row[i];
    }
    return out;
}

auto no(FieldCause cause) { return std::unexpected(cause); }

ProcessDetail linux_row() {
    ProcessDetail d;
    d.pid = 4242;
    d.name = "nginx";
    d.ppid = 1u;
    d.start_token = 987654u;
    d.start_unix_ms = 1'700'000'000'000;
    d.cpu_time_100ns = 1234u;
    d.resident_bytes = 4096u;
    d.private_bytes = 2048u;
    d.threads = 3u;
    d.handles = 12u;
    d.io_read_bytes = 7u;
    d.io_write_bytes = 8u;
    d.state = ProcState::sleeping;
    d.session_id = 4242u;
    d.controlling_tty = 0u;
    d.real_uid = 0u;
    d.effective_uid = 33u;
    d.integrity_rid = no(FieldCause::unsupported);
    d.elevated = no(FieldCause::unsupported);
    d.arch = no(FieldCause::unsupported);
    d.owner_sid = no(FieldCause::unsupported);
    return d;
}

} // namespace

TEST_CASE("processes detail columns are unique and every row has one field per column",
          "[processes]") {
    auto names = std::vector<std::string_view>(pd::kDetailColumns.begin(), pd::kDetailColumns.end());
    std::sort(names.begin(), names.end());
    CHECK(std::adjacent_find(names.begin(), names.end()) == names.end());
    CHECK(pd::kDetailColumns.front() == "row_kind");
    CHECK(fields_of(pd::detail_process_row(ProcessDetail{}, {}, 0)).size() ==
          pd::kDetailColumns.size());
}

TEST_CASE("processes detail row: a Linux process", "[processes]") {
    const pd::OwnerName owner{"www-data", "ok"};
    CHECK(pd::detail_process_row(linux_row(), owner, 1'700'000'090'500, pd::NameRule::posix) ==
          "process|4242|1|nginx|33|www-data|ok|0|1700000000000|90|sleeping|1234|4096|2048|3|12|7|8|"
          "4242|0|unsupported|unsupported|unsupported|987654|||||||||||");
}

TEST_CASE("processes detail row: a macOS process carries its architecture and refused fields",
          "[processes]") {
    ProcessDetail d = linux_row();
    d.arch = ProcArch::arm64;
    d.start_token = no(FieldCause::permission_denied);
    d.private_bytes = no(FieldCause::permission_denied);
    const auto fields = fields_of(pd::detail_process_row(d, {}, 0, pd::NameRule::posix));
    REQUIRE(fields.size() == pd::kDetailColumns.size());
    CHECK(fields[4] == "33");
    CHECK(fields[13] == "permission_denied");
    CHECK(fields[22] == "arm64");
    CHECK(fields[23] == "permission_denied");
}

TEST_CASE("processes detail row: a Windows process is owned by its token's SID", "[processes]") {
    ProcessDetail d = linux_row();
    d.owner_sid = std::string{"S-1-5-18"};
    d.effective_uid = no(FieldCause::unsupported);
    d.real_uid = no(FieldCause::unsupported);
    d.controlling_tty = no(FieldCause::unsupported);
    d.integrity_rid = 16384u;
    d.elevated = true;
    d.arch = ProcArch::x64;
    const pd::OwnerName owner{"NT AUTHORITY\\SYSTEM", "ok"};
    const auto fields = fields_of(pd::detail_process_row(d, owner, 0, pd::NameRule::windows));
    REQUIRE(fields.size() == pd::kDetailColumns.size());
    CHECK(fields[4] == "S-1-5-18");
    CHECK(fields[5] == "NT AUTHORITY\\SYSTEM");
    CHECK(fields[7] == "unsupported");
    CHECK(fields[19] == "unsupported");
    CHECK(fields[20] == "16384");
    CHECK(fields[21] == "true");
    CHECK(fields[22] == "x64");
}

TEST_CASE("processes detail row: a field with no value carries its cause", "[processes]") {
    for (const FieldCause cause : kCauses) {
        ProcessDetail d;
        yuzu::shared::for_each_field(d, [cause](auto& field) { field = std::unexpected(cause); });
        const auto fields = fields_of(pd::detail_process_row(d, {}, 0, pd::NameRule::posix));
        REQUIRE(fields.size() == pd::kDetailColumns.size());
        const std::string token{pd::field_cause_token(cause)};
        for (std::size_t i = 1; i < pd::kProcessColumns; ++i) {
            const auto column = pd::kDetailColumns[i];
            if (column == "pid" || column == "name" || column == "owner_name" ||
                column == "owner_name_status")
                continue;
            INFO(column << " with " << token);
            CHECK(fields[i] == token);
        }
    }
}

TEST_CASE("processes detail row: no value of a closed column spells a cause", "[processes]") {
    std::vector<std::string_view> values{"true", "false"};
    for (int i = 0; i <= static_cast<int>(ProcState::unknown); ++i)
        values.push_back(pd::state_token(static_cast<ProcState>(i)));
    for (int i = 0; i <= static_cast<int>(ProcArch::unknown); ++i)
        values.push_back(pd::arch_token(static_cast<ProcArch>(i)));
    for (const FieldCause cause : kCauses) {
        const std::string_view token = pd::field_cause_token(cause);
        CHECK(std::find(values.begin(), values.end(), token) == values.end());
        // Every other closed or numeric column spells a value in digits.
        CHECK(token.find_first_of("0123456789") == std::string_view::npos);
    }
}

TEST_CASE("processes detail row: a name cannot add a field or a row", "[processes]") {
    for (const std::string hostile : {"a|b", "a\nb", "a\r\nb", "ends\\"}) {
        ProcessDetail d = linux_row();
        d.name = hostile;
        const std::string row =
            pd::detail_process_row(d, {hostile, "ok"}, 0, pd::NameRule::posix);
        INFO(row);
        CHECK(row.find_first_of("\r\n") == std::string::npos);
        const auto fields = fields_of(row);
        REQUIRE(fields.size() == pd::kDetailColumns.size());
        CHECK(fields[4] == "33");
        CHECK(fields[6] == "ok");
    }
}

TEST_CASE("processes detail row: age is whole seconds and never negative", "[processes]") {
    constexpr auto kMax = (std::numeric_limits<std::int64_t>::max)();
    constexpr auto kMin = (std::numeric_limits<std::int64_t>::min)();
    CHECK(pd::age_seconds_of(1000, 2999) == 1);
    CHECK(pd::age_seconds_of(1000, 3000) == 2);
    CHECK(pd::age_seconds_of(1000, 1000) == 0);
    CHECK(pd::age_seconds_of(5000, 1000) == 0);
    CHECK(pd::age_seconds_of(kMin, kMax) == (std::numeric_limits<std::uint64_t>::max)() / 1000);
    ProcessDetail d = linux_row();
    d.start_unix_ms = no(FieldCause::exited);
    CHECK(fields_of(pd::detail_process_row(d, {}, 5000, pd::NameRule::posix))[9] == "exited");
}

TEST_CASE("processes detail row: the owner columns keep a name and its status apart",
          "[processes]") {
    const auto columns = [](const pd::OwnerName& owner) {
        const auto fields = fields_of(pd::detail_process_row(linux_row(), owner, 0, pd::NameRule::posix));
        return fields.at(4) + "|" + fields.at(5) + "|" + fields.at(6);
    };
    CHECK(columns({"www-data", "ok"}) == "33|www-data|ok");
    CHECK(columns({}) == "33||not_attempted");
    CHECK(columns({"", "not_found"}) == "33||not_found");
    CHECK(columns({"", "call_in_progress"}) == "33||call_in_progress");
    // An account that happens to be called like a cause stays a name.
    CHECK(columns({"not_found", "ok"}) == "33|not_found|ok");
}

TEST_CASE("processes detail summary row leaves the process columns empty", "[processes]") {
    pd::DetailSummary summary;
    summary.verdict = "partial";
    summary.causes = "row_cap,permission_denied";
    summary.rows_read = 9;
    summary.rows_matched = 8;
    summary.rows_written = 7;
    summary.exited = 6;
    summary.torn = 5;
    summary.refused = 4;
    summary.unidentified = 3;
    summary.names_unread = 2;
    summary.filter_unevaluated = 1;
    const auto fields = fields_of(pd::detail_summary_row(summary));
    REQUIRE(fields.size() == pd::kDetailColumns.size());
    CHECK(fields[0] == "summary");
    for (std::size_t i = 1; i < pd::kProcessColumns; ++i)
        CHECK(fields[i].empty());
    CHECK(std::vector<std::string>(fields.begin() + pd::kProcessColumns, fields.end()) ==
          std::vector<std::string>{"partial", "row_cap,permission_denied", "9", "8", "7", "6", "5",
                                   "4", "3", "2", "1"});
}

TEST_CASE("processes detail summary row fits its reserve with every cause and counter at once",
          "[processes]") {
    namespace cause = pd::detail_cause;
    using yuzu::agent::BoundedStatus;
    std::string causes;
    const auto add = [&causes](std::string_view token) {
        if (!causes.empty())
            causes += ',';
        causes += token;
    };
    for (const auto token :
         {cause::kRowCap, cause::kTimeBudget, cause::kTorn, cause::kByteBudget,
          cause::kFilterUnevaluated, cause::kUnidentified, cause::kNamesCapped,
          cause::kNamesTimeBudget, cause::kNamesUnread})
        add(token);
    using yuzu::shared::FieldCause;
    for (const auto field_cause :
         {FieldCause::permission_denied, FieldCause::resource_exhausted, FieldCause::oversized,
          FieldCause::budget_exhausted, FieldCause::unreadable})
        add(pd::field_cause_token(field_cause));
    for (int i = 0; i <= static_cast<int>(yuzu::shared::ListFault::exception); ++i)
        add(pd::list_fault_token(static_cast<yuzu::shared::ListFault>(i)));
    add(std::to_string((std::numeric_limits<int>::min)())); // an os_error's code
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                              BoundedStatus::Rejected}) {
        add(yuzu::agent::bounded_cause(status));
        add(std::string{cause::kNamesCall} + std::string{yuzu::agent::bounded_cause(status)});
    }
    constexpr auto kMost = (std::numeric_limits<std::size_t>::max)();
    pd::DetailSummary summary{"not_listed", causes, kMost, kMost, kMost, kMost,
                              kMost,        kMost,  kMost, kMost, kMost};
    CHECK(pd::detail_summary_row(summary).size() + 1 <= pd::kSummaryReserveBytes);
}
