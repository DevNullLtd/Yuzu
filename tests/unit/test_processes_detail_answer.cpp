/**
 * test_processes_detail_answer.cpp -- what the processes plugin's `detail` action answers for a
 * process listing and a name read (processes_detail_answer.hpp).
 */

#include <catch2/catch_test_macros.hpp>

#include <processes_detail_answer.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace pd = yuzu::processes;
using yuzu::agent::BoundedStatus;
using yuzu::shared::AccountName;
using yuzu::shared::AccountNameCause;
using yuzu::shared::AccountNameList;
using yuzu::shared::FieldCause;
using yuzu::shared::ListFault;
using yuzu::shared::ProcessDetail;
using yuzu::shared::ProcessDetailList;

namespace {

constexpr std::int64_t kNow = 1'700'000'100'000;

ProcessDetail process(std::uint32_t pid, std::string name, std::uint32_t uid,
                      std::int64_t start_unix_ms = 1'700'000'000'000) {
    ProcessDetail d;
    yuzu::shared::for_each_field(
        d, [](auto& field) { field = std::unexpected(FieldCause::unsupported); });
    d.pid = pid;
    d.name = std::move(name);
    d.ppid = 1u;
    d.start_unix_ms = start_unix_ms;
    d.effective_uid = uid;
    return d;
}

ProcessDetailList listing(std::vector<ProcessDetail> rows) {
    ProcessDetailList out;
    out.listed = true;
    out.rows = std::move(rows);
    return out;
}

AccountName named(std::string name) {
    AccountName out;
    out.name = std::move(name);
    return out;
}

AccountName unnamed(AccountNameCause cause) {
    AccountName out;
    out.name = std::unexpected(cause);
    return out;
}

/// The answer as the action builds it: ids from the listing, then `names` answering them.
pd::DetailAnswer answer(const ProcessDetailList& list, std::vector<AccountName> names,
                        const pd::Filters& filters = {},
                        BoundedStatus names_status = BoundedStatus::Completed) {
    const auto ids = pd::owner_ids_to_look_up(list, filters, kNow, pd::NameRule::posix);
    return pd::build_detail_answer(BoundedStatus::Completed, list, ids, names_status,
                                   AccountNameList{std::move(names), false}, filters, kNow,
                                   pd::NameRule::posix);
}

bool has(const std::string& text, std::string_view part) {
    return text.find(part) != std::string::npos;
}

} // namespace

TEST_CASE("processes detail answer: a row carries the name of the owner id it was read with",
          "[processes]") {
    const auto list = listing({process(10, "a", 501), process(11, "b", 502), process(12, "c", 501)});
    const auto out = answer(list, {named("alice"), named("bob")});
    REQUIRE(out.rows.size() == 4);
    CHECK(has(out.rows[0], "process|10|1|a|501|alice|ok|"));
    CHECK(has(out.rows[1], "process|11|1|b|502|bob|ok|"));
    CHECK(has(out.rows[2], "process|12|1|c|501|alice|ok|"));
    CHECK(out.rows[3].ends_with("|complete||3|3|3|0|0|0|0|0|0"));
    CHECK(out.provenance.empty());
}

TEST_CASE("processes detail answer: the name follows the owner id, not the pid", "[processes]") {
    // The same pid held by another account's process in a later listing.
    const auto first = answer(listing({process(10, "a", 501)}), {named("alice")});
    const auto recycled = answer(listing({process(10, "z", 502)}), {named("bob")});
    CHECK(has(first.rows.at(0), "|501|alice|ok|"));
    CHECK(has(recycled.rows.at(0), "|502|bob|ok|"));
}

TEST_CASE("processes detail answer: exited and torn pids are counted and have no row",
          "[processes]") {
    auto list = listing({process(10, "a", 501)});
    list.exited = 2;
    list.torn = 1;
    const auto out = answer(list, {named("alice")});
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows.back().ends_with("|complete||1|1|1|2|1|0|0|0|0"));
}

TEST_CASE("processes detail answer: ids are looked up once each, for the rows the other filters "
          "keep",
          "[processes]") {
    auto list = listing({process(10, "keep", 502), process(11, "drop", 503), process(12, "keep", 501),
                         process(13, "keep", 502), process(14, "keep", 504, kNow)});
    ProcessDetail no_owner = process(15, "keep", 0);
    no_owner.effective_uid = std::unexpected(FieldCause::unreadable);
    list.rows.push_back(no_owner);
    pd::Filters filters;
    filters.name = "keep";
    filters.min_age = 10;
    filters.user = "501"; // applied after the lookup, so it narrows nothing here
    CHECK(pd::owner_ids_to_look_up(list, filters, kNow, pd::NameRule::posix) ==
          std::vector<std::string>{"502", "501"});
}

TEST_CASE("processes detail answer: an account with no name leaves the answer complete",
          "[processes]") {
    const auto out = answer(listing({process(10, "a", 777)}), {unnamed(AccountNameCause::not_found)});
    CHECK(has(out.rows.at(0), "|777||not_found|"));
    CHECK(out.provenance.empty());
}

TEST_CASE("processes detail answer: a name that could not be read makes the answer partial",
          "[processes]") {
    for (const auto cause : {AccountNameCause::lookup_failed, AccountNameCause::oversized,
                             AccountNameCause::invalid_id}) {
        const auto out =
            answer(listing({process(10, "a", 501), process(11, "b", 502)}),
                   {named("alice"), unnamed(cause)});
        CHECK(out.provenance == "processes:detail:owner_names_unread");
        CHECK(out.rows.back().ends_with("|partial|owner_names_unread|2|2|2|0|0|0|0|1|0"));
    }
}

TEST_CASE("processes detail answer: a name read that did not complete is named by its cause",
          "[processes]") {
    struct Case {
        BoundedStatus status;
        std::string_view cause;
    };
    for (const Case c : {Case{BoundedStatus::TimedOut, "deadline_exceeded"},
                         Case{BoundedStatus::Busy, "call_in_progress"},
                         Case{BoundedStatus::Abandoned, "abandoned_call_pending"},
                         Case{BoundedStatus::Rejected, "deadline_exceeded"}}) {
        const auto out = answer(listing({process(10, "a", 501)}), {}, {}, c.status);
        INFO(c.cause);
        CHECK(has(out.rows.at(0), "|501||" + std::string{c.cause} + "|"));
        CHECK(out.provenance == "processes:detail:owner_names:" + std::string{c.cause});
        CHECK(yuzu::agent::carries_bounded_cause(out.provenance));
    }
}

TEST_CASE("processes detail answer: ids past the cap and ids past the time budget are told apart",
          "[processes]") {
    std::vector<ProcessDetail> rows;
    std::vector<AccountName> names;
    for (std::uint32_t i = 0; i < yuzu::agent::kMaxAccountNameIds + 1; ++i) {
        rows.push_back(process(i + 1, "p", i));
        names.push_back(i < yuzu::agent::kMaxAccountNameIds ? named("n") : AccountName{});
    }
    CHECK(answer(listing(std::move(rows)), std::move(names)).provenance ==
          "processes:detail:owner_names_capped");

    const auto list = listing({process(10, "a", 501), process(11, "b", 502)});
    const auto ids = pd::owner_ids_to_look_up(list, {}, kNow, pd::NameRule::posix);
    const auto cut = pd::build_detail_answer(
        BoundedStatus::Completed, list, ids, BoundedStatus::Completed,
        AccountNameList{{named("alice"), AccountName{}}, true}, {}, kNow, pd::NameRule::posix);
    CHECK(has(cut.rows.at(1), "|502||not_attempted|"));
    CHECK(cut.provenance == "processes:detail:owner_names_cut_time_budget");
}

TEST_CASE("processes detail answer: the user filter matches an id or a name", "[processes]") {
    const auto list = listing({process(10, "a", 501), process(11, "b", 502)});
    for (const std::string user : {"502", "bob"}) {
        pd::Filters filters;
        filters.user = user;
        const auto out = answer(list, {named("alice"), named("bob")}, filters);
        REQUIRE(out.rows.size() == 2);
        CHECK(has(out.rows[0], "process|11|"));
        CHECK(out.rows.back().ends_with("|complete||2|1|1|0|0|0|0|0|0"));
    }
}

TEST_CASE("processes detail answer: a row a filter could not be checked against is not written",
          "[processes]") {
    pd::Filters filters;
    filters.user = "bob";
    const auto out = answer(listing({process(10, "a", 501), process(11, "b", 502)}),
                            {unnamed(AccountNameCause::lookup_failed), named("bob")}, filters);
    REQUIRE(out.rows.size() == 2);
    CHECK(has(out.rows[0], "process|11|"));
    CHECK(out.provenance == "processes:detail:filter_unevaluated,owner_names_unread");
    CHECK(out.rows.back().ends_with("|2|1|1|0|0|0|0|1|1"));
}

TEST_CASE("processes detail answer: an id filter rules a row out whatever its name read said",
          "[processes]") {
    pd::Filters filters;
    filters.user = "502";
    const auto out = answer(listing({process(10, "a", 501), process(11, "b", 502)}),
                            {unnamed(AccountNameCause::lookup_failed), named("bob")}, filters);
    CHECK(out.provenance.empty());
    CHECK(out.rows.back().ends_with("|complete||2|1|1|0|0|0|0|0|0"));
}

TEST_CASE("processes detail answer: refused and unidentified rows count only when they pass",
          "[processes]") {
    ProcessDetail refused = process(10, "a", 501);
    refused.private_bytes = std::unexpected(FieldCause::permission_denied);
    ProcessDetail hidden;
    hidden.pid = 11;
    const auto list = listing({refused, hidden, process(12, "c", 501)});

    const auto all = answer(list, {named("alice")});
    REQUIRE(all.rows.size() == 4);
    CHECK(all.provenance == "processes:detail:permission_denied,unidentified");
    CHECK(all.rows.back().ends_with("|3|3|3|0|0|1|1|0|0"));

    pd::Filters by_pid;
    by_pid.pid = 12;
    CHECK(answer(list, {named("alice")}, by_pid).provenance.empty());

    pd::Filters by_name; // the unidentified row has no name to check
    by_name.name = "c";
    const auto named_rows = answer(list, {named("alice")}, by_name);
    CHECK(named_rows.provenance == "processes:detail:filter_unevaluated");
}

TEST_CASE("processes detail answer: a listing that was cut is partial", "[processes]") {
    auto list = listing({process(10, "a", 501)});
    list.truncated = true;
    CHECK(answer(list, {named("alice")}).provenance == "processes:detail:row_cap");
    list.cut_time_budget = true;
    CHECK(answer(list, {named("alice")}).provenance == "processes:detail:row_cap,cut_time_budget");
}

TEST_CASE("processes detail answer: no listing is a summary row alone, with its cause",
          "[processes]") {
    const auto build = [](BoundedStatus status, ListFault fault, int error) {
        ProcessDetailList list;
        list.fault = fault;
        list.list_error = error;
        return pd::build_detail_answer(status, list, {}, BoundedStatus::Rejected, {}, {}, kNow);
    };
    struct Case {
        BoundedStatus status;
        ListFault fault;
        int error;
        std::string_view cause;
    };
    for (const Case c :
         {Case{BoundedStatus::TimedOut, ListFault::none, 0, "deadline_exceeded"},
          Case{BoundedStatus::Busy, ListFault::none, 0, "call_in_progress"},
          Case{BoundedStatus::Abandoned, ListFault::none, 0, "abandoned_call_pending"},
          Case{BoundedStatus::Completed, ListFault::os_error, 13, "os_error_13"},
          Case{BoundedStatus::Completed, ListFault::empty, 0, "empty"},
          Case{BoundedStatus::Completed, ListFault::malformed, 0, "malformed"},
          Case{BoundedStatus::Completed, ListFault::over_ceiling, 0, "over_ceiling"},
          Case{BoundedStatus::Completed, ListFault::exception, 0, "exception"},
          Case{BoundedStatus::Completed, ListFault::none, 0, "not_listed"}}) {
        const auto out = build(c.status, c.fault, c.error);
        INFO(c.cause);
        REQUIRE(out.rows.size() == 1);
        CHECK(out.rows[0].ends_with("|not_listed|" + std::string{c.cause} + "|0|0|0|0|0|0|0|0|0"));
        CHECK(out.provenance == "processes:detail:" + std::string{c.cause});
    }
}
