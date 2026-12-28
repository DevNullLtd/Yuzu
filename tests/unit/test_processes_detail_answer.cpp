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

TEST_CASE("detail: an image is kept only for the process that was listed", "[processes][agent]") {
    const auto row = [](std::uint32_t pid, yuzu::shared::Field<std::uint64_t> token) {
        yuzu::shared::ProcessDetail r;
        r.pid = pid;
        r.start_token = token;
        return r;
    };
    ProcessDetailList now;
    now.rows.push_back(row(7, std::uint64_t{500}));
    const pd::ImageFact image{"/usr/bin/tool", false};
    CHECK(pd::image_of_listed_process(image, 500, now, 7).path == "/usr/bin/tool");
    CHECK(pd::image_of_listed_process(image, 501, now, 7).path.empty()); // the pid was recycled
    CHECK(pd::image_of_listed_process(image, std::nullopt, now, 7).path.empty());
    CHECK(pd::image_of_listed_process(image, 500, now, 8).path.empty()); // no such row now
    now.rows[0].start_token = std::unexpected(yuzu::shared::FieldCause::exited);
    CHECK(pd::image_of_listed_process(image, 500, now, 7).path.empty());
    // A kernel-thread style fact is dropped the same way.
    CHECK_FALSE(pd::image_of_listed_process({"", true}, 501, now, 7).no_image);
}

// A scripted clock stands for the time each read takes, so the order of the samples is what is asserted.
TEST_CASE("detail: each macOS image read is given what is left of the deadline at that moment", "[processes][agent]") {
    using namespace std::chrono_literals;
    using std::chrono::milliseconds;
    struct Run {
        pd::ImageFact image;
        std::vector<milliseconds> path_given, list_given;
    };
    const auto run = [](milliseconds budget, milliseconds path_takes, bool path_answers = true) {
        std::chrono::steady_clock::time_point clock{};
        Run out;
        out.image = pd::macos_row_image(
            7, 500, clock + budget, [&clock] { return clock; },
            [&](milliseconds left) -> std::optional<std::string> {
                out.path_given.push_back(left);
                clock += path_takes;
                if (!path_answers)
                    return std::nullopt;
                return "/usr/bin/tool";
            },
            [&](milliseconds left) -> std::optional<ProcessDetailList> {
                out.list_given.push_back(left);
                ProcessDetail row;
                row.pid = 7;
                row.start_token = std::uint64_t{500};
                return listing({row});
            });
        return out;
    };

    const Run answered = run(1000ms, 300ms);
    CHECK(answered.image.path == "/usr/bin/tool");
    CHECK(answered.path_given == std::vector<milliseconds>{1000ms});
    CHECK(answered.list_given == std::vector<milliseconds>{700ms});

    const Run used_up = run(1000ms, 1000ms); // the path read took the whole budget
    CHECK(used_up.image.path.empty());
    CHECK(used_up.list_given.empty());

    const Run unanswered = run(1000ms, 300ms, false);
    CHECK(unanswered.image.path.empty());
    CHECK(unanswered.list_given.empty());

    const Run spent = run(0ms, 300ms);
    CHECK(spent.image.path.empty());
    CHECK(spent.path_given.empty());
    CHECK(spent.list_given.empty());
}

/// A lookup that finds no image: what a row's name is cannot be read beyond its kept form.
pd::ImageFact no_image_read(std::uint32_t, std::optional<std::uint64_t>) { return {}; }

/// The answer as the action builds it: the name facts, the ids from the listing, then `names`
/// answering them. `lookup` is asked about the rows whose kept name may be cut.
template <typename Lookup>
pd::DetailAnswer answer_with(const ProcessDetailList& list, std::vector<AccountName> names,
                             const pd::Filters& filters, BoundedStatus names_status,
                             pd::NameSource name_source, const Lookup& lookup) {
    const auto facts = pd::resolve_name_facts(list, filters, name_source, lookup);
    const auto ids =
        pd::owner_ids_to_look_up(list, filters, facts, kNow, pd::NameRule::posix, name_source);
    return pd::build_detail_answer(BoundedStatus::Completed, list, ids, names_status,
                                   AccountNameList{std::move(names), false}, filters, facts, kNow,
                                   pd::kDetailMaxBytes, pd::NameRule::posix, name_source);
}

pd::DetailAnswer answer(const ProcessDetailList& list, std::vector<AccountName> names,
                        const pd::Filters& filters = {},
                        BoundedStatus names_status = BoundedStatus::Completed,
                        pd::NameSource name_source = pd::kHostDetailNames) {
    return answer_with(list, std::move(names), filters, names_status, name_source, no_image_read);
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

TEST_CASE("processes detail answer: exited pids are counted and leave the answer complete",
          "[processes]") {
    auto list = listing({process(10, "a", 501)});
    list.exited = 2;
    const auto out = answer(list, {named("alice")});
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows.back().ends_with("|complete||1|1|1|2|0|0|0|0|0"));
    CHECK(out.provenance.empty());
}

TEST_CASE("processes detail answer: a pid that changed hands has no row and makes the answer partial",
          "[processes]") {
    auto list = listing({process(10, "a", 501)});
    list.exited = 2;
    list.torn = 1;
    const auto out = answer(list, {named("alice")});
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows.back().ends_with("|partial|torn|1|1|1|2|1|0|0|0|0"));
    CHECK(out.provenance == "processes:detail:torn");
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
    CHECK(pd::owner_ids_to_look_up(list, filters, {}, kNow, pd::NameRule::posix) ==
          std::vector<std::string>{"502", "501"});
}

TEST_CASE("processes detail answer: a start time later than now has no age to filter on",
          "[processes]") {
    const auto ahead = listing({process(10, "a", 501, kNow + 3'600'000)});
    pd::Filters filters;
    filters.min_age = 60;
    const auto filtered = answer(ahead, {}, filters);
    REQUIRE(filtered.rows.size() == 1);
    CHECK(filtered.provenance == "processes:detail:filter_unevaluated");

    const auto shown = answer(ahead, {named("alice")});
    CHECK(has(shown.rows.at(0), "|" + std::to_string(kNow + 3'600'000) + "|0|"));
    CHECK(shown.provenance.empty());

    // A start at now is an age of 0, which the filter rules out.
    const auto young = answer(listing({process(10, "a", 501, kNow)}), {}, filters);
    CHECK(young.provenance.empty());
    CHECK(young.rows.back().ends_with("|complete||1|0|0|0|0|0|0|0|0"));
}

TEST_CASE("processes detail answer: a name the kernel may have cut is counted under a name filter",
          "[processes]") {
    const auto list = listing({process(10, "systemd-resolve", 501), process(11, "cron", 501)});
    pd::Filters filters;
    filters.name = "resolved";
    const auto out = answer(list, {}, filters, BoundedStatus::Completed, pd::NameSource::linux_comm);
    REQUIRE(out.rows.size() == 1);
    CHECK(out.provenance == "processes:detail:filter_unevaluated");
    CHECK(out.rows.back().ends_with("|partial|filter_unevaluated|2|0|0|0|0|0|0|0|1"));

    const auto whole = answer(list, {}, filters, BoundedStatus::Completed, pd::NameSource::windows);
    CHECK(whole.provenance.empty());
    CHECK(whole.rows.back().ends_with("|complete||2|0|0|0|0|0|0|0|0"));
}

TEST_CASE("processes detail answer: an account with no name leaves the answer complete",
          "[processes]") {
    const auto out = answer(listing({process(10, "a", 777)}), {unnamed(AccountNameCause::not_found)});
    CHECK(has(out.rows.at(0), "|777||not_found|"));
    CHECK(out.provenance.empty());
}

TEST_CASE("processes detail answer: under a name filter an owner no account has is unevaluated",
          "[processes]") {
    const auto list = listing({process(10, "a", 777), process(11, "b", 502)});
    const std::vector<AccountName> names{unnamed(AccountNameCause::not_found), named("bob")};
    pd::Filters by_name;
    by_name.user = "alice";
    const auto out = answer(list, names, by_name);
    REQUIRE(out.rows.size() == 1);
    CHECK(out.provenance == "processes:detail:filter_unevaluated");
    CHECK(out.rows.back().ends_with("|partial|filter_unevaluated|2|0|0|0|0|0|0|0|1"));

    pd::Filters by_id; // an id filter needs no name
    by_id.user = "777";
    const auto exact = answer(list, names, by_id);
    REQUIRE(exact.rows.size() == 2);
    CHECK(has(exact.rows[0], "process|10|1|a|777||not_found|"));
    CHECK(exact.provenance.empty());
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
    const auto ids = pd::owner_ids_to_look_up(list, {}, {}, kNow, pd::NameRule::posix);
    const auto cut = pd::build_detail_answer(
        BoundedStatus::Completed, list, ids, BoundedStatus::Completed,
        AccountNameList{{named("alice"), AccountName{}}, true}, {}, {}, kNow, pd::kDetailMaxBytes,
        pd::NameRule::posix);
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

TEST_CASE("processes detail answer: a user resolved to an id keeps an owner no account has",
          "[processes]") {
    const auto list = listing({process(10, "a", 501), process(11, "b", 502)});
    pd::Filters filters;
    filters.user = "alice";
    filters.user_id = "501";
    // The names read answers no account for 501: the row is still judged, by its id.
    const auto out = answer(list, {unnamed(AccountNameCause::not_found), named("bob")}, filters);
    REQUIRE(out.rows.size() == 2);
    CHECK(has(out.rows[0], "process|10|"));
    CHECK(out.rows.back().ends_with("|complete||2|1|1|0|0|0|0|0|0"));
    CHECK(out.provenance.empty());
    // Both ids are looked up: the filter's id narrows nothing before the names are read.
    CHECK(pd::owner_ids_to_look_up(list, filters, {}, kNow, pd::NameRule::posix) ==
          std::vector<std::string>{"501", "502"});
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
    // The unidentified row's fields carry its read's cause, unreadable here.
    CHECK(all.provenance == "processes:detail:permission_denied,unreadable,unidentified");
    CHECK(all.rows.back().ends_with("|3|3|3|0|0|1|1|0|0"));

    pd::Filters by_pid;
    by_pid.pid = 12;
    CHECK(answer(list, {named("alice")}, by_pid).provenance.empty());

    pd::Filters by_name; // the unidentified row has no name to check
    by_name.name = "c";
    const auto named_rows = answer(list, {named("alice")}, by_name);
    CHECK(named_rows.provenance == "processes:detail:filter_unevaluated");
}

TEST_CASE("processes detail answer: a supported field that was not read makes the answer partial",
          "[processes]") {
    struct Case {
        FieldCause cause;
        std::string_view token;
    };
    for (const Case c : {Case{FieldCause::resource_exhausted, "resource_exhausted"},
                         Case{FieldCause::oversized, "oversized"},
                         Case{FieldCause::budget_exhausted, "budget_exhausted"},
                         Case{FieldCause::unreadable, "unreadable"}}) {
        ProcessDetail row = process(10, "a", 501);
        row.handles = std::unexpected(c.cause);
        const auto out = answer(listing({row}), {named("alice")});
        INFO(c.token);
        CHECK(out.provenance == "processes:detail:" + std::string{c.token});
        CHECK(out.rows.back().ends_with("|partial|" + std::string{c.token} + "|1|1|1|0|0|0|0|0|0"));
        pd::Filters other; // the row is ruled out, so its field is no part of the answer
        other.pid = 99;
        CHECK(answer(listing({row}), {named("alice")}, other).provenance.empty());
    }
    // A field with no source on this OS, and one that went with its process, are no gap.
    ProcessDetail gone = process(10, "a", 501);
    gone.handles = std::unexpected(FieldCause::exited);
    gone.io_read_bytes = std::unexpected(FieldCause::unsupported);
    CHECK(answer(listing({gone}), {named("alice")}).provenance.empty());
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
        return pd::build_detail_answer(status, list, {}, BoundedStatus::Rejected, {}, {}, {}, kNow,
                                       pd::kDetailMaxBytes);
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

TEST_CASE("processes detail answer: rows stop at the first one that does not fit the budget",
          "[processes]") {
    auto list = listing({process(10, "a", 501), process(11, std::string(400, 'b'), 501),
                         process(12, "c", 501)});
    const std::vector<std::string> ids{"501"};
    const AccountNameList names{{named("alice")}, false};
    const auto build = [&](std::size_t max_bytes) {
        return pd::build_detail_answer(BoundedStatus::Completed, list, ids,
                                       BoundedStatus::Completed, names, {}, {}, kNow, max_bytes,
                                       pd::NameRule::posix);
    };
    const auto whole = build(pd::kDetailMaxBytes);
    REQUIRE(whole.rows.size() == 4);
    const std::size_t first = whole.rows[0].size() + 1, second = whole.rows[1].size() + 1,
                      third = whole.rows[2].size() + 1;

    CHECK(build(pd::kSummaryReserveBytes + first + second + third).provenance.empty());

    // Room for the first and the third, but not the second: the third is not written either.
    const auto cut = build(pd::kSummaryReserveBytes + first + third);
    REQUIRE(cut.rows.size() == 2);
    CHECK(has(cut.rows[0], "process|10|"));
    CHECK(cut.rows[1].ends_with("|partial|byte_budget|3|3|1|0|0|0|0|0|0"));
    CHECK(cut.provenance == "processes:detail:byte_budget");

    // A budget smaller than the reserve still writes the summary.
    const auto none = build(10);
    REQUIRE(none.rows.size() == 1);
    CHECK(none.rows[0].ends_with("|partial|byte_budget|3|3|0|0|0|0|0|0|0"));
}

TEST_CASE("processes detail answer: a full listing with owners fits the shipped budget, and "
          "rows of the longest shape stop at it",
          "[processes]") {
    const std::string sid = "S-1-5-21-1111111111-2222222222-3333333333-500";
    ProcessDetail shape = process(1, std::string(20, 'p'), 0);
    yuzu::shared::for_each_field(shape, [](auto& field) {
        using Value = typename std::remove_cvref_t<decltype(field)>::value_type;
        if constexpr (std::is_integral_v<Value> && !std::is_same_v<Value, bool>)
            field = static_cast<Value>(123456789);
    });
    shape.owner_sid = sid;
    ProcessDetailList list = listing(
        std::vector<ProcessDetail>(yuzu::shared::kMaxProcessDetailRows, shape));
    const auto build = [&](std::string owner_name) {
        return pd::build_detail_answer(BoundedStatus::Completed, list, {sid},
                                       BoundedStatus::Completed,
                                       AccountNameList{{named(std::move(owner_name))}, false}, {}, {},
                                       kNow, pd::kDetailMaxBytes, pd::NameRule::windows);
    };
    const auto bytes_of = [](const pd::DetailAnswer& out) {
        std::size_t bytes = 0;
        for (const std::string& row : out.rows)
            bytes += row.size() + 1;
        return bytes;
    };
    const auto usual = build("EXAMPLE\\" + std::string(20, 'u'));
    CHECK(usual.provenance.empty());
    CHECK(usual.rows.size() == yuzu::shared::kMaxProcessDetailRows + 1);
    CHECK(bytes_of(usual) <= pd::kDetailMaxBytes);

    for (ProcessDetail& row : list.rows)
        row.name.assign(512, 'p');
    const auto longest = build(std::string(yuzu::shared::kMaxAccountNameBytes, 'u'));
    CHECK(longest.provenance == "processes:detail:byte_budget");
    CHECK(longest.rows.size() < yuzu::shared::kMaxProcessDetailRows);
    CHECK(longest.rows.size() > 1);
    CHECK(bytes_of(longest) <= pd::kDetailMaxBytes);
}

TEST_CASE("processes detail answer: a cut name is read once and judged in both passes",
          "[processes]") {
    // The kept name is 15 bytes, so the text after it can only come from the image.
    const std::string kept = "systemd-timesyn";
    auto list = listing({process(10, kept, 501), process(11, kept, 502),
                         process(12, "sshd", 501), process(13, "kthreadd-xxxxx", 0)});
    list.rows[0].start_token = 100u;
    list.rows[1].start_token = 101u;
    list.rows[3].name = std::string(15, 'k');
    list.rows[3].start_token = 103u;
    pd::Filters filters;
    filters.name = "timesyncd";

    std::vector<std::pair<std::uint32_t, std::optional<std::uint64_t>>> asked;
    const auto lookup = [&asked](std::uint32_t pid, std::optional<std::uint64_t> token) {
        asked.emplace_back(pid, token);
        if (pid == 10)
            return pd::ImageFact{"/usr/lib/systemd/systemd-timesyncd", false};
        if (pid == 11)
            return pd::ImageFact{"/usr/bin/python3", false}; // the image is an interpreter
        return pd::ImageFact{"", true};                        // a kernel thread
    };
    const auto out = answer_with(list, {named("alice"), named("bob")}, filters,
                                 BoundedStatus::Completed, pd::NameSource::linux_comm, lookup);

    // Asked once for each row whose kept name may be cut and lacks the text, with its token.
    REQUIRE(asked.size() == 3);
    CHECK(asked[0] == std::pair<std::uint32_t, std::optional<std::uint64_t>>{10, 100});
    CHECK(asked[1].first == 11);
    CHECK(asked[2].first == 13);

    // The row matched only through its whole name is written with its owner's name, and the
    // owner's name was asked for: its id was among the ones looked up.
    REQUIRE(out.rows.size() == 2);
    CHECK(has(out.rows[0], "process|10|1|systemd-timesyn|501|alice|ok|"));
    // The interpreter's row could not be judged: not written, and the answer says so. The kernel
    // thread has no image, so a value that lies wholly after its kept name rules it out.
    CHECK(out.rows.back().ends_with("|partial|filter_unevaluated|4|1|1|0|0|0|0|0|1"));
    CHECK(out.provenance == "processes:detail:filter_unevaluated");
    CHECK_FALSE(has(out.rows[0], "not_attempted"));
}

TEST_CASE("processes detail answer: a complete answer holds no owner name that was not attempted",
          "[processes]") {
    const auto list = listing({process(10, "systemd-timesyn", 501), process(11, "sshd", 502)});
    pd::Filters filters;
    filters.name = "timesyncd";
    const auto lookup = [](std::uint32_t, std::optional<std::uint64_t>) {
        return pd::ImageFact{"/usr/lib/systemd/systemd-timesyncd", false};
    };
    const auto out = answer_with(list, {named("alice")}, filters, BoundedStatus::Completed,
                                 pd::NameSource::linux_comm, lookup);
    CHECK(out.provenance.empty());
    for (const std::string& row : out.rows)
        CHECK_FALSE(has(row, "not_attempted"));
    REQUIRE(out.rows.size() == 2);
    CHECK(has(out.rows[0], "process|10|"));
    CHECK(out.rows[1].ends_with("|complete||2|1|1|0|0|0|0|0|0"));
}

TEST_CASE("processes detail answer: no name filter, an unidentified row or a whole name asks nothing",
          "[processes]") {
    int asked = 0;
    const auto lookup = [&asked](std::uint32_t, std::optional<std::uint64_t>) {
        ++asked;
        return pd::ImageFact{};
    };
    auto list = listing({process(10, "systemd-timesyn", 501), process(11, "sshd", 501)});
    const auto none = pd::resolve_name_facts(list, {}, pd::NameSource::linux_comm, lookup);
    CHECK(none.size() == 2);
    CHECK(asked == 0);

    pd::Filters filters;
    filters.name = "timesyn"; // the kept name already holds it
    (void)pd::resolve_name_facts(list, filters, pd::NameSource::linux_comm, lookup);
    CHECK(asked == 0);

    filters.name = "sshd2"; // sshd is whole: 4 bytes
    (void)pd::resolve_name_facts(list, filters, pd::NameSource::linux_comm, lookup);
    CHECK(asked == 1); // only the 15-byte name

    ProcessDetail unidentified;
    unidentified.pid = 12;
    unidentified.ppid = std::unexpected(FieldCause::unreadable);
    unidentified.start_token = std::unexpected(FieldCause::unreadable);
    unidentified.start_unix_ms = std::unexpected(FieldCause::unreadable);
    asked = 0;
    (void)pd::resolve_name_facts(listing({unidentified}), filters, pd::NameSource::linux_comm,
                                 lookup);
    CHECK(asked == 0);
}
