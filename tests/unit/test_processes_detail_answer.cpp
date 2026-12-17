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
using yuzu::shared::FieldCause;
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

} // namespace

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
