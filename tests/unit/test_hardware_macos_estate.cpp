/**
 * test_hardware_macos_estate.cpp -- the pure macOS layer of the hardware plugin
 * (hardware_macos_estate.hpp). No OS call: runs on every host.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/subprocess_runner.hpp>

#include "hardware_estate_emit.hpp" // result_code_for
#include "hardware_macos_estate.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::hardware::estate;

namespace {

constexpr std::uint64_t kMiB = 1024 * 1024;
constexpr std::uint64_t kThirtyTwoGiB = 34359738368ULL;

// The shape system_profiler answers on Apple Silicon.
const char* const kAppleSiliconJson = R"({"SPMemoryDataType":[{"dimm_manufacturer":"Micron",
"dimm_type":"LPDDR5","SPMemoryDataType":"32 GB"}]})";

const char* const kPerDimmOnlyJson = R"({"SPMemoryDataType":[{"_name":"Memory Slots",
"_items":[{"_name":"BANK 0","dimm_type":"DDR4","dimm_manufacturer":"Example"}]}]})";

const char* const kPipeJson =
    R"({"SPMemoryDataType":[{"dimm_type":"LP|DDR5","dimm_manufacturer":"Mi|cron\\x"}]})";

const char* const kEmptyTypeJson =
    R"({"SPMemoryDataType":[{"dimm_type":"","dimm_manufacturer":"Micron"}]})";

const char* const kNoMakerJson = R"({"SPMemoryDataType":[{"dimm_type":"LPDDR5"}]})";

const std::string kEscapedPipeBrand = "a\\|b/c d";
const std::string kDoubleEscapedPipeBrand = "a/\\|b/c d";
const std::string kEscapedPipeType = "LP\\|DDR5";
const std::string kEscapedPipeMaker = "Mi\\|cron/x";

std::vector<std::string> split_unescaped(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

} // namespace

namespace {

yuzu::agent::SubprocessResult run_of(yuzu::agent::TerminationReason why, int exit_code = -1,
                                     bool truncated = false, std::string output = {}) {
    yuzu::agent::SubprocessResult r;
    r.termination_reason = why;
    r.exit_code = exit_code;
    r.output_truncated = truncated;
    r.output = std::move(output);
    return r;
}

} // namespace

TEST_CASE("macos cpu: one package is the single sampled row with no status", "[hardware][macos_estate]") {
    const auto r = cpu_report_macos("Apple M5", 1, 10, 10, std::nullopt);
    CHECK(r.outcome == Outcome::ok);
    CHECK(r.token.empty());
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == format_cpu_row_sampled(0, "Apple M5", 10, 10, 0));
}

TEST_CASE("macos cpu: an absent clock writes '-' and stays ok", "[hardware][macos_estate]") {
    const auto r = cpu_report_macos("Apple M5", 1, 10, 10, std::nullopt);
    CHECK(r.outcome == Outcome::ok);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "cpu|0|Apple M5|10|10|-|-|-");
}

TEST_CASE("macos cpu: two reads with the same inputs give identical rows", "[hardware][macos_estate]") {
    const auto a = cpu_report_macos("Xeon", 2, 16, 32, 2400u);
    const auto b = cpu_report_macos("Xeon", 2, 16, 32, 2400u);
    CHECK(a.rows == b.rows);
    CHECK(a.outcome == b.outcome);
}

TEST_CASE("macos cpu_mhz_from_hz: absent, whole MHz and the sanity bound", "[hardware][macos_estate]") {
    CHECK_FALSE(cpu_mhz_from_hz(std::nullopt).has_value());
    CHECK(cpu_mhz_from_hz(2'600'000'000ULL) == 2600u);
    CHECK_FALSE(cpu_mhz_from_hz(0).has_value());
    CHECK_FALSE(cpu_mhz_from_hz(999'999).has_value()); // under 1 MHz is not a clock
    // rounds to the nearest MHz: half and above goes up, below half stays
    CHECK(cpu_mhz_from_hz(2'999'999'999ULL) == 3000u);
    CHECK(cpu_mhz_from_hz(2'999'500'000ULL) == 3000u);
    CHECK(cpu_mhz_from_hz(2'999'499'999ULL) == 2999u);
    CHECK(cpu_mhz_from_hz(1'000'000ULL) == 1u);
    CHECK(cpu_mhz_from_hz(100'000'499'999ULL) == 100'000u);
    CHECK_FALSE(cpu_mhz_from_hz(100'000'500'000ULL).has_value()); // rounds past the bound
    CHECK(cpu_mhz_from_hz(100'000ULL * 1'000'000) == 100'000u);
    CHECK_FALSE(cpu_mhz_from_hz(100'001ULL * 1'000'000).has_value());
}

TEST_CASE("macos cpu: two packages split the totals", "[hardware][macos_estate]") {
    const auto r = cpu_report_macos("Xeon", 2, 16, 32, 2400u);
    CHECK(r.outcome == Outcome::ok);
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[0] == "cpu|0|Xeon|8|16|2400|-|-");
    CHECK(r.rows[1] == "cpu|1|Xeon|8|16|2400|-|-");
}

TEST_CASE("macos cpu: an unread package count is one constrained row", "[hardware][macos_estate]") {
    for (const std::optional<std::int32_t> packages :
         {std::optional<std::int32_t>{}, std::optional<std::int32_t>{0}}) {
        const auto r = cpu_report_macos("Xeon", packages, 16, 32, std::nullopt);
        CHECK(r.outcome == Outcome::constrained);
        CHECK(r.token == "macos:sysctl_hw_packages:unread");
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "cpu|0|Xeon|16|32|-|-|-");
    }
}

TEST_CASE("macos cpu: an unread core count is constrained and keeps the other cells",
          "[hardware][macos_estate]") {
    for (const std::optional<std::int32_t> cores :
         {std::optional<std::int32_t>{}, std::optional<std::int32_t>{0}, std::optional<std::int32_t>{-1}}) {
        const auto r = cpu_report_macos("Apple M5", 1, cores, 10, 0.0);
        CHECK(r.outcome == Outcome::constrained);
        CHECK(r.token == "macos:sysctl_hw_physicalcpu:unread");
        REQUIRE(r.rows.size() == 1);
        // The cell keeps whatever was read (0 when absent, the value itself when below 1).
        CHECK(r.rows[0] == format_cpu_row_sampled(0, "Apple M5", cores.value_or(0), 10, 0.0));
    }
}

TEST_CASE("macos cpu: an unread thread count is constrained and keeps the other cells",
          "[hardware][macos_estate]") {
    for (const std::optional<std::int32_t> threads :
         {std::optional<std::int32_t>{}, std::optional<std::int32_t>{0}, std::optional<std::int32_t>{-1}}) {
        const auto r = cpu_report_macos("Apple M5", 1, 10, threads, 0.0);
        CHECK(r.outcome == Outcome::constrained);
        CHECK(r.token == "macos:sysctl_hw_logicalcpu:unread");
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == format_cpu_row_sampled(0, "Apple M5", 10, threads.value_or(0), 0.0));
    }
}

TEST_CASE("macos cpu: an empty brand string is constrained and the row names the model unknown",
          "[hardware][macos_estate]") {
    const auto r = cpu_report_macos("", 1, 10, 10, 0.0);
    CHECK(r.outcome == Outcome::constrained);
    CHECK(r.token == "macos:sysctl_machdep_cpu_brand_string:unread");
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == format_cpu_row_sampled(0, "unknown", 10, 10, 0.0));
}

TEST_CASE("macos cpu: the first missing input is the one token, in a fixed order",
          "[hardware][macos_estate]") {
    // cores, then threads, then brand, then packages.
    CHECK(cpu_report_macos("", std::nullopt, std::nullopt, std::nullopt, 0.0).token ==
          "macos:sysctl_hw_physicalcpu:unread");
    CHECK(cpu_report_macos("", std::nullopt, 10, std::nullopt, 0.0).token ==
          "macos:sysctl_hw_logicalcpu:unread");
    CHECK(cpu_report_macos("", std::nullopt, 10, 10, 0.0).token ==
          "macos:sysctl_machdep_cpu_brand_string:unread");
    CHECK(cpu_report_macos("Apple M5", std::nullopt, 10, 10, 0.0).token ==
          "macos:sysctl_hw_packages:unread");
    // A missing input outranks an uneven package count.
    CHECK(cpu_report_macos("Apple M5", 2, 15, std::nullopt, 0.0).token ==
          "macos:sysctl_hw_logicalcpu:unread");
}

TEST_CASE("macos cpu: packages that do not divide the counts are one constrained row",
          "[hardware][macos_estate]") {
    const auto r = cpu_report_macos("Xeon", 2, 15, 30, std::nullopt);
    CHECK(r.outcome == Outcome::constrained);
    CHECK(r.token == "macos:sysctl_hw_packages:uneven");
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "cpu|0|Xeon|15|30|-|-|-");
}

TEST_CASE("macos cpu: the brand is escaped exactly once", "[hardware][macos_estate]") {
    const auto r = cpu_report_macos("a|b\\c\nd", 1, 4, 4, std::nullopt);
    REQUIRE(r.rows.size() == 1);
    const auto f = split_unescaped(r.rows[0]);
    REQUIRE(f.size() == 8);
    CHECK(f[2] == kEscapedPipeBrand);
    CHECK(r.rows[0].find(kDoubleEscapedPipeBrand) == std::string::npos);
}

TEST_CASE("macos swap: the row is device then total then used then source",
          "[hardware][macos_estate]") {
    const auto r = swap_report_macos(SwapUsage{4096 * kMiB, 3044 * kMiB},
                                     "/System/Volumes/VM/swapfile");
    CHECK(r.outcome == Outcome::ok);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "swap|/System/Volumes/VM/swapfile|4096|3044|sysctl");
    CHECK(swap_report_macos(SwapUsage{kMiB, 0}, "").rows[0] == "swap|-|1|0|sysctl");
}

TEST_CASE("macos swap: a zero total is ok with one row", "[hardware][macos_estate]") {
    const auto r = swap_report_macos(SwapUsage{0, 0}, "/swapfile");
    CHECK(r.outcome == Outcome::ok);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "swap|/swapfile|0|0|sysctl");
}

TEST_CASE("macos swap: an unread usage is constrained with no row", "[hardware][macos_estate]") {
    const auto r = swap_report_macos(std::nullopt, "/swapfile");
    CHECK(r.outcome == Outcome::constrained);
    CHECK(r.token == "macos:sysctl_vm_swapusage:unread");
    CHECK(r.rows.empty());
}

TEST_CASE("macos memory: the Apple Silicon shape gives one total row", "[hardware][macos_estate]") {
    const auto r = memory_report_macos(kThirtyTwoGiB, "", kAppleSiliconJson);
    CHECK(r.outcome == Outcome::constrained);
    CHECK(r.token == "macos:per_dimm_api:absent");
    CHECK(r.expected);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "dimm|total|32768|LPDDR5|0|Micron|-|-");
}

TEST_CASE("macos memory: only the clean per-DIMM-absent answer is expected",
          "[hardware][macos_estate]") {
    using yuzu::agent::TerminationReason;
    for (const auto& r : {memory_report_macos(kThirtyTwoGiB, run_of(TerminationReason::deadline)),
                          memory_report_macos(kThirtyTwoGiB, run_of(TerminationReason::exited, 2)),
                          memory_report_macos(std::nullopt, run_of(TerminationReason::exited, 0)),
                          memory_report_macos(kThirtyTwoGiB, "", "{"),
                          memory_report_macos(kThirtyTwoGiB, "", kPerDimmOnlyJson)}) {
        CAPTURE(r.token);
        CHECK_FALSE(r.expected);
    }
}

TEST_CASE("macos memory: size_mb is hw.memsize whatever the tool run did",
          "[hardware][macos_estate]") {
    for (const auto& r : {memory_report_macos(kThirtyTwoGiB, "", kAppleSiliconJson),
                          memory_report_macos(kThirtyTwoGiB, "timed_out", ""),
                          memory_report_macos(kThirtyTwoGiB, "", "{")}) {
        REQUIRE(r.rows.size() == 1);
        CHECK(split_unescaped(r.rows[0])[2] == "32768");
    }
}

TEST_CASE("macos memory: a failed run keeps the total and names the cause",
          "[hardware][macos_estate]") {
    for (const std::string cause :
         {"spawn_error", "timed_out", "terminated", "output_truncated", "exit_1"}) {
        CAPTURE(cause);
        // The JSON is good: a failed run is never parsed.
        const auto r = memory_report_macos(kThirtyTwoGiB, cause, kAppleSiliconJson);
        CHECK(r.outcome == Outcome::constrained);
        CHECK(r.token == "macos:system_profiler_memory:" + cause);
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "dimm|total|32768|unknown|0|-|-|-");
    }
}

TEST_CASE("macos memory: unparseable JSON", "[hardware][macos_estate]") {
    const auto r = memory_report_macos(kThirtyTwoGiB, "", "{\"SPMemoryDataType\": [");
    CHECK(r.token == "macos:system_profiler_memory:json_unparseable");
    CHECK(r.rows[0] == "dimm|total|32768|unknown|0|-|-|-");
}

TEST_CASE("macos memory: per-DIMM items are not read", "[hardware][macos_estate]") {
    const auto r = memory_report_macos(kThirtyTwoGiB, "", kPerDimmOnlyJson);
    CHECK(r.token == "macos:system_profiler_memory:aggregate_fields_absent");
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "dimm|total|32768|unknown|0|-|-|-");
    // Wrong shapes give the same answer.
    for (const char* other : {"[]", "{}", "{\"SPMemoryDataType\":{}}",
                              "{\"SPMemoryDataType\":[{\"dimm_type\":5}]}"}) {
        CAPTURE(other);
        CHECK(memory_report_macos(kThirtyTwoGiB, "", other).token ==
              "macos:system_profiler_memory:aggregate_fields_absent");
    }
}

TEST_CASE("macos memory: an empty or missing field keeps the aggregate-absent token",
          "[hardware][macos_estate]") {
    // The usable field is still reported; the token says the other one was not read.
    const auto empty_type = memory_report_macos(kThirtyTwoGiB, "", kEmptyTypeJson);
    CHECK(empty_type.token == "macos:system_profiler_memory:aggregate_fields_absent");
    CHECK(empty_type.rows[0] == "dimm|total|32768|unknown|0|Micron|-|-");

    const auto no_maker = memory_report_macos(kThirtyTwoGiB, "", kNoMakerJson);
    CHECK(no_maker.token == "macos:system_profiler_memory:aggregate_fields_absent");
    CHECK(no_maker.rows[0] == "dimm|total|32768|LPDDR5|0|-|-|-");
}

TEST_CASE("macos memory: an unread hw.memsize outranks a tool failure",
          "[hardware][macos_estate]") {
    const auto r = memory_report_macos(std::nullopt, "timed_out", "");
    CHECK(r.outcome == Outcome::constrained);
    CHECK(r.token == "macos:sysctl_hw_memsize:unread");
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "dimm|total|unknown|unknown|0|-|-|-");
}

TEST_CASE("macos memory: tool strings are escaped once and capped", "[hardware][macos_estate]") {
    const auto r = memory_report_macos(kThirtyTwoGiB, "", kPipeJson);
    const auto f = split_unescaped(r.rows[0]);
    REQUIRE(f.size() == 8);
    CHECK(f[3] == kEscapedPipeType);
    CHECK(f[5] == kEscapedPipeMaker);

    const std::string longJson = "{\"SPMemoryDataType\":[{\"dimm_manufacturer\":\"" +
                                 std::string(300, 'm') + "\"}]}";
    const auto capped = memory_report_macos(kThirtyTwoGiB, "", longJson);
    CHECK(split_unescaped(capped.rows[0])[5] == std::string(256, 'm'));
}

TEST_CASE("macos memory: a run that did not complete is the bounded cause, the total kept",
          "[hardware][macos_estate]") {
    using yuzu::agent::carries_bounded_cause;
    using yuzu::agent::TerminationReason;
    for (const auto why : {TerminationReason::deadline, TerminationReason::cancelled}) {
        const auto r = memory_report_macos(kThirtyTwoGiB, run_of(why));
        CHECK(r.outcome == Outcome::constrained);
        CHECK(r.token == "macos:system_profiler_memory:deadline_exceeded");
        CHECK(carries_bounded_cause(r.token));
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "dimm|total|32768|unknown|0|-|-|-");
    }
}

TEST_CASE("macos memory: an unread hw.memsize does not hide a run that did not complete",
          "[hardware][macos_estate]") {
    using yuzu::agent::carries_bounded_cause;
    using yuzu::agent::TerminationReason;
    for (const auto why : {TerminationReason::deadline, TerminationReason::cancelled}) {
        const auto r = memory_report_macos(std::nullopt, run_of(why));
        CHECK(r.token == "macos:system_profiler_memory:deadline_exceeded");
        CHECK(carries_bounded_cause(r.token));
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "dimm|total|unknown|unknown|0|-|-|-");
    }
}

TEST_CASE("macos memory: an unread hw.memsize stays the token of a run that completed",
          "[hardware][macos_estate]") {
    using yuzu::agent::carries_bounded_cause;
    using yuzu::agent::TerminationReason;
    for (const auto& run : {run_of(TerminationReason::exited, 2),
                            run_of(TerminationReason::exited, 0, false, kAppleSiliconJson)}) {
        const auto r = memory_report_macos(std::nullopt, run);
        CHECK(r.token == "macos:sysctl_hw_memsize:unread");
        CHECK_FALSE(carries_bounded_cause(r.token));
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "dimm|total|unknown|unknown|0|-|-|-");
    }
}

TEST_CASE("macos memory: every other failed run gives its own token, never a bounded cause",
          "[hardware][macos_estate]") {
    using yuzu::agent::carries_bounded_cause;
    using yuzu::agent::TerminationReason;
    struct Case {
        yuzu::agent::SubprocessResult run;
        const char* token;
    };
    for (const auto& c : {
             Case{run_of(TerminationReason::spawn_error), "macos:system_profiler_memory:spawn_error"},
             Case{run_of(TerminationReason::exited, 2), "macos:system_profiler_memory:exit_2"},
             Case{run_of(TerminationReason::signaled), "macos:system_profiler_memory:terminated"},
             Case{run_of(TerminationReason::exited, 0, true),
                  "macos:system_profiler_memory:output_truncated"},
         }) {
        CAPTURE(c.token);
        const auto r = memory_report_macos(kThirtyTwoGiB, c.run);
        CHECK(r.token == c.token);
        CHECK_FALSE(carries_bounded_cause(r.token));
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "dimm|total|32768|unknown|0|-|-|-");
    }
}

TEST_CASE("macos memory: a clean run with both fields is the per-DIMM-absent answer",
          "[hardware][macos_estate]") {
    using yuzu::agent::carries_bounded_cause;
    const auto r = memory_report_macos(
        kThirtyTwoGiB,
        run_of(yuzu::agent::TerminationReason::exited, 0, false, kAppleSiliconJson));
    CHECK(r.token == "macos:per_dimm_api:absent");
    CHECK_FALSE(carries_bounded_cause(r.token));
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "dimm|total|32768|LPDDR5|0|Micron|-|-");
}

TEST_CASE("macos absent sources: one unsupported status row naming the source",
          "[hardware][macos_estate]") {
    struct Case {
        Kind kind;
        const char* row;
    };
    for (const Case c : {Case{Kind::chassis,
                              "status|chassis|unsupported|macos:public_smbios_api:absent"},
                         Case{Kind::baseboard,
                              "status|baseboard|unsupported|macos:public_smbios_api:absent"},
                         Case{Kind::machine_id,
                              "status|machine_id|unsupported|macos:os_machine_id:absent"}}) {
        const auto r = absent_report(c.kind);
        CHECK(r.outcome == Outcome::unavailable);
        CHECK(r.rows.empty());
        CHECK(status_row_for(kind_name(c.kind), r) == c.row);
        CHECK(result_code_for(r.outcome).status == YUZU_RESULT_STATUS_UNAVAILABLE);
    }
}

TEST_CASE("macos model_name: the identifier with source sysctl; an empty read is constrained",
          "[hardware][macos_estate]") {
    const auto r = model_name_report_macos("MacBookPro18,3");
    CHECK(r.outcome == Outcome::ok);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "model_name|MacBookPro18,3|sysctl");
    CHECK(status_row_for("model_name", r) == "status|model_name|supported|-");

    const auto empty = model_name_report_macos("");
    CHECK(empty.outcome == Outcome::constrained);
    CHECK(empty.token == "macos:sysctl_hw_model:unread");
    CHECK(empty.rows.empty());

    // a read that returned only filler succeeded: unavailable, and not the unread token
    const auto filler = model_name_report_macos("Default string");
    CHECK(filler.outcome == Outcome::unavailable);
    CHECK(filler.token == "macos:sysctl_hw_model:placeholder");
    CHECK(filler.rows.empty());
}
