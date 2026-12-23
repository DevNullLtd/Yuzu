/**
 * hardware_macos_estate.hpp -- the pure half of the macOS answers for `processors`, `memory`,
 * `swap`, `chassis`, `baseboard` and `machine_id`.
 *
 * Data in, a Report out: no OS call, no I/O, no OS header. hardware_plugin.cpp does the reads.
 *
 * ESCAPING. Each sysctl or tool string is escaped EXACTLY ONCE: safe_output_field folds a
 * backslash to a slash, so a second pass corrupts the value. format_cpu_row_sampled escapes the
 * model itself; format_dimm_row does not escape the type or manufacturer columns.
 */
#pragma once

#include "hardware_estate_legs.hpp"
#include "hardware_estate_parsers.hpp"

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/run_failure_cause.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::hardware::estate {

// -- processors ---------------------------------------------------------------------------------

/// The nominal clock in MHz from `hw.cpufrequency` (Hz). Apple silicon has no such sysctl, so an
/// absent value, one under 1 MHz and one past the sanity bound (`kSaneMaxMhz`, shared with the Linux
/// leg) are all nullopt: unknown, never a made-up number. A clock is rounded to the nearest MHz, as
/// the figure shown to operators always was.
[[nodiscard]] inline std::optional<std::uint32_t> cpu_mhz_from_hz(std::optional<std::uint64_t> hz) {
    if (!hz)
        return std::nullopt;
    if (*hz < 1'000'000)
        return std::nullopt;
    const std::uint64_t mhz = *hz / 1'000'000 + (*hz % 1'000'000 >= 500'000 ? 1 : 0);
    if (mhz > kSaneMaxMhz)
        return std::nullopt;
    return static_cast<std::uint32_t>(mhz);
}

/// One `cpu` row per processor package, cores and threads divided between them. An input that was
/// not read says so: the first of unread cores, unread threads, an empty brand, then an unread or
/// uneven package count, in that order, is the one token reported, and the row cells keep what
/// was read. A package count that was not read, or that does not divide both counts, gives ONE
/// row carrying the totals. `brand` is the raw sysctl string.
[[nodiscard]] inline Report cpu_report_macos(std::string_view brand,
                                             std::optional<std::int32_t> packages,
                                             std::optional<std::int32_t> cores,
                                             std::optional<std::int32_t> threads,
                                             std::optional<std::uint32_t> mhz) {
    const std::string_view model = brand.empty() ? std::string_view{"unknown"} : brand;
    const int c = cores.value_or(0);
    const int t = threads.value_or(0);
    Report r;
    const auto note = [&r](std::string_view token) {
        if (r.token.empty()) {
            r.outcome = Outcome::constrained;
            r.token = token;
        }
    };
    if (!cores || *cores < 1)
        note("macos:sysctl_hw_physicalcpu:unread");
    if (!threads || *threads < 1)
        note("macos:sysctl_hw_logicalcpu:unread");
    if (brand.empty())
        note("macos:sysctl_machdep_cpu_brand_string:unread");
    int n = 1;
    if (!packages || *packages < 1)
        note("macos:sysctl_hw_packages:unread");
    else if (c % *packages != 0 || t % *packages != 0)
        note("macos:sysctl_hw_packages:uneven");
    else
        n = *packages;
    for (int i = 0; i < n; ++i)
        r.rows.push_back(format_cpu_row_sampled(i, model, c / n, t / n, mhz.value_or(0)));
    return r;
}

// -- model_name ---------------------------------------------------------------------------------

/// model_name|<hw.model>|sysctl. `model` is the raw sysctl string ("MacBookPro18,3"); an empty read
/// is constrained, never a row with an empty name; a read that returned only filler is unavailable
/// with its own token, because the read succeeded.
[[nodiscard]] inline Report model_name_report_macos(std::string_view model) {
    if (model.empty())
        return Report::failure(Outcome::constrained, "macos:sysctl_hw_model:unread");
    return model_name_report(clean_identity(model), kSourceSysctl, "macos:sysctl_hw_model:placeholder");
}

// -- swap ---------------------------------------------------------------------------------------

struct SwapUsage {
    std::uint64_t total_bytes = 0;
    std::uint64_t used_bytes = 0;
};

/// `swap|<device>|<total_mb>|<used_mb>|sysctl`. The total is what macOS has allocated now (it
/// grows and shrinks swap itself). A readable usage always gives the one row, whatever the total
/// (a total of 0 reads `swap|<device>|0|0|sysctl`).
[[nodiscard]] inline Report swap_report_macos(const std::optional<SwapUsage>& usage,
                                              std::string_view device) {
    if (!usage)
        return Report::failure(Outcome::constrained, "macos:sysctl_vm_swapusage:unread");
    Report r;
    constexpr std::uint64_t kMiB = 1024 * 1024;
    r.rows.push_back("swap|" + clean_identity(device) + "|" +
                     std::to_string(usage->total_bytes / kMiB) + "|" +
                     std::to_string(usage->used_bytes / kMiB) + "|" + std::string{kSourceSysctl});
    return r;
}

// -- memory -------------------------------------------------------------------------------------

/// The token of a clean `memory` read: macOS has no per-DIMM source, so the one row is a total.
inline constexpr std::string_view kMacosPerDimmAbsent = "macos:per_dimm_api:absent";

/// One aggregate `dimm|total|...` row. The size is hw.memsize; the type and manufacturer are the
/// first `SPMemoryDataType` element's own `dimm_type` / `dimm_manufacturer` (nothing else in the
/// document is read). `run_cause` is why the system_profiler run is unusable ("" when it is
/// usable). Always constrained; the one token says what is missing, and the per-DIMM token alone
/// needs BOTH fields usable.
///
/// A run that did not complete (the bounded cause) is named even when hw.memsize was not read: the
/// daily collector acts on that token, and a second failure must not hide it. The unread-size
/// token is for a run that did complete.
[[nodiscard]] inline Report memory_report_macos(std::optional<std::uint64_t> memsize_bytes,
                                                std::string_view run_cause,
                                                std::string_view json) {
    std::string type{"unknown"};
    std::string manufacturer{"-"};
    std::string cause{run_cause};
    if (cause.empty()) {
        const auto doc = nlohmann::json::parse(json, nullptr, /*allow_exceptions=*/false);
        if (doc.is_discarded()) {
            cause = "json_unparseable";
        } else {
            cause = "aggregate_fields_absent";
            const auto list = doc.is_object() ? doc.find("SPMemoryDataType") : doc.end();
            if (list != doc.end() && list->is_array() && !list->empty() &&
                list->front().is_object()) {
                const auto& first = list->front();
                const auto field = [&first](const char* key) {
                    const auto it = first.find(key);
                    return it != first.end() && it->is_string()
                               ? dimm_identity_field(it->get<std::string>())
                               : std::string{"-"};
                };
                const auto read_type = field("dimm_type");
                if (read_type != "-")
                    type = read_type;
                manufacturer = field("dimm_manufacturer");
                if (read_type != "-" && manufacturer != "-")
                    cause.clear();
            }
        }
    }

    Report r;
    r.outcome = Outcome::constrained;
    if (!memsize_bytes) {
        r.token = cause == yuzu::agent::bounded_cause(yuzu::agent::BoundedStatus::TimedOut)
                      ? std::format("macos:system_profiler_memory:{}", cause)
                      : std::string{"macos:sysctl_hw_memsize:unread"};
        r.rows.emplace_back("dimm|total|unknown|unknown|0|-|-|-");
        return r;
    }
    r.expected = cause.empty(); // every Mac's clean read
    r.token = cause.empty() ? std::string{kMacosPerDimmAbsent}
                            : std::format("macos:system_profiler_memory:{}", cause);
    r.rows.push_back(format_dimm_row("total", *memsize_bytes / (1024 * 1024), type, 0, manufacturer,
                                     "-", "-"));
    return r;
}

/// The same answer from the finished system_profiler run. A deadline or a cancel gives the
/// bounded cause `deadline_exceeded`; any other failure gives its own cause, none of them bounded.
[[nodiscard]] inline Report memory_report_macos(std::optional<std::uint64_t> memsize_bytes,
                                                const yuzu::agent::SubprocessResult& run) {
    return memory_report_macos(
        memsize_bytes,
        yuzu::agent::run_failure_cause(
            run, yuzu::agent::bounded_cause(yuzu::agent::BoundedStatus::TimedOut)),
        run.output);
}

// -- the absent sources -------------------------------------------------------------------------

/// chassis, baseboard and machine_id: macOS has no source, and the token names which one. `kind`
/// is one of those three (swap and model_name are read).
[[nodiscard]] inline Report absent_report(Kind kind) {
    return Report::failure(Outcome::unavailable, kind == Kind::machine_id
                                                     ? "macos:os_machine_id:absent"
                                                     : "macos:public_smbios_api:absent");
}

} // namespace yuzu::hardware::estate
