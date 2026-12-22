/**
 * hardware_plugin.cpp — Hardware inventory plugin for Yuzu
 *
 * Actions:
 *   "manufacturer" — Returns the system manufacturer.
 *   "model"        — Returns the system model/product name.
 *   "bios"         — Returns BIOS/UEFI vendor, version, and release date.
 *   "processors"   — Lists installed CPUs with model, cores, threads, clock.
 *   "memory"       — Lists installed memory modules.
 *   "disks"        — Lists physical disk drives.
 *   "drivers_inventory" — Stable-ordered driver rows with signer/signed/INF/hardware id
 *                    (Windows + Linux; one unsupported status row on macOS).
 *   "system"       — Serial number + system UUID (CMDB correlation key).
 *   "chassis", "baseboard", "swap", "machine_id", "model_name" — the hardware-estate actions.
 *                    Windows reads them (hardware_estate_win.cpp) and Linux reads them
 *                    (hardware_estate_linux.cpp); macOS reads `swap` and `model_name` and answers
 *                    the other three `unsupported`, naming the absent source
 *                    (hardware_macos_estate.hpp).
 *
 * Output is pipe-delimited, one field per line via write_output():
 *   key|value   (for scalar actions)
 *   key|field1|field2|...  (for list actions)
 */

#include <yuzu/plugin.hpp>

#include "hardware_estate_emit.hpp"    // report_wmi_failure (typed status for a failed WMI query)
#include "hardware_estate_legs.hpp"    // chassis/baseboard/swap/machine_id/model_name Kind
#include "hardware_estate_parsers.hpp"  // pure field hygiene shared by every OS leg
#include "hardware_estate_win.hpp"      // run_windows (Windows builds only)
#include "hardware_estate_linux.hpp"    // run_linux, read_system_dmi_table (Linux builds only)
#include "hardware_wmi_rows.hpp"        // shared WMI row accessors (Windows builds only)
#include "hardware_drivers_inventory.hpp" // drivers_inventory: pure compose + Linux read shell


#include <algorithm>
#include <cstdint>
#include <exception>
#include <expected>
#include <format>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <spdlog/spdlog.h>

#if defined(__linux__)
#include <filesystem>
#include <fstream>
#include <iterator>

#include <yuzu/agent/subprocess_runner.hpp> // yuzu::agent::run_bounded_subprocess/probe_tool_path (Wave 3, ADR-3002)
#include <yuzu/agent/run_failure_cause.hpp>  // run_failure_cause: the one cause token of a finished run

#include "hardware_linux_estate.hpp" // dimm_rows_from_table, socket_designations
#include "hardware_linux_parsers.hpp"
#endif

#if defined(__APPLE__)
#include <sys/sysctl.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

#include <nlohmann/json.hpp>

#include <yuzu/agent/scoped_cfref.hpp>
#include <yuzu/agent/scoped_ioobject.hpp>
#include <yuzu/agent/subprocess_runner.hpp> // yuzu::agent::run_bounded_subprocess (Wave 3, ADR-3002)

#include <subprocess_degradation.hpp> // shared run-failure cause (agents/shared)

#include "hardware_disks_macos.hpp"
#include "hardware_macos_bios.hpp"
#include "hardware_macos_estate.hpp"
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h> // STORAGE_BUS_TYPE, for the bus-token static_asserts below
#include <wmi_bounded.hpp> // shared bounded WMI query helper (#3404 -- kills the old unbounded Next() enumerator wait; pulls in comdef.h/wbemidl.h)
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#include "hardware_disks_win.hpp" // the disks rows and the written answer
#endif

namespace {

// ── Linux: read a single-line sysfs/dmi file ──────────────────────────────

#ifdef __linux__
std::string read_dmi_file(const char* path) {
    std::ifstream f(path);
    if (!f)
        return {};
    std::string line;
    std::getline(f, line);
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
        line.pop_back();
    return line;
}
#endif

// ── macOS: native sysctlbyname / IOKit helpers ─────────────────────────────
// Wave 3 (#2380/ADR-3002 promotion): every plain `sysctl -n <name>` popen()
// call in this file becomes a direct sysctlbyname(3) (rung 1) — no shell,
// no child process. Two-call size-probe idiom per sysctlbyname(3)'s own man
// page (first call with a null buffer measures the required size).

#ifdef __APPLE__
std::string sysctl_string(const char* name) {
    std::size_t len = 0;
    if (sysctlbyname(name, nullptr, &len, nullptr, 0) != 0 || len == 0)
        return {};
    std::string buf(len, '\0');
    if (sysctlbyname(name, buf.data(), &len, nullptr, 0) != 0)
        return {};
    // Trim the trailing NUL(s) sysctlbyname includes in `len` for a
    // string-type sysctl.
    while (!buf.empty() && buf.back() == '\0')
        buf.pop_back();
    return buf;
}

template <typename T> std::optional<T> sysctl_value(const char* name) {
    T value{};
    std::size_t len = sizeof(value);
    if (sysctlbyname(name, &value, &len, nullptr, 0) != 0)
        return std::nullopt;
    return value;
}

// Reads a CFStringRef-typed IORegistry property off `entry` and converts it
// to UTF-8, following the size-then-copy CFStringGetCString idiom used by
// agents/shared/macos_console_user.hpp's console_user(). `prop` adopts
// IORegistryEntryCreateCFProperty's +1 Create-Rule reference via ScopedCFRef
// (scoped_cfref.hpp) so it is released on every return path, including the
// type-mismatch/early-return ones.
std::string io_registry_cf_string(io_object_t entry, CFStringRef key) {
    yuzu::agent::ScopedCFRef<CFTypeRef> prop(
        IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0));
    if (!prop || CFGetTypeID(prop.get()) != CFStringGetTypeID())
        return {};
    auto str = static_cast<CFStringRef>(prop.get());
    CFIndex len = CFStringGetLength(str);
    if (len <= 0)
        return {};
    CFIndex max_size = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    std::string buf(static_cast<std::size_t>(max_size), '\0');
    if (!CFStringGetCString(str, buf.data(), max_size, kCFStringEncodingUTF8))
        return {};
    return std::string(buf.c_str());
}

/// `processors` / `memory`: their rows carry no status row, so a degraded read is declared through
/// the typed status, before the rows. A clean read declares nothing.
int emit_rows_with_status(yuzu::CommandContext& ctx, std::string_view action,
                          const yuzu::hardware::estate::Report& r) {
    namespace estate = yuzu::hardware::estate;
    if (r.outcome != estate::Outcome::ok) {
        const auto code = estate::result_code_for(r.outcome);
        ctx.set_result_status(code.status, code.completeness, r.token);
        if (!r.expected)
            spdlog::warn("hardware: {} degraded read ({})", action, r.token);
    }
    for (const auto& row : r.rows)
        ctx.write_output(row);
    return 0;
}

constexpr std::chrono::seconds kSpMemoryDeadline{20};

yuzu::hardware::estate::Report build_macos(yuzu::hardware::estate::Kind kind) {
    namespace estate = yuzu::hardware::estate;
    if (kind == estate::Kind::model_name)
        return estate::model_name_report_macos(sysctl_string("hw.model"));
    if (kind != estate::Kind::swap)
        return estate::absent_report(kind);
    std::optional<estate::SwapUsage> usage;
    if (const auto x = sysctl_value<xsw_usage>("vm.swapusage"))
        usage = estate::SwapUsage{x->xsu_total, x->xsu_used};
    return estate::swap_report_macos(usage, sysctl_string("vm.swapfileprefix"));
}

/// chassis / baseboard / swap / machine_id / model_name. Same catch shape as run_windows.
int run_macos(yuzu::CommandContext& ctx, yuzu::hardware::estate::Kind kind) noexcept {
    namespace estate = yuzu::hardware::estate;
    try {
        return estate::emit_report(ctx, estate::kind_name(kind), build_macos(kind));
    } catch (...) {
        try {
            return estate::emit_report(
                ctx, estate::kind_name(kind),
                estate::Report::failure(estate::Outcome::constrained, "macos:internal_error"));
        } catch (...) {
            return 1;
        }
    }
}
#endif

// ── Windows: WMI helper class ─────────────────────────────────────────────

#ifdef _WIN32
// #3404: this plugin's own WMI enumeration now rides the shared bounded
// helper (agents/shared/wmi_bounded.hpp, PR3.3-a) instead of a private
// unbounded-wait enumerator loop -- a wedged/slow WMI provider used to hang
// this plugin indefinitely; every query below now bounds the per-Next wait,
// the whole enumeration, and the row count (BoundedQueryOptions defaults).
namespace wmi = yuzu::shared::wmi;

using yuzu::hardware::estate::report_wmi_failure;
using yuzu::hardware::estate::WmiFailure;
using yuzu::hardware::wmi_rows::wmi_row_has;
using yuzu::hardware::wmi_rows::wmi_row_string;
using yuzu::hardware::wmi_rows::wmi_row_uint32;
using yuzu::hardware::wmi_rows::wmi_row_uint64;

// Run a bounded WQL query against ROOT\CIMV2 and invoke fn(row) once per
// result row. A connect/query/enumerate failure -- or a genuinely empty
// result set -- calls fn zero times, matching the removed private
// WmiQuery's behaviour (callers already treat "fn never ran" as their
// not-found case, e.g. an empty accumulator string or a zero row count).
//
// #3404 sentinel-row decision: several callers below (do_bios,
// do_processors, do_memory) now track a `found`/`idx` flag across this call
// and emit an explicit "unknown"-valued row when it stays false/zero (the
// disks read does the same from an empty row list, in emit_disks) --
// covering BOTH the connect/query failure case AND a genuinely empty
// (connected, zero-row) result. The pre-migration WmiQuery
// class only emitted that sentinel on a connect/query failure (`!wmi.valid()`);
// a connected-but-empty query silently emitted no row at all, because the
// per-row callback -- the only place those actions wrote output -- simply
// never ran. #3404's original acceptance bar called for byte-identical
// output across the migration, which this technically violates for that one
// case. This is a deliberate, reviewed divergence, not a missed edge case:
// an explicit "unknown" row tells a consumer the probe ran and found
// nothing, where the old silent-gap behaviour was indistinguishable from
// "this plugin action produced no output for an unrelated reason" (dispatch
// failure, truncation, etc). Do not "fix" this back to match the old
// silent-gap behaviour.
//
// Return value: true when BoundedQueryResult::truncated was set (the
// row_cap in agents/shared/wmi_bounded.hpp's BoundedQueryOptions, 512 rows
// by default, was reached before enumeration finished) -- false on a
// connect/query failure or a genuinely complete enumeration. This is a
// narrow signal, not a redesign of wmi_query's contract: every existing
// caller (do_manufacturer/do_model/do_bios/do_processors/do_memory/
// do_disks/do_system) still discards it exactly as before; only do_drivers
// below reads it, because it is the one action whose result set can
// realistically exceed the row cap on a host with many installed drivers.
template <typename Fn> bool wmi_query(const wchar_t* wql, Fn&& fn, WmiFailure* failure_out = nullptr) {
    auto result = wmi::run_bounded_wmi_query(L"ROOT\\CIMV2", wql);
    if (result.error) {
        if (failure_out) {
            failure_out->error = *result.error;
            failure_out->rows_before_error = result.rows_before_error;
        }
        // gate-6 sre remediation: a connect/query/deadline failure was
        // previously indistinguishable from a genuinely-absent WMI class --
        // every caller emits the same "unknown" sentinel either way, with no
        // signal reaching the operator that this specific run hit
        // wmi::error_tokens::kWmiDeadlineExceeded (bounded-wait timeout) vs.
        // an ordinary "no such provider" outcome. wmi_plugin.cpp's own
        // actions surface result.error directly in their output; this
        // helper is a fire-and-forget accumulator instead (its callers embed
        // an "unknown" row, not an error token), so a log line is the place
        // this is observed -- EXCEPT do_processors / do_memory (a WmiFailure
        // out-parameter) and read_wmi_disks (returns it; emit_disks declares
        // the first query's status).
        spdlog::warn("hardware: WMI query failed: {}", *result.error);
        return false;
    }
    for (const auto& row : result.rows)
        fn(row);
    return result.truncated;
}
#endif

// ── manufacturer action ───────────────────────────────────────────────────

int do_manufacturer(yuzu::CommandContext& ctx) {
#ifdef __linux__
    auto mfr = read_dmi_file("/sys/class/dmi/id/sys_vendor");
    ctx.write_output(std::format("manufacturer|{}", mfr.empty() ? "unknown" : mfr));

#elif defined(__APPLE__)
    auto mfr = sysctl_string("hw.manufacturer");
    // Apple hardware always says "Apple" but sysctl may not have this key
    ctx.write_output(std::format("manufacturer|{}", mfr.empty() ? "Apple Inc." : mfr));

#elif defined(_WIN32)
    std::string mfr;
    wmi_query(L"SELECT Manufacturer FROM Win32_ComputerSystem",
              [&](const wmi::WmiRow& row) { mfr = wmi_row_string(row, "Manufacturer"); });
    ctx.write_output(std::format("manufacturer|{}", mfr.empty() ? "unknown" : mfr));

#else
    ctx.write_output("manufacturer|unknown");
#endif
    return 0;
}

// ── model action ──────────────────────────────────────────────────────────

int do_model(yuzu::CommandContext& ctx) {
#ifdef __linux__
    auto model = read_dmi_file("/sys/class/dmi/id/product_name");
    ctx.write_output(std::format("model|{}", model.empty() ? "unknown" : model));

#elif defined(__APPLE__)
    auto model = sysctl_string("hw.model");
    ctx.write_output(std::format("model|{}", model.empty() ? "unknown" : model));

#elif defined(_WIN32)
    std::string model;
    wmi_query(L"SELECT Model FROM Win32_ComputerSystem",
              [&](const wmi::WmiRow& row) { model = wmi_row_string(row, "Model"); });
    ctx.write_output(std::format("model|{}", model.empty() ? "unknown" : model));

#else
    ctx.write_output("model|unknown");
#endif
    return 0;
}

// ── bios action ───────────────────────────────────────────────────────────

int do_bios(yuzu::CommandContext& ctx) {
#ifdef __linux__
    auto vendor = read_dmi_file("/sys/class/dmi/id/bios_vendor");
    auto version = read_dmi_file("/sys/class/dmi/id/bios_version");
    auto date = read_dmi_file("/sys/class/dmi/id/bios_date");
    ctx.write_output(std::format("bios_vendor|{}", vendor.empty() ? "unknown" : vendor));
    ctx.write_output(std::format("bios_version|{}", version.empty() ? "unknown" : version));
    ctx.write_output(std::format("bios_date|{}", date.empty() ? "unknown" : date));

#elif defined(__APPLE__)
    // macOS doesn't expose traditional BIOS; report boot ROM / system
    // firmware version. hardware/do_bios#1 — read-only, no operator input;
    // rung 2 (no public Boot-ROM/firmware-version API on macOS) via the
    // bounded runner instead of a raw popen (docs/agent-spawn-sink-manifest.md).
    auto res = yuzu::agent::run_bounded_subprocess(
        {"/usr/sbin/system_profiler", "SPHardwareDataType"},
        yuzu::agent::SubprocessOptions{.deadline = std::chrono::seconds(20)});
    // A killed-at-deadline or capacity-truncated capture can still have
    // tool_ran=true with partial/garbled text (SubprocessResult's own
    // contract: "callers MUST check timed_out before trusting ... output").
    // Treat either as no better than a failed run, same as tool_ran=false.
    if (!res.tool_ran || res.timed_out || res.output_truncated || res.exit_code != 0) {
        spdlog::warn("hardware: degraded shell-out (timed_out={}, tool_ran={}, truncated={}, "
                     "exit_code={}): {}",
                     res.timed_out, res.tool_ran, res.output_truncated, res.exit_code,
                     "/usr/sbin/system_profiler SPHardwareDataType");
    }
    auto rom = (res.tool_ran && !res.timed_out && !res.output_truncated && res.exit_code == 0)
                   ? yuzu::hardware::macos::parse_boot_rom_version(res.output)
                   : std::string{};
    ctx.write_output("bios_vendor|Apple");
    ctx.write_output(std::format("bios_version|{}", rom.empty() ? "unknown" : rom));
    ctx.write_output("bios_date|N/A");

#elif defined(_WIN32)
    bool found = false;
    wmi_query(L"SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS",
              [&](const wmi::WmiRow& row) {
                  found = true;
                  auto vendor = wmi_row_string(row, "Manufacturer");
                  auto version = wmi_row_string(row, "SMBIOSBIOSVersion");
                  auto date = wmi_row_string(row, "ReleaseDate");
                  // WMI date format: "20240315000000.000000+000" → extract YYYY-MM-DD
                  if (date.size() >= 8) {
                      date = date.substr(0, 4) + "-" + date.substr(4, 2) + "-" + date.substr(6, 2);
                  }
                  ctx.write_output(
                      std::format("bios_vendor|{}", vendor.empty() ? "unknown" : vendor));
                  ctx.write_output(
                      std::format("bios_version|{}", version.empty() ? "unknown" : version));
                  ctx.write_output(std::format("bios_date|{}", date.empty() ? "unknown" : date));
              });
    // Deliberate #3404 divergence from silent-gap-on-empty -- see wmi_query()'s
    // doc comment above.
    if (!found) {
        ctx.write_output("bios_vendor|unknown");
        ctx.write_output("bios_version|unknown");
        ctx.write_output("bios_date|unknown");
    }

#else
    ctx.write_output("bios_vendor|unknown");
    ctx.write_output("bios_version|unknown");
    ctx.write_output("bios_date|unknown");
#endif
    return 0;
}

// ── system action (serial number + system UUID) ────────────────────────────
//
// The hardware serial + SMBIOS/firmware UUID are the device's stable CMDB
// primary correlation key (e.g. for ServiceNow reconciliation). Both are
// machine-scope identifiers, no per-user data. Empty → the stable "unknown"
// sentinel so the daily-sync canonical hash does not flap when a value is
// genuinely absent (e.g. a VM with no SMBIOS serial).

int do_system(yuzu::CommandContext& ctx) {
#ifdef __linux__
    // /sys/class/dmi/id/product_serial and product_uuid are 0400 (root-owned) and the agent
    // runs unprivileged. The packaged unit grants CAP_DAC_READ_SEARCH as an ambient
    // capability (the dev/UAT launcher uses setpriv --ambient-caps instead; no file capability, WP13/F21); this in-process
    // ifstream reads with the effective set. The agent clears its inheritable and ambient
    // sets at start, so an exec'd child such as dmidecode does NOT get it, which is why the
    // read stays in-process. Without the capability (opt-out, dev/manual launch) both
    // fields read "unknown".
    auto serial = read_dmi_file("/sys/class/dmi/id/product_serial");
    auto uuid = read_dmi_file("/sys/class/dmi/id/product_uuid");
    ctx.write_output(std::format("serial|{}", serial.empty() ? "unknown" : serial));
    ctx.write_output(std::format("system_uuid|{}", uuid.empty() ? "unknown" : uuid));

#elif defined(__APPLE__)
    // Native IOKit read of the IOPlatformExpertDevice registry entry (rung 1)
    // instead of shelling out to `ioreg | awk`. ScopedIOObject/ScopedCFRef
    // (agents/core/include/yuzu/agent/scoped_{ioobject,cfref}.hpp) own the
    // Mach port / CF references so every return path releases them.
    std::string serial;
    std::string uuid;
    {
        yuzu::agent::ScopedIOObject expert(IOServiceGetMatchingService(
            kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice")));
        if (expert) {
            serial = io_registry_cf_string(expert.get(), CFSTR(kIOPlatformSerialNumberKey));
            uuid = io_registry_cf_string(expert.get(), CFSTR(kIOPlatformUUIDKey));
        }
    }
    ctx.write_output(std::format("serial|{}", serial.empty() ? "unknown" : serial));
    ctx.write_output(std::format("system_uuid|{}", uuid.empty() ? "unknown" : uuid));

#elif defined(_WIN32)
    std::string serial;
    std::string uuid;
    wmi_query(L"SELECT SerialNumber FROM Win32_BIOS", [&](const wmi::WmiRow& row) {
        serial = wmi_row_string(row, "SerialNumber");
    });
    wmi_query(L"SELECT UUID FROM Win32_ComputerSystemProduct",
              [&](const wmi::WmiRow& row) { uuid = wmi_row_string(row, "UUID"); });
    ctx.write_output(std::format("serial|{}", serial.empty() ? "unknown" : serial));
    ctx.write_output(std::format("system_uuid|{}", uuid.empty() ? "unknown" : uuid));

#else
    ctx.write_output("serial|unknown");
    ctx.write_output("system_uuid|unknown");
#endif
    return 0;
}

#ifdef __linux__
// One info line per rung that gave no answer, so an empty or reduced result is explained. The reason
// is a closed token; the line carries no host data.
void log_skipped_rungs(std::string_view action,
                       const std::vector<yuzu::hardware::linuxestate::Skip>& skipped) {
    for (const auto& k : skipped)
        spdlog::info("hardware: {} rung '{}' skipped ({})", action, k.rung, k.reason);
}
#endif

// ── processors action ─────────────────────────────────────────────────────

int do_processors(yuzu::CommandContext& ctx, [[maybe_unused]] std::string_view data_dir) {
#ifdef __linux__
    // The pure parser groups /proc/cpuinfo by physical id and reads the nominal clock (never the live
    // "cpu MHz" sample: #6863); the two cpufreq attributes it may use come through read_file_fn. The
    // socket designation comes from the SMBIOS type 4 structures, read once, paired by ordinal with the
    // packages (cpu_rows_linux: every socket "-" when the two lists do not agree).
    const auto read_file_fn = [](const std::string& path) -> std::string {
        std::ifstream f(path, std::ios::binary);
        return f ? std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>())
                 : std::string{};
    };
    namespace lx = yuzu::hardware::linuxestate;
    const auto ladder = lx::cpu_rows_linux(read_file_fn("/proc/cpuinfo"), read_file_fn,
                                           [&] { return lx::read_system_dmi_table(data_dir); });
    log_skipped_rungs("processors", ladder.skipped);
    if (ladder.rows.empty()) {
        ctx.write_output("cpu|0|unknown|0|0|0|-|-");
    } else {
        for (const auto& row : ladder.rows)
            ctx.write_output(row);
    }

#elif defined(__APPLE__)
    auto brand = sysctl_string("machdep.cpu.brand_string");
    const auto packages = sysctl_value<int32_t>("hw.packages");
    const auto cores = sysctl_value<int32_t>("hw.physicalcpu");
    const auto threads = sysctl_value<int32_t>("hw.logicalcpu");
    // hw.cpufrequency is absent on Apple Silicon (sysctlbyname fails with ENOENT): the clock is then
    // unknown and the cell reads `-`.
    const auto mhz =
        yuzu::hardware::estate::cpu_mhz_from_hz(sysctl_value<uint64_t>("hw.cpufrequency"));
    return emit_rows_with_status(
        ctx, "processors",
        yuzu::hardware::estate::cpu_report_macos(brand, packages, cores, threads, mhz));

#elif defined(_WIN32)
    int idx = 0;
    WmiFailure wmi_failure;
    wmi_query(L"SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, "
              L"SocketDesignation, ProcessorId, Architecture, Stepping FROM Win32_Processor",
              [&](const wmi::WmiRow& row) {
                  auto name = wmi_row_string(row, "Name");
                  auto cores = wmi_row_uint32(row, "NumberOfCores");
                  auto threads = wmi_row_uint32(row, "NumberOfLogicalProcessors");
                  auto mhz = wmi_row_uint32(row, "MaxClockSpeed");
                  // Appended columns come from the class this row already comes from, so there
                  // is no cross-source join. MaxClockSpeed (the nominal clock) is stable between
                  // cycles; a live reading would flap the daily hash.
                  const auto socket = yuzu::hardware::estate::socket_designation_field(
                      wmi_row_string(row, "SocketDesignation"));
                  // An absent Architecture must stay absent: 0 is a real value (x86).
                  // A present-but-unparsable value is also "unknown", not 0: wmi_row_uint32 maps a
                  // parse failure to 0, which would read as x86.
                  std::optional<std::uint32_t> arch;
                  const std::string arch_s = wmi_row_string(row, "Architecture");
                  if (!arch_s.empty() && arch_s.size() <= 4 &&
                      std::all_of(arch_s.begin(), arch_s.end(),
                                  [](char c) { return c >= '0' && c <= '9'; }))
                      arch = wmi_row_uint32(row, "Architecture");
                  const auto stepping = yuzu::hardware::estate::stepping_field(
                      wmi_row_string(row, "ProcessorId"), arch, wmi_row_string(row, "Stepping"));
                  ctx.write_output(yuzu::hardware::estate::format_cpu_row(
                      idx++, name, cores, threads, mhz, socket, stepping));
              },
              &wmi_failure);
    // Deliberate #3404 divergence from silent-gap-on-empty -- see wmi_query()'s
    // doc comment above.
    if (idx == 0) {
        ctx.write_output("cpu|0|unknown|0|0|0|-|-");
        report_wmi_failure(ctx, "processors", wmi_failure);
    }

#else
    ctx.write_output("cpu|0|unknown|0|0|0|-|-");
#endif
    return 0;
}

// ── memory action ─────────────────────────────────────────────────────────

int do_memory(yuzu::CommandContext& ctx, [[maybe_unused]] std::string_view data_dir) {
#ifdef __linux__
    // Ladder (memory_rows_linux): the SMBIOS type 17 structures read in-process (the live table, else
    // the start-up snapshot); then dmidecode (needs root); then the /proc/meminfo total. The table rung
    // is all or nothing: this action carries no status row, so a partial DIMM list would read as a
    // smaller RAM total, and an incomplete table falls through to the next rung.
    namespace lx = yuzu::hardware::linuxestate;
    const auto ladder = lx::memory_rows_linux(
        [&] { return lx::read_system_dmi_table(data_dir); },
        [] {
            // hardware/do_memory#1 -- dmidecode runs unprivileged here: it typically fails
            // EPERM/empty (docs/agent-spawn-sink-manifest.md). Rung 2 via the bounded runner instead of
            // a raw popen; the text parsing is the pure, unit-tested parse_dmidecode_memory. A run cut
            // short (deadline, truncation, a non-zero exit) names its cause and is never parsed: a
            // partial device list would read as a reduced RAM total.
            const auto path = yuzu::agent::probe_tool_path({"/usr/sbin/dmidecode", "/sbin/dmidecode"});
            if (path.empty())
                return lx::DmidecodeRun{.tool_absent = true, .cause = {}, .output = {}};
            auto res = yuzu::agent::run_bounded_subprocess(
                {path, "-t", "memory"},
                yuzu::agent::SubprocessOptions{.deadline = std::chrono::seconds(10)});
            return lx::DmidecodeRun{.tool_absent = false,
                                    .cause = yuzu::agent::run_failure_cause(res),
                                    .output = std::move(res.output)};
        },
        []() -> std::optional<std::string> {
            std::ifstream meminfo("/proc/meminfo");
            if (!meminfo)
                return std::nullopt;
            return std::string((std::istreambuf_iterator<char>(meminfo)), std::istreambuf_iterator<char>());
        });
    log_skipped_rungs("memory", ladder.skipped);
    for (const auto& row : ladder.rows)
        ctx.write_output(row);

#elif defined(__APPLE__)
    const auto mem = sysctl_value<uint64_t>("hw.memsize");
    // hardware/do_memory#2 — read-only, no operator input; rung 2 (no public memory-type API on
    // macOS) via the bounded runner (docs/agent-spawn-sink-manifest.md).
    const auto res = yuzu::agent::run_bounded_subprocess(
        {"/usr/sbin/system_profiler", "SPMemoryDataType", "-json"},
        yuzu::agent::SubprocessOptions{.deadline = kSpMemoryDeadline});
    return emit_rows_with_status(ctx, "memory",
                                 yuzu::hardware::estate::memory_report_macos(mem, res));

#elif defined(_WIN32)
    bool found = false;
    WmiFailure wmi_failure;
    wmi_query(L"SELECT DeviceLocator, Capacity, MemoryType, SMBIOSMemoryType, Speed, "
              L"Manufacturer, PartNumber, SerialNumber FROM Win32_PhysicalMemory",
              [&](const wmi::WmiRow& row) {
                  found = true;
                  auto slot = wmi_row_string(row, "DeviceLocator");
                  auto capacity = wmi_row_uint64(row, "Capacity");
                  auto speed = wmi_row_uint32(row, "Speed");
                  auto smbios_type = wmi_row_uint32(row, "SMBIOSMemoryType");
                  const auto type_str = yuzu::hardware::estate::dimm_type_name(smbios_type);
                  auto size_mb = capacity / (1024 * 1024);
                  // The module's own identity strings; OEM filler and empty -> "-". The pure
                  // formatter escapes `slot` (WMI text) like the appended identity columns.
                  ctx.write_output(yuzu::hardware::estate::format_dimm_row(
                      slot, size_mb, type_str, speed,
                      yuzu::hardware::estate::dimm_identity_field(wmi_row_string(row, "Manufacturer")),
                      yuzu::hardware::estate::dimm_identity_field(wmi_row_string(row, "PartNumber")),
                      yuzu::hardware::estate::dimm_identity_field(wmi_row_string(row, "SerialNumber"))));
              },
              &wmi_failure);
    // Deliberate #3404 divergence from silent-gap-on-empty -- see wmi_query()'s
    // doc comment above.
    if (!found) {
        ctx.write_output("dimm|unknown|0|unknown|0|-|-|-");
        report_wmi_failure(ctx, "memory", wmi_failure);
    }

#else
    ctx.write_output("dimm|unknown|0|unknown|0|-|-|-");
#endif
    return 0;
}

// ── disks action ──────────────────────────────────────────────────────────

#ifdef _WIN32
namespace windisk = yuzu::hardware::windisk;

// hardware_disks_win.hpp maps plain integers so every host can test it; these pin them to the SDK.
static_assert(windisk::bus_token(BusTypeScsi) == "scsi");
static_assert(windisk::bus_token(BusTypeAta) == "sata");
static_assert(windisk::bus_token(BusTypeUsb) == "usb");
static_assert(windisk::bus_token(BusTypeRAID) == "raid");
static_assert(windisk::bus_token(BusTypeiScsi) == "iscsi");
static_assert(windisk::bus_token(BusTypeSas) == "sas");
static_assert(windisk::bus_token(BusTypeSata) == "sata");
static_assert(windisk::bus_token(BusTypeSd) == "sd");
static_assert(windisk::bus_token(BusTypeMmc) == "mmc");
static_assert(windisk::bus_token(BusTypeVirtual) == "virtual");
static_assert(windisk::bus_token(BusTypeFileBackedVirtual) == "virtual");
static_assert(windisk::bus_token(BusTypeSpaces) == "spaces");
static_assert(windisk::bus_token(BusTypeNvme) == "nvme");
static_assert(yuzu::agent::win::kMaxPhysicalDrives == 64,
              "agents/plugins/hardware/README.md and content/definitions/hardware.yaml state this "
              "limit; change them with it");

// The Win32_DiskDrive rows `wql` selects (a property it leaves out reads empty), or what the failed
// query left behind.
std::expected<std::vector<windisk::WmiDisk>, WmiFailure> read_wmi_disks(const wchar_t* wql) {
    std::vector<windisk::WmiDisk> disks;
    WmiFailure failure;
    wmi_query(
        wql,
        [&](const wmi::WmiRow& row) {
            disks.push_back({wmi_row_has(row, "Index")
                                 ? std::optional{wmi_row_uint32(row, "Index")}
                                 : std::nullopt,
                             wmi_row_string(row, "Model"),
                             wmi_row_uint64(row, "Size") / (1024ULL * 1024 * 1024),
                             wmi_row_string(row, "MediaType"),
                             wmi_row_string(row, "PNPDeviceID")});
        },
        &failure);
    if (!failure.error.empty())
        return std::unexpected(std::move(failure));
    return disks;
}
#endif

int do_disks(yuzu::CommandContext& ctx) {
#ifdef __linux__
    // Native /sys/block walk instead of `lsblk -dno NAME,SIZE,TYPE,MODEL,
    // TRAN` (rung 1). The enumeration + every per-device file read below is
    // injected into hardware_linux_parsers.hpp::build_linux_disk_rows so the
    // row-building logic itself is unit-testable without a real sysfs tree.
    std::vector<std::string> names;
    try {
        std::error_code ec;
        for (const auto& entry :
             std::filesystem::directory_iterator("/sys/block", ec)) {
            if (ec)
                break;
            names.push_back(entry.path().filename().string());
        }
    } catch (const std::filesystem::filesystem_error&) {
        // A device disappeared mid-enumeration (rare sysfs TOCTOU) --
        // fall through with whatever was collected so far; empty falls
        // through to the sentinel row below.
    }
    auto read_file_fn = [](const std::string& path) -> std::string {
        std::ifstream f(path, std::ios::binary);
        if (!f)
            return {};
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    auto read_link_fn = [](const std::string& path) -> std::string {
        std::error_code ec;
        auto target = std::filesystem::read_symlink(path, ec);
        return ec ? std::string{} : target.string();
    };
    auto rows = yuzu::hardware::linuxutil::build_linux_disk_rows(names, read_file_fn, read_link_fn);
    if (!rows.empty()) {
        for (const auto& row : rows)
            ctx.write_output(row);
    } else {
        ctx.write_output("disk|0|unknown|0|unknown|unknown");
    }

#elif defined(__APPLE__)
    // hardware/do_disks#1 — read-only, no operator input; rung 2 (no public
    // per-disk enumeration API covers NVMe+SATA+size+model in one call) via
    // the bounded runner instead of a raw popen
    // (docs/agent-spawn-sink-manifest.md). The JSON parser itself
    // (hardware_disks_macos.hpp) is UNCHANGED — only this acquisition call
    // site moved.
    auto res = yuzu::agent::run_bounded_subprocess(
        {"/usr/sbin/system_profiler", "SPStorageDataType", "SPNVMeDataType",
         "SPSerialATADataType", "-json"},
        yuzu::agent::SubprocessOptions{.deadline = std::chrono::seconds(20)});
    // A killed-at-deadline or truncated capture would almost always fail
    // JSON parsing anyway (macos_disk_rows_or_sentinel() already falls back
    // to the sentinel on any parse error), but reject it explicitly here
    // too rather than relying on that as the only safety net.
    if (!res.tool_ran || res.timed_out || res.output_truncated || res.exit_code != 0) {
        spdlog::warn("hardware: degraded shell-out (timed_out={}, tool_ran={}, truncated={}, "
                     "exit_code={}): {}",
                     res.timed_out, res.tool_ran, res.output_truncated, res.exit_code,
                     "/usr/sbin/system_profiler SPStorageDataType SPNVMeDataType "
                     "SPSerialATADataType -json");
    }
    auto sp_json = (res.tool_ran && !res.timed_out && !res.output_truncated &&
                    res.exit_code == 0)
                       ? res.output
                       : std::string{};
    for (const auto& row : yuzu::hardware::macos::macos_disk_rows_or_sentinel(sp_json)) {
        ctx.write_output(row);
    }

#elif defined(_WIN32)
    // A failed first query keeps no row and falls through to the sentinel row, with its status.
    const auto first =
        read_wmi_disks(L"SELECT Index, Model, Size, MediaType, PNPDeviceID FROM Win32_DiskDrive");
    windisk::emit_disks(
        ctx, first.value_or(std::vector<windisk::WmiDisk>{}),
        [](const auto& indices) {
            return yuzu::agent::win::read_physical_drives(yuzu::agent::win::kPhysicalDrivesDeadline,
                                                          indices);
        },
        [] { return read_wmi_disks(L"SELECT Index, PNPDeviceID FROM Win32_DiskDrive"); },
        first ? WmiFailure{} : first.error());

#else
    ctx.write_output("disk|0|unknown|0|unknown|unknown");
#endif
    return 0;
}

// ── drivers action ────────────────────────────────────────────────────────
// Installed driver inventory (BRD row 115 — docs/dex-brd-coverage.md D5).
// Windows: Win32_PnPSignedDriver (name, version, date, provider, class) — the
// canonical signed-driver registry; the query can take several seconds, which
// is fine for an on-demand/gathered question. Linux: loaded kernel modules
// via lsmod (no version/date without a per-module modinfo walk — left empty
// rather than guessed). Other platforms emit the house unknown row.

#ifdef _WIN32
// CIM_DATETIME "yyyymmddHHMMSS.mmmmmm±UUU" → "yyyy-mm-dd" ("" when malformed).
std::string cim_date_to_iso(const std::string& cim) {
    if (cim.size() < 8)
        return {};
    for (int i = 0; i < 8; ++i)
        if (cim[static_cast<std::size_t>(i)] < '0' || cim[static_cast<std::size_t>(i)] > '9')
            return {};
    return cim.substr(0, 4) + "-" + cim.substr(4, 2) + "-" + cim.substr(6, 2);
}
#endif

int do_drivers(yuzu::CommandContext& ctx) {
#ifdef _WIN32
    int idx = 0;
    bool truncated =
        wmi_query(L"SELECT DeviceName, DriverVersion, DriverDate, DriverProviderName, "
                  L"DeviceClass FROM Win32_PnPSignedDriver WHERE DeviceName IS NOT NULL",
                  [&](const wmi::WmiRow& row) {
                      auto name = wmi_row_string(row, "DeviceName");
                      auto version = wmi_row_string(row, "DriverVersion");
                      auto date = cim_date_to_iso(wmi_row_string(row, "DriverDate"));
                      auto provider = wmi_row_string(row, "DriverProviderName");
                      auto dev_class = wmi_row_string(row, "DeviceClass");
                      ctx.write_output(std::format("driver|{}|{}|{}|{}|{}|{}", idx++, name,
                                                   version, date, provider, dev_class));
                  });
    // Deliberate #3404 divergence from silent-gap-on-empty -- see wmi_query()'s
    // doc comment above.
    if (idx == 0)
        ctx.write_output("driver|0|unknown||||");
    // wmi_query's row_cap (512, agents/shared/wmi_bounded.hpp) was reached --
    // the driver list above is incomplete. "__truncated__" in the name slot
    // mirrors the same hit-cap sentinel convention already used for a capped
    // list elsewhere in the agent (services_plugin.cpp's macOS do_list,
    // "svc|__truncated__|-|<total_seen>|-") -- it cannot collide with a real
    // DeviceName, and the reached count rides in the idx slot.
    else if (truncated)
        ctx.write_output(std::format("driver|{}|__truncated__||||", idx));

#elif defined(__linux__)
    // Read /proc/modules directly — it is the exact source lsmod pretty-prints,
    // so a shell-out (fork/exec + /bin/sh dependency) buys nothing. First
    // whitespace-separated field per line is the module name.
    std::ifstream modules("/proc/modules");
    int idx = 0;
    std::string line;
    while (std::getline(modules, line)) {
        std::istringstream ls(line);
        std::string module;
        ls >> module;
        if (!module.empty())
            ctx.write_output(std::format("driver|{}|{}|||kernel|module", idx++, module));
    }
    if (idx == 0)
        ctx.write_output("driver|0|unknown||||");

#else
    ctx.write_output("driver|0|unknown||||");
#endif
    return 0;
}

// ── drivers_inventory action ──────────────────────────────────────────────
// The stable-ordered, bounded sibling of `drivers` (which stays idx-ordered and unchanged): adds
// signer / signed state / INF / hardware id, sorts and de-duplicates every row, and leads with a
// typed status row. The row grammar, ordering and every parser live in
// hardware_drivers_inventory.hpp so the unit suite runs them on any host; this function is only
// the OS read plus the output.
//   Windows: Win32_PnPSignedDriver straight through run_bounded_wmi_query with a 4096-row cap (not
//            the 512-row wmi_query wrapper, which truncates real hosts).
//   Linux:   /proc/modules plus /sys/module/<m>/{version,taint} (hardware_drivers_inventory.hpp
//            read_linux, no-follow bounded reads, no subprocess, no .ko parsing).
//   macOS:   no public kext/dext enumeration API: one unsupported status row.

int do_drivers_inventory(yuzu::CommandContext& ctx) {
    namespace di = yuzu::hardware::drivers_inventory;
#if defined(_WIN32) || defined(__linux__)
    yuzu::shared::ConstraintAccumulator acc;
    std::vector<di::Row> rows;
#ifdef _WIN32
    auto result = wmi::run_bounded_wmi_query(
        L"ROOT\\CIMV2",
        L"SELECT DeviceName, DriverVersion, DriverDate, DriverProviderName, DeviceClass, Signer, "
        L"IsSigned, InfName, HardWareID FROM Win32_PnPSignedDriver WHERE DeviceName IS NOT NULL",
        wmi::BoundedQueryOptions{.row_cap = di::kRowCap});
    if (result.error) {
        // A failed query is never an empty supported answer: it is a constrained, row-less one.
        spdlog::warn("hardware: drivers_inventory WMI query failed: {}", *result.error);
        acc.add_failure(std::string{di::kWindowsPrefix} + *result.error);
    } else {
        rows.reserve(result.rows.size());
        for (const auto& r : result.rows)
            rows.push_back(di::row_from_wmi(r));
        if (result.truncated)
            acc.add_failure(di::kWindowsRowCap);
    }
#else
    rows = di::read_linux("/proc/modules", "/sys/module", acc);
#endif
    const auto composed = di::compose(std::move(rows), acc);
    for (const auto& line : composed.lines)
        ctx.write_output(line);
    if (composed.constrained)
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              composed.tokens);
    else
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
#else
    const std::string_view token = di::kMacosUnsupported;
    ctx.write_output(di::unsupported_line(token));
    ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL, token);
#endif
    return 0;
}

// ABI4 capability declarations (#2204). Windows reads WMI throughout — the
// ADR-3002 context section names this plugin's WMI usage as an existing
// rung-1 example ("Windows plugins live here (hardware/bitlocker/
// license_scan via WMI)"). Wave 3 (#2380/ADR-3002 promotion) moved Linux
// "disks" onto a native /sys/block walk (rung 1, was ungoverned rung-3
// `lsblk`) and "memory" onto the bounded runner (rung 2, was raw popen);
// macOS "manufacturer"/"model"/"processors"/"system" are now direct
// sysctlbyname(3)/IOKit calls (rung 1, were raw popen); macOS "bios"/"disks"
// still shell out (no public API answers either question) but now via the
// bounded runner (rung 2) instead of raw popen (rung 3). "drivers" remains
// unsupported on macOS (no public per-driver/kext enumeration API). "memory"
// stays CONSTRAINED on Linux/macOS: Linux falls back to an aggregate total without
// privilege, and macOS has no per-DIMM source, so it reports the total with the type
// and manufacturer from system_profiler (rung 2). The five hardware-estate actions
// (chassis/baseboard/swap/machine_id/model_name) are read on Windows (rung 1,
// hardware_estate_win.cpp; model_name from the SMBIOS type 1 structure) and on Linux (rung 1,
// hardware_estate_linux.cpp; chassis and baseboard CONSTRAINED because their serials are
// root-only; model_name from three world-readable sysfs attributes); macOS reads swap and
// model_name (hw.model), both rung 1, and declares the other three UNSUPPORTED, naming the
// absent source.
const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "manufacturer",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/sys/class/dmi/id/sys_vendor", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctlbyname(hw.manufacturer)", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_ComputerSystem.Manufacturer", nullptr},
    },
    {
        /* .action      = */ "model",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/sys/class/dmi/id/product_name", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctlbyname(hw.model)", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_ComputerSystem.Model", nullptr},
    },
    {
        /* .action      = */ "bios",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/sys/class/dmi/id/bios_vendor + bios_version + bios_date", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 2,
         "run_bounded_subprocess(system_profiler SPHardwareDataType) + native parser "
         "(hardware_macos_bios.hpp)",
         nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_BIOS", nullptr},
    },
    {
        /* .action      = */ "processors",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/proc/cpuinfo + cpufreq base_frequency/cpuinfo_max_freq (nominal clock) + SMBIOS type 4 "
         "(socket designation)",
         nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctlbyname(machdep.cpu.*, hw.*cpu*, hw.packages)", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_Processor", nullptr},
    },
    {
        /* .action      = */ "memory",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 2,
         "SMBIOS type 17 from /sys/firmware/dmi/tables/DMI or the start-up snapshot; else "
         "run_bounded_subprocess(dmidecode -t memory)",
         "falls back to the aggregate MemTotal from /proc/meminfo (no per-DIMM detail) when the "
         "table is unreadable or incomplete and dmidecode is unavailable or unprivileged"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 2,
         "sysctlbyname(hw.memsize) + run_bounded_subprocess(system_profiler SPMemoryDataType "
         "-json)",
         "one aggregate row, no per-DIMM breakdown (macOS has no public per-DIMM API); type and "
         "manufacturer are read where system_profiler reports its two top-level fields (measured "
         "on one Apple Silicon host); when only one is reported, that field is kept, the other is "
         "unknown or - and the answer is macos:system_profiler_memory:aggregate_fields_absent; a "
         "system_profiler run that fails or whose output does not parse keeps the total, shows "
         "unknown and -, and answers macos:system_profiler_memory:<cause>"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_PhysicalMemory", nullptr},
    },
    {
        /* .action      = */ "disks",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/sys/block/*/{size,device/model} native walk", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 2,
         "run_bounded_subprocess(system_profiler SPStorageDataType SPNVMeDataType "
         "SPSerialATADataType -json) + native parser (hardware_disks_macos.hpp)",
         nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "WMI Win32_DiskDrive; bus and media from IOCTL_STORAGE_QUERY_PROPERTY on a zero-access "
         "drive handle",
         nullptr},
    },
    {
        /* .action      = */ "drivers",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "/proc/modules", nullptr},
        /* .macos_leg   = */ {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_PnPSignedDriver", nullptr},
    },
    {
        /* .action      = */ "drivers_inventory",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc/modules + /sys/module/<m>/{version,taint} bounded no-follow reads",
         "signed state is derived from the per-module taint flag E only; signer, INF, hardware id "
         "and date have no Linux source"},
        /* .macos_leg   = */ {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, "no public kext/dext enumeration API"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "WMI Win32_PnPSignedDriver (DeviceName, DriverVersion, DriverDate, DriverProviderName, "
         "DeviceClass, Signer, IsSigned, InfName, HardWareID), bounded",
         nullptr},
    },
    {
        /* .action      = */ "system",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/sys/class/dmi/id/product_serial + product_uuid", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "IOServiceGetMatchingService(IOPlatformExpertDevice) + "
         "IORegistryEntryCreateCFProperty(kIOPlatformSerialNumberKey/kIOPlatformUUIDKey)",
         nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "WMI Win32_BIOS.SerialNumber + Win32_ComputerSystemProduct.UUID", nullptr},
    },
    {
        /* .action      = */ "chassis",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "/sys/class/dmi/id/chassis_{type,serial,asset_tag}; SMBIOS type 3 from the DMI table or the "
         "start-up snapshot when the serial is refused",
         "the serial is root-only: without CAP_DAC_READ_SEARCH and a snapshot it reads '-' and the "
         "section is constrained (linux:dmi:serial_denied)"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr,
         "no public SMBIOS API on macOS: one unsupported status row, "
         "macos:public_smbios_api:absent"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "GetSystemFirmwareTable('RSMB') SMBIOS type 3 via the shared SMBIOS walker", nullptr},
    },
    {
        /* .action      = */ "baseboard",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "/sys/class/dmi/id/board_{vendor,name,serial}; SMBIOS type 2 from the DMI table or the "
         "start-up snapshot when the serial is refused",
         "the serial is root-only: without CAP_DAC_READ_SEARCH and a snapshot it reads '-' and the "
         "section is constrained (linux:dmi:serial_denied)"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr,
         "no public SMBIOS API on macOS: one unsupported status row, "
         "macos:public_smbios_api:absent"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "GetSystemFirmwareTable('RSMB') SMBIOS type 2 via the shared SMBIOS walker", nullptr},
    },
    {
        /* .action      = */ "swap",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc/swaps", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctlbyname(vm.swapusage)", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "WMI Win32_PageFileUsage + Win32_PageFileSetting", nullptr},
    },
    {
        /* .action      = */ "model_name",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/sys/class/dmi/id/{sys_vendor,product_name,product_version}", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctlbyname(hw.model)", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "GetSystemFirmwareTable('RSMB') SMBIOS type 1 via the shared SMBIOS walker", nullptr},
    },
    {
        /* .action      = */ "machine_id",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "HMAC-SHA256 (fixed public label) of /etc/machine-id", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr,
         "no OS machine identifier beyond the hardware UUID `system` already reports: one "
         "unsupported status row, macos:os_machine_id:absent"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "HMAC-SHA256 (fixed public label) of the registry MachineGuid", nullptr},
    },
};

} // namespace

class HardwarePlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "hardware"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Reports hardware inventory: manufacturer, model, BIOS, CPU, memory, disks, "
               "drivers, chassis, baseboard, swap, machine id, model name";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"manufacturer", "model",   "bios",   "processors", "memory",
                                     "disks",        "drivers", "drivers_inventory", "system",
                                     "chassis",      "baseboard", "swap", "machine_id", "model_name", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }

    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        // The Linux table rung reads the start-up snapshot under agent.data_dir (CommandContext has no
        // config accessor, so it is captured here). "" = none configured: no snapshot path is guessed.
        data_dir_ = std::string{ctx.get_config("agent.data_dir")};
        return {};
    }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    // The SDK's exported trampoline (sdk/include/yuzu/plugin.hpp _yuzu_execute_) has no try/catch, so an
    // exception escaping here would cross the C ABI and terminate the agent. Every action below
    // allocates (std::format, std::string), so contain it: report failure, never throw.
    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        return yuzu::hardware::estate::guarded_rc(action,
                                                  [&] { return dispatch(ctx, action, params); });
    }

private:
    int dispatch(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params /*params*/) {
        if (action == "manufacturer")
            return do_manufacturer(ctx);
        if (action == "model")
            return do_model(ctx);
        if (action == "bios")
            return do_bios(ctx);
        if (action == "processors")
            return do_processors(ctx, data_dir_);
        if (action == "memory")
            return do_memory(ctx, data_dir_);
        if (action == "disks")
            return do_disks(ctx);
        if (action == "drivers")
            return do_drivers(ctx);
        if (action == "drivers_inventory")
            return do_drivers_inventory(ctx);
        if (action == "system")
            return do_system(ctx);
        if (auto k = yuzu::hardware::estate::parse_kind(action)) {
#if defined(_WIN32)
            return yuzu::hardware::estate::run_windows(ctx, *k);
#elif defined(__linux__)
            return yuzu::hardware::linuxestate::run_linux(ctx, *k, data_dir_);
#elif defined(__APPLE__)
            return run_macos(ctx, *k);
#else
#error "the hardware plugin has a leg for Windows, Linux and macOS only"
#endif
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }

    std::string data_dir_; ///< agent.data_dir, captured in init()
};

YUZU_PLUGIN_EXPORT(HardwarePlugin)
