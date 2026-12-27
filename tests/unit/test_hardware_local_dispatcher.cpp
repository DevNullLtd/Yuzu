/**
 * test_hardware_local_dispatcher.cpp -- loads the ACTUAL built hardware plugin via
 * PluginHandle::load and drives it through yuzu::agent::LocalDispatcher.
 *
 * RUNS ON ALL THREE PLATFORMS, unconditionally (the sibling posix-actions test is
 * `#if defined(__APPLE__)`). Assertions are row FAMILIES that hold on ANY host of the OS
 * (a CI VM without DMI or per-DIMM data is legitimate), never host values.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "local_dispatcher.hpp"
#include "test_getenv.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

constexpr const char* kEstateActions[] = {"chassis", "baseboard", "swap", "machine_id",
                                          "model_name"};

std::vector<std::string> captured_rows(const std::string& captured) {
    std::vector<std::string> out;
    std::istringstream ss(captured);
    for (std::string line; std::getline(ss, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) out.push_back(line);
    }
    return out;
}

/// Splits on an UNESCAPED '|' and decodes `\|` to a literal pipe: the plugin writes a pipe in firmware
/// text (a CPU model, a DIMM slot) as `\|` and folds a backslash to `/` (yuzu::util::safe_output_field),
/// so a real host whose model holds a pipe still yields the eight columns asserted below (#7040).
std::vector<std::string> split_pipes(const std::string& row) {
    std::vector<std::string> out;
    std::string cur;
    for (std::size_t i = 0; i < row.size(); ++i) {
        const char c = row[i];
        if (c == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            cur += '|';
            ++i;
        } else if (c == '|') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    out.push_back(cur);
    return out;
}

// Under `meson test` a missing plugin means the build is broken -- never "All tests passed".
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
        FAIL("hardware plugin library not found under meson test -- the plugin did not build, or "
             "link_depends does not order it before this test");
    WARN("hardware plugin library not found -- skipping (run from the build root)");
}

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor;
};

std::optional<LoadedPlugin> load_plugin() {
    const fs::path rel =
        fs::path{"agents"} / "plugins" / "hardware" / (std::string{"hardware"} + kPluginExt);
    std::vector<fs::path> candidates;
    if (auto* root = yuzu::test::get_env("MESON_BUILD_ROOT")) candidates.push_back(fs::path{root} / rel);
    for (const char* dir : {".", "..", "build-macos", "build-windows", "build-linux"})
        candidates.push_back(fs::path{dir} / rel);
    for (const auto& p : candidates) {
        std::error_code ec;
        if (!fs::exists(p, ec) || ec) continue;
        auto handle = yuzu::agent::PluginHandle::load(fs::absolute(p, ec));
        if (!handle.has_value() || !handle->descriptor()) return std::nullopt;
        const auto* descriptor = handle->descriptor();
        return LoadedPlugin{std::move(*handle), descriptor};
    }
    return std::nullopt;
}

const YuzuActionDescriptor* find_descriptor(const YuzuPluginDescriptor* d, std::string_view name) {
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == name)
            return &d->action_descriptors[i];
    return nullptr;
}

} // namespace

TEST_CASE("hardware plugin: the estate action descriptors on each OS", "[hardware][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    CHECK(plugin->descriptor->action_descriptor_count == 14);
    for (const char* name : kEstateActions) {
        INFO("action: " << name);
        const auto* d = find_descriptor(plugin->descriptor, name);
        REQUIRE(d != nullptr);
        // Linux (H.11) reads them in-process (rung 1). The two DMI serials are root-only, so chassis and
        // baseboard declare a fallback; swap, machine_id and model_name read world-readable files and declare none.
        const bool dmi = std::string_view{name} == "chassis" || std::string_view{name} == "baseboard";
        CHECK(d->linux_leg.support == (dmi ? YUZU_SUPPORT_CONSTRAINED : YUZU_SUPPORT_SUPPORTED));
        CHECK(d->linux_leg.rung == 1);
        CHECK(d->linux_leg.mechanism != nullptr);
        CHECK((d->linux_leg.fallback != nullptr) == dmi);
        // macOS reads swap and model_name; the other three name the absent source.
        const bool read_on_macos = std::string_view{name} == "swap" || std::string_view{name} == "model_name";
        CHECK(d->macos_leg.support ==
              (read_on_macos ? YUZU_SUPPORT_SUPPORTED : YUZU_SUPPORT_UNSUPPORTED));
        CHECK(d->macos_leg.rung == (read_on_macos ? 1 : 0));
        CHECK((d->macos_leg.mechanism != nullptr) == read_on_macos);
        CHECK((d->macos_leg.fallback == nullptr) == read_on_macos);
        // Windows (H.5) reads them in-process (rung 1); a supported leg declares no fallback.
        CHECK(d->windows_leg.support == YUZU_SUPPORT_SUPPORTED);
        CHECK(d->windows_leg.rung == 1);
        CHECK(d->windows_leg.mechanism != nullptr);
        CHECK(d->windows_leg.fallback == nullptr);
    }
    // The pre-existing reads keep their declared support.
    const auto* proc = find_descriptor(plugin->descriptor, "processors");
    REQUIRE(proc != nullptr);
    CHECK(proc->linux_leg.support == YUZU_SUPPORT_SUPPORTED);
    const auto* mem = find_descriptor(plugin->descriptor, "memory");
    REQUIRE(mem != nullptr);
    CHECK(mem->linux_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(mem->macos_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(mem->macos_leg.rung == 2);
}

TEST_CASE("hardware plugin: the actions list names exactly the fourteen actions",
          "[hardware][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    std::set<std::string> got;
    for (const char* const* a = plugin->descriptor->actions; a && *a; ++a) got.insert(*a);
    const std::set<std::string> want{"manufacturer", "model",   "bios",      "processors",
                                     "memory",       "disks",   "drivers",   "drivers_inventory",
                                     "system",       "chassis", "baseboard", "swap",
                                     "machine_id",   "model_name"};
    CHECK(got == want);
}

#if defined(__APPLE__)
TEST_CASE("hardware plugin (macos): chassis baseboard and machine_id name their absent source",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    struct Case {
        const char* action;
        const char* token;
    };
    yuzu::agent::LocalDispatcher dispatcher;
    for (const Case c : {Case{"chassis", "macos:public_smbios_api:absent"},
                         Case{"baseboard", "macos:public_smbios_api:absent"},
                         Case{"machine_id", "macos:os_machine_id:absent"}}) {
        INFO("action: " << c.action);
        auto result = dispatcher.run(plugin->descriptor, c.action);
        CHECK(result.rc == 0);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"status|"} + c.action + "|unsupported|" + c.token);
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(result.result_provenance == c.token);
    }
}

TEST_CASE("hardware plugin (macos): swap is read from the sysctl", "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "swap");
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    // A native sysctl has no environmental failure: any other answer is a broken read. A Mac
    // always answers one swap row, whatever the total.
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == "status|swap|supported|-");
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    CHECK(result.result_provenance.empty());
    const auto f = split_pipes(rows[1]);
    REQUIRE(f.size() == 5);
    CHECK(f[0] == "swap");
    CHECK(f[2].find_first_not_of("0123456789") == std::string::npos);
    CHECK_FALSE(f[2].empty());
    CHECK(f[3].find_first_not_of("0123456789") == std::string::npos);
    CHECK_FALSE(f[3].empty());
    CHECK(f[4] == "sysctl");
}
#endif // __APPLE__

#if !defined(_WIN32)
TEST_CASE("hardware plugin: cpu rows carry the appended columns (macOS '-', Linux a value or '-')",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    yuzu::agent::LocalDispatcher dispatcher;

    auto cpu = dispatcher.run(plugin->descriptor, "processors");
    CHECK(cpu.rc == 0);
    const auto cpu_rows = captured_rows(cpu.captured);
    REQUIRE_FALSE(cpu_rows.empty());
    for (const auto& r : cpu_rows) {
        INFO("cpu row: " << r);
        const auto f = split_pipes(r);
        REQUIRE(f.size() == 8);
        CHECK(f[0] == "cpu");
#if defined(__APPLE__)
        CHECK(f[6] == "-");
        CHECK(f[7] == "-");
#else
        // Linux: the socket designation and stepping are a value or "-" (a VM without type 4 data is
        // legitimate); a host value is never asserted. The stepping is decimal when it is a value.
        CHECK_FALSE(f[6].empty());
        CHECK_FALSE(f[7].empty());
        if (f[7] != "-")
            CHECK(std::all_of(f[7].begin(), f[7].end(), [](char c) { return c >= '0' && c <= '9'; }));
#endif
    }
}

// Real host: the memory action runs system_profiler (macOS) or dmidecode (Linux), so it is not part of
// the default suite (the same hidden tag as the other cases that spawn a real tool).
TEST_CASE("hardware plugin: dimm rows carry the appended columns (macOS '-', Linux a value or '-')",
          "[hardware][actions][.live_tools]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    yuzu::agent::LocalDispatcher dispatcher;

    auto mem = dispatcher.run(plugin->descriptor, "memory");
    CHECK(mem.rc == 0);
    const auto mem_rows = captured_rows(mem.captured);
    REQUIRE_FALSE(mem_rows.empty());
    for (const auto& r : mem_rows) {
        INFO("dimm row: " << r);
        const auto f = split_pipes(r);
        REQUIRE(f.size() == 8);
        CHECK(f[0] == "dimm");
        // the module identity columns: Linux a value or "-", macOS "-" for the serial and part number
        // (its manufacturer comes from system_profiler) and wherever the host gives no per-module data
        for (std::size_t i : {5u, 6u, 7u}) {
            CHECK_FALSE(f[i].empty());
#if defined(__APPLE__)
            if (i != 5u) CHECK(f[i] == "-");
#endif
        }
    }
#if defined(__APPLE__)
    // Structure only: what system_profiler answered is asserted once, in
    // test_hardware_device_identity_posix_actions.cpp.
    CHECK(mem_rows.size() == 1);
    CHECK(mem.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
#endif
}
#endif // !_WIN32

#if defined(_WIN32) || defined(__linux__)
namespace {

// What ANY Windows or Linux host must satisfy for an estate action (a CI VM without DMI is legitimate):
// rc 0, exactly one leading typed status row, and every data row the documented width. Host values
// are never asserted.
struct EstateRun {
    int rc = -1;
    std::vector<std::string> rows;
    std::vector<std::string> data;
    std::string status_level;
    int result_status = 0;
};

EstateRun run_estate(const YuzuPluginDescriptor* d, const char* action, std::size_t data_fields) {
    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(d, action);
    EstateRun out;
    out.rc = result.rc;
    out.result_status = result.result_status;
    out.rows = captured_rows(result.captured);
    REQUIRE_FALSE(out.rows.empty());
    const auto st = split_pipes(out.rows[0]);
    REQUIRE(st.size() == 4);
    CHECK(st[0] == "status");
    CHECK(st[1] == action);
    out.status_level = st[2];
    for (std::size_t i = 1; i < out.rows.size(); ++i) {
        const auto f = split_pipes(out.rows[i]);
        INFO("data row: " << out.rows[i]);
        REQUIRE(f.size() == data_fields); // fatal: callers index into the row
        CHECK(f[0] == action);
        out.data.push_back(out.rows[i]);
    }
    return out;
}

bool is_lower_hex64(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

} // namespace

TEST_CASE("hardware plugin: estate actions answer a real typed section, never the planned row",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    struct Case { const char* name; std::size_t fields; };
    for (const Case c : {Case{"chassis", 5}, Case{"baseboard", 5}, Case{"swap", 5},
                         Case{"machine_id", 4}}) {
        INFO("action: " << c.name);
        const auto r = run_estate(plugin->descriptor, c.name, c.fields);
        CHECK(r.rc == 0);
        for (const auto& row : r.rows)
            CHECK(row.find(":planned") == std::string::npos);
        // a typed status was declared (never the UNDECLARED default) ...
        CHECK(r.result_status != YUZU_RESULT_STATUS_UNDECLARED);
        // ... and it AGREES with the status row's level: a swapped mapping in emit_report must not
        // stay green just because both are "something".
        if (r.status_level == "supported")
            CHECK(r.result_status == YUZU_RESULT_STATUS_OK);
        else if (r.status_level == "constrained")
            CHECK((r.result_status == YUZU_RESULT_STATUS_CONSTRAINED ||
                   r.result_status == YUZU_RESULT_STATUS_PERMISSION_DENIED));
        else if (r.status_level == "unsupported")
            CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        else
            FAIL("unexpected status level: " << r.status_level);
        // rows only accompany a readable section
        if (r.status_level == "unsupported")
            CHECK(r.data.empty());
    }
}

#if defined(_WIN32)
TEST_CASE("hardware plugin (windows): machine_id ships a keyed hash, never the raw id",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    const auto r = run_estate(plugin->descriptor, "machine_id", 4);
    CHECK(r.rc == 0);
    // Every Windows install has a MachineGuid and an unprivileged account can read it, so this must be
    // a real, supported row. (An early return on "no data" would let a broken read pass green.)
    CHECK(r.status_level == "supported");
    REQUIRE(r.data.size() == 1);
    const auto f = split_pipes(r.data[0]);
    CHECK(is_lower_hex64(f[1]));
    CHECK(f[2] == "hmac-sha256-app-v1");
    CHECK(f[3] == "registry");
}

TEST_CASE("hardware plugin (windows): cpu and dimm rows carry the appended columns",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    yuzu::agent::LocalDispatcher dispatcher;

    auto cpu = dispatcher.run(plugin->descriptor, "processors");
    CHECK(cpu.rc == 0);
    const auto cpu_rows = captured_rows(cpu.captured);
    REQUIRE_FALSE(cpu_rows.empty());
    // Every Windows host has at least one CPU, so the `unknown` sentinel row means the WMI query FAILED.
    // That failure must be declared (a typed status), or the device record reads the section as `ok`.
    // Without this a regression that drops the typed-status plumbing stays green on a healthy host.
    if (split_pipes(cpu_rows[0]).size() > 2 && split_pipes(cpu_rows[0])[2] == "unknown")
        CHECK(cpu.result_status != YUZU_RESULT_STATUS_UNDECLARED);
    for (const auto& r : cpu_rows) {
        INFO("cpu row: " << r);
        const auto f = split_pipes(r);
        REQUIRE(f.size() == 8);
        CHECK(f[0] == "cpu");
        CHECK_FALSE(f[6].empty()); // socket designation or "-"
        CHECK_FALSE(f[7].empty()); // stepping (decimal) or "-"
        if (f[7] != "-")
            CHECK(std::all_of(f[7].begin(), f[7].end(), [](char c) { return c >= '0' && c <= '9'; }));
    }

    auto mem = dispatcher.run(plugin->descriptor, "memory");
    CHECK(mem.rc == 0);
    const auto mem_rows = captured_rows(mem.captured);
    REQUIRE_FALSE(mem_rows.empty());
    for (const auto& r : mem_rows) {
        INFO("dimm row: " << r);
        const auto f = split_pipes(r);
        REQUIRE(f.size() == 8);
        CHECK(f[0] == "dimm");
        CHECK_FALSE(f[5].empty());
        CHECK_FALSE(f[6].empty());
        CHECK_FALSE(f[7].empty());
    }
}
#endif // _WIN32

#if defined(__linux__)
TEST_CASE("hardware plugin (linux): machine_id ships a keyed hash or an unavailable token, never the raw id",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    // A container without /etc/machine-id is legitimate, so either answer is accepted; what is never
    // acceptable is a row that is not the keyed hash with its fixed algorithm and source.
    const auto r = run_estate(plugin->descriptor, "machine_id", 4);
    CHECK(r.rc == 0);
    if (r.status_level == "supported") {
        REQUIRE(r.data.size() == 1);
        const auto f = split_pipes(r.data[0]);
        CHECK(is_lower_hex64(f[1]));
        CHECK(f[2] == "hmac-sha256-app-v1");
        CHECK(f[3] == "/etc/machine-id");
    } else {
        CHECK(r.data.empty());
    }
}
#endif // __linux__
#endif // _WIN32 || __linux__

TEST_CASE("hardware plugin: an unknown action is refused with rc 1 and no status row",
          "[hardware][actions]") {
    auto plugin = load_plugin();
    if (!plugin) return require_plugin_or_skip();

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "no|such\naction");
    CHECK(result.rc == 1);
    CHECK(result.captured.find("status|") == std::string::npos);
}
