/**
 * test_bitlocker_local_dispatcher.cpp -- execute-path coverage for the bitlocker plugin's Windows
 * leg: the ACTUAL built bitlocker.dll is loaded through PluginHandle::load and driven through
 * yuzu::agent::LocalDispatcher, the way test_registry_local_dispatcher.cpp and
 * test_antivirus_local_dispatcher.cpp do for their plugins.
 *
 * test_bitlocker_windows_wmi.cpp covers the pure WMI-row mapping. This file pins the CONTRACT of
 * the real answer, whatever the host's BitLocker state, elevation or volume count: the status row
 * comes first, every other line is an AM-12 `encryption` row, the command returns 0, the typed
 * result is declared, and the core's reader (protection_section_of) accepts the answer as a
 * protection section, never as undeclared or malformed.
 *
 * Linux and macOS are covered by the pure-leg tests (test_bitlocker_linux_parsers.cpp,
 * test_bitlocker_macos.cpp). Windows-only; the plugin's WMI code is a no-op elsewhere.
 */

#include <catch2/catch_test_macros.hpp>

#include <string>
#include "test_getenv.hpp"

#ifdef _WIN32

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"
#include "sync_source_protection.hpp"

#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace {

// Locate the real bitlocker.dll built by agents/plugins/bitlocker/meson.build.
fs::path find_bitlocker_plugin() {
    const std::string lib_name = "bitlocker.dll";

    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "bitlocker" /
                                lib_name);
    }
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "bitlocker" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "bitlocker" / lib_name);
    candidates.emplace_back(fs::path{"build-windows"} / "agents" / "plugins" / "bitlocker" /
                            lib_name);

    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

std::vector<std::string> split_lines(const std::string& captured) {
    std::vector<std::string> lines;
    std::istringstream iss(captured);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty())
            lines.push_back(line);
    }
    return lines;
}

std::vector<std::string> split_fields(const std::string& line) {
    std::vector<std::string> fields;
    size_t pos = 0;
    while (pos <= line.size()) {
        auto p = line.find('|', pos);
        if (p == std::string::npos) {
            fields.push_back(line.substr(pos));
            break;
        }
        fields.push_back(line.substr(pos, p - pos));
        pos = p + 1;
    }
    return fields;
}

} // namespace

TEST_CASE("bitlocker plugin: state answers one status row first, then encryption rows, rc 0",
          "[bitlocker][windows][local_dispatcher]") {
    auto plugin_path = find_bitlocker_plugin();
    if (plugin_path.empty()) {
        WARN("bitlocker.dll not found (build_agent=false?) -- skipping "
             "LocalDispatcher execute-path test");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* descriptor = handle->descriptor();
    REQUIRE(descriptor != nullptr);

    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(descriptor, "state");
    const auto lines = split_lines(result.captured);

    // A query that failed (an unprivileged run against the admin-only namespace) is still an
    // answered command: rc 0, a typed result and one status row.
    CHECK(result.rc == 0);
    CHECK(result.result_status != YUZU_RESULT_STATUS_UNDECLARED);
    REQUIRE_FALSE(lines.empty());
    CHECK(lines.front().starts_with("status|state|"));

    std::size_t status_rows = 0;
    for (const auto& line : lines) {
        CHECK_FALSE(line.starts_with("error|"));
        CHECK_FALSE(line.starts_with("volume|"));
        CHECK_FALSE(line.starts_with("filevault|"));
        if (line.starts_with("status|")) {
            ++status_rows;
            continue;
        }
        CHECK(line.starts_with("encryption|"));
        CHECK(split_fields(line).size() == 4);
    }
    CHECK(status_rows == 1);

    // The reader the daily sync uses takes the answer as a section of its own: not undeclared, not
    // a missing or malformed status row, and no row dropped.
    const auto section =
        yuzu::agent::protection_section_of(true, true, result, "encryption", "state");
    CHECK(section.reason != "agent:result_undeclared");
    CHECK(section.reason != "agent:no_status_row");
    CHECK(section.reason != "agent:bad_status");
    CHECK_FALSE(section.reason.starts_with("agent:rows_dropped"));
}

#endif // _WIN32
