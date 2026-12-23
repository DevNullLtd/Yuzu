/**
 * test_agent_logging_local_dispatcher.cpp -- loads the built agent_logging plugin and drives it
 * through yuzu::agent::LocalDispatcher with `agent.data_dir` set the way the agent sets it: UTF-8
 * text. Runs on every OS; on Windows the data directory's name below is spelled differently by the
 * active code page, so a plugin that reads the setting through the narrow path constructor looks in
 * another directory and answers "no log file".
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"
#include "test_getenv.hpp"
#include "test_helpers.hpp"

#include <utf8_path.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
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

fs::path find_agent_logging_plugin() {
    const std::string lib_name = std::string{"agent_logging"} + kPluginExt;
    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "agent_logging" /
                                lib_name);
    }
    for (const char* dir : {"", "..", "build-macos", "build-windows", "build-linux"}) {
        candidates.emplace_back(fs::path{dir} / "agents" / "plugins" / "agent_logging" / lib_name);
    }
    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

std::vector<std::string> rows_of(const std::string& captured) {
    std::vector<std::string> out;
    std::istringstream ss(captured);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty())
            out.push_back(line);
    }
    return out;
}

bool has_row(const std::vector<std::string>& rows, const std::string& row) {
    for (const auto& r : rows) {
        if (r == row)
            return true;
    }
    return false;
}

} // namespace

TEST_CASE("agent_logging plugin: a data directory named outside ASCII is read and named as UTF-8 text",
          "[agent_logging][actions][utf8]") {
    const auto plugin_path = find_agent_logging_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr) {
            FAIL("agent_logging plugin library not found under meson test");
        }
        SKIP("agent_logging plugin library not found");
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    REQUIRE(handle->descriptor() != nullptr);

    yuzu::test::TempDir root{"yuzu_test_agent_logging_utf8_"};
    const fs::path data_dir = root.path / yuzu::shared::path_from_utf8("d\xc3\xa9j\xc3\xa0-\xe4\xb8\xad");
    std::error_code ec;
    fs::create_directories(data_dir, ec);
    REQUIRE_FALSE(ec);
    {
        std::ofstream log(data_dir / "yuzu-agent.log");
        log << "first line\nUTF8-SENTINEL\n";
    }
    {
        std::ofstream cfg(data_dir / "agent.cfg");
        cfg << "x\n";
    }

    const std::string data_dir_text = yuzu::shared::path_to_utf8(data_dir);
    yuzu::agent::StandalonePluginContext ctx{"agent_logging", {{"agent.data_dir", data_dir_text}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);

    yuzu::agent::LocalDispatcher dispatcher;
    const auto log = dispatcher.run(handle->descriptor(), "get_log");
    CHECK(log.rc == 0);
    const auto log_rows = rows_of(log.captured);
    CHECK(has_row(log_rows, "log_file|" + yuzu::shared::path_to_utf8(data_dir / "yuzu-agent.log")));
    CHECK(has_row(log_rows, "line|UTF8-SENTINEL"));

    const auto files = dispatcher.run(handle->descriptor(), "get_key_files");
    CHECK(files.rc == 0);
    bool named_cfg = false;
    const std::string cfg_prefix =
        "file|" + yuzu::shared::path_to_utf8(data_dir / "agent.cfg") + "|";
    for (const auto& row : rows_of(files.captured)) {
        if (row.rfind(cfg_prefix, 0) == 0)
            named_cfg = true;
    }
    CHECK(named_cfg);

    handle->descriptor()->shutdown(ctx.get());
}
