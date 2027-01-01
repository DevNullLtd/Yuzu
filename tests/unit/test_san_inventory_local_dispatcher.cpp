/**
 * test_san_inventory_local_dispatcher.cpp -- loads the ACTUAL built san_inventory plugin via
 * PluginHandle::load and drives both actions through yuzu::agent::LocalDispatcher, and pins the
 * execute_action seam with injected legs.
 *
 * Unguarded TU on all three platforms; only the expected `<os>` token is #if'd.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "local_dispatcher.hpp"

#include "san_inventory_legs.hpp" // execute_action
#include "test_getenv.hpp"

#include <cstdlib>
#include <filesystem>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
constexpr const char* kOs = "windows";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
constexpr const char* kOs = "macos";
#else
constexpr const char* kPluginExt = ".so";
constexpr const char* kOs = "linux";
#endif

std::vector<std::string> captured_rows(const std::string& captured) {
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

fs::path find_plugin() {
    const std::string name = std::string{"san_inventory"} + kPluginExt;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    const char* build_root = yuzu::test::get_env("MESON_BUILD_ROOT");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    std::vector<fs::path> candidates;
    if (build_root != nullptr)
        candidates.push_back(fs::path{build_root} / "agents" / "plugins" / "san_inventory" / name);
    candidates.push_back(fs::path{"agents"} / "plugins" / "san_inventory" / name);
    candidates.push_back(fs::path{".."} / "agents" / "plugins" / "san_inventory" / name);
    for (const auto& c : candidates) {
        if (fs::exists(c))
            return c;
    }
    return {};
}

std::optional<yuzu::agent::PluginHandle> load_plugin() {
    const auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    return std::move(*loaded);
}

/// A context-free leg that throws, for the containment seam.
int throwing_leg(yuzu::CommandContext&) { throw std::runtime_error("injected"); }

/// Drives execute_action through the real dispatcher, so the captured row and typed status are
/// the host's own.
int seam_execute(YuzuCommandContext* raw, const char* action, const YuzuParam* /*params*/,
                 std::size_t /*param_count*/) {
    yuzu::CommandContext ctx{raw};
    return yuzu::san_inventory::execute_action(
        ctx, action, yuzu::san_inventory::Legs{&throwing_leg, &throwing_leg}, "linux:leg:exception");
}
const char* const kSeamActions[] = {"fc_hba", "iscsi", nullptr};
const YuzuPluginDescriptor kSeam = {YUZU_PLUGIN_ABI_VERSION, "san_inventory_seam", "1.0.0",
                                    "test fake",             kSeamActions,         nullptr,
                                    nullptr,                 seam_execute,         nullptr};

} // namespace

TEST_CASE("san_inventory plugin: both actions answer one typed planned status row",
          "[san_inventory][actions]") {
    auto plugin = load_plugin();
    // Under meson test the plugin is a link_depends of this exe, so a miss is a broken build.
    REQUIRE(plugin.has_value());
    const std::string token = std::string{kOs} + ":planned";
    yuzu::agent::LocalDispatcher dispatcher;
    for (const char* name : {"fc_hba", "iscsi"}) {
        INFO("action: " << name);
        auto result = dispatcher.run(plugin->descriptor(), name);
        CHECK(result.rc == 0);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"status|"} + name + "|unsupported|" + token);
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
        CHECK(result.result_provenance == token);
    }
}

TEST_CASE("san_inventory plugin: an unknown action is refused with its name escaped",
          "[san_inventory][actions]") {
    auto plugin = load_plugin();
    REQUIRE(plugin.has_value());
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(plugin->descriptor(), "no|such\naction");
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] ==
          "unknown action: " + yuzu::util::safe_output_field("no|such\naction"));
}

TEST_CASE("san_inventory plugin: every descriptor leg of both actions is planned",
          "[san_inventory][actions]") {
    auto plugin = load_plugin();
    REQUIRE(plugin.has_value());
    const YuzuPluginDescriptor* d = plugin->descriptor();
    REQUIRE(d->action_descriptor_count == 2);
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i) {
        const auto& a = d->action_descriptors[i];
        INFO("action: " << a.action);
        CHECK(a.linux_leg.support == YUZU_SUPPORT_PLANNED);
        CHECK(a.macos_leg.support == YUZU_SUPPORT_PLANNED);
        CHECK(a.windows_leg.support == YUZU_SUPPORT_PLANNED);
    }
}

TEST_CASE("san_inventory execute_action: a throwing leg writes one unsupported row",
          "[san_inventory][seam]") {
    yuzu::agent::LocalDispatcher dispatcher;
    for (const char* name : {"fc_hba", "iscsi"}) {
        INFO("action: " << name);
        const auto result = dispatcher.run(&kSeam, name);
        CHECK(result.rc == 0);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"status|"} + name + "|unsupported|linux:leg:exception");
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(result.result_provenance == "linux:leg:exception");
    }
}
