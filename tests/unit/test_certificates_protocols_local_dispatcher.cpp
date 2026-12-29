/**
 * test_certificates_protocols_local_dispatcher.cpp -- loads the ACTUAL built certificates plugin via
 * PluginHandle::load, runs its real init() (the cursor key), and drives `protocols` through
 * yuzu::agent::LocalDispatcher, so the real per-OS shell, plan and driver execute on the build host. Modelled on
 * test_certificates_discover_local_dispatcher.cpp.
 *
 * UNGUARDED TU on all three platforms. The live-host case asks for family=ssh only: that selects file sources
 * (sshd and ssh configuration), so no process is spawned and no registry is read. It asserts shape and closed
 * vocabularies, never host-specific values: which configuration a CI runner holds is unknown. A host that
 * answers `busy` to the load reading is a valid answer and ends the case early.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - descriptor and actions: the action list without `protocols`, a leg declared PLANNED or at another rung
 *    fails the descriptor case.
 *  - answer: no trailer, no coverage row for a source the request selected, a row kind outside the five, a
 *    coverage state, reason or resolve token outside its closed table, or a cursor chain that has not ended
 *    inside four slices fails the live-host case. (family=ssh is one slice on a CI host, so no cursor is
 *    normally issued here: the paging contract itself is proved over fakes in the action test.)
 *  - refusals: an invalid family that reads anything, an exit code other than 1, or a forged cursor that is
 *    believed fail the refusal case; discover keeps its own contract.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/action_slot.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "local_dispatcher.hpp"

#include "cert_reasons_column.hpp"
#include "protocols_model.hpp"
#include "test_getenv.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace cp = yuzu::certificates_protocols;

namespace {

constexpr std::size_t kCapture = 32u * 1024 * 1024; // a slice is up to 8 MiB; the default capture cap is 2 MiB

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

std::vector<std::string> columns(const std::string& row) {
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

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
        FAIL("certificates plugin library not found under meson test -- the plugin did not build, or "
             "link_depends is not forcing it to build before this test runs");
    WARN("certificates plugin library not found -- skipping the LocalDispatcher round-trip");
}

fs::path find_plugin() {
    const std::string lib_name = std::string{"certificates"} + kPluginExt;
    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "certificates" / lib_name);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "certificates" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "certificates" / lib_name);
    for (const char* b : {"build-macos", "build-linux", "build-windows"})
        candidates.emplace_back(fs::path{b} / "agents" / "plugins" / "certificates" / lib_name);
    for (const auto& c : candidates)
        if (std::error_code ec; fs::exists(c, ec))
            return c;
    return {};
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor{nullptr};
};

std::optional<LoadedPlugin> load_plugin() {
    const auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    const auto* d = loaded->descriptor();
    if (!d)
        return std::nullopt;
    return LoadedPlugin{std::move(*loaded), d};
}

yuzu::agent::LocalDispatcher::Result run(const LoadedPlugin& plugin, std::string_view action,
                                         std::vector<std::pair<std::string, std::string>> params = {}) {
    std::vector<YuzuParam> raw;
    for (const auto& [k, v] : params)
        raw.push_back({k.c_str(), v.c_str()});
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(plugin.descriptor, action, raw, kCapture);
}

} // namespace

TEST_CASE("certificates plugin: protocols is declared on all three legs and listed with the other actions",
          "[protocols][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto* d = plugin->descriptor;
    REQUIRE(d->actions != nullptr);
    std::vector<std::string> actions;
    for (const char* const* a = d->actions; *a != nullptr; ++a)
        actions.emplace_back(*a);
    CHECK(std::ranges::find(actions, "protocols") != actions.end());
    const YuzuActionDescriptor* found = nullptr;
    for (std::size_t i = 0; i < d->action_descriptor_count; ++i)
        if (std::string_view{d->action_descriptors[i].action} == "protocols")
            found = &d->action_descriptors[i];
    REQUIRE(found != nullptr);
    for (const auto* leg : {&found->linux_leg, &found->macos_leg, &found->windows_leg}) {
        CHECK(leg->support == YUZU_SUPPORT_CONSTRAINED);
        CHECK(leg->rung == 1);
        REQUIRE(leg->mechanism != nullptr);
        CHECK(std::string_view{leg->mechanism}.size() > 20);
        REQUIRE(leg->fallback != nullptr); // each leg names what it does not read
    }
}

TEST_CASE("certificates plugin: protocols answers busy|action_in_progress while its family slot is held, reading nothing",
          "[protocols][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    {
        const yuzu::agent::ActionSlotHold held =
            yuzu::agent::try_hold_action_slot(yuzu::agent::ActionSlotId::certificates_protocols);
        REQUIRE(held);
        const auto r = run(*plugin, "protocols", {{"family", "ssh"}});
        CHECK(r.rc == 0);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1); // the trailer alone: no boundary was built, nothing was read
        INFO(rows[0]);
        CHECK(rows[0].starts_with("protocols|busy|action_in_progress|seq=0|q="));
        CHECK(rows[0].contains("|coverage=partial|"));
    }
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: protocols answers rows of five kinds in closed vocabularies, and its cursor leads to an answer",
          "[protocols][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const std::vector<std::string> states = {"complete", "partial", "inaccessible", "unsupported", "not_attempted", "continuing"};
    const std::vector<std::string> kinds = {"proto", "binding", "coverage", "cursor", "protocols"};
    constexpr int kMaxSlices = 4;
    std::string cursor;
    std::size_t coverage = 0;
    bool finished = false;
    for (int i = 0; i < kMaxSlices && !finished; ++i) {
        std::vector<std::pair<std::string, std::string>> params = {{"family", "ssh"}};
        if (!cursor.empty())
            params.emplace_back("cursor", cursor);
        const auto r = run(*plugin, "protocols", params);
        CHECK(r.rc == 0);
        const auto rows = captured_rows(r.captured);
        REQUIRE_FALSE(rows.empty());
        const auto trailer = columns(rows.back());
        REQUIRE(trailer.size() == 9);
        CHECK(trailer[0] == "protocols");
        if (trailer[1] == "busy") { // a loaded host answers busy: valid, and nothing more is asserted
            WARN("the host answered busy to the load reading: the rows of this answer were not asserted");
            plugin->descriptor->shutdown(ctx.get());
            return;
        }
        CHECK(trailer[1] == "ok");
        CHECK(trailer[3].starts_with("seq="));
        CHECK(trailer[4].starts_with("q="));
        CHECK(trailer[5] == "as_of=-");
        CHECK((trailer[6] == "coverage=complete" || trailer[6] == "coverage=partial"));
        CHECK(trailer[7].starts_with("gaps="));
        CHECK(trailer[8].starts_with("not_attempted="));
        cursor.clear();
        for (const auto& row : rows) {
            const auto kind = columns(row)[0];
            CHECK(std::ranges::find(kinds, kind) != kinds.end());
            if (kind == "cursor")
                cursor = row.substr(7);
            if (kind == "coverage") {
                ++coverage;
                const auto c = columns(row); // coverage|id|kind|state|reason|rows=n
                REQUIRE(c.size() == 6);
                CHECK(std::ranges::find(states, c[3]) != states.end());
                INFO("reasons: " << c[4]);
                CHECK(yuzu::test::is_reasons_column(c[4]));
            }
            if (kind == "binding") {
                const auto c = columns(row);
                REQUIRE(c.size() == 13);
                CHECK(std::ranges::find(cp::kResolveTokens, c[11]) != cp::kResolveTokens.end());
            }
        }
        finished = cursor.empty();
    }
    CHECK(finished); // the cursor chain ended in an answer with no cursor, not by running out of slices
    CHECK(coverage >= 1); // every source the request selected is named, whether or not the host holds it
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: protocols refuses a bad family and a forged cursor with exit code 1 and one row",
          "[protocols][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto refuse = [&](std::vector<std::pair<std::string, std::string>> params, std::string_view why) {
        const auto r = run(*plugin, "protocols", params);
        CHECK(r.rc == 1);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        const auto c = columns(rows[0]);
        CHECK(c[0] == "protocols");
        CHECK(c[1] == "invalid");
        CHECK(c[2] == why);
    };
    refuse({{"family", "bogus"}}, "bad_family");
    refuse({{"implementation", "no_such_product"}}, "unknown_implementation");
    refuse({{"cursor", "cd1.AAAA.00000000000000000000000000000000"}}, "bad_cursor");
    refuse({{"cursor", "garbage"}}, "bad_cursor");
    plugin->descriptor->shutdown(ctx.get());
}

TEST_CASE("certificates plugin: discover keeps its contract beside protocols, and an action the plugin does not have is unknown", "[protocols][dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::StandalonePluginContext ctx("certificates", {});
    REQUIRE(plugin->descriptor->init(ctx.get()) == 0);
    const auto unknown = run(*plugin, "no_such_action");
    CHECK(unknown.rc == 1);
    CHECK(captured_rows(unknown.captured) == std::vector<std::string>{"unknown action: no_such_action"});
    const auto not_an_action = run(*plugin, "details"); // the plugin's actions are discover, protocols, scan, walk and delete
    CHECK(not_an_action.rc == 1);
    CHECK(captured_rows(not_an_action.captured) == std::vector<std::string>{"unknown action: details"});
    // discover answers its own trailer, never a protocols one; a cursor whose seal does not verify is `bad_cursor`
    const auto cross = run(*plugin, "discover", {{"cursor", "cd1.AAAA.00000000000000000000000000000000"}});
    CHECK(cross.rc == 1);
    const auto rows = captured_rows(cross.captured);
    REQUIRE(rows.size() == 1);
    CHECK(columns(rows[0])[0] == "discover");
    CHECK(columns(rows[0])[2] == "bad_cursor");
    plugin->descriptor->shutdown(ctx.get());
}
