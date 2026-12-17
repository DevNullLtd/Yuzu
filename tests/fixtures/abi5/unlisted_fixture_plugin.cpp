// Fixture plugin whose only job is to prove it was never loaded: its static initialiser sets an
// environment variable, which runs only when the library is mapped. A session helper that was not
// told about this file must leave the variable unset.
// Not shipped; built only when -Dbuild_tests=true.

#include <yuzu/plugin.hpp>

#include <cstdlib>
#include <string_view>

namespace {

struct LoadMarker {
    LoadMarker() {
#ifdef _WIN32
        _putenv_s("YUZU_TEST_UNLISTED_FIXTURE_LOADED", "1");
#else
        setenv("YUZU_TEST_UNLISTED_FIXTURE_LOADED", "1", 1);
#endif
    }
} g_load_marker;

constexpr uint32_t kAllOs =
    YUZU_SESSION_OS_LINUX | YUZU_SESSION_OS_MACOS | YUZU_SESSION_OS_WINDOWS;
const YuzuSessionAction kSessionActions[] = {{"ask", kAllOs, 30, nullptr}};

} // namespace

class UnlistedFixturePlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "unlisted_fixture"; }
    std::string_view version() const noexcept override { return "0.0.0-test"; }
    std::string_view description() const noexcept override {
        return "Fixture plugin that must never be loaded by a helper that was not told of it";
    }
    const char* const* actions() const noexcept override {
        static const char* acts[] = {"ask", nullptr};
        return acts;
    }
    const YuzuSessionAction* session_actions() const noexcept override { return kSessionActions; }
    size_t session_action_count() const noexcept override { return 1; }

    yuzu::Result<void> init(yuzu::PluginContext&) override { return {}; }
    void shutdown(yuzu::PluginContext&) noexcept override {}
    int execute(yuzu::CommandContext&, std::string_view, yuzu::Params) override { return 0; }
};

YUZU_PLUGIN_EXPORT(UnlistedFixturePlugin)
