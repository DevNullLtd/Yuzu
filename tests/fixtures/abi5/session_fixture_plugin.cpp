// Fixture plugin for the session bridge (ABI v5): one action that runs in a user session, one
// ordinary action, and a collector with its result and cancel actions, on all three OS bits.
// Built a second time with -DYUZU_SESSION_FIXTURE_INVALID as a plugin whose session table names an
// action it does not list, which PluginLoader must refuse.
// Not shipped; built only when -Dbuild_tests=true.

#include <yuzu/plugin.hpp>

#include <format>
#include <string_view>

namespace {

constexpr uint32_t kAllOs =
    YUZU_SESSION_OS_LINUX | YUZU_SESSION_OS_MACOS | YUZU_SESSION_OS_WINDOWS;

#ifdef YUZU_SESSION_FIXTURE_INVALID
constexpr const char* kName = "session_invalid_fixture";
constexpr const char* kFlaggedAction = "missing";
#else
constexpr const char* kName = "session_fixture";
constexpr const char* kFlaggedAction = "ask";
#endif

int ask_collector(YuzuPluginContext*, YuzuStreamContext*, const YuzuParam*, size_t) {
    return YUZU_COLLECT_DONE;
}

const YuzuSessionAction kSessionActions[] = {{kFlaggedAction, kAllOs, 30, "ask_collector"}};
const YuzuSessionCollector kSessionCollectors[] = {
    {"ask_collector", kAllOs, ask_collector, "ask_result", "ask_cancel"}};
const char* const kStorageKeys[] = {"fixture_pref", nullptr};

} // namespace

class SessionFixturePlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return kName; }
    std::string_view version() const noexcept override { return "0.0.0-test"; }
    std::string_view description() const noexcept override {
        return "Fixture plugin declaring session bridge tables";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"ask", "local", "ask_result", "ask_cancel", nullptr};
        return acts;
    }

    const YuzuSessionAction* session_actions() const noexcept override { return kSessionActions; }
    size_t session_action_count() const noexcept override { return 1; }
    const YuzuSessionCollector* session_collectors() const noexcept override {
        return kSessionCollectors;
    }
    size_t session_collector_count() const noexcept override { return 1; }
    const char* const* session_storage_keys() const noexcept override { return kStorageKeys; }

    yuzu::Result<void> init(yuzu::PluginContext&) override { return {}; }
    void shutdown(yuzu::PluginContext&) noexcept override {}
    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params) override {
        ctx.write_output(std::format("echo|{}", action));
        return 0;
    }
};

YUZU_PLUGIN_EXPORT(SessionFixturePlugin)
