/**
 * imprint_plugin.cpp -- Imprint, a retained file identity index (ADR-3019).
 *
 * The ABI shell: init, shutdown and one execute() whose body sits inside a single
 * try/catch(...), so nothing unwinds across the plugin boundary.
 */

#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>

#include <string>
#include <string_view>

class ImprintPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "imprint"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Retained file identity index kept on each device";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {nullptr};
        return acts;
    }

    yuzu::Result<void> init(yuzu::PluginContext& /*ctx*/) override { return {}; }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params /*params*/) override {
        try {
            ctx.write_output(std::string{"unknown action: "} +
                             yuzu::util::safe_output_field(
                                 yuzu::util::sanitize_utf8(std::string{action})));
            return 1;
        } catch (...) {
            return 1;
        }
    }
};

YUZU_PLUGIN_EXPORT(ImprintPlugin)
