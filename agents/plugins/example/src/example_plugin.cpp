/**
 * example_plugin.cpp — Minimal reference plugin for Yuzu
 *
 * This plugin responds to the "ping" action with a "pong" output.
 * Use it as a starting point for writing real plugins.
 *
 * `secret_check` is the reference consumer of per-command secret delivery (ADR-3011, the second
 * plugin author's checklist): the action takes a secret REFERENCE in `secret_ref`, reads the
 * secret with `PluginContext::get_secret` on the execute thread, and reports only whether it
 * arrived and how long it is. It never writes, stores or returns the value.
 */

#include <yuzu/plugin.hpp>

#include <cctype>
#include <format>
#include <string>
#include <string_view>

namespace {

// ABI4 capability declarations (#2204). Reference plugin: both actions are
// trivial in-process responders with no OS interaction at all, so every leg
// is rung 1 ("in-process") on every OS uniformly.
const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "ping",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
        /* .macos_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
    },
    {
        /* .action      = */ "echo",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
        /* .macos_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
    },
    {
        /* .action      = */ "secret_check",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
        /* .macos_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "in-process", nullptr},
    },
};

/// The reference text echoed back in a row: a key name only, restricted to the characters a
/// configured secret key can hold, so a caller-chosen reference can never forge another row.
std::string safe_key(std::string_view key) {
    std::string out;
    for (const char c : key.substr(0, 128))
        out += (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '-')
                   ? c
                   : '?';
    return out;
}

} // namespace

class ExamplePlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "example"; }
    std::string_view version() const noexcept override { return "0.1.0"; }
    std::string_view description() const noexcept override {
        return "Reference example plugin — responds to 'ping'; 'secret_check' is the reference "
               "consumer of per-command secret delivery";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"ping", "echo", "secret_check", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }

    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        // Keep the C context: `get_secret` is a PluginContext call, and `execute` is handed only
        // a CommandContext.
        ctx_ = ctx.raw();
        return {};
    }

    // `ctx_` is left alone: a write here would race an `execute` still running on a pool thread.
    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        if (action == "ping") {
            ctx.write_output("pong");
            return 0;
        }

        if (action == "echo") {
            auto msg = params.get("message", "(no message)");
            ctx.write_output(std::format("echo: {}", msg));
            return 0;
        }

        if (action == "secret_check") {
            // The parameter carries a secret KEY (a reference), never a value. The pointer behind
            // the view is valid only until this call returns, on this thread: use it here.
            const auto ref = params.get("secret_ref", "");
            const auto secret = ref.empty() ? std::string_view{}
                                            : yuzu::PluginContext{ctx_}.get_secret(ref);
            ctx.write_output(std::format("secret_check|{}|{}|{}", safe_key(ref),
                                         secret.empty() ? "absent" : "present", secret.size()));
            return 0;
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }

private:
    YuzuPluginContext* ctx_ = nullptr;
};

// Generates yuzu_plugin_descriptor() C export and all trampolines.
YUZU_PLUGIN_EXPORT(ExamplePlugin)
