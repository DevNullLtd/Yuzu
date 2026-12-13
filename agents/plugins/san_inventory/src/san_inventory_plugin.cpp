/**
 * san_inventory_plugin.cpp -- Fibre Channel adapter and iSCSI session inventory.
 *
 * Actions:
 *   "fc_hba" -- Fibre Channel adapter ports.
 *   "iscsi"  -- iSCSI sessions.
 * Both are PLANNED on every OS: no host data is read, and each answers one
 * `status|<action>|unsupported|<os>:planned` row (agents/shared/planned_leg.hpp).
 * The action names are the device_ci section kinds; the row layout is in
 * san_inventory_legs.hpp. This TU is portable and holds no resource.
 */

#include <yuzu/plugin.hpp>

#include "san_inventory_legs.hpp"

#include <planned_leg.hpp>

#include <string_view>

namespace {

const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "fc_hba",
        /* .linux_leg   = */
        {YUZU_SUPPORT_PLANNED, 1, "/sys/class/fc_host",
         "not read yet: one unsupported status row, linux:planned"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_PLANNED, 1, "no source ruled; stays planned",
         "not read yet: one unsupported status row, macos:planned"},
        /* .windows_leg = */
        {YUZU_SUPPORT_PLANNED, 1, "WMI Fibre Channel adapter classes",
         "not read yet: one unsupported status row, windows:planned"},
    },
    {
        /* .action      = */ "iscsi",
        /* .linux_leg   = */
        {YUZU_SUPPORT_PLANNED, 1, "/sys/class/iscsi_session + /sys/class/iscsi_connection",
         "not read yet: one unsupported status row, linux:planned"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_PLANNED, 1, "no source ruled; stays planned",
         "not read yet: one unsupported status row, macos:planned"},
        /* .windows_leg = */
        {YUZU_SUPPORT_PLANNED, 1, "WMI iSCSI initiator session class",
         "not read yet: one unsupported status row, windows:planned"},
    },
};

#if defined(_WIN32)
constexpr const char* kLegExceptionToken = "windows:leg:exception";
#elif defined(__linux__)
constexpr const char* kLegExceptionToken = "linux:leg:exception";
#else
constexpr const char* kLegExceptionToken = "macos:leg:exception";
#endif

int run_fc_hba(yuzu::CommandContext& ctx) { return yuzu::shared::report_planned(ctx, "fc_hba"); }
int run_iscsi(yuzu::CommandContext& ctx) { return yuzu::shared::report_planned(ctx, "iscsi"); }

constexpr yuzu::san_inventory::Legs kLegs{&run_fc_hba, &run_iscsi};

} // namespace

class SanInventoryPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "san_inventory"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Fibre Channel adapter and iSCSI session inventory (planned on every OS: no host "
               "data is read)";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"fc_hba", "iscsi", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }
    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& /*ctx*/) override { return {}; }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params /*params*/) override {
        return yuzu::san_inventory::execute_action(ctx, action, kLegs, kLegExceptionToken);
    }
};

YUZU_PLUGIN_EXPORT(SanInventoryPlugin)
