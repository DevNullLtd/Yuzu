/**
 * san_inventory_legs.hpp -- the plugin's whole execute() body: dispatch over the Legs table and
 * the single ABI containment. Header-inline so the unit tests drive it with injected legs.
 *
 * Action rows, stored columns first and volatile ones last (the device_ci writer keeps the first
 * five of an fc_hba row and the first four of an iscsi row):
 *   fc_hba|port_wwn|node_wwn|model|driver|source|speed|state
 *   iscsi|initiator_name|target|portal|source|state
 * port_wwn and node_wwn are 16 lower-case hex digits with no separators. No row carries a
 * credential. A host with no adapter or no session emits no data row: the status row stands
 * alone, never a placeholder data row (the device_ci writer filters no placeholder for these two
 * kinds, so one would be stored as an adapter or a session).
 */
#pragma once

#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>

#include <string>
#include <string_view>

namespace yuzu::san_inventory {

using LegFn = int (*)(yuzu::CommandContext&);

/// The leg of each action.
struct Legs {
    LegFn fc_hba;
    LegFn iscsi;
};

/// An unknown action writes `unknown action: <name>` and returns 1. A leg that throws gets one
/// `unsupported` status row named for its action, or for `fc_hba` when the throw came before an
/// action was recognised (writing the unknown-action line itself failed), and the dispatch returns
/// 0. If writing that row throws too, the dispatch returns 1 rather than unwinding across the
/// plugin ABI.
inline int execute_action(yuzu::CommandContext& ctx, std::string_view action, const Legs& legs,
                          std::string_view leg_exception_token) {
    std::string_view known = "fc_hba";
    try {
        if (action == "fc_hba")
            return legs.fc_hba(ctx);
        if (action == "iscsi") {
            known = "iscsi";
            return legs.iscsi(ctx);
        }
        ctx.write_output(std::string{"unknown action: "} +
                         yuzu::util::safe_output_field(
                             yuzu::util::sanitize_utf8(std::string{action})));
        return 1;
    } catch (...) {
        try {
            std::string row = "status|";
            row += known;
            row += "|unsupported|";
            row += leg_exception_token;
            ctx.write_output(row);
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE,
                                  YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  std::string{leg_exception_token});
        } catch (...) {
            return 1;
        }
        return 0;
    }
}

} // namespace yuzu::san_inventory
