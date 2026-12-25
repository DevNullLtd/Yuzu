/**
 * mgmt_posture_win.cpp -- Windows leg: the join status and two HKLM registry reads, each
 * through agent-core's bounded exported call (a plugin never spells NetGetJoinInformation or
 * a Reg* call: neither has a deadline). This TU is only the binding; the decision is
 * `posture_windows` in mgmt_posture_legs.hpp.
 */
#include "mgmt_posture_legs.hpp"

#if defined(_WIN32)

namespace yuzu::mgmt_posture {

int run_windows(yuzu::CommandContext& ctx) {
    const WindowsOs os{
        [] { return yuzu::agent::win::read_join_info(yuzu::agent::win::kJoinInfoDeadline); },
        [](const yuzu::agent::win::RegRequest& req) {
            return yuzu::agent::win::read_hklm_values(req, yuzu::agent::win::kRegistryReadDeadline);
        }};
    report_posture(ctx, posture_windows(os));
    return 0;
}

} // namespace yuzu::mgmt_posture

#endif // defined(_WIN32)
