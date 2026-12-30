#pragma once

/// @file guardian_baseline_lifecycle_metric.hpp
/// The counter `yuzu_server_guardian_baseline_lifecycle_total{action,surface,result}`: one count
/// per Guardian Baseline deploy or delete that reached the shared operation
/// (`guardian_baseline_ops.hpp`), by the surface it came through and how it ended. The operation
/// calls `BaselineOpsDeps::lifecycle_result_fn` once per attempt; each surface binds its own
/// surface into that hook here, so the label set and the HELP text have one home.
///
/// A request a gate refused before the operation ran (authentication, permission, step-up,
/// same-site, the shape of the request, an approval check) is not counted: it never reached the
/// operation. Doc rows: `docs/user-manual/metrics.md` and `docs/observability-conventions.md`.

#include "guardian_baseline_ops_types.hpp"

#include <yuzu/metrics.hpp>

#include <functional>
#include <string>

namespace yuzu::server::guardian {

inline constexpr const char* kBaselineLifecycleMetric =
    "yuzu_server_guardian_baseline_lifecycle_total";

/// Describe the counter and create all 2 x 3 x 5 series at zero, so an idle server carries every
/// dimension from boot.
inline void register_baseline_lifecycle_metric(yuzu::MetricsRegistry& metrics) {
    metrics.describe(
        kBaselineLifecycleMetric,
        "Guardian Baseline deploy and delete attempts that reached the shared operation, by "
        "action (deploy/delete), surface (rest/mcp/dashboard) and result "
        "(applied/refused/failed/unconfirmed/bump_failed). applied: the write committed and no "
        "generation raise failed (deleting a draft raises none). bump_failed: the write committed "
        "but the generation raise did not land, so an agent that was offline is not told until it "
        "is raised. unconfirmed: "
        "the write ended without the store reporting completion, so it may or may not have taken "
        "effect; read the Baseline before repeating. refused: the operation stopped before the "
        "write because of the request or the Baseline (no acknowledgement, a stale version token, "
        "a missing Baseline, a changed member set). failed: a store or audit-row fault stopped it "
        "or the write itself failed. A request refused by a gate before the operation runs is not "
        "counted. Zero-seeded for all 30 series so an idle server carries every dimension from "
        "boot.",
        "counter");
    for (const auto action : {BaselineLifecycleAction::Deploy, BaselineLifecycleAction::Delete})
        for (const auto surface :
             {BaselineOpSurface::Rest, BaselineOpSurface::Mcp, BaselineOpSurface::Dashboard})
            for (const auto result :
                 {BaselineLifecycleResult::Applied, BaselineLifecycleResult::Refused,
                  BaselineLifecycleResult::Failed, BaselineLifecycleResult::Unconfirmed,
                  BaselineLifecycleResult::BumpFailed})
                metrics.counter(kBaselineLifecycleMetric,
                                {{"action", std::string(baseline_lifecycle_action_name(action))},
                                 {"surface", std::string(baseline_op_surface_name(surface))},
                                 {"result", std::string(baseline_lifecycle_result_name(result))}});
}

/// The hook one surface installs as `BaselineOpsDeps::lifecycle_result_fn`. Empty (no counting)
/// when `metrics` is null.
inline std::function<void(BaselineLifecycleAction, BaselineLifecycleResult)>
baseline_lifecycle_counter_hook(yuzu::MetricsRegistry* metrics, BaselineOpSurface surface) {
    if (metrics == nullptr)
        return {};
    return [metrics, surface](BaselineLifecycleAction action, BaselineLifecycleResult result) {
        metrics
            ->counter(kBaselineLifecycleMetric,
                      {{"action", std::string(baseline_lifecycle_action_name(action))},
                       {"surface", std::string(baseline_op_surface_name(surface))},
                       {"result", std::string(baseline_lifecycle_result_name(result))}})
            .increment();
    };
}

} // namespace yuzu::server::guardian
