#pragma once

/// @file four_eyes_automation.hpp
/// Four-eyes P2 (two-person integrity MVP, ADR-1009, owner ruling D2 A): the refusal a server
/// automation reports BEFORE it takes a claim or sends anything. The automations are a schedule
/// fire and its outbox delivery, policy remediation, a policy check or post-fix check whose
/// action changes a device, and `/auto` Deploy (bundles and workflows
/// use the dispatch dry run, `authorize_dispatch`, which already passes the mode).
///
/// It adds no rule of its own. The answer is the chokepoint's own
/// (`four_eyes_denial`, four_eyes_gate.hpp) for a caller that carries no admitting provenance,
/// on the catalogue row the chokepoint itself would resolve. No automation carries
/// `StoredContainmentReplay` (that provenance has one stamping site, the quarantine reconciler),
/// so the answer for an automation's own caller is the same. The chokepoint still runs at send
/// time and still refuses; this only lets the automation stop earlier and say why.
///
/// Pure: the mode is read by the caller (`ServerImpl::four_eyes_mode`, where a missing state
/// reads as `StateUnknown`, never as off) and passed in.

#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "command_capability.hpp"
#include "dispatch_caller.hpp"
#include "dispatch_denial.hpp"
#include "four_eyes_gate.hpp"

#include <yuzu/metrics.hpp>

namespace yuzu::server {

/// The cause a schedule occurrence is refused with while four-eyes is enforcing: the outbox row's
/// `mark_failed` cause, the audit detail token and the label operators search for.
inline constexpr std::string_view kFourEyesScheduleRefused = "four_eyes_schedule_refused";

/// The four-eyes refusal `plugin.action` meets while `mode` holds, or `nullopt` when it would be
/// admitted. `nullopt` too when the pair does not classify: the chokepoint refuses that under its
/// own reason (`unclassified` / `ambiguous`), which is not a four-eyes refusal.
[[nodiscard]] inline std::optional<detail::DispatchDenialReason>
four_eyes_automation_refusal(const CommandCapabilityRegistry& registry, std::string_view plugin,
                             std::string_view action, FourEyesMode mode) {
    if (mode == FourEyesMode::NotEnforcing)
        return std::nullopt;
    const auto classified = registry.classify(plugin, action);
    if (!classified)
        return std::nullopt;
    const auto denial = four_eyes_denial(*classified, DispatchCaller{}, mode);
    if (!denial)
        return std::nullopt;
    return denial->reason;
}

/// The seam an automation is given: server.cpp binds it to `four_eyes_automation_refusal` over
/// its own registry and `four_eyes_mode()`. An UNSET seam answers `nullopt`, so the automation's
/// early check admits, and the chokepoint still refuses at send time: an unwired seam loses the
/// early report, never the refusal itself. A refusal at the send is still settled as a four-eyes
/// refusal wherever the automation reads it (the outbox delivery does, wired seam or not).
using FourEyesRefusalFn = std::function<std::optional<detail::DispatchDenialReason>(
    const std::string& plugin, const std::string& action)>;

/// The counter every background automation adds one to when it stops on a four-eyes refusal, by
/// `automation` (`schedule`, `schedule_delivery`, `policy_remediation`, `policy_check`,
/// `deployment`) and
/// `reason` (the refusal's token). A manual remediation and a policy check forced through
/// `/evaluate` are counted too, although they also answer their caller; a post-fix check counts
/// under `policy_check`. A bundle or workflow run is answered to its caller directly and is not counted here.
inline constexpr const char* kFourEyesAutomationRefusedMetric =
    "yuzu_four_eyes_automation_refused_total";

/// The background automations that report a four-eyes refusal, in the order the metric is seeded.
inline constexpr std::string_view kFourEyesAutomations[] = {
    "schedule", "schedule_delivery", "policy_remediation", "policy_check", "deployment"};

/// True when `automation` is one of `kFourEyesAutomations`: the label set is closed.
[[nodiscard]] constexpr bool is_four_eyes_automation(std::string_view automation) {
    for (const auto a : kFourEyesAutomations)
        if (a == automation)
            return true;
    return false;
}

/// Adds one to the counter. A label outside `kFourEyesAutomations` is not counted, so a typo at a
/// new call site can never mint a series the alert, the docs and the pre-seed do not know.
inline void count_four_eyes_automation_refusal(yuzu::MetricsRegistry* metrics,
                                               std::string_view automation,
                                               detail::DispatchDenialReason reason) {
    if (metrics == nullptr || !is_four_eyes_automation(automation))
        return;
    metrics
        ->counter(kFourEyesAutomationRefusedMetric,
                  {{"automation", std::string(automation)},
                   {"reason", std::string(detail::to_string(reason))}})
        .increment();
}

[[nodiscard]] inline std::optional<detail::DispatchDenialReason>
ask_four_eyes(const FourEyesRefusalFn& fn, const std::string& plugin, const std::string& action) {
    return fn ? fn(plugin, action) : std::nullopt;
}

} // namespace yuzu::server
