/// @file test_four_eyes_automation.cpp
/// Four-eyes P2: the automation refusal header (four_eyes_automation.hpp), tested directly over the
/// shipped catalogue. Pure: no store, no server.

#include "capability_fragments.hpp"
#include "four_eyes_automation.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <string>

using yuzu::server::FourEyesMode;
using Reason = yuzu::server::detail::DispatchDenialReason;

namespace {
const yuzu::server::CommandCapabilityRegistry& shipped() {
    static const yuzu::server::CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    return registry;
}
} // namespace

TEST_CASE("four_eyes_automation_refusal: the mode x pair matrix over the shipped catalogue",
          "[four_eyes][automation]") {
    using yuzu::server::four_eyes_automation_refusal;
    const auto& r = shipped();
    // A pair that changes a device (Destructive): refused while enforcing or unknown.
    CHECK_FALSE(four_eyes_automation_refusal(r, "power_health", "set_power_plan",
                                             FourEyesMode::NotEnforcing)
                    .has_value());
    CHECK(four_eyes_automation_refusal(r, "power_health", "set_power_plan",
                                       FourEyesMode::Enforcing) == Reason::SecondPersonRequired);
    CHECK(four_eyes_automation_refusal(r, "power_health", "set_power_plan",
                                       FourEyesMode::StateUnknown) ==
          Reason::FourEyesStateUnknown);
    // A read-only pair is never refused.
    for (const auto mode :
         {FourEyesMode::NotEnforcing, FourEyesMode::Enforcing, FourEyesMode::StateUnknown})
        CHECK_FALSE(four_eyes_automation_refusal(r, "os_info", "uptime", mode).has_value());
    // A pair the catalogue does not classify is left to the chokepoint's own reason.
    for (const auto mode :
         {FourEyesMode::NotEnforcing, FourEyesMode::Enforcing, FourEyesMode::StateUnknown})
        CHECK_FALSE(
            four_eyes_automation_refusal(r, "no_such_plugin", "no_such_action", mode).has_value());
}

TEST_CASE("ask_four_eyes: an unset seam answers nullopt; a set one is asked with the pair",
          "[four_eyes][automation]") {
    CHECK_FALSE(yuzu::server::ask_four_eyes({}, "power_health", "set_power_plan").has_value());
    std::string seen;
    const yuzu::server::FourEyesRefusalFn fn = [&](const std::string& p, const std::string& a) {
        seen = p + "." + a;
        return std::optional<Reason>{Reason::SecondPersonRequired};
    };
    CHECK(yuzu::server::ask_four_eyes(fn, "tags", "set") == Reason::SecondPersonRequired);
    CHECK(seen == "tags.set");
}

TEST_CASE("count_four_eyes_automation_refusal: labels by automation and reason token; a null "
          "registry is a no-op",
          "[four_eyes][automation]") {
    yuzu::server::count_four_eyes_automation_refusal(nullptr, "schedule",
                                                     Reason::SecondPersonRequired);
    yuzu::MetricsRegistry metrics;
    yuzu::server::count_four_eyes_automation_refusal(&metrics, "deployment",
                                                     Reason::FourEyesStateUnknown);
    CHECK(metrics
              .counter(yuzu::server::kFourEyesAutomationRefusedMetric,
                       {{"automation", "deployment"}, {"reason", "four_eyes_state_unknown"}})
              .value() == 1.0);
    // The seeded automation set is the five the metric documents.
    CHECK(std::size(yuzu::server::kFourEyesAutomations) == 5);
    CHECK(yuzu::server::kFourEyesAutomations[0] == "schedule");
    CHECK(yuzu::server::kFourEyesAutomations[1] == "schedule_delivery");
    CHECK(yuzu::server::kFourEyesAutomations[2] == "policy_remediation");
    CHECK(yuzu::server::kFourEyesAutomations[3] == "policy_check");
    CHECK(yuzu::server::kFourEyesAutomations[4] == "deployment");
    CHECK(yuzu::server::kFourEyesScheduleRefused == "four_eyes_schedule_refused");
}
