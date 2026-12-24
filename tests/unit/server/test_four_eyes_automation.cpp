/// @file test_four_eyes_automation.cpp
/// Four-eyes P2: the automation refusal header (four_eyes_automation.hpp), tested directly over the
/// shipped catalogue. Pure: no store, no server.

#include "agent_registry.hpp" // four_eyes_denial_or_kill_switch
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
    // The two pairs /auto Deploy sends (PR #10923 review): both change a device, so the Deploy
    // hold (deployment_engine's four_eyes_hold) and the send-time chokepoint refuse them alike.
    for (const char* action : {"stage", "execute_staged"}) {
        INFO("content_dist." << action);
        CHECK_FALSE(four_eyes_automation_refusal(r, "content_dist", action,
                                                 FourEyesMode::NotEnforcing)
                        .has_value());
        CHECK(four_eyes_automation_refusal(r, "content_dist", action, FourEyesMode::Enforcing) ==
              Reason::SecondPersonRequired);
        CHECK(four_eyes_automation_refusal(r, "content_dist", action,
                                           FourEyesMode::StateUnknown) ==
              Reason::FourEyesStateUnknown);
    }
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

TEST_CASE(
    "kill_switch_read_as_off: only a switch read as off stays off; a failed read answers allowed "
    "(four-eyes P2, Gate 8r)",
    "[four_eyes][automation]") {
    using Read = std::expected<std::optional<std::unordered_set<std::string>>, int>;
    using yuzu::server::detail::kill_switch_read_as_off;
    // Read as off for every OS: stays nullopt, so the dry run answers kill_switched.
    CHECK_FALSE(kill_switch_read_as_off(Read{std::nullopt}).has_value());
    // Read as on, with per-OS withholds: passed through unchanged.
    const auto on = kill_switch_read_as_off(Read{std::unordered_set<std::string>{"linux"}});
    REQUIRE(on.has_value());
    CHECK(*on == std::unordered_set<std::string>{"linux"});
    // A failed read: answers allowed (an empty set), so the four-eyes reason stands.
    const auto failed = kill_switch_read_as_off(Read{std::unexpected(7)});
    REQUIRE(failed.has_value());
    CHECK(failed->empty());
}

TEST_CASE("four_eyes_denial_or_kill_switch: a pair the kill switch refuses on every OS is answered "
          "with the kill switch, every other refusal keeps its reason (four-eyes P2, F1)",
          "[four_eyes][automation]") {
    using yuzu::server::detail::DispatchDenial;
    using yuzu::server::detail::four_eyes_denial_or_kill_switch;
    using yuzu::server::detail::KillSwitchFn;
    using Set = std::unordered_set<std::string>;
    const auto& r = shipped();
    const KillSwitchFn off = [](std::string_view, std::string_view) -> std::optional<Set> {
        return std::nullopt; // switched off for every OS
    };
    const KillSwitchFn on = [](std::string_view, std::string_view) -> std::optional<Set> {
        return Set{};
    };
    const KillSwitchFn linux_only = [](std::string_view, std::string_view) -> std::optional<Set> {
        return Set{"linux"};
    };
    const auto ask = [&](Reason why, std::string_view plugin, std::string_view action,
                         const KillSwitchFn& ks) {
        return four_eyes_denial_or_kill_switch(r, plugin, action, DispatchDenial{why, {}, {}}, ks)
            .reason;
    };
    for (const auto why : {Reason::SecondPersonRequired, Reason::FourEyesStateUnknown}) {
        CHECK(ask(why, "power_health", "set_power_plan", off) == Reason::KillSwitched);
        CHECK(ask(why, "power_health", "set_power_plan", on) == why);
        CHECK(ask(why, "power_health", "set_power_plan", linux_only) == why);
        CHECK(ask(why, "power_health", "set_power_plan", KillSwitchFn{}) == why);
        CHECK(ask(why, "no_such_plugin", "no_such_action", off) == why);
    }
    CHECK(ask(Reason::Forbidden, "power_health", "set_power_plan", off) == Reason::Forbidden);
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

TEST_CASE("count_four_eyes_automation_refusal: a label outside the closed set is never counted",
          "[four_eyes][automation]") {
    STATIC_REQUIRE(yuzu::server::is_four_eyes_automation("schedule"));
    STATIC_REQUIRE_FALSE(yuzu::server::is_four_eyes_automation("schedules"));
    yuzu::MetricsRegistry metrics;
    yuzu::server::count_four_eyes_automation_refusal(&metrics, "schedules",
                                                     Reason::SecondPersonRequired);
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "schedules"}, {"reason", "second_person_required"}})
              .value() == 0.0);
    for (const auto a : yuzu::server::kFourEyesAutomations) {
        yuzu::server::count_four_eyes_automation_refusal(&metrics, a, Reason::SecondPersonRequired);
        CHECK(metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", std::string(a)}, {"reason", "second_person_required"}})
                  .value() == 1.0);
    }
}
