/**
 * test_four_eyes_gate.cpp - four-eyes P1 (ADR-1009): the class-derived change gate at the
 * dispatch chokepoint, `classify_and_authorize_dispatch` (agent_registry.hpp), over the FULL
 * production catalogue (`YUZU_ALL_CAPABILITY_FRAGMENTS`).
 *
 * Every dispatch surface reaches the chokepoint as a `DispatchCaller`, and the four-eyes arm
 * reads only its `system`, `principal_is_admin`, `approval_provenance` and `service_scoped`
 * fields, so this file enumerates EVERY combination of those fields instead of naming surfaces:
 * an administrator, an elevated operator, a group-derived or RBAC-off administrator are all
 * `principal_is_admin = true` at this seam; a bearer token, a service-scoped token and every MCP
 * tier are operator callers with or without `service_scoped`; Ticket and GovernedPipeline are
 * provenances; the plain system caller is `system = true`. A refusal here means nothing is sent.
 *
 * The in-scope set is DERIVED from the rows (`requires_second_person`), and the test then checks
 * the derivation against the plan's figures (49 operator-reachable rows, 3 exempt system-reserved
 * rows), so a catalogue change shows up as a count change with the rows listed, never silently.
 */

#include "agent_registry.hpp"
#include "capability_fragments.hpp"
#include "command_capability.hpp"
#include "dispatch_caller.hpp"
#include "dispatch_denial.hpp"
#include "dispatch_denial_text.hpp"
#include "dispatch_zero_reach.hpp"
#include "four_eyes_gate.hpp"

#include <catch2/catch_test_macros.hpp>

#include <yuzu/protective_actions.hpp>

#include <array>
#include <initializer_list>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::detail;

namespace {

std::vector<CommandCapability> all_rows() {
    std::vector<CommandCapability> out;
    for (const auto src : std::initializer_list<std::span<const CommandCapability>>{
             YUZU_ALL_CAPABILITY_FRAGMENTS})
        out.insert(out.end(), src.begin(), src.end());
    return out;
}

const CommandCapabilityRegistry& registry() {
    static const CommandCapabilityRegistry reg{YUZU_ALL_CAPABILITY_FRAGMENTS};
    return reg;
}

bool always_allow(std::string_view, std::string_view, authz::Operation) { return true; }

constexpr std::array kProvenances{ApprovalProvenance::None, ApprovalProvenance::Ticket,
                                  ApprovalProvenance::GovernedPipeline,
                                  ApprovalProvenance::StoredContainmentReplay};

/// Every combination of the fields the four-eyes arm reads. Operator callers carry a principal.
std::vector<DispatchCaller> all_callers() {
    std::vector<DispatchCaller> out;
    for (const bool system : {false, true})
        for (const bool admin : {false, true})
            for (const bool scoped : {false, true})
                for (const auto prov : kProvenances) {
                    DispatchCaller c;
                    c.system = system;
                    c.principal = system ? "" : "alice";
                    c.principal_is_admin = admin;
                    c.service_scoped = scoped;
                    c.approval_provenance = prov;
                    out.push_back(c);
                }
    return out;
}

std::string caller_label(const DispatchCaller& c) {
    return std::string(c.system ? "system" : "operator") + " admin=" +
           (c.principal_is_admin ? "1" : "0") + " scoped=" + (c.service_scoped ? "1" : "0") +
           " prov=" + std::to_string(static_cast<int>(c.approval_provenance));
}

using Outcome = std::tuple<bool, int, std::string>; // (admitted, reason, securable)

Outcome outcome(const std::expected<CommandCapability, DispatchDenial>& r) {
    if (r)
        return {true, -1, std::string(r->securable)};
    return {false, static_cast<int>(r.error().reason), r.error().securable};
}

} // namespace

TEST_CASE("four-eyes: the in-scope set derived from the catalogue matches the plan's figures",
          "[server][dispatch][four_eyes]") {
    std::size_t operator_reachable = 0, exempt = 0, firewall_in_scope = 0;
    std::set<std::string> exempt_names;
    for (const auto& row : all_rows()) {
        const std::string name = std::string(row.plugin) + "." + std::string(row.action);
        if (row.dispatch_class != DispatchClass::ReadOnly && four_eyes_exempt_row(row.plugin, row.action))
            exempt_names.insert(name), ++exempt;
        if (!requires_second_person(row))
            continue;
        INFO(name);
        CHECK_FALSE(row.system_reserved); // every in-scope row is operator-reachable
        CHECK(row.continuation_param.empty());
        ++operator_reachable;
        if (yuzu::protective::is_firewall_control_plugin(row.plugin, row.action))
            ++firewall_in_scope;
    }
    CHECK(operator_reachable == 49);
    CHECK(exempt == 3);
    CHECK(firewall_in_scope == 3);
    CHECK(exempt_names ==
          std::set<std::string>{"__guard__.push_rules", "asset_tags.sync", "__sync__.settings"});
}

TEST_CASE("four-eyes: the exemption table is exactly the four expected entries",
          "[server][dispatch][four_eyes]") {
    REQUIRE(kFourEyesExemptions.size() == 4);
    std::set<std::tuple<int, std::string, std::string, int>> got;
    for (const auto& e : kFourEyesExemptions)
        got.emplace(static_cast<int>(e.kind), std::string(e.plugin), std::string(e.action),
                    static_cast<int>(e.provenance));
    const std::set<std::tuple<int, std::string, std::string, int>> want{
        {static_cast<int>(FourEyesExemptionKind::Row), "__guard__", "push_rules", 0},
        {static_cast<int>(FourEyesExemptionKind::Row), "asset_tags", "sync", 0},
        {static_cast<int>(FourEyesExemptionKind::Row), "__sync__", "settings", 0},
        {static_cast<int>(FourEyesExemptionKind::Provenance), "", "",
         static_cast<int>(ApprovalProvenance::StoredContainmentReplay)},
    };
    CHECK(got == want);
}

TEST_CASE("four-eyes: while enforcing every in-scope row is refused for every caller except the "
          "stored-containment replay on a containment pair",
          "[server][dispatch][four_eyes]") {
    std::size_t checked = 0;
    for (const auto mode : {FourEyesMode::Enforcing, FourEyesMode::StateUnknown}) {
        const auto want_reason = mode == FourEyesMode::Enforcing
                                     ? DispatchDenialReason::SecondPersonRequired
                                     : DispatchDenialReason::FourEyesStateUnknown;
        for (const auto& row : all_rows()) {
            if (!requires_second_person(row))
                continue;
            const bool containment =
                yuzu::protective::is_firewall_control_plugin(row.plugin, row.action);
            for (const auto& caller : all_callers()) {
                INFO(row.plugin << "." << row.action << " " << caller_label(caller)
                                << " mode=" << to_string(mode));
                const auto r = classify_and_authorize_dispatch(registry(), caller, row.plugin,
                                                               row.action, always_allow, nullptr, mode);
                const bool replay = caller.system &&
                                    caller.approval_provenance ==
                                        ApprovalProvenance::StoredContainmentReplay &&
                                    containment;
                if (replay) {
                    CHECK(r.has_value());
                } else {
                    REQUIRE_FALSE(r.has_value());
                    CHECK(r.error().reason == want_reason);
                }
                ++checked;
            }
        }
    }
    CHECK(checked == 2 * 49 * all_callers().size());
}

TEST_CASE("four-eyes: not enforcing, every row and caller gets exactly today's answer",
          "[server][dispatch][four_eyes]") {
    // The default argument is today's call shape; passing NotEnforcing explicitly must not differ.
    const std::unordered_map<std::string, std::string> no_params;
    for (const auto& row : all_rows()) {
        for (const auto& caller : all_callers()) {
            INFO(row.plugin << "." << row.action << " " << caller_label(caller));
            const auto today =
                classify_and_authorize_dispatch(registry(), caller, row.plugin, row.action,
                                                always_allow, &no_params);
            const auto off = classify_and_authorize_dispatch(registry(), caller, row.plugin,
                                                             row.action, always_allow, &no_params,
                                                             FourEyesMode::NotEnforcing);
            CHECK(outcome(today) == outcome(off));
        }
    }
}

TEST_CASE("four-eyes: rows out of scope answer the same enforcing or not",
          "[server][dispatch][four_eyes]") {
    for (const auto& row : all_rows()) {
        if (requires_second_person(row))
            continue;
        for (const auto& caller : all_callers()) {
            INFO(row.plugin << "." << row.action << " " << caller_label(caller));
            const auto off = classify_and_authorize_dispatch(registry(), caller, row.plugin,
                                                             row.action, always_allow);
            const auto on = classify_and_authorize_dispatch(registry(), caller, row.plugin,
                                                            row.action, always_allow, nullptr,
                                                            FourEyesMode::Enforcing);
            CHECK(outcome(off) == outcome(on));
        }
    }
}

TEST_CASE("four-eyes: the three system-reserved rows still send for a system caller and stay "
          "refused for an operator",
          "[server][dispatch][four_eyes]") {
    for (const auto& e : kFourEyesExemptRows) {
        INFO(e.plugin << "." << e.action);
        DispatchCaller sys{.system = true};
        CHECK(classify_and_authorize_dispatch(registry(), sys, e.plugin, e.action, always_allow,
                                              nullptr, FourEyesMode::Enforcing)
                  .has_value());
        DispatchCaller op{.principal = "alice", .principal_is_admin = true};
        const auto r = classify_and_authorize_dispatch(registry(), op, e.plugin, e.action,
                                                       always_allow, nullptr,
                                                       FourEyesMode::Enforcing);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == DispatchDenialReason::Forbidden);
    }
}

TEST_CASE("four-eyes: named pairs from the plan", "[server][dispatch][four_eyes]") {
    const DispatchCaller admin{.principal = "alice", .principal_is_admin = true};
    const auto refused = [&](std::string_view p, std::string_view a, const DispatchCaller& c) {
        const auto r = classify_and_authorize_dispatch(registry(), c, p, a, always_allow, nullptr,
                                                       FourEyesMode::Enforcing);
        return !r.has_value() && r.error().reason == DispatchDenialReason::SecondPersonRequired;
    };
    // /api/chargen/start and /api/chargen/stop dispatch these pairs; an execution rerun dispatches
    // its stored pair through the same chokepoint.
    CHECK(refused("chargen", "chargen_start", admin));
    CHECK(refused("chargen", "chargen_stop", admin));
    CHECK(refused("content_dist", "upload_file", admin));
    // /api/procfetch/fetch is a read: unchanged.
    CHECK(classify_and_authorize_dispatch(registry(), admin, "procfetch", "procfetch_fetch",
                                          always_allow, nullptr, FourEyesMode::Enforcing)
              .has_value());
    // The replay marker admits a containment pair only.
    const DispatchCaller replay{.system = true,
                                .approval_provenance = ApprovalProvenance::StoredContainmentReplay};
    CHECK(refused("script_exec", "exec", replay));
    for (const auto* a : {"quarantine", "release", "quarantine_allow"}) {
        INFO(a);
        CHECK(classify_and_authorize_dispatch(registry(), replay, "firewall", a, always_allow,
                                              nullptr, FourEyesMode::Enforcing)
                  .has_value());
        CHECK(refused("firewall", a, admin));
        CHECK(refused("firewall", a, DispatchCaller{.system = true}));
    }
}

TEST_CASE("four-eyes: StoredContainmentReplay is never approval provenance for an OPERATOR caller on a "
          "gated row, in either mode",
          "[server][dispatch][four_eyes]") {
    // An operator who is not an administrator and carries the replay marker is judged as if it
    // carried no approval: the gate still asks for one (ApprovalRequired) while four-eyes is off,
    // and the row is refused while it is enforcing (the in-scope reason, else the gate's own).
    std::size_t admin_or_approval = 0, always_approval = 0;
    for (const auto& row : all_rows()) {
        if (row.system_reserved ||
            (row.execute_gate != ExecuteGate::AdminOrApproval &&
             row.execute_gate != ExecuteGate::AlwaysApproval))
            continue;
        (row.execute_gate == ExecuteGate::AdminOrApproval ? admin_or_approval : always_approval)++;
        INFO(row.plugin << "." << row.action);
        const DispatchCaller operator_with_marker{
            .principal = "alice",
            .principal_is_admin = false,
            .approval_provenance = ApprovalProvenance::StoredContainmentReplay};
        const auto off = classify_and_authorize_dispatch(registry(), operator_with_marker,
                                                         row.plugin, row.action, always_allow,
                                                         nullptr, FourEyesMode::NotEnforcing);
        REQUIRE_FALSE(off.has_value());
        CHECK(off.error().reason == DispatchDenialReason::ApprovalRequired);
        const auto on = classify_and_authorize_dispatch(registry(), operator_with_marker,
                                                        row.plugin, row.action, always_allow,
                                                        nullptr, FourEyesMode::Enforcing);
        REQUIRE_FALSE(on.has_value());
        CHECK(on.error().reason == (requires_second_person(row)
                                        ? DispatchDenialReason::SecondPersonRequired
                                        : DispatchDenialReason::ApprovalRequired));
    }
    CHECK(admin_or_approval > 0);
    // No operator-reachable catalogue row carries AlwaysApproval today, so that arm is a pin for the
    // day one does: the loop above judges it the same way and nothing here needs one to exist.
    (void)always_approval;
}

TEST_CASE("four-eyes: RBAC is judged first, so an operator without the grant gets forbidden, never "
          "second_person_required",
          "[server][dispatch][four_eyes]") {
    const auto deny_all = [](std::string_view, std::string_view, authz::Operation) { return false; };
    std::size_t checked = 0;
    for (const auto mode : {FourEyesMode::Enforcing, FourEyesMode::StateUnknown}) {
        for (const auto& row : all_rows()) {
            if (!requires_second_person(row))
                continue;
            for (const bool admin : {false, true}) {
                const DispatchCaller op{.principal = "alice", .principal_is_admin = admin};
                INFO(row.plugin << "." << row.action << " admin=" << admin);
                const auto r = classify_and_authorize_dispatch(registry(), op, row.plugin,
                                                               row.action, deny_all, nullptr, mode);
                REQUIRE_FALSE(r.has_value());
                CHECK(r.error().reason == DispatchDenialReason::Forbidden);
                ++checked;
            }
        }
    }
    CHECK(checked == 2 * 49 * 2);
}

TEST_CASE("four-eyes: a gated read (file_search.search) answers as today, continuation included",
          "[server][dispatch][four_eyes]") {
    const std::unordered_map<std::string, std::string> with_cursor{{"cursor", "fs1.x"}};
    for (const auto& caller : all_callers()) {
        INFO(caller_label(caller));
        for (const auto* params : {static_cast<const decltype(with_cursor)*>(nullptr), &with_cursor}) {
            const auto off = classify_and_authorize_dispatch(registry(), caller, "file_search",
                                                             "search", always_allow, params);
            const auto on = classify_and_authorize_dispatch(registry(), caller, "file_search",
                                                            "search", always_allow, params,
                                                            FourEyesMode::Enforcing);
            CHECK(outcome(off) == outcome(on));
        }
    }
}

TEST_CASE("four-eyes: the two refusals have their own tokens, classes and wording",
          "[server][dispatch][four_eyes]") {
    CHECK(to_string(DispatchDenialReason::SecondPersonRequired) == "second_person_required");
    CHECK(to_string(DispatchDenialReason::FourEyesStateUnknown) == "four_eyes_state_unknown");
    CHECK(zero_reach_denial(DispatchDenialReason::SecondPersonRequired).token ==
          "second_person_required");
    CHECK(zero_reach_denial(DispatchDenialReason::SecondPersonRequired).cls ==
          DispatchDenialClass::kPermissionDenied);
    CHECK(zero_reach_denial(DispatchDenialReason::FourEyesStateUnknown).cls ==
          DispatchDenialClass::kInternal);
    const DispatchDenial d{DispatchDenialReason::SecondPersonRequired, "Execution",
                           authz::Operation::Execute};
    const auto text =
        describe_dispatch_denial(d.reason, "script_exec", "exec", d, DenialSurface::kRest);
    CHECK(text.message.find("second person required") != std::string::npos);
    CHECK(text.remediation.find("/api/") == std::string::npos); // no remediation route
}
