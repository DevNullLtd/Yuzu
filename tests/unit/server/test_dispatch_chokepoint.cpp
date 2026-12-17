/**
 * test_dispatch_chokepoint.cpp — PR1.9c: the ONE command-builder chokepoint.
 *
 * WHAT THIS FILE BINDS. `ServerImpl::build_classified_command` (server.cpp) is
 * a private member with no live-Session-free construction path, so it is not
 * directly reachable from a unit test — the same situation
 * `dispatch_confined_arms.hpp`/`dispatch_target_shape.hpp` were extracted to
 * solve for the arm-intersection and targeting-shape rules. This file binds
 * the SAME pure decision `build_classified_command` is built around —
 * `yuzu::server::detail::classify_and_authorize_dispatch` and
 * `yuzu::server::detail::compute_dispatch_tag` (agent_registry.hpp) — directly,
 * with a fake `has_permission` callback, so the classify+authorize rule is
 * proven independent of a live `ServerImpl`/`RbacStore`/database. Every
 * `build_classified_command` call site funnels through this exact function; a
 * from-scratch re-implementation inside a test is the anti-pattern this
 * codebase's own comments warn about repeatedly (#2500, dispatch_confined_arms.hpp).
 *
 * The four "denied, naming the securable" cases below are named after the real
 * call sites they represent (spec: /api/command, forward_legacy_command, a
 * scheduled dispatch, an MCP-shaped `dispatch_confined` caller) because none
 * of those routes/seams is independently reachable from a unit test either
 * (`/api/command` is registered inline on a raw httplib::Server inside
 * `Server::start()`, #2557; MCP/schedule wiring lives in mcp_server.cpp /
 * workflow_routes.hpp, both out of this package's scope per spec boundaries) —
 * what IS common to all four, and what this file actually binds, is the ONE
 * shared decision every one of them routes through.
 *
 * `AgentRegistry::send_to`/`send_to_all`'s narrowed signature (provenance not
 * syntax, PLAN-011), the defensive dispatch_tag check, and the gateway
 * routed-path capability check (PLAN item 5) ARE reachable with a real
 * `AgentRegistry` — those sections bind the real thing.
 */

#include "agent_registry.hpp"
#include "capability_decls/core_dispatch_capabilities.hpp"
#include "capability_decls/plugin_action_catalogue_file_search.hpp"
#include "command_capability.hpp"
#include "command_capability_parsers.hpp"
#include "dispatch_caller.hpp"
#include "event_bus.hpp"

#include <catch2/catch_test_macros.hpp>

#include <yuzu/metrics.hpp>

#include "agent.pb.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::detail;
namespace agent_pb = ::yuzu::agent::v1;

// ═════════════════════════════════════════════════════════════════════════
// PLAN-011 (provenance, not syntax) — the compile-time invariant.
// ═════════════════════════════════════════════════════════════════════════
//
// A syntactically valid dispatch_tag proves nothing: encode_dispatch_tag is a
// public, pure helper any caller could stamp onto a hand-built protobuf. The
// guarantee AgentRegistry::send_to/send_to_all rest on is therefore a TYPE
// invariant — there is no overload that accepts a bare
// yuzu::agent::v1::CommandRequest, so a hand-built one cannot reach the
// registry AT ALL, not even with a forged-but-well-formed tag.
namespace {

template <typename T, typename = void> struct can_send_to_raw_command : std::false_type {};
template <typename T>
struct can_send_to_raw_command<
    T, std::void_t<decltype(std::declval<T&>().send_to(
           std::declval<std::string>(), std::declval<agent_pb::CommandRequest>()))>>
    : std::true_type {};

template <typename T, typename = void> struct can_send_to_all_raw_command : std::false_type {};
template <typename T>
struct can_send_to_all_raw_command<
    T, std::void_t<decltype(std::declval<T&>().send_to_all(
           std::declval<agent_pb::CommandRequest>()))>> : std::true_type {};

// Positive control: the exact same signature shape, but with a
// ClassifiedCommand — proves the traits above are discriminating on the
// TYPE, not merely permanently false for an unrelated reason (a rewritten
// method name, a moved header, ...).
template <typename T, typename = void> struct can_send_to_classified : std::false_type {};
template <typename T>
struct can_send_to_classified<
    T, std::void_t<decltype(std::declval<T&>().send_to(
           std::declval<std::string>(), std::declval<const ClassifiedCommand&>()))>>
    : std::true_type {};

template <typename T, typename = void> struct can_send_to_all_classified : std::false_type {};
template <typename T>
struct can_send_to_all_classified<
    T, std::void_t<decltype(std::declval<T&>().send_to_all(
           std::declval<const ClassifiedCommand&>()))>> : std::true_type {};

} // namespace

static_assert(!can_send_to_raw_command<AgentRegistry>::value,
             "AgentRegistry::send_to must not accept a bare CommandRequest — a hand-built "
             "protobuf, forged tag or not, must not be able to reach the registry (PLAN-011).");
static_assert(!can_send_to_all_raw_command<AgentRegistry>::value,
             "AgentRegistry::send_to_all must not accept a bare CommandRequest (PLAN-011).");
static_assert(can_send_to_classified<AgentRegistry>::value,
             "sanity: AgentRegistry::send_to must still accept a ClassifiedCommand — proves the "
             "negative static_asserts above are discriminating on type, not vacuous.");
static_assert(can_send_to_all_classified<AgentRegistry>::value,
             "sanity: AgentRegistry::send_to_all must still accept a ClassifiedCommand.");

TEST_CASE("ClassifiedCommand: only the test-only door can mint one outside ServerImpl; the "
          "resulting value reaches send_to",
          "[server][dispatch][chokepoint]") {
    // Documents the invariant the static_asserts above prove at compile time:
    // ClassifiedCommandTestAccess is a narrow, explicit, clearly-named door —
    // mirroring EngineLivenessTestAccess (engine_principal_store.hpp) — not a
    // public constructor, setter, or conversion. The declaration is visible
    // to any TU that includes agent_registry.hpp, but production code has no
    // LINKABLE door: ClassifiedCommandTestAccess::make's only definition
    // lives in classified_command_test_access.cpp, a TU deliberately kept
    // off every production source list, so a production caller would
    // compile and then fail to LINK. Only ServerImpl::build_classified_command
    // has a real, linkable path to construct one.
    agent_pb::CommandRequest cmd;
    cmd.set_command_id("door-test");
    cmd.set_plugin("echo");
    cmd.set_action("fleet_snapshot");
    cmd.set_dispatch_tag(
        encode_dispatch_tag(DispatchClass::ReadOnly, Mutability::None, std::string(32, 'a')));
    auto classified = ClassifiedCommandTestAccess::make(cmd);
    CHECK(classified.wire().command_id() == "door-test");

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    agent_pb::AgentInfo info;
    info.set_agent_id("dev-door");
    info.set_hostname("host.local");
    (void)registry.register_agent(info);

    // No live stream and no gateway_node → send_to fails closed (false), not
    // because of anything THIS test is proving — just documenting that a
    // ClassifiedCommand behaves like any other command once past the door.
    CHECK_FALSE(registry.send_to("dev-door", classified));
}

// ═════════════════════════════════════════════════════════════════════════
// classify_and_authorize_dispatch — the pure classify+authorize decision.
// ═════════════════════════════════════════════════════════════════════════

namespace {

// A caller lacking (or being denied) any grant.
[[nodiscard]] bool always_deny(std::string_view, std::string_view, authz::Operation) {
    return false;
}

// A caller holding every grant it could ask for. Used specifically where a
// test needs to prove a denial is NOT merely "RBAC said no" — e.g. the
// system_reserved rule, or the anonymous-operator rule, both of which must
// fire regardless of what RbacStore would have answered.
[[nodiscard]] bool always_allow(std::string_view, std::string_view, authz::Operation) {
    return true;
}

// A small, independent operator-space fixture — four rows, four distinct
// securables, standing in for four different real plugin.action pairs a
// real operator dispatch might target. Deliberately NOT the real catalogue
// (owned by other packages) — this file's job is to bind the shared DECISION,
// not to re-verify the real catalogue's own content (test_command_capability.cpp
// and the plugin_action_catalogue_* fragments' own tests do that).
inline constexpr std::array<CommandCapability, 4> kOperatorFixture{{
    {
        .plugin = "filesystem",
        .action = "read",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "chargen",
        .action = "chargen_start",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Execution",
        .operation = authz::Operation::Execute,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "echo",
        .action = "query",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Infrastructure",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "vuln_scan",
        .action = "scan",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
}};

} // namespace

TEST_CASE("classify_and_authorize_dispatch: an unclassified plugin.action is rejected, never a "
          "permissive default",
          "[server][dispatch][chokepoint]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kOperatorFixture)};
    DispatchCaller caller{.principal = "alice"};

    // has_permission ALWAYS ALLOWS — proves the refusal fires at
    // classification, before authorization is ever consulted.
    auto result = classify_and_authorize_dispatch(registry, caller, "no_such_plugin",
                                                   "no_such_action", always_allow);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().reason == DispatchDenialReason::Unclassified);
    // No securable to name — classification never resolved one.
    CHECK(result.error().securable.empty());
}

TEST_CASE("classify_and_authorize_dispatch: an ambiguous plugin.action is rejected with a "
          "DISTINCT counted error, never first-wins",
          "[server][dispatch][chokepoint]") {
    // A second, independently-authored fragment declaring the SAME
    // plugin.action as kOperatorFixture's filesystem.read row, with
    // deliberately CONFLICTING classification — proves Ambiguous is
    // detected regardless of whether the two rows happen to agree.
    static constexpr std::array<CommandCapability, 1> kDuplicateFragment{{
        {
            .plugin = "filesystem",
            .action = "read",
            .dispatch_class = DispatchClass::Mutating,
            .mutability = Mutability::Reversible,
            .securable = "Infrastructure",
            .operation = authz::Operation::Write,
            .risk_tier = authz::RiskTier::Medium,
            .system_reserved = false,
            .execute_gate = ExecuteGate::None,
        },
    }};
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kOperatorFixture),
                                       std::span<const CommandCapability>(kDuplicateFragment)};
    DispatchCaller caller{.principal = "alice"};

    auto result =
        classify_and_authorize_dispatch(registry, caller, "filesystem", "read", always_allow);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().reason == DispatchDenialReason::Ambiguous);
    CHECK(result.error().securable.empty());

    // A DIFFERENT action from the same registry is unaffected — ambiguity is
    // per plugin.action, not a registry-wide poison (mirrors
    // test_command_capability.cpp's own equivalent assertion on `classify`
    // itself, one layer down).
    auto other = classify_and_authorize_dispatch(registry, caller, "echo", "query", always_allow);
    REQUIRE(other.has_value());
}

TEST_CASE("classify_and_authorize_dispatch: a DispatchCaller with system == false and an empty "
          "principal is rejected — no anonymous operator dispatch",
          "[server][dispatch][chokepoint]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kOperatorFixture)};
    DispatchCaller anonymous{.principal = "", .system = false};

    // has_permission ALWAYS ALLOWS — proves the empty principal is refused
    // BEFORE ever reaching the permission callback, where a legacy-open
    // RbacStore might otherwise admit an empty username by accident
    // (RbacStore::check_permission has no notion of "no such caller").
    auto result =
        classify_and_authorize_dispatch(registry, anonymous, "filesystem", "read", always_allow);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().reason == DispatchDenialReason::AnonymousOperator);
}

// #3133 round-2 review HIGH (falsifier): a schedule whose stored creator no
// longer resolves must be DENIED at the chokepoint even when RBAC is
// administratively off (the shipped default), where the permission callback
// admits everyone. The full chain, at the pure level: the resolver decision
// (caller_for_stored_username) yields an empty-principal deny-all caller for
// an unresolvable username, and the chokepoint refuses that caller as
// AnonymousOperator BEFORE the always-allowing permission callback is ever
// consulted. Every other dispatch surface gets account-existence for free
// from session authentication; the schedule fire path is the only one that
// recovers authority from a bare stored string, which is why this exact
// composition needs its own lock.
TEST_CASE("caller_for_stored_username: an unresolvable creator denies at the chokepoint "
          "even with an always-allowing (RBAC-off) permission callback",
          "[server][dispatch][chokepoint][schedule]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kOperatorFixture)};

    SECTION("unresolvable: empty principal, deny-all visibility, chokepoint refuses") {
        const auto caller = caller_for_stored_username("alice", /*principal_resolves=*/false,
                                                       "admin", std::nullopt);
        CHECK(caller.principal.empty());
        CHECK_FALSE(caller.system);
        // Present-EMPTY visible set (deny-all), never nullopt-unfiltered.
        REQUIRE(caller.exec_visible.has_value());
        CHECK(caller.exec_visible->empty());

        auto result =
            classify_and_authorize_dispatch(registry, caller, "filesystem", "read", always_allow);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::AnonymousOperator);
    }
    SECTION("resolvable: the caller carries through untouched") {
        const auto caller = caller_for_stored_username("alice", /*principal_resolves=*/true,
                                                       "operator", std::nullopt);
        CHECK(caller.principal == "alice");
        CHECK(caller.principal_role == "operator");
        CHECK_FALSE(caller.system);
        CHECK_FALSE(caller.exec_visible.has_value()); // nullopt passed through unchanged
        // #1398 (quality-engineer, Gate 3): the trailing `principal_is_admin`
        // param is defaulted, so an omitted call site (this one) must still
        // land `false` — the fail-closed direction. Not asserted before this
        // fix; a positional-arg regression here would have gone unnoticed.
        CHECK_FALSE(caller.principal_is_admin);

        auto result =
            classify_and_authorize_dispatch(registry, caller, "filesystem", "read", always_allow);
        REQUIRE(result.has_value());
    }
    // #1398 (quality-engineer, Gate 3): the pure half of
    // `ServerImpl::derive_dispatch_caller_for_username`'s admin-flag wiring
    // (server.cpp) — this function has no unit test of its own (it lives on
    // the ServerImpl god object and cannot be constructed in isolation), so
    // this section is the falsifier for the ONLY part of that wiring that
    // IS directly testable: `principal_is_admin` reaching the returned
    // `DispatchCaller` in the correct positional slot. A wrong comparison
    // inside `derive_dispatch_caller_for_username` itself (`user->role ==
    // auth::Role::admin`) stays an accepted residual gap — unlike the
    // provenance stamp this mirrors (schedule_runner.cpp, directly tested),
    // the admin-flag derivation FAILS OPEN if wrong (could admit a
    // role-gated dispatch with no ticket), which is why this coverage is
    // worth adding even though the ServerImpl-embedded half is not.
    SECTION("resolvable + admin: principal_is_admin reaches the returned caller") {
        const auto caller = caller_for_stored_username(
            "root-admin", /*principal_resolves=*/true, "admin", std::nullopt,
            /*principal_is_admin=*/true);
        CHECK(caller.principal == "root-admin");
        CHECK(caller.principal_is_admin);

        auto result =
            classify_and_authorize_dispatch(registry, caller, "filesystem", "read", always_allow);
        REQUIRE(result.has_value());
    }
}

TEST_CASE("classify_and_authorize_dispatch: a non-authorized operator principal is denied, "
          "naming the securable it was denied on — four call-site shapes",
          "[server][dispatch][chokepoint]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kOperatorFixture)};

    SECTION("/api/command-shaped: an interactive operator dispatching filesystem.read") {
        DispatchCaller caller{.principal = "alice", .principal_role = "operator"};
        auto result = classify_and_authorize_dispatch(registry, caller, "filesystem", "read",
                                                       always_deny);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "FileRetrieval");
    }

    SECTION("forward_legacy_command-shaped: an operator dispatching chargen.chargen_start") {
        DispatchCaller caller{.principal = "bob", .principal_role = "operator"};
        auto result = classify_and_authorize_dispatch(registry, caller, "chargen",
                                                       "chargen_start", always_deny);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "Execution");
    }

    SECTION("schedule-shaped: a scheduled bundle firing under its creating operator's recovered "
            "principal, dispatching echo.query") {
        DispatchCaller caller{.principal = "carol", .principal_role = "operator"};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "echo", "query", always_deny);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "Infrastructure");
    }

    SECTION("dispatch_confined-under-an-MCP-shaped caller: an MCP session's principal "
            "dispatching vuln_scan.scan") {
        DispatchCaller caller{.principal = "dave", .principal_role = "mcp-operator"};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "vuln_scan", "scan", always_deny);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "Security");
    }
}

namespace {

// #1398: a dedicated fixture for the ExecuteGate/ApprovalRequired matrix —
// kept separate from kOperatorFixture so its four rows' None gates aren't
// disturbed by adding gated ones here.
inline constexpr std::array<CommandCapability, 3> kGateFixture{{
    {
        .plugin = "registry",
        .action = "set_value",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        .plugin = "server",
        .action = "policy.delete",
        .dispatch_class = DispatchClass::Destructive,
        .mutability = Mutability::Irreversible,
        .securable = "Policy",
        .operation = authz::Operation::Delete,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AlwaysApproval,
    },
    {
        .plugin = "echo",
        .action = "sql",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Infrastructure",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
}};

} // namespace

TEST_CASE("classify_and_authorize_dispatch: ExecuteGate::AdminOrApproval — non-admin needs "
          "provenance, admin needs neither, Forbidden still takes precedence over "
          "ApprovalRequired",
          "[server][dispatch][chokepoint][1398]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kGateFixture)};

    SECTION("non-admin, no provenance, RBAC allows: ApprovalRequired") {
        DispatchCaller caller{.principal = "alice", .principal_is_admin = false};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "registry", "set_value", always_allow);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::ApprovalRequired);
        CHECK(result.error().securable == "Infrastructure");
    }
    SECTION("non-admin, Ticket provenance, RBAC allows: admitted") {
        DispatchCaller caller{.principal = "alice",
                              .principal_is_admin = false,
                              .approval_provenance = ApprovalProvenance::Ticket};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "registry", "set_value", always_allow);
        REQUIRE(result.has_value());
    }
    SECTION("non-admin, GovernedPipeline provenance, RBAC allows: admitted") {
        DispatchCaller caller{.principal = "alice",
                              .principal_is_admin = false,
                              .approval_provenance = ApprovalProvenance::GovernedPipeline};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "registry", "set_value", always_allow);
        REQUIRE(result.has_value());
    }
    SECTION("admin, no provenance, RBAC allows: admitted — admin bypass, matching the governed "
            "role-gated path's own effective-admin bypass") {
        DispatchCaller caller{.principal = "bob", .principal_is_admin = true};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "registry", "set_value", always_allow);
        REQUIRE(result.has_value());
    }
    SECTION("admin, no provenance, RBAC DENIES: Forbidden — approval is never a substitute for "
            "a missing RBAC grant, checked BEFORE the gate") {
        DispatchCaller caller{.principal = "bob", .principal_is_admin = true};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "registry", "set_value", always_deny);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
    }
    SECTION("non-admin, Ticket provenance, RBAC DENIES: still Forbidden, not ApprovalRequired — "
            "precedence holds regardless of provenance") {
        DispatchCaller caller{.principal = "alice",
                              .principal_is_admin = false,
                              .approval_provenance = ApprovalProvenance::Ticket};
        auto result =
            classify_and_authorize_dispatch(registry, caller, "registry", "set_value", always_deny);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
    }
}

TEST_CASE("classify_and_authorize_dispatch: ExecuteGate::AlwaysApproval admits ONLY real "
          "provenance — the admin bypass does NOT apply",
          "[server][dispatch][chokepoint][1398]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kGateFixture)};

    SECTION("admin, no provenance, RBAC allows: STILL ApprovalRequired") {
        DispatchCaller caller{.principal = "bob", .principal_is_admin = true};
        auto result = classify_and_authorize_dispatch(registry, caller, "server",
                                                       "policy.delete", always_allow);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::ApprovalRequired);
    }
    SECTION("non-admin, Ticket provenance, RBAC allows: admitted") {
        DispatchCaller caller{.principal = "alice",
                              .principal_is_admin = false,
                              .approval_provenance = ApprovalProvenance::Ticket};
        auto result = classify_and_authorize_dispatch(registry, caller, "server",
                                                       "policy.delete", always_allow);
        REQUIRE(result.has_value());
    }
    SECTION("admin, Ticket provenance, RBAC allows: admitted (provenance alone is sufficient)") {
        DispatchCaller caller{.principal = "bob",
                              .principal_is_admin = true,
                              .approval_provenance = ApprovalProvenance::Ticket};
        auto result = classify_and_authorize_dispatch(registry, caller, "server",
                                                       "policy.delete", always_allow);
        REQUIRE(result.has_value());
    }
}

TEST_CASE("classify_and_authorize_dispatch: ExecuteGate::None never gates, regardless of admin "
          "or provenance",
          "[server][dispatch][chokepoint][1398]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kGateFixture)};
    DispatchCaller caller{.principal = "alice", .principal_is_admin = false};
    auto result = classify_and_authorize_dispatch(registry, caller, "echo", "sql", always_allow);
    REQUIRE(result.has_value());
}

TEST_CASE("classify_and_authorize_dispatch: a system caller bypasses the gate entirely, "
          "regardless of what ExecuteGate the row carries",
          "[server][dispatch][chokepoint][1398]") {
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kGateFixture)};
    const DispatchCaller system_caller{.system = true};

    // always_deny proves this isn't accidentally passing through RBAC or
    // provenance — the system arm returns before either is consulted.
    auto result = classify_and_authorize_dispatch(registry, system_caller, "server",
                                                   "policy.delete", always_deny);
    REQUIRE(result.has_value());
}

TEST_CASE("classify_and_authorize_dispatch: a row whose execute_gate parsed as Unspecified is "
          "refused exactly like an unclassified pair — this should be unreachable in production "
          "(every fragment's compile-time sweep prevents it), proven here as defense in depth",
          "[server][dispatch][chokepoint][1398]") {
    static constexpr std::array<CommandCapability, 1> kUnspecifiedFixture{{
        {
            .plugin = "widget",
            .action = "explode",
            .dispatch_class = DispatchClass::Mutating,
            .mutability = Mutability::Irreversible,
            .securable = "Infrastructure",
            .operation = authz::Operation::Write,
            .risk_tier = authz::RiskTier::Medium,
            .system_reserved = false,
            // .execute_gate deliberately omitted — value-initializes to
            // ExecuteGate::Unspecified, the exact omission the compile-time
            // sweep exists to prevent in a real fragment.
        },
    }};
    CommandCapabilityRegistry registry{std::span<const CommandCapability>(kUnspecifiedFixture)};
    // always_allow proves the refusal fires before RBAC/provenance are ever
    // consulted, exactly like the Unclassified/Ambiguous cases above — and
    // even under a system caller, matching that both are checked before the
    // caller.system early return.
    DispatchCaller caller{.principal = "alice", .principal_is_admin = true};
    auto result =
        classify_and_authorize_dispatch(registry, caller, "widget", "explode", always_allow);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().reason == DispatchDenialReason::Unclassified);

    const DispatchCaller system_caller{.system = true};
    auto system_result =
        classify_and_authorize_dispatch(registry, system_caller, "widget", "explode", always_allow);
    REQUIRE_FALSE(system_result.has_value());
    CHECK(system_result.error().reason == DispatchDenialReason::Unclassified);
}

TEST_CASE("classify_and_authorize_dispatch: the three system dispatches succeed under a system "
          "caller, regardless of what RbacStore would answer",
          "[server][dispatch][chokepoint]") {
    CommandCapabilityRegistry registry{
        std::span<const CommandCapability>(capdecls::core_dispatch_capabilities())};
    const DispatchCaller system_caller{.system = true};

    SECTION("echo.fleet_snapshot") {
        // has_permission ALWAYS DENIES — proves success is the STRUCTURAL
        // system-arm rule, not an accidental RBAC pass.
        auto result = classify_and_authorize_dispatch(registry, system_caller, "echo",
                                                       "fleet_snapshot", always_deny);
        REQUIRE(result.has_value());
        CHECK(result->securable == "Response");
        CHECK(result->operation == authz::Operation::Read);
        CHECK(result->dispatch_class == DispatchClass::ReadOnly);
        CHECK(result->system_reserved);
    }
    SECTION("__guard__.push_rules") {
        auto result = classify_and_authorize_dispatch(registry, system_caller, "__guard__",
                                                       "push_rules", always_deny);
        REQUIRE(result.has_value());
        CHECK(result->securable == "GuaranteedState");
        CHECK(result->operation == authz::Operation::Push);
        CHECK(result->system_reserved);
    }
    SECTION("asset_tags.sync") {
        auto result =
            classify_and_authorize_dispatch(registry, system_caller, "asset_tags", "sync",
                                            always_deny);
        REQUIRE(result.has_value());
        CHECK(result->securable == "Tag");
        CHECK(result->operation == authz::Operation::Write);
        CHECK(result->system_reserved);
    }
}

TEST_CASE("classify_and_authorize_dispatch: the three system dispatches are denied to an "
          "operator caller lacking the securable — system_reserved is never caller-attributable",
          "[server][dispatch][chokepoint]") {
    CommandCapabilityRegistry registry{
        std::span<const CommandCapability>(capdecls::core_dispatch_capabilities())};
    const DispatchCaller operator_caller{.principal = "alice", .system = false};

    SECTION("echo.fleet_snapshot") {
        // has_permission ALWAYS ALLOWS — proves the denial is the
        // system_reserved rule, not a missing RBAC grant an operator could
        // otherwise be given.
        auto result = classify_and_authorize_dispatch(registry, operator_caller, "echo",
                                                       "fleet_snapshot", always_allow);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "Response");
    }
    SECTION("__guard__.push_rules") {
        auto result = classify_and_authorize_dispatch(registry, operator_caller, "__guard__",
                                                       "push_rules", always_allow);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "GuaranteedState");
    }
    SECTION("asset_tags.sync") {
        auto result = classify_and_authorize_dispatch(registry, operator_caller, "asset_tags",
                                                       "sync", always_allow);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().reason == DispatchDenialReason::Forbidden);
        CHECK(result.error().securable == "Tag");
    }
}

// ═════════════════════════════════════════════════════════════════════════
// compute_dispatch_tag — the composition build_classified_command stamps.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("compute_dispatch_tag: decodes to the classification supplied, and its plan hash "
          "matches compute_plan_hash over the same inputs",
          "[server][dispatch][chokepoint]") {
    constexpr CommandCapability cap{
        .plugin = "echo",
        .action = "fleet_snapshot",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Response",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = true,
    };
    const std::map<std::string, std::string> params{{"a", "1"}, {"b", "2"}};

    auto tag = compute_dispatch_tag(cap, "echo", "fleet_snapshot", params, "ids", "exec-1");

    auto decoded = decode_dispatch_tag(tag);
    REQUIRE(decoded.has_value());
    CHECK(decoded->dispatch_class == DispatchClass::ReadOnly);
    CHECK(decoded->mutability == Mutability::None);
    CHECK(decoded->plan_hash ==
          compute_plan_hash("echo", "fleet_snapshot", params, "ids", "exec-1"));

    // Two dispatches differing ONLY in how targets were selected (target_arm)
    // mint distinct plan identities — the property build_classified_command
    // relies on `target_arm` for (spec item 1).
    auto tag_other_arm =
        compute_dispatch_tag(cap, "echo", "fleet_snapshot", params, "scope", "exec-1");
    CHECK(tag_other_arm != tag);

    // Likewise for execution_id.
    auto tag_other_exec =
        compute_dispatch_tag(cap, "echo", "fleet_snapshot", params, "ids", "exec-2");
    CHECK(tag_other_exec != tag);
}

// ═════════════════════════════════════════════════════════════════════════
// finalize_classified_command — the composition build_classified_command
// runs AFTER classify_and_authorize_dispatch succeeds: the per-action kill
// switch (M6/branch-review HIGH) and BR-009 canonical wire names (M6/MEDIUM).
// Before this extraction NEITHER was reachable from a unit test — both lived
// inline in ServerImpl::build_classified_command, a private member with no
// live-Session-free construction path — so a revert of either behaviour
// would have shipped silently. Mirrors classify_and_authorize_dispatch's own
// section above: bind the shared function every real call site funnels
// through, never a from-scratch re-implementation.
// ═════════════════════════════════════════════════════════════════════════

namespace {

constexpr CommandCapability kEchoPurgeCap{
    .plugin = "echo",
    .action = "purge_source",
    .dispatch_class = DispatchClass::Mutating,
    .mutability = Mutability::Reversible,
    .securable = "Infrastructure",
    .operation = authz::Operation::Write,
    .risk_tier = authz::RiskTier::Medium,
    .system_reserved = false,
};

} // namespace

TEST_CASE("finalize_classified_command: the per-action kill switch refuses AFTER classification, "
          "naming the classified securable — never a permissive default on a thrown switch",
          "[server][dispatch][chokepoint]") {
    yuzu::server::detail::KillSwitchFn switch_off =
        [](std::string_view, std::string_view) { return std::nullopt; };

    auto result = finalize_classified_command(kEchoPurgeCap, switch_off, "echo", "purge_source",
                                               "cmd-1", {}, {}, 0, 0, {}, {});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().reason == DispatchDenialReason::KillSwitched);
    // Names the securable classification already resolved — an incident
    // review distinguishing "kill-switched on Infrastructure:Write" from a
    // bare denial needs this, exactly as the Forbidden path does above.
    CHECK(result.error().securable == "Infrastructure");
    CHECK(result.error().operation == authz::Operation::Write);
}

TEST_CASE("finalize_classified_command: the kill switch is consulted on the CLASSIFIED plugin.action, "
          "not the caller's raw spelling",
          "[server][dispatch][chokepoint]") {
    // A callback that only recognizes the canonical spelling — if
    // finalize_classified_command consulted the caller's raw "Echo"/"PURGE_SOURCE"
    // instead of cap.plugin/cap.action, this would (wrongly) refuse.
    yuzu::server::detail::KillSwitchFn canonical_only =
        [](std::string_view plugin,
           std::string_view action) -> std::optional<std::unordered_set<std::string>> {
        if (plugin == "echo" && action == "purge_source")
            return std::unordered_set<std::string>{};
        return std::nullopt;
    };

    auto result = finalize_classified_command(kEchoPurgeCap, canonical_only, "Echo", "PURGE_SOURCE",
                                               "cmd-2", {}, {}, 0, 0, {}, {});
    REQUIRE(result.has_value());
}

TEST_CASE("finalize_classified_command: an unwired kill-switch callback is legacy-open, mirroring "
          "an absent PluginConfigStore in production — never a hard refusal",
          "[server][dispatch][chokepoint]") {
    yuzu::server::detail::KillSwitchFn unwired; // empty — no store wired

    auto result = finalize_classified_command(kEchoPurgeCap, unwired, "echo", "purge_source", "cmd-3",
                                               {}, {}, 0, 0, {}, {});
    REQUIRE(result.has_value());
    CHECK(result->kill_switched_os().empty());
}

TEST_CASE("finalize_classified_command: a per-OS switch OFF is carried on the classified command "
          "(#5294), and does not refuse the dispatch",
          "[server][dispatch][chokepoint][os_kill_switch]") {
    yuzu::server::detail::KillSwitchFn per_os =
        [](std::string_view, std::string_view) -> std::optional<std::unordered_set<std::string>> {
        return std::unordered_set<std::string>{"windows"};
    };

    auto result = finalize_classified_command(kEchoPurgeCap, per_os, "echo", "purge_source", "cmd-os",
                                               {}, {}, 0, 0, {}, {});
    REQUIRE(result.has_value());
    CHECK(result->kill_switched_os() == std::unordered_set<std::string>{"windows"});
}

TEST_CASE("finalize_classified_command: BR-009 — the wire command carries the CANONICAL "
          "plugin/action the catalogue resolved, never the caller's raw casing",
          "[server][dispatch][chokepoint]") {
    yuzu::server::detail::KillSwitchFn switch_on =
        [](std::string_view, std::string_view) {
            return std::optional<std::unordered_set<std::string>>{std::unordered_set<std::string>{}};
        };

    // Caller dispatched with a differently-cased spelling — classify() is
    // case-insensitive so this would have been authorized against kEchoPurgeCap,
    // but the agent matches the wire fields case-SENSITIVELY.
    auto result = finalize_classified_command(kEchoPurgeCap, switch_on, "Echo", "Purge_Source",
                                               "cmd-4", {}, {}, 0, 0, {}, {});
    REQUIRE(result.has_value());
    CHECK(result->wire().plugin() == "echo");
    CHECK(result->wire().action() == "purge_source");
    CHECK(result->wire().command_id() == "cmd-4");
}

TEST_CASE("finalize_classified_command: parameters, payload, stagger and delay reach the wire "
          "command verbatim, and the dispatch tag is composed over the CALLER's raw plugin/action "
          "(not the canonical spelling) — matching what compute_dispatch_tag always received",
          "[server][dispatch][chokepoint]") {
    yuzu::server::detail::KillSwitchFn switch_on =
        [](std::string_view, std::string_view) {
            return std::optional<std::unordered_set<std::string>>{std::unordered_set<std::string>{}};
        };
    const std::unordered_map<std::string, std::string> params{{"path", "/var/log"}};

    auto result =
        finalize_classified_command(kEchoPurgeCap, switch_on, "Echo", "purge_source", "cmd-5",
                                    params, "payload-bytes", 5, 10, "ids", "exec-9");
    REQUIRE(result.has_value());
    CHECK(result->wire().parameters().at("path") == "/var/log");
    CHECK(result->wire().payload() == "payload-bytes");
    CHECK(result->wire().stagger_seconds() == 5);
    CHECK(result->wire().delay_seconds() == 10);

    const std::map<std::string, std::string> ordered_params{{"path", "/var/log"}};
    auto decoded = decode_dispatch_tag(result->wire().dispatch_tag());
    REQUIRE(decoded.has_value());
    // Composed over "Echo" (the raw caller spelling this test passed), the
    // SAME asymmetry build_classified_command has always had: the wire
    // fields are canonicalized, the plan-hash inputs are not.
    CHECK(decoded->plan_hash ==
          compute_plan_hash("Echo", "purge_source", ordered_params, "ids", "exec-9"));
}

namespace {

const std::string kBindingA(64, 'a');
const std::string kBindingB(64, 'b');
const yuzu::server::detail::KillSwitchFn kSwitchOn = [](std::string_view, std::string_view) {
    return std::optional<std::unordered_set<std::string>>{std::unordered_set<std::string>{}};
};

} // namespace

TEST_CASE("finalize_classified_command: a covered row carries the server's approval binding and "
          "never a caller-typed one",
          "[server][dispatch][chokepoint][approval_binding]") {
    const auto& row = capdecls::detail::kPluginActionCatalogueFileSearch[0];
    const std::unordered_map<std::string, std::string> typed{{"root", "/data"},
                                                             {"approval_binding", "attacker"}};

    auto bound = finalize_classified_command(row, kSwitchOn, "file_search", "search", "cmd-b1",
                                             typed, {}, 0, 0, {}, {}, {}, kBindingA);
    REQUIRE(bound.has_value());
    CHECK(bound->wire().parameters().at("approval_binding") == kBindingA);
    CHECK(bound->wire().parameters().at("root") == "/data");

    // No binding from the caller derivation: the typed value is still erased, and none is set.
    auto unbound = finalize_classified_command(row, kSwitchOn, "file_search", "search", "cmd-b2",
                                               typed, {}, 0, 0, {}, {});
    REQUIRE(unbound.has_value());
    CHECK(unbound->wire().parameters().count("approval_binding") == 0);
    CHECK(unbound->wire().parameters().at("root") == "/data");
}

TEST_CASE("finalize_classified_command: an uncovered row reaches the wire byte for byte and "
          "ignores a binding",
          "[server][dispatch][chokepoint][approval_binding]") {
    const std::unordered_map<std::string, std::string> params{{"approval_binding", "typed"},
                                                              {"path", "/var/log"}};
    auto result = finalize_classified_command(kEchoPurgeCap, kSwitchOn, "echo", "purge_source",
                                              "cmd-b3", params, {}, 0, 0, {}, {}, {}, kBindingA);
    REQUIRE(result.has_value());
    CHECK(result->wire().parameters().size() == 2);
    CHECK(result->wire().parameters().at("approval_binding") == "typed");
    CHECK(result->wire().parameters().at("path") == "/var/log");
}

TEST_CASE("finalize_classified_command: the dispatch tag is computed over the bound parameters",
          "[server][dispatch][chokepoint][approval_binding]") {
    const auto& row = capdecls::detail::kPluginActionCatalogueFileSearch[0];
    const std::unordered_map<std::string, std::string> params{{"root", "/data"}};
    auto a = finalize_classified_command(row, kSwitchOn, "file_search", "search", "cmd-b4", params,
                                         {}, 0, 0, {}, {}, {}, kBindingA);
    auto b = finalize_classified_command(row, kSwitchOn, "file_search", "search", "cmd-b5", params,
                                         {}, 0, 0, {}, {}, {}, kBindingB);
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(a->wire().dispatch_tag() != b->wire().dispatch_tag());

    const std::map<std::string, std::string> ordered{{"approval_binding", kBindingA},
                                                     {"root", "/data"}};
    auto decoded = decode_dispatch_tag(a->wire().dispatch_tag());
    REQUIRE(decoded.has_value());
    CHECK(decoded->plan_hash == compute_plan_hash("file_search", "search", ordered, {}, {}));
}

// ═════════════════════════════════════════════════════════════════════════
// AgentRegistry::send_to/send_to_all — the defensive belt-and-braces tag
// check (PLAN item 3) and the gateway routed-path capability check (item 5).
// ═════════════════════════════════════════════════════════════════════════

namespace {

agent_pb::AgentInfo make_agent_info(const std::string& id) {
    agent_pb::AgentInfo info;
    info.set_agent_id(id);
    info.set_hostname("host.local");
    return info;
}

agent_pb::CommandRequest make_well_formed_cmd(const std::string& command_id) {
    agent_pb::CommandRequest cmd;
    cmd.set_command_id(command_id);
    cmd.set_plugin("echo");
    cmd.set_action("fleet_snapshot");
    cmd.set_dispatch_tag(
        encode_dispatch_tag(DispatchClass::ReadOnly, Mutability::None, std::string(32, 'a')));
    return cmd;
}

} // namespace

TEST_CASE("AgentRegistry::send_to: the defensive tag check rejects an empty/malformed "
          "dispatch_tag, counted separately from the gateway-capability denial",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-A"));

    agent_pb::CommandRequest cmd;
    cmd.set_command_id("bad-tag-cmd");
    cmd.set_plugin("echo");
    cmd.set_action("fleet_snapshot");
    // dispatch_tag left unset — decode_dispatch_tag("") fails (empty hash field).
    auto classified = ClassifiedCommandTestAccess::make(cmd);

    CHECK_FALSE(registry.send_to("dev-A", classified));
    CHECK(metrics.counter("yuzu_server_dispatch_tag_invalid_total").value() == 1);
    // NOT the gateway-capability counter — this agent isn't even gateway-routed.
    CHECK(metrics
             .counter("yuzu_server_gateway_capability_denied_total",
                      {{"capability", std::string(kGatewayWireCapabilityDispatchTagV1)}})
             .value() == 0);
}

TEST_CASE("AgentRegistry::send_to_all: the defensive tag check is evaluated once for the whole "
          "broadcast, not per recipient",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-A"));
    (void)registry.register_agent(make_agent_info("dev-B"));

    agent_pb::CommandRequest cmd;
    cmd.set_command_id("bad-tag-broadcast");
    cmd.set_plugin("echo");
    cmd.set_action("fleet_snapshot");
    auto classified = ClassifiedCommandTestAccess::make(cmd);

    CHECK(registry.send_to_all(classified) == 0);
    CHECK(metrics.counter("yuzu_server_dispatch_tag_invalid_total").value() == 1);
}

TEST_CASE("AgentRegistry::send_to: a routed envelope to a gateway session that never advertised "
          "command_dispatch_tag_v1 is denied and counted, not silently downgraded",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-gw"));
    // Node set, capabilities deliberately EMPTY — this gateway has not
    // proven it forwards dispatch_tag untouched.
    REQUIRE(registry.set_gateway_route("dev-gw", /*session_id=*/{}, "gw-node-1", {}));

    auto classified = ClassifiedCommandTestAccess::make(make_well_formed_cmd("routed-cmd"));

    CHECK_FALSE(registry.send_to("dev-gw", classified));
    CHECK(registry.drain_gateway_pending().empty());
    CHECK(metrics
             .counter("yuzu_server_gateway_capability_denied_total",
                      {{"capability", std::string(kGatewayWireCapabilityDispatchTagV1)}})
             .value() == 1);
}

TEST_CASE("AgentRegistry::send_to: a routed envelope succeeds once the gateway has advertised "
          "command_dispatch_tag_v1",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-gw"));
    REQUIRE(registry.set_gateway_route("dev-gw", /*session_id=*/{}, "gw-node-1",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)}));

    auto classified = ClassifiedCommandTestAccess::make(make_well_formed_cmd("routed-cmd-ok"));

    CHECK(registry.send_to("dev-gw", classified));
    auto pending = registry.drain_gateway_pending();
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].agent_id == "dev-gw");
    CHECK(pending[0].cmd.command_id() == "routed-cmd-ok");
}

TEST_CASE("AgentRegistry::send_to: cluster_id published via set_gateway_route is carried onto "
          "GatewayPendingCmd — HA WS-4 4.3",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-gw-cluster"));
    REQUIRE(registry.set_gateway_route("dev-gw-cluster", /*session_id=*/{}, "gw-node-1",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)},
                                       /*stream_home_id=*/{}, "cluster-a"));

    auto classified = ClassifiedCommandTestAccess::make(make_well_formed_cmd("routed-cmd-cluster"));

    CHECK(registry.send_to("dev-gw-cluster", classified));
    auto pending = registry.drain_gateway_pending();
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].agent_id == "dev-gw-cluster");
    REQUIRE(pending[0].cluster_id.has_value());
    CHECK(*pending[0].cluster_id == "cluster-a");
}

TEST_CASE("AgentRegistry::send_to: an empty cluster_id (no gateway build predating 4.1/4.3, or a "
          "direct-session path) carries nullopt, not an empty-string cluster_id",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-gw-nocluster"));
    // set_gateway_route's cluster_id parameter defaults to {} (empty) — same
    // shape every pre-4.3 call site (tests, an old gateway build) keeps.
    REQUIRE(registry.set_gateway_route("dev-gw-nocluster", /*session_id=*/{}, "gw-node-1",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)}));

    auto classified =
        ClassifiedCommandTestAccess::make(make_well_formed_cmd("routed-cmd-nocluster"));

    CHECK(registry.send_to("dev-gw-nocluster", classified));
    auto pending = registry.drain_gateway_pending();
    REQUIRE(pending.size() == 1);
    CHECK_FALSE(pending[0].cluster_id.has_value());
}

TEST_CASE("AgentRegistry::send_to_all: an individual gateway recipient missing the "
          "advertisement is excluded from the count without failing the rest of the broadcast",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-ok"));
    REQUIRE(registry.set_gateway_route("dev-ok", /*session_id=*/{}, "gw-node-1",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)}));
    (void)registry.register_agent(make_agent_info("dev-missing"));
    // dev-missing's gateway never advertised the capability.
    REQUIRE(registry.set_gateway_route("dev-missing", /*session_id=*/{}, "gw-node-2", {}));

    auto classified = ClassifiedCommandTestAccess::make(make_well_formed_cmd("broadcast-cmd"));

    CHECK(registry.send_to_all(classified) == 1);
    auto pending = registry.drain_gateway_pending();
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].agent_id == "dev-ok");
}

TEST_CASE("AgentRegistry::send_to_all: each recipient's own cluster_id is carried onto its "
          "GatewayPendingCmd — HA WS-4 4.3",
          "[server][dispatch][chokepoint]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-cluster-a"));
    REQUIRE(registry.set_gateway_route("dev-cluster-a", /*session_id=*/{}, "gw-node-1",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)},
                                       /*stream_home_id=*/{}, "cluster-a"));
    (void)registry.register_agent(make_agent_info("dev-cluster-b"));
    REQUIRE(registry.set_gateway_route("dev-cluster-b", /*session_id=*/{}, "gw-node-2",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)},
                                       /*stream_home_id=*/{}, "cluster-b"));

    auto classified = ClassifiedCommandTestAccess::make(make_well_formed_cmd("broadcast-cluster"));

    CHECK(registry.send_to_all(classified) == 2);
    auto pending = registry.drain_gateway_pending();
    REQUIRE(pending.size() == 2);
    std::unordered_map<std::string, std::optional<std::string>> by_agent;
    for (auto& gp : pending)
        by_agent[gp.agent_id] = gp.cluster_id;
    REQUIRE(by_agent["dev-cluster-a"].has_value());
    CHECK(*by_agent["dev-cluster-a"] == "cluster-a");
    REQUIRE(by_agent["dev-cluster-b"].has_value());
    CHECK(*by_agent["dev-cluster-b"] == "cluster-b");
}

// ═════════════════════════════════════════════════════════════════════════
// PLAN item 5 (CC-03) — AgentRegistry's gateway wire-capability accessors.
// NotifyStreamStatus (gateway_service_impl.cpp) is a thin delegation to
// these — set_gateway_route on CONNECTED (M1 review fix: node + capabilities
// publish together, not two separate calls), clear_stream_if_session
// (extended, agent_registry.cpp) covers DISCONNECTED. Bound directly here
// rather than via a live GatewayUpstreamServiceImpl, which needs a real
// auth::AuthManager/AutoApproveEngine this package does not own and no
// existing test constructs.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("AgentRegistry: gateway wire capabilities are recorded and queryable",
          "[server][dispatch][chokepoint][gateway]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-A"));

    // Node value is irrelevant here — gateway_has_wire_capability never
    // reads it — so a fixed placeholder is used throughout this test.
    REQUIRE(registry.set_gateway_route("dev-A", /*session_id=*/{}, "irrelevant-node",
                                       {"command_dispatch_tag_v1", "other_cap"}));

    CHECK(registry.gateway_has_wire_capability("dev-A", "command_dispatch_tag_v1"));
    CHECK(registry.gateway_has_wire_capability("dev-A", "other_cap"));
    CHECK_FALSE(registry.gateway_has_wire_capability("dev-A", "unadvertised_cap"));
    // Unknown agent: fail closed.
    CHECK_FALSE(registry.gateway_has_wire_capability("dev-nonexistent", "command_dispatch_tag_v1"));
}

TEST_CASE("AgentRegistry: a reconnect REPLACES advertised wire capabilities, never merges",
          "[server][dispatch][chokepoint][gateway]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-A"));

    REQUIRE(registry.set_gateway_route("dev-A", /*session_id=*/{}, "irrelevant-node",
                                       {"cap_a", "cap_b"}));
    REQUIRE(registry.gateway_has_wire_capability("dev-A", "cap_a"));
    REQUIRE(registry.gateway_has_wire_capability("dev-A", "cap_b"));

    // A reconnect behind a DIFFERENT gateway build advertises a narrower set.
    REQUIRE(registry.set_gateway_route("dev-A", /*session_id=*/{}, "irrelevant-node", {"cap_c"}));

    CHECK_FALSE(registry.gateway_has_wire_capability("dev-A", "cap_a"));
    CHECK_FALSE(registry.gateway_has_wire_capability("dev-A", "cap_b"));
    CHECK(registry.gateway_has_wire_capability("dev-A", "cap_c"));
}

TEST_CASE("AgentRegistry: clear_stream_if_session clears advertised wire capabilities — the "
          "DISCONNECTED path",
          "[server][dispatch][chokepoint][gateway]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-A"));
    registry.map_session("sess-1", "dev-A");
    REQUIRE(registry.set_gateway_route("dev-A", "sess-1", "irrelevant-node",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)}));
    REQUIRE(registry.gateway_has_wire_capability(
        "dev-A", kGatewayWireCapabilityDispatchTagV1));

    // Mirrors GatewayUpstreamServiceImpl::NotifyStreamStatus's DISCONNECTED
    // branch exactly: clear_stream_if_session(agent_id, session_id).
    registry.clear_stream_if_session("dev-A", "sess-1");

    CHECK_FALSE(
        registry.gateway_has_wire_capability("dev-A", kGatewayWireCapabilityDispatchTagV1));
}

TEST_CASE("AgentRegistry: clear_gateway_wire_capabilities drops the advertised set directly",
          "[server][dispatch][chokepoint][gateway]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-A"));
    REQUIRE(registry.set_gateway_route("dev-A", /*session_id=*/{}, "irrelevant-node", {"cap_a"}));
    REQUIRE(registry.gateway_has_wire_capability("dev-A", "cap_a"));

    registry.clear_gateway_wire_capabilities("dev-A");

    CHECK_FALSE(registry.gateway_has_wire_capability("dev-A", "cap_a"));
}

// ═════════════════════════════════════════════════════════════════════════
// ADR-3011 — a secret-bearing command is sent ONLY to a direct stream that proved the agent.
// Gateway-routed targets, the directory route and an unbound direct stream are refused, counted
// and never written; a command with no secrets is unchanged on every path.
// ═════════════════════════════════════════════════════════════════════════

namespace {

/// A direct stream that records what is written to it.
class RecordingStream final : public AgentCommandStream {
public:
    void SendInitialMetadata() override {}
    bool NextMessageSize(std::uint32_t*) override { return false; }
    bool Read(agent_pb::CommandResponse*) override { return false; }
    bool Write(const agent_pb::CommandRequest& msg, grpc::WriteOptions) override {
        ++writes;
        last = msg;
        return true;
    }
    int writes = 0;
    agent_pb::CommandRequest last;
};

agent_pb::CommandRequest make_secret_cmd(const std::string& command_id) {
    auto cmd = make_well_formed_cmd(command_id);
    auto* s = cmd.add_secrets();
    s->set_key("it_a");
    s->set_value("the-secret-value");
    return cmd;
}

double refused(yuzu::MetricsRegistry& m, const char* reason) {
    return m.counter("yuzu_server_secret_delivery_refused_total", {{"reason", reason}}).value();
}

} // namespace

TEST_CASE("secret delivery: a gateway-routed session is refused, counted gateway_route, and nothing "
          "is queued, even when the gateway advertised the tag capability",
          "[server][dispatch][chokepoint][dispatch_secrets]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(make_agent_info("dev-gw"));
    REQUIRE(registry.set_gateway_route("dev-gw", /*session_id=*/{}, "gw-node-1",
                                       {std::string(kGatewayWireCapabilityDispatchTagV1)}));

    auto classified = ClassifiedCommandTestAccess::make(make_secret_cmd("secret-gw"));
    CHECK_FALSE(registry.send_to("dev-gw", classified));
    CHECK(registry.drain_gateway_pending().empty());
    CHECK(refused(metrics, "gateway_route") == 1);
    CHECK(refused(metrics, "unbound_stream") == 0);
    // GOV-B4: the refusal is tallied on the command, for the dispatch site's ONE audit row.
    CHECK(classified.secret_refusals() == 1);

    // A command without secrets still goes through the same session.
    auto plain = ClassifiedCommandTestAccess::make(make_well_formed_cmd("plain-gw"));
    CHECK(registry.send_to("dev-gw", plain));
    CHECK(registry.drain_gateway_pending().size() == 1);
    CHECK(refused(metrics, "gateway_route") == 1);
    CHECK(plain.secret_refusals() == 0);
    // A copy shares the tally (the sinks copy the command): the refusal counted through it shows.
    const auto copy = classified;
    CHECK_FALSE(registry.send_to("dev-gw", copy));
    CHECK(classified.secret_refusals() == 2);
    CHECK(copy.secret_refusals() == 2);
}

TEST_CASE("secret delivery: send_via_directory refuses with no local session and with a session that "
          "has no stream and no gateway, queueing nothing (class 17)",
          "[server][dispatch][chokepoint][dispatch_secrets]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);

    auto classified = ClassifiedCommandTestAccess::make(make_secret_cmd("secret-dir"));
    // No local session: the directory route to another replica.
    CHECK_FALSE(registry.send_via_directory("nobody", classified, "cluster-a"));
    CHECK(registry.drain_gateway_pending().empty());
    CHECK(refused(metrics, "gateway_route") == 1);
    CHECK(classified.secret_refusals() == 1);

    // A local session with no stream and no gateway: the fall-through queue.
    (void)registry.register_agent(make_agent_info("dev-local"));
    CHECK_FALSE(registry.send_via_directory("dev-local", classified, "cluster-a"));
    CHECK(registry.drain_gateway_pending().empty());
    CHECK(refused(metrics, "gateway_route") == 2);
    CHECK(classified.secret_refusals() == 2); // both directory-route queue sites tally

    // Unchanged for a command with no secrets: both still queue.
    auto plain = ClassifiedCommandTestAccess::make(make_well_formed_cmd("plain-dir"));
    CHECK(registry.send_via_directory("nobody", plain, "cluster-a"));
    CHECK(registry.send_via_directory("dev-local", plain, "cluster-a"));
    CHECK(registry.drain_gateway_pending().size() == 2);
    CHECK(refused(metrics, "gateway_route") == 2);
}

TEST_CASE("secret delivery: a direct stream attached without the identity flag is refused before any "
          "Write, and a plain command still reaches it (R1)",
          "[server][dispatch][chokepoint][dispatch_secrets]") {
    using namespace std::chrono_literals;
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics, 0ms);
    (void)registry.register_agent(make_agent_info("dev-direct"));
    RecordingStream stream;
    // set_stream's default is unbound: every existing caller stays fail-closed.
    auto session = registry.set_stream("dev-direct", &stream);
    REQUIRE(session);

    auto secret = ClassifiedCommandTestAccess::make(make_secret_cmd("secret-unbound"));
    CHECK_FALSE(registry.send_to("dev-direct", secret));
    CHECK(stream.writes == 0);
    CHECK(refused(metrics, "unbound_stream") == 1);
    CHECK(refused(metrics, "gateway_route") == 0);
    CHECK(secret.secret_refusals() == 1);

    // The broadcast path judges each recipient the same way.
    CHECK(registry.send_to_all(secret) == 0);
    CHECK(stream.writes == 0);
    CHECK(refused(metrics, "unbound_stream") == 2);
    CHECK(secret.secret_refusals() == 2);

    auto plain = ClassifiedCommandTestAccess::make(make_well_formed_cmd("plain-unbound"));
    CHECK(registry.send_to("dev-direct", plain));
    CHECK(stream.writes == 1);
    CHECK(stream.last.secrets_size() == 0);
    CHECK(refused(metrics, "unbound_stream") == 2);
    CHECK(plain.secret_refusals() == 0); // a command with no secret never tallies
    registry.detach_stream(session, &stream);
}

TEST_CASE("secret delivery: an identity-bound direct stream receives the command with its secrets",
          "[server][dispatch][chokepoint][dispatch_secrets]") {
    using namespace std::chrono_literals;
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics, 0ms);
    (void)registry.register_agent(make_agent_info("dev-direct"));
    RecordingStream stream;
    auto session = registry.set_stream("dev-direct", &stream, nullptr, {}, {}, /*identity_bound=*/true);
    REQUIRE(session);

    auto secret = ClassifiedCommandTestAccess::make(make_secret_cmd("secret-bound"));
    CHECK(registry.send_to("dev-direct", secret));
    REQUIRE(stream.writes == 1);
    REQUIRE(stream.last.secrets_size() == 1);
    CHECK(stream.last.secrets(0).key() == "it_a");
    CHECK(stream.last.secrets(0).value() == "the-secret-value");
    CHECK(refused(metrics, "unbound_stream") == 0);
    registry.detach_stream(session, &stream);
}

TEST_CASE("secret delivery: the flag follows the current stream, and a gone stream leaves it false",
          "[server][dispatch][chokepoint][dispatch_secrets]") {
    using namespace std::chrono_literals;
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics, 0ms);
    (void)registry.register_agent(make_agent_info("dev-direct"));
    auto secret = ClassifiedCommandTestAccess::make(make_secret_cmd("secret-follow"));
    const auto flag = [](const std::shared_ptr<AgentSession>& s) {
        std::lock_guard lk(s->stream_mu);
        return s->stream_identity_bound;
    };

    RecordingStream first;
    auto session = registry.set_stream("dev-direct", &first, nullptr, {}, {}, true);
    REQUIRE(session);
    CHECK(flag(session));
    CHECK(registry.send_to("dev-direct", secret));
    CHECK(first.writes == 1);

    // Detached: the flag goes with the stream.
    registry.detach_stream(session, &first);
    CHECK_FALSE(flag(session));
    CHECK_FALSE(registry.send_to("dev-direct", secret));

    // Re-attached UNBOUND (a certificate-less reconnect): refused, though the last stream was bound.
    RecordingStream second;
    REQUIRE(registry.set_stream("dev-direct", &second));
    CHECK_FALSE(flag(session));
    CHECK_FALSE(registry.send_to("dev-direct", secret));
    CHECK(second.writes == 0);

    // clear_stream leaves it false, even after a bound attach.
    REQUIRE(registry.set_stream("dev-direct", &second, nullptr, {}, {}, true));
    CHECK(flag(session));
    registry.clear_stream("dev-direct");
    CHECK_FALSE(flag(session));

    // clear_stream_if_session runs clear_connection_fields, the plan's third clearing path: a
    // bound attach, then the session-keyed clear, leaves the flag false and a secret refused.
    RecordingStream third;
    REQUIRE(registry.set_stream("dev-direct", &third, nullptr, {}, {}, true));
    CHECK(flag(session));
    registry.clear_stream_if_session("dev-direct", "not-this-session"); // a stale id changes nothing
    CHECK(flag(session));
    registry.clear_stream_if_session("dev-direct", session->session_id);
    CHECK_FALSE(flag(session));
    CHECK_FALSE(registry.send_to("dev-direct", secret));
    CHECK(third.writes == 0);
    registry.detach_stream(session, &second);
}
