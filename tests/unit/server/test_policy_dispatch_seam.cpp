/**
 * test_policy_dispatch_seam.cpp: the refusal seam policy evaluation applies before it
 * dispatches a pair (policy_dispatch.hpp).
 *
 * No store and no Postgres: the seam is pure. Two registries are used:
 *   - the FULL production registry (`YUZU_ALL_CAPABILITY_FRAGMENTS`) for the real pairs and
 *     the sweep, so a row added by another change is covered without editing this file;
 *   - the fixture registry (test_policy_capability_fixture.hpp) for the behaviours no
 *     production row has (reserved and gated, an unspecified gate, ambiguity).
 */

#include "agent_registry.hpp"
#include "capability_fragments.hpp"
#include "command_capability.hpp"
#include "dispatch_caller.hpp"
#include "forensics_plugin_set.hpp"
#include "instruction_definition_model.hpp"
#include "policy_dispatch.hpp"
#include "test_policy_capability_fixture.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <initializer_list>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

using namespace yuzu::server;
using yuzu::server::test::policy_fixture_registry;
using Reason = PolicyDispatchDenialReason;

namespace {

const CommandCapabilityRegistry& full_registry() {
    static const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    return registry;
}

// The reason the seam gave, or nullopt when it allowed the pair.
std::optional<Reason> refusal(const CommandCapabilityRegistry& reg, std::string_view plugin,
                              std::string_view action, std::string_view approval_mode = "auto") {
    auto r = authorize_policy_dispatch(reg, plugin, action, approval_mode);
    if (r)
        return std::nullopt;
    return r.error().reason;
}

} // namespace

static_assert(noexcept(authorize_policy_dispatch(std::declval<const CommandCapabilityRegistry&>(),
                                                 std::string_view{}, std::string_view{},
                                                 std::string_view{})),
              "the seam is noexcept: it runs on the dispatch path and allocates nothing");

TEST_CASE("policy dispatch seam: each denial reason has its own lowercase token",
          "[policy][dispatch_seam]") {
    CHECK(to_string(Reason::Unclassified) == "unclassified");
    CHECK(to_string(Reason::Ambiguous) == "ambiguous");
    CHECK(to_string(Reason::Gated) == "gated");
    CHECK(to_string(Reason::Destructive) == "destructive");
    CHECK(to_string(Reason::Reserved) == "reserved");
    CHECK(to_string(Reason::Unwired) == "unwired");
    CHECK(to_string(Reason::DispatchIdentifierInvalid) == "dispatch_identifier_invalid");
    CHECK(to_string(Reason::ApprovalRequired) == "approval_required");
}

TEST_CASE("policy dispatch seam: a definition whose approval_mode is not auto is refused",
          "[policy][dispatch_seam][approval_mode]") {
    const auto& reg = full_registry();
    // A read-only pair with no gate and a Mutating pair with no gate: allowed under auto.
    for (const auto& pair : {std::pair<std::string_view, std::string_view>{"echo", "status"},
                             std::pair<std::string_view, std::string_view>{"tags", "set"}}) {
        INFO("pair " << pair.first << "." << pair.second);
        CHECK_FALSE(refusal(reg, pair.first, pair.second, "auto").has_value());
        // The two modes the authoring vocabulary has, refused.
        CHECK(refusal(reg, pair.first, pair.second, "role-gated") == Reason::ApprovalRequired);
        CHECK(refusal(reg, pair.first, pair.second, "always") == Reason::ApprovalRequired);
        // Anything else fails closed, as the interactive path does: an empty value, a value
        // outside the vocabulary and a different case are each refused, never read as auto.
        CHECK(refusal(reg, pair.first, pair.second, "") == Reason::ApprovalRequired);
        CHECK(refusal(reg, pair.first, pair.second, "manual") == Reason::ApprovalRequired);
        CHECK(refusal(reg, pair.first, pair.second, "Auto") == Reason::ApprovalRequired);
        CHECK(refusal(reg, pair.first, pair.second, "auto ") == Reason::ApprovalRequired);
    }
}

TEST_CASE("policy dispatch seam: approval_mode is decided last, so each pair reason keeps its "
          "precedence", "[policy][dispatch_seam][approval_mode]") {
    const auto& reg = full_registry();
    // Whatever the mode, a pair the catalogue refuses keeps its own reason.
    for (const char* mode : {"auto", "role-gated", "always", ""}) {
        INFO("mode '" << mode << "'");
        CHECK(refusal(reg, "content_dist", "execute_staged", mode) == Reason::Gated);
        CHECK(refusal(reg, "echo", "purge_source", mode) == Reason::Destructive);
        CHECK(refusal(reg, "__guard__", "push_rules", mode) == Reason::Reserved);
        CHECK(refusal(reg, "no_such_plugin", "run", mode) == Reason::Unclassified);
    }
}

TEST_CASE("policy dispatch seam: the identifier rule is the one instruction authoring applies",
          "[policy][dispatch_seam]") {
    CHECK(kMaxPolicyDispatchIdentifierLen == kMaxDefinitionDispatchIdentifierLen);

    // Every single byte value, as a one-character identifier.
    for (int b = 0; b < 256; ++b) {
        const std::string one(1, static_cast<char>(b));
        INFO("byte " << b);
        CHECK(dispatch_identifier_part_ok(one) == !check_dispatch_identifier("plugin", one));
    }
    // Length limits and a few mixed strings.
    for (const std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{127}, std::size_t{128},
                                std::size_t{129}, std::size_t{4096}}) {
        const std::string s(n, 'a');
        INFO("length " << n);
        CHECK(dispatch_identifier_part_ok(s) == !check_dispatch_identifier("plugin", s));
    }
    for (const std::string_view s : {"a.b-c_D9", "a b", "a/b", "a:b", "ab\n", "caf\xC3\xA9", "-", ".", "_",
                                     "0"}) {
        INFO("value " << s);
        CHECK(dispatch_identifier_part_ok(s) == !check_dispatch_identifier("action", s));
    }
}

TEST_CASE("policy dispatch seam: an empty part is not an identifier failure",
          "[policy][dispatch_seam]") {
    CHECK(dispatch_pair_well_formed("", ""));
    CHECK(dispatch_pair_well_formed("echo", ""));
    CHECK(dispatch_pair_well_formed("", "status"));
    CHECK(dispatch_pair_well_formed("echo", "status"));
    CHECK_FALSE(dispatch_pair_well_formed("ec ho", "status"));
    CHECK_FALSE(dispatch_pair_well_formed("echo", "sta/tus"));
    CHECK_FALSE(dispatch_pair_well_formed(std::string(129, 'a'), "run"));
    CHECK_FALSE(dispatch_pair_well_formed("echo", std::string(129, 'a')));
    CHECK(dispatch_pair_well_formed(std::string(128, 'a'), std::string(128, 'b')));
}

TEST_CASE("policy dispatch seam: real pairs are refused for the right reason",
          "[policy][dispatch_seam]") {
    const auto& reg = full_registry();

    // Gated, and also Destructive: the gate is reported first.
    const auto row = reg.classify("content_dist", "execute_staged");
    REQUIRE(row.has_value());
    REQUIRE(row->execute_gate != ExecuteGate::None);
    REQUIRE(row->dispatch_class == DispatchClass::Destructive);
    CHECK(refusal(reg, "content_dist", "execute_staged") == Reason::Gated);

    // Destructive with no gate.
    const auto purge = reg.classify("echo", "purge_source");
    REQUIRE(purge.has_value());
    REQUIRE(purge->execute_gate == ExecuteGate::None);
    CHECK(refusal(reg, "echo", "purge_source") == Reason::Destructive);

    // Reserved rows are refused although none has a gate (ruling A), Mutating ones included.
    CHECK(refusal(reg, "__guard__", "push_rules") == Reason::Reserved);
    CHECK(refusal(reg, "asset_tags", "sync") == Reason::Reserved);
    CHECK(refusal(reg, "echo", "fleet_snapshot") == Reason::Reserved);

    // The certificates actions (ADR-3010 D2): scan and walk open files nobody named and carry an execute gate, so a policy
    // never dispatches them; discover reads the OS stores, has no gate and is the control.
    for (const char* gated : {"scan", "walk"}) {
        INFO("certificates." << gated);
        const auto files = reg.classify("certificates", gated);
        REQUIRE(files.has_value());
        REQUIRE(files->execute_gate != ExecuteGate::None);
        REQUIRE(files->dispatch_class != DispatchClass::Destructive); // the gate is the only reason it is refused
        CHECK(refusal(reg, "certificates", gated) == Reason::Gated);
    }
    const auto discover = reg.classify("certificates", "discover");
    REQUIRE(discover.has_value());
    REQUIRE(discover->execute_gate == ExecuteGate::None);
    CHECK_FALSE(refusal(reg, "certificates", "discover").has_value());

    // An irreversible mutation with no gate (the interaction plugin's survey_cancel) is refused as
    // Destructive, ahead of the approval requirement; the read of the same survey is allowed.
    const auto cancel = reg.classify("interaction", "survey_cancel");
    REQUIRE(cancel.has_value());
    REQUIRE(cancel->execute_gate == ExecuteGate::None);
    REQUIRE(cancel->dispatch_class == DispatchClass::Mutating);
    REQUIRE(cancel->mutability == Mutability::Irreversible);
    CHECK(refusal(reg, "interaction", "survey_cancel") == Reason::Destructive);
    CHECK(refusal(reg, "interaction", "survey_cancel", "always") == Reason::Destructive);
    CHECK_FALSE(refusal(reg, "interaction", "survey_result").has_value());

    // A read-only pair with no gate is allowed.
    CHECK_FALSE(refusal(reg, "echo", "status").has_value());
    // Mutating with no gate and not reserved is allowed (the design's D1b).
    CHECK_FALSE(refusal(reg, "tags", "set").has_value());

    // Case-insensitive on both halves, as `classify` is.
    CHECK(refusal(reg, "CONTENT_DIST", "Execute_Staged") == Reason::Gated);
    CHECK_FALSE(refusal(reg, "Echo", "STATUS").has_value());

    // Not a row at all.
    CHECK(refusal(reg, "no_such_plugin", "run") == Reason::Unclassified);
    CHECK(refusal(reg, "echo", "no_such_action") == Reason::Unclassified);
}

TEST_CASE("policy dispatch seam: precedence between reasons", "[policy][dispatch_seam]") {
    const auto& reg = policy_fixture_registry();

    CHECK(refusal(reg, "gatedp", "run") == Reason::Gated);
    CHECK(refusal(reg, "destrp", "run") == Reason::Destructive);
    CHECK(refusal(reg, "resvp", "run") == Reason::Reserved);
    // Reserved and gated: reserved first.
    CHECK(refusal(reg, "resgatedp", "run") == Reason::Reserved);
    // An unspecified gate is a classification failure, as at the interactive chokepoint.
    CHECK(refusal(reg, "unspecp", "run") == Reason::Unclassified);
    // Two rows for one pair.
    CHECK(refusal(reg, "dupp", "run") == Reason::Ambiguous);

    // The five rows the evaluator tests use.
    for (const std::string_view plugin :
         {std::string_view{"checkp"}, std::string_view{"verifyp"}, std::string_view{"checkp2"},
          std::string_view{"fixp"}, yuzu::server::test::kFixtureForensicsPlugin}) {
        INFO("fixture plugin " << plugin);
        CHECK_FALSE(refusal(reg, plugin, "run").has_value());
    }
}

TEST_CASE("policy dispatch seam: an identifier that is over-length or off the authoring charset "
          "is refused before classification",
          "[policy][dispatch_seam]") {
    const auto& reg = full_registry();

    CHECK(refusal(reg, std::string(129, 'a'), "run") == Reason::DispatchIdentifierInvalid);
    CHECK(refusal(reg, "echo", std::string(129, 'a')) == Reason::DispatchIdentifierInvalid);
    // 128 bytes is within the limit: it is well formed, then simply not a row.
    CHECK(refusal(reg, std::string(128, 'a'), "run") == Reason::Unclassified);
    CHECK(refusal(reg, "echo", std::string(128, 'a')) == Reason::Unclassified);

    // Off the charset, whatever the length.
    CHECK(refusal(reg, "bad plugin", "status") == Reason::DispatchIdentifierInvalid);
    CHECK(refusal(reg, "echo", "sta/tus") == Reason::DispatchIdentifierInvalid);
    CHECK(refusal(reg, "content_dist", std::string("execute_staged\n")) ==
          Reason::DispatchIdentifierInvalid);
    CHECK(refusal(reg, "content_dist", std::string("execute_staged\0", 15)) ==
          Reason::DispatchIdentifierInvalid);
    CHECK(refusal(reg, "caf\xC3\xA9", "status") == Reason::DispatchIdentifierInvalid);

    // The identifier check comes before classification: an invalid part never reports
    // gated or unclassified.
    CHECK(refusal(reg, "content_dist ", "execute_staged") == Reason::DispatchIdentifierInvalid);

    // An empty part is not an identifier failure: it falls to classification.
    CHECK(refusal(reg, "echo", "") == Reason::Unclassified);
    CHECK(refusal(reg, "", "status") == Reason::Unclassified);
    CHECK(refusal(reg, "", "") == Reason::Unclassified);
}

TEST_CASE("policy dispatch seam: a registry with no sources classifies nothing",
          "[policy][dispatch_seam]") {
    const CommandCapabilityRegistry empty(std::initializer_list<std::span<const CommandCapability>>{});
    CHECK(refusal(empty, "echo", "status") == Reason::Unclassified);
}

TEST_CASE("policy dispatch seam: sweep over every production capability row",
          "[policy][dispatch_seam][sweep]") {
    // A property, never a count: for every row the seam refuses exactly when the execute
    // gate is not None, or the class is Destructive, or the row is a mutation that cannot be
    // undone, or the row is reserved; it allows every other row. A row another change adds is
    // covered without editing this test.
    const auto& reg = full_registry();
    std::size_t rows = 0;
    std::size_t refused = 0;
    std::size_t allowed = 0;
    std::set<std::string> ambiguous_pairs;

    reg.for_each_row([&](const CommandCapability& cap) {
        ++rows;
        INFO("row " << cap.plugin << "." << cap.action);

        // Every production row is a well-formed identifier, so none can be refused as
        // dispatch_identifier_invalid.
        CHECK(dispatch_pair_well_formed(cap.plugin, cap.action));

        const bool should_refuse = cap.execute_gate != ExecuteGate::None ||
                                   cap.dispatch_class == DispatchClass::Destructive ||
                                   (cap.dispatch_class != DispatchClass::ReadOnly &&
                                    cap.mutability == Mutability::Irreversible) ||
                                   cap.system_reserved;
        const auto result = authorize_policy_dispatch(reg, cap.plugin, cap.action, "auto");

        // A row the seam allows under `auto` is refused, as approval_required, under every
        // other mode; a row it refuses keeps its own reason.
        {
            const auto always = authorize_policy_dispatch(reg, cap.plugin, cap.action, "always");
            REQUIRE_FALSE(always.has_value());
            if (result)
                CHECK(always.error().reason == Reason::ApprovalRequired);
            else
                CHECK(always.error().reason == result.error().reason);
        }

        if (!result && result.error().reason == Reason::Ambiguous) {
            // The same pair declared twice: refused, and `classify` agrees it is ambiguous.
            ambiguous_pairs.insert(std::string(cap.plugin) + "." + std::string(cap.action));
            CHECK(reg.classify(cap.plugin, cap.action).error() == ClassificationError::Ambiguous);
            ++refused;
            return;
        }

        if (should_refuse) {
            CHECK_FALSE(result.has_value());
            ++refused;
        } else {
            CHECK(result.has_value());
            if (result) {
                CHECK(result->plugin == cap.plugin);
                CHECK(result->action == cap.action);
            }
            ++allowed;
        }
    });

    CHECK(rows > 0);
    CHECK(refused > 0);
    CHECK(allowed > 0);
    CHECK(rows == refused + allowed);
}

TEST_CASE("policy dispatch seam: the interactive chokepoint's refusals are a subset of the seam's",
          "[policy][dispatch_seam][sweep]") {
    // The seam is the only approval check on the evaluator's surface (it dispatches as the
    // system caller, which the interactive chokepoint admits before any gate). So for EVERY
    // production row, whatever `classify_and_authorize_dispatch` refuses an operator who holds
    // every permission, has no admin standing and no approval provenance, the seam refuses
    // too; and the only rows the seam refuses beyond that are Destructive rows and irreversible
    // mutations with no gate, which the interactive path leaves to the targeting rule and the
    // sender's own grant. A row or a DispatchClass value
    // added later is covered without editing this test.
    const auto& reg = full_registry();
    const auto allow_all = [](std::string_view, std::string_view, authz::Operation) { return true; };

    DispatchCaller operator_caller;
    operator_caller.principal = "alice";
    operator_caller.principal_role = "operator";
    operator_caller.principal_is_admin = false;
    DispatchCaller system_caller;
    system_caller.system = true;

    std::size_t rows = 0;
    std::size_t seam_only = 0;
    reg.for_each_row([&](const CommandCapability& cap) {
        ++rows;
        INFO("row " << cap.plugin << "." << cap.action);
        const bool seam_allows =
            authorize_policy_dispatch(reg, cap.plugin, cap.action, "auto").has_value();
        const bool operator_allowed =
            detail::classify_and_authorize_dispatch(reg, operator_caller, cap.plugin, cap.action, allow_all)
                .has_value();
        const bool system_allowed =
            detail::classify_and_authorize_dispatch(reg, system_caller, cap.plugin, cap.action, allow_all)
                .has_value();

        // Never looser than the interactive path.
        if (seam_allows)
            CHECK(operator_allowed);
        // The system caller is admitted whenever the row is classifiable: nothing but the seam
        // stands between the evaluator and a gated or reserved pair.
        if (cap.execute_gate != ExecuteGate::Unspecified)
            CHECK((system_allowed || !reg.classify(cap.plugin, cap.action).has_value()));
        // Stricter only for an ungated Destructive row or irreversible mutation.
        if (operator_allowed && !seam_allows) {
            ++seam_only;
            CHECK((cap.dispatch_class == DispatchClass::Destructive ||
                   cap.mutability == Mutability::Irreversible));
            CHECK(cap.execute_gate == ExecuteGate::None);
            CHECK_FALSE(cap.system_reserved);
        }
    });
    CHECK(rows > 0);
    CHECK(seam_only > 0);
}

TEST_CASE("policy dispatch seam: a DispatchClass value no branch names is refused",
          "[policy][dispatch_seam]") {
    // A future enumerator added without a decision here must not be admitted by default.
    static constexpr std::array<CommandCapability, 1> kRows{{CommandCapability{
        .plugin = "futurep",
        .action = "run",
        .dispatch_class = static_cast<DispatchClass>(99),
        .mutability = Mutability::None,
        .securable = "Infrastructure",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    }}};
    const CommandCapabilityRegistry reg{std::span<const CommandCapability>(kRows)};
    CHECK(refusal(reg, "futurep", "run") == Reason::Unclassified);
}

// #9402: a policy check on an ungated Forensics-tier action is scored for its verdict
// (policy_restricted_verdict.hpp), so the set of such pairs is a reviewed list. A new ungated
// Forensics-tier row is a new verdict path: it joins this list on purpose, or it carries a gate.
// `imprint.status` is listed on purpose: it reads the plugin's own store in place, starts no walk and
// carries no gate, as `certificates.discover` does (`certificates.login_keychain` reads one user's own keychain in
// that user's session, with no gate); `imprint.find` and `imprint.configure` are
// AdminOrApproval and refuse as Gated.
TEST_CASE("policy dispatch seam: the Forensics-tier pairs a policy may dispatch are exactly the reviewed list",
          "[policy][dispatch_seam]") {
    const auto& reg = full_registry();
    const auto set = derive_forensics_plugin_set(reg);
    REQUIRE(set.has_value());

    std::set<std::pair<std::string, std::string>> allowed;
    reg.for_each_row([&](const CommandCapability& cap) {
        if (!set->contains(cap.plugin))
            return;
        if (authorize_policy_dispatch(reg, cap.plugin, cap.action, "auto"))
            allowed.emplace(std::string(cap.plugin), std::string(cap.action));
    });
    const std::set<std::pair<std::string, std::string>> reviewed{
        {"certificates", "discover"}, {"certificates", "login_keychain"}, {"certificates", "protocols"},
        {"imprint", "status"}, {"interaction", "survey_result"}};
    CHECK(allowed == reviewed);
}

TEST_CASE("policy dispatch seam: scan, walk and delete are gated, survey_cancel is refused as destructive, "
          "and every row on the Forensics securable is gated",
          "[policy][dispatch_seam]") {
    const auto& reg = full_registry();
    CHECK(refusal(reg, "certificates", "scan") == Reason::Gated);
    CHECK(refusal(reg, "certificates", "walk") == Reason::Gated);
    CHECK(refusal(reg, "certificates", "delete") == Reason::Gated);
    CHECK(refusal(reg, "interaction", "survey_cancel") == Reason::Destructive);

    std::size_t forensics_rows = 0;
    reg.for_each_row([&](const CommandCapability& cap) {
        if (cap.securable != kForensicsSecurable)
            return;
        ++forensics_rows;
        INFO(cap.plugin << "." << cap.action);
        CHECK(refusal(reg, cap.plugin, cap.action) == Reason::Gated);
    });
    CHECK(forensics_rows > 0);
}
