/**
 * test_dispatch_secrets.cpp -- ADR-3011: the server seam of per-command secret delivery.
 *
 * Binds `attach_dispatch_secrets` (dispatch_secrets.hpp) through the SAME composition production
 * runs, `classify_and_authorize_dispatch` then `finalize_classified_command` (agent_registry.hpp),
 * with an injected opener and permission callback. Pure: no store, no process, no network.
 */

#include "agent_registry.hpp"
#include "dispatch_caller.hpp"
#include "dispatch_denial_text.hpp"
#include "dispatch_secrets.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "agent.pb.h"

using namespace yuzu::server;
using namespace yuzu::server::detail;

namespace {

constexpr CommandCapability kSecretRow{
    .plugin = "example",
    .action = "secret_check",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Inventory",
    .operation = authz::Operation::Read,
    .risk_tier = authz::RiskTier::Medium,
    .system_reserved = false,
    .execute_gate = ExecuteGate::AdminOrApproval,
    .param_escalation_key = "secret_ref",
    .param_escalation_securable = "PluginSecret",
    .secret_param = "secret_ref",
};
// A row that names a secret parameter but is not gated: malformed.
constexpr CommandCapability kUngatedRow{
    .plugin = "example",
    .action = "secret_check",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Inventory",
    .operation = authz::Operation::Read,
    .risk_tier = authz::RiskTier::Medium,
    .system_reserved = false,
    .execute_gate = ExecuteGate::None,
    .param_escalation_key = "secret_ref",
    .param_escalation_securable = "PluginSecret",
    .secret_param = "secret_ref",
};
// An ordinary row: no secret_param, so a parameter called secret_ref is just a parameter.
constexpr CommandCapability kPlainRow{
    .plugin = "example",
    .action = "echo",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Inventory",
    .operation = authz::Operation::Read,
    .risk_tier = authz::RiskTier::Low,
    .system_reserved = false,
    .execute_gate = ExecuteGate::None,
};
static_assert(secret_row_well_formed(kSecretRow));
static_assert(!secret_row_well_formed(kUngatedRow));
static_assert(!secret_row_well_formed(kPlainRow));

constexpr std::array<CommandCapability, 3> kRows{kSecretRow, kPlainRow, CommandCapability{
    .plugin = "example", .action = "other", .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None, .securable = "Inventory", .operation = authz::Operation::Read,
    .risk_tier = authz::RiskTier::Low, .system_reserved = false,
    .execute_gate = ExecuteGate::None}};

const CommandCapabilityRegistry& registry() {
    static const CommandCapabilityRegistry r{std::span<const CommandCapability>(kRows)};
    return r;
}

constexpr const char* kSecretValue = "S3CRET-value-that-must-not-leak-0123456789";

/// Records every call and answers from a fixed script.
struct Opener {
    int calls = 0;
    std::string plugin, key;
    std::optional<std::string> value = kSecretValue; // nullopt = use `error`
    SecretOpenError error = SecretOpenError::NotConfigured;

    SecretOpenFn fn() {
        return [this](std::string_view p, std::string_view k)
                   -> std::expected<SecureBuffer, SecretOpenError> {
            ++calls;
            plugin = std::string(p);
            key = std::string(k);
            if (!value)
                return std::unexpected(error);
            return SecureBuffer(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(value->data()), value->size()));
        };
    }
};

using Params = std::unordered_map<std::string, std::string>;

std::expected<ClassifiedCommand, DispatchDenial> finalize(const CommandCapability& cap,
                                                          const Params& params,
                                                          const SecretOpenFn& open) {
    return finalize_classified_command(cap, {}, "Example", "Secret_Check", "cmd-1", params, {}, 0,
                                       0, {}, {}, open);
}

/// The production composition: classify + authorize, then finalize with the opener.
std::expected<ClassifiedCommand, DispatchDenial>
dispatch(const DispatchCaller& caller, const Params& params, const SecretOpenFn& open,
         const std::function<bool(std::string_view, std::string_view, authz::Operation)>& perm) {
    auto cap = classify_and_authorize_dispatch(registry(), caller, "example", "secret_check", perm,
                                               &params);
    if (!cap)
        return std::unexpected(cap.error());
    return finalize_classified_command(*cap, {}, "example", "secret_check", "cmd-1", params, {}, 0,
                                       0, {}, {}, open);
}

const auto kLegacyOpen = [](std::string_view, std::string_view, authz::Operation) { return true; };

} // namespace

TEST_CASE("[dispatch_secrets] a row with secret_param and a reference attaches one secret",
          "[server][dispatch_secrets]") {
    Opener op;
    auto r = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE(r.has_value());
    REQUIRE(r->wire().secrets_size() == 1);
    CHECK(r->wire().secrets(0).key() == "it_a");
    CHECK(r->wire().secrets(0).value() == kSecretValue);
    CHECK(carries_secrets(r->wire()));
    CHECK(op.calls == 1);
}

TEST_CASE("[dispatch_secrets] the opener is called with the catalogue plugin, never the raw string",
          "[server][dispatch_secrets]") {
    Opener op;
    auto r = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn()); // raw plugin is "Example"
    REQUIRE(r.has_value());
    CHECK(op.plugin == "example");
    CHECK(op.key == "it_a");
}

TEST_CASE("[dispatch_secrets] a row without secret_param never calls the opener",
          "[server][dispatch_secrets]") {
    Opener op;
    auto r = finalize(kPlainRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE(r.has_value());
    CHECK(op.calls == 0);
    CHECK(r->wire().secrets_size() == 0);
}

TEST_CASE("[dispatch_secrets] an absent or empty reference attaches nothing and still dispatches",
          "[server][dispatch_secrets]") {
    Opener op;
    auto none = finalize(kSecretRow, {}, op.fn());
    REQUIRE(none.has_value());
    CHECK(none->wire().secrets_size() == 0);
    auto empty = finalize(kSecretRow, {{"secret_ref", ""}}, op.fn());
    REQUIRE(empty.has_value());
    CHECK(empty->wire().secrets_size() == 0);
    CHECK(op.calls == 0);
}

TEST_CASE("[dispatch_secrets] a failed read is never reported as an absent secret (class 21)",
          "[server][dispatch_secrets]") {
    Opener op;
    op.value.reset();
    op.error = SecretOpenError::NotConfigured;
    auto nc = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE_FALSE(nc.has_value());
    CHECK(nc.error().reason == DispatchDenialReason::SecretNotConfigured);

    op.error = SecretOpenError::Unavailable;
    auto un = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE_FALSE(un.has_value());
    CHECK(un.error().reason == DispatchDenialReason::SecretUnavailable);

    // A row present with an empty sealed value reaches here as an empty buffer: unavailable.
    op.value = "";
    auto empty = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE_FALSE(empty.has_value());
    CHECK(empty.error().reason == DispatchDenialReason::SecretUnavailable);
}

TEST_CASE("[dispatch_secrets] no opener, or a malformed row, fails closed (class 16)",
          "[server][dispatch_secrets]") {
    auto no_opener = finalize(kSecretRow, {{"secret_ref", "it_a"}}, SecretOpenFn{});
    REQUIRE_FALSE(no_opener.has_value());
    CHECK(no_opener.error().reason == DispatchDenialReason::SecretUnavailable);

    Opener op;
    auto bad_row = finalize(kUngatedRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE_FALSE(bad_row.has_value());
    CHECK(bad_row.error().reason == DispatchDenialReason::SecretUnavailable);
    CHECK(op.calls == 0);
}

TEST_CASE("[dispatch_secrets] a switched-off action is refused KillSwitched and never opens the "
          "secret store (the opener is last)",
          "[server][dispatch_secrets]") {
    Opener op;
    // `nullopt` is the injected "killed (or degraded)" answer, which the production binder
    // produces for a switched-off action and for a degraded store alike.
    const KillSwitchFn killed = [](std::string_view, std::string_view)
        -> std::optional<std::unordered_set<std::string>> { return std::nullopt; };
    auto r = finalize_classified_command(kSecretRow, killed, "example", "secret_check", "cmd-1",
                                         {{"secret_ref", "it_a"}}, {}, 0, 0, {}, {}, op.fn());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().reason == DispatchDenialReason::KillSwitched);
    CHECK(op.calls == 0); // a caller refused earlier learns nothing about whether a secret exists
}

TEST_CASE("[dispatch_secrets] a bad reference or a value holding NUL is not configured",
          "[server][dispatch_secrets]") {
    Opener op;
    for (const char* bad : {"Bad Key!", "../x", "a..b", ".a"}) {
        INFO(bad);
        auto r = finalize(kSecretRow, {{"secret_ref", bad}}, op.fn());
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == DispatchDenialReason::SecretNotConfigured);
    }
    CHECK(op.calls == 0); // never reached the store with an invalid key

    op.value = std::string("ab\0cd", 5);
    auto nul = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE_FALSE(nul.has_value());
    CHECK(nul.error().reason == DispatchDenialReason::SecretNotConfigured);
}

TEST_CASE("[dispatch_secrets] a stored value that is not valid UTF-8 is refused as secret_not_utf8 "
          "and nothing is attached",
          "[server][dispatch_secrets][utf8]") {
    // Every shape the UTF-8 rule rejects: a stray continuation, an overlong lead, a truncated
    // sequence, a surrogate and a code point above U+10FFFF.
    for (const std::string bad : {std::string("ab\x80", 3), std::string("\xC0\x80", 2),
                                  std::string("pw\xE2\x82", 4), std::string("\xED\xA0\x80", 3),
                                  std::string("\xF4\x90\x80\x80", 4), std::string("\xFF", 1)}) {
        Opener op;
        op.value = bad;
        auto r = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
        INFO(bad.size());
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == DispatchDenialReason::SecretNotUtf8);
        CHECK(op.calls == 1);
    }
    // NUL keeps its own reason, and a valid non-ASCII value is delivered byte for byte.
    Opener nul;
    nul.value = std::string("ab\0cd", 5);
    auto n = finalize(kSecretRow, {{"secret_ref", "it_a"}}, nul.fn());
    REQUIRE_FALSE(n.has_value());
    CHECK(n.error().reason == DispatchDenialReason::SecretNotConfigured);

    Opener ok;
    ok.value = std::string("p\xC3\xA4ss \xE2\x82\xAC \xF0\x9F\x94\x91");
    auto good = finalize(kSecretRow, {{"secret_ref", "it_a"}}, ok.fn());
    REQUIRE(good.has_value());
    REQUIRE(good->wire().secrets_size() == 1);
    CHECK(good->wire().secrets(0).value() == *ok.value);
}

TEST_CASE("[dispatch_secrets] secret_reference_refusal accepts and rejects exactly what "
          "parse_plugin_key does",
          "[server][dispatch_secrets]") {
    const std::string too_long(129, 'a');
    for (const std::string& value : std::vector<std::string>{
             "it_a", "keystore.prod_1", "a-b", too_long, "Upper", "has space", "1lead", "../x",
             "a..b", ".a", "a.", "Bad Key!"}) {
        INFO(value);
        const bool grammar_ok = plugin_config::parse_plugin_key("example", value).has_value();
        const auto refusal = secret_reference_refusal(kSecretRow, {{"secret_ref", value}});
        CHECK(refusal.has_value() == !grammar_ok);
        if (refusal)
            CHECK(refusal->reason == DispatchDenialReason::SecretNotConfigured);
    }
    // The pinned verdicts, so a grammar change that moves both sides together still shows here.
    CHECK_FALSE(secret_reference_refusal(kSecretRow, {{"secret_ref", "it_a"}}).has_value());
    CHECK(secret_reference_refusal(kSecretRow, {{"secret_ref", "Has Space"}}).has_value());
    CHECK(secret_reference_refusal(kSecretRow, {{"secret_ref", too_long}}).has_value());
    CHECK(secret_reference_refusal(kSecretRow, {{"secret_ref", "1lead"}}).has_value());
}

TEST_CASE("[dispatch_secrets] an absent or empty reference, or a row without secret_param, is no "
          "refusal",
          "[server][dispatch_secrets]") {
    CHECK_FALSE(secret_reference_refusal(kSecretRow, {}).has_value());
    CHECK_FALSE(secret_reference_refusal(kSecretRow, {{"secret_ref", ""}}).has_value());
    // A row that declares no secret_param never reads the parameter, whatever it holds.
    CHECK_FALSE(secret_reference_refusal(kPlainRow, {{"secret_ref", "Has Space!"}}).has_value());
}

TEST_CASE("[dispatch_secrets] attach_dispatch_secrets refuses through the same function and never "
          "opens",
          "[server][dispatch_secrets]") {
    Opener op;
    auto r = finalize(kSecretRow, {{"secret_ref", "Not A Key"}}, op.fn());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().reason == DispatchDenialReason::SecretNotConfigured);
    CHECK(op.calls == 0);
}

TEST_CASE("[dispatch_secrets] the value is nowhere but the secrets field", "[server][dispatch_secrets]") {
    Opener op;
    const Params params{{"secret_ref", "it_a"}, {"other", "x"}};
    auto r = finalize(kSecretRow, params, op.fn());
    REQUIRE(r.has_value());
    auto wire = r->wire(); // a copy
    CHECK(wire.parameters().at("secret_ref") == "it_a");
    CHECK(wire.dispatch_tag().find("S3CRET") == std::string::npos);
    CHECK(wire.SerializeAsString().find(kSecretValue) != std::string::npos); // it IS in secrets
    wire.clear_secrets();
    CHECK(wire.SerializeAsString().find("S3CRET") == std::string::npos); // and only there
    // The tag is the one a no-secret dispatch computes: the secret is not part of the plan hash.
    Opener op2;
    op2.value = "a-completely-different-secret";
    auto r2 = finalize(kSecretRow, params, op2.fn());
    REQUIRE(r2.has_value());
    CHECK(r2->wire().dispatch_tag() == r->wire().dispatch_tag());
}

TEST_CASE("[dispatch_secrets] wipe_secrets zeroes the delivered bytes in place and clears the field",
          "[server][dispatch_secrets]") {
    ::yuzu::agent::v1::CommandRequest msg;
    auto* s = msg.add_secrets();
    s->set_key("it_a");
    s->set_value(std::string(48, 'x')); // past the small-string buffer: heap storage
    const char* p = msg.secrets(0).value().data();
    wipe_secrets(msg);
    CHECK(msg.secrets_size() == 0);
    // The cleared element is pooled by the repeated field, so its storage is still owned.
    for (int i = 0; i < 48; ++i)
        CHECK(p[i] == '\0');
}

TEST_CASE("[dispatch_secrets] a ClassifiedCommand is not assignable, and a copy owns its own storage (R6)",
          "[server][dispatch_secrets]") {
    static_assert(!std::is_copy_assignable_v<ClassifiedCommand>);
    static_assert(!std::is_move_assignable_v<ClassifiedCommand>);
    static_assert(std::is_copy_constructible_v<ClassifiedCommand>);
    static_assert(std::is_nothrow_move_constructible_v<ClassifiedCommand>);

    Opener op;
    auto r = finalize(kSecretRow, {{"secret_ref", "it_a"}}, op.fn());
    REQUIRE(r.has_value());
    {
        ClassifiedCommand copy(*r);
        CHECK(copy.wire().secrets(0).value() == kSecretValue);
        CHECK(copy.wire().secrets(0).value().data() != r->wire().secrets(0).value().data());
    } // the copy's destructor wipes ITS values only
    CHECK(r->wire().secrets(0).value() == kSecretValue);
}

TEST_CASE("[dispatch_secrets] every secret reason has a label and an operator-readable text (class 18)",
          "[server][dispatch_secrets]") {
    CHECK(to_string(DispatchDenialReason::SecretNotConfigured) == "secret_not_configured");
    CHECK(to_string(DispatchDenialReason::SecretUnavailable) == "secret_unavailable");
    CHECK(to_string(DispatchDenialReason::SecretNotUtf8) == "secret_not_utf8");
    CHECK(kAllDispatchDenialReasons.size() == 11); // + the two four-eyes reasons (#6498)

    const DispatchDenial nc{DispatchDenialReason::SecretNotConfigured, "PluginSecret",
                            authz::Operation::Read};
    const auto t1 = describe_dispatch_denial(nc.reason, "example", "secret_check", nc,
                                             DenialSurface::kRest);
    CHECK(t1.cls == DispatchDenialClass::kInvalidParams);
    CHECK(t1.message.find("permission denied") == std::string::npos);
    CHECK(t1.message.find("example.secret_check") != std::string::npos);
    // GOV-M9: it also answers a stored secret that holds a NUL byte, so it never claims that no
    // secret exists, and it tells the operator how to fix that case.
    CHECK(t1.message.find("no secret is configured") == std::string::npos);
    CHECK(t1.message.find("deliverable") != std::string::npos);
    CHECK(t1.remediation.find("NUL byte") != std::string::npos);
    // 9572: the field takes a reference name, never the secret itself.
    CHECK(t1.remediation.find("never the secret itself") != std::string::npos);

    const DispatchDenial u8{DispatchDenialReason::SecretNotUtf8, "PluginSecret",
                            authz::Operation::Read};
    const auto t3 = describe_dispatch_denial(u8.reason, "example", "secret_check", u8,
                                             DenialSurface::kRest);
    CHECK(t3.cls == DispatchDenialClass::kInvalidParams);
    CHECK(t3.message.find("UTF-8") != std::string::npos);
    CHECK(t3.message.find("permission denied") == std::string::npos);
    CHECK_FALSE(t3.remediation.empty());

    const DispatchDenial un{DispatchDenialReason::SecretUnavailable, "PluginSecret",
                            authz::Operation::Read};
    const auto t2 = describe_dispatch_denial(un.reason, "example", "secret_check", un,
                                             DenialSurface::kRest);
    CHECK(t2.cls == DispatchDenialClass::kInternal);
    CHECK_FALSE(t2.remediation.empty());
    CHECK(t2.message.find("permission denied") == std::string::npos);
    // GOV-M9: it also answers a delivery whose evidence row could not be stored (UP-11).
    CHECK(t2.message.find("could not be recorded") != std::string::npos);
    CHECK(t2.remediation.find("audit store") != std::string::npos);
}

TEST_CASE("[dispatch_secrets] the wording helper and the zero-reach answer read ONE class per reason",
          "[server][dispatch_secrets]") {
    // describe_dispatch_denial takes its class from dispatch_denial_class, so the class the text
    // carries and the one zero_reach_denial answers by cannot drift apart.
    for (const auto reason : kAllDispatchDenialReasons) {
        INFO(to_string(reason));
        const DispatchDenial d{reason, "Inventory", authz::Operation::Read};
        const auto text = describe_dispatch_denial(reason, "example", "secret_check", d,
                                                   DenialSurface::kRest);
        CHECK(text.cls == dispatch_denial_class(reason));
        CHECK(denial_http_status(text.cls) == (text.cls == DispatchDenialClass::kInvalidParams ? 400
                                               : text.cls == DispatchDenialClass::kPermissionDenied
                                                   ? 403
                                                   : 500));
    }
    CHECK(denial_http_status(DispatchDenialClass::kInvalidParams) == 400);
    CHECK(denial_http_status(DispatchDenialClass::kPermissionDenied) == 403);
    CHECK(denial_http_status(DispatchDenialClass::kInternal) == 500);
}

TEST_CASE("[dispatch_secrets] RBAC off: the approval gate is the floor, and the opener stays shut",
          "[server][dispatch_secrets][rbac_off]") {
    Opener op;
    const Params params{{"secret_ref", "it_a"}};

    // Legacy-open admits every human for any securable, so PluginSecret is NOT what protects here.
    DispatchCaller non_admin{.principal = "bob", .principal_role = "Viewer"};
    auto denied = dispatch(non_admin, params, op.fn(), kLegacyOpen);
    REQUIRE_FALSE(denied.has_value());
    CHECK(denied.error().reason == DispatchDenialReason::ApprovalRequired);
    CHECK(op.calls == 0);

    DispatchCaller admin{.principal = "alice", .principal_role = "Administrator",
                         .principal_is_admin = true};
    auto delivered = dispatch(admin, params, op.fn(), kLegacyOpen);
    REQUIRE(delivered.has_value());
    CHECK(delivered->wire().secrets_size() == 1);
    CHECK(op.calls == 1);

    // Approval provenance also clears the gate, exactly as for any AdminOrApproval row.
    DispatchCaller approved{.principal = "bob", .principal_role = "Operator",
                            .approval_provenance = ApprovalProvenance::Ticket};
    CHECK(dispatch(approved, params, op.fn(), kLegacyOpen).has_value());

    // An engine principal holds no PluginSecret grant (default-deny, RBAC-only): refused.
    const auto engine_perm = [](std::string_view principal, std::string_view securable,
                                authz::Operation) {
        return !(principal.starts_with("engine:") && securable == "PluginSecret");
    };
    const int before = op.calls;
    DispatchCaller engine{.principal = "engine:e1", .principal_is_admin = true};
    auto refused = dispatch(engine, params, op.fn(), engine_perm);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().reason == DispatchDenialReason::Forbidden);
    CHECK(refused.error().securable == "PluginSecret");
    CHECK(op.calls == before);
}

TEST_CASE("[dispatch_secrets] RBAC on: naming a secret needs PluginSecret, not just the action's grant",
          "[server][dispatch_secrets]") {
    Opener op;
    const auto no_secret_grant = [](std::string_view, std::string_view securable, authz::Operation) {
        return securable != "PluginSecret";
    };
    DispatchCaller admin{.principal = "alice", .principal_is_admin = true};
    auto r = dispatch(admin, {{"secret_ref", "it_a"}}, op.fn(), no_secret_grant);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().reason == DispatchDenialReason::Forbidden);
    CHECK(r.error().securable == "PluginSecret");
    CHECK(op.calls == 0);
    // No reference named: judged under the row's own securable, dispatches without a secret.
    auto plain = dispatch(admin, {}, op.fn(), no_secret_grant);
    REQUIRE(plain.has_value());
    CHECK(plain->wire().secrets_size() == 0);
}

TEST_CASE("[dispatch_secrets] a system dispatch can never carry a secret", "[server][dispatch_secrets]") {
    Opener op;
    DispatchCaller system{.system = true};
    auto r = dispatch(system, {{"secret_ref", "it_a"}}, op.fn(), kLegacyOpen);
    REQUIRE_FALSE(r.has_value());
    CHECK(op.calls == 0);
}
