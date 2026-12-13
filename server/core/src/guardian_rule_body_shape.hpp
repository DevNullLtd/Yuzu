#pragma once

/// @file guardian_rule_body_shape.hpp
/// ONE definition of the JSON types and the value sets a Guardian rule body may carry, shared by
/// the REST routes (`POST /api/v1/guaranteed-state/rules`, `PUT .../rules/{id}`) and the two MCP
/// tools (`create_guardian_rule`, `update_guardian_rule`), so the transports cannot disagree
/// about what a well-formed body is. The dashboard form does NOT call `check_rule_body`: it
/// shares only `rule_severity_ok` (its create form clamps a bad severity to medium where REST and
/// MCP refuse; its edit route refuses one) and the name bound (`kRuleNameMaxBytes`,
/// `kRuleNameText`). Pure: no store, no I/O, no logging.
///
/// EXTEND this, never fork it: a second copy of the type table or of a value set is the defect
/// this header exists to prevent (a rule body read with `body.value(...)` THROWS on a wrong-typed
/// member on REST and silently falls back to the default on MCP; an empty `scope_expr` offers a
/// rule to every agent of its OS target).
///
/// What this header decides, and what it does not:
///   - `first_wrong_typed_rule_field` answers "is every PRESENT top-level member of the JSON type
///     its reader assumes?" (`null` is a wrong type). After it passes, the `body.value(...)` /
///     `param_str` reads that follow are well-typed and stay as written. `version` is not in the
///     table: create reads it strictly on both transports (a JSON integer from 1 to
///     2147483647); update never reads it (the stored version is bumped server-side; a write over a
///     rule that changed since the call read it is refused as a conflict, and a client-supplied
///     precondition is still tracked in #4303).
///   - The value predicates are checked on a PRESENT field, at the route and tool, never in a
///     store, so a stored rule holding a legacy value stays editable when the edit omits that
///     field.
///   - Nested fields (`spark.*`, `assertion.params.*`, `remediation.*`) are NOT decided here:
///     they are validated by `derive_rule_spec` and the resilience validator.
///   - Messages are compile-time literals: no caller byte reaches a refusal, an audit detail or
///     a log. A literal that spells out a number is pinned to its constant by a `static_assert`
///     below.

#include "guardian_rule_scope.hpp"

#include <yuzu/log_token.hpp> // kRuleIdMaxLength

#include <nlohmann/json.hpp>

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server::guardian {

enum class RuleFieldKind { String, Boolean, Object };

struct RuleBodyField {
    std::string_view name;
    RuleFieldKind kind;
    /// The refusal text for a wrong-typed value, e.g. "scope_expr must be a JSON string".
    std::string_view message;
};

/// The top-level members of a rule body that a reader assumes the type of, in the order they are
/// checked (the first wrong one wins).
inline constexpr std::array<RuleBodyField, 12> kRuleBodyFields{{
    {"rule_id", RuleFieldKind::String, "rule_id must be a JSON string"},
    {"name", RuleFieldKind::String, "name must be a JSON string"},
    {"enforcement_mode", RuleFieldKind::String, "enforcement_mode must be a JSON string"},
    {"severity", RuleFieldKind::String, "severity must be a JSON string"},
    {"os_target", RuleFieldKind::String, "os_target must be a JSON string"},
    {"scope_expr", RuleFieldKind::String, "scope_expr must be a JSON string"},
    {"scope", RuleFieldKind::String, "scope must be a JSON string"},
    {"yaml_source", RuleFieldKind::String, "yaml_source must be a JSON string"},
    {"enabled", RuleFieldKind::Boolean, "enabled must be a JSON boolean"},
    {"spark", RuleFieldKind::Object, "spark must be a JSON object"},
    {"assertion", RuleFieldKind::Object, "assertion must be a JSON object"},
    {"remediation", RuleFieldKind::Object, "remediation must be a JSON object"},
}};

[[nodiscard]] inline bool json_matches_kind(const nlohmann::json& v, RuleFieldKind k) noexcept {
    switch (k) {
    case RuleFieldKind::String:
        return v.is_string();
    case RuleFieldKind::Boolean:
        return v.is_boolean();
    case RuleFieldKind::Object:
        return v.is_object();
    }
    return false;
}

/// The first row of `kRuleBodyFields`, in table order, whose member is PRESENT in `body` with the
/// wrong JSON type, or nullptr when every present member is well-typed (or `body` is not an object,
/// which the callers refuse separately). Never throws.
[[nodiscard]] inline const RuleBodyField*
first_wrong_typed_rule_field(const nlohmann::json& body) noexcept {
    if (!body.is_object())
        return nullptr;
    for (const auto& f : kRuleBodyFields) {
        const auto it = body.find(f.name);
        if (it != body.end() && !json_matches_kind(*it, f.kind))
            return &f;
    }
    return nullptr;
}

// ── Value sets and bounds ────────────────────────────────────────────────────────────────────────

inline constexpr std::array<std::string_view, 4> kRuleSeverities{"critical", "high", "medium",
                                                                  "low"};
inline constexpr std::array<std::string_view, 3> kRuleOsTargetNames{"windows", "linux", "macos"};

/// Longest `scope_expr` (bytes, not characters). Equals the `maxLength` of the MCP tool schemas
/// (`create_guardian_rule`, `update_guardian_rule`) and the number the OpenAPI descriptions
/// state; the REST OpenAPI rule schema is shared with responses and carries it as prose only.
/// A judgment call, not a parser limit: `yuzu::scope::parse` accepts longer and a
/// management-group `scope_expression` is capped at 4096; a Guard's expression is evaluated
/// against every agent on every push, so it is held tighter. Raising it means this constant,
/// `kRuleScopeExprText`, the two MCP schemas and the OpenAPI and manual text together.
inline constexpr std::size_t kRuleScopeExprMaxBytes = 2048;

inline constexpr std::string_view kRuleSeverityText =
    "severity must be one of critical, high, medium, low";
inline constexpr std::string_view kRuleOsTargetText =
    "os_target must be windows, linux, macos or empty";
/// Longest `name` (bytes). The push builder copies it into every in-scope agent's push unchanged.
inline constexpr std::size_t kRuleNameMaxBytes = 256;
inline constexpr std::string_view kRuleNameText = "name must be at most 256 bytes";
/// Longest rule id carried into an audit row's target (a longer one is cut; the refusal text and
/// the store still see the whole value). The audit target index has a row-size limit. Tied to
/// the rule id bound (`yuzu::kRuleIdMaxLength`, log_token.hpp) so the two cannot drift apart.
inline constexpr std::size_t kRuleAuditTargetMaxBytes = ::yuzu::kRuleIdMaxLength;
inline constexpr std::string_view kRuleScopeExprText = "scope_expr must be at most 2048 bytes";
inline constexpr std::string_view kRuleScopeExprInvalidText =
    "scope_expr is not a valid scope expression, or names an attribute the server does not "
    "resolve";

/// Longest `yaml_source` (bytes) and longest derived structured spec (bytes). One rule travels to
/// every in-scope agent in a push whose gRPC message the agent receives under the 4 MiB default
/// (the agent sets no larger limit; not measured here), and nothing else bounded the nested
/// params but the 4 or 16 MiB request-body cap, so one oversize rule could stall delivery to the
/// agents in its scope (SG-5 governance, D-up-6). 64 KiB is a judgment call: a real rule is a few
/// hundred bytes. It bounds one rule, not the sum of the rules in a push.
inline constexpr std::size_t kRuleYamlSourceMaxBytes = 65536;
inline constexpr std::size_t kRuleSpecMaxBytes = 65536;
inline constexpr std::string_view kRuleYamlSourceText = "yaml_source must be at most 65536 bytes";

// The refusal texts spell their number out (a literal cannot interpolate a constant), and the
// OpenAPI and MCP descriptions and `maxLength` values do too: a changed bound must change them all.
static_assert(kRuleScopeExprMaxBytes == 2048, "update kRuleScopeExprText and the schema texts");
static_assert(kRuleNameMaxBytes == 256, "update kRuleNameText and the schema texts");
static_assert(kRuleYamlSourceMaxBytes == 65536 && kRuleSpecMaxBytes == 65536,
              "update kRuleYamlSourceText, the structured-spec refusal in guardian_rule_spec.cpp "
              "and the schema texts");
static_assert(kRuleAuditTargetMaxBytes == 256, "the audit target bound is the rule id bound");

/// A caller-supplied rule id bounded to `kRuleAuditTargetMaxBytes` for an audit row's target. A
/// longer one is cut to the bound minus one byte and ends in `~` (a character no rule id can
/// hold), so a cut value cannot be mistaken for a real id of exactly the bound. The caller still
/// passes the result through `audit_token`.
[[nodiscard]] inline std::string capped_audit_target(std::string_view id) {
    if (id.size() <= kRuleAuditTargetMaxBytes)
        return std::string(id);
    std::string out(id.substr(0, kRuleAuditTargetMaxBytes - 1));
    out.push_back('~');
    return out;
}

/// Exact lower-case tokens only: `Critical` is refused (the dashboard renders severity into a CSS
/// class, so the closed set is also an XSS bound).
[[nodiscard]] constexpr bool rule_severity_ok(std::string_view v) noexcept {
    for (const auto s : kRuleSeverities)
        if (v == s)
            return true;
    return false;
}

/// `windows`, `linux`, `macos` or empty (all OSes). `Windows` and `darwin` still MATCH on a
/// stored rule (the push builder lower-cases and maps darwin to macos) but are refused on NEW
/// input.
[[nodiscard]] constexpr bool rule_os_target_ok(std::string_view v) noexcept {
    if (v.empty())
        return true;
    for (const auto s : kRuleOsTargetNames)
        if (v == s)
            return true;
    return false;
}

[[nodiscard]] constexpr bool rule_scope_expr_ok(std::string_view v) noexcept {
    return v.size() <= kRuleScopeExprMaxBytes;
}

/// An empty scope is the deliberate "every agent of the OS target" choice; a non-empty one must
/// parse AND use only attributes a push resolves (`guardian_rule_scope.hpp`), or the rule is
/// stored and never armed, or arms fleet-wide on a misspelt attribute under `!=` / `NOT`. (The
/// name is historical: "parses" now means "resolvable".)
[[nodiscard]] inline bool rule_scope_expr_parses(std::string_view v) {
    return rule_scope_expr_resolvable(v);
}

// ── The one check of a whole rule body ───────────────────────────────────────────────────────────

enum class RuleBodyMode {
    Create, // REST create: the `scope` alias of `scope_expr` is still accepted
    // REST update and BOTH MCP tools, create included (the name is historical: it means "no
    // `scope` alias"): `scope` is refused; a body `rule_id` must match the URL one.
    Update,
};

enum class RuleBodyRefusalKind { Type, Unused, Value };

struct RuleBodyRefusal {
    std::string_view field;   // the member the refusal is about (a literal)
    std::string_view message; // the fixed refusal text (a literal)
    RuleBodyRefusalKind kind;

    /// The audit detail: a closed literal built from `field` only ("invalid scope_expr type").
    [[nodiscard]] std::string audit_detail() const {
        switch (kind) {
        case RuleBodyRefusalKind::Type:
            return "invalid " + std::string(field) + " type";
        case RuleBodyRefusalKind::Unused:
            return "unused " + std::string(field) + " field";
        case RuleBodyRefusalKind::Value:
            break;
        }
        return "invalid " + std::string(field) + " value";
    }

    /// The remediation text of the REST 400: names the field, never a caller byte.
    [[nodiscard]] std::string remediation() const {
        if (field == "scope_expr" && message == kRuleScopeExprInvalidText)
            return "use only attributes discover_scope_kinds lists, or omit scope_expr (or send "
                   "an empty string) for every agent of the os_target";
        if (field == "scope" && kind == RuleBodyRefusalKind::Unused)
            return "send scope_expr instead of scope";
        if (field == "rule_id" && kind == RuleBodyRefusalKind::Unused)
            return "omit rule_id from the body or make it equal to the rule id in the URL";
        return "correct " + std::string(field) + " and re-send";
    }
};

/// The stored string members of the rule an update names. A present body member that EQUALS its
/// stored value is let through the value checks (never the type or NUL checks): a client that
/// reads a rule and sends it back unchanged is not refused for a value the rule already holds
/// (a legacy severity, a scope over the bound, the generated `yaml_source` that GET returns).
/// The views must outlive the `check_rule_body` call.
struct StoredRuleStrings {
    std::string_view name;
    std::string_view severity;
    std::string_view os_target;
    std::string_view scope_expr;
    std::string_view yaml_source;
};

inline constexpr std::string_view kRuleScopeUnusedText =
    "scope is not accepted here; use scope_expr";
inline constexpr std::string_view kRuleIdMismatchText =
    "rule_id in the body must match the URL, or be omitted";

/// The first refusal of a rule body, in this order: an unused `scope` (update and MCP), the type
/// table, the other unused field (a mismatched body rule_id), then the value sets and bounds;
/// nullopt when the body passes. Checked only on PRESENT members (an absent one keeps its
/// default on create and its stored value on update).
///
/// `url_rule_id` is the id in the URL for a REST update (empty for create and for MCP, whose id
/// is an argument, not a body member). `stored` is the rule an update names (null on create): a
/// body member equal to its stored value skips the value checks only. Never throws; `body` must
/// be a JSON object.
[[nodiscard]] inline std::optional<RuleBodyRefusal>
check_rule_body(const nlohmann::json& body, RuleBodyMode mode, std::string_view url_rule_id = {},
                const StoredRuleStrings* stored = nullptr) {
    // A present `scope` of ANY type is refused on update and on the MCP tools (the type row of
    // `scope` applies to REST create only, where the alias is accepted), so this runs first.
    if (mode == RuleBodyMode::Update && body.contains("scope"))
        return RuleBodyRefusal{"scope", kRuleScopeUnusedText, RuleBodyRefusalKind::Unused};

    if (const auto* bad = first_wrong_typed_rule_field(body))
        return RuleBodyRefusal{bad->name, bad->message, RuleBodyRefusalKind::Type};

    if (mode == RuleBodyMode::Update) {
        if (!url_rule_id.empty()) {
            const auto it = body.find("rule_id"); // a string: the type table has run
            if (it != body.end() && it->get_ref<const std::string&>() != url_rule_id)
                return RuleBodyRefusal{"rule_id", kRuleIdMismatchText,
                                       RuleBodyRefusalKind::Unused};
        }
    }

    const auto str = [&](std::string_view key) -> const std::string* {
        const auto it = body.find(key);
        return it != body.end() && it->is_string() ? &it->get_ref<const std::string&>()
                                                   : nullptr;
    };
    // A NUL can never be stored (the database refuses it), so refuse it as a client error here
    // rather than let it surface as a retryable store fault.
    struct NulField {
        std::string_view key;
        std::string_view message;
    };
    static constexpr NulField kNulFields[] = {
        {"name", "name must not contain a NUL byte"},
        {"yaml_source", "yaml_source must not contain a NUL byte"},
        {"scope_expr", "scope_expr must not contain a NUL byte"},
        {"scope", "scope must not contain a NUL byte"},
    };
    for (const auto& f : kNulFields) {
        if (const auto* v = str(f.key); v && v->find('\0') != std::string::npos)
            return RuleBodyRefusal{f.key, f.message, RuleBodyRefusalKind::Value};
    }
    using namespace std::string_view_literals;
    const auto unchanged = [&](const std::string* v, std::string_view held) {
        return stored != nullptr && v != nullptr && *v == held;
    };
    if (const auto* nm = str("name"); nm && !unchanged(nm, stored ? stored->name : ""sv) &&
                                      nm->size() > kRuleNameMaxBytes)
        return RuleBodyRefusal{"name", kRuleNameText, RuleBodyRefusalKind::Value};
    if (const auto* sv = str("severity");
        sv && !unchanged(sv, stored ? stored->severity : ""sv) && !rule_severity_ok(*sv))
        return RuleBodyRefusal{"severity", kRuleSeverityText,
                               RuleBodyRefusalKind::Value};
    if (const auto* os = str("os_target");
        os && !unchanged(os, stored ? stored->os_target : ""sv) && !rule_os_target_ok(*os))
        return RuleBodyRefusal{"os_target", kRuleOsTargetText,
                               RuleBodyRefusalKind::Value};
    // On create the effective scope is `scope_expr`, else the `scope` alias.
    const std::string* scope = str("scope_expr");
    if (!scope && mode == RuleBodyMode::Create)
        scope = str("scope");
    const bool scope_unchanged =
        mode == RuleBodyMode::Update && unchanged(scope, stored ? stored->scope_expr : ""sv);
    if (scope && !scope_unchanged && !rule_scope_expr_ok(*scope))
        return RuleBodyRefusal{"scope_expr", kRuleScopeExprText,
                               RuleBodyRefusalKind::Value};
    if (scope && !scope_unchanged && !rule_scope_expr_parses(*scope))
        return RuleBodyRefusal{"scope_expr", kRuleScopeExprInvalidText,
                               RuleBodyRefusalKind::Value};
    if (const auto* y = str("yaml_source");
        y && !unchanged(y, stored ? stored->yaml_source : ""sv) &&
        y->size() > kRuleYamlSourceMaxBytes)
        return RuleBodyRefusal{"yaml_source", kRuleYamlSourceText,
                               RuleBodyRefusalKind::Value};
    return std::nullopt;
}

} // namespace yuzu::server::guardian
