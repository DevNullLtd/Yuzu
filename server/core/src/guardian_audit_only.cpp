#include "guardian_audit_only.hpp"

#include "guardian_rule_body_shape.hpp"
#include "guardian_rule_spec.hpp"
#include "mcp_jsonrpc.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <optional>

namespace yuzu::server::guardian {

namespace {

constexpr std::size_t kMaxTargetBytes = 1024;

// ── registry allow-list ────────────────────────────────────────────────────────────────────────
//
// DATA, and the only place a registry key becomes admissible without a ticket. Keys are in the
// normalised form `normalise_registry_key` produces: lower case, `\`-separated, no empty
// components, `system\currentcontrolset` and `system\controlset00N` folded to `system\<cs>`,
// `wow6432node` removed after `software`, and HKLM only (the agent runs as LocalSystem, so
// HKCU, HKU and HKCR would name the SYSTEM account's own hive and a class hive: nothing a
// policy-flag rule needs). Matching is by whole component.
//
// Why exact keys for the Lsa and service entries: `...\control\lsa` itself holds posture flags,
// while its SUBKEYS (`jd`, `skew1`, `gbg`, `data`, `secrets`) hold the boot key and LSA secrets.
// An exact-key entry admits the flags and not the subtree. The service entries are further
// bound to named values because a service key also holds `ImagePath`, which can embed a password.
//
// The three subtree entries are the Windows policy areas. The 42 distinct registry targets the audit-only list needs all fall under these entries;
// test_guardian_audit_only.cpp pins every one.
struct RegistryEntry {
    std::string_view key;
    bool subtree;
    std::array<std::string_view, 5> values; ///< empty strings = unused; all empty = any value
};

constexpr std::array<RegistryEntry, 11> kRegistryAllow{{
    {"software\\policies", true, {}},
    {"software\\microsoft\\windows\\currentversion\\policies", true, {}},
    {"software\\microsoft\\windows defender", true, {}},
    {"system\\<cs>\\control\\lsa", false, {}},
    {"system\\<cs>\\control\\lsa\\msv1_0", false, {}},
    {"system\\<cs>\\control\\securityproviders\\wdigest", false, {}},
    {"system\\<cs>\\control\\terminal server", false, {}},
    {"system\\<cs>\\services\\ldap", false, {"ldapclientintegrity"}},
    {"system\\<cs>\\services\\lanmanserver\\parameters", false,
     {"requiresecuritysignature", "enablesecuritysignature", "restrictnullsessaccess", "smb1",
      "smb2"}},
    {"system\\<cs>\\services\\lanmanworkstation\\parameters", false,
     {"requiresecuritysignature", "enablesecuritysignature"}},
    {"system\\<cs>\\services\\spooler", false, {"start"}},
}};

bool plain_ascii(std::string_view s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
}

std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (auto& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::vector<std::string> split_components(std::string_view s, char sep) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i <= s.size()) {
        const auto j = s.find(sep, i);
        const auto end = j == std::string_view::npos ? s.size() : j;
        if (end > i)
            out.emplace_back(s.substr(i, end - i)); // empty components are dropped
        if (j == std::string_view::npos)
            break;
        i = j + 1;
    }
    return out;
}

bool is_controlset_component(std::string_view c) {
    if (c == "currentcontrolset")
        return true;
    return c.size() == 13 && c.starts_with("controlset") &&
           std::all_of(c.begin() + 10, c.end(), [](unsigned char d) { return std::isdigit(d) != 0; });
}

/// The normalised components of a registry key, or nullopt when the key is of a shape the
/// predicate will not judge (a refusal, never a pass-through).
std::optional<std::vector<std::string>> normalise_registry_key(std::string_view key) {
    if (key.empty() || key.size() > kMaxTargetBytes || !plain_ascii(key))
        return std::nullopt; // NUL, control bytes and non-ASCII: a NUL truncates the key in the
                             // OS call while the server sees the longer text
    std::string lowered = lower_ascii(key);
    std::replace(lowered.begin(), lowered.end(), '/', '\\');
    auto parts = split_components(lowered, '\\');
    if (parts.empty())
        return std::nullopt;
    for (const auto& p : parts) {
        if (p == "." || p == "..")
            return std::nullopt;
    }
    // A key that spells a hive or a native path is not a subkey path under the named hive.
    const auto& first = parts.front();
    if (first == "registry" || first.starts_with("hkey_") || first == "hklm" || first == "hkcu" ||
        first == "hkcr" || first == "hku" || first == "machine" || first == "user")
        return std::nullopt;
    if (parts.size() >= 2 && parts[0] == "system" && is_controlset_component(parts[1]))
        parts[1] = "<cs>";
    if (parts.size() >= 2 && parts[0] == "software" && parts[1] == "wow6432node")
        parts.erase(parts.begin() + 1);
    return parts;
}

bool components_have_prefix(const std::vector<std::string>& have, std::string_view want_path,
                            bool exact) {
    const auto want = split_components(want_path, '\\');
    if (have.size() < want.size() || (exact && have.size() != want.size()))
        return false;
    return std::equal(want.begin(), want.end(), have.begin());
}

// ── file-exists shape ──────────────────────────────────────────────────────────────────────────

bool reserved_device_component(std::string_view lowered_component) {
    // The part before the first '.' names the device ("nul.txt" is the NUL device).
    const auto stem = lowered_component.substr(0, lowered_component.find('.'));
    static constexpr std::array<std::string_view, 4> kNames{"con", "prn", "aux", "nul"};
    if (std::find(kNames.begin(), kNames.end(), stem) != kNames.end())
        return true;
    return stem.size() == 4 && (stem.starts_with("com") || stem.starts_with("lpt")) &&
           stem[3] >= '1' && stem[3] <= '9';
}

// ── the route table ────────────────────────────────────────────────────────────────────────────

thread_local const AuditOnlyAdmissionScope* g_scope = nullptr;

bool id_segment(std::string_view s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
               return std::isalnum(c) || c == '.' || c == '_' || c == '-';
           });
}

struct RoutePair {
    std::string_view securable;
    std::string_view operation;
};
RoutePair pair_of(AuditOnlyRoute r) {
    switch (r) {
    case AuditOnlyRoute::kRuleCreate:
    case AuditOnlyRoute::kBaselineCreate:
    case AuditOnlyRoute::kBaselineEdit:
        return {"GuaranteedState", "Write"};
    case AuditOnlyRoute::kBaselineDeploy:
    case AuditOnlyRoute::kPush:
        return {"GuaranteedState", "Push"};
    }
    return {"", ""}; // unreachable: no enumerator falls through; matches nothing
}

} // namespace

bool registry_target_admitted(std::string_view hive, std::string_view key,
                              std::string_view value_name) {
    if (hive != "HKLM")
        return false;
    if (value_name.size() > kMaxTargetBytes || !plain_ascii(value_name))
        return false;
    const auto parts = normalise_registry_key(key);
    if (!parts)
        return false;
    const std::string value = lower_ascii(value_name);
    for (const auto& e : kRegistryAllow) {
        if (!components_have_prefix(*parts, e.key, /*exact=*/!e.subtree))
            continue;
        const bool any_value = e.values[0].empty();
        if (any_value)
            return true;
        if (!value.empty() &&
            std::find(e.values.begin(), e.values.end(), std::string_view{value}) != e.values.end())
            return true;
    }
    return false;
}

bool file_exists_path_admitted(std::string_view path) {
    if (path.empty() || path.size() > kMaxTargetBytes || !plain_ascii(path))
        return false;
    for (const char c : path)
        if (c == '%' || c == '~' || c == '*' || c == '?' || c == '<' || c == '>' || c == '|' ||
            c == '"')
            return false;
    const auto is_sep = [](char c) { return c == '\\' || c == '/'; };
    if (path.size() >= 2 && is_sep(path[0]) && is_sep(path[1]))
        return false; // UNC, \\?\ and \\.\ device syntax, in any mix of the two separators
    const bool drive = path.size() >= 3 && std::isalpha(static_cast<unsigned char>(path[0])) &&
                       path[1] == ':' && (path[2] == '\\' || path[2] == '/');
    const bool posix = path.front() == '/';
    if (!drive && !posix)
        return false;
    const std::string_view rest = drive ? path.substr(2) : path;
    if (drive && rest.find(':') != std::string_view::npos)
        return false; // an alternate data stream
    std::string lowered = lower_ascii(rest);
    std::replace(lowered.begin(), lowered.end(), '\\', '/');
    const auto parts = split_components(lowered, '/');
    if (parts.empty())
        return false;
    for (const auto& p : parts) {
        if (p == "." || p == "..")
            return false;
        if (p.back() == '.' || p.back() == ' ')
            return false;
        if (drive && reserved_device_component(p))
            return false;
    }
    if (posix) {
        const auto& top = parts.front();
        if (top == "proc" || top == "sys" || top == "dev")
            return false;
    }
    return true;
}

AuditOnlyVerdict judge_audit_only(std::string_view enforcement_mode, std::string_view spec_json) {
    using R = AuditOnlyRefusal;
    // The mode first, and as an exact string: the agent treats any other value as audit, so the
    // server must not.
    if (enforcement_mode != "audit")
        return {R::kNotAuditMode};
    if (spec_json.empty())
        return {R::kMalformedSpec}; // a legacy rule with no structured spec: never admitted
    const auto spec = nlohmann::json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    if (!spec.is_object())
        return {R::kMalformedSpec};
    const auto a = spec.find("assertion");
    if (a == spec.end() || !a->is_object())
        return {R::kMalformedSpec};
    const auto t = a->find("type");
    if (t == a->end() || !t->is_string())
        return {R::kMalformedSpec};
    const auto p = a->find("params");
    if (p == a->end() || !p->is_object())
        return {R::kMalformedSpec};
    const std::string& type = t->get_ref<const std::string&>();

    // A present member must be a string; an absent one reads as empty. Never json::value(), which
    // throws on a present member of another type.
    const auto text = [&](const char* k) -> std::optional<std::string> {
        const auto it = p->find(k);
        if (it == p->end())
            return std::string{};
        if (!it->is_string())
            return std::nullopt;
        return it->get<std::string>();
    };

    if (type == "registry-value-equals") {
        const auto hive = text("hive");
        const auto key = text("key");
        const auto value_name = text("value_name");
        if (!hive || !key || !value_name)
            return {R::kMalformedSpec};
        if (!registry_target_admitted(*hive, *key, *value_name))
            return {R::kRegistryTarget};
        return {R::kNone};
    }
    if (type == "file-hash-equals")
        return {R::kFileHashAssertion};
    if (type == "file-exists") {
        const auto path = text("path");
        if (!path)
            return {R::kMalformedSpec};
        if (!file_exists_path_admitted(*path))
            return {R::kFileTarget};
        return {R::kNone};
    }
    if (type == "service-running" || type == "service-stopped") {
        // A service rule reads one run-state enum of a charset-limited name (the server's own
        // authoring check bounds the name): no allow-list.
        const auto name = text("service_name");
        if (!name || name->empty())
            return {R::kMalformedSpec};
        return {R::kNone};
    }
    return {R::kUnsupportedAssertion};
}

bool rule_create_body_is_audit_only(std::string_view raw_body) {
    // The create handler's own order: nesting on the RAW text, then parse, then the shape check.
    if (mcp::json_exceeds_depth(raw_body, mcp::kMcpMaxJsonDepth))
        return false;
    const auto body = nlohmann::json::parse(raw_body, nullptr, /*allow_exceptions=*/false);
    if (body.is_discarded() || !body.is_object())
        return false;
    if (check_rule_body(body, RuleBodyMode::Create))
        return false; // a refusal: the handler will answer it
    const auto mode = body.find("enforcement_mode");
    if (mode == body.end() || !mode->is_string() || mode->get_ref<const std::string&>() != "audit")
        return false; // explicit "audit" only: an omitted mode is enforce
    // The identity members derive_rule_spec renders into the spec text; check_rule_body has
    // already refused a wrong type, so these reads cannot throw.
    const std::string name = body.value("name", std::string{});
    const bool enabled = body.value("enabled", true);
    const auto spec = derive_rule_spec(body, name, /*version=*/1, enabled, "audit");
    if (spec.error || !spec.structured)
        return false; // a legacy yaml-only body has no structured spec to judge
    return judge_audit_only("audit", spec.spec_json).admitted();
}

bool rules_are_audit_only(std::span<const GuaranteedStateRuleRow> rules, std::string* first_refused) {
    for (const auto& r : rules) {
        if (!judge_audit_only(r.enforcement_mode, r.spec_json).admitted()) {
            if (first_refused)
                *first_refused = r.rule_id;
            return false;
        }
    }
    return true;
}

bool audit_only_route_for(std::string_view method, std::string_view path, AuditOnlyRoute* out) {
    if (method != "POST")
        return false;
    const auto set = [&](AuditOnlyRoute r) {
        if (out)
            *out = r;
        return true;
    };
    if (path == "/api/v1/guaranteed-state/rules")
        return set(AuditOnlyRoute::kRuleCreate);
    if (path == "/api/v1/guaranteed-state/push")
        return set(AuditOnlyRoute::kPush);
    if (path == "/fragments/guardian/baselines")
        return set(AuditOnlyRoute::kBaselineCreate);
    constexpr std::string_view kBaseline = "/fragments/guardian/baseline/";
    if (!path.starts_with(kBaseline))
        return false;
    const auto rest = path.substr(kBaseline.size());
    const auto slash = rest.find('/');
    if (slash == std::string_view::npos)
        return id_segment(rest) && set(AuditOnlyRoute::kBaselineEdit);
    if (!id_segment(rest.substr(0, slash)))
        return false;
    return rest.substr(slash) == "/deploy" && set(AuditOnlyRoute::kBaselineDeploy);
}

bool is_audit_only_route(std::string_view method, std::string_view path) {
    return audit_only_route_for(method, path, nullptr);
}

AuditOnlyAdmissionScope::AuditOnlyAdmissionScope(AuditOnlyRoute route, bool audit_only,
                                                 bool require_all_audit)
    : route_(route), audit_only_(audit_only), require_all_audit_(require_all_audit),
      prev_(g_scope) {
    g_scope = this;
}

AuditOnlyAdmissionScope::~AuditOnlyAdmissionScope() { g_scope = prev_; }

const AuditOnlyAdmissionScope* AuditOnlyAdmissionScope::current() noexcept { return g_scope; }

bool rest_audit_only_admits(std::string_view mcp_tier, std::string_view securable_type,
                            std::string_view operation, std::string_view method,
                            std::string_view path) {
    if (mcp_tier != "supervised")
        return false;
    AuditOnlyRoute route{};
    if (!audit_only_route_for(method, path, &route))
        return false;
    const auto pair = pair_of(route);
    if (securable_type != pair.securable || operation != pair.operation)
        return false;
    const auto* scope = AuditOnlyAdmissionScope::current();
    return scope != nullptr && scope->route() == route && scope->audit_only();
}

} // namespace yuzu::server::guardian
