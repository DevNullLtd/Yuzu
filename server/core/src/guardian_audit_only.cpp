#include "guardian_audit_only.hpp"

#include "guardian_push_builder.hpp" // push_row_is_deliverable / push_row_has_armable_spec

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
// DATA, and the only place a registry value becomes admissible without a ticket: EXACT (key,
// value) pairs, one per posture check (42 distinct targets; test_guardian_audit_only.cpp pins
// every one). An audit rule reports the live value
// when it differs from the expected one, so admitting a key admits reading every value under it;
// the list therefore names each value, and a policy area is never admitted as a subtree (a
// policy key can hold onboarding blobs and other values that are not posture flags). A new audit
// target is a one-line change here and a review of that value, by design.
//
// Keys are in the normalised form `normalise_registry_key` produces: lower case, `\`-separated,
// `system\currentcontrolset` and `system\controlset00N` folded to `system\<cs>`, and HKLM only
// (the agent runs as LocalSystem, so HKCU, HKU and HKCR would name the SYSTEM account's own hive
// and a class hive: nothing a policy-flag rule needs). Matching is on the whole key.
struct RegistryTarget {
    std::string_view key;
    std::string_view value;
};

constexpr std::array<RegistryTarget, 42> kRegistryAllow{{
    {"software\\microsoft\\windows\\currentversion\\policies\\explorer", "nodrivetypeautorun"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "consentpromptbehavioradmin"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "consentpromptbehavioruser"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "enableinstallerdetection"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "enablelua"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "enablevirtualization"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "filteradministratortoken"},
    {"software\\microsoft\\windows\\currentversion\\policies\\system", "promptonsecuredesktop"},
    {"software\\policies\\microsoft\\windows defender", "puaprotection"},
    {"software\\policies\\microsoft\\windows defender\\real-time protection", "disablerealtimemonitoring"},
    {"software\\policies\\microsoft\\windows nt\\dnsclient", "enablemulticast"},
    {"software\\policies\\microsoft\\windows nt\\terminal services", "fdisablecdm"},
    {"software\\policies\\microsoft\\windows nt\\terminal services", "fpromptforpassword"},
    {"software\\policies\\microsoft\\windows nt\\terminal services", "minencryptionlevel"},
    {"software\\policies\\microsoft\\windows\\explorer", "noautoplayfornonvolume"},
    {"software\\policies\\microsoft\\windows\\installer", "alwaysinstallelevated"},
    {"software\\policies\\microsoft\\windows\\powershell\\scriptblocklogging", "enablescriptblocklogging"},
    {"software\\policies\\microsoft\\windows\\removablestoragedevices", "deny_all"},
    {"software\\policies\\microsoft\\windows\\system", "enablesmartscreen"},
    {"software\\policies\\microsoft\\windows\\windowsupdate\\au", "noautoupdate"},
    {"software\\policies\\microsoft\\windows\\winrm\\service", "allowbasic"},
    {"software\\policies\\microsoft\\windowsfirewall\\domainprofile", "enablefirewall"},
    {"software\\policies\\microsoft\\windowsfirewall\\publicprofile", "enablefirewall"},
    {"system\\<cs>\\control\\lsa", "everyoneincludesanonymous"},
    {"system\\<cs>\\control\\lsa", "limitblankpassworduse"},
    {"system\\<cs>\\control\\lsa", "lmcompatibilitylevel"},
    {"system\\<cs>\\control\\lsa", "nolmhash"},
    {"system\\<cs>\\control\\lsa", "restrictanonymous"},
    {"system\\<cs>\\control\\lsa", "restrictanonymoussam"},
    {"system\\<cs>\\control\\lsa", "runasppl"},
    {"system\\<cs>\\control\\lsa", "scenoapplylegacyauditpolicy"},
    {"system\\<cs>\\control\\lsa\\msv1_0", "allownullsessionfallback"},
    {"system\\<cs>\\control\\lsa\\msv1_0", "ntlmminclientsec"},
    {"system\\<cs>\\control\\lsa\\msv1_0", "ntlmminserversec"},
    {"system\\<cs>\\control\\securityproviders\\wdigest", "uselogoncredential"},
    {"system\\<cs>\\control\\terminal server", "fdenytsconnections"},
    {"system\\<cs>\\services\\lanmanserver\\parameters", "requiresecuritysignature"},
    {"system\\<cs>\\services\\lanmanserver\\parameters", "restrictnullsessaccess"},
    {"system\\<cs>\\services\\lanmanserver\\parameters", "smb1"},
    {"system\\<cs>\\services\\lanmanworkstation\\parameters", "requiresecuritysignature"},
    {"system\\<cs>\\services\\ldap", "ldapclientintegrity"},
    {"system\\<cs>\\services\\spooler", "start"},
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

/// The normalised key text, or nullopt when the key is of a shape the predicate will not judge (a
/// refusal, never a pass-through). The server judges a rewritten spelling, so every spelling the
/// rewrite would have to guess about is refused instead: a forward slash (legal inside a key
/// name), the angle brackets of the ControlSet sentinel, an empty component (leading, trailing or
/// doubled separator), `.` and `..`, a hive or native-path prefix, and a Wow6432Node component.
std::optional<std::string> normalise_registry_key(std::string_view key) {
    if (key.empty() || key.size() > kMaxTargetBytes || !plain_ascii(key))
        return std::nullopt; // NUL, control bytes and non-ASCII: a NUL truncates the key in the
                             // OS call while the server sees the longer text
    if (key.find_first_of("/<>") != std::string_view::npos)
        return std::nullopt;
    const std::string lowered = lower_ascii(key);
    auto parts = split_components(lowered, '\\');
    if (parts.empty() || key.front() == '\\' || key.back() == '\\' ||
        key.find("\\\\") != std::string_view::npos)
        return std::nullopt;
    for (const auto& p : parts) {
        if (p == "." || p == ".." || p == "wow6432node")
            return std::nullopt;
    }
    // A key that spells a hive or a native path is not a subkey path under the named hive.
    const auto& first = parts.front();
    if (first == "registry" || first.starts_with("hkey_") || first == "hklm" || first == "hkcu" ||
        first == "hkcr" || first == "hku" || first == "machine" || first == "user")
        return std::nullopt;
    if (parts.size() >= 2 && parts[0] == "system" && is_controlset_component(parts[1]))
        parts[1] = "<cs>";
    std::string joined;
    for (const auto& p : parts) {
        if (!joined.empty())
            joined += '\\';
        joined += p;
    }
    return joined;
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
    if (value_name.empty() || value_name.size() > kMaxTargetBytes || !plain_ascii(value_name))
        return false;
    const auto normalised = normalise_registry_key(key);
    if (!normalised)
        return false;
    const std::string value = lower_ascii(value_name);
    return std::any_of(kRegistryAllow.begin(), kRegistryAllow.end(), [&](const RegistryTarget& e) {
        return e.key == *normalised && e.value == value;
    });
}

// ── file-exists and service allow-lists ───────────────────────────────────────────────────────
//
// DATA, like `kRegistryAllow`: exact entries, lower case, one per posture check. A file-exists
// rule reads whether the path exists on every device in scope and a service rule reads one run
// state, so a new entry is a one-line change here and a review of that question, by design.
constexpr std::array<std::string_view, 2> kFileAllow{{
    "c:\\program files\\windowsapps\\msteams\\ms-teams.exe",
    "c:\\program files\\zoom\\bin\\zoom.exe",
}};

struct ServiceTarget {
    std::string_view type;
    std::string_view name;
};
constexpr std::array<ServiceTarget, 10> kServiceAllow{{
    {"service-running", "ccmexec"},
    {"service-running", "csfalconservice"},
    {"service-running", "eventlog"},
    {"service-running", "nessusd"},
    {"service-running", "sentinelagent"},
    {"service-running", "w32time"},
    {"service-running", "windefend"},
    {"service-running", "wuauserv"},
    {"service-stopped", "remoteregistry"},
    {"service-stopped", "spooler"},
}};

bool file_path_shape_ok(std::string_view path) {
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
    if (rest.find(':') != std::string_view::npos)
        return false; // an alternate data stream; a '/'-rooted path is judged the same way, since
                      // the agent on Windows reads it as drive-relative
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
        if (reserved_device_component(p))
            return false;
    }
    if (posix) {
        const auto& top = parts.front();
        if (top == "proc" || top == "sys" || top == "dev")
            return false;
    }
    return true;
}

bool file_exists_path_admitted(std::string_view path) {
    if (!file_path_shape_ok(path))
        return false;
    const std::string lowered = lower_ascii(path);
    return std::find(kFileAllow.begin(), kFileAllow.end(), std::string_view{lowered}) != kFileAllow.end();
}

bool service_target_admitted(std::string_view type, std::string_view service_name) {
    if (service_name.empty() || service_name.size() > kMaxTargetBytes || !plain_ascii(service_name))
        return false;
    const std::string lowered = lower_ascii(service_name);
    return std::any_of(kServiceAllow.begin(), kServiceAllow.end(), [&](const ServiceTarget& e) {
        return e.type == type && e.name == lowered;
    });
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
        // A service rule reads one run-state enum on every device in scope: the (type, name) pair
        // must be on the exact list.
        const auto name = text("service_name");
        if (!name || name->empty())
            return {R::kMalformedSpec};
        if (!service_target_admitted(type, *name))
            return {R::kServiceTarget};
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

bool rules_are_audit_only(std::span<const GuaranteedStateRuleRow> rules) {
    return std::all_of(rules.begin(), rules.end(), [](const GuaranteedStateRuleRow& r) {
        return judge_audit_only(r.enforcement_mode, r.spec_json).admitted();
    });
}

std::optional<std::string>
push_set_refused_by_admission(std::span<const GuaranteedStateRuleRow> rules) {
    const auto* scope = AuditOnlyAdmissionScope::current();
    if (scope == nullptr || !scope->require_all_audit() || audit_set_admitted(rules))
        return std::nullopt;
    for (const auto& r : rules)
        if (!judge_audit_only(r.enforcement_mode, r.spec_json).admitted())
            return r.rule_id;
    return std::string{};
}

bool admission_unreadable() noexcept {
    const auto* scope = AuditOnlyAdmissionScope::current();
    return scope != nullptr && scope->unreadable();
}

bool rule_create_reuses_deployed_id(std::string_view raw_body,
                                    const std::unordered_set<std::string>& deployed) {
    if (mcp::json_exceeds_depth(raw_body, mcp::kMcpMaxJsonDepth))
        return true;
    const auto body = nlohmann::json::parse(raw_body, nullptr, /*allow_exceptions=*/false);
    if (!body.is_object())
        return true;
    const auto id = body.find("rule_id");
    return id != body.end() && id->is_string() && deployed.contains(id->get_ref<const std::string&>());
}

bool admitted_without_ticket() noexcept {
    const auto* scope = AuditOnlyAdmissionScope::current();
    return scope != nullptr && scope->audit_only();
}

bool audit_set_admitted(std::span<const GuaranteedStateRuleRow> rules) {
    // "Non-empty" means what the agents would get: the builder drops disabled rows and rows it
    // cannot deliver, and a row with no armable spec enforces nothing.
    return rules_are_audit_only(rules) &&
           std::any_of(rules.begin(), rules.end(), [](const GuaranteedStateRuleRow& r) {
               return push_row_is_deliverable(r) && push_row_has_armable_spec(r);
           });
}

std::optional<AuditOnlyRoute> audit_only_route_for(std::string_view method, std::string_view path) {
    if (method != "POST")
        return std::nullopt;
    if (path == "/api/v1/guaranteed-state/rules")
        return AuditOnlyRoute::kRuleCreate;
    if (path == "/api/v1/guaranteed-state/push")
        return AuditOnlyRoute::kPush;
    if (path == "/fragments/guardian/baselines")
        return AuditOnlyRoute::kBaselineCreate;
    constexpr std::string_view kBaseline = "/fragments/guardian/baseline/";
    if (!path.starts_with(kBaseline))
        return std::nullopt;
    const auto rest = path.substr(kBaseline.size());
    const auto slash = rest.find('/');
    if (slash == std::string_view::npos)
        return id_segment(rest) ? std::optional(AuditOnlyRoute::kBaselineEdit) : std::nullopt;
    if (!id_segment(rest.substr(0, slash)))
        return std::nullopt;
    return rest.substr(slash) == "/deploy" ? std::optional(AuditOnlyRoute::kBaselineDeploy)
                                           : std::nullopt;
}

bool is_audit_only_route(std::string_view method, std::string_view path) {
    return audit_only_route_for(method, path).has_value();
}

AuditOnlyAdmissionScope::AuditOnlyAdmissionScope(AuditOnlyRoute route, AuditFact fact,
                                                 bool require_all_audit)
    : route_(route), fact_(fact), require_all_audit_(require_all_audit),
      prev_(g_scope) {
    g_scope = this;
}

AuditOnlyAdmissionScope::~AuditOnlyAdmissionScope() {
    // A stack-linked chain restores its predecessor. If a scope is ever destroyed out of order
    // (which the lexical gate forbids by construction) the chain is not trusted: the thread-local
    // is cleared, which means "ticket required", never pointed at a scope that may be gone.
    g_scope = (g_scope == this) ? prev_ : nullptr;
}

const AuditOnlyAdmissionScope* AuditOnlyAdmissionScope::current() noexcept { return g_scope; }

bool rest_audit_only_admits(std::string_view mcp_tier, std::string_view securable_type,
                            std::string_view operation, std::string_view method,
                            std::string_view path) {
    if (mcp_tier != "supervised")
        return false;
    const auto route = audit_only_route_for(method, path);
    if (!route)
        return false;
    const auto pair = pair_of(*route);
    if (securable_type != pair.securable || operation != pair.operation)
        return false;
    const auto* scope = AuditOnlyAdmissionScope::current();
    return scope != nullptr && scope->route() == *route && scope->audit_only();
}

} // namespace yuzu::server::guardian
