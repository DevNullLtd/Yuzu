/// @file hardware_actions_model.cpp
/// See hardware_actions_model.hpp.

#include "hardware_actions_model.hpp"

#include "authz_model.hpp" // authz::to_string(Operation)

#include <yuzu/protective_actions.hpp> // protective::is_firewall_control_plugin

#include <algorithm>
#include <utility>

namespace yuzu::server {

namespace {

// The spellings of the published plugin-docs manifest's `security[]` rows
// (GET /api/v1/discover/plugin-docs), so one classification reads the same on both surfaces.
const char* dispatch_class_name(DispatchClass c) {
    switch (c) {
        case DispatchClass::ReadOnly: return "ReadOnly";
        case DispatchClass::Mutating: return "Mutating";
        case DispatchClass::Destructive: return "Destructive";
    }
    return "";
}

const char* mutability_name(Mutability m) {
    switch (m) {
        case Mutability::None: return "None";
        case Mutability::Reversible: return "Reversible";
        case Mutability::Irreversible: return "Irreversible";
    }
    return "";
}

const char* risk_tier_name(authz::RiskTier t) {
    switch (t) {
        case authz::RiskTier::Low: return "Low";
        case authz::RiskTier::Medium: return "Medium";
        case authz::RiskTier::High: return "High";
        case authz::RiskTier::Critical: return "Critical";
    }
    return "";
}

const char* execute_gate_name(ExecuteGate g) {
    switch (g) {
        case ExecuteGate::Unspecified: return "Unspecified";
        case ExecuteGate::None: return "None";
        case ExecuteGate::AdminOrApproval: return "AdminOrApproval";
        case ExecuteGate::AlwaysApproval: return "AlwaysApproval";
    }
    return "";
}

// An enum field is a string restricted to `enum`: every parameter travels as a string.
const char* field_type_name(ActionFormField::Kind k) {
    switch (k) {
        case ActionFormField::Kind::Integer: return "integer";
        case ActionFormField::Kind::Number: return "number";
        case ActionFormField::Kind::Boolean: return "boolean";
        case ActionFormField::Kind::Text:
        case ActionFormField::Kind::Enum: break;
    }
    return "string";
}

// What two definitions of one action must share to give one form: per parameter name, the declared
// type, whether it is required, its default and its enum. `schema` is a JSON object.
nlohmann::json parameter_signature(const nlohmann::json& schema) {
    nlohmann::json out = nlohmann::json::object();
    const auto properties = schema.find("properties");
    if (properties == schema.end() || !properties->is_object())
        return out;
    for (auto it = properties->begin(); it != properties->end(); ++it) {
        const nlohmann::json& property = it.value();
        const auto flat = [&property](const char* key) -> nlohmann::json {
            if (!property.is_object())
                return nullptr;
            const auto value = property.find(key);
            return value == property.end() ? nlohmann::json(nullptr) : *value;
        };
        const bool is_required = schema_requires(schema, it.key(), property);
        const auto* listed = schema_keyword(property, "enum");
        nlohmann::json allowed = listed ? *listed : nlohmann::json(nullptr);
        if (allowed.is_array() && allowed.empty())
            allowed = nullptr;
        out[it.key()] =
            nlohmann::json::array({flat("type"), is_required, flat("default"), std::move(allowed)});
    }
    return out;
}

nlohmann::json string_or_null(const std::string& s) {
    return s.empty() ? nlohmann::json(nullptr) : nlohmann::json(s);
}

nlohmann::json row_json(const HwActionRow& row) {
    nlohmann::json classification = nullptr;
    if (row.cap) {
        classification = {
            {"dispatch_class", dispatch_class_name(row.cap->dispatch_class)},
            {"mutability", mutability_name(row.cap->mutability)},
            {"securable", std::string(row.cap->securable)},
            {"operation", std::string(authz::to_string(row.cap->operation))},
            {"risk_tier", risk_tier_name(row.cap->risk_tier)},
            {"execute_gate", execute_gate_name(row.cap->execute_gate)},
        };
    }
    nlohmann::json parameters = nlohmann::json::array();
    for (const auto& f : row.form.fields) {
        // A sensitive parameter's default is withheld: it can be a credential an author typed.
        const nlohmann::json fallback =
            f.sensitive ? nlohmann::json(nullptr) : string_or_null(f.default_value);
        parameters.push_back({
            {"name", f.name},
            {"type", field_type_name(f.kind)},
            {"description", f.description},
            {"required", f.required},
            {"sensitive", f.sensitive},
            {"default", fallback},
            {"enum", f.enum_values},
        });
    }
    return {
        {"plugin", row.plugin},
        {"plugin_version", row.plugin_version},
        {"action", row.action},
        {"description", row.description},
        {"dispatchable", row.cap.has_value() && !row.bad_ident},
        {"classification", std::move(classification)},
        {"parameters", std::move(parameters)},
        {"example", string_or_null(row.form.example)},
    };
}

} // namespace

std::unordered_map<std::string, std::string>
agreed_hw_action_schemas(const std::vector<HwDefinitionSchema>& definitions) {
    struct Seen {
        nlohmann::json signature;
        std::string schema;
        bool agree{true};
    };
    std::unordered_map<std::string, Seen> by_action;
    for (const auto& def : definitions) {
        const auto parsed = nlohmann::json::parse(def.parameter_schema, nullptr, false);
        // Empty text, whitespace or `{}` is "no schema stored" (instruction_param_schema.hpp, what
        // a definition authored without one holds): it has no say.
        if (def.parameter_schema.find_first_not_of(" \t\r\n") == std::string::npos ||
            (parsed.is_object() && parsed.empty()))
            continue;
        const bool usable = !parsed.is_discarded() && parsed.is_object();
        const nlohmann::json signature =
            usable ? parameter_signature(parsed) : nlohmann::json::object();
        const auto [it, first] = by_action.try_emplace(def.action);
        Seen& seen = it->second;
        if (first)
            seen.signature = signature;
        else if (seen.signature != signature)
            seen.agree = false;
        // Among equal parameter sets the smallest text is shown, whatever order they arrive in.
        if (usable && (seen.schema.empty() || def.parameter_schema < seen.schema))
            seen.schema = def.parameter_schema;
    }
    std::unordered_map<std::string, std::string> out;
    for (auto& [action, seen] : by_action)
        if (seen.agree && !seen.schema.empty())
            out.emplace(action, std::move(seen.schema));
    return out;
}

std::optional<std::unordered_map<std::string, std::string>>
hw_action_schemas_from_read(const std::vector<HwDefinitionSchema>& definitions) {
    if (definitions.size() > kHwDefinitionReadCap)
        return std::nullopt;
    return agreed_hw_action_schemas(definitions);
}

bool bad_hw_ident(std::string_view v) {
    constexpr std::size_t kIdentMax = 128;
    if (v.empty() || v.size() > kIdentMax)
        return true;
    return std::any_of(v.begin(), v.end(), [](unsigned char c) {
        return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                 c == '_' || c == '.' || c == '-');
    });
}

std::vector<HwActionRow> build_hw_action_rows(const std::vector<HwPluginActions>& plugins,
                                              std::string_view agent_os,
                                              const HwActionSources& sources,
                                              bool include_containment) {
    std::vector<HwActionRow> rows;
    bool definitions_readable = true;
    for (const auto& plugin : plugins) {
        std::unordered_map<std::string, std::string> schemas;
        if (sources.schema_fn && definitions_readable) {
            if (auto read = sources.schema_fn(plugin.name))
                schemas = std::move(*read);
            else
                definitions_readable = false;
        }
        const std::optional<std::string> manifest =
            sources.manifest_fn ? sources.manifest_fn(plugin.name) : std::nullopt;
        for (const auto& action : plugin.actions) {
            // Hidden with the rest of the containment UI: a Run button on the four
            // firewall containment actions (quarantine, release, quarantine_status,
            // quarantine_allow) is a quarantine control; firewall.state and firewall.rules
            // stay listed. REST, MCP and the Instructions page are unchanged.
            if (!include_containment &&
                yuzu::protective::is_firewall_control_plugin(plugin.name, action))
                continue;
            HwActionRow row;
            row.plugin = plugin.name;
            row.plugin_version = plugin.version;
            row.action = action;
            row.bad_ident = bad_hw_ident(plugin.name) || bad_hw_ident(action);
            if (sources.action_descriptions) {
                auto it = sources.action_descriptions->find(plugin.name + "." + action);
                if (it != sources.action_descriptions->end())
                    row.description = it->second;
            }
            if (!row.bad_ident && sources.classify_fn) {
                auto cap = sources.classify_fn(plugin.name, action);
                if (cap) row.cap = *cap;
                else row.ambiguous = cap.error() == ClassificationError::Ambiguous;
            }
            if (row.cap) {
                auto s_it = schemas.find(action);
                if (s_it != schemas.end())
                    row.form = parse_action_form_spec(s_it->second);
                // Parameter hints (round 2): the plugin-docs manifest's inputs[] +
                // captured example. Also supplies typed fields when this deployment's
                // store has no enabled definition for the action.
                if (manifest)
                    apply_manifest_hints(row.form, *manifest, action, agent_os);
            }
            rows.push_back(std::move(row));
        }
    }
    return rows;
}

std::optional<HwActionCatalogue> read_hw_action_catalogue(const std::string& agent_id,
                                                          const HwActionSources& sources,
                                                          const HwActionQuery& query) {
    if (!sources.actions_fn)
        return std::nullopt;
    // Declared before `used`: its schema_fn refers to this map.
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>> schemas;
    HwActionSources used = sources;
    if (!query.include_definition_parameters)
        used.schema_fn = nullptr;

    HwActionCatalogue out;
    auto plugins = used.actions_fn(agent_id);
    if (!plugins)
        return out; // offline: no definition was consulted, so none is reported as included
    if (!query.plugin.empty())
        std::erase_if(*plugins,
                      [&](const HwPluginActions& p) { return p.name != query.plugin; });

    // Every definition read happens before any row is built: the flag speaks for the whole answer,
    // so one failed read drops the definition parameters of every row, and no further read is made.
    out.definition_parameters_included = static_cast<bool>(used.schema_fn);
    if (used.schema_fn) {
        for (const auto& plugin : *plugins) {
            if (schemas.contains(plugin.name))
                continue;
            auto read = used.schema_fn(plugin.name);
            if (!read) {
                out.definition_parameters_included = false;
                break;
            }
            schemas.emplace(plugin.name, std::move(*read));
        }
    }
    if (out.definition_parameters_included)
        used.schema_fn = [&schemas](const std::string& plugin) {
            return schemas[plugin];
        };
    else
        used.schema_fn = nullptr;
    const std::string agent_os = used.agent_os_fn ? used.agent_os_fn(agent_id) : std::string{};
    out.rows = build_hw_action_rows(*plugins, agent_os, used, /*include_containment=*/true);
    return out;
}

nlohmann::json hw_action_catalogue_json(const std::string& agent_id,
                                        const HwActionCatalogue& catalogue) {
    nlohmann::json actions = nlohmann::json::array();
    if (catalogue.rows)
        for (const auto& row : *catalogue.rows)
            actions.push_back(row_json(row));
    return {
        {"agent_id", agent_id},
        {"state", catalogue.rows ? "ready" : "offline"},
        {"definition_parameters_included", catalogue.definition_parameters_included},
        {"actions", std::move(actions)},
    };
}

std::string hw_action_audit_detail(std::size_t rows) {
    return "actions catalogue: " + std::to_string(rows) + " rows";
}

bool may_read_hw_definition_parameters(
    const auth::Session& session,
    const std::function<bool(const std::string& username)>& holds_definition_read) {
    if (!session.token_scope_service.empty() || !holds_definition_read)
        return false;
    return holds_definition_read(session.username);
}

} // namespace yuzu::server
