/// @file test_hardware_actions_model.cpp
/// The pure action-catalogue model (hardware_actions_model.hpp): the row builder the Actions lens
/// shares with its twins, and the twins' JSON. No store, no HTTP.

#include "bundled_content.hpp" // kBundledDefinitions
#include "discover_routes.hpp" // plugin_docs_manifest
#include "hardware_actions_model.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>

#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

/// Providers over literals: `firewall.rules` and `demo.typed` / `demo.hinted` classify,
/// `demo.twice` is ambiguous, everything else is unclassified.
struct Fake {
    std::optional<std::vector<HwPluginActions>> plugins{std::vector<HwPluginActions>{
        {.name = "demo", .version = "2.1", .actions = {"typed", "hinted", "twice", "unknown"}},
        {.name = "firewall", .version = "1", .actions = {"rules", "quarantine"}}}};
    int schema_calls = 0;
    int failing_schema_call = 0; ///< 1-based call that answers "could not be read"; 0 = none
    int os_calls = 0;
    std::unordered_map<std::string, std::string> descriptions{{"demo.typed", "Typed action"}};

    HwActionSources sources() {
        HwActionSources src;
        src.actions_fn = [this](const std::string&) { return plugins; };
        src.agent_os_fn = [this](const std::string&) {
            ++os_calls;
            return std::string("darwin");
        };
        src.classify_fn = [](std::string_view plugin, std::string_view action)
            -> std::expected<CommandCapability, ClassificationError> {
            if (action == "twice")
                return std::unexpected(ClassificationError::Ambiguous);
            if (action == "unknown")
                return std::unexpected(ClassificationError::Unclassified);
            return CommandCapability{.plugin = plugin,
                                     .action = action,
                                     .dispatch_class = DispatchClass::Destructive,
                                     .mutability = Mutability::Irreversible,
                                     .securable = "Execution",
                                     .operation = authz::Operation::Execute,
                                     .risk_tier = authz::RiskTier::High,
                                     .execute_gate = ExecuteGate::AlwaysApproval};
        };
        src.schema_fn = [this](const std::string& plugin)
            -> std::optional<std::unordered_map<std::string, std::string>> {
            if (++schema_calls == failing_schema_call)
                return std::nullopt;
            std::unordered_map<std::string, std::string> out;
            if (plugin == "demo")
                out["typed"] =
                    R"({"type":"object","required":["mode"],"properties":{)"
                    R"("mode":{"type":"string","enum":["fast","full"],"default":"fast","description":"How"},)"
                    R"("limit":{"type":"integer"},"client_secret":{"type":"string","default":"hunter2"}}})";
            return out;
        };
        src.manifest_fn = [](const std::string& plugin) -> std::optional<std::string> {
            if (plugin != "demo")
                return std::nullopt;
            return std::string(
                R"({"actions":[{"action":"hinted","definition_ids":["demo.hinted"]}],)"
                R"("inputs":[{"definition_id":"demo.hinted","name":"path","type":"string",)"
                R"("required":true,"description":"Where"}],)"
                R"("samples":{"linux":{"actions":[{"action":"hinted","params":"path=/var"}]},)"
                R"("macos":{"actions":[{"action":"hinted","params":"path=/Users"}]}}})");
        };
        src.action_descriptions = &descriptions;
        return src;
    }
};

/// The action object `plugin.action`; fails the test when it is absent.
nlohmann::json action_of(const nlohmann::json& data, const std::string& plugin,
                         const std::string& action) {
    for (const auto& a : data.at("actions"))
        if (a.at("plugin") == plugin && a.at("action") == action)
            return a;
    FAIL("no action " << plugin << "." << action);
    return {};
}

nlohmann::json read(Fake& f, const HwActionQuery& q) {
    const auto catalogue = read_hw_action_catalogue("agent-1", f.sources(), q);
    REQUIRE(catalogue.has_value());
    return hw_action_catalogue_json("agent-1", *catalogue);
}

} // namespace

TEST_CASE("hw actions model: a classified action carries its classification and typed parameters",
          "[hardware][actions]") {
    Fake f;
    const auto data = read(f, {.include_definition_parameters = true});
    CHECK(data.at("agent_id") == "agent-1");
    CHECK(data.at("state") == "ready");
    CHECK(data.at("definition_parameters_included") == true);

    const auto typed = action_of(data, "demo", "typed");
    CHECK(typed.at("plugin_version") == "2.1");
    CHECK(typed.at("description") == "Typed action");
    CHECK(typed.at("dispatchable") == true);
    CHECK(typed.at("classification") == nlohmann::json{{"dispatch_class", "Destructive"},
                                                       {"mutability", "Irreversible"},
                                                       {"securable", "Execution"},
                                                       {"operation", "Execute"},
                                                       {"risk_tier", "High"},
                                                       {"execute_gate", "AlwaysApproval"}});
    CHECK(typed.at("example").is_null());

    nlohmann::json by_name = nlohmann::json::object();
    for (const auto& p : typed.at("parameters"))
        by_name[p.at("name").get<std::string>()] = p;
    REQUIRE(by_name.size() == 3);
    CHECK(by_name.at("mode") == nlohmann::json{{"name", "mode"},
                                               {"type", "string"},
                                               {"description", "How"},
                                               {"required", true},
                                               {"sensitive", false},
                                               {"default", "fast"},
                                               {"enum", {"fast", "full"}}});
    CHECK(by_name.at("limit").at("type") == "integer");
    CHECK(by_name.at("limit").at("default").is_null());
    CHECK(by_name.at("limit").at("enum") == nlohmann::json::array());
    CHECK(by_name.at("client_secret").at("sensitive") == true);
    // A sensitive parameter's default is never served.
    CHECK(by_name.at("client_secret").at("default").is_null());
    CHECK(data.dump().find("hunter2") == std::string::npos);
}

TEST_CASE("hw actions model: bundled int32 and int64 parameters are published as integers",
          "[hardware][actions]") {
    const bool wide = GENERATE(false, true); // int32, then int64
    const std::string definition_id =
        wide ? "server.inventory.query" : "device.agent_logging.get_log";
    const std::string parameter = wide ? "since" : "lines";
    std::string schema;
    for (const auto& raw : kBundledDefinitions) {
        const auto envelope = nlohmann::json::parse(raw);
        if (envelope.at("id") == definition_id)
            schema = envelope.at("parameter_schema").get<std::string>();
    }
    INFO(definition_id << " " << schema);
    const auto declared =
        nlohmann::json::parse(schema).at("properties").at(parameter).at("type").get<std::string>();
    CHECK(declared == (wide ? "int64" : "int32")); // still the spelling under test

    const auto form = parse_action_form_spec(schema);
    const auto field = std::find_if(form.fields.begin(), form.fields.end(),
                                    [&](const ActionFormField& f) { return f.name == parameter; });
    REQUIRE(field != form.fields.end());
    CHECK(field->kind == ActionFormField::Kind::Integer);
}

TEST_CASE("hw actions model: one failed definition read drops them all and stops the reads",
          "[hardware][actions]") {
    Fake f;
    f.plugins = std::vector<HwPluginActions>{
        {.name = "demo", .version = "1", .actions = {"typed", "hinted"}},
        {.name = "b", .version = "1", .actions = {"x"}},
        {.name = "c", .version = "1", .actions = {"x"}},
        {.name = "d", .version = "1", .actions = {"x"}}};
    f.failing_schema_call = 3;

    const auto data = read(f, {.include_definition_parameters = true});
    CHECK(f.schema_calls == 3); // the fourth plugin is never asked
    CHECK(data.at("definition_parameters_included") == false);
    // demo was read before the failure, and its definition parameters are dropped too.
    CHECK(action_of(data, "demo", "typed").at("parameters") == nlohmann::json::array());
    CHECK(action_of(data, "demo", "hinted").at("parameters").size() == 1);
    CHECK(data.at("actions").size() == 5);

    // The lens builds rows as it reads: what was read stays, and nothing is asked after a failure.
    f.schema_calls = 0;
    f.failing_schema_call = 2;
    const auto rows = build_hw_action_rows(*f.plugins, "linux", f.sources(),
                                           /*include_containment=*/true);
    CHECK(f.schema_calls == 2);
    REQUIRE(rows.size() == 5);
    CHECK(rows[0].form.fields.size() == 3);
}

TEST_CASE("hw actions model: manifest hints supply parameters and the example for the device OS",
          "[hardware][actions]") {
    Fake f;
    const auto hinted = action_of(read(f, {.include_definition_parameters = true}), "demo", "hinted");
    REQUIRE(hinted.at("parameters").size() == 1);
    CHECK(hinted.at("parameters")[0].at("name") == "path");
    CHECK(hinted.at("parameters")[0].at("required") == true);
    // "darwin" reads the manifest's macos sample.
    CHECK(hinted.at("example") == "path=/Users");
}

TEST_CASE("hw actions model: without definition parameters the schema provider is never called",
          "[hardware][actions]") {
    Fake f;
    const auto data = read(f, {.include_definition_parameters = false});
    CHECK(f.schema_calls == 0);
    CHECK(data.at("definition_parameters_included") == false);
    // The definition-derived fields are gone, the build-embedded manifest hints stay.
    CHECK(action_of(data, "demo", "typed").at("parameters") == nlohmann::json::array());
    CHECK(action_of(data, "demo", "hinted").at("parameters").size() == 1);
}

TEST_CASE("hw actions model: unclassified, ambiguous and bad names are listed but not dispatchable",
          "[hardware][actions]") {
    Fake f;
    f.plugins = std::vector<HwPluginActions>{
        {.name = "demo", .version = "1", .actions = {"twice", "unknown", "bad name"}}};
    const auto rows = build_hw_action_rows(*f.plugins, "linux", f.sources(),
                                           /*include_containment=*/true);
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].ambiguous);
    CHECK_FALSE(rows[1].ambiguous);
    CHECK(rows[2].bad_ident);
    CHECK_FALSE(rows[2].cap.has_value());

    const auto data = read(f, {.include_definition_parameters = true});
    for (const auto& a : data.at("actions")) {
        CHECK(a.at("dispatchable") == false);
        CHECK(a.at("classification").is_null());
        CHECK(a.at("parameters") == nlohmann::json::array());
        CHECK(a.at("example").is_null());
    }
}

TEST_CASE("hw actions model: the twins list containment actions, the lens can leave them out",
          "[hardware][actions]") {
    Fake f;
    const auto data = read(f, {});
    CHECK(action_of(data, "firewall", "quarantine").at("dispatchable") == true);

    const auto lens_rows =
        build_hw_action_rows(*f.plugins, "linux", f.sources(), /*include_containment=*/false);
    for (const auto& row : lens_rows)
        CHECK_FALSE((row.plugin == "firewall" && row.action == "quarantine"));
    CHECK(lens_rows.size() == 5);
}

TEST_CASE("hw actions model: the plugin filter is an exact name", "[hardware][actions]") {
    Fake f;
    const auto only = read(f, {.plugin = "firewall"});
    REQUIRE(only.at("actions").size() == 2);
    for (const auto& a : only.at("actions"))
        CHECK(a.at("plugin") == "firewall");

    const auto none = read(f, {.plugin = "fire"});
    CHECK(none.at("state") == "ready");
    CHECK(none.at("actions") == nlohmann::json::array());
}

TEST_CASE("hw actions model: offline is an explicit state, unwired is no answer",
          "[hardware][actions]") {
    Fake f;
    f.plugins = std::nullopt;
    const auto data = read(f, {.include_definition_parameters = true});
    CHECK(data.at("state") == "offline");
    CHECK(data.at("actions") == nlohmann::json::array());
    // Nothing was consulted, so nothing is reported as included.
    CHECK(data.at("definition_parameters_included") == false);
    CHECK(f.schema_calls == 0);
    CHECK(f.os_calls == 0); // no identity read for a device with no session

    CHECK_FALSE(read_hw_action_catalogue("agent-1", HwActionSources{}, {}).has_value());
}

TEST_CASE("hw actions model: definition parameters need the grant and no service scope",
          "[hardware][actions]") {
    auth::Session session;
    session.username = "alice";
    std::string asked;
    const auto holds = [&asked](const std::string& user) {
        asked = user;
        return true;
    };
    CHECK(may_read_hw_definition_parameters(session, holds));
    CHECK(asked == "alice");
    CHECK_FALSE(may_read_hw_definition_parameters(session,
                                                  [](const std::string&) { return false; }));
    CHECK_FALSE(may_read_hw_definition_parameters(session, nullptr));

    session.token_scope_service = "payments";
    CHECK_FALSE(may_read_hw_definition_parameters(session, holds));
}

namespace {

const ActionFormField& field_named(const ActionFormSpec& form, const std::string& name) {
    for (const auto& f : form.fields)
        if (f.name == name)
            return f;
    FAIL("no field " << name);
    return form.fields.front();
}

/// A definition of `action` whose schema has one parameter `p` with the given body.
HwDefinitionSchema one_param(const std::string& action, const std::string& body,
                             const std::string& required = "") {
    return {action, R"({"type":"object",)" + (required.empty() ? std::string{} : required + ",") +
                        R"("properties":{"p":)" + body + "}}"};
}

} // namespace

TEST_CASE("hw actions model: definitions that agree on parameters are used, in any order",
          "[hardware][actions]") {
    // Key order and descriptions differ; names, types, required, default and enum do not.
    const HwDefinitionSchema first{
        "a", R"({"type":"object","required":["p"],"properties":{"p":{"type":"string",)"
             R"("default":"x","enum":["x","y"],"description":"one"}}})"};
    const HwDefinitionSchema second{
        "a", R"({"properties":{"p":{"description":"two","enum":["x","y"],"default":"x",)"
             R"("type":"string"}},"required":["p"],"type":"object"})"};
    const auto forward = agreed_hw_action_schemas({first, second});
    const auto backward = agreed_hw_action_schemas({second, first});
    REQUIRE(forward.contains("a"));
    CHECK(forward == backward);
    CHECK(
        (forward.at("a") == first.parameter_schema || forward.at("a") == second.parameter_schema));

    // No parameters, spelled two ways, is agreement too.
    CHECK(agreed_hw_action_schemas({{"a", "{}"}, {"a", R"({"type":"object","properties":{}})"}})
              .contains("a"));
}

TEST_CASE("hw actions model: any difference between definitions drops the action",
          "[hardware][actions]") {
    const auto base = one_param("a", R"({"type":"string","default":"x","enum":["x","y"]})");
    const HwDefinitionSchema other = GENERATE_COPY(
        HwDefinitionSchema{"a",
                           R"({"type":"object","properties":{"q":{"type":"string"}}})"}, // name
        one_param("a", R"({"type":"int32","default":"x","enum":["x","y"]})"),            // type
        one_param("a", R"({"type":"string","default":"x","enum":["x","y"]})",
                  R"("required":["p"])"),                                      // required
        one_param("a", R"({"type":"string","default":"y","enum":["x","y"]})"), // default
        one_param("a", R"({"type":"string","default":"x","enum":["x"]})"),     // enum
        one_param("a", R"({"type":"string","default":"x","validation":{"enum":["x"]}})"),
        one_param("a", R"({"type":"string","default":"x","enum":["x","y"],"required":true})"),
        one_param("a", R"({"type":"string","default":"x","enum":["z"],)"
                       R"("validation":{"enum":["x","y"]}})"), // the flat enum is the one read
        HwDefinitionSchema{"a", R"({"type":"object"})"},       // declares no parameters
        HwDefinitionSchema{"a", "not json"});
    INFO(other.parameter_schema);
    const auto unrelated = one_param("b", R"({"type":"string"})");
    for (const auto& order :
         {std::vector{base, other, unrelated}, std::vector{other, base, unrelated},
          std::vector{base, other, base, unrelated}}) {
        const auto agreed = agreed_hw_action_schemas(order);
        CHECK_FALSE(agreed.contains("a"));
        CHECK(agreed.contains("b"));
    }
}

TEST_CASE("hw actions model: two spellings of one constraint agree", "[hardware][actions]") {
    const auto agree = [](const HwDefinitionSchema& a, const HwDefinitionSchema& b) {
        return agreed_hw_action_schemas({a, b}).contains("a") &&
               agreed_hw_action_schemas({b, a}).contains("a");
    };
    const auto flat = one_param("a", R"({"type":"string","enum":["x","y"]})");
    const auto nested = one_param("a", R"({"type":"string","validation":{"enum":["x","y"]}})");
    CHECK(agree(flat, nested));
    CHECK(agree(flat, one_param("a", R"({"type":"string","enum":["x","y"],)"
                                     R"("validation":{"enum":["z"]}})")));
    CHECK_FALSE(agree(nested, one_param("a", R"({"type":"string","validation":{"enum":["x"]}})")));
    // `default` is read flat only, as the execute validator accepts it.
    CHECK(agree(one_param("a", R"({"type":"string"})"),
                one_param("a", R"({"type":"string","validation":{"default":"y"}})")));
    CHECK(agree(one_param("a", R"({"type":"string"})", R"("required":["p"])"),
                one_param("a", R"({"type":"string","required":true})")));
}

TEST_CASE("hw actions model: a definition with no stored schema has no say",
          "[hardware][actions]") {
    const auto base = one_param("a", R"({"type":"string","default":"x"})");
    const std::string blank = GENERATE(as<std::string>{}, "", "{}", " { } ", " \n\t");
    INFO('[' << blank << ']');
    const HwDefinitionSchema other{"a", blank};
    for (const auto& order : {std::vector{base, other}, std::vector{other, base}}) {
        const auto agreed = agreed_hw_action_schemas(order);
        REQUIRE(agreed.contains("a"));
        CHECK(agreed.at("a") == base.parameter_schema);
    }
    CHECK_FALSE(agreed_hw_action_schemas({other}).contains("a"));
}

TEST_CASE("hw actions model: more definitions than the cap are not compared",
          "[hardware][actions]") {
    std::vector<HwDefinitionSchema> read(kHwDefinitionReadCap,
                                         one_param("a", R"({"type":"string"})"));
    const auto within = hw_action_schemas_from_read(read);
    REQUIRE(within.has_value());
    CHECK(within->contains("a"));
    read.push_back(read.front());
    CHECK_FALSE(hw_action_schemas_from_read(read).has_value());
}

TEST_CASE("hw actions model: a definition form reads a nested enum and inline required",
          "[hardware][actions]") {
    const auto form = parse_action_form_spec(
        R"({"type":"object","required":["a"],"properties":{)"
        R"("a":{"type":"string","validation":{"enum":["x","y"],"default":"y"}},)" // not a default
        R"("b":{"type":"string","enum":["f"],"default":"f","validation":{"enum":["n"],"default":"n"}},)"
        R"("c":{"type":"string","required":true},)"
        R"("d":{"type":"string","required":false}}})");
    const auto& a = field_named(form, "a");
    CHECK(a.kind == ActionFormField::Kind::Enum);
    CHECK(a.enum_values == std::vector<std::string>{"x", "y"});
    CHECK(a.default_value.empty());
    CHECK(a.required);
    const auto& b = field_named(form, "b");
    CHECK(b.enum_values == std::vector<std::string>{"f"});
    CHECK(b.default_value == "f");
    CHECK_FALSE(b.required);
    CHECK(field_named(form, "c").required);
    CHECK_FALSE(field_named(form, "d").required);
}

TEST_CASE("hw actions model: bundled nested enums are published as choices",
          "[hardware][actions]") {
    const auto [id, name, values] =
        GENERATE(table<std::string, std::string, std::vector<std::string>>(
            {{"device.filesystem.file_hash", "algorithm", {"sha256", "sha1"}},
             {"security.firewall.quarantine_allow", "op", {"add", "remove"}},
             {"windows.rdp.set_state", "state", {"enable", "disable"}}}));
    INFO(id);
    std::string schema;
    for (const auto& raw : kBundledDefinitions) {
        const auto envelope = nlohmann::json::parse(raw);
        if (envelope.value("id", "") == id)
            schema = envelope.value("parameter_schema", "");
    }
    const auto form = parse_action_form_spec(schema);
    const auto& f = field_named(form, name);
    CHECK(f.kind == ActionFormField::Kind::Enum);
    CHECK(f.enum_values == values);
}

TEST_CASE("hw actions model: an echo.sql-shaped family shows the manifest inputs",
          "[hardware][actions]") {
    const std::vector<HwDefinitionSchema> family{
        {"sql", R"({"type":"object","required":["sql"],"properties":{"sql":{"type":"string"}}})"},
        {"sql", R"({"type":"object","required":["sql"],"properties":{"sql":{"type":"string",)"
                R"("default":"SELECT 1"}}})"},
        {"sql", R"({"type":"object","required":["sql"],"properties":{"sql":{"type":"string",)"
                R"("default":"SELECT 2"}}})"}};
    HwActionSources src;
    src.actions_fn = [](const std::string&) {
        return std::optional{
            std::vector<HwPluginActions>{{.name = "echo", .version = "1", .actions = {"sql"}}}};
    };
    src.classify_fn =
        [](std::string_view plugin,
           std::string_view action) -> std::expected<CommandCapability, ClassificationError> {
        return CommandCapability{.plugin = plugin, .action = action};
    };
    src.schema_fn = [&family](const std::string&) {
        return agreed_hw_action_schemas(family);
    };
    src.manifest_fn = [](const std::string&) -> std::optional<std::string> {
        return std::string(R"({"actions":[{"action":"sql","definition_ids":["d"]}],)"
                           R"("inputs":[{"definition_id":"d","name":"sql","type":"string",)"
                           R"("required":true,"description":"From the manifest"}]})");
    };

    const auto catalogue =
        read_hw_action_catalogue("agent-1", src, {.include_definition_parameters = true});
    REQUIRE(catalogue.has_value());
    CHECK(catalogue->definition_parameters_included); // the read succeeded
    const auto data = hw_action_catalogue_json("agent-1", *catalogue);
    const auto parameters = action_of(data, "echo", "sql").at("parameters");
    REQUIRE(parameters.size() == 1);
    CHECK(parameters[0].at("description") == "From the manifest");
    CHECK(parameters[0].at("default").is_null());
}

TEST_CASE("hw actions model: the bundled actions whose definitions disagree have manifest inputs",
          "[hardware][actions]") {
    const auto [plugin, action] =
        GENERATE(table<std::string, std::string>({{"echo", "sql"},
                                                  {"filesystem", "get_version_info"},
                                                  {"filesystem", "replace"},
                                                  {"windows_updates", "patch_connectivity"}}));
    INFO(plugin << "." << action);
    std::vector<HwDefinitionSchema> definitions;
    for (const auto& raw : kBundledDefinitions) {
        const auto envelope = nlohmann::json::parse(raw);
        if (envelope.value("plugin", "") == plugin && envelope.value("action", "") == action)
            definitions.push_back({action, envelope.value("parameter_schema", "{}")});
    }
    REQUIRE(definitions.size() >= 2);
    CHECK_FALSE(agreed_hw_action_schemas(definitions).contains(action));

    const auto* manifest = plugin_docs_manifest(plugin);
    REQUIRE(manifest != nullptr);
    ActionFormSpec form;
    apply_manifest_hints(form, manifest->json, action, "linux");
    CHECK_FALSE(form.fields.empty());
}

namespace {

// One input `p` declared by several definitions of action `x`; each row is a JSON object body.
ActionFormSpec merged_form(const std::vector<std::string>& rows) {
    std::string ids;
    std::string inputs;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const std::string id = "d" + std::to_string(i);
        ids += (i ? "," : "") + ("\"" + id + "\"");
        inputs += std::string(i ? "," : "") + R"({"definition_id":")" + id + R"(","name":"p",)" +
                  rows[i] + "}";
    }
    ActionFormSpec form;
    apply_manifest_hints(form,
                         R"({"actions":[{"action":"x","definition_ids":[)" + ids +
                             R"(]}],"inputs":[)" + inputs + "]}",
                         "x", "linux");
    REQUIRE(form.inputs.size() == 1);
    REQUIRE(form.fields.size() == 1);
    return form;
}

ActionFormSpec bundled_manifest_form(const std::string& plugin, const std::string& action) {
    const auto* manifest = plugin_docs_manifest(plugin);
    REQUIRE(manifest != nullptr);
    ActionFormSpec form;
    apply_manifest_hints(form, manifest->json, action, "linux");
    return form;
}

} // namespace

// The registry plugin reads a missing `name` as the key's default value, and Run refuses a blank
// required field. So `name` is optional for the reads and required for the writes, whether the form
// comes from the bundled definition or from the plugin's documented inputs.
TEST_CASE("hw actions model: registry reads allow a blank value name, registry writes do not",
          "[hardware][actions]") {
    const auto [action, required] =
        GENERATE(table<std::string, bool>({{"get_value", false},
                                           {"get_user_value", false},
                                           {"set_value", true},
                                           {"delete_value", true},
                                           {"set_user_value", true},
                                           {"delete_user_value", true}}));
    INFO(action);
    std::vector<HwDefinitionSchema> definitions;
    for (const auto& raw : kBundledDefinitions) {
        const auto envelope = nlohmann::json::parse(raw);
        if (envelope.value("plugin", "") == "registry" && envelope.value("action", "") == action)
            definitions.push_back({action, envelope.value("parameter_schema", "{}")});
    }
    const auto schemas = agreed_hw_action_schemas(definitions);
    REQUIRE(schemas.contains(action));

    CHECK(field_named(parse_action_form_spec(schemas.at(action)), "name").required == required);
    CHECK(field_named(bundled_manifest_form("registry", action), "name").required == required);
}

TEST_CASE("hw actions model: manifest rows that agree keep default, required and enum",
          "[hardware][actions]") {
    const std::string row =
        R"("type":"string","required":true,"default":"a","constraints":{"enum":["a","b"]})";
    const auto form = merged_form({row, row});
    CHECK(form.fields[0].default_value == "a");
    CHECK(form.fields[0].required);
    CHECK(form.fields[0].kind == ActionFormField::Kind::Enum);
    CHECK(form.fields[0].enum_values == std::vector<std::string>{"a", "b"});
}

TEST_CASE("hw actions model: manifest rows that differ give no default, required or enum",
          "[hardware][actions]") {
    const std::string base =
        R"("type":"string","required":true,"default":"a","constraints":{"enum":["a","b"],"maxLength":4})";
    const std::string other = GENERATE(
        as<std::string>{},
        R"("type":"string","required":false,"default":"b","constraints":{"enum":["a","c"],"maxLength":4})",
        R"("type":"string","required":false,"default":null,"constraints":null)",
        R"("type":"string")");
    INFO(other);
    for (const auto& rows : {std::vector{base, other}, std::vector{other, base}}) {
        const auto form = merged_form(rows);
        CHECK(form.fields[0].default_value.empty());
        CHECK(form.inputs[0].default_value.empty());
        CHECK_FALSE(form.fields[0].required);
        CHECK(form.fields[0].kind == ActionFormField::Kind::Text);
        CHECK(form.fields[0].enum_values.empty());
        CHECK(form.inputs[0].constraints.find("enum") == std::string::npos);
    }
}

TEST_CASE("hw actions model: a manifest enum that is not a list of strings stays a text field",
          "[hardware][actions]") {
    const std::string row =
        GENERATE(as<std::string>{}, R"("type":"string","constraints":{"enum":[]})",
                 R"("type":"string","constraints":{"enum":["a",1]})",
                 R"("type":"string","constraints":{"enum":"a,b"})",
                 R"("type":"int32","constraints":{"enum":["1","2"]})");
    INFO(row);
    CHECK(merged_form({row}).fields[0].kind != ActionFormField::Kind::Enum);
}

TEST_CASE("hw actions model: the bundled echo manifest gives sql no default",
          "[hardware][actions]") {
    const auto form = bundled_manifest_form("echo", "sql");
    CHECK(field_named(form, "sql").default_value.empty());
    CHECK(field_named(form, "sql").required);
    REQUIRE(form.inputs.size() == 1);
    CHECK(form.inputs[0].default_value.empty());
}

TEST_CASE("hw actions model: the bundled filesystem.replace fallback keeps its dropdowns",
          "[hardware][actions]") {
    const auto form = bundled_manifest_form("filesystem", "replace");
    for (const auto& [name, fallback] : std::vector<std::pair<std::string, std::string>>{
             {"regex", "false"}, {"case_sensitive", "true"}, {"dry_run", "false"}}) {
        INFO(name);
        const auto& f = field_named(form, name);
        CHECK(f.kind == ActionFormField::Kind::Enum);
        CHECK(f.enum_values == std::vector<std::string>{"true", "false"});
        CHECK(f.default_value == fallback);
    }
    CHECK_FALSE(field_named(form, "replacement").required);
}

TEST_CASE("hw actions model: manifest rows that differ only in type give a text field",
          "[hardware][actions]") {
    const std::string as_int = R"("type":"int32","constraints":{"maxLength":4})";
    const std::string as_text = R"("type":"string","constraints":{"maxLength":4})";
    for (const auto& rows : {std::vector{as_int, as_text}, std::vector{as_text, as_int}}) {
        const auto form = merged_form(rows);
        CHECK(form.inputs[0].type.empty());
        CHECK(form.fields[0].kind == ActionFormField::Kind::Text);
        CHECK(form.inputs[0].constraints == R"({"maxLength":4})"); // shared by both
    }
    CHECK(merged_form({R"("type":"array","constraints":{"enum":["a"]})"}).fields[0].kind ==
          ActionFormField::Kind::Text);
}

TEST_CASE("hw actions model: a manifest description shows only when every row agrees",
          "[hardware][actions]") {
    const std::string one = R"("type":"string","description":"one")";
    CHECK(merged_form({one, one}).fields[0].description == "one");
    CHECK(
        merged_form({one, R"("type":"string","description":"two")"}).fields[0].description.empty());
    CHECK(merged_form({one, R"("type":"string")"}).inputs[0].description.empty());

    const auto echo = bundled_manifest_form("echo", "sql");
    CHECK(field_named(echo, "sql").description.empty());
}

TEST_CASE("hw actions model: an input some definitions do not declare is optional with no default",
          "[hardware][actions]") {
    ActionFormSpec form;
    apply_manifest_hints(
        form,
        R"({"actions":[{"action":"x","definition_ids":["d0","d1"]}],"inputs":[)"
        R"({"definition_id":"d0","name":"p","type":"string","required":true,"default":"a"}]})",
        "x", "linux");
    REQUIRE(form.fields.size() == 1);
    CHECK_FALSE(form.fields[0].required);
    CHECK(form.fields[0].default_value.empty());
}
