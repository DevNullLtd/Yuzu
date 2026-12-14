#pragma once

/// @file hardware_actions_model.hpp
/// PURE model of a device's action catalogue: every `plugin.action` a connected agent reports,
/// with its capability classification and parameter hints. No httplib, no store types.
///
/// ONE row builder for the three surfaces that show it, so they cannot disagree: the Actions lens
/// (`/fragments/hardware/ci/actions`), `GET /api/v1/hardware/{id}/actions` and the MCP tool
/// `list_device_actions`. Authorization is the CALLER's job: nothing here gates, audits or
/// decides who may see a device. Listing an action never runs one.

#include "command_capability.hpp"   // CommandCapability, ClassificationError
#include "hardware_action_form.hpp" // ActionFormSpec

#include <yuzu/server/auth.hpp> // auth::Session

#include <nlohmann/json.hpp>

#include <cstddef>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace yuzu::server {

/// One plugin's advertised actions, as reported by a connected agent: a light mirror of
/// `AgentRegistry::PluginMeta` that keeps gRPC/registry headers out of this header (only the
/// wiring in server.cpp touches `AgentRegistry` directly).
struct HwPluginActions {
    std::string name;
    std::string version;
    std::vector<std::string> actions;
};

/// One row of the catalogue. `cap` is `nullopt` when `plugin.action` fails
/// `CommandCapabilityRegistry::classify` (Unclassified, not in the compile-time catalogue, or
/// Ambiguous, two fragments claiming the same pair) or either name is one `bad_hw_ident` refuses.
/// POST /api/command would 400 each case, so the lens renders the row disabled and the twins
/// report `dispatchable: false`, a null `classification` and no parameters.
struct HwActionRow {
    std::string plugin;
    std::string action;
    std::string description;
    std::optional<CommandCapability> cap;
    bool ambiguous{false};
    bool bad_ident{false};
    ActionFormSpec form;
    std::string plugin_version;
};

/// One connected agent's advertised plugins/actions: `nullopt` when the agent has no live session
/// (actions are dispatch-to-a-connected-agent only, unlike the CI record which is
/// offline-survivable).
using HwActionsFn =
    std::function<std::optional<std::vector<HwPluginActions>>(const std::string& agent_id)>;

/// The device's reported OS, "" when unknown. Only chooses which captured example is shown.
using HwAgentOsFn = std::function<std::string(const std::string& agent_id)>;

using HwClassifyFn = std::function<std::expected<CommandCapability, ClassificationError>(
    std::string_view plugin, std::string_view action)>;

/// One enabled `InstructionDefinition` as the catalogue reads it.
struct HwDefinitionSchema {
    std::string action;
    std::string parameter_schema;
};

/// The `parameter_schema` to show per action, from ONE plugin's enabled definitions.
///
/// An action whose definitions disagree on parameters has no entry, so its form comes from the
/// plugin's own manifest inputs: no definition's parameters or defaults are picked over another's.
/// Disagreeing means any difference in the parameter names, or in a parameter's type, required
/// flag, default or enum. A definition with no schema stored (empty text, whitespace or `{}`) has
/// no say; an object schema that declares no parameters (`{"type":"object"}`) differs from one
/// with some. Key order, descriptions and other keywords do not count. The answer does not depend
/// on the input order. Other text that is not a JSON object counts as no parameters and is never
/// returned.
///
/// `GET /api/v1/discover/plugins` does not use this: it joins definitions its own way.
[[nodiscard]] std::unordered_map<std::string, std::string>
agreed_hw_action_schemas(const std::vector<HwDefinitionSchema>& definitions);

/// The most enabled definitions of one plugin the catalogue compares.
inline constexpr std::size_t kHwDefinitionReadCap = 500;

/// `agreed_hw_action_schemas` of one plugin's definition read, which asks for one more than the
/// cap: past it the answer is nullopt, so a partial set is never compared.
[[nodiscard]] std::optional<std::unordered_map<std::string, std::string>>
hw_action_schemas_from_read(const std::vector<HwDefinitionSchema>& definitions);

/// `agreed_hw_action_schemas` of the enabled definitions for one plugin, keyed by action name.
/// An action with no entry falls back to the manifest hints. nullopt = the definitions could not
/// be read (no store, a failed query, or more than kHwDefinitionReadCap of them), which is not
/// the same as a plugin with none.
using HwSchemaFn = std::function<std::optional<std::unordered_map<std::string, std::string>>(
    const std::string& plugin)>;

/// One plugin's pre-serialised plugin-docs manifest JSON (`plugin_docs_manifest`), nullopt when
/// no manifest documents that plugin.
using HwManifestFn = std::function<std::optional<std::string>(const std::string& plugin)>;

/// May this session be shown parameters derived from an instruction definition? The twins' rule:
/// production wires ONE closure over `may_read_hw_definition_parameters` for both of them.
using HwDefinitionReadFn = std::function<bool(const auth::Session&)>;

/// The providers the catalogue is built from. Every member may be empty; an empty provider
/// contributes nothing (an empty `actions_fn` makes `read_hw_action_catalogue` answer nullopt).
struct HwActionSources {
    HwActionsFn actions_fn;
    HwAgentOsFn agent_os_fn;
    HwClassifyFn classify_fn;
    HwSchemaFn schema_fn;
    HwManifestFn manifest_fn;
    const std::unordered_map<std::string, std::string>* action_descriptions{nullptr};
};

/// A plugin or action name POST /api/command would refuse before dispatch: empty, over 128 bytes,
/// or outside `[A-Za-z0-9_.-]`. Same accepted-character set and length cap as
/// command_routes.cpp's bad_ident (that copy has internal linkage).
[[nodiscard]] bool bad_hw_ident(std::string_view v);

/// The rows, in the agent's reported order. `include_containment == false` leaves out the four
/// firewall containment actions (the lens does so while the containment UI is hidden); the twins
/// pass true and list every action. After the first `schema_fn` call that answers nullopt no
/// further call is made (each can wait on a saturated pool), and that plugin and the ones after it
/// take their parameters from the manifest.
[[nodiscard]] std::vector<HwActionRow>
build_hw_action_rows(const std::vector<HwPluginActions>& plugins, std::string_view agent_os,
                     const HwActionSources& sources, bool include_containment);

/// What the twins were asked for.
struct HwActionQuery {
    std::string plugin; ///< exact plugin name; "" = every plugin
    /// False: `schema_fn` is never called and the parameters come from the manifest alone. Decide
    /// it with `may_read_hw_definition_parameters`.
    bool include_definition_parameters{false};
};

/// The twins' answer for one device.
struct HwActionCatalogue {
    std::optional<std::vector<HwActionRow>> rows; ///< nullopt = the agent has no live session
    /// False when the caller may not see definition-derived parameters, when any definition read
    /// of this request failed (then NO row carries them), and for an offline device (nothing was
    /// consulted). It stays true for an action whose definitions disagree: that row shows the
    /// plugin's own inputs (`agreed_hw_action_schemas`).
    bool definition_parameters_included{false};
};

/// The twins' whole read: every action, containment included. nullopt = `actions_fn` is not
/// wired (the caller answers "unavailable", never "offline" and never an empty list).
[[nodiscard]] std::optional<HwActionCatalogue>
read_hw_action_catalogue(const std::string& agent_id, const HwActionSources& sources,
                         const HwActionQuery& query);

/// `{agent_id, state: "ready"|"offline", definition_parameters_included, actions[]}`, the `data`
/// of the REST envelope and the MCP tool's structured result. An offline device is
/// `state: "offline"` with an empty `actions`. Device-supplied strings are carried as they are:
/// serialise with `error_handler_t::replace`.
[[nodiscard]] nlohmann::json hw_action_catalogue_json(const std::string& agent_id,
                                                      const HwActionCatalogue& catalogue);

/// The detail of the `hardware.actions.view` audit row, without the surface marker.
[[nodiscard]] std::string hw_action_audit_detail(std::size_t rows);

/// May this session see parameters derived from an `InstructionDefinition`? The soft, audit-free
/// `InstructionDefinition:Read` check `GET /api/v1/discover/plugins` makes (`holds_definition_read`
/// is that RBAC read, by username). A service-scoped session never may: that route refuses one
/// outright, so it holds no such read there. An empty check answers false.
[[nodiscard]] bool may_read_hw_definition_parameters(
    const auth::Session& session,
    const std::function<bool(const std::string& username)>& holds_definition_read);

} // namespace yuzu::server
