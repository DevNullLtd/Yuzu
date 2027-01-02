#pragma once

/// @file plugin_config_routes.hpp
/// REST surface for the plugin config/secret plane + kill switch (PR1.5b):
/// `/api/v1/plugin-config/*`. A thin HTTP mapping over `PluginConfigStore` —
/// grammar/validation lives in `plugin_config_parsers.hpp`; the store owns
/// persistence and the fail-closed kill-switch decision; this file only
/// gates on RBAC, translates HTTP <-> store calls, and emits the mutation
/// audit trail via `rest_audit.hpp`'s `emit_behavioral_audit` (503-on-audit-
/// failure — the same posture every other REST JSON route in this codebase
/// follows for a behavioural/security mutation).
///
/// NAMESPACE NOTE for the integrator (p14): `register_plugin_config_routes`
/// and `Deps` live in `yuzu::server::plugin_config` (NOT bare
/// `yuzu::server`) — `struct Deps` is a name several other route modules
/// also use (`WorkflowRoutes::Deps`, `PreflightRunner::Deps`, ...), and
/// every one of those is a MEMBER of an enclosing class, so it never
/// collides at namespace scope. This module is a free function (per this
/// package's spec), not a class, so it earns its own leaf namespace instead
/// of claiming the bare `yuzu::server::Deps` name. The call shape is exactly
/// `yuzu::server::plugin_config::register_plugin_config_routes(sink,
/// yuzu::server::plugin_config::Deps{...})` — every field type is otherwise
/// identical to `DexRoutes::register_routes`'s callback shapes
/// (dex_routes.hpp:413, http_route_sink.hpp:34).
///
/// Routes — every operation drawn ONLY from Read/Write/Delete, per
/// docs/adr/3005-plugin-config-store.md (no Suspend/Upload; see the ADR for
/// why):
///   GET    /api/v1/plugin-config                     PluginConfig:Read  (list; ADR-0017 list-read gate; ?plugin=)
///   GET    /api/v1/plugin-config/:plugin/:key         PluginConfig:Read
///   PUT    /api/v1/plugin-config/:plugin/:key         PluginConfig:Write  (body {"value": "..."})
///   DELETE /api/v1/plugin-config/:plugin/:key         PluginConfig:Delete
///   PUT    /api/v1/plugin-config/:plugin/:key/secret  PluginSecret:Write  (body {"value": "..."}; response is metadata only)
///   DELETE /api/v1/plugin-config/:plugin/:key/secret  PluginSecret:Delete
///   GET    /api/v1/plugin-config/:plugin/kill-switch  PluginConfig:Read  (?action=<name>, default = whole-plugin)
///   PUT    /api/v1/plugin-config/:plugin/kill-switch  PluginConfig:Write (?action=<name>; body {"enabled": bool, "reason": "..."})
///
/// Deliberately NO GET/list route for secrets: this REST and MCP surface exposes only
/// `set`/`delete` (write operations), so no route here checks `PluginSecret:Read`. Delivery of a
/// secret to a plugin is a different path, authorised at dispatch by `PluginSecret:Read` through
/// the parameter-escalation mechanism (ADR-3011). `set`'s own response body is metadata
/// only (`PluginConfigStore::SecretMeta` — no value field), which is the
/// surface a caller uses to learn "was my secret accepted, and when".

#include <yuzu/server/auth_types.hpp>

#include "auth_routes.hpp" // ListReadGate
#include "http_route_sink.hpp"
#include "plugin_config_parsers.hpp" // KillSwitchScope

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server {
class PluginConfigStore;
} // namespace yuzu::server

namespace yuzu::server::plugin_config {

/// Construction deps — same callback shapes `DexRoutes::register_routes`
/// takes (see the namespace-note above for why this lives here rather than
/// bare `yuzu::server::Deps`).
struct Deps {
    PluginConfigStore* store{nullptr};

    /// The ADR-0017 list-read gate for `GET /api/v1/plugin-config`: the route's SOLE gate, never
    /// stacked with `perm_fn`. Production binds `AuthRoutes::require_global_list_read`, which
    /// admits an active JIT elevation (full admin for its window) like `require_permission` and
    /// refuses AND audits a management-group-confined grant (this resource is not agent-scoped).
    /// Unset -> the route fails closed (503). If a gate that admits a scoped caller is bound, the
    /// route still refuses it (a belt for a mis-binding), but cannot audit it.
    using ListReadFn =
        std::function<ListReadGate(const httplib::Request&, httplib::Response&,
                                   const std::string& securable_type, const std::string& operation)>;
    ListReadFn list_read_fn;

    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    /// Bool-returning audit contract (rest_audit.hpp): true iff persisted
    /// (or the deployment runs audit-off). Every mutation route routes
    /// through `detail::emit_behavioral_audit` and fails closed (503) on
    /// `false` — matching that helper's documented REST JSON posture.
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;

    AuthFn auth_fn;
    PermFn perm_fn;
    AuditFn audit_fn;
};

/// True iff the capability catalogue has a row for what `scope` names: the plugin, or that one
/// action of it. A switch on any other name gates nothing while answering as a stop, so both write
/// surfaces (this route and MCP `set_plugin_kill_switch`) refuse it before they audit or store.
[[nodiscard]] bool kill_switch_target_is_catalogued(const KillSwitchScope& scope);

inline constexpr std::string_view kUncataloguedKillSwitchTarget =
    "no capability row names this plugin or action; the kill switch was not changed";

/// Register every `/api/v1/plugin-config/*` route against `sink`.
/// `deps.store` may be null or closed -> every route answers 503 without
/// touching it.
void register_plugin_config_routes(HttpRouteSink& sink, Deps deps);

} // namespace yuzu::server::plugin_config
