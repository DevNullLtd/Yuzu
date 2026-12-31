// Shared MCP/REST twin table: the (tool, securable, operation, is_read) row each served MCP
// twin must carry, pinned against its REST counterpart's gate.
//
// Consumers: test_operator_surface_twins.cpp binds every row to the served security map, the
// write-tool set and the A5 contract; test_twin_completeness.cpp requires every registry tool to
// have a row, so a new registry tool cannot ship without one (docs/api-twin-recipe.md).
#pragma once

#include <string_view>

namespace yuzu::server::twin_table {

struct TwinRow {
    std::string_view tool;
    std::string_view securable;
    std::string_view operation;
    bool is_read;
};

// Pinned against plugin_config_routes.hpp's / file_retrieval_routes.hpp's
// documented REST route tables - the SAME (securable, operation) each REST
// handler gates on (see those headers' file-header route tables).
inline constexpr TwinRow kExpectedTwins[] = {
    {"get_plugin_config", "PluginConfig", "Read", true},
    {"list_plugin_config", "PluginConfig", "Read", true},
    {"set_plugin_config", "PluginConfig", "Write", false},
    {"delete_plugin_config", "PluginConfig", "Delete", false},
    {"set_plugin_secret", "PluginSecret", "Write", false},
    {"delete_plugin_secret", "PluginSecret", "Delete", false},
    {"get_plugin_kill_switch", "PluginConfig", "Read", true},
    {"set_plugin_kill_switch", "PluginConfig", "Write", false},
    {"mint_upload_grant", "UploadGrant", "Write", false},
    {"list_upload_grants", "UploadGrant", "Read", true},
    {"revoke_upload_grant", "UploadGrant", "Delete", false},
    // #4036 (api-parity Batch A) - pinned against preflight_routes.cpp's /
    // deployment_routes.cpp's new GET /api/v1/preflight/runs / GET
    // /api/v1/deployments/preview handlers (same (securable, operation) each
    // REST twin gates on).
    {"list_preflight_runs", "Infrastructure", "Read", true},
    {"get_deployment_preview", "SoftwareDeployment", "Read", true},
    {"list_deployments", "SoftwareDeployment", "Read", true},
    {"get_deployment", "SoftwareDeployment", "Read", true},
    // Estate E-2: the discovered-devices read twin, pinned against the REST
    // GET /api/v1/network/discovered-devices gate in network_routes.cpp.
    {"list_discovered_devices", "Infrastructure", "Read", true},
    // The MCP twin of POST /api/v1/hardware/sync (same Execution:Execute gate).
    {"sync_hardware_software", "Execution", "Execute", false},
    // #2146: the MCP twin of POST /api/v1/instructions/{id}/execute (and the legacy
    // POST /api/instructions/{id}/execute): the same plain Execution:Execute gate.
    {"execute_instruction_definition", "Execution", "Execute", false},
    // #4030: executions/workflows/schedules read-twin programme.
    {"list_workflows", "Workflow", "Read", true},
    {"get_workflow", "Workflow", "Read", true},
    {"get_workflow_execution", "Workflow", "Read", true},
    {"list_workflow_executions", "Workflow", "Read", true},
    // #2146 A2-R1 - pinned against the new GET /api/v1/executions/{id}/children
    // (rest_api_v1.cpp) and legacy GET /api/executions/{id}/children
    // (execution_routes.cpp) handlers' shared (securable, operation) gate.
    {"get_execution_children", "Execution", "Read", true},
    // Pinned against GET /api/v1/executions/{id}/targets (rest_api_v1.cpp).
    {"get_execution_targets", "Execution", "Read", true},
    // #4029 (api-parity Batch A content/catalog half): instruction-definition
    // read twins, pinned against instruction_definition_model.hpp / the new
    // GET /api/v1/instructions* routes (rest_api_v1.cpp).
    {"list_definitions", "InstructionDefinition", "Read", true},
    {"get_definition", "InstructionDefinition", "Read", true},
    {"export_definition", "InstructionDefinition", "Read", true},
    // #2146 batch C: the instruction-definition / instruction-set authoring twins, pinned against
    // instruction_authoring_routes.cpp (the v1 routes) and mcp_instruction_authoring.cpp.
    {"create_definition", "InstructionDefinition", "Write", false},
    {"update_definition", "InstructionDefinition", "Write", false},
    {"delete_definition", "InstructionDefinition", "Delete", false},
    {"import_definition", "InstructionDefinition", "Write", false},
    {"save_definition_yaml", "InstructionDefinition", "Write", false},
    {"validate_definition_yaml", "InstructionDefinition", "Read", true},
    {"list_instruction_sets", "InstructionSet", "Read", true},
    {"create_instruction_set", "InstructionSet", "Write", false},
    {"delete_instruction_set", "InstructionSet", "Delete", false},
    // #4029: product-pack read twins, pinned against product_pack_model.hpp /
    // the new GET /api/v1/product-packs* routes.
    {"list_product_packs", "ProductPack", "Read", true},
    {"get_product_pack", "ProductPack", "Read", true},
    // #4027 - Echo process-tree/capture-sources/retention-paused read twins.
    // Same Infrastructure:Read gate as GET /fragments/echo/process-tree,
    // .../capture-sources, .../retention-paused (echo_tree_routes.cpp /
    // dashboard_routes.cpp).
    {"list_echo_process_tree_devices", "Infrastructure", "Read", true},
    {"list_echo_capture_sources_devices", "Infrastructure", "Read", true},
    {"list_echo_retention_paused", "Infrastructure", "Read", true},
    // #4031: directory-sync (AD/Entra) read twin - parity with GET
    // /api/v1/directory/users. The OIDC-config, auto-approve-rules, and
    // pending-agents read twins are REST-only per #520 (see
    // docs/mcp-server.md) and so carry no MCP tool, no row here.
    //
    // get_directory_status (the /directory/status twin) is deliberately NOT
    // listed here even though it shares Directory:Read: it takes no input
    // parameters, so its schema is the honest, bounded
    // {"type":"object","properties":{}} shape - same precedent as
    // get_guardian_schemas above, also absent from this array for the same
    // reason (the A5 sweep below asserts every LISTED tool's schema differs
    // from that literal, which is correct for this curated list but not a
    // universal rule; validate_tool_security_registration's boot-time check
    // is what proves get_directory_status's own table entries are
    // consistent, and test_mcp_server.cpp exercises its dispatch directly).
    {"list_directory_users", "Directory", "Read", true},
    // #4033 (#2146 Batch A) - pinned against
    // /fragments/create-group-form's own ManagementGroup:Write gate
    // (dashboard_routes.cpp) and its REST twin GET /api/v1/management-groups/
    // agent-count-preview (rest_api_v1.cpp).
    {"preview_management_group_agent_count", "ManagementGroup", "Write", false},
    // #4034 - compliance/policy REST v1 read twins.
    {"get_policy", "Policy", "Read", true},
    {"list_policy_fragments", "Policy", "Read", true},
    {"get_policy_agent_statuses", "Policy", "Read", true},
    // #4035 (api-parity #2146 Batch A): MCP-only gaps closing the REST-only
    // twins for /fragments/device/dex and /fragments/dex/device/app-perf -
    // see docs/api-twin-recipe.md §6/§7/§8, which directs a twin PR to extend
    // this array (not only the plugin-config/upload-grant families the
    // header comment above was originally pinned against).
    {"get_dex_device_score", "GuaranteedState", "Read", true},
    {"get_dex_device_app_perf", "GuaranteedState", "Read", true},
    // #2146 PR B: the per-device live read twin (POST /api/v1/dex/devices/{id}/live).
    {"get_device_live", "GuaranteedState", "Read", true},
    // #2146: the Actions lens twin (GET /api/v1/hardware/{id}/actions): the route's first gate is
    // the scoped Inventory:Read, the handler also decides the scoped Execution:Execute.
    {"list_device_actions", "Inventory", "Read", true},
    // #2146 PR D: the two per-device DEX echo read twins (POST /api/v1/dex/devices/{id}/perf-live
    // and /procperf-live): the route's first gate is the scoped GuaranteedState:Read, the handler
    // also decides the scoped Execution:Execute.
    {"get_dex_device_perf_live", "GuaranteedState", "Read", true},
    {"get_dex_device_procperf_live", "GuaranteedState", "Read", true},
    // #4035: the 8 genuinely-new REST+MCP twins from the same issue.
    {"get_dex_app", "GuaranteedState", "Read", true},
    {"list_dex_apps", "GuaranteedState", "Read", true},
    // ADR-0031 WS-A4 PR-1: the Catalogue View 1 REST+MCP
    // twin, pinned against GET /api/v1/dex/catalogue (rest_api_v1.cpp).
    {"get_dex_catalogue", "GuaranteedState", "Read", true},
    {"get_dex_catalogue_group", "GuaranteedState", "Read", true},
    {"get_dex_device_history", "GuaranteedState", "Read", true},
    {"get_dex_observation", "GuaranteedState", "Read", true},
    {"get_dex_health", "GuaranteedState", "Read", true},
    {"get_dex_trends", "GuaranteedState", "Read", true},
    {"get_dex_overview", "GuaranteedState", "Read", true},
    // #4037 - Guardian read twins (api-parity #2146 Batch A). Pinned against
    // rest_api_v1.cpp's /api/v1/guaranteed-state/{status,rules,events,
    // rules/{id}/status,agents/{id}/rules} routes.
    {"get_guardian_status", "GuaranteedState", "Read", true},
    {"list_guardian_rules", "GuaranteedState", "Read", true},
    {"list_guardian_events", "GuaranteedState", "Read", true},
    {"get_guardian_rule_status", "GuaranteedState", "Read", true},
    {"get_guardian_device_guards", "GuaranteedState", "Read", true},
    // Pinned against the GET /api/v1/guaranteed-state/baselines and .../baselines/{baseline_id}
    // routes (the same global GuaranteedState:Read gate).
    {"list_guardian_baselines", "GuaranteedState", "Read", true},
    {"get_guardian_baseline", "GuaranteedState", "Read", true},
    // The read-only twin of raise_guardian_policy_generation, pinned against GET
    // /api/v1/guaranteed-state/policy-generation (the same GuaranteedState:Read gate).
    {"get_guardian_policy_generation", "GuaranteedState", "Read", true},
    // #2146 Batch B2 - result-set MCP twins, pinned against rest_api_v1.cpp's
    // 12-operation REST v1 result-set API (docs/scope-walking-design.md).
    // The three async dispatch producers + reevaluate share
    // execute_instruction's own Execution:Execute pair; the rest are owner-
    // scoped, no RBAC gate in the handler (Infrastructure:Read/Write/Delete
    // drive MCP tier classification only, matching validate_scope's own
    // precedent of a registered pair with no backing perm_fn call).
    //
    // create_result_set_from_inventory_query is DELIBERATELY NOT listed here:
    // its real RBAC gate is a genuine perm_fn(Inventory, Read) call (matching
    // the REST twin exactly - see that tool's own permission-denied test),
    // but its kToolSecurityRows/kWriteTools registration is Inventory:WRITE,
    // because the tool genuinely creates a new result set (a write) and
    // readOnlyHint/kWriteTools classification must stay truthful regardless
    // of which permission happens to gate the read half of the work. This
    // array's contract ("REST and MCP gate on the SAME securable/operation")
    // does not hold for this one tool by design, so pinning it here would
    // assert something false in one direction or fail in the other.
    {"list_result_sets", "Infrastructure", "Read", true},
    {"create_result_set", "Infrastructure", "Write", false},
    {"create_result_set_from_echo_query", "Execution", "Execute", false},
    {"create_result_set_from_instruction_result", "Execution", "Execute", false},
    {"reevaluate_result_set", "Execution", "Execute", false},
    {"get_result_set", "Infrastructure", "Read", true},
    {"get_result_set_members", "Infrastructure", "Read", true},
    {"get_result_set_lineage", "Infrastructure", "Read", true},
    {"pin_result_set", "Infrastructure", "Write", false},
    {"unpin_result_set", "Infrastructure", "Write", false},
    {"delete_result_set", "Infrastructure", "Delete", false},
    // #2146 Batch B3 (api-parity programme) - execution/fleet statistics +
    // fleet visualization read twins. Pinned against rest_api_v1.cpp's
    // GET /api/v1/execution-statistics{,/agents,/definitions} + GET
    // /api/v1/statistics, and viz_routes.cpp's GET /api/v1/viz/fleet/topology
    // + GET /api/v1/viz/host/{id}/topology - the SAME (securable, operation)
    // each REST twin gates on.
    {"get_execution_statistics", "Execution", "Read", true},
    {"get_execution_statistics_by_agent", "Execution", "Read", true},
    {"get_execution_statistics_by_definition", "Execution", "Read", true},
    {"get_fleet_statistics", "Infrastructure", "Read", true},
    {"get_fleet_topology", "Response", "Read", true},
    {"get_host_topology", "Response", "Read", true},
    // #2146 Batch B5 - offload targets, CA root-CSR export/subordinate-chain
    // import, platform license, and software deployments. Pinned against
    // offload_routes.cpp / ca_routes.cpp / rest_api_v1.cpp's own gates.
    {"list_offload_targets", "Infrastructure", "Read", true},
    {"create_offload_target", "Infrastructure", "Write", false},
    {"get_offload_target", "Infrastructure", "Read", true},
    {"delete_offload_target", "Infrastructure", "Write", false},
    {"list_offload_target_deliveries", "Infrastructure", "Read", true},
    {"export_ca_root_csr", "Security", "Read", true},
    {"import_ca_chain", "Security", "Write", false},
    {"get_platform_license", "License", "Read", true},
    {"activate_platform_license", "License", "Write", false},
    {"list_license_alerts", "License", "Read", true},
    {"list_software_deployments", "SoftwareDeployment", "Read", true},
    {"create_software_deployment", "SoftwareDeployment", "Execute", false},
    {"rollback_software_deployment", "SoftwareDeployment", "Execute", false},
    {"cancel_software_deployment", "SoftwareDeployment", "Execute", false},
    // Wave 7 PR7.2 - app-usage read surface. Pinned against
    // app_usage_routes.cpp's own gate (GET /api/v1/forensics/agents/{id}/
    // app-usage), same (securable, operation) the MCP twin enforces.
    {"get_agent_app_usage", "Forensics", "Read", true},
    // #2146 A2-R4 (review finding, PR #4656) - approval-review read twins.
    // Pinned against rest_api_v1.cpp's GET /api/v1/approvals and GET
    // /api/v1/approvals/pending/count, same Approval:Read gate the MCP
    // twins' tier_allows/perm_fn calls enforce.
    {"list_pending_approvals", "Approval", "Read", true},
    {"get_pending_approval_count", "Approval", "Read", true},
    // M.9 software catalogue twins, pinned against
    // GET /api/v1/inventory/software/catalogue{,/versions} (rest_api_v1.cpp): the same
    // Inventory:Read gate the REST routes take through require_fleet_read.
    {"query_software_catalogue", "Inventory", "Read", true},
    {"get_software_versions", "Inventory", "Read", true},
    // SAM-35 software read model + collection settings twins, pinned against the SAM-33 routes
    // (software_read_routes.cpp: fleet_read_fn Inventory:Read), the SAM-34 routes
    // (software_collection_settings_routes.cpp: ManagementGroup:Read/Write for the list, the group
    // and the PUT; the device-scoped Inventory:Read for the effective read).
    {"list_software_hosts", "Inventory", "Read", true},
    {"get_software_host", "Inventory", "Read", true},
    {"list_software_changes", "Inventory", "Read", true},
    {"get_software_summary", "Inventory", "Read", true},
    {"get_software_plugin_health", "Inventory", "Read", true},
    {"list_software_collection_settings", "ManagementGroup", "Read", true},
    {"get_software_collection_settings", "ManagementGroup", "Read", true},
    {"set_software_collection_settings", "ManagementGroup", "Write", false},
    {"get_software_host_collection_settings", "Inventory", "Read", true},
    // SAM-29 lifecycle-rule and normalisation-curation twins, pinned against
    // software_lifecycle_routes.cpp and software_curation_routes.cpp: the GLOBAL Inventory:Read /
    // Inventory:Write pair each route takes through perm_fn.
    {"list_software_lifecycle_rules", "Inventory", "Read", true},
    {"import_software_lifecycle_rules", "Inventory", "Write", false},
    {"delete_software_lifecycle_rules", "Inventory", "Write", false},
    {"get_software_normalization_status", "Inventory", "Read", true},
    {"list_software_curation_queue", "Inventory", "Read", true},
    {"curate_software_alias", "Inventory", "Write", false},
    {"reject_software_curation", "Inventory", "Write", false},
    {"replace_software_normalization_pack", "Inventory", "Write", false},
    {"list_software_products", "Inventory", "Read", true},
    {"set_software_product_governance", "Inventory", "Write", false},
    // SAM-21: the components lookup twin, pinned against GET /api/v1/inventory/software/components
    // (rest_api_v1.cpp: fleet_read_fn Inventory:Read), and the sync status twin, pinned against
    // GET /api/v1/hardware/sync/{execution_id} (hardware_routes.cpp). The status row is a READ
    // (Execution:Read: the tier, the approval rule and the readOnlyHint see a read) while the
    // handler runs perm_fn(Execution, Execute), the REST route's own RBAC gate.
    {"query_software_components", "Inventory", "Read", true},
    {"get_software_sync_status", "Execution", "Read", true},
    // The file search job twins, pinned against file_search_job_routes.cpp. All four REST routes
    // gate on Execution:Execute through perm_fn; the two reads are declared (Execution, Read) so
    // the supervised tier asks no ticket for them, and the handler checks Execution:Execute itself.
    {"create_file_search_job", "Execution", "Execute", false},
    {"cancel_file_search_job", "Execution", "Execute", false},
    {"get_file_search_job", "Execution", "Read", true},
    {"get_file_search_job_results", "Execution", "Read", true},
    // /crypto slice 1 twins, pinned against GET /api/v1/crypto/libraries{,/devices}
    // (crypto_routes.cpp): the same Inventory:Read gate through fleet_read_fn.
    {"get_crypto_libraries", "Inventory", "Read", true},
    {"list_crypto_library_devices", "Inventory", "Read", true},
    {"export_crypto_cbom", "Inventory", "Read", true},
    // The hardware CI twins, pinned against GET /api/v1/hardware{,/{id}} (hardware_routes.cpp): the
    // same Inventory:Read gate through fleet_read_fn.
    {"list_hardware_ci", "Inventory", "Read", true},
    {"get_hardware_ci", "Inventory", "Read", true},
    // The bulk CI page, pinned against GET /api/v1/hardware-ci (hardware_routes.cpp): the same
    // Inventory:Read gate through fleet_read_fn.
    {"list_hardware_ci_records", "Inventory", "Read", true},
    // The device removals feed, pinned against GET /api/v1/inventory/removals
    // (hardware_routes.cpp): the same Inventory:Read gate through fleet_read_fn, global read only.
    {"list_device_removals", "Inventory", "Read", true},
    // Seam PR2: list_quarantined_devices, pinned against GET /api/v1/quarantine
    // (rest_api_v1.cpp): the same Security:Read gate through require_fleet_read.
    {"list_quarantined_devices", "Security", "Read", true},
    // /crypto dashboard widget twins (ADR-0070 D13, R2). The Yuzu-issued counts are pinned
    // against GET /api/v1/crypto/ca/stats (crypto_routes.cpp), which gates on fleet_read_fn
    // Inventory:Read and withholds a confined caller; the rows behind them are list_issued_certs'
    // filtered form (Security:Read, the CA family's row). The catalogue and the caller's OWN
    // layout follow the owner-scoped result-set rows above: Infrastructure Read/Write is the MCP
    // tier class, and both transports key the layout by the session user with no RBAC securable
    // (the REST layout routes apply the same tier belt and refuse a service-scoped token).
    {"list_crypto_widgets", "Infrastructure", "Read", true},
    {"get_crypto_dashboard_layout", "Infrastructure", "Read", true},
    {"set_crypto_dashboard_layout", "Infrastructure", "Write", false},
    {"get_crypto_ca_stats", "Inventory", "Read", true},
    // Runtime configuration: GET/PUT /api/v1/config gate on Infrastructure Read/Write, as the
    // legacy /api/config routes do. The per-key administrator-only refusal is
    // config::write_refusal's.
    {"get_runtime_config", "Infrastructure", "Read", true},
    {"set_runtime_config", "Infrastructure", "Write", false},
    // DEX score policy (#6087): twins of GET/PUT/DELETE /api/v1/dex/score-policy. reset is the
    // distinct operation Infrastructure:Delete so the supervised tier's approval rule applies.
    // Guardian Baseline create / update / delete / deploy: twins of POST /api/v1/guaranteed-state/baselines,
    // PUT and DELETE /api/v1/guaranteed-state/baselines/{baseline_id} and POST .../{baseline_id}/deploy,
    // gated GuaranteedState:Write, :Write, :Delete and :Push.
    {"create_guardian_baseline", "GuaranteedState", "Write", false},
    {"update_guardian_baseline", "GuaranteedState", "Write", false},
    {"delete_guardian_baseline", "GuaranteedState", "Delete", false},
    {"deploy_guardian_baseline", "GuaranteedState", "Push", false},
    {"get_dex_score_policy", "GuaranteedState", "Read", true},
    {"set_dex_score_policy", "Infrastructure", "Write", false},
    {"reset_dex_score_policy", "Infrastructure", "Delete", false},
    // Fleet application usage: twin of GET /api/v1/dex/apps/usage. The declared pair is the REST
    // route's first gate; the handler also requires Forensics:Read through the fleet gate.
    {"get_dex_apps_usage", "GuaranteedState", "Read", true},
    // get_me, the twin of GET /api/v1/me (ledger row get.api-me). The REST route has no
    // permission gate (auth_fn only), so this row pins the MCP side alone:
    // Infrastructure:Read drives MCP tier classification only, with no RBAC check behind it
    // (the check_permission pattern), and a service-scoped token is refused at the generic
    // MCP gate. No arguments, so it is a kNoArgTools entry in test_operator_surface_twins.cpp.
    {"get_me", "Infrastructure", "Read", true},
    // get_rbac_enforcement, the twin of GET /api/v1/rbac/enforcement (ledger row
    // get.fragments-access-enforcement, #6033). Like get_me, the REST route and the HTML
    // fragment have no permission gate (session only), so this row pins the MCP side alone:
    // Infrastructure:Read drives MCP tier classification only, with no RBAC check behind it,
    // and a service-scoped token is refused at the generic MCP gate. No arguments. It is also
    // listed in kNoArgTools in test_operator_surface_twins.cpp, but that entry is inert today:
    // the check it exempts rejects only the exact schema literal {"type":"object","properties":{}},
    // and this tool's input schema also carries additionalProperties:false, so it passes with or
    // without the entry. The input schema itself is pinned in test_rbac_enforcement_read_mcp.cpp.
    {"get_rbac_enforcement", "Infrastructure", "Read", true},
    // The outbound connection reads: twins of GET /api/v1/outbound/connections[/{id}] and of
    // GET /api/v1/outbound/connections/health. MCP has no tool that changes a connection. The
    // health read also needs OutboundRequestAll:Read, which its handler checks itself.
    {"list_outbound_connections", "OutboundConnection", "Read", true},
    {"get_outbound_connection", "OutboundConnection", "Read", true},
    {"list_outbound_connection_health", "OutboundConnection", "Read", true},
    // The outbound request surface (PR 1.8): twins of POST and GET
    // /api/v1/outbound/requests[/{id}]. The submit is Execute, which makes it a write tool and, at
    // the supervised tier, approval-gated.
    {"submit_outbound_request", "OutboundRequest", "Execute", false},
    // The batch submit: twin of POST /api/v1/outbound/requests/batch, the same pair as the single
    // submit, so a write tool and, at the supervised tier, approval-gated.
    {"submit_outbound_request_batch", "OutboundRequest", "Execute", false},
    {"list_outbound_requests", "OutboundRequest", "Read", true},
    {"get_outbound_request", "OutboundRequest", "Read", true},
    // PR 1.9: twins of POST /api/v1/outbound/requests/{id}/cancel and .../resolve. Both are Write
    // tools, so at the supervised tier each is approval-gated; the operator tier is refused.
    {"cancel_outbound_request", "OutboundRequest", "Write", false},
    {"resolve_outbound_request", "OutboundRequest", "Write", false},
    // PR 2.4: twins of GET /api/v1/outbound/requests/{id}/preview and POST .../replay. Both hold
    // Write, so both are write tools, and at the supervised tier each is approval-gated.
    {"preview_outbound_request", "OutboundRequest", "Write", false},
    {"replay_outbound_request", "OutboundRequest", "Write", false},
    // The stored request packs: twins of GET /api/v1/outbound/packs and GET
    // /api/v1/outbound/packs/{id}. Both are reads, so every tier reads them.
    {"list_outbound_packs", "OutboundPack", "Read", true},
    {"get_outbound_pack", "OutboundPack", "Read", true},
};

} // namespace yuzu::server::twin_table
