#include "mcp_orientation.hpp"

#include <array>

namespace yuzu::server::mcp {

// ── Static orientation text ──────────────────────────────────────────────────
//
// Moved verbatim from the former inline literals in the mcp_server.cpp
// resources/read arms so the resource bytes are unchanged. Product copy; do not
// rewrite here to satisfy a style preference (the em-dash below is pre-existing
// primer text, kept byte-identical for the single-source guarantee).

std::string_view about_text() {
    return "# Yuzu\n\n"
           "Yuzu is an agentic enterprise endpoint management control plane for "
           "Windows, Linux, and macOS fleets. Through MCP, an LLM can inspect fleet "
           "state, inventory, compliance, command responses, audit evidence, DEX "
           "signals, and network posture.\n\n"
           "Safe operating rules: classify the question first; read existing facts "
           "before dispatch; narrow scope before action; use dry-run/read-only probes "
           "where possible; request explicit approval before remediation; label "
           "connector gaps honestly.\n\n"
           "Engine-principal management (create/list/get/revoke/mint/rotate/transfer-"
           "owner engine principals, plus a no-admin audit) is a supervised-tier, "
           "human-admin-only surface for provisioning the durable identities behind "
           "autonomous use-case-engine modules — engine-classed sessions are structurally "
           "barred from calling it, and every mutation is approval-gated.\n\n"
           "Deciding an approval ticket is a human act: approve/reject run from the "
           "dashboard or REST under an interactive login whose account has an enrolled "
           "MFA factor with a proof no older than the approver window (at most 300 s) "
           "(#6079); the REST route enforces that, not the MCP tools. "
           "The MCP tools approve_request and reject_request are registered but always "
           "refuse on the session class with approver_assurance_required:* (#6061); an "
           "MCP caller can list pending "
           "approvals and must ask a human to decide them.";
}

std::string_view operating_model_text() {
    return "Recommended MCP workflow: classify the question, identify connector gaps, "
           "read high-level posture, narrow scope by cohort/site/OS/management group, "
           "prefer existing responses and inventory, use live dispatch only for "
           "read-only probes, request approval for mutation, execute with the smallest "
           "safe scope, then monitor responses/audit/events.";
}

// ── Tool-family enumeration ──────────────────────────────────────────────────
//
// The union of every family's `tools` list is exactly the served set: the legacy
// kTools[] entries plus the registry records (mcp_tools_<domain>.cpp). This is
// asserted mechanically by the family-tether test against the live tools/list
// output, so a new tool with no family assignment (or a family dropped from the
// blob) is a test FAILURE, not a review miss. The test compares sets, so order is
// not enforced; tools/list is served in tool-name order, and the order of names
// within a family is only a readability convention.

namespace {

constexpr std::string_view kFleet[] = {"list_agents", "get_agent_details", "get_device_live"};
constexpr std::string_view kTags[] = {"get_tags", "search_agents_by_tag", "set_tag", "delete_tag"};
// #4029: export_definition joins the family — same domain, same securable.
// #2146 batch C: the nine authoring twins (definition create/update/delete/import/YAML save and
// validate, instruction-set list/create/delete) join the family - same domain, same securables.
constexpr std::string_view kDefinitions[] = {
    "list_definitions",        "get_definition",         "export_definition",
    "list_schedules",          "create_definition",      "update_definition",
    "delete_definition",       "import_definition",      "save_definition_yaml",
    "validate_definition_yaml", "list_instruction_sets", "create_instruction_set",
    "delete_instruction_set"};
// #4029: product packs are a distinct catalog domain (installed bundles of
// InstructionDefinition/PolicyFragment/Policy/Workflow documents), own
// securable (ProductPack), own family.
constexpr std::string_view kProductPacks[] = {"list_product_packs", "get_product_pack"};
constexpr std::string_view kResponses[] = {"query_responses", "aggregate_responses"};
// #2146 A2-R1: get_execution_children joins the family - same securable
// (Execution:Read), same domain as get_execution_status/list_executions.
// #2146 batch B: cancel_execution and record_execution_rerun join the family - same securable
// pair (Execution:Execute) as dispatch, but tracker-record-only: neither sends anything to a device.
constexpr std::string_view kExecutionsAudit[] = {"get_execution_status", "get_execution_children",
                                                 "get_execution_targets", "list_executions",
                                                 "query_audit_log", "cancel_execution",
                                                 "record_execution_rerun"};
constexpr std::string_view kInventory[] = {"query_inventory", "list_inventory_tables",
                                           "get_agent_inventory", "query_installed_software",
                                           "query_software_licenses", "get_agent_app_usage",
                                           "query_software_catalogue", "get_software_versions",
                                           "get_crypto_libraries", "list_crypto_library_devices",
                                           "export_crypto_cbom", "list_hardware_ci",
                                           "get_hardware_ci", "list_hardware_ci_records",
                                           "list_device_removals", "bump_device_removals_epoch",
                                           // SAM-35: the installed-software v3 reads and the
                                           // collection settings (read, set, per-device effective).
                                           "list_software_hosts", "get_software_host",
                                           "list_software_changes", "get_software_summary",
                                           "get_software_plugin_health",
                                           "list_software_collection_settings",
                                           "get_software_collection_settings",
                                           "set_software_collection_settings",
                                           "get_software_host_collection_settings",
                                           // SAM-29: the lifecycle-rule and normalisation
                                           // curation twins (four reads, six writes).
                                           "list_software_lifecycle_rules",
                                           "import_software_lifecycle_rules",
                                           "delete_software_lifecycle_rules",
                                           "get_software_normalization_status",
                                           "list_software_curation_queue",
                                           "curate_software_alias",
                                           "reject_software_curation",
                                           "replace_software_normalization_pack",
                                           "list_software_products",
                                           "set_software_product_governance",
                                           // SAM-21: the components lookup twin.
                                           "query_software_components"};
constexpr std::string_view kCompliance[] = {
    "list_policies",    "get_compliance_summary",       "get_fleet_compliance",
    "get_guardian_schemas", "get_policy", "list_policy_fragments",
    "get_policy_agent_statuses"}; // #4034
constexpr std::string_view kScope[] = {"validate_scope", "preview_scope_targets"};
// B4 (#2146 API-parity) adds Create/Read/Update/membership/role management-
// group tools to this family (create/get/update/add_member/list_roles/
// assign_role) — same domain, same securable, no reason for a separate family.
// Delete-class management-group operations (delete group, remove member,
// unassign role) have no MCP twin yet.
constexpr std::string_view kMgmtGroups[] = {"list_management_groups",
                                            "preview_management_group_agent_count",
                                            "create_management_group",
                                            "get_management_group",
                                            "update_management_group",
                                            "add_management_group_member",
                                            "list_management_group_roles",
                                            "assign_management_group_role"};
constexpr std::string_view kApprovals[] = {"list_pending_approvals",
                                           "get_pending_approval_count", // #2146 A2-R4
                                           "approve_request", "reject_request"};
constexpr std::string_view kDexSignals[] = {
    "list_dex_signals",       "get_dex_signal_scope",     "get_dex_signal_detail",
    "get_dex_device_score",   "get_dex_app",              "list_dex_apps",
    "get_dex_catalogue",      // ADR-0031 WS-A4 PR-1
    "get_dex_catalogue_group", "get_dex_device_history",  "get_dex_observation",
    "get_dex_health",         "get_dex_trends",           "get_dex_overview",
    "get_dex_score_policy",   "set_dex_score_policy",     "reset_dex_score_policy",
    "get_dex_apps_usage"};
constexpr std::string_view kDexPerf[] = {"get_dex_perf_fleet",   "get_dex_perf_cohorts",
                                         "get_dex_perf_cohort_diff", "list_dex_perf_devices",
                                         "list_dex_perf_apps",   "get_dex_app_perf",
                                         "list_dex_app_perf_devices",
                                         "get_dex_group_app_perf",   "get_dex_tag_app_perf",
                                         "compare_app_perf_versions",
                                         "get_dex_device_app_perf",
                                         "get_dex_device_perf_live",
                                         "get_dex_device_procperf_live"};
constexpr std::string_view kNetwork[] = {"get_network_fleet", "list_network_devices",
                                        "list_discovered_devices"};
constexpr std::string_view kExecution[] = {"execute_instruction", "execute_instruction_definition",
                                           "execute_bundle", "get_bundle_result",
                                           "sync_hardware_software",
                                           "get_software_sync_status", // SAM-21
                                           "create_file_search_job", "get_file_search_job",
                                           "cancel_file_search_job", "get_file_search_job_results",
                                           // #2146: the read that names what a device can be
                                           // asked to run; it dispatches nothing.
                                           "list_device_actions"};
constexpr std::string_view kRemediation[] = {"quarantine_device", "list_quarantined_devices"};
// gap-matrix #10 (ADR-1005 A5 parity): issue_code_signing_cert joins the
// family — same Security securable domain, same "Certificates" mental model.
// B5 (api-parity #2146): export_ca_root_csr joins too — same PKI/CA domain,
// same Security securable, distinct from the "Offload targets" family below
// despite both being new in this same PR.
constexpr std::string_view kCerts[] = {"list_issued_certs", "revoke_certificate",
                                       "issue_code_signing_cert", "export_ca_root_csr",
                                       "import_ca_chain"};
// KEK rotation (#2395 track C) is its own family, distinct from Certificates:
// a KEK is the server's own secrets-at-rest encryption key, not a PKI
// certificate, and it gates on a different lifecycle (rotate/rewrap/status,
// no issue/revoke) even though both share the Security securable.
constexpr std::string_view kKekRotation[] = {"rotate_kek", "rewrap_secrets", "get_kek_status"};
// PR1.5c/PR1.6c. Plugin configuration and the per-action kill switch share one
// family: the kill switch IS a config row, and an operator reaching for one
// almost always wants the other. Secrets are write-only here by construction —
// there is deliberately no get_plugin_secret.
constexpr std::string_view kPluginConfig[] = {
    "get_plugin_config",    "list_plugin_config",      "set_plugin_config",
    "delete_plugin_config", "set_plugin_secret",       "delete_plugin_secret",
    "get_plugin_kill_switch", "set_plugin_kill_switch"};
// Server runtime configuration: the effective values and stored overrides, and the one-key write.
// Separate from plugin config, which is per-plugin keys and secrets; this is the server's own
// settings (heartbeat timeout, retention windows, log level).
constexpr std::string_view kRuntimeConfig[] = {"get_runtime_config", "set_runtime_config"};
// Upload grants are separate from plugin config: they are a short-lived
// CREDENTIAL surface, not configuration, and the agent-side session endpoints
// they authorize deliberately have no MCP twin at all.
constexpr std::string_view kUploadGrants[] = {"mint_upload_grant", "list_upload_grants",
                                              "revoke_upload_grant"};
constexpr std::string_view kEnginePrincipals[] = {
    "create_engine_principal",        "list_engine_principals",
    "get_engine_principal",           "revoke_engine_principal",
    "mint_engine_credential",         "rotate_engine_credential",
    "confirm_engine_rotation",        "transfer_engine_principal_owner",
    "audit_engine_no_admin",          "assign_engine_role",
    "unassign_engine_role",           "list_engine_roles"};
constexpr std::string_view kAccessReviews[] = {"export_access_review", "open_access_review",
                                               "record_attestation", "get_access_review",
                                               "list_access_reviews", "close_access_review"};
// Human API-token lifecycle (P2 #11, SOC 2 CC6.3 rotation; B4 #2146 API-parity
// adds list/create/revoke) — own family distinct from Engine principals. List/
// create/rotate/confirm are self-service ONLY (mint/list/rotate always act on
// the calling principal's own tokens, never an admin-for-another-user path);
// revoke ADDITIONALLY allows an elevated/admin session to act on another
// user's token (the one asymmetry in this family — see revoke_api_token's own
// tool description for the exact posture).
constexpr std::string_view kApiTokens[] = {"rotate_api_token", "confirm_api_token_rotation",
                                           "list_api_tokens", "create_api_token",
                                           "revoke_api_token"};
constexpr std::string_view kAgenticHelpers[] = {"get_fleet_posture_fast",
                                                "classify_operational_question",
                                                "get_incident_playbook", "summarize_working_set"};
constexpr std::string_view kDiscovery[] = {"discover_permissions", "discover_instructions",
                                           "discover_routes", "discover_scope_kinds",
                                           "discover_plugins"};
// #4037: live Guardian rule/event/device state — distinct from
// "Policy & compliance"'s get_guardian_schemas, which is the static rule
// SCHEMA catalog, not live enforcement state. get_guardian_status is the
// fleet rollup; list_guardian_rules/get_guardian_rule_status are per-rule
// views; list_guardian_events is the __observation__/enforcement event feed
// (confined, not denied — see its kToolSecurityRows comment);
// get_guardian_device_guards is the per-device all-guards census.
// #5690: get_guardian_status, get_guardian_agent_status, get_guardian_rule_status and
// get_guardian_device_guards report order_uncertain / projection_pending per row and
// uncertain_rules per rollup; a clean value never proves freshness or completeness.
// #7217: get_guardian_device_compliance carries the per-guard flags and uncertain_guards too, and
// both per-device reads (it and get_guardian_device_guards) report unrepresented_pending_guards.
// UP-14: get_guardian_status reports unordered_agents / unordered_agent_ids and
// get_guardian_device_guards reports its ordering block (the agent's emit-order pair clock and
// counters, which the census ordering decides by).
// #2146 Batch B1 extends this family with the rule CRUD/push mutations
// (create/get/update/delete_guardian_rule, push_guardian_rules) and the two
// per-agent reads #4037 deliberately deferred (get_guardian_agent_status,
// get_guardian_device_compliance) — same live-enforcement-state family, not
// a new one; the schema-catalog/live-state distinction this family's
// description draws still holds.
// raise_guardian_policy_generation (recovery of a restored policy-generation
// counter) joins this family: it acts on the same live rule-set state the push
// tool distributes, and get_guardian_policy_generation is its read-only twin.
// list_guardian_baselines / get_guardian_baseline read the Baseline catalogue and one Baseline's
// raw census; the census can differ from the dashboard percentage. create_guardian_baseline /
// update_guardian_baseline edit the stored Baseline only; they never change what agents enforce.
// deploy_guardian_baseline makes agents enforce a Baseline's member Guards fleet-wide and
// delete_guardian_baseline removes one (a deployed one stops delivering its Guards): both are
// fleet-wide changes of what agents enforce, and both need an approval ticket (a deploy of
// observe-only members needs none).
constexpr std::string_view kGuardian[] = {
    "get_guardian_status",         "list_guardian_rules",
    "get_guardian_rule_status",    "list_guardian_events",
    "get_guardian_device_guards",  "create_guardian_rule",
    "get_guardian_rule",           "update_guardian_rule",
    "delete_guardian_rule",        "push_guardian_rules",
    "get_guardian_agent_status",   "get_guardian_device_compliance",
    "raise_guardian_policy_generation", "get_guardian_policy_generation",
    "list_guardian_baselines",      "get_guardian_baseline",
    "create_guardian_baseline",     "update_guardian_baseline",
    "deploy_guardian_baseline",     "delete_guardian_baseline"};
// #4036 (api-parity Batch A) — the /auto pre-flight ASSESS + deploy ACT
// stages' read twins. Own family, distinct from Fleet & agents / Live
// execution: these are owner-scoped readiness/preview reads over the
// operator's OWN saved runs, not fleet-wide agent data or dispatch.
constexpr std::string_view kPreflightDeploy[] = {"list_preflight_runs", "get_deployment_preview",
                                                 "list_deployments", "get_deployment"};
// #4030: WorkflowEngine's multi-step orchestration — its own family, distinct
// from both "Instructions & schedules" (single InstructionDefinitions) and
// "Executions & audit" (ExecutionTracker's single-instruction fan-out): a
// Workflow composes multiple steps, and its execution record is a different
// data model from an Execution (see get_workflow_execution's tool doc).
// #2146 batch B: execute_workflow joins the family - same securable (Workflow), the run side of
// the read tools beside it.
constexpr std::string_view kWorkflows[] = {"list_workflows", "get_workflow",
                                           "list_workflow_executions", "get_workflow_execution",
                                           "execute_workflow"};
// #4027 — Echo (Timeline / Activity Recorder) had zero MCP presence before this
// read-twin batch; its own family rather than folding into an unrelated one.
constexpr std::string_view kEcho[] = {"list_echo_process_tree_devices",
                                     "list_echo_capture_sources_devices",
                                     "list_echo_retention_paused"};
// #4031: AD/Entra directory-sync user listing + directory-sync status (last
// sync time/health, NOT OIDC SSO config — that lives at REST-only
// GET /api/v1/settings/oidc, deliberately with no MCP twin per #520) — both
// Directory:Read, deliberately their own family rather than folded into
// Fleet & agents (directory users are IdP-sourced identity records, not
// managed endpoints) or Engine principals (unrelated identity axis).
constexpr std::string_view kDirectory[] = {"list_directory_users", "get_directory_status"};
// #2146 Batch B2 — scope-walking result sets (docs/scope-walking-design.md):
// the named, TTL-bounded, lineage-tracked device sets produced by a query,
// dispatch, or manual curation. Own family, distinct from "Scope targeting"
// (a stateless expression check/preview, not a persisted, owner-scoped
// artifact) and from "Live execution" (the three dispatch producers here
// create/materialise a result set as their side effect; they do not exist to
// collect a plugin/action response the way execute_instruction does).
constexpr std::string_view kResultSets[] = {"list_result_sets",
                                            "create_result_set",
                                            "create_result_set_from_inventory_query",
                                            "create_result_set_from_echo_query",
                                            "create_result_set_from_instruction_result",
                                            "reevaluate_result_set",
                                            "get_result_set",
                                            "get_result_set_members",
                                            "get_result_set_lineage",
                                            "pin_result_set",
                                            "unpin_result_set",
                                            "delete_result_set"};
// #2146 Batch B3 (api-parity programme) — fleet execution/dashboard rollups,
// distinct from "Executions & audit" (single-execution records/status) and
// "DEX performance" (per-device/app reliability signals): these are
// ExecutionTracker-wide success/failure aggregates, not per-execution detail.
constexpr std::string_view kExecutionStatistics[] = {"get_execution_statistics",
                                                     "get_execution_statistics_by_agent",
                                                     "get_execution_statistics_by_definition",
                                                     "get_fleet_statistics"};
// #2146 Batch B3 — the 3D fleet visualizer's REST surface had zero MCP
// presence before this read-twin pair; its own family, distinct from "Fleet &
// agents" (a machine/process/socket topology snapshot is a different data
// model from an agent roster row).
constexpr std::string_view kFleetVisualization[] = {"get_fleet_topology", "get_host_topology"};
// B4 (#2146 API-parity) — no existing family covers a self-check "can I do X"
// RBAC read; own family, distinct from Discovery's discover_permissions (the
// whole catalog + role grid) and from Engine principals' assign/unassign/
// list_engine_roles (grant AUTHORING, not a self-check). get_me (twin of
// GET /api/v1/me) joins it: the same kind of read, a self-description of the
// CALLING principal that cannot name another one. get_rbac_enforcement (twin of
// GET /api/v1/rbac/enforcement, #6033) does too: whether enforcement is on and whether the
// caller could administer RBAC, again about the caller alone.
constexpr std::string_view kRbacCheck[] = {"check_permission", "get_me", "get_rbac_enforcement"};
// A2 (delivery plan §2) — global human role assignment/unassignment. Own
// family, distinct from RBAC self-check above (a read, not an authoring
// action) and from Engine principals' assign/unassign_engine_role (a
// different principal class — engine, not human — with its own structural
// "no admin, ever" bar these tools deliberately do NOT carry).
// A1 (RBAC enforcement toggle) folds set_rbac_enforcement into A2's family
// rather than creating a second one-tool family — same Administrator gate,
// same "not a plain permission check" story.
constexpr std::string_view kRbacAdministration[] = {"assign_rbac_role", "unassign_rbac_role",
                                                    "set_rbac_enforcement"};
// Fleet-wide RBAC role assignment LISTING — own family, distinct from all
// three RBAC-adjacent families above/below: "RBAC self-check" answers "can I
// do X" for the CALLING principal only; "RBAC administration" AUTHORS a
// grant (is_rbac_administrator-gated, not a plain permission check); "Access
// Reviews" expands the SAME underlying grant table into a frozen,
// per-campaign attestation artifact (AccessReview:Attest lifecycle). This
// family is a stateless, read-only, perm_fn(AccessReview:Read)-gated read of
// the grant table itself — every (principal_type, principal_id, role_name)
// row on record, fleet-wide, right now.
constexpr std::string_view kRbacAssignmentsList[] = {"list_rbac_role_assignments"};
// B4 — no existing family covers local-account lockout lifecycle; own family,
// distinct from Directory & identity (AD/Entra sync, a different identity
// axis) and from Engine principals (a different principal class entirely).
constexpr std::string_view kAccountLockout[] = {"unlock_account"};
// B5 (api-parity #2146) — response-offload targets (event-forwarding
// webhooks). Own family: distinct securable (Infrastructure, same as several
// others, but a distinct operator mental model) and no prior MCP presence.
// export_ca_root_csr joins Certificates (same PKI domain as
// list_issued_certs/revoke_certificate/issue_code_signing_cert), not this
// family, despite both being CA-adjacent — see kCerts below.
constexpr std::string_view kOffloadTargets[] = {
    "list_offload_targets", "create_offload_target", "get_offload_target",
    "delete_offload_target", "list_offload_target_deliveries"};
// B5 — platform license lifecycle. LicenseStore is dormant on `dev`
// (ADR-0048) — see mcp_server.hpp's forward-declaration comment — so this
// family answers "unavailable" in production today, same posture as its
// REST siblings.
constexpr std::string_view kLicense[] = {"get_platform_license", "activate_platform_license",
                                         "list_license_alerts"};
// B5 — software-package fleet deployments. SoftwareDeploymentStore is
// dormant on `dev` (ADR-0051) — same posture note as kLicense above. No
// start_software_deployment tool (MFA step-up, non-interactive MCP tokens
// cannot satisfy it) — see the tool family's own per-tool doc comments.
constexpr std::string_view kSoftwareDeployments[] = {
    "list_software_deployments", "create_software_deployment",
    "rollback_software_deployment", "cancel_software_deployment"};
// /crypto dashboard widgets (ADR-0070 D13): the catalogue, the caller's own layout, and the
// Yuzu-issued certificate counts. The library reads stay in kInventory; the rows behind a
// Yuzu-issued count are list_issued_certs' filtered form (the CA family).
constexpr std::string_view kCryptoDashboard[] = {
    "list_crypto_widgets", "get_crypto_dashboard_layout", "set_crypto_dashboard_layout",
    "get_crypto_ca_stats"};

// ADR-0070 R1 (slice 2b-1a): registered CRL sources - a CA plus the CRL URLs the server may fetch.
// Admin-only in both RBAC states (not grantable). Registration only: nothing is fetched yet.
constexpr std::string_view kRevocationSources[] = {
    "list_revocation_sources", "get_revocation_source", "register_revocation_source",
    "update_revocation_source", "remove_revocation_source", "reset_revocation_source_high_water"};

// Outbound request packs: read the stored versions, shipped or imported (the bytes are REST only).
constexpr std::string_view kOutboundPacks[] = {"list_outbound_packs", "get_outbound_pack"};

// Outbound connections: the reads only. MCP has no tool that changes one.
constexpr std::string_view kOutboundConnections[] = {
    "list_outbound_connections", "get_outbound_connection", "list_outbound_connection_health"};

// Outbound requests: submit one or a batch, list them, read one; cancel one, or settle one whose
// send outcome is unknown (PR 1.9); preview the next send of one and send a dead one again. Both
// submits, cancel, resolve, replay and the preview are approval-gated at the supervised tier (the
// preview is a read of what the next send would be, but it holds OutboundRequest:Write).
constexpr std::string_view kOutboundRequests[] = {
    "submit_outbound_request",  "submit_outbound_request_batch", "list_outbound_requests",
    "get_outbound_request",     "cancel_outbound_request",       "resolve_outbound_request",
    "preview_outbound_request", "replay_outbound_request"};

constexpr std::array<ToolFamily, 46> kFamilies{{
    {"Fleet & agents", "connected agents, their OS/arch/version, and details", kFleet},
    {"Tags", "read and write agent tags, and find agents by tag", kTags},
    {"Instructions & schedules",
     "instruction definitions (read, create, edit, delete, import, "
     "YAML save and validate), instruction sets, their full export, "
     "and recurring schedules",
     kDefinitions},
    {"Product packs", "installed bundles of instruction/policy/workflow content", kProductPacks},
    {"Command responses", "query and aggregate stored command/instruction responses", kResponses},
    {"Executions & audit",
     "execution status/history, cancelling an execution record or recording a rerun (neither "
     "sends anything to a device), and the who-did-what audit log",
     kExecutionsAudit},
    {"Inventory & software",
     "collected inventory tables, installed software, hardware CI records, and licenses",
     kInventory},
    {"Policy & compliance", "policies, per-device and fleet compliance, Guardian schemas",
     kCompliance},
    {"Scope targeting", "validate a scope expression and preview the devices it selects", kScope},
    {"Result sets",
     "create, inspect, pin, and re-evaluate named scope-walking device sets "
     "(from a pre-computed list, an inventory query, an Echo SQL dispatch, or an "
     "instruction-result dispatch); walk their lineage",
     kResultSets},
    {"Management groups",
     "the hierarchical device grouping used for access scoping — list/create/get/update groups, "
     "manage static membership, and delegate group-scoped Operator/Viewer roles",
     kMgmtGroups},
    {"Approvals",
     "list pending approvals; approve_request/reject_request always refuse "
     "(approver_assurance_required:*) -- deciding a ticket is a dashboard/REST act",
     kApprovals},
    {"DEX signals",
     "digital-employee-experience reliability signals and their scope/detail, plus the customer "
     "score policy (get_dex_score_policy; set_dex_score_policy and reset_dex_score_policy are "
     "supervised-tier writes, both approval-gated), and fleet application usage "
     "(get_dex_apps_usage: Forensics:Read as well, audited before the read)",
     kDexSignals},
    {"DEX performance",
     "fleet, cohort, device, and per-app performance over time; two members "
     "(get_dex_device_perf_live, get_dex_device_procperf_live) dispatch a command to one device "
     "and wait for its answer",
     kDexPerf},
    {"Network quality",
     "fleet and per-device network-quality posture, and hosts found by "
     "discovery scans",
     kNetwork},
    {"Live execution", "dispatch plugin actions or bundles to endpoints and collect results",
     kExecution},
    {"Device remediation",
     "quarantine a device (destructive, approval-gated) and list active quarantines", kRemediation},
    {"Certificates",
     "list issued agent certificates, revoke one, and issue a code-signing certificate via "
     "CSR custody",
     kCerts},
    {"KEK rotation",
     "rotate the server's secrets-at-rest encryption key, resume an "
     "interrupted re-wrap, and check rotation status",
     kKekRotation},
    {"Plugin configuration",
     "per-plugin config keys, write-only secrets, and the per-action "
     "kill switch",
     kPluginConfig},
    {"Runtime configuration",
     "the server's own settings: effective values, stored overrides, "
     "and the one-key write",
     kRuntimeConfig},
    {"Upload grants",
     "mint, list and revoke the one-time grants that authorize an agent to "
     "upload a file northbound",
     kUploadGrants},
    {"Engine principals", "provision and manage the durable identities behind use-case engines",
     kEnginePrincipals},
    {"Access reviews", "open, attest, close, and export SOC 2 access-certification reviews",
     kAccessReviews},
    {"API tokens",
     "list/create/revoke/rotate your own API tokens (self-service; revoke "
     "additionally allows an elevated admin session to act on another user's "
     "token)",
     kApiTokens},
    {"Agentic helpers", "high-level workflow helpers: fast posture, classification, playbooks",
     kAgenticHelpers},
    {"Discovery", "enumerate permissions, instructions, routes, scope kinds, and plugins",
     kDiscovery},
    {"Guardian",
     "live Guardian rule/event state, per-device guard status, Baselines (read, create, update, "
     "deploy and delete) and recovery of the policy generation (not the schema catalog -- see "
     "Policy & compliance for that)",
     kGuardian},
    {"Pre-flight & deploy",
     "owner-scoped saved pre-flight runs, the deploy-config go/warn "
     "preview for one of them, and the caller's deployments and their "
     "device grids",
     kPreflightDeploy},
    {"Workflows", "multi-step workflow definitions and their per-step execution records",
     kWorkflows},
    {"Echo process-tree & retention",
     "operator-scoped device pickers for the Echo process-tree "
     "and capture-sources frames, and the caller's own "
     "retention-paused source scan",
     kEcho},
    {"Directory & identity", "AD/Entra directory-synced users and directory-sync status",
     kDirectory},
    {"Execution statistics",
     "fleet-wide, per-agent, and per-definition execution "
     "success/failure rollups",
     kExecutionStatistics},
    {"Fleet visualization",
     "3D fleet topology snapshot -- per-machine processes, "
     "connections, and listening sockets, fleet-wide or per-host",
     kFleetVisualization},
    {"RBAC self-check",
     "check whether the calling principal itself holds a specific RBAC "
     "permission, describe the calling session (identity, role, tier, "
     "direct RBAC role names), and read whether RBAC enforcement is on and "
     "whether the caller could administer it",
     kRbacCheck},
    {"RBAC administration",
     "grant or revoke one of the 7 fleet-wide-assignable built-in RBAC "
     "roles to a human user, and switch RBAC enforcement on/off "
     "(Administrator-gated, not a plain permission check)",
     kRbacAdministration},
    {"RBAC role assignments",
     "fleet-wide listing of the RBAC role assignments held fleet-wide (not roles held "
     "through a management group; the access review export lists those) -- "
     "who currently holds which role, across every principal type",
     kRbacAssignmentsList},
    {"Account lockout",
     "clear a local account's failed-login lockout and its MFA failure lock (SOC 2 CC6.3)",
     kAccountLockout},
    {"Offload targets",
     "configure event-forwarding webhook targets and inspect their delivery "
     "history",
     kOffloadTargets},
    {"Platform license", "the active platform license, activation, and lifecycle alerts", kLicense},
    {"Software deployments",
     "software-package fleet deployment lifecycle (list, create, "
     "rollback, cancel)",
     kSoftwareDeployments},
    {"Crypto dashboard",
     "the /crypto widget catalogue, your own widget layout, and counts of "
     "certificates issued by Yuzu's own CA (fixed windows, with as_of)",
     kCryptoDashboard},
    {"Revocation sources",
     "administrator-only registry of CRL sources: the CAs and the CRL URLs "
     "the server may fetch for them (registration only; nothing is fetched "
     "or judged yet)",
     kRevocationSources},
    {"Outbound connections",
     "read the configured outbound HTTPS destinations and what each "
     "may be used for, and each one's queue depth and health "
     "(creating and changing them is REST only)",
     kOutboundConnections},
    {"Outbound requests",
     "queue a call to an external service through a connection, read the "
     "queue, cancel a request that is not being sent or release a dead "
     "one that holds an ordering key, settle one whose "
     "send outcome is unknown, send a dead one again, and preview the next "
     "send (a supervised token needs a second "
     "administrator's approval for submit, cancel, resolve, replay and "
     "preview; success means queued, not delivered)",
     kOutboundRequests},
    {"Outbound request packs",
     "read the stored versions of request packs, shipped with this server or imported by an "
     "administrator, with each version's definitions (recorded_by, source_ref and each "
     "definition's path are left out; they and the exact bytes are REST only). No MCP tool "
     "imports a pack, and no connection accepts an imported pack's definition ids",
     kOutboundPacks},
}};

}  // namespace

std::span<const ToolFamily> tool_families() { return kFamilies; }

// ── initialize.instructions blob ─────────────────────────────────────────────

const std::string& initialize_instructions() {
    static const std::string blob = [] {
        std::string s;
        s += about_text();
        s += "\n\n## Operating model\n\n";
        s += operating_model_text();
        s += "\n\n## Tool families\n\n";
        s += "The MCP tool surface groups into these capability areas; call "
             "tools/list for the full input/output schema of any tool.\n\n";
        for (const auto& f : tool_families()) {
            s += "- ";
            s += f.name;
            s += ": ";
            s += f.blurb;
            s += " (";
            bool first = true;
            for (const auto& t : f.tools) {
                if (!first)
                    s += ", ";
                s += t;
                first = false;
            }
            s += ")\n";
        }
        s += "\n## Where to start\n\n";
        s += "Enumerate the live surface before acting: the discovery tools "
             "(discover_routes, discover_permissions, discover_instructions, "
             "discover_scope_kinds, discover_plugins) and resources/list "
             "(yuzu://about, yuzu://operating-model, yuzu://capabilities) describe "
             "exactly what this deployment exposes to your principal.";
        return s;
    }();
    return blob;
}

}  // namespace yuzu::server::mcp
