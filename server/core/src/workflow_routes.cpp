#include "workflow_routes.hpp"
#include "model_param_helpers.hpp"

#include "command_capability.hpp"        // CommandCapability / ClassificationError / CommandCapabilityRegistry
#include "compliance_eval.hpp"
#include "stream_attach.hpp" // budget_principal: a service token is its own stream principal
#include "query_int_parse.hpp" // strict_stoi/strict_stoll (#4644)
#include "stream_authority_api.hpp" // #7815: the stream authority seam of GET /sse/executions/{id}
#include "dispatch_denial_text.hpp" // describe_dispatch_denial: the shared wording of a build-time denial (ADR-3011)
#include "dispatch_secrets.hpp"     // secret_reference_refusal: the one reference check (ADR-3011)
#include "dispatch_destructive_gate.hpp" // BR-001: evaluate_destructive_targeting / requires_explicit_targets
#include "dispatch_target_shape.hpp" // check_targeting_shape — the omitted-vs-supplied rule (#2500)
#include "dispatch_zero_reach.hpp"   // #2673: the shared no-targets wording
#include "event_bus.hpp"
#include "json_value_budget.hpp" // json_exceeds_value_count: the JSON-form body breadth bound
#include "forensics_read_audit.hpp" // #4990: response.forensics.read
#include "executions_page_render.hpp" // Operate O1: view=page renderers
#include "workflows_page_render.hpp" // Operate WF-A: workflows + schedules page renderers
#include "execution_event_bus.hpp"
#include "execution_event_scope.hpp"
#include "execution_scope_rules.hpp" // execution_visible / confined_projection (shared with GET /api/v1/executions)
#include "http_route_sink.hpp"
#include "instruction_execute.hpp" // instruction_execute::definition_needs_approval (#7110 post-row recheck)
#include "instruction_param_schema.hpp" // ParamValidatorCache: stored parameter_schema enforcement
#include "name_lookup_memo.hpp"  // Operate O1: one render's definition-name lookups
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: shared #2437 depth guard
#include "mcp_policy.hpp"  // mcp::requires_approval (approval_gated_hint)
#include "principal_quota_gate.hpp" // detail::adopt_quota_slot_into_stream (UP-1)
#include "principal_class.hpp" // principal_class_resolved: the attach-time class of the close row (#7815)
#include "product_pack_model.hpp" // #4029: shared row/detail builders + error classifiers
#include "rest_a4_envelope.hpp"     // detail::error_json_a4, make_correlation_id
#include "rest_a4_envelope_http.hpp" // detail::a4_denial (deny_service_scoped_scope_estimate) —
                                     // mints/reuses X-Correlation-Id so header and body agree
#include "scope_engine.hpp"
#include "sensitive_instruction_params.hpp" // redact_sensitive_instruction_params (#3136 blocker)
#include "web_utils.hpp"
#include "schedule_model.hpp" // ADR-0031 WS-A4 (seventh family): schedule_row_json, split out of workflow_model.hpp
#include "workflow_execution_list_model.hpp" // shared REST+MCP parser/row builder for the run list
#include "workflow_execute_routes.hpp" // #2146 batch B: POST /api/v1/workflows/{id}/execute
#include "workflow_four_eyes.hpp"      // four_eyes_stop_error, FourEyesRefusalTracker
#include "workflow_model.hpp" // #4030: shared workflow/workflow-execution row builders

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp> // log_token (the post-row recheck's audit detail and log lines)

#include <algorithm>
#include <cctype>
#include <deque>
#include <chrono>
#include <cstring>
#include <expected>
#include <format>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::server {

namespace {
/// The most structural JSON values of the JSON form of `POST /api/workflows` and `POST
/// /api/product-packs` (`{"yaml_source": "..."}`, one field): the central body-cap stage does not
/// scan these two classes because their other form is raw YAML, not JSON.
constexpr std::size_t kYamlEnvelopeMaxJsonValues = 1'000;
constexpr const char* kParamRejectRoute = "instruction_execute";
constexpr const char* kParamRejectReasons[] = {"shape", "violation", "schema_invalid"};

// A status the server decided itself when it gave up on a device (#2673), even if an answer
// arrived later. Only `ExecutionTracker::overlay_server_outcomes` puts one in a list; the
// drawer shows no exit code or duration for it.
[[nodiscard]] bool drawer_server_outcome(std::string_view status) {
    return status == "timed_out" || status == "unknown";
}

// What the executions drawer colours and counts as failed.
[[nodiscard]] bool drawer_counts_as_failed(std::string_view status) {
    return status == "failure" || status == "timeout" || status == "rejected" ||
           drawer_server_outcome(status);
}

// The Workflows page fragments answer every refusal and degrade as a 200 note (htmx drops
// 4xx/5xx bodies); nothing from the gate's own body reaches the fragment.
void fragment_note(httplib::Response& res, const char* attr, std::string_view text) {
    res.status = 200;
    res.headers.erase("Retry-After");
    res.set_content(std::string("<div class=\"empty-state\" data-") + attr + "=\"true\">" +
                        html_escape(std::string(text)) + "</div>",
                    "text/html; charset=utf-8");
}

// A render hint must not become a denial. A supervised-tier MCP token holds the grant yet is
// approval-gated on every non-MCP transport (mcp::requires_approval, the predicate
// AuthRoutes::require_tier_policy applies), so probing it through the gate would write one
// auth.approval_required row per probe per render. This answers from the session alone: no gate
// call, no row. A hint only; the action routes keep their own gate.
[[nodiscard]] bool approval_gated_hint(const std::optional<auth::Session>& session,
                                       std::string_view securable_type, std::string_view operation) {
    return session && !session->mcp_tier.empty() &&
           mcp::requires_approval(session->mcp_tier, securable_type, operation);
}

// Operate Executions page (`detail?view=page`): the collapsed responses list of the devices
// slot. The drawer keeps its own inline copy of this lookup in the detail route; the two
// must stay in step (primary query by execution id, legacy window fallback for rows
// without one, then the caller's scope filter once over the merged set). Returns at most
// `kDeviceResponsesCap` rows plus the pre-cap total, so a large run does not re-send every
// output on each live refresh.
struct PageResponses {
    std::vector<operate_pages::DeviceResponse> rows;
    std::size_t total{0};
    operate_pages::ResponsesState state{operate_pages::ResponsesState::kOk};
    ForensicsServed forensics; // #4990: the Forensics-tier rows among `rows` (the served ones)
};

/// What the drawer may show of the responses section (#4990): see `Deps::response_probe_fn`.
enum class ResponseAccess { kGranted, kDenied, kUnknown };

PageResponses collect_page_responses(ResponseStore* store, ResponseAccess access,
                                     const ResponseTierFilter& tier,
                                     const ForensicsPluginSet* forensics_plugins,
                                     const Execution& exec,
                                     const std::vector<AgentExecStatus>& visible_agents,
                                     const authz::VisibleSet& scope) {
    PageResponses out;
    // #4990: no Response:Read, or an unconfirmed check => no store read, no rows and no count (the
    // section says which).
    if (access == ResponseAccess::kDenied) {
        out.state = operate_pages::ResponsesState::kNeedsResponseRead;
        return out;
    }
    if (access == ResponseAccess::kUnknown) {
        out.state = operate_pages::ResponsesState::kPermissionUnconfirmed;
        return out;
    }
    if (!store || !store->is_open()) {
        out.state = operate_pages::ResponsesState::kUnavailable;
        return out;
    }
    ResponseQuery rq;
    rq.since = exec.dispatched_at;
    rq.until = exec.completed_at > 0 ? exec.completed_at : now_epoch_seconds();
    rq.limit = 500;
    auto primary = store->query_by_execution(exec.id, tier, rq);
    bool degraded = !primary.has_value();
    auto responses = primary.value_or(std::vector<StoredResponse>{});
    if (responses.empty()) {
        auto legacy = store->query(exec.definition_id, tier, rq);
        degraded = degraded || !legacy.has_value();
        std::unordered_map<std::string, bool> in_set;
        for (const auto& a : visible_agents)
            in_set[a.agent_id] = true;
        for (auto& r : legacy.value_or(std::vector<StoredResponse>{})) {
            if (r.execution_id.empty() && in_set.count(r.agent_id))
                responses.push_back(std::move(r));
        }
    }
    if (degraded)
        out.state = operate_pages::ResponsesState::kDegraded;
    std::vector<operate_pages::DeviceResponse> rows;
    for (auto& r : responses) {
        if (scope && !authz::in_scope(scope, r.agent_id))
            continue;
        ++out.total;
        if (out.rows.size() < operate_pages::kDeviceResponsesCap) {
            // A degraded read renders the degraded notice, never these rows, so they are not
            // "served" and must not be counted for the response.forensics.read row.
            if (!degraded)
                out.forensics.note(r.plugin, forensics_plugins);
            out.rows.push_back({std::move(r.agent_id), std::move(r.output),
                                std::move(r.error_detail), static_cast<int>(r.status), r.timestamp,
                                r.received_at_ms});
        }
    }
    return out;
}
} // namespace

void seed_instruction_param_rejected_metrics(yuzu::MetricsRegistry& metrics) {
    metrics.describe("yuzu_server_instruction_param_rejected_total",
                     "Instruction execute calls refused before any approval ticket or dispatch "
                     "because of the definition's stored parameter schema. reason=shape: params "
                     "is not a JSON object. reason=violation: the params do not match the schema "
                     "(HTTP 400). reason=schema_invalid: the stored schema cannot be prepared, so "
                     "the call fails closed (HTTP 500).",
                     "counter");
    // The v1 REST twin shares the legacy route's label (same capability); the MCP twin
    // (execute_instruction_definition) uses the `mcp` label. See instruction_execute.hpp.
    for (const char* route : {kParamRejectRoute, "mcp"})
        for (const char* reason : kParamRejectReasons)
            metrics.counter("yuzu_server_instruction_param_rejected_total",
                            {{"route", route}, {"reason", reason}});
}

// #4029: `product_pack_error_status`/`product_pack_client_message` moved to
// product_pack_model.hpp — the new GET /api/v1/product-packs* routes and the
// MCP list_product_packs/get_product_pack tools need the same classifiers,
// and a second file-local copy is exactly the duplication
// docs/api-twin-recipe.md's Rule 1 exists to prevent. See that header for the
// (unchanged) behavior/rationale.

// F031/#3481: the same per-kind delete dispatch is needed in two places now — DELETE
// /api/product-packs/:id's uninstall_fn, and POST /api/product-packs's new compensate_fn
// (best-effort undo of items install_fn already committed, on a late persist failure).
// Factored out so the two call sites can't drift.
//
// ADR-0058/ADR-0064: InstructionDefinition and Workflow pass through their store's real
// db_error/not_found split (kProductPackDbErrorPrefix) — a null/unopen store is a genuine
// unavailability, not "this item doesn't exist"; using the tolerated not_found prefix here
// would let the caller (ProductPackStore::uninstall()/install()'s compensation path) proceed
// as if the item were already gone while it's still live underneath. PolicyFragment/Policy's
// origin stores are still bool-only: `delete_fragment`/`delete_policy` answer a bare `false` for
// "absent", for "a policy still uses this fragment" (a refusal) and for a database fault alike. A
// `false` is therefore read back (get_fragment/get_policy, and for a fragment the policies that
// use it) so only the first two stay a tolerated not_found; a fault, or a read that cannot tell,
// is a db_error and aborts the uninstall before the pack is tombstoned. Without the read-back a
// lost lease on the fragment delete answered 200 and left a fragment naming a deleted definition.
static ItemUninstallFn make_item_delete_fn(InstructionStore* instruction_store,
                                           PolicyStore* policy_store,
                                           WorkflowEngine* workflow_engine) {
    return [instruction_store, policy_store, workflow_engine](
               const std::string& kind,
               const std::string& item_id) -> std::expected<void, std::string> {
        if (kind == "InstructionDefinition") {
            if (!instruction_store)
                return std::unexpected(std::string(kProductPackDbErrorPrefix) +
                                       "instruction store unavailable");
            return instruction_store->delete_definition(item_id);
        } else if (kind == "PolicyFragment") {
            if (!policy_store)
                return std::unexpected("not_found: policy fragment '" + item_id + "'");
            if (policy_store->delete_fragment(item_id))
                return {};
            const auto db_error = [&](const char* why) {
                return std::unexpected(std::string(kProductPackDbErrorPrefix) +
                                       "policy fragment '" + item_id + "' " + why);
            };
            const auto present = policy_store->get_fragment(item_id);
            if (!present)
                return db_error("could not be confirmed after a failed delete");
            if (!*present)
                return std::unexpected("not_found: policy fragment '" + item_id + "'");
            const auto used = policy_store->query_policies(
                PolicyQuery{.fragment_filter = item_id, .limit = 1});
            if (!used)
                return db_error("could not be checked for policies that use it");
            if (!used->empty())
                return std::unexpected("not_found: policy fragment '" + item_id +
                                       "' is still used by a policy");
            return db_error("was not deleted and no policy uses it");
        } else if (kind == "Policy") {
            if (!policy_store)
                return std::unexpected("not_found: policy '" + item_id + "'");
            if (policy_store->delete_policy(item_id))
                return {};
            const auto present = policy_store->get_policy(item_id);
            if (!present)
                return std::unexpected(std::string(kProductPackDbErrorPrefix) + "policy '" +
                                       item_id + "' could not be confirmed after a failed delete");
            if (!*present)
                return std::unexpected("not_found: policy '" + item_id + "'");
            return std::unexpected(std::string(kProductPackDbErrorPrefix) + "policy '" + item_id +
                                   "' was not deleted");
        } else if (kind == "Workflow") {
            if (!workflow_engine)
                return std::unexpected(std::string(kProductPackDbErrorPrefix) +
                                       "workflow engine unavailable");
            return workflow_engine->delete_workflow(item_id);
        }
        return std::unexpected("not_found: unsupported item kind '" + kind + "'");
    };
}

// Production overload — wraps the Server in an HttplibRouteSink and forwards
// to the sink-based body. Defined first so callers see a familiar signature.
void WorkflowRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

// Sink-based body — every route registration goes through `sink`, not `svr`,
// so the in-process TestRouteSink can capture handlers and dispatch synthesised
// requests against them without standing up an httplib::Server (#438).
//
// PR 2.5 (#670): the parameter list was 14 deps; PR 2 added a 15th
// (`execution_id` 6th-param to CommandDispatchFn doesn't count toward
// register_routes arity but the count sat at 16 args incl. callbacks);
// PR 3 needs the SSE event-bus pointer. The Deps struct collapses the
// signature to one parameter and keeps the body's local-variable shape
// unchanged via the rebinding step below — every callsite inside the
// function still reads `auth_fn`, `perm_fn`, etc. as before.
void WorkflowRoutes::register_routes(HttpRouteSink& sink, Deps deps) {

    // Rebind to local variables so the rest of the function body reads
    // unchanged. The captures inside route lambdas pick these up by
    // copy (functions) or by raw pointer (stores) — exactly as before
    // the deps refactor. Move-from `deps` happens for the function-typed
    // fields; pointers are trivially copied.
    auto auth_fn = std::move(deps.auth_fn);
    auto perm_fn = std::move(deps.perm_fn);
    // #1712 / #3290 Phase 2 — see WorkflowRoutes::FleetReadFn's doc comment.
    auto fleet_read_fn = std::move(deps.fleet_read_fn);
    auto response_probe_fn = std::move(deps.response_probe_fn); // #4990: quiet Response:Read probe
    auto audit_fn = std::move(deps.audit_fn);
    auto persist_audit_fn = std::move(deps.persist_audit_fn); // #4990
    auto probe_perm_fn = std::move(deps.probe_perm_fn);
    auto emit_fn = std::move(deps.emit_fn);
    auto emit_event_fn = std::move(deps.emit_event_fn);
    auto scope_fn = std::move(deps.scope_fn);
    auto* workflow_engine = deps.workflow_engine;
    auto* execution_tracker = deps.execution_tracker;
    auto schedule_api = deps.schedule_api; // ADR-0031 WS-A4 (seventh family)
    auto workflow_api = deps.workflow_api; // ADR-0031 WS-A4 (eighth family)
    auto* product_pack_store = deps.product_pack_store;
    auto* instruction_store = deps.instruction_store;
    auto* policy_store = deps.policy_store;
    auto referrers_fn = deps.referrers_fn; // M2: the pack uninstall's definition-referrer guard
    auto* approval_manager = deps.approval_manager;
    auto* response_store = deps.response_store;
    const auto* forensics_plugins = deps.forensics_plugins; // #4990
    auto forensics_visibility_fn = deps.forensics_visibility_fn; // #4990
    auto* execution_event_bus = deps.execution_event_bus;
    auto* metrics = deps.metrics;
    auto* capability_registry = deps.capability_registry; // BR-001
    auto cmd_dispatch = std::move(deps.command_dispatch_fn);
    auto cmd_dispatch_concurrency = std::move(deps.command_dispatch_fn_concurrency);
    // K-R7-02 / PLAN-006: per-request DispatchCaller derivation. A missing
    // callback fails CLOSED on visibility at each dispatch site (empty
    // principal, present-empty set, deny all).
    auto caller_fn = std::move(deps.caller_fn);

    // -- HTMX fragments --------------------------------------------------------

    // GET /fragments/executions -- execution history HTMX fragment.
    //
    // Information design:
    //   - Status icon + .exec-row--{class} carries the headline pre-attentively;
    //     failed rows get a red left-border stripe so the eye finds them without
    //     re-sorting.
    //   - Fan-out is encoded as a 4-segment SVG sparkbar (succeeded / failed /
    //     pending / running). Length = count, hue = status. See
    //     `render_status_sparkbar` for the rounding-safe renderer.
    //   - Time renders as a coarse "3m ago" string; ISO-8601 UTC lives in the
    //     cell title= for forensic copy/paste. Mixed-timezone display is a
    //     known failure mode.
    //   - For failed rows we show a 1-line truncation (UTF-8-safe, 80 chars)
    //     of the most recent agent error_detail, populated via correlated
    //     subquery in `query_executions` so there is no N×M lookup.
    //   - Each row carries `hx-trigger="click once"` so the detail fragment is
    //     fetched at most once per row; subsequent clicks toggle visibility.
    //
    // The optional `definition_id` query param filters the list to one
    // definition. Click-handling on the trend sparkline (PR 4) and the
    // dashboard's per-instruction detail page (future) pass it through.
    //
    // Confinement (ADR-0017): the SOLE gate is `fleet_read_fn`
    // (require_fleet_read) -- never stacked with perm_fn on the same
    // (Execution, Read) pair. A confined caller gets the SAME owner-or-visible
    // view as the v1 twin GET /api/v1/executions; a service-scoped session's
    // owner key is empty (execution_owner_key), so it is visible-only on every
    // execution surface (#5557): the admission predicate is pushed into SQL
    // BEFORE the LIMIT (a page of 50 invisible rows must not starve the
    // visible ones), each surviving row's counters and error preview are
    // recomputed from the in-scope agent rows only (so neither the preview
    // text nor the `title=` attribute can carry an out-of-scope agent's
    // error), and a store degrade renders an honest 200 degrade note (data-degraded),
    // never "No executions yet" (the htmx config drops 4xx/5xx bodies).
    // An unconfined caller's output is unchanged.
    sink.Get("/fragments/executions", [auth_fn, fleet_read_fn, execution_tracker,
                                        instruction_store](const httplib::Request& req,
                                                           httplib::Response& res) {
        // Fragment-local degrade note. Rendered at HTTP 200, NOT 503: the dashboard htmx
        // config (responseHandling `[45]..` swap:false) drops 4xx/5xx bodies, so a 503 here
        // left the panel on "Loading..." forever. Only the HTTP-200-for-a-degrade part
        // follows dex_routes.cpp /fragments/dex/perf/apps and verify_routes.hpp; the
        // data-degraded attribute itself is new here. The note is honest (never "No
        // executions yet") and carries data-degraded for machine detection. The gate's own
        // A4 JSON 403/503 are rewritten to a 200 note below for the same htmx reason (the
        // gate's audit row is written before the rewrite and is unaffected); a 401 is left
        // untouched so an unauthenticated caller still gets the gate's response.
        auto degraded = [&res](const char* kind, const char* text) {
            res.status = 200;
            res.set_content(std::string("<div class=\"empty-state\" data-degraded=\"") + kind +
                                "\">" + text + "</div>",
                            "text/html; charset=utf-8");
        };
        if (!fleet_read_fn) {
            spdlog::error("/fragments/executions: fleet_read_fn unwired -- "
                          "misconfigured call site; failing closed");
            degraded("unavailable", "Executions unavailable (service not available). Contact "
                                    "an administrator if this persists.");
            return;
        }
        auto gate = fleet_read_fn(req, res, "Execution", "Read");
        if (!gate.admitted) {
            // The gate already wrote its A4 error body + status AND its audit row. htmx
            // drops 4xx/5xx bodies, so a 503/403 would leave the panel on "Loading..."
            // forever: replace those two with a 200 note. Any other status (401 etc.) is
            // left exactly as the gate wrote it.
            if (res.status == 503) {
                res.headers.erase("Retry-After");
                degraded("gate", "Executions unavailable (the authorization service could not "
                                 "be reached). Retry shortly.");
            } else if (res.status == 403) {
                // Deliberately generic: nothing from the gate's body (reason, role or
                // permission names) may reach the fragment.
                res.status = 200;
                res.set_content("<div class=\"empty-state\" data-denied=\"true\">You do not "
                                "have permission to view executions.</div>",
                                "text/html; charset=utf-8");
            }
            return;
        }
        if (!execution_tracker) {
            degraded("unavailable", "Not available");
            return;
        }

        ExecutionQuery q;
        q.limit = 50;
        // Only the LIST fragment renders last_error_detail inline; opt
        // into the correlated subquery here. Other consumers (health
        // probes, metrics ticks at server.cpp:1727) leave the default
        // false and pay zero subquery cost (arch-B2 / perf-B1).
        q.include_error_detail = true;
        // `view=page` (Operate Executions page) renders the same rows through
        // operate_pages::render_exec_list, after the same gate/scope/projection below.
        const bool view_page = req.get_param_value("view") == "page";
        // Filters are checked BEFORE any store read: a typo must read as an unknown filter,
        // never as "no results". An empty value is no filter (the page's All options).
        auto invalid_filter = [&res](const char* which) {
            res.status = 200;
            res.set_content(std::string("<div class=\"empty-state\" data-invalid=\"") + which +
                                "\">" +
                                std::string(operate_pages::kExecutionsUnknownFilterNote) + "</div>",
                            "text/html; charset=utf-8");
        };
        const std::string def_param = req.get_param_value("definition_id");
        if (!def_param.empty()) {
            const bool ok = def_param.size() <= 128 &&
                            std::all_of(def_param.begin(), def_param.end(), [](unsigned char c) {
                                return std::isalnum(c) || c == '.' || c == '_' || c == '-';
                            });
            if (!ok) {
                invalid_filter("definition_id");
                return;
            }
            q.definition_id = def_param;
        }
        const std::string status_param = req.get_param_value("status");
        if (!status_param.empty()) {
            // The statuses the tracker writes (execution_tracker.cpp: running at dispatch,
            // succeeded / completed at the terminal transition, cancelled, pending re-runs).
            static constexpr std::string_view kStatuses[] = {"running", "succeeded", "completed",
                                                             "cancelled", "pending"};
            if (std::find(std::begin(kStatuses), std::end(kStatuses), status_param) ==
                std::end(kStatuses)) {
                invalid_filter("status");
                return;
            }
            q.status = status_param;
        }
        // The page asks for one row past its 50 so "older rows exist" is known, not guessed.
        if (view_page)
            q.limit = 51;

        ExecutionScope scope_arg; // nullopt = unrestricted
        std::string username;
        ExecutionOwnerKey owner; // empty unless a confined, resolved session
        if (gate.scope) {
            auto session = auth_fn(req, res);
            if (!session)
                return;
            username = session->username;
            // #1634/#3789 precedent: an empty username under an engaged scope
            // must never silently widen the owner disjunct to "no owner
            // filter" for a confined caller.
            if (username.empty()) {
                spdlog::error("/fragments/executions: empty principal under a confined "
                              "read -- failing closed");
                degraded("unavailable", "Executions unavailable (service not available). "
                                        "Contact an administrator if this persists.");
                return;
            }
            // #5557: the owner key is empty for a service-scoped session (its username is the
            // MINTER's identity, so a minter-keyed disjunct would list every execution the minter
            // dispatched outside the token's service tag scope, ADR-1006). Such a session sees
            // only executions that touched an in-scope agent, in SQL and in the per-row check.
            owner = execution_owner_key(*session);
            scope_arg = confined_list_scope(owner, gate.scope);
        }

        auto execs_opt = execution_tracker->query_executions_checked(q, scope_arg);
        if (!execs_opt) {
            degraded("tracker", "Execution tracker degraded, retry shortly.");
            return;
        }
        std::vector<Execution> execs = std::move(*execs_opt);
        if (gate.scope) {
            std::vector<std::string> ids;
            ids.reserve(execs.size());
            for (const auto& e : execs)
                ids.push_back(e.id);
            // Scope the read in SQL: a confined caller must not pull every agent row of
            // every listed execution (a fleet-wide execution has one row per agent).
            // execution_visible/confined_projection ignore out-of-scope rows, so the
            // served result is identical to the unfiltered read.
            auto statuses_opt = execution_tracker->get_agent_statuses_for_executions_checked(
                ids, scope_arg->visible_agents);
            if (!statuses_opt) {
                degraded("tracker", "Execution tracker degraded, retry shortly.");
                return;
            }
            // #2673: visibility is decided on the agent rows; counts also include the
            // outcomes the server decided itself.
            auto counted = *statuses_opt;
            if (!execution_tracker->overlay_server_outcomes(counted, ids,
                    std::vector<std::string>(gate.scope->begin(), gate.scope->end()))) {
                degraded("tracker", "Execution tracker degraded, retry shortly.");
                return;
            }
            static const std::vector<AgentExecStatus> kEmptyStatuses;
            std::vector<Execution> projected;
            projected.reserve(execs.size());
            for (const auto& e : execs) {
                auto it = statuses_opt->find(e.id);
                const auto& statuses = it != statuses_opt->end() ? it->second : kEmptyStatuses;
                if (!execution_visible(e, statuses, gate.scope, owner))
                    continue;
                auto counts = confined_projection(counted[e.id], gate.scope);
                Execution row = e;
                row.agents_targeted = counts.agents_targeted;
                row.agents_responded = counts.agents_responded;
                row.agents_success = counts.agents_success;
                row.agents_failure = counts.agents_failure;
                // BOTH the inline preview and the title= attribute read this
                // field below: the confined value, never the unscoped
                // correlated-subquery text.
                row.last_error_detail = counts.last_error_detail;
                projected.push_back(std::move(row));
            }
            execs = std::move(projected);
        }
        if (view_page) {
            operate_pages::ExecListView view;
            view.confined = gate.scope.has_value();
            view.filtered = !def_param.empty() || !status_param.empty();
            if (execs.size() > 50) {
                view.truncated = true;
                execs.resize(50);
            }
            operate_pages::NameLookupMemo names(
                operate_pages::instruction_name_resolver(instruction_store));
            view.rows.reserve(execs.size());
            for (const auto& e : execs) {
                operate_pages::ExecRow row;
                row.id = e.id;
                row.definition_id = e.definition_id;
                row.definition_name = names.label(e.definition_id);
                row.status = e.status;
                row.dispatched_by = e.dispatched_by;
                row.last_error_detail = e.last_error_detail;
                row.rerun_of = e.rerun_of;
                row.agents_targeted = e.agents_targeted;
                row.agents_responded = e.agents_responded;
                row.agents_success = e.agents_success;
                row.agents_failure = e.agents_failure;
                row.dispatched_at = e.dispatched_at;
                view.rows.push_back(std::move(row));
            }
            // Fleet-wide figures never reach a confined view; a store failure omits the strip
            // rather than printing zeros. The list route does not audit, so neither does this.
            std::string strip;
            if (!gate.scope && execution_tracker) {
                if (auto fs = execution_tracker->get_fleet_summary_checked(std::nullopt, false)) {
                    strip = operate_pages::render_stats_strip(
                        {fs->executions_today, fs->total_executions, fs->overall_success_rate,
                         fs->avg_duration_seconds});
                }
            }
            res.set_content(strip + operate_pages::render_exec_list(view),
                            "text/html; charset=utf-8");
            return;
        }
        std::string html;
        if (execs.empty()) {
            // A confined caller's empty page does NOT mean the fleet has no executions
            // (out-of-scope ones may exist), so it gets its own, truthful wording.
            html = gate.scope
                       ? "<div class=\"empty-state\">No executions visible in your scope.</div>"
                       : "<div class=\"empty-state\">No executions yet.</div>";
            res.set_content(html, "text/html; charset=utf-8");
            return;
        }

        html = "<div class=\"tw\"><table class=\"exec-table\"><thead><tr>"
               "<th>Status</th>"
               "<th>Definition</th>"
               "<th>Fan-out</th>"
               "<th>Agents</th>"
               "<th>Result preview</th>"
               "<th>Dispatched by</th>"
               "<th>Time</th>"
               "</tr></thead><tbody>";

        // Per-request memo of the resolved (label, title) per definition_id: a page lists up
        // to 50 rows but typically few distinct definitions, and each get_definition is a
        // pool lease bounded at 2 s. The outcome is cached whatever it was (including the
        // id-truncated fallback after a DB error), so a failing id is attempted once per
        // request, not once per row.
        std::unordered_map<std::string, std::pair<std::string, std::string>> def_labels;

        for (const auto& e : execs) {
            // Status hue + row stripe.
            std::string row_class = "exec-row exec-row--" + e.status;
            std::string status_cls = "status-" + e.status;

            // Fan-out counts. The list-view bar shows succeeded / failed /
            // pending — running is folded into pending here because
            // agents_responded only counts terminal statuses; PR 1.4's
            // detail drawer queries per-agent statuses and shows the full
            // 4-bucket breakdown.
            int succeeded = e.agents_success;
            int failed = e.agents_failure;
            int responded = e.agents_responded;
            int targeted = e.agents_targeted;
            // #2673: final = succeeded + failed; a timed-out device has not responded.
            int pending = targeted > succeeded + failed ? (targeted - succeeded - failed) : 0;
            int running = 0; // distinguishable only in the detail drawer

            // Definition name (or fallback to truncated id), memoized per request.
            auto memo = def_labels.find(e.definition_id);
            if (memo == def_labels.end()) {
                std::string label;
                std::string title;
                if (instruction_store && instruction_store->is_open() && !e.definition_id.empty()) {
                    // ADR-0058: a DB-error outer result falls through to the id-truncated
                    // fallback below, same as a not-found inner optional did pre-migration
                    // - this is a best-effort display label, not a security/dispatch path.
                    auto def_result = instruction_store->get_definition(e.definition_id);
                    if (def_result && *def_result && !(*def_result)->name.empty()) {
                        label = (*def_result)->name;
                        title = e.definition_id;
                    }
                }
                if (label.empty()) {
                    label = e.definition_id.empty() ? std::string{"<unknown>"}
                                                    : e.definition_id.substr(0, 12);
                    title = e.definition_id;
                }
                memo = def_labels
                           .emplace(e.definition_id,
                                    std::pair{std::move(label), std::move(title)})
                           .first;
            }
            const std::string& def_label = memo->second.first;
            const std::string& def_title = memo->second.second;

            std::string first_error;
            if (failed > 0 && !e.last_error_detail.empty()) {
                first_error = truncate_utf8(e.last_error_detail, 80);
            }

            // The exec-time cell carries `data-epoch-ms` and the JS in
            // instruction_ui.cpp's `renderLocalTimes()` formats it as
            // `HH:MM:SS.mmm <TZ>` in the operator's local timezone (UAT
            // 2026-05-06 #9). The server-rendered text inside the cell
            // is the UTC fallback for no-JS environments; the title
            // attribute keeps the full ISO timestamp with date for
            // cross-day hover correlation.
            std::string time_iso = format_iso_utc(e.dispatched_at);
            int64_t time_ms = e.dispatched_at * 1000;

            // PR 3: data-execution-id / data-execution-status drive the
            // SSE EventSource bootstrap on drawer expand. Status is the
            // execution-row status at LIST-render time; the SSE handler
            // re-validates terminality server-side and returns 410 Gone
            // if the execution finished between LIST render and click,
            // so the client doesn't need to over-think the staleness
            // window.
            html += "<tr class=\"" + row_class +
                    "\" tabindex=\"0\" "
                    "data-execution-id=\"" +
                    html_escape(e.id) +
                    "\" "
                    "data-execution-status=\"" +
                    html_escape(e.status) +
                    "\" "
                    "onclick=\"toggleExecDetail(this)\" "
                    "onkeydown=\"if(event.key==='Enter'||event.key===' ')"
                    "{event.preventDefault();if(!event.repeat)this.click();}\" "
                    "hx-get=\"/fragments/executions/" +
                    html_escape(e.id) +
                    "/detail\" "
                    "hx-target=\"next .exec-detail-content\" "
                    "hx-trigger=\"click once\" "
                    "hx-swap=\"innerHTML\">";
            html += "<td><span class=\"status-badge " + status_cls + "\">" + html_escape(e.status) +
                    "</span></td>";
            html += "<td><span class=\"exec-def-name\" title=\"" + html_escape(def_title) + "\">" +
                    html_escape(def_label) + "</span></td>";
            html += "<td>" + render_status_sparkbar(succeeded, failed, running, pending) + "</td>";
            html += "<td class=\"exec-agent-count\">" + std::to_string(succeeded) + "/" +
                    std::to_string(failed) + " of " + std::to_string(targeted) + "</td>";
            html += "<td class=\"exec-error-preview\" title=\"" + html_escape(e.last_error_detail) +
                    "\">" + html_escape(first_error) + "</td>";
            html += "<td>" + html_escape(e.dispatched_by) + "</td>";
            html += "<td class=\"exec-time\" data-epoch-ms=\"" + std::to_string(time_ms) +
                    "\" title=\"" + html_escape(time_iso) + "\">" + html_escape(time_iso) + "</td>";
            html += "</tr>";

            // Empty drawer placeholder; HTMX targets the inner div on first
            // click. CSS hides this row until JS toggles `.exec-detail.open`.
            html += "<tr class=\"exec-detail\"><td colspan=\"7\">"
                    "<div class=\"exec-detail-content\">"
                    "<div class=\"empty-state\">Loading…</div>"
                    "</div></td></tr>";
        }
        html += "</tbody></table></div>";
        res.set_content(html, "text/html; charset=utf-8");
    });

    // GET /fragments/executions/{id}/detail -- per-execution detail drawer.
    //
    // Information design:
    //   - KPI strip (top): Total, Succeeded, Failed, p50, p95 — primary scan
    //     target. p50/p95 fall back to "—" if any agent is still running.
    //   - Agent grid: one CSS-grid cell per agent, colored by status. Small
    //     multiples for fan-out — discloses cluster-of-failures patterns that
    //     a 200-row table never could. Bucketed into deciles when fan-out
    //     exceeds 1024 to keep the DOM tractable.
    //   - Per-agent table: failed-first, then duration DESC. Inline
    //     server-rendered horizontal duration bars scaled to the slowest
    //     agent in this run so tail-latency outliers pop visually.
    //   - Responses: collapsed by default (<details>) so opening a drawer
    //     doesn't dump 500 rows. Long output rows collapse individually.
    //   - Sidebar: definition + scope + parameters + dispatched_by/at —
    //     reference data, not scan data.
    //
    // RBAC: Read on Execution. Same securable as MCP `get_execution_status`.
    // Correlation with responses uses the timestamp+agent join (PR 2 swaps
    // to exact `execution_id` correlation transparently).
    sink.Get(
        R"(/fragments/executions/([A-Za-z0-9_-]{1,128})/detail)",
        [auth_fn, fleet_read_fn, response_probe_fn, audit_fn, persist_audit_fn, probe_perm_fn,
         execution_tracker, instruction_store, response_store, forensics_plugins,
         forensics_visibility_fn](
            const httplib::Request& req, httplib::Response& res) {
            // #1712 / #3290 Phase 2 — migrated onto require_fleet_read
            // (fleet_read_fn), mirroring query_installed_software / the REST
            // /api/v1/inventory/software twin exactly: the gate is now the
            // SOLE auth+authz check for this route (it calls require_auth
            // internally). It is never stacked with perm_fn (the BLOCKING defect
            // require_fleet_read's own doc comment warns against). auth_fn is
            // re-read only to obtain the admitted principal for the dispatcher
            // ownership rule below. Scopes the "Responses" section below
            // (#1712); the per-agent status grid above it reads from
            // ExecutionTracker, a distinct store from ResponseStore -- it is
            // filtered too, once, immediately after fetch (see the grid
            // fetch below), a same-PR adversarial-review finding: the gate
            // migration itself admits a confined caller class the old flat
            // gate denied outright, so the grid needed the same filter as
            // the responses section, not just the table.
            if (!fleet_read_fn) {
                spdlog::error("/fragments/executions/.../detail: fleet_read_fn unwired — "
                              "misconfigured call site; failing closed");
                res.status = 503;
                res.set_content("<div class=\"empty-state\">Service unavailable</div>",
                                "text/html; charset=utf-8");
                return;
            }
            auto gate = fleet_read_fn(req, res, "Execution", "Read");
            if (!gate.admitted)
                return; // gate already wrote the A4 error body + status.
            auto session = auth_fn(req, res);
            if (!session)
                return;
            // #4990: the gate above is Execution:Read, a lower tier than the Response:Read the
            // stored output needs. The responses section is therefore served only to a caller who
            // also holds Response:Read, decided by a QUIET probe (`Deps::response_probe_fn`: no
            // denial row for a cookie session, a 503 told apart from a refusal), and then only the
            // rows the Forensics filter permits. The Execution:Read gate.scope keeps driving the
            // confined-projection redaction and the row scope filter below, met with the
            // Response:Read scope, so the effective row scope is the meet. An unwired probe is
            // "not proven" = no responses section.
            ResponseAccess response_access = ResponseAccess::kDenied;
            authz::VisibleSet response_scope; // nullopt = Response:Read is unconfined
            if (response_probe_fn) {
                httplib::Response probe_res; // scratch: the probe's own 401/403/503 body
                const auto response_gate = response_probe_fn(req, probe_res, "Response", "Read");
                if (response_gate.admitted) {
                    response_access = ResponseAccess::kGranted;
                    response_scope = response_gate.scope;
                } else if (probe_res.status == 503) {
                    response_access = ResponseAccess::kUnknown;
                }
            }
            // Not derived when the section is withheld: nothing below reads the store then. An
            // Unknown Forensics answer reads nothing either and renders the unconfirmed notice (not
            // "no responses"), so the filter below is only ever used for a resolved answer.
            const auto tier_resolved =
                response_access == ResponseAccess::kGranted
                    ? tier_filter_for(req, forensics_visibility_fn, forensics_plugins)
                    : std::expected<ResponseTierFilter, ForensicsUnknown>{
                          ResponseTierFilter::refuse_unwired()};
            if (response_access == ResponseAccess::kGranted && !tier_resolved)
                response_access = ResponseAccess::kUnknown;
            const ResponseTierFilter tier =
                tier_resolved ? *tier_resolved : ResponseTierFilter::refuse_unwired();
            const authz::VisibleSet row_scope = authz::meet(gate.scope, response_scope);
            // #4990: the drawer's `response.forensics.read` row, written only when the rendered
            // responses include a Forensics-tier plugin's. Set-and-proceed: a failed persist sets
            // `Sec-Audit-Failed` and the drawer still renders. Both render branches call it.
            auto emit_drawer_forensics_audit = [&](const ForensicsServed& served,
                                                   const httplib::Request& r,
                                                   httplib::Response& out, const std::string& id,
                                                   ForensicsSurface surface) {
                if (!served.any())
                    return;
                (void)emit_forensics_read_audit(persist_audit_fn, r, out, served, id, surface);
            };
            if (!execution_tracker) {
                res.status = 503;
                res.set_content("<div class=\"empty-state\">Tracker not available</div>",
                                "text/html; charset=utf-8");
                return;
            }
            auto exec_id = req.matches[1].str();
            // Governance fix (#2146 A2-R1 Gate 8 re-review): was the plain
            // get_execution(), which collapses "row genuinely absent" and
            // "read degraded" (pool/query failure) to the same nullopt -- a
            // transient degrade here fell through to the not-found +
            // denial-audit branch below, producing a FALSE 404 for a
            // legitimate owner and a permanently wrong CC7.2 audit trail for
            // a non-owner. get_execution_checked's outer std::expected
            // distinguishes the two; the degrade branch below matches this
            // same route's own agents_opt degrade handling just underneath.
            auto exec_r = execution_tracker->get_execution_checked(exec_id);
            if (!exec_r) {
                res.status = 503;
                res.set_content(
                    "<div class=\"empty-state\">Execution tracker degraded, retry "
                    "shortly.</div>",
                    "text/html; charset=utf-8");
                return;
            }
            const auto& exec_opt = *exec_r;
            // #1634 (Doomgoose review finding, important): fail closed on a
            // transient tracker degrade rather than silently treat it as
            // "zero agents" — see get_agent_statuses_checked's doc comment.
            // Fetched unconditionally (not gated on gate.scope): every
            // downstream consumer of `agents` below (KPI counts, decile
            // bucketing, the per-agent table, the legacy-fallback in_set
            // join) needs the real set for BOTH restricted and unrestricted
            // callers — only the visibility/audit decision below is
            // scope-conditional.
            auto agents_opt = execution_tracker->get_agent_statuses_checked(exec_id);
            if (!agents_opt) {
                res.status = 503;
                res.set_content(
                    "<div class=\"empty-state\">Execution tracker degraded — retry "
                    "shortly.</div>",
                    "text/html; charset=utf-8");
                return;
            }
            auto agents = std::move(*agents_opt);
            bool has_visible_agent = false;
            if (gate.scope) {
                for (const auto& a : agents)
                    has_visible_agent = authz::in_scope(gate.scope, a.agent_id) || has_visible_agent;
            }
            // #5557: the owner KEY, never the raw username (a service-scoped session's username
            // is its minter's).
            const bool owns_execution =
                exec_opt && execution_owner_key(*session).owns(*exec_opt);
            if (!exec_opt || (gate.scope && !owns_execution && !has_visible_agent)) {
                // #1634 (governance Gate 6 compliance-officer finding): a
                // suppressed cross-operator read attempt is CC7.2-evidence-worthy
                // the same way the REST twin (GET /api/v1/executions/{id},
                // action execution.detail.fetch) and MCP get_execution_status
                // already audit their own denials — this route keeps its own
                // pre-existing action name (execution.detail.view, matching
                // its success row below) rather than adopting the REST twin's,
                // but uses the SAME non-distinguishing detail text so no
                // enumeration oracle is reopened via query_audit_log.
                (void)audit_fn(req, "execution.detail.view", "denied", "Execution", exec_id,
                               "not found or outside caller's fleet-read scope");
                res.status = 404;
                res.set_content("<div class=\"empty-state\">Execution not found</div>",
                                "text/html; charset=utf-8");
                return;
            }
            const auto& exec = *exec_opt;
            // #1634 residual: status rows are response-arrival seeded. A confined
            // non-dispatcher sees a teammate's in-scope execution only after the
            // first visible response lands; this fails safe and avoids metadata leaks.
            // #1712 adversarial-review finding (blocker): migrating this route's
            // gate onto require_fleet_read admits a caller class (confined-only
            // via the #1715(a) additive grant) the OLD flat perm_fn gate denied
            // outright -- that caller previously got a 403 for this whole route,
            // never partial data. Filtering ONLY the "Responses" section (below)
            // and not this status grid would mean the gate migration itself
            // WIDENS what a newly-admitted confined caller sees, not narrows it.
            // Filtered here, once, so every downstream consumer (KPI counts,
            // decile bucketing, the per-agent table, and the legacy-fallback
            // in_set join) sees only in-scope agents -- same pattern as the
            // Responses section's authz::in_scope filter below.
            if (gate.scope) {
                std::vector<AgentExecStatus> visible;
                visible.reserve(agents.size());
                for (auto& a : agents) {
                    if (authz::in_scope(gate.scope, a.agent_id))
                        visible.push_back(std::move(a));
                }
                agents.swap(visible);
            }

            // -- Definition lookup -------------------------------------------
            std::string def_name = exec.definition_id;
            if (instruction_store && instruction_store->is_open() && !exec.definition_id.empty()) {
                // ADR-0058: a DB-error outer result falls through to the id fallback
                // above, same as a not-found inner optional did pre-migration.
                if (auto def_result = instruction_store->get_definition(exec.definition_id);
                    def_result && *def_result && !(*def_result)->name.empty()) {
                    def_name = (*def_result)->name;
                }
            }

            // -- Operate Executions page: the "Selected execution" panel -----
            // Same gate, scope filter, 404 and degrade branches above; only the rendering
            // differs. A confined caller's counters are recomputed from the in-scope
            // agent rows (`agents` was filtered above) and scope/parameters are the same
            // redaction constant the drawer sidebar uses below.
            if (req.get_param_value("view") == "page") {
                operate_pages::ExecSelectedView view;
                view.confined = gate.scope.has_value();
                operate_pages::ExecRow& row = view.row;
                row.id = exec.id;
                row.definition_id = exec.definition_id;
                row.definition_name = def_name;
                row.status = exec.status;
                row.dispatched_by = exec.dispatched_by;
                row.rerun_of = exec.rerun_of;
                row.dispatched_at = exec.dispatched_at;
                row.agents_targeted = exec.agents_targeted;
                row.agents_responded = exec.agents_responded;
                row.agents_success = exec.agents_success;
                row.agents_failure = exec.agents_failure;
                if (gate.scope) {
                    auto counted = agents; // #2673: plus the outcomes the server decided
                    if (!execution_tracker->overlay_server_outcomes(exec.id, counted,
                    std::vector<std::string>(gate.scope->begin(), gate.scope->end()))) {
                        res.status = 503;
                        res.set_content("<div class=\"empty-state\">Execution tracker degraded "
                                        "— retry shortly.</div>",
                                        "text/html; charset=utf-8");
                        return;
                    }
                    const auto c = confined_projection(counted, gate.scope);
                    row.agents_targeted = c.agents_targeted;
                    row.agents_responded = c.agents_responded;
                    row.agents_success = c.agents_success;
                    row.agents_failure = c.agents_failure;
                }
                view.scope_expression =
                    gate.scope ? "(redacted - confined view)" : exec.scope_expression;
                view.parameter_values =
                    gate.scope ? "(redacted - confined view)" : exec.parameter_values;
                view.completed_at = exec.completed_at;
                // Render hint for the Cancel button only (the cancel route re-gates on
                // Execution:Execute + Execution:Read). One probe, only for a live row;
                // unwired probe = not probed = attribute omitted.
                if (probe_perm_fn && (exec.status == "running" || exec.status == "pending"))
                    view.can_cancel = probe_perm_fn(req, "Execution", "Execute") ? 1 : 0;
                // The "Device results" slot rides in the same response (one fetch, one audit
                // row). `agents` is already scope-filtered above; a confined caller gets no
                // dispatched-device count (it would subtract to an out-of-scope number).
                operate_pages::ExecDevicesView devs;
                devs.execution_id = exec.id;
                devs.definition_name = def_name;
                if (!gate.scope)
                    devs.targeted = exec.agents_targeted;
                devs.rows.reserve(agents.size());
                for (const auto& a : agents)
                    devs.rows.push_back({a.agent_id, a.status, a.error_detail, a.exit_code,
                                         a.dispatched_at, a.completed_at});
                auto pr = collect_page_responses(response_store, response_access, tier,
                                                 forensics_plugins, exec, agents, row_scope);
                devs.responses = std::move(pr.rows);
                devs.responses_total = pr.total;
                devs.responses_state = pr.state;
                res.set_content(operate_pages::render_exec_selected(view) +
                                    operate_pages::render_exec_devices(devs),
                                "text/html; charset=utf-8");
                emit_drawer_forensics_audit(pr.forensics, req, res, exec.id,
                                            ForensicsSurface::kExecutionsPage);
                // Same forensic-read audit row as the drawer below: one per selection.
                audit_fn(req, "execution.detail.view", "success", "Execution", exec.id, "");
                return;
            }

            // #2673/#3844: the deadline sweep writes no agent row for a device it gave up on.
            // Add those outcomes before counting, as the include=agents reads do, or the
            // re-read that follows `execution-completed` drops them. `agents` keeps the stored
            // rows for the responses section below.
            auto shown = agents;
            bool given_up_unread = false;
            {
                std::optional<std::vector<std::string>> visible;
                if (gate.scope)
                    visible.emplace(gate.scope->begin(), gate.scope->end());
                // On failure `shown` keeps the stored rows and the drawer says so. A 503 here
                // would not be swapped in, and the row's one-time load would stay "Loading…".
                given_up_unread =
                    !execution_tracker->overlay_server_outcomes(exec.id, shown, visible);
            }

            // -- Per-agent metrics: bucket counts + duration vector ----------
            int succeeded = 0, failed = 0, running = 0, pending = 0;
            int64_t max_dur_ms = 0;
            std::vector<int64_t> durations_ms;
            durations_ms.reserve(shown.size());
            bool any_running = false;
            for (const auto& a : shown) {
                if (a.status == "success")
                    ++succeeded;
                else if (drawer_counts_as_failed(a.status))
                    ++failed;
                else if (a.status == "running") {
                    ++running;
                    any_running = true;
                } else
                    ++pending;

                // A given-up device may have answered later; its row shows no duration, so
                // it feeds no duration figure either. The REST and MCP KPI figures
                // (`compute_execution_kpi`) DO include that late device's duration, so the
                // drawer's p50/p95 can differ from theirs for the same run.
                int64_t dispatched = a.dispatched_at;
                int64_t completed = a.completed_at;
                if (!drawer_server_outcome(a.status) && dispatched > 0 && completed > dispatched) {
                    int64_t dur = (completed - dispatched) * 1000; // → ms
                    durations_ms.push_back(dur);
                    if (dur > max_dur_ms)
                        max_dur_ms = dur;
                }
            }

            // -- KPI strip ---------------------------------------------------
            // Sort once; both p50 and p95 index into the same sorted vector
            // (perf-B2 / cpp-S3). Empty when any agent is still running, the
            // sentinel branch in fmt_pct returns "—" without a sort.
            std::vector<int64_t> sorted_durations;
            if (!any_running && !durations_ms.empty()) {
                sorted_durations = durations_ms;
                std::sort(sorted_durations.begin(), sorted_durations.end());
            }
            auto fmt_pct = [&](double p) -> std::string {
                if (sorted_durations.empty())
                    return std::string{"—"};
                std::size_t idx = static_cast<std::size_t>(p * (sorted_durations.size() - 1));
                if (idx >= sorted_durations.size())
                    idx = sorted_durations.size() - 1;
                int64_t v = sorted_durations[idx];
                if (v < 1000)
                    return std::format("{} ms", v);
                if (v < 60000)
                    return std::format("{:.1f} s", v / 1000.0);
                return std::format("{}m {}s", v / 60000, (v % 60000) / 1000);
            };

            std::string html;
            html.reserve(8192);
            if (given_up_unread)
                html += "<div class=\"empty-state result-degrade-banner\" "
                        "data-given-up-unread=\"true\"><b>Figures may be incomplete.</b> "
                        "The outcomes for the devices the server gave up on could not be "
                        "read, so only stored device results are counted. Reload the page and "
                        "open the run again.</div>";
            html += "<div class=\"exec-detail-grid\">";

            // KPI strip — id-tagged for the SSE drawer (#exec-kpi-{id}). PR 3
            // listeners locate this strip via id and swap individual cell
            // values rather than re-rendering the whole strip.
            html += "<div class=\"exec-kpi-strip\" id=\"exec-kpi-" + html_escape(exec.id) + "\">";
            // #1712 adversarial-review + Gate 4 unhappy-path finding UP-1: for
            // an unscoped caller this must stay exec.agents_targeted (the
            // legitimate mid-dispatch total, byte-identical to pre-migration
            // -- see the SSE live-update path in instruction_ui.cpp's
            // execApplyProgress, which pushes this same field and must not
            // regress for that caller class). For a scoped caller, using the
            // unfiltered dispatch total here -- while Succeeded/Failed/the
            // grid are all correctly filtered -- discloses how many
            // out-of-scope agents exist by simple subtraction, the same
            // disclosure class dashboard_routes.cpp's render_results()
            // guards against by recomputing total_agent_count post-filter.
            html += std::format("<div class=\"exec-kpi\"><div class=\"exec-kpi-value\">{}</div>"
                                "<div class=\"exec-kpi-label\">Total</div></div>",
                                gate.scope ? shown.size()
                                           : static_cast<std::size_t>(exec.agents_targeted));
            html += std::format(
                "<div class=\"exec-kpi\"><div class=\"exec-kpi-value exec-kpi-value--ok\">{}</div>"
                "<div class=\"exec-kpi-label\">Succeeded</div></div>",
                succeeded);
            html += std::format(
                "<div class=\"exec-kpi\"><div class=\"exec-kpi-value exec-kpi-value--err\">{}</div>"
                "<div class=\"exec-kpi-label\">Failed</div></div>",
                failed);
            html += std::format("<div class=\"exec-kpi\"><div class=\"exec-kpi-value\">{}</div>"
                                "<div class=\"exec-kpi-label\">p50 duration</div></div>",
                                fmt_pct(0.5));
            html += std::format("<div class=\"exec-kpi\"><div class=\"exec-kpi-value\">{}</div>"
                                "<div class=\"exec-kpi-label\">p95 duration</div></div>",
                                fmt_pct(0.95));
            html += "</div>";

            // -- Agent grid (small multiples) -------------------------------
            html += "<div class=\"agent-grid-wrap\">";
            html += "<h4>Agent fan-out</h4>";
            html += "<div class=\"agent-grid\" id=\"agent-grid-" + html_escape(exec.id) + "\">";

            constexpr std::size_t kBucketThreshold = 1024;
            if (shown.size() > kBucketThreshold) {
                // Decile bucketing — render 10 buckets per status.
                // Keeps DOM bounded for huge fan-outs while preserving the
                // proportional-area read.
                struct Bucket {
                    int succeeded{0}, failed{0}, running{0}, pending{0};
                };
                Bucket buckets[10] = {};
                for (std::size_t i = 0; i < shown.size(); ++i) {
                    std::size_t b = i * 10 / shown.size();
                    if (b >= 10)
                        b = 9;
                    const auto& a = shown[i];
                    if (a.status == "success")
                        ++buckets[b].succeeded;
                    else if (drawer_counts_as_failed(a.status))
                        ++buckets[b].failed;
                    else if (a.status == "running")
                        ++buckets[b].running;
                    else
                        ++buckets[b].pending;
                }
                for (int i = 0; i < 10; ++i) {
                    const auto& b = buckets[i];
                    int total = b.succeeded + b.failed + b.running + b.pending;
                    const char* dom_status = b.failed > 0              ? "failed"
                                             : b.running > 0           ? "running"
                                             : b.pending > b.succeeded ? "pending"
                                                                       : "succeeded";
                    auto label =
                        std::format("Decile {}: {} succeeded / {} failed / {} running / {} pending",
                                    i + 1, b.succeeded, b.failed, b.running, b.pending);
                    html +=
                        std::format("<div class=\"agent-cell agent-cell--bucket agent-cell--{}\" "
                                    "title=\"{}\" aria-label=\"{}\">{}</div>",
                                    dom_status, html_escape(label), html_escape(label), total);
                }
            } else {
                for (const auto& a : shown) {
                    std::string dom_status;
                    if (a.status == "success")
                        dom_status = "succeeded";
                    else if (drawer_counts_as_failed(a.status))
                        dom_status = "failed";
                    else if (a.status == "running")
                        dom_status = "running";
                    else
                        dom_status = "pending";

                    int64_t dur_ms = 0;
                    if (a.dispatched_at > 0 && a.completed_at > a.dispatched_at) {
                        dur_ms = (a.completed_at - a.dispatched_at) * 1000;
                    }
                    const auto title =
                        drawer_server_outcome(a.status)
                            ? std::format("{} · {}", a.agent_id, a.status)
                            : std::format("{} · {} · {} ms", a.agent_id, a.status, dur_ms);
                    // Bind agent_id and exec_id via data-* attributes rather
                    // than interpolating into a JS string literal in an
                    // onclick handler. html_escape converts ' to &#39; which
                    // the HTML parser un-escapes BEFORE the JS lexer sees the
                    // attribute value, so a single quote in agent_id would
                    // terminate the JS literal and inject (UP-1). agent_id is
                    // wire-provided by the agent on Register and is not yet
                    // schema-validated. data-attribute + delegated listener
                    // in instruction_ui.cpp keeps the user-controlled bytes
                    // out of any JS-string context.
                    html += std::format("<div class=\"agent-cell agent-cell--{}\" "
                                        "title=\"{}\" aria-label=\"{}\" "
                                        "data-agent-id=\"{}\" data-exec-id=\"{}\"></div>",
                                        dom_status, html_escape(title), html_escape(title),
                                        html_escape(a.agent_id), html_escape(exec.id));
                }
            }
            html += "</div></div>"; // agent-grid + agent-grid-wrap

            // -- Per-agent table (failed first, then duration DESC) ----------
            html += "<div class=\"per-agent-table-wrap\">";
            html += "<h4>Agent results</h4>";
            html += "<table class=\"per-agent-table\"><thead><tr>"
                    "<th>Agent</th><th>Status</th><th>Exit</th><th>Duration</th>"
                    "<th>Error</th></tr></thead><tbody>";

            std::vector<AgentExecStatus> sorted_agents = shown;
            std::sort(sorted_agents.begin(), sorted_agents.end(),
                      [](const AgentExecStatus& l, const AgentExecStatus& r) {
                          auto rank = [](const std::string& s) {
                              if (drawer_counts_as_failed(s))
                                  return 0;
                              if (s == "running")
                                  return 1;
                              if (s == "pending")
                                  return 2;
                              return 3; // success last
                          };
                          int rl = rank(l.status), rr = rank(r.status);
                          if (rl != rr)
                              return rl < rr;
                          auto shown_duration = [](const AgentExecStatus& a) -> int64_t {
                              return !drawer_server_outcome(a.status) && a.dispatched_at > 0 &&
                                             a.completed_at > a.dispatched_at
                                         ? a.completed_at - a.dispatched_at
                                         : -1;
                          };
                          return shown_duration(l) > shown_duration(r);
                      });

            for (const auto& a : sorted_agents) {
                // Wire vocabulary for `a.status`: success / failure / timeout / rejected /
                // running / pending, plus the server's own timed_out / unknown. DOM/CSS
                // vocabulary is a separate set: succeeded / failed /
                // running / pending. Previous code emitted
                // `"status-" + a.status` — producing `.status-success` /
                // `.status-failure` / `.status-timeout` which had NO
                // matching CSS rule, so failed/timed-out agents
                // rendered with no colour. SSE swap then emitted yet a
                // third spelling (`.status-error`). Three vocabularies
                // for one concept (governance round ca-PR3-7).
                // Canonicalise here on the DOM vocabulary; the SSE swap
                // in instruction_ui.cpp does the same translation, so
                // initial render and live update produce identical
                // class strings. CSS gains `.status-succeeded` to
                // cover the new value alongside the existing
                // `.status-failed` / `.status-running` / `.status-pending`.
                std::string dom_status;
                if (a.status == "success")
                    dom_status = "succeeded";
                else if (drawer_counts_as_failed(a.status))
                    dom_status = "failed";
                else if (a.status == "running")
                    dom_status = "running";
                else
                    dom_status = "pending";
                std::string status_cls = "status-" + dom_status;

                int64_t dur_ms = 0;
                if (a.dispatched_at > 0 && a.completed_at > a.dispatched_at) {
                    dur_ms = (a.completed_at - a.dispatched_at) * 1000;
                }
                auto err_short = truncate_utf8(a.error_detail, 120);

                // data-* attributes (not id=) are the binding contract for
                // the agent-grid → row scroll. The legacy id is kept for any
                // future deep-link case but the click handler in
                // instruction_ui.cpp matches via getAttribute('data-agent-id')
                // so dash-in-id collisions (UP-19) cannot occur.
                html +=
                    std::format("<tr id=\"per-agent-row-{}-{}\" "
                                "data-exec-id=\"{}\" data-agent-id=\"{}\">"
                                "<td><code>{}</code></td>",
                                html_escape(exec.id), html_escape(a.agent_id), html_escape(exec.id),
                                html_escape(a.agent_id), html_escape(a.agent_id));
                // PR 3: `.per-agent-status` is the live-update binding.
                // The SSE `agent-transition` listener swaps innerHTML +
                // status-class on this span without re-rendering the row.
                html += "<td><span class=\"status-badge per-agent-status " + status_cls + "\">" +
                        html_escape(a.status) + "</span></td>";
                // No exit code or duration for a server-decided outcome, even if an answer
                // arrived later. Where none did, a "0" would read as a clean exit.
                if (drawer_server_outcome(a.status)) {
                    html += "<td class=\"per-agent-exit-code\">—</td><td>—</td>";
                } else {
                    html += "<td class=\"per-agent-exit-code\">" + std::to_string(a.exit_code) +
                            "</td>";
                    html += "<td>" + render_duration_bar_html(dur_ms, max_dur_ms, dom_status) +
                            std::format(" <span class=\"duration-text\">{} ms</span>", dur_ms) +
                            "</td>";
                }
                html += "<td title=\"" + html_escape(a.error_detail) + "\">" +
                        html_escape(err_short) + "</td></tr>";
            }
            html += "</tbody></table></div>";

            // -- Responses (collapsed) ---------------------------------------
            ForensicsServed inline_forensics; // #4990: filled when Forensics-tier rows are rendered
            html += "<div class=\"per-agent-responses-wrap\">";
            if (response_access == ResponseAccess::kDenied) {
                // #4990: no rows, no count, and no store read.
                html += "<details class=\"per-agent-responses\"><summary>Responses</summary>"
                        "<div class=\"empty-state\">Viewing responses requires the "
                        "<b>Response:Read</b> permission.</div></details>";
            } else if (response_access == ResponseAccess::kUnknown) {
                // #4990: the permission check could not be completed: no rows, no count, no store
                // read, and a sentence that is neither a refusal nor "no responses".
                html += "<details class=\"per-agent-responses\"><summary>Responses</summary>"
                        "<div class=\"empty-state result-degrade-banner\" "
                        "data-responses-permission-unconfirmed=\"true\">"
                        "<b>Responses unavailable.</b> The permission check for this view could "
                        "not be completed. This is <b>not</b> \"no responses\"; try again "
                        "shortly.</div></details>";
            } else if (response_store && response_store->is_open()) {
                ResponseQuery rq;
                rq.since = exec.dispatched_at;
                rq.until = exec.completed_at > 0 ? exec.completed_at : now_epoch_seconds();
                rq.limit = 500;
                // PR 2: prefer exact correlation via the new execution_id
                // column. Falls back to the legacy timestamp-window-+-agent
                // join on stores that haven't been backfilled to v2 yet
                // (response rows with execution_id='' from a pre-PR-2
                // server upgrade). Once an admin runs the backfill CLI
                // (PR 2.1 follow-up) and audits show 100% coverage, the
                // fallback can be removed.
                // #2691 (Doomgoose finding #7): still falls through to the
                // legacy-window attempt on empty exactly as an engaged-empty
                // result would (ADR-0039 deny-or-benign — this is an
                // informational drawer, not a gate), but `store_degraded`
                // stays distinguishable through to the render below so a
                // failed read doesn't print "No responses recorded."
                auto primary_opt = response_store->query_by_execution(exec.id, tier, rq);
                bool store_degraded = !primary_opt.has_value();
                auto responses = primary_opt.value_or(std::vector<StoredResponse>{});
                if (responses.empty()) {
                    auto legacy_opt = response_store->query(exec.definition_id, tier, rq);
                    store_degraded = store_degraded || !legacy_opt.has_value();
                    auto legacy = legacy_opt.value_or(std::vector<StoredResponse>{});
                    // Filter to agents that appear in this execution's
                    // status set, mirroring the pre-PR-2 best-effort join.
                    std::unordered_map<std::string, bool> in_set;
                    in_set.reserve(agents.size());
                    for (const auto& a : agents)
                        in_set[a.agent_id] = true;
                    for (auto& r : legacy) {
                        // Only fall back for legacy rows (empty
                        // execution_id). PR-2-tagged rows with a different
                        // execution_id are NOT this run's responses; the
                        // empty `responses` vector is the correct answer.
                        if (r.execution_id.empty() && in_set.count(r.agent_id))
                            responses.push_back(std::move(r));
                    }
                }
                std::vector<StoredResponse> filtered = std::move(responses);

                // #1712 / #3290 Phase 2 — scope filter (the gate's composed
                // meet(management-group, service-scope) VisibleSet). Applied
                // once, after the primary + legacy-window fallback have
                // already been merged into `filtered` above, so this single
                // filter covers both fetch paths. nullopt (TOP) ⇒ unfiltered
                // — byte-identical to the pre-#1712 path for that caller
                // class.
                if (row_scope) {
                    std::vector<StoredResponse> visible;
                    visible.reserve(filtered.size());
                    for (auto& r : filtered) {
                        if (authz::in_scope(row_scope, r.agent_id))
                            visible.push_back(std::move(r));
                    }
                    filtered.swap(visible);
                }

                // #4990: every row of `filtered` is rendered below.
                if (!store_degraded)
                    inline_forensics = summarize_forensics_served(filtered, forensics_plugins);
                html += std::format("<details class=\"per-agent-responses\">"
                                    "<summary>Show responses ({})</summary>",
                                    filtered.size());
                if (store_degraded) {
                    html += "<div class=\"empty-state result-degrade-banner\">"
                            "<b>Responses unavailable.</b> The response store could "
                            "not be read (Postgres pool/query degraded). This is "
                            "<b>not</b> \"no responses\" — retry shortly.</div>";
                } else if (filtered.empty()) {
                    html += "<div class=\"empty-state\">No responses recorded.</div>";
                } else {
                    html += "<table class=\"per-agent-responses-table\"><thead><tr>"
                            "<th>Agent</th><th>Time</th><th>Status</th><th>Output</th>"
                            "<th>Error</th></tr></thead><tbody>";
                    for (const auto& r : filtered) {
                        // UAT 2026-05-06 #10: server-side ingest wall-clock,
                        // millisecond precision. Falls back to `timestamp * 1000`
                        // for legacy rows (received_at_ms == 0). The
                        // instruction_ui.cpp `renderLocalTimes` JS formats this
                        // as `HH:MM:SS.mmm <TZ>` in the operator's local
                        // timezone; the cell text + title attribute keep the
                        // UTC ISO timestamp as a fallback for no-JS contexts.
                        int64_t arrived_ms =
                            r.received_at_ms > 0 ? r.received_at_ms : r.timestamp * 1000;
                        html += "<tr><td><code>" + html_escape(r.agent_id) + "</code></td>";
                        html += "<td class=\"resp-arrived\" data-epoch-ms=\"" +
                                std::to_string(arrived_ms) + "\" title=\"" +
                                format_iso_utc(r.timestamp) + "\">" + format_iso_utc(r.timestamp) +
                                "</td>";
                        html += "<td>" + std::to_string(r.status) + "</td>";
                        html += "<td><details class=\"resp-output\"><summary>output</summary>"
                                "<pre>" +
                                html_escape(r.output) + "</pre></details></td>";
                        html += "<td>" + html_escape(r.error_detail) + "</td></tr>";
                    }
                    html += "</tbody></table>";
                }
                html += "</details>";
            } else {
                html += "<div class=\"empty-state\">Response store not available.</div>";
            }
            html += "</div>";

            // -- Sidebar metadata --------------------------------------------
            html += "<aside class=\"exec-detail-sidebar\">";
            html += "<h4>Definition</h4><div>" + html_escape(def_name) +
                    "</div>"
                    "<div class=\"exec-detail-meta-id\"><code>" +
                    html_escape(exec.definition_id) + "</code></div>";
            html += "<h4>Dispatched by</h4><div>" + html_escape(exec.dispatched_by) + "</div>";
            html += "<h4>Dispatched at</h4><div>" +
                    html_escape(format_iso_utc(exec.dispatched_at)) + "</div>";
            html += "<h4>Completed at</h4><div>" + html_escape(format_iso_utc(exec.completed_at)) +
                    "</div>";
            // #1634 (Doomgoose review finding, blocking): this sidebar must
            // apply the same confined projection as the REST twin
            // (rest_api_v1.cpp GET /api/v1/executions/{id}) — ownership
            // admits VISIBILITY only, never a bypass of this redaction,
            // dispatcher included (mirrors that route's own comment).
            const std::string scope_display =
                gate.scope ? "(redacted - confined view)" : exec.scope_expression;
            const std::string params_display =
                gate.scope ? "(redacted - confined view)" : exec.parameter_values;
            if (!scope_display.empty()) {
                html += "<h4>Scope</h4><code class=\"exec-detail-scope\">" +
                        html_escape(scope_display) + "</code>";
            }
            if (!params_display.empty()) {
                html += "<h4>Parameters</h4><pre class=\"exec-detail-params\">" +
                        html_escape(params_display) + "</pre>";
            }
            html += "</aside>";

            html += "</div>"; // exec-detail-grid
            res.set_content(html, "text/html; charset=utf-8");
            emit_drawer_forensics_audit(inline_forensics, req, res, exec.id,
                                        ForensicsSurface::kDrawer);

            // sec-M2: emit audit on the forensic-data read so SOC 2 can
            // answer "who viewed execution X's per-agent error data and
            // parameters between dates A and B?". Mirrors MCP
            // get_execution_status's audit pattern. The LIST handler
            // intentionally does not audit per the documented fragment-route
            // policy (only routes returning forensic-grade content audit).
            audit_fn(req, "execution.detail.view", "success", "Execution", exec.id, "");
        });

    // -------------------------------------------------------------------------
    // GET /sse/executions/{id} -- live drawer updates (PR 3).
    //
    // SSE channel that fans out per-execution transitions to subscribed
    // browser EventSources. The handler:
    //   1. Applies the fleet-read gate for `Read` on `Execution` (same
    //      securable as detail). Denials short-circuit before the chunked
    //      provider is attached so RBAC matches the rest of the surface.
    //   2. Resolves the execution via `execution_tracker->get_execution`;
    //      404 for unknown id, 410 (Gone) when the execution is already
    //      terminal so the client closes its EventSource without spinning
    //      a reconnect loop on the auto-reconnect path.
    //   3. On HTTP `Last-Event-ID` request header, atomically subscribes and
    //      replays ring-buffer events with id > Last-Event-ID, bounded by
    //      `kBufferCap` (1000 events, ~30 s window).
    //   4. Subscribes to the per-execution channel; the listener
    //      queues events onto the per-connection `SseSinkState`. Heartbeat
    //      every 3 s comes from the existing `sse_content_provider`.
    //   5. Cleanup: `sse_resource_release` runs when httplib closes the
    //      connection (operator nav-away, terminal-status close, browser
    //      EventSource error). Unsubscribes from the channel; the channel
    //      itself is GC'd by `gc_terminal_channels` when retention expires.
    //
    // Audit policy: emit `execution.live_subscribe` on every successful
    // Subscribe. The handler does NOT dedup per session-per-execution
    // currently — dedup is deferred (governance Deferred-5 / #700) because
    // a correct implementation needs lock-protected seen-set state, and a
    // naive dedup has a TOCTOU window where a concurrent reconnect can
    // both observe "not seen" and both emit. Operators on the SOC 2 evidence
    // chain currently get a row per reconnect; the forensic-grade audit on
    // first-load remains on /fragments/executions/{id}/detail's
    // `execution.detail.view`.
    auto* stream_budget = deps.stream_budget;
    const auto stream_authority_api = deps.stream_authority_api;
    const auto audit_as_session = deps.audit_as_session_fn;
    sink.Get(R"(/sse/executions/([A-Za-z0-9_-]{1,128}))",
             [auth_fn, fleet_read_fn, audit_fn, execution_tracker, execution_event_bus,
              stream_budget, stream_authority_api,
              audit_as_session](const httplib::Request& req, httplib::Response& res) {
                 if (!fleet_read_fn) {
                     spdlog::error("/sse/executions/{{id}}: fleet_read_fn unwired");
                     res.status = 503;
                     res.set_content("live updates not available", "text/plain; charset=utf-8");
                     return;
                 }
                 // #7815: the stream authority seam is the only thing that ends this stream when
                 // the caller's authority changes. An unwired seam must not mean "never
                 // rechecked": refuse before the gate, the lease and the bus subscription (a
                 // lexical test pins this check).
                 if (!stream_authority_api) {
                     spdlog::error("/sse/executions/{{id}}: stream_authority_api unwired");
                     res.status = 503;
                     res.set_content("live updates not available", "text/plain; charset=utf-8");
                     return;
                 }
                 auto gate = fleet_read_fn(req, res, "Execution", "Read");
                 if (!gate.admitted)
                     return;
                 // One credential for the whole attach: ownership, audit, lease and recheck use
                 // the session the gate admitted. The second lookup only confirms it: a
                 // credential that died in between must not be replaced by another one.
                 const std::optional<auth::Session>& session = gate.session;
                 const auto confirmed = auth_fn(req, res);
                 if (!confirmed)
                     return;
                 if (!session || !stream_attach::same_credential(*session, *confirmed)) {
                     spdlog::warn("/sse/executions/{{id}}: the credential changed during attach");
                     res.status = 503;
                     res.set_header("Retry-After", "5");
                     res.set_content("live updates unavailable, retry shortly",
                                     "text/plain; charset=utf-8");
                     return;
                 }
                 const auto stream_audit = [&](const std::string& result,
                                               const std::string& target_id,
                                               const std::string& detail) {
                     if (audit_as_session)
                         (void)audit_as_session(
                             req, *session, auth::role_to_string(auth::effective_role(*session)),
                             "execution.live_subscribe", result, "Execution", target_id, detail);
                     else
                         audit_fn(req, "execution.live_subscribe", result, "Execution", target_id,
                                  detail);
                 };
                 if (!execution_tracker) {
                     res.status = 503;
                     res.set_content("tracker not available", "text/plain; charset=utf-8");
                     return;
                 }
                 if (!execution_event_bus) {
                     // Bus disabled (test harness opted out, or a configuration
                     // path that didn't construct one). 503 is the right code:
                     // the route exists but the underlying event source is
                     // intentionally not wired.
                     res.status = 503;
                     res.set_content("live updates not available", "text/plain; charset=utf-8");
                     return;
                 }
                 auto exec_id = req.matches[1].str();
                 // Governance fix (#2146 A2-R1 Gate 8 re-review): was the
                 // plain get_execution(), which collapses "row genuinely
                 // absent" and "read degraded" (pool/query failure) to the
                 // same nullopt -- a transient degrade here fell through to
                 // the not-found + denial-audit branch below, producing a
                 // FALSE 404 for a legitimate owner and a permanently wrong
                 // CC7.2 audit trail for a non-owner. get_execution_checked's
                 // outer std::expected distinguishes the two; the degrade
                 // branch below matches this same route's own agents_opt
                 // degrade handling a few lines down.
                 auto exec_r = execution_tracker->get_execution_checked(exec_id);
                 if (!exec_r) {
                     res.status = 503;
                     res.set_content("live updates unavailable, tracker degraded, retry "
                                    "shortly",
                                    "text/plain; charset=utf-8");
                     return;
                 }
                 const auto& exec_opt = *exec_r;
                 // #1634 perf (governance Gate 3 finding): only fetch/scan agent
                 // statuses when confined — an unrestricted subscriber is always
                 // visible regardless, so this indexed lookup would be pure
                 // waste on every SSE subscribe.
                 bool has_visible_agent = false;
                 if (gate.scope) {
                     // #1634 (Doomgoose review finding, important): fail
                     // closed on a transient tracker degrade rather than
                     // silently treat it as "zero agents" — see
                     // get_agent_statuses_checked's doc comment.
                     auto agents_opt = execution_tracker->get_agent_statuses_checked(exec_id);
                     if (!agents_opt) {
                         res.status = 503;
                         res.set_content("live updates unavailable — tracker degraded, retry "
                                        "shortly",
                                        "text/plain; charset=utf-8");
                         return;
                     }
                     for (const auto& a : *agents_opt)
                         has_visible_agent =
                             authz::in_scope(gate.scope, a.agent_id) || has_visible_agent;
                 }
                 // #5557: the owner KEY, never the raw username.
                 const bool owns_execution =
                     exec_opt && execution_owner_key(*session).owns(*exec_opt);
                 if (!exec_opt || (gate.scope && !owns_execution && !has_visible_agent)) {
                     // #1634 (governance Gate 6 compliance-officer finding): a
                     // suppressed cross-operator subscribe attempt is
                     // CC7.2-evidence-worthy the same way the REST twin
                     // (GET /api/v1/events, action api.v1.events.subscribe)
                     // already audits its own denials — this route keeps its
                     // own pre-existing action name (execution.live_subscribe,
                     // matching its success row below), but uses the SAME
                     // non-distinguishing detail text so no enumeration oracle
                     // is reopened via query_audit_log.
                     stream_audit("denied", exec_id,
                                  "not found or outside caller's fleet-read scope");
                     res.status = 404;
                     res.set_content("execution not found", "text/plain; charset=utf-8");
                     return;
                 }
                 // Don't open SSE for already-terminal executions — the drawer
                 // should fall back to the static detail fragment. 410 Gone tells
                 // the EventSource to stop reconnecting.
                 const auto& exec = *exec_opt;
                 if (exec.status != "running" && exec.status != "pending") {
                     res.status = 410;
                     res.set_content("execution complete", "text/plain; charset=utf-8");
                     return;
                 }

                 // Audit every successful subscribe. Dedup is deferred per
                 // governance Deferred-5 / #700; the comment block above this
                 // route registration explains the contract.
                 stream_audit("success", exec_id, "");

                 res.set_header("Cache-Control", "no-cache");
                 res.set_header("X-Accel-Buffering", "no");

                 // Admission control. This response is about to hold an httplib worker thread
                 // for as long as the operator leaves the drawer open, so it takes a lease from
                 // the ONE budget every streaming surface shares (ADR-0034). Held in a
                 // shared_ptr so it dies with the release lambda — the worker goes back on any
                 // teardown path, including a throw.
                 //
                 // Taken BEFORE the bus subscription below, matching the /api/v1/events
                 // sibling. Subscribing first and rejecting afterwards leaked the listener:
                 // the 429 path returns without unsubscribing, and gc_terminal_channels only
                 // reaps channels whose listener set is empty, so each rejection pinned a
                 // channel and its event buffer for the life of the process — an unbounded
                 // memory leak introduced BY the control that exists to bound resources.
                 auto lease = std::make_shared<detail::StreamBudget::Lease>();
                 if (stream_budget != nullptr) {
                     const auto budget_who = stream_attach::budget_principal(*session);
                     auto admitted = stream_budget->try_acquire(
                         detail::SseSurface::kDashboardExec, budget_who.key,
                         detail::kPerPrincipalDashboard,
                         detail::StreamBudget::Admission::kEnforceCaps, 0, budget_who.ceiling,
                         detail::kCreatorCeilingDashboard);
                     if (!admitted.lease) {
                         res.status = 429;
                         res.set_header("Retry-After", "5");
                         res.set_content("too many live streams open — close a tab and retry",
                                         "text/plain; charset=utf-8");
                         return;
                     }
                     *lease = std::move(admitted.lease);
                 }

                 auto sink_state = std::make_shared<detail::SseSinkState>();

                 // #7815: the stream authority watch and the close facts, captured now while the
                 // credential is still good. Built AFTER the lease (a throw here returns it) and
                 // BEFORE the bus subscription (nothing below can then leak a listener: a
                 // subscription pins its channel against GC until the releaser unsubscribes it,
                 // and the releaser exists only once the provider is installed).
                 //
                 // The provider outlives this handler, so it rechecks with its OWN copy of the
                 // request (credential headers). Never read `matches` on the copy: its iterators
                 // point into the original request's path.
                 auto attach_request = std::make_shared<const httplib::Request>(req);
                 auto watch = std::make_shared<stream_revalidate::StreamAuthorityWatch>(
                     stream_revalidate::make_stream_watch(
                         stream_authority_api, attach_request, session->username,
                         {{"Execution", "Read"}},
                         std::vector<stream_revalidate::ScopeSet>{gate.scope}, {},
                         stream_attach::credential_id(*session)));
                 stream_revalidate::StreamCloseInfo close_info;
                 close_info.surface = detail::SseSurface::kDashboardExec;
                 close_info.request = attach_request;
                 close_info.principal = {session->username,
                                         auth::role_to_string(auth::effective_role(*session)),
                                         std::string(principal_class_resolved(req))};
                 close_info.target_type = "Execution";
                 close_info.target_id = exec_id; // raw id, as execution.live_subscribe names it
                 close_info.correlation_id = detail::ensure_correlation_id(res);
                 // The close ends the body cleanly (done() then true), and the socket must close
                 // with it rather than idle in keep-alive holding a worker no lease counts.
                 res.set_header("Connection", "close");

                 // Replay ring-buffer events newer than the client's
                 // Last-Event-ID header (browser EventSource sets this on
                 // auto-reconnect). No header = cursor 0 = the whole ring buffer is
                 // replayed (every id is > 0), so a late joiner sees recent history.
                 std::uint64_t since_id = 0;
                 if (req.has_header("Last-Event-ID")) {
                     // Strict cursor (stoull accepted "-1", wrapping past every event, and
                     // "5abc" as 5). A MALFORMED header is served LIVE ONLY: see
                     // sse_cursor_from_header, whose maximum cursor replays nothing; a cursor
                     // of 0 would replay the whole ring buffer instead.
                     since_id = sse_cursor_from_header(req.get_header_value("Last-Event-ID")).since_id;
                 }
                 auto* bus = execution_event_bus;
                 // Install the listener and replay atomically, using one scope
                 // projection for both buffered and live events.
                 sink_state->sub_id = bus->subscribe_and_replay(
                     exec_id, since_id,
                     [sink_state, scope = gate.scope](const ExecutionEvent& ev) noexcept {
                         try {
                             const auto verdict = classify_execution_event_for_scope(ev, scope);
                             if (verdict == ExecutionEventVerdict::kDrop)
                                 return;
                             ExecutionEvent sanitized;
                             const ExecutionEvent* served = &ev;
                             if (verdict == ExecutionEventVerdict::kSanitize) {
                                 sanitized = sanitize_execution_event_for_scope(ev);
                                 served = &sanitized;
                             }
                             detail::SseEvent sse;
                             sse.event_type = served->event_type;
                             sse.data = std::to_string(served->id) + "\n" + served->data;
                             // Bounded, drop-oldest, by count and bytes: the provider writes
                             // with the connection mutex released, so a slow client's queue is
                             // what grows, and the bounds stop it. A replay longer than the
                             // count cap loses its oldest frames and the provider reports the
                             // gap with an `events-dropped` frame.
                             detail::enqueue_bounded(sink_state, std::move(sse));
                             sink_state->cv.notify_one();
                         } catch (...) {
                             // A projection failure drops the event for this stream.
                         }
                     });
                 // Until the releaser below is installed, a throw must not leave the listener
                 // on the bus.
                 detail::UnwindGuard undo_subscribe{[&]() noexcept {
                     try {
                         bus->unsubscribe(exec_id, sink_state->sub_id);
                     } catch (...) {}
                 }};
                 std::string captured_exec_id = exec_id;

                 // UP-1: adopt any pending engine QuotaSlot into this
                 // stream's resource-releaser so the concurrency reservation
                 // survives for the stream's actual lifetime instead of
                 // releasing early at post-routing (see is_streaming_path /
                 // adopt_quota_slot_into_stream in principal_quota_gate.hpp).
                 res.set_chunked_content_provider(
                     "text/event-stream",
                     [sink_state, stream_budget, watch, stream_authority_api, close_info,
                      captured_exec_id](size_t offset, httplib::DataSink& s) -> bool {
                         // Re-implement the existing sse_content_provider in-line
                         // with id-aware framing. We can't reuse `format_sse`
                         // verbatim because it doesn't emit `id:`; the prefixed
                         // `<id>\n<data>` payload we queued above carries the id
                         // we need to peel off here.
                         //
                         // #7815: drain-swap. The queue is swapped out under the sink mutex and
                         // everything after (the authority recheck, the audit row, every socket
                         // write) runs with it released, so a stalled reader or a slow auth store
                         // never blocks a publisher (publishers take the bus mutex, then this
                         // one). The wait is shortened to the watch's next check.
                         // A close is final. httplib does not call a provider again after it
                         // has ended the body, but a second call must still write nothing and
                         // audit nothing (one close, one row, one count). Checked first, like the
                         // /api/v1/events route, before anything is taken from the queue.
                         if (watch->closed())
                             return false;
                         std::deque<detail::SseEvent> batch;
                         std::uint64_t dropped_now = 0;
                         {
                             std::unique_lock<std::mutex> lk(sink_state->mu);
                             // #2703 Gate 7 item 2: shutdown close-signal, same
                             // predicate shape as the /events and /api/v1/events
                             // siblings — see StreamBudget::closing()'s doc comment.
                             sink_state->cv.wait_for(
                                 lk, watch->wait_hint(std::chrono::seconds(3)), [&] {
                                     return !sink_state->queue.empty() ||
                                            sink_state->dropped_total.load() > 0 ||
                                            sink_state->closed.load() ||
                                            (stream_budget && stream_budget->closing());
                                 });
                             if (sink_state->closed.load() ||
                                 (stream_budget && stream_budget->closing()))
                                 return false;
                             dropped_now = sink_state->dropped_total.exchange(0);
                             // Swaps the queue out, clears its byte count and releases `lk`.
                             batch = detail::take_queued_events(lk, *sink_state);
                         }
                         stream_revalidate::note_frames_dropped(*stream_authority_api,
                                                                detail::SseSurface::kDashboardExec,
                                                                dropped_now);

                         // The recheck, only when due, with NO mutex held. A close for lost or
                         // unconfirmed authority discards the swapped frames unwritten: they
                         // were projected under the authority that has just been lost or
                         // changed. They stay in the bus ring, so a reconnect that is still
                         // authorised replays them under its own scope. A lifetime close found
                         // nothing wrong, and a reconnect after the execution finished gets 410,
                         // so it writes them first, for as long as no recheck falls due.
                         const auto write_pending =
                             [&](const std::function<bool()>& stop) -> detail::SseBatchWrite {
                             if (dropped_now > 0 &&
                                 !detail::write_sse_slices(s, detail::format_dropped_marker(
                                                                  dropped_now, captured_exec_id)))
                                 return {false, 0};
                             return detail::write_sse_batch(s, batch,
                                                            detail::format_id_prefixed_sse, stop);
                         };
                         auto& authority = *watch;
                         const auto decision = authority.on_pass();
                         if (decision.action ==
                             stream_revalidate::StreamAuthorityWatch::Action::kClose) {
                             // By REASON: auth_unavailable is also a stream-renew.
                             if (decision.reason ==
                                 stream_revalidate::StreamCloseReason::kLifetimeExpired)
                                 (void)write_pending([&] { return authority.authority_due(); });
                             return stream_revalidate::close_stream(s, *stream_authority_api,
                                                                    close_info, decision);
                         }

                         const auto done = write_pending([&] { return authority.due(); });
                         if (!done.ok) {
                             stream_revalidate::note_client_disconnect(
                                 *stream_authority_api, detail::SseSurface::kDashboardExec);
                             return false;
                         }
                         if (done.next < batch.size()) {
                             // The watch is due: go straight back to it.
                             detail::requeue_bounded(sink_state, batch, done.next);
                             return true;
                         }
                         static const char* keepalive = "event: heartbeat\ndata: \n\n";
                         if (!s.write(keepalive, std::strlen(keepalive))) {
                             stream_revalidate::note_client_disconnect(
                                 *stream_authority_api, detail::SseSurface::kDashboardExec);
                             return false;
                         }
                         (void)offset;
                         return true;
                     },
                     detail::adopt_quota_slot_into_stream(
                         [sink_state, bus, captured_exec_id, lease](bool /*success*/) noexcept {
                             // noexcept + catch-all: runs from ~Response, a DESTRUCTOR,
                             // so an escaping exception is std::terminate whatever
                             // httplib does (#2037's class). The lock_guard below is
                             // the throw site that made the guard necessary. Matches
                             // the MCP sibling.
                             try {
                                 {
                                     // Under the sink mutex — `closed` is the provider's wait
                                     // predicate, and a store between its check and its atomic
                                     // release-and-block is a lost wakeup. Matches the shared
                                     // sse_resource_release in event_bus.hpp.
                                     std::lock_guard<std::mutex> lk(sink_state->mu);
                                     sink_state->closed.store(true);
                                 }
                                 sink_state->cv.notify_all();
                                 // unsubscribe stays OUTSIDE the sink lock (publishers take the bus
                                 // mutex then the sink mutex, so unsubscribing under `mu` inverts
                                 // that order) and in its OWN try so that unsubscribe's OWN throw
                                 // cannot skip the steps after it (the metrics decrement / lease
                                 // return). A leaked subscription pins the sink for the life of the
                                 // process; contain it, do not propagate it out of this
                                 // ~Response-invoked releaser.
                                 try {
                                     bus->unsubscribe(captured_exec_id, sink_state->sub_id);
                                 } catch (...) {}
                                 // The lease dies with this lambda, returning the worker to the
                                 // one budget every streaming surface shares (ADR-0034).
                             } catch (...) {
                                 // Contained — see the note above.
                             }
                         }));
                 undo_subscribe.dismiss();
             });

    // guardian-confinement-2298: fleet-wide schedule list has no single
    // schedule/agent to confine per-target, mirrors GuardianRoutes'/
    // RestApiV1's blanket service-scoped deny for the identical reason —
    // ITServiceOwner grants full CRUD on Schedule, so a bare Schedule:Read
    // gate alone would still let a service-scoped token enumerate every
    // schedule from every other service. Runs BEFORE this route's own
    // `perm_fn(Schedule,Read)` call below (independent of RBAC on/off branch
    // ordering) — matches the GuardianRoutes/DexRoutes/NetworkRoutes family
    // of fragment/REST denies with no single per-target to scope against.
    // Security-guardian correction (governance run 2026-08-21): an earlier
    // draft of this comment claimed this fragment "has no permission gate of
    // its own to run after" — false, `perm_fn` runs right below. The correct
    // classification is LIVE-but-redundant (fires BEFORE its gate, the same
    // bucket-1b class as the routed-concern row's other still-listed
    // helpers), not gate-less/§3e — this deny stays for that reason, not
    // because the route lacks a gate. Contrast the now-retired REST
    // `/api/schedules` family's interim deny (#3290 Phase 2 bucket 1a — that
    // one ran AFTER its route's permission gate(s) and was made provably
    // dead by the flip).
    auto deny_service_scoped_schedule_list = [auth_fn, audit_fn](const httplib::Request& req,
                                                                  httplib::Response& res) -> bool {
        auto session = auth_fn(req, res);
        if (!session)
            return true; // auth_fn already wrote 401/redirect; caller returns.
        if (session->token_scope_service.empty())
            return false;
        // Write the 403 FIRST, audit after (mirrors GuardianRoutes'
        // deny_service_scoped_): a throwing audit_fn must not suppress the 403.
        res.status = 403;
        // No `.permission`: `kServiceScopeGlobalSafe` is compile-time-empty,
        // so no grant admits a service-scoped caller here (gov-fix, Gate 8,
        // #2298 PR 3 hardening round — routed-concern MUST clause).
        // `a4_denial` also fixes a second bug found in the same pass: the
        // hand-built cid never reached the X-Correlation-Id header.
        res.set_content(
            detail::a4_denial(res, 403,
                              "service-scoped tokens may not read the fleet-wide schedule list"),
            "application/json");
        if (audit_fn) {
            try {
                audit_fn(req, "schedule.list.access_denied", "denied", "schedule", "",
                         "fleet-wide schedule list denied to a service-scoped token");
            } catch (const std::exception& e) {
                spdlog::warn("schedule.list.access_denied: audit_fn threw: {}", e.what());
            } catch (...) {
                spdlog::warn("schedule.list.access_denied: audit_fn threw (non-std)");
            }
        }
        return true;
    };

    // GET /fragments/schedules -- schedule list HTMX fragment
    sink.Get("/fragments/schedules", [auth_fn, perm_fn, probe_perm_fn, schedule_api,
                                      deny_service_scoped_schedule_list](
                                         const httplib::Request& req, httplib::Response& res) {
        // `view=page` (Operate Workflows page) serves the same rows through
        // operate_pages::render_schedules_page behind the SAME two-stage gate and the same
        // seam call; only the output differs. The default view below is the Schedules tab on
        // /instructions and stays byte-identical (pinned by test_workflows_page_routes.cpp).
        // htmx drops 4xx/5xx bodies, so in the page view a 403 becomes a 200 note.
        const bool view_page = req.get_param_value("view") == "page";
        auto page_note = [&res](const char* attr, std::string_view text) {
            fragment_note(res, attr, text);
        };
        // deny_service_scoped_schedule_list already resolved (and validated)
        // the session via auth_fn — a second auth_fn call here would be
        // redundant, matching the original handler's only use of `session`
        // (the existence check; the body never read the session itself).
        if (deny_service_scoped_schedule_list(req, res)) {
            if (view_page && res.status == 403)
                page_note("denied", operate_pages::kSchedulesDeniedNote);
            return;
        }
        // sec-M1-style gate (mirrors /fragments/executions immediately above):
        // the LIST exposes every schedule's name/frequency/enabled state/
        // execution count fleet-wide — previously reachable by ANY
        // authenticated session with no RBAC check at all (guardian-
        // confinement-2298 hardening sweep).
        if (!perm_fn(req, res, "Schedule", "Read")) {
            if (view_page && res.status == 403)
                page_note("denied", operate_pages::kSchedulesDeniedNote);
            return;
        }
        if (!schedule_api) {
            if (view_page) {
                page_note("degraded", operate_pages::kSchedulesDegradedNote);
                return;
            }
            res.set_content("<div class=\"empty-state\">Not available</div>", "text/html");
            return;
        }

        // ADR-0031 WS-A4 (seventh family): routed through the SAME
        // `ScheduleApi::list_schedules` seam call the REST v1/MCP twins use
        // — the pre-seam unchecked `ScheduleEngine::query_schedules()` read
        // could not tell "the store failed" from "there are no schedules"
        // (see `schedule_types.hpp`'s `ScheduleListResult` doc comment); this
        // is a deliberate, disclosed behaviour delta, not a silent
        // byte-identical rewire. `result.error()` is an internal store
        // diagnostic and is NEVER rendered — a distinct degraded state
        // instead.
        auto result = schedule_api->list_schedules(ScheduleQuery{});
        if (!result) {
            // sre Gate 6 hardening (governance, feat/split-a4-schedule-seam):
            // REST v1/MCP both route their equivalent failure through
            // genericize_db_error(), which spdlog::errors the raw diagnostic
            // before returning a sanitized message -- this fragment used to
            // discard result.error() with no log call at all, leaving zero
            // server-side signal correlating the degraded banner with
            // backend health for an operator watching only the dashboard.
            // Called here PURELY for its logging side effect -- the return
            // value is intentionally discarded, never rendered (the fixed
            // banner text below is the only thing sent to the client).
            (void)yuzu::server::genericize_db_error("list_schedules", result.error());
            if (view_page) {
                page_note("degraded", operate_pages::kSchedulesDegradedNote);
                return;
            }
            res.set_content(
                "<div class=\"empty-state\">Schedule list temporarily unavailable &mdash; "
                "retry shortly.</div>",
                "text/html");
            return;
        }
        const auto& scheds = result->schedules;
        if (view_page) {
            // The owner flag is computed HERE from the session and only that boolean reaches
            // the page. The expression, interval, approval flag and parameter count are in no
            // read that carries a non-owner's schedule (REST v1, MCP), so they are filled in
            // for a row the caller created and left at their defaults for every other row;
            // created_by is never copied. An empty created_by is nobody's (the #4131 gap).
            auto session = auth_fn(req, res);
            if (!session)
                return;
            operate_pages::ScheduleListView view;
            view.truncated = result->truncated;
            // Render hints, probed once per render and never a gate (an unwired probe offers
            // no control). Each refused grant writes one auth.permission_required audit row,
            // except a supervised-tier token's approval-gated pairs, which are decided from the
            // session without probing (approval_gated_hint) and so write none.
            auto probe = [&](const char* type, const char* op) {
                return !approval_gated_hint(session, type, op) && probe_perm_fn &&
                       probe_perm_fn(req, type, op);
            };
            view.can_write = probe("Schedule", "Write");
            view.can_enable = probe("Execution", "Execute");
            view.can_delete = probe("Schedule", "Delete");
            view.rows.reserve(scheds.size());
            for (const auto& sc : scheds) {
                operate_pages::ScheduleRowView row;
                row.id = sc.id;
                row.name = sc.name;
                row.definition_id = sc.definition_id;
                row.frequency_type = sc.frequency_type;
                row.enabled = sc.enabled;
                row.next_execution_at = sc.next_execution_at;
                row.last_executed_at = sc.last_executed_at;
                row.execution_count = sc.execution_count;
                row.targeted = !sc.scope_expression.empty();
                row.owner = !sc.created_by.empty() && sc.created_by == session->username;
                if (row.owner) {
                    row.interval_minutes = sc.interval_minutes;
                    row.scope_expression = sc.scope_expression;
                    row.requires_approval = sc.requires_approval;
                    const auto params = nlohmann::json::parse(sc.parameter_values, nullptr, false);
                    row.parameter_count =
                        params.is_object() ? static_cast<int>(params.size()) : 0;
                }
                view.rows.push_back(std::move(row));
            }
            res.set_content(operate_pages::render_schedules_page(view),
                            "text/html; charset=utf-8");
            return;
        }
        std::string html;
        // adversarial-review-kimi round (Codex C1 / Kimi K1, both independently):
        // schedule_api.hpp's own contract says "every caller (REST, MCP, and the
        // fragment) must surface this, never present the capped count as the
        // fleet's true total" — REST v1/MCP already did; this fragment did not
        // until this fix, silently rendering a capped list as complete for an
        // operator with more schedules than the store's hard cap.
        if (result->truncated) {
            html += "<div class=\"note warn\">"
                   "Showing a partial list &mdash; more schedules exist than can be "
                   "displayed.</div>";
        }
        html += "<section class=\"panel\"><div class=\"hd\"><h2>Schedules</h2></div>";
        if (scheds.empty()) {
            html += "<div class=\"empty-state\">No schedules configured.</div>";
        } else {
            html += "<div class=\"tw\"><table><thead><tr><th>Name</th><th>Frequency</th>"
                   "<th>Enabled</th><th>Next Run</th><th>Count</th><th></th></tr></thead>"
                   "<tbody>";
            for (const auto& s : scheds) {
                html += "<tr><td>" + html_escape(s.name) +
                        "</td>"
                        "<td><code>" +
                        html_escape(s.frequency_type) +
                        "</code></td>"
                        "<td>" +
                        std::string(s.enabled ? "Yes" : "No") +
                        "</td>"
                        "<td>" +
                        (s.next_execution_at > 0 ? std::to_string(s.next_execution_at) : "-") +
                        "</td>"
                        "<td>" +
                        std::to_string(s.execution_count) +
                        "</td>"
                        "<td class=\"act\"><button class=\"btn btn-danger btn-sm\" "
                        "hx-delete=\"/api/schedules/" +
                        s.id +
                        "\" hx-target=\"#tab-schedules\" hx-swap=\"innerHTML\" "
                        "hx-confirm=\"Delete schedule?\">Delete</button></td></tr>";
            }
            html += "</tbody></table></div>";
        }
        html += "</section>";
        res.set_content(html, "text/html; charset=utf-8");
    });

    // GET /fragments/workflows -- the Workflows page's definitions list (Operate WF-A).
    //
    // SINGLE gate: perm_fn(Workflow, Read), exactly the one GET /api/v1/workflows uses. It is
    // never stacked with fleet_read_fn (a definition carries no agent axis, and a stacked
    // pair on one tuple is the BLOCKING defect FleetReadFn's doc comment names). Step labels
    // and instruction ids come from the workflow's own definition: there is NO instruction
    // name lookup, because that read needs InstructionDefinition:Read, which Workflow:Read
    // does not imply. Reads one past the 100 shown so truncation is known, not guessed.
    // list_workflows loads every row's yaml_source and steps (one query per row under one
    // lease), so the page limit stays at 101 and the YAML is never rendered.
    sink.Get("/fragments/workflows", [auth_fn, perm_fn, probe_perm_fn, instruction_store, workflow_api](
                                         const httplib::Request& req, httplib::Response& res) {
        // htmx drops 4xx/5xx bodies: every refusal and degrade is a 200 note, and nothing from
        // the gate's own body (reason, role or permission names) reaches the fragment.
        auto note = [&res](const char* attr, std::string_view text) {
            fragment_note(res, attr, text);
        };
        if (!perm_fn(req, res, "Workflow", "Read")) {
            if (res.status == 403)
                note("denied", operate_pages::kWorkflowsDeniedNote);
            return;
        }
        if (!workflow_api) {
            note("degraded", operate_pages::kWorkflowsDegradedNote);
            return;
        }
        operate_pages::WorkflowListView view;
        WorkflowQuery q;
        q.limit = view.page_cap + 1;
        auto result = workflow_api->list_workflows(q);
        if (!result) {
            // Called for its logging side effect only; the fixed note is all that is sent.
            (void)yuzu::server::genericize_db_error("list_workflows", result.error());
            note("degraded", operate_pages::kWorkflowsDegradedNote);
            return;
        }
        const auto shown = std::min<std::size_t>(result->size(),
                                                 static_cast<std::size_t>(view.page_cap));
        view.truncated = result->size() > shown;
        // Render hints, probed once per render and never a gate (every write route keeps its
        // own perm_fn). An unwired probe cannot decide, so no control is offered. The probe
        // writes one auth.permission_required audit row per refused grant (disclosed), except a
        // supervised-tier token's approval-gated pairs (Execute, Delete): those are decided from
        // the session without probing (approval_gated_hint) and write no auth.approval_required
        // row per render. Run then says why it is off: the token needs the MCP ticket flow.
        std::optional<auth::Session> session;
        if (auth_fn) {
            httplib::Response scratch; // perm_fn already authenticated; nothing here is sent
            session = auth_fn(req, scratch);
        }
        auto probe = [&](const char* type, const char* op) {
            return !approval_gated_hint(session, type, op) && probe_perm_fn &&
                   probe_perm_fn(req, type, op);
        };
        view.run_approval_gated = approval_gated_hint(session, "Workflow", "Execute");
        view.can_run = probe("Workflow", "Execute");
        view.can_write = probe("Workflow", "Write");
        view.can_delete = probe("Workflow", "Delete");
        // Instruction names are a second securable: Workflow:Read does not imply
        // InstructionDefinition:Read, so the lookup runs only behind its own probe.
        const bool may_name = shown > 0 && probe("InstructionDefinition", "Read");
        operate_pages::NameLookupMemo names(
            may_name ? operate_pages::instruction_name_resolver(instruction_store)
                     : operate_pages::NameLookupMemo::Resolver{});
        view.rows.reserve(shown);
        for (std::size_t i = 0; i < shown; ++i) {
            const auto& w = (*result)[i];
            operate_pages::WorkflowRowView row;
            row.id = w.id;
            row.name = w.name;
            row.description = w.description;
            row.steps.reserve(w.steps.size());
            for (const auto& st : w.steps) {
                operate_pages::WorkflowStepView sv;
                sv.index = st.index;
                sv.instruction_id = st.instruction_id;
                if (may_name) {
                    // label() answers the id itself when unresolved: that is no name.
                    auto n = names.label(st.instruction_id);
                    if (n != st.instruction_id)
                        sv.instruction_name = std::move(n);
                }
                sv.label = st.label;
                sv.condition = st.condition;
                sv.foreach_source = st.foreach_source;
                sv.on_failure = st.on_failure;
                sv.retry_count = st.retry_count;
                sv.retry_delay_seconds = st.retry_delay_seconds;
                row.steps.push_back(std::move(sv));
            }
            view.rows.push_back(std::move(row));
        }
        res.set_content(operate_pages::render_workflows_list(view), "text/html; charset=utf-8");
    });

    // The two run fragments answer every refusal and degrade as a 200 note (htmx drops 4xx
    // bodies) and never forward text from the gate's own body.
    auto run_note = fragment_note;

    // GET /fragments/workflow-runs -- run rows for the Workflows page (Operate WF-A, WF-2):
    // each workflow's newest run (`latest_per_workflow=true`) and one workflow's recent runs.
    //
    // SOLE gate: fleet_read_fn(Workflow, Read), the gate GET /api/v1/workflow-executions uses;
    // never stacked with perm_fn on the same tuple. Its scope goes to the store, which applies
    // it before ORDER BY/LIMIT, so a confined caller's rows are exactly the runs it may see.
    // Parameters are forwarded only if they are one of workflow_id, status, limit,
    // latest_per_workflow, and the shared strict parser then refuses repeats and bad values;
    // a refusal is a fixed 200 note that never echoes the caller's text. No audit row on a
    // list, as the v1 route.
    sink.Get("/fragments/workflow-runs", [fleet_read_fn, workflow_api, run_note](
                                             const httplib::Request& req,
                                             httplib::Response& res) {
        if (!fleet_read_fn) {
            run_note(res, "degraded", operate_pages::kRunsDegradedNote);
            return;
        }
        auto gate = fleet_read_fn(req, res, "Workflow", "Read");
        if (!gate.admitted) {
            if (res.status == 403)
                run_note(res, "denied", operate_pages::kRunsDeniedNote);
            return;
        }
        static constexpr std::string_view kKnown[] = {"workflow_id", "status", "limit",
                                                      "latest_per_workflow"};
        std::vector<RawParam> raw;
        raw.reserve(req.params.size());
        for (const auto& kv : model_detail::to_params(req.params)) {
            if (std::find(std::begin(kKnown), std::end(kKnown), kv.first) == std::end(kKnown)) {
                run_note(res, "invalid", operate_pages::kRunsInvalidNote);
                return;
            }
            raw.emplace_back(kv.first, kv.second);
        }
        auto query = parse_workflow_execution_list_params(raw);
        if (!query) {
            run_note(res, "invalid", operate_pages::kRunsInvalidNote);
            return;
        }
        if (!workflow_api) {
            run_note(res, "degraded", operate_pages::kRunsDegradedNote);
            return;
        }
        auto page = workflow_api->list_workflow_executions(*query, gate.scope);
        if (!page) {
            (void)yuzu::server::genericize_db_error("list_workflow_executions", page.error());
            run_note(res, "degraded", operate_pages::kRunsDegradedNote);
            return;
        }
        operate_pages::RunListView view;
        view.confined = gate.scope.has_value();
        view.truncated = page->truncated_by_cap;
        view.rows.reserve(page->rows.size());
        for (const auto& r : page->rows) {
            operate_pages::RunRowView row;
            row.id = r.id;
            row.workflow_id = r.workflow_id;
            row.workflow_name = r.workflow_name;
            row.workflow_deleted = r.workflow_deleted;
            row.status = r.status;
            row.started_at = r.started_at;
            row.completed_at = r.completed_at;
            view.rows.push_back(std::move(row));
        }
        res.set_content(operate_pages::render_runs_list(view), "text/html; charset=utf-8");
    });

    // GET /fragments/workflow-runs/{id} -- one run's step table (Operate WF-A, WF-2).
    //
    // The twin of GET /api/v1/workflow-executions/{id}: the same sole fleet_read_fn gate, the
    // same record-level visibility check, the same confined projections of the step results and
    // agent ids, and the same audit rows (success and denied). A run the caller may not see and
    // an id that does not exist answer with the SAME status and body (the fixed-empty-
    // correlation body of the legacy route; the per-request id rides the header only), so the
    // route is no existence oracle. Step titles come from the workflow's own definition (label,
    // else the step's instruction id); no instruction-name lookup, as the definitions fragment.
    sink.Get(R"(/fragments/workflow-runs/([^/]+))",
             [fleet_read_fn, audit_fn, probe_perm_fn, instruction_store, workflow_api,
              run_note](const httplib::Request& req, httplib::Response& res) {
        if (!fleet_read_fn) {
            run_note(res, "degraded", operate_pages::kRunsDegradedNote);
            return;
        }
        auto gate = fleet_read_fn(req, res, "Workflow", "Read");
        if (!gate.admitted) {
            if (res.status == 403)
                run_note(res, "denied", operate_pages::kRunsDeniedNote);
            return;
        }
        if (!workflow_api) {
            run_note(res, "degraded", operate_pages::kRunsDegradedNote);
            return;
        }
        auto not_found = [&res]() {
            res.status = 404;
            detail::ensure_correlation_id(res);
            res.set_content(detail::error_json_a4(404, "execution not found", ""),
                            "application/json");
        };
        const std::string id = req.matches[1].str();
        auto exec_result = workflow_api->get_workflow_execution(id);
        if (!exec_result) {
            (void)yuzu::server::genericize_db_error("get_execution", exec_result.error());
            run_note(res, "degraded", operate_pages::kRunsDegradedNote);
            return;
        }
        if (!*exec_result) {
            not_found();
            return;
        }
        const auto& exec = **exec_result;
        if (!workflow_execution_visible(exec, gate.scope)) {
            if (audit_fn)
                audit_fn(req, "workflow_execution.detail.fetch", "denied", "WorkflowExecution",
                         exec.id,
                         "not found or outside caller's fleet-read scope "
                         "(management-group confinement)");
            not_found();
            return;
        }
        if (audit_fn)
            audit_fn(req, "workflow_execution.detail.fetch", "success", "WorkflowExecution",
                     exec.id, "");

        const bool confined = gate.scope.has_value();
        operate_pages::RunDetailView view;
        view.id = exec.id;
        view.workflow_id = exec.workflow_id;
        view.status = exec.status;
        view.started_at = exec.started_at;
        view.completed_at = exec.completed_at;
        view.confined = confined;
        auto agents = confined_workflow_agent_ids_json(exec.agent_ids_json, gate.scope);
        if (agents.is_array())
            view.device_count = static_cast<int>(agents.size());
        // A truncated stored copy undercounts an unconfined viewer's run: show what it named.
        if (!confined)
            if (const auto total = stored_agent_ids_total(exec.agent_ids_json))
                view.device_count = static_cast<int>(
                    std::min<std::int64_t>(*total, std::numeric_limits<int>::max()));

        // The definition supplies step labels and the workflow name; a deleted or unreadable
        // definition just leaves the instruction ids.
        std::map<int, std::string> labels;
        if (auto wf = workflow_api->get_workflow(exec.workflow_id); wf && *wf) {
            view.workflow_name = (*wf)->name;
            for (const auto& st : (*wf)->steps)
                if (!st.label.empty())
                    labels[st.index] = st.label;
        }
        // The instruction's name is a second securable (InstructionDefinition:Read): looked up
        // only behind its own probe, else the instruction id stays the fallback title.
        const bool may_name = !exec.step_results.empty() && probe_perm_fn &&
                              probe_perm_fn(req, "InstructionDefinition", "Read");
        operate_pages::NameLookupMemo names(
            may_name ? operate_pages::instruction_name_resolver(instruction_store)
                     : operate_pages::NameLookupMemo::Resolver{});
        view.steps.reserve(exec.step_results.size());
        for (const auto& sr : exec.step_results) {
            operate_pages::RunStepView sv;
            sv.index = sr.step_index;
            auto it = labels.find(sr.step_index);
            sv.title = it != labels.end() ? it->second : names.label(sr.instruction_id);
            sv.status = sr.status;
            sv.started_at = sr.started_at;
            sv.completed_at = sr.completed_at;
            sv.result_json = confined_workflow_step_result_json(sr.result_json, confined).dump();
            view.steps.push_back(std::move(sv));
        }
        detail::ensure_correlation_id(res);
        res.set_content(operate_pages::render_run_detail(view), "text/html; charset=utf-8");
    });

    // -- Scope estimate API ----------------------------------------------------

    // guardian-confinement-2298 PR3 §3e: /api/scope/estimate is auth_fn-only
    // (no perm_fn at all) and probes an arbitrary caller-supplied scope
    // expression against `scope_fn(expression, session->username)` — the
    // minter's OWN visible fleet, which for a service-scoped token is still
    // ITServiceOwner's full-CRUD-visible set (the route never consults
    // token_scope_service). No per-target parameter to scope against, same
    // gap class as deny_service_scoped_schedule_list above.
    auto deny_service_scoped_scope_estimate = [auth_fn, audit_fn](const httplib::Request& req,
                                                                   httplib::Response& res) -> bool {
        auto session = auth_fn(req, res);
        if (!session)
            return true; // auth_fn already wrote 401/redirect; caller returns.
        if (session->token_scope_service.empty())
            return false;
        res.status = 403;
        // No `.permission` label: this route has no perm_fn gate at all — a
        // blanket deny with no grant that would admit a service-scoped
        // token, so naming one would be a false self-remediation claim.
        //
        // `a4_denial` (not a hand-built `error_json_a4` + bare correlation
        // id): it mints/reuses the id via `ensure_correlation_id`, which
        // ALSO sets the X-Correlation-Id response header — a hand-built id
        // embeds a correlation_id in the body the header never carries,
        // breaking the header/body-must-agree contract (consistency-auditor,
        // Gate 4).
        res.set_content(
            detail::a4_denial(
                res, 403,
                "service-scoped tokens may not estimate scope expressions against the fleet"),
            "application/json");
        if (audit_fn) {
            try {
                audit_fn(req, "scope.estimate.access_denied", "denied", "ScopeExpression", "",
                         "fleet-wide scope estimate denied to a service-scoped token");
            } catch (const std::exception& e) {
                spdlog::warn("scope.estimate.access_denied: audit_fn threw: {}", e.what());
            } catch (...) {
                spdlog::warn("scope.estimate.access_denied: audit_fn threw (non-std)");
            }
        }
        return true;
    };

    // POST /api/scope/estimate -- scope expression target count
    sink.Post("/api/scope/estimate", [auth_fn, scope_fn, deny_service_scoped_scope_estimate](
                                          const httplib::Request& req, httplib::Response& res) {
        if (deny_service_scoped_scope_estimate(req, res))
            return;
        auto session = auth_fn(req, res);
        if (!session)
            return;

        // Extract expression from body
        std::string expression;
        try {
            auto j = nlohmann::json::parse(req.body);
            if (j.contains("expression") && j["expression"].is_string())
                expression = j["expression"].get<std::string>();
        } catch (...) {}

        if (expression.empty()) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "expression required"), "application/json");
            return;
        }

        auto parsed = yuzu::scope::parse(expression);
        if (!parsed) {
            res.status = 400;
            res.set_content(detail::a4_error(res, parsed.error()), "application/json");
            return;
        }

        auto [matched, total] = scope_fn(expression, session->username);
        res.set_content(nlohmann::json({{"matched", matched}, {"total", total}}).dump(),
                        "application/json");
    });

    // -- Workflow Engine API (Phase 7) -----------------------------------------

    // GET /api/workflows -- list all workflows
    sink.Get("/api/workflows", [perm_fn, workflow_engine](const httplib::Request& req,
                                                          httplib::Response& res) {
        if (!perm_fn(req, res, "Workflow", "Read"))
            return;
        if (!workflow_engine || !workflow_engine->is_open()) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "workflow engine not available"),
                            "application/json");
            return;
        }

        WorkflowQuery q;
        if (req.has_param("name"))
            q.name_filter = req.get_param_value("name");
        try {
            if (req.has_param("limit"))
                q.limit = strict_stoi(req.get_param_value("limit"));
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid numeric query parameter"),
                            "application/json");
            return;
        }
        if (q.limit <= 0) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "limit must be a positive integer"),
                            "application/json");
            return;
        }

        auto workflows_result = workflow_engine->list_workflows(q);
        if (!workflows_result) {
            res.status = 503;
            res.set_content(
                detail::a4_error(res, yuzu::server::genericize_db_error(
                                          "list_workflows", workflows_result.error())),
                "application/json");
            return;
        }
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& w : *workflows_result) {
            nlohmann::json steps_arr = nlohmann::json::array();
            for (const auto& s : w.steps) {
                steps_arr.push_back({{"index", s.index},
                                     {"instruction_id", s.instruction_id},
                                     {"label", s.label},
                                     {"condition", s.condition},
                                     {"retry_count", s.retry_count},
                                     {"foreach", s.foreach_source},
                                     {"on_failure", s.on_failure}});
            }
            arr.push_back({{"id", w.id},
                           {"name", w.name},
                           {"description", w.description},
                           {"steps", steps_arr},
                           {"step_count", w.steps.size()},
                           {"created_at", w.created_at},
                           {"updated_at", w.updated_at}});
        }
        res.set_content(nlohmann::json({{"workflows", arr}, {"count", arr.size()}}).dump(),
                        "application/json");
    });

    // POST /api/workflows -- create workflow from YAML
    sink.Post("/api/workflows", [perm_fn, audit_fn, emit_fn, workflow_engine](
                                    const httplib::Request& req, httplib::Response& res) {
        if (!perm_fn(req, res, "Workflow", "Write"))
            return;
        if (!workflow_engine || !workflow_engine->is_open()) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "workflow engine not available"),
                            "application/json");
            return;
        }

        std::string yaml_source;
        if (req.get_header_value("Content-Type").find("application/json") != std::string::npos) {
            try {
                // The JSON form is a one-field envelope; the central body-cap stage does not scan
                // this class (the raw-YAML form is not JSON), so the breadth bound lives here.
                if (json_exceeds_value_count(req.body, kYamlEnvelopeMaxJsonValues))
                    throw std::invalid_argument("too many JSON values");
                auto j = nlohmann::json::parse(req.body);
                yaml_source = j.value("yaml_source", "");
            } catch (const std::exception&) {
                res.status = 400;
                res.set_content(detail::a4_error(res, "invalid request body"), "application/json");
                return;
            }
        } else {
            yaml_source = req.body;
        }

        auto result = workflow_engine->create_workflow(yaml_source);
        if (!result) {
            if (yuzu::server::is_generic_db_error(result.error())) {
                res.status = 503;
                res.set_content(
                    detail::a4_error(res, yuzu::server::genericize_db_error(
                                              "create_workflow", result.error())),
                    "application/json");
                return;
            }
            res.status = 400;
            res.set_content(detail::a4_error(res, result.error()), "application/json");
            return;
        }
        audit_fn(req, "workflow.create", "success", "workflow", *result, "");
        emit_fn("workflow.created", req);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Workflow created","level":"success"}})");
        res.status = 201;
        res.set_content(nlohmann::json({{"id", *result}, {"status", "created"}}).dump(),
                        "application/json");
    });

    // GET /api/workflows/:id -- get workflow detail
    sink.Get(R"(/api/workflows/([^/]+))", [perm_fn, workflow_engine](const httplib::Request& req,
                                                                     httplib::Response& res) {
        if (!perm_fn(req, res, "Workflow", "Read"))
            return;
        if (!workflow_engine) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }

        auto id = req.matches[1].str();
        auto workflow_result = workflow_engine->get_workflow(id);
        if (!workflow_result) {
            res.status = 503;
            res.set_content(
                detail::a4_error(res, yuzu::server::genericize_db_error(
                                          "get_workflow", workflow_result.error())),
                "application/json");
            return;
        }
        if (!*workflow_result) {
            res.status = 404;
            res.set_content(detail::a4_error(res, "workflow not found"), "application/json");
            return;
        }
        const auto& workflow = **workflow_result;

        nlohmann::json steps_arr = nlohmann::json::array();
        for (const auto& s : workflow.steps) {
            steps_arr.push_back({{"index", s.index},
                                 {"instruction_id", s.instruction_id},
                                 {"label", s.label},
                                 {"condition", s.condition},
                                 {"retry_count", s.retry_count},
                                 {"retry_delay_seconds", s.retry_delay_seconds},
                                 {"foreach", s.foreach_source},
                                 {"on_failure", s.on_failure}});
        }

        res.set_content(nlohmann::json({{"id", workflow.id},
                                        {"name", workflow.name},
                                        {"description", workflow.description},
                                        {"yaml_source", workflow.yaml_source},
                                        {"steps", steps_arr},
                                        {"created_at", workflow.created_at},
                                        {"updated_at", workflow.updated_at}})
                            .dump(),
                        "application/json");
    });

    // DELETE /api/workflows/:id -- delete workflow
    sink.Delete(R"(/api/workflows/([^/]+))", [perm_fn, audit_fn, emit_fn,
                                              workflow_engine](const httplib::Request& req,
                                                               httplib::Response& res) {
        if (!perm_fn(req, res, "Workflow", "Delete"))
            return;
        if (!workflow_engine) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }

        auto id = req.matches[1].str();
        auto del = workflow_engine->delete_workflow(id);
        // ADR-0064: delete_workflow() now returns std::expected — a genuine store-unavailable
        // condition (kDbErrorPrefix) 503s instead of silently reporting {"deleted": false} as if
        // the workflow simply didn't exist; "not_found:" (missing OR already soft-deleted) keeps
        // the pre-migration {"deleted": false}/200 contract byte-identical.
        if (!del && yuzu::server::is_generic_db_error(del.error())) {
            res.status = 503;
            res.set_content(
                detail::a4_error(res, yuzu::server::genericize_db_error(
                                          "delete_workflow", del.error())),
                "application/json");
            return;
        }
        bool deleted = del.has_value();
        if (deleted) {
            audit_fn(req, "workflow.delete", "success", "workflow", id, "");
            emit_fn("workflow.deleted", req);
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Workflow deleted","level":"success"}})");
        }
        res.set_content(nlohmann::json({{"deleted", deleted}}).dump(), "application/json");
    });

    // POST /api/workflows/:id/execute -- execute workflow against agents
    sink.Post(R"(/api/workflows/([^/]+)/execute)", [auth_fn, perm_fn, audit_fn, emit_fn,
                                                    workflow_engine, instruction_store,
                                                    cmd_dispatch, cmd_dispatch_concurrency,
                                                    caller_fn, approval_manager,
                                                    capability_registry, metrics,
                                                    four_eyes_precheck = deps.four_eyes_refusal,
                                                    authorize_step = deps.authorize_dispatch,
                                                    stream_budget = deps.stream_budget,
                                                    draining = deps.draining,
                                                    run_budget = deps.workflow_run_budget](  // BR2-001/BR3-001
                                                        const httplib::Request& req,
                                                        httplib::Response& res) {
        if (!perm_fn(req, res, "Workflow", "Execute"))
            return;
        if (!workflow_engine || !workflow_engine->is_open()) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "workflow engine not available"),
                            "application/json");
            return;
        }

        auto workflow_id = req.matches[1].str();

        // Parse agent_ids from request body
        std::vector<std::string> agent_ids;
        try {
            auto j = nlohmann::json::parse(req.body);
            if (j.contains("agent_ids") && j["agent_ids"].is_array()) {
                for (const auto& aid : j["agent_ids"])
                    agent_ids.push_back(aid.get<std::string>());
            }
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid request body"), "application/json");
            return;
        }

        if (agent_ids.empty()) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "agent_ids array is required"),
                            "application/json");
            return;
        }

        // K-R7-02 / PLAN-006: derive the operator's DispatchCaller ONCE for this
        // request and thread it into every step dispatch below, so a workflow
        // step is confined AND identified exactly as /api/command and MCP are.
        // An UNWIRED derivation fails CLOSED on visibility (present-empty set →
        // reaches nobody).
        const yuzu::server::DispatchCaller caller =
            caller_fn ? caller_fn(req)
                      : yuzu::server::DispatchCaller{
                            .exec_visible = yuzu::server::authz::deny_all()};

        // The run's clock starts here (everything below, the reads included, counts against it).
        const auto run_deadline = std::chrono::steady_clock::now() +
            run_budget.value_or(std::chrono::milliseconds{yuzu::server::kWorkflowSyncBudget});

        // ADMISSION (#2146 op-3): this handler holds a worker for the whole synchronous run, so it
        // takes the SAME lease through the SAME admit_workflow_run() as POST /api/v1/workflows/
        // {id}/execute and MCP execute_workflow, keyed by the same principal: walking to this route
        // must not escape the per-principal or global cap, or a draining server's refusal. Placed
        // before the workflow and instruction reads below. A stack local, so every return and a
        // throw release it. A refusal wrote and read nothing: no audit row (the counter is its
        // record), nothing dispatched.
        auto admission = yuzu::server::admit_workflow_run(stream_budget, draining,
                                                          caller.principal, metrics);
        if (admission.refusal) {
            const auto& refused = *admission.refusal;
            res.status = refused.status == yuzu::server::WorkflowExecuteStatus::kDraining ? 503 : 429;
            res.set_header(
                "Retry-After",
                std::to_string((yuzu::server::kWorkflowRunCapRetryAfterMs + 999) / 1000));
            detail::A4ErrorOpts opts;
            opts.retry_after_ms = yuzu::server::kWorkflowRunCapRetryAfterMs;
            opts.remediation = refused.remediation;
            res.set_content(detail::a4_error(res, refused.message, opts), "application/json");
            return;
        }

        // --- Pre-validate approval gates on all workflow steps ---------------
        // If any instruction in the workflow requires approval, reject the
        // entire execution rather than allowing partial bypass.
        if (approval_manager && instruction_store && instruction_store->is_open()) {
            auto workflow_result = workflow_engine->get_workflow(workflow_id);
            if (!workflow_result) {
                res.status = 503;
                res.set_content(
                    detail::a4_error(res, yuzu::server::genericize_db_error(
                                              "get_workflow", workflow_result.error())),
                    "application/json");
                return;
            }
            // Not-found falls through unchanged — execute() below reports the same
            // "workflow not found" error this pre-check would otherwise skip ahead of.
            if (*workflow_result) {
                const auto& workflow = **workflow_result;
                auto session = auth_fn(req, res);
                if (!session)
                    return;
                for (const auto& step : workflow.steps) {
                    // ADR-0058: get_definition now returns std::expected — distinguish a
                    // genuine DB error (503) from "no such instruction" (400, unchanged).
                    auto step_def_result = instruction_store->get_definition(step.instruction_id);
                    if (!step_def_result) {
                        res.status = 503;
                        res.set_content(detail::a4_error(res, "instruction store unavailable"),
                                        "application/json");
                        return;
                    }
                    if (!*step_def_result) {
                        res.status = 400;
                        res.set_content(
                            detail::a4_error(res, "workflow step '" + step.label +
                                                      "' references unknown instruction: " +
                                                      step.instruction_id),
                            "application/json");
                        return;
                    }
                    const auto& step_def = **step_def_result;
                    if (step_def.approval_mode == "auto")
                        continue;
                    bool blocked = false;
                    if (step_def.approval_mode == "always") {
                        blocked = true;
                    } else if (step_def.approval_mode == "role-gated") {
                        // effective_role so an active JIT admin elevation bypasses
                        // role-gated approval, consistent with require_admin.
                        blocked = (auth::effective_role(*session) != auth::Role::admin);
                    } else {
                        blocked = true; // unknown mode — fail closed
                    }
                    if (blocked) {
                        // Audited and typed as the four-eyes refusal below is, so a refused run
                        // leaves a row whichever check stopped it.
                        audit_fn(
                            req, "workflow.execute", "denied", "workflow", workflow_id,
                            "reason=approval_required step=" + audit_token(step.instruction_id) +
                                " action=" + audit_token(step_def.plugin) + "." +
                                audit_token(step_def.action) + " sent=none");
                        res.status = 403;
                        res.set_content(
                            detail::a4_error(
                                res,
                                "workflow step '" + step.label + "' references instruction '" +
                                    step.instruction_id +
                                    "' which requires approval (mode: " + step_def.approval_mode +
                                    "). Submit each instruction individually for approval.",
                                {.reason = "approval_required"}),
                            "application/json");
                        return;
                    }
                }
            }
        }

        // --- BR3-001 (branch-review round 3): preflight destructive/forensic --
        // targeting for EVERY step before workflow_engine->execute() is called
        // at all. BR2-001 (below, inside dispatch_fn) correctly gates the
        // per-step dispatch on evaluate_destructive_targeting, so a bad-target
        // Forensics/Destructive step genuinely reaches zero agents — but
        // dispatch_fn has no metrics/audit_fn/req/res (it returns
        // std::expected<std::string,std::string>, consumed internally by
        // WorkflowEngine::execute), so that refusal was silently absorbed into
        // the one step's own failed-step result while THIS route
        // unconditionally audited "workflow.execute"/"success" once execute()
        // returned — regardless of whether every step actually ran.
        // docs/observability-conventions.md: "Denied operations MUST emit an
        // audit event." Preflighting every step against the SAME
        // evaluate_destructive_targeting call closes that gap: any step that
        // would be refused refuses the WHOLE request up front — audited,
        // metered, 400 — and execute() is never invoked. dispatch_fn's own
        // per-step gate stays in place as defense-in-depth for a workflow
        // definition mutated between this preflight and execute(), or a future
        // dispatch_fn caller that skips this preflight — BR4-001 (round 4)
        // closed that specific race's own audit/metric gap: dispatch_fn now
        // reports a late refusal back to this route via the
        // late_targeting_denied/late_targeting_reason pair declared just above
        // the dispatch_fn definition below, so a definition mutated in the
        // window between this preflight and dispatch_fn's re-read still gets a
        // denied audit event and the rejection metric, instead of the blanket
        // "success" this route audits once execute() returns an execution id.
        //
        // Unwired instruction_store/capability_registry: skip the preflight
        // entirely rather than fail closed on a structural absence neither of
        // this route's other checks treats as fatal — dispatch_fn's own guards
        // ("instruction store not available" / "capability registry not
        // available") remain the backstop for that case, unchanged from today.
        if (instruction_store && instruction_store->is_open() && capability_registry) {
            auto preflight_wf = workflow_engine->get_workflow(workflow_id);
            if (!preflight_wf) {
                res.status = 503;
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                    {"message", yuzu::server::genericize_db_error(
                                                    "get_workflow", preflight_wf.error())}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }
            // Not-found falls through unchanged, same as the approval
            // pre-validation above — execute() below reports the canonical
            // "workflow not found" error this preflight would otherwise skip
            // ahead of.
            if (*preflight_wf) {
                for (const auto& step : (*preflight_wf)->steps) {
                    // ADR-0058: get_definition returns std::expected — a
                    // genuine DB error fails the WHOLE request closed (503);
                    // "no such instruction" is not a targeting decision this
                    // preflight can make, so it defers to the existing per-step
                    // handling (the approval block above, or dispatch_fn's own
                    // "unknown instruction" failure) as the backstop.
                    auto step_def_result = instruction_store->get_definition(step.instruction_id);
                    if (!step_def_result) {
                        res.status = 503;
                        res.set_content(
                            nlohmann::json(
                                {{"error",
                                  {{"code", 503},
                                   {"message", yuzu::server::genericize_db_error(
                                                   "workflow preflight instruction lookup",
                                                   step_def_result.error())}}},
                                 {"meta", {{"api_version", "v1"}}}})
                                .dump(),
                            "application/json");
                        return;
                    }
                    if (!*step_def_result)
                        continue;
                    const auto& step_def = **step_def_result;
                    // Four-eyes P2 (ADR-1009, owner ruling D2 A): while four-eyes is
                    // enforcing, a workflow with ANY step that changes a device is refused
                    // whole, here, before the execution row and before step one, as the v1
                    // and MCP twins' pre-check (`prepare_workflow_execute`) refuses it.
                    // Without this, the steps ahead of the refused one were sent first (the
                    // send-time answer below).
                    if (const auto four_eyes_refused = yuzu::server::ask_four_eyes(
                        four_eyes_precheck, step_def.plugin, step_def.action)) {
                        // The caller's own answer for the step first, as the shared chokepoint
                        // orders it (permission before four-eyes): a caller who may not run the
                        // step is told that, not that a second person is needed. Asked only when
                        // four-eyes refuses, so the cascade below is untouched otherwise.
                        yuzu::server::detail::DispatchDenial denial{
                            *four_eyes_refused, {}, yuzu::server::authz::Operation::Execute};
                        if (authorize_step) {
                            if (auto decision =
                                    authorize_step(caller, step_def.plugin, step_def.action);
                                !decision)
                                denial = decision.error();
                        }
                        const auto refused = std::optional{denial.reason};
                        const auto text =
                            describe_dispatch_denial(*refused, step_def.plugin, step_def.action,
                                                     denial, DenialSurface::kRest);
                        const bool retryable = yuzu::server::zero_reach_denial(*refused).retryable;
                        const std::string token(yuzu::server::detail::to_string(*refused));
                        // Counted as the chokepoint and the v1/MCP pre-check count a refusal.
                        if (metrics) {
                            try {
                                metrics
                                    ->counter("yuzu_server_dispatch_denied_total",
                                              {{"reason", token}})
                                    .increment();
                            } catch (...) { // NOLINT(bugprone-empty-catch)
                                // observability must never fail the request
                            }
                        }
                        audit_fn(req, "workflow.execute", "denied", "workflow", workflow_id,
                                 "reason=" + token + " step=" + audit_token(step.instruction_id) +
                                     " action=" + audit_token(step_def.plugin) + "." +
                                     audit_token(step_def.action) + " sent=none");
                        const int denial_status = denial_http_status(text.cls);
                        res.set_header("HX-Trigger",
                                       nlohmann::json({{"showToast", {{"message", text.message},
                                                                      {"level", "error"}}}})
                                           .dump());
                        res.status = denial_status;
                        res.set_content(
                            nlohmann::json(
                                {{"error",
                                 {{"code", denial_status},
                                  {"message", text.message},
                                  {"remediation", text.remediation},
                                  {"reason", token},
                                  {"retry_after_ms",
                                   retryable ? nlohmann::json(kRetryableDenialRetryAfterMs)
                                             : nlohmann::json(nullptr)},
                                  {"correlation_id", detail::ensure_correlation_id(res)}}},
                                 {"meta", {{"api_version", "v1"}}}})
                                .dump(),
                            "application/json");
                        return;
                    }
                    // SAME chokepoint dispatch_fn's own per-step gate below
                    // uses — evaluate_destructive_targeting from
                    // dispatch_destructive_gate.hpp, not a copy. scope_key_present
                    // is always false: WorkflowStep carries no per-step scope
                    // field, exactly matching dispatch_fn's own derivation.
                    const auto gate = yuzu::server::evaluate_destructive_targeting(
                        capability_registry->classify(step_def.plugin, step_def.action),
                        /*valid_nonempty_agent_ids=*/!agent_ids.empty(),
                        /*scope_key_present=*/false,
                        /*agent_id_count=*/agent_ids.size());
                    if (gate.verdict != yuzu::server::DestructiveTargetingVerdict::RefuseUntargeted)
                        continue;
                    // Counted on the SAME series as the instruction-execute,
                    // /api/command, MCP and dashboard refusals, with this
                    // route's own `route="workflow"` label — a NEW emission
                    // point, not a reuse of "instruction_execute".
                    if (metrics) {
                        try {
                            metrics
                                ->counter("yuzu_server_dispatch_target_rejected_total",
                                          {{"route", "workflow"},
                                           {"reason", std::string(gate.refusal_reason)}})
                                .increment();
                        } catch (const std::exception& e) {
                            spdlog::error(
                                "dispatch_target_rejected_total counter threw for {}:{} "
                                "(reason={}): {}",
                                step_def.plugin, step_def.action, gate.refusal_reason, e.what());
                        } catch (...) {
                            spdlog::error(
                                "dispatch_target_rejected_total counter threw for {}:{} "
                                "(reason={})",
                                step_def.plugin, step_def.action, gate.refusal_reason);
                        }
                    }
                    audit_fn(req, "workflow.execute", "denied", "workflow", workflow_id,
                             "reason=" + std::string(gate.refusal_reason));
                    res.status = 400;
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 400},
                                                   {"message", std::string(gate.refusal_message)}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                    return;
                }
            }
        }

        // BR4-001 (branch-review round 4): dispatch_fn's per-step gate below is the
        // correct backstop for a workflow/instruction definition mutated between this
        // route's own preflight (above) and execute() reaching this step — it still
        // refuses the actual agent dispatch — but that refusal reaches
        // WorkflowEngine::execute as an ordinary failed-step result, indistinguishable
        // from any other step failure, and this route unconditionally audits
        // "workflow.execute"/"success" once execute() returns an execution id
        // regardless of what happened inside. execute() runs dispatch_fn synchronously
        // on THIS thread (no background thread, no async handoff — the whole step loop
        // completes before execute() returns below), so a plain by-reference capture
        // set inside dispatch_fn is safely observable here immediately after execute()
        // returns, with no cross-thread lifetime concern.
        bool late_targeting_denied = false;
        std::string late_targeting_reason;

        // Four-eyes refusal at send time (the chokepoint's SecondPersonRequired and
        // FourEyesStateUnknown). Same capture pattern and the same reason: dispatch_fn cannot
        // audit or answer, and without this the route below audits "success" and answers 202
        // for a run whose step was refused. The tracker keeps the refusal the way the engine
        // keeps its own `refusal_stop`: the one the step's LAST attempt ended on, the last of
        // them within that attempt, forgotten only when a later attempt of the step is actually
        // dispatched (workflow_four_eyes.hpp), never by a later send of the same attempt, and
        // never by an attempt the engine announced but did not make (the run's deadline or a
        // shutdown stopped it first). The chokepoint has already counted every refusal in
        // yuzu_server_dispatch_denied_total, so this route counts nothing.
        yuzu::server::FourEyesRefusalTracker four_eyes;
        // True once any dispatch of this run sent to an agent, in any step, item or attempt. It
        // decides whether the refusal answer may invite a retry: a run that sent nothing can be
        // started again, a run that sent something must not be repeated blind.
        bool run_sent_any = false;

        // Create a dispatch function that uses the real command dispatch.
        // caller is captured by value (workflow_engine->execute invokes this
        // synchronously below, but a value capture is lifetime-safe
        // regardless) so every step narrows to AND identifies the operator.
        auto dispatch_fn = [instruction_store, &cmd_dispatch, &cmd_dispatch_concurrency, caller,
                            capability_registry, &late_targeting_denied, &late_targeting_reason,
                            &four_eyes, &run_sent_any]( // BR2-001/BR4-001
                               const std::string& instruction_id, const std::string& agent_ids_json,
                               const std::string& parameters_json)
            -> std::expected<std::string, yuzu::server::StepDispatchError> {
            // The first dispatch of a (step, attempt) forgets the refusal an earlier attempt left.
            four_eyes.on_dispatch();
            // Look up the instruction definition to get plugin + action
            if (!instruction_store || !instruction_store->is_open())
                return std::unexpected<std::string>("instruction store not available");

            // ADR-0058: get_definition now returns std::expected — a genuine DB error
            // and "no such instruction" are distinct dispatch-path failures, both
            // fail the step (neither can silently widen or narrow the target set).
            auto def_result = instruction_store->get_definition(instruction_id);
            if (!def_result)
                // Gate 2 SEC-1: def_result.error() carries raw PQerrorMessage() text on a
                // genuine DB failure — genericized before it reaches the stored step result
                // (GET /api/workflow-executions/:id echoes this verbatim to any Workflow:Read
                // holder).
                return std::unexpected<std::string>(yuzu::server::genericize_db_error(
                    "dispatch_fn instruction lookup", def_result.error()));
            if (!*def_result)
                return std::unexpected<std::string>("unknown instruction: " + instruction_id);
            const auto& def = **def_result;

            // Parse agent_ids from JSON array
            std::vector<std::string> target_ids;
            try {
                auto j = nlohmann::json::parse(agent_ids_json);
                if (j.is_array()) {
                    // Build into a scratch vector and commit only on FULL
                    // success. `get<std::string>()` throws on the first
                    // non-string, and the bare catch below swallows it — so
                    // pushing directly into `target_ids` left a PARTIALLY
                    // filled list on `["a","b",3,"d"]` and this step then
                    // dispatched to the truncated prefix, reporting
                    // `agents_reached: 2` as success. That is #2500's defect
                    // pointing the other way: a target the caller named,
                    // silently NARROWED rather than widened. Both directions
                    // are the same lie — the set that ran is not the set that
                    // was asked for (governance, Gate 5 CH-1).
                    std::vector<std::string> parsed_ids;
                    parsed_ids.reserve(j.size());
                    for (const auto& a : j)
                        parsed_ids.push_back(a.get<std::string>());
                    target_ids = std::move(parsed_ids);
                }
            } catch (...) {
                // target_ids stays EMPTY on any malformed stored targeting.
                // Empty reaches nobody at the shared sink (#2500), so a corrupt
                // or legacy `agent_ids_json` fails this step loudly instead of
                // dispatching to whatever happened to parse — or, before the
                // inversion, to the entire fleet.
                target_ids.clear();
            }

            // Parse parameters from JSON object
            std::unordered_map<std::string, std::string> params;
            try {
                auto j = nlohmann::json::parse(parameters_json);
                if (j.is_object()) {
                    for (auto& [k, v] : j.items())
                        params[k] = v.is_string() ? v.get<std::string>() : v.dump();
                }
            } catch (...) {}

            // BR2-001 (round-2 branch review): the instruction-execute route's
            // BR-001 fix gated `/api/instructions/{id}/execute` but this SIBLING
            // route's own step dispatcher — reached from workflow execution, not
            // that route — was a second real CommandRequest producer nobody had
            // wired. SAME chokepoint (dispatch_destructive_gate.hpp), not a copy:
            // a Forensics/Destructive-classified step now refuses a multi-agent
            // or omitted-scope target instead of fanning out to every `target_ids`
            // entry. `metrics`/`audit_fn` are not threaded into this per-step
            // closure (it returns std::expected<std::string,std::string>, not an
            // httplib::Response, and has no `req` to audit against) — the refusal
            // surfaces as a failed step through workflow_engine's own per-step
            // error/audit path exactly like every other dispatch_fn failure above
            // (instruction store down, unknown instruction, no agents reached).
            if (!capability_registry)
                return std::unexpected<std::string>("capability registry not available");
            {
                const auto gate = yuzu::server::evaluate_destructive_targeting(
                    capability_registry->classify(def.plugin, def.action),
                    /*valid_nonempty_agent_ids=*/!target_ids.empty(),
                    /*scope_key_present=*/false,
                    /*agent_id_count=*/target_ids.size());
                switch (gate.verdict) {
                case yuzu::server::DestructiveTargetingVerdict::NotDestructive:
                case yuzu::server::DestructiveTargetingVerdict::ClassifyMiss:
                case yuzu::server::DestructiveTargetingVerdict::Targeted:
                    break;
                case yuzu::server::DestructiveTargetingVerdict::RefuseUntargeted:
                    // BR4-001: surfaced to the route below so a refusal reached via a
                    // late (post-preflight) definition mutation still gets the denied
                    // audit event and rejection metric a step-level failure alone
                    // cannot carry (dispatch_fn has no audit_fn/metrics of its own —
                    // see the capture-site comment above).
                    late_targeting_denied = true;
                    late_targeting_reason = std::string(gate.refusal_reason);
                    // Permanent: a targeting refusal repeats on every retry, so the engine
                    // records the step failed without the retry sleeps.
                    return std::unexpected(yuzu::server::StepDispatchError{
                        std::string(gate.refusal_message), /*permanent=*/true});
                }
            }

            // Dispatch via gRPC. PR 2: workflow-step dispatch path
            // does not yet wire execution_id correlation (CONSIST-2 /
            // sec-M2 — PR 2.x will close); pass empty execution_id so
            // the dispatch record carries an empty execution id and responses arrive with
            // the legacy sentinel (legacy fallback in detail handler
            // covers the rendering).
            // ADR-1007: per-device concurrency gate, when wired — falls back
            // to the ungated dispatch when unwired (test harnesses that
            // don't construct an ExecutionTracker), matching the
            // ConcurrencyDispatchFn doc contract.
            auto dispatch_outcome =
                cmd_dispatch_concurrency
                    ? cmd_dispatch_concurrency(def.plugin, def.action, target_ids, "", params,
                                              /*execution_id=*/"", caller, def.id,
                                              def.concurrency_mode)
                    : cmd_dispatch(def.plugin, def.action, target_ids, "", params,
                                   /*execution_id=*/"", caller);
            const auto& command_id = dispatch_outcome.command_id;
            const auto sent = dispatch_outcome.sent;

            // A four-eyes refusal is read BEFORE the zero-reach fold below, which would turn it
            // into "no agents reached" and let the route answer 202 and audit success. The other
            // denial reasons (the secret refusals) still read as generic zero reach here, as
            // before. Permanent unless the refusal is a failed state read, which the step's retry
            // policy may try again.
            if (dispatch_outcome.denied) {
                const auto denial = yuzu::server::zero_reach_denial(dispatch_outcome.denied->reason);
                // Ends the run at this step once its retries are spent, whatever the step's
                // on_failure policy says: the steps before it stay applied, the later ones are
                // recorded skipped with the token. The factory answers only for the two
                // four-eyes reasons.
                if (auto stop = yuzu::server::four_eyes_stop_error(
                        dispatch_outcome.denied->reason,
                        "no agents reached for " + instruction_id + " (" +
                            std::string(denial.token) + ")",
                        /*permanent=*/!denial.retryable, std::string(denial.token))) {
                    four_eyes.refused(
                        {*dispatch_outcome.denied, instruction_id, def.plugin, def.action});
                    return std::unexpected(std::move(*stop));
                }
            }

            if (sent == 0)
                return std::unexpected<std::string>("no agents reached for " + instruction_id);
            run_sent_any = true;

            return nlohmann::json({{"status", "dispatched"},
                                   {"command_id", command_id},
                                   {"agents_reached", sent}})
                .dump();
        };

        // Condition evaluator using compliance_eval
        auto condition_fn = [](const std::string& expression,
                               const std::map<std::string, std::string>& fields) -> bool {
            return evaluate_compliance_bool(expression, fields);
        };

        // Bounded like the v1 twin: no dispatch attempt starts at or after the deadline and no
        // retry delay runs past it; the engine then closes the execution `failed` (remaining steps
        // skipped). Nothing else of the v1 sequence applies here (no prepare split, no
        // reauthorize, no sleep precheck); the hook only records that the bound was what stopped
        // the run, so the audit row can say so.
        bool deadline_hit = false;
        yuzu::server::WorkflowRunControl control;
        control.deadline = run_deadline;
        control.stored_copy_first = [&caller](const std::string& id) {
            return authz::in_scope(caller.exec_visible, id);
        };
        control.before_attempt = [&deadline_hit, run_deadline] {
            if (std::chrono::steady_clock::now() < run_deadline)
                return true;
            deadline_hit = true;
            return false;
        };
        // The engine announces an attempt BEFORE it asks whether the run may go on, so the
        // announcement only tells the tracker which (step, attempt) the next dispatch belongs to;
        // the refusal is forgotten by that dispatch, not here.
        control.on_attempt = [&four_eyes](int step_index, int attempt) {
            four_eyes.on_attempt(step_index, attempt);
        };
        // The engine ended the run because the server is stopping. Recorded so the closing row can
        // say so; nothing else changes (the engine skips the unstarted steps itself).
        bool interrupted = false;
        control.on_interrupted = [&interrupted] {
            interrupted = true;
        };
        auto result = workflow_engine->execute(workflow_id, agent_ids, dispatch_fn, condition_fn,
                                               control);

        if (!result) {
            if (yuzu::server::is_generic_db_error(result.error())) {
                res.status = 503;
                res.set_content(
                    detail::a4_error(res, yuzu::server::genericize_db_error(
                                              "execute", result.error())),
                    "application/json");
                return;
            }
            res.status = 400;
            res.set_content(detail::a4_error(res, result.error()), "application/json");
            return;
        }
        if (late_targeting_denied) {
            // BR4-001: at least one step's dispatch was refused by the SAME
            // evaluate_destructive_targeting chokepoint the preflight above uses —
            // just reached late, via a definition that changed after the preflight
            // read it. The dispatch itself was correctly blocked (dispatch_fn's
            // return), but that alone leaves no denied audit event and no rejection
            // metric — docs/observability-conventions.md: "Denied operations MUST
            // emit an audit event." Counted on the SAME series/route label as the
            // preflight's own denial so the two paths are equally visible.
            if (metrics) {
                try {
                    metrics
                        ->counter("yuzu_server_dispatch_target_rejected_total",
                                  {{"route", "workflow"}, {"reason", late_targeting_reason}})
                        .increment();
                } catch (const std::exception& e) {
                    spdlog::error(
                        "dispatch_target_rejected_total counter threw for late workflow "
                        "targeting refusal (reason={}): {}",
                        late_targeting_reason, e.what());
                } catch (...) {
                    spdlog::error(
                        "dispatch_target_rejected_total counter threw for late workflow "
                        "targeting refusal (reason={})",
                        late_targeting_reason);
                }
            }
            audit_fn(req, "workflow.execute", "denied", "workflow", workflow_id,
                     "reason=" + late_targeting_reason + " (late; execution_id=" + *result + ")");
        }
        // Why the run ended early, when the route learned it: the run's deadline, or a server
        // shutdown. Both ends of the closing row (success or denied) name it, so audit agrees
        // with the stored run.
        const std::string stop_note = deadline_hit  ? " (run stopped: deadline_exceeded)"
                                      : interrupted ? " (run stopped: server_shutdown)"
                                                    : "";
        // The refusal that STANDS at the end of the run: the one the last attempt of the step the
        // run stopped on ended on, or one the run's deadline or a shutdown stopped the retries of
        // before any retry was dispatched (the retry never got past it).
        const auto& four_eyes_refusal = four_eyes.standing();
        if (four_eyes_refusal) {
            // A step was refused by the four-eyes check at send time. docs/user-manual/four-eyes.md
            // "Who sees a refusal": a request-driven surface answers the caller and writes a denied
            // audit row naming the reason. The run exists (earlier steps stay applied), so the row
            // carries its execution id and so does the answer. Like the twins' per-step row it
            // names the step and the action; `run_outcome=partial` says something was sent first.
            const auto reason_token = std::string(
                yuzu::server::detail::to_string(four_eyes_refusal->denial.reason));
            audit_fn(req, "workflow.execute", "denied", "workflow", workflow_id,
                     "reason=" + reason_token +
                         " step=" + audit_token(four_eyes_refusal->instruction_id) +
                         " action=" + audit_token(four_eyes_refusal->plugin) + "." +
                         audit_token(four_eyes_refusal->action) +
                         (run_sent_any ? " run_outcome=partial" : "") +
                         " (execution_id=" + *result + ")" + stop_note);
        }
        if (!late_targeting_denied && !four_eyes_refusal) {
            audit_fn(req, "workflow.execute", "success", "workflow", workflow_id,
                     "execution_id=" + *result + stop_note);
        }
        emit_fn("workflow.executed", req);
        if (four_eyes_refusal) {
            // The refusal, not "Workflow execution started". A run that sent nothing answers with
            // the class status (403 permanent, 500 retryable). A refusal that stands stands even
            // when the run's deadline or a shutdown also ended it: the step was refused and not got
            // past, and a 202 would hide that.
            const auto text = describe_dispatch_denial(
                four_eyes_refusal->denial.reason, four_eyes_refusal->plugin,
                four_eyes_refusal->action, four_eyes_refusal->denial, DenialSurface::kRest);
            const bool retryable =
                yuzu::server::zero_reach_denial(four_eyes_refusal->denial.reason).retryable;
            if (run_sent_any) {
                // The run had already sent steps when the refusal stopped it, and they stay
                // applied. A 403/500 would invite the caller to run it again, which sends them
                // again, so this answers like the v1 twin's aborted run: 202, status `aborted`, the
                // refusal token as `reason`, `retryable:false`. A client branches on the body
                // `status`, not on the HTTP code. The denied audit row above still names the
                // reason.
                const auto message =
                    text.message +
                    "; the steps before it were already sent and stay applied, the steps after it "
                    "were skipped, and running the workflow again repeats the sent steps";
                res.set_header("HX-Trigger",
                               nlohmann::json({{"showToast", {{"message", message},
                                                              {"level", "warning"}}}})
                                   .dump());
                res.status = 202;
                res.set_content(
                    nlohmann::json({{"execution_id", *result},
                                    {"status", "aborted"},
                                    {"reason", std::string(yuzu::server::detail::to_string(
                                                   four_eyes_refusal->denial.reason))},
                                    {"retryable", false},
                                    {"message", message},
                                    {"remediation", text.remediation}})
                        .dump(),
                    "application/json");
                return;
            }
            const int denial_status = denial_http_status(text.cls);
            res.set_header("HX-Trigger",
                           nlohmann::json({{"showToast", {{"message", text.message},
                                                          {"level", "error"}}}})
                               .dump());
            res.status = denial_status;
            res.set_content(
                nlohmann::json(
                    {{"error",
                      {{"code", denial_status},
                       {"message", text.message},
                       {"remediation", text.remediation},
                       {"reason", std::string(yuzu::server::detail::to_string(
                                      four_eyes_refusal->denial.reason))},
                       {"execution_id", *result},
                       {"retry_after_ms", retryable ? nlohmann::json(kRetryableDenialRetryAfterMs)
                                                    : nlohmann::json(nullptr)},
                       {"correlation_id", detail::ensure_correlation_id(res)}}},
                     {"meta", {{"api_version", "v1"}}}})
                    .dump(),
                "application/json");
            return;
        }
        res.set_header(
            "HX-Trigger",
            R"({"showToast":{"message":"Workflow execution started","level":"success"}})");
        res.status = 202;
        res.set_content(nlohmann::json({{"execution_id", *result}, {"status", "running"}}).dump(),
                        "application/json");
    });

    // POST /api/v1/workflows/:id/execute -- the REST v1 twin of the route above (#2146 batch B).
    // Its own file: a different, fail-closed sequence shared with MCP `execute_workflow`
    // (workflow_execute.hpp); nothing above is routed through it.
    register_workflow_execute_v1_route(
        sink,
        WorkflowExecuteRouteDeps{
            .perm_fn = perm_fn,
            .audit_fn = audit_fn,
            .persist_audit_fn = persist_audit_fn,
            .workflow_api = workflow_api,
            .workflow_run = deps.workflow_run,
            .workflow_idempotency_lookup = deps.workflow_idempotency_lookup,
            .instruction_store_open =
                [instruction_store] { return instruction_store && instruction_store->is_open(); },
            .approval_gate_available = [approval_manager] { return approval_manager != nullptr; },
            .lookup = make_instruction_lookup(instruction_store),
            .classify =
                capability_registry
                    ? WorkflowClassifyFn{[capability_registry](std::string_view plugin,
                                                               std::string_view action) {
                          return capability_registry->classify(plugin, action);
                      }}
                    : WorkflowClassifyFn{},
            .authorize = deps.authorize_dispatch,
            .revalidate = deps.revalidate,
            .command_dispatch_fn = cmd_dispatch,
            .command_dispatch_fn_concurrency = cmd_dispatch_concurrency,
            .caller_fn = caller_fn,
            .metrics = metrics,
            .stream_budget = deps.stream_budget,
            .draining = deps.draining,
            .emit_event_fn = emit_event_fn});

    // GET /api/workflow-executions/:id -- get execution status
    sink.Get(R"(/api/workflow-executions/([^/]+))", [fleet_read_fn,
                                                     workflow_engine](const httplib::Request& req,
                                                                      httplib::Response& res) {
        // #4030 Gate 8 fix: was `perm_fn` (plain permission check, no
        // confinement at all) -- swapped for `fleet_read_fn`, the SAME
        // gate the v1 twin below uses, per FleetReadFn's own doc comment
        // ("MUST be that route's SOLE authorization gate -- never stacked
        // with perm_fn for the same securable/operation"). This route
        // predates "Workflow" existing as a cataloged RBAC securable at
        // all (rbac_store.cpp, this same PR's seeding commit) -- under
        // RBAC-enabled deployments it was previously unreachable to ANY
        // role, including Administrator. This PR's own seeding is what
        // makes it reachable to confined, non-admin roles for the first
        // time (security-guardian Gate 2 finding #2).
        if (!fleet_read_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }
        auto gate = fleet_read_fn(req, res, "Workflow", "Read");
        if (!gate.admitted)
            return; // gate already wrote the response.
        if (!workflow_engine) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }

        auto id = req.matches[1].str();
        auto exec_result = workflow_engine->get_execution(id);
        if (!exec_result) {
            res.status = 503;
            res.set_content(
                detail::a4_error(res, yuzu::server::genericize_db_error(
                                          "get_execution", exec_result.error())),
                "application/json");
            return;
        }
        if (!*exec_result) {
            res.status = 404;
            // #1552/#4030 anti-oracle (test_workflow_routes.cpp "zero-overlap
            // confined caller gets the same 404 as a nonexistent id"): a
            // per-request correlation_id in the BODY would let a confined
            // caller distinguish "record exists but I can't see it" from
            // "record does not exist" by diffing the two 404 bodies,
            // defeating the whole point of this route's Gate 8 confinement
            // fix. Both not-found branches below build the body via the pure
            // `error_json_a4` builder with a fixed empty correlation_id
            // (byte-identical by construction) rather than `a4_error`, which
            // would echo the per-request header value into the body. The
            // response still stamps a real `X-Correlation-Id` header
            // (`ensure_correlation_id`) for grep-ability — only the body is
            // exempt, and only on this route's two not-found branches.
            detail::ensure_correlation_id(res);
            res.set_content(detail::error_json_a4(404, "execution not found", ""),
                            "application/json");
            return;
        }
        const auto& exec = **exec_result;
        // #4030 Gate 8 fix: record-level confinement gate -- no audit call
        // existed on this route before this fix (unlike the v1 twin,
        // which audits every fetch) and none is added here; adding a
        // first-ever audit call to this route is a separate, unrelated
        // decision, out of scope for this fix. Denial 404-collapses
        // identically to the not-found body above (same fixed-empty-cid
        // construction, see the comment there).
        if (!workflow_execution_visible(exec, gate.scope)) {
            res.status = 404;
            detail::ensure_correlation_id(res);
            res.set_content(detail::error_json_a4(404, "execution not found", ""),
                            "application/json");
            return;
        }

        nlohmann::json steps_arr = nlohmann::json::array();
        for (const auto& sr : exec.step_results) {
            steps_arr.push_back({{"step_index", sr.step_index},
                                 {"instruction_id", sr.instruction_id},
                                 {"status", sr.status},
                                 {"result", confined_workflow_step_result_json(
                                                sr.result_json, static_cast<bool>(gate.scope))},
                                 {"started_at", sr.started_at},
                                 {"completed_at", sr.completed_at},
                                 {"attempt", sr.attempt}});
        }

        nlohmann::json detail({{"id", exec.id},
                               {"workflow_id", exec.workflow_id},
                               {"status", exec.status},
                               {"agent_ids", confined_workflow_agent_ids_json(exec.agent_ids_json,
                                                                              gate.scope)},
                               {"current_step", exec.current_step},
                               {"started_at", exec.started_at},
                               {"completed_at", exec.completed_at},
                               {"steps", steps_arr}});
        add_agent_ids_bound(detail, exec.agent_ids_json, static_cast<bool>(gate.scope));
        res.set_content(detail.dump(), "application/json");
    });

    // -- REST v1 twins (#4030: executions/workflows/schedules read-twin programme) --
    //
    // Each route below is a genuine v1 twin of an existing unversioned/fragment
    // route above: same gate, same store call, same data -- but the JSON body
    // is built by a SHARED pure function from workflow_model.hpp
    // (workflow_row_json/workflow_detail_json/workflow_execution_detail_json/
    // schedule_row_json) that the MCP twins (list_workflows/get_workflow/
    // get_workflow_execution/list_schedules, mcp_server.cpp) call too --
    // docs/api-twin-recipe.md Rule 1: REST and MCP cannot drift on field set
    // by construction. New v1 error paths use the A4 envelope helpers
    // (detail::a4_error) per the recipe's guidance, unlike this file's older
    // unversioned handlers above (predate the recipe; left as-is, out of
    // scope for this twin PR).

    // GET /api/v1/workflows -- v1 twin of GET /api/workflows above.
    // ADR-0031 WS-A4 (eighth family): routed through the WorkflowApi seam —
    // list_workflows() already returned a checked std::expected to this
    // route pre-seam, so dropping the separate `!is_open()` pre-check and
    // relying on the seam call's own result introduces no new
    // honest-empty-vs-failure distinction (see workflow_api.cpp's doc
    // comment); it only removes the direct presentation -> store reach.
    sink.Get("/api/v1/workflows", [perm_fn, workflow_api](const httplib::Request& req,
                                                          httplib::Response& res) {
        if (!perm_fn(req, res, "Workflow", "Read"))
            return;
        if (!workflow_api) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "workflow engine not available"),
                            "application/json");
            return;
        }
        WorkflowQuery q;
        if (req.has_param("name"))
            q.name_filter = req.get_param_value("name");
        try {
            if (req.has_param("limit"))
                q.limit = strict_stoi(req.get_param_value("limit"));
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid numeric query parameter"),
                            "application/json");
            return;
        }
        if (q.limit <= 0) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "limit must be a positive integer"),
                            "application/json");
            return;
        }
        // #4030 Gate 8 fix (architect, Gate 3): was floor-only -- no upper
        // clamp reached Postgres, asymmetric with this route's own MCP twin
        // (clamped to 500) and the sibling GET /api/v1/executions (also
        // capped 500).
        q.limit = std::min(q.limit, 500);
        auto workflows_result = workflow_api->list_workflows(q);
        if (!workflows_result) {
            res.status = 503;
            res.set_content(detail::a4_error(res,
                                             yuzu::server::genericize_db_error(
                                                 "list_workflows", workflows_result.error()),
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& w : *workflows_result)
            arr.push_back(workflow_row_json(w));
        // #4030 Gate 8 fix (sre, Gate 6): the sibling Executions v1 routes
        // set X-Correlation-Id unconditionally (success and error); this
        // route only got it on error paths (via a4_error) before this fix.
        detail::ensure_correlation_id(res);
        res.set_content(
            nlohmann::json(
                {{"data", arr},
                 {"pagination", {{"total", arr.size()}, {"start", 0}, {"page_size", 50}}},
                 {"meta", {{"api_version", "v1"}}}})
                .dump(),
            "application/json");
    });

    // GET /api/v1/workflows/:id -- v1 twin of GET /api/workflows/:id above.
    // ADR-0031 WS-A4 (eighth family): routed through the WorkflowApi seam.
    sink.Get(R"(/api/v1/workflows/([^/]+))",
            [perm_fn, workflow_api](const httplib::Request& req, httplib::Response& res) {
                if (!perm_fn(req, res, "Workflow", "Read"))
                    return;
                if (!workflow_api) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res, "service unavailable"),
                                    "application/json");
                    return;
                }
                auto id = req.matches[1].str();
                auto workflow_result = workflow_api->get_workflow(id);
                if (!workflow_result) {
                    res.status = 503;
                    res.set_content(
                        detail::a4_error(res,
                                         yuzu::server::genericize_db_error(
                                             "get_workflow", workflow_result.error()),
                                         {.retry_after_ms = 5000}),
                        "application/json");
                    return;
                }
                if (!*workflow_result) {
                    res.status = 404;
                    res.set_content(detail::a4_error(res, "workflow not found"),
                                    "application/json");
                    return;
                }
                // #4030 Gate 8 fix (sre, Gate 6): X-Correlation-Id parity
                // with the success path (see GET /api/v1/workflows above).
                detail::ensure_correlation_id(res);
                res.set_content(nlohmann::json({{"data", workflow_detail_json(**workflow_result)},
                                                {"meta", {{"api_version", "v1"}}}})
                                    .dump(),
                                "application/json");
            });

    // GET /api/v1/workflow-executions -- the workflow-execution LIST (no legacy twin: the legacy
    // surface never listed runs). Newest first, keyset-paged, or `latest_per_workflow=true` for each
    // workflow's newest run. Rows are metadata only (workflow_execution_summary_json): no agent ids,
    // no step results, no fleet-size count.
    //
    // AUTHORIZATION: fleet_read_fn is the SOLE gate -- never stacked with perm_fn on the same
    // (Workflow, Read) tuple (authz_gates.hpp) -- and its scope is handed to the seam, where the
    // store applies it BEFORE ORDER BY/LIMIT (ADR-0017 INV-3). Visibility is therefore decided once,
    // in SQL: a confined caller's page, next_cursor and page length depend only on runs it may see.
    // No audit row on a successful list: run metadata, not operator-supplied step parameters (the
    // detail route audits because results carry those); a denial is audited by the gate itself.
    // Input is STRICT (workflow_execution_list_model.hpp): unknown/repeated parameters are 400.
    sink.Get("/api/v1/workflow-executions",
            [fleet_read_fn, workflow_api](const httplib::Request& req, httplib::Response& res) {
                if (!fleet_read_fn) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res, "service unavailable"),
                                    "application/json");
                    return;
                }
                auto gate = fleet_read_fn(req, res, "Workflow", "Read");
                if (!gate.admitted)
                    return; // gate already wrote the response.
                const auto sorted_params = model_detail::to_params(req.params);
                std::vector<RawParam> raw(sorted_params.begin(), sorted_params.end());
                auto query = parse_workflow_execution_list_params(raw);
                if (!query) {
                    res.status = 400;
                    res.set_content(detail::a4_error(res, query.error()), "application/json");
                    return;
                }
                if (!workflow_api) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res, "service unavailable"),
                                    "application/json");
                    return;
                }
                auto page = workflow_api->list_workflow_executions(*query, gate.scope);
                if (!page) {
                    res.status = 503;
                    res.set_content(
                        detail::a4_error(res,
                                         yuzu::server::genericize_db_error(
                                             "list_workflow_executions", page.error()),
                                         {.retry_after_ms = 5000}),
                        "application/json");
                    return;
                }
                // `total` is the rows in THIS page, never a fleet-wide count: a count of all
                // matching runs would disclose out-of-scope existence to a confined caller.
                nlohmann::json pagination{{"total", page->rows.size()},
                                          {"start", 0},
                                          {"page_size", query->limit},
                                          {"next_cursor", workflow_execution_next_cursor_json(*page)}};
                if (page->truncated_by_cap)
                    pagination["result_truncated_by_cap"] = true;
                detail::ensure_correlation_id(res);
                res.set_content(nlohmann::json({{"data", workflow_execution_rows_json(*page)},
                                                {"pagination", pagination},
                                                {"meta", {{"api_version", "v1"}}}})
                                    .dump(),
                                "application/json");
            });

    // GET /api/v1/workflow-executions/:id -- v1 twin of
    // GET /api/workflow-executions/:id above. #4030 confinement decision:
    // WorkflowExecution.agent_ids_json names agents directly, so this route
    // gates on fleet_read_fn (not the legacy route's plain perm_fn) and
    // confines the emitted agent_ids array to the caller's visible scope --
    // reviewer-flagged scope point in the issue, resolved here.
    // ADR-0031 WS-A4 (eighth family): routed through the WorkflowApi seam.
    sink.Get(R"(/api/v1/workflow-executions/([^/]+))",
            [fleet_read_fn, audit_fn, workflow_api](const httplib::Request& req,
                                                    httplib::Response& res) {
                if (!fleet_read_fn) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res, "service unavailable"),
                                    "application/json");
                    return;
                }
                auto gate = fleet_read_fn(req, res, "Workflow", "Read");
                if (!gate.admitted)
                    return; // gate already wrote the response.
                if (!workflow_api) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res, "service unavailable"),
                                    "application/json");
                    return;
                }
                auto id = req.matches[1].str();
                auto exec_result = workflow_api->get_workflow_execution(id);
                if (!exec_result) {
                    res.status = 503;
                    res.set_content(
                        detail::a4_error(res,
                                         yuzu::server::genericize_db_error(
                                             "get_execution", exec_result.error()),
                                         {.retry_after_ms = 5000}),
                        "application/json");
                    return;
                }
                if (!*exec_result) {
                    res.status = 404;
                    res.set_content(detail::a4_error(res, "execution not found"),
                                    "application/json");
                    return;
                }
                const auto& exec = **exec_result;
                // #4030 Gate 8 fix: record-level confinement gate --
                // workflow_execution_detail_json only ever field-filters
                // `agent_ids`; it has no way to withhold `status`/
                // `current_step`/`steps[]` for a caller with zero
                // visibility into this execution (security-guardian Gate 2
                // finding: the original cut called the builder
                // unconditionally for any id the caller supplied). Denial
                // 404-collapses identically to the not-found body above
                // (same `detail::a4_error` call, same message -- byte-
                // identical body, anti-enumeration) and is audited
                // DISTINCTLY from a successful fetch -- never folded into
                // the "success" call below, which would audit a denied
                // read as a success immediately before refusing it (Gate 4
                // unhappy-path finding UP-1 / chaos_test 2).
                if (!workflow_execution_visible(exec, gate.scope)) {
                    if (audit_fn)
                        audit_fn(req, "workflow_execution.detail.fetch", "denied",
                                "WorkflowExecution", exec.id,
                                "not found or outside caller's fleet-read scope "
                                "(management-group confinement)");
                    res.status = 404;
                    res.set_content(detail::a4_error(res, "execution not found"),
                                    "application/json");
                    return;
                }
                // #4030 audit decision: workflow-execution results carry
                // operator-supplied step parameters/output, worth the same
                // audit posture as instruction executions -- audited, verb
                // `workflow_execution.detail.fetch` (new; distinct from the
                // aggregate `execution.detail.fetch` verb, a different data
                // model per the issue's own disambiguation). This file's
                // AuditFn is void-returning (predates rest_audit.hpp's
                // checked-bool try_persist_audit/emit_behavioral_audit --
                // widening that type ripples through every call site + the
                // server.cpp wiring lambda, out of scope for this twin PR),
                // so this is a set-and-proceed call, not REST's usual
                // fail-closed posture.
                if (audit_fn)
                    audit_fn(req, "workflow_execution.detail.fetch", "success",
                            "WorkflowExecution", exec.id, "");
                // #4030 Gate 8 fix (sre, Gate 6): X-Correlation-Id parity
                // with the success path (see GET /api/v1/workflows above).
                detail::ensure_correlation_id(res);
                res.set_content(
                    nlohmann::json({{"data", workflow_execution_detail_json(exec, gate.scope)},
                                    {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            });

    // GET /api/v1/schedules -- v1 twin of GET /fragments/schedules above; same
    // two-stage gate (deny_service_scoped_schedule_list, already declared
    // above, then Schedule:Read) -- schedules carry no per-agent axis, so
    // fleet_read_fn does not apply here (matches the fragment's own gate
    // shape, not a per-agent list).
    sink.Get("/api/v1/schedules",
            [perm_fn, schedule_api, deny_service_scoped_schedule_list](
                const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_schedule_list(req, res))
                    return;
                if (!perm_fn(req, res, "Schedule", "Read"))
                    return;
                if (!schedule_api) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res, "schedule engine not available"),
                                    "application/json");
                    return;
                }
                // #2146 A2-R1 (gov docs-writer/cpp-expert fix round): definition_id/
                // enabled_only query params. The legacy GET /api/schedules route
                // treats ANY presence of enabled_only as true, regardless of value
                // -- this v1 twin does NOT reproduce that quirk. It follows the
                // #4034 precedent already set on this same REST v1 surface
                // (compliance_routes.cpp's PolicyQuery enabled_only fix) and
                // matches the MCP twin list_schedules, which already honors the
                // boolean value: presence alone must not decide it, or
                // enabled_only=false would silently behave like enabled_only=true
                // (the caller asked to see disabled/all schedules and got the
                // opposite). An unrecognized value 400s.
                ScheduleQuery q;
                if (req.has_param("definition_id"))
                    q.definition_id = req.get_param_value("definition_id");
                if (req.has_param("enabled_only")) {
                    auto v = req.get_param_value("enabled_only");
                    if (v == "true" || v == "1") {
                        q.enabled_only = true;
                    } else if (v == "false" || v == "0") {
                        q.enabled_only = false;
                    } else {
                        res.status = 400;
                        res.set_content(
                            detail::a4_error(res, "invalid boolean query parameter: enabled_only"),
                            "application/json");
                        return;
                    }
                }
                // #4030 review finding (blocking): was the unchecked
                // query_schedules(), which collapsed a pool-exhaustion or
                // query failure into the same empty vector a genuinely
                // empty table returns -- matches GET /api/v1/workflows
                // above, which already has this checked/503 shape.
                // ADR-0031 WS-A4 (seventh family): now routed through the
                // ScheduleApi seam (schedule_api.hpp) — the SAME checked call
                // the dashboard fragment and MCP list_schedules also make.
                auto scheds_result = schedule_api->list_schedules(q);
                if (!scheds_result) {
                    res.status = 503;
                    res.set_content(detail::a4_error(res,
                                                     yuzu::server::genericize_db_error(
                                                         "list_schedules", scheds_result.error()),
                                                     {.retry_after_ms = 5000}),
                                    "application/json");
                    return;
                }
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& s : scheds_result->schedules)
                    arr.push_back(schedule_row_json(s));
                // #4030 Gate 8 fix (sre, Gate 6): X-Correlation-Id parity
                // with the success path (see GET /api/v1/workflows above).
                detail::ensure_correlation_id(res);
                // #4030 review finding (blocking): `total` below is the
                // COUNT RETURNED, not necessarily the fleet's true count --
                // query_schedules_checked() hard-caps at kScheduleListCap
                // rows with no way for this route to page past it. Before
                // this fix `total` silently asserted completeness even when
                // truncated; now a truncated response says so explicitly
                // (precedent: MCP query_responses's result_truncated_by_cap)
                // instead of the caller having no way to tell.
                nlohmann::json pagination{
                    {"total", arr.size()}, {"start", 0}, {"page_size", 50}};
                if (scheds_result->truncated)
                    pagination["result_truncated_by_cap"] = true;
                res.set_content(
                    nlohmann::json(
                        {{"data", arr},
                         {"pagination", pagination},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            });

    // Prepared `parameter_schema` validators for the execute handler below: the shared cache
    // from Deps, or a private one when the caller wired none.
    auto param_validators = deps.param_validators ? deps.param_validators
                                                  : std::make_shared<instr::ParamValidatorCache>();

    // -- Single Instruction Execution API --------------------------------------

    // POST /api/instructions/:id/execute — dispatch a single instruction definition
    sink.Post(R"(/api/instructions/([^/]+)/execute)", [auth_fn, perm_fn, audit_fn, emit_fn,
                                                       csrf_trusted = deps.csrf_trusted_origins,
                                                       instruction_store, cmd_dispatch,
                                                       cmd_dispatch_concurrency, caller_fn,
                                                       execution_tracker, approval_manager,
                                                       metrics, param_validators,
                                                       capability_registry](const httplib::Request& req,
                                                                httplib::Response& res) {
        if (!perm_fn(req, res, "Execution", "Execute"))
            return;
        if (!instruction_store || !instruction_store->is_open()) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "instruction store not available"),
                            "application/json");
            return;
        }

        auto def_id = req.matches[1].str();
        // ADR-0058: get_definition now returns std::expected — distinguish a genuine
        // DB error (503, same shape as the store-unavailable check above) from
        // "no such definition" (404, unchanged).
        auto def_result = instruction_store->get_definition(def_id);
        if (!def_result) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "instruction store not available"),
                            "application/json");
            return;
        }
        if (!*def_result) {
            res.status = 404;
            res.set_content(detail::a4_error(res, "instruction definition not found"),
                            "application/json");
            return;
        }
        const auto& def = **def_result;

        // #2437-class guard: raw-text depth check before parse - a
        // parsed-then-dumped "params" value below (`v.dump()`, non-string
        // coercion) still crashes on the dump, so this has to run on the raw
        // text before any allocation.
        if (mcp::json_exceeds_depth(req.body, mcp::kMcpMaxJsonDepth)) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "request body nests too deeply"),
                            "application/json");
            return;
        }

        // Parse request body
        nlohmann::json j;
        try {
            j = nlohmann::json::parse(req.body);
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid request body"), "application/json");
            return;
        }

        // `check_targeting_shape` requires an OBJECT: nlohmann's contains() is
        // false for an array or scalar, so a body of `["dev-1","dev-2"]` would
        // read as "named no target" and broadcast to the whole fleet — the exact
        // class this route is being fixed for, arriving through the guard itself.
        // Found independently by three Gate-3 reviewers.
        if (!j.is_object()) {
            if (metrics) {
                metrics
                    ->counter("yuzu_server_dispatch_target_rejected_total",
                              {{"route", "instruction_execute"}, {"reason", std::string(kReasonBodyType)}})
                    .increment();
            }
            if (audit_fn) {
                audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                         std::string("reason=") + std::string(kReasonBodyType));
            }
            res.status = 400;
            res.set_content(detail::a4_error(res, "request body must be a JSON object"),
                            "application/json");
            return;
        }

        // ── Targeting shape: supplied-but-names-nothing is an ERROR (#2500) ──
        // The same rule, from the same function, that MCP execute_instruction
        // enforces (#2492). Before this, `{"agent_ids": []}`, a non-array
        // `agent_ids` and a non-string `scope` all fell through to the sink's
        // broadcast default and dispatched to the entire fleet.
        //
        // It runs BEFORE the extraction below rather than after, because
        // extraction is where a non-string entry used to be refused — by
        // `get<std::string>()` throwing `type_error` into the generic catch and
        // surfacing as "invalid request body". That 400 was accidental, said
        // nothing about targeting, emitted no metric and no audit row, and was
        // one refactor away from disappearing. Rejecting here makes it
        // deliberate and countable, and the extraction loop below now operates
        // on types this function has already guaranteed.
        if (auto bv = yuzu::server::check_targeting_shape(j)) {
            if (metrics) {
                metrics
                    ->counter("yuzu_server_dispatch_target_rejected_total",
                              {{"route", "instruction_execute"}, {"reason", bv->reason}})
                    .increment();
            }
            if (audit_fn) {
                audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                         std::string("reason=") + bv->reason);
            }
            res.status = 400;
            res.set_content(detail::a4_error(res, bv->message), "application/json");
            return;
        }

        std::vector<std::string> agent_ids;
        std::string scope_expr;
        std::unordered_map<std::string, std::string> params;
        try {
            if (j.contains("agent_ids") && j["agent_ids"].is_array()) {
                for (const auto& a : j["agent_ids"])
                    agent_ids.push_back(a.get<std::string>());
            }
            if (j.contains("scope") && j["scope"].is_string())
                scope_expr = j["scope"].get<std::string>();
            if (j.contains("params")) {
                // sg10 / UP-1: the shared ingress check (never a second copy of the rule).
                if (const auto bad = check_params_key_shape(j["params"])) {
                    count_param_key_invalid(metrics, "instruction_execute");
                    if (audit_fn)
                        audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                                 std::string("reason=") + std::string(kReasonParamKeyInvalid));
                    res.status = 400;
                    res.set_content(detail::a4_error(res, std::string(bad->reason) + ": " + bad->message),
                                    "application/json");
                    return;
                }
            }
            if (j.contains("params") && j["params"].is_object()) {
                for (auto& [k, v] : j["params"].items())
                    params[k] = v.is_string() ? v.get<std::string>() : v.dump();
            }
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid request body"), "application/json");
            return;
        }

        // Resolve the authenticated user once for audit and approval.
        auto session = auth_fn(req, res);
        if (!session)
            return;
        // A dispatch authorised by a session cookie must come from this site (token callers
        // are exempt): the dashboard is the only cookie caller, and it always sends Origin.
        if (browser_write_is_cross_site(session->auth_source, req.get_header_value("Host"),
                                        req.get_header_value("Origin"),
                                        req.get_header_value("Referer"), csrf_trusted)) {
            (void)audit_fn(req, "csrf.denied", "denied", "Endpoint", "instruction.execute",
                           "cross-site or header-less browser write refused");
            res.status = 403;
            res.set_content(detail::a4_error(res, "cross-site request refused"),
                            "application/json");
            return;
        }

        // -- Stored parameter_schema enforcement (strict) ---------------------------
        // Validates the RAW typed `params` against the definition's stored schema
        // (instruction_param_schema.hpp) BEFORE the approval gate, so a refused call never
        // queues an approval (a ticket does not bind the params), creates an execution row or
        // dispatches. An empty or `{}` schema is not validated. `params` below is untouched:
        // no default is injected. The audit row carries only the validator's path. The response
        // also carries its reason, which can quote text the schema author wrote (enum members,
        // bounds) but never a caller-supplied value.
        {
            const auto count_reject = [&](const char* reason) {
                if (metrics)
                    metrics->counter("yuzu_server_instruction_param_rejected_total",
                                     {{"route", kParamRejectRoute}, {"reason", reason}})
                        .increment();
            };
            auto validator = param_validators->get(def_id, def.parameter_schema);
            if (!validator) {
                // A stored schema that cannot be prepared: FAIL CLOSED, never "no validation".
                spdlog::warn("instruction '{}' has an invalid stored parameter_schema; execute "
                             "refused until it is replaced: {}",
                             audit_token(def_id),
                             validator.error().empty() ? std::string("(no detail)")
                                                       : validator.error().front());
                count_reject("schema_invalid");
                if (audit_fn)
                    audit_fn(req, "instruction.execute", "failure", "instruction", def_id,
                             "reason=param_schema_invalid");
                res.status = 500;
                res.set_content(
                    detail::a4_error(res, "stored parameter schema for this instruction is invalid",
                                     {.remediation =
                                          "An administrator must export the definition, delete "
                                          "it and import it again with a corrected "
                                          "parameter_schema (signed, unless the server allows "
                                          "unsigned definitions); see \"Replacing a stored "
                                          "parameter schema\" in the Instructions "
                                          "documentation."}),
                    "application/json");
                return;
            }
            if (!(*validator)->absent()) {
                // `params` omitted and `params: null` both mean no params.
                static const nlohmann::json kNoParams = nullptr;
                const nlohmann::json& raw_params = j.contains("params") ? j["params"] : kNoParams;
                if (auto violation = (*validator)->check(raw_params)) {
                    const bool root = violation->path.empty();
                    count_reject(!raw_params.is_null() && !raw_params.is_object() ? "shape"
                                                                                  : "violation");
                    if (audit_fn)
                        audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                                 "reason=param_schema path=" +
                                     (root ? std::string("(root)") : audit_token(violation->path)));
                    res.status = 400;
                    res.set_content(
                        detail::a4_error(res,
                                         "invalid params: " +
                                             (root ? std::string("(root)") : violation->path) +
                                             ": " + violation->reason,
                                         {.remediation = "Correct params to match the "
                                                         "instruction's parameter schema and "
                                                         "re-call; nothing was dispatched and no "
                                                         "approval ticket was created."}),
                        "application/json");
                    return;
                }
            }
        }

        // A value typed into the row's secret-reference field is stored nowhere unless it is a
        // well-formed reference (ADR-3011): judged BEFORE the approval gate and the execution
        // row, which carry the parameters. The refusal names the class, never the value. An
        // unwired registry is answered 503 below, after the gate, as for every other pair.
        if (capability_registry) {
            if (const auto cap = capability_registry->classify(def.plugin, def.action)) {
                if (const auto refused = detail::secret_reference_refusal(*cap, params)) {
                    const auto text = describe_dispatch_denial(
                        refused->reason, def.plugin, def.action, *refused, DenialSurface::kRest);
                    const std::string_view reason_label = detail::to_string(refused->reason);
                    // Counted and logged as the chokepoint would count and log it, so the
                    // refusal reads the same here as on every other execute surface; the line
                    // names the pair, the reason and the caller, never a parameter value.
                    spdlog::warn("dispatch denied: {}:{} reason={} securable={} caller={}",
                                 audit_token(def.plugin), audit_token(def.action), reason_label,
                                 audit_token(refused->securable), audit_token(session->username));
                    if (metrics) {
                        try {
                            metrics
                                ->counter("yuzu_server_dispatch_denied_total",
                                          {{"reason", std::string(reason_label)}})
                                .increment();
                        } catch (...) { // NOLINT(bugprone-empty-catch)
                            // observability must never fail the request
                        }
                    }
                    if (audit_fn)
                        audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                                 "reason=" + std::string(reason_label));
                    res.status = denial_http_status(text.cls);
                    res.set_content(
                        detail::a4_error(res, text.message,
                                         {.remediation = text.remediation,
                                          .reason = detail::to_string(refused->reason)}),
                        "application/json");
                    return;
                }
            }
        }

        // --- Approval gate ---------------------------------------------------
        // If the definition requires approval and the approval manager is
        // available, create a pending approval instead of dispatching immediately.
        // Unknown approval_mode values are treated as requiring approval
        // (fail-closed) to prevent typos from silently bypassing the gate.
        if (!approval_manager && def.approval_mode != "auto") {
            spdlog::error("instruction '{}' requires approval (mode={}) but "
                          "approval_manager is not available — rejecting execution",
                          def_id, def.approval_mode);
            res.status = 503;
            res.set_content(
                detail::a4_error(
                    res, "approval system unavailable — cannot execute approval-gated instruction"),
                "application/json");
            return;
        }
        if (approval_manager && def.approval_mode != "auto") {
            bool needs_approval = false;
            if (def.approval_mode == "always") {
                needs_approval = true;
            } else if (def.approval_mode == "role-gated") {
                // role-gated: admins (incl. an active JIT elevation) bypass, all
                // others need approval — effective_role for elevation consistency.
                needs_approval = (auth::effective_role(*session) != auth::Role::admin);
            } else {
                // Unknown mode — fail closed (require approval)
                spdlog::warn("instruction '{}' has unrecognized approval_mode '{}' "
                             "— requiring approval (fail-closed)",
                             def_id, def.approval_mode);
                needs_approval = true;
            }

            if (needs_approval) {
                // Declaring the origin (#2442) is what makes a ticket minted
                // here REFUSABLE at the MCP recall: def_id is caller-influenced
                // and scope_expr is caller-supplied verbatim, and the MCP recall
                // matches on exactly that pair.
                //
                // It does NOT bar this path from minting into the reserved
                // namespace — nothing does, deliberately. So this argument is
                // load-bearing rather than decorative: `submit()`'s `origin`
                // parameter is no longer defaulted (#2442's closing half), so
                // dropping it is a compile error today, not a silent
                // `kUnspecified` — but get it wrong (e.g. pass kMcp for a
                // non-MCP mint) and the ticket is falsely refusable or, worse,
                // falsely exempt.
                // #1398 hardening: bind target_plugin/target_action (two
                // separate fields, not a concatenated string — see
                // Approval::target_plugin's doc comment) so a FUTURE
                // interactive ticket-redemption implementation (design doc
                // follow-up #6 — none exists on this route today) inherits
                // the same definition-mutation protection ScheduleRunner
                // needed, rather than requiring its own security round later.
                auto result = approval_manager->submit(def_id, session->username, scope_expr, "",
                                                       ApprovalOrigin::kInstruction, def.plugin,
                                                       def.action);
                if (!result) {
                    spdlog::error("approval submit failed for '{}': {}", def_id, result.error());
                    res.status = 500;
                    res.set_content(detail::a4_error(res, "failed to create approval request"),
                                    "application/json");
                    return;
                }
                audit_fn(req, "instruction.approval_required", "pending", "instruction", def_id,
                         "approval_id=" + *result + " mode=" + def.approval_mode);
                emit_fn("approval.created", req);
                res.set_header(
                    "HX-Trigger",
                    R"({"showToast":{"message":"Approval required — request submitted","level":"warning"}})");
                res.status = 202;
                res.set_content(nlohmann::json({{"status", "pending_approval"},
                                                {"approval_id", *result},
                                                {"definition_id", def_id}})
                                    .dump(),
                                "application/json");
                return;
            }
        }

        // OMITTED agent_ids + OMITTED scope = broadcast to all agents. That is
        // still the contract and is deliberate. What changed in #2500 is the
        // other half: a targeting argument the caller SUPPLIED can no longer
        // arrive here having silently resolved to nothing — `{"agent_ids": []}`,
        // a non-array `agent_ids` and a non-string `scope` are refused above, so
        // reaching this point empty now means the caller genuinely named no
        // target rather than named one the parser threw away.
        //
        // BR-001 (branch review) — the ONE exception to the broadcast contract
        // just stated: a `def.plugin`/`def.action` classified Destructive or
        // Forensics (`dispatch_destructive_gate.hpp`'s `requires_explicit_
        // targets`) refuses an omitted/broadcast/multi-agent target instead of
        // reaching every agent. This route resolves a free-form plugin.action
        // pair and can fan it out exactly like the three siblings the same
        // header already documents (`/api/command` [command_routes.cpp], MCP
        // `execute_instruction` [mcp_server.cpp], the exec console
        // [dashboard_routes.cpp]) — it was simply the fourth real
        // CommandRequest producer nobody had wired yet. SAME chokepoint, not a
        // copy: `evaluate_destructive_targeting` and both refusal strings come
        // from `dispatch_destructive_gate.hpp` unchanged, so this surface
        // cannot drift from the other three.
        //
        // #4254: two sibling call sites in this same file guard
        // `capability_registry` before dereferencing it (the dispatch_fn
        // closure above, and the BR3-001 preflight block) — this site
        // originally did not. Production always wires this member (mirrors
        // command_routes::Deps::capability_registry, never conditional), so
        // this is defense-in-depth, not a live gap; guard it anyway so a test
        // harness that leaves it unwired gets the same clear 503 the sibling
        // sites answer with, rather than a null dereference.
        if (!capability_registry) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"capability registry not available"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        {
            const auto gate = yuzu::server::evaluate_destructive_targeting(
                capability_registry->classify(def.plugin, def.action),
                /*valid_nonempty_agent_ids=*/!agent_ids.empty(),
                // scope_expr is already the post-validation shape the
                // header's caller contract requires (check_targeting_shape
                // above refused a supplied-but-empty scope as `scope_empty`),
                // never a raw extraction result.
                /*scope_key_present=*/!scope_expr.empty(),
                /*agent_id_count=*/agent_ids.size());
            // Exhaustive, no `default:` — the same switch shape the other
            // three callers use over this enum (ClassifyMiss is an
            // enumerator the caller must handle, never a skippable `if`).
            switch (gate.verdict) {
            case yuzu::server::DestructiveTargetingVerdict::NotDestructive:
                // ReadOnly/Mutating, non-Forensics: this gate does not apply
                // and dispatch proceeds exactly as before this fix.
                break;
            case yuzu::server::DestructiveTargetingVerdict::ClassifyMiss:
                // Policy B, same choice as the other three callers
                // (dispatch_destructive_gate.hpp's file doc comment): this
                // route has no downstream classify-based backstop of its
                // own, so an early denial here would be a NEW policy rather
                // than a shared one — out of scope for a fix that closes the
                // targeting gap for a row that DOES classify as Destructive/
                // Forensics. An Unclassified/Ambiguous plugin.action keeps
                // today's (pre-fix) behaviour unchanged.
                break;
            case yuzu::server::DestructiveTargetingVerdict::Targeted:
                // Explicit target(s) named correctly for this capability's
                // class — proceed to dispatch below. The shared
                // dispatch_confined seam (#1788), reached via cmd_dispatch/
                // cmd_dispatch_concurrency, still narrows agent_ids to the
                // operator's visible set downstream exactly as it does for
                // every other dispatch arm through this route.
                break;
            case yuzu::server::DestructiveTargetingVerdict::RefuseUntargeted: {
                // Counted on the SAME series as the /api/command, MCP and
                // dashboard refusals, with this surface's own `route` label.
                if (metrics) {
                    try {
                        metrics
                            ->counter("yuzu_server_dispatch_target_rejected_total",
                                      {{"route", "instruction_execute"},
                                       {"reason", std::string(gate.refusal_reason)}})
                            .increment();
                    } catch (const std::exception& e) {
                        spdlog::error("dispatch_target_rejected_total counter threw for {}:{} "
                                     "(reason={}): {}",
                                     def.plugin, def.action, gate.refusal_reason, e.what());
                    } catch (...) {
                        spdlog::error("dispatch_target_rejected_total counter threw for {}:{} "
                                     "(reason={})",
                                     def.plugin, def.action, gate.refusal_reason);
                    }
                }
                if (audit_fn) {
                    audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                             std::string("reason=") + std::string(gate.refusal_reason));
                }
                // Same envelope shape this route already answers with for
                // every other targeting refusal above (#2500) — never a new
                // response shape for this fifth reason string.
                res.status = 400;
                res.set_content(
                    nlohmann::json({{"error", {{"code", 400},
                                               {"message", std::string(gate.refusal_message)}}},
                                    {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }
            }
        }

        // PR 2: create the execution row BEFORE dispatch so the
        // execution_id is known when cmd_dispatch generates command_id —
        // closes the UP2-4 FAST-agent race where a sub-millisecond
        // loopback agent could reply before a post-dispatch
        // register-mapping call landed. cmd_dispatch registers the
        // mapping (HA WS-1(1b): PG-backed via
        // `ExecutionTracker::record_command_dispatch`) BEFORE any RPC is
        // sent so the response handler always finds the entry.
        // agents_targeted is updated below once dispatch confirms `sent`.
        std::string execution_id;
        if (execution_tracker) {
            Execution exec;
            exec.definition_id = def_id;
            exec.status = "running";
            exec.scope_expression = scope_expr;
            // #3136 blocker: persist a REDACTED copy — the live dispatch
            // below still uses the raw `params` map. See
            // sensitive_instruction_params.hpp.
            exec.parameter_values =
                nlohmann::json(redact_sensitive_instruction_params(params)).dump();
            exec.dispatched_by = session->username;
            exec.response_window_s = def.gather_ttl_seconds;
            exec.expects_targets = true; // #2673: dispatched through the confined seam
            if (auto created = execution_tracker->create_execution(exec); created.has_value()) {
                execution_id = *created;
            }
        }
        // Closes the row above for a command that was never sent (a recheck refusal, a
        // dispatch that threw, a dispatch that reached nobody); a failed cancel is logged and
        // counted like every other mark_cancelled failure (#4982 Fix 5). A throwing cancel is a
        // failed cancel, as on the v1 twins: this lambda also runs inside the dispatch catch
        // below, where a second throw would escape the handler and leave the row `running`.
        const auto cancel_execution_row = [&] {
            if (!execution_tracker || execution_id.empty())
                return;
            bool cancelled = false;
            try {
                cancelled = execution_tracker->mark_cancelled(execution_id, session->username);
            } catch (...) {
                cancelled = false;
            }
            if (cancelled)
                return;
            spdlog::error("workflow_routes: mark_cancelled failed for execution_id={}",
                          execution_id);
            if (metrics)
                metrics
                    ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                              {{"op", "mark_cancelled"}, {"surface", "workflow"}})
                    .increment();
        };

        // Dispatch
        std::string command_id;
        int sent = 0;
        // #3424/#3511: mirrors the outer command_id/sent pattern -- dispatch_outcome
        // itself lives inside the try block below and goes out of scope at its
        // closing brace, so the discriminator fields it carries must be copied out
        // to these outer locals if the sent==0 branch further down is to use them.
        bool containment_unreadable = false;
        // WS-4 4.2b Task D: mirrors containment_unreadable exactly — copied
        // out of dispatch_outcome for the same reason (the try block's own
        // scope ends before the sent==0 branch below reads it).
        bool route_unreadable = false;
        std::size_t denied_quarantined_count = 0;
        std::size_t unknown_plugin_count = 0;
        // #5294: mirrors unknown_plugin_count for the per-OS kill-switch filter.
        std::size_t kill_switched_os_count = 0;
        bool os_gate_unreadable = false;
        // #2673: see ConfinedDispatchOutcome's fields of the same names.
        std::optional<std::size_t> intended_count;
        bool resolution_failed = false;
        std::optional<std::string> scope_parse_error;
        // ADR-3011: mirrors the fields above. The chokepoint refused at BUILD time (a secret
        // reference that is not configured, a secret that could not be read); this cascade used
        // to read that as the generic no-agents answer below.
        std::optional<detail::DispatchDenial> build_denial;
        try {
            // #2500: NAME the broadcast rather than expressing it as "both
            // fields happen to be empty". The shape check above guarantees that
            // arriving here empty means the caller OMITTED both, so this maps
            // the deliberate case onto the sink's explicit `__all__` branch and
            // leaves an accidental empty — from any future code path that skips
            // the check — reaching nobody instead of everybody.
            const std::string dispatch_scope = (agent_ids.empty() && scope_expr.empty())
                                                   ? std::string(kBroadcastScope)
                                                   : scope_expr;
            // #7110: the execution row above is this route's last own write before the send,
            // and the route gate and the definition's `approval_mode` were decided on the
            // entry session; a grant, or the administrator standing a `role-gated` definition
            // requires (a JIT elevation), can lapse while that row is written. The chokepoint
            // re-decides only the pair's own gate on `caller`, so decide both again here on the
            // fresh caller, with the predicate the v1 twins use (instruction_execute.cpp 8b).
            // The row exists, so a refusal closes it; it never queues an approval. A grant
            // moving inside the chokepoint's own provenance write is not caught here (the
            // recorded limit of the dispatch chokepoint, docs/user-manual/rest-api.md
            // 'Refused after the audit row').
            // The `denied` row is a raw `audit_fn` call on purpose: this file's AuditFn is
            // void-returning (see the #4030 note on the detail route above), the handler
            // writes no `requested` row, and every other row it writes is the same raw
            // call, so there is no `Sec-Audit-Failed` posture here to keep.
            const auto refuse_after_row = [&](const std::string& gate) {
                if (audit_fn)
                    audit_fn(req, "instruction.execute", "denied", "instruction", def_id,
                             "reason=permission_revoked gate=" + gate +
                                 " execution_id=" + execution_id);
                cancel_execution_row();
                res.status = 403;
                res.set_content(
                    detail::a4_error(res, "permission revoked after the request was recorded",
                                     {.remediation = "this request was not dispatched; the "
                                                     "permission or administrator standing it "
                                                     "needs was withdrawn while it was being "
                                                     "recorded. Retrying will not help until it "
                                                     "is granted again"}),
                    "application/json");
            };
            // K-R7-02 / PLAN-006: confine to AND identify the operator via the
            // shared dispatch_confined seam. `session` is already resolved
            // above; re-derive from the request (fail CLOSED on visibility if
            // the callback is unwired — present-empty set → reaches nobody).
            // The derivation and both decisions are one recheck: a throw inside any of
            // them (a store fault) is a withdrawn permission, refused like the twins
            // (`gate=exception` on the row), never the generic 500 of the dispatch catch
            // below, which would close the row with no audit row. Only the decisions sit
            // in this try (the refusal is written after it, as the twins do), so a fault
            // while writing the refusal is not re-labelled `gate=exception` and written twice.
            std::optional<std::string> withdrawn_gate; // the gate that refused; empty == both held
            yuzu::server::DispatchCaller caller;
            try {
                caller = caller_fn ? caller_fn(req)
                                   : yuzu::server::DispatchCaller{
                                         .exec_visible = yuzu::server::authz::deny_all()};
                if (!perm_fn(req, res, "Execution", "Execute"))
                    withdrawn_gate = "route";
                else if (instruction_execute::definition_needs_approval(
                             def.approval_mode, caller.principal_is_admin))
                    withdrawn_gate = "approval_mode mode=" + ::yuzu::log_token(def.approval_mode);
            } catch (const std::exception& e) {
                spdlog::error("instruction execute: the post-row recheck threw for '{}' "
                              "execution_id={}; refused as permission_revoked: {}",
                              ::yuzu::log_token(def_id), execution_id, e.what());
                withdrawn_gate = "exception";
            } catch (...) {
                spdlog::error("instruction execute: the post-row recheck threw for '{}' "
                              "execution_id={}; refused as permission_revoked: unknown exception",
                              ::yuzu::log_token(def_id), execution_id);
                withdrawn_gate = "exception";
            }
            if (withdrawn_gate) {
                refuse_after_row(*withdrawn_gate);
                return;
            }
            // ADR-1007: per-device concurrency gate, when wired.
            const auto dispatch_outcome =
                cmd_dispatch_concurrency
                    ? cmd_dispatch_concurrency(def.plugin, def.action, agent_ids, dispatch_scope,
                                              params, execution_id, caller, def.id,
                                              def.concurrency_mode)
                    : cmd_dispatch(def.plugin, def.action, agent_ids, dispatch_scope, params,
                                   execution_id, caller);
            command_id = dispatch_outcome.command_id;
            sent = dispatch_outcome.sent;
            containment_unreadable = dispatch_outcome.containment_unreadable;
            route_unreadable = dispatch_outcome.route_unreadable;
            denied_quarantined_count = dispatch_outcome.denied_quarantined_count;
            unknown_plugin_count = dispatch_outcome.unknown_plugin_count;
            kill_switched_os_count = dispatch_outcome.kill_switched_os_count;
            os_gate_unreadable = dispatch_outcome.os_gate_unreadable;
            intended_count = dispatch_outcome.intended_count;
            resolution_failed = dispatch_outcome.resolution_failed;
            scope_parse_error = dispatch_outcome.scope_parse_error;
            build_denial = dispatch_outcome.denied;
        } catch (const std::exception& e) {
            spdlog::error("instruction dispatch failed: {}", e.what());
            // Pattern C / hardening regression close: the pre-created
            // execution row would otherwise sit at status='running'
            // forever on dispatch failure. mark_cancelled records the
            // attempt for forensic audit instead of orphaning it as a
            // phantom in-flight run that the LIST handler keeps showing.
            cancel_execution_row();
            res.status = 500;
            res.set_content(detail::a4_error(res, "dispatch failed"), "application/json");
            return;
        }

        if (sent == 0) {
            cancel_execution_row();
            // #881/#3424/#3511: "no agents reached" covers several distinct
            // causes this route did not used to discriminate — every target
            // withheld by quarantine, the containment gate failing closed
            // fleet-wide, or (#3511) the dispatched plugin absent from every
            // target's reported inventory. `dispatch_outcome` (above) has
            // carried this discrimination since the #3424/#3511 widening of
            // ConfinedDispatchOutcome; this route just wasn't reading it yet.
            // ADR-1007 adds a further condition this struct does NOT carry:
            // for a `per-device` definition, every target may have been
            // excluded by an already-open concurrency claim rather than being
            // unreachable at all — check yuzu_server_dispatch_concurrency_skipped_total
            // too, same as before, folded into the generic catch-all below.
            if (build_denial) {
                // The shared classifier's entry 0 (`dispatch_zero_reach.hpp`): worded by
                // describe_dispatch_denial, never by hand, with the machine-readable reason. A
                // failed read is retryable; every other reason is a refusal that will not change.
                const auto text = describe_dispatch_denial(build_denial->reason, def.plugin,
                                                           def.action, *build_denial,
                                                           DenialSurface::kRest);
                const bool internal = zero_reach_denial(build_denial->reason).retryable;
                const int denial_status = denial_http_status(text.cls);
                res.status = denial_status;
                res.set_content(
                    nlohmann::json(
                        {{"error",
                          {{"code", denial_status},
                           {"message", text.message},
                           {"remediation", text.remediation},
                           {"reason", std::string(detail::to_string(build_denial->reason))},
                           {"retry_after_ms", internal ? nlohmann::json(kRetryableDenialRetryAfterMs) : nlohmann::json(nullptr)},
                           {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }
            if (scope_parse_error) {
                // #3424/#3511 PR review fix round: this route accepts a
                // scope expression (dispatch_scope, above) and reaches the
                // same ConfinedDispatchOutcome::scope_parse_error field
                // mcp_server.cpp's execute_instruction reads -- checked
                // first, same priority as there, since a malformed
                // expression is a caller error, not a fleet-state fact,
                // and 400 (not 503) since this is a client mistake, not a
                // server-side condition. Body shape matches the three 503
                // siblings immediately below (this handler's own local
                // convention, consistency-auditor Gate 4 finding F1) rather
                // than a bare string -- `reason` names the branch and
                // `retry_after_ms: null` is present per rest_a4_envelope.hpp's
                // contract that the key is ALWAYS present, never omitted.
                // `reason` is a route-local extension beyond A4ErrorOpts'
                // fixed field set (retry_after_ms/remediation/permission/
                // approval_id/status_url only) — built by hand rather than
                // via `detail::a4_error` so `reason` survives, with
                // `correlation_id` added via `detail::ensure_correlation_id`
                // to still satisfy A4's required-field set.
                res.status = 400;
                res.set_content(
                    nlohmann::json({{"error",
                                     {{"code", 400},
                                      {"message", "invalid scope: " + *scope_parse_error},
                                      {"reason", "invalid_scope"},
                                      {"retry_after_ms", nullptr},
                                      {"correlation_id", detail::ensure_correlation_id(res)}}},
                                    {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }
            res.status = 503;
            // Same route-local `reason`-carrying extension as the
            // scope_parse_error branch above — hand-built, not
            // `detail::a4_error`, to keep `reason` alongside the A4-required
            // `correlation_id`.
            if (resolution_failed) {
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", std::string(kTargetResolutionFailedMessage)},
                                   {"reason", "target_resolution_failed"},
                                   {"retry_after_ms", 5000},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (containment_unreadable) {
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", "containment state is unreadable — dispatch is "
                                               "failing closed and reaching no agent; check the "
                                               "quarantine store"},
                                   {"reason", "containment_unreadable"},
                                   {"retry_after_ms", 5000},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (route_unreadable) {
                // WS-4 4.2b Task D: the exact sibling of containment_unreadable
                // above — a degraded gateway routing-directory read, not a
                // per-target fact. Same priority tier, checked right after.
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", "the gateway routing directory could not be "
                                               "read for one or more targets — dispatch is "
                                               "failing closed rather than guessing where to "
                                               "route"},
                                   {"reason", "route_unreadable"},
                                   {"retry_after_ms", 5000},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (os_gate_unreadable) {
                // #5294: agent presence could not be read while a per-OS kill
                // switch is OFF -- a transient fail-closed refusal.
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", "agent presence could not be read while a "
                                               "per-OS kill switch is set — dispatch is "
                                               "failing closed and reaching no agent"},
                                   {"reason", "os_gate_unreadable"},
                                   {"retry_after_ms", 5000},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (denied_quarantined_count > 0) {
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", "every target is quarantined — dispatch was "
                                               "withheld, not attempted"},
                                   {"reason", "quarantined"},
                                   {"retry_after_ms", nullptr},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (unknown_plugin_count > 0) {
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", "the dispatched plugin is not in any target's "
                                               "reported inventory — dispatch was withheld, not "
                                               "attempted"},
                                   {"reason", "plugin_not_found"},
                                   {"retry_after_ms", nullptr},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (kill_switched_os_count > 0) {
                // #5294: every reachable target runs an OS whose per-OS kill
                // switch is OFF -- withheld, not an empty fleet.
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 503},
                                   {"message", "every target runs an OS for which this plugin "
                                               "action is switched off — dispatch was withheld, "
                                               "not attempted"},
                                   {"reason", "kill_switched_os"},
                                   {"retry_after_ms", nullptr},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else if (intended_count && *intended_count == 0) {
                res.status = 422;
                res.set_content(
                    nlohmann::json(
                        {{"error", {{"code", 422},
                                   {"message", std::string(kNoTargetsMessage)},
                                   {"reason", "no_targets"},
                                   {"retry_after_ms", nullptr},
                                   {"correlation_id", detail::ensure_correlation_id(res)}}},
                         {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
            } else {
                res.set_content(
                    detail::a4_error(
                        res, "no agents reached: every target was unreachable or excluded by an "
                             "in-flight per-device concurrency claim. Check "
                             "yuzu_server_dispatch_concurrency_skipped_total before treating this "
                             "as an agent-connectivity fault."),
                    "application/json");
            }
            return;
        }

        // Update the pre-created execution row with the actual targeted
        // count and refresh agents_responded counters now that dispatch
        // has confirmed how many agents the command went to.
        if (execution_tracker && !execution_id.empty()) {
            const bool targeted = execution_tracker->set_agents_targeted(execution_id, sent);
            // #2673: every reply may already be in, and only a recount finishes the run.
            if (targeted)
                execution_tracker->refresh_counts(execution_id);
            if (!targeted) {
                spdlog::error("workflow_routes: set_agents_targeted failed for execution_id={}",
                              execution_id);
                // #4982 fix round 2 (Fix 5)
                if (metrics)
                    metrics
                        ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                                  {{"op", "set_agents_targeted"}, {"surface", "workflow"}})
                        .increment();
            }
        }

        // governance R1 happy-LOW-1 (#1088 round): include execution_id
        // in audit detail so SOC 2 investigators can join the audit row
        // to the execution tracker row without a separate lookup.
        audit_fn(req, "instruction.execute", "success", "instruction", def_id,
                 "command_id=" + command_id + " execution_id=" + execution_id +
                     " agents=" + std::to_string(sent));
        emit_fn("instruction.executed", req);

        auto trigger_msg = std::string("{\"showToast\":{\"message\":\"Instruction dispatched to ") +
                           std::to_string(sent) + " agent(s)\",\"level\":\"success\"}}";
        res.set_header("HX-Trigger", trigger_msg);
        // #1088 — include execution_id in the response so an agentic
        // worker can immediately subscribe to /api/v1/events with it
        // (the agentic-first endpoint requires execution_id, not
        // command_id). Empty execution_id when execution_tracker is
        // unavailable is included anyway as an empty string so the
        // response shape stays stable.
        res.set_content(nlohmann::json({{"command_id", command_id},
                                        {"execution_id", execution_id},
                                        {"agents_reached", sent},
                                        {"definition_id", def_id}})
                            .dump(),
                        "application/json");
    });

    // -- Product Pack API (Phase 7) -------------------------------------------

    // GET /api/product-packs -- list installed product packs
    sink.Get("/api/product-packs", [perm_fn, product_pack_store](const httplib::Request& req,
                                                                 httplib::Response& res) {
        if (!perm_fn(req, res, "ProductPack", "Read"))
            return;
        if (!product_pack_store || !product_pack_store->is_open()) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "product pack store not available"),
                            "application/json");
            return;
        }

        ProductPackQuery q;
        if (req.has_param("name"))
            q.name_filter = req.get_param_value("name");
        try {
            if (req.has_param("limit"))
                q.limit = strict_stoi(req.get_param_value("limit"));
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid numeric query parameter"),
                            "application/json");
            return;
        }

        auto packs_result = product_pack_store->list(q);
        if (!packs_result) {
            res.status = product_pack_error_status(packs_result.error());
            res.set_content(detail::a4_error(res, product_pack_client_message(
                                                       "GET /api/product-packs",
                                                       packs_result.error())),
                            "application/json");
            return;
        }
        auto& packs = *packs_result;
        // #4029: shared builder (product_pack_model.hpp) — the same function
        // GET /api/v1/product-packs and MCP list_product_packs call, so this
        // route's shape cannot silently drift from theirs.
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& p : packs)
            arr.push_back(product_pack_row_json(p));
        res.set_content(nlohmann::json({{"product_packs", arr}, {"count", arr.size()}}).dump(),
                        "application/json");
    });

    // POST /api/product-packs -- install product pack from YAML bundle
    sink.Post("/api/product-packs", [auth_fn, perm_fn, audit_fn, emit_fn, product_pack_store,
                                     instruction_store, policy_store, workflow_engine,
                                     authorize_instruction_fn = deps.authorize_instruction_fn,
                                     policy_binding_refusal_fn = deps.policy_binding_refusal_fn](
                                        const httplib::Request& req, httplib::Response& res) {
        if (!perm_fn(req, res, "ProductPack", "Write"))
            return;
        if (!product_pack_store || !product_pack_store->is_open()) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "product pack store not available"),
                            "application/json");
            return;
        }

        std::string yaml_bundle;
        if (req.get_header_value("Content-Type").find("application/json") != std::string::npos) {
            try {
                // As for the workflow create: the JSON form is a one-field envelope.
                if (json_exceeds_value_count(req.body, kYamlEnvelopeMaxJsonValues))
                    throw std::invalid_argument("too many JSON values");
                auto j = nlohmann::json::parse(req.body);
                yaml_bundle = j.value("yaml_source", "");
            } catch (const std::exception&) {
                res.status = 400;
                res.set_content(detail::a4_error(res, "invalid request body"), "application/json");
                return;
            }
        } else {
            yaml_bundle = req.body;
        }

        // F033/#3481: optional client-supplied dedup key. Missing header -> empty string ->
        // install()'s existing unguarded behavior, unchanged. Length-bounded before it ever
        // reaches the store — an unbounded header is an easy way to bloat the idempotency_key
        // column/index for no functional benefit.
        std::string idempotency_key = req.get_header_value("Idempotency-Key");
        if (idempotency_key.size() > 200) {
            res.status = 400;
            res.set_content(
                detail::a4_error(res, "Idempotency-Key header too long (max 200 characters)"),
                "application/json");
            return;
        }

        // Install callback: delegate each document to the appropriate store
        // comp-2: a fragment's snapshot is stored in the name of the installing principal. With
        // no session lookup wired the installer stays empty: a pack with no snapshot installs as
        // before, and the store refuses any fragment snapshot that has no approver (fail closed),
        // never a call through an empty function.
        std::string installer;
        if (auth_fn) {
            if (const auto sess = auth_fn(req, res))
                installer = sess->username;
            else
                return; // auth_fn answered 401
        }
        // The dispatch reason of the first fragment the authorizer refused (`second_person_required`,
        // `forbidden`, ...), so a pack refused for it answers with `error.reason`. install() runs
        // install_fn synchronously below and reports only a string error, whose prefix keeps the class.
        std::string authz_refusal_reason;
        // #10614: the authorization a pack's PolicyFragment and Policy documents need. The pack's
        // pre-check asks it for every document before anything is stored, so a refusal stores
        // nothing; install_fn asks it again as each document is stored, which catches an answer
        // that changed in between (the store then removes what this install stored). A refusal
        // writes its audit row once: a pre-check refusal ends the install before install_fn runs.
        // Returns the fragment's pair snapshot ("" when it names no instruction). With
        // `precheck`, an unknown instruction (a document error, not an authorization one) is
        // returned unaudited, for install_fn to report.
        const auto authorize_fragment =
            [&](const std::string& yaml_source,
                bool precheck) -> std::expected<std::string, std::string> {
            // WP06 F4: a pack's PolicyFragment is authorized exactly like
            // POST /api/policy-fragments: the installing principal must be authorized for the
            // pair of every instruction it names (resolved NOW, so an instruction that exists
            // is seen), and the answers are stored as the snapshot, two fields each. Unwired
            // is refused. The error's prefix carries the HTTP class through the pack's
            // string-typed error (product_pack_error_status): 403 refused, 503 unavailable,
            // and an UNKNOWN instruction (400) is a plain validation error, never 403.
            nlohmann::json pairs = nlohmann::json::object();
            const auto named = PolicyStore::peek_fragment_instructions(yaml_source);
            // Every refused fragment leaves its own audit row, named by the fragment, with the
            // same result and reason token the fragment route records (an outage is `error`,
            // never `denied`). The pack's own row only counts the failures.
            const auto audit_refused = [&](std::string_view result, const std::string& detail) {
                if (audit_fn)
                    audit_fn(req, "policy_fragment.create", std::string(result), "policy_fragment",
                             PolicyStore::peek_fragment_name(yaml_source),
                             detail + " source=product_pack");
            };
            if (!named.empty() && !authorize_instruction_fn) {
                audit_refused("error", "reason=authorize_unwired");
                return std::unexpected(std::string(kProductPackAuthzMisconfiguredPrefix) +
                                       "instruction authorization is not available");
            }
            for (const auto& n : named) {
                if (pairs.contains(n.id))
                    continue; // one id named by two sections is authorized once
                const auto a = authorize_instruction_fn(req, n.id);
                if (!a.ok) {
                    const std::string what = "policy fragment " + n.role + " instruction " + n.id;
                    const std::string reason = a.message.empty() ? "refused" : a.message;
                    const auto cls = classify_authority_refusal(a.status == 0 ? 403 : a.status);
                    std::string detail = "reason=" + std::string(cls.reason) + " role=" + n.role;
                    if (!a.denial_reason.empty())
                        detail += " dispatch_reason=" + audit_token(a.denial_reason);
                    if (!(precheck && a.status == 400)) // the store loop reports and audits it
                        audit_refused(cls.result, detail);
                    if (a.status == 503)
                        return std::unexpected(std::string(kProductPackAuthzUnavailablePrefix) +
                                               what + " could not be authorized: " + reason);
                    if (a.status == 400) // unknown instruction: validation, not authorization
                        return std::unexpected(what + ": " + reason);
                    if (authz_refusal_reason.empty())
                        authz_refusal_reason = a.denial_reason;
                    // fjarvis-3: word the refusal by its dispatch reason. Only `forbidden`
                    // (or no reason) is about the installer's grants; a gate refusal is not.
                    const char* why = " is not authorized for the installing principal: ";
                    if (a.denial_reason == "approval_required")
                        why = " needs an approval this install does not carry: ";
                    else if (a.denial_reason == "kill_switched")
                        why = " is switched off by its kill switch: ";
                    else if (a.denial_reason == "second_person_required")
                        why = " needs a second person's approval, which no grant lifts while "
                              "four-eyes is enforcing: ";
                    else if (a.denial_reason == "unclassified" || a.denial_reason == "ambiguous")
                        why = " is not an action policy evaluation can dispatch: ";
                    return std::unexpected(std::string(kProductPackAuthzDeniedPrefix) + what + why +
                                           reason);
                }
                if (a.plugin.empty() || a.action.empty()) {
                    audit_refused("error", "reason=authorize_no_pair role=" + n.role);
                    return std::unexpected(std::string(kProductPackAuthzMisconfiguredPrefix) +
                                           "instruction authorization returned no plugin and "
                                           "action for " +
                                           n.id);
                }
                pairs[n.id] = nlohmann::json{{"plugin", a.plugin}, {"action", a.action}};
            }
            return pairs.empty() ? std::string{} : pairs.dump();
        };
        // A Policy bound to a fragment with pairs is asked the Forensics:Read decision over them
        // (#9402). `name` is the policy's, for the audit row and the error.
        const auto authorize_policy_pairs =
            [&](const std::string& name,
                const std::string& instruction_pairs) -> std::expected<void, std::string> {
            if (instruction_pairs.empty())
                return {};
            const auto audit_refused = [&](std::string_view result, const std::string& detail) {
                if (audit_fn)
                    audit_fn(req, "policy.create", std::string(result), "policy", name,
                             detail + " source=product_pack");
            };
            if (!policy_binding_refusal_fn) {
                audit_refused("error", "reason=authorize_unwired");
                return std::unexpected(std::string(kProductPackAuthzMisconfiguredPrefix) +
                                       "policy authorization is not available");
            }
            const auto refusal = policy_binding_refusal_fn(req, instruction_pairs);
            if (!refusal)
                return {};
            const auto cls = classify_authority_refusal(refusal->status);
            std::string detail = "reason=" + std::string(cls.reason);
            if (!refusal->denial_reason.empty())
                detail += " dispatch_reason=" + audit_token(refusal->denial_reason);
            audit_refused(cls.result, detail);
            if (refusal->status == 503)
                return std::unexpected(std::string(kProductPackAuthzUnavailablePrefix) + "policy " +
                                       name + " could not be authorized: " + refusal->message);
            // The same `error.reason` the fragment arm gives: the first refusal's dispatch token
            // (`second_person_required`, `forbidden`, ...).
            if (authz_refusal_reason.empty())
                authz_refusal_reason = refusal->denial_reason;
            return std::unexpected(
                std::string(kProductPackAuthzDeniedPrefix) + "policy " + name +
                " is not authorized for the installing principal: " + refusal->message);
        };
        // The pre-check (#10614): every authorization the pack needs, before the first document is
        // stored. Only an authorization answer (a refusal, an outage, a misconfiguration) stops the
        // install here; any other fault of a document is left to install_fn, which reports it as
        // that document's error (#3479). A Policy whose fragment is in the pack is asked
        // over the pairs the pre-check just authorized for it (a fragment's id is its YAML `id:`;
        // a fragment with none gets a generated id no Policy can name).
        std::unordered_map<std::string, std::string> pack_fragment_pairs;
        const auto is_authz_error = [](std::string_view e) {
            return e.starts_with(kProductPackAuthzDeniedPrefix) ||
                   e.starts_with(kProductPackAuthzUnavailablePrefix) ||
                   e.starts_with(kProductPackAuthzMisconfiguredPrefix);
        };
        ItemPrecheckFn precheck_fn =
            [&](const std::string& kind,
                const std::string& yaml_source) -> std::expected<void, std::string> {
            if (kind == "PolicyFragment") {
                auto pairs = authorize_fragment(yaml_source, /*precheck=*/true);
                if (!pairs)
                    return is_authz_error(pairs.error()) ? std::unexpected(std::move(pairs.error()))
                                                         : std::expected<void, std::string>{};
                if (const auto id = PolicyStore::peek_fragment_id(yaml_source); !id.empty())
                    pack_fragment_pairs.emplace(id, std::move(*pairs));
                return {};
            }
            if (kind == "Policy") {
                const auto fragment_ref = PolicyStore::peek_policy_fragment(yaml_source);
                if (fragment_ref.empty())
                    return {};
                std::string instruction_pairs;
                if (const auto in_pack = pack_fragment_pairs.find(fragment_ref);
                    in_pack != pack_fragment_pairs.end()) {
                    instruction_pairs = in_pack->second;
                } else {
                    if (!policy_store || !policy_store->is_open())
                        return {};
                    const auto frag = policy_store->get_fragment(fragment_ref);
                    if (!frag) {
                        // A failed read is an authorization that could not be checked: refused
                        // here, before anything is stored, with the row install_fn would write.
                        const auto name = PolicyStore::peek_fragment_name(yaml_source);
                        if (audit_fn)
                            audit_fn(req, "policy.create", "error", "policy", name,
                                     "reason=authorization_unavailable source=product_pack");
                        return std::unexpected(std::string(kProductPackAuthzUnavailablePrefix) +
                                               "policy " + name +
                                               ": its fragment could not be read");
                    }
                    if (!*frag)
                        return {}; // unknown: install_fn answers it
                    instruction_pairs = (*frag)->instruction_pairs;
                }
                return authorize_policy_pairs(PolicyStore::peek_fragment_name(yaml_source),
                                              instruction_pairs);
            }
            return {};
        };
        auto install_fn =
            [instruction_store, policy_store, workflow_engine, &audit_fn, &installer, &req,
             &authorize_fragment, &authorize_policy_pairs](
                const std::string& kind,
                const std::string& yaml_source) -> std::expected<std::string, std::string> {
            if (kind == "InstructionDefinition") {
                if (!instruction_store || !instruction_store->is_open())
                    return std::unexpected("instruction store not available");
                // Parse YAML into InstructionDefinition and create
                InstructionDefinition def;
                def.name = ProductPackStore::extract_yaml_value(yaml_source, "displayName");
                if (def.name.empty())
                    def.name = ProductPackStore::extract_yaml_value(yaml_source, "name");
                def.version = ProductPackStore::extract_yaml_value(yaml_source, "version");
                if (def.version.empty())
                    def.version = "1.0.0";
                def.type = ProductPackStore::extract_yaml_value(yaml_source, "type");
                if (def.type.empty())
                    def.type = "question";
                def.plugin = ProductPackStore::extract_yaml_value(yaml_source, "plugin");
                def.action = ProductPackStore::extract_yaml_value(yaml_source, "action");
                // Normalize action to lowercase — agent plugins match case-sensitively
                for (auto& c : def.action)
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                def.description = ProductPackStore::extract_yaml_value(yaml_source, "description");
                def.yaml_source = yaml_source;
                def.platforms = ProductPackStore::extract_yaml_value(yaml_source, "platforms");
                def.approval_mode = ProductPackStore::extract_yaml_value(yaml_source, "mode");
                if (def.approval_mode.empty())
                    def.approval_mode = "auto";
                // Validate approval_mode — reject unknown values at creation time
                if (def.approval_mode != "auto" && def.approval_mode != "role-gated" &&
                    def.approval_mode != "always") {
                    return std::unexpected("invalid approval mode: " + def.approval_mode +
                                           " (must be auto, role-gated, or always)");
                }
                return instruction_store->create_definition(def);
            } else if (kind == "PolicyFragment") {
                if (!policy_store || !policy_store->is_open())
                    return std::unexpected("policy store not available");
                auto pairs = authorize_fragment(yaml_source, /*precheck=*/false);
                if (!pairs)
                    return std::unexpected(std::move(pairs.error()));
                return policy_store->create_fragment(yaml_source, *pairs, installer);
            } else if (kind == "Policy") {
                if (!policy_store || !policy_store->is_open())
                    return std::unexpected("policy store not available");
                // #9402: a Policy document is asked the same Forensics:Read decision as
                // POST /api/policies, over its fragment's stored pair snapshot, before it is stored.
                // An unreadable fragment and an unwired function refuse, and an unknown fragment
                // is refused as the store would answer it, never left to create_policy (a fragment
                // committed after this lookup would be bound with no decision asked). Each refusal
                // but the unknown fragment leaves one `policy.create` audit row with the route's
                // result and reason tokens.
                if (const auto fragment_ref = PolicyStore::peek_policy_fragment(yaml_source);
                    !fragment_ref.empty()) {
                    const auto name = PolicyStore::peek_fragment_name(yaml_source);
                    const auto frag = policy_store->get_fragment(fragment_ref);
                    if (!frag) {
                        if (audit_fn)
                            audit_fn(req, "policy.create", "error", "policy", name,
                                     "reason=authorization_unavailable source=product_pack");
                        return std::unexpected(std::string(kProductPackDbErrorPrefix) +
                                               "policy " + name + ": its fragment could not be read");
                    }
                    if (!*frag)
                        return std::unexpected("fragment '" + fragment_ref + "' not found");
                    if (auto authorized = authorize_policy_pairs(name, (*frag)->instruction_pairs);
                        !authorized)
                        return std::unexpected(std::move(authorized.error()));
                }
                return policy_store->create_policy(yaml_source);
            } else if (kind == "Workflow") {
                // kProductPackDbErrorPrefix-tagged (ADR-0064 governance fix): a null/unopen
                // engine is a genuine unavailability the REST layer must 503, not a validation
                // rejection — matches the InstructionDefinition arm's identical shape above.
                if (!workflow_engine || !workflow_engine->is_open())
                    return std::unexpected(std::string(kProductPackDbErrorPrefix) +
                                           "workflow engine unavailable");
                return workflow_engine->create_workflow(yaml_source);
            } else {
                return std::unexpected("unsupported kind: " + kind);
            }
        };

        // F031/#3481: best-effort undo of whatever install_fn already committed, if the final
        // persist transaction below fails.
        auto compensate_fn = make_item_delete_fn(instruction_store, policy_store, workflow_engine);
        // #3479: per-document detail — a bundle where some (not all) documents fail no longer
        // silently drops which ones and why behind a bare "installed" response.
        InstallPartialResult partial_result;
        auto result = product_pack_store->install(yaml_bundle, install_fn, compensate_fn,
                                                  idempotency_key, &partial_result, precheck_fn);
        if (!result) {
            // gov W7.4 R1 UP-1 / compliance CC6.7 / sre B2: SOC 2 CC6.7
            // requires "all access decisions logged". The pack-install
            // rejection IS an access decision — without this audit row, an
            // attacker probing enforcement state via repeated unsigned-pack
            // POSTs leaves zero rows in the audit store. This becomes a
            // primary code path once #802's default-true flip ships, so the
            // audit gap goes from "MEDIUM, edge case" to "HIGH, every prod
            // server with unsigned packs in its environment hits this".
            //
            // target_id is empty: install failed pre-id-generation, no
            // pack_id exists yet. The pack-name field is attacker-controlled
            // YAML so we don't echo it into target_id (would create an
            // attacker-influenced audit key); the pack name is recoverable
            // from the request body if forensics need it.
            //
            // Gate 4 Finding B / Gate 6 CO-1 (third instance of SEC-1/ARCH-1's class):
            // result.error() can carry a genuine kDbErrorPrefix failure from any
            // install_fn arm (InstructionStore/PolicyStore/WorkflowEngine) — the response
            // body was already genericized below via product_pack_client_message, but this
            // audit row previously stored the raw driver text verbatim AND hardcoded
            // "denied" even on an infrastructure failure, misclassifying an outage as an
            // access decision (the exact vocabulary bug commit 849cf6a34 fixed at 7 other
            // sites, missed here).
            // WP06 F4: an authoriser outage is an `error` too, never an access decision.
            const bool outage =
                yuzu::server::is_generic_db_error(result.error()) ||
                std::string_view(result.error()).starts_with(kProductPackAuthzUnavailablePrefix) ||
                std::string_view(result.error()).starts_with(kProductPackAuthzMisconfiguredPrefix);
            audit_fn(req, "product_pack.install", outage ? "error" : "denied", "ProductPack", "",
                     yuzu::server::is_generic_db_error(result.error())
                         ? product_pack_db_error_text("product_pack.install", result.error())
                         : result.error());
            res.status = product_pack_error_status(result.error());
            detail::A4ErrorOpts opts;
            if (std::string_view(result.error()).starts_with(kProductPackAuthzUnavailablePrefix)) {
                opts.retry_after_ms = kAuthorizationRetryAfterMs;
                opts.reason = "authorization_unavailable"; // docs/user-manual/four-eyes.md
            } else if (std::string_view(result.error()).starts_with(kProductPackAuthzDeniedPrefix)) {
                opts.reason = authz_refusal_reason; // empty (no token) unless a fragment named one
            }
            res.set_content(detail::a4_error(res,
                                             product_pack_client_message("POST /api/product-packs",
                                                                         result.error()),
                                             opts),
                            "application/json");
            return;
        }
        // gov W7.4 R2 sec-MEDIUM: target_type "ProductPack" matches the
        // denied sibling above, the RBAC perm_fn calls in this file
        // (1484/1533/1647/1692), and the audit-log.md docs entry. Was
        // "product_pack" pre-W7.4 R2 — SIEM rules filtering on either
        // string would have missed half the rows for this action.
        // #3479: audit detail names the partial-failure count too, so an auditor doesn't need
        // to reconstruct it from the response body — same "identity, not just outcome" bar the
        // compensation N/M suffix (#3481) already set for the denied path.
        std::string audit_detail;
        nlohmann::json response_body{{"id", *result}, {"status", "installed"}};
        if (!partial_result.errors.empty()) {
            response_body["errors"] = partial_result.errors;
            response_body["installed_count"] = partial_result.installed_count;
            response_body["total_items"] = partial_result.total_items;
            audit_detail = std::to_string(partial_result.errors.size()) + "/" +
                           std::to_string(partial_result.total_items) +
                           " item(s) failed to install";
        }
        audit_fn(req, "product_pack.install", "success", "ProductPack", *result, audit_detail);
        emit_fn("product_pack.installed", req);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Product pack installed","level":"success"}})");
        res.status = 201;
        // Gate 8 review (security-guardian, #3479/#3481): unlike `id` (server-generated hex,
        // always valid UTF-8), `errors[]` entries can reflect attacker-controlled YAML field
        // values (e.g. an invalid `mode:` value quoted verbatim into the error string) — the
        // default strict dump() throws on invalid UTF-8, which would 500 AFTER the partial
        // install (and its audit row) already committed. error_handler_t::replace (established
        // convention — see analytics_event_store.cpp/bundle_service.cpp/preflight_eval.cpp)
        // substitutes U+FFFD instead.
        res.set_content(
            response_body.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
            "application/json");
    });

    // GET /api/product-packs/:id -- get product pack detail
    sink.Get(R"(/api/product-packs/([^/]+))", [perm_fn,
                                               product_pack_store](const httplib::Request& req,
                                                                   httplib::Response& res) {
        if (!perm_fn(req, res, "ProductPack", "Read"))
            return;
        if (!product_pack_store) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }

        auto id = req.matches[1].str();
        auto pack_result = product_pack_store->get(id);
        if (!pack_result) {
            res.status = product_pack_error_status(pack_result.error());
            res.set_content(detail::a4_error(res, product_pack_client_message(
                                                       "GET /api/product-packs/:id",
                                                       pack_result.error())),
                            "application/json");
            return;
        }
        if (!*pack_result) {
            res.status = 404;
            res.set_content(detail::a4_error(res, "product pack not found"), "application/json");
            return;
        }
        auto& pack = *pack_result;

        // #4029: shared builder (product_pack_model.hpp) — the same function
        // GET /api/v1/product-packs/{id} and MCP get_product_pack call.
        res.set_content(product_pack_detail_json(*pack).dump(), "application/json");
    });

    // DELETE /api/product-packs/:id -- uninstall product pack
    sink.Delete(R"(/api/product-packs/([^/]+))", [perm_fn, audit_fn, emit_fn, product_pack_store,
                                                  instruction_store, policy_store, workflow_engine,
                                                  referrers_fn](const httplib::Request& req,
                                                                httplib::Response& res) {
        if (!perm_fn(req, res, "ProductPack", "Delete"))
            return;
        if (!product_pack_store) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }

        auto id = req.matches[1].str();

        // M2: refuse BEFORE the first item is deleted (uninstall() deletes items one at a time, so
        // a refusal part-way would leave a pack with some items gone and the rest left). A pack
        // whose InstructionDefinition is still named by a schedule, a workflow or a policy
        // fragment is not uninstalled; the pack's OWN workflow items and the own policy fragments
        // no policy uses do not count, they are removed by this same uninstall. A pack that
        // carries no InstructionDefinition item skips the lookup. Advisory-not-transactional: a
        // schedule created after the check is not seen.
        {
            auto pack = product_pack_store->get(id);
            if (!pack) {
                // Same classification and audit as the uninstall's own read failure below; the
                // check could not run, so nothing is deleted.
                const std::string client_msg = product_pack_client_message(
                    "DELETE /api/product-packs/:id", pack.error());
                audit_fn(req, "product_pack.uninstall", "denied", "ProductPack", id, client_msg);
                res.status = product_pack_error_status(pack.error());
                // Nothing has been deleted yet, so a 503 here (a database or lease failure) is a
                // transient a caller can retry as is.
                detail::A4ErrorOpts opts;
                if (res.status == 503)
                    opts.retry_after_ms = 5000;
                res.set_content(detail::a4_error(res, client_msg, opts), "application/json");
                return;
            }
            if (*pack) {
                std::unordered_set<std::string> own_workflows, own_fragments;
                bool has_definition = false;
                for (const auto& item : (*pack)->items) {
                    if (item.kind == "Workflow")
                        own_workflows.insert(item.item_id);
                    else if (item.kind == "PolicyFragment")
                        own_fragments.insert(item.item_id);
                    else if (item.kind == "InstructionDefinition")
                        has_definition = true;
                }
                std::vector<DefinitionReferrer> blocking;
                // `retry`: the failure is a read fault the caller can retry (nothing was
                // deleted, so a retry is safe), so the answer carries `retry_after_ms`. An unwired
                // check never gets it (that is `referrer_check_unwired`, decided before the
                // lookup), but a null store INSIDE the batch closure reaches this site through
                // the same error channel as a failed read and so carries it too; that case is
                // unreachable in production (the closure is built over live stores), and a typed
                // error that separates it is #7921 item 2.
                const auto refuse = [&](int status, const char* audit_result,
                                        const char* audit_detail, std::string_view message,
                                        bool retry = false) {
                    audit_fn(req, "product_pack.uninstall", audit_result, "ProductPack", id,
                             audit_detail);
                    // An unwired lookup is a server wiring fault, not a transient: say so in the
                    // log (a fixed text, no request data), since the 503 reads like any other.
                    if (std::string_view(audit_detail) == "referrer_check_unwired")
                        spdlog::error("DELETE /api/product-packs/:id refused: the definition "
                                      "reference check is not wired (a server wiring fault)");
                    res.status = status;
                    detail::A4ErrorOpts opts;
                    if (retry)
                        opts.retry_after_ms = 5000;
                    res.set_content(detail::a4_error(res, message, opts), "application/json");
                };
                if (has_definition) {
                    if (!referrers_fn)
                        return refuse(503, "error", "referrer_check_unwired",
                                      "definition reference check not configured; the pack was "
                                      "not uninstalled");
                    // The pack's own items are left out of the lookup INSIDE its capped queries
                    // (a filter applied to the capped answer would let a pack with many own
                    // workflows fill the window and hide a foreign referrer). Workflows go in the
                    // same uninstall (a soft delete that never refuses). A fragment does NOT when
                    // a policy still uses it (PolicyStore::delete_fragment refuses and the
                    // uninstall tolerates that), so it stays live and is counted like any other
                    // referrer; a policy read that fails is a 503, never "unreferenced".
                    //
                    // The reads are BOUNDED: one batched read of the policies that use any own
                    // fragment, then (for the real lookup, which has a batch form) at most one read
                    // per referrer source for ALL the pack's definitions together
                    // (`lookup_many`), stopping once the list is longer than the refusal shows.
                    // Neither grows with the pack's item count. A lookup without a batch form
                    // (a test double) is asked once per definition, still stopping at that point.
                    DefinitionReferrerExclusions exclusions;
                    exclusions.workflow_ids = std::move(own_workflows);
                    // fragment id -> the policies that use it (id and name), for the 409 text
                    std::unordered_map<std::string, std::vector<HeldByPolicy>> policy_held;
                    if (!own_fragments.empty()) {
                        if (!policy_store)
                            return refuse(503, "error", "referrer_check_unwired",
                                          "definition reference check not configured; the pack was "
                                          "not uninstalled");
                        const std::vector<std::string> own_fragment_ids(own_fragments.begin(),
                                                                        own_fragments.end());
                        auto used = policy_store->policies_using_fragments(
                            own_fragment_ids, static_cast<int>(kMaxHeldByPoliciesNamed) + 1);
                        if (!used)
                            return refuse(503, "error", "referrer_check_unavailable",
                                          "definition reference check unavailable; the pack was "
                                          "not uninstalled",
                                          /*retry=*/true);
                        for (const auto& use : *used)
                            policy_held[use.fragment_id].push_back({use.policy_id, use.policy_name});
                        for (const auto& fragment_id : own_fragments)
                            if (!policy_held.contains(fragment_id))
                                exclusions.fragment_ids.insert(fragment_id);
                    }
                    std::vector<std::string> definition_ids;
                    for (const auto& item : (*pack)->items)
                        if (item.kind == "InstructionDefinition")
                            definition_ids.push_back(item.item_id);
                    // No definition has an empty id, and the referrer sources treat an empty id as
                    // "no filter" (they would answer unrelated schedules and fragments); the
                    // lookup leaves a corrupt empty-id item out. A foreign referrer that names
                    // two of the pack's definitions is listed (and counted) once, and the list
                    // stops at one more than the refusal names.
                    auto referrers = referrers_fn.lookup_many(definition_ids, exclusions,
                                                              kMaxReferrersListed + 1);
                    if (!referrers)
                        return refuse(503, "error", "referrer_check_unavailable",
                                      "definition reference check unavailable; the pack was "
                                      "not uninstalled",
                                      /*retry=*/true);
                    for (auto& r : *referrers) {
                        if (r.kind == "policy fragment") {
                            if (const auto held = policy_held.find(r.id); held != policy_held.end())
                                r.held_by = held->second;
                        }
                        blocking.push_back(std::move(r));
                    }
                }
                if (!blocking.empty())
                    return refuse(409, "denied", "referenced",
                                  describe_pack_uninstall_blockers(blocking));
            }
        }

        // Uninstall callback: delegate to the appropriate store (same dispatch install's
        // compensate_fn uses — see make_item_delete_fn's doc comment for the per-kind
        // db_error/not_found split: reachable for PolicyFragment and Policy items (a failed
        // delete is read back), unreachable for InstructionDefinition and Workflow items since
        // instruction_store_ and product_pack_store_ share one boot latch, kept as
        // defense-in-depth).
        auto uninstall_fn = make_item_delete_fn(instruction_store, policy_store, workflow_engine);

        auto result = product_pack_store->uninstall(id, uninstall_fn);
        if (!result) {
            // gov W7.4 R1 UP-1 parity (see install's denied branch above): a
            // rejected uninstall — not-found, or a mid-uninstall DB failure —
            // is an access decision SOC 2 CC6.7 requires logged. Pre-fix, this
            // branch returned without ever calling audit_fn, so a probe of a
            // nonexistent/unreachable pack id left zero audit rows. "denied"
            // (not a distinct "error" result) matches install's own vocabulary
            // for this same three-way not-found/validation/db-error split.
            //
            // gov Gate 8 round-2 (security-guardian + docs-writer, independently):
            // uninstall()'s not_found check reads via get() first, whose own
            // query-error branch can embed a raw PQerrorMessage() fragment —
            // unlike install()'s db-error branch, which never does. Genericize
            // ONCE and reuse the result for both the audit `detail` and the
            // client response, rather than calling product_pack_client_message
            // twice (it spdlog::errors as a side effect — calling it twice would
            // double-log the same failure).
            const std::string client_msg = product_pack_client_message(
                "DELETE /api/product-packs/:id", result.error());
            audit_fn(req, "product_pack.uninstall", "denied", "ProductPack", id, client_msg);
            res.status = product_pack_error_status(result.error());
            res.set_content(detail::a4_error(res, client_msg), "application/json");
            return;
        }
        // gov W7.4 R2 sec-MEDIUM: target_type "ProductPack" sibling parity
        // (see install handler above).
        audit_fn(req, "product_pack.uninstall", "success", "ProductPack", id, "");
        emit_fn("product_pack.uninstalled", req);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Product pack uninstalled","level":"success"}})");
        res.set_content(R"({"status":"uninstalled"})", "application/json");
    });
}

} // namespace yuzu::server
