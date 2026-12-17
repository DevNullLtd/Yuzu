#include "data_inventory_routes.hpp"

#include "http_route_sink.hpp"
#include "inventory_model.hpp" // inventory_read::effective_agent_set, validate_request_ids
#include "inventory_store.hpp"
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: shared #2437 depth guard
#include "on_behalf_guard.hpp" // onbehalf::sanitize_for_log
#include "query_int_parse.hpp" // read_json_epoch_window, read_json_page_limit (#4644)

#include <nlohmann/json.hpp>

#include <spdlog/spdlog.h>

namespace yuzu::server::data_inventory {

namespace {

// The legacy error envelope for a refused request id; the message is the shared model's.
void write_bad_request(httplib::Response& res, const std::string& message) {
    res.status = 400;
    res.set_content(nlohmann::json{{"error", {{"code", 400}, {"message", message}}},
                                   {"meta", {{"api_version", "v1"}}}}
                        .dump(),
                    "application/json");
}

constexpr const char* kUnavailableBody =
    R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})";

/// The shared head of every handler: the service-scoped deny, then the fleet-read gate. Returns
/// true and sets `scope` to the gate's scope when the caller was admitted; false means the
/// response is already written (401/403/503) and the handler must return. An unwired closure is
/// a 503, never an unrestricted read. The deny runs FIRST because the gate ADMITS a service-scoped
/// token narrowed to its minter's authority, and a service-scoped token reaches no generic
/// inventory read.
bool admit(const Deps& deps, const httplib::Request& req, httplib::Response& res,
           authz::VisibleSet& scope) {
    if (!deps.deny_service_scoped_fn || !deps.fleet_read_fn) {
        spdlog::error("data_inventory: a gate closure is unwired - misconfigured call site; "
                      "failing closed");
        res.status = 503;
        res.set_content(kUnavailableBody, "application/json");
        return false;
    }
    // Arguments are (action, message, target_type, target_id), in that order.
    if (deps.deny_service_scoped_fn(req, res, "inventory.generic.access_denied",
                                    "service-scoped tokens may not read the generic inventory",
                                    "Inventory", ""))
        return false;
    auto gate = deps.fleet_read_fn(req, res, "Inventory", "Read");
    if (!gate.admitted)
        return false;
    scope = std::move(gate.scope);
    return true;
}

} // namespace

void register_data_inventory_routes(HttpRouteSink& sink, Deps deps) {
    // -- Inventory REST endpoints (Issue 7.17) --------------------------------

    // GET /api/inventory/tables — list available inventory data types
    sink.Get("/api/inventory/tables", [deps](const httplib::Request& req, httplib::Response& res) {
        authz::VisibleSet scope = authz::deny_all();
        if (!admit(deps, req, res, scope))
            return;
        if (!deps.store || !deps.store->is_open()) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"inventory store not available"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        auto tables =
            deps.store->list_tables(inventory_read::effective_agent_set(scope, std::string()));
        if (!tables) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"inventory store degraded"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& t : *tables) {
            arr.push_back({{"plugin", t.plugin},
                           {"agent_count", t.agent_count},
                           {"last_collected", t.last_collected}});
        }
        res.set_content(nlohmann::json({{"tables", arr}, {"count", arr.size()}}).dump(),
                        "application/json");
    });

    // GET /api/inventory/:agent_id/:plugin — get inventory for agent+plugin
    sink.Get(R"(/api/inventory/([^/]+)/([^/]+))",
            [deps](const httplib::Request& req, httplib::Response& res) {
        authz::VisibleSet scope = authz::deny_all();
        if (!admit(deps, req, res, scope))
            return;
        if (!deps.store || !deps.store->is_open()) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"inventory store not available"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        auto agent_id = req.matches[1].str();
        auto plugin = req.matches[2].str();
        // A NUL or another byte below 0x20 cannot be bound by the store: refuse it before any
        // store call, with the message every surface shares.
        if (const auto bad = inventory_read::validate_request_ids(agent_id, plugin)) {
            write_bad_request(res, bad->message);
            return;
        }
        auto record = deps.store->get(agent_id, plugin,
                                        inventory_read::effective_agent_set(scope, agent_id));
        if (!record.has_value()) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"inventory store degraded"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        if (!record->has_value()) {
            res.status = 404;
            res.set_content(
                R"({"error":{"code":404,"message":"no inventory data found"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        const InventoryRecord& rec = **record;
        // #2437-class guard: data_json is a generic ADR-0016 sync-framework blob
        // written verbatim off the wire (see ProxyInventory's write-side guard,
        // gateway_service_impl.cpp) with no depth check until that fix shipped -
        // a row written before that, or via direct DB manipulation, still reaches
        // this read. nlohmann::json::parse handles very deep input fine (the
        // try/catch below guards a genuine parse error, not this), so a
        // too-deep row would parse cleanly and dump() below - unboundedly
        // recursive - would SIGSEGV the whole process. Check the raw stored text
        // BEFORE the parse and answer the same "no data" shape this route
        // already uses for a genuinely-absent record, rather than a 200 with a
        // poisoned dump. Log identifiers only, never the payload.
        if (mcp::json_exceeds_depth(rec.data_json, mcp::kMcpMaxJsonDepth)) {
            spdlog::warn("GET /api/inventory: excluding agent={} plugin={} - data_json nests "
                        "too deeply (#2437-class)",
                        onbehalf::sanitize_for_log(rec.agent_id, 128),
                        onbehalf::sanitize_for_log(rec.plugin, 128));
            res.status = 404;
            res.set_content(
                R"({"error":{"code":404,"message":"no inventory data found"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        nlohmann::json data_obj;
        try {
            data_obj = nlohmann::json::parse(rec.data_json);
        } catch (...) {
            data_obj = rec.data_json;
        }
        res.set_content(nlohmann::json({{"agent_id", rec.agent_id},
                                        {"plugin", rec.plugin},
                                        {"data", data_obj},
                                        {"collected_at", rec.collected_at}})
                            .dump(),
                        "application/json");
    });

    // POST /api/inventory/query — query inventory across agents
    sink.Post("/api/inventory/query", [deps](const httplib::Request& req, httplib::Response& res) {
        authz::VisibleSet scope = authz::deny_all();
        if (!admit(deps, req, res, scope))
            return;
        if (!deps.store || !deps.store->is_open()) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"inventory store not available"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (body.is_discarded() || !body.is_object()) {
            res.status = 400;
            res.set_content(
                R"({"error":{"code":400,"message":"invalid JSON: expected an object"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        InventoryQuery q;
        q.agent_id = body.value("agent_id", "");
        q.plugin = body.value("plugin", "");
        if (const auto bad = inventory_read::validate_request_ids(q.agent_id, q.plugin)) {
            write_bad_request(res, bad->message);
            return;
        }
        // #4644: since/until are presence-tracked: omitted is unbounded, a supplied value must be
        // a JSON integer (`since >= 0`, `until >= 1`), else 400. `body.value()` threw on a
        // wrong-typed value and treated an explicit 0 as "unbounded".
        if (const auto bound_err = read_json_epoch_window(body, q.since, q.until)) {
            res.status = 400;
            res.set_content(nlohmann::json{{"error", {{"code", 400}, {"message", *bound_err}}},
                                           {"meta", {{"api_version", "v1"}}}}
                                .dump(),
                            "application/json");
            return;
        }
        // #4644: `limit` is read as 64 bits and range-checked before narrowing (a JSON
        // 4294967297 wrapped to 1 through the int read); below 1 or non-integer is a 400.
        if (const auto limit_err = read_json_page_limit(body, "limit", 100, 1000, q.limit)) {
            res.status = 400;
            res.set_content(nlohmann::json{{"error", {{"code", 400}, {"message", *limit_err}}},
                                           {"meta", {{"api_version", "v1"}}}}
                                .dump(),
                            "application/json");
            return;
        }

        bool inventory_truncated = false;
        auto records = deps.store->query(q, inventory_read::effective_agent_set(scope, q.agent_id),
                                         &inventory_truncated);
        if (!records) {
            res.status = 503;
            res.set_content(
                R"({"error":{"code":503,"message":"inventory store degraded"},"meta":{"api_version":"v1"}})",
                "application/json");
            return;
        }
        nlohmann::json arr = nlohmann::json::array();
        // #4496: count of records excluded by the depth guard below, threaded
        // into the response as `results_excluded_by_poison` so a caller can
        // tell "we checked everything and found N matches" apart from "we
        // checked everything except some excluded records and found N
        // matches" - the two are indistinguishable from `count` alone.
        std::size_t excluded_by_poison = 0;
        for (const auto& r : *records) {
            // #2437-class guard: same hazard as the single-record GET above, but
            // here inside a loop over every matched record - one poisoned row
            // must not take down the whole response page. Exclude just this
            // record and keep processing every other one; log identifiers only,
            // never the payload. `count` below is `arr.size()` computed AFTER
            // this loop, so an exclusion here keeps it consistent automatically.
            if (mcp::json_exceeds_depth(r.data_json, mcp::kMcpMaxJsonDepth)) {
                spdlog::warn("POST /api/inventory/query: excluding agent={} plugin={} - "
                            "data_json nests too deeply (#2437-class)",
                            onbehalf::sanitize_for_log(r.agent_id, 128),
                            onbehalf::sanitize_for_log(r.plugin, 128));
                ++excluded_by_poison;
                continue;
            }
            nlohmann::json data_obj;
            try {
                data_obj = nlohmann::json::parse(r.data_json);
            } catch (...) {
                data_obj = r.data_json;
            }
            arr.push_back({{"agent_id", r.agent_id},
                           {"plugin", r.plugin},
                           {"data", data_obj},
                           {"collected_at", r.collected_at}});
        }
        res.set_content(nlohmann::json({{"results", arr},
                                        {"count", arr.size()},
                                        {"result_truncated_by_cap", inventory_truncated},
                                        {"results_excluded_by_poison", excluded_by_poison}})
                            .dump(),
                        "application/json");
    });
}

} // namespace yuzu::server::data_inventory
