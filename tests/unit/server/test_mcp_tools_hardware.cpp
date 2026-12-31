/// @file test_mcp_tools_hardware.cpp
/// The MCP twins of GET /api/v1/hardware and GET /api/v1/hardware/{id}
/// (`list_hardware_ci`, `get_hardware_ci`, mcp_tools_hardware.cpp).
///
/// One fixture (`Twin`) feeds the SAME fakes into a real `HardwareRoutes` (driven through
/// TestRouteSink) and a real `McpServer` (driven through its in-process handler), so the
/// byte-identity cases compare two real transports over one data set. The fixture is local
/// on purpose: `HwHarness` (test_hardware_routes.cpp) and `McpTestServer`
/// (test_mcp_server.cpp) are TU-private, and neither is worth hoisting for this file.
///
/// Matrix: tier admission, gate denial (no handler audit row), confined scope with
/// devices_omitted and the identical "not found", unwired providers, degraded roster, audit
/// failure withholds the data, strict argument bounds, REST byte identity, output-schema
/// conformance, and the audit-row contents.

#include "audit_store.hpp"
#include "bulk_read_slots.hpp"
#include "device_ci_kinds.hpp"
#include "device_ci_section_digest.hpp"
#include "device_removals_page_model.hpp"
#include "hardware_list_model.hpp"
#include "hardware_section_integrity.hpp"
#include "hardware_routes.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_server.hpp"
#include "mcp_server_testonly.hpp"
#include "mcp_tool_deps.hpp"
#include "mcp_tool_registry.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"
#include "test_fake_ci_keyset_store.hpp"
#include "test_fake_removals_store.hpp"
#include "test_json_schema_subset.hpp"
#include "test_route_sink.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <latch>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;
namespace mcp = yuzu::server::mcp;
using yuzu::test::schema_violation;

namespace {

InventoryDeviceRow make_row(std::string id, std::string host, std::string os, bool online) {
    InventoryDeviceRow r;
    r.agent_id = std::move(id);
    r.hostname = std::move(host);
    r.os = std::move(os);
    r.online = online;
    r.last_seen = online ? "now" : "1h ago";
    r.last_seen_ms = online ? 1'700'000'000'000 : 1'699'990'000'000;
    r.ci_serial = "SN-" + r.agent_id;
    r.ci_model = "Model-" + r.agent_id;
    r.ci_manufacturer = "Acme";
    r.ci_cpu_model = "Acme CPU";
    r.ci_cpu_cores = "8";
    r.ci_cpu_threads = "16";
    r.ci_ram_bytes = "17179869184";
    r.ci_os_name = "OS";
    r.ci_os_version = "1.2";
    r.ci_primary_mac = "aa:bb:cc:dd:ee:ff";
    r.agent_version = "0.13.1";
    r.ips = {"10.0.0.1"};
    r.tags = {{"role", "web"}};
    return r;
}

HardwareCiDetail full_detail(const std::string& id) {
    HardwareCiDetail d;
    d.identity = make_row(id, "host-" + id, "linux", true);
    DeviceCiRecord ci;
    ci.agent_id = id;
    ci.manufacturer = "Acme";
    ci.model = "Model-" + id;
    ci.serial = "SN-" + id;
    ci.system_uuid = "uuid-" + id;
    ci.cpu_cores = "8";
    ci.ram_bytes = "17179869184";
    ci.nic_count = "2";
    ci.first_seen = 1'690'000'000;
    ci.last_seen = 1'700'000'000;
    d.ci = std::optional<DeviceCiRecord>{ci};
    SoftwareEntry sw;
    sw.name = "pkg";
    sw.version = "1.0";
    sw.publisher = "Acme";
    sw.install_date = "2026-01-01";
    d.software = std::vector<SoftwareEntry>{sw};
    DeviceTag t;
    t.agent_id = id;
    t.key = "role";
    t.value = "web";
    t.source = "api";
    t.updated_at = 1'700'000'000;
    d.tags = std::vector<DeviceTag>{t};
    d.agent_version = "0.13.1";
    d.software_last_seen = 1'700'000'000;
    return d;
}

// A device the store answered about and holds nothing for: the genuine "not found". Every
// read ANSWERED (CI, software and tags are engaged-and-empty, not nullopt): a nullopt software
// or tag list means "degraded or unwired", and get_hardware_ci refuses to call that absent.
HardwareCiDetail absent_detail() {
    HardwareCiDetail d;
    d.ci = std::optional<DeviceCiRecord>{}; // read succeeded, no record
    d.software = std::vector<SoftwareEntry>{};
    d.tags = std::vector<DeviceTag>{};
    return d;
}

struct Twin {
    // ── shared fakes ──
    std::vector<InventoryDeviceRow> roster_rows;
    bool roster_degraded = false;
    bool roster_truncated = false; // #5712: the roster read was a typed partial
    bool ci_degraded = false;
    bool tags_degraded = false;
    std::map<std::string, HardwareCiDetail> ci_by_id; // an id not here reads as absent
    authz::VisibleSet scope;                           // nullopt = unfiltered
    bool allow_fleet_read = true;
    // The MCP-side perm_fn: counts calls and (by default) allows. The confined-read twins are
    // gated by fleet_read_fn ALONE, so a test flips perm_result to false and expects no change.
    bool perm_result = true;
    int perm_calls = 0;
    // fleet_read_fn calls as "<securable>:<operation>" (both transports share the closure).
    std::vector<std::string> gate_calls;
    std::map<std::string, int> dex_by_id;
    int roster_calls = 0;
    int ci_calls = 0;
    std::vector<CiRead> ci_reads; // the `CiRead` argument of every ci_detail_fn call
    yuzu::MetricsRegistry metrics; // the integrity counter the fake ci_detail_fn below feeds
    std::vector<std::string> dex_calls_for;
    // The keyset store behind GET /api/v1/hardware-ci and list_hardware_ci_records.
    yuzu::server::test::FakeCiKeysetStore ci_store;
    // The keyset store behind GET /api/v1/inventory/removals and list_device_removals (the device
    // removals feed): its page read, `removals_complete_since` and `removals_watermark` answers.
    yuzu::server::test::FakeRemovalsStore removals_store;
    // The `changed_since` watermark provider both transports share (production binds
    // DeviceInventoryStore::device_ci_watermark): the value it answers (nullopt = the read failed)
    // and how often it was asked. Opts::wire_ci_watermark = false leaves it unwired (empty).
    static constexpr std::int64_t kWatermark = 1'699'999'700;
    std::optional<std::int64_t> ci_watermark{kWatermark};
    int ci_watermark_calls = 0;
    std::function<void()> on_watermark; // called inside every watermark read
    // The collation gate both transports hand to read_page (production wires &collation_gate_).
    // Trusted by default; Opts::wire_ci_gate = false leaves the deps pointer null (no gate).
    std::atomic<pg::CollationGate> ci_gate{pg::CollationGate::Trusted};
    // The bulk-read concurrency cap both transports share (production: hardware_ci_read_slots_).
    // Null unless Opts::ci_slot_cap > 0 (no cap: serves). Declared before the routes and the MCP
    // server that borrow it, so it is destroyed after them.
    std::unique_ptr<BulkReadSlots> ci_slots;
    // When set, replaces the fake store's read (a concurrency test counts the calls in flight).
    std::function<std::expected<std::vector<DeviceCiRecord>, CiReadError>(const DeviceCiKeysetQuery&)> ci_read_hook;
    // Surfaces counted by the busy hook, in order.
    std::vector<hardware_ci_page::Surface> busy_seen;
    // Guards the vectors the audit sinks, the gate and the busy hook append to, so a test may
    // drive either transport from several threads. Single-threaded tests never contend.
    std::mutex mu;

    // Domain-verb audit sink (deps.audit_fn on both transports).
    bool domain_audit_ok = true;
    std::vector<std::string> domain_rows;    // action|result|type|id
    std::vector<std::string> domain_details; // detail, parallel
    // Generic mcp.<tool> sink (McpServer's own audit_fn).
    bool generic_audit_ok = true;
    // Called inside each audit sink (outside `mu`), for a test that observes or blocks the write.
    std::function<void()> on_domain_audit;
    std::function<void()> on_generic_audit;
    std::vector<std::string> generic_rows; // action|result
    std::vector<std::string> generic_details;

    std::string tier = "operator";
    bool read_only = false;
    bool disabled = false;

    test::TestRouteSink sink;
    HardwareRoutes routes;
    mcp::McpServer server;
    mcp::McpServer::HandlerFn handler;

    struct Opts {
        bool wire_fleet = true;
        bool wire_roster = true;
        bool wire_ci = true;
        bool wire_dex = true;
        bool wire_audit = true;
        bool wire_ci_page = true;
        bool wire_ci_gate = true;
        bool wire_ci_watermark = true;
        bool wire_removals = true;           // the removals page reader (false = unwired)
        bool wire_removals_since = true;     // the complete_since provider
        bool wire_removals_watermark = true; // the next_removed_since provider
        bool wire_removals_epoch = true;     // the database epoch provider
        int ci_slot_cap = 0; // > 0 wires a BulkReadSlots of this cap (30 ms wait) into both transports
    };

    Twin() : Twin(Opts{}) {}
    explicit Twin(Opts o) {
        HardwareRoutes::FleetReadFn fleet_read = [this](const httplib::Request&, httplib::Response& res,
                                                        const std::string& securable,
                                                        const std::string& operation)
            -> authz::FleetReadGate {
            {
                std::lock_guard lk(mu);
                gate_calls.push_back(securable + ":" + operation);
            }
            authz::FleetReadGate g;
            if (!allow_fleet_read) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return g; // admitted=false: the response is already written
            }
            g.admitted = true;
            g.scope = scope;
            return g;
        };
        HardwareRoutes::RosterFn roster_fn = [this]() -> InventoryDevicesResult {
            ++roster_calls;
            InventoryDevicesResult out;
            out.rows = roster_rows;
            out.roster_degraded = roster_degraded;
            out.roster_truncated = roster_truncated;
            out.ci_degraded = ci_degraded;
            out.tags_degraded = tags_degraded;
            return out;
        };
        HardwareRoutes::CiDetailFn ci_fn = [this](const std::string& id, CiRead ci_read) {
            ++ci_calls;
            ci_reads.push_back(ci_read);
            const auto it = ci_by_id.find(id);
            HardwareCiDetail detail = it != ci_by_id.end() ? it->second : absent_detail();
            // Mirrors the hw_ci_detail_fn closure in server.cpp (the real one is pinned lexically
            // by test_hw_ci_detail_wiring_lexical.cpp): count after the sections read, for
            // WithSections only, and only for a READ list.
            if (ci_read == CiRead::WithSections && detail.ci_sections && *detail.ci_sections)
                record_section_integrity(**detail.ci_sections, id, &metrics);
            return detail;
        };
        HardwareRoutes::DexScoreFn dex_fn = [this](const std::string& id) {
            dex_calls_for.push_back(id);
            const auto it = dex_by_id.find(id);
            return it != dex_by_id.end() ? it->second : 42;
        };
        HardwareRoutes::AuditFn domain_audit = [this](const httplib::Request&, const std::string& a,
                                                      const std::string& r, const std::string& tt,
                                                      const std::string& tid,
                                                      const std::string& detail) {
            {
                std::lock_guard lk(mu);
                domain_rows.push_back(a + "|" + r + "|" + tt + "|" + tid);
                domain_details.push_back(detail);
            }
            if (on_domain_audit)
                on_domain_audit();
            return domain_audit_ok;
        };

        if (o.ci_slot_cap > 0)
            ci_slots = std::make_unique<BulkReadSlots>(o.ci_slot_cap, std::chrono::milliseconds{30});
        const hardware_ci_page::Reader ci_reader = [this](const DeviceCiKeysetQuery& q) {
            return ci_read_hook ? ci_read_hook(q) : ci_store.read(q);
        };
        const std::function<void(hardware_ci_page::Surface)> busy_fn = [this](hardware_ci_page::Surface s) {
            std::lock_guard lk(mu);
            busy_seen.push_back(s);
        };

        // REST side.
        HardwareRoutes::Deps deps;
        deps.auth_fn = [](const httplib::Request&, httplib::Response&) {
            return std::optional<auth::Session>(auth::Session{});
        };
        deps.scoped_perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                                 const std::string&, const std::string&) { return true; };
        deps.fleet_read_fn = fleet_read;
        deps.audit_fn = domain_audit;
        deps.roster_fn = roster_fn;
        deps.ci_detail_fn = ci_fn;
        deps.ci_page_reader = ci_reader;
        if (o.wire_ci_gate)
            deps.ci_collation_gate = &ci_gate;
        deps.ci_read_slots = ci_slots.get();
        deps.ci_read_busy_fn = busy_fn;
        const hardware_ci_page::Watermark watermark_fn = [this]() {
            if (on_watermark)
                on_watermark(); // outside `mu`: a test probes the cap from in here
            std::lock_guard lk(mu);
            ++ci_watermark_calls;
            return ci_watermark;
        };
        if (o.wire_ci_watermark)
            deps.ci_watermark_fn = watermark_fn;
        if (o.wire_removals)
            deps.removals_reader = removals_store.reader();
        if (o.wire_removals_since)
            deps.removals_complete_since_fn = removals_store.complete_since_fn();
        if (o.wire_removals_watermark)
            deps.removals_watermark_fn = removals_store.watermark_fn();
        if (o.wire_removals_epoch)
            deps.removals_epoch_fn = removals_store.epoch_fn();
        deps.dex_score_fn = dex_fn;
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
        routes.register_routes(sink, deps);

        // MCP side: the SAME closure instances through ToolDeps.
        mcp::ToolDeps td;
        if (o.wire_fleet)
            td.fleet_read_fn = fleet_read;
        if (o.wire_audit)
            td.audit_fn = domain_audit;
        if (o.wire_roster)
            td.roster_fn = roster_fn;
        if (o.wire_ci)
            td.ci_detail_fn = ci_fn;
        if (o.wire_ci_page)
            td.ci_page_reader = ci_reader;
        if (o.wire_ci_gate)
            td.ci_collation_gate = &ci_gate;
        td.ci_read_slots = ci_slots.get();
        td.ci_read_busy_fn = busy_fn;
        if (o.wire_ci_watermark)
            td.ci_watermark_fn = watermark_fn;
        if (o.wire_removals)
            td.removals_reader = removals_store.reader();
        if (o.wire_removals_since)
            td.removals_complete_since_fn = removals_store.complete_since_fn();
        if (o.wire_removals_watermark)
            td.removals_watermark_fn = removals_store.watermark_fn();
        if (o.wire_removals_epoch)
            td.removals_epoch_fn = removals_store.epoch_fn();
        if (o.wire_dex)
            td.dex_score_fn = dex_fn;
        server.set_tool_deps(std::move(td));

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response&, const std::string&,
                              const std::string&) {
            ++perm_calls;
            return perm_result;
        };
        auto generic_audit = [this](const httplib::Request&, const std::string& a, const std::string& r,
                                    const std::string&, const std::string&, const std::string& detail) {
            {
                std::lock_guard lk(mu);
                generic_rows.push_back(a + "|" + r);
                generic_details.push_back(detail);
            }
            if (on_generic_audit)
                on_generic_audit();
            return generic_audit_ok;
        };
        auto agents_fn = []() { return json::array(); };
        handler = server.build_handler(
            std::move(auth_fn), std::move(perm_fn), std::move(generic_audit), std::move(agents_fn),
            /*rbac_store=*/nullptr, /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            /*approval_manager=*/nullptr, /*schedule_engine=*/nullptr, read_only, disabled);
    }

    // POST a JSON-RPC body; returns the response (status + body).
    std::unique_ptr<httplib::Response> post(const std::string& body) {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.body = body;
        req.set_header("Content-Type", "application/json");
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        handler(req, *res);
        return res;
    }

    // tools/call -> parsed JSON-RPC body.
    json call(const std::string& tool, const json& arguments = json::object()) {
        json params = {{"name", tool}, {"arguments", arguments}};
        auto res = post(json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 7}, {"params", params}}
                            .dump());
        REQUIRE(res);
        return json::parse(res->body);
    }

    void clear_audit() {
        gate_calls.clear();
        domain_rows.clear();
        domain_details.clear();
        generic_rows.clear();
        generic_details.clear();
    }

    // The REST body's `data` for GET path.
    json rest_data(const std::string& path) {
        auto res = sink.Get(path);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return json::parse(res->body)["data"];
    }
};

bool has(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}


const json& tool_entry(const json& tools_list_result, const std::string& name) {
    for (const auto& t : tools_list_result["result"]["tools"])
        if (t["name"] == name)
            return t;
    FAIL("tool not served: " << name);
    static const json none;
    return none;
}

} // namespace

// ───────────────────────── catalogue / registration ────────────────────────────

TEST_CASE("mcp hardware twins: both are served, confined Inventory:Read reads with typed schemas",
          "[mcp][hardware][registry_seam]") {
    Twin t;
    for (const char* name : {"list_hardware_ci", "get_hardware_ci"}) {
        INFO(name);
        const auto rows = mcp::tool_security_rows_for_test();
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const auto& r) { return r.name == name; });
        REQUIRE(it != rows.end());
        CHECK(it->securable == "Inventory");
        CHECK(it->operation == "Read");
        CHECK(it->service_scope == mcp::ServiceScopeClassForTest::kConfined);
    }

    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json& list_tool = tool_entry(listed, "list_hardware_ci");
    const json& get_tool = tool_entry(listed, "get_hardware_ci");
    for (const json* tool : {&list_tool, &get_tool}) {
        CHECK((*tool)["annotations"]["readOnlyHint"] == true);
        CHECK((*tool)["annotations"]["idempotentHint"] == true);
        CHECK((*tool)["outputSchema"]["type"] == "object");
        CHECK((*tool)["outputSchema"]["required"].is_array());
    }
    // Bounded, typed inputs (the advertised contract the handlers enforce strictly).
    const auto& lp = list_tool["inputSchema"]["properties"];
    CHECK(lp["limit"]["minimum"] == 1);
    CHECK(lp["limit"]["maximum"] == 200);
    CHECK(lp["offset"]["minimum"] == 0);
    CHECK(lp["q"]["maxLength"] == 256);
    CHECK(lp["tag"]["maxLength"] == 256);
    CHECK(lp["os"]["enum"] == json::array({"all", "windows", "linux", "macos"}));
    CHECK(lp["status"]["enum"] == json::array({"all", "online", "offline"}));
    CHECK(lp["dir"]["enum"] == json::array({"asc", "desc"}));
    CHECK(lp["sort"]["enum"].size() == 12);
    const auto& gi = get_tool["inputSchema"];
    CHECK(gi["required"] == json::array({"agent_id"}));
    CHECK(gi["properties"]["agent_id"]["minLength"] == 1);
    CHECK(gi["properties"]["agent_id"]["maxLength"] == 256);
}

TEST_CASE("mcp hardware twins: Read is admitted at every MCP tier", "[mcp][hardware]") {
    for (const char* tier : {"readonly", "operator", "supervised"}) {
        INFO("tier " << tier);
        Twin t;
        t.tier = tier;
        t.roster_rows = {make_row("a", "host-a", "linux", true)};
        t.ci_by_id["a"] = full_detail("a");
        const json list = t.call("list_hardware_ci");
        REQUIRE_FALSE(list.contains("error"));
        CHECK(list["result"]["structuredContent"]["count"] == 1);
        const json get = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE_FALSE(get.contains("error"));
        CHECK(get["result"]["structuredContent"]["agent_id"] == "a");
    }
}

// ───────────────────────── the single gate ─────────────────────────────────────

TEST_CASE("mcp hardware twins: a fleet-read refusal is answered as JSON-RPC with the gate's message, and the handler audits nothing",
          "[mcp][hardware][security]") {
    Twin t;
    t.allow_fleet_read = false;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");

    for (const auto& [tool, args] : std::vector<std::pair<std::string, json>>{
             {"list_hardware_ci", json::object()}, {"get_hardware_ci", {{"agent_id", "a"}}}}) {
        INFO(tool);
        t.clear_audit();
        json params = {{"name", tool}, {"arguments", args}};
        auto res = t.post(json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 3}, {"params", params}}
                              .dump());
        REQUIRE(res);
        CHECK(res->status == 403);
        const json refusal = json::parse(res->body);
        CHECK(refusal["error"]["code"] == mcp::kPermissionDenied);
        CHECK(refusal["error"]["message"] == "forbidden");
        CHECK(refusal["id"] == 3);
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows.empty());
        CHECK(t.roster_calls == 0);
        CHECK(t.ci_calls == 0);
    }
}

// ───────────────────────── confinement ─────────────────────────────────────────

TEST_CASE("mcp hardware twins: a confined caller sees only its scope, and a hidden id reads as not found",
          "[mcp][hardware][security]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");
    t.ci_by_id["b"] = full_detail("b"); // exists, but outside the caller's scope
    t.scope = std::unordered_set<std::string>{"a", "zzz"};

    const json list = t.call("list_hardware_ci");
    REQUIRE_FALSE(list.contains("error"));
    const auto& sc = list["result"]["structuredContent"];
    REQUIRE(sc["devices"].size() == 1);
    CHECK(sc["devices"][0]["agent_id"] == "a");
    // A confined caller is never told how many devices lie outside its scope (an existence
    // oracle, ADR-0032/0033/0017 INV-3): the count is absent and the status says why.
    CHECK_FALSE(sc.contains("devices_omitted"));
    CHECK(sc["scope_basis"] == "authority_scoped");
    CHECK(sc["count"] == 1);
    CHECK(sc["kpis"]["total"] == 1); // KPIs describe the caller's fleet, not the whole one
    CHECK(t.dex_calls_for == std::vector<std::string>{"a"});

    t.clear_audit();
    t.ci_calls = 0;
    const json hidden = t.call("get_hardware_ci", {{"agent_id", "b"}});
    const json missing = t.call("get_hardware_ci", {{"agent_id", "zzz"}});
    REQUIRE(hidden.contains("error"));
    REQUIRE(missing.contains("error"));
    CHECK(hidden["error"]["code"] == mcp::kInvalidParams);
    CHECK(hidden["error"]["message"] == "not found");
    // The two answers are indistinguishable apart from the per-request correlation id: the
    // whole error object is compared, so a field added to one branch only turns this red.
    {
        json h = hidden["error"], m = missing["error"];
        for (json* e : {&h, &m})
            if (e->contains("data") && (*e)["data"].is_object())
                (*e)["data"].erase("correlation_id");
        CHECK(h == m);
    }
    CHECK(hidden["error"]["code"] == missing["error"]["code"]);
    CHECK(hidden["error"]["message"] == missing["error"]["message"]);
    CHECK(hidden["error"]["data"]["remediation"] == missing["error"]["data"]["remediation"]);
    CHECK(missing["error"]["data"]["remediation"].get<std::string>().find("list_hardware_ci") !=
          std::string::npos);
    CHECK(hidden["error"]["data"]["retry_after_ms"] == missing["error"]["data"]["retry_after_ms"]);
    // A hidden device's record is never even composed, and neither miss writes the domain row.
    CHECK(t.ci_calls == 1); // only "zzz"
    CHECK(t.domain_rows.empty());

    const json visible = t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE_FALSE(visible.contains("error"));
}

// ───────────────────────── unwired providers ───────────────────────────────────

TEST_CASE("mcp hardware twins: an unwired provider is an internal error with no data and no retry hint",
          "[mcp][hardware]") {
    SECTION("no roster provider") {
        Twin t(Twin::Opts{.wire_roster = false});
        const json r = t.call("list_hardware_ci");
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci|failure"));
        CHECK(has(t.domain_rows, "inventory.devices|failure|Inventory|fleet"));
    }
    SECTION("no CI provider") {
        Twin t(Twin::Opts{.wire_ci = false});
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        CHECK(has(t.generic_rows, "mcp.get_hardware_ci|failure"));
    }
    SECTION("no gate closure") {
        Twin t(Twin::Opts{.wire_fleet = false});
        for (const char* tool : {"list_hardware_ci", "get_hardware_ci"}) {
            INFO(tool);
            const json r = t.call(tool, {{"agent_id", "a"}});
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kInternalError);
            CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        }
        CHECK(t.roster_calls == 0);
        CHECK(t.ci_calls == 0);
    }
    SECTION("a null ToolDeps pointer on the context") {
        std::vector<std::string> rows;
        httplib::Request req;
        httplib::Response res;
        const json id = 1;
        const json args = json::object();
        const std::string tier = "operator";
        const mcp::ToolCallContext::PermFn perm;
        const mcp::ToolCallContext::AuditFn audit = [&](const std::string& r, const std::string&) {
            rows.push_back(r);
            return true;
        };
        const mcp::ToolCallContext::A4ErrorFn a4 = [](int code, std::string_view, std::string_view,
                                                       long retry, std::string_view, bool) {
            return json{{"code", code}, {"retry", retry}}.dump();
        };
        const mcp::ToolCallContext ctx{req,   res, id, args, tier, perm,
                                       audit, a4,  [](std::string_view payload, const char*) {
                                           return std::string(payload);
                                       }};
        REQUIRE(ctx.deps == nullptr);
        for (const auto& rec : mcp::hardware_tool_records()) {
            INFO(rec.name);
            res.body.clear();
            rec.handler(ctx);
            const json out = json::parse(res.body);
            CHECK(out["code"] == mcp::kInternalError);
            CHECK(out["retry"] == -1);
        }
        CHECK(rows.size() == mcp::hardware_tool_records().size());
    }
}

// ───────────────────────── truncated roster (#5712) ────────────────────────────

// A truncated roster is a SUCCESS carrying the typed bit, not a retryable error (#5371).
// Kills: reusing the roster-unavailable arm for a partial; dropping the field from the shared
// REST/MCP body; a MCP answer that disagrees with REST; a missing audit marker in either audit row;
// the flag appearing on a complete roster; and a confined caller NOT seeing the bit (one bit, and
// their own rows can be among the missing).
TEST_CASE("mcp hardware twins: a truncated roster is served with roster_truncated, never an error",
          "[mcp][hardware][roster_truncated]") {
    SECTION("global read") {
        Twin t;
        t.roster_truncated = true;
        t.roster_rows = {make_row("a", "host-a", "linux", true)};
        const json r = t.call("list_hardware_ci");
        REQUIRE_FALSE(r.contains("error"));
        const auto& sc = r["result"]["structuredContent"];
        CHECK(sc["roster_truncated"] == true);
        CHECK(sc["roster_cap"] == 100000);
        CHECK(sc["count"] == 1);
        CHECK(sc["ci_degraded"] == false);
        REQUIRE_FALSE(t.domain_details.empty());
        CHECK(t.domain_details.back().find("roster_truncated=1") != std::string::npos);
        REQUIRE_FALSE(t.generic_details.empty());
        CHECK(t.generic_details.back().find("roster_truncated=1") != std::string::npos);
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci|success"));
        // Same bytes as the REST twin: one shared builder.
        const json rest = t.rest_data("/api/v1/hardware");
        CHECK(sc["roster_truncated"] == rest["roster_truncated"]);
        CHECK(sc["roster_cap"] == rest["roster_cap"]);
    }
    SECTION("confined read still reports the one-bit fact, never a count") {
        Twin t;
        t.roster_truncated = true;
        t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "linux", true)};
        t.scope = std::unordered_set<std::string>{"a"};
        const json r = t.call("list_hardware_ci");
        REQUIRE_FALSE(r.contains("error"));
        const auto& sc = r["result"]["structuredContent"];
        CHECK(sc["roster_truncated"] == true);
        CHECK(sc["scope_basis"] == "authority_scoped");
        CHECK_FALSE(sc.contains("devices_omitted")); // no existence-oracle count
    }
    SECTION("complete roster") {
        Twin t;
        t.roster_rows = {make_row("a", "host-a", "linux", true)};
        const json r = t.call("list_hardware_ci");
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["roster_truncated"] == false);
        REQUIRE_FALSE(t.domain_details.empty());
        CHECK(t.domain_details.back().find("roster_truncated") == std::string::npos);
    }
}

// ───────────────────────── degraded reads ──────────────────────────────────────

TEST_CASE("mcp hardware twins: a failed roster read is a retryable error, never success plus empty",
          "[mcp][hardware]") {
    SECTION("list") {
        Twin t;
        t.roster_degraded = true;
        const json r = t.call("list_hardware_ci");
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
        CHECK(has(t.domain_rows, "inventory.devices|failure|Inventory|fleet"));
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci|failure"));
    }
    SECTION("get: nothing known and the identity fallback failed") {
        Twin t;
        HardwareCiDetail d = absent_detail();
        d.identity_degraded = true;
        t.ci_by_id["a"] = d;
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
        CHECK(has(t.domain_rows, "inventory.device.ci|failure|Agent|a"));
        CHECK(t.domain_details.back() == "hardware CI record (MCP) state=roster unreadable");
    }
    SECTION("get: nothing known but the software read failed is a retryable fault, never not found") {
        Twin t;
        HardwareCiDetail d = absent_detail();
        d.software.reset(); // software store degraded or unwired
        t.ci_by_id["a"] = d;
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["message"] != "not found");
        CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
        CHECK(t.domain_rows == std::vector<std::string>{"inventory.device.ci|failure|Agent|a"});
        CHECK(t.generic_rows == std::vector<std::string>{"mcp.get_hardware_ci|failure"});
        CHECK(t.domain_details.back() == "hardware CI record (MCP) state=software or tags unreadable");
    }
    SECTION("get: nothing known but the tag read failed is a retryable fault, never not found") {
        Twin t;
        HardwareCiDetail d = absent_detail();
        d.tags.reset(); // tag store degraded or unwired
        t.ci_by_id["a"] = d;
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["message"] != "not found");
        CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
        CHECK(t.domain_rows == std::vector<std::string>{"inventory.device.ci|failure|Agent|a"});
        CHECK(t.generic_rows == std::vector<std::string>{"mcp.get_hardware_ci|failure"});
    }
    SECTION("get: both reads degraded is the same retryable fault") {
        Twin t;
        HardwareCiDetail d = absent_detail();
        d.software.reset();
        d.tags.reset();
        t.ci_by_id["a"] = d;
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
    }
    SECTION("get: a genuinely absent device (every read answered, all empty) stays a terminal not found") {
        Twin t;
        t.ci_by_id["a"] = absent_detail();
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["message"] == "not found");
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows == std::vector<std::string>{"mcp.get_hardware_ci|failure"});
    }
    SECTION("get: a degraded software read beside a known CI record is still served (the guard is NotFound-only)") {
        Twin t;
        HardwareCiDetail d = full_detail("a");
        d.software.reset();
        t.ci_by_id["a"] = d;
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["software"].is_null());
    }
    SECTION("get: a degraded identity beside a readable CI record is served, audited as a failure") {
        Twin t;
        HardwareCiDetail d = full_detail("a");
        d.identity.reset();
        d.identity_degraded = true;
        t.ci_by_id["a"] = d;
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE_FALSE(r.contains("error"));
        const auto& sc = r["result"]["structuredContent"];
        CHECK(sc["identity_state"] == "degraded");
        CHECK(sc["ci_state"] == "found");
        CHECK(t.domain_rows.back() == "inventory.device.ci|failure|Agent|a");
        CHECK(t.domain_details.back() ==
              "hardware CI record (MCP) state=found identity=roster unreadable");
    }
    SECTION("get: a degraded CI read keeps the record found and says so") {
        Twin t;
        t.ci_by_id["a"] = HardwareCiDetail{}; // the struct default: ci degraded, nothing else
        const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["ci_state"] == "degraded");
        CHECK(t.domain_details.back() == "hardware CI record (MCP) state=store degraded");
    }
}

// ───────────────────────── fail-closed audit ───────────────────────────────────

TEST_CASE("mcp hardware twins: if either access row does not persist the data is withheld",
          "[mcp][hardware][security]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");

    struct Case {
        const char* tool;
        json args;
        const char* domain_row;
        const char* generic_row;
    };
    const std::vector<Case> cases = {
        {"list_hardware_ci", json::object(), "inventory.devices|success|Inventory|fleet",
         "mcp.list_hardware_ci|success"},
        {"get_hardware_ci", {{"agent_id", "a"}}, "inventory.device.ci|success|Agent|a",
         "mcp.get_hardware_ci|success"},
    };
    for (const auto& c : cases) {
        for (const bool drop_domain : {true, false}) {
            INFO(c.tool << (drop_domain ? " (domain row dropped)" : " (generic row dropped)"));
            t.clear_audit();
            t.domain_audit_ok = !drop_domain;
            t.generic_audit_ok = drop_domain;
            const json r = t.call(c.tool, c.args);
            REQUIRE(r.contains("error"));
            CHECK_FALSE(r.contains("result"));
            CHECK(r["error"]["code"] == mcp::kInternalError);
            CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
            // No personal data and no audit_persisted escape hatch anywhere in the answer.
            const std::string body = r.dump();
            CHECK(body.find("SN-a") == std::string::npos);
            CHECK(body.find("uuid-a") == std::string::npos);
            CHECK(body.find("aa:bb:cc") == std::string::npos);
            CHECK(body.find("audit_persisted") == std::string::npos);
            // Both rows were attempted: a drop of one never hides the other.
            CHECK(has(t.domain_rows, c.domain_row));
            CHECK(has(t.generic_rows, c.generic_row));
        }
    }

    // And with both rows persisting the same call serves.
    t.domain_audit_ok = true;
    t.generic_audit_ok = true;
    CHECK_FALSE(t.call("list_hardware_ci").contains("error"));
    CHECK_FALSE(t.call("get_hardware_ci", {{"agent_id", "a"}}).contains("error"));
}

// ───────────────────────── strict arguments ────────────────────────────────────

TEST_CASE("mcp hardware twins: arguments are refused, never clamped or coerced", "[mcp][hardware]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");

    SECTION("list_hardware_ci") {
        const std::vector<json> bad = {
            {{"limit", 0}},        {{"limit", 201}},      {{"limit", "50"}},
            {{"limit", 1.5}},      {{"limit", nullptr}},  {{"limit", true}},
            {{"offset", -1}},      {{"offset", "0"}},     {{"os", "bsd"}},
            {{"os", "Linux"}},     {{"status", "up"}},    {{"sort", "dex"}},
            {{"dir", "up"}},       {{"q", 5}},            {{"q", std::string(257, 'x')}},
            {{"tag", 7}},          {{"tag", "bad key!"}}, {{"tag", std::string(257, 'x')}},
        };
        for (const auto& args : bad) {
            INFO("arguments: " << args.dump());
            t.clear_audit();
            const int roster_before = t.roster_calls;
            const json r = t.call("list_hardware_ci", args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kInvalidParams);
            CHECK(r["error"]["data"]["retry_after_ms"].is_null());
            // Judged before the roster is read, and no domain row is written.
            CHECK(t.roster_calls == roster_before);
            CHECK(t.domain_rows.empty());
        }
        // The bounds themselves are accepted, and an unknown key is ignored (REST parity).
        for (const auto& args : std::vector<json>{{{"limit", 1}},
                                                  {{"limit", 200}},
                                                  {{"offset", 0}},
                                                  {{"tag", "role=web"}},
                                                  {{"tag", "role"}},
                                                  {{"bogus", 1}},
                                                  {{"dir", "desc"}, {"sort", "ram"}}}) {
            INFO("arguments: " << args.dump());
            CHECK_FALSE(t.call("list_hardware_ci", args).contains("error"));
        }
    }

    SECTION("get_hardware_ci") {
        const std::vector<json> bad = {
            json::object(),
            {{"agent_id", ""}},
            {{"agent_id", 5}},
            {{"agent_id", nullptr}},
            {{"agent_id", "a\nb"}},
            {{"agent_id", std::string("a\0b", 3)}},
            {{"agent_id", std::string(257, 'x')}},
        };
        for (const auto& args : bad) {
            INFO("arguments: " << args.dump());
            t.clear_audit();
            const json r = t.call("get_hardware_ci", args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kInvalidParams);
            CHECK(r["error"]["data"]["retry_after_ms"].is_null());
            CHECK(t.ci_calls == 0);
            CHECK(t.domain_rows.empty());
        }
        // 256 bytes is the inclusive bound: it reaches the store (and reads as not found).
        const json edge = t.call("get_hardware_ci", {{"agent_id", std::string(256, 'x')}});
        CHECK(t.ci_calls == 1);
        REQUIRE(edge.contains("error"));
        CHECK(edge["error"]["message"] == "not found");
    }
}

// ───────────────────────── REST byte identity ──────────────────────────────────

TEST_CASE("mcp hardware twins: list_hardware_ci is the REST data object byte for byte",
          "[mcp][hardware][parity]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "windows", false),
                     make_row("c", "host-c", "linux", true), make_row("d", "host-d", "macos", true)};
    t.roster_rows[1].ci_serial = "unknown"; // a sentinel that must render as null on both
    t.roster_rows[2].ips.clear();
    t.tags_degraded = true;
    t.dex_by_id = {{"a", 90}, {"c", -1}};

    struct Pair {
        std::string rest_query;
        json mcp_args;
    };
    const std::vector<Pair> pairs = {
        {"", json::object()},
        {"?os=linux&status=online&sort=ram&dir=desc", {{"os", "linux"}, {"status", "online"},
                                                        {"sort", "ram"}, {"dir", "desc"}}},
        {"?q=host-b", {{"q", "host-b"}}},
        {"?limit=2&offset=1&sort=name", {{"limit", 2}, {"offset", 1}, {"sort", "name"}}},
        {"?tag=role%3Dweb&limit=3", {{"tag", "role=web"}, {"limit", 3}}},
    };
    for (const auto scope_case : {false, true}) {
        if (scope_case)
            t.scope = std::unordered_set<std::string>{"a", "b", "c"};
        for (const auto& p : pairs) {
            INFO("scoped=" << scope_case << " query: " << p.rest_query);
            const json rest = t.rest_data("/api/v1/hardware" + p.rest_query);
            const json mcp = t.call("list_hardware_ci", p.mcp_args);
            REQUIRE_FALSE(mcp.contains("error"));
            const auto& result = mcp["result"];
            // Global read: the REST bytes exactly. Confined: the REST object with the omitted
            // count replaced by the scope status, the single deliberate difference.
            json expected = rest;
            if (scope_case) {
                expected.erase("devices_omitted");
                expected["scope_basis"] = "authority_scoped";
            }
            if (!scope_case) {
                CHECK(result["structuredContent"]["devices_omitted"] == 0);
                CHECK_FALSE(result["structuredContent"].contains("scope_basis"));
            }
            CHECK(result["structuredContent"].dump() == expected.dump());
            CHECK(result["content"][0]["text"].get<std::string>() == expected.dump());
        }
    }
    CHECK(t.scope.has_value());
    const auto confined = t.call("list_hardware_ci")["result"]["structuredContent"];
    CHECK_FALSE(confined.contains("devices_omitted"));
    CHECK(confined["scope_basis"] == "authority_scoped");
}

TEST_CASE("mcp hardware twins: get_hardware_ci is the REST data object byte for byte",
          "[mcp][hardware][parity]") {
    Twin t;
    t.ci_by_id["full"] = full_detail("full");
    HardwareCiDetail no_sw = full_detail("nosw");
    no_sw.software.reset();
    no_sw.tags.reset();
    no_sw.software_truncated = true;
    no_sw.agent_version.reset();
    no_sw.software_last_seen.reset();
    t.ci_by_id["nosw"] = no_sw;
    HardwareCiDetail ci_only = full_detail("ci");
    ci_only.identity.reset(); // not in the roster, but a CI blob exists
    t.ci_by_id["ci"] = ci_only;
    t.ci_by_id["degraded"] = HardwareCiDetail{};

    for (const char* id : {"full", "nosw", "ci", "degraded"}) {
        INFO("device " << id);
        const json rest = t.rest_data(std::string("/api/v1/hardware/") + id);
        const json mcp = t.call("get_hardware_ci", {{"agent_id", id}});
        REQUIRE_FALSE(mcp.contains("error"));
        CHECK(mcp["result"]["structuredContent"].dump() == rest.dump());
        CHECK(mcp["result"]["content"][0]["text"].get<std::string>() == rest.dump());
    }
}

TEST_CASE("mcp hardware twins: get_hardware_ci reads back the OS and posture values",
          "[mcp][hardware]") {
    Twin t;
    HardwareCiDetail d = full_detail("vm");
    auto rec = **d.ci;
    rec.model = "Cloud PC Enterprise 2vCPU/8GB/128GB";
    rec.last_boot = "1700000040";
    rec.encryption_summary = "full";
    rec.mdm_enrolled = "true";
    rec.vm_flag = "yes";
    rec.hypervisor = "hyperv";
    d.ci = std::optional<DeviceCiRecord>{rec};
    t.ci_by_id["vm"] = d;
    const json got = t.call("get_hardware_ci", {{"agent_id", "vm"}});
    const json ci = got["result"]["structuredContent"]["ci"];
    CHECK(ci["last_boot"] == "1700000040");
    CHECK(ci["encryption_summary"] == "full");
    CHECK(ci["mdm_enrolled"] == "true");
    CHECK(ci["vm_flag"] == "yes");
    CHECK(ci["hypervisor"] == "hyperv");
    CHECK(ci["vm_role"] == "cloud_pc");
    CHECK(ci["timezone"].is_null()); // not sent
}

TEST_CASE("mcp hardware twins: get_hardware_ci carries the device status", "[mcp][hardware]") {
    Twin t;
    HardwareCiDetail heard = full_detail("now");
    heard.identity->last_seen_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count();
    t.ci_by_id["now"] = heard;
    t.ci_by_id["old"] = full_detail("old"); // the fixture's receipt time is years old

    for (const auto& [id, want] : {std::pair{"now", "current"}, std::pair{"old", "unconfirmed"}}) {
        INFO("device " << id);
        const json mcp = t.call("get_hardware_ci", {{"agent_id", id}});
        REQUIRE_FALSE(mcp.contains("error"));
        CHECK(mcp["result"]["structuredContent"]["status"] == want);
    }
}

// ───────────────────────── output schema conformance ───────────────────────────

TEST_CASE("mcp hardware twins: every answer conforms to the published output schema",
          "[mcp][hardware]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "windows", false)};
    t.roster_rows[1].ci_serial = "";
    t.roster_rows[1].ci_cpu_cores = "not-a-number";
    t.roster_rows[1].agent_version.clear();
    t.roster_rows[1].ips.clear();
    t.ci_by_id["a"] = full_detail("a");
    HardwareCiDetail sparse = full_detail("s");
    sparse.identity.reset();
    sparse.software.reset();
    sparse.tags.reset();
    sparse.agent_version.reset();
    sparse.software_last_seen.reset();
    t.ci_by_id["s"] = sparse;
    t.ci_by_id["d"] = HardwareCiDetail{};
    // a v2 record with a populated, a constrained and a failed section, a v2 record whose ci could
    // not be read (sections_state degraded), and one whose sections read failed (an error, below)
    HardwareCiDetail v2 = full_detail("v2");
    {
        DeviceCiSection cpu;
        cpu.kind = "cpu";
        cpu.level = "constrained";
        cpu.reason = "agent:partial";
        cpu.rows = {{"0", "Xeon", "8", "16", "2400", "CPU0", ""}};
        DeviceCiSection swap;
        swap.kind = "swap";
        swap.level = "unavailable";
        swap.reason = "linux:planned";
        v2.ci_sections = std::vector<DeviceCiSection>{cpu, swap};
    }
    t.ci_by_id["v2"] = v2;
    HardwareCiDetail v2_ci_degraded = full_detail("v2d");
    v2_ci_degraded.ci = std::unexpected(CiReadError::kDegraded);
    t.ci_by_id["v2d"] = v2_ci_degraded;

    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json list_schema = tool_entry(listed, "list_hardware_ci")["outputSchema"];
    const json get_schema = tool_entry(listed, "get_hardware_ci")["outputSchema"];

    for (const bool degraded : {false, true}) {
        t.ci_degraded = degraded;
        const json r = t.call("list_hardware_ci");
        REQUIRE_FALSE(r.contains("error"));
        CHECK(schema_violation(list_schema, r["result"]["structuredContent"]) == "");
    }
    CHECK(schema_violation(list_schema, t.call("list_hardware_ci", {{"limit", 1}})
                                            ["result"]["structuredContent"]) == "");
    for (const char* id : {"a", "s", "d", "v2", "v2d"}) {
        INFO("device " << id);
        const json r = t.call("get_hardware_ci", {{"agent_id", id}});
        REQUIRE_FALSE(r.contains("error"));
        CHECK(schema_violation(get_schema, r["result"]["structuredContent"]) == "");
    }
    // sections_state degraded means ci itself could not be read (ci is null), never a failed
    // sections read: that one is a retryable error (its own test below), as the REST 503 is.
    const json degraded = t.call("get_hardware_ci", {{"agent_id", "v2d"}})["result"]["structuredContent"];
    CHECK(degraded["sections_state"] == "degraded");
    CHECK(degraded["ci"].is_null());
    const json ok = t.call("get_hardware_ci", {{"agent_id", "v2"}})["result"]["structuredContent"];
    CHECK(ok["sections_state"] == "found");
    CHECK(ok["ci"]["sections"].size() == 2);
}

// The REST twin answers a failed sections read 503 + retry_after_ms 5000 and withholds the record:
// MCP answers the same condition with the same kind of failure (a retryable error, the record
// withheld, a failure audit row on both the domain verb and the generic row), never a result.
// Kills: serving the record with `sections: null` as a 200.
TEST_CASE("mcp hardware twins: a failed sections read is a retryable error and withholds the record",
          "[mcp][hardware][sections]") {
    Twin t;
    HardwareCiDetail d = full_detail("a");
    DeviceCiRecord rec = **d.ci;
    rec.blob_version = 2;
    d.ci = std::optional<DeviceCiRecord>(rec);
    d.ci_sections = std::unexpected(CiReadError::kDegraded);
    t.ci_by_id["a"] = d;
    const json r = t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE(r.contains("error"));
    CHECK_FALSE(r.contains("result"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["message"] == "hardware sections unavailable");
    CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
    CHECK(mcp::kMcpStoreFaultRetryMs == 5000);
    CHECK(t.domain_rows == std::vector<std::string>{"inventory.device.ci|failure|Agent|a"});
    CHECK(t.generic_rows == std::vector<std::string>{"mcp.get_hardware_ci|failure"});
    CHECK(t.domain_details.back() == "hardware CI record (MCP) state=sections unreadable");
    // the sections arm is reached only after the scope check: an out-of-scope id stays "not found"
    t.clear_audit();
    t.scope = std::unordered_set<std::string>{"other"};
    const json hidden = t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE(hidden.contains("error"));
    CHECK(hidden["error"]["message"] == "not found");
    // a lost audit row on the failure path is reported, not hidden
    Twin w;
    w.ci_by_id["a"] = d;
    w.domain_audit_ok = false;
    const json lost = w.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE(lost.contains("error"));
    CHECK(lost["error"]["message"] == "hardware sections unavailable");
    CHECK(lost["error"]["data"]["audit_persisted"] == false);
}

// The REST record route, the dashboard's overview lens and this tool ask for the sections.
TEST_CASE("mcp hardware twins: get_hardware_ci asks for the sections and list_hardware_ci never composes a record",
          "[mcp][hardware][sections]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");
    (void)t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE(t.ci_reads.size() == 1);
    CHECK(t.ci_reads.back() == CiRead::WithSections);
    (void)t.call("list_hardware_ci");
    CHECK(t.ci_reads.size() == 1);
}

// The tool description is machine metadata (A5): it names the retryable error and the meaning of
// complete:false, and the output schema describes sections_state.
TEST_CASE("mcp hardware twins: the get_hardware_ci description states the sections contract",
          "[mcp][hardware][sections]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json& tool = tool_entry(listed, "get_hardware_ci");
    const std::string desc = tool["description"].get<std::string>();
    const json& schema = tool["outputSchema"];
    REQUIRE_FALSE(desc.empty());
    CHECK(desc.find("not a full read") != std::string::npos);
    CHECK(desc.find("failed sections read") != std::string::npos);
    CHECK(desc.find("retry_after_ms") != std::string::npos);
    CHECK(desc.find("complete false means constrained") == std::string::npos); // the old, wrong wording
    CHECK(schema["properties"]["sections_state"]["description"].get<std::string>().find("retryable") !=
          std::string::npos);
    CHECK_FALSE(schema["properties"]["ci"]["properties"]["sections"]["items"]["properties"]["kind"].contains("enum"));
}

// ───────────────────────── audit row contents ──────────────────────────────────

TEST_CASE("mcp hardware twins: the domain and generic rows carry the REST verbs and comparable details",
          "[mcp][hardware]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");
    t.scope = std::unordered_set<std::string>{"a"};

    REQUIRE_FALSE(t.call("list_hardware_ci").contains("error"));
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices|success|Inventory|fleet");
    // The audit detail carries the scope status, never the hidden-device count.
    CHECK(t.domain_details[0] == "hardware list (MCP): devices=1 scope=authority_scoped");
    CHECK(t.generic_rows == std::vector<std::string>{"mcp.list_hardware_ci|success"});

    // REST writes the same verb, target and detail shape for the same read.
    t.clear_audit();
    (void)t.rest_data("/api/v1/hardware");
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices|success|Inventory|fleet");
    CHECK(t.domain_details[0] == "hardware list (REST): devices=1 omitted=1");

    t.clear_audit();
    REQUIRE_FALSE(t.call("get_hardware_ci", {{"agent_id", "a"}}).contains("error"));
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.device.ci|success|Agent|a");
    CHECK(t.domain_details[0] == "hardware CI record (MCP) state=found");
    CHECK(t.generic_rows == std::vector<std::string>{"mcp.get_hardware_ci|success"});

    t.clear_audit();
    (void)t.rest_data("/api/v1/hardware/a");
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.device.ci|success|Agent|a");
    CHECK(t.domain_details[0] == "hardware CI record (REST) state=found");
}

// ───────────────────────── fleet_read_fn is the sole gate ──────────────────────

TEST_CASE("mcp hardware twins: perm_fn is never consulted, a denying perm_fn changes nothing",
          "[mcp][hardware][security]") {
    Twin t;
    t.perm_result = false; // would refuse every call if the handler stacked a second gate
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");

    const json list = t.call("list_hardware_ci");
    REQUIRE_FALSE(list.contains("error"));
    CHECK(list["result"]["structuredContent"]["count"] == 1);
    const json get = t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE_FALSE(get.contains("error"));
    CHECK(get["result"]["structuredContent"]["agent_id"] == "a");
    // Refusal paths do not reach it either.
    (void)t.call("list_hardware_ci", {{"limit", 0}});
    (void)t.call("get_hardware_ci", {{"agent_id", "nope"}});
    CHECK(t.perm_calls == 0);

    // Positive control: in this same harness a registry tool that DOES gate on ctx.perm_fn
    // moves the counter, so the zero above means "not consulted", not "counter never wired".
    (void)t.call("discover_routes");
    CHECK(t.perm_calls >= 1);
}

TEST_CASE("mcp hardware twins: the gate is asked for exactly Inventory:Read, once per call, on every path that reaches it",
          "[mcp][hardware][security]") {
    const std::vector<std::string> once = {"Inventory:Read"};
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");
    t.ci_by_id["gone"] = absent_detail();
    HardwareCiDetail unreadable = absent_detail();
    unreadable.identity_degraded = true;
    t.ci_by_id["unreadable"] = unreadable;
    t.scope = std::unordered_set<std::string>{"a", "gone", "unreadable"};

    const auto expect_once = [&](const char* what, const char* tool, const json& args) {
        INFO(what);
        t.clear_audit();
        (void)t.call(tool, args);
        CHECK(t.gate_calls == once);
    };
    expect_once("list: served", "list_hardware_ci", json::object());
    expect_once("list: invalid argument", "list_hardware_ci", {{"limit", 0}});
    expect_once("list: invalid tag key", "list_hardware_ci", {{"tag", "bad key!"}});
    expect_once("get: served", "get_hardware_ci", {{"agent_id", "a"}});
    expect_once("get: missing agent_id", "get_hardware_ci", json::object());
    expect_once("get: out of scope", "get_hardware_ci", {{"agent_id", "b"}});
    expect_once("get: absent", "get_hardware_ci", {{"agent_id", "gone"}});
    expect_once("get: roster unreadable", "get_hardware_ci", {{"agent_id", "unreadable"}});

    t.roster_degraded = true;
    expect_once("list: roster degraded", "list_hardware_ci", json::object());
    t.roster_degraded = false;

    t.domain_audit_ok = false;
    expect_once("list: audit withheld", "list_hardware_ci", json::object());
    expect_once("get: audit withheld", "get_hardware_ci", {{"agent_id", "a"}});
    t.domain_audit_ok = true;

    // A refusal by the gate itself is still exactly one ask.
    t.allow_fleet_read = false;
    expect_once("list: gate refused", "list_hardware_ci", json::object());
    expect_once("get: gate refused", "get_hardware_ci", {{"agent_id", "a"}});
    t.allow_fleet_read = true;

    // The unwired checks run before the gate, so they never ask it.
    {
        Twin u(Twin::Opts{.wire_roster = false, .wire_ci = false});
        (void)u.call("list_hardware_ci");
        (void)u.call("get_hardware_ci", {{"agent_id", "a"}});
        CHECK(u.gate_calls.empty());
    }
}

// ───────────────────────── every refusal leaves one generic row ────────────────

TEST_CASE("mcp hardware twins: every refusal path writes exactly one generic row and no stray domain row",
          "[mcp][hardware][audit]") {
    struct Case {
        const char* what;
        const char* tool;
        json args;
        const char* generic_row;
        bool expect_domain_row;
    };
    const auto run = [](Twin& t, const Case& c) {
        t.clear_audit();
        const json r = t.call(c.tool, c.args);
        REQUIRE(r.contains("error"));
        CHECK(t.generic_rows == std::vector<std::string>{c.generic_row});
        CHECK(t.domain_rows.empty() == !c.expect_domain_row);
        return r;
    };

    SECTION("argument and lookup refusals: generic row only") {
        Twin t;
        t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "linux", true)};
        t.ci_by_id["a"] = full_detail("a");
        t.ci_by_id["b"] = full_detail("b");
        t.scope = std::unordered_set<std::string>{"a", "zzz"};
        const std::vector<Case> cases = {
            {"bad list argument", "list_hardware_ci", {{"limit", 0}}, "mcp.list_hardware_ci|denied", false},
            {"bad list tag key", "list_hardware_ci", {{"tag", "bad key!"}}, "mcp.list_hardware_ci|denied",
             false},
            {"missing agent_id", "get_hardware_ci", json::object(), "mcp.get_hardware_ci|denied", false},
            {"control byte in agent_id", "get_hardware_ci", {{"agent_id", "a\nb"}},
             "mcp.get_hardware_ci|denied", false},
            {"out of scope", "get_hardware_ci", {{"agent_id", "b"}}, "mcp.get_hardware_ci|denied", false},
            {"in scope but absent", "get_hardware_ci", {{"agent_id", "zzz"}},
             "mcp.get_hardware_ci|failure", false},
        };
        for (const auto& c : cases) {
            INFO(c.what);
            (void)run(t, c);
        }
    }
    SECTION("unwired and degraded: generic row plus the domain failure row") {
        {
            Twin t(Twin::Opts{.wire_roster = false});
            (void)run(t, {"no roster", "list_hardware_ci", json::object(), "mcp.list_hardware_ci|failure",
                          true});
        }
        {
            Twin t(Twin::Opts{.wire_ci = false});
            (void)run(t, {"no ci", "get_hardware_ci", {{"agent_id", "a"}}, "mcp.get_hardware_ci|failure",
                          true});
        }
        {
            Twin t;
            t.roster_degraded = true;
            (void)run(t, {"roster degraded", "list_hardware_ci", json::object(),
                          "mcp.list_hardware_ci|failure", true});
        }
    }
}

TEST_CASE("mcp hardware twins: get_hardware_ci names an audit-safe id in the refusal rows, never an unsafe one",
          "[mcp][hardware][audit]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");
    t.scope = std::unordered_set<std::string>{"a", "zzz", "x y=z,w"};

    t.clear_audit();
    (void)t.call("get_hardware_ci", {{"agent_id", "b"}}); // out of scope
    REQUIRE(t.generic_details.size() == 1);
    CHECK(t.generic_details[0] == "device out of the caller's scope id=b");

    t.clear_audit();
    (void)t.call("get_hardware_ci", {{"agent_id", "zzz"}}); // in scope, absent
    REQUIRE(t.generic_details.size() == 1);
    CHECK(t.generic_details[0] == "not found id=zzz");

    // Structured-detail delimiters in the id are neutralised, never forging a field.
    t.clear_audit();
    (void)t.call("get_hardware_ci", {{"agent_id", "x y=z,w"}});
    REQUIRE(t.generic_details.size() == 1);
    CHECK(t.generic_details[0] == "not found id=x_y_z_w");

    // An id that fails the audit-safety check is refused before any row can name it.
    t.clear_audit();
    (void)t.call("get_hardware_ci", {{"agent_id", "a\nforged=1"}});
    REQUIRE(t.generic_details.size() == 1);
    CHECK(t.generic_details[0] == "invalid arguments: agent_id");
}

// ───────────────────────── deny-all scope ──────────────────────────────────────

TEST_CASE("mcp hardware twins: a present-empty scope is deny-all, never the whole fleet",
          "[mcp][hardware][security]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true), make_row("b", "host-b", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");
    t.scope = std::unordered_set<std::string>{};

    const json list = t.call("list_hardware_ci");
    REQUIRE_FALSE(list.contains("error"));
    const auto& sc = list["result"]["structuredContent"];
    CHECK(sc["devices"].empty());
    CHECK(sc["count"] == 0);
    CHECK_FALSE(sc.contains("devices_omitted"));
    CHECK(sc["scope_basis"] == "authority_scoped");
    CHECK(sc["kpis"]["total"] == 0);
    CHECK(t.dex_calls_for.empty());

    const json get = t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE(get.contains("error"));
    CHECK(get["error"]["message"] == "not found");
    CHECK(t.ci_calls == 0); // the record of a hidden device is never composed
    CHECK(get.dump().find("SN-a") == std::string::npos);
}

// ───────────────────────── missing audit sink fails closed ─────────────────────

TEST_CASE("mcp hardware twins: a missing domain audit sink is unwired, not audit off",
          "[mcp][hardware][security][audit]") {
    Twin t(Twin::Opts{.wire_audit = false});
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.ci_by_id["a"] = full_detail("a");

    for (const auto& [tool, args, generic_row] : std::vector<std::tuple<std::string, json, std::string>>{
             {"list_hardware_ci", json::object(), "mcp.list_hardware_ci|failure"},
             {"get_hardware_ci", {{"agent_id", "a"}}, "mcp.get_hardware_ci|failure"}}) {
        INFO(tool);
        t.clear_audit();
        const json r = t.call(tool, args);
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null()); // misconfiguration, not transient
        CHECK(r.dump().find("SN-a") == std::string::npos);
        CHECK(t.generic_rows == std::vector<std::string>{generic_row});
    }
    // The unwired check precedes the read: nothing was fetched.
    CHECK(t.roster_calls == 0);
    CHECK(t.ci_calls == 0);
}

// ───────────────────────── a dropped denial row is reported ────────────────────

TEST_CASE("mcp hardware twins: a dropped refusal row surfaces as audit_persisted:false in the envelope",
          "[mcp][hardware][audit]") {
    Twin t;
    t.roster_rows = {make_row("a", "host-a", "linux", true)};
    t.scope = std::unordered_set<std::string>{"a"};
    const std::vector<std::pair<std::string, json>> refusals = {
        {"list_hardware_ci", {{"limit", 0}}},
        {"list_hardware_ci", {{"tag", "bad key!"}}},
        {"get_hardware_ci", json::object()},
        {"get_hardware_ci", {{"agent_id", "b"}}},   // out of scope
        {"get_hardware_ci", {{"agent_id", "a"}}},   // in scope, absent
    };
    for (const bool persisted : {true, false}) {
        t.generic_audit_ok = persisted;
        for (const auto& [tool, args] : refusals) {
            INFO(tool << " " << args.dump() << " persisted=" << persisted);
            const json r = t.call(tool, args);
            REQUIRE(r.contains("error"));
            // The key is present (false) only when the row was dropped.
            if (persisted)
                CHECK_FALSE(r["error"]["data"].contains("audit_persisted"));
            else
                CHECK(r["error"]["data"]["audit_persisted"] == false);
        }
    }
}

TEST_CASE("mcp hardware twins: unwired and roster-unreadable answers report audit_persisted:false when EITHER row drops",
          "[mcp][hardware][audit]") {
    // answer_unwired and answer_roster_unreadable both attempt the domain row AND the generic
    // row (no short-circuit) and pass `domain_ok && generic_ok`: the flag is present (false)
    // exactly when at least one of the two was dropped, never when both persisted.
    struct Setup {
        const char* what;
        const char* tool;
        json args;
        std::function<void(Twin&)> degrade;
        bool wire_roster = true;
        bool wire_ci = true;
    };
    const std::vector<Setup> setups = {
        {"list: unwired", "list_hardware_ci", json::object(), [](Twin&) {}, false, true},
        {"get: unwired", "get_hardware_ci", {{"agent_id", "a"}}, [](Twin&) {}, true, false},
        {"list: roster degraded", "list_hardware_ci", json::object(),
         [](Twin& t) { t.roster_degraded = true; }},
        {"get: identity fallback failed", "get_hardware_ci", {{"agent_id", "a"}},
         [](Twin& t) {
             HardwareCiDetail d = absent_detail();
             d.identity_degraded = true;
             t.ci_by_id["a"] = d;
         }},
        {"get: nothing known and software unreadable", "get_hardware_ci", {{"agent_id", "a"}},
         [](Twin& t) {
             HardwareCiDetail d = absent_detail();
             d.software.reset();
             t.ci_by_id["a"] = d;
         }},
        {"get: nothing known and tags unreadable", "get_hardware_ci", {{"agent_id", "a"}},
         [](Twin& t) {
             HardwareCiDetail d = absent_detail();
             d.tags.reset();
             t.ci_by_id["a"] = d;
         }},
    };
    for (const auto& su : setups) {
        for (const bool domain_ok : {true, false}) {
            for (const bool generic_ok : {true, false}) {
                INFO(su.what << " domain_ok=" << domain_ok << " generic_ok=" << generic_ok);
                Twin t(Twin::Opts{.wire_roster = su.wire_roster, .wire_ci = su.wire_ci});
                su.degrade(t);
                t.domain_audit_ok = domain_ok;
                t.generic_audit_ok = generic_ok;
                const json r = t.call(su.tool, su.args);
                REQUIRE(r.contains("error"));
                // Both rows were attempted whichever one dropped.
                CHECK(t.domain_rows.size() == 1);
                CHECK(t.generic_rows.size() == 1);
                if (domain_ok && generic_ok)
                    CHECK_FALSE(r["error"]["data"].contains("audit_persisted"));
                else
                    CHECK(r["error"]["data"]["audit_persisted"] == false);
            }
        }
    }
}

// ───────────────────────── invalid UTF-8 in agent-reported text ────────────────

TEST_CASE("mcp hardware twins: invalid UTF-8 in a roster or CI field degrades to U+FFFD, never throws",
          "[mcp][hardware]") {
    Twin t;
    InventoryDeviceRow row = make_row("a", "host-\xff", "linux", true);
    row.ci_serial = "SN-\xc3(";
    t.roster_rows = {row};
    HardwareCiDetail d = full_detail("a");
    (*d.ci)->serial = "SN-\xff\xfe";
    (*d.ci)->model = "M\x80";
    t.ci_by_id["a"] = d;

    const std::string replacement = "\xEF\xBF\xBD";

    json list;
    REQUIRE_NOTHROW(list = t.call("list_hardware_ci"));
    REQUIRE_FALSE(list.contains("error"));
    const std::string list_text = list["result"]["content"][0]["text"].get<std::string>();
    CHECK(list_text.find(replacement) != std::string::npos);
    CHECK(list["result"]["structuredContent"]["devices"][0]["hostname"].get<std::string>().find(
              replacement) != std::string::npos);
    CHECK(has(t.generic_rows, "mcp.list_hardware_ci|success"));

    json get;
    REQUIRE_NOTHROW(get = t.call("get_hardware_ci", {{"agent_id", "a"}}));
    REQUIRE_FALSE(get.contains("error"));
    const std::string get_text = get["result"]["content"][0]["text"].get<std::string>();
    CHECK(get_text.find(replacement) != std::string::npos);
    CHECK(get["result"]["structuredContent"]["ci"]["serial"].get<std::string>().find(replacement) !=
          std::string::npos);
    CHECK(has(t.generic_rows, "mcp.get_hardware_ci|success"));
}

// ───────────────────────── schema vs parser round trip ─────────────────────────

TEST_CASE("mcp hardware twins: the advertised enum tokens and the argument parser accept the same set",
          "[mcp][hardware][args]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const auto& props = tool_entry(listed, "list_hardware_ci")["inputSchema"]["properties"];

    const auto tokens_of = [&](const char* prop) {
        std::set<std::string> out;
        for (const auto& e : props[prop]["enum"])
            out.insert(e.get<std::string>());
        return out;
    };

    // Forward: every advertised token is accepted by the parser AND survives normalisation,
    // and lands in the field it names.
    for (const char* prop : {"os", "status", "sort", "dir"}) {
        for (const auto& tok : tokens_of(prop)) {
            INFO(prop << "=" << tok);
            const auto q = hardware_query_from_args(json{{prop, tok}});
            REQUIRE(q.has_value());
            REQUIRE(normalise_hardware_query(*q).has_value());
            const std::string p = prop;
            if (p == "os")
                CHECK(q->os == tok);
            else if (p == "status")
                CHECK(q->status == tok);
            else if (p == "sort")
                CHECK(q->sort == tok);
            else
                CHECK(q->desc == (tok == "desc"));
        }
    }

    // Reverse: sort is pinned to the model's own key enum (every HwSortKey token is
    // advertised, and nothing else is), so a new key without a schema edit fails here.
    // The loop is bounded by the enum's last enumerator, never by the fallthrough, so a changed
    // fallthrough cannot hang it. The CHECK below pins "Ip is last": the value one past it must
    // still read as the out-of-range fallthrough, so a key added after Ip fails here.
    constexpr int kHwSortKeyCount = static_cast<int>(HwSortKey::Ip) + 1;
    static_assert(kHwSortKeyCount == 12, "HwSortKey changed: update the schema enum and this count");
    std::set<std::string> model_sort_tokens;
    for (int i = 0; i < kHwSortKeyCount; ++i)
        model_sort_tokens.insert(std::string(hw_sort_token(static_cast<HwSortKey>(i))));
    CHECK(hw_sort_token(static_cast<HwSortKey>(kHwSortKeyCount)) == "name");
    CHECK(model_sort_tokens == tokens_of("sort"));

    // Reverse for os / status / dir: the accepted set is private to the parser, so probe a
    // universe of plausible tokens (case variants, synonyms, empty) and require that exactly
    // the advertised ones are accepted.
    const std::vector<std::string> universe = {
        "",        "all",     "ALL",    "All",    "windows", "Windows", "win",     "linux",
        "Linux",   "macos",   "MacOS",  "mac",    "darwin",  "bsd",     "online", "Online",
        "offline", "up",      "down",   "asc",    "desc",    "ASC",     "DESC",   "ascending",
        "descending", "name", "ip",     "none",   "any"};
    for (const char* prop : {"os", "status", "dir"}) {
        const auto advertised = tokens_of(prop);
        for (const auto& tok : universe) {
            INFO(prop << "=" << tok);
            CHECK(hardware_query_from_args(json{{prop, tok}}).has_value() == (advertised.count(tok) == 1));
        }
    }
}

TEST_CASE("mcp hardware twins: the schema states the byte bound and the case rule in prose",
          "[mcp][hardware]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const auto& lp = tool_entry(listed, "list_hardware_ci")["inputSchema"]["properties"];
    const auto& gp = tool_entry(listed, "get_hardware_ci")["inputSchema"]["properties"];
    for (const json* p : {&lp["q"], &lp["tag"], &gp["agent_id"]}) {
        CHECK((*p)["maxLength"] == 256);
        CHECK((*p)["description"].get<std::string>().find("256 bytes") != std::string::npos);
    }
    for (const char* prop : {"os", "status", "sort", "dir"})
        CHECK(lp[prop]["description"].get<std::string>().find("Case-sensitive lowercase") !=
              std::string::npos);
    CHECK(tool_entry(listed, "get_hardware_ci")["description"].get<std::string>().find(
              "only the audit row") == std::string::npos);
}

// ───────────────────── served section integrity faults are counted (#7159) ─────────────────────

namespace {
// A cpu section whose stored digest and row count describe `good` rows, served with `served` rows.
DeviceCiSection cpu_section_serving(std::vector<std::vector<std::string>> good,
                                    std::vector<std::vector<std::string>> served) {
    DeviceCiSection s;
    s.kind = "cpu";
    s.level = "ok";
    const auto idx = device_ci_section_index("cpu");
    s.row_count = static_cast<int>(good.size());
    s.content_digest = section_content_digest(kDeviceCiSections[*idx], good);
    s.rows = std::move(served);
    return s;
}

double integrity(Twin& t, const char* reason) {
    return t.metrics.counter("yuzu_hardware_section_integrity_total", {{"reason", reason}}).value();
}
} // namespace

// Kills: counting in a place only one transport reaches, counting a section the body does not
// serve as faulted, and a counted cause that differs from the served token. REST and MCP read the
// same device, so each read moves the counter by exactly one and the body carries the same token.
TEST_CASE("mcp hardware twins: a served integrity fault is counted once per read and agrees with "
          "the body",
          "[mcp][hardware][sections][metrics]") {
    const std::vector<std::vector<std::string>> r2 = {{"0", "Xeon", "8", "16", "2400", "CPU0", ""},
                                                      {"1", "Xeon", "8", "16", "2400", "CPU1", ""}};
    Twin t;
    t.roster_rows = {make_row("rc", "h", "linux", true), make_row("cd", "h", "linux", true),
                     make_row("ok", "h", "linux", true)};
    auto with_cpu = [&](const char* id, DeviceCiSection cpu) {
        HardwareCiDetail d = full_detail(id);
        d.ci_sections = std::vector<DeviceCiSection>{std::move(cpu)};
        t.ci_by_id[id] = d;
    };
    with_cpu("rc", cpu_section_serving(r2, {r2[0]})); // one row lost: the count disagrees
    auto edited = r2;
    edited[1][1] = "Edited";
    with_cpu("cd", cpu_section_serving(r2, edited)); // same count, different content
    with_cpu("ok", cpu_section_serving(r2, r2));     // intact

    const auto served_reason = [&](const json& sc) {
        return sc["ci"]["sections"][0]["reason"].get<std::string>();
    };

    // MCP: row-count fault.
    const json rc = t.call("get_hardware_ci", {{"agent_id", "rc"}})["result"]["structuredContent"];
    CHECK(served_reason(rc) == section_fault_token(SectionFault::RowCount));
    CHECK(integrity(t, "row_count_mismatch") == 1.0);
    CHECK(integrity(t, "content_digest_mismatch") == 0.0);
    // REST reads the same record: counted again (served reads, not distinct defects).
    const json rest_rc = t.rest_data("/api/v1/hardware/rc");
    CHECK(served_reason(rest_rc) == served_reason(rc)); // the transports agree byte for byte
    // The rows of a faulted section are withheld on BOTH transports, identically (#7165).
    CHECK(rc["ci"]["sections"][0]["rows"].empty());
    CHECK(rest_rc["ci"]["sections"][0] == rc["ci"]["sections"][0]);
    CHECK(integrity(t, "row_count_mismatch") == 2.0);

    // Content fault, both transports.
    const json cd = t.call("get_hardware_ci", {{"agent_id", "cd"}})["result"]["structuredContent"];
    CHECK(served_reason(cd) == section_fault_token(SectionFault::Content));
    const json rest_cd = t.rest_data("/api/v1/hardware/cd"); // one read: each composed read is counted
    CHECK(rest_cd["ci"]["sections"][0]["reason"] == served_reason(cd));
    CHECK(cd["ci"]["sections"][0]["rows"].empty());
    CHECK(rest_cd["ci"]["sections"][0] == cd["ci"]["sections"][0]);
    // An intact section keeps its rows (the withholding is per fault, not per read).
    const json intact = t.call("get_hardware_ci", {{"agent_id", "ok"}})["result"]["structuredContent"];
    CHECK(intact["ci"]["sections"][0]["rows"].size() == 2);
    CHECK(integrity(t, "content_digest_mismatch") == 2.0);
    CHECK(integrity(t, "row_count_mismatch") == 2.0);
    CHECK(integrity(t, "digest_unverifiable") == 0.0);

    // An intact device and a list read count nothing.
    (void)t.call("get_hardware_ci", {{"agent_id", "ok"}});
    (void)t.rest_data("/api/v1/hardware/ok");
    (void)t.call("list_hardware_ci");
    CHECK(integrity(t, "row_count_mismatch") == 2.0);
    CHECK(integrity(t, "content_digest_mismatch") == 2.0);
}

// Kills: a tool or route that reaches its ci_detail_fn before the scope check - the fake records
// every call, so a fetch for an out-of-scope id shows in `ci_reads` (and, were it counted, would
// move a fleet-wide counter and let a caller probe which hidden ids carry damage). Each transport
// is checked on its own, and the in-scope read afterwards proves the recorder is not vacuous.
TEST_CASE("mcp hardware twins: an out-of-scope read does not fetch the record or move the "
          "integrity counter",
          "[mcp][hardware][sections][metrics][security]") {
    const std::vector<std::vector<std::string>> r2 = {{"0", "Xeon", "8", "16", "2400", "CPU0", ""},
                                                      {"1", "Xeon", "8", "16", "2400", "CPU1", ""}};
    Twin t;
    t.roster_rows = {make_row("a", "h", "linux", true), make_row("hidden", "h", "linux", true)};
    HardwareCiDetail d = full_detail("hidden");
    d.ci_sections = std::vector<DeviceCiSection>{cpu_section_serving(r2, {r2[0]})}; // faulted
    t.ci_by_id["hidden"] = d;
    HardwareCiDetail in_scope = full_detail("a");
    in_scope.ci_sections =
        std::vector<DeviceCiSection>{cpu_section_serving(r2, {r2[0]})}; // faulted
    t.ci_by_id["a"] = in_scope;
    t.scope = std::unordered_set<std::string>{"a"};

    const json mcp = t.call("get_hardware_ci", {{"agent_id", "hidden"}});
    REQUIRE(mcp.contains("error"));
    CHECK(mcp["error"]["code"] == mcp::kInvalidParams);
    CHECK(mcp["error"]["message"] == "not found");
    CHECK(t.ci_reads.empty()); // the MCP twin never fetched
    CHECK(integrity(t, "row_count_mismatch") == 0.0);
    auto res = t.sink.Get("/api/v1/hardware/hidden");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(t.ci_reads.empty()); // nor did the REST route
    CHECK(integrity(t, "row_count_mismatch") == 0.0);
    // The in-scope (faulted) device fetches exactly once and counts once.
    (void)t.call("get_hardware_ci", {{"agent_id", "a"}});
    REQUIRE(t.ci_reads.size() == 1);
    CHECK(t.ci_reads[0] == CiRead::WithSections);
    CHECK(integrity(t, "row_count_mismatch") == 1.0);
}

// ───────────────────── list_hardware_ci_records: the bulk keyset twin ─────────────────────
// The MCP twin of GET /api/v1/hardware-ci. It is a separate tool, not a mode of
// list_hardware_ci: that tool is roster-driven with offset paging and one output schema, and
// the bulk page reads the CI table with cursor paging and a different row.

namespace {

void seed(Twin& t, std::initializer_list<const char*> ids) {
    for (const char* id : ids)
        t.ci_store.add(std::string(id));
}

std::vector<std::string> record_ids(const json& structured) {
    std::vector<std::string> out;
    for (const auto& d : structured["devices"])
        out.push_back(d["agent_id"].get<std::string>());
    return out;
}

} // namespace

TEST_CASE("mcp list_hardware_ci_records: served as a confined Inventory:Read read with typed, bounded schemas",
          "[mcp][hardware][ci_page][registry_seam]") {
    Twin t;
    const auto rows = mcp::tool_security_rows_for_test();
    const auto it = std::find_if(rows.begin(), rows.end(),
                                 [](const auto& r) { return r.name == "list_hardware_ci_records"; });
    REQUIRE(it != rows.end());
    CHECK(it->securable == "Inventory");
    CHECK(it->operation == "Read");
    CHECK(it->service_scope == mcp::ServiceScopeClassForTest::kConfined);

    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json& tool = tool_entry(listed, "list_hardware_ci_records");
    CHECK(tool["annotations"]["readOnlyHint"] == true);
    CHECK(tool["annotations"]["idempotentHint"] == true);
    CHECK(tool["outputSchema"]["type"] == "object");
    // next_changed_since is NOT required: it is on the first response of a walk only
    CHECK(tool["outputSchema"]["required"] == json::array({"devices", "next_cursor"}));
    const auto& p = tool["inputSchema"]["properties"];
    CHECK(p["limit"]["minimum"] == 1);
    CHECK(p["limit"]["maximum"] == 1000);
    CHECK(p["limit"]["default"] == 20); // the handler's default (agents), not REST's 100
    CHECK(p["cursor"]["maxLength"] == 2048);
    CHECK(p["agent_id"]["minLength"] == 1);
    CHECK(p["agent_id"]["maxLength"] == 256);
    const std::string desc = tool["description"].get<std::string>();
    CHECK(desc.find("retry_after_ms") != std::string::npos);
    // the decision-grade facts a worker needs before it calls
    for (const char* needle : {"more than 10000 devices", "-32602", "scope_basis", "daily-sync snapshot",
                               "from list_hardware_ci", "indistinguishable", "limit up to 20",
                               "GET /api/v1/hardware-ci", "byte order", "not a snapshot",
                               "confirm a device with agent_id before you retire it",
                               "empty devices array without agent_id"})
        CHECK(desc.find(needle) != std::string::npos);
    // The agentic guidance LEADS (it comes before the CMDB walk instructions), and the retired
    // "built for a daily pull" lead and the old default are gone.
    CHECK(desc.find("For agentic workers") < desc.find("To walk the records"));
    CHECK(desc.find("Built for a daily pull") == std::string::npos);
    CHECK(desc.find("(default 100)") != std::string::npos); // REST's default, named as REST's
    CHECK(desc.find("limit is 1..1000 (default 20)") != std::string::npos);
    CHECK(desc.find("Rows are in agent_id order") == std::string::npos);
    // the retired wide-scope remark is gone
    CHECK(desc.find("can be empty while next_cursor is not") == std::string::npos);
    CHECK(desc.find("devices_omitted") == std::string::npos);
    CHECK(tool["outputSchema"]["properties"].contains("scope_basis"));
    CHECK_FALSE(tool["outputSchema"]["properties"].contains("devices_omitted"));
    // and the roster tool points at the bulk one
    CHECK(tool_entry(listed, "list_hardware_ci")["description"].get<std::string>().find(
              "list_hardware_ci_records") != std::string::npos);
}

TEST_CASE("mcp list_hardware_ci_records: the page is the REST data object byte for byte, and walks to the end",
          "[mcp][hardware][ci_page]") {
    Twin t;
    seed(t, {"a", "b", "c", "d", "e"});

    std::vector<std::string> seen;
    std::string cursor;
    for (int pages = 0; pages < 10; ++pages) {
        json args = {{"limit", 2}};
        std::string url = "/api/v1/hardware-ci?limit=2";
        if (!cursor.empty()) {
            args["cursor"] = cursor;
            url += "&cursor=" + cursor;
        }
        const json mcp_r = t.call("list_hardware_ci_records", args);
        REQUIRE_FALSE(mcp_r.contains("error"));
        const json mcp_page = mcp_r["result"]["structuredContent"];
        const json rest_page = t.rest_data(url);
        CHECK(mcp_page == rest_page); // global read: the MCP body is the REST data object
        for (const auto& id : record_ids(mcp_page))
            seen.push_back(id);
        cursor = mcp_page["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    CHECK(seen == std::vector<std::string>{"a", "b", "c", "d", "e"});
}

TEST_CASE("mcp list_hardware_ci_records: output conforms to its schema, v1 and v2 rows alike",
          "[mcp][hardware][ci_page]") {
    Twin t;
    auto v1 = yuzu::server::test::make_ci_record("old");
    v1.blob_version = 1;
    t.ci_store.add(v1);
    seed(t, {"new"});
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json schema = tool_entry(json::parse(res->body), "list_hardware_ci_records")["outputSchema"];
    const json r = t.call("list_hardware_ci_records");
    REQUIRE_FALSE(r.contains("error"));
    CHECK(schema_violation(schema, r["result"]["structuredContent"]) == "");
    // an empty store is a valid, empty page
    Twin empty;
    CHECK(schema_violation(schema, empty.call("list_hardware_ci_records")["result"]["structuredContent"]) ==
          "");
}

TEST_CASE("mcp list_hardware_ci_records: a confined caller sees only its scope and is not told what was hidden",
          "[mcp][hardware][ci_page][security]") {
    Twin t;
    seed(t, {"in-a", "in-b", "out-c", "out-d"});
    t.scope = std::unordered_set<std::string>{"in-a", "in-b"};

    std::vector<std::string> seen;
    std::string cursor;
    for (int pages = 0; pages < 10; ++pages) {
        json args = {{"limit", 1}};
        if (!cursor.empty())
            args["cursor"] = cursor;
        const json r = t.call("list_hardware_ci_records", args);
        REQUIRE_FALSE(r.contains("error"));
        const json sc = r["result"]["structuredContent"];
        CHECK(sc["scope_basis"] == "authority_scoped");
        CHECK_FALSE(sc.contains("devices_omitted")); // no count of what lies outside the scope
        CHECK(r.dump().find("out-") == std::string::npos);
        for (const auto& id : record_ids(sc))
            seen.push_back(id);
        cursor = sc["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    CHECK(seen == std::vector<std::string>{"in-a", "in-b"});

    // A named device outside the scope reads as an empty page and carries none of its bytes; the
    // audit rows (domain verb and generic) record a refusal, not a served page.
    t.clear_audit();
    const int reads_before = t.ci_store.reads;
    const json named = t.call("list_hardware_ci_records", {{"agent_id", "out-c"}});
    REQUIRE_FALSE(named.contains("error"));
    CHECK(record_ids(named["result"]["structuredContent"]).empty());
    CHECK(named.dump().find("out-c") == std::string::npos);
    CHECK(t.ci_store.reads == reads_before); // no SQL for a device outside the scope
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices.ci|denied|Agent|out-c");
    CHECK(t.domain_details[0] == "hardware CI records (MCP) state=agent_id outside the caller's scope");
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_hardware_ci_records|denied");

    // A global-read caller gets no scope_basis, and nobody gets a count of hidden devices.
    Twin g;
    seed(g, {"a"});
    const json gr = g.call("list_hardware_ci_records");
    CHECK_FALSE(gr["result"]["structuredContent"].contains("devices_omitted"));
    CHECK_FALSE(gr["result"]["structuredContent"].contains("scope_basis"));
}

// The audit detail grammar, as exact strings, on this transport.
TEST_CASE("mcp list_hardware_ci_records: audit detail is the exact documented grammar",
          "[mcp][hardware][ci_page][security]") {
    Twin t;
    seed(t, {"a", "b", "c"});

    const auto last = [&]() {
        REQUIRE_FALSE(t.domain_details.empty());
        REQUIRE(t.generic_details.size() == t.domain_details.size());
        CHECK(t.generic_details.back() == t.domain_details.back()); // the same text on both rows
        return t.domain_details.back();
    };
    t.clear_audit();
    json first = t.call("list_hardware_ci_records", {{"limit", 2}});
    CHECK(last() == "hardware CI records (MCP): rows=2 scope=fleet");
    CHECK(t.domain_rows.back() == "inventory.devices.ci|success|Inventory|fleet");
    CHECK(t.generic_rows.back() == "mcp.list_hardware_ci_records|success");

    const std::string cursor = first["result"]["structuredContent"]["next_cursor"];
    REQUIRE_FALSE(cursor.empty());
    t.clear_audit();
    (void)t.call("list_hardware_ci_records", {{"limit", 2}, {"cursor", cursor}});
    CHECK(last() == "hardware CI records (MCP): rows=1 page=continuation scope=fleet");

    t.clear_audit();
    (void)t.call("list_hardware_ci_records", {{"agent_id", "b"}});
    CHECK(last() == "hardware CI records (MCP): rows=1 scope=fleet");
    CHECK(t.domain_rows.back() == "inventory.devices.ci|success|Agent|b");

    t.scope = std::unordered_set<std::string>{"a", "b"};
    t.clear_audit();
    (void)t.call("list_hardware_ci_records");
    CHECK(last() == "hardware CI records (MCP): rows=2 scope=authority_scoped");

    t.ci_store.degraded = true;
    t.clear_audit();
    (void)t.call("list_hardware_ci_records");
    CHECK(t.domain_rows.back() == "inventory.devices.ci|failure|Inventory|fleet");
    CHECK(t.domain_details.back() == "hardware CI records (MCP) state=store unreadable");
}

// An out-of-scope id that exists and an in-scope id with no record are the
// same bytes (apart from the per-request correlation id); only the audit outcome differs.
TEST_CASE("mcp list_hardware_ci_records: an out-of-scope id and an unknown id answer identically",
          "[mcp][hardware][ci_page][security]") {
    Twin t;
    seed(t, {"in-a", "out-b"});
    t.scope = std::unordered_set<std::string>{"in-a", "in-ghost"};

    t.clear_audit();
    json hidden = t.call("list_hardware_ci_records", {{"agent_id", "out-b"}});
    const std::string hidden_row = t.domain_rows.back() + " / " + t.domain_details.back();
    t.clear_audit();
    json ghost = t.call("list_hardware_ci_records", {{"agent_id", "in-ghost"}});
    const std::string ghost_row = t.domain_rows.back() + " / " + t.domain_details.back();

    REQUIRE_FALSE(hidden.contains("error"));
    REQUIRE_FALSE(ghost.contains("error"));
    CHECK(hidden["result"] == ghost["result"]);
    CHECK(hidden["result"]["structuredContent"]["devices"].empty());
    CHECK(hidden["result"]["structuredContent"]["next_cursor"] == "");
    CHECK(hidden_row ==
          "inventory.devices.ci|denied|Agent|out-b / hardware CI records (MCP) state=agent_id outside the caller's scope");
    CHECK(ghost_row ==
          "inventory.devices.ci|success|Agent|in-ghost / hardware CI records (MCP): rows=0 scope=authority_scoped");
}

// A denied named read is still a fail-closed audit on this transport.
TEST_CASE("mcp list_hardware_ci_records: a denied named read is withheld when either audit row is dropped",
          "[mcp][hardware][ci_page][security]") {
    Twin t;
    seed(t, {"out-b"});
    t.scope = std::unordered_set<std::string>{"in-a"};
    for (const bool drop_domain : {true, false}) {
        t.clear_audit();
        t.domain_audit_ok = !drop_domain;
        t.generic_audit_ok = drop_domain;
        const json r = t.call("list_hardware_ci_records", {{"agent_id", "out-b"}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
    }
}

namespace {

authz::VisibleSet mcp_scope_of_size(std::initializer_list<const char*> real, std::size_t n) {
    std::unordered_set<std::string> ids;
    for (const char* r : real)
        ids.insert(r);
    for (int i = 0; ids.size() < n; ++i)
        ids.insert("pad-" + std::to_string(i));
    return ids;
}

} // namespace

// Kills: a `>=` ceiling, and a scope at the ceiling not reaching SQL as the full id list.
TEST_CASE("mcp list_hardware_ci_records: a scope of exactly 10000 ids is pushed into SQL and pages exactly",
          "[mcp][hardware][ci_page][ceiling]") {
    Twin t;
    seed(t, {"in-a", "out-b", "in-d"});
    t.scope = mcp_scope_of_size({"in-a", "in-d"}, 10000);
    const json r = t.call("list_hardware_ci_records", {{"limit", 1}});
    REQUIRE_FALSE(r.contains("error"));
    CHECK(record_ids(r["result"]["structuredContent"]) == std::vector<std::string>{"in-a"});
    CHECK(r["result"]["structuredContent"]["next_cursor"] != "");
    REQUIRE(t.ci_store.queries.size() == 1);
    REQUIRE(t.ci_store.queries[0].agent_ids.has_value());
    CHECK(t.ci_store.queries[0].agent_ids->size() == 10000);
}

// Kills: reading a scope above the ceiling; answering it as retryable; dropping the audit row or
// putting a count in it.
TEST_CASE("mcp list_hardware_ci_records: a scope of 10001 ids and no agent_id is a terminal -32602 with zero reads",
          "[mcp][hardware][ci_page][ceiling]") {
    Twin t;
    seed(t, {"in-a", "out-b", "in-d"});
    t.scope = mcp_scope_of_size({"in-a", "in-d"}, 10001);
    t.clear_audit();
    const json r = t.call("list_hardware_ci_records");
    REQUIRE(r.contains("error"));
    CHECK_FALSE(r.contains("result"));
    CHECK(r["error"]["code"] == mcp::kInvalidParams);
    CHECK(r["error"]["message"] ==
          "the caller's scope covers more than 10000 devices and no agent_id was given; a credential with global read has no such limit");
    CHECK(r["error"]["data"]["remediation"] == "use a credential with global read, pass agent_id, or ask an administrator to narrow the caller's scope");
    CHECK(r["error"]["data"]["retry_after_ms"].is_null()); // terminal: nothing to wait for
    // The control for the dropped-row test below: both rows persisted here, so the flag is absent.
    CHECK_FALSE(r["error"]["data"].contains("audit_persisted"));
    CHECK(t.ci_store.reads == 0);
    CHECK(r.dump().find("in-a") == std::string::npos);
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices.ci|denied|Inventory|fleet");
    CHECK(t.domain_details[0] == "hardware CI records (MCP) state=scope too wide");
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_hardware_ci_records|denied");

    // distinct from the store-degrade answer, even with a degraded store
    Twin d;
    d.scope = mcp_scope_of_size({"x"}, 10001);
    d.ci_store.degraded = true;
    const json dr = d.call("list_hardware_ci_records");
    REQUIRE(dr.contains("error"));
    CHECK(dr["error"]["code"] == mcp::kInvalidParams);
    CHECK(d.ci_store.reads == 0);
}

// The scope refusal serves nothing, so its two audit rows are best effort: when either does not
// persist the -32602 stands and the error data says audit_persisted:false. Kills: turning the
// refusal into a retryable kInternalError like a withheld page, or hiding the dropped row.
TEST_CASE("mcp list_hardware_ci_records: scope-too-wide -32602 stands, audit_persisted false, when a row is dropped",
          "[mcp][hardware][ci_page][ceiling][security]") {
    for (const bool drop_domain : {true, false}) {
        INFO((drop_domain ? "domain row dropped" : "generic row dropped"));
        Twin t;
        seed(t, {"in-a", "in-d"});
        t.scope = mcp_scope_of_size({"in-a", "in-d"}, 10001);
        t.clear_audit();
        t.domain_audit_ok = !drop_domain;
        t.generic_audit_ok = drop_domain;
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["data"]["audit_persisted"] == false);
        CHECK(t.ci_store.reads == 0);
        CHECK(r.dump().find("in-a") == std::string::npos);
    }
}

TEST_CASE("mcp list_hardware_ci_records: a scope of 10001 ids with an agent_id reads that one device by key",
          "[mcp][hardware][ci_page][ceiling]") {
    Twin t;
    seed(t, {"in-a", "out-b", "in-d"});
    t.scope = mcp_scope_of_size({"in-a", "in-d"}, 10001);

    const json ok = t.call("list_hardware_ci_records", {{"agent_id", "in-d"}});
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(record_ids(ok["result"]["structuredContent"]) == std::vector<std::string>{"in-d"});
    REQUIRE(t.ci_store.queries.size() == 1);
    CHECK(t.ci_store.queries[0].agent_id == std::optional<std::string>("in-d"));
    CHECK_FALSE(t.ci_store.queries[0].agent_ids.has_value());

    const int reads = t.ci_store.reads;
    t.clear_audit();
    const json hidden = t.call("list_hardware_ci_records", {{"agent_id", "out-b"}});
    REQUIRE_FALSE(hidden.contains("error"));
    CHECK(record_ids(hidden["result"]["structuredContent"]).empty());
    CHECK(t.ci_store.reads == reads);
    CHECK(t.domain_rows.back() == "inventory.devices.ci|denied|Agent|out-b");
}

// Kills: the MCP default staying at REST's 100 (each page lands in an agent's context) and the
// two transports sharing one default; both limits are observable as the store's limit + 1.
TEST_CASE("mcp list_hardware_ci_records: the default page is 20 rows, REST's stays 100",
          "[mcp][hardware][ci_page]") {
    Twin t;
    for (int i = 0; i < 130; ++i) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "d%03d", i);
        t.ci_store.add(std::string(buf));
    }
    t.ci_store.queries.clear();
    const json r = t.call("list_hardware_ci_records");
    REQUIRE_FALSE(r.contains("error"));
    CHECK(record_ids(r["result"]["structuredContent"]).size() == 20);
    CHECK_FALSE(r["result"]["structuredContent"]["next_cursor"].get<std::string>().empty());
    REQUIRE(t.ci_store.queries.size() == 1);
    CHECK(t.ci_store.queries[0].limit == 21);

    t.ci_store.queries.clear();
    const json rest = t.rest_data("/api/v1/hardware-ci");
    CHECK(record_ids(rest).size() == 100);
    REQUIRE(t.ci_store.queries.size() == 1);
    CHECK(t.ci_store.queries[0].limit == 101);
    // an explicit limit is honoured on both, up to 1000
    CHECK(record_ids(t.call("list_hardware_ci_records", {{"limit", 130}})["result"]["structuredContent"])
              .size() == 130);
}

// Kills: REST and MCP answering a present-but-empty agent_id differently (REST used to read the
// whole fleet where MCP refused), and either transport touching the store or auditing a page.
TEST_CASE("route and mcp agree: a present-but-empty agent_id is refused with the same words, before any read",
          "[mcp][hardware][ci_page]") {
    Twin t;
    seed(t, {"a", "b"});
    t.clear_audit();
    const int reads = t.ci_store.reads;
    auto rest = t.sink.Get("/api/v1/hardware-ci?agent_id=");
    REQUIRE(rest);
    CHECK(rest->status == 400);
    const json mcp_r = t.call("list_hardware_ci_records", {{"agent_id", ""}});
    REQUIRE(mcp_r.contains("error"));
    CHECK(mcp_r["error"]["code"] == mcp::kInvalidParams);
    const std::string expected = "agent_id must be a non-empty string when given";
    CHECK(json::parse(rest->body)["error"]["message"] == expected);
    CHECK(mcp_r["error"]["message"] == expected);
    CHECK(t.ci_store.reads == reads);
    CHECK(t.domain_rows.empty());
    CHECK_FALSE(rest->body.find("\"devices\"") != std::string::npos);
}

// A confined caller walks the same pages on both transports: the same ids, in the same order,
// with the same cursors, and nothing outside the scope on either. (The ids are chosen so the
// scope is not a prefix of the byte order.)
TEST_CASE("route and mcp agree for a confined caller: same ids, same order, same cursors, nothing hidden",
          "[mcp][hardware][ci_page][security]") {
    Twin t;
    seed(t, {"Zeta", "agent-3", "out-1", "agent-1", "out-2", "_underscore", "agent-2", "out-3"});
    t.scope = std::unordered_set<std::string>{"Zeta", "agent-3", "agent-1", "_underscore", "agent-2"};

    std::vector<std::string> mcp_seen, rest_seen;
    std::string cursor;
    for (int pages = 0; pages < 20; ++pages) {
        json args = {{"limit", 2}};
        std::string url = "/api/v1/hardware-ci?limit=2";
        if (!cursor.empty()) {
            args["cursor"] = cursor;
            url += "&cursor=" + cursor;
        }
        const json mcp_r = t.call("list_hardware_ci_records", args);
        REQUIRE_FALSE(mcp_r.contains("error"));
        const json mcp_page = mcp_r["result"]["structuredContent"];
        const json rest_page = t.rest_data(url);
        CHECK(mcp_page == rest_page); // same ids, order, next_cursor and scope_basis
        CHECK(mcp_page["scope_basis"] == "authority_scoped");
        for (const auto& id : record_ids(mcp_page))
            mcp_seen.push_back(id);
        for (const auto& id : record_ids(rest_page))
            rest_seen.push_back(id);
        cursor = mcp_page["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    const std::vector<std::string> visible = {"Zeta", "_underscore", "agent-1", "agent-2", "agent-3"};
    CHECK(mcp_seen == visible);
    CHECK(rest_seen == visible);
}

TEST_CASE("mcp list_hardware_ci_records: arguments are refused, never clamped, and a bad cursor is -32602",
          "[mcp][hardware][ci_page]") {
    Twin t;
    seed(t, {"a"});
    const std::vector<json> bad = {
        {{"limit", 0}},     {{"limit", 1001}},     {{"limit", "5"}},   {{"limit", 1.5}},
        {{"limit", INT64_MAX}}, {{"limit", static_cast<std::uint64_t>(INT64_MAX) + 1}},
        {{"limit", UINT64_MAX}}, {{"limit", INT64_MIN}}, {{"limit", -1}},
        {{"limit", nullptr}}, {{"limit", true}},   {{"agent_id", ""}}, {{"agent_id", 7}},
        {{"agent_id", "a\nb"}}, {{"cursor", 7}},   {{"cursor", std::string(2049, 'x')}},
        {{"cursor", "garbage"}},
    };
    for (const auto& args : bad) {
        INFO(args.dump());
        t.clear_audit();
        const int reads = t.ci_store.reads;
        const json r = t.call("list_hardware_ci_records", args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(t.ci_store.reads == reads); // judged before the store is read
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|denied"));
        CHECK(t.domain_rows.empty()); // nothing was served, so no served-page row
    }
    // limit at both bounds is accepted
    CHECK_FALSE(t.call("list_hardware_ci_records", {{"limit", 1}}).contains("error"));
    CHECK_FALSE(t.call("list_hardware_ci_records", {{"limit", 1000}}).contains("error"));

    // A cursor issued without a filter is refused once an agent_id is added.
    seed(t, {"b"});
    const json page = t.call("list_hardware_ci_records", {{"limit", 1}});
    const std::string cursor = page["result"]["structuredContent"]["next_cursor"];
    REQUIRE_FALSE(cursor.empty());
    const json cross = t.call("list_hardware_ci_records", {{"agent_id", "a"}, {"cursor", cursor}});
    REQUIRE(cross.contains("error"));
    CHECK(cross["error"]["code"] == mcp::kInvalidParams);
}

// Kills: the two cursor refusals drifting apart again. An over-long cursor (refused while the
// arguments are read) and one that fails to decode (refused by the page read) give ONE
// remediation and ONE audit detail, and the same A4 message. A wrongly typed cursor and the
// other argument refusals keep their own remediation and detail.
TEST_CASE("mcp list_hardware_ci_records: every refused cursor has one remediation and one audit detail",
          "[mcp][hardware][ci_page]") {
    Twin t;
    seed(t, {"a", "b"});
    const json page = t.call("list_hardware_ci_records", {{"limit", 1}});
    const std::string good = page["result"]["structuredContent"]["next_cursor"];
    REQUIRE_FALSE(good.empty());

    const std::vector<json> refused_cursors = {
        {{"cursor", std::string(2049, 'x')}},               // over-long, refused at parse time
        {{"cursor", std::string("a\0b", 3)}},               // NUL: not valid text, same refusal
        {{"cursor", std::string("a\0b", 3)}, {"agent_id", "a\nb"}}, // judged before the agent_id
        {{"cursor", "garbage"}},                            // fails to decode
        {{"agent_id", "a"}, {"cursor", good}},              // issued for another agent_id filter
    };
    for (const auto& args : refused_cursors) {
        INFO(args.dump().substr(0, 80));
        t.clear_audit();
        const json r = t.call("list_hardware_ci_records", args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["message"] == "invalid cursor; restart from the first page");
        CHECK(r["error"]["data"]["remediation"] == "omit cursor to restart from the first page");
        REQUIRE(t.generic_details.size() == 1);
        CHECK(t.generic_details.back() == "invalid arguments: cursor");
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|denied"));
        CHECK(t.domain_rows.empty());
    }

    // The other argument refusals keep "fix the argument and re-call" and their own reason.
    struct Other {
        json args;
        const char* detail;
    };
    const std::vector<Other> others = {
        {{{"limit", 0}}, "invalid arguments: limit must be between 1 and 1000"},
        {{{"agent_id", ""}}, "invalid arguments: agent_id must be a non-empty string when given"},
        {{{"agent_id", "a\nb"}}, "invalid arguments: invalid agent_id"},
        {{{"cursor", 7}}, "invalid arguments: cursor must be a JSON string"},
    };
    for (const auto& o : others) {
        INFO(o.args.dump());
        t.clear_audit();
        const json r = t.call("list_hardware_ci_records", o.args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["data"]["remediation"] == "fix the argument and re-call");
        REQUIRE(t.generic_details.size() == 1);
        CHECK(t.generic_details.back() == o.detail);
    }
}

TEST_CASE("mcp list_hardware_ci_records: if either access row does not persist the data is withheld",
          "[mcp][hardware][ci_page][security]") {
    Twin t;
    seed(t, {"a"});
    for (const bool drop_domain : {true, false}) {
        INFO((drop_domain ? "domain row dropped" : "generic row dropped"));
        t.clear_audit();
        t.domain_audit_ok = !drop_domain;
        t.generic_audit_ok = drop_domain;
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
        const std::string body = r.dump();
        CHECK(body.find("SN-a") == std::string::npos);
        CHECK(body.find("host-a") == std::string::npos);
        CHECK(body.find("audit_persisted") == std::string::npos);
        // both rows were attempted
        CHECK(has(t.domain_rows, "inventory.devices.ci|success|Inventory|fleet"));
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|success"));
    }
    t.domain_audit_ok = true;
    t.generic_audit_ok = true;
    CHECK_FALSE(t.call("list_hardware_ci_records").contains("error"));
}

TEST_CASE("mcp list_hardware_ci_records: a store degrade is a retryable error, never an empty page",
          "[mcp][hardware][ci_page]") {
    Twin t;
    seed(t, {"a"});
    t.ci_store.degraded = true;
    const json r = t.call("list_hardware_ci_records");
    REQUIRE(r.contains("error"));
    CHECK_FALSE(r.contains("result"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
    CHECK(has(t.domain_rows, "inventory.devices.ci|failure|Inventory|fleet"));
    CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|failure"));
}

TEST_CASE("mcp list_hardware_ci_records: unwired providers and a gate refusal",
          "[mcp][hardware][ci_page]") {
    {
        Twin::Opts o;
        o.wire_ci_page = false;
        Twin t(o);
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK_FALSE(r.contains("result"));
    }
    {
        Twin::Opts o;
        o.wire_audit = false;
        Twin t(o);
        seed(t, {"a"});
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error")); // a missing audit sink is unwired, not "audit off"
        CHECK(r.dump().find("SN-a") == std::string::npos);
    }
    {
        Twin t;
        seed(t, {"a"});
        t.allow_fleet_read = false;
        json params = {{"name", "list_hardware_ci_records"}, {"arguments", json::object()}};
        auto res = t.post(
            json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 3}, {"params", params}}.dump());
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(t.ci_store.reads == 0);
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows.empty());
        CHECK(t.perm_calls == 0); // fleet_read_fn alone; no second gate stacked
    }
}

// ─────────────── list_hardware_ci_records: the collation read gate (#7730) ───────────────

// Kills: the bulk MCP read served while the gate is not Trusted, a refusal that asks the store, a
// refusal that is the 5 s store-fault hint (it must be the 60 s recheck interval), and a refusal
// that is audited on one row only.
TEST_CASE("mcp list_hardware_ci_records: refused as a retryable error while the collation gate is not Trusted",
          "[mcp][hardware][ci_page][collation_gate]") {
    for (const auto refused : {pg::CollationGate::Mismatch, pg::CollationGate::Unproven}) {
        Twin t;
        seed(t, {"a", "b"});
        t.ci_gate.store(refused);
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"] == 60000);
        const std::string msg = r["error"]["message"].get<std::string>();
        CHECK(msg.find("collation version") != std::string::npos);
        CHECK(msg.find("server-admin.md") != std::string::npos);
        CHECK(r["error"]["data"]["remediation"].get<std::string>().find("restart the walk from the first page") != std::string::npos);
        CHECK(r.dump().find("SN-a") == std::string::npos);
        CHECK(t.ci_store.reads == 0);
        CHECK(has(t.domain_rows, "inventory.devices.ci|failure|Inventory|fleet"));
        CHECK(t.domain_details.back() == "hardware CI records (MCP) state=collation ordering unverified");
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|failure"));
    }
}

TEST_CASE("mcp list_hardware_ci_records: serves under a Trusted gate, and with no gate wired",
          "[mcp][hardware][ci_page][collation_gate]") {
    {
        Twin t;
        seed(t, {"a"});
        t.ci_gate.store(pg::CollationGate::Mismatch);
        CHECK(t.call("list_hardware_ci_records").contains("error"));
        t.ci_gate.store(pg::CollationGate::Trusted);
        const json ok = t.call("list_hardware_ci_records");
        REQUIRE_FALSE(ok.contains("error"));
        CHECK(ok["result"]["structuredContent"]["devices"].size() == 1);
    }
    {
        Twin::Opts o;
        o.wire_ci_gate = false;
        Twin t(o);
        seed(t, {"a"});
        t.ci_gate.store(pg::CollationGate::Mismatch); // not wired, so never consulted
        CHECK_FALSE(t.call("list_hardware_ci_records").contains("error"));
    }
}

TEST_CASE("mcp list_hardware_ci_records: the description names the read-capacity refusal and its hint",
          "[mcp][hardware][ci_page][bulk_read_slots]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const std::string d = tool_entry(json::parse(res->body), "list_hardware_ci_records")["description"];
    CHECK(d.find("Read one page at a time") != std::string::npos);
    CHECK(d.find("retry_after_ms 2000") != std::string::npos);
    // the cap limits connections, not rows: the description must not suggest it bounds the read
    CHECK(d.find("does not limit how many rows a read fetches") != std::string::npos);
    CHECK(d.find("a call with agent_id never waits for or is refused on that limit") != std::string::npos);
}

TEST_CASE("mcp list_hardware_ci_records: the description names the refusal and its hint",
          "[mcp][hardware][ci_page][collation_gate]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const std::string d = tool_entry(json::parse(res->body), "list_hardware_ci_records")["description"];
    CHECK(d.find("retry_after_ms 60000") != std::string::npos);
    CHECK(d.find("collation") != std::string::npos);
    // After a refusal the walk restarts from the first page (the old cursor is not resumed), and
    // the confirm read is refused too (ER-1 / UP-1 / CI-7).
    CHECK(d.find("RESTART the walk from the first page") != std::string::npos);
    CHECK(d.find("the agent_id confirm read is refused with the same error") != std::string::npos);
}

// ───────────────── the bulk-read concurrency cap (#7949) and the audit-outage bound (#7951) ─────────

namespace {

Twin::Opts capped(int cap) {
    Twin::Opts o;
    o.ci_slot_cap = cap;
    return o;
}

// The busy refusal's wire facts, the same on both transports (the failure table pins them in
// test_bulk_ci_page_model.cpp; these assert what each transport actually sends).
constexpr const char* kBusyMessage = "hardware CI bulk read capacity in use; retry after the hint";

// One burst of `n` concurrent calls through `send`, released together. `in_flight` is the fake
// store's own count of reads running at once; the caller reads `peak` afterwards.
struct InFlight {
    std::atomic<int> now{0};
    std::atomic<int> peak{0};
    std::mutex store_mu; // the fake store is not thread-safe
    std::atomic<int> reads_served{0};
};

void install_counting_hook(Twin& t, InFlight& f, std::chrono::milliseconds hold) {
    t.ci_read_hook = [&t, &f, hold](const DeviceCiKeysetQuery& q) {
        const int cur = f.now.fetch_add(1) + 1;
        int seen = f.peak.load();
        while (cur > seen && !f.peak.compare_exchange_weak(seen, cur)) {
        }
        std::this_thread::sleep_for(hold);
        std::expected<std::vector<DeviceCiRecord>, CiReadError> rows{std::vector<DeviceCiRecord>{}};
        {
            std::lock_guard lk(f.store_mu);
            rows = t.ci_store.read(q);
        }
        f.reads_served.fetch_add(1);
        f.now.fetch_sub(1);
        return rows;
    };
}

template <class Send>
std::vector<std::string> burst(int n, Send send) {
    std::vector<std::string> out(static_cast<std::size_t>(n));
    std::atomic<int> thread_failures{0};
    {
        std::latch go{n};
        std::vector<std::thread> threads;
        threads.reserve(static_cast<std::size_t>(n));
        int started = 0;
        // Declared after `threads`, so it runs first on every exit path (including a failed
        // thread start): release the latch for the threads that never started, then join.
        struct JoinGuard {
            std::latch& go;
            std::vector<std::thread>& threads;
            const int& started;
            int n;
            ~JoinGuard() {
                go.count_down(n - started);
                for (auto& th : threads)
                    if (th.joinable())
                        th.join();
            }
        } guard{go, threads, started, n};
        for (int i = 0; i < n; ++i) {
            threads.emplace_back([&, i] {
                // No Catch2 assertion off the test thread: a throw becomes a marker body and a
                // counter that the caller's thread checks after the join.
                try {
                    go.arrive_and_wait();
                    out[static_cast<std::size_t>(i)] = send();
                } catch (...) {
                    out[static_cast<std::size_t>(i)] = "<burst thread threw>";
                    thread_failures.fetch_add(1);
                }
            });
            ++started;
        }
    }
    CHECK(thread_failures.load() == 0);
    return out;
}

} // namespace

TEST_CASE("bulk read cap: a saturated cap is a retryable 503 with Retry-After on REST, reads nothing and "
          "writes no audit row",
          "[hardware][route][rest][ci_page][bulk_read_slots]") {
    Twin t(capped(1));
    seed(t, {"a", "b"});
    auto held = t.ci_slots->try_acquire(); // a walk holds the only slot
    REQUIRE(held.has_value());

    auto res = t.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->get_header_value("Cache-Control") != "no-store"); // nothing served
    CHECK(res->has_header("X-Correlation-Id"));
    const auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("data"));
    CHECK(body["error"]["code"] == 503);
    CHECK(body["error"]["retry_after_ms"] == 2000);
    CHECK(body["error"]["message"] == kBusyMessage);
    CHECK(body["error"]["remediation"].get<std::string>().find("one page at a time") != std::string::npos);
    CHECK(res->body.find("SN-a") == std::string::npos);
    CHECK(t.ci_store.reads == 0);
    // Nothing was read or served, so nothing is audited: a busy refusal writes no row on either
    // transport (see the MCP test).
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty());
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    REQUIRE(t.busy_seen.size() == 1);
    CHECK(t.busy_seen[0] == hardware_ci_page::Surface::kRest);

    // Even with the audit sink down the answer is the same busy 503: no row is attempted.
    t.domain_audit_ok = false;
    res = t.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK(t.domain_rows.empty());

    // The slot frees: the same request serves, and the slot is back afterwards.
    held.reset();
    t.domain_audit_ok = true;
    res = t.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("bulk read cap: a saturated cap is a retryable MCP error with the same hint and writes no "
          "audit row",
          "[mcp][hardware][ci_page][bulk_read_slots]") {
    Twin t(capped(1));
    seed(t, {"a", "b"});
    auto held = t.ci_slots->try_acquire();
    REQUIRE(held.has_value());

    const json r = t.call("list_hardware_ci_records");
    REQUIRE(r.contains("error"));
    CHECK_FALSE(r.contains("result"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["data"]["retry_after_ms"] == 2000);
    CHECK(r["error"]["message"] == kBusyMessage);
    CHECK(r["error"]["data"]["remediation"].get<std::string>().find("one page at a time") !=
          std::string::npos);
    CHECK(r.dump().find("SN-a") == std::string::npos);
    CHECK(t.ci_store.reads == 0);
    // Nothing was read or served, so no row on either transport: a busy refusal must not be an
    // audit writer outside the cap (#7951).
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty());
    REQUIRE(t.busy_seen.size() == 1);
    CHECK(t.busy_seen[0] == hardware_ci_page::Surface::kMcp);
    CHECK(r.dump().find("audit_persisted") == std::string::npos); // nothing was meant to persist

    held.reset();
    const json ok = t.call("list_hardware_ci_records");
    CHECK_FALSE(ok.contains("error"));
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("bulk read cap: a flood of busy refusals writes no audit rows on either transport",
          "[hardware][ci_page][bulk_read_slots]") {
    Twin t(capped(1));
    seed(t, {"a"});
    auto held = t.ci_slots->try_acquire();
    REQUIRE(held.has_value());
    constexpr int kN = 25;
    for (int i = 0; i < kN; ++i) {
        CHECK(t.sink.Get("/api/v1/hardware-ci")->status == 503);
        CHECK(t.call("list_hardware_ci_records").contains("error"));
    }
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty()); // a busy refusal writes no row on either transport
    CHECK(t.ci_store.reads == 0);
    CHECK(std::count(t.busy_seen.begin(), t.busy_seen.end(), hardware_ci_page::Surface::kRest) == kN);
    CHECK(std::count(t.busy_seen.begin(), t.busy_seen.end(), hardware_ci_page::Surface::kMcp) == kN);
}

TEST_CASE("bulk read cap: a point read (agent_id) is served while the cap is full, on both transports",
          "[hardware][route][mcp][ci_page][bulk_read_slots]") {
    Twin t(capped(1));
    seed(t, {"a", "b"});
    auto held = t.ci_slots->try_acquire();
    REQUIRE(held.has_value());

    auto res = t.sink.Get("/api/v1/hardware-ci?agent_id=b");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(record_ids(json::parse(res->body)["data"]) == std::vector<std::string>{"b"});

    const json r = t.call("list_hardware_ci_records", {{"agent_id", "b"}});
    REQUIRE_FALSE(r.contains("error"));
    CHECK(record_ids(r["result"]["structuredContent"]) == std::vector<std::string>{"b"});

    CHECK(t.busy_seen.empty());
    CHECK(t.ci_slots->in_use() == 1); // still only the test's own slot
    // while a bulk read of the same instance is refused
    CHECK(t.sink.Get("/api/v1/hardware-ci")->status == 503);
}

TEST_CASE("bulk read cap: REST and MCP draw on the one shared slot object",
          "[hardware][route][mcp][ci_page][bulk_read_slots]") {
    Twin t(capped(1));
    seed(t, {"a"});
    // A REST read that is parked inside the store holds the only slot; an MCP bulk read meanwhile
    // is refused as busy (one cap across both transports, not one each).
    std::atomic<bool> parked{false};
    std::atomic<bool> release{false};
    t.ci_read_hook = [&](const DeviceCiKeysetQuery& q) {
        // Only the FIRST read parks: if the two transports did not share one slot object, the MCP
        // read would reach the store too, pass straight through here and fail the REQUIRE below
        // instead of hanging on a release that has not been given yet.
        if (!parked.exchange(true)) {
            while (!release.load())
                std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        return t.ci_store.read(q);
    };
    std::unique_ptr<httplib::Response> rest_res;
    std::thread rest([&] { rest_res = t.sink.Get("/api/v1/hardware-ci"); });
    // Release the parked read and join on every path (a failing REQUIRE below must not leave a
    // joinable std::thread to terminate the process).
    struct Guard {
        std::atomic<bool>& release;
        std::thread& th;
        ~Guard() {
            release = true;
            if (th.joinable())
                th.join();
        }
    } guard{release, rest};
    bool parked_in_time = true;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (!parked.load()) {
        if (std::chrono::steady_clock::now() > deadline) {
            parked_in_time = false;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    REQUIRE(parked_in_time);
    const json mcp_busy = t.call("list_hardware_ci_records");
    release = true;
    rest.join();
    REQUIRE(mcp_busy.contains("error"));
    CHECK(mcp_busy["error"]["data"]["retry_after_ms"] == 2000);
    REQUIRE(rest_res);
    CHECK(rest_res->status == 200);
    CHECK(t.ci_slots->in_use() == 0);
}

// #7951. The route reads BEFORE it writes its access row, so while the audit store is down every
// request still performs its read and discards the page. The cap bounds how many such reads run at
// once; the fail-closed answer is unchanged. A CONCURRENCY bound only: retries are not rate
// limited, so the number of reads over time is unbounded.
TEST_CASE("audit outage: concurrent bulk reads on REST never exceed the cap, serve no row, and stay "
          "the retryable fail-closed 503",
          "[hardware][route][rest][ci_page][bulk_read_slots][security]") {
    constexpr int kCap = 2;
    constexpr int kBurst = 12;
    const auto hold = std::chrono::milliseconds{50};
    Twin t(capped(kCap));
    seed(t, {"a", "b", "c"});
    t.domain_audit_ok = false; // the audit store is down
    InFlight f;
    install_counting_hook(t, f, hold);

    const auto bodies = burst(kBurst, [&] {
        auto res = t.sink.Get("/api/v1/hardware-ci");
        if (!res)
            return std::string{"<null response>"};
        std::string s = std::to_string(res->status) + "|" + res->get_header_value("Sec-Audit-Failed") +
                        "|" + res->get_header_value("Retry-After") + "|" + res->body;
        return s;
    });

    CHECK(f.peak.load() >= 1);
    CHECK(f.peak.load() <= kCap); // the bound: at most `cap` reads in the store at any instant
    int audit_failed = 0;
    int busy = 0;
    for (const auto& b : bodies) {
        INFO(b);
        CHECK(b.rfind("503|", 0) == 0); // never a 200, never an empty page
        CHECK(b.find("SN-a") == std::string::npos);
        CHECK(b.find("\"data\"") == std::string::npos); // zero rows served
        if (b.find("|true|") != std::string::npos) {     // read ran, row dropped: fail closed
            ++audit_failed;
            CHECK(b.find("\"retry_after_ms\":5000") != std::string::npos);
        } else {                                         // refused before any read
            ++busy;
            CHECK(b.find("|2|") != std::string::npos);
            CHECK(b.find("\"retry_after_ms\":2000") != std::string::npos);
        }
    }
    CHECK(audit_failed >= 1);
    CHECK(audit_failed + busy == kBurst);
    // every read that ran is one the cap admitted; it ran, then its row was dropped
    CHECK(f.reads_served.load() == audit_failed);
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("audit outage: concurrent bulk reads on MCP never exceed the cap, serve no row, and stay "
          "the retryable audit-withheld error",
          "[mcp][hardware][ci_page][bulk_read_slots][security]") {
    constexpr int kCap = 2;
    constexpr int kBurst = 12;
    const auto hold = std::chrono::milliseconds{50};
    Twin t(capped(kCap));
    seed(t, {"a", "b", "c"});
    t.domain_audit_ok = false;
    t.generic_audit_ok = false;
    InFlight f;
    install_counting_hook(t, f, hold);

    const std::string call_body =
        json{{"jsonrpc", "2.0"},
             {"method", "tools/call"},
             {"id", 7},
             {"params", {{"name", "list_hardware_ci_records"}, {"arguments", json::object()}}}}
            .dump();
    const auto bodies = burst(kBurst, [&] {
        auto res = t.post(call_body);
        return res ? res->body : std::string{"<null response>"};
    });

    CHECK(f.peak.load() >= 1);
    CHECK(f.peak.load() <= kCap);
    int withheld = 0;
    int busy = 0;
    for (const auto& b : bodies) {
        INFO(b);
        const json r = json::parse(b);
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result")); // zero rows served
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(b.find("SN-a") == std::string::npos);
        const auto retry = r["error"]["data"]["retry_after_ms"].get<int>();
        if (r["error"]["message"] == kBusyMessage) {
            ++busy;
            CHECK(retry == 2000);
        } else {
            ++withheld;
            CHECK(r["error"]["message"] == "audit subsystem unavailable, request not served");
            CHECK(retry == mcp::kMcpStoreFaultRetryMs);
        }
    }
    CHECK(withheld >= 1);
    CHECK(withheld + busy == kBurst);
    CHECK(f.reads_served.load() == withheld);
    CHECK(t.ci_slots->in_use() == 0);
}

// The control for the two tests above: the same burst with no cap reads far past the cap, so the
// peak the bound tests assert is a measurement that can fail, not a constant.
TEST_CASE("audit outage [control]: with no cap the same burst reads concurrently past the bound",
          "[hardware][route][rest][ci_page][bulk_read_slots]") {
    Twin t; // no slots wired
    seed(t, {"a"});
    t.domain_audit_ok = false;
    InFlight f;
    install_counting_hook(t, f, std::chrono::milliseconds{150});
    (void)burst(12, [&] {
        auto res = t.sink.Get("/api/v1/hardware-ci");
        return res ? std::to_string(res->status) : std::string{"<null response>"};
    });
    CHECK(f.peak.load() > 2);
}

// ───────────────── the byte bound per page (#7950) ─────────────────────────────────────────────────

namespace {

using yuzu::server::test::make_worst_case_ci_record;

std::string wide_id(int i) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "dev-%05d", i);
    return buf;
}

void seed_worst_case(Twin& t, int n, char fill) {
    for (int i = 0; i < n; ++i)
        t.ci_store.add(make_worst_case_ci_record(wide_id(i), fill));
}

// The documented per-surface body maxima (user manual, OpenAPI): REST is the row budget plus a few
// KB of framing (array separators, envelope, cursor); MCP emits the payload twice (as the text
// copy, escaped, and as structuredContent), the text copy at most twice the payload, so three times
// the row budget plus the same framing.
constexpr std::size_t kFramingSlack = 8 * 1024;
constexpr std::size_t kRestBodyMax = hardware_ci_page::kRestRowBudgetBytes + kFramingSlack;
constexpr std::size_t kMcpBodyMax = 3 * hardware_ci_page::kMcpRowBudgetBytes + kFramingSlack;

// Walks the REST route to the end at limit=1000, asserting the bound on every real body; returns
// the ids served and leaves the audit details of every page in `details`.
std::vector<std::string> rest_walk(Twin& t, std::vector<std::size_t>& sizes,
                                   std::vector<bool>& capped, std::vector<std::size_t>& counts) {
    std::vector<std::string> served;
    std::string cursor;
    for (int pages = 0; pages < 200; ++pages) {
        std::string url = "/api/v1/hardware-ci?limit=1000";
        if (!cursor.empty())
            url += "&cursor=" + cursor;
        auto res = t.sink.Get(url);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        sizes.push_back(res->body.size());
        const json data = json::parse(res->body)["data"];
        capped.push_back(data.contains("page_bytes_capped"));
        counts.push_back(data["devices"].size());
        for (const auto& id : record_ids(data))
            served.push_back(id);
        cursor = data["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    return served;
}

std::vector<std::string> mcp_walk(Twin& t, std::vector<std::size_t>& sizes, std::vector<bool>& capped,
                                  std::vector<std::size_t>& counts) {
    std::vector<std::string> served;
    std::string cursor;
    for (int pages = 0; pages < 200; ++pages) {
        json args = {{"limit", 1000}};
        if (!cursor.empty())
            args["cursor"] = cursor;
        json params = {{"name", "list_hardware_ci_records"}, {"arguments", args}};
        auto res = t.post(json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 7},
                               {"params", params}}.dump());
        REQUIRE(res);
        sizes.push_back(res->body.size());
        const json r = json::parse(res->body);
        REQUIRE_FALSE(r.contains("error"));
        const json& data = r["result"]["structuredContent"];
        capped.push_back(data.contains("page_bytes_capped"));
        counts.push_back(data["devices"].size());
        for (const auto& id : record_ids(data))
            served.push_back(id);
        cursor = data["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    return served;
}

std::vector<std::string> expected_ids(int n) {
    std::vector<std::string> v;
    for (int i = 0; i < n; ++i)
        v.push_back(wide_id(i));
    return v;
}

} // namespace

TEST_CASE("byte bound: REST pages of worst-case rows stay within the documented body maximum and walk "
          "every row once",
          "[hardware][route][rest][ci_page][bytes]") {
    for (const char fill : {'\x01', '"'}) {
        INFO("fill " << static_cast<int>(fill));
        Twin t;
        constexpr int kRows = 70;
        seed_worst_case(t, kRows, fill);
        std::vector<std::size_t> sizes, counts;
        std::vector<bool> capped;
        t.clear_audit();
        const auto served = rest_walk(t, sizes, capped, counts);
        CHECK(served == expected_ids(kRows)); // every seeded row, once, in order
        REQUIRE(sizes.size() > 1);            // the budget, not limit, ended the pages
        for (std::size_t i = 0; i < sizes.size(); ++i) {
            CHECK(sizes[i] <= kRestBodyMax);
            const bool last = i + 1 == sizes.size();
            CHECK(capped[i] == !last); // limit is 1000: only the byte bound can cut a page
            CHECK(counts[i] >= 1);
            // The audit detail agrees with what was served (rows= is the SERVED count), and
            // carries byte_capped=1 exactly when the body says page_bytes_capped.
            REQUIRE(t.domain_details.size() == sizes.size());
            const std::string expect =
                "hardware CI records (REST): rows=" + std::to_string(counts[i]) +
                (i == 0 ? "" : " page=continuation") + " scope=fleet" + (capped[i] ? " byte_capped=1" : "");
            CHECK(t.domain_details[i] == expect);
        }
        CHECK(sizes.front() > hardware_ci_page::kRestRowBudgetBytes / 2); // a real page, not a stub
    }
}

TEST_CASE("byte bound: MCP pages of worst-case rows stay within the documented body maximum and walk "
          "every row once",
          "[mcp][hardware][ci_page][bytes]") {
    for (const char fill : {'\x01', '"'}) {
        INFO("fill " << static_cast<int>(fill));
        Twin t;
        constexpr int kRows = 70;
        seed_worst_case(t, kRows, fill);
        std::vector<std::size_t> sizes, counts;
        std::vector<bool> capped;
        t.clear_audit();
        const auto served = mcp_walk(t, sizes, capped, counts);
        CHECK(served == expected_ids(kRows));
        REQUIRE(sizes.size() > 1);
        for (std::size_t i = 0; i < sizes.size(); ++i) {
            CHECK(sizes[i] <= kMcpBodyMax);
            const bool last = i + 1 == sizes.size();
            CHECK(capped[i] == !last);
            CHECK(counts[i] >= 1);
            REQUIRE(t.domain_details.size() == sizes.size());
            const std::string expect =
                "hardware CI records (MCP): rows=" + std::to_string(counts[i]) +
                (i == 0 ? "" : " page=continuation") + " scope=fleet" + (capped[i] ? " byte_capped=1" : "");
            CHECK(t.domain_details[i] == expect);
            CHECK(t.generic_details[i] == expect); // the same text on both rows
        }
        // The documented maximum is not vacuous: the double emission really does exceed the row
        // budget on the wire, so the body bound has to be stated per surface.
        CHECK(sizes.front() > hardware_ci_page::kMcpRowBudgetBytes);
    }
}

// The two surfaces share ONE cut and differ only in the budget: the same store gives REST more
// rows per page than MCP, and neither serves a row the other would not.
TEST_CASE("byte bound: REST and MCP cut the same store at their own budgets",
          "[hardware][route][mcp][ci_page][bytes]") {
    Twin t;
    seed_worst_case(t, 70, '\x01');
    std::vector<std::size_t> rs, rc, ms, mc;
    std::vector<bool> rcap, mcap;
    const auto rest_ids = rest_walk(t, rs, rcap, rc);
    const auto mcp_ids = mcp_walk(t, ms, mcap, mc);
    CHECK(rest_ids == mcp_ids);
    CHECK(rc.front() > mc.front());
    CHECK(rc.size() < mc.size());
}

// A walk that is not byte-bound is byte-for-byte what it was: no marker, no audit suffix.
TEST_CASE("byte bound: a page the budget does not touch carries no page_bytes_capped and no audit suffix",
          "[hardware][route][mcp][ci_page][bytes]") {
    Twin t;
    seed(t, {"a", "b", "c"});
    t.clear_audit();
    const json rest = t.rest_data("/api/v1/hardware-ci?limit=2");
    CHECK_FALSE(rest.contains("page_bytes_capped"));
    CHECK(rest.size() == 3); // devices, next_cursor, next_changed_since
    const json mcp = t.call("list_hardware_ci_records", {{"limit", 2}});
    CHECK_FALSE(mcp["result"]["structuredContent"].contains("page_bytes_capped"));
    REQUIRE(t.domain_details.size() == 2);
    CHECK(t.domain_details[0] == "hardware CI records (REST): rows=2 scope=fleet");
    CHECK(t.domain_details[1] == "hardware CI records (MCP): rows=2 scope=fleet");
}

TEST_CASE("byte bound: the published schemas and descriptions name page_bytes_capped",
          "[mcp][hardware][ci_page][bytes]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json& tool = tool_entry(listed, "list_hardware_ci_records");
    const auto& props = tool["outputSchema"]["properties"];
    REQUIRE(props.contains("page_bytes_capped"));
    CHECK(props["page_bytes_capped"]["type"] == "boolean");
    CHECK_FALSE(tool["outputSchema"]["required"].dump().find("page_bytes_capped") != std::string::npos);
    const std::string d = tool["description"];
    CHECK(d.find("page_bytes_capped") != std::string::npos);
    CHECK(d.find("1 MiB") != std::string::npos);
    CHECK(d.find("a short page never means the walk is done") != std::string::npos);
}

// ───────────────── the slot is held through the access-audit writes (#7951) ─────────────────────

TEST_CASE("bulk read cap: REST holds the slot through the audit write and holds none after the handler returns",
          "[hardware][route][rest][ci_page][bulk_read_slots]") {
    Twin t(capped(2));
    seed(t, {"a", "b"});
    int in_use_during_audit = -1;
    t.on_domain_audit = [&] { in_use_during_audit = t.ci_slots->in_use(); };
    const auto res = t.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(in_use_during_audit == 1); // the read finished, its audit write still counts against the cap
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("bulk read cap: MCP holds the slot through both audit rows and frees it after them",
          "[mcp][hardware][ci_page][bulk_read_slots]") {
    Twin t(capped(2));
    seed(t, {"a", "b"});
    int in_use_domain = -1;
    int in_use_generic = -1;
    t.on_domain_audit = [&] { in_use_domain = t.ci_slots->in_use(); };
    t.on_generic_audit = [&] { in_use_generic = t.ci_slots->in_use(); };
    const json r = t.call("list_hardware_ci_records");
    REQUIRE(r.contains("result"));
    CHECK(in_use_domain == 1);
    CHECK(in_use_generic == 1);
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("bulk read cap: a point read holds no slot during its audit write",
          "[hardware][route][rest][ci_page][bulk_read_slots]") {
    Twin t(capped(2));
    seed(t, {"a", "b"});
    int in_use_during_audit = -1;
    t.on_domain_audit = [&] { in_use_during_audit = t.ci_slots->in_use(); };
    const auto res = t.sink.Get("/api/v1/hardware-ci?agent_id=a");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(in_use_during_audit == 0);
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("audit outage: a stalled audit write holds its slot, so the cap refuses the rest on REST",
          "[hardware][route][rest][ci_page][bulk_read_slots][security]") {
    // One slot. The first read's audit write blocks (a locked audit table): while it does, a second
    // bulk read is refused as busy instead of starting another read and another audit write.
    Twin t(capped(1));
    seed(t, {"a", "b"});
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool audit_entered = false;
    bool let_go = false;
    t.on_domain_audit = [&] {
        std::unique_lock lk(gate_mu);
        audit_entered = true;
        gate_cv.notify_all();
        gate_cv.wait_for(lk, std::chrono::seconds{10}, [&] { return let_go; });
    };
    std::atomic<int> first_status{0};
    std::thread first([&] {
        const auto r = t.sink.Get("/api/v1/hardware-ci");
        first_status = r ? r->status : -1;
    });
    // Release the stalled audit write and join on every exit path, so a failed REQUIRE below cannot
    // leave a joinable thread behind.
    struct Finish {
        std::mutex& mu;
        std::condition_variable& cv;
        bool& go;
        std::thread& th;
        ~Finish() {
            {
                std::lock_guard lk(mu);
                go = true;
            }
            cv.notify_all();
            if (th.joinable())
                th.join();
        }
    } finish{gate_mu, gate_cv, let_go, first};
    {
        std::unique_lock lk(gate_mu);
        REQUIRE(gate_cv.wait_for(lk, std::chrono::seconds{10}, [&] { return audit_entered; }));
    }
    CHECK(t.ci_slots->in_use() == 1); // the read is done; the stalled audit write holds the slot
    const int reads_before = t.ci_store.reads;
    const auto second = t.sink.Get("/api/v1/hardware-ci");
    REQUIRE(second);
    CHECK(second->status == 503);
    CHECK(second->get_header_value("Retry-After") == "2");
    CHECK(t.ci_store.reads == reads_before); // refused before any read
    // (the second request's own audit hook never runs: a busy refusal writes no REST row)
}

// ───────────── the real handlers against a really locked audit table (#7951, residual 14) ─────────
//
// The Postgres cases in test_hardware_ci_read_cap_pg.cpp drive `read_page` and `AuditStore::log`
// directly. These run the REAL REST and MCP handlers through the Twin, with the domain audit sink
// writing a real row to a real AuditStore on a pool of 1, 2 or 4 connections while a session
// outside the pool holds ACCESS EXCLUSIVE on the audit table. Pool 2 uses the derived default cap
// (1); pool 4 uses the largest explicit cap the boot rule allows (2); pool 1 has cap 1.
//
// What the pool size changes, asserted by name: at pool 4 (cap 2) and pool 2 (cap 1) at least one
// connection stays free for authorization; at pool 1 (cap 1, the whole pool) it does not, which is
// the documented residual ("the cap is not a reserve"). Needs YUZU_TEST_POSTGRES_DSN (SKIPs without).

namespace {

yuzu::test::PgTestTemplate handler_lock_tpl{"hwci_handler_audit_lock", [](const std::string& dsn) {
    pg::PgPool pool{{.conninfo = dsn, .size = 2}};
    RbacStore rbac{pool};
    AuditStore audit{pool};
    if (!rbac.is_open() || !audit.is_open())
        throw std::runtime_error("hwci handler audit lock template: a store failed to migrate");
}};

AuditEvent handler_audit_row() {
    AuditEvent e;
    e.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count();
    e.principal = "tester";
    e.action = "inventory.devices.ci";
    e.target_type = "Inventory";
    e.target_id = "fleet";
    e.detail = "hardware CI records: rows=2 scope=fleet";
    e.result = "success";
    return e;
}

struct HandlerLockRun {
    int waiting{0};     // audit INSERTs the server reports ungranted on the locked table
    int busy{0};        // calls refused as busy while the lock was held
    int served{0};      // calls answered normally once the lock was released
    int rows_written{0};
    bool authz_ok{false};
    std::string authz_error; // the rbac read's error text when it failed
    int in_use_during{-1};
};

enum class Transport { kRest, kMcp };

HandlerLockRun run_handler_burst(const std::string& dsn, int pool_size, int cap, Transport transport) {
    pg::PgPool pool{{.conninfo = dsn, .size = static_cast<std::size_t>(pool_size)}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    AuditStore audit{pool};
    REQUIRE(rbac.is_open());
    REQUIRE(audit.is_open());

    Twin t(capped(cap));
    seed(t, {"a", "b"});
    std::atomic<int> rows_written{0};
    // The fake store is not thread-safe and two workers are admitted at cap 2: serialise its read.
    t.ci_read_hook = [&](const DeviceCiKeysetQuery& q) {
        std::lock_guard lk(t.mu);
        return t.ci_store.read(q);
    };
    // The handler's own audit sink writes a real row. Domain row only: the first write is the one
    // that parks on the lock, so it is the one that matters for the pool.
    t.on_domain_audit = [&] {
        if (audit.log(handler_audit_row()))
            rows_written.fetch_add(1);
    };

    pg::PgConn locker{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() == PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(), "LOCK TABLE audit_store.audit_events IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    bool locked = true;
    auto unlock = [&] {
        if (locked) {
            (void)pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{});
            locked = false;
        }
    };

    const std::string call_body =
        json{{"jsonrpc", "2.0"},
             {"method", "tools/call"},
             {"id", 7},
             {"params", {{"name", "list_hardware_ci_records"}, {"arguments", json::object()}}}}
            .dump();
    const int burst = cap + 2; // always a surplus beyond the cap
    std::atomic<int> busy{0}, served{0}, failed{0};
    std::vector<std::thread> threads;
    // Declared after `threads`, the atomics and the Twin: on any exit path the lock is released first
    // (the stalled INSERTs then finish), then every thread is joined.
    struct Cleanup {
        std::function<void()> unlock;
        std::vector<std::thread>& threads;
        ~Cleanup() {
            unlock();
            for (auto& th : threads)
                if (th.joinable())
                    th.join();
        }
    } cleanup{unlock, threads};

    for (int i = 0; i < burst; ++i)
        threads.emplace_back([&] {
            bool is_busy = false;
            bool is_ok = false;
            if (transport == Transport::kRest) {
                const auto res = t.sink.Get("/api/v1/hardware-ci");
                is_busy = res && res->status == 503 && res->get_header_value("Retry-After") == "2";
                is_ok = res && res->status == 200;
            } else {
                // post(), not call(): call() uses REQUIRE, which is not safe off the test thread.
                const auto res = t.post(call_body);
                const json r = res ? json::parse(res->body, nullptr, false) : json();
                is_busy = r.is_object() && r.contains("error") && r["error"].is_object() &&
                          r["error"].value("message", "") == kBusyMessage;
                is_ok = r.is_object() && r.contains("result");
            }
            // served = answered normally; anything else that is not busy is a failure, not a serve.
            (is_busy ? busy : (is_ok ? served : failed)).fetch_add(1);
        });

    // Every surplus call is refused promptly; the `cap` admitted ones are parked in their audit write.
    const auto settle = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (busy.load() < burst - cap && std::chrono::steady_clock::now() < settle)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    HandlerLockRun out;
    int waiting = 0;
    const auto lock_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < lock_deadline) {
        auto r = pg::exec_params(
            locker.get(),
            "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE NOT l.granted AND n.nspname = 'audit_store' AND c.relname = 'audit_events' "
            "AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            std::vector<std::string>{});
        if (r.status() == PGRES_TUPLES_OK && PQntuples(r.get()) == 1)
            waiting = std::atoi(PQgetvalue(r.get(), 0, 0));
        if (waiting >= cap)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    out.waiting = waiting;
    out.busy = busy.load();
    out.in_use_during = t.ci_slots->in_use();
    {
        const auto authz = rbac.user_rbac_group_names_checked("tester");
        out.authz_ok = authz.has_value();
        if (!authz)
            out.authz_error = authz.error();
    }

    unlock();
    for (auto& th : threads)
        th.join();
    out.served = served.load();
    CHECK(failed.load() == 0); // no admitted call may fail for another reason
    out.rows_written = rows_written.load();
    CHECK(t.ci_slots->in_use() == 0);
    return out;
}

} // namespace

TEST_CASE("audit lock, real handlers: pool 4 / cap 2 parks exactly the cap and authorization keeps a connection",
          "[pg][hardware][ci_page][bulk_read_slots][slow]") {
    YUZU_REQUIRE_PG_DB_TPL(db_, handler_lock_tpl);
    const auto resolved = resolve_bulk_read_cap(2, 4); // the largest explicit cap the boot rule admits at pool 4
    REQUIRE(resolved.has_value());
    REQUIRE(resolved->cap == 2);
    for (const auto transport : {Transport::kRest, Transport::kMcp}) {
        INFO((transport == Transport::kRest ? "REST" : "MCP"));
        const auto r = run_handler_burst(db_.dsn(), /*pool=*/4, resolved->cap, transport);
        CHECK(r.waiting == 2); // the handlers' writers really are parked on the lock
        CHECK(r.busy == 2);    // the surplus was refused: no read, no audit write
        CHECK(r.in_use_during == 2);
        CHECK(r.authz_ok);
        CHECK(r.served == 2);
        CHECK(r.rows_written == 2); // the parked writes complete once the lock is released
    }
}

TEST_CASE("audit lock, real handlers: pool 2 / cap 1 (the derived default) leaves the other connection free",
          "[pg][hardware][ci_page][bulk_read_slots][slow]") {
    YUZU_REQUIRE_PG_DB_TPL(db_, handler_lock_tpl);
    const auto resolved = resolve_bulk_read_cap(kBulkReadCapUnset, 2);
    REQUIRE(resolved.has_value());
    REQUIRE(resolved->cap == 1);
    for (const auto transport : {Transport::kRest, Transport::kMcp}) {
        INFO((transport == Transport::kRest ? "REST" : "MCP"));
        const auto r = run_handler_burst(db_.dsn(), /*pool=*/2, resolved->cap, transport);
        CHECK(r.waiting == 1);
        CHECK(r.busy == 2);
        CHECK(r.authz_ok); // one connection parked in the audit INSERT, one left
        CHECK(r.served == 1);
        CHECK(r.rows_written == 1);
    }
}

TEST_CASE("audit lock, real handlers: pool 1 / cap 1 is the documented residual, the cap is not a reserve",
          "[pg][hardware][ci_page][bulk_read_slots][slow]") {
    YUZU_REQUIRE_PG_DB_TPL(db_, handler_lock_tpl);
    const auto resolved = resolve_bulk_read_cap(kBulkReadCapUnset, 1);
    REQUIRE(resolved.has_value());
    REQUIRE(resolved->cap == 1);
    for (const auto transport : {Transport::kRest, Transport::kMcp}) {
        INFO((transport == Transport::kRest ? "REST" : "MCP"));
        const auto r = run_handler_burst(db_.dsn(), /*pool=*/1, resolved->cap, transport);
        CHECK(r.waiting == 1);
        CHECK(r.busy == 2);
        // The cap equals the whole pool, so the one parked writer holds the only connection. This is
        // pinned as the documented behaviour (review record residual 3), not endorsed: a change that
        // reserves a connection should flip it.
        CHECK_FALSE(r.authz_ok);
        CHECK(r.authz_error.starts_with(kRbacErrPoolAcquireTimeout)); // starved, not some other failure
        CHECK(r.served == 1);
        CHECK(r.rows_written == 1);
    }
}

// ───────────────────── list_hardware_ci_records: the changed_since delta pull ─────────────────────

namespace {

void seed_changed(Twin& t, const char* id, std::int64_t changed_at) {
    auto r = yuzu::server::test::make_ci_record(id);
    r.changed_at = changed_at;
    t.ci_store.add(std::move(r));
}

std::int64_t mcp_delta_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

// The tool tells an agentic worker how to use the delta, and its schemas type the new fields.
TEST_CASE("mcp list_hardware_ci_records: the changed_since input, the per-row changed_at and next_changed_since "
          "are typed and the description teaches the delta recipe",
          "[mcp][hardware][ci_page][changed_since][registry_seam]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json& tool = tool_entry(listed, "list_hardware_ci_records");
    const auto& cs = tool["inputSchema"]["properties"]["changed_since"];
    CHECK(cs["type"] == "integer");
    CHECK(cs["minimum"] == 0);
    CHECK(cs["maximum"].is_number_integer()); // bounded, not open-ended
    // the cursor is bound to BOTH the agent_id and the changed_since it was issued with
    CHECK(tool["inputSchema"]["properties"]["cursor"]["description"].get<std::string>().find(
              "Valid only with the same agent_id and changed_since it was issued with") != std::string::npos);
    CHECK(tool["annotations"]["readOnlyHint"] == true);
    const auto& out = tool["outputSchema"];
    CHECK(out["properties"]["next_changed_since"]["type"] == "integer");
    CHECK(out["properties"]["next_changed_since"]["description"].get<std::string>().find("FIRST response") !=
          std::string::npos);
    CHECK(out["properties"]["devices"]["items"]["properties"]["changed_at"]["type"] == "integer");
    CHECK(out["properties"]["devices"]["items"]["required"].dump().find("changed_at") != std::string::npos);
    const std::string desc = tool["description"].get<std::string>();
    for (const char* needle : {"changed_since", "next_changed_since", "at-least-once",
                               "upsert by agent_id", "full walk", "backstop", "removal signal",
                               "credential with global read", "terminal", "300 seconds",
                               // the first-response-only rule and the client protocol (owner ruling 2026-11-24)
                               "Only the FIRST response of a walk", "keep ONLY that value", "max(changed_at)",
                               "your own clock", "restart a failed walk from page 1",
                               "never resume a saved cursor across days", "Do NOT send changed_since on an agent_id confirm read",
                               "does NOT mean no records exist",
                               // the conditional, capped fallback: only the statement-timeout error (no retry hint) drops the delta
                               "If a delta page fails with the statement-timeout error (-32603, the message says the read exceeded the server's statement time limit, retry_after_ms null), do not repeat it: drop changed_since and run ONE full walk, at most once per walk and not on every scheduled run",
                               "The generic store-read error (retry_after_ms 5000) stays retryable and is not a reason to fall back",
                               "honour every other hint (2000, 60000, an audit failure) and do not fall back for them",
                               // how to recognise the audit failure: the exact message of answer_audit_withheld
                               "An audit failure is the internal error whose message is \"audit subsystem unavailable, request not served\"",
                               "If a full-walk page also fails with the statement-timeout error, or the fallback recurs, stop and alert: the delta plan is slow, raise it with the operator",
                               "a read cut off by the server's statement time limit is the exception: it carries no retry_after_ms",
                               "Run the first full walk under the SAME global credential that will run the deltas",
                               "first-page next_changed_since is NOT valid for a later global delta",
                               "a replica whose clock is behind the database", "fleet-wide Inventory:Read grant",
                               "agent_id and changed_since it was issued with"})
    {
        INFO(needle);
        CHECK(desc.find(needle) != std::string::npos);
    }
    CHECK(desc.find("last_seen") != std::string::npos);
    // the old advice (repeat the same error three times over a minute, then fall back) is gone
    CHECK(desc.find("at least 3 times over at least 60 s") == std::string::npos);
}

// Kills: the delta filter not plumbed through MCP, the boundary dropped, and the new row and page
// fields missing or different from REST's.
TEST_CASE("mcp list_hardware_ci_records: changed_since returns exactly the rows at or after it and the page is "
          "the REST data object byte for byte",
          "[mcp][hardware][ci_page][changed_since]") {
    Twin t;
    const std::int64_t at = mcp_delta_now() - 1000;
    seed_changed(t, "d-old", at - 1);
    seed_changed(t, "d-edge", at);
    seed_changed(t, "d-new", at + 500);
    const json full = t.call("list_hardware_ci_records");
    REQUIRE_FALSE(full.contains("error"));
    CHECK(record_ids(full["result"]["structuredContent"]) == std::vector<std::string>{"d-edge", "d-new", "d-old"});
    CHECK(full["result"]["structuredContent"]["next_changed_since"] == Twin::kWatermark);

    const json r = t.call("list_hardware_ci_records", {{"changed_since", at}});
    REQUIRE_FALSE(r.contains("error"));
    const json page = r["result"]["structuredContent"];
    CHECK(record_ids(page) == std::vector<std::string>{"d-edge", "d-new"});
    CHECK(page["next_changed_since"] == Twin::kWatermark);
    CHECK(page["devices"][0]["changed_at"] == at);
    REQUIRE(t.ci_store.queries.back().changed_since.has_value());
    CHECK(*t.ci_store.queries.back().changed_since == at);
    // the audit grammar lists no filter value, only the trailing delta marker
    CHECK(t.domain_details.back() == "hardware CI records (MCP): rows=2 scope=fleet delta=1");
    CHECK(page == t.rest_data("/api/v1/hardware-ci?changed_since=" + std::to_string(at)));
    // the text copy equals the structured copy (the page is serialised once)
    CHECK(json::parse(r["result"]["content"][0]["text"].get<std::string>()) == page);
}

// Kills: the delta marker missing on either audit row, present on a full page, or the two
// transports spelling it differently.
TEST_CASE("mcp list_hardware_ci_records: a changed_since page ends both audit details with delta=1 and a full page never does",
          "[mcp][hardware][ci_page][changed_since][delta_audit]") {
    Twin t;
    const std::int64_t at = mcp_delta_now() - 1000;
    seed_changed(t, "d-new", at + 500);

    t.clear_audit();
    REQUIRE_FALSE(t.call("list_hardware_ci_records", {{"changed_since", at}}).contains("error"));
    REQUIRE_FALSE(t.domain_details.empty());
    REQUIRE_FALSE(t.generic_details.empty());
    CHECK(t.domain_details.back() == "hardware CI records (MCP): rows=1 scope=fleet delta=1");
    CHECK(t.generic_details.back() == "hardware CI records (MCP): rows=1 scope=fleet delta=1");

    // changed_since=0 is a value: still a delta page
    t.clear_audit();
    REQUIRE_FALSE(t.call("list_hardware_ci_records", {{"changed_since", 0}}).contains("error"));
    CHECK(t.domain_details.back() == "hardware CI records (MCP): rows=1 scope=fleet delta=1");

    // the same detail as REST for the same request, with only the surface name differing
    t.clear_audit();
    const json rest_page = t.rest_data("/api/v1/hardware-ci?changed_since=" + std::to_string(at));
    CHECK(record_ids(rest_page) == std::vector<std::string>{"d-new"});
    REQUIRE_FALSE(t.domain_details.empty());
    CHECK(t.domain_details.back() == "hardware CI records (REST): rows=1 scope=fleet delta=1");

    // full pages: no token, at the default limit and at the limit boundary
    for (const json& args : {json::object(), json{{"limit", 1}}, json{{"limit", 1000}}}) {
        INFO(args.dump());
        t.clear_audit();
        REQUIRE_FALSE(t.call("list_hardware_ci_records", args).contains("error"));
        REQUIRE_FALSE(t.domain_details.empty());
        CHECK(t.domain_details.back() == "hardware CI records (MCP): rows=1 scope=fleet");
        CHECK(t.domain_details.back().find("delta") == std::string::npos);
        CHECK(t.generic_details.back().find("delta") == std::string::npos);
    }
}

// Kills: a statement timeout answered as the generic retryable store fault on MCP, a hint that
// differs from REST's, or a missing audit row.
TEST_CASE("mcp list_hardware_ci_records: a statement timeout is -32603 with a null retry hint and agrees with REST",
          "[mcp][hardware][ci_page][statement_timeout]") {
    Twin t;
    seed(t, {"a"});
    t.ci_store.statement_timeout = true;
    t.clear_audit();
    const json r = t.call("list_hardware_ci_records");
    REQUIRE(r.contains("error"));
    CHECK_FALSE(r.contains("result"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["message"] ==
          "hardware CI records unavailable: the read exceeded the server's statement time limit");
    CHECK(r["error"]["data"]["retry_after_ms"].is_null());
    CHECK(r["error"]["data"]["remediation"] == std::string(hardware_ci_page::kStatementTimeoutRemediation));
    CHECK(t.domain_rows.back() == "inventory.devices.ci|failure|Inventory|fleet");
    CHECK(t.domain_details.back() == "hardware CI records (MCP) state=statement timeout");
    CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|failure"));
    CHECK(t.generic_details.back() == "hardware CI records (MCP) state=statement timeout");

    // REST agreement: same status class, same message, same remediation, no hint on either
    auto rest = t.sink.Get("/api/v1/hardware-ci");
    REQUIRE(rest);
    CHECK(rest->status == 503);
    CHECK_FALSE(rest->has_header("Retry-After"));
    const json rb = json::parse(rest->body);
    CHECK(rb["error"]["message"] == r["error"]["message"]);
    CHECK(rb["error"]["remediation"] == r["error"]["data"]["remediation"]);
    CHECK(rb["error"]["retry_after_ms"].is_null());

    // the plain degrade on the same Twin keeps its retryable hint
    t.ci_store.statement_timeout = false;
    t.ci_store.degraded = true;
    const json d = t.call("list_hardware_ci_records");
    REQUIRE(d.contains("error"));
    CHECK(d["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
}

// Kills: a malformed, wrongly typed, negative or future-dated value coerced or ignored.
TEST_CASE("mcp list_hardware_ci_records: a changed_since that is not a non-negative past integer is -32602",
          "[mcp][hardware][ci_page][changed_since]") {
    Twin t;
    seed(t, {"a"});
    const std::vector<json> bad = {
        {{"changed_since", "5"}},   {{"changed_since", 1.5}},     {{"changed_since", -1}},
        {{"changed_since", true}},  {{"changed_since", nullptr}}, {{"changed_since", json::array()}},
        {{"changed_since", INT64_MIN}},
        {{"changed_since", static_cast<std::uint64_t>(INT64_MAX) + 1}}, {{"changed_since", UINT64_MAX}},
        {{"changed_since", mcp_delta_now() + 3600}},
    };
    for (const auto& args : bad) {
        INFO(args.dump());
        t.clear_audit();
        const int reads = t.ci_store.reads;
        const json r = t.call("list_hardware_ci_records", args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(t.ci_store.reads == reads); // judged before the store is read
        CHECK(has(t.generic_rows, "mcp.list_hardware_ci_records|denied"));
        CHECK(t.domain_rows.empty());
        CHECK(r.dump().find("3600") == std::string::npos);
    }
    CHECK_FALSE(t.call("list_hardware_ci_records", {{"changed_since", 0}}).contains("error"));
    CHECK_FALSE(t.call("list_hardware_ci_records", {{"changed_since", mcp_delta_now()}}).contains("error"));
    // the REST twin refuses what MCP refuses: the same two messages
    const json future = t.call("list_hardware_ci_records", {{"changed_since", mcp_delta_now() + 3600}});
    CHECK(future["error"]["message"] ==
          "invalid changed_since (it is in the future, or this server's clock is behind the database clock)");
    const json neg = t.call("list_hardware_ci_records", {{"changed_since", -1}});
    CHECK(neg["error"]["message"] == "invalid changed_since (expected epoch seconds as a non-negative integer)");
}

TEST_CASE("mcp list_hardware_ci_records: a cursor is bound to the changed_since it was issued for",
          "[mcp][hardware][ci_page][changed_since]") {
    Twin t;
    const std::int64_t at = mcp_delta_now() - 100;
    for (const char* id : {"a", "b", "c"})
        seed_changed(t, id, at);
    const std::string plain =
        t.call("list_hardware_ci_records", {{"limit", 1}})["result"]["structuredContent"]["next_cursor"];
    const std::string delta = t.call("list_hardware_ci_records", {{"limit", 1}, {"changed_since", at}})
                                  ["result"]["structuredContent"]["next_cursor"];
    REQUIRE_FALSE(plain.empty());
    REQUIRE_FALSE(delta.empty());
    CHECK_FALSE(t.call("list_hardware_ci_records", {{"limit", 1}, {"cursor", plain}}).contains("error"));
    CHECK_FALSE(t.call("list_hardware_ci_records", {{"limit", 1}, {"cursor", delta}, {"changed_since", at}})
                    .contains("error"));
    for (const json& args : {json{{"cursor", delta}}, json{{"cursor", plain}, {"changed_since", at}},
                             json{{"cursor", delta}, {"changed_since", at + 1}}}) {
        INFO(args.dump());
        const json r = t.call("list_hardware_ci_records", args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["message"] == "invalid cursor; restart from the first page");
    }
}

// Kills: a scope-confined MCP caller getting a delta, a refusal that names a device or count, one
// that is retryable, and one that varies with the cursor or a named device.
TEST_CASE("mcp list_hardware_ci_records: changed_since from a scope-confined caller is a terminal -32602, no read",
          "[mcp][hardware][ci_page][changed_since][security]") {
    const std::int64_t at = mcp_delta_now() - 100;
    struct Case {
        const char* name;
        authz::VisibleSet scope;
    };
    // Group-scoped and service-scoped tokens both reach the tool as an engaged scope (see the REST
    // twin's comment): the tool cannot tell them apart and refuses both identically.
    for (const Case& c : {Case{"group-scoped", authz::VisibleSet{std::unordered_set<std::string>{"in-a", "in-d"}}},
                          Case{"service-scoped", authz::VisibleSet{std::unordered_set<std::string>{"in-a"}}},
                          Case{"engaged-empty", authz::deny_all()},
                          Case{"over the ceiling", mcp_scope_of_size({"in-a"}, 10001)}}) {
        INFO(c.name);
        Twin t;
        seed_changed(t, "in-a", at);
        seed_changed(t, "out-b", at);
        t.scope = c.scope;
        for (const json& extra : {json::object(), json{{"limit", 1}}, json{{"agent_id", "in-a"}},
                                  json{{"agent_id", "out-b"}}, json{{"agent_id", "ghost"}},
                                  json{{"cursor", "garbage"}}}) {
            json args = extra;
            args["changed_since"] = at;
            INFO(args.dump());
            t.clear_audit();
            const json r = t.call("list_hardware_ci_records", args);
            REQUIRE(r.contains("error"));
            CHECK_FALSE(r.contains("result"));
            CHECK(r["error"]["code"] == mcp::kInvalidParams);
            CHECK(r["error"]["message"] ==
                  "changed_since needs a credential with global read; a scope-confined credential cannot "
                  "use a delta pull");
            CHECK(r["error"]["data"]["remediation"] ==
                  "use a credential holding a fleet-wide Inventory:Read grant (a management-group or "
                  "service-scoped token cannot), or omit changed_since and walk the full set");
            CHECK(r["error"]["data"]["retry_after_ms"].is_null()); // terminal
            CHECK_FALSE(r["error"]["data"].contains("audit_persisted"));
            for (const char* leak : {"in-a", "out-b", "ghost", "pad-", "10000", "authority_scoped"})
                CHECK(r.dump().find(leak) == std::string::npos);
            REQUIRE(t.domain_rows.size() == 1);
            CHECK(t.domain_details[0] == "hardware CI records (MCP) state=changed_since needs global read");
            REQUIRE(t.generic_rows.size() == 1);
            CHECK(t.generic_rows[0] == "mcp.list_hardware_ci_records|denied");
        }
        CHECK(t.ci_store.reads == 0);
        CHECK(t.ci_watermark_calls == 0);
    }
    // the same caller without the filter reads exactly as before
    Twin t;
    seed_changed(t, "in-a", at);
    seed_changed(t, "out-b", at);
    t.scope = std::unordered_set<std::string>{"in-a"};
    const json r = t.call("list_hardware_ci_records");
    REQUIRE_FALSE(r.contains("error"));
    CHECK(record_ids(r["result"]["structuredContent"]) == std::vector<std::string>{"in-a"});
    CHECK(r["result"]["structuredContent"]["scope_basis"] == "authority_scoped");
}

// Kills: serving a page without the watermark when its source fails or is unwired.
TEST_CASE("mcp list_hardware_ci_records: a watermark that cannot be read is a retryable error, never a page without it",
          "[mcp][hardware][ci_page][changed_since][security]") {
    SECTION("the provider fails") {
        Twin t;
        seed(t, {"a"});
        t.ci_watermark = std::nullopt;
        t.clear_audit();
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"] == 5000);
        CHECK(r.dump().find("next_changed_since") == std::string::npos);
        REQUIRE(t.domain_rows.size() == 1);
        CHECK(t.domain_rows[0] == "inventory.devices.ci|failure|Inventory|fleet");
    }
    SECTION("the provider is unwired") {
        Twin::Opts o;
        o.wire_ci_watermark = false;
        Twin t(o);
        seed(t, {"a"});
        const json r = t.call("list_hardware_ci_records");
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        // a point read takes no watermark, so an unwired provider cannot fail it
        const json named = t.call("list_hardware_ci_records", {{"agent_id", "a"}});
        REQUIRE_FALSE(named.contains("error"));
        CHECK_FALSE(named["result"]["structuredContent"].contains("next_changed_since"));
    }
    SECTION("a failed provider cannot fail a point read or a cursor page") {
        Twin t;
        seed(t, {"a", "b", "c"});
        const std::string cursor =
            t.call("list_hardware_ci_records", {{"limit", 1}})["result"]["structuredContent"]["next_cursor"];
        REQUIRE_FALSE(cursor.empty());
        t.ci_watermark = std::nullopt;
        const int calls = t.ci_watermark_calls;
        CHECK_FALSE(t.call("list_hardware_ci_records", {{"limit", 1}, {"cursor", cursor}}).contains("error"));
        CHECK_FALSE(t.call("list_hardware_ci_records", {{"agent_id", "a"}}).contains("error"));
        CHECK(t.ci_watermark_calls == calls);
        CHECK(t.call("list_hardware_ci_records", {{"limit", 1}}).contains("error")); // the first page fails closed
    }
}

// Kills (owner ruling 2026-11-24): a watermark on a cursor page or a point read, none on a first
// page, and a second lease per page; and the MCP twin diverging from REST's bytes.
TEST_CASE("mcp list_hardware_ci_records: next_changed_since is on the first response only, absent (not null or 0) "
          "on cursor pages and agent_id reads, with zero extra watermark reads",
          "[mcp][hardware][ci_page][changed_since][watermark]") {
    Twin t;
    seed(t, {"a", "b", "c"});
    const json first = t.call("list_hardware_ci_records", {{"limit", 1}});
    REQUIRE_FALSE(first.contains("error"));
    const json fp = first["result"]["structuredContent"];
    CHECK(t.ci_watermark_calls == 1);
    REQUIRE(fp.contains("next_changed_since"));
    CHECK(fp["next_changed_since"] == Twin::kWatermark);
    std::string cursor = fp["next_cursor"];
    int pages = 0;
    while (!cursor.empty()) {
        const json r = t.call("list_hardware_ci_records", {{"limit", 1}, {"cursor", cursor}});
        REQUIRE_FALSE(r.contains("error"));
        const json page = r["result"]["structuredContent"];
        CHECK_FALSE(page.contains("next_changed_since"));
        CHECK(r.dump().find("next_changed_since") == std::string::npos); // not in the text copy either
        cursor = page["next_cursor"];
        ++pages;
    }
    CHECK(pages == 2);
    const json point = t.call("list_hardware_ci_records", {{"agent_id", "a"}});
    REQUIRE_FALSE(point.contains("error"));
    CHECK(point.dump().find("next_changed_since") == std::string::npos);
    CHECK(t.ci_watermark_calls == 1);
    // and the REST twin agrees page for page on both shapes
    CHECK(fp == t.rest_data("/api/v1/hardware-ci?limit=1"));
}

// The bulk-read slot is held while the watermark is read (a bulk page's watermark read is inside the
// cap), and a failed watermark frees it.
TEST_CASE("mcp list_hardware_ci_records: the watermark is read while the bulk-read slot is held, and a failed one "
          "frees it",
          "[mcp][hardware][ci_page][changed_since][bulk_read_slots]") {
    Twin::Opts o;
    o.ci_slot_cap = 1;
    Twin t(o);
    seed(t, {"a"});
    bool second_acquired = true;
    t.on_watermark = [&] { second_acquired = t.ci_slots->try_acquire().has_value(); };
    const json r = t.call("list_hardware_ci_records");
    REQUIRE_FALSE(r.contains("error"));
    CHECK(t.ci_watermark_calls == 1);
    CHECK_FALSE(second_acquired); // the one slot was still held when the watermark was read
    // a point read takes no slot, so its watermark read is outside the cap (documented residual)
    // (and, as the watermark is first-response-only, makes no watermark read at all)
    const int calls_before_point = t.ci_watermark_calls;
    t.on_watermark = [&] { FAIL("a point read must not read the watermark"); };
    REQUIRE_FALSE(t.call("list_hardware_ci_records", {{"agent_id", "a"}}).contains("error"));
    CHECK(t.ci_watermark_calls == calls_before_point);
    // a failed watermark releases the slot: the next call is served, not busy
    t.on_watermark = nullptr;
    t.ci_watermark = std::nullopt;
    CHECK(t.call("list_hardware_ci_records").contains("error"));
    t.ci_watermark = Twin::kWatermark;
    CHECK_FALSE(t.call("list_hardware_ci_records").contains("error"));
    CHECK(t.busy_seen.empty());
}

// ═════════════════════ the device removals feed (GET /api/v1/inventory/removals + list_device_removals) ═════

namespace {

namespace drp = yuzu::server::device_removals_page;

constexpr std::int64_t kRemovalsSince = 1'699'000'000;
constexpr const char* kRemovalsPath = "/api/v1/inventory/removals";
constexpr const char* kRemovalsBusyMessage = "device removals bulk read capacity in use; retry after the hint";

// `n` tombstones for devices r1..rn, removed_at = kRemovalsSince + i, so they all sit at or after
// kRemovalsSince.
void seed_removals(Twin& t, int n) {
    for (int i = 1; i <= n; ++i)
        t.removals_store.add("r" + std::to_string(i), kRemovalsSince + i);
    t.removals_store.complete_since = kRemovalsSince - 1000;
}

std::vector<std::string> removal_ids(const json& data) {
    std::vector<std::string> out;
    for (const auto& r : data["removals"])
        out.push_back(r["agent_id"].get<std::string>());
    return out;
}

std::string since_query(std::int64_t since = kRemovalsSince, const std::string& extra = {}) {
    return "?removed_since=" + std::to_string(since) + extra;
}

json removals_output_schema(Twin& t) {
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    return tool_entry(json::parse(res->body), "list_device_removals")["outputSchema"];
}

} // namespace

// ───────────────────────── REST ──────────────────────────────────────────────

TEST_CASE("removals REST: a served page is the tombstones, the watermark rides the first page only",
          "[hardware][route][rest][removals]") {
    Twin t;
    seed_removals(t, 3);
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=2"));
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(res->get_header_value("Cache-Control") == "no-store");
    const json body = json::parse(res->body);
    CHECK(body["meta"]["api_version"] == "v1");
    const json& data = body["data"];
    CHECK(removal_ids(data) == std::vector<std::string>{"r1", "r2"});
    CHECK(data["removals"][0] == json({{"agent_id", "r1"}, {"removed_at", kRemovalsSince + 1}}));
    CHECK(data["complete_since"] == kRemovalsSince - 1000);
    REQUIRE(data["next_cursor"].is_string());
    REQUIRE(data.contains("next_removed_since"));
    CHECK(data["next_removed_since"] == Twin::kWatermark);
    CHECK(t.removals_store.watermark_calls == 1);
    // Exactly one fail-closed domain row for the served page; the gate was the only authz check.
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices.removals|success|Inventory|fleet");
    CHECK(t.domain_details[0] == "device removals (REST): rows=2");
    CHECK(t.gate_calls == std::vector<std::string>{"Inventory:Read"});
    CHECK(t.generic_rows.empty()); // REST writes no generic mcp.* row
    CHECK(res->body.find("r1") != std::string::npos);
    CHECK(t.domain_details[0].find("r1") == std::string::npos); // never lists device ids

    // The cursor page: no watermark key (absent, not null), no watermark read, the continuation
    // marker, and the last page carries a null cursor.
    t.clear_audit();
    const std::string cursor = data["next_cursor"];
    res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=2&cursor=" + cursor));
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const json second = json::parse(res->body)["data"];
    CHECK(removal_ids(second) == std::vector<std::string>{"r3"});
    CHECK_FALSE(second.contains("next_removed_since"));
    CHECK(second["next_cursor"].is_null());
    CHECK(second["complete_since"] == kRemovalsSince - 1000);
    CHECK(t.removals_store.watermark_calls == 1);
    REQUIRE(t.domain_details.size() == 1);
    CHECK(t.domain_details[0] == "device removals (REST): rows=1 page=continuation");
}

TEST_CASE("removals REST: an empty feed is a served empty page, with the watermark",
          "[hardware][route][rest][removals]") {
    Twin t;
    t.removals_store.complete_since = 0;
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const json data = json::parse(res->body)["data"];
    CHECK(data["removals"].is_array());
    CHECK(data["removals"].empty());
    CHECK(data["next_cursor"].is_null());
    CHECK(data.contains("next_removed_since"));
    REQUIRE(t.domain_details.size() == 1);
    CHECK(t.domain_details[0] == "device removals (REST): rows=0");
}

TEST_CASE("removals REST: argument errors are 400s that read nothing and write no audit row",
          "[hardware][route][rest][removals]") {
    Twin t;
    seed_removals(t, 2);
    for (const std::string& q : {std::string(""), std::string("?removed_since="), std::string("?removed_since=abc"),
                                 std::string("?removed_since=-5"), std::string("?removed_since=1.5"),
                                 std::string("?removed_since=99999999999999999999"),
                                 std::string("?removed_since=9999999999999"), // far in the future
                                 since_query(kRemovalsSince, "&limit=abc"),
                                 since_query(kRemovalsSince, "&limit=0"),
                                 since_query(kRemovalsSince, "&limit=-5"),
                                 since_query(kRemovalsSince, "&limit=1001"),
                                 since_query(kRemovalsSince, "&limit=99999999999999999999"),
                                 since_query(kRemovalsSince, "&limit=-99999999999999999999"),
                                 since_query(kRemovalsSince, "&cursor=garbage"),
                                 since_query(kRemovalsSince, "&cursor=" + std::string(2049, 'a'))}) {
        INFO(q);
        t.clear_audit();
        t.removals_store.queries.clear();
        auto res = t.sink.Get(std::string(kRemovalsPath) + q);
        REQUIRE(res);
        CHECK(res->status == 400);
        const json body = json::parse(res->body);
        CHECK(body["error"]["retry_after_ms"].is_null()); // terminal
        CHECK(res->body.find("r1") == std::string::npos);
        CHECK(t.removals_store.queries.empty());
        CHECK(t.domain_rows.empty());
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
        CHECK(res->get_header_value("Cache-Control") == "no-store"); // every response, refusals included
    }
    // The messages are the model's (one spelling for REST and MCP).
    auto missing = t.sink.Get(kRemovalsPath);
    CHECK(json::parse(missing->body)["error"]["message"] == std::string(drp::kRemovedSinceMissingMessage));
    // A looping caller cannot grow the audit log: 50 bad calls, 0 rows.
    t.clear_audit();
    for (int i = 0; i < 50; ++i) {
        const auto r = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=0"));
        REQUIRE(r);
        CHECK(r->status == 400);
    }
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty());
}

TEST_CASE("removals twins: an out-of-range limit is refused on REST and MCP with one text (JSON overflow aside), no row on either",
          "[hardware][route][rest][mcp][removals][parity]") {
    Twin t;
    seed_removals(t, 2);
    const std::string expected = "limit must be between 1 and 1000";
    for (const std::string bad : {"0", "-5", "1001", "99999999999999999999", "-99999999999999999999"}) {
        INFO(bad);
        t.clear_audit();
        t.removals_store.queries.clear();
        const auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=" + bad));
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(json::parse(res->body)["error"]["message"] == expected);
        // MCP carries the integer as a JSON number. One too large for 64 bits is not an integer to the
        // JSON parser (it reads as a float), so there MCP says "limit must be a JSON integer": still
        // -32602 and no row, but not the REST text (REST has no JSON types, so it reads the digits).
        const bool beyond_64_bits = bad.size() > 18;
        const json lim = beyond_64_bits ? json::parse(bad) : json(std::stoll(bad));
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}, {"limit", lim}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["message"] == (beyond_64_bits ? std::string("limit must be a JSON integer") : expected));
        CHECK(t.removals_store.queries.empty());
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows.empty());
    }
    // The in-range edges are served on both.
    for (const int ok : {1, 1000}) {
        const auto res = t.sink.Get(std::string(kRemovalsPath) +
                                    since_query(kRemovalsSince, "&limit=" + std::to_string(ok)));
        REQUIRE(res);
        CHECK(res->status == 200);
    }
}

TEST_CASE("removals REST: a removed_since older than complete_since is the terminal 400",
          "[hardware][route][rest][removals][complete_since]") {
    Twin t;
    seed_removals(t, 2);
    t.removals_store.complete_since = kRemovalsSince + 10;
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
    REQUIRE(res);
    CHECK(res->status == 400);
    const json err = json::parse(res->body)["error"];
    CHECK(err["message"] ==
          "removed_since is older than this server's removal history (complete_since=" +
              std::to_string(kRemovalsSince + 10) +
              "): keep next_removed_since from a first page requested with removed_since set to the "
              "current time, then run a full walk of GET /api/v1/hardware-ci and of the "
              "installed-software inventory, reconcile, and continue from the kept value");
    CHECK(err["retry_after_ms"].is_null());
    CHECK(err.contains("remediation"));
    CHECK(t.removals_store.queries.size() == 1); // the rows were read first and then discarded
    CHECK(t.domain_rows.empty());
    CHECK(res->body.find("r1") == std::string::npos);
    // At complete_since exactly it is served.
    res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince + 10));
    CHECK(res->status == 200);
}

TEST_CASE("removals REST: a first page whose watermark is below complete_since is a retryable 503 with Retry-After",
          "[hardware][route][rest][removals][complete_since][claim-warming]") {
    Twin t;
    seed_removals(t, 2);
    // The claim was repaired to the clock a moment ago: it is 119 s above the watermark.
    const std::int64_t claim = t.removals_store.watermark.value() + 119;
    t.removals_store.complete_since = claim;
    t.clear_audit();
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(claim));
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "120");
    const json err = json::parse(res->body)["error"];
    CHECK(err["retry_after_ms"] == 120000);
    CHECK(err.contains("remediation"));
    CHECK(t.removals_store.queries.size() == 1); // the rows were read first and then discarded
    CHECK(res->body.find("\"removals\":") == std::string::npos); // nothing served
    CHECK(t.domain_rows.empty());                           // no domain row; REST writes no row at all
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    // Not the busy refusal: the cap was not hit.
    CHECK(t.busy_seen.empty());
    // Once the watermark has caught up with the claim the first page is served.
    t.removals_store.watermark = claim;
    const auto ok = t.sink.Get(std::string(kRemovalsPath) + since_query(claim));
    REQUIRE(ok);
    CHECK(ok->status == 200);
    // Positive control for the nothing-served check above: a served body spells the key this way.
    CHECK(ok->body.find("\"removals\":") != std::string::npos);
}

TEST_CASE("removals REST: a scope-confined caller is refused with a remediation and nothing is read",
          "[hardware][route][rest][removals][security]") {
    Twin t;
    seed_removals(t, 2);
    for (const authz::VisibleSet& scope : {authz::VisibleSet{std::unordered_set<std::string>{"r1"}},
                                           authz::VisibleSet{std::unordered_set<std::string>{}}}) {
        t.scope = scope;
        t.clear_audit();
        t.removals_store.queries.clear();
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        REQUIRE(res);
        CHECK(res->status == 400);
        const json err = json::parse(res->body)["error"];
        CHECK(err["retry_after_ms"].is_null()); // terminal
        CHECK(err["remediation"].get<std::string>().find("fleet-wide Inventory:Read grant") != std::string::npos);
        // The body names no device and carries no count.
        CHECK(res->body.find("r1") == std::string::npos);
        CHECK(res->body.find("r2") == std::string::npos);
        CHECK(t.removals_store.queries.empty());
        CHECK(t.removals_store.complete_since_calls == 0);
        CHECK(res->get_header_value("Cache-Control") == "no-store");
        // Audited as a refusal like the hardware CI delta's scope refusal: one `denied` domain row,
        // no device and no count in it.
        REQUIRE(t.domain_rows.size() == 1);
        CHECK(t.domain_rows[0] == "inventory.devices.removals|denied|Inventory|fleet");
        CHECK(t.domain_details[0] == "device removals (REST) state=needs global read");
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    }
    // A refusal row that does not persist is best effort: the 400 stands and is marked.
    t.scope = authz::VisibleSet{std::unordered_set<std::string>{"r1"}};
    t.domain_audit_ok = false;
    {
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        CHECK(res->status == 400);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    t.domain_audit_ok = true;
    // Global read serves the whole feed, so the refusal is the scope and nothing else.
    t.scope = std::nullopt;
    CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 200);
}

TEST_CASE("removals REST: a gate refusal is the gate's own body and nothing is read or audited",
          "[hardware][route][rest][removals][security]") {
    Twin t;
    seed_removals(t, 2);
    t.allow_fleet_read = false;
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body == R"({"error":"forbidden"})");
    CHECK(res->get_header_value("Cache-Control") == "no-store"); // set before the gate runs
    CHECK(t.removals_store.reads == 0);
    CHECK(t.domain_rows.empty());
    CHECK(t.gate_calls == std::vector<std::string>{"Inventory:Read"}); // the SOLE gate, never stacked
}

TEST_CASE("removals REST: a failed store read is a 503 with a hint and a failure row, never an empty page",
          "[hardware][route][rest][removals][degraded]") {
    SECTION("the page read fails") {
        Twin t;
        seed_removals(t, 2);
        t.removals_store.degraded = true;
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
        CHECK(res->get_header_value("Cache-Control") == "no-store"); // every response, refusals included
        CHECK_FALSE(json::parse(res->body).contains("data"));
        REQUIRE(t.domain_rows.size() == 1);
        CHECK(t.domain_rows[0] == "inventory.devices.removals|failure|Inventory|fleet");
        CHECK(t.domain_details[0] == "device removals (REST) state=store unreadable");
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
        // The failure row is best effort: a row that does not persist marks the 503.
        t.domain_audit_ok = false;
        res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("complete_since cannot be read") {
        Twin t;
        seed_removals(t, 2);
        t.removals_store.complete_since = std::nullopt;
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
        CHECK(t.removals_store.queries.size() == 1); // the rows are read first, then dropped
        CHECK(res->body.find("r1") == std::string::npos);
    }
    SECTION("the watermark of a first page cannot be read: no page without it") {
        Twin t;
        seed_removals(t, 2);
        t.removals_store.watermark = std::nullopt;
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
        CHECK(res->body.find("r1") == std::string::npos);
        // A cursor page makes no watermark read, so it is still served with the watermark down.
        t.removals_store.watermark = Twin::kWatermark;
        const std::string cursor =
            json::parse(t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=1"))->body)
                ["data"]["next_cursor"];
        t.removals_store.watermark = std::nullopt;
        CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=1&cursor=" + cursor))
                  ->status == 200);
    }
}

TEST_CASE("removals REST: unwired providers answer 503, never an empty page",
          "[hardware][route][rest][removals][degraded]") {
    SECTION("no reader") {
        Twin::Opts o;
        o.wire_removals = false;
        Twin t(o);
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        REQUIRE(res);
        CHECK(res->status == 503);
        REQUIRE(t.domain_rows.size() == 1);
        CHECK(t.domain_rows[0] == "inventory.devices.removals|failure|Inventory|fleet");
        CHECK(t.domain_details[0] == "device removals provider unwired");
    }
    SECTION("no complete_since provider") {
        Twin::Opts o;
        o.wire_removals_since = false;
        Twin t(o);
        seed_removals(t, 1);
        CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 503);
        CHECK(t.removals_store.queries.size() == 1); // the rows are read first, then dropped
    }
    SECTION("no watermark provider") {
        Twin::Opts o;
        o.wire_removals_watermark = false;
        Twin t(o);
        seed_removals(t, 1);
        CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 503);
    }
}

TEST_CASE("removals REST: a page whose audit row is not persisted is withheld, fail closed",
          "[hardware][route][rest][removals][security]") {
    Twin t;
    seed_removals(t, 2);
    t.domain_audit_ok = false;
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(res->body.find("r1") == std::string::npos); // no tombstone in the body
    CHECK(res->get_header_value("Cache-Control") == "no-store"); // every response, refusals included
    CHECK(t.removals_store.reads >= 1); // it was read, then discarded
}

TEST_CASE("removals REST: a saturated bulk-read cap is a retryable 503, reads nothing and writes no row",
          "[hardware][route][rest][removals][bulk_read_slots]") {
    Twin t(capped(1));
    seed_removals(t, 2);
    auto held = t.ci_slots->try_acquire(); // a walk (of either feed) holds the only slot
    REQUIRE(held.has_value());

    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    const json body = json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"] == 2000);
    CHECK(body["error"]["message"] == kRemovalsBusyMessage);
    CHECK_FALSE(body.contains("data"));
    CHECK(t.removals_store.queries.empty());
    CHECK(t.domain_rows.empty()); // a busy refusal is not an audit writer
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    REQUIRE(t.busy_seen.size() == 1); // the SHARED busy counter hook
    CHECK(t.busy_seen[0] == hardware_ci_page::Surface::kRest);

    held.reset();
    CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 200);
    CHECK(t.ci_slots->in_use() == 0); // the slot was freed after the audit write
}

TEST_CASE("removals REST: the removals feed and the hardware CI read draw on ONE slot object",
          "[hardware][route][rest][removals][bulk_read_slots]") {
    Twin t(capped(1));
    seed(t, {"a"});
    seed_removals(t, 1);
    // A slot held by either feed starves the other: one cap across both, not one each.
    auto held = t.ci_slots->try_acquire();
    REQUIRE(held.has_value());
    CHECK(t.sink.Get("/api/v1/hardware-ci")->status == 503);
    CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 503);
    held.reset();
    CHECK(t.sink.Get("/api/v1/hardware-ci")->status == 200);
    CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 200);
}

// ───────────────────────── MCP ───────────────────────────────────────────────

TEST_CASE("mcp list_device_removals: served, confined Inventory:Read, read-only, with typed bounded schemas",
          "[mcp][hardware][removals][registry_seam]") {
    Twin t;
    const auto rows = mcp::tool_security_rows_for_test();
    const auto it = std::find_if(rows.begin(), rows.end(),
                                 [](const auto& r) { return r.name == "list_device_removals"; });
    REQUIRE(it != rows.end());
    CHECK(it->securable == "Inventory");
    CHECK(it->operation == "Read");
    // Every service-scoped caller is refused for this tool (a removed device has left every group), so
    // the honest declaration is `denied`, not `confined` (clause 3 of the service-scope row).
    CHECK(it->service_scope == mcp::ServiceScopeClassForTest::kDenied);

    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json& tool = tool_entry(listed, "list_device_removals");
    CHECK(tool["annotations"]["readOnlyHint"] == true);
    CHECK(tool["annotations"]["idempotentHint"] == true);
    CHECK(tool["annotations"]["destructiveHint"] == false);
    CHECK(tool["outputSchema"]["type"] == "object");
    CHECK(tool["outputSchema"]["required"] ==
          json::array({"removals", "next_cursor", "complete_since", "epoch"})); // next_removed_since is first-page only
    CHECK(tool["outputSchema"]["properties"]["epoch"]["pattern"] == "^e1:[0-9a-f]{16}$");
    // Bounded, typed inputs; removed_since is the one required argument.
    const auto& in = tool["inputSchema"];
    CHECK(in["required"] == json::array({"removed_since"}));
    CHECK(in["properties"]["removed_since"]["type"] == "integer");
    CHECK(in["properties"]["removed_since"]["minimum"] == 0);
    CHECK(in["properties"]["limit"]["minimum"] == 1);
    CHECK(in["properties"]["limit"]["maximum"] == 1000);
    CHECK(in["properties"]["limit"]["default"] == 20);
    CHECK(in["properties"]["cursor"]["maxLength"] == 2048);
    // The optional epoch: a bounded, patterned string, never required.
    CHECK(in["properties"]["epoch"]["type"] == "string");
    CHECK(in["properties"]["epoch"]["maxLength"] == 64);
    CHECK(in["properties"]["epoch"]["pattern"] == "^e1:[0-9a-f]{16}$");
    // The description is decision-grade: the recipe, the refusals and the retry hints.
    const std::string d = tool["description"];
    for (const char* needle :
         {"erase the hardware CI AND the installed software", "removed_since is REQUIRED", "next_removed_since",
          "UNLESS the device registered again after removed_at", "AT OR AFTER removed_at, compared with >=, so a same-second registration keeps the row", "a gap under 300 seconds means keep it and verify on the next full walk", "at-least-once", "complete_since",
          "fleet-wide Inventory:Read grant", "retry_after_ms, 5000", "retry_after_ms 2000", "fails CLOSED",
          "inventory.devices.removals", "never resume a saved cursor across runs",
          "(1) call this tool with removed_since set to the current time",
          "send it as epoch on every pull", "a restore goes undetected"}) {
        INFO(needle);
        CHECK(d.find(needle) != std::string::npos);
    }
    // The keep-test must never be served as a strict comparison again (chaos review 2026-11-29).
    CHECK(d.find("newer than removed_at") == std::string::npos);
    // The hardware tool's description points at the feed (a delta carries no removal signal).
    const std::string hd = tool_entry(listed, "list_hardware_ci_records")["description"];
    CHECK(hd.find("list_device_removals") != std::string::npos);
}

TEST_CASE("mcp list_device_removals: Read is admitted at every MCP tier", "[mcp][hardware][removals]") {
    for (const char* tier : {"readonly", "operator", "supervised"}) {
        INFO("tier " << tier);
        Twin t;
        t.tier = tier;
        seed_removals(t, 1);
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
        REQUIRE_FALSE(r.contains("error"));
        CHECK(removal_ids(r["result"]["structuredContent"]) == std::vector<std::string>{"r1"});
    }
}

TEST_CASE("mcp list_device_removals: a served page is REST's page byte for byte, with both audit rows",
          "[mcp][hardware][removals]") {
    Twin t;
    seed_removals(t, 3);
    const json rest = [&] {
        auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=2"));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return json::parse(res->body)["data"];
    }();
    t.clear_audit();
    const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}, {"limit", 2}});
    REQUIRE_FALSE(r.contains("error"));
    CHECK(r["result"]["structuredContent"] == rest);
    // The text copy is the same page (the payload is carried twice).
    CHECK(json::parse(r["result"]["content"][0]["text"].get<std::string>()) == rest);
    CHECK(schema_violation(removals_output_schema(t), r["result"]["structuredContent"]) == "");
    // Both rows, written together, carrying the same detail; no device id in either.
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices.removals|success|Inventory|fleet");
    CHECK(t.domain_details[0] == "device removals (MCP): rows=2");
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_device_removals|success");
    CHECK(t.generic_details[0] == t.domain_details[0]);
    CHECK(t.gate_calls == std::vector<std::string>{"Inventory:Read"});
    CHECK(t.perm_calls == 0); // gated by fleet_read_fn alone, never stacked

    // The cursor page: absent watermark key, continuation marker.
    t.clear_audit();
    const std::string cursor = r["result"]["structuredContent"]["next_cursor"];
    const json next = t.call("list_device_removals",
                             {{"removed_since", kRemovalsSince}, {"limit", 2}, {"cursor", cursor}});
    REQUIRE_FALSE(next.contains("error"));
    const json& sc = next["result"]["structuredContent"];
    CHECK(removal_ids(sc) == std::vector<std::string>{"r3"});
    CHECK_FALSE(sc.contains("next_removed_since"));
    CHECK(sc["next_cursor"].is_null());
    CHECK(schema_violation(removals_output_schema(t), sc) == "");
    CHECK(t.domain_details[0] == "device removals (MCP): rows=1 page=continuation");
}

TEST_CASE("mcp list_device_removals: the default page is 20 rows",
          "[mcp][hardware][removals]") {
    Twin t;
    seed_removals(t, 25);
    const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    REQUIRE_FALSE(r.contains("error"));
    CHECK(r["result"]["structuredContent"]["removals"].size() == 20);
    CHECK(r["result"]["structuredContent"]["next_cursor"].is_string());
    CHECK(t.removals_store.queries.back().limit == 21);
}

TEST_CASE("mcp list_device_removals: argument errors are -32602 and write no audit row at all",
          "[mcp][hardware][removals][security]") {
    Twin t;
    seed_removals(t, 2);
    const std::vector<std::pair<std::string, json>> bad = {
        {"missing removed_since", json::object()},
        {"string removed_since", {{"removed_since", "5"}}},
        {"float removed_since", {{"removed_since", 5.5}}},
        {"negative removed_since", {{"removed_since", -1}}},
        {"future removed_since", {{"removed_since", 9'999'999'999'999LL}}},
        {"limit zero", {{"removed_since", kRemovalsSince}, {"limit", 0}}},
        {"limit too large", {{"removed_since", kRemovalsSince}, {"limit", 1001}}},
        {"limit string", {{"removed_since", kRemovalsSince}, {"limit", "5"}}},
        {"cursor number", {{"removed_since", kRemovalsSince}, {"cursor", 5}}},
    };
    for (const auto& [what, args] : bad) {
        INFO(what);
        t.clear_audit();
        t.removals_store.queries.clear();
        const json r = t.call("list_device_removals", args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null()); // terminal
        CHECK(t.removals_store.queries.empty());
        // A request refused on its own arguments before any store read writes NO audit row on
        // either surface (the REST twin writes none): neither the domain row nor the generic one.
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows.empty());
    }
    // A refused cursor is the ONE message and one remediation, and an argument refusal like the rest:
    // an over-long or non-text cursor is refused by the argument parser, one that does not decode or
    // was issued for another removed_since by read_page before the slot and any store read. None of
    // them writes an audit row or reads the store (REST writes none either).
    const std::string good_cursor = [&] {
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}, {"limit", 1}});
        return r["result"]["structuredContent"]["next_cursor"].get<std::string>();
    }();
    for (const json& args : {json{{"removed_since", kRemovalsSince}, {"cursor", "garbage"}},
                             json{{"removed_since", kRemovalsSince}, {"cursor", std::string(2049, 'a')}},
                             json{{"removed_since", kRemovalsSince + 1}, {"cursor", good_cursor}}}) {
        t.clear_audit();
        t.removals_store.queries.clear();
        const json r = t.call("list_device_removals", args);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["message"] == "invalid cursor; restart from the first page");
        CHECK(r["error"]["data"]["remediation"] == "omit cursor to restart from the first page");
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        CHECK(t.removals_store.queries.empty());
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows.empty());
    }
    // A caller looping on a bad argument cannot grow the audit log: 50 bad calls, 0 rows.
    t.clear_audit();
    for (int i = 0; i < 50; ++i) {
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}, {"limit", 0}});
        REQUIRE(r.contains("error"));
    }
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty());
    // A valid call still writes its two MCP rows (the domain row and the generic one).
    t.clear_audit();
    const json ok = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(t.domain_rows.size() == 1);
    CHECK(t.generic_rows.size() == 1);
}

TEST_CASE("mcp list_device_removals: a removed_since older than complete_since is the terminal -32602",
          "[mcp][hardware][removals][complete_since]") {
    Twin t;
    seed_removals(t, 2);
    t.removals_store.complete_since = kRemovalsSince + 10;
    t.removals_store.queries.clear();
    const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInvalidParams);
    CHECK(r["error"]["message"] == drp::removed_since_too_old_message(kRemovalsSince + 10));
    CHECK(r["error"]["message"].get<std::string>().find("complete_since=" +
                                                         std::to_string(kRemovalsSince + 10)) !=
          std::string::npos);
    CHECK(r["error"]["data"]["retry_after_ms"].is_null());
    CHECK(t.removals_store.queries.size() == 1); // the rows were read first and then discarded
    CHECK(t.domain_rows.empty());
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_device_removals|denied");
    CHECK(r.dump().find("\"r1\"") == std::string::npos);
}

TEST_CASE("mcp list_device_removals: a first page whose watermark is below complete_since is a retryable error",
          "[mcp][hardware][removals][complete_since][claim-warming]") {
    Twin t;
    seed_removals(t, 2);
    const std::int64_t claim = t.removals_store.watermark.value() + 119;
    t.removals_store.complete_since = claim;
    t.clear_audit();
    const json r = t.call("list_device_removals", {{"removed_since", claim}});
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["data"]["retry_after_ms"] == 120000);
    CHECK(r["error"]["data"]["remediation"].get<std::string>().find("retry after the hint") != std::string::npos);
    CHECK(t.removals_store.queries.size() == 1); // the rows were read first and then discarded
    CHECK(r.dump().find("\"removals\"") == std::string::npos); // nothing served
    CHECK(t.domain_rows.empty());
    // Every MCP call is logged: the generic call row only (no domain row, a failure outcome).
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_device_removals|failure");
    CHECK(t.busy_seen.empty());
    CHECK_FALSE(r["error"]["data"].contains("audit_persisted")); // the row persisted: the envelope omits the flag
    // A generic row that cannot be written is said so on the error, and nothing is served.
    t.generic_audit_ok = false;
    const json dropped = t.call("list_device_removals", {{"removed_since", claim}});
    REQUIRE(dropped.contains("error"));
    CHECK(dropped["error"]["data"]["audit_persisted"] == false);
    CHECK(dropped.dump().find("\"removals\"") == std::string::npos);
    t.generic_audit_ok = true;
    t.removals_store.watermark = claim;
    CHECK_FALSE(t.call("list_device_removals", {{"removed_since", claim}}).contains("error"));
}

TEST_CASE("mcp list_device_removals: a scope-confined caller gets a terminal -32602 and nothing is read",
          "[mcp][hardware][removals][security]") {
    Twin t;
    seed_removals(t, 2);
    for (const authz::VisibleSet& scope : {authz::VisibleSet{std::unordered_set<std::string>{"r1"}},
                                           authz::VisibleSet{std::unordered_set<std::string>{}}}) {
        t.scope = scope;
        t.clear_audit();
        t.removals_store.queries.clear();
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        CHECK(r["error"]["data"]["remediation"].get<std::string>().find("fleet-wide Inventory:Read grant") !=
              std::string::npos);
        CHECK(r.dump().find("\"r1\"") == std::string::npos); // names no device
        CHECK(t.removals_store.queries.empty());
        // Audited as a refusal on BOTH rows, like the hardware CI delta's scope refusal.
        REQUIRE(t.domain_rows.size() == 1);
        CHECK(t.domain_rows[0] == "inventory.devices.removals|denied|Inventory|fleet");
        CHECK(t.domain_details[0] == "device removals (MCP) state=needs global read");
        REQUIRE(t.generic_rows.size() == 1);
        CHECK(t.generic_rows[0] == "mcp.list_device_removals|denied");
        CHECK(t.generic_details[0] == t.domain_details[0]);
        CHECK_FALSE(r["error"]["data"].contains("audit_persisted"));
    }
    // A dropped refusal row is reported in the envelope, and the refusal stands.
    t.scope = authz::VisibleSet{std::unordered_set<std::string>{"r1"}};
    t.domain_audit_ok = false;
    const json lost = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    CHECK(lost["error"]["code"] == mcp::kInvalidParams);
    CHECK(lost["error"]["data"]["audit_persisted"] == false);
}

TEST_CASE("mcp list_device_removals: a fleet-read refusal is answered as JSON-RPC with the gate's message, and the handler audits nothing",
          "[mcp][hardware][removals][security]") {
    Twin t;
    seed_removals(t, 1);
    t.allow_fleet_read = false;
    json params = {{"name", "list_device_removals"}, {"arguments", {{"removed_since", kRemovalsSince}}}};
    auto res = t.post(json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 3}, {"params", params}}.dump());
    REQUIRE(res);
    CHECK(res->status == 403);
    const json refusal = json::parse(res->body);
    CHECK(refusal["error"]["code"] == mcp::kPermissionDenied);
    CHECK(refusal["error"]["message"] == "forbidden");
    CHECK(refusal["id"] == 3);
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty());
    CHECK(t.removals_store.reads == 0);
}

TEST_CASE("mcp list_device_removals: a failed store read is a retryable error with failure rows, never an empty page",
          "[mcp][hardware][removals][degraded]") {
    Twin t;
    seed_removals(t, 2);
    t.removals_store.degraded = true;
    const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    REQUIRE(r.contains("error"));
    CHECK_FALSE(r.contains("result"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["data"]["retry_after_ms"] == 5000);
    CHECK_FALSE(r["error"]["data"].contains("audit_persisted")); // both rows persisted: no flag
    REQUIRE(t.domain_rows.size() == 1);
    CHECK(t.domain_rows[0] == "inventory.devices.removals|failure|Inventory|fleet");
    CHECK(t.domain_details[0] == "device removals (MCP) state=store unreadable");
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_device_removals|failure");
    // A dropped failure row surfaces as audit_persisted:false (best effort: nothing is served).
    t.generic_audit_ok = false;
    const json lost = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    CHECK(lost["error"]["data"]["audit_persisted"] == false);
    CHECK(lost["error"]["data"]["retry_after_ms"] == 5000);

    // complete_since and the watermark failing are the same retryable answer.
    Twin u;
    seed_removals(u, 2);
    u.removals_store.complete_since = std::nullopt;
    CHECK(u.call("list_device_removals", {{"removed_since", kRemovalsSince}})["error"]["data"]["retry_after_ms"] == 5000);
    u.removals_store.complete_since = kRemovalsSince - 1000;
    u.removals_store.watermark = std::nullopt;
    const json nowm = u.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    CHECK(nowm["error"]["data"]["retry_after_ms"] == 5000);
    CHECK(nowm.dump().find("\"r1\"") == std::string::npos);
}

TEST_CASE("mcp list_device_removals: unwired providers answer unavailable and serve nothing",
          "[mcp][hardware][removals][degraded]") {
    Twin::Opts o;
    o.wire_removals = false;
    Twin t(o);
    const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK_FALSE(r.contains("result"));
}

TEST_CASE("mcp list_device_removals: a dropped access row withholds the page, either row",
          "[mcp][hardware][removals][security]") {
    for (const bool domain_down : {true, false}) {
        INFO(std::string(domain_down ? "domain row dropped" : "generic row dropped"));
        Twin t;
        seed_removals(t, 2);
        (domain_down ? t.domain_audit_ok : t.generic_audit_ok) = false;
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["message"] == "audit subsystem unavailable, request not served");
        CHECK(r["error"]["data"]["retry_after_ms"] == 5000);
        CHECK(r.dump().find("\"r1\"") == std::string::npos);
        // Both rows were attempted: a drop of one never hides the other.
        CHECK(t.domain_rows.size() == 1);
        CHECK(t.generic_rows.size() == 1);
    }
}

TEST_CASE("mcp list_device_removals: a saturated cap is a retryable error with no audit row",
          "[mcp][hardware][removals][bulk_read_slots]") {
    Twin t(capped(1));
    seed_removals(t, 2);
    auto held = t.ci_slots->try_acquire();
    REQUIRE(held.has_value());
    const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["data"]["retry_after_ms"] == 2000);
    CHECK(r["error"]["message"] == kRemovalsBusyMessage);
    CHECK(r.dump().find("audit_persisted") == std::string::npos);
    CHECK(t.removals_store.queries.empty());
    CHECK(t.domain_rows.empty());
    CHECK(t.generic_rows.empty());
    REQUIRE(t.busy_seen.size() == 1);
    CHECK(t.busy_seen[0] == hardware_ci_page::Surface::kMcp);
    held.reset();
    CHECK_FALSE(t.call("list_device_removals", {{"removed_since", kRemovalsSince}}).contains("error"));
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("removals REST: the slot is held through the audit write and freed after it",
          "[hardware][route][rest][removals][bulk_read_slots]") {
    Twin t(capped(1));
    seed_removals(t, 1);
    int in_use_during_audit = -1;
    t.on_domain_audit = [&] { in_use_during_audit = t.ci_slots->in_use(); };
    const auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(in_use_during_audit == 1); // the read finished, the audit write still counts against the cap
    CHECK(t.ci_slots->in_use() == 0);
}

TEST_CASE("removals: a page whose audit row is not persisted frees its slot, on REST and on MCP",
          "[hardware][route][removals][bulk_read_slots][security]") {
    SECTION("REST") {
        Twin t(capped(1));
        seed_removals(t, 2);
        t.domain_audit_ok = false;
        int in_use_during_audit = -1;
        t.on_domain_audit = [&] { in_use_during_audit = t.ci_slots->in_use(); };
        const auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(in_use_during_audit == 1);
        CHECK(t.ci_slots->in_use() == 0); // withheld, and the cap is whole again
        // The next request is served (no slot leaked by the withheld one).
        t.domain_audit_ok = true;
        CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 200);
        CHECK(t.ci_slots->in_use() == 0);
    }
    SECTION("MCP") {
        Twin t(capped(1));
        seed_removals(t, 2);
        t.domain_audit_ok = false;
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["message"] == "audit subsystem unavailable, request not served");
        CHECK(t.ci_slots->in_use() == 0);
        t.domain_audit_ok = true;
        CHECK_FALSE(t.call("list_device_removals", {{"removed_since", kRemovalsSince}}).contains("error"));
        CHECK(t.ci_slots->in_use() == 0);
    }
}

TEST_CASE("mcp list_device_removals: the slot is held through both audit rows",
          "[mcp][hardware][removals][bulk_read_slots]") {
    Twin t(capped(1));
    seed_removals(t, 1);
    bool held_in_domain_row = false;
    bool held_in_generic_row = false;
    t.on_domain_audit = [&] { held_in_domain_row = t.ci_slots->in_use() == 1; };
    t.on_generic_audit = [&] { held_in_generic_row = t.ci_slots->in_use() == 1; };
    REQUIRE_FALSE(t.call("list_device_removals", {{"removed_since", kRemovalsSince}}).contains("error"));
    CHECK(held_in_domain_row);
    CHECK(held_in_generic_row);
    CHECK(t.ci_slots->in_use() == 0);
}

// ───────────────────────── the database epoch ────────────────────────────────

namespace {
constexpr const char* kEpochA = "e1:0123456789abcdef"; // FakeRemovalsStore's default epoch
constexpr const char* kEpochB = "e1:fedcba9876543210";
} // namespace

TEST_CASE("removals REST: every page names the epoch and a matching epoch parameter is served",
          "[hardware][route][rest][removals][epoch]") {
    Twin t;
    seed_removals(t, 3);
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=2"));
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const json first = json::parse(res->body)["data"];
    CHECK(first["epoch"] == kEpochA);
    // The cursor page names it too, and the parameter is accepted on it.
    const std::string cursor = first["next_cursor"];
    t.clear_audit();
    res = t.sink.Get(std::string(kRemovalsPath) +
                     since_query(kRemovalsSince, "&limit=2&epoch=" + std::string(kEpochA) + "&cursor=" + cursor));
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(json::parse(res->body)["data"]["epoch"] == kEpochA);
    // The first page with the parameter.
    res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&epoch=" + std::string(kEpochA)));
    CHECK(res->status == 200);
}

TEST_CASE("removals REST: a wrong epoch parameter is the terminal 400, reads no rows and writes no audit row",
          "[hardware][route][rest][removals][epoch]") {
    Twin t;
    seed_removals(t, 3);
    t.clear_audit();
    t.removals_store.queries.clear();
    const auto res = t.sink.Get(std::string(kRemovalsPath) +
                                since_query(kRemovalsSince, "&epoch=" + std::string(kEpochB)));
    REQUIRE(res);
    CHECK(res->status == 400);
    const json err = json::parse(res->body)["error"];
    CHECK(err["message"] == std::string(drp::kEpochMismatchMessage));
    CHECK(err["remediation"] == std::string(drp::kEpochMismatchRemediation));
    CHECK(err["retry_after_ms"].is_null()); // terminal
    CHECK(t.removals_store.queries.empty()); // nothing read
    CHECK(t.removals_store.watermark_calls == 0);
    CHECK(t.domain_rows.empty());
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK(res->get_header_value("Cache-Control") == "no-store");
    CHECK(res->body.find("r1") == std::string::npos);
}

TEST_CASE("removals REST: a cursor from another epoch is the epoch 400 even with no epoch parameter",
          "[hardware][route][rest][removals][epoch]") {
    Twin t;
    seed_removals(t, 3);
    auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=1"));
    REQUIRE(res);
    const std::string cursor = json::parse(res->body)["data"]["next_cursor"];
    t.removals_store.epoch = kEpochB; // the database was restored between two pages
    t.clear_audit();
    t.removals_store.queries.clear();
    res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, "&limit=1&cursor=" + cursor));
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(json::parse(res->body)["error"]["message"] == std::string(drp::kEpochMismatchMessage)); // not "invalid cursor"
    CHECK(t.removals_store.queries.empty());
    CHECK(t.domain_rows.empty());
    // A consumer that sends no epoch and no cursor is served (documented as unprotected).
    CHECK(t.sink.Get(std::string(kRemovalsPath) + since_query())->status == 200);
}

TEST_CASE("removals REST: a malformed epoch parameter is a 400 with its own message, never read as absent",
          "[hardware][route][rest][removals][epoch]") {
    Twin t;
    seed_removals(t, 2);
    for (const std::string q : {"&epoch=", "&epoch=garbage", "&epoch=E1:0123456789ABCDEF",
                                "&epoch=e1:0123456789abcdef0"}) {
        INFO(q);
        t.clear_audit();
        t.removals_store.queries.clear();
        const auto res = t.sink.Get(std::string(kRemovalsPath) + since_query(kRemovalsSince, q));
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(json::parse(res->body)["error"]["message"] == std::string(drp::kEpochInvalidMessage));
        CHECK(t.removals_store.queries.empty());
        CHECK(t.domain_rows.empty());
    }
}

TEST_CASE("removals REST: a failed or unwired epoch provider is a 503, never a page without an epoch",
          "[hardware][route][rest][removals][epoch][degraded]") {
    SECTION("the read fails") {
        Twin t;
        seed_removals(t, 2);
        t.removals_store.epoch = std::nullopt;
        t.clear_audit();
        t.removals_store.queries.clear();
        const auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
        CHECK(t.removals_store.queries.empty()); // no rows were read
        REQUIRE(t.domain_rows.size() == 1);
        CHECK(t.domain_rows[0] == "inventory.devices.removals|failure|Inventory|fleet");
        CHECK(res->body.find("r1") == std::string::npos);
    }
    SECTION("the provider is unwired") {
        Twin::Opts o;
        o.wire_removals_epoch = false;
        Twin t(o);
        seed_removals(t, 1);
        const auto res = t.sink.Get(std::string(kRemovalsPath) + since_query());
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(t.removals_store.queries.empty());
    }
}

TEST_CASE("mcp list_device_removals: epoch on every page, parity with REST, -32602 on a mismatch",
          "[mcp][hardware][removals][epoch]") {
    Twin t;
    seed_removals(t, 3);
    // The success body is REST's, byte for byte, epoch included.
    const json rest = [&] {
        auto res = t.sink.Get(std::string(kRemovalsPath) +
                              since_query(kRemovalsSince, "&limit=2&epoch=" + std::string(kEpochA)));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return json::parse(res->body)["data"];
    }();
    t.clear_audit();
    const json r = t.call("list_device_removals",
                          {{"removed_since", kRemovalsSince}, {"limit", 2}, {"epoch", kEpochA}});
    REQUIRE_FALSE(r.contains("error"));
    CHECK(r["result"]["structuredContent"] == rest);
    CHECK(r["result"]["structuredContent"]["epoch"] == kEpochA);
    CHECK(schema_violation(removals_output_schema(t), r["result"]["structuredContent"]) == "");
    // The cursor page carries it as well.
    const std::string cursor = r["result"]["structuredContent"]["next_cursor"];
    const json next = t.call("list_device_removals", {{"removed_since", kRemovalsSince}, {"limit", 2},
                                                      {"cursor", cursor}, {"epoch", kEpochA}});
    REQUIRE_FALSE(next.contains("error"));
    CHECK(next["result"]["structuredContent"]["epoch"] == kEpochA);

    // A mismatch (parameter): -32602, the exact shared text, terminal, nothing read, only the generic row.
    t.clear_audit();
    t.removals_store.queries.clear();
    const json bad = t.call("list_device_removals",
                            {{"removed_since", kRemovalsSince}, {"epoch", kEpochB}});
    REQUIRE(bad.contains("error"));
    CHECK(bad["error"]["code"] == mcp::kInvalidParams);
    CHECK(bad["error"]["message"] == std::string(drp::kEpochMismatchMessage));
    CHECK(bad["error"]["data"]["remediation"] == std::string(drp::kEpochMismatchRemediation));
    CHECK(bad["error"]["data"]["retry_after_ms"].is_null());
    CHECK(t.removals_store.queries.empty());
    CHECK(t.domain_rows.empty());
    REQUIRE(t.generic_rows.size() == 1);
    CHECK(t.generic_rows[0] == "mcp.list_device_removals|denied");
    CHECK(t.generic_details[0] == "invalid arguments: epoch mismatch");
    CHECK(bad.dump().find("\"r1\"") == std::string::npos);

    // A cursor from another epoch is the same -32602 with no epoch argument.
    t.removals_store.epoch = kEpochB;
    t.clear_audit();
    const json stale = t.call("list_device_removals",
                              {{"removed_since", kRemovalsSince}, {"limit", 2}, {"cursor", cursor}});
    REQUIRE(stale.contains("error"));
    CHECK(stale["error"]["message"] == std::string(drp::kEpochMismatchMessage));
    CHECK(t.domain_rows.empty());
}

TEST_CASE("mcp list_device_removals: a malformed epoch argument is -32602 and the schema pattern matches the parser",
          "[mcp][hardware][removals][epoch]") {
    Twin t;
    seed_removals(t, 2);
    for (const json& bad : {json(""), json("garbage"), json("e1:0123456789ABCDEF"), json(5), json(nullptr),
                            json("e1:0123456789abcdef0")}) {
        INFO(bad.dump());
        t.clear_audit();
        t.removals_store.queries.clear();
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}, {"epoch", bad}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["message"] == std::string(drp::kEpochInvalidMessage));
        CHECK(t.removals_store.queries.empty());
        // A malformed epoch is refused on the argument alone, before any read: no audit row (an
        // epoch MISMATCH is decided after the epoch read and keeps its denied row, above).
        CHECK(t.domain_rows.empty());
        CHECK(t.generic_rows.empty());
    }
    // The tool's input pattern is the parser's: a token the parser accepts matches the pattern.
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const std::string pattern =
        tool_entry(json::parse(res->body), "list_device_removals")["inputSchema"]["properties"]["epoch"]["pattern"];
    CHECK(pattern == "^e1:[0-9a-f]{16}$");
    // Differential: the schema's own pattern string, compiled, agrees with the parser's `is_epoch_token`
    // on every token of a table, so the two cannot drift apart. (std::regex_match anchors the whole
    // string; the pattern's own anchors are redundant under it and harmless.)
    const std::regex schema_re(pattern);
    for (const std::string tok : {"e1:0123456789abcdef", "e1:0000000000000000", "e1:ffffffffffffffff",
                                  "", "e1:", "e1:0123456789abcde", "e1:0123456789abcdef0", "e1:0123456789ABCDEF",
                                  "e2:0123456789abcdef", "E1:0123456789abcdef", "0123456789abcdef",
                                  "e1:0123456789abcdeg", " e1:0123456789abcdef", "e1:0123456789abcdef ",
                                  "e1:0123456789abcdef\n", "e1:0123456789abcdé"}) {
        INFO("token: '" << tok << "'");
        CHECK(std::regex_match(tok, schema_re) == drp::is_epoch_token(tok));
    }
}

TEST_CASE("mcp list_device_removals: a failed or unwired epoch provider is a retryable error, nothing is read",
          "[mcp][hardware][removals][epoch][degraded]") {
    SECTION("the read fails") {
        Twin t;
        seed_removals(t, 2);
        t.removals_store.epoch = std::nullopt;
        t.removals_store.queries.clear();
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"] == 5000);
        CHECK(t.removals_store.queries.empty());
        CHECK(r.dump().find("\"r1\"") == std::string::npos);
    }
    SECTION("the provider is unwired") {
        Twin::Opts o;
        o.wire_removals_epoch = false;
        Twin t(o);
        seed_removals(t, 1);
        const json r = t.call("list_device_removals", {{"removed_since", kRemovalsSince}});
        REQUIRE(r.contains("error"));
        CHECK_FALSE(r.contains("result"));
        CHECK(t.removals_store.queries.empty());
    }
}

// ───────────────────────── derived hardware facts ──────────────────────────────

namespace {

struct DerivedFixture {
    const char* id;
    const char* chassis_type;
    const char* model;
    const char* cpu_model;
    // The literal cells the serving build must write, from the rule definitions and never from
    // calling the derivation header. An empty string stands for null.
    const char* device_type;
    const char* cpu_family;
    int cpu_generation; // 0 = null
    const char* marketing_name;
};

// One derivable fixture per OS. Provenance: the macOS estate reports hw.model and the CPU brand
// string, the Linux and Windows estates report the SMBIOS chassis name, a product string and the
// processor name string.
constexpr std::array<DerivedFixture, 3> kDerivedFixtures{{
    {"mac", "", "Mac16,10", "Apple M4", "desktop", "Apple M4", 4, "Mac mini (2024)"},
    {"lin", "Notebook", "20XW0055GE", "Intel(R) Core(TM) i7-1185G7 @ 3.00GHz", "laptop", "Core i7", 11,
     ""},
    {"win", "Desktop", "", "AMD Ryzen 7 5800X 8-Core Processor", "desktop", "Ryzen 7", 5, ""},
}};

void expect_derived_cells(const json& ci, const DerivedFixture& f) {
    const auto text = [](const char* s) { return *s == '\0' ? json(nullptr) : json(s); };
    const auto source = [&](bool set) { return set ? json("derived") : json(nullptr); };
    CHECK(ci["device_type"] == text(f.device_type));
    CHECK(ci["device_type_source"] == source(*f.device_type != '\0'));
    CHECK(ci["cpu_family"] == text(f.cpu_family));
    CHECK(ci["cpu_family_source"] == source(*f.cpu_family != '\0'));
    CHECK(ci["cpu_generation"] == (f.cpu_generation == 0 ? json(nullptr) : json(f.cpu_generation)));
    CHECK(ci["cpu_generation_source"] == source(f.cpu_generation != 0));
    CHECK(ci["marketing_name"] == text(f.marketing_name));
    CHECK(ci["marketing_name_source"] == source(*f.marketing_name != '\0'));
}

} // namespace

TEST_CASE("mcp hardware twins: get_hardware_ci serves the derived cells, equal to REST byte for byte",
          "[mcp][hardware][derived]") {
    Twin t;
    REQUIRE(kDerivedFixtures.size() == 3);
    for (const auto& f : kDerivedFixtures) {
        HardwareCiDetail d = full_detail(f.id);
        auto rec = **d.ci;
        rec.chassis_type = f.chassis_type;
        rec.model = f.model;
        rec.cpu_model = f.cpu_model;
        d.ci = std::optional<DeviceCiRecord>{rec};
        t.ci_by_id[f.id] = d;
    }
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json get_schema = tool_entry(json::parse(res->body), "get_hardware_ci")["outputSchema"];
    for (const auto& f : kDerivedFixtures) {
        INFO("device " << f.id);
        const json mcp = t.call("get_hardware_ci", {{"agent_id", f.id}});
        REQUIRE_FALSE(mcp.contains("error"));
        // The literal values first, then the byte identity with the REST record.
        expect_derived_cells(mcp["result"]["structuredContent"]["ci"], f);
        const json rest = t.rest_data(std::string("/api/v1/hardware/") + f.id);
        CHECK(mcp["result"]["structuredContent"].dump() == rest.dump());
        CHECK(schema_violation(get_schema, mcp["result"]["structuredContent"]) == "");
    }
}

TEST_CASE("mcp list_hardware_ci_records: rows carry the derived cells, equal to the REST page byte for byte",
          "[mcp][hardware][ci_page][derived]") {
    Twin t;
    for (const auto& f : kDerivedFixtures) {
        auto rec = yuzu::server::test::make_ci_record(f.id);
        rec.chassis_type = f.chassis_type;
        rec.model = f.model;
        rec.cpu_model = f.cpu_model;
        t.ci_store.add(std::move(rec));
    }
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json schema = tool_entry(json::parse(res->body), "list_hardware_ci_records")["outputSchema"];
    const json mcp = t.call("list_hardware_ci_records");
    REQUIRE_FALSE(mcp.contains("error"));
    const json page = mcp["result"]["structuredContent"];
    REQUIRE(page["devices"].size() == kDerivedFixtures.size());
    for (const auto& row : page["devices"])
        for (const auto& f : kDerivedFixtures)
            if (row["agent_id"] == f.id)
                expect_derived_cells(row["ci"], f);
    CHECK(page == t.rest_data("/api/v1/hardware-ci"));
    CHECK(schema_violation(schema, page) == "");
}

TEST_CASE("mcp hardware twins: the output schemas list the eight derived keys as required",
          "[mcp][hardware][derived]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const json get_ci = tool_entry(listed, "get_hardware_ci")["outputSchema"]["properties"]["ci"];
    const json records_ci =
        tool_entry(listed, "list_hardware_ci_records")["outputSchema"]["properties"]["devices"]["items"]
                  ["properties"]["ci"];
    for (const json* ci : {&get_ci, &records_ci}) {
        for (const char* key : {"device_type", "device_type_source", "cpu_family", "cpu_family_source",
                                "cpu_generation", "cpu_generation_source", "marketing_name",
                                "marketing_name_source"}) {
            INFO(key);
            CHECK((*ci)["properties"].contains(key));
            CHECK(std::find((*ci)["required"].begin(), (*ci)["required"].end(), key) !=
                  (*ci)["required"].end());
        }
        CHECK((*ci)["properties"]["cpu_generation"]["type"] == json::array({"integer", "null"}));
    }
}

TEST_CASE("mcp hardware twins: the descriptions name the derived cells and the refresh contract",
          "[mcp][hardware][derived]") {
    Twin t;
    auto res = t.post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const json listed = json::parse(res->body);
    const std::string get_desc = tool_entry(listed, "get_hardware_ci")["description"].get<std::string>();
    for (const char* needle : {"ci.device_type", "ci.cpu_family", "ci.cpu_generation", "ci.marketing_name",
                               "a _source key of derived", "null when no rule or table row matches"})
        CHECK(get_desc.find(needle) != std::string::npos);
    const std::string list_desc =
        tool_entry(listed, "list_hardware_ci_records")["description"].get<std::string>();
    for (const char* needle :
         {"The derived cells device_type, cpu_family, cpu_generation and marketing_name",
          "each carry a _source key of derived",
          "always take last_seen and the derived cells from the row",
          "a delta pull does not deliver a derived cell on a record whose stored content did not change",
          "the scheduled full walk is what delivers them"})
        CHECK(list_desc.find(needle) != std::string::npos);
}
