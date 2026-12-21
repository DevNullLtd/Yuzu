/// @file test_device_routes.cpp
/// Route-level tests for the shared device page's list/page/info surfaces and
/// the "Get live info" dispatch/poll routes (/fragments/device/live{,/run,/result}).
/// Driven in-process through TestRouteSink (no httplib acceptor, #438), with stub
/// auth/perm/dispatch/responses/audit fns and a `FakeDeviceApi` (ADR-0031 WS-A4
/// wave 2 — DeviceRoutes now takes a `shared_ptr<const DeviceApi>` instead of the
/// old DevicesFn/LookupFn provider pair). The DEX/Guardian device-lens tests moved
/// to test_device_lens_routes.cpp (DeviceLensRoutes, split out of DeviceRoutes).
///
/// These complement the pure-renderer tests in test_device_ui.cpp: the renderer
/// tests are data-in/HTML-out, but the result-route poll keeps POINTERS into the
/// responses vector across the scan loop — a use-after-free crashed the server
/// the instant live output arrived (the temporary returned by responses_fn_ was
/// iterated directly). The "data renders" sections below drive that exact path,
/// so the bug is caught here (deterministically under ASan in nightly CI).

#include "device_routes.hpp"
#include "execution_scope_rules.hpp" // execution_owner_key: the owner-admits closure server.cpp builds
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace yuzu::server;

namespace {

// Minimal test double for the DeviceApi seam (ADR-0031 WS-A4 wave 2). `rows`
// backs list_devices() and list_devices_basic() (UNSCOPED -- DeviceRoutes applies its own
// visible_set_fn filter, matching the real seam's contract); `details` backs lookup_device()
// by agent_id (explicit per-id entries take precedence). `device_os_ptr`, when
// wired and non-empty, makes lookup_device(ANY id without an explicit `details`
// entry) resolve to a bare identity row carrying that OS — the K-4 live-result
// os-lookup tests' idiom, read dynamically (not snapshotted at harness
// construction) so a test can flip `device_os` after construction. `degraded_ids`
// makes lookup_device(id) return DeviceReadError::kDegraded for that id.
class FakeDeviceApi : public DeviceApi {
public:
    std::vector<DeviceListRow> rows;
    std::unordered_map<std::string, DeviceDetail> details;
    std::vector<std::string> degraded_ids;
    const std::string* device_os_ptr = nullptr;

    // Call counters: which list method a route used is the property under test for the
    // "callers that discard the per-device backend must not pay for it" pin below.
    mutable int full_list_calls = 0;
    mutable int basic_list_calls = 0;

    [[nodiscard]] std::vector<DeviceListRow> list_devices() const override {
        ++full_list_calls;
        return rows;
    }
    [[nodiscard]] std::vector<DeviceListRow> list_devices_basic() const override {
        ++basic_list_calls;
        auto out = rows;
        for (auto& r : out)
            r.guardian_backend.reset();
        return out;
    }

    [[nodiscard]] std::expected<std::optional<DeviceDetail>, DeviceReadError>
    lookup_device(const std::string& id) const override {
        if (std::find(degraded_ids.begin(), degraded_ids.end(), id) != degraded_ids.end())
            return std::unexpected(DeviceReadError::kDegraded);
        if (auto it = details.find(id); it != details.end())
            return std::optional<DeviceDetail>{it->second};
        if (device_os_ptr && !device_os_ptr->empty()) {
            DeviceDetail d;
            d.row.agent_id = id;
            d.row.os = *device_os_ptr;
            return std::optional<DeviceDetail>{d};
        }
        return std::optional<DeviceDetail>{std::nullopt};
    }
};

// A confinement provider that ignores `username` and always returns the SAME
// fixed set — matches the pre-rewire tests' username-agnostic DevicesFn fakes.
DeviceRoutes::VisibleSetFn fixed_scope(std::set<std::string> ids) {
    return [ids = std::move(ids)](const std::string&) -> std::optional<std::set<std::string>> {
        return ids;
    };
}

// The operator the live harness signs in as, and the owner a hand-written dispatch record names
// (#9163): the card result renders only for the operator who dispatched the command.
constexpr const char* kLiveOperator = "alice";
constexpr const char* kOtherOperator = "bob";

// A dispatch record as the server writes it: the plugin and action dispatched, and the owner.
CommandRecord owned_record(std::string plugin, std::string action,
                           std::string owner = kLiveOperator) {
    return CommandRecord{.plugin = std::move(plugin),
                         .action = std::move(action),
                         .owner_key = std::move(owner)};
}

// A live-route harness: stub fns + a registered DeviceRoutes over a TestRouteSink.
struct LiveHarness {
    yuzu::MetricsRegistry metrics; // declared before `routes`, which borrows it
    yuzu::server::test::TestRouteSink sink;
    DeviceRoutes routes;

    int dispatched = 0;
    int fake_sent = 1;
    std::string seen_plugin, seen_action, seen_id;            // LAST dispatch (compat)
    std::vector<std::pair<std::string, std::string>> seen_dispatches; // ALL (plugin,action)
    std::vector<DexAgentResponse> fake_rows;                  // default response store contents
    std::unordered_map<std::string, std::vector<DexAgentResponse>> rows_by_cmd; // per-command override
    std::string audited;                                      // "action|result|target_id" (the LAST row)
    std::string audited_detail;                               // the LAST row's detail text
    int audit_count = 0;                                      // rows written, to observe "exactly one"
    bool allow_execute = true;
    bool audit_ok = true;      // #1647: flip to drop the evidence row (audit_fn → false)
    bool audit_throws = false; // #1647: flip to throw a bad_alloc-class fault from audit_fn
    std::string device_os;     // K-4: lookup_fn returns a DeviceRow with this os when non-empty

    // #9219: the server's dispatch record the result poll must find bound to the kind. By default
    // it is what the harness's own dispatch recorded, so the tests that run a card and poll it see
    // a bound record; a result request that hand-writes a command id without dispatching falls back
    // to the polled kind's own (plugin, action) so the older tests keep their meaning.
    std::unordered_map<std::string, CommandRecord> recorded; // command id -> dispatched record
    std::unordered_map<std::string, std::optional<CommandRecord>> record_override; // nullopt = miss
    std::set<std::string> record_degraded;                   // command ids whose read degrades
    // Command ids whose read reports a degrade reason AND still hands back the matching record.
    std::set<std::string> record_degraded_bound;
    std::string last_kind;                                   // `kind` of the latest request
    std::string degrade_reason = "query_failed"; // the reason a degraded record read reports
    std::string service_scope; // non-empty: the session is a service-scoped token (the ceiling)
    std::string session_user = kLiveOperator; // the signed-in operator (flip to a second operator)
    int response_reads = 0; // stored-row reads (`responses_fn`): a refused poll must leave it at 0

    // The two live-card counters, read by label. Reading creates a series at 0, which is fine here.
    double no_verdict(const std::string& surface = "dashboard") {
        return metrics.counter("yuzu_server_live_ceiling_no_verdict_total", {{"surface", surface}})
            .value();
    }
    double degraded_count(const std::string& reason) {
        return metrics
            .counter("yuzu_server_live_result_record_lookup_degraded_total", {{"reason", reason}})
            .value();
    }

    LiveHarness() {
        auto okAuth = [this](const httplib::Request&, httplib::Response&) {
            auth::Session session;
            session.username = session_user;
            session.token_scope_service = service_scope;
            return std::optional<auth::Session>(std::move(session));
        };
        auto perm = [](const httplib::Request&, httplib::Response&, const std::string&,
                       const std::string&) { return true; };
        // The live routes gate per-device via scoped_perm (not the unscoped perm):
        // Read always allowed; Execute toggled by allow_execute.
        auto scoped_perm = [this](const httplib::Request& req, httplib::Response&,
                                  const std::string&, const std::string& op, const std::string&) {
            // Runs before the record lookup on every live request; remembers the polled kind for
            // the fallback record below.
            last_kind = req.has_param("kind") ? req.get_param_value("kind") : "";
            return op == "Execute" ? allow_execute : true;
        };
        // device_os empty by default: exercises the content-sniff fallback.
        auto api = std::make_shared<FakeDeviceApi>();
        api->device_os_ptr = &device_os;
        auto dispatch = [this](const yuzu::server::auth::Session& sess, const std::string& plugin,
                               const std::string& action, const std::vector<std::string>& ids,
                               const std::string&,
                               const std::unordered_map<std::string, std::string>&)
            -> yuzu::server::ConfinedDispatchOutcome {
            ++dispatched;
            seen_plugin = plugin;
            seen_action = action;
            seen_id = ids.empty() ? "" : ids.front();
            seen_dispatches.emplace_back(plugin, action);
            // command_id prefix MUST be <plugin>- so the result route accepts it.
            // The record names the dispatching operator, as the production stamp does.
            recorded[plugin + "-test"] = owned_record(
                plugin, action, record_owner_of(execution_owner_key(sess)));
            return {.sent = fake_sent, .command_id = plugin + "-test"};
        };
        auto record_lookup = [this](const std::string& cmd,
                                    std::string* degrade) -> std::optional<CommandRecord> {
            if (record_degraded.contains(cmd)) {
                if (degrade) *degrade = degrade_reason;
                return std::nullopt;
            }
            if (record_degraded_bound.contains(cmd) && degrade) *degrade = degrade_reason;
            if (auto o = record_override.find(cmd); o != record_override.end()) return o->second;
            if (auto d = recorded.find(cmd); d != recorded.end()) return d->second;
            const std::string prefix = cmd.substr(0, cmd.find('-'));
            if (const auto lk = live::resolve_dashboard_kind(last_kind)) {
                if (prefix == lk->plugin) return owned_record(lk->plugin, lk->action);
                if (prefix == lk->plugin2) return owned_record(lk->plugin2, lk->action2);
            }
            return std::nullopt;
        };
        auto responses = [this](const std::string& cmd, const std::string& /*agent_id*/) {
            ++response_reads;
            // #1634: production scopes by agent_id at the store seam; the stub returns
            // by command_id and relies on the route's post-filter for isolation tests.
            auto it = rows_by_cmd.find(cmd);
            auto out = it != rows_by_cmd.end() ? it->second : fake_rows;
            // #9164: production rows carry the SERVER-recorded plugin, which for a command this route
            // dispatched is the plugin its id is prefixed with. A fixture row that names no plugin
            // gets that label; one that names a plugin keeps it (the mismatch cases below).
            const std::string recorded = cmd.substr(0, cmd.find('-'));
            for (auto& r : out)
                if (r.plugin.empty()) r.plugin = recorded;
            return out;
        };
        auto audit = [this](const httplib::Request&, const std::string& a, const std::string& r,
                            const std::string&, const std::string& tid,
                            const std::string& detail) -> bool {
            audited = a + "|" + r + "|" + tid;
            audited_detail = detail;
            ++audit_count;
            // #1647: the row is recorded before the throw so `audited` still proves the
            // site was reached; the throw then exercises the shared helper's catch-arm.
            if (audit_throws)
                throw std::runtime_error("audit DB write blew up");
            return audit_ok; // DexRoutes::AuditFn (aliased by DeviceRoutes) is bool-returning (#1549)
        };
        routes.set_command_record_fn(record_lookup);
        // The closure server.cpp builds once: the real owner key's `owns`.
        routes.set_record_owner_admits_fn(
            [](const auth::Session& s, const CommandRecord& r) {
                return execution_owner_key(s).owns(r);
            });
        routes.set_metrics(&metrics);
        routes.register_routes(sink, okAuth, perm, scoped_perm, api, /*visible_set_fn=*/{},
                               /*dex_score_fn=*/{}, dispatch, responses, audit);
    }
};

} // namespace

TEST_CASE("device live shell: serves a collapsible card per kind + chrome", "[device][routes]") {
    LiveHarness h;
    auto r = h.sink.Get("/fragments/device/live?id=a-1");
    REQUIRE(r);
    CHECK(r->status == 200);
    // uptime is the hidden KPI loader; the cards cover the rest of the snapshot.
    CHECK(r->body.find("/fragments/device/live/run?id=a-1&amp;kind=uptime") != std::string::npos);
    CHECK(r->body.find("/fragments/device/live/run?id=a-1&amp;kind=process_tree") != std::string::npos);
    CHECK(r->body.find("/fragments/device/live/run?id=a-1&amp;kind=services") != std::string::npos);
    CHECK(r->body.find("/fragments/device/live/run?id=a-1&amp;kind=arp") != std::string::npos);
    CHECK(r->body.find("/fragments/device/live/run?id=a-1&amp;kind=dns_cache") != std::string::npos);
    CHECK(r->body.find("/fragments/device/live/run?id=a-1&amp;kind=capture_sources") != std::string::npos);
    // Snapshot chrome: collapsible cards + expand-all + pop-out (CSP-safe inline handlers).
    CHECK(r->body.find("class=\"ls-card\"") != std::string::npos);
    CHECK(r->body.find("lsToggleAll(this)") != std::string::npos);
    CHECK(r->body.find("lsPopOut(event,this)") != std::string::npos);
}

TEST_CASE("device live run: dispatches the right plugin and audits per-kind", "[device][routes]") {
    SECTION("uptime -> os_info/uptime, audited as device.live.uptime") {
        LiveHarness h;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=uptime");
        REQUIRE(r);
        CHECK(h.dispatched == 1);
        CHECK(h.seen_plugin == "os_info");
        CHECK(h.seen_action == "uptime");
        CHECK(h.seen_id == "a-1");
        // Polling stub points back at the result route with the command_id + kind.
        CHECK(r->body.find("/fragments/device/live/result?command_id=os_info-test") !=
              std::string::npos);
        CHECK(r->body.find("kind=uptime") != std::string::npos);
        // Usage vs machine-health audit split (works-council posture). The result
        // is "dispatched" (not "success") — the outcome isn't known at dispatch time
        // and this stays in lockstep with the REST sibling.
        CHECK(h.audited == "device.live.uptime|dispatched|a-1");
    }
    SECTION("processes -> processes/list_hashed, audited as device.live.processes") {
        LiveHarness h;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=processes");
        REQUIRE(r);
        CHECK(h.seen_plugin == "processes");
        CHECK(h.seen_action == "list_hashed"); // hashed variant carries the SHA-256
        CHECK(h.audited == "device.live.processes|dispatched|a-1");
    }
    SECTION("offline device (sent=0): honest note, no polling, no auto-fire") {
        LiveHarness h;
        h.fake_sent = 0;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=uptime");
        REQUIRE(r);
        CHECK(r->body.find("Device offline") != std::string::npos);
        CHECK(r->body.find("hx-trigger") == std::string::npos);
        CHECK(h.audited == "device.live.uptime|no_agents|a-1");
    }
    SECTION("unknown kind is rejected (allowlist) before any dispatch") {
        LiveHarness h;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=bogus");
        REQUIRE(r);
        CHECK(r->status == 400);
        CHECK(h.dispatched == 0);
    }
    SECTION("Execute denied: honest note, no dispatch") {
        LiveHarness h;
        h.allow_execute = false;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=uptime");
        REQUIRE(r);
        CHECK(r->body.find("Execute") != std::string::npos);
        CHECK(h.dispatched == 0);
    }
}

// #1647 catch-arm parity: the device.live.* DISPATCH audit set Sec-Audit-Failed on a
// returns-false but had NO try/catch — a throwing audit_fn escaped the handler (httplib
// → 500). Routed through the shared rest_audit.hpp chokepoint, a throw is now caught and
// flags the header, while the post-dispatch SET-AND-PROCEED posture is unchanged (the
// dispatch already happened; the panel still polls for the result).
TEST_CASE("device live run: audit-persist gap surfaces Sec-Audit-Failed, still polls",
          "[device][routes][audit]") {
    SECTION("a dropped audit row (audit_fn → false)") {
        LiveHarness h;
        h.audit_ok = false;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=uptime");
        REQUIRE(r);
        CHECK(r->status == 200); // set-and-proceed
        CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(h.dispatched == 1); // the audit failure did not block the dispatch
        CHECK(r->body.find("/fragments/device/live/result") != std::string::npos);
    }
    SECTION("a throwing audit_fn is caught, never escapes the handler") {
        LiveHarness h;
        h.audit_throws = true;
        std::unique_ptr<httplib::Response> r;
        CHECK_NOTHROW(r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=uptime"));
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(h.dispatched == 1);
        CHECK(r->body.find("/fragments/device/live/result") != std::string::npos);
    }
    SECTION("clean path sets NO Sec-Audit-Failed header") {
        LiveHarness h; // audit_ok=true, audit_throws=false
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=uptime");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->get_header_value("Sec-Audit-Failed").empty());
        CHECK(h.audited == "device.live.uptime|dispatched|a-1");
    }
}

// The regression centrepiece: the result poll keeps pointers into the responses
// vector across the scan, then renders AFTER the loop. Iterating the temporary
// (the original bug) is a use-after-free; these sections drive that path with
// real output and assert the rendered result.
TEST_CASE("device live result: output renders, server survives the poll", "[device][routes]") {
    SECTION("uptime output -> KPI out-of-band swap, polling stops") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 0, "uptime_seconds|181740\nuptime_display|2d 2h 29m", ""}};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("2d 2h 29m") != std::string::npos);
        CHECK(r->body.find("id=\"ls-kpi-uptime\"") != std::string::npos); // fills the KPI tile
        CHECK(r->body.find("hx-swap-oob=\"true\"") != std::string::npos);
        CHECK(r->body.find("hx-trigger") == std::string::npos); // resolved, no re-poll
    }
    SECTION("processes output -> PID/name/hash table (proc|pid|name|sha256|path)") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 0,
                        "proc|0|[System Process]||\n"
                        "proc|4|System||\n"
                        "proc|123|sh|"
                        "deadbeefcafe0000111122223333444455556666777788889999aaaabbbbccccdddd|"
                        "/bin/sh",
                        ""}};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=processes-test&agent_id=a-1&kind=processes&n=1");
        REQUIRE(r);
        CHECK(r->body.find("running processes") != std::string::npos);
        CHECK(r->body.find("[System Process]") != std::string::npos);
        CHECK(r->body.find("123") != std::string::npos);
        CHECK(r->body.find("deadbeefcafe0000") != std::string::npos); // truncated hash rendered
        CHECK(r->body.find("/bin/sh") != std::string::npos);          // path rendered
    }
    SECTION("pending (no rows yet) -> re-poll with n+1") {
        LiveHarness h; // fake_rows empty
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("&amp;n=2") != std::string::npos);
    }
    SECTION("another agent's rows never render here") {
        LiveHarness h;
        h.fake_rows = {{"OTHER", 0, "uptime_display|9d 9h", ""}};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("9d 9h") == std::string::npos); // filtered by agent_id
    }
    SECTION("agent error payload is surfaced, escaped") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 0, "error|<b>boom</b>", ""}};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("reported an error") != std::string::npos);
        CHECK(r->body.find("<b>boom</b>") == std::string::npos); // escaped, not raw
    }
    SECTION("terminal failure frame -> honest failure note") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 2, "", "plugin crashed"}}; // status>=2, no output
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("failed on the device") != std::string::npos);
    }
    SECTION("terminal SUCCESS with empty output renders now, no false timeout (UP-1)") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "", ""}}; // SUCCESS (status 1), no output
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=processes-test&agent_id=a-1&kind=processes&n=1");
        REQUIRE(r);
        CHECK(r->body.find("No processes returned") != std::string::npos); // empty result rendered
        CHECK(r->body.find("hx-trigger") == std::string::npos);            // not re-polled
        CHECK(r->body.find("No result is shown") == std::string::npos);             // NOT a false timeout
    }
    SECTION("command_id whose prefix doesn't match the kind's plugin is rejected") {
        LiveHarness h;
        // kind=uptime expects os_info-; an echo- id must not be pollable here.
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=echo-deadbeef&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->status == 400);
    }
    SECTION("timeout (attempt cap) is honest, stops polling") {
        LiveHarness h; // empty rows
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=40");
        REQUIRE(r);
        CHECK(r->body.find("No result is shown") != std::string::npos);
        CHECK(r->body.find("hx-trigger") == std::string::npos);
    }
    SECTION("below the attempt cap keeps polling (cap raised for hash latency)") {
        LiveHarness h; // empty rows
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=20");
        REQUIRE(r);
        CHECK(r->body.find("No result is shown") == std::string::npos); // 20 < 40 -> still polling
        CHECK(r->body.find("&amp;n=21") != std::string::npos);
    }
}

// #1703: the RESULT poll — where the real process-tree/DNS/connections/users PII
// actually reaches the operator — must funnel through the behavioural-PII audit
// chokepoint, not only the /run dispatch. These assert the audit fires when
// output is served, stays silent on the error/failure/timeout notes, and adopts
// the dashboard set-and-proceed posture (renders anyway, raises Sec-Audit-Failed).
TEST_CASE("device live result: rendering PII audits at the result chokepoint",
          "[device][routes][audit]") {
    SECTION("real output audits device.live.<kind>|rendered and renders") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 0, "uptime_display|2d 2h 29m", ""}};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("2d 2h 29m") != std::string::npos);
        CHECK(h.audited == "device.live.uptime|rendered|a-1");
        CHECK(r->get_header_value("Sec-Audit-Failed").empty());
    }
    SECTION("terminal success-empty output audits device.live.<kind>|rendered_empty") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "", ""}}; // SUCCESS, no output
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=processes-test&agent_id=a-1&kind=processes&n=1");
        REQUIRE(r);
        CHECK(r->body.find("No processes returned") != std::string::npos);
        CHECK(h.audited == "device.live.processes|rendered_empty|a-1");
    }
    SECTION("a dropped audit row on a result poll still renders but sets Sec-Audit-Failed") {
        LiveHarness h;
        h.audit_ok = false; // audit_fn → false (evidence row dropped)
        h.fake_rows = {{"a-1", 0, "uptime_display|2d 2h 29m", ""}};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("2d 2h 29m") != std::string::npos);          // set-and-proceed
        CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("a throwing audit_fn on a result poll is caught, still renders") {
        LiveHarness h;
        h.audit_throws = true;
        h.fake_rows = {{"a-1", 0, "uptime_display|2d 2h 29m", ""}};
        std::unique_ptr<httplib::Response> r;
        CHECK_NOTHROW(r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1"));
        REQUIRE(r);
        CHECK(r->body.find("2d 2h 29m") != std::string::npos);
        CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("the error/failure/timeout notes render NO PII and are not audited") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 0, "error|boom", ""}}; // agent error payload
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("reported an error") != std::string::npos);
        CHECK(h.audited.empty()); // no PII served -> no result-chokepoint audit
    }
}

// The expanded live-snapshot kinds each map to ONE real plugin action with its own
// audit verb. process_tree additionally dual-dispatches its connection join.
TEST_CASE("device live run: expanded kinds map to the right plugin/action + audit",
          "[device][routes]") {
    struct Case { const char* kind; const char* plugin; const char* action; const char* verb; };
    const Case cases[] = {
        {"services", "services", "list", "device.live.services"},
        {"users", "users", "logged_on", "device.live.users"},
        {"netconfig", "network_config", "ip_addresses", "device.live.netconfig"},
        {"arp", "network_config", "arp", "device.live.arp"},
        {"dns_cache", "network_config", "dns_cache", "device.live.dns_cache"},
        {"listening", "network_diag", "listening", "device.live.listening"},
        {"connections", "network_diag", "connections", "device.live.connections"},
        {"capture_sources", "echo", "status", "device.live.capture_sources"},
        {"disk", "disk_space", "free", "device.live.disk"},
        // Round-3 item 11: ten physical-hardware "generic pipe-row" kinds
        // (live_model.hpp LiveKind::columns/.row_prefix + device_ui.cpp
        // render_device_live_generic). Same plugin/action/verb mapping as the
        // canonical kind table — see test_device_live_generic_kinds below for
        // render-path coverage of hw_disks + thermal.
        {"hw_disks", "hardware", "disks", "device.live.hw_disks"},
        {"hw_memory", "hardware", "memory", "device.live.hw_memory"},
        {"hw_processors", "hardware", "processors", "device.live.hw_processors"},
        {"hw_drivers", "hardware", "drivers", "device.live.hw_drivers"},
        {"battery", "power_health", "battery", "device.live.battery"},
        {"thermal", "power_health", "thermal", "device.live.thermal"},
        {"smart", "disk_actions", "smart", "device.live.smart"},
        {"volumes", "disk_actions", "volumes", "device.live.volumes"},
        {"adapters", "network_config", "adapters", "device.live.adapters"},
        {"wifi", "wifi", "connected", "device.live.wifi"},
    };
    for (const auto& c : cases) {
        LiveHarness h;
        auto r = h.sink.Get(std::string("/fragments/device/live/run?id=a-1&kind=") + c.kind);
        REQUIRE(r);
        CHECK(h.seen_plugin == c.plugin);
        CHECK(h.seen_action == c.action);
        // Post-dispatch audit result is "dispatched" (dev's #1549 convention; the
        // browser polls /result separately), uniform across all live kinds.
        CHECK(h.audited == std::string(c.verb) + "|dispatched|a-1");
    }
}

TEST_CASE("device live process_tree: dual-dispatch (list_tree + connections), joined",
          "[device][routes]") {
    SECTION("run dispatches BOTH the tree and the connections, audited as process_tree") {
        LiveHarness h;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=process_tree");
        REQUIRE(r);
        CHECK(h.dispatched == 2);
        bool tree = false, conns = false;
        for (const auto& [p, a] : h.seen_dispatches) {
            if (p == "processes" && a == "list_tree") tree = true;
            if (p == "network_diag" && a == "connections") conns = true;
        }
        CHECK(tree);
        CHECK(conns);
        CHECK(h.audited == "device.live.process_tree|dispatched|a-1");
        // The poll URL carries BOTH command ids so the result can join them.
        CHECK(r->body.find("command_id=processes-test") != std::string::npos);
        CHECK(r->body.find("command_id2=network_diag-test") != std::string::npos);
    }
    SECTION("result reconstructs the tree and joins connections by pid") {
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {
            {"a-1", 1, "proc|4|0|System||\nproc|800|4|svchost.exe|abc123|C:\\\\svchost.exe", ""}};
        h.rows_by_cmd["network_diag-test"] = {
            {"a-1", 1, "conn|tcp|10.0.0.5|52000|140.82.112.4|443|800", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                            "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos);
        CHECK(r->body.find("140.82.112.4:443") != std::string::npos); // joined connection chip
        CHECK(r->body.find("abc123") != std::string::npos);           // hash on the node
        CHECK(r->body.find("id=\"ls-kpi-procs\"") != std::string::npos); // OOB process count
    }
    SECTION("a network_diag- secondary id is the ONLY accepted command_id2 prefix") {
        LiveHarness h;
        // A foreign secondary prefix (e.g. echo-) must be rejected.
        auto r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                            "&command_id2=echo-evil&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->status == 400);
    }
    SECTION("a row whose recorded plugin is not the kind's plugin never renders (#9164)") {
        LiveHarness h;
        // The id prefix matches (os_info-), but the server recorded a DIFFERENT plugin for these
        // rows: the output must not be read through this kind.
        DexAgentResponse foreign{"a-1", 1, "uptime_display|SECRET-OTHER-PLUGIN", ""};
        foreign.plugin = "echo";
        h.fake_rows = {foreign};
        auto r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("SECRET-OTHER-PLUGIN") == std::string::npos);
        // An unverified label (the record write failed) is dropped the same way.
        h.fake_rows.front().plugin = "~unverified";
        r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("SECRET-OTHER-PLUGIN") == std::string::npos);
        // Control: the same row with the kind's recorded plugin DOES render, so the absence above is
        // the plugin check and not the render format.
        h.fake_rows.front().plugin = "os_info";
        r = h.sink.Get(
            "/fragments/device/live/result?command_id=os_info-test&agent_id=a-1&kind=uptime&n=1");
        REQUIRE(r);
        CHECK(r->body.find("SECRET-OTHER-PLUGIN") != std::string::npos);
    }
    SECTION("a secondary row whose recorded plugin is not network_diag is never joined (#9164)") {
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        DexAgentResponse foreign{"a-1", 1, "conn|tcp|10.0.0.5|52000|203.0.113.77|443|800", ""};
        foreign.plugin = "echo";
        h.rows_by_cmd["network_diag-test"] = {foreign};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                            "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        // Control: with the recorded plugin the same connection IS joined.
        h.rows_by_cmd["network_diag-test"].front().plugin = "network_diag";
        r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                       "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->body.find("203.0.113.77") != std::string::npos);
    }
    SECTION("secondary not ready: tree renders best-effort WITHOUT connections, no re-poll") {
        LiveHarness h;
        // Primary terminal-SUCCESS with output; secondary has no rows yet (empty).
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        // command_id2 present in the URL but rows_by_cmd has no network_diag-test entry → empty.
        auto r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                            "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos); // tree still renders
        CHECK(r->body.find("tt-net") == std::string::npos);      // no connection chips (best-effort)
        CHECK(r->body.find("hx-trigger") == std::string::npos);  // primary terminal -> not re-polled
    }
}

// #9219: the result poll reads a stored row only for a command id whose SERVER dispatch record binds
// both the plugin and the action of the polled kind. Each negative section carries a control (a
// record that does bind the kind renders the same row), so an absence is the record check and not the
// render format. The marker 7654321 is the Echo `process` row count the capture_sources card prints.
TEST_CASE("device live result: the dispatch record must bind the kind's plugin and action (#9219)",
          "[device][routes][live]") {
    const std::string url = "/fragments/device/live/result?command_id=echo-test"
                            "&agent_id=a-1&kind=capture_sources&n=1";
    const auto seed = [](LiveHarness& h) {
        h.fake_rows = {{"a-1", 1, "config|process_enabled|true\nconfig|process_rows|7654321", ""}};
    };
    const auto rendered = [](const std::unique_ptr<httplib::Response>& r) {
        return r && r->body.find("7654321") != std::string::npos;
    };
    SECTION("control: a record binding echo/status renders") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "status");
        CHECK(rendered(h.sink.Get(url)));
    }
    SECTION("same plugin, different action (echo/sql) does not render") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "sql");
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK_FALSE(rendered(r));
        // The generic pending card, with no id/plugin/action text: no oracle for which ids exist.
        CHECK(r->body.find("&amp;n=2") != std::string::npos);
        CHECK(r->body.find("sql") == std::string::npos);
        h.record_override["echo-test"] = owned_record("echo", "status");
        CHECK(rendered(h.sink.Get(url))); // control
    }
    SECTION("a different plugin does not render") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("processes", "status");
        CHECK_FALSE(rendered(h.sink.Get(url)));
        h.record_override["echo-test"] = owned_record("echo", "status");
        CHECK(rendered(h.sink.Get(url))); // control
    }
    SECTION("a legacy record with no action does not render") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "");
        CHECK_FALSE(rendered(h.sink.Get(url)));
        h.record_override["echo-test"] = owned_record("echo", "status");
        CHECK(rendered(h.sink.Get(url))); // control
    }
    SECTION("a genuine miss (forged or reaped id) does not render") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = std::nullopt;
        CHECK_FALSE(rendered(h.sink.Get(url)));
        h.record_override["echo-test"] = owned_record("echo", "status");
        CHECK(rendered(h.sink.Get(url))); // control
    }
    SECTION("a degraded record read does not render and does not fail the request") {
        LiveHarness h;
        seed(h);
        h.record_degraded.insert("echo-test");
        std::unique_ptr<httplib::Response> r;
        REQUIRE_NOTHROW(r = h.sink.Get(url));
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK_FALSE(rendered(r));
        h.record_degraded.clear();
        h.record_override["echo-test"] = owned_record("echo", "status");
        CHECK(rendered(h.sink.Get(url))); // control
    }
    SECTION("a degraded read that still returns a BOUND record does not render") {
        // Pins the `degrade.empty()` clause of record_binds: the record matches the kind, so only
        // the degrade reason keeps the row from rendering.
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "status");
        h.record_degraded_bound.insert("echo-test");
        std::unique_ptr<httplib::Response> r;
        REQUIRE_NOTHROW(r = h.sink.Get(url));
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK_FALSE(rendered(r));
        h.record_degraded_bound.clear();
        CHECK(rendered(h.sink.Get(url))); // control: the same record, no degrade
    }
    SECTION("rows of another device under a bound command id are not rendered") {
        // A fan-out id reaches many devices; the route post-filters on the polled agent id.
        LiveHarness h;
        h.record_override["echo-test"] = owned_record("echo", "status");
        h.fake_rows = {{"a-2", 1, "config|process_enabled|true\nconfig|process_rows|7654321", ""}};
        CHECK_FALSE(rendered(h.sink.Get(url)));
        h.fake_rows = {{"a-1", 1, "config|process_enabled|true\nconfig|process_rows|7654321", ""}};
        CHECK(rendered(h.sink.Get(url))); // control: the polled device's own row
    }
    SECTION("an unwired record seam answers the unavailable note and reads nothing") {
        LiveHarness h;
        seed(h);
        h.routes.set_command_record_fn({});
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK_FALSE(rendered(r));
        CHECK(r->body.find("Live device query unavailable on this server.") != std::string::npos);
        h.routes.set_command_record_fn([](const std::string&, std::string*) {
            return std::optional<CommandRecord>{owned_record("echo", "status")};
        });
        CHECK(rendered(h.sink.Get(url))); // control
    }
    SECTION("process_tree: a secondary whose record does not bind is not joined, the primary renders") {
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        h.rows_by_cmd["network_diag-test"] = {
            {"a-1", 1, "conn|tcp|10.0.0.5|52000|203.0.113.77|443|800", ""}};
        const std::string tree = "/fragments/device/live/result?command_id=processes-test"
                                 "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1";
        // Control: both records bind (the harness falls back to the kind's own pairs).
        auto r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("203.0.113.77") != std::string::npos);
        // Same plugin family, wrong action.
        h.record_override["network_diag-test"] =
            owned_record("network_diag", "listening");
        r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos); // primary still renders
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        // A missing secondary record, and a degraded one, are not joined either.
        h.record_override["network_diag-test"] = std::nullopt;
        r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        h.record_override.erase("network_diag-test");
        h.record_degraded.insert("network_diag-test");
        r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->body.find("svchost.exe") != std::string::npos);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
    }
    SECTION("process_tree: a primary whose record does not bind reads no stored row at all") {
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        h.record_override["processes-test"] =
            owned_record("processes", "list_hashed");
        auto r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                            "&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") == std::string::npos);
        h.record_override["processes-test"] =
            owned_record("processes", "list_tree");
        r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                       "&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos); // control
    }
}

// #9163 PR 2: the result poll renders a stored row only for the operator who dispatched the command.
// Every refusal renders the SAME pending card as a command with no rows yet (no oracle), reads no
// stored row, and is never counted: only a degraded record read has a counter.
TEST_CASE("device live result: another operator's command id renders pending, reads nothing, "
          "counts nothing (#9163)",
          "[device][routes][live][owner_bind]") {
    const std::string run = "/fragments/device/live/run?id=a-1&kind=capture_sources";
    const std::string poll = "/fragments/device/live/result?command_id=echo-test"
                             "&agent_id=a-1&kind=capture_sources&n=1";
    const auto seed = [](LiveHarness& h) {
        h.fake_rows = {{"a-1", 1, "config|process_enabled|true\nconfig|process_rows|7654321", ""}};
    };
    const auto rendered = [](const std::unique_ptr<httplib::Response>& r) {
        return r && r->body.find("7654321") != std::string::npos;
    };
    const auto total = [](LiveHarness& h) {
        double t = 0;
        for (const auto* r : {"pool_exhausted", "query_failed", "tracker_unavailable", "other"})
            t += h.degraded_count(r);
        return t;
    };
    SECTION("the dispatching operator's own card renders; a second operator's poll does not") {
        LiveHarness h;
        seed(h);
        REQUIRE(h.sink.Get(run));
        REQUIRE(h.dispatched == 1);
        REQUIRE(h.recorded.at("echo-test").owner_key == kLiveOperator); // the stamp names the operator
        CHECK(rendered(h.sink.Get(poll)));
        const int reads_after_owner = h.response_reads;
        REQUIRE(reads_after_owner > 0);
        h.session_user = kOtherOperator;
        const auto r = h.sink.Get(poll);
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK_FALSE(rendered(r));
        CHECK(h.response_reads == reads_after_owner); // no stored row read for the other operator
        // The same card as a command with no rows yet: no new text, so no oracle for the id.
        CHECK(r->body.find("&amp;n=2") != std::string::npos);
        CHECK(r->body.find("Waiting for the device to respond") != std::string::npos);
        CHECK(total(h) == 0.0);
    }
    SECTION("a refused poll is the same body as a poll of an id nobody dispatched") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "status", kOtherOperator);
        const auto refused = h.sink.Get(poll);
        h.record_override["echo-test"] = std::nullopt;
        const auto missed = h.sink.Get(poll);
        REQUIRE(refused);
        REQUIRE(missed);
        CHECK(refused->body == missed->body);
        CHECK(h.response_reads == 0);
        CHECK(total(h) == 0.0);
    }
    SECTION("a legacy record naming no owner (written before the column) renders to nobody") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "status", "");
        const auto r = h.sink.Get(poll);
        REQUIRE(r);
        CHECK_FALSE(rendered(r));
        CHECK(h.response_reads == 0);
        CHECK(total(h) == 0.0);
        h.record_override["echo-test"] = owned_record("echo", "status"); // control: owned
        CHECK(rendered(h.sink.Get(poll)));
    }
    SECTION("an owner match does not rescue a plugin or an action mismatch") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = owned_record("echo", "sql");
        CHECK_FALSE(rendered(h.sink.Get(poll)));
        h.record_override["echo-test"] = owned_record("processes", "status");
        CHECK_FALSE(rendered(h.sink.Get(poll)));
        h.record_override["echo-test"] = owned_record("echo", "");
        CHECK_FALSE(rendered(h.sink.Get(poll)));
        CHECK(h.response_reads == 0);
        CHECK(total(h) == 0.0);
    }
    SECTION("a degraded record read renders pending and counts once on the existing counter") {
        LiveHarness h;
        seed(h);
        h.record_degraded.insert("echo-test");
        const auto r = h.sink.Get(poll);
        REQUIRE(r);
        CHECK_FALSE(rendered(r));
        CHECK(h.response_reads == 0);
        CHECK(h.degraded_count("query_failed") == 1.0);
        CHECK(total(h) == 1.0);
        // Even when the degraded read hands back a record the polling operator owns.
        LiveHarness g;
        seed(g);
        g.record_override["echo-test"] = owned_record("echo", "status");
        g.record_degraded_bound.insert("echo-test");
        CHECK_FALSE(rendered(g.sink.Get(poll)));
        CHECK(g.degraded_count("query_failed") == 1.0);
    }
    SECTION("an unwired owner closure fails closed: nothing renders and nothing is counted") {
        LiveHarness h;
        seed(h);
        h.routes.set_record_owner_admits_fn({});
        const auto r = h.sink.Get(poll);
        REQUIRE(r);
        CHECK_FALSE(rendered(r));
        CHECK(h.response_reads == 0);
        CHECK(total(h) == 0.0);
    }
    SECTION("process_tree: the secondary id is held to the same owner, and a refusal is not counted") {
        const std::string tree_run = "/fragments/device/live/run?id=a-1&kind=process_tree";
        const std::string tree = "/fragments/device/live/result?command_id=processes-test"
                                 "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1";
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        h.rows_by_cmd["network_diag-test"] = {
            {"a-1", 1, "conn|tcp|10.0.0.5|52000|203.0.113.77|443|800", ""}};
        REQUIRE(h.sink.Get(tree_run));
        REQUIRE(h.dispatched == 2); // the tree and its connections, both owned by the operator
        REQUIRE(h.recorded.at("network_diag-test").owner_key == kLiveOperator);
        auto r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos); // control: both render
        CHECK(r->body.find("203.0.113.77") != std::string::npos);
        // Only the secondary belongs to someone else: the tree renders without the connections.
        h.recorded["network_diag-test"].owner_key = kOtherOperator;
        r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        CHECK(total(h) == 0.0);
        // The secondary of a legacy record names no owner: not joined either.
        h.recorded["network_diag-test"].owner_key.clear();
        r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        // A second operator reads neither.
        h.recorded["network_diag-test"].owner_key = kLiveOperator;
        const int reads = h.response_reads;
        h.session_user = kOtherOperator;
        r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") == std::string::npos);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        CHECK(h.response_reads == reads);
        CHECK(total(h) == 0.0);
    }
    SECTION("process_tree: a degraded secondary read is counted once and the primary still renders") {
        const std::string tree = "/fragments/device/live/result?command_id=processes-test"
                                 "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1";
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        h.rows_by_cmd["network_diag-test"] = {
            {"a-1", 1, "conn|tcp|10.0.0.5|52000|203.0.113.77|443|800", ""}};
        h.record_degraded.insert("network_diag-test");
        const auto r = h.sink.Get(tree);
        REQUIRE(r);
        CHECK(r->body.find("svchost.exe") != std::string::npos);
        CHECK(r->body.find("203.0.113.77") == std::string::npos);
        CHECK(h.degraded_count("query_failed") == 1.0);
        CHECK(total(h) == 1.0);
    }
}

// #9163 PR 2 (owner ruling A): a service-scoped token shares its minter's username but owns nothing
// a result poll binds, so the run arm refuses it BEFORE any dispatch, with an operator-visible note
// and one audited `failure` row of the kind's own verb. The ceiling still decides first.
TEST_CASE("device live run: a service-scoped session is refused before any dispatch (#9163)",
          "[device][routes][live][owner_bind][security]") {
    const std::string run = "/fragments/device/live/run?id=a-1&kind=capture_sources";
    const std::string refusal = "Service-scoped API tokens cannot run this tool";
    const auto admit = [](LiveHarness& h) {
        h.service_scope = "printers";
        h.routes.set_service_ceiling_fn([](const httplib::Request&, httplib::Response&,
                                           const auth::Session&, const std::string&,
                                           const std::string&, live::CeilingWrite) {
            return ScopedGateOutcome::Admitted;
        });
    };
    const auto verb = std::string(live::resolve_dashboard_kind("capture_sources")->audit_action);
    SECTION("a service-scoped session the ceiling admits is refused: no dispatch, a note, one audit row") {
        LiveHarness h;
        admit(h);
        const auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(h.dispatched == 0);
        CHECK(h.recorded.empty());
        CHECK(r->body.find(refusal) != std::string::npos);
        CHECK(r->body.find("hx-get") == std::string::npos); // not the polling card
        CHECK(h.audited == verb + "|failure|a-1");
        CHECK(h.audit_count == 1);
        CHECK(h.audited_detail == "service_scoped_refused");
        CHECK(r->get_header_value("Sec-Audit-Failed").empty());
    }
    SECTION("the same on the process_tree card, which would dispatch a second pair") {
        LiveHarness h;
        admit(h);
        const auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=process_tree");
        REQUIRE(r);
        CHECK(h.dispatched == 0);
        CHECK(r->body.find(refusal) != std::string::npos);
    }
    SECTION("a refusal whose audit row cannot be stored still refuses and flags the response") {
        LiveHarness h;
        admit(h);
        h.audit_ok = false;
        const auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(h.dispatched == 0);
        CHECK(r->body.find(refusal) != std::string::npos);
        CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("the refusal also covers a throwing audit writer") {
        LiveHarness h;
        admit(h);
        h.audit_throws = true;
        std::unique_ptr<httplib::Response> r;
        REQUIRE_NOTHROW(r = h.sink.Get(run));
        REQUIRE(r);
        CHECK(h.dispatched == 0);
        CHECK(h.audit_count == 1);
        CHECK(r->body.find(refusal) != std::string::npos);
    }
    SECTION("a ceiling that denies the pair keeps its own note, not this refusal") {
        LiveHarness h;
        h.service_scope = "printers";
        h.routes.set_service_ceiling_fn([](const httplib::Request&, httplib::Response&,
                                           const auth::Session&, const std::string&,
                                           const std::string&, live::CeilingWrite) {
            return ScopedGateOutcome::Denied;
        });
        const auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(h.dispatched == 0);
        CHECK(r->body.find("ITServiceOwner") != std::string::npos);
        CHECK(r->body.find(refusal) == std::string::npos);
    }
    SECTION("control: an operator session of the same name dispatches, and no refusal row is written") {
        LiveHarness h;
        const auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(h.dispatched == 1);
        CHECK(r->body.find(refusal) == std::string::npos);
        CHECK(h.audited == verb + "|dispatched|a-1");
    }
}

// #9221: a service-scoped session whose ceiling reaches NO verdict (an unwired function) is refused
// with no audit row, so it is counted, by surface only, once per refusal.
TEST_CASE("device live: a ceiling with no verdict is counted once per refusal on the dashboard "
          "(#9221)",
          "[device][routes][live][metrics]") {
    const std::string run = "/fragments/device/live/run?id=a-1&kind=uptime";
    const std::string poll = "/fragments/device/live/result?command_id=os_info-test"
                             "&agent_id=a-1&kind=uptime&n=1";
    const std::string unavailable = "Live device query unavailable on this server.";
    SECTION("a service-scoped session with no ceiling function: the run and the poll count once each") {
        LiveHarness h;
        h.service_scope = "printers";
        auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(r->body.find(unavailable) != std::string::npos);
        CHECK(h.dispatched == 0);
        CHECK(h.no_verdict() == 1.0);
        r = h.sink.Get(poll);
        REQUIRE(r);
        CHECK(r->body.find(unavailable) != std::string::npos);
        CHECK(h.no_verdict() == 2.0);
        // Only the dashboard series moved, and no degraded-record counter did.
        CHECK(h.no_verdict("rest") == 0.0);
        CHECK(h.no_verdict("mcp") == 0.0);
        CHECK(h.degraded_count("query_failed") == 0.0);
    }
    SECTION("control: a session that is not service-scoped never reaches the ceiling") {
        LiveHarness h;
        auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(h.dispatched == 1);
        r = h.sink.Get(poll);
        REQUIRE(r);
        CHECK(r->body.find(unavailable) == std::string::npos);
        CHECK(h.no_verdict() == 0.0);
    }
    SECTION("control: a wired ceiling that admits counts nothing (and the run arm still refuses, #9163)") {
        LiveHarness h;
        h.service_scope = "printers";
        h.routes.set_service_ceiling_fn([](const httplib::Request&, httplib::Response&,
                                           const auth::Session&, const std::string&,
                                           const std::string&, live::CeilingWrite) {
            return ScopedGateOutcome::Admitted;
        });
        REQUIRE(h.sink.Get(run));
        // #9163: a ceiling that admits is still no dispatch for a service-scoped session (the run
        // arm refuses it: its result could never be read back); it counts nothing either way.
        CHECK(h.dispatched == 0);
        REQUIRE(h.sink.Get(poll));
        CHECK(h.no_verdict() == 0.0);
    }
    SECTION("control: a wired ceiling that refuses is a verdict, not a no-verdict") {
        LiveHarness h;
        h.service_scope = "printers";
        h.routes.set_service_ceiling_fn([](const httplib::Request&, httplib::Response&,
                                           const auth::Session&, const std::string&,
                                           const std::string&, live::CeilingWrite) {
            return ScopedGateOutcome::Denied;
        });
        auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(r->body.find("ITServiceOwner") != std::string::npos);
        CHECK(h.dispatched == 0);
        CHECK(h.no_verdict() == 0.0);
    }
    SECTION("no registry wired: the refusal is the same and nothing throws") {
        LiveHarness h;
        h.service_scope = "printers";
        h.routes.set_metrics(nullptr);
        auto r = h.sink.Get(run);
        REQUIRE(r);
        CHECK(r->body.find(unavailable) != std::string::npos);
        CHECK(h.no_verdict() == 0.0);
    }
}

// #9221 (G1-6): only a DEGRADED dispatch-record read is counted, by a closed reason. A genuine miss,
// a mismatch and a legacy record are the fail-closed answer without a signal, since a counter of
// those would say which command ids exist.
TEST_CASE("device live result: a degraded dispatch-record read is counted by reason, a miss or a "
          "mismatch is not (#9221)",
          "[device][routes][live][metrics]") {
    const std::string url = "/fragments/device/live/result?command_id=echo-test"
                            "&agent_id=a-1&kind=capture_sources&n=1";
    const auto bound = owned_record("echo", "status");
    const auto seed = [](LiveHarness& h) {
        h.fake_rows = {{"a-1", 1, "config|process_enabled|true\nconfig|process_rows|7654321", ""}};
    };
    const auto all_reasons = {"pool_exhausted", "query_failed", "tracker_unavailable", "other"};
    // The total across the four reasons, so one stray increment under any label is seen.
    const auto total = [&](LiveHarness& h) {
        double t = 0;
        for (const auto* r : all_reasons) t += h.degraded_count(r);
        return t;
    };
    SECTION("a degraded read that finds nothing counts query_failed once") {
        LiveHarness h;
        seed(h);
        h.record_degraded.insert("echo-test");
        REQUIRE(h.sink.Get(url));
        CHECK(h.degraded_count("query_failed") == 1.0);
        CHECK(total(h) == 1.0);
        CHECK(h.no_verdict() == 0.0);
    }
    SECTION("a degraded read that still hands back the BOUND record counts once") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = bound;
        h.record_degraded_bound.insert("echo-test");
        REQUIRE(h.sink.Get(url));
        CHECK(h.degraded_count("query_failed") == 1.0);
        CHECK(total(h) == 1.0);
    }
    SECTION("each reason lands on its own label, and an unexpected text on other") {
        for (const std::string reason :
             {"pool_exhausted", "query_failed", "tracker_unavailable", "other", "disk on fire"}) {
            LiveHarness h;
            seed(h);
            h.degrade_reason = reason;
            h.record_degraded.insert("echo-test");
            REQUIRE(h.sink.Get(url));
            const std::string label =
                reason == "disk on fire" ? std::string("other") : reason;
            INFO(reason);
            CHECK(h.degraded_count(label) == 1.0);
            CHECK(total(h) == 1.0);
        }
    }
    SECTION("controls: a bound record, a miss, a mismatch and a legacy record count nothing") {
        LiveHarness h;
        seed(h);
        h.record_override["echo-test"] = bound;
        REQUIRE(h.sink.Get(url));
        h.record_override["echo-test"] = std::nullopt; // a genuine miss
        REQUIRE(h.sink.Get(url));
        h.record_override["echo-test"] = owned_record("echo", "sql");
        REQUIRE(h.sink.Get(url));
        h.record_override["echo-test"] = owned_record("processes", "status");
        REQUIRE(h.sink.Get(url));
        h.record_override["echo-test"] = owned_record("echo", "");
        REQUIRE(h.sink.Get(url));
        CHECK(total(h) == 0.0);
    }
    SECTION("an unwired record seam is not a degraded read and counts nothing") {
        LiveHarness h;
        seed(h);
        h.routes.set_command_record_fn({});
        REQUIRE(h.sink.Get(url));
        CHECK(total(h) == 0.0);
    }
    SECTION("a command id with a byte outside letters, digits, _ and - is refused 400 and never reads the record") {
        // A NUL or invalid UTF-8 byte makes the record read fail inside PostgreSQL, which would count
        // as a degraded store while the store is healthy; the id is refused before the lookup.
        for (const std::string bad : {"echo-te.st", "echo-te st", "echo-te;st"}) {
            LiveHarness h;
            seed(h);
            h.record_degraded.insert(bad);
            const std::string bad_url = "/fragments/device/live/result?command_id=" + bad +
                                        "&agent_id=a-1&kind=capture_sources&n=1";
            INFO(bad);
            const auto r = h.sink.Get(bad_url);
            REQUIRE(r);
            CHECK(r->status == 400);
            CHECK(total(h) == 0.0);
        }
        LiveHarness h;
        seed(h);
        h.record_degraded.insert("network_diag-te.st");
        const auto r = h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                                  "&command_id2=network_diag-te.st&agent_id=a-1&kind=process_tree&n=1");
        REQUIRE(r);
        CHECK(r->status == 400); // the secondary id is held to the same shape
        CHECK(total(h) == 0.0);
    }
    SECTION("process_tree: a degraded secondary read counts once, the bound primary counts nothing") {
        LiveHarness h;
        h.rows_by_cmd["processes-test"] = {{"a-1", 1, "proc|800|4|svchost.exe|abc|", ""}};
        h.record_degraded.insert("network_diag-test");
        REQUIRE(h.sink.Get("/fragments/device/live/result?command_id=processes-test"
                           "&command_id2=network_diag-test&agent_id=a-1&kind=process_tree&n=1"));
        CHECK(h.degraded_count("query_failed") == 1.0);
        CHECK(total(h) == 1.0);
    }
}

// Result-route render coverage for the table kinds (the B1 macOS services field-shape
// divergence + the arp honest-error path were governance Gate-4 findings).
TEST_CASE("device live result: table kinds parse + render", "[device][routes]") {
    SECTION("services Windows 5-field shape: state + running count") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "svc|Spooler|Print Spooler|Running|Automatic\n"
                                  "svc|wuauserv|Windows Update|Stopped|Manual", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=services-test"
                            "&agent_id=a-1&kind=services&n=1");
        REQUIRE(r);
        CHECK(r->body.find("Print Spooler") != std::string::npos);
        CHECK(r->body.find("1 run") != std::string::npos);      // OOB count: 1 running
        CHECK(r->body.find("id=\"ls-kpi-svc\"") != std::string::npos);
    }
    SECTION("services macOS 4-field svc|label|pid|status: State shows status, not PID (B1)") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "svc|com.apple.mdworker|1234|running", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=services-test"
                            "&agent_id=a-1&kind=services&n=1");
        REQUIRE(r);
        CHECK(r->body.find("com.apple.mdworker") != std::string::npos);
        CHECK(r->body.find("running") != std::string::npos); // status, from f[3]
        CHECK(r->body.find("1 run") != std::string::npos);   // counted as running (not the PID)
    }
    SECTION("services macOS 5-field svc|label|pid|status|startup: honest startup, PID not the name (C-1.12, P10 fix)") {
        LiveHarness h;
        // A macOS agent's OS is authoritative in production (the device record
        // exists), so drive the OS-authoritative path (K-4) rather than the
        // sniff — which for a 5-field row with an unknown OS now defaults to
        // Windows (UP-5). The fixture is the real macOS shape.
        h.device_os = "darwin";
        // Stopped launchd rows report pid "-" (not a number) per launchctl list's
        // real output -- the fixture must exercise that, not an impossible
        // running-style numeric PID on a stopped row.
        h.fake_rows = {{"a-1", 1, "svc|com.apple.mdworker|1234|running|automatic\n"
                                  "svc|com.example.helper|-|stopped|disabled", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=services-test"
                            "&agent_id=a-1&kind=services&n=1");
        REQUIRE(r);
        CHECK(r->body.find("com.apple.mdworker") != std::string::npos);
        CHECK(r->body.find("com.example.helper") != std::string::npos); // not misrendered as "-"
        CHECK(r->body.find("1234") == std::string::npos); // PID never rendered as the display name
        CHECK(r->body.find("running") != std::string::npos);  // status, from f[3]
        CHECK(r->body.find("automatic") != std::string::npos); // startup, from f[4]
        CHECK(r->body.find("disabled") != std::string::npos);
        CHECK(r->body.find("1 run") != std::string::npos); // only the running row counted
    }
    SECTION("services Windows 5-field with an all-digit display name: OS-authoritative, not PID-sniffed (K-4)") {
        // A Windows service whose display name is purely numeric (e.g. "3389")
        // would trip the content-sniff heuristic into the macOS branch and drop
        // the display name. With the agent's OS known to be Windows, the display
        // name must render.
        LiveHarness h;
        h.device_os = "windows";
        h.fake_rows = {{"a-1", 1, "svc|TermService|3389|Running|Automatic", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=services-test"
                            "&agent_id=a-1&kind=services&n=1");
        REQUIRE(r);
        CHECK(r->body.find("3389") != std::string::npos);   // display name rendered, not dropped
        CHECK(r->body.find("Running") != std::string::npos); // status from f[3]
        CHECK(r->body.find("1 run") != std::string::npos);
    }
    SECTION("services macOS 5-field: OS-authoritative keeps PID out of the name column (K-4)") {
        // The mirror case: OS known to be darwin, a numeric pid must not become
        // the display name even though the sniff would also have got this right.
        LiveHarness h;
        h.device_os = "darwin";
        h.fake_rows = {{"a-1", 1, "svc|com.apple.mdworker|1234|running|automatic", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=services-test"
                            "&agent_id=a-1&kind=services&n=1");
        REQUIRE(r);
        CHECK(r->body.find("com.apple.mdworker") != std::string::npos);
        CHECK(r->body.find("1234") == std::string::npos);   // PID never the display name
        CHECK(r->body.find("automatic") != std::string::npos);
    }
    SECTION("services Linux 4-field svc|name|status|desc: State shows status") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "svc|sshd|running|OpenSSH server", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=services-test"
                            "&agent_id=a-1&kind=services&n=1");
        REQUIRE(r);
        CHECK(r->body.find("sshd") != std::string::npos);
        CHECK(r->body.find("running") != std::string::npos);
        CHECK(r->body.find("1 run") != std::string::npos);
    }
    SECTION("arp non-Windows not_available sentinel -> honest empty-state note, not an error") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "arp|not_available", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=network_config-test"
                            "&agent_id=a-1&kind=arp&n=1");
        REQUIRE(r);
        CHECK(r->body.find("reported an error") == std::string::npos);
        CHECK(r->body.find("not available on this platform") != std::string::npos);
    }
    SECTION("listening rows render with proto/port/pid") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "listen|tcp|0.0.0.0|445|4", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=network_diag-test"
                            "&agent_id=a-1&kind=listening&n=1");
        REQUIRE(r);
        CHECK(r->body.find("445") != std::string::npos);
        CHECK(r->body.find("id=\"ls-kpi-listen\"") != std::string::npos);
    }
    SECTION("disk well-formed line: table + free-% KPI (100 - used)") {
        LiveHarness h;
        // 100 GiB total, 25 GiB free, 75% used.
        h.fake_rows = {{"a-1", 1, "disk|C:\\|107374182400|26843545600|75", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=disk_space-test"
                            "&agent_id=a-1&kind=disk&n=1");
        REQUIRE(r);
        CHECK(r->body.find("id=\"ls-kpi-disk\"") != std::string::npos);
        CHECK(r->body.find("25%") != std::string::npos);       // KPI free% = 100 - 75
        CHECK(r->body.find("100.0 GiB") != std::string::npos); // human()-formatted total
    }
    SECTION("disk: short line skipped; unmeasured total<=0 dashed + off the KPI; bad field zeros") {
        LiveHarness h;
        // line1 (3 fields) -> skipped; line2 total 0 -> dash, excluded from worst-used;
        // line3 non-numeric pct -> zero-default, no crash, drives the KPI.
        h.fake_rows = {{"a-1", 1, "disk|C:\\|123\n"
                                  "disk|D:\\|0|0|0\n"
                                  "disk|/|107374182400|107374182400|x", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=disk_space-test"
                            "&agent_id=a-1&kind=disk&n=1");
        REQUIRE(r);
        CHECK(r->body.find("&mdash;") != std::string::npos);        // D: total 0 -> dash
        CHECK(r->body.find("id=\"ls-cnt-disk\"") != std::string::npos);
        CHECK(r->body.find(">2<") != std::string::npos);            // 2 rows parsed (short line skipped)
    }
}

TEST_CASE("device live capture_sources: echo status -> read-only source table", "[device][routes]") {
    LiveHarness h;
    h.fake_rows = {{"a-1", 1,
                    "config|process_enabled|true\nconfig|process_rows|1234\n"
                    "config|arp_enabled|false\nconfig|arp_rows|0",
                    ""}};
    auto r = h.sink.Get("/fragments/device/live/result?command_id=echo-test"
                        "&agent_id=a-1&kind=capture_sources&n=1");
    REQUIRE(r);
    CHECK(r->body.find("$Process_Hourly") != std::string::npos);
    CHECK(r->body.find("1234") != std::string::npos);                  // row count
    CHECK(r->body.find("id=\"ls-cnt-capture_sources\"") != std::string::npos); // OOB "X of N on"
    CHECK(r->body.find("/echo") != std::string::npos);                  // configure-on-Echo link
}

TEST_CASE("device live capture_sources: row count reads <src>_rows only",
          "[device][routes]") {
    const auto count_cell = [](const std::string& status) {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, status, ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=echo-test"
                            "&agent_id=a-1&kind=capture_sources&n=1");
        REQUIRE(r);
        return r->body;
    };
    // Only the new key: fails if the <src>_rows lookup is removed.
    CHECK(count_cell("config|process_enabled|true\nconfig|process_rows|4321")
              .find("<td class=\"ls-num\">4321</td>") != std::string::npos);
    // Only the retired `<src>_live_rows` spelling: not read, so a dash, never the number.
    const auto retired = count_cell("config|process_enabled|true\nconfig|process_live_rows|8765");
    CHECK(retired.find("8765") == std::string::npos);
    CHECK(retired.find("&mdash;") != std::string::npos);
    CHECK(retired.find("without the roll-up tables") == std::string::npos);
    // Both present: `<src>_rows` is the count.
    const auto both = count_cell(
        "config|process_enabled|true\nconfig|process_live_rows|1\nconfig|process_rows|2");
    CHECK(both.find("<td class=\"ls-num\">2</td>") != std::string::npos);
    CHECK(both.find("<td class=\"ls-num\">1</td>") == std::string::npos);
    CHECK(both.find("without the roll-up tables") == std::string::npos);
    // Neither: a dash, not a zero.
    const auto neither = count_cell("config|process_enabled|true");
    CHECK(neither.find("&mdash;") != std::string::npos);
    CHECK(neither.find("without the roll-up tables") == std::string::npos);
}

TEST_CASE("device live capture_sources: registry row renders with the System category",
          "[device][routes]") {
    LiveHarness h;
    h.fake_rows = {{"a-1", 1, "config|registry_enabled|true\nconfig|registry_rows|7", ""}};
    auto r = h.sink.Get("/fragments/device/live/result?command_id=echo-test"
                        "&agent_id=a-1&kind=capture_sources&n=1");
    REQUIRE(r);
    CHECK(r->body.find("<span class=\"src-on\">registry</span>") != std::string::npos);
    CHECK(r->body.find("<code>$Registry_Hourly</code></td><td class=\"ls-num\">7</td>"
                       "<td><span class=\"ls-pill\">System</span>") != std::string::npos);
    CHECK(r->body.find("1 of 1 on") != std::string::npos);
}

// Round-3 item 11: the ten new physical-hardware live kinds share ONE generic
// pipe-row path (live_model.hpp LiveKind::columns/.row_prefix -> device_routes.cpp
// render_live_result's `!lk.columns.empty()` branch -> device_ui.cpp
// render_device_live_generic) instead of a bespoke render_device_live_KIND
// function each. hw_disks gets the straightforward well-formed-row case;
// thermal is the one kind whose row width VARIES (the "no zones" shape omits
// celsius), so it gets both shapes exercised explicitly, matching the shared
// renderer's pad-short-rows contract (live_model.cpp parse_generic_rows: `f.resize(lk.columns.size())`).
TEST_CASE("device live: physical-hardware generic-table kinds dispatch + render",
          "[device][routes]") {
    SECTION("hw_disks dispatches hardware/disks, audited, polls hardware-<id>") {
        LiveHarness h;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=hw_disks");
        REQUIRE(r);
        CHECK(h.dispatched == 1);
        CHECK(h.seen_plugin == "hardware");
        CHECK(h.seen_action == "disks");
        CHECK(h.audited == "device.live.hw_disks|dispatched|a-1");
        CHECK(r->body.find("/fragments/device/live/result?command_id=hardware-test") !=
              std::string::npos);
        CHECK(r->body.find("kind=hw_disks") != std::string::npos);
    }
    SECTION("hw_disks result: disk|... row renders index/model/size/media/interface") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "disk|0|Samsung 970 EVO|931|SSD|NVMe", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=hardware-test"
                            "&agent_id=a-1&kind=hw_disks&n=1");
        REQUIRE(r);
        CHECK(r->body.find("<th>Model</th>") != std::string::npos);
        CHECK(r->body.find("<th>Size (GB)</th>") != std::string::npos);
        CHECK(r->body.find("<th>Media</th>") != std::string::npos);
        CHECK(r->body.find("<th>Interface</th>") != std::string::npos);
        // Full row rendered in column order, no padding/truncation (5 fields in,
        // 5 declared columns).
        CHECK(r->body.find("<td>0</td><td>Samsung 970 EVO</td><td>931</td><td>SSD</td>"
                            "<td>NVMe</td>") != std::string::npos);
        CHECK(h.audited == "device.live.hw_disks|rendered|a-1"); // #1703 result-poll audit
    }
    SECTION("hw_disks: a wrong-prefix row is preserved as a raw diagnostic row, "
            "not silently dropped") {
        LiveHarness h;
        // hw_disks' row_prefix is "disk"; a row under any other prefix is not
        // structured data (matching every other kind's
        // `if (!l.starts_with(prefix))` branch), but the original approved design
        // (parse_generic_rows) preserves it verbatim as an honest raw/diagnostic
        // row -- e.g. a plugin emitting a "warning|..."/"error|..." line alongside
        // its data rows -- rather than silently discarding it.
        h.fake_rows = {{"a-1", 1, "wrongprefix|1|2|3", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=hardware-test"
                            "&agent_id=a-1&kind=hw_disks&n=1");
        REQUIRE(r);
        CHECK(r->body.find("<table") != std::string::npos); // a table IS rendered
        // Full raw line text in a full-width (colspan=5, hw_disks' column count)
        // muted diagnostic row -- not parsed into data columns.
        CHECK(r->body.find("<td colspan=\"5\" class=\"gp-mute\">wrongprefix|1|2|3</td>") !=
              std::string::npos);
    }
    SECTION("hw_disks: a well-formed row and a wrong-prefix row both render, "
            "structured row first then the raw row") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1,
                        "disk|0|Samsung 970 EVO|931|SSD|NVMe\nwrongprefix|1|2|3", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=hardware-test"
                            "&agent_id=a-1&kind=hw_disks&n=1");
        REQUIRE(r);
        const auto structured_pos =
            r->body.find("<td>0</td><td>Samsung 970 EVO</td><td>931</td><td>SSD</td>"
                         "<td>NVMe</td>");
        const auto raw_pos =
            r->body.find("<td colspan=\"5\" class=\"gp-mute\">wrongprefix|1|2|3</td>");
        CHECK(structured_pos != std::string::npos);
        CHECK(raw_pos != std::string::npos);
        CHECK(structured_pos < raw_pos); // structured rows render before raw rows
    }
    SECTION("hw_processors: an escaped pipe in the CPU model stays in its cell and shifts no "
            "column (#7040)") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "cpu|0|Foo \\| Bar CPU|4|8|2800|-|-", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=hardware-test"
                            "&agent_id=a-1&kind=hw_processors&n=1");
        REQUIRE(r);
        CHECK(r->body.find("<td>0</td><td>Foo | Bar CPU</td><td>4</td><td>8</td>"
                           "<td>2800</td>") != std::string::npos);
    }
    SECTION("hw_memory: an escaped pipe in the DIMM slot stays in its cell (#7040)") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "dimm|Bank\\|0 DIMM|8192|DDR4|3200|-|-|-", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=hardware-test"
                            "&agent_id=a-1&kind=hw_memory&n=1");
        REQUIRE(r);
        CHECK(r->body.find("<td>Bank|0 DIMM</td><td>8192</td><td>DDR4</td><td>3200</td>") !=
              std::string::npos);
    }
    SECTION("hw_disks keeps the raw split: its rows are not escaped at the source, so a backslash "
            "before a separator must not swallow it (#7040 carve-out)") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "disk|0|Model\\|931|SSD|NVMe", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=hardware-test"
                            "&agent_id=a-1&kind=hw_disks&n=1");
        REQUIRE(r);
        CHECK(r->body.find("<td>0</td><td>Model\\</td><td>931</td><td>SSD</td><td>NVMe</td>") !=
              std::string::npos);
    }
    SECTION("volumes splits on an unescaped pipe: the disk_actions writer escapes a pipe and folds a "
            "backslash, so a Windows mount point arrives as `C:/` and a pipe stays in its cell") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "volume|C:/|C:/|NTFS|100|-\nvolume|Back\\|up|/mnt/a|disk1|apfs|5|-", ""}};
        auto r = h.sink.Get("/fragments/device/live/result?command_id=disk_actions-test"
                            "&agent_id=a-1&kind=volumes&n=1");
        REQUIRE(r);
        CHECK(r->body.find("<td>C:/</td><td>C:/</td><td>NTFS</td><td>100</td>") !=
              std::string::npos);
        CHECK(r->body.find("<td>Back|up</td><td>/mnt/a</td><td>disk1</td><td>apfs</td><td>5</td>") !=
              std::string::npos);
    }
    SECTION("thermal dispatches power_health/thermal, audited, polls power_health-<id>") {
        LiveHarness h;
        auto r = h.sink.Get("/fragments/device/live/run?id=a-1&kind=thermal");
        REQUIRE(r);
        CHECK(h.seen_plugin == "power_health");
        CHECK(h.seen_action == "thermal");
        CHECK(h.audited == "device.live.thermal|dispatched|a-1");
        CHECK(r->body.find("/fragments/device/live/result?command_id=power_health-test") !=
              std::string::npos);
        CHECK(r->body.find("kind=thermal") != std::string::npos);
    }
    SECTION("thermal full 3-field shape (status|zone|celsius) renders every column") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "thermal|ok|CPU|45.2", ""}};
        std::unique_ptr<httplib::Response> r;
        CHECK_NOTHROW(r = h.sink.Get("/fragments/device/live/result?command_id=power_health-test"
                                     "&agent_id=a-1&kind=thermal&n=1"));
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->body.find("<td>ok</td><td>CPU</td><td>45.2</td>") != std::string::npos);
        CHECK(r->body.find("gp-mute") == std::string::npos); // every column populated, no dash
    }
    SECTION("thermal short 2-field shape (no zones) pads celsius as a blank cell, "
            "not a truncated row or an exception") {
        LiveHarness h;
        h.fake_rows = {{"a-1", 1, "thermal|unavailable|pdh_query_failed", ""}};
        std::unique_ptr<httplib::Response> r;
        CHECK_NOTHROW(r = h.sink.Get("/fragments/device/live/result?command_id=power_health-test"
                                     "&agent_id=a-1&kind=thermal&n=1"));
        REQUIRE(r);
        CHECK(r->status == 200);
        // Still a full 3-cell row -- the missing celsius field is a blank/em-dash
        // cell, never a 2-cell truncated row.
        CHECK(r->body.find("<td>unavailable</td><td>pdh_query_failed</td>"
                            "<td><span class=\"gp-mute\">&mdash;</span></td>") !=
              std::string::npos);
    }
}

// The DEX/Guardian device lenses render per-device behavioral/compliance PII, so
// they must gate GuaranteedState:Read and audit-on-open (parity with the sibling
// /fragments/dex/device). Governance Gate-2/3/4 BLOCKING.
// (The DEX/Guardian device-lens "Read-gated + audited on open" coverage moved
// to test_device_lens_routes.cpp — DeviceLensRoutes, split out of DeviceRoutes
// by ADR-0031 WS-A4 wave 2.)

// SCOPE-ESCAPE regression (governance Gate-2/4 BLOCKING; both adversarial reviewers
// found it independently). Every per-device route must refuse a device OUTSIDE the
// caller's management scope: not listed, not openable, and — the load-bearing
// security property — NO live command dispatched to it. (The DEX-lens leg of this
// regression moved to test_device_lens_routes.cpp alongside the lens routes.)
// scoped_perm_fn_ is the chokepoint (here it denies "other-team", allows "mine");
// the list is scoped by visible_set_fn_ over the API's unscoped rows.
TEST_CASE("device routes: out-of-scope device is not listed/openable/live-queryable",
          "[device][routes][scope]") {
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    // Global Infrastructure:Read (the list gate) is granted.
    auto perm = [](const httplib::Request&, httplib::Response&, const std::string&,
                   const std::string&) { return true; };
    // Management-group scope: every op allowed EXCEPT on the out-of-scope agent.
    // "ancestor-child" is authorized (a parent-group role grants it) but is NOT in
    // the flat scoped LIST below — modelling the ancestor-walk divergence.
    auto scoped_perm = [](const httplib::Request&, httplib::Response& res, const std::string&,
                          const std::string&, const std::string& agent_id) {
        if (agent_id == "other-team") { res.status = 403; return false; }
        return true;
    };
    // The API's list_devices()/list_devices_basic() are UNSCOPED (both "mine" and "other-team"
    // resolve);
    // visible_set_fn_ below is this test's OWN confinement filter, matching a flat
    // get_visible_agents JOIN with no ancestor walk — "ancestor-child" is absent
    // from it even though scoped_perm authorizes it (an ancestor-group role).
    auto api = std::make_shared<FakeDeviceApi>();
    api->rows = {DeviceListRow{.agent_id = "mine", .hostname = "mine-host"},
                DeviceListRow{.agent_id = "other-team", .hostname = "other-host"}};
    // The point lookup resolves the identity row for any connected device (authz
    // is scoped_perm, applied first) — incl. the ancestor-authorized one.
    api->details["mine"] = DeviceDetail{.row = {.agent_id = "mine", .hostname = "mine-host"}};
    api->details["ancestor-child"] =
        DeviceDetail{.row = {.agent_id = "ancestor-child", .hostname = "ancestor-child-host"}};
    int dispatched = 0;
    auto dispatch = [&dispatched](const yuzu::server::auth::Session&, const std::string& plugin,
                                  const std::string&, const std::vector<std::string>&,
                                  const std::string&,
                                  const std::unordered_map<std::string, std::string>&)
        -> yuzu::server::ConfinedDispatchOutcome {
        ++dispatched;
        return {.sent = 1, .command_id = plugin + "-x"};
    };
    auto responses = [](const std::string&, const std::string&) {
        return std::vector<DexAgentResponse>{};
    };
    yuzu::server::test::TestRouteSink sink;
    DeviceRoutes routes;
    routes.register_routes(sink, okAuth, perm, scoped_perm, api, fixed_scope({"mine"}), {},
                           dispatch, responses, {});

    SECTION("list shows only the caller's visible device") {
        auto r = sink.Get("/fragments/devices/list");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->body.find("mine-host") != std::string::npos);
        CHECK(r->body.find("other-team") == std::string::npos);
    }
    SECTION("the list fragment reads the basic list and never the full one") {
        // The dashboard row never renders the per-device backend, so it must not pay the
        // health-store read that list_devices() costs (#2240); a return to the full list
        // would leave every row-content assertion green.
        auto r = sink.Get("/fragments/devices/list");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(api->basic_list_calls >= 1);
        CHECK(api->full_list_calls == 0);
    }
    SECTION("out-of-scope device page is 403, not opened") {
        auto r = sink.Get("/fragments/device/page?id=other-team");
        REQUIRE(r);
        CHECK(r->status == 403);
    }
    SECTION("out-of-scope live dispatch is refused — NO command sent") {
        auto r = sink.Get("/fragments/device/live/run?id=other-team&kind=processes");
        REQUIRE(r);
        CHECK(dispatched == 0); // the security property: no cross-scope dispatch
        CHECK(r->status == 403);
    }
    SECTION("in-scope device stays openable + live-queryable") {
        auto pg = sink.Get("/fragments/device/page?id=mine");
        REQUIRE(pg);
        CHECK(pg->status == 200);
        auto run = sink.Get("/fragments/device/live/run?id=mine&kind=uptime");
        REQUIRE(run);
        CHECK(dispatched == 1); // in-scope dispatch proceeds
    }
    // Ancestor-authz regression: a device authorized by scoped_perm (e.g. via a
    // parent-group role) but ABSENT from the flat scoped list must still open — the
    // page row comes from the UNSCOPED point lookup post-authz, not a re-scoped
    // list scan.
    SECTION("ancestor-authorized device opens via unscoped lookup though not in the list") {
        auto pg = sink.Get("/fragments/device/page?id=ancestor-child");
        REQUIRE(pg);
        CHECK(pg->status == 200);
        CHECK(pg->body.find("ancestor-child-host") != std::string::npos); // row rendered
        // ...and it is NOT in the scoped list (proves list scoping is independent).
        auto list = sink.Get("/fragments/devices/list");
        REQUIRE(list);
        CHECK(list->body.find("ancestor-child") == std::string::npos);
    }
}

// SEC-2/SEC-3 confinement-gap class (found during a docs sweep): the fleet-wide
// list must deny a service-scoped API token whose principal resolves to an
// unscoped grant BEFORE any device data is read — the full device roster would
// still be fleet-wide otherwise.
TEST_CASE("device routes: /fragments/devices/list denies a service-scoped "
          "token, denial audited",
          "[device][routes][security]") {
    auto serviceScopedAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.token_scope_service = "printers";
        return std::optional<auth::Session>(s);
    };
    auto perm = [](const httplib::Request&, httplib::Response&, const std::string&,
                   const std::string&) { return true; };
    auto api = std::make_shared<FakeDeviceApi>();
    api->rows = {DeviceListRow{.agent_id = "mine", .hostname = "mine-host"}};
    std::vector<std::string> audit_log;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string&) -> bool {
        audit_log.push_back(a + "|" + r);
        return true;
    };
    DeviceRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, serviceScopedAuth, perm, /*scoped_perm_fn=*/{}, api,
                           /*visible_set_fn=*/{}, /*dex_score_fn=*/{}, /*dispatch_fn=*/{},
                           /*responses_fn=*/{}, audit);

    auto r = sink.Get("/fragments/devices/list");
    REQUIRE(r);
    CHECK(r->status == 403);
    CHECK(r->body.find("mine-host") == std::string::npos);
    // #3167: no `.permission` (no grant admits a service-scoped caller here —
    // naming one is a false self-remediation claim), and header/body
    // correlation-id parity.
    auto body = nlohmann::json::parse(r->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body["error"].contains("permission"));
    CHECK_FALSE(body["error"]["correlation_id"].get<std::string>().empty());
    CHECK(r->get_header_value("X-Correlation-Id") ==
         body["error"]["correlation_id"].get<std::string>());
    REQUIRE(audit_log.size() == 1);
    CHECK(audit_log[0] == "device.list.view|denied");
}

// The "Get live info" run route keeps the refusal its authenticator wrote (a redirect to the login
// page survives) and answers 401 itself only when the authenticator wrote none.
TEST_CASE("device routes: live run keeps the authenticator's own refusal and never answers an "
          "unauthenticated caller with 200",
          "[device][routes][live]") {
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto okScoped = [](const httplib::Request&, httplib::Response&, const std::string&,
                       const std::string&, const std::string&) { return true; };
    auto noApi = std::make_shared<FakeDeviceApi>();
    const std::string url = "/fragments/device/live/run?id=a-1&kind=uptime";

    SECTION("an authenticator that redirected to the login page: that 302 survives") {
        auto redirectAuth = [](const httplib::Request&, httplib::Response& res) {
            res.set_redirect("/login");
            return std::optional<auth::Session>(std::nullopt);
        };
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, redirectAuth, okPerm, okScoped, noApi);
        auto r = sink.Get(url);
        REQUIRE(r);
        CHECK(r->status == 302);
        CHECK(r->get_header_value("Location") == "/login");
    }
    SECTION("an authenticator that wrote nothing: a 401, never an empty 200") {
        auto silentAuth = [](const httplib::Request&, httplib::Response&) {
            return std::optional<auth::Session>(std::nullopt);
        };
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, silentAuth, okPerm, okScoped, noApi);
        auto r = sink.Get(url);
        REQUIRE(r);
        CHECK(r->status == 401);
    }
}

// Round-3 merge: /devices and /device?id= are retired in favour of the Hardware CI
// list/record (302, not route removal — bookmarks and the API-parity ledger's
// history stay intact). The DEX/Guardian bare=1 tab-bar-suppression coverage moved
// to test_device_lens_routes.cpp alongside the lens routes.
TEST_CASE("device routes: /devices + /device redirect to Hardware CI",
          "[device][routes]") {
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    auto noAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(std::nullopt);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto okScoped = [](const httplib::Request&, httplib::Response&, const std::string&,
                       const std::string&, const std::string&) { return true; };
    auto noApi = std::make_shared<FakeDeviceApi>();

    SECTION("GET /devices while authed -> 302 /hardware") {
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, okScoped, noApi);
        auto r = sink.Get("/devices");
        REQUIRE(r);
        CHECK(r->status == 302);
        CHECK(r->get_header_value("Location") == "/hardware");
    }
    SECTION("GET /devices while UNauthed -> 302 /login (auth_fn_ runs first)") {
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, noAuth, okPerm, okScoped, noApi);
        auto r = sink.Get("/devices");
        REQUIRE(r);
        CHECK(r->status == 302);
        CHECK(r->get_header_value("Location") == "/login");
    }
    SECTION("GET /device?id=a-1 while authed -> 302 /hardware/ci?id=a-1") {
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, okScoped, noApi);
        auto r = sink.Get("/device?id=a-1");
        REQUIRE(r);
        CHECK(r->status == 302);
        CHECK(r->get_header_value("Location") == "/hardware/ci?id=a-1");
    }
    SECTION("GET /device?id=<space/#> -> Location percent-encodes it") {
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, okScoped, noApi);
        // Sent pre-encoded (a raw space/'#' in a URL is themselves ambiguous);
        // TestRouteSink's parse_query_text decodes it to "a 1#b" exactly as
        // httplib::Server would, so the assertion below exercises the SAME
        // re-encoding step device_routes.cpp runs in production: alnum/
        // -/_/./~ pass through literal, everything else becomes uppercase %XX.
        auto r = sink.Get("/device?id=a%201%23b");
        REQUIRE(r);
        CHECK(r->status == 302);
        CHECK(r->get_header_value("Location") == "/hardware/ci?id=a%201%23b");
    }
    SECTION("GET /device with no id -> 302 /hardware/ci (no ?id= suffix)") {
        yuzu::server::test::TestRouteSink sink;
        DeviceRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, okScoped, noApi);
        auto r = sink.Get("/device");
        REQUIRE(r);
        CHECK(r->status == 302);
        CHECK(r->get_header_value("Location") == "/hardware/ci");
    }
}

// #7811: every per-device fragment takes the device id raw from the URL and hands it to the
// scoped permission check, whose denial audit carries it, and to `target_id`. An over-long or
// control-byte id is refused with a 400 before that check, before any audit row and before any
// dispatch. The scoped gate below refuses every device, so a route that reached it would answer
// 403: a 400 with `scoped_calls == 0` proves the id check runs first.
TEST_CASE("device routes: a per-device fragment refuses an unsafe device id before the scoped check, "
          "any audit row or dispatch",
          "[device][routes][audit][authz]") {
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    int scoped_calls = 0;
    auto denyScoped = [&scoped_calls](const httplib::Request&, httplib::Response& res,
                                      const std::string&, const std::string&, const std::string&) {
        ++scoped_calls;
        res.status = 403;
        return false;
    };
    std::vector<std::string> audited;
    auto audit = [&audited](const httplib::Request&, const std::string& action, const std::string&,
                            const std::string&, const std::string& target_id,
                            const std::string&) -> bool {
        audited.push_back(action + "|" + target_id);
        return true;
    };
    int dispatched = 0;
    auto dispatch = [&dispatched](const yuzu::server::auth::Session&, const std::string& plugin,
                                  const std::string&, const std::vector<std::string>&,
                                  const std::string&,
                                  const std::unordered_map<std::string, std::string>&)
        -> yuzu::server::ConfinedDispatchOutcome {
        ++dispatched;
        return {.sent = 1, .command_id = plugin + "-x"};
    };
    auto responses = [](const std::string&, const std::string&) {
        return std::vector<DexAgentResponse>{};
    };
    auto api = std::make_shared<FakeDeviceApi>();
    DeviceRoutes routes;
    yuzu::server::test::TestRouteSink sink; // after `routes`: its handlers capture `this`
    routes.register_routes(sink, okAuth, okPerm, denyScoped, api, /*visible_set_fn=*/{},
                           /*dex_score_fn=*/{}, dispatch, responses, audit);

    struct Route {
        const char* path;
        const char* id_param;
        const char* rest; // the other parameters a real request carries
    };
    const std::vector<Route> device_routes = {
        {"/fragments/device/page", "id", ""},
        {"/fragments/device/info", "id", ""},
        {"/fragments/device/live", "id", ""},
        {"/fragments/device/live/run", "id", "&kind=uptime"},
        {"/fragments/device/live/result", "agent_id", "&kind=uptime&command_id=uptime-1"},
    };
    const std::vector<std::string> bad = {std::string(257, 'a'), "dev%00A", "dev%0D%0AA", "dev%0AA",
                                          "dev%09A"};
    for (const auto& route : device_routes) {
        INFO(route.path);
        for (const auto& id : bad) {
            INFO(id.substr(0, 16));
            auto r = sink.Get(std::string(route.path) + "?" + route.id_param + "=" + id + route.rest);
            REQUIRE(r);
            CHECK(r->status == 400);
            CHECK(r->body.find("Invalid device id.") != std::string::npos);
        }
        // The same route does reach the permission check for a safe id, at the 256-byte limit.
        const int before = scoped_calls;
        auto safe = sink.Get(std::string(route.path) + "?" + route.id_param + "=" +
                             std::string(256, 'a') + route.rest);
        REQUIRE(safe);
        CHECK(safe->status == 403);
        CHECK(safe->body.find("Invalid device id.") == std::string::npos);
        CHECK(scoped_calls == before + 1);
    }
    // Only the safe-id controls reached the gate: one per route, none for any refused id.
    CHECK(scoped_calls == static_cast<int>(device_routes.size()));
    CHECK(audited.empty());
    CHECK(dispatched == 0);
}

// Behaviour-neutrality pin for the live-result render path (the #2146 live_model hoist). Each case
// feeds one fixed agent output through the REAL /fragments/device/live/result route
// and pins a 64-bit FNV-1a hash of the full response body (rendered card + OOB
// count/KPI spans). The hashes were recorded against the code BEFORE the kind table
// and parsers were hoisted into live_model.{hpp,cpp}; they must not move when a
// parser is touched without intent. The inputs include malformed, oversized-pid,
// HTML-special and short-row lines so the defensive branches are covered too.
namespace {

std::uint64_t fnv1a64(const std::string& s) {
    std::uint64_t h = 1469598103934665603ULL;
    for (const unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

struct LiveGoldenCase {
    const char* name;
    const char* kind;
    const char* plugin;  // the poll command_id prefix the route requires
    const char* output;
    const char* output2; // process_tree's joined connections, else ""
    const char* os;      // device record OS ("" = lookup unavailable)
    std::uint64_t hash;
};

} // namespace

TEST_CASE("device live result: every kind renders byte-identically (golden hashes)",
          "[device][routes][live][golden]") {
    // clang-format off
    static const LiveGoldenCase kCases[] = {
        {"uptime", "uptime", "os_info",
         "uptime_display|3 days, 2 hours <b>\nuptime_seconds|266400\nnoise\n", "", "", 17714377614741603122ULL},
        {"uptime_empty", "uptime", "os_info", "", "", "", 13908522961337362132ULL},
        {"processes", "processes", "processes",
         "proc|4|System||\nproc|800|svchost.exe|abc123|C:\\Windows\\svchost.exe\r\n"
         "proc|xx|bad<script>\nproc|5\nproc|7|a|b|c|d|e\nnot-a-proc\n", "", "", 9272368529522833123ULL},
        {"process_tree", "process_tree", "processes",
         "proc|4|0|System||\nproc|800|4|svchost.exe|abc123|C:\\svchost.exe\n"
         "proc|4294967296|4|huge|x|y\nproc|900|notnum|orph<an>|\nproc|1|2\nproc|zz|0|bad|\n",
         "conn|tcp|10.0.0.5|52000|140.82.112.4|443|800\nconn|tcp|1|2|3|4|4294967296\n"
         "conn|tcp|1|2|3\n", "", 5608399316293021798ULL},
        {"process_tree_no_conns", "process_tree", "processes",
         "proc|4|0|System||\nproc|800|4|svchost.exe|abc|\n", "", "", 17484148619117437842ULL},
        {"services_windows", "services", "services",
         "svc|Spooler|Print Spooler|Running|Automatic\nsvc|wuauserv|123|Stopped|Manual\n"
         "svc|short\nsvc|a|b|c|d|e\nother|x\n", "", "windows", 11273355650890507249ULL},
        {"services_macos5", "services", "services",
         "svc|com.apple.a|1234|running|auto\nsvc|com.apple.b|-|stopped|manual\n", "", "darwin", 35018312916660046ULL},
        {"services_unknown_os", "services", "services",
         "svc|com.apple.mdworker|1234|running\nsvc|sshd|running|OpenSSH <daemon>\n"
         "svc|x|-|stopped\nsvc|Win|Display Name|Running|Auto\n", "", "", 4002544976314623930ULL},
        {"users", "users", "users",
         "user|alice|host1|interactive|tty1\nuser|bob\nuser\nuser|c<d>|h|t|s|extra\n", "", "", 16842101205548047952ULL},
        {"netconfig", "netconfig", "network_config",
         "ip|eth0|10.0.0.5|24|10.0.0.1\nip|eth1|10.0.1.5|abc|-\nip|lo|127.0.0.1|8|0.0.0.0\n"
         "ip|short\n", "", "", 2495346885234050625ULL},
        {"arp", "arp", "network_config",
         "arp|eth0|10.0.0.1|aa:bb:cc:dd:ee:ff|dynamic\narp|eth0|10.0.0.2|-|static\narp|a|b\n",
         "", "", 10404120183992007253ULL},
        {"dns_cache", "dns_cache", "network_config",
         "cache_entry|example.com|A|1.2.3.4\ncache_entry|not_available|x\ncache_entry|only\n",
         "", "", 14179553637856115045ULL},
        {"listening", "listening", "network_diag",
         "listen|tcp|0.0.0.0|22|100\nlisten|tcp|::|443\nlisten|tcp|1|nan|zz\nlisten|tcp\n", "", "", 9997056980947231045ULL},
        {"connections", "connections", "network_diag",
         "conn|tcp|10.0.0.5|52000|140.82.112.4|443|800\nconn|tcp|1|2|3\nconn|tcp|a|b|c|d\n",
         "", "", 13132329531586418674ULL},
        {"capture_sources", "capture_sources", "echo",
         "config|process_enabled|true\nconfig|process_rows|42\nconfig|tcp_enabled|false\n"
         "config|dns_enabled|true\nconfig|dns_rows|notnum\nconfig|bogus_enabled|true\n"
         "config|registry_enabled|true\nconfig|registry_rows|7\n", "", "", 7383387908523866823ULL},
        {"disk", "disk", "disk_space",
         "disk|C:\\|1000|400|60\ndisk|D:\\|0|0|150\ndisk|E:\\|500|100|-5\ndisk|F:\\|x|y|z\n"
         "disk|short\n", "", "", 11830862051687948488ULL},
        {"disk_no_measured", "disk", "disk_space", "disk|C:\\|0|0|50\n", "", "", 8722607696415057087ULL},
        {"hw_disks", "hw_disks", "hardware",
         "disk|0|Samsung 970 EVO|931|SSD|NVMe\ndisk|1|short\nwarning|something <odd>\n", "", "", 15735852678560545135ULL},
        {"hw_memory", "hw_memory", "hardware", "dimm|0|8192|DDR4|3200\n", "", "", 2632541226714463539ULL},
        {"hw_processors", "hw_processors", "hardware", "cpu|0|Intel i7|8|16|3600\n", "", "", 17790793213014768953ULL},
        {"hw_drivers", "hw_drivers", "hardware",
         "driver|0|nvlddmkm|31.0|2024-01-01|NVIDIA|DISPLAY\n", "", "", 8425620710457206543ULL},
        {"battery", "battery", "power_health",
         "battery|true|charging|88|45|312|91\n", "", "", 9551677740290655581ULL},
        {"thermal", "thermal", "power_health",
         "thermal|ok|zone0|45.5\nthermal|no_zones\n", "", "", 12547511890097125445ULL},
        {"smart", "smart", "disk_actions",
         "smart|/dev/sda|Model X|sata|ssd|PASSED|3|97|ok\n", "", "", 8890680075107580598ULL},
        // The volume row is written as disk_actions writes it (safe_output_field folds a backslash to
        // `/`); the hash was re-pinned when the kind started splitting on an unescaped pipe.
        {"volumes", "volumes", "disk_actions",
         "volume|C:|C:/|//?/Vol|NTFS|1000000|\n", "", "", 7305030705989273850ULL},
        {"adapters", "adapters", "network_config",
         "adapter|eth0|aa:bb:cc:dd:ee:ff|1000|up|ethernet\n", "", "", 4018180594806629998ULL},
        {"wifi", "wifi", "wifi", "connected|Home<Net>|80|WPA2|aa:bb|6\n", "", "", 11256949046592304492ULL},
        {"generic_empty", "hw_memory", "hardware", "", "", "", 8433749018518019790ULL},
    };
    // clang-format on
    for (const auto& c : kCases) {
        DYNAMIC_SECTION(c.name) {
            LiveHarness h;
            h.device_os = c.os;
            const std::string cmd = std::string(c.plugin) + "-test";
            h.rows_by_cmd[cmd] = {{"a-1", 1, c.output, ""}};
            std::string url = "/fragments/device/live/result?command_id=" + cmd +
                              "&agent_id=a-1&kind=" + c.kind + "&n=1";
            if (std::string(c.kind) == "process_tree") {
                h.rows_by_cmd["network_diag-test"] = {{"a-1", 1, c.output2, ""}};
                url += "&command_id2=network_diag-test";
            }
            auto r = h.sink.Get(url);
            REQUIRE(r);
            CHECK(r->status == 200);
            CAPTURE(r->body);
            CHECK(fnv1a64(r->body) == c.hash);
        }
    }
}
