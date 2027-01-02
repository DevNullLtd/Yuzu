/// @file test_hardware_routes.cpp
/// Tests for /hardware — the CI list, the per-device CI record + lens tabs, and the
/// REST v1 twins (`GET /api/v1/hardware`, `GET /api/v1/hardware/{id}`,
/// `POST /api/v1/hardware/{id}/sync`) — driven in-process through TestRouteSink (no
/// httplib acceptor, #438), same discipline as test_inventory_routes.cpp's InvHarness.
/// Focus areas: results_only fragment scoping (#hw-results only, never the page
/// shell), the tag-filter validation + narrowing round-trip through
/// `normalise_hardware_query`/`hw_row_matches`, the "score only the rendered page"
/// DexScoreFn call-count discipline, the lens-bar OOB-swap/sync-poll interaction, the
/// scoped GuaranteedState:Read probe gating the DEX/Guardian lenses, the REST JSON
/// null-vs-value contract for the new fields, and the POST .../sync route matrix.

#include "hardware_routes.hpp"
#include "execution_scope_rules.hpp" // execution_owner_key: the owner-admits closure server.cpp builds
#include "execution_tracker.hpp"      // the REAL dispatch-record store (end-to-end owner tests)
#include "hardware_section_integrity.hpp"
#include "live_outcome.hpp"
#include "offline_endpoint_types.hpp"
#include "pg/pg_pool.hpp"
#include "poll_record_degrade_metric.hpp" // the real degrade callback, so the counter is asserted
#include "response_store.hpp"
#include "test_fake_ci_keyset_store.hpp"
#include "test_forensics_tier_fixture.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <expected>
#include <functional>
#include <map>
#include <algorithm>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;

namespace {

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

InventoryDeviceRow make_row(std::string id, std::string host, std::string os, bool online,
                            std::vector<std::pair<std::string, std::string>> tags = {}) {
    InventoryDeviceRow r;
    r.agent_id = std::move(id);
    r.hostname = std::move(host);
    r.os = std::move(os);
    r.online = online;
    r.last_seen = online ? "now" : "1h ago";
    r.tags = std::move(tags);
    return r;
}

// ── HwHarness — HardwareRoutes::Deps wired as controllable fakes/lambdas ─────────
// Mirrors InvHarness (test_inventory_routes.cpp): every provider is a lambda
// capturing `this` so a test can flip a field and re-dispatch. Actions-lens-only
// deps (actions_fn/classify_fn/schema_fn/responses_fn/manifest_fn/
// action_descriptions) are left unwired — the Actions lens and its result poll are
// out of scope for this file (the CI list/record + REST twins are the named gap).
struct HwHarness {
    // The collation gate the bulk read consults (production wires &collation_gate_). Trusted by
    // default and mutable after construction (the route reads it per request); the constructor's
    // `unwire_ci_gate_ctor` leaves the deps pointer null (no gate), which serves. Declared FIRST,
    // before `routes` which borrows it, so it is destroyed after everything that holds the pointer.
    std::atomic<pg::CollationGate> ci_gate{pg::CollationGate::Trusted};

    yuzu::server::test::TestRouteSink sink;
    HardwareRoutes routes;

    bool allow_fleet_read = true;
    bool allow_scoped_perm = true;      // per-device Inventory:Read (the CI record gate)
    bool allow_guaranteed_state = true; // scoped GuaranteedState:Read probe (DEX/Guardian/Live lenses)
    authz::VisibleSet scope;            // FleetReadGate scope; nullopt = unfiltered, set = confine to these ids
    bool allow_execute = true;          // scoped Execution:Execute probe (sync affordance/actions)
    bool allow_tag_write = true;        // scoped Tag:Write probe (tag controls)
    bool allow_tag_delete = true;       // scoped Tag:Delete probe (Remove control; Tags lens only)
    std::vector<std::string> probes;    // "Type:Op" for every scoped probe, in call order

    std::vector<InventoryDeviceRow> roster_rows;
    bool roster_ci_degraded = false;
    bool roster_tags_degraded = false;
    bool roster_degraded = false; // #5531: the durable roster read failed
    bool roster_truncated = false; // #5712: the durable roster read was a typed partial

    // The keyset store behind GET /api/v1/hardware-ci (its in-memory fake). `ci_page_unwired` is
    // decided once at construction, like the other unwire flags (see below).
    yuzu::server::test::FakeCiKeysetStore ci_store;
    bool ci_page_unwired = false;
    // The `changed_since` watermark provider (production binds DeviceInventoryStore::
    // device_ci_watermark): the value it answers (nullopt = the read failed), how often it was
    // asked, and whether it is wired at all (decided once at construction, like the flags above).
    static constexpr std::int64_t kWatermark = 1'699'999'700;
    std::optional<std::int64_t> ci_watermark{kWatermark};
    int ci_watermark_calls = 0;
    bool ci_watermark_unwired = false;

    HardwareCiDetail ci_detail; // configurable per test; default = degraded (the struct's own default)
    /// When set, a `CiRead::WithSections` call returns this instead of `ci_detail`: the two reads of
    /// one request can then differ, as they can in production (the second read is a later snapshot).
    std::optional<HardwareCiDetail> ci_detail_with_sections;
    std::vector<CiRead> ci_reads; // the `CiRead` argument of every ci_detail_fn call, in order
    yuzu::MetricsRegistry metrics; // the integrity counter the fake ci_detail_fn below feeds

    int dex_calls = 0;
    std::vector<std::string> dex_calls_for; // agent_ids scored, in call order
    std::unordered_map<std::string, int> dex_score_by_id; // per-id override; default 42

    HardwareRoutes::HwSyncDispatchResult sync_result{true, "cmd-sync-1"};
    bool unwire_sync_dispatch = false;
    std::optional<std::string> agent_version{std::string("0.13.1")}; // nullopt = no live session
    bool unwire_agent_version_fn = false;
    bool audit_should_fail = false; // simulates an audit-store degrade (AuditFn returns false)
    int sync_dispatch_calls = 0;
    std::string auth_source; // what the same-site gate sees for the caller ("api_token", ...)

    // Quarantine pill (es-1): `quarantine_rows` unset = the list closure is left unwired.
    // The pill uses ONE Security:Read list-gate decision per render (never a per-record probe).
    std::optional<std::vector<QuarantineRecord>> quarantine_rows;
    bool quarantine_list_wired = false;
    bool quarantine_read_degraded = false;
    std::vector<std::string> security_read_probes; // per-device probes (must stay empty for pills)
    // The Security:Read LIST gate the pills use (one call per render). `security_gate_status`:
    // 0 = admit (scope below), 403 = scope refusal, other = anomalous (401/503).
    int security_gate_status = 0;
    int security_gate_calls = 0;
    authz::VisibleSet security_scope; // nullopt = TOP
    int quarantine_list_calls = 0;
    std::vector<std::string> last_quarantine_ids; // ids pushed into the last store read

    // Actions lens: the plugins the (online) agent reports. Every action classifies ReadOnly,
    // so each row renders a form and a Run button.
    std::vector<HwPluginActions> actions_plugins;

    // #4990: the caller's Forensics visibility for the Actions-lens result poll (admin by default).
    yuzu::server::test::ForensicsCaller forensics;

    // -- The server's dispatch records the Actions-lens result poll binds to (#9163). --
    /// The polling session: `session_user` is its username (the record owner a dispatch by this
    /// operator stores), `service_scoped` makes it a service-scoped token (which owns nothing).
    std::string session_user = "alice";
    bool service_scoped = false;
    /// command id -> the record the server wrote when `/api/command` dispatched it.
    std::unordered_map<std::string, CommandRecord> records;
    /// Command ids whose record lookup reports this degrade reason (and returns no record).
    std::unordered_map<std::string, std::string> record_degrade;
    std::vector<std::string> record_lookup_log; ///< every id handed to the record lookup, in order
    int response_reads = 0;                     ///< every stored-row read (the responses seam)
    /// When set, the record lookup is this function instead of the `records` map (the end-to-end
    /// tests hand it the REAL `ExecutionTracker::lookup_command_record`, as server.cpp does).
    CommandRecordLookupFn record_lookup_override;
    /// Record that `owner` dispatched `command_id` (`<plugin>-<hex>`): the plugin is the prefix, the
    /// action is operator-chosen so any value serves. Defaults to the polling session's operator.
    void dispatched(const std::string& command_id, const std::string& owner = "alice") {
        records[command_id] = CommandRecord{.plugin = command_id.substr(0, command_id.rfind('-')),
                                            .execution_id = "",
                                            .action = "list",
                                            .owner_key = owner};
    }
    /// Sum of the degraded-record counter over every `surface`/`reason` series.
    double poll_degrades() {
        double n = 0;
        for (const auto surface : live::kPollRecordDegradeSurfaces)
            for (const auto reason : live::kRecordLookupDegradeReasons)
                n += metrics
                         .counter(live::kPollRecordLookupDegradedMetric,
                                  {{"surface", std::string(surface)},
                                   {"reason", std::string(reason)}})
                         .value();
        return n;
    }
    double poll_degrades(const char* surface, const char* reason) {
        return metrics
            .counter(live::kPollRecordLookupDegradedMetric,
                     {{"surface", surface}, {"reason", reason}})
            .value();
    }
    /// Which of the three poll-binding seams is left unwired (decided at construction).
    enum class Unwire { None, RecordFn, OwnerClosure };

    // When non-empty, `audit_should_fail` fails ONLY this audit action (the row is still recorded).
    std::string audit_fail_only;

    /// Runs inside every audit write with its result: the window in which production lets a grant
    /// move between the route's first gate and its dispatch (#7110).
    std::function<void(const std::string& result)> on_audit;

    std::vector<std::string> audits;        // "action|result"
    std::vector<std::string> audit_full;    // "action|result|target_type|target_id"
    std::vector<std::string> audit_details; // detail strings, parallel to `audits`

    // unwire_sync_dispatch/unwire_agent_version_fn decide, ONCE, which std::function
    // gets bound into deps below — an empty std::function (the "unwired" state) vs
    // the live reactive lambda. Unlike sync_result/agent_version (read fresh on
    // every call via `this`-capture, so mutating them AFTER construction still
    // works), that decision is baked in at construction time: a post-construction
    // `h.unwire_sync_dispatch = true` is silently a no-op — the route already holds
    // the real lambda. Pass either flag to the constructor, never assign it after.
    // `containment_ui_ctor` is Deps::containment_ui: the default is the shipped state (hidden);
    // the tests that exercise the pill/panel/banner/tab pass true.
    // `response_store` (#4990), when given, backs the result poll's `responses_fn` exactly as
    // server.cpp's closure does: the route-derived tier filter is applied by the real store.
    explicit HwHarness(bool unwire_sync_dispatch_ctor = false, bool unwire_agent_version_fn_ctor = false,
                       bool quarantine_list_wired_ctor = false,
                       bool containment_ui_ctor = kContainmentUi,
                       ResponseStore* response_store = nullptr, bool unwire_ci_page_ctor = false,
                       bool unwire_ci_gate_ctor = false, bool unwire_ci_watermark_ctor = false,
                       Unwire unwire_poll_bind = Unwire::None) {
        ci_page_unwired = unwire_ci_page_ctor;
        ci_watermark_unwired = unwire_ci_watermark_ctor;
        quarantine_list_wired = quarantine_list_wired_ctor;
        unwire_sync_dispatch = unwire_sync_dispatch_ctor;
        unwire_agent_version_fn = unwire_agent_version_fn_ctor;
        auto auth = [this](const httplib::Request&, httplib::Response&) {
            auth::Session sess;
            sess.username = session_user;
            if (service_scoped)
                sess.token_scope_service = "svc";
            return std::optional<auth::Session>(sess);
        };
        auto scoped_perm = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op,
                                  const std::string& id) {
            if (type == "Security" && op == "Read") {
                security_read_probes.push_back(id); // the pills must never reach this
                return true;
            }
            if (!allow_scoped_perm)
                res.status = 403;
            return allow_scoped_perm;
        };
        HardwareRoutes::FleetReadFn fleet_read =
            [this](const httplib::Request&, httplib::Response& res, const std::string& type,
                  const std::string&) -> authz::FleetReadGate {
            authz::FleetReadGate g;
            if (type == "Security") { // the Quarantined pill's list gate (ADR-0017)
                ++security_gate_calls;
                if (security_gate_status != 0) {
                    res.status = security_gate_status;
                    return g;
                }
                g.admitted = true;
                g.scope = security_scope;
                return g;
            }
            if (!allow_fleet_read) {
                res.status = 403;
                return g; // admitted=false, scope=deny_all() (unused — response already written)
            }
            g.admitted = true;
            g.scope = scope; // default nullopt = unfiltered; a test sets it to exercise confinement
            return g;
        };
        HardwareRoutes::RosterFn roster_fn = [this]() -> InventoryDevicesResult {
            InventoryDevicesResult out;
            out.rows = roster_rows;
            out.ci_degraded = roster_ci_degraded;
            out.tags_degraded = roster_tags_degraded;
            out.roster_degraded = roster_degraded;
            out.roster_truncated = roster_truncated;
            return out;
        };
        HardwareRoutes::CiDetailFn ci_fn = [this](const std::string& id, CiRead ci_read) {
            ci_reads.push_back(ci_read);
            HardwareCiDetail detail =
                ci_read == CiRead::WithSections && ci_detail_with_sections ? *ci_detail_with_sections : ci_detail;
            // Production leaves the sections NOT READ for a record-only call.
            if (ci_read == CiRead::RecordOnly)
                detail.ci_sections.reset();
            // Mirrors the hw_ci_detail_fn closure in server.cpp (the real one is pinned lexically
            // by test_hw_ci_detail_wiring_lexical.cpp): count after the sections read, for
            // WithSections only, and only for a READ list.
            if (ci_read == CiRead::WithSections && detail.ci_sections && *detail.ci_sections)
                record_section_integrity(**detail.ci_sections, id, &metrics);
            return detail;
        };
        HardwareRoutes::ScopedProbeFn probe = [this](const httplib::Request&, const std::string& type,
                                                     const std::string& op, const std::string&) {
            probes.push_back(type + ":" + op);
            if (type == "Tag" && op == "Delete")
                return allow_tag_delete;
            if (type == "GuaranteedState" && op == "Read")
                return allow_guaranteed_state;
            if (type == "Execution" && op == "Execute")
                return allow_execute;
            if (type == "Tag" && op == "Write")
                return allow_tag_write;
            return true;
        };
        HardwareRoutes::AuditFn audit = [this](const httplib::Request&, const std::string& a,
                                               const std::string& r, const std::string& tt,
                                               const std::string& tid, const std::string& detail) {
            audits.push_back(a + "|" + r);
            audit_full.push_back(a + "|" + r + "|" + tt + "|" + tid);
            audit_details.push_back(detail);
            if (on_audit)
                on_audit(r);
            return !(audit_should_fail && (audit_fail_only.empty() || audit_fail_only == a));
        };
        HardwareRoutes::DexScoreFn dex_fn = [this](const std::string& id) {
            ++dex_calls;
            dex_calls_for.push_back(id);
            auto it = dex_score_by_id.find(id);
            return it != dex_score_by_id.end() ? it->second : 42;
        };
        HardwareRoutes::SyncDispatchFn sync_fn = [this](const std::string&, const std::string&) {
            ++sync_dispatch_calls;
            return sync_result;
        };
        HardwareRoutes::AgentVersionFn version_fn = [this](const std::string&) { return agent_version; };

        HardwareRoutes::Deps deps;
        deps.auth_fn = auth;
        deps.scoped_perm_fn = scoped_perm;
        deps.fleet_read_fn = fleet_read;
        deps.audit_fn = audit;
        deps.roster_fn = roster_fn;
        deps.ci_detail_fn = ci_fn;
        if (!ci_page_unwired)
            deps.ci_page_reader = ci_store.reader();
        if (!unwire_ci_gate_ctor)
            deps.ci_collation_gate = &ci_gate;
        if (!ci_watermark_unwired)
            deps.ci_watermark_fn = [this]() {
                ++ci_watermark_calls;
                return ci_watermark;
            };
        deps.scoped_probe_fn = probe;
        deps.dex_score_fn = dex_fn;
        if (quarantine_list_wired) {
            deps.quarantine_list_fn = [this](const std::vector<std::string>* ids, std::size_t limit)
                -> std::optional<std::vector<QuarantineRecord>> {
                ++quarantine_list_calls;
                last_quarantine_ids = ids ? *ids : std::vector<std::string>{};
                if (quarantine_read_degraded)
                    return std::nullopt;
                std::vector<QuarantineRecord> out;
                for (const auto& r : quarantine_rows.value_or(std::vector<QuarantineRecord>{})) {
                    if (ids && std::find(ids->begin(), ids->end(), r.agent_id) == ids->end())
                        continue;
                    out.push_back(r);
                    if (limit != 0 && out.size() >= limit)
                        break;
                }
                return out;
            };
        }
        deps.containment_ui = containment_ui_ctor;
        deps.forensics_plugins = &yuzu::server::test::forensics_plugin_set();
        deps.forensics_visibility_fn = forensics.fn();
        deps.known_plugin_fn = [](const std::string& plugin) {
            static const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
            return registry.knows_plugin(plugin);
        };
        deps.responses_fn = [this, response_store](const std::string& command_id,
                                             const ResponseTierFilter& tier,
                                             const std::string& agent_id) {
            ++response_reads;
            std::vector<DexAgentResponse> out;
            if (!response_store)
                return out;
            ResponseQuery q;
            q.agent_id = agent_id;
            for (const auto& r : response_store->query(command_id, tier, q)
                                     .value_or(std::vector<StoredResponse>{}))
                out.push_back({r.agent_id, r.status, r.output, r.error_detail, r.plugin});
            return out;
        };
        // The three poll-binding seams, wired as server.cpp wires them: the record lookup, ONE
        // owner-admits closure built from the real owner key (empty for a service-scoped session or
        // an empty username), and the real degrade counter.
        if (unwire_poll_bind != Unwire::RecordFn)
            deps.command_record_fn = [this](const std::string& id,
                                            std::string* degrade) -> std::optional<CommandRecord> {
                record_lookup_log.push_back(id);
                if (record_lookup_override)
                    return record_lookup_override(id, degrade);
                if (const auto d = record_degrade.find(id); d != record_degrade.end()) {
                    if (degrade)
                        *degrade = d->second;
                    return std::nullopt;
                }
                if (const auto it = records.find(id); it != records.end())
                    return it->second;
                return std::nullopt;
            };
        if (unwire_poll_bind != Unwire::OwnerClosure)
            deps.record_owner_admits_fn = [](const auth::Session& s, const CommandRecord& r) {
                return execution_owner_key(s).owns(r);
            };
        deps.poll_record_degrade_fn = live::make_poll_record_degrade_fn(&metrics);
        deps.actions_fn = [this](const std::string&) -> std::optional<std::vector<HwPluginActions>> {
            return actions_plugins;
        };
        deps.classify_fn = [](std::string_view plugin, std::string_view action)
            -> std::expected<CommandCapability, ClassificationError> {
            return CommandCapability{.plugin = plugin,
                                     .action = action,
                                     .dispatch_class = DispatchClass::ReadOnly,
                                     .mutability = Mutability::None,
                                     .securable = "Execution",
                                     .operation = authz::Operation::Execute,
                                     .risk_tier = authz::RiskTier::Low,
                                     .execute_gate = ExecuteGate::None};
        };
        deps.sync_dispatch_fn = unwire_sync_dispatch ? HardwareRoutes::SyncDispatchFn{} : sync_fn;
        deps.agent_version_fn = unwire_agent_version_fn ? HardwareRoutes::AgentVersionFn{} : version_fn;
        deps.write_gate.resolve_session = [this](const httplib::Request&) {
            auth::Session sess;
            sess.username = "alice";
            sess.auth_source = auth_source;
            return std::optional<auth::Session>(sess);
        };
        // A browser sends these on every same-origin write; the per-device sync POST refuses a
        // cookie-session write without them.
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
        routes.register_routes(sink, deps);
    }
};

} // namespace

// ───────────────────────── Page shell ──────────────────────────────────────────

// Kills: a wrong active_key literal in page_shell() — apply_shell lights nothing and says
// nothing for an unknown key, so only a test that fetches the page can see it.
TEST_CASE("route: /hardware lights the Hardware sidebar item and its breadcrumb leaf",
          "[hardware][route]") {
    HwHarness h;
    auto page = h.sink.Get("/hardware");
    REQUIRE(page);
    REQUIRE(page->status == 200);
    CHECK(contains(page->body, "/fragments/hardware/list"));
    CHECK(contains(page->body, "<a class=\"shell-nav on\" href=\"/hardware\" aria-current=\"page\">"));
    CHECK(contains(page->body, "<span class=\"shell-sep\">/</span><b>Hardware</b>"));
}

// ───────────────────────── CI list fragment ────────────────────────────────────

TEST_CASE("route: results_only returns ONLY the #hw-results region", "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "HW-RESULTS-HOST", "windows", true)};

    auto results = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(results);
    REQUIRE(results->body.starts_with("<div id=\"hw-results\""));
    // The page shell/search box live OUTSIDE #hw-results by design — a results_only
    // response must not carry them, or a repeated htmx swap into #hw-results would
    // nest a second copy of the h1/search box inside itself on every filter click.
    REQUIRE_FALSE(contains(results->body, "<h1 class=\"hw-h1\">Hardware</h1>"));
    REQUIRE_FALSE(contains(results->body, "id=\"hw-q\""));
    REQUIRE(contains(results->body, "HW-RESULTS-HOST"));

    // Contrast: the full (non-results_only) render DOES carry both.
    auto full = h.sink.Get("/fragments/hardware/list");
    REQUIRE(full);
    REQUIRE(contains(full->body, "<h1 class=\"hw-h1\">Hardware</h1>"));
    REQUIRE(contains(full->body, "id=\"hw-q\""));
    REQUIRE(contains(full->body, "HW-RESULTS-HOST"));
}

// Kills: the route dropping all.tags_degraded / all.ci_degraded on the results_only call, which
// every htmx control uses, so a degraded read would read as "no tags" / "no CI" after one click.
TEST_CASE("route: results_only list keeps the degrade banners", "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "HW-DEGRADE-HOST", "windows", true)};

    auto healthy = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(healthy);
    REQUIRE_FALSE(contains(healthy->body, "Tags unavailable"));
    REQUIRE_FALSE(contains(healthy->body, "CI columns unavailable"));

    h.roster_tags_degraded = true;
    auto tags = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(tags);
    REQUIRE(tags->body.starts_with("<div id=\"hw-results\""));
    REQUIRE(contains(tags->body, "Tags unavailable"));

    h.roster_tags_degraded = false;
    h.roster_ci_degraded = true;
    auto ci = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(ci);
    REQUIRE(contains(ci->body, "CI columns unavailable"));
}

TEST_CASE("route: list — invalid tag key is a 400 (normalise_hardware_query nullopt path)",
          "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "HOST-1", "windows", true)};

    // '*' is outside TagStore::validate_key's charset (alnum + _-.: only).
    auto res = h.sink.Get("/fragments/hardware/list?tag=bad*key");
    REQUIRE(res);
    REQUIRE(res->status == 400);
    REQUIRE(contains(res->body, "Bad request"));
    REQUIRE_FALSE(contains(res->body, "HOST-1"));
}

TEST_CASE("route: list — tag facet narrows rendered rows (key-only and key=value)",
          "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {
        make_row("a1", "hw-tag-alpha", "windows", true, {{"env", "prod"}}),
        make_row("a2", "hw-tag-bravo", "linux", true, {{"env", "trading"}}),
        make_row("a3", "hw-tag-charlie", "linux", true, {}), // untagged
    };

    {
        // key-only: any value of "env" matches — alpha + bravo, not charlie.
        auto res = h.sink.Get("/fragments/hardware/list?tag=env&results_only=1");
        REQUIRE(res);
        REQUIRE(contains(res->body, "hw-tag-alpha"));
        REQUIRE(contains(res->body, "hw-tag-bravo"));
        REQUIRE_FALSE(contains(res->body, "hw-tag-charlie"));
    }
    {
        // key=value: exact match only — bravo alone. httplib's query-pair parser
        // splits on the FIRST '=' only, so this reaches the handler as a single
        // `tag` param with value "env=trading", exactly like a real filter chip's
        // href.
        auto res = h.sink.Get("/fragments/hardware/list?tag=env=trading&results_only=1");
        REQUIRE(res);
        REQUIRE_FALSE(contains(res->body, "hw-tag-alpha"));
        REQUIRE(contains(res->body, "hw-tag-bravo"));
        REQUIRE_FALSE(contains(res->body, "hw-tag-charlie"));
    }
}

TEST_CASE("route: list — DexScoreFn is called EXACTLY page.rows.size() times, never the "
          "whole roster",
          "[hardware][route]") {
    HwHarness h;
    for (int i = 0; i < 10; ++i) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "H%02d", i);
        h.roster_rows.push_back(make_row("agent-" + std::string(buf), buf, "linux", true));
    }
    auto res = h.sink.Get("/fragments/hardware/list?limit=3&results_only=1");
    REQUIRE(res);
    // Sorted by name ascending (default) — the first page is H00,H01,H02.
    REQUIRE(contains(res->body, "H00"));
    REQUIRE(contains(res->body, "H01"));
    REQUIRE(contains(res->body, "H02"));
    REQUIRE_FALSE(contains(res->body, "H03"));
    REQUIRE(h.dex_calls == 3); // NOT 10 — scored only for the rendered page
    REQUIRE(h.dex_calls_for.size() == 3);
}

// ───────────────────────── CI record: lens-bar OOB swap ────────────────────────

TEST_CASE("route: ci lens_only — OOB lens-bar prepended normally, omitted on a sync poll",
          "[hardware][route]") {
    HwHarness h;
    h.ci_detail.identity = make_row("agent-1", "LENS-HOST", "windows", true);
    DeviceCiRecord rec;
    rec.last_seen = 5000;
    h.ci_detail.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(
        std::optional<DeviceCiRecord>(rec));

    {
        // Normal lens-tab click: no await_since param at all.
        auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=overview&lens_only=1");
        REQUIRE(res);
        REQUIRE(contains(res->body, "hx-swap-oob=\"true\""));
        REQUIRE(contains(res->body, "id=\"hw-lens-bar\""));
    }
    {
        // Sync-now poll: await_since present (server clock strictly before the
        // record's last_seen, so the route takes the "newer" branch straight into
        // the same lens_only render — the OOB bar must still be omitted here,
        // because the active tab hasn't changed on a poll tick).
        auto res =
            h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=overview&lens_only=1&await_since=1000");
        REQUIRE(res);
        REQUIRE_FALSE(contains(res->body, "hx-swap-oob=\"true\""));
        REQUIRE_FALSE(contains(res->body, "id=\"hw-lens-bar\""));
    }
}

// ───────────────────────── CI record: GuaranteedState:Read probe ───────────────

TEST_CASE("route: dex/guardian lenses check scoped GuaranteedState:Read before rendering",
          "[hardware][route]") {
    for (const std::string lens : {"dex", "guardian"}) {
        HwHarness h;
        h.ci_detail.identity = make_row("agent-1", "GS-HOST", "windows", true);

        h.allow_guaranteed_state = true;
        auto ok = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=" + lens);
        REQUIRE(ok);
        REQUIRE(contains(ok->body, "/fragments/device/" + lens + "?id=agent-1"));
        REQUIRE_FALSE(contains(ok->body, "GuaranteedState:Read"));

        h.allow_guaranteed_state = false;
        auto denied = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=" + lens);
        REQUIRE(denied);
        REQUIRE(contains(denied->body, "GuaranteedState:Read"));
        REQUIRE_FALSE(contains(denied->body, "/fragments/device/" + lens + "?id=agent-1"));
    }
}

// ───────────────────────── Audit verbs: behavioural-PII tier ───────────────────

TEST_CASE("route: hardware list + CI record emit the inventory.* behavioural-PII verbs",
          "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "AUDIT-HOST", "windows", true)};
    h.ci_detail.identity = make_row("agent-1", "AUDIT-HOST", "windows", true);
    auto has = [&](const std::string& row) {
        for (auto& a : h.audit_full)
            if (a == row)
                return true;
        return false;
    };

    REQUIRE(h.sink.Get("/fragments/hardware/list"));
    REQUIRE(has("inventory.devices|success|Inventory|fleet"));

    // The verb is inventory.device.ci for every lens EXCEPT software.
    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=software"));
    REQUIRE(has("inventory.device.software|success|Agent|agent-1"));
    REQUIRE_FALSE(has("inventory.device.ci|success|Agent|agent-1"));

    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=tags"));
    REQUIRE(has("inventory.device.ci|success|Agent|agent-1"));

    // The REST twins emit the same tuples. Clear the capture first so the fragment
    // calls above cannot satisfy these assertions.
    h.audit_full.clear();
    auto rest_list = h.sink.Get("/api/v1/hardware");
    REQUIRE(rest_list);
    REQUIRE(rest_list->status == 200);
    REQUIRE(has("inventory.devices|success|Inventory|fleet"));

    h.audit_full.clear();
    auto rest_ci = h.sink.Get("/api/v1/hardware/agent-1");
    REQUIRE(rest_ci);
    REQUIRE(rest_ci->status == 200);
    REQUIRE(has("inventory.device.ci|success|Agent|agent-1"));
}

TEST_CASE("route: hardware list + CI record audit-persist failure — fragments set "
          "Sec-Audit-Failed; REST fails closed",
          "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "AUDIT-HOST", "windows", true)};
    h.ci_detail.identity = make_row("agent-1", "AUDIT-HOST", "windows", true);
    h.audit_should_fail = true;

    auto frag = h.sink.Get("/fragments/hardware/list");
    REQUIRE(frag);
    REQUIRE(frag->status == 200); // set-and-proceed
    REQUIRE(frag->get_header_value("Sec-Audit-Failed") == "true");

    auto rest = h.sink.Get("/api/v1/hardware");
    REQUIRE(rest);
    REQUIRE(rest->status == 503); // fail-closed
    CHECK(rest->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(contains(rest->body, "AUDIT-HOST")); // nothing served

    auto ci_frag = h.sink.Get("/fragments/hardware/ci?id=agent-1");
    REQUIRE(ci_frag);
    REQUIRE(ci_frag->status == 200); // set-and-proceed
    REQUIRE(ci_frag->get_header_value("Sec-Audit-Failed") == "true");

    auto ci_rest = h.sink.Get("/api/v1/hardware/agent-1");
    REQUIRE(ci_rest);
    REQUIRE(ci_rest->status == 503); // fail-closed
    CHECK(ci_rest->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(contains(ci_rest->body, "AUDIT-HOST")); // nothing served
}

// ───────────────────────── Gate denial + management-group confinement ──────────

TEST_CASE("route: fleet-read denied — 403; no roster body; no inventory.devices audit row",
          "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "DENY-HOST", "windows", true)};
    h.allow_fleet_read = false;

    for (const char* url : {"/fragments/hardware/list", "/api/v1/hardware"}) {
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK_FALSE(contains(res->body, "DENY-HOST"));
    }
    for (auto& a : h.audit_full)
        CHECK_FALSE(a.starts_with("inventory.devices|"));
}

TEST_CASE("route: per-device Inventory:Read denied — CI record fragment is 403 and unaudited",
          "[hardware][route]") {
    HwHarness h;
    h.ci_detail.identity = make_row("agent-1", "DENY-CI-HOST", "windows", true);
    h.allow_scoped_perm = false;

    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK_FALSE(contains(res->body, "DENY-CI-HOST"));
    CHECK(h.audit_full.empty());
}

TEST_CASE("route: management-group scope drops out-of-scope rows (audited) and 404s the REST record",
          "[hardware][route]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-in", "IN-SCOPE-HOST", "windows", true),
                     make_row("agent-out", "OUT-SCOPE-HOST", "windows", true)};
    h.ci_detail.identity = make_row("agent-out", "OUT-SCOPE-HOST", "windows", true);
    h.scope = authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};

    auto frag = h.sink.Get("/fragments/hardware/list");
    REQUIRE(frag);
    CHECK(frag->status == 200);
    CHECK(contains(frag->body, "IN-SCOPE-HOST"));
    CHECK_FALSE(contains(frag->body, "OUT-SCOPE-HOST"));

    auto rest = h.sink.Get("/api/v1/hardware");
    REQUIRE(rest);
    CHECK(rest->status == 200);
    CHECK(contains(rest->body, "agent-in"));
    CHECK_FALSE(contains(rest->body, "agent-out"));

    // Both list reads audit the drop count (one row dropped each).
    std::size_t omitted_rows = 0;
    for (auto& d : h.audit_details)
        if (contains(d, "omitted=1"))
            ++omitted_rows;
    CHECK(omitted_rows == 2);

    // Out-of-scope id collapses to the same 404 as a nonexistent one; nothing audited for it.
    h.audit_full.clear();
    auto out = h.sink.Get("/api/v1/hardware/agent-out");
    REQUIRE(out);
    CHECK(out->status == 404);
    CHECK_FALSE(contains(out->body, "OUT-SCOPE-HOST"));
    CHECK(h.audit_full.empty());
}

// ───────────────────────── REST v1: JSON null-vs-value contract ────────────────

TEST_CASE("route: GET /api/v1/hardware — new fields null-vs-value semantics",
          "[hardware][route][rest]") {
    HwHarness h;
    h.roster_rows = {
        make_row("agent-json-1", "JSON-HOST-1", "linux", true, {{"env", "prod"}}),
        make_row("agent-json-2", "JSON-HOST-2", "windows", false, {}),
    };
    h.roster_rows[0].agent_version = "0.14.2";
    h.roster_rows[0].arch = "x86_64";
    h.roster_rows[0].ips = {"10.0.0.5"};
    h.dex_score_by_id["agent-json-1"] = 88;
    h.dex_score_by_id["agent-json-2"] = -1; // "not scored" sentinel
    h.roster_tags_degraded = true;

    auto res = h.sink.Get("/api/v1/hardware");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["data"]["tags_degraded"].get<bool>() == true);

    const auto& devices = body["data"]["devices"];
    REQUIRE(devices.size() == 2);
    const auto& d1 = devices[0]["agent_id"] == "agent-json-1" ? devices[0] : devices[1];
    const auto& d2 = devices[0]["agent_id"] == "agent-json-2" ? devices[0] : devices[1];

    // Populated row: value, never a sentinel string.
    REQUIRE(d1["agent_version"].get<std::string>() == "0.14.2");
    REQUIRE(d1["arch"].get<std::string>() == "x86_64");
    REQUIRE(d1["ips"] == nlohmann::json::array({"10.0.0.5"}));
    nlohmann::json expected_tags = nlohmann::json::array();
    expected_tags.push_back({{"key", "env"}, {"value", "prod"}});
    REQUIRE(d1["tags"] == expected_tags);
    REQUIRE(d1["dex_score"].get<int>() == 88);

    // Empty row: agent_version/arch/ips/dex_score normalise to JSON null...
    REQUIRE(d2["agent_version"].is_null());
    REQUIRE(d2["arch"].is_null());
    REQUIRE(d2["ips"].is_null());
    REQUIRE(d2["dex_score"].is_null());
    // ...EXCEPT "tags", which is a plain (non-optional) vector on this row shape
    // (InventoryDeviceRow::tags) — an untagged device renders an EMPTY ARRAY, not
    // null; only the per-device CI-record twin's "tags" (HardwareCiDetail::tags,
    // an optional<vector<DeviceTag>>) uses null to mean "degraded/unwired". See
    // this file's final summary for why this diverges from a blanket
    // empty-means-null reading of hardware_list_model.hpp.
    REQUIRE(d2["tags"].is_array());
    REQUIRE(d2["tags"].empty());
}

TEST_CASE("route: GET /api/v1/hardware/{id} — CI-record tags/agent_version null-vs-value",
          "[hardware][route][rest]") {
    {
        // Degraded/unwired tag store -> nullopt -> JSON null.
        HwHarness h;
        h.ci_detail.identity = make_row("agent-ci-1", "CI-HOST-1", "linux", true);
        h.ci_detail.tags = std::nullopt;
        h.ci_detail.agent_version = std::nullopt;
        auto res = h.sink.Get("/api/v1/hardware/agent-ci-1");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body["data"]["tags"].is_null());
        REQUIRE(body["data"]["agent_version"].is_null());
    }
    {
        // A genuinely tag-less device -> present-EMPTY vector -> JSON [], not null
        // (ADR-0016 §7: degraded and honestly-empty must never collapse to the
        // same wire value).
        HwHarness h;
        h.ci_detail.identity = make_row("agent-ci-2", "CI-HOST-2", "linux", true);
        h.ci_detail.tags = std::vector<DeviceTag>{};
        h.ci_detail.agent_version = std::string("0.13.5");
        auto res = h.sink.Get("/api/v1/hardware/agent-ci-2");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body["data"]["tags"].is_array());
        REQUIRE(body["data"]["tags"].empty());
        REQUIRE(body["data"]["agent_version"].get<std::string>() == "0.13.5");
    }
}

// ───────────────────────── POST /api/v1/hardware/{id}/sync — route matrix ──────

TEST_CASE("route: POST .../sync — malformed JSON body is a 400, denied+audited "
          "(governance Gate 8)",
          "[hardware][route][rest]") {
    HwHarness h;
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "{not json");
    REQUIRE(res);
    REQUIRE(res->status == 400);
    REQUIRE(contains(res->body, "body must be a JSON object"));
    bool denied = false;
    for (const auto& a : h.audits)
        if (a == "inventory.sync.request|denied")
            denied = true;
    REQUIRE(denied);
}

TEST_CASE("route: POST .../sync — bad source is a 400, denied+audited, never dispatched",
          "[hardware][route][rest]") {
    HwHarness h;
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"not_a_real_source"})");
    REQUIRE(res);
    REQUIRE(res->status == 400);
    REQUIRE(contains(res->body, "source must be one of"));
    bool denied = false;
    for (const auto& a : h.audits)
        if (a == "inventory.sync.request|denied")
            denied = true;
    REQUIRE(denied);
}

TEST_CASE("route: POST .../sync — protection is an accepted source and the refusal text names it",
          "[hardware][route][rest]") {
    {
        HwHarness h;
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"protection"})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(contains(res->body, R"("source":"protection")"));
        CHECK(h.sync_dispatch_calls == 1);
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0] == "inventory.sync.request|requested");
        CHECK(h.audit_details[0] == "source=protection");
    }
    {
        HwHarness h;
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"Protection"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(contains(res->body, "software_licensing, protection, os_support, all"));
        CHECK(h.sync_dispatch_calls == 0);
    }
}

TEST_CASE("route: POST .../sync — os_support is an accepted source", "[hardware][route][rest]") {
    HwHarness h;
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"os_support"})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(contains(res->body, R"("source":"os_support")"));
    CHECK(h.sync_dispatch_calls == 1);
}

TEST_CASE("route: POST .../sync — non-string source is a 400, not an uncaught throw "
          "(governance Gate 4)",
          "[hardware][route][rest]") {
    // {"source":123} used to reach nlohmann::json::value<string>(), which THROWS on
    // a type mismatch — an uncaught exception here degraded to a bare 500 with no
    // A4 envelope and no audit row at all (worse than the ordinary bad-source path).
    HwHarness h;
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":123})");
    REQUIRE(res);
    REQUIRE(res->status == 400);
    REQUIRE(contains(res->body, "must be a string"));
    REQUIRE(h.sync_dispatch_calls == 0);
    bool denied = false;
    for (const auto& a : h.audits)
        if (a == "inventory.sync.request|denied")
            denied = true;
    REQUIRE(denied);
}

TEST_CASE("route: POST .../sync — a cross-site, foreign-origin or header-less cookie write is 403",
          "[hardware][route][rest][security]") {
    const std::vector<std::unordered_map<std::string, std::string>> bad = {
        {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}},
        {{"Host", "yuzu.test"}, {"Referer", "https://evil.example/x"}},
        {{"Host", "yuzu.test"}},
    };
    for (const auto& headers : bad) {
        HwHarness h;
        h.sink.default_headers = headers;
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.sync_dispatch_calls == 0);
        REQUIRE_FALSE(h.audits.empty());
        CHECK(h.audits.back() == "csrf.denied|denied");
    }
    // Admission first: a caller without Execute keeps the plain 403 and leaves no csrf row.
    {
        HwHarness h;
        h.allow_scoped_perm = false; // the route's scoped Execution:Execute gate is this closure
        h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(std::find(h.audits.begin(), h.audits.end(), "csrf.denied|denied") == h.audits.end());
    }
    // Token callers send no Origin and are exempt.
    for (const char* source : {"api_token", "mcp_token"}) {
        HwHarness h;
        h.auth_source = source;
        h.sink.default_headers = {{"Host", "yuzu.test"}};
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.sync_dispatch_calls == 1);
    }
}

TEST_CASE("route: POST .../sync — agent below the sync-now version floor is 409",
          "[hardware][route][rest]") {
    // READ hardware_routes.cpp: this branch sets res.status = 409 (not the brief's
    // guessed "409-or-whatever" — confirmed against the actual code) and audits
    // "denied" (not "failure").
    HwHarness h;
    h.agent_version = std::string("0.12.9"); // predates kSyncNowMinAgentVersion {0,13,1}
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
    REQUIRE(res);
    REQUIRE(res->status == 409);
    REQUIRE(contains(res->body, "predates sync-on-demand"));
    bool denied = false;
    for (const auto& a : h.audits)
        if (a == "inventory.sync.request|denied")
            denied = true;
    REQUIRE(denied);
}

TEST_CASE("route: POST .../sync — offline agent or refused dispatch is a 503",
          "[hardware][route][rest]") {
    {
        // No live session: agent_version_fn returns nullopt.
        HwHarness h;
        h.agent_version = std::nullopt;
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        REQUIRE(contains(res->body, "not connected"));
        bool no_agents = false;
        for (const auto& a : h.audits)
            if (a == "inventory.sync.request|no_agents")
                no_agents = true;
        REQUIRE(no_agents);
    }
    {
        // Registry refuses the dispatch (sent=false) — a DIFFERENT branch from the
        // offline-version-fn case above: this one already passed the pre-dispatch
        // "requested" audit (audit-then-act), so there is no SECOND audit row for
        // the dispatch failure itself — the 503 response is the only signal for
        // "not reached" here, matching the /api/v1/dex/devices/{id}/live precedent
        // (governance Gate 4 consistency fix: this route used to double-audit).
        HwHarness h;
        h.sync_result = HardwareRoutes::HwSyncDispatchResult{false, ""};
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        REQUIRE(contains(res->body, "not reachable"));
        bool requested = false, no_agents = false;
        for (const auto& a : h.audits) {
            if (a == "inventory.sync.request|requested")
                requested = true;
            if (a == "inventory.sync.request|no_agents")
                no_agents = true;
        }
        REQUIRE(requested);
        REQUIRE_FALSE(no_agents);
    }
    {
        // sync-on-demand entirely unwired on this deployment -> 503, audited
        // "failure" (a DIFFERENT result string from the two "no_agents" cases
        // above — a config gap, not "the agent didn't answer").
        HwHarness h(/*unwire_sync_dispatch_ctor=*/true);
        auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", "");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        bool failed = false;
        for (const auto& a : h.audits)
            if (a == "inventory.sync.request|failure")
                failed = true;
        REQUIRE(failed);
    }
}

TEST_CASE("route: POST .../sync — successful dispatch is 202 with the documented shape, "
          "audited \"requested\" before dispatch",
          "[hardware][route][rest]") {
    HwHarness h;
    h.sync_result = HardwareRoutes::HwSyncDispatchResult{true, "__sync__-abc123"};
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"app_perf"})");
    REQUIRE(res);
    REQUIRE(res->status == 202);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["data"]["command_id"].get<std::string>() == "__sync__-abc123");
    REQUIRE(body["data"]["source"].get<std::string>() == "app_perf");
    REQUIRE(body["data"]["agents_reached"].get<int>() == 1);
    REQUIRE(body["data"].contains("requested_at"));
    // The audit RESULT string is "requested", persisted BEFORE dispatch (governance
    // Gate 2 fix: the route used to audit "dispatched" AFTER the side effect and
    // discard the persist result — fail-open on an audit-store degrade). There is
    // no separate post-dispatch audit row; the command_id is returned to the caller
    // in the response body only.
    bool requested = false;
    for (const auto& a : h.audits)
        if (a == "inventory.sync.request|requested")
            requested = true;
    REQUIRE(requested);
}

TEST_CASE("route: POST .../sync — audit-store degrade fails CLOSED, no dispatch (governance Gate 2)",
          "[hardware][route][rest][security]") {
    HwHarness h;
    h.audit_should_fail = true;
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"app_perf"})");
    REQUIRE(res);
    REQUIRE(res->status == 503);
    REQUIRE(res->get_header_value("Sec-Audit-Failed") == "true");
    // The whole point of auditing BEFORE dispatch: a degraded audit store must
    // never let the side effect through.
    REQUIRE(h.sync_dispatch_calls == 0);
}

TEST_CASE("route: POST .../sync — the device grant withdrawn inside the requested-row write "
          "dispatches nothing; 403, failure row permission_revoked (#7110)",
          "[hardware][route][rest][security][7110]") {
    HwHarness h;
    h.on_audit = [&](const std::string& result) {
        if (result == "requested")
            h.allow_scoped_perm = false; // withdrawn INSIDE the row write
    };
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"app_perf"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.sync_dispatch_calls == 0); // the system-reserved dispatch cannot see the operator's grant
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0] == "inventory.sync.request|requested");
    CHECK(h.audits[1] == "inventory.sync.request|failure");
    CHECK(h.audit_details[1] == "permission_revoked");
    CHECK_FALSE(res->has_header("Sec-Audit-Failed")); // control: the failure row persisted
}

// Kills: reverting the recheck's failure row to try_persist_audit. That row is the only evidence
// the sync was NOT requested of the agent, so its loss must be on the answer.
TEST_CASE("route: POST .../sync — a lost failure row after the recheck refusal is flagged "
          "Sec-Audit-Failed; the 403 and the no-dispatch hold (#7110)",
          "[hardware][route][rest][security][7110]") {
    HwHarness h;
    h.on_audit = [&](const std::string& result) {
        if (result == "requested")
            h.allow_scoped_perm = false; // withdrawn INSIDE the row write
        if (result == "failure")
            h.audit_should_fail = true; // the outcome row alone is lost
    };
    auto res = h.sink.Post("/api/v1/hardware/agent-1/sync", R"({"source":"app_perf"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.sync_dispatch_calls == 0);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1] == "inventory.sync.request|failure");
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
}

// #4644: offset/limit/await_since are ONE base-10 integer or a 400. `await_since` is
// the freshness bound a sync poll waits past: a malformed one used to read as "no bound" and
// the poll could serve a STALE snapshot as fresh.
TEST_CASE("route: hardware list and JSON list and sync poll refuse malformed numeric params",
          "[hardware][route][numeric_params]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "HOST-1", "linux", true)};
    // A NEGATIVE offset/limit is malformed too (it used to be silently clamped to 0).
    for (const char* bad : {"limit=3abc", "limit=0x10", "limit=1e1", "limit=", "offset=2x",
                            "limit=99999999999999999999", "offset=-1", "limit=-5"}) {
        INFO(bad);
        auto frag = h.sink.Get(std::string("/fragments/hardware/list?results_only=1&") + bad);
        REQUIRE(frag);
        CHECK(frag->status == 400);
        auto json = h.sink.Get(std::string("/api/v1/hardware?") + bad);
        REQUIRE(json);
        CHECK(json->status == 400);
    }
    auto ok = h.sink.Get("/fragments/hardware/list?results_only=1&limit=3&offset=0");
    REQUIRE(ok);
    CHECK(ok->status == 200);

    for (const char* bad : {"1000abc", "0x10", "1e3", "", "-"}) {
        INFO("await_since=" << bad);
        auto res = h.sink.Get(std::string(
            "/fragments/hardware/ci?id=agent-1&lens=overview&lens_only=1&await_since=") + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
}

// ───────────────────────── #5531: failed roster read is never an empty fleet ───

namespace {
DeviceCiRecord make_ci_rec() {
    DeviceCiRecord rec;
    rec.model = "CI-MODEL-5531";
    rec.serial = "CI-SERIAL-5531";
    rec.last_seen = 5000;
    return rec;
}
HardwareCiDetail degraded_identity_detail(bool with_ci) {
    HardwareCiDetail d;
    d.identity = std::nullopt;
    d.identity_degraded = true;
    d.ci = with_ci ? std::expected<std::optional<DeviceCiRecord>, CiReadError>(
                         std::optional<DeviceCiRecord>(make_ci_rec()))
                   : std::expected<std::optional<DeviceCiRecord>, CiReadError>(
                         std::optional<DeviceCiRecord>{});
    d.software = std::nullopt;
    d.tags = std::nullopt;
    return d;
}
} // namespace

// Kills: dropping the roster_degraded guard in the list fragment (empty table, no failure audit).
TEST_CASE("route: list fragment — roster read failure renders the roster-unavailable banner; "
          "never an empty table; and audits failure",
          "[hardware][route]") {
    HwHarness h;
    h.roster_degraded = true;
    auto res = h.sink.Get("/fragments/hardware/list?q=abc");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    REQUIRE(contains(res->body, "Hardware roster unavailable"));
    REQUIRE_FALSE(contains(res->body, "<table"));
    REQUIRE_FALSE(h.audits.empty());
    REQUIRE(h.audits.back() == "inventory.devices|failure");
    REQUIRE(contains(h.audit_details.back(), "roster read failed"));
    REQUIRE_FALSE(res->has_header("Sec-Audit-Failed")); // control: audit persisted

    auto ro = h.sink.Get("/fragments/hardware/list?results_only=1&q=abc");
    REQUIRE(ro);
    REQUIRE(ro->body.rfind("<div id=\"hw-results\" data-url=\"", 0) == 0);
    REQUIRE(contains(ro->body, "q=abc"));
    REQUIRE(contains(ro->body, "Hardware roster unavailable"));
    REQUIRE(contains(ro->body, "results_only=1")); // retry must not nest a full page in #hw-results

    // A bad request still precedes the degrade arm.
    auto bad = h.sink.Get("/fragments/hardware/list?sort=bogus");
    REQUIRE(bad);
    REQUIRE(bad->status == 400);
}

// Kills: reverting the list fragment's roster-failure audit to try_persist_audit (drops the
// Sec-Audit-Failed signal when the audit store is also degraded).
TEST_CASE("route: list fragment — roster failure with a degraded audit store keeps the banner and "
          "sets Sec-Audit-Failed",
          "[hardware][route][security]") {
    HwHarness h;
    h.roster_degraded = true;
    h.audit_should_fail = true;
    auto res = h.sink.Get("/fragments/hardware/list?q=abc");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    REQUIRE(contains(res->body, "Hardware roster unavailable"));
    REQUIRE(res->get_header_value("Sec-Audit-Failed") == "true");
}

// #5712. A truncated roster is SERVED with a notice, never refused (#5371). Kills: reusing the
// roster-unavailable arm for a partial (no table); dropping the notice; a notice only on the full
// page so the first htmx re-render loses it; no notice in the EMPTY-result state (a search that
// finds nothing proves nothing on a partial roster); KPI tiles shown as exact; no audit marker.
TEST_CASE("route: list fragment — a truncated roster is served with a lower-bound notice",
          "[hardware][route][roster_truncated]") {
    HwHarness h;
    h.roster_truncated = true;
    h.roster_rows = {make_row("agent-1", "PARTIAL-HOST", "windows", true)};

    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    REQUIRE(contains(res->body, "<table"));            // served, not refused
    REQUIRE(contains(res->body, "PARTIAL-HOST"));
    REQUIRE(contains(res->body, "id=\"hw-roster-truncated\""));
    REQUIRE(contains(res->body, "Partial list."));
    REQUIRE(contains(res->body, "100,000"));           // the store's cap, worded
    REQUIRE_FALSE(contains(res->body, "Hardware roster unavailable"));
    // Every count tile is a floor, not the fleet: the marker sits in the SAME tile as each label
    // (a marker applied to only some tiles would leave the others reading as exact).
    REQUIRE(contains(res->body, "&ge;&nbsp;1</div><div class=\"l\">Total CIs"));
    REQUIRE(contains(res->body, "&ge;&nbsp;1</div><div class=\"l\">Online"));
    REQUIRE(contains(res->body, "&ge;&nbsp;0</div><div class=\"l\">Offline"));
    REQUIRE(contains(res->body, "&ge;&nbsp;0</div><div class=\"l\">Stale"));
    REQUIRE(contains(res->body, "cannot be paged past this limit"));
    REQUIRE(h.audits.back() == "inventory.devices|success");
    REQUIRE(contains(h.audit_details.back(), "roster_truncated=1"));

    // The swap target keeps the notice on every re-render.
    auto ro = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(ro);
    REQUIRE(contains(ro->body, "id=\"hw-roster-truncated\""));

    // A search that finds nothing: the notice is there, and it says a miss proves nothing.
    auto miss = h.sink.Get("/fragments/hardware/list?results_only=1&q=zzz-no-such-host");
    REQUIRE(miss);
    REQUIRE(contains(miss->body, "No devices match."));
    REQUIRE(contains(miss->body, "id=\"hw-roster-truncated\""));
    REQUIRE(contains(miss->body, "does not prove a device does not exist"));
}

// Kills: the notice or the audit marker appearing on a complete roster (a permanent false alarm).
TEST_CASE("route: list fragment — a complete roster carries no partial notice, no floor marker",
          "[hardware][route][roster_truncated]") {
    HwHarness h;
    h.roster_rows = {make_row("agent-1", "FULL-HOST", "windows", true)};
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    REQUIRE_FALSE(contains(res->body, "hw-roster-truncated"));
    REQUIRE_FALSE(contains(res->body, "&ge;&nbsp;"));
    REQUIRE_FALSE(contains(h.audit_details.back(), "roster_truncated"));
}

// Kills: the REST twin dropping the flag/cap, answering 503 for a partial, losing the audit marker,
// and a complete roster reporting a partial.
TEST_CASE("route: GET /api/v1/hardware — a truncated roster is 200 with roster_truncated and the cap",
          "[hardware][route][rest][roster_truncated]") {
    {
        HwHarness h;
        h.roster_truncated = true;
        h.roster_rows = {make_row("agent-1", "PARTIAL-HOST", "windows", true)};
        auto res = h.sink.Get("/api/v1/hardware");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK(body["data"]["roster_truncated"] == true);
        CHECK(body["data"]["roster_cap"] == yuzu::server::kOfflineRosterRowCap);
        CHECK(body["data"]["ci_degraded"] == false); // a partial is not a degraded read
        CHECK(body["data"]["count"] == 1);
        REQUIRE(h.audits.back() == "inventory.devices|success");
        CHECK(contains(h.audit_details.back(), "roster_truncated=1"));
    }
    {
        HwHarness h;
        h.roster_rows = {make_row("agent-1", "FULL-HOST", "windows", true)};
        auto res = h.sink.Get("/api/v1/hardware");
        REQUIRE(res);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        CHECK(body["data"]["roster_truncated"] == false);
        CHECK_FALSE(contains(h.audit_details.back(), "roster_truncated"));
    }
}

// Kills: dropping the roster_degraded guard in the REST list (200 with an empty data page).
TEST_CASE("route: GET /api/v1/hardware — roster read failure is 503 with retry_after_ms and no data",
          "[hardware][route][rest]") {
    {
        HwHarness h;
        h.roster_degraded = true;
        auto res = h.sink.Get("/api/v1/hardware");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body["error"]["retry_after_ms"].get<int>() == 5000);
        REQUIRE_FALSE(body.contains("data"));
        REQUIRE_FALSE(h.audits.empty());
        REQUIRE(h.audits.back() == "inventory.devices|failure");
        REQUIRE_FALSE(res->has_header("Sec-Audit-Failed")); // control: audit persisted
    }
    {
        // Kills: reverting the swap to try_persist_audit — a degraded audit store must still
        // surface Sec-Audit-Failed on top of the unchanged 503.
        HwHarness h;
        h.roster_degraded = true;
        h.audit_should_fail = true;
        auto res = h.sink.Get("/api/v1/hardware");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body["error"]["retry_after_ms"].get<int>() == 5000);
        REQUIRE(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    {
        // Empty is not failed.
        HwHarness h;
        auto res = h.sink.Get("/api/v1/hardware");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = nlohmann::json::parse(res->body);
        REQUIRE(body["pagination"]["total"].get<int>() == 0);
    }
}

// Kills: reverting the CI fragment's no_record arm to "Device not found".
TEST_CASE("route: CI fragment — identity_degraded with no readable record says roster unreadable "
          "and audits failure",
          "[hardware][route]") {
    HwHarness h;
    h.ci_detail = degraded_identity_detail(false);
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-x");
    REQUIRE(res);
    REQUIRE(contains(res->body, "roster unreadable"));
    REQUIRE_FALSE(contains(res->body, "Device not found"));
    REQUIRE_FALSE(h.audits.empty());
    REQUIRE(h.audits.back() == "inventory.device.ci|failure");
    REQUIRE(contains(h.audit_details.back(), "state=roster unreadable"));
}

// Kills: widening the degrade arm to a blanket "roster unreadable" (hides a readable CI record),
// and dropping the result=failure on a degraded identity.
TEST_CASE("route: CI fragment — identity_degraded with a readable CI record still renders it "
          "with the identity note",
          "[hardware][route]") {
    HwHarness h;
    h.ci_detail = degraded_identity_detail(true);
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-x");
    REQUIRE(res);
    REQUIRE(contains(res->body, "Device identity unavailable"));
    REQUIRE(contains(res->body, "CI-MODEL-5531"));
    REQUIRE_FALSE(contains(res->body, "roster unreadable"));
    REQUIRE_FALSE(contains(res->body, "Device not found"));
    REQUIRE_FALSE(h.audits.empty());
    REQUIRE(h.audits.back() == "inventory.device.ci|failure");
    REQUIRE(contains(h.audit_details.back(), "state=found identity=roster unreadable"));

    auto sw = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=software&lens_only=1");
    REQUIRE(sw);
    REQUIRE(h.audits.back() == "inventory.device.software|failure");
}

// Kills: letting truly_absent fall through to the existence 404 when identity_degraded.
TEST_CASE("route: GET /api/v1/hardware/{id} — identity_degraded with nothing else readable is 503 - "
          "never 404",
          "[hardware][route][rest]") {
    {
        HwHarness h;
        h.ci_detail = degraded_identity_detail(false);
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body["error"]["retry_after_ms"].get<int>() == 5000);
        REQUIRE_FALSE(h.audits.empty());
        REQUIRE(h.audits.back() == "inventory.device.ci|failure");
        REQUIRE_FALSE(res->has_header("Sec-Audit-Failed")); // control: audit persisted
    }
    {
        // Kills: reverting the swap to try_persist_audit — a degraded audit store must still
        // surface Sec-Audit-Failed on top of the unchanged 503.
        HwHarness h;
        h.ci_detail = degraded_identity_detail(false);
        h.audit_should_fail = true;
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 503);
        REQUIRE(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    {
        HwHarness h;
        h.ci_detail = degraded_identity_detail(false);
        h.ci_detail.identity_degraded = false;
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 404);
    }
}

// Kills: moving the scope check below the roster 503 arm (out-of-scope ids would answer
// 503-vs-404, an existence oracle).
TEST_CASE("route: GET /api/v1/hardware/{id} - scope 404 precedes the roster 503 arm",
          "[hardware][route][rest][security]") {
    HwHarness h;
    h.scope = authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
    h.ci_detail = degraded_identity_detail(false);
    auto res = h.sink.Get("/api/v1/hardware/agent-out");
    REQUIRE(res);
    REQUIRE(res->status == 404);
    REQUIRE(h.audits.empty());
}

// Kills: dropping the audit-trail id floor - a CR/LF id would reach target_id on the
// roster-failure audit row.
TEST_CASE("route: hardware record id with control bytes is 400 and never audited",
          "[hardware][route][rest][security]") {
    HwHarness h;
    h.ci_detail = degraded_identity_detail(false);
    // TestRouteSink does not percent-decode, so pass the raw CR/LF a decoded request carries.
    const std::string bad_id = "a\r\nb";
    auto rest = h.sink.Get("/api/v1/hardware/" + bad_id);
    REQUIRE(rest);
    REQUIRE(rest->status == 400);
    auto frag = h.sink.Get("/fragments/hardware/ci?id=" + bad_id);
    REQUIRE(frag);
    REQUIRE(frag->status == 400);
    REQUIRE(h.audits.empty());
}

// Kills: dropping the LENGTH arm of the audit-trail id floor, or skipping the floor on either
// route - an over-long id would reach target_id on the audit rows. One byte over the limit.
TEST_CASE("route: hardware record id one byte over the length limit is 400 and never audited",
          "[hardware][route][rest][security]") {
    const std::string too_long(auth::kMaxAgentIdLength + 1, 'a');
    HwHarness h;
    h.ci_detail = degraded_identity_detail(false);
    auto rest = h.sink.Get("/api/v1/hardware/" + too_long);
    REQUIRE(rest);
    REQUIRE(rest->status == 400);
    REQUIRE(contains(rest->body, "invalid device id"));
    REQUIRE(h.audits.empty());
    auto frag = h.sink.Get("/fragments/hardware/ci?id=" + too_long);
    REQUIRE(frag);
    REQUIRE(frag->status == 400);
    REQUIRE(contains(frag->body, "Invalid device id."));
    REQUIRE(h.audits.empty());
}

// Kills: `<` for `<=` on the length arm - an id of exactly the limit is legal, so it must pass the
// floor on both routes and reach its normal audit row (any status but the floor's 400).
TEST_CASE("route: hardware record id of exactly the length limit passes the floor and is audited",
          "[hardware][route][rest][security]") {
    const std::string at_limit(auth::kMaxAgentIdLength, 'a');
    const std::string expected_row = "inventory.device.ci|success|Agent|" + at_limit;
    {
        HwHarness h;
        auto rest = h.sink.Get("/api/v1/hardware/" + at_limit);
        REQUIRE(rest);
        REQUIRE(rest->status != 400);
        REQUIRE_FALSE(h.audit_full.empty());
        REQUIRE(h.audit_full.back() == expected_row);
    }
    {
        HwHarness h;
        auto frag = h.sink.Get("/fragments/hardware/ci?id=" + at_limit);
        REQUIRE(frag);
        REQUIRE(frag->status != 400);
        REQUIRE_FALSE(h.audit_full.empty());
        REQUIRE(h.audit_full.back() == expected_row);
    }
}

// Kills: an over-strict floor on the accept side (`c <= 0x20` refusing a space, or a signed `char`
// refusing every byte >= 0x80) and an over-lax one (a threshold under 0x1f letting US through).
// Accept-side ids are legal on both routes and reach their normal audit row; the reject-side id
// is the floor's 400 with no audit row. (An embedded NUL is not tested: a std::string URL handed
// to the sink may truncate at it, which would turn the case into a vacuous accept.)
TEST_CASE("route: hardware record id floor accepts 0x20 and bytes over 0x7f and refuses 0x1f",
          "[hardware][route][rest][security]") {
    for (const auto& id : {std::string("agent 1"), std::string("a\xC3\xA9")}) {
        CAPTURE(id);
        const std::string expected_row = "inventory.device.ci|success|Agent|" + id;
        {
            HwHarness h;
            auto rest = h.sink.Get("/api/v1/hardware/" + id);
            REQUIRE(rest);
            REQUIRE(rest->status != 400);
            REQUIRE_FALSE(h.audit_full.empty());
            REQUIRE(h.audit_full.back() == expected_row);
        }
        {
            HwHarness h;
            auto frag = h.sink.Get("/fragments/hardware/ci?id=" + id);
            REQUIRE(frag);
            REQUIRE(frag->status != 400);
            REQUIRE_FALSE(h.audit_full.empty());
            REQUIRE(h.audit_full.back() == expected_row);
        }
    }
    const std::string us = "a\x1f" "b";
    HwHarness h;
    h.ci_detail = degraded_identity_detail(false);
    auto rest = h.sink.Get("/api/v1/hardware/" + us);
    REQUIRE(rest);
    REQUIRE(rest->status == 400);
    auto frag = h.sink.Get("/fragments/hardware/ci?id=" + us);
    REQUIRE(frag);
    REQUIRE(frag->status == 400);
    REQUIRE(h.audits.empty());
}

// Kills: moving the floor BELOW the scope gate on either route - an invalid id is refused before
// the scope check, so an out-of-scope (REST) or unpermitted (fragment) caller still sees the
// floor's 400, never the scope 404 / permission 403.
TEST_CASE("route: hardware record id floor is applied before the scope gate",
          "[hardware][route][rest][security]") {
    const std::string too_long(auth::kMaxAgentIdLength + 1, 'a');
    {
        HwHarness h;
        h.scope = authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
        auto rest = h.sink.Get("/api/v1/hardware/" + too_long);
        REQUIRE(rest);
        REQUIRE(rest->status == 400);
        REQUIRE(h.audits.empty());
    }
    {
        HwHarness h;
        h.allow_scoped_perm = false;
        auto frag = h.sink.Get("/fragments/hardware/ci?id=" + too_long);
        REQUIRE(frag);
        REQUIRE(frag->status == 400);
        REQUIRE(h.audits.empty());
    }
}

// Kills: skipping the audit-trail id floor on any of the three routes that take a raw device id
// and audit it (REST sync, Actions lens, result poll) - an over-long or CR/LF id would reach
// target_id. Each refusal is the floor's own 400 (body-checked, so the pre-existing 400 arms
// cannot mask a missing floor), writes no audit row, and the sync dispatch is never reached.
// The scoped-permission gate is set to deny: the floor must run BEFORE it, because a denial
// audits the raw id (auth_routes.cpp require_scoped_permission). A floor placed after the gate
// answers 403 here and fails the 400 checks; the fragment responses are also pinned as HTML
// (text/html + the gp-placeholder div) so a JSON envelope repeating the sentence cannot pass.
TEST_CASE("route: sync and actions-lens ids are floored: over-length or control byte is 400 and unaudited",
          "[hardware][route][security]") {
    const std::string too_long(auth::kMaxAgentIdLength + 1, 'a');
    const std::string ctrl = "a\r\nb";
    for (const auto& bad_id : {too_long, ctrl}) {
        HwHarness h;
        h.allow_scoped_perm = false;
        auto sync = h.sink.Post("/api/v1/hardware/" + bad_id + "/sync", R"({"source":"all"})");
        REQUIRE(sync);
        REQUIRE(sync->status == 400);
        REQUIRE(contains(sync->body, "invalid device id"));
        REQUIRE(h.sync_dispatch_calls == 0);

        auto actions = h.sink.Get("/fragments/hardware/ci/actions?id=" + bad_id);
        REQUIRE(actions);
        REQUIRE(actions->status == 400);
        REQUIRE(contains(actions->body, "Invalid device id."));
        CHECK(actions->get_header_value("Content-Type").find("text/html") != std::string::npos);
        CHECK(contains(actions->body, "gp-placeholder"));

        auto result = h.sink.Get("/fragments/hardware/ci/result?id=" + bad_id +
                                 "&plugin=plug&command_id=plug-1");
        REQUIRE(result);
        REQUIRE(result->status == 400);
        REQUIRE(contains(result->body, "Invalid device id."));
        CHECK(result->get_header_value("Content-Type").find("text/html") != std::string::npos);
        CHECK(contains(result->body, "gp-placeholder"));

        REQUIRE(h.audits.empty());
    }
}

// ───────────────────── Actions-lens result poll (#4990) ─────────────────────────────────────────────
//
// The poll's plugin is DERIVED from the command id and validated against the composed catalogue;
// the client `plugin` parameter is a caption only. Rendered HTML against a real Postgres-backed
// store, with an ordinary-plugin control: the Forensics output must be absent for a caller without
// Forensics:Read and present for one with it.

namespace {
yuzu::test::PgTestTemplate hw_responsestore_tpl{"responsestore", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("hardware responsestore template: store failed to migrate");
}};

void put_hw_response(ResponseStore& rs, const std::string& command_id, const std::string& agent,
                     const std::string& plugin, const std::string& output) {
    StoredResponse r;
    r.instruction_id = command_id;
    r.agent_id = agent;
    r.status = 1; // SUCCESS
    r.plugin = plugin;
    r.output = output;
    rs.store(r);
}

std::string poll_url(const std::string& agent, const std::string& command_id,
                     const std::string& plugin) {
    return "/fragments/hardware/ci/result?id=" + agent + "&command_id=" + command_id +
           "&plugin=" + plugin;
}
} // namespace

TEST_CASE("result poll: the catalogue lookup is case-insensitive and the Forensics plugin names are "
          "dash-free, so the prefix split is exact",
          "[hardware][route][security][forensics]") {
    const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    // The derivation is "everything before the last dash of <plugin>-<hex>". It is only sound
    // while no plugin name carries a dash; this is the check that keeps that true.
    for (const char* p : {"browser_inventory", "echo", "hardware", "app_usage"})
        CHECK(registry.knows_plugin(p));
    CHECK_FALSE(registry.knows_plugin("no_such_plugin"));
    CHECK_FALSE(registry.knows_plugin(""));
    // The derivation is only sound while plugin names carry no dash. A source-wide grep of the
    // capability declarations shows none does; this pins the Forensics tier, the one that matters.
    CHECK(registry.knows_plugin("HARDWARE"));
    for (const auto& name : yuzu::server::test::forensics_plugin_set().names())
        CHECK(name.find('-') == std::string::npos);
}

TEST_CASE("result poll: the plugin comes from the command id; a mismatching caption or an unknown "
          "prefix is a 400",
          "[hardware][route][security][forensics]") {
    HwHarness h;
    auto status = [&](const std::string& url) {
        auto r = h.sink.Get(url);
        REQUIRE(r);
        return r->status;
    };
    // A real catalogue plugin with a matching caption passes the validation (no reply yet: pending).
    CHECK(status(poll_url("agent-1", "hardware-abc123", "hardware")) == 200);
    // The caption names a different plugin than the command id carries.
    CHECK(status(poll_url("agent-1", "hardware-abc123", "echo")) == 400);
    CHECK(status(poll_url("agent-1", "echo-abc123", "hardware")) == 400);
    // A prefix that is not a catalogue plugin, even with a matching caption.
    CHECK(status(poll_url("agent-1", "no_such_plugin-abc123", "no_such_plugin")) == 400);
    // No dash, an empty prefix, or an extra dash (the prefix would then not be a plugin).
    CHECK(status(poll_url("agent-1", "hardware", "hardware")) == 400);
    CHECK(status(poll_url("agent-1", "-abc123", "")) == 400);
    CHECK(status(poll_url("agent-1", "hardware-x-abc123", "hardware")) == 400);
}

TEST_CASE("result poll: a Forensics-plugin reply is rendered only for a caller with Forensics:Read",
          "[pg][hardware][route][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "browser_inventory-aaaa1111", "agent-1", "browser_inventory",
                    "TOKEN-HW-FORENSICS");
    put_hw_response(rs, "hardware-bbbb2222", "agent-1", "hardware", "TOKEN-HW-ORDINARY");

    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.dispatched("browser_inventory-aaaa1111"); // the server's records for the two ids polled
    h.dispatched("hardware-bbbb2222");

    SECTION("a caller without Forensics:Read gets a permission notice, never the output") {
        h.forensics.viewer();
        auto res = h.sink.Get(poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory"));
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK_FALSE(contains(res->body, "TOKEN-HW-FORENSICS"));
        CHECK(contains(res->body, "data-forensics-read-required"));
        CHECK(contains(res->body, "Forensics:Read"));
        CHECK_FALSE(contains(res->body, "Waiting for the device to respond"));
    }
    SECTION("a global Forensics:Read gets the output") {
        h.forensics.admin();
        auto res = h.sink.Get(poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory"));
        REQUIRE(res);
        CHECK(contains(res->body, "TOKEN-HW-FORENSICS"));
    }
    SECTION("a subset naming the device's own agent still fails closed (no scoped read tier)") {
        for (const char* agent : {"agent-other", "agent-1"}) {
            h.forensics.unsupported_subset({agent});
            auto denied =
                h.sink.Get(poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory"));
            REQUIRE(denied);
            CHECK_FALSE(contains(denied->body, "TOKEN-HW-FORENSICS"));
            CHECK(contains(denied->body, "data-forensics-read-required"));
        }
    }
    SECTION("an ordinary plugin's reply is unaffected for every caller") {
        for (int i = 0; i < 2; ++i) {
            i == 0 ? h.forensics.viewer() : h.forensics.admin();
            auto res = h.sink.Get(poll_url("agent-1", "hardware-bbbb2222", "hardware"));
            REQUIRE(res);
            CHECK(contains(res->body, "TOKEN-HW-ORDINARY"));
        }
    }
}

TEST_CASE("result poll: a caller who lacks the Forensics read proof gets a permission notice on the first "
          "poll and on every later one, never a false timeout",
          "[hardware][route][security][forensics]") {
    // No response store is needed: the notice is decided before any read.
    HwHarness h;
    const auto url = poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory");
    h.forensics.viewer();

    for (const char* attempt : {"", "&n=1", "&n=2", "&n=39", "&n=40", "&n=50"}) {
        INFO(attempt);
        auto res = h.sink.Get(url + attempt);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(contains(res->body, "data-forensics-read-required"));
        CHECK(contains(res->body, "Forensics:Read"));
        // The poll ends here: not pending (no further hx-get), and never the timeout text.
        CHECK_FALSE(contains(res->body, "No result is shown for this command"));
        CHECK_FALSE(contains(res->body, "Waiting"));
        CHECK_FALSE(contains(res->body, "hx-get"));
    }
    // Control: an ordinary plugin's poll is untouched for the same caller (pending, then a timeout
    // only at the 40th attempt, as before).
    auto ordinary = h.sink.Get(poll_url("agent-1", "hardware-abc123", "hardware"));
    REQUIRE(ordinary);
    CHECK(contains(ordinary->body, "Waiting"));
    CHECK_FALSE(contains(ordinary->body, "data-forensics-read-required"));
    auto timeout = h.sink.Get(poll_url("agent-1", "hardware-abc123", "hardware") + "&n=40");
    REQUIRE(timeout);
    CHECK(contains(timeout->body, "No result is shown for this command"));

    // A holder is polled normally (pending until a reply lands); a subset (unsupported, fails
    // closed) is refused for every device, its own included.
    h.forensics.admin();
    auto holder = h.sink.Get(url);
    REQUIRE(holder);
    CHECK(contains(holder->body, "Waiting"));
    CHECK_FALSE(contains(holder->body, "data-forensics-read-required"));
    h.forensics.unsupported_subset({"agent-other"});
    auto other_device = h.sink.Get(url);
    REQUIRE(other_device);
    CHECK(contains(other_device->body, "data-forensics-read-required"));
    h.forensics.unsupported_subset({"agent-1"});
    auto own_device = h.sink.Get(url);
    REQUIRE(own_device);
    CHECK(contains(own_device->body, "data-forensics-read-required"));
    CHECK_FALSE(contains(own_device->body, "Waiting"));
}

TEST_CASE("result poll: a grant withdrawn between two polls of the same command ends the poll with the "
          "permission notice, never a timeout",
          "[hardware][route][security][forensics]") {
    // The route re-resolves the caller's Forensics visibility on EVERY poll, so a holder who is
    // still waiting (pending, polling on) and then loses the grant gets the notice on the very next
    // poll, including at the attempt count where an ordinary poll would turn into the timeout
    // note ("No result is shown for this command").
    HwHarness h;
    const auto url = poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory");

    h.forensics.admin();
    auto before = h.sink.Get(url + "&n=1");
    REQUIRE(before);
    CHECK(contains(before->body, "Waiting"));
    CHECK(contains(before->body, "hx-get")); // still polling

    h.forensics.viewer(); // the grant is withdrawn mid-poll
    for (const char* attempt : {"&n=2", "&n=39", "&n=40"}) {
        INFO(attempt);
        auto after = h.sink.Get(url + attempt);
        REQUIRE(after);
        CHECK(contains(after->body, "data-forensics-read-required"));
        CHECK_FALSE(contains(after->body, "No result is shown for this command"));
        CHECK_FALSE(contains(after->body, "hx-get")); // the poll ends: nothing re-arms it
    }
}

TEST_CASE("result poll: an Unknown Forensics decision ends a Forensics poll with a notice pointing "
          "to the execution results, never a timeout or rows; an ordinary plugin's poll does not "
          "depend on it",
          "[pg][hardware][route][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "browser_inventory-aaaa1111", "agent-1", "browser_inventory",
                    "TOKEN-HW-FORENSICS");
    put_hw_response(rs, "hardware-bbbb2222", "agent-1", "hardware", "TOKEN-HW-ORDINARY");
    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.dispatched("browser_inventory-aaaa1111");
    h.dispatched("hardware-bbbb2222");
    h.forensics.unknown();

    for (const char* attempt : {"", "&n=40"}) {
        INFO(attempt);
        auto res = h.sink.Get(poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory") +
                              attempt);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(contains(res->body, "data-permission-unconfirmed"));
        CHECK(contains(res->body, "could not be completed"));
        // The notice points to the execution results; it must not invite a second collection.
        CHECK(contains(res->body, "execution results"));
        CHECK_FALSE(contains(res->body, "Try again"));
        CHECK_FALSE(contains(res->body, "try again"));
        CHECK_FALSE(contains(res->body, "No result is shown for this command"));
        CHECK_FALSE(contains(res->body, "Waiting"));
        CHECK_FALSE(contains(res->body, "hx-get"));
        CHECK_FALSE(contains(res->body, "TOKEN-HW-"));
    }
    for (const auto& full : h.audit_full)
        CHECK(full.rfind("response.forensics.read|", 0) != 0);

    // The ordinary plugin's reply does not depend on the Forensics decision: it renders, and the
    // resolver is not even asked.
    h.forensics.calls = 0;
    auto ordinary = h.sink.Get(poll_url("agent-1", "hardware-bbbb2222", "hardware"));
    REQUIRE(ordinary);
    CHECK(contains(ordinary->body, "TOKEN-HW-ORDINARY"));
    CHECK_FALSE(contains(ordinary->body, "data-permission-unconfirmed"));
    CHECK(h.forensics.calls == 0);
}

TEST_CASE("result poll: the Forensics resolver runs once per poll of a Forensics plugin and never for any "
          "other plugin",
          "[pg][hardware][route][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "hardware-bbbb2222", "agent-1", "hardware", "TOKEN-HW-ORDINARY");
    // A Forensics-plugin row planted under an ordinary command id would be a stored row whose plugin
    // is not its command id's plugin; the filter still excludes it for a caller without the tier.
    put_hw_response(rs, "hardware-cccc3333", "agent-1", "browser_inventory", "TOKEN-HW-MISFILED");
    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.dispatched("hardware-bbbb2222");
    h.dispatched("hardware-cccc3333"); // bound, so the misfiled row below is excluded by the tier filter
    h.dispatched("browser_inventory-aaaa1111");
    h.forensics.viewer();

    for (int i = 0; i < 5; ++i) {
        auto res = h.sink.Get(poll_url("agent-1", "hardware-bbbb2222", "hardware"));
        REQUIRE(res);
        CHECK(contains(res->body, "TOKEN-HW-ORDINARY"));
    }
    CHECK(h.forensics.calls == 0);

    // The exclusion is exact without a per-caller answer: even an admin's ordinary-plugin poll does
    // not surface a Forensics-plugin row filed under that command id.
    h.forensics.admin();
    auto misfiled = h.sink.Get(poll_url("agent-1", "hardware-cccc3333", "hardware"));
    REQUIRE(misfiled);
    CHECK_FALSE(contains(misfiled->body, "TOKEN-HW-MISFILED"));
    CHECK(h.forensics.calls == 0);

    // A Forensics plugin asks the resolver exactly once per poll.
    h.forensics.admin();
    for (int i = 1; i <= 3; ++i) {
        (void)h.sink.Get(poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory"));
        CHECK(h.forensics.calls == i);
    }
}

namespace {
// The recorded `response.forensics.read` rows: "action|result|type|id" + the parallel detail.
struct ForensicsAuditRows {
    int count{0};
    std::string full;
    std::string detail;
};
ForensicsAuditRows forensics_audit_rows(const HwHarness& h) {
    ForensicsAuditRows out;
    for (std::size_t i = 0; i < h.audit_full.size(); ++i) {
        if (h.audit_full[i].rfind("response.forensics.read|", 0) != 0)
            continue;
        ++out.count;
        out.full = h.audit_full[i];
        out.detail = h.audit_details[i];
    }
    return out;
}
} // namespace

TEST_CASE("result poll: response.forensics.read is recorded only when a Forensics-tier reply is "
          "rendered",
          "[pg][hardware][route][security][forensics][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "browser_inventory-aaaa1111", "agent-1", "browser_inventory",
                    "TOKEN-HW-FORENSICS");
    // The ordinary control row: a plugin outside the tier, same device.
    put_hw_response(rs, "hardware-bbbb2222", "agent-1", "hardware", "TOKEN-HW-ORDINARY");
    // A Forensics-tier plugin's FAILED reply: the error text is rendered too.
    StoredResponse failed;
    failed.instruction_id = "browser_inventory-ffff6666";
    failed.agent_id = "agent-1";
    failed.status = 2;
    failed.plugin = "browser_inventory";
    failed.error_detail = "TOKEN-HW-FORENSICS-ERR";
    rs.store(failed);

    HwHarness h(false, false, false, kContainmentUi, &rs);
    for (const char* id : {"browser_inventory-aaaa1111", "browser_inventory-ffff6666",
                           "browser_inventory-9999aaaa", "hardware-bbbb2222"})
        h.dispatched(id);
    const auto forensics_url = poll_url("agent-1", "browser_inventory-aaaa1111", "browser_inventory");

    SECTION("a caller served nothing (no Forensics:Read) leaves no verb row") {
        h.forensics.viewer();
        auto res = h.sink.Get(forensics_url);
        REQUIRE(res);
        CHECK_FALSE(contains(res->body, "TOKEN-HW-FORENSICS"));
        CHECK(forensics_audit_rows(h).count == 0);
        // Control: the ordinary reply is served to the same caller and also leaves none.
        auto ord = h.sink.Get(poll_url("agent-1", "hardware-bbbb2222", "hardware"));
        REQUIRE(ord);
        CHECK(contains(ord->body, "TOKEN-HW-ORDINARY"));
        CHECK(forensics_audit_rows(h).count == 0);
        CHECK(h.audit_full.back() == "hardware.action.result|success|Agent|agent-1");
    }
    SECTION("a global Forensics:Read serving a Forensics reply leaves exactly one row") {
        h.forensics.admin();
        auto res = h.sink.Get(forensics_url);
        REQUIRE(res);
        CHECK(contains(res->body, "TOKEN-HW-FORENSICS"));
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
        const auto rows = forensics_audit_rows(h);
        CHECK(rows.count == 1);
        CHECK(rows.full == "response.forensics.read|success|Execution|browser_inventory-aaaa1111");
        CHECK(rows.detail == "forensics_rows=1 plugins=browser_inventory surface=hardware");
        // The page's own row is still written.
        CHECK(std::ranges::count(h.audits, "hardware.action.result|success") == 1);
    }
    SECTION("a subset (unsupported) leaves no row, even for the device it names") {
        for (const char* agent : {"agent-other", "agent-1"}) {
            h.forensics.unsupported_subset({agent});
            auto denied = h.sink.Get(forensics_url);
            REQUIRE(denied);
            CHECK_FALSE(contains(denied->body, "TOKEN-HW-FORENSICS"));
            CHECK(forensics_audit_rows(h).count == 0);
        }
    }
    SECTION("a rendered Forensics failure text is also a served row") {
        h.forensics.admin();
        auto res = h.sink.Get(poll_url("agent-1", "browser_inventory-ffff6666", "browser_inventory"));
        REQUIRE(res);
        CHECK(contains(res->body, "TOKEN-HW-FORENSICS-ERR"));
        const auto rows = forensics_audit_rows(h);
        CHECK(rows.count == 1);
        CHECK(rows.detail == "forensics_rows=1 plugins=browser_inventory surface=hardware");
    }
    SECTION("an ordinary plugin's reply leaves no verb row, even for a Forensics:Read caller") {
        h.forensics.admin();
        auto res = h.sink.Get(poll_url("agent-1", "hardware-bbbb2222", "hardware"));
        REQUIRE(res);
        CHECK(contains(res->body, "TOKEN-HW-ORDINARY"));
        CHECK(forensics_audit_rows(h).count == 0);
        CHECK(h.audit_full.back() == "hardware.action.result|success|Agent|agent-1");
    }
    SECTION("a pending poll renders no reply and leaves no verb row") {
        h.forensics.admin();
        auto res = h.sink.Get(poll_url("agent-1", "browser_inventory-9999aaaa", "browser_inventory"));
        REQUIRE(res);
        CHECK(contains(res->body, "Waiting for the device to respond"));
        CHECK(forensics_audit_rows(h).count == 0);
    }
    SECTION("a failed persist of the verb row still renders the page and sets Sec-Audit-Failed") {
        h.forensics.admin();
        h.audit_should_fail = true;
        h.audit_fail_only = "response.forensics.read"; // the page's own row persists normally
        auto res = h.sink.Get(forensics_url);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(contains(res->body, "TOKEN-HW-FORENSICS"));
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(forensics_audit_rows(h).count == 1); // attempted once, not retried
        // Control: an ordinary reply under the same failing sink sets no header.
        auto ord = h.sink.Get(poll_url("agent-1", "hardware-bbbb2222", "hardware"));
        REQUIRE(ord);
        CHECK(contains(ord->body, "TOKEN-HW-ORDINARY"));
        CHECK(ord->get_header_value("Sec-Audit-Failed").empty());
    }
}

// ───────────────── Actions-lens result poll: owner binding (#9163) ──────────────────────────────
//
// The poll reads stored rows only when the server's dispatch record for the command id names the
// plugin the id derives AND is owned by the polling session. Any other answer renders what a
// command with no rows yet renders. Hardware actions are dispatched by /api/command, so the record
// owner is the operator who pressed Run; HardwareRoutes has no run arm of its own.

namespace {
// What a poll for a command with NO rows yet renders: the reference an unbound poll must equal, at
// the same attempt (the pending card, or the timeout from the 40th attempt on).
std::string unbound_reference(const std::string& url) {
    HwHarness none; // no record for any id
    auto r = none.sink.Get(url);
    REQUIRE(r);
    return r->body;
}
constexpr const char* kHwOwnerToken = "TOKEN-HW-OWNER-BIND";
} // namespace

TEST_CASE("hardware owner bind: the owning operator still renders a non-echo plugin's reply",
          "[pg][hardware][route][owner_bind]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "hardware-aaaa1111", "agent-1", "hardware", kHwOwnerToken);
    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.dispatched("hardware-aaaa1111"); // alice dispatched it, alice polls
    auto r = h.sink.Get(poll_url("agent-1", "hardware-aaaa1111", "hardware"));
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(contains(r->body, kHwOwnerToken));
    CHECK(h.response_reads == 1);
    CHECK(h.poll_degrades() == 0);
    CHECK(h.record_lookup_log == std::vector<std::string>{"hardware-aaaa1111"});
}

TEST_CASE("hardware owner bind: another operator's command id renders pending and reads no stored row",
          "[pg][hardware][route][owner_bind]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "hardware-aaaa1111", "agent-1", "hardware", kHwOwnerToken);
    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.dispatched("hardware-aaaa1111", "bob"); // bob dispatched it; alice polls
    for (const char* attempt : {"", "&n=39", "&n=40"}) {
        INFO(attempt);
        const auto url = poll_url("agent-1", "hardware-aaaa1111", "hardware") + attempt;
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK_FALSE(contains(r->body, kHwOwnerToken));
        CHECK(r->body == unbound_reference(url)); // no new text: the card a command with no rows gets
    }
    CHECK(h.response_reads == 0);
    CHECK(h.poll_degrades() == 0); // a refusal is never counted
    // Control: bob, the operator who dispatched it, does read it.
    h.session_user = "bob";
    auto bob = h.sink.Get(poll_url("agent-1", "hardware-aaaa1111", "hardware"));
    REQUIRE(bob);
    CHECK(contains(bob->body, kHwOwnerToken));
    CHECK(h.response_reads == 1);
}

TEST_CASE("hardware owner bind: a record whose plugin is not the id-derived plugin binds nothing",
          "[pg][hardware][route][owner_bind]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    put_hw_response(rs, "hardware-aaaa1111", "agent-1", "hardware", kHwOwnerToken);
    put_hw_response(rs, "echo-bbbb2222", "agent-1", "echo", kHwOwnerToken);
    HwHarness h(false, false, false, kContainmentUi, &rs);
    // The any-plugin-by-id read: alice dispatched some OTHER plugin's command under this id, or
    // holds an id minted for a different plugin and presents it under this one's name.
    h.dispatched("hardware-aaaa1111");
    h.records["hardware-aaaa1111"].plugin = "echo";
    h.dispatched("echo-bbbb2222");
    h.records["echo-bbbb2222"].plugin = "hardware";
    for (const auto& [id, plugin] : {std::pair<std::string, std::string>{"hardware-aaaa1111", "hardware"},
                                     {"echo-bbbb2222", "echo"}}) {
        INFO(id);
        const auto url = poll_url("agent-1", id, plugin);
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK_FALSE(contains(r->body, kHwOwnerToken));
        CHECK(r->body == unbound_reference(url));
    }
    CHECK(h.response_reads == 0);
    CHECK(h.poll_degrades() == 0);
}

TEST_CASE("hardware owner bind: an empty-owner (legacy) record, a miss and a service-scoped session "
          "all render pending and count nothing",
          "[hardware][route][owner_bind]") {
    const auto url = poll_url("agent-1", "hardware-aaaa1111", "hardware");
    SECTION("a record naming no owner owns nothing") {
        HwHarness h;
        h.dispatched("hardware-aaaa1111", "");
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK(r->body == unbound_reference(url));
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0);
    }
    SECTION("a record miss") {
        HwHarness h;
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK(r->body == unbound_reference(url));
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0);
    }
    SECTION("a service-scoped session shares its minter's username but owns nothing") {
        HwHarness h;
        h.dispatched("hardware-aaaa1111"); // owned by alice, the token's minter
        h.service_scoped = true;
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK(r->body == unbound_reference(url));
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0);
    }
    SECTION("an empty username owns nothing, even against an empty-owner record") {
        HwHarness h;
        h.session_user.clear();
        h.dispatched("hardware-aaaa1111", "");
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK(r->body == unbound_reference(url));
        CHECK(h.response_reads == 0);
    }
}

TEST_CASE("hardware owner bind: a degraded record read renders pending and is counted once, on hardware_ci",
          "[hardware][route][owner_bind]") {
    HwHarness h;
    h.dispatched("hardware-aaaa1111");
    h.record_degrade["hardware-aaaa1111"] = "query_failed";
    const auto url = poll_url("agent-1", "hardware-aaaa1111", "hardware");
    auto r = h.sink.Get(url);
    REQUIRE(r);
    CHECK(r->body == unbound_reference(url));
    CHECK(h.poll_degrades("hardware_ci", "query_failed") == 1);
    CHECK(h.poll_degrades() == 1);
    CHECK(h.response_reads == 0);
    // A reason outside the closed set lands on `other`, never as a label value.
    h.record_degrade["hardware-aaaa1111"] = "totally new reason text";
    (void)h.sink.Get(url);
    CHECK(h.poll_degrades("hardware_ci", "other") == 1);
    CHECK(h.poll_degrades() == 2);
}

TEST_CASE("hardware owner bind: an unwired record lookup or owner closure fails closed",
          "[hardware][route][owner_bind]") {
    const auto url = poll_url("agent-1", "hardware-aaaa1111", "hardware");
    for (const auto which : {HwHarness::Unwire::RecordFn, HwHarness::Unwire::OwnerClosure}) {
        HwHarness h(false, false, false, kContainmentUi, nullptr, false, false, false, which);
        h.dispatched("hardware-aaaa1111");
        auto r = h.sink.Get(url);
        REQUIRE(r);
        CHECK(r->body == unbound_reference(url));
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0);
        // Fail-closed is decided before the lookup: an unwired closure never reaches the record.
        CHECK(h.record_lookup_log.empty());
    }
}

TEST_CASE("hardware owner bind: a malformed command id does no record lookup",
          "[hardware][route][owner_bind]") {
    HwHarness h;
    for (const char* bad : {"hardware-ab%00cd", "hardware-ab%20cd", "hardware-ab%C3%28cd", "hardware-ab.cd"}) {
        INFO(bad);
        auto r = h.sink.Get(poll_url("agent-1", bad, "hardware"));
        REQUIRE(r);
        CHECK(r->status == 200); // the derived plugin is valid, so it is a pending card, not a 400
        CHECK(h.record_lookup_log.empty());
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0); // a malformed id never manufactures a degraded signal
    }
}

// End to end through the REAL stores: the record is written by the real `ExecutionTracker` with the
// owner string the production stamp site computes (`record_owner_of(execution_owner_key(session))`),
// the poll reads it back through the real `lookup_command_record` (the closure server.cpp wires),
// and the owner closure is the one server.cpp builds. WHAT THIS DOES NOT PROVE: that
// `ServerImpl::derive_dispatch_caller` stamps that string and `build_classified_command` passes it
// to the record call; that stays pinned lexically (tests/test_record_owner_read_site_lexical.py and
// tests/test_poll_owner_binding_wiring_lexical.py).
namespace {
yuzu::test::PgTestTemplate hw_owner_e2e_tpl{"hw_owner_e2e", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    ExecutionTracker tracker{pool};
    if (!store.is_open() || !tracker.is_open())
        throw std::runtime_error("hardware owner e2e template: a store failed to migrate");
}};

/// A body with the command id masked, so the polls of two DIFFERENT ids can be compared byte for byte.
std::string mask_id(std::string body, const std::string& id) {
    for (std::size_t at = body.find(id); at != std::string::npos; at = body.find(id, at))
        body.replace(at, id.size(), "<ID>");
    return body;
}
} // namespace

TEST_CASE("hardware owner bind end to end: alice's recorded command renders for alice only, and "
          "another operator's poll cannot tell it from a command that does not exist",
          "[pg][hardware][route][owner_bind]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_owner_e2e_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    ExecutionTracker tracker{pool};
    REQUIRE(rs.is_open());
    REQUIRE(tracker.is_open());
    const std::string populated = "hardware-aaaa1111";
    const std::string missing = "hardware-ffff9999"; // no record, no row
    put_hw_response(rs, populated, "agent-1", "hardware", kHwOwnerToken);

    auth::Session alice_session;
    alice_session.username = "alice";
    REQUIRE(tracker.record_command_dispatch(populated, "hardware", "list", "", std::nullopt,
                                            record_owner_of(execution_owner_key(alice_session))));

    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.record_lookup_override = [&tracker](const std::string& id, std::string* degrade) {
        return tracker.lookup_command_record(id, degrade);
    };

    SECTION("alice, the dispatching operator, renders the stored reply") {
        auto r = h.sink.Get(poll_url("agent-1", populated, "hardware"));
        REQUIRE(r);
        CHECK(contains(r->body, kHwOwnerToken));
        CHECK(h.response_reads == 1);
        CHECK(h.poll_degrades() == 0);
    }
    SECTION("bob renders the pending card, reads no stored row, and the card equals a missing id's") {
        h.session_user = "bob";
        for (const char* attempt : {"", "&n=39", "&n=40"}) {
            INFO(attempt);
            auto real = h.sink.Get(poll_url("agent-1", populated, "hardware") + attempt);
            auto none = h.sink.Get(poll_url("agent-1", missing, "hardware") + attempt);
            REQUIRE(real);
            REQUIRE(none);
            CHECK_FALSE(contains(real->body, kHwOwnerToken));
            CHECK(real->status == none->status);
            CHECK(mask_id(real->body, populated) == mask_id(none->body, missing));
        }
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0);
    }
    SECTION("a service-scoped session minted by alice owns nothing") {
        h.service_scoped = true; // username stays alice, the minting account
        auto r = h.sink.Get(poll_url("agent-1", populated, "hardware"));
        REQUIRE(r);
        CHECK_FALSE(contains(r->body, kHwOwnerToken));
        CHECK(h.response_reads == 0);
        CHECK(h.poll_degrades() == 0);
    }
}

TEST_CASE("hardware owner bind: the __sync__- poll is not bound to a record",
          "[pg][hardware][route][owner_bind]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    StoredResponse ok;
    ok.instruction_id = "__sync__-eeee5555";
    ok.agent_id = "agent-1";
    ok.status = 2;
    ok.plugin = "hardware";
    ok.output = "TOKEN-SYNC-UNBOUND";
    rs.store(ok);
    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.forensics.admin();
    // A fixed system command: no dispatch record, and none is looked up (design ruling 5).
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=overview&await_since=1&lens_only=1"
                          "&command_id=__sync__-eeee5555");
    REQUIRE(res);
    CHECK(contains(res->body, "TOKEN-SYNC-UNBOUND"));
    CHECK(h.record_lookup_log.empty());
}

TEST_CASE("sync await poll: a Forensics-plugin reply stored under a sync command id is never "
          "rendered, whoever asks",
          "[pg][hardware][route][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_responsestore_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore rs{pool};
    REQUIRE(rs.is_open());
    // The poll is constrained to `__sync__-` ids and renders a FAILURE-status reply's text; a
    // Forensics-plugin row cannot be stored under such an id by the server, but the read must not
    // depend on that: it excludes the Forensics plugins outright.
    StoredResponse r;
    r.instruction_id = "__sync__-cccc3333";
    r.agent_id = "agent-1";
    r.status = 2;
    r.plugin = yuzu::server::test::kForensicsPlugin;
    r.output = "TOKEN-SYNC-FORENSICS";
    rs.store(r);
    StoredResponse ok = r;
    ok.instruction_id = "__sync__-dddd4444";
    ok.plugin = "hardware";
    ok.output = "TOKEN-SYNC-REFUSAL";
    rs.store(ok);

    HwHarness h(false, false, false, kContainmentUi, &rs);
    h.forensics.admin();
    auto poll = [&](const char* command_id) {
        auto res = h.sink.Get(std::string("/fragments/hardware/ci?id=agent-1&lens=overview&"
                                          "await_since=1&lens_only=1&command_id=") +
                              command_id);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return res->body;
    };
    CHECK_FALSE(contains(poll("__sync__-cccc3333"), "TOKEN-SYNC-FORENSICS"));
    // Control: an ordinary plugin's refusal under a sync id still ends the poll with its text.
    CHECK(contains(poll("__sync__-dddd4444"), "TOKEN-SYNC-REFUSAL"));
}

// Pins the documented dual-degraded shape: a degraded CI store alongside a degraded roster
// defeats truly_absent, so the record is served (200), not 503.
TEST_CASE("route: GET /api/v1/hardware/{id} — degraded roster AND degraded CI store is 200 with both "
          "states degraded",
          "[hardware][route][rest]") {
    HwHarness h;
    h.ci_detail = degraded_identity_detail(false);
    h.ci_detail.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(
        std::unexpected(CiReadError::kDegraded));
    auto res = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["data"]["identity_state"].get<std::string>() == "degraded");
    REQUIRE(body["data"]["ci_state"].get<std::string>() == "degraded");
    REQUIRE_FALSE(h.audits.empty());
    REQUIRE(h.audits.back() == "inventory.device.ci|failure");
    REQUIRE(contains(h.audit_details.back(), "state=store degraded identity=roster unreadable"));
}

// Kills: dropping identity_state from hardware_ci_json / the failure audit on a served degraded record.
TEST_CASE("route: GET /api/v1/hardware/{id} — identity_degraded with a readable CI record is 200 "
          "with identity_state=degraded",
          "[hardware][route][rest]") {
    {
        HwHarness h;
        h.ci_detail = degraded_identity_detail(true);
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = nlohmann::json::parse(res->body);
        REQUIRE(body["data"]["identity_state"].get<std::string>() == "degraded");
        REQUIRE(body["data"]["ci_state"].get<std::string>() == "found");
        REQUIRE(body["data"]["hostname"].is_null());
        REQUIRE_FALSE(h.audits.empty());
        REQUIRE(h.audits.back() == "inventory.device.ci|failure");
        REQUIRE(contains(h.audit_details.back(), "identity=roster unreadable"));
    }
    {
        HwHarness h;
        h.ci_detail.identity = make_row("agent-x", "HOST-X", "linux", true);
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = nlohmann::json::parse(res->body);
        REQUIRE(body["data"]["identity_state"].get<std::string>() == "found");
        REQUIRE_FALSE(h.audits.empty());
        REQUIRE(h.audits.back() == "inventory.device.ci|success");
    }
}

// ───────────────────────── GET /api/v1/hardware/{id} — the v2 sections (H.7) ─────────────

namespace {
HardwareCiDetail v2_record_detail() {
    HardwareCiDetail d;
    d.identity = make_row("agent-x", "HOST-X", "linux", true);
    DeviceCiRecord rec;
    rec.blob_version = 2;
    rec.chassis_serial = "CHS1";
    rec.chassis_source = "smbios";
    rec.machine_id_hash = "abcdef01";
    d.ci = std::optional<DeviceCiRecord>(rec);
    DeviceCiSection cpu;
    cpu.kind = "cpu";
    cpu.level = "constrained";
    cpu.reason = "agent:partial";
    cpu.rows = {{"0", "Xeon", "8", "16", "2400", "CPU0", ""}};
    DeviceCiSection chassis;
    chassis.kind = "chassis";
    chassis.level = "ok";
    d.ci_sections = std::vector<DeviceCiSection>{chassis, cpu};
    d.software = std::vector<SoftwareEntry>{};
    d.tags = std::vector<DeviceTag>{};
    return d;
}
} // namespace

TEST_CASE("route: GET /api/v1/hardware/{id} — serves the v2 scalars and sections and audits a success",
          "[hardware][route][rest][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    auto res = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    const auto& data = body["data"];
    CHECK(data["sections_state"] == "found");
    CHECK(data["ci"]["chassis_serial"] == "CHS1");
    CHECK(data["ci"]["machine_id_hash"] == "abcdef01");
    CHECK(data["ci"]["board_serial"].is_null());
    REQUIRE(data["ci"]["sections"].size() == 2);
    CHECK(data["ci"]["sections"][0]["kind"] == "chassis");
    CHECK(data["ci"]["sections"][0]["source"] == "smbios");
    CHECK(data["ci"]["sections"][1]["kind"] == "cpu");
    CHECK(data["ci"]["sections"][1]["complete"] == false); // constrained = incomplete
    CHECK(data["ci"]["sections"][1]["rows"][0]["model"] == "Xeon");
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back() == "inventory.device.ci|success");
}

// Kills: flattening a failed sections read to an empty list (a 200 that reads "reports none").
TEST_CASE("route: GET /api/v1/hardware/{id} — a failed sections read is 503 with a retry hint and never "
          "an empty 200",
          "[hardware][route][rest][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    h.ci_detail.ci_sections = std::unexpected(CiReadError::kDegraded);
    auto res = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(res);
    REQUIRE(res->status == 503);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["error"]["retry_after_ms"].get<int>() == 5000);
    CHECK(body["error"]["message"].get<std::string>() == "hardware sections unavailable");
    CHECK_FALSE(body.contains("data")); // nothing of the record leaks beside the 503
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back() == "inventory.device.ci|failure");
    CHECK(contains(h.audit_details.back(), "state=sections unreadable"));
    CHECK_FALSE(res->has_header("Sec-Audit-Failed")); // control: the failure row persisted
}

// The new 503 composes with, and does not replace, the per-part degrade the schema documents: a
// degraded ci (sections never read) and a v1 record (none stored) both stay a 200.
TEST_CASE("route: GET /api/v1/hardware/{id} — a degraded ci or a v1 record with no sections stays a 200",
          "[hardware][route][rest][sections]") {
    {
        HwHarness h;
        h.ci_detail = v2_record_detail();
        h.ci_detail.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(
            std::unexpected(CiReadError::kDegraded));
        h.ci_detail.ci_sections = std::vector<DeviceCiSection>{};
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["data"]["ci_state"] == "degraded");
        CHECK(body["data"]["sections_state"] == "degraded");
    }
    {
        HwHarness h;
        h.ci_detail = v2_record_detail();
        h.ci_detail.ci_sections = std::vector<DeviceCiSection>{};
        auto res = h.sink.Get("/api/v1/hardware/agent-x");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["data"]["sections_state"] == "absent");
        REQUIRE(body["data"]["ci"]["sections"].is_array());
        CHECK(body["data"]["ci"]["sections"].empty());
    }
}

// The existence-oracle closure is unchanged: an out-of-scope id never reaches the sections arm.
TEST_CASE("route: GET /api/v1/hardware/{id} — scope 404 precedes the sections 503",
          "[hardware][route][rest][sections][security]") {
    HwHarness h;
    h.scope = authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
    h.ci_detail = v2_record_detail();
    h.ci_detail.ci_sections = std::unexpected(CiReadError::kDegraded);
    auto res = h.sink.Get("/api/v1/hardware/agent-out");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(h.audits.empty());
}

// The REST record route and the dashboard's overview lens ask for the sections; every other lens,
// a sync-now poll tick and the actions lens never render them and must not pay for the extra read.
// A counting fake records the `CiRead` argument of every call. Kills: passing WithSections from a
// non-overview call site, or RecordOnly from the REST route or the overview lens.
TEST_CASE("route: the REST record and the overview lens ask for sections - other lenses and poll ticks do not",
          "[hardware][route][rest][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    h.actions_plugins = {{.name = "firewall", .version = "1", .actions = {"rules"}}};

    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview"));
    REQUIRE(h.ci_reads.size() == 1);
    CHECK(h.ci_reads.back() == CiRead::WithSections);

    // no lens parameter is the overview lens
    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-x"));
    REQUIRE(h.ci_reads.size() == 2);
    CHECK(h.ci_reads.back() == CiRead::WithSections);

    // the 1-2 s sync-now poll is the same fragment route; a record that is not newer is one
    // record-only read and renders no sections
    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview&lens_only=1&await_since=1000"));
    REQUIRE(h.ci_reads.size() == 3);
    CHECK(h.ci_reads.back() == CiRead::RecordOnly);

    auto actions = h.sink.Get("/fragments/hardware/ci/actions?id=agent-x");
    REQUIRE(actions);
    REQUIRE(h.ci_reads.size() == 4);
    CHECK(h.ci_reads.back() == CiRead::RecordOnly);

    auto rest = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(rest);
    REQUIRE(h.ci_reads.size() == 5);
    CHECK(h.ci_reads.back() == CiRead::WithSections);
}

TEST_CASE("route: software, tags, dex, guardian, live and actions lenses read the record only",
          "[hardware][route][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    std::size_t n = 0;
    for (const char* lens : {"software", "tags", "dex", "guardian", "live", "actions"}) {
        REQUIRE(h.sink.Get(std::string("/fragments/hardware/ci?id=agent-x&lens=") + lens));
        REQUIRE(h.ci_reads.size() == ++n);
        INFO(lens);
        CHECK(h.ci_reads.back() == CiRead::RecordOnly);
    }
}

TEST_CASE("route: a sync-now poll tick reads the sections once, only when the record is newer",
          "[hardware][route][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    (**h.ci_detail.ci).last_seen = 2000;
    const std::string poll = "/fragments/hardware/ci?id=agent-x&lens=overview&lens_only=1&await_since=";

    auto stale = h.sink.Get(poll + "5000"); // the record (2000) is not newer than 5000
    REQUIRE(stale);
    REQUIRE(h.ci_reads.size() == 1);
    CHECK(h.ci_reads.back() == CiRead::RecordOnly);
    CHECK_FALSE(contains(stale->body, "data-hw-section"));

    auto fresh = h.sink.Get(poll + "1000"); // the record (2000) is newer than 1000
    REQUIRE(fresh);
    REQUIRE(h.ci_reads.size() == 3);
    CHECK(h.ci_reads[1] == CiRead::RecordOnly);
    CHECK(h.ci_reads[2] == CiRead::WithSections);
    CHECK(contains(fresh->body, "data-hw-section=\"cpu\""));
}

using SectionsRead = std::expected<std::vector<DeviceCiSection>, CiReadError>;

// A failed read of the stored sections is a failed audit row on every surface that reads them: REST
// and MCP withhold the record, the overview lens renders it with the banner. The record read
// itself succeeded, so the state still says found.
TEST_CASE("route: a failed sections read on the overview lens audits failure and shows the banner",
          "[hardware][route][sections][audit]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    h.ci_detail.ci_sections = SectionsRead(std::unexpected(CiReadError::kDegraded));
    auto page = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview");
    REQUIRE(page);
    CHECK(page->status == 200);
    CHECK(contains(page->body, "Stored sections could not be read"));
    CHECK_FALSE(contains(page->body, "data-hw-section"));
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0] == "inventory.device.ci|failure");
    CHECK(h.audit_details[0] == "hardware CI lens=overview state=found sections=unreadable");
    // The healthy read is a success row with no token.
    HwHarness ok;
    ok.ci_detail = v2_record_detail();
    REQUIRE(ok.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview"));
    REQUIRE(ok.audits.size() == 1);
    CHECK(ok.audits[0] == "inventory.device.ci|success");
    CHECK(ok.audit_details[0] == "hardware CI lens=overview state=found");
}

// A sync-now tick whose record proves newer renders the page, so its audit row and affordances are
// taken from the read that carries the sections. Kills: the row written from the record-only read
// before the sections read happens.
TEST_CASE("route: a newer sync-now tick audits the read it renders, including a failed sections read",
          "[hardware][route][sections][audit]") {
    const std::string poll = "/fragments/hardware/ci?id=agent-x&lens=overview&lens_only=1&await_since=1000&n=3";
    {
        HwHarness h; // the record read succeeds, the sections read fails
        h.ci_detail = v2_record_detail();
        (**h.ci_detail.ci).last_seen = 2000;
        h.ci_detail.ci_sections = SectionsRead(std::unexpected(CiReadError::kDegraded));
        auto page = h.sink.Get(poll);
        REQUIRE(page);
        REQUIRE(h.ci_reads.size() == 2);
        CHECK(h.ci_reads[0] == CiRead::RecordOnly);
        CHECK(h.ci_reads[1] == CiRead::WithSections);
        CHECK(contains(page->body, "Stored sections could not be read"));
        CHECK_FALSE(contains(page->body, "await_since")); // the poll ends: this is the rendered page
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0] == "inventory.device.ci|failure");
        CHECK(h.audit_details[0] == "hardware CI lens=overview state=found sections=unreadable await=3");
    }
    {
        HwHarness h; // the record-only read is degraded, the sections read is healthy: the row follows it
        h.ci_detail = v2_record_detail();
        h.ci_detail.identity_degraded = true;
        (**h.ci_detail.ci).last_seen = 2000;
        h.ci_detail_with_sections = v2_record_detail();
        (**h.ci_detail_with_sections->ci).last_seen = 2000;
        auto page = h.sink.Get(poll);
        REQUIRE(page);
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0] == "inventory.device.ci|success");
        CHECK(h.audit_details[0] == "hardware CI lens=overview state=found await=3");
        CHECK(contains(page->body, "data-hw-section=\"cpu\""));
    }
    {
        HwHarness h; // a tick whose record is not newer reads the record only and writes its own row
        h.ci_detail = v2_record_detail();
        h.ci_detail.ci_sections = SectionsRead(std::unexpected(CiReadError::kDegraded));
        auto page = h.sink.Get(poll);
        REQUIRE(page);
        REQUIRE(h.ci_reads.size() == 1);
        CHECK(h.ci_reads[0] == CiRead::RecordOnly);
        CHECK(contains(page->body, "await_since")); // still polling
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0] == "inventory.device.ci|success");
        CHECK(h.audit_details[0] == "hardware CI lens=overview state=found await=3");
    }
}

TEST_CASE("route: a caller without Inventory:Read on the device gets the refusal and no read happens",
          "[hardware][route][sections][security]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    h.allow_scoped_perm = false;
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.ci_reads.empty());
    CHECK_FALSE(contains(res->body, "data-hw-section"));
}

// The page renders the model REST serves: every section's status, reason, source and cell that REST
// serves appears in that section's slice of the overview fragment, and rows REST withholds appear in
// neither. The expected status word of each section comes from the fixture's typed fault, never from
// the reason text: a forged server: token on rows whose count and digest agree changes nothing.
TEST_CASE("route: the overview fragment shows every section status, reason and cell the REST record serves",
          "[hardware][route][rest][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    DeviceCiSection cpu;
    cpu.kind = "cpu";
    cpu.level = "constrained";
    cpu.reason = "agent_cap:2/9";
    cpu.rows = {{"0", "CPU-A", "8", "16", "2400", "CPU0", "-"}, {"1", "CPU-B", "8", "16", "2400", "CPU1", "-"}};
    DeviceCiSection dimm;
    dimm.kind = "dimm";
    dimm.level = "ok";
    dimm.rows = {{"DIMM0", "8192", "unknown", "3200", "Maker", "PN", "SN"}};
    DeviceCiSection disk;
    disk.kind = "disk";
    disk.level = "permission_denied";
    disk.reason = "agent:action_absent";
    disk.rows = {{"0", "DENIED-DISK", "512", "ssd", "nvme"}};
    DeviceCiSection swap;
    swap.kind = "swap";
    swap.level = "unavailable";
    swap.reason = "linux:planned";
    DeviceCiSection volume;
    volume.kind = "volume";
    volume.level = "ok";
    volume.row_count = 3;
    volume.rows = {{"C:", "C:\\", "disk0", "ntfs", "1", "-"}};
    volume.rows[0][2] = "WITHHELD-VOL";
    DeviceCiSection partition; // a forged integrity token on rows whose count and digest agree
    partition.kind = "partition";
    partition.level = "ok";
    partition.reason = "server:row_count_mismatch";
    partition.rows = {{"0", "1", "1073741824", "basic", "-", "-"}};
    DeviceCiSection topology;
    topology.kind = "topology";
    topology.level = "ok";
    topology.reason = "server:content_digest_unverifiable";
    topology.rows = {{"raid", "md0", "UUID-1", "sda;sdb", "-"}};
    const std::vector<DeviceCiSection> stored = {cpu, dimm, disk, swap, volume, partition, topology};
    h.ci_detail.ci_sections = stored;

    auto rest = h.sink.Get("/api/v1/hardware/agent-x");
    auto page = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview");
    REQUIRE(rest);
    REQUIRE(page);
    REQUIRE(rest->status == 200);
    REQUIRE(page->status == 200);
    const auto body = nlohmann::json::parse(rest->body)["data"];
    const auto served = served_ci_sections(**h.ci_detail.ci, stored);
    REQUIRE(served.json.size() == body["ci"]["sections"].size());
    const std::map<std::string, std::string> pill = {{"constrained", "Constrained"},
                                                     {"ok", "OK"},
                                                     {"permission_denied", "Permission denied"},
                                                     {"unavailable", "Unavailable"}};
    const auto sec_rows_empty = [](const nlohmann::json& rec, const std::string& kind) {
        for (const auto& sec : rec["ci"]["sections"])
            if (sec["kind"] == kind)
                return sec["rows"].empty();
        return true;
    };
    // One section's slice of the page: from its data-hw-section marker to the next one.
    const auto slice = [&](const std::string& kind) {
        const auto at = page->body.find("data-hw-section=\"" + kind + "\"");
        REQUIRE(at != std::string::npos);
        const auto next = page->body.find("data-hw-section=", at + 1);
        return page->body.substr(at, next == std::string::npos ? std::string::npos : next - at);
    };
    std::size_t cells = 0;
    for (std::size_t i = 0; i < body["ci"]["sections"].size(); ++i) {
        const auto& sec = body["ci"]["sections"][i];
        const std::string kind = sec["kind"];
        INFO(kind);
        const bool withheld = section_rows_withheld(served.faults[i]);
        const std::string expected = withheld ? "Rows withheld" : pill.at(sec["status"].get<std::string>());
        const std::string section = slice(kind);
        CHECK(contains(section, expected));
        CHECK(contains(section, "hw-pill")); // the status is a pill, not colour alone
        for (const auto& row : sec["rows"])
            for (const auto& [col, cell] : row.items())
                if (cell.is_string()) {
                    CHECK(contains(section, "<td>" + cell.get<std::string>() + "</td>"));
                    ++cells;
                }
    }
    CHECK(cells > 0);
    CHECK(contains(slice("dimm"), "<td>unknown</td>")); // a reported unknown is a value in both
    CHECK(contains(slice("cpu"), "The agent kept the first 2 of 9 rows"));
    CHECK(contains(slice("disk"), "The agent does not provide this collection action"));
    CHECK(contains(slice("swap"), "Collection on Linux is planned and not implemented in this build"));
    CHECK(contains(slice("volume"), "do not match the row count"));
    // The forged tokens withhold nothing and flag nothing, in the page and in REST.
    for (const char* kind : {"partition", "topology"}) {
        INFO(kind);
        const auto section = slice(kind);
        CHECK(contains(section, "OK</span>"));
        CHECK_FALSE(contains(section, "Rows withheld"));
        CHECK_FALSE(contains(section, "Integrity not verified"));
        CHECK_FALSE(sec_rows_empty(body, kind)); // REST serves the same rows
    }
    CHECK(contains(slice("topology"), "<td>UUID-1</td>"));
    CHECK(contains(slice("partition"), "<code>server:row_count_mismatch</code>"));
    CHECK(contains(slice("topology"), "<code>server:content_digest_unverifiable</code>"));
    for (const char* hidden : {"WITHHELD-VOL", "DENIED-DISK"}) {
        CHECK_FALSE(contains(rest->body, hidden));
        CHECK_FALSE(contains(page->body, hidden));
    }
}

TEST_CASE("route: the overview fragment with sections keeps the stored-data entry point",
          "[hardware][route][sections][estate]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    auto page = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview");
    REQUIRE(page);
    CHECK(contains(page->body, "hx-get=\"/fragments/hardware/ci/stored-data?id=agent-x\""));
    CHECK(contains(page->body, "hx-trigger=\"click\""));
    CHECK(page->body.find("data-hw-section=\"cpu\"") < page->body.find("id=\"hw-stored-data\""));
}

TEST_CASE("route: Linux and macOS devices with typed unavailable sections render the worded reasons",
          "[hardware][route][sections]") {
    for (const char* os : {"linux", "macos"}) {
        HwHarness h;
        h.ci_detail = v2_record_detail();
        h.ci_detail.identity->os = os;
        DeviceCiSection swap;
        swap.kind = "swap";
        swap.level = "unavailable";
        swap.reason = std::string(os) + ":planned";
        DeviceCiSection chassis;
        chassis.kind = "chassis";
        chassis.level = "unavailable";
        chassis.reason = swap.reason;
        h.ci_detail.ci_sections = std::vector<DeviceCiSection>{chassis, swap};
        auto page = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview");
        REQUIRE(page);
        INFO(os);
        CHECK(contains(page->body, std::string("Collection on ") + (std::string(os) == "linux" ? "Linux" : "macOS") +
                                       " is planned and not implemented in this build"));
        CHECK(contains(page->body, "Unavailable"));
        CHECK_FALSE(contains(page->body, "No rows reported"));
    }
}

// Section rows are agent-supplied bytes. A byte that is not valid UTF-8 must not throw out of the
// serialiser after the access audit row persisted: the body is served with the byte replaced.
// Kills: dump() without the replace error handler.
TEST_CASE("route: GET /api/v1/hardware/{id} - an invalid UTF-8 byte in a section row is replaced and still served",
          "[hardware][route][rest][sections]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    (**h.ci_detail.ci_sections)[1].rows[0][1] = std::string("Xe\xffon");
    auto res = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["data"]["ci"]["sections"][1]["rows"][0]["model"].get<std::string>().starts_with("Xe"));
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back() == "inventory.device.ci|success");
}

// ───────────────────────── Containment UI hidden (kContainmentUi == false) ───────────
// The quarantine surfaces are hidden on /hardware until the approval workflow lands; the
// renderers, fragment routes, REST and MCP are untouched. These pin the hidden state.

namespace {
QuarantineRecord q_rec(const std::string& id) {
    QuarantineRecord r;
    r.agent_id = id;
    r.status = "active";
    r.quarantined_by = "alice";
    r.quarantined_at = 1700000000;
    return r;
}

// Every marker a visible quarantine/containment surface on the list would emit.
void check_list_has_no_containment_ui(const std::string& body) {
    CHECK_FALSE(contains(body, "hw-pill bad"));
    CHECK_FALSE(contains(body, "Quarantined"));
    CHECK_FALSE(contains(body, "data-act=\"row-containment\""));
    CHECK_FALSE(contains(body, "lens=containment"));
    CHECK_FALSE(contains(body, "hw-quarantine"));
    CHECK_FALSE(contains(body, "/fragments/hardware/quarantine"));
    CHECK_FALSE(contains(body, "Quarantine state unavailable"));
}
} // namespace

// Kills: a pill, row link or banner leaking back in, or the quarantine store / Security:Read
// gate still being consulted (cost + denied-audit noise) for a surface nobody can see.
TEST_CASE("route: list — no quarantine pill or row link and no quarantine read; even with active records",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, /*quarantine_list_wired=*/true);
    h.roster_rows = {make_row("a-on-page", "PAGE-HOST", "linux", true),
                     make_row("b-clean", "CLEAN-HOST", "linux", true)};
    h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("a-on-page"), q_rec("z-off-page")};
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(contains(res->body, "PAGE-HOST")); // the list itself still renders
    check_list_has_no_containment_ui(res->body);
    CHECK(h.quarantine_list_calls == 0);
    CHECK(h.security_gate_calls == 0);
    CHECK(h.security_read_probes.empty());
}

// Kills: a degraded gate or store raising the "Quarantine state unavailable" banner.
TEST_CASE("route: list — an unavailable gate or degraded read raises no quarantine banner",
          "[hardware][route][quarantine]") {
    {
        HwHarness h(false, false, true);
        h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
        h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("a")};
        h.security_gate_status = 503;
        auto res = h.sink.Get("/fragments/hardware/list");
        REQUIRE(res);
        check_list_has_no_containment_ui(res->body);
        CHECK(h.quarantine_list_calls == 0);
        CHECK(h.security_gate_calls == 0);
    }
    {
        HwHarness h(false, false, true);
        h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
        h.quarantine_read_degraded = true;
        auto res = h.sink.Get("/fragments/hardware/list?results_only=1");
        REQUIRE(res);
        check_list_has_no_containment_ui(res->body);
        CHECK(h.quarantine_list_calls == 0);
    }
}

// Kills: the Quarantined devices panel placeholder returning to the full list render.
TEST_CASE("route: list — neither the full render nor results_only carries the Quarantined panel placeholder",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true);
    h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
    auto full = h.sink.Get("/fragments/hardware/list");
    REQUIRE(full);
    check_list_has_no_containment_ui(full->body);
    auto ro = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(ro);
    check_list_has_no_containment_ui(ro->body);
}

// Kills: the fragment writing an attacker `lens` into the audit detail / echoed markup, and
// `lens=containment` still reaching the containment lens placeholder.
TEST_CASE("route: ci fragment — lens is allowlisted; unknown; oversized or containment falls back to overview",
          "[hardware][route][quarantine]") {
    HwHarness h;
    h.ci_detail.identity = make_row("agent-1", "HOST-1", "linux", true);
    const std::string hostile = "<script>alert(1)</script>" + std::string(4096, 'x');
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=" + hostile);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK_FALSE(contains(res->body, "<script>alert(1)"));
    REQUIRE_FALSE(h.audit_details.empty());
    CHECK(contains(h.audit_details.back(), "hardware CI lens=overview"));
    CHECK(h.audit_details.back().size() < 200);

    auto hidden = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=containment&lens_only=1");
    REQUIRE(hidden);
    CHECK_FALSE(contains(hidden->body, "hw-containment"));
    CHECK_FALSE(contains(hidden->body, "/fragments/hardware/ci/containment"));
    CHECK(contains(h.audit_details.back(), "hardware CI lens=overview"));
}

// Kills: /hardware/ci dropping the lens or forwarding it unencoded.
TEST_CASE("route: /hardware/ci forwards lens URL-encoded into the fragment URL",
          "[hardware][route][quarantine]") {
    HwHarness h;
    auto page = h.sink.Get("/hardware/ci?id=agent-1&lens=software");
    REQUIRE(page);
    CHECK(contains(page->body, "/fragments/hardware/ci?id=agent-1&lens=software"));
    auto evil = h.sink.Get("/hardware/ci?id=agent-1&lens=a%22%3E%3Cb");
    REQUIRE(evil);
    CHECK(contains(evil->body, "lens=a%22%3E%3Cb"));
    CHECK_FALSE(contains(evil->body, "lens=a\"><b"));
    // the page loads the dialog module before the estate controller
    const auto d = page->body.find("/static/yuzu-dialog.js");
    const auto e = page->body.find("/static/yuzu-estate.js");
    REQUIRE(d != std::string::npos);
    REQUIRE(e != std::string::npos);
    CHECK(d < e);
}

// Kills: the lazy quarantine banner placeholder or the Containment tab returning to the record
// header, or the header taking a Security probe.
TEST_CASE("route: record header carries no quarantine banner placeholder and no Containment tab",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true);
    h.ci_detail.identity = make_row("agent-1", "HOST-1", "linux", true);
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1");
    REQUIRE(res);
    CHECK(contains(res->body, "hw-lens-bar")); // the lens bar itself is still there
    CHECK_FALSE(contains(res->body, "hw-quarantine-banner"));
    CHECK_FALSE(contains(res->body, "/fragments/hardware/ci/containment"));
    CHECK_FALSE(contains(res->body, "lens=containment"));
    CHECK_FALSE(contains(res->body, ">Containment<"));
    CHECK(h.security_read_probes.empty());
}

// ───────────────────────── Containment UI on (Deps::containment_ui == true) ──────────
// The shipped state is hidden (above); these keep the restore path honest. Chiefly the invariant
// that a degraded containment read fails closed — a banner and no pill, never "nothing is
// quarantined" — and that a scope refusal (403) is not mistaken for a degrade.

// Kills: probing every active record instead of the intersection with the page's rows
// (an unbounded audit-noise / DoS loop), and the pill landing on the wrong row.
TEST_CASE("route: list pill — one Security:Read gate decision; only on-page ids reach the store; pill on those rows",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, /*quarantine_list_wired=*/true, /*containment_ui=*/true);
    h.roster_rows = {make_row("a-on-page", "PAGE-HOST", "linux", true),
                     make_row("b-clean", "CLEAN-HOST", "linux", true)};
    h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("a-on-page"), q_rec("z-off-page"),
                                                      q_rec("y-off-page")};
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    // ONE list-gate decision, no per-device probe, and the store was asked only for page ids.
    CHECK(h.security_gate_calls == 1);
    CHECK(h.security_read_probes.empty());
    CHECK(h.quarantine_list_calls == 1);
    CHECK(h.last_quarantine_ids.size() == 2); // the read is restricted to the page's ids
    // exactly one Quarantined pill, and it is in a-on-page's row
    const auto first = res->body.find("hw-pill bad\">Quarantined");
    REQUIRE(first != std::string::npos);
    CHECK(res->body.find("hw-pill bad\">Quarantined", first + 1) == std::string::npos);
    // the pill sits inside PAGE-HOST's own <tr>, not CLEAN-HOST's
    const auto name_a = res->body.find("PAGE-HOST");
    REQUIRE(name_a != std::string::npos);
    const auto tr_begin = res->body.rfind("<tr", name_a);
    const auto tr_end = res->body.find("</tr>", name_a);
    REQUIRE(tr_begin != std::string::npos);
    REQUIRE(tr_end != std::string::npos);
    CHECK((first > tr_begin && first < tr_end));
    CHECK_FALSE(contains(res->body, "Quarantine state unavailable"));
}

// Kills: a confined caller's scope not narrowing what the store is asked for.
TEST_CASE("route: list pill — the caller's scope narrows the pills",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true, /*containment_ui=*/true);
    h.roster_rows = {make_row("mine", "MINE-HOST", "linux", true),
                     make_row("theirs", "THEIRS-HOST", "linux", true)};
    h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("mine"), q_rec("theirs")};
    h.security_scope = authz::VisibleSet{std::unordered_set<std::string>{"mine"}};
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    CHECK(h.last_quarantine_ids.size() == 2); // both candidates were read; only "mine" is shown
    CHECK(h.security_gate_calls == 1);
    const auto pill = res->body.find("hw-pill bad\">Quarantined");
    REQUIRE(pill != std::string::npos);
    CHECK(res->body.find("hw-pill bad\">Quarantined", pill + 1) == std::string::npos);
    CHECK(h.security_read_probes.empty());
}

// Kills: an unavailable gate or store being rendered as "not quarantined".
TEST_CASE("route: list pill — an unavailable gate or a degraded read raises the banner, no pill",
          "[hardware][route][quarantine]") {
    {
        HwHarness h(false, false, true, /*containment_ui=*/true);
        h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
        h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("a")};
        h.security_gate_status = 503;
        auto res = h.sink.Get("/fragments/hardware/list");
        REQUIRE(res);
        CHECK(contains(res->body, "Quarantine state unavailable"));
        CHECK_FALSE(contains(res->body, "hw-pill bad\">Quarantined"));
        CHECK(h.security_gate_calls == 1);
    }
    {
        HwHarness h(false, false, true, /*containment_ui=*/true);
        h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
        h.quarantine_read_degraded = true;
        auto res = h.sink.Get("/fragments/hardware/list?results_only=1");
        REQUIRE(res);
        CHECK(contains(res->body, "Quarantine state unavailable"));
    }
}

// Kills: a 403 (scope refusal) being rendered as a pill or as the degraded banner.
TEST_CASE("route: list pill — an explicit 403 from the gate hides pills without a banner",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true, /*containment_ui=*/true);
    h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
    h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("a")};
    h.security_gate_status = 403;
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    CHECK_FALSE(contains(res->body, "hw-pill bad\">Quarantined"));
    CHECK_FALSE(contains(res->body, "Quarantine state unavailable"));
    CHECK(h.security_gate_calls == 1);
}

// Kills: the gate being called (and a denied audit row written) on every Hardware page load,
// including pages and callers with nothing quarantined.
TEST_CASE("route: list pill — no quarantine on the page means no list-gate call",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true, /*containment_ui=*/true);
    h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
    h.quarantine_rows = std::vector<QuarantineRecord>{q_rec("elsewhere")};
    h.security_gate_status = 403; // would be a denied audit row if it were ever asked
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    CHECK(h.quarantine_list_calls == 1);
    CHECK(h.security_gate_calls == 0);
    CHECK_FALSE(contains(res->body, "hw-pill bad\">Quarantined"));
    CHECK_FALSE(contains(res->body, "Quarantine state unavailable"));
}

TEST_CASE("route: list — full render carries the Quarantined panel placeholder, results_only does not",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true, /*containment_ui=*/true);
    h.roster_rows = {make_row("a", "A-HOST", "linux", true)};
    auto full = h.sink.Get("/fragments/hardware/list");
    REQUIRE(full);
    CHECK(contains(full->body, "hx-get=\"/fragments/hardware/quarantine\""));
    auto ro = h.sink.Get("/fragments/hardware/list?results_only=1");
    REQUIRE(ro);
    CHECK_FALSE(contains(ro->body, "/fragments/hardware/quarantine"));
}

// Kills: the row's Quarantine route dropping the lens key (D2).
TEST_CASE("route: list row — Quarantine link targets the Containment lens", "[hardware][route][quarantine]") {
    HwHarness h(false, false, true, /*containment_ui=*/true);
    h.roster_rows = {make_row("agent 1", "A-HOST", "linux", true)};
    auto res = h.sink.Get("/fragments/hardware/list");
    REQUIRE(res);
    CHECK(contains(res->body, "data-act=\"row-containment\" href=\"/hardware/ci?id=agent%201&amp;lens=containment\""));
}

// Kills: `lens=containment` not reaching the Containment lens when the UI is on.
TEST_CASE("route: ci fragment — containment is an allowed lens when the UI is on",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, false, /*containment_ui=*/true);
    h.ci_detail.identity = make_row("agent-1", "HOST-1", "linux", true);
    auto ok = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=containment&lens_only=1");
    REQUIRE(ok);
    CHECK(contains(ok->body, "id=\"hw-containment\""));
    REQUIRE_FALSE(h.audit_details.empty());
    CHECK(contains(h.audit_details.back(), "hardware CI lens=containment"));
}

// Kills: the banner placeholder missing from the record header, or probing at header render.
TEST_CASE("route: record header carries the lazy quarantine banner and takes no Security probe itself",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, true, /*containment_ui=*/true);
    h.ci_detail.identity = make_row("agent-1", "HOST-1", "linux", true);
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1");
    REQUIRE(res);
    CHECK(contains(res->body, "hx-get=\"/fragments/hardware/ci/containment?id=agent-1&banner=1\""));
    CHECK(h.security_read_probes.empty());
    CHECK(contains(res->body, "lens=containment"));
}

// Kills: the Containment tab or its lens link being dropped from the lens bar when the UI is on.
TEST_CASE("route: lens-only response carries the Containment tab when the UI is on",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, false, /*containment_ui=*/true);
    h.ci_detail.identity = make_row("agent-1", "HOST-1", "linux", true);
    auto res = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=software&lens_only=1");
    REQUIRE(res);
    CHECK(contains(res->body, "lens=containment&lens_only=1"));
    CHECK(contains(res->body, ">Containment</a>"));
}

// ───────────────────────── Actions lens: firewall containment rows ───────────────────

namespace {
void report_firewall_and_other_plugins(HwHarness& h) {
    h.ci_detail.identity = make_row("agent-1", "HOST-1", "linux", true);
    h.actions_plugins = {
        {.name = "firewall",
         .version = "1",
         .actions = {"state", "rules", "quarantine", "release", "quarantine_status", "quarantine_allow"}},
        {.name = "processes", .version = "1", .actions = {"list"}}};
}
} // namespace

// Kills: a Run button for the firewall plugin's four containment actions (quarantine, release,
// quarantine_status, quarantine_allow) surviving in the Actions lens while the rest of the
// containment UI is hidden — the owner chose to hide every quarantine control on the Hardware
// pages (and approved the lens consequence for the four firewall rows, 2026-11-11). Other
// plugins stay, and so do firewall.state and firewall.rules.
TEST_CASE("route: actions lens — the four firewall containment rows are left out while the UI is hidden",
          "[hardware][route][quarantine]") {
    HwHarness h;
    report_firewall_and_other_plugins(h);
    auto res = h.sink.Get("/fragments/hardware/ci/actions?id=agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(contains(res->body, "data-plugin=\"firewall\" data-action=\"state\""));
    CHECK(contains(res->body, "data-plugin=\"firewall\" data-action=\"rules\""));
    CHECK(contains(res->body, "data-plugin=\"processes\" data-action=\"list\""));
    CHECK(contains(res->body, "hwRunAction"));
    for (const char* action : {"quarantine", "release", "quarantine_status", "quarantine_allow"})
        CHECK_FALSE(contains(res->body,
                             std::string("data-plugin=\"firewall\" data-action=\"") + action + "\""));
    CHECK_FALSE(contains(res->body, "data-plugin=\"quarantine\""));
    REQUIRE_FALSE(h.audit_details.empty());
    CHECK(contains(h.audit_details.back(), "actions catalogue: 3 rows"));
}

// Kills: the filter dropping the firewall containment rows when the UI is on (the restore path).
TEST_CASE("route: actions lens — all six firewall rows are listed when the UI is on",
          "[hardware][route][quarantine]") {
    HwHarness h(false, false, false, /*containment_ui=*/true);
    report_firewall_and_other_plugins(h);
    auto res = h.sink.Get("/fragments/hardware/ci/actions?id=agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    for (const char* action :
         {"state", "rules", "quarantine", "release", "quarantine_status", "quarantine_allow"})
        CHECK(contains(res->body,
                       std::string("data-plugin=\"firewall\" data-action=\"") + action + "\""));
    CHECK(contains(h.audit_details.back(), "actions catalogue: 7 rows"));
}

// Remove needs Tag:Delete, which is not Tag:Write: a Write-only viewer is offered Add and no
// Remove (a control that can only 403). Kills: the Remove column keyed off can_write again.
TEST_CASE("route: Tags lens offers Remove only behind a Tag:Delete probe and hosts the "
          "properties fragment",
          "[hardware][route]") {
    HwHarness h;
    h.ci_detail.identity = make_row("agent-1", "TAG-HOST", "windows", true);
    h.ci_detail.tags = std::vector<DeviceTag>{{"agent-1", "owner", "ops", "api", 0}};

    auto full = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=tags");
    REQUIRE(full);
    CHECK(contains(full->body, "data-act=\"tag-add\""));
    CHECK(contains(full->body, "data-act=\"tag-del\""));
    CHECK(contains(full->body, "/fragments/hardware/ci/properties?id=agent-1"));
    CHECK(contains(full->body, ">Tags and properties<"));

    h.allow_tag_delete = false;
    auto write_only = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=tags&lens_only=1");
    REQUIRE(write_only);
    CHECK(contains(write_only->body, "data-act=\"tag-add\""));
    CHECK_FALSE(contains(write_only->body, "data-act=\"tag-del\""));

    h.allow_tag_write = false;
    h.allow_tag_delete = true;
    auto delete_only = h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=tags&lens_only=1");
    REQUIRE(delete_only);
    CHECK_FALSE(contains(delete_only->body, "data-act=\"tag-add\""));
    CHECK(contains(delete_only->body, "data-act=\"tag-del\""));
}

// A record view on another lens must not pay a denied-probe audit row for a control it
// never renders. Kills: moving the Tag:Delete probe into affordances_for (every lens).
TEST_CASE("route: the Tag:Delete probe is taken only when the Tags lens is the active one",
          "[hardware][route]") {
    HwHarness h;
    h.ci_detail.identity = make_row("agent-1", "TAG-HOST", "windows", true);
    h.ci_detail.tags = std::vector<DeviceTag>{};

    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-1"));
    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=software"));
    CHECK(std::count(h.probes.begin(), h.probes.end(), "Tag:Delete") == 0);

    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-1&lens=tags"));
    CHECK(std::count(h.probes.begin(), h.probes.end(), "Tag:Delete") == 1);
}

// The tags lens moved off the inline hwTagSet/hwTagDelete handlers onto data-act controls
// served by static/yuzu-device-data.js and the shared dialog (A8b: no window.confirm).
// Kills: restoring an inline onclick on Add or Remove.
TEST_CASE("tags lens: controls are data-act, carry no inline handler, and name the service "
          "sentences",
          "[hardware][tags][render]") {
    const std::vector<DeviceTag> tags{{"agent-1", "service", "web", "api", 0},
                                      {"agent-1", "owner", "ops", "api", 0}};
    const auto html = yuzu::server::render_hardware_tags_lens("agent-1", tags, true, true);
    CHECK_FALSE(contains(html, "onclick="));
    CHECK_FALSE(contains(html, "hwTag"));
    CHECK(contains(html, "data-act=\"tag-add\""));
    // The hint lists the real categories including the closed environment set.
    CHECK(contains(html, "environment (Dev, UAT or Production, exact case)"));
    CHECK(contains(html, "Setting it creates no management group."));
    CHECK_FALSE(contains(html, "management group if it does not exist"));
    // The Remove sentence rides only on the service row.
    const auto svc = html.find("data-key=\"service\"");
    const auto own = html.find("data-key=\"owner\"");
    REQUIRE(svc != std::string::npos);
    REQUIRE(own != std::string::npos);
    CHECK(contains(html.substr(svc, own - svc), "data-service-note="));
    CHECK_FALSE(contains(html.substr(own), "data-service-note="));
}

TEST_CASE("hardware shell loads the dialog module before the device-data controls",
          "[hardware][route]") {
    HwHarness h;
    auto page = h.sink.Get("/hardware");
    REQUIRE(page);
    const auto dlg = page->body.find("src=\"/static/yuzu-dialog.js\" defer");
    const auto dd = page->body.find("src=\"/static/yuzu-device-data.js\" defer");
    REQUIRE(dlg != std::string::npos);
    REQUIRE(dd != std::string::npos);
    CHECK(dlg < dd);
    // The bulk bar's Apply buttons carry the service sentence hwBulkTag shows.
    auto list = h.sink.Get("/fragments/hardware/list");
    REQUIRE(list);
    CHECK(contains(list->body, "data-service-note="));
}

// ---- readouts over the scoped roster (median memory, manufacturer counts) -------------------

namespace {
yuzu::server::InventoryDeviceRow ci_row(const std::string& id, const std::string& ram,
                                        const std::string& vendor) {
    yuzu::server::InventoryDeviceRow r;
    r.agent_id = id;
    r.hostname = id;
    r.ci_ram_bytes = ram;
    r.ci_manufacturer = vendor;
    return r;
}
constexpr const char* kGiB8 = "8589934592";
constexpr const char* kGiB16 = "17179869184";
constexpr const char* kGiB64 = "68719476736";
} // namespace

TEST_CASE("readouts: median memory over rows with a synced figure, odd and even",
          "[hardware][readouts]") {
    using namespace yuzu::server;
    std::size_t n = 0;
    CHECK(*median_ram_gb({ci_row("a", kGiB8, ""), ci_row("b", kGiB16, ""), ci_row("c", kGiB64, "")},
                         &n) == 16.0);
    CHECK(n == 3);
    CHECK(*median_ram_gb({ci_row("a", kGiB8, ""), ci_row("b", kGiB16, "")}) == 12.0);
    // Unsynced, "unknown", zero and non-numeric are not devices with hardware synced.
    CHECK_FALSE(median_ram_gb({ci_row("a", "", ""), ci_row("b", "unknown", ""), ci_row("c", "0", ""),
                               ci_row("d", "12x", "")}, &n));
    CHECK(n == 0);
}

TEST_CASE("readouts: manufacturer counts fold case, sum the tail into Other and skip blanks",
          "[hardware][readouts]") {
    using namespace yuzu::server;
    std::vector<InventoryDeviceRow> rows{ci_row("1", "", "Dell"), ci_row("2", "", " dell "),
                                         ci_row("3", "", "HP"), ci_row("4", "", "unknown"),
                                         ci_row("5", "", "")};
    const auto c = count_by_manufacturer(rows);
    REQUIRE(c.size() == 2);
    CHECK(c[0].first == "Dell");
    CHECK(c[0].second == 2);
    CHECK(c[1].first == "HP");

    rows.clear();
    for (int i = 0; i < 10; ++i)
        rows.push_back(ci_row("d" + std::to_string(i), "", "V" + std::to_string(i)));
    const auto top = count_by_manufacturer(rows, 8);
    REQUIRE(top.size() == 9);
    CHECK(top.back().first == "Other");
    CHECK(top.back().second == 2);
    CHECK(count_by_manufacturer({}).empty());
}

TEST_CASE("readouts: list KPIs describe the scoped roster only and hide when nothing synced",
          "[hardware][readouts]") {
    using namespace yuzu::server;
    // H12: only the rows the confinement gate admitted reach hardware_kpis, so a
    // confined caller's figures cannot include an out-of-scope device.
    const auto admitted = hardware_kpis({ci_row("in-1", kGiB8, "Dell"), ci_row("in-2", kGiB8, "Dell")});
    CHECK(admitted.ram_devices == 2);
    REQUIRE(admitted.by_manufacturer.size() == 1);
    CHECK(admitted.by_manufacturer[0].second == 2);

    HardwareListPage page;
    page.kpis = admitted;
    const auto shown =
        render_hardware_list_fragment(page, false, false, false, false, /*now_ms=*/0);
    CHECK(contains(shown, "Median memory, 2 devices with hardware synced"));
    CHECK(contains(shown, "By manufacturer: Dell 2"));
    // CI columns degraded: no readout (a blank would read as "none").
    const auto degraded =
        render_hardware_list_fragment(page, true, false, false, false, /*now_ms=*/0);
    CHECK_FALSE(contains(degraded, "Median memory"));
    // Nothing synced: hidden.
    HardwareListPage bare;
    bare.kpis = hardware_kpis({ci_row("x", "", "")});
    const auto none = render_hardware_list_fragment(bare, false, false, false, false, /*now_ms=*/0);
    CHECK_FALSE(contains(none, "Median memory"));
    CHECK_FALSE(contains(none, "By manufacturer"));
}

TEST_CASE("software lens header: count and last synced, never-synced told apart from degraded",
          "[hardware][readouts]") {
    using namespace yuzu::server;
    const std::vector<SoftwareEntry> sw{SoftwareEntry{}};
    HwSyncAffordance sync;
    const auto synced = render_hardware_software_lens("a", sw, false, true, sync, 1700000000);
    CHECK(contains(synced, "1 application, last synced 2023-11-14"));
    CHECK(contains(render_hardware_software_lens("a", sw, false, true, sync, 0), "never synced"));
    CHECK(contains(render_hardware_software_lens("a", sw, false, true, sync, std::nullopt),
                   "last synced time unavailable"));
    // Click-to-load hosts ride the same lens and nothing is fetched on render.
    CHECK(contains(synced, "hx-trigger=\"click\""));
}

// #7159: only a sections-reading call moves the integrity counter: the REST record and the overview
// lens page. Other lenses, a poll tick whose record is not newer and the actions lens ask for the
// record only, so they never reach the count even for a record whose sections are faulted. What this
// proves: the routes pass the right `CiRead`. It does NOT prove the real closure counts only on
// WithSections - the fake ci_detail_fn below mirrors that rule; the real one is pinned lexically
// (test_hw_ci_detail_wiring_lexical.cpp).
// Kills: a non-overview route asking for CiRead::WithSections, or the REST record or the overview
// lens asking for RecordOnly.
TEST_CASE(
    "route: the REST record and the overview lens move the section integrity counter; other reads never do",
    "[hardware][route][rest][sections][metrics]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    // A cpu section stored with 2 rows but served with 1: the row-count rule faults it.
    DeviceCiSection cpu;
    cpu.kind = "cpu";
    cpu.level = "ok";
    cpu.row_count = 2;
    cpu.rows = {{"0", "Xeon", "8", "16", "2400", "CPU0", ""}};
    h.ci_detail.ci_sections = std::vector<DeviceCiSection>{cpu};
    h.actions_plugins = {{.name = "firewall", .version = "1", .actions = {"rules"}}};
    const auto count = [&] {
        return h.metrics
            .counter("yuzu_hardware_section_integrity_total", {{"reason", "row_count_mismatch"}})
            .value();
    };

    REQUIRE(h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=software"));
    REQUIRE(
        h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview&lens_only=1&await_since=1000"));
    REQUIRE(h.sink.Get("/fragments/hardware/ci/actions?id=agent-x"));
    CHECK(count() == 0.0);

    auto page = h.sink.Get("/fragments/hardware/ci?id=agent-x&lens=overview");
    REQUIRE(page);
    CHECK(contains(page->body, "Rows withheld"));
    CHECK(count() == 1.0);

    auto rest = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    CHECK(nlohmann::json::parse(rest->body)["data"]["ci"]["sections"][0]["reason"] ==
          std::string(section_fault_token(SectionFault::RowCount)));
    // The one row that remains is withheld from the body (#7165).
    CHECK(nlohmann::json::parse(rest->body)["data"]["ci"]["sections"][0]["rows"].empty());
    CHECK(count() == 2.0);
}

// Kills: a route that reaches its ci_detail_fn before the scope check: the fake records every
// call, so a fetch for an out-of-scope id shows in `ci_reads` (and would move a fleet-wide
// counter).
TEST_CASE(
    "route: an out-of-scope REST read neither fetches the record nor moves the integrity counter",
    "[hardware][route][rest][sections][metrics][security]") {
    HwHarness h;
    h.ci_detail = v2_record_detail();
    DeviceCiSection cpu;
    cpu.kind = "cpu";
    cpu.level = "ok";
    cpu.row_count = 2;
    cpu.rows = {{"0", "Xeon", "8", "16", "2400", "CPU0", ""}};
    h.ci_detail.ci_sections = std::vector<DeviceCiSection>{cpu};
    h.scope = authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/api/v1/hardware/agent-x");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(h.ci_reads.empty());
    CHECK(h.metrics
              .counter("yuzu_hardware_section_integrity_total", {{"reason", "row_count_mismatch"}})
              .value() == 0.0);
}

// ───────────────────────── GET /api/v1/hardware-ci: the bulk keyset page ──────────────────

namespace {

std::vector<std::string> ci_page_ids(const nlohmann::json& body) {
    std::vector<std::string> out;
    for (const auto& d : body["data"]["devices"])
        out.push_back(d["agent_id"].get<std::string>());
    return out;
}

void seed_ci(HwHarness& h, std::initializer_list<const char*> ids) {
    for (const char* id : ids)
        h.ci_store.add(std::string(id));
}

} // namespace

// Kills: the bulk page answering on the per-id URL, or the per-id route losing a device whose agent
// id is literally `ci` (as on origin/dev). The bulk read lives at its own path, so the per-id route
// must serve `GET /api/v1/hardware/ci` as the record of the device named `ci`, never a page.
TEST_CASE("route: GET /api/v1/hardware/ci is the per-id record of a device whose agent id is ci",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    h.ci_detail.identity = make_row("ci", "CI-HOST", "linux", true);
    auto res = h.sink.Get("/api/v1/hardware/ci");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["agent_id"] == "ci");
    CHECK(body["data"].contains("identity_state"));
    CHECK_FALSE(body["data"].contains("devices"));     // not a bulk page
    CHECK_FALSE(body["data"].contains("next_cursor"));
    CHECK(h.ci_reads.size() == 1);                     // the per-id composition was asked
    CHECK(h.ci_store.reads == 0);                      // the keyset store was not
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back() == "inventory.device.ci|success");
}

// Kills: the bulk route being registered on, or falling back to, the per-id prefix.
TEST_CASE("route: GET /api/v1/hardware-ci is the bulk page and never reaches the per-id handler",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"agent-1", "ci"});
    auto bulk = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(bulk);
    REQUIRE(bulk->status == 200);
    CHECK(h.ci_reads.empty()); // the per-id handler (ci_detail_fn) was never called
    const auto body = nlohmann::json::parse(bulk->body);
    CHECK(body["data"].contains("next_cursor"));
    CHECK(body["meta"]["api_version"] == "v1");
    CHECK(ci_page_ids(body) == std::vector<std::string>{"agent-1", "ci"});

    // The agent_id filter reads one device, including one whose id is `ci`.
    h.audit_full.clear();
    auto named = h.sink.Get("/api/v1/hardware-ci?agent_id=ci");
    REQUIRE(named);
    REQUIRE(named->status == 200);
    CHECK(h.ci_reads.empty());
    CHECK(ci_page_ids(nlohmann::json::parse(named->body)) == std::vector<std::string>{"ci"});
    CHECK(h.audit_full.back() == "inventory.devices.ci|success|Agent|ci");
}

TEST_CASE("route: GET /api/v1/hardware-ci walks every device once across pages and audits each page",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"d-5", "d-1", "d-7", "d-3", "d-2", "d-6", "d-4"});

    std::vector<std::string> seen;
    std::string cursor;
    int pages = 0;
    for (;;) {
        std::string url = "/api/v1/hardware-ci?limit=3";
        if (!cursor.empty())
            url += "&cursor=" + cursor;
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(res->has_header("X-Correlation-Id"));
        const auto body = nlohmann::json::parse(res->body);
        for (const auto& id : ci_page_ids(body))
            seen.push_back(id);
        ++pages;
        REQUIRE(pages < 10);
        cursor = body["data"]["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    CHECK(pages == 3);
    CHECK(seen == std::vector<std::string>{"d-1", "d-2", "d-3", "d-4", "d-5", "d-6", "d-7"});

    // ONE fail-closed audit row per page, with the row count, continuation pages tagged.
    REQUIRE(h.audit_full.size() == 3);
    for (const auto& row : h.audit_full)
        CHECK(row == "inventory.devices.ci|success|Inventory|fleet");
    // exact strings: the first page, two continuation pages, all unconfined
    CHECK(h.audit_details[0] == "hardware CI records (REST): rows=3 scope=fleet");
    CHECK(h.audit_details[1] == "hardware CI records (REST): rows=3 page=continuation scope=fleet");
    CHECK(h.audit_details[2] == "hardware CI records (REST): rows=1 page=continuation scope=fleet");
}

TEST_CASE("route: GET /api/v1/hardware-ci row carries the ci block, the stored hash and the blob version",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    DeviceCiRecord v2 = yuzu::server::test::make_ci_record("agent-v2");
    v2.chassis_type = "Laptop";
    DeviceCiRecord v1 = yuzu::server::test::make_ci_record("agent-v1");
    v1.blob_version = 1; // an older agent: no chassis, board or machine-id values
    v1.content_hash = "v1hash";
    h.ci_store.add(v1);
    h.ci_store.add(v2);

    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    const auto& rows = body["data"]["devices"];
    REQUIRE(rows.size() == 2);
    // sorted by agent_id: v1 first
    CHECK(rows[0]["agent_id"] == "agent-v1");
    CHECK(rows[0]["blob_version"] == 1);
    CHECK(rows[0]["content_hash"] == "v1hash");
    for (const char* k : {"chassis_type", "chassis_serial", "board_vendor", "board_serial",
                          "machine_id_hash", "machine_id_source"}) {
        INFO(k);
        CHECK(rows[0]["ci"][k].is_null()); // null, never a default
    }
    CHECK(rows[1]["blob_version"] == 2);
    CHECK(rows[1]["ci"]["chassis_type"] == "Laptop");
    CHECK(rows[1]["ci"]["serial"] == "SN-agent-v2");
    CHECK(rows[1]["hostname"] == "host-agent-v2");
    CHECK_FALSE(rows[1]["ci"].contains("sections"));
    CHECK_FALSE(body["data"].contains("devices_omitted"));
}

// Kills: dropping the scope from the query. Asserts the devices that actually CAME BACK, and that
// no byte of an out-of-scope device is anywhere in the response or in the audit detail.
TEST_CASE("route: GET /api/v1/hardware-ci never returns a device outside the caller's scope",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"in-a", "in-b", "out-c", "out-d", "out-e"});
    h.scope = std::unordered_set<std::string>{"in-a", "in-b", "ghost"};

    std::vector<std::string> seen;
    std::string cursor;
    for (int pages = 0; pages < 10; ++pages) {
        auto res = h.sink.Get("/api/v1/hardware-ci?limit=1" + (cursor.empty() ? "" : "&cursor=" + cursor));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK_FALSE(contains(res->body, "out-"));
        CHECK_FALSE(contains(res->body, "SN-out"));
        const auto body = nlohmann::json::parse(res->body);
        for (const auto& id : ci_page_ids(body))
            seen.push_back(id);
        cursor = body["data"]["next_cursor"].get<std::string>();
        if (cursor.empty())
            break;
    }
    CHECK(seen == std::vector<std::string>{"in-a", "in-b"});
    for (const auto& d : h.audit_details)
        CHECK_FALSE(contains(d, "out-"));
    for (const auto& q : h.ci_store.queries) {
        REQUIRE(q.agent_ids.has_value());
        CHECK(q.agent_ids->size() == 3);
    }

    SECTION("the body and the audit detail of a confined caller carry no omitted count") {
        h.audit_full.clear();
        h.audit_details.clear();
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        // the exact key set of the data object: devices, next_cursor, next_changed_since, scope_basis
        std::set<std::string> keys;
        for (const auto& [k, v] : body["data"].items())
            keys.insert(k);
        CHECK(keys == std::set<std::string>{"devices", "next_changed_since", "next_cursor", "scope_basis"});
        CHECK(body["data"]["scope_basis"] == "authority_scoped");
        CHECK_FALSE(contains(res->body, "devices_omitted"));
        REQUIRE(h.audit_details.size() == 1);
        CHECK(h.audit_details[0] == "hardware CI records (REST): rows=2 scope=authority_scoped");
    }
    SECTION("a named device outside the scope is an empty page, not a 404 and not its row") {
        h.audit_full.clear();
        h.audit_details.clear();
        const auto reads_before = h.ci_store.reads;
        auto res = h.sink.Get("/api/v1/hardware-ci?agent_id=out-c");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK_FALSE(contains(res->body, "out-c"));
        CHECK(nlohmann::json::parse(res->body)["data"]["devices"].empty());
        // Audited as ONE refusal row, target Agent/<id>. (The dashboard fragment
        // GET /fragments/inventory/software/devices differs: its verb inventory.software.query
        // can write a denied row and then a success row for the same request.)
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|denied|Agent|out-c");
        CHECK(h.audit_details[0] == "hardware CI records (REST) state=agent_id outside the caller's scope");
        CHECK(h.ci_store.reads == reads_before); // the named read ran no SQL
    }
    SECTION("an engaged-empty scope returns nothing") {
        h.scope = authz::deny_all();
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(nlohmann::json::parse(res->body)["data"]["devices"].empty());
        CHECK(h.audit_details.back() == "hardware CI records (REST): rows=0 scope=authority_scoped");
    }
}

TEST_CASE("route: GET /api/v1/hardware-ci gives an unconfined caller no scope_basis and no omitted count",
          "[hardware][route][rest][ci_page]") {
    HwHarness h; // scope unset: TOP
    seed_ci(h, {"a", "b"});
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    std::set<std::string> keys;
    for (const auto& [k, v] : body["data"].items())
        keys.insert(k);
    CHECK(keys == std::set<std::string>{"devices", "next_changed_since", "next_cursor"});
    REQUIRE(h.audit_details.size() == 1);
    CHECK(h.audit_details[0] == "hardware CI records (REST): rows=2 scope=fleet");
}

namespace {

// A scope of exactly `n` ids: `real` first, then padding that matches no stored device.
authz::VisibleSet ci_scope_of_size(std::initializer_list<const char*> real, std::size_t n) {
    std::unordered_set<std::string> ids;
    for (const char* r : real)
        ids.insert(r);
    for (int i = 0; ids.size() < n; ++i)
        ids.insert("pad-" + std::to_string(i));
    return ids;
}

} // namespace

// Kills: pushing a scope AT the ceiling anywhere but into SQL, and a `>=` ceiling comparison.
TEST_CASE("route: GET /api/v1/hardware-ci with a scope of exactly 10000 ids pushes it into SQL and pages exactly",
          "[hardware][route][rest][ci_page][ceiling]") {
    HwHarness h;
    seed_ci(h, {"in-a", "out-b", "out-c", "in-d"});
    h.scope = ci_scope_of_size({"in-a", "in-d"}, 10000);
    auto res = h.sink.Get("/api/v1/hardware-ci?limit=1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(ci_page_ids(body) == std::vector<std::string>{"in-a"});
    CHECK(body["data"]["next_cursor"] != ""); // an exact look-ahead: in-d follows
    REQUIRE(h.ci_store.queries.size() == 1);
    REQUIRE(h.ci_store.queries[0].agent_ids.has_value());
    CHECK(h.ci_store.queries[0].agent_ids->size() == 10000);
    CHECK_FALSE(contains(res->body, "out-"));
    REQUIRE(h.audit_details.size() == 1);
    CHECK(h.audit_details[0] == "hardware CI records (REST): rows=1 scope=authority_scoped");
}

// Kills: serving, or even reading, a scope above the ceiling. The refusal is terminal (no
// retry_after_ms), distinct from the store-degrade 503, audited as `denied` with no count, and
// runs ZERO store reads.
TEST_CASE("route: GET /api/v1/hardware-ci with a scope of 10001 ids and no agent_id is a terminal 400, no read",
          "[hardware][route][rest][ci_page][ceiling]") {
    HwHarness h;
    seed_ci(h, {"in-a", "out-b", "in-d"});
    h.scope = ci_scope_of_size({"in-a", "in-d"}, 10001);
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->has_header("X-Correlation-Id"));
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("data"));
    CHECK(body["error"]["message"] ==
          "the caller's scope covers more than 10000 devices and no agent_id was given; a credential with global read has no such limit");
    CHECK(body["error"]["retry_after_ms"].is_null()); // terminal: no retry hint
    CHECK(body["error"]["remediation"] ==
          "use a credential with global read, pass agent_id, or ask an administrator to narrow the caller's scope");
    CHECK_FALSE(contains(res->body, "in-a"));
    CHECK(h.ci_store.reads == 0);
    REQUIRE(h.audit_full.size() == 1);
    CHECK(h.audit_full[0] == "inventory.devices.ci|denied|Inventory|fleet");
    CHECK(h.audit_details[0] == "hardware CI records (REST) state=scope too wide");

    // A malformed cursor is judged before the scope ceiling: it gets the cursor message (not the
    // scope one), still reads nothing, and writes no second audit row.
    auto cont = h.sink.Get("/api/v1/hardware-ci?cursor=garbage");
    REQUIRE(cont);
    CHECK(cont->status == 400);
    CHECK(nlohmann::json::parse(cont->body)["error"]["message"] == "invalid cursor; restart from the first page");
    CHECK(h.ci_store.reads == 0);
    CHECK(h.audit_full.size() == 1);

    // the refusal is not the store-degrade answer
    HwHarness d;
    d.scope = ci_scope_of_size({"x"}, 10001);
    d.ci_store.degraded = true;
    auto refused = d.sink.Get("/api/v1/hardware-ci");
    REQUIRE(refused);
    CHECK(refused->status == 400);
    CHECK(d.ci_store.reads == 0);
}

// The scope refusal writes nothing to a client, so its audit row is best effort: a row that does
// not persist marks the answer Sec-Audit-Failed but the 400 stands (it is NOT turned into a 503).
// Kills: making the refusal fail closed like a served page.
TEST_CASE("route: GET /api/v1/hardware-ci scope-too-wide 400 stands, marked Sec-Audit-Failed, when its audit row fails",
          "[hardware][route][rest][ci_page][ceiling][security]") {
    HwHarness h;
    seed_ci(h, {"in-a"});
    h.scope = ci_scope_of_size({"in-a"}, 10001);
    h.audit_should_fail = true;
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("data"));
    CHECK(body["error"]["code"] == 400);
    CHECK_FALSE(contains(res->body, "in-a"));
    CHECK(h.ci_store.reads == 0);
}

TEST_CASE("route: GET /api/v1/hardware-ci with a scope of 10001 ids and an agent_id reads that one device",
          "[hardware][route][rest][ci_page][ceiling]") {
    HwHarness h;
    seed_ci(h, {"in-a", "out-b", "in-d"});
    h.scope = ci_scope_of_size({"in-a", "in-d"}, 10001);

    SECTION("an in-scope device is served by key, with no id array in the query") {
        auto res = h.sink.Get("/api/v1/hardware-ci?agent_id=in-d");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(ci_page_ids(body) == std::vector<std::string>{"in-d"});
        CHECK(body["data"]["scope_basis"] == "authority_scoped");
        REQUIRE(h.ci_store.queries.size() == 1);
        CHECK(h.ci_store.queries[0].agent_id == std::optional<std::string>("in-d"));
        CHECK_FALSE(h.ci_store.queries[0].agent_ids.has_value());
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|success|Agent|in-d");
        CHECK(h.audit_details[0] == "hardware CI records (REST): rows=1 scope=authority_scoped");
    }
    SECTION("an out-of-scope device that exists is an empty page and a denied row, with no read") {
        auto res = h.sink.Get("/api/v1/hardware-ci?agent_id=out-b");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(nlohmann::json::parse(res->body)["data"]["devices"].empty());
        CHECK_FALSE(contains(res->body, "out-b"));
        CHECK(h.ci_store.reads == 0);
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|denied|Agent|out-b");
    }
}

// The two answers a confined caller can get for a named agent_id that gives it nothing must be the
// same bytes: an out-of-scope device that exists, and an in-scope id that has no record. Only the
// audit row differs (denied vs success rows=0). Kills: any difference in status, headers of
// interest, body or cursor between the two.
TEST_CASE("route: GET /api/v1/hardware-ci answers an out-of-scope id and an unknown id with identical bytes",
          "[hardware][route][rest][ci_page][security]") {
    HwHarness h;
    seed_ci(h, {"in-a", "out-b"});
    h.scope = std::unordered_set<std::string>{"in-a", "in-ghost"};

    auto hidden = h.sink.Get("/api/v1/hardware-ci?agent_id=out-b");
    REQUIRE(hidden);
    const std::string hidden_audit = h.audit_full.back() + " / " + h.audit_details.back();
    auto ghost = h.sink.Get("/api/v1/hardware-ci?agent_id=in-ghost");
    REQUIRE(ghost);
    const std::string ghost_audit = h.audit_full.back() + " / " + h.audit_details.back();

    CHECK(hidden->status == 200);
    CHECK(ghost->status == 200);
    CHECK(hidden->get_header_value("Content-Type") == ghost->get_header_value("Content-Type"));
    CHECK(hidden->has_header("Sec-Audit-Failed") == ghost->has_header("Sec-Audit-Failed"));
    CHECK(hidden->body == ghost->body);
    const auto body = nlohmann::json::parse(hidden->body);
    CHECK(body["data"]["devices"].empty());
    CHECK(body["data"]["next_cursor"] == "");
    CHECK(body["data"]["scope_basis"] == "authority_scoped");

    CHECK(hidden_audit ==
          "inventory.devices.ci|denied|Agent|out-b / hardware CI records (REST) state=agent_id outside the caller's scope");
    CHECK(ghost_audit ==
          "inventory.devices.ci|success|Agent|in-ghost / hardware CI records (REST): rows=0 scope=authority_scoped");
}

// A denied named read is still a fail-closed audit: a row that does not persist withholds the page.
TEST_CASE("route: GET /api/v1/hardware-ci withholds a denied named read when its audit row does not persist",
          "[hardware][route][rest][ci_page][security]") {
    HwHarness h;
    seed_ci(h, {"out-b"});
    h.scope = std::unordered_set<std::string>{"in-a"};
    h.audit_should_fail = true;
    auto res = h.sink.Get("/api/v1/hardware-ci?agent_id=out-b");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
}

TEST_CASE("route: GET /api/v1/hardware-ci refuses a tampered or mismatched cursor with 400 and reads nothing",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"a", "b", "c"});

    auto first = h.sink.Get("/api/v1/hardware-ci?limit=1");
    REQUIRE(first);
    const std::string good = nlohmann::json::parse(first->body)["data"]["next_cursor"];
    REQUIRE_FALSE(good.empty());
    h.ci_store.reads = 0;
    h.audit_full.clear();

    for (const std::string& bad : {std::string("garbage"), good + "A", good.substr(0, good.size() - 2),
                                   std::string("h1:0000000000000000:AAAA")}) {
        INFO(bad);
        auto res = h.sink.Get("/api/v1/hardware-ci?cursor=" + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->has_header("X-Correlation-Id"));
        const auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK(body.contains("error"));
        CHECK_FALSE(body.contains("data"));
    }
    // a cursor issued for no agent_id filter does not carry over to a named one
    auto cross = h.sink.Get("/api/v1/hardware-ci?agent_id=a&cursor=" + good);
    REQUIRE(cross);
    CHECK(cross->status == 400);
    CHECK(h.ci_store.reads == 0);
    CHECK(h.audit_full.empty()); // nothing was disclosed, so nothing is audited as served
}

TEST_CASE("route: GET /api/v1/hardware-ci clamps limit and refuses a non-integer",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"a"});
    // the store is asked for limit + 1 rows (to know whether the page is the last)
    const auto asked = [&](const std::string& url) {
        h.ci_store.queries.clear();
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        REQUIRE(h.ci_store.queries.size() == 1);
        return h.ci_store.queries.back().limit;
    };
    CHECK(asked("/api/v1/hardware-ci") == 101);
    CHECK(asked("/api/v1/hardware-ci?limit=") == 101); // empty = not given
    CHECK(asked("/api/v1/hardware-ci?limit=5000") == 1001);
    CHECK(asked("/api/v1/hardware-ci?limit=0") == 2);
    CHECK(asked("/api/v1/hardware-ci?limit=-3") == 2);
    // out-of-range integers CLAMP, as the documentation says; they are not a 400
    CHECK(asked("/api/v1/hardware-ci?limit=9223372036854775807") == 1001);
    CHECK(asked("/api/v1/hardware-ci?limit=9223372036854775808") == 1001);
    CHECK(asked("/api/v1/hardware-ci?limit=99999999999999999999999") == 1001);
    CHECK(asked("/api/v1/hardware-ci?limit=-9223372036854775808") == 2);
    CHECK(asked("/api/v1/hardware-ci?limit=-99999999999999999999") == 2);

    const auto reads = h.ci_store.reads;
    for (const char* bad : {"abc", "1.5", "+5", "9999999999999999999999x", "1e3"}) {
        INFO(bad);
        auto res = h.sink.Get(std::string("/api/v1/hardware-ci?limit=") + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    CHECK(h.ci_store.reads == reads);
    // an unsafe agent_id is refused before it can reach an audit row
    auto ctl = h.sink.Get("/api/v1/hardware-ci?agent_id=a%0Ab");
    REQUIRE(ctl);
    CHECK(ctl->status == 400);
    // Kills: reading a present-but-empty agent_id as "every device": a client that interpolated a
    // missing id would be served a page of other devices' serials and UUIDs. It is a 400 in the
    // MCP twin's words, with no read and no audit row (like the other argument refusals), and an
    // empty cursor or limit beside it is still "not given".
    const auto reads_before = h.ci_store.reads;
    const auto audits_before = h.audit_full.size();
    for (const char* url : {"/api/v1/hardware-ci?agent_id=", "/api/v1/hardware-ci?agent_id=&limit=5",
                            "/api/v1/hardware-ci?agent_id=&agent_id=a"}) {
        INFO(url);
        auto empty_id = h.sink.Get(url);
        REQUIRE(empty_id);
        CHECK(empty_id->status == 400);
        CHECK(empty_id->has_header("X-Correlation-Id"));
        const auto body = nlohmann::json::parse(empty_id->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK_FALSE(body.contains("data"));
        CHECK(contains(empty_id->body, "agent_id must be a non-empty string when given"));
    }
    CHECK(h.ci_store.reads == reads_before);
    CHECK(h.audit_full.size() == audits_before);
    auto empty_cursor = h.sink.Get("/api/v1/hardware-ci?cursor=&limit=");
    REQUIRE(empty_cursor);
    CHECK(empty_cursor->status == 200);
    CHECK(h.audit_full.back() == "inventory.devices.ci|success|Inventory|fleet");
}

TEST_CASE("route: GET /api/v1/hardware-ci refuses invalid UTF-8 in agent_id or cursor",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"a"});
    for (const char* url : {"/api/v1/hardware-ci?agent_id=%FF", "/api/v1/hardware-ci?agent_id=a%00b"}) {
        INFO(url);
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(contains(res->body, "invalid parameter encoding"));
    }
    // A cursor that is not valid text is the SAME refusal as every other bad cursor (one message),
    // with no remediation hint on REST, even beside a bad agent_id.
    for (const char* url : {"/api/v1/hardware-ci?cursor=%FF", "/api/v1/hardware-ci?cursor=a%00b",
                            "/api/v1/hardware-ci?cursor=%FF&agent_id=a%0Ab", "/api/v1/hardware-ci?cursor=garbage"}) {
        INFO(url);
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(contains(res->body, "invalid cursor; restart from the first page"));
        CHECK_FALSE(contains(res->body, "invalid parameter encoding"));
        CHECK_FALSE(contains(res->body, "remediation"));
    }
    CHECK(h.ci_store.reads == 0);
    CHECK(h.audit_full.empty());
}

// Kills: dropping the `Cache-Control: no-store` of the served page (the rows carry serials, UUIDs
// and MACs), and spreading it to the refusals or to the per-id route (neither carries it).
TEST_CASE("route: GET /api/v1/hardware-ci serves a page with Cache-Control no-store and its refusals without",
          "[hardware][route][rest][ci_page]") {
    {
        HwHarness h;
        seed_ci(h, {"a", "b"});
        auto ok = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(ok);
        REQUIRE(ok->status == 200);
        CHECK(ok->get_header_value("Cache-Control") == "no-store");
        // A named-device read is a served page as well.
        auto named = h.sink.Get("/api/v1/hardware-ci?agent_id=a");
        REQUIRE(named);
        REQUIRE(named->status == 200);
        CHECK(named->get_header_value("Cache-Control") == "no-store");
        // The per-id route is unchanged.
        auto one = h.sink.Get("/api/v1/hardware/a");
        REQUIRE(one);
        CHECK_FALSE(one->has_header("Cache-Control"));
        // A 400 (bad limit) carries no device data and no header.
        auto bad = h.sink.Get("/api/v1/hardware-ci?limit=abc");
        REQUIRE(bad);
        CHECK(bad->status == 400);
        CHECK_FALSE(bad->has_header("Cache-Control"));
    }
    {
        // A 503 for a degraded store, and the withheld page when the audit row does not persist,
        // carry none either.
        HwHarness h;
        seed_ci(h, {"a"});
        h.ci_store.degraded = true;
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(res->has_header("Cache-Control"));
    }
    {
        HwHarness h;
        seed_ci(h, {"a"});
        h.audit_should_fail = true;
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(res->has_header("Cache-Control"));
        CHECK_FALSE(contains(res->body, "SN-a"));
    }
}

TEST_CASE("route: GET /api/v1/hardware-ci withholds the page when the audit row does not persist",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"a", "b"});
    h.audit_should_fail = true;
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->has_header("X-Correlation-Id"));
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("data"));
    CHECK(body["error"]["retry_after_ms"].get<int>() == 5000);
    CHECK_FALSE(contains(res->body, "SN-a"));
    CHECK_FALSE(contains(res->body, "host-a"));
}

TEST_CASE("route: GET /api/v1/hardware-ci store degrade is a 503 with a retry hint, never an empty 200",
          "[hardware][route][rest][ci_page]") {
    {
        HwHarness h;
        seed_ci(h, {"a"});
        h.ci_store.degraded = true;
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->has_header("X-Correlation-Id"));
        const auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK_FALSE(body.contains("data"));
        CHECK(body["error"]["retry_after_ms"].get<int>() == 5000);
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|failure|Inventory|fleet");
        CHECK(h.audit_details[0] == "hardware CI records (REST) state=store unreadable");
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
    {
        // A degraded store AND a degraded audit sink: the 503 stands and the header says so.
        HwHarness h;
        h.ci_store.degraded = true;
        h.audit_should_fail = true;
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    {
        // An unwired reader is a 503 too, with its own failure row.
        HwHarness h(false, false, false, kContainmentUi, nullptr, /*unwire_ci_page_ctor=*/true);
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->has_header("X-Correlation-Id"));
        CHECK_FALSE(nlohmann::json::parse(res->body).contains("data"));
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|failure|Inventory|fleet");
    }
}

// Kills: a statement timeout answered as the generic degrade (retry_after_ms 5000 invites the
// client to repeat a deterministic failure), or advertising a Retry-After header.
TEST_CASE("route: GET /api/v1/hardware-ci statement timeout is a 503 with no retry hint and its own audit detail",
          "[hardware][route][rest][ci_page][statement_timeout]") {
    HwHarness h;
    seed_ci(h, {"a"});
    h.ci_store.statement_timeout = true;
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(res->has_header("Retry-After"));
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("data"));
    CHECK(body["error"]["retry_after_ms"].is_null()); // null (the A4 envelope's "none"), not 5000
    CHECK(body["error"]["message"].get<std::string>() ==
          "hardware CI records unavailable: the read exceeded the server's statement time limit");
    CHECK(body["error"]["remediation"].get<std::string>() ==
          std::string(hardware_ci_page::kStatementTimeoutRemediation));
    REQUIRE(h.audit_full.size() == 1);
    CHECK(h.audit_full[0] == "inventory.devices.ci|failure|Inventory|fleet");
    CHECK(h.audit_details[0] == "hardware CI records (REST) state=statement timeout");
    // the plain degrade keeps its hint and its own detail
    HwHarness d;
    seed_ci(d, {"a"});
    d.ci_store.degraded = true;
    auto dres = d.sink.Get("/api/v1/hardware-ci");
    REQUIRE(dres);
    CHECK(dres->status == 503);
    CHECK(nlohmann::json::parse(dres->body)["error"]["retry_after_ms"].get<int>() == 5000);
    CHECK(d.audit_details[0] == "hardware CI records (REST) state=store unreadable");
}

TEST_CASE("route: GET /api/v1/hardware-ci is gated by fleet_read alone and writes nothing when refused",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    seed_ci(h, {"a"});
    h.allow_fleet_read = false;
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.ci_store.reads == 0);
    CHECK(h.audit_full.empty());
    CHECK(h.probes.empty()); // no second permission check stacked on the gate
}

TEST_CASE("route: GET /api/v1/hardware-ci replaces an invalid UTF-8 byte instead of throwing after the audit row",
          "[hardware][route][rest][ci_page]") {
    HwHarness h;
    DeviceCiRecord r = yuzu::server::test::make_ci_record("a");
    r.serial = "S\xFF" "N";
    h.ci_store.add(r);
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["data"]["devices"][0]["ci"]["serial"] == "S\xEF\xBF\xBD" "N");
    REQUIRE(h.audit_full.size() == 1);
    CHECK(h.audit_full[0] == "inventory.devices.ci|success|Inventory|fleet");
}

TEST_CASE("route: GET /api/v1/hardware-ci lists a device the 30-day roster does not hold",
          "[hardware][route][rest][ci_page]") {
    HwHarness h; // roster_rows is empty: no device is in the roster window
    seed_ci(h, {"long-gone"});
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(ci_page_ids(nlohmann::json::parse(res->body)) == std::vector<std::string>{"long-gone"});
    // and the list route, which is roster-driven, does not
    auto list = h.sink.Get("/api/v1/hardware");
    REQUIRE(list);
    CHECK(nlohmann::json::parse(list->body)["data"]["devices"].empty());
}

// ───────────────── GET /api/v1/hardware-ci: the collation read gate (#7730) ─────────────────

// Kills: a bulk page served while the collation gate is not Trusted (duplicate and ghost rows
// served as truth), a refusal that still asks the store, a refusal that is not the retryable 503
// with the documented hint, and a refusal that is not audited as a failure.
TEST_CASE("route: GET /api/v1/hardware-ci is refused with a retryable 503 while the collation gate is not Trusted",
          "[hardware][route][rest][ci_page][collation_gate]") {
    for (const auto refused : {pg::CollationGate::Mismatch, pg::CollationGate::Unproven}) {
        HwHarness h;
        seed_ci(h, {"a", "b"});
        h.ci_gate.store(refused);
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "60");
        CHECK(res->get_header_value("Cache-Control") != "no-store"); // nothing served
        const auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK_FALSE(body.contains("data"));
        CHECK(body["error"]["code"] == 503);
        CHECK(body["error"]["retry_after_ms"] == 60000);
        const std::string msg = body["error"]["message"].get<std::string>();
        CHECK(contains(msg, "collation version"));
        CHECK(contains(msg, "server-admin.md"));
        CHECK(body["error"]["remediation"].get<std::string>().find("restart the walk from the first page") != std::string::npos);
        CHECK_FALSE(contains(res->body, "SN-a")); // no record body leaked
        CHECK(h.ci_store.reads == 0);             // no store round-trip
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|failure|Inventory|fleet");
        CHECK(h.audit_details[0] == "hardware CI records (REST) state=collation ordering unverified");
        CHECK(res->get_header_value("Sec-Audit-Failed").empty()); // the row persisted
    }
}

TEST_CASE("route: GET /api/v1/hardware-ci refusal is marked Sec-Audit-Failed when its audit row fails",
          "[hardware][route][rest][ci_page][collation_gate][security]") {
    HwHarness h;
    seed_ci(h, {"a"});
    h.ci_gate.store(pg::CollationGate::Mismatch);
    h.audit_should_fail = true;
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 503); // the refusal stands
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.ci_store.reads == 0);
}

TEST_CASE("route: GET /api/v1/hardware-ci serves under a Trusted gate and answers again once it clears",
          "[hardware][route][rest][ci_page][collation_gate]") {
    HwHarness h;
    seed_ci(h, {"a", "b"});
    h.ci_gate.store(pg::CollationGate::Mismatch);
    CHECK(h.sink.Get("/api/v1/hardware-ci")->status == 503);
    h.ci_gate.store(pg::CollationGate::Trusted);
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(ci_page_ids(nlohmann::json::parse(res->body)) == std::vector<std::string>{"a", "b"});
}

// A Deps built without a gate serves (the documented null default); production wiring is pinned
// lexically (test_hw_ci_detail_wiring_lexical.cpp).
TEST_CASE("route: GET /api/v1/hardware-ci with no gate wired serves",
          "[hardware][route][rest][ci_page][collation_gate]") {
    HwHarness h(false, false, false, kContainmentUi, nullptr, false, /*unwire_ci_gate_ctor=*/true);
    seed_ci(h, {"a"});
    h.ci_gate.store(pg::CollationGate::Mismatch); // not wired, so never consulted
    auto res = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(res);
    CHECK(res->status == 200);
}

// An argument refusal needs no read and keeps its own answer under a refusing gate.
TEST_CASE("route: GET /api/v1/hardware-ci keeps a 400 for a malformed cursor while the gate refuses",
          "[hardware][route][rest][ci_page][collation_gate]") {
    HwHarness h;
    seed_ci(h, {"a"});
    h.ci_gate.store(pg::CollationGate::Mismatch);
    auto res = h.sink.Get("/api/v1/hardware-ci?cursor=garbage");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.ci_store.reads == 0);
}

// ───────────────────── GET /api/v1/hardware-ci: the changed_since delta pull ─────────────────────

namespace {

// A row whose content last changed at `changed_at` (the fake store filters on it, as the SQL does).
void seed_ci_changed(HwHarness& h, const char* id, std::int64_t changed_at) {
    auto r = yuzu::server::test::make_ci_record(id);
    r.changed_at = changed_at;
    h.ci_store.add(std::move(r));
}

// The current server clock, for a value that is valid now (the parser refuses a future one).
std::int64_t delta_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

// Kills: a delta that returns every row (the filter not plumbed into the store query), one that
// drops the boundary row (> instead of >=), a row without changed_at, and a page without the
// watermark the next pull needs.
TEST_CASE("route: GET /api/v1/hardware-ci changed_since returns exactly the rows at or after it, each with "
          "changed_at, and the first response carries next_changed_since",
          "[hardware][route][rest][ci_page][changed_since]") {
    HwHarness h;
    const std::int64_t t = delta_now() - 1000;
    seed_ci_changed(h, "d-old", t - 1);
    seed_ci_changed(h, "d-edge", t); // exactly at the value: delivered again (at-least-once)
    seed_ci_changed(h, "d-new", t + 500);

    auto full = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(full);
    REQUIRE(full->status == 200);
    const auto fb = nlohmann::json::parse(full->body);
    CHECK(ci_page_ids(fb) == std::vector<std::string>{"d-edge", "d-new", "d-old"});
    CHECK(fb["data"]["next_changed_since"] == HwHarness::kWatermark);
    CHECK(fb["data"]["devices"][1]["changed_at"] == t + 500); // d-new, row level
    CHECK(h.ci_store.queries.back().changed_since == std::nullopt); // no filter: nothing narrowed

    auto delta = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(t));
    REQUIRE(delta);
    REQUIRE(delta->status == 200);
    const auto db = nlohmann::json::parse(delta->body);
    CHECK(ci_page_ids(db) == std::vector<std::string>{"d-edge", "d-new"}); // d-old excluded
    CHECK(db["data"]["next_changed_since"] == HwHarness::kWatermark);
    REQUIRE(h.ci_store.queries.back().changed_since.has_value());
    CHECK(*h.ci_store.queries.back().changed_since == t);
    CHECK(db["data"]["devices"][0]["changed_at"] == t);
    // the watermark is read on every first response (no cursor), the empty page of a delta included
    auto none = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(delta_now()));
    REQUIRE(none);
    REQUIRE(none->status == 200);
    const auto nb = nlohmann::json::parse(none->body);
    CHECK(nb["data"]["devices"].empty());
    CHECK(nb["data"]["next_changed_since"] == HwHarness::kWatermark);
    CHECK(h.ci_watermark_calls == 3);
}

// A delta read is audited exactly like a full one: one fail-closed row per page.
TEST_CASE("route: GET /api/v1/hardware-ci changed_since page is audited like a full page and fails closed",
          "[hardware][route][rest][ci_page][changed_since][security][delta_audit]") {
    HwHarness h;
    const std::int64_t t = delta_now() - 100;
    seed_ci_changed(h, "withheld-dev", t);
    auto ok = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(t));
    REQUIRE(ok);
    CHECK(ok->status == 200);
    REQUIRE(h.audit_full.size() == 1);
    CHECK(h.audit_full[0] == "inventory.devices.ci|success|Inventory|fleet");
    // a delta page ends its detail with the marker ...
    CHECK(h.audit_details[0] == "hardware CI records (REST): rows=1 scope=fleet delta=1");
    // ... and a full page from the same harness never carries it
    auto full = h.sink.Get("/api/v1/hardware-ci");
    REQUIRE(full);
    CHECK(full->status == 200);
    REQUIRE(h.audit_details.size() == 2);
    CHECK(h.audit_details[1] == "hardware CI records (REST): rows=1 scope=fleet");
    CHECK(h.audit_details[1].find("delta") == std::string::npos);
    h.audit_full.resize(1);
    h.audit_details.resize(1);

    h.audit_should_fail = true;
    auto bad = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(t));
    REQUIRE(bad);
    CHECK(bad->status == 503);
    CHECK(bad->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(contains(bad->body, "withheld-dev")); // withheld, not served. Not "d-1": a correlation id `req-<hex>-<seq>` can contain it
}

// Kills: a malformed delta filter read as "no filter" (a silent full read), and a future-dated one
// read as "nothing changed".
TEST_CASE("route: GET /api/v1/hardware-ci refuses a malformed, negative or future changed_since with 400",
          "[hardware][route][rest][ci_page][changed_since]") {
    HwHarness h;
    seed_ci_changed(h, "d-1", delta_now());
    // (whitespace spellings are pinned on the pure parser: a URL layer may trim them before the route)
    for (const char* bad : {"abc", "-1", "-0", "1.5", "1e3", "0x10", "5abc", "99999999999999999999999",
                            "9223372036854775808"}) {
        INFO(bad);
        auto res = h.sink.Get(std::string("/api/v1/hardware-ci?changed_since=") + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK_FALSE(body.contains("data"));
        CHECK(body["error"]["message"] ==
              "invalid changed_since (expected epoch seconds as a non-negative integer)");
        if (std::string_view(bad).size() >= 4)
            CHECK_FALSE(contains(res->body, bad)); // the value is never echoed
    }
    auto future = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(delta_now() + 3600));
    REQUIRE(future);
    CHECK(future->status == 400);
    CHECK(nlohmann::json::parse(future->body)["error"]["message"] ==
          "invalid changed_since (it is in the future, or this server's clock is behind the database clock)");
    CHECK(h.ci_store.reads == 0);        // refused before any read
    CHECK(h.audit_full.empty());         // like a malformed limit: no row, nothing was served
    // an empty value is "not given", like limit and cursor
    auto empty = h.sink.Get("/api/v1/hardware-ci?changed_since=");
    REQUIRE(empty);
    CHECK(empty->status == 200);
    CHECK(h.ci_store.queries.back().changed_since == std::nullopt);
    // 0 is a value (the full read, spelled as a delta)
    auto zero = h.sink.Get("/api/v1/hardware-ci?changed_since=0");
    REQUIRE(zero);
    CHECK(zero->status == 200);
    REQUIRE(h.ci_store.queries.back().changed_since.has_value());
    CHECK(*h.ci_store.queries.back().changed_since == 0);
}

// Kills: a cursor from one walk resuming under another filter (rows skipped or doubled), and the
// no-filter cursor of today stopping to decode.
TEST_CASE("route: GET /api/v1/hardware-ci binds the cursor to changed_since",
          "[hardware][route][rest][ci_page][changed_since]") {
    HwHarness h;
    const std::int64_t t = delta_now() - 100;
    for (const char* id : {"a", "b", "c"})
        seed_ci_changed(h, id, t);
    auto plain = h.sink.Get("/api/v1/hardware-ci?limit=1");
    auto delta = h.sink.Get("/api/v1/hardware-ci?limit=1&changed_since=" + std::to_string(t));
    REQUIRE(plain);
    REQUIRE(delta);
    const std::string plain_cursor = nlohmann::json::parse(plain->body)["data"]["next_cursor"];
    const std::string delta_cursor = nlohmann::json::parse(delta->body)["data"]["next_cursor"];
    REQUIRE_FALSE(plain_cursor.empty());
    REQUIRE_FALSE(delta_cursor.empty());
    CHECK(plain_cursor != delta_cursor);
    const std::string msg = "invalid cursor; restart from the first page";
    // each resumes under its own filter
    CHECK(h.sink.Get("/api/v1/hardware-ci?limit=1&cursor=" + plain_cursor)->status == 200);
    CHECK(h.sink.Get("/api/v1/hardware-ci?limit=1&changed_since=" + std::to_string(t) + "&cursor=" + delta_cursor)
              ->status == 200);
    h.ci_store.reads = 0;
    for (const std::string& url :
         {"/api/v1/hardware-ci?cursor=" + delta_cursor,                                   // no filter
          "/api/v1/hardware-ci?changed_since=" + std::to_string(t) + "&cursor=" + plain_cursor, // added
          "/api/v1/hardware-ci?changed_since=" + std::to_string(t + 1) + "&cursor=" + delta_cursor}) { // changed
        INFO(url);
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] == msg);
    }
    CHECK(h.ci_store.reads == 0);
}

// Kills: a scope-confined caller getting a delta (the page would look complete and silently omit a
// device that ENTERED its scope), a refusal that names a device or a count, a refusal that is
// retryable, one that varies with the cursor or a named device, and a refusal that reads the store.
TEST_CASE("route: GET /api/v1/hardware-ci changed_since from a scope-confined caller is a terminal 400, no read",
          "[hardware][route][rest][ci_page][changed_since][security]") {
    const std::int64_t t = delta_now() - 100;
    const std::string delta = "?changed_since=" + std::to_string(t);
    const std::string msg =
        "changed_since needs a credential with global read; a scope-confined credential cannot use a "
        "delta pull";
    struct Case {
        const char* name;
        authz::VisibleSet scope;
    };
    // A group-scoped caller and a service-scoped token both reach the route as an ENGAGED scope
    // (`require_fleet_read` resolves a service-scoped session to `meet(mgmt, tag set)`, engaged
    // even when the management axis is TOP: test_authz_gates.cpp "AdmitAll x service S => scoped to
    // S"); the route cannot tell them apart and refuses both identically. An empty engaged set (a
    // scope holding no device) and one over the push-down ceiling are refused the same way.
    for (const Case& c : {Case{"group-scoped", authz::VisibleSet{std::unordered_set<std::string>{"in-a", "in-d"}}},
                          Case{"service-scoped", authz::VisibleSet{std::unordered_set<std::string>{"in-a"}}},
                          Case{"engaged-empty", authz::deny_all()},
                          Case{"over the ceiling", ci_scope_of_size({"in-a"}, 10001)}}) {
        INFO(c.name);
        HwHarness h;
        seed_ci_changed(h, "in-a", t);
        seed_ci_changed(h, "out-b", t);
        seed_ci_changed(h, "in-d", t);
        h.scope = c.scope;
        for (const std::string& url : {"/api/v1/hardware-ci" + delta, "/api/v1/hardware-ci" + delta + "&limit=1",
                                       "/api/v1/hardware-ci" + delta + "&agent_id=in-a",
                                       "/api/v1/hardware-ci" + delta + "&agent_id=out-b", // outside the scope
                                       "/api/v1/hardware-ci" + delta + "&agent_id=ghost",
                                       "/api/v1/hardware-ci" + delta + "&cursor=garbage"}) {
            INFO(url);
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->has_header("X-Correlation-Id"));
            CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
            const auto body = nlohmann::json::parse(res->body, nullptr, false);
            REQUIRE_FALSE(body.is_discarded());
            CHECK_FALSE(body.contains("data"));
            CHECK(body["error"]["message"] == msg);
            CHECK(body["error"]["retry_after_ms"].is_null()); // terminal: not retryable
            CHECK(body["error"]["remediation"] ==
                  "use a credential holding a fleet-wide Inventory:Read grant (a management-group or "
                  "service-scoped token cannot), or omit changed_since and walk the full set");
            // no device, no count, no scope detail
            for (const char* leak : {"in-a", "out-b", "in-d", "ghost", "pad-", "10000", "authority_scoped"})
                CHECK_FALSE(contains(res->body, leak));
        }
        CHECK(h.ci_store.reads == 0);
        CHECK(h.ci_watermark_calls == 0);
        // one `denied` domain row per refusal, no count and no device
        REQUIRE_FALSE(h.audit_full.empty());
        for (std::size_t i = 0; i < h.audit_full.size(); ++i) {
            CHECK(h.audit_full[i].starts_with("inventory.devices.ci|denied|"));
            CHECK(h.audit_details[i] == "hardware CI records (REST) state=changed_since needs global read");
        }
    }
}

// The refusal is best effort like the scope-too-wide one: a row that does not persist marks the
// answer Sec-Audit-Failed but the 400 stands.
TEST_CASE("route: GET /api/v1/hardware-ci changed_since refusal stands, marked Sec-Audit-Failed, when its audit row fails",
          "[hardware][route][rest][ci_page][changed_since][security]") {
    HwHarness h;
    seed_ci_changed(h, "in-a", delta_now());
    h.scope = std::unordered_set<std::string>{"in-a"};
    h.audit_should_fail = true;
    auto res = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(delta_now() - 5));
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
}

// Kills: the refusal reaching a scoped caller who does NOT send the filter, and the full read of a
// global caller changing (no filter = exactly today's behaviour).
TEST_CASE("route: GET /api/v1/hardware-ci a scoped caller without changed_since reads as before; a global caller "
          "with it is served",
          "[hardware][route][rest][ci_page][changed_since]") {
    const std::int64_t t = delta_now() - 100;
    {
        HwHarness h;
        seed_ci_changed(h, "in-a", t - 50);
        seed_ci_changed(h, "out-b", t);
        h.scope = std::unordered_set<std::string>{"in-a"};
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(ci_page_ids(body) == std::vector<std::string>{"in-a"});
        CHECK(body["data"]["scope_basis"] == "authority_scoped");
        CHECK(body["data"]["next_changed_since"] == HwHarness::kWatermark);
        REQUIRE(h.ci_store.queries.back().agent_ids.has_value());
        CHECK_FALSE(h.ci_store.queries.back().changed_since.has_value());
    }
    {
        // scope == nullopt: a global-read caller (RBAC global grant, an elevated session, an engine
        // principal with the grant, and every non-engine caller while RBAC is off all resolve to TOP)
        HwHarness h;
        seed_ci_changed(h, "in-a", t - 50);
        seed_ci_changed(h, "out-b", t);
        auto res = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(t - 10));
        REQUIRE(res);
        CHECK(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(ci_page_ids(body) == std::vector<std::string>{"out-b"});
        CHECK_FALSE(body["data"].contains("scope_basis"));
        // a global caller may also narrow a point read with it
        auto named = h.sink.Get("/api/v1/hardware-ci?agent_id=in-a&changed_since=" + std::to_string(t - 10));
        REQUIRE(named);
        CHECK(named->status == 200);
        CHECK(nlohmann::json::parse(named->body)["data"]["devices"].empty());
    }
}

// Kills: serving a page without the watermark when its source fails or is unwired (the client
// would keep a stale or missing value and quietly miss changes), and a guessed value.
TEST_CASE("route: GET /api/v1/hardware-ci answers 503 when the watermark cannot be read, never a page without it",
          "[hardware][route][rest][ci_page][changed_since][security]") {
    SECTION("the provider fails") {
        HwHarness h;
        seed_ci(h, {"a"});
        h.ci_watermark = std::nullopt;
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK_FALSE(body.contains("data"));
        CHECK(body["error"]["retry_after_ms"] == 5000);
        CHECK_FALSE(contains(res->body, "next_changed_since"));
        CHECK_FALSE(contains(res->body, "\"a\"")); // no row of the discarded page
        // the failure is audited as the store-unreadable row, not as a served page
        REQUIRE(h.audit_full.size() == 1);
        CHECK(h.audit_full[0] == "inventory.devices.ci|failure|Inventory|fleet");
        CHECK(h.audit_details[0] == "hardware CI records (REST) state=store unreadable");
    }
    SECTION("the provider is unwired") {
        HwHarness h(false, false, false, kContainmentUi, nullptr, false, false, /*unwire_ci_watermark_ctor=*/true);
        seed_ci(h, {"a"});
        auto res = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(contains(res->body, "next_changed_since"));
        // a point read and a cursor page take no watermark, so an unwired provider cannot 503 them
        auto named = h.sink.Get("/api/v1/hardware-ci?agent_id=a");
        REQUIRE(named);
        CHECK(named->status == 200);
        CHECK_FALSE(contains(named->body, "next_changed_since"));
    }
    SECTION("a failed provider cannot 503 a point read or a cursor page (first-response-only watermark)") {
        HwHarness h;
        seed_ci(h, {"a", "b", "c"});
        auto head = h.sink.Get("/api/v1/hardware-ci?limit=1");
        REQUIRE(head);
        REQUIRE(head->status == 200);
        const std::string cursor = nlohmann::json::parse(head->body)["data"]["next_cursor"];
        REQUIRE_FALSE(cursor.empty());
        h.ci_watermark = std::nullopt;
        const int calls = h.ci_watermark_calls;
        auto next = h.sink.Get("/api/v1/hardware-ci?limit=1&cursor=" + cursor);
        REQUIRE(next);
        CHECK(next->status == 200);
        auto named = h.sink.Get("/api/v1/hardware-ci?agent_id=a");
        REQUIRE(named);
        CHECK(named->status == 200);
        CHECK(h.ci_watermark_calls == calls); // neither read the watermark
        // the first page still fails closed
        auto first = h.sink.Get("/api/v1/hardware-ci");
        REQUIRE(first);
        CHECK(first->status == 503);
    }
}

// Kills (owner ruling 2026-11-24): a watermark on a cursor page or a point read (a client keeping the
// last page's value would silently miss changes), a missing one on a first page, and a second
// lease taken per page.
TEST_CASE("route: GET /api/v1/hardware-ci next_changed_since is on the first response only: key absent, not "
          "null or 0, on cursor pages and agent_id reads, with zero watermark reads",
          "[hardware][route][rest][ci_page][changed_since][watermark]") {
    HwHarness h;
    seed_ci(h, {"a", "b", "c"});
    // the first page: exactly one watermark read, the key present
    auto first = h.sink.Get("/api/v1/hardware-ci?limit=1");
    REQUIRE(first);
    REQUIRE(first->status == 200);
    const auto fb = nlohmann::json::parse(first->body);
    CHECK(h.ci_watermark_calls == 1);
    REQUIRE(fb["data"].contains("next_changed_since"));
    CHECK(fb["data"]["next_changed_since"] == HwHarness::kWatermark);
    std::string cursor = fb["data"]["next_cursor"];
    // every cursor page: no key at all, no read
    int pages = 0;
    while (!cursor.empty()) {
        auto res = h.sink.Get("/api/v1/hardware-ci?limit=1&cursor=" + cursor);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto body = nlohmann::json::parse(res->body);
        CHECK_FALSE(body["data"].contains("next_changed_since"));
        CHECK_FALSE(contains(res->body, "next_changed_since"));
        cursor = body["data"]["next_cursor"];
        ++pages;
    }
    CHECK(pages == 2);
    CHECK(h.ci_watermark_calls == 1);
    // a point read, with and without a filter: no key, no read
    for (const char* url : {"/api/v1/hardware-ci?agent_id=a", "/api/v1/hardware-ci?agent_id=ghost"}) {
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK_FALSE(contains(res->body, "next_changed_since"));
    }
    auto confirm = h.sink.Get("/api/v1/hardware-ci?agent_id=a&changed_since=" + std::to_string(delta_now() - 5));
    REQUIRE(confirm);
    CHECK(confirm->status == 200);
    CHECK_FALSE(contains(confirm->body, "next_changed_since"));
    CHECK(h.ci_watermark_calls == 1);
    // a delta's first page carries it again, and exactly one more read
    auto delta = h.sink.Get("/api/v1/hardware-ci?changed_since=" + std::to_string(delta_now() - 5));
    REQUIRE(delta);
    CHECK(nlohmann::json::parse(delta->body)["data"]["next_changed_since"] == HwHarness::kWatermark);
    CHECK(h.ci_watermark_calls == 2);
}

// The new fields count toward the byte bound: a page of worst-case rows is still cut at 4 MiB of
// ROW bytes, and the whole body stays within the row budget plus a few KB of framing.
TEST_CASE("route: GET /api/v1/hardware-ci rows with changed_at and the watermark stay within the byte bound",
          "[hardware][route][rest][ci_page][changed_since][bytes]") {
    HwHarness h;
    for (int i = 0; i < 30; ++i) {
        auto r = yuzu::server::test::make_worst_case_ci_record("w-" + std::to_string(100 + i));
        r.changed_at = 9'223'372'036'854'775'807LL; // the widest value: 19 digits
        h.ci_store.add(std::move(r));
    }
    auto res = h.sink.Get("/api/v1/hardware-ci?limit=1000");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["page_bytes_capped"] == true);
    CHECK_FALSE(body["data"]["next_cursor"].get<std::string>().empty());
    std::size_t rows_bytes = 0;
    for (const auto& d : body["data"]["devices"])
        rows_bytes += d.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).size();
    const std::size_t n = body["data"]["devices"].size();
    REQUIRE(n > 1);
    // the served rows plus their separators and brackets are within the budget (a page of more than
    // one row never exceeds it: only the first row is exempt), and the body is that plus framing
    CHECK(rows_bytes + (n - 1) + 2 <= hardware_ci_page::kRestRowBudgetBytes);
    CHECK(res->body.size() <= hardware_ci_page::kRestRowBudgetBytes + 4096);
    CHECK(body["data"]["devices"][0]["changed_at"] == 9'223'372'036'854'775'807LL);
}
