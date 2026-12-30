/// @file test_inventory_routes.cpp
/// Tests for the /software dashboard — the PURE renderers (data-in / HTML-out) and
/// the route wiring driven in-process through TestRouteSink (no httplib acceptor,
/// #438). Focus areas: the authoritative-read DEGRADE-≠-EMPTY contract (a nullopt
/// data arg → an "unavailable" banner, never a silent empty table), the "devices ›"
/// per-row management-group scope drop (+ omission audit, mirroring the REST
/// sibling), and the service-scoped-token blanket deny.

#include "authz_model.hpp"
#include "inventory_routes.hpp"
#include "software_catalogue_model.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <expected>
#include <initializer_list>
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

SoftwareCatalogRow cat_row(std::string n, std::string pub, std::int64_t dev, std::int64_t vers) {
    SoftwareCatalogRow r;
    r.name = std::move(n);
    r.publisher = std::move(pub);
    r.device_count = dev;
    r.version_count = vers;
    return r;
}

SoftwareFleetRow fleet_row(std::string agent, std::string name, std::string ver) {
    SoftwareFleetRow r;
    r.agent_id = std::move(agent);
    r.entry.name = std::move(name);
    r.entry.version = std::move(ver);
    return r;
}

} // namespace

// ───────────────────────── route wiring ────────────────────────────────────────

namespace {

struct InvHarness {
    // #1786: handlers capture `this` of `routes`, so `routes` outlives the sink that holds them.
    InventoryRoutes routes;
    yuzu::server::test::TestRouteSink sink;

    bool allow_fleet_read = true;    // Software fragments: the FleetReadFn gate
    authz::VisibleSet scope;         // nullopt = TOP (unfiltered); engaged = confined caller
    bool degrade = false;            // make every store provider return nullopt
    bool service_scoped = false;     // simulate a service-scoped API token session
    std::vector<SoftwareFleetRow> fleet_rows;
    std::vector<std::string> audits;          // "action|result"
    std::vector<std::string> audit_full;      // "action|result|target_type|target_id" (parity check)
    std::vector<std::string> audit_details;   // detail strings, parallel to `audits`

    // Software page fixtures. `titles` is served in (installs DESC, name) order and the fake
    // honours `after` and `limit` exactly like the store, so paging is exercised for real.
    std::vector<SoftwareCatalogRow> titles{cat_row("Chrome", "Google", 5, 2)};
    std::vector<SoftwareVersionCount> versions{{"1.0", 5, true}};
    std::unordered_map<std::string, std::string> hostnames;
    std::unordered_map<std::string, std::int64_t> last_synced;
    bool last_synced_degrade = false;
    bool meta_degrade = false; // only the rollup-meta read fails (every other provider answers)
    bool catalog_degrade = false; // only the catalogue rows read fails
    std::int64_t refreshed_at = 1000;
    int bump_refreshed_on_meta_call = 0; // 1-based: that meta read returns refreshed_at + 1
    std::vector<std::string> calls;      // provider order: "meta" | "catalog" | "totals" | ...
    std::optional<SoftwareCatalogQuery> last_catalog_query;
    std::optional<SoftwareVersionsQuery> last_versions_query;
    std::optional<SoftwareFleetQuery> last_fleet_query; // /software/devices
    std::vector<std::string> last_synced_ids;

    // Find software panel fixtures.
    std::vector<SoftwareComponentRow> component_rows;
    std::vector<std::string> distinct_versions;           // installs and components alike
    std::unordered_map<std::string, std::string> host_os; // the roster's OS strings
    SoftwareTotals app_totals{40, 12, 0};
    SoftwareTotals component_totals{9, 4, 1};
    bool totals_degrade = false;
    std::optional<SoftwareComponentQuery> last_component_query;
    std::optional<std::vector<std::string>> last_app_totals_versions;       // the set the totals read got
    std::optional<std::vector<std::string>> last_component_totals_versions; // nullopt = the rollup row
    software_catalogue::DevicesReader fleet_reader; // the fleet read the REST lookup is given
    software_list::TotalsReads totals_reads;        // the totals reads the REST lookup is given

    int count(const std::string& what) const {
        return static_cast<int>(std::ranges::count(calls, what));
    }

    // `wire_fleet_read` must be a constructor param: `register_routes` (below) runs once, here.
    explicit InvHarness(bool wire_fleet_read = true) {
        auto auth = [this](const httplib::Request&, httplib::Response&) {
            auth::Session s;
            if (service_scoped)
                s.token_scope_service = "printers";
            return std::optional<auth::Session>(s);
        };
        auto fleet_read = [this](const httplib::Request&, httplib::Response& res,
                                 const std::string&, const std::string&) -> authz::FleetReadGate {
            authz::FleetReadGate g;
            if (!allow_fleet_read) {
                res.status = 403;
                return g;
            }
            g.admitted = true;
            g.scope = scope;
            return g;
        };
        auto catalog = [this](const SoftwareCatalogQuery& q)
            -> std::optional<std::vector<SoftwareCatalogRow>> {
            calls.push_back("catalog");
            last_catalog_query = q;
            if (degrade || catalog_degrade)
                return std::nullopt;
            std::vector<SoftwareCatalogRow> out;
            for (const auto& r : titles) {
                if (q.after && !(r.device_count < q.after->installs ||
                                 (r.device_count == q.after->installs && r.name > q.after->name)))
                    continue;
                if (static_cast<int>(out.size()) == q.limit)
                    break;
                out.push_back(r);
            }
            return out;
        };
        auto catalog_meta = [this]() -> std::optional<CatalogRollupMeta> {
            calls.push_back("meta");
            if (degrade || meta_degrade)
                return std::nullopt;
            CatalogRollupMeta m{refreshed_at, 1, 5};
            if (bump_refreshed_on_meta_call == count("meta"))
                m.refreshed_at += 1;
            return m;
        };
        auto totals = [this](const SoftwareCatalogQuery&) -> std::optional<SoftwareCatalogTotals> {
            calls.push_back("totals");
            if (degrade)
                return std::nullopt;
            return SoftwareCatalogTotals{static_cast<std::int64_t>(titles.size()), 7};
        };
        auto versions_fn = [this](const SoftwareVersionsQuery& q)
            -> std::optional<std::vector<SoftwareVersionCount>> {
            last_versions_query = q;
            if (degrade)
                return std::nullopt;
            return versions;
        };
        auto fleet = [this](const SoftwareFleetQuery& q)
            -> std::optional<std::vector<SoftwareFleetRow>> {
            last_fleet_query = q;
            if (degrade)
                return std::nullopt;
            if (q.agent_ids && q.agent_ids->empty())
                return std::vector<SoftwareFleetRow>{}; // deny-all: the store returns empty, no SQL
            // Honours `after` and `limit` like the store (one title's fleet_rows, kept in agent_id order).
            std::vector<SoftwareFleetRow> out;
            std::int64_t skipped = 0;
            for (const auto& r : fleet_rows) {
                if (q.after && r.agent_id <= q.after->agent_id)
                    continue;
                if (q.agent_ids &&
                    std::ranges::find(*q.agent_ids, r.agent_id) == q.agent_ids->end())
                    continue;
                if (skipped < q.skip) { // rows to pass over after the anchor (the d2 cursor)
                    ++skipped;
                    continue;
                }
                if (static_cast<int>(out.size()) == q.limit)
                    break;
                out.push_back(r);
            }
            return out;
        };
        auto stale = [this]() -> std::optional<std::int64_t> {
            calls.push_back("stale");
            return degrade ? std::nullopt : std::optional<std::int64_t>(7);
        };
        auto connected = [this]() -> std::optional<std::int64_t> {
            calls.push_back("connected");
            return degrade ? std::nullopt : std::optional<std::int64_t>(9);
        };
        auto audit = [this](const httplib::Request&, const std::string& a, const std::string& r,
                            const std::string& tt, const std::string& tid,
                            const std::string& detail) {
            audits.push_back(a + "|" + r);
            audit_full.push_back(a + "|" + r + "|" + tt + "|" + tid);
            audit_details.push_back(detail);
            return true;
        };
        auto hostnames_fn = [this]() -> std::unordered_map<std::string, std::string> {
            calls.push_back("hostnames");
            return hostnames;
        };
        auto last_synced_fn = [this](const std::vector<std::string>& ids)
            -> std::optional<std::unordered_map<std::string, std::int64_t>> {
            last_synced_ids = ids;
            if (last_synced_degrade)
                return std::nullopt;
            return last_synced;
        };
        fleet_reader = fleet;
        totals_reads.catalog_meta = [this]() -> std::optional<CatalogRollupMeta> {
            calls.push_back("find_meta");
            if (degrade)
                return std::nullopt;
            return CatalogRollupMeta{refreshed_at, 1, 5};
        };
        totals_reads.component_meta = [this]() -> std::optional<ComponentRollupMeta> {
            calls.push_back("find_component_meta");
            if (degrade)
                return std::nullopt;
            return ComponentRollupMeta{refreshed_at};
        };
        totals_reads.title_totals = [this](std::string_view) -> std::optional<SoftwareTotals> {
            calls.push_back("find_title_totals");
            if (degrade || totals_degrade)
                return std::nullopt;
            return app_totals;
        };
        totals_reads.version_set_totals = [this](std::string_view, const std::vector<std::string>& set)
            -> std::optional<SoftwareTotals> {
            calls.push_back("find_version_totals");
            last_app_totals_versions = set;
            if (degrade || totals_degrade)
                return std::nullopt;
            return app_totals;
        };
        totals_reads.component_totals = [this](std::string_view, std::string_view,
                                               const std::optional<std::vector<std::string>>& set)
            -> std::optional<SoftwareTotals> {
            calls.push_back("find_component_totals");
            last_component_totals_versions = set;
            if (degrade || totals_degrade)
                return std::nullopt;
            return component_totals;
        };
        auto components_fn = [this](const SoftwareComponentQuery& q)
            -> std::optional<std::vector<SoftwareComponentRow>> {
            last_component_query = q;
            if (degrade)
                return std::nullopt;
            std::vector<SoftwareComponentRow> out;
            // Honours `after` and `limit` like the store (rows kept in agent_id order, one name).
            for (const auto& r : component_rows) {
                if (q.after && r.agent_id <= q.after->agent_id)
                    continue;
                if (q.agent_ids && std::ranges::find(*q.agent_ids, r.agent_id) == q.agent_ids->end())
                    continue;
                if (static_cast<int>(out.size()) == q.limit)
                    break;
                out.push_back(r);
            }
            return out;
        };
        auto install_versions_fn = [this](const std::string&, const std::optional<std::vector<std::string>>&)
            -> std::optional<std::vector<std::string>> {
            calls.push_back("install_versions");
            if (degrade)
                return std::nullopt;
            return distinct_versions;
        };
        auto component_versions_fn = [this](const std::string&, const std::string&,
                                            const std::optional<std::vector<std::string>>&)
            -> std::optional<std::vector<std::string>> {
            calls.push_back("component_versions");
            if (degrade)
                return std::nullopt;
            return distinct_versions;
        };
        auto host_os_fn = [this]() { return host_os; };
        InventoryRoutes::FleetReadFn fleet_read_fn = fleet_read;
        if (!wire_fleet_read)
            fleet_read_fn = InventoryRoutes::FleetReadFn{};
        routes.register_routes(sink, InventoryRoutes::Deps{.auth_fn = auth,
                                                           .fleet_read_fn = fleet_read_fn,
                                                           .catalog_fn = catalog,
                                                           .catalog_meta_fn = catalog_meta,
                                                           .totals_fn = totals,
                                                           .versions_fn = versions_fn,
                                                           .fleet_fn = fleet,
                                                           .stale_fn = stale,
                                                           .connected_fn = connected,
                                                           .hostnames_fn = hostnames_fn,
                                                           .last_synced_fn = last_synced_fn,
                                                           .audit_fn = audit,
                                                           .components_fn = components_fn,
                                                           .install_versions_fn = install_versions_fn,
                                                           .component_versions_fn = component_versions_fn,
                                                           .totals_reads = totals_reads,
                                                           .host_os_fn = host_os_fn});
    }

    bool audited(const std::string& what) const {
        return std::ranges::find(audits, what) != audits.end();
    }
};

} // namespace

TEST_CASE("route: the retired /fragments/inventory devices/device/find/find/results paths are "
          "unregistered; /inventory still redirects to /hardware",
          "[inventory][route]") {
    InvHarness h;
    for (const char* path : {"/fragments/inventory/devices", "/fragments/inventory/device",
                             "/fragments/inventory/find", "/fragments/inventory/find/results"})
        REQUIRE_FALSE(h.sink.Get(path));

    auto r = h.sink.Get("/inventory");
    REQUIRE(r);
    REQUIRE(r->status == 302);
    REQUIRE(r->get_header_value("Location") == "/hardware");
}

// ───────────────────── Software page routes (M.9) ──────────────────────────────

namespace {

namespace swc = yuzu::server::software_catalogue;

std::string decode_amp(std::string s) {
    for (auto p = s.find("&amp;"); p != std::string::npos; p = s.find("&amp;", p + 1))
        s.replace(p, 5, "&");
    return s;
}

/// The Load-more sentinel's request path, pulled out of a fragment body.
std::string next_url(const std::string& body, const std::string& act = "more") {
    const std::string key = "data-act=\"" + act + "\" hx-get=\"";
    const auto p = body.find(key);
    REQUIRE(p != std::string::npos);
    const auto s = p + key.size();
    return decode_amp(body.substr(s, body.find('"', s) - s));
}

std::vector<SoftwareCatalogRow> many_titles(int n) {
    std::vector<SoftwareCatalogRow> v;
    for (int i = 0; i < n; ++i) {
        char name[16];
        std::snprintf(name, sizeof(name), "t%04d", i);
        v.push_back(cat_row(name, "P", 1000 - i, 1));
    }
    return v;
}

std::string dev_id(int i) { // a000, a001, ... (agent_id order == numeric order)
    char id[8];
    std::snprintf(id, sizeof(id), "a%03d", i);
    return id;
}

authz::VisibleSet ids(std::initializer_list<const char*> v) {
    authz::VisibleSet s{std::unordered_set<std::string>{}};
    for (const char* x : v)
        s->insert(x);
    return s;
}

const char* kSoftware = "/fragments/inventory/software";
const char* kVersions = "/fragments/inventory/software/versions";
const char* kDevices = "/fragments/inventory/software/devices";

} // namespace

TEST_CASE("software routes: the fleet-read gate is the sole gate", "[inventory][route]") {
    {
        InvHarness h;
        h.allow_fleet_read = false;
        for (const char* path : {kSoftware, kVersions, kDevices}) {
            auto res = h.sink.Get(std::string(path) + "?name=Chrome");
            REQUIRE(res);
            REQUIRE(res->status == 403);
            REQUIRE_FALSE(contains(res->body, "Chrome"));
        }
        REQUIRE_FALSE(h.last_catalog_query);
        REQUIRE_FALSE(h.last_versions_query);
        REQUIRE_FALSE(h.last_fleet_query);
        REQUIRE(h.audits.empty());
    }
    {
        InvHarness h(/*wire_fleet_read=*/false);
        for (const char* path : {kSoftware, kVersions, kDevices}) {
            auto res = h.sink.Get(std::string(path) + "?name=Chrome");
            REQUIRE(res);
            REQUIRE(res->status == 503);
        }
        REQUIRE_FALSE(h.last_catalog_query);
    }
}

TEST_CASE("software routes: a service-scoped token is denied on all three fragments",
          "[inventory][route]") {
    InvHarness h;
    h.service_scoped = true;
    const std::array<std::pair<const char*, const char*>, 3> cases{{
        {kSoftware, "inventory.software.catalog"},
        {kVersions, "inventory.software.versions"},
        {kDevices, "inventory.software.query"},
    }};
    for (const auto& [path, verb] : cases) {
        auto res = h.sink.Get(std::string(path) + "?name=Chrome");
        REQUIRE(res);
        REQUIRE(res->status == 403);
        REQUIRE_FALSE(contains(res->body, "\"permission\""));
        REQUIRE(h.audited(std::string(verb) + "|denied"));
    }
    REQUIRE(h.audit_full.front() == "inventory.software.catalog|denied|Inventory|fleet");
    REQUIRE_FALSE(h.last_catalog_query);
    REQUIRE_FALSE(h.last_versions_query);
    REQUIRE_FALSE(h.last_fleet_query);
}

TEST_CASE("software routes: catalogue renders and audits success", "[inventory][route]") {
    InvHarness h;
    auto res = h.sink.Get(kSoftware);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    REQUIRE(contains(res->body, "Chrome"));
    REQUIRE(contains(res->body, "id=\"sw-kpis\""));
    REQUIRE(h.audit_full.size() == 1);
    REQUIRE(h.audit_full[0] == "inventory.software.catalog|success|Inventory|fleet");
    REQUIRE(contains(h.audit_details[0], "titles=1 totals=1/7"));
    REQUIRE(h.count("connected") == 1);
    REQUIRE(h.count("stale") == 1);
    REQUIRE(h.count("hostnames") == 1); // the full page's type-ahead only
}

TEST_CASE("software routes: catalogue forwards the model's parse with a pinned page size",
          "[inventory][route]") {
    InvHarness h;
    const std::string qs = "?q=chrome&kind=app&ecosystem=brew&source=pkg_inventory.packages&"
                           "agent_id=a1&versions_min=3&limit=999";
    auto res = h.sink.Get(std::string(kSoftware) + qs);
    REQUIRE(res);
    REQUIRE(h.last_catalog_query);
    swc::Params p{{"q", "chrome"}, {"kind", "app"}, {"ecosystem", "brew"},
                  {"source", "pkg_inventory.packages"}, {"agent_id", "a1"},
                  {"versions_min", "3"}, {"limit", "999"}};
    auto model = swc::parse_catalogue_params(p);
    REQUIRE(model);
    const auto& got = *h.last_catalog_query;
    REQUIRE(got.q == model->query.q);
    REQUIRE(got.kind == model->query.kind);
    REQUIRE(got.ecosystem == model->query.ecosystem);
    REQUIRE(got.source == model->query.source);
    REQUIRE(got.agent_id == model->query.agent_id);
    REQUIRE(got.versions_min == model->query.versions_min);
    REQUIRE(got.limit == 100); // a fixed page size, whatever the caller asked
    REQUIRE(h.audit_full.back() == "inventory.software.catalog|success|Inventory|" +
                                       swc::audit_target(model->query));
}

TEST_CASE("software routes: a parse error is a 200 caveat with no read and no audit",
          "[inventory][route]") {
    InvHarness h;
    for (const char* qs : {"?versions_min=abc", "?kind=app&kind=pkg"}) {
        auto res = h.sink.Get(std::string(kSoftware) + qs);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        REQUIRE(contains(res->body, "inv-caveat"));
        REQUIRE_FALSE(contains(res->body, "<table"));
    }
    REQUIRE_FALSE(h.last_catalog_query);
    REQUIRE(h.audits.empty());
    auto v = h.sink.Get(std::string(kVersions) + "?versions=1");
    REQUIRE(v);
    REQUIRE(contains(v->body, "inv-caveat"));
    REQUIRE_FALSE(h.last_versions_query);
    REQUIRE(h.audits.empty());
}

TEST_CASE("software routes: confined caller is refused the fleet aggregate, audited",
          "[inventory][route]") {
    InvHarness h;
    h.scope = ids({"a1"});
    auto res = h.sink.Get(kSoftware);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    REQUIRE(contains(res->body, "cannot be narrowed to your management groups"));
    REQUIRE_FALSE(contains(res->body, "<table"));
    REQUIRE_FALSE(contains(res->body, "<div class=\"inv-kpi"));
    REQUIRE(h.audited("inventory.software.catalog|denied"));
    REQUIRE_FALSE(h.audited("inventory.software.catalog|success"));
    REQUIRE(h.calls.empty()); // nothing read at all
    // The versions fleet view is refused the same way.
    auto v = h.sink.Get(std::string(kVersions) + "?name=Chrome");
    REQUIRE(contains(v->body, "cannot be narrowed to your management groups"));
    REQUIRE_FALSE(h.last_versions_query);
    REQUIRE(h.audited("inventory.software.versions|denied"));
}

TEST_CASE("software routes: confined host view reads no fleet figures", "[inventory][route]") {
    InvHarness h;
    h.scope = ids({"a1"});
    h.hostnames = {{"a1", "WIN-1"}};
    h.titles = {cat_row("Chrome", "Google", 1, 2)};
    h.titles[0].newest_version = "9.9";
    auto res = h.sink.Get(std::string(kSoftware) + "?agent_id=a1");
    REQUIRE(res);
    REQUIRE(contains(res->body, "Chrome"));
    REQUIRE(h.last_catalog_query->agent_id == "a1");
    REQUIRE(h.count("meta") == 0);
    REQUIRE(h.count("stale") == 0);
    REQUIRE(h.count("connected") == 0);
    REQUIRE(h.count("hostnames") == 0);
    REQUIRE_FALSE(contains(res->body, "<div class=\"inv-kpi"));
    REQUIRE_FALSE(contains(res->body, "<datalist"));
    REQUIRE_FALSE(contains(res->body, "9.9")); // Newest in fleet is blanked
    REQUIRE(contains(res->body, "your management groups only"));
    // An out-of-scope device is refused and audited, never answered.
    auto out = h.sink.Get(std::string(kSoftware) + "?agent_id=a2");
    REQUIRE(contains(out->body, "This device is outside your management groups (or unknown)"));
    REQUIRE_FALSE(contains(out->body, "cannot be narrowed to your management groups"));
    REQUIRE(h.audited("inventory.software.catalog|denied"));
    auto vout = h.sink.Get(std::string(kVersions) + "?name=Chrome&agent_id=a2");
    REQUIRE(contains(vout->body, "This device is outside your management groups (or unknown)"));
}

TEST_CASE("software routes: an unfiltered caller gets the strip on the host view too",
          "[inventory][route]") {
    InvHarness h;
    h.hostnames = {{"a1", "WIN-1"}};
    auto res = h.sink.Get(std::string(kSoftware) + "?agent_id=a1");
    REQUIRE(res);
    REQUIRE(contains(res->body, "<div class=\"inv-kpi"));
    REQUIRE(contains(res->body, "value=\"WIN-1\"")); // the host box shows the name
    REQUIRE(contains(res->body, "host: WIN-1"));
    REQUIRE(h.count("hostnames") == 1);
    // A Results-mode refresh of the host view (every control's request) shows the name too.
    auto results = h.sink.Get(std::string(kSoftware) + "?results_only=1&agent_id=a1");
    REQUIRE(results);
    REQUIRE(contains(results->body, "host: WIN-1"));
    REQUIRE(h.count("hostnames") == 2);
    // The Load-more page never renders a host name, so it never reads the hostname map.
    auto more = h.sink.Get(std::string(kSoftware) + "?rows_only=1&agent_id=a1");
    REQUIRE(more);
    REQUIRE(more->body.rfind("<tr", 0) == 0);
    REQUIRE(h.count("hostnames") == 2);
}

TEST_CASE("software routes: a degraded rollup-meta read on the host view is a whole-page degrade",
          "[inventory][route]") {
    InvHarness h;
    h.meta_degrade = true; // the model skips the meta read on an unfiltered host view; the route reads it
    auto res = h.sink.Get(std::string(kSoftware) + "?agent_id=a1");
    REQUIRE(res);
    REQUIRE(contains(res->body, "Inventory store unavailable."));
    REQUIRE_FALSE(contains(res->body, "<table"));
    REQUIRE(h.audited("inventory.software.catalog|failure"));
    REQUIRE_FALSE(h.audited("inventory.software.catalog|success"));
}

TEST_CASE("software routes: the host type-ahead is sorted, capped at 1000 and skips unnamed hosts",
          "[inventory][route]") {
    InvHarness h;
    for (int i = 1001; i >= 0; --i) { // inserted out of order: the route sorts
        char name[16];
        std::snprintf(name, sizeof(name), "h%04d", i);
        h.hostnames["id" + std::to_string(i)] = name;
    }
    h.hostnames["emptyid"] = "";
    auto res = h.sink.Get(kSoftware);
    REQUIRE(res);
    std::size_t options = 0;
    for (auto p = res->body.find("<option value=\""); p != std::string::npos;
         p = res->body.find("<option value=\"", p + 1))
        ++options;
    REQUIRE(options == 1000);
    REQUIRE(contains(res->body, "<option value=\"h0000\""));
    REQUIRE(res->body.find("<option value=\"h0000\"") == res->body.find("<option value=\""));
    REQUIRE_FALSE(contains(res->body, "<option value=\"h1001\""));
    REQUIRE_FALSE(contains(res->body, "data-id=\"emptyid\""));
    // The cap is disclosed with the true named-host count (1002 named: h0000..h1001).
    REQUIRE(contains(res->body, "type-ahead lists the first 1,000 of 1,002 named hosts"));
    InvHarness few; // under the cap: no note
    few.hostnames = {{"id1", "alpha"}};
    REQUIRE_FALSE(contains(few.sink.Get(kSoftware)->body, "type-ahead lists"));
}

TEST_CASE("software routes: keyset paging walks the catalogue 100 at a time", "[inventory][route]") {
    InvHarness h;
    h.titles = many_titles(150);
    auto p1 = h.sink.Get(kSoftware);
    REQUIRE(p1);
    REQUIRE(contains(p1->body, "t0000"));
    REQUIRE(contains(p1->body, "t0099"));
    REQUIRE_FALSE(contains(p1->body, "t0100"));
    REQUIRE(h.last_catalog_query->limit == 100);
    const std::string url = next_url(p1->body);
    REQUIRE(contains(url, "rows_only=1&cursor="));
    REQUIRE(contains(url, "&shown=100"));
    auto p2 = h.sink.Get(url);
    REQUIRE(p2);
    REQUIRE(p2->body.rfind("<tr", 0) == 0);
    REQUIRE_FALSE(contains(p2->body, "<table"));
    REQUIRE(contains(p2->body, "t0100"));
    REQUIRE(contains(p2->body, "t0149"));
    REQUIRE_FALSE(contains(p2->body, "t0099"));
    REQUIRE(h.last_catalog_query->after);
    REQUIRE(h.last_catalog_query->after->name == "t0099");
    REQUIRE_FALSE(contains(p2->body, "data-act=\"more\"")); // a short page has no sentinel
    REQUIRE(contains(p2->body, "All 150 matching titles are loaded."));
    // Success is audited on EVERY call; the continuation is tagged.
    REQUIRE(h.audit_details.size() == 2);
    REQUIRE_FALSE(contains(h.audit_details[0], "page=continuation"));
    REQUIRE(contains(h.audit_details[1], "page=continuation"));
}

TEST_CASE("software routes: cursor order, refusal and the skew retry", "[inventory][route]") {
    {
        InvHarness h;
        h.titles = many_titles(150);
        auto p1 = h.sink.Get(kSoftware);
        const std::string url = next_url(p1->body);
        h.calls.clear();
        auto p2 = h.sink.Get(url);
        REQUIRE(p2);
        // meta is read BEFORE the rows on a cursor page.
        REQUIRE(h.calls.front() == "meta");
        REQUIRE(std::ranges::find(h.calls, "catalog") != h.calls.end());
    }
    {
        // The rollup was refreshed since the token was issued: caveat, rows never read.
        InvHarness h;
        h.titles = many_titles(150);
        const std::string url = next_url(h.sink.Get(kSoftware)->body);
        h.refreshed_at = 2000;
        h.calls.clear();
        h.audits.clear();
        auto p2 = h.sink.Get(url);
        REQUIRE(p2);
        REQUIRE(contains(p2->body, "refreshed since this page loaded"));
        REQUIRE(h.count("catalog") == 0);
        REQUIRE(h.audits.empty());
    }
    {
        // A token for a different filter set is refused the same way (no read, no audit).
        InvHarness h;
        h.titles = many_titles(150);
        std::string url = next_url(h.sink.Get(std::string(kSoftware) + "?q=t")->body);
        const auto qpos = url.find("&q=t");
        REQUIRE(qpos != std::string::npos);
        url.replace(qpos, 4, "&q=u");
        h.calls.clear();
        h.audits.clear();
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE(contains(res->body, "inv-caveat"));
        REQUIRE(h.count("catalog") == 0);
        REQUIRE(h.audits.empty());
    }
    {
        // The generation moves between the first meta read and the re-check: ONE retry.
        InvHarness h;
        h.bump_refreshed_on_meta_call = 2;
        auto res = h.sink.Get(kSoftware);
        REQUIRE(res);
        REQUIRE(contains(res->body, "Chrome"));
        REQUIRE(h.count("catalog") == 2);
        REQUIRE(h.count("totals") == 2);
    }
}

TEST_CASE("software routes: any degraded read is the retry banner with an audited failure",
          "[inventory][route]") {
    InvHarness h;
    h.degrade = true;
    auto res = h.sink.Get(kSoftware);
    REQUIRE(res);
    REQUIRE(res->status == 200); // htmx does not swap 4xx
    REQUIRE(contains(res->body, "Inventory store unavailable."));
    REQUIRE(contains(res->body, "data-act=\"retry\""));
    REQUIRE_FALSE(contains(res->body, "<table"));
    REQUIRE(h.audited("inventory.software.catalog|failure"));
    // The Retry button re-requests the page with the current filters, and does not claim a 503.
    REQUIRE(contains(res->body, "hx-get=\"/fragments/inventory/software\" hx-target"));
    REQUIRE_FALSE(contains(res->body, "(503)"));
    auto filtered = h.sink.Get(std::string(kSoftware) + "?kind=app");
    REQUIRE(contains(filtered->body, "data-act=\"retry\" "
                                     "hx-get=\"/fragments/inventory/software?kind=app\""));

    // ONE provider failing (the rows read; every other read answers) is the same degrade.
    InvHarness one;
    one.catalog_degrade = true;
    auto only = one.sink.Get(kSoftware);
    REQUIRE(only);
    REQUIRE(contains(only->body, "Inventory store unavailable."));
    REQUIRE_FALSE(contains(only->body, "<table"));
    REQUIRE(one.audited("inventory.software.catalog|failure"));
    REQUIRE_FALSE(one.audited("inventory.software.catalog|success"));

    // A Load-more continuation that degrades is a retry ROW, never a table.
    InvHarness more;
    more.degrade = true;
    auto row = more.sink.Get(std::string(kSoftware) + "?rows_only=1");
    REQUIRE(row);
    REQUIRE(row->body.rfind("<tr", 0) == 0);
    REQUIRE(contains(row->body, "inv-degrade"));
    REQUIRE_FALSE(contains(row->body, "<table"));
    REQUIRE(more.audited("inventory.software.catalog|failure"));
}

TEST_CASE("software routes: results_only and rows_only return their regions", "[inventory][route]") {
    InvHarness h;
    auto res = h.sink.Get(std::string(kSoftware) + "?results_only=1&kind=app");
    REQUIRE(res);
    REQUIRE(res->body.rfind("<div id=\"sw-results\"", 0) == 0);
    REQUIRE_FALSE(contains(res->body, "id=\"sw-q\""));
    REQUIRE(contains(res->body, "id=\"sw-sprawl\" "));
    REQUIRE(contains(res->body, "hx-swap-oob=\"true\""));
    REQUIRE(h.count("stale") == 0); // the coverage reads are for the full page only
    REQUIRE(h.count("connected") == 0);
    REQUIRE(h.count("hostnames") == 0);
    auto rows = h.sink.Get(std::string(kSoftware) + "?rows_only=1");
    REQUIRE(rows);
    REQUIRE(rows->body.rfind("<tr", 0) == 0);
}

TEST_CASE("software routes: versions drill", "[inventory][route]") {
    InvHarness h;
    auto res = h.sink.Get(std::string(kVersions) + "?name=Chrome&kind=app&ecosystem=brew&"
                                                     "source=s&agent_id=");
    REQUIRE(res);
    REQUIRE(contains(res->body, "installs per version"));
    REQUIRE(h.last_versions_query->name == "Chrome");
    REQUIRE(h.last_versions_query->kind == "app");
    REQUIRE(h.last_versions_query->ecosystem == "brew");
    REQUIRE(h.last_versions_query->source == "s");
    REQUIRE(h.last_versions_query->limit == 200);
    REQUIRE(h.audit_full.back() == "inventory.software.versions|success|Inventory|" +
                                       swc::audit_target(*h.last_versions_query));
    REQUIRE(contains(h.audit_details.back(), "versions=1"));
    // A read that returns exactly its limit may have more rows: the fragment says so.
    const auto vers_of = [](int n) {
        std::vector<SoftwareVersionCount> v;
        for (int i = 0; i < n; ++i)
            v.push_back({"v" + std::to_string(i), 1000 - i, false});
        return v;
    };
    InvHarness full_read;
    full_read.versions = vers_of(200);
    REQUIRE(contains(full_read.sink.Get(std::string(kVersions) + "?name=Chrome")->body,
                     "showing the 200 most-installed versions; this title may have more"));
    InvHarness short_read;
    short_read.versions = vers_of(199);
    REQUIRE_FALSE(contains(short_read.sink.Get(std::string(kVersions) + "?name=Chrome")->body,
                           "most-installed"));
    h.degrade = true;
    auto bad = h.sink.Get(std::string(kVersions) + "?name=Chrome");
    REQUIRE(contains(bad->body, "unavailable"));
    REQUIRE(h.audited("inventory.software.versions|failure"));
    // The unfiltered fleet drill reads the rollup, so before its first refresh it is `building`
    // (the shared read_versions seam), never an authoritative "No version data"; a filtered drill
    // reads no rollup and still answers.
    InvHarness building;
    building.refreshed_at = 0;
    auto early = building.sink.Get(std::string(kVersions) + "?name=Chrome");
    REQUIRE(early);
    REQUIRE(contains(early->body, "Catalogue is building"));
    REQUIRE_FALSE(contains(early->body, "No version data"));
    REQUIRE_FALSE(building.last_versions_query); // no rows were read
    REQUIRE(building.audits.back() == "inventory.software.versions|failure");
    REQUIRE(building.audit_details.back() == "building");
    REQUIRE(contains(building.sink.Get(std::string(kVersions) + "?name=Chrome&kind=app")->body,
                     "installs per version"));
    // Confined host view: admitted for an in-scope device, the newest mark is blanked.
    InvHarness c;
    c.scope = ids({"a1"});
    auto ok = c.sink.Get(std::string(kVersions) + "?name=Chrome&agent_id=a1");
    REQUIRE(contains(ok->body, "installs per version"));
    REQUIRE_FALSE(contains(ok->body, "newest in fleet"));
}

TEST_CASE("software routes: devices table scope arms", "[inventory][route]") {
    const auto rows = [] {
        return std::vector<SoftwareFleetRow>{fleet_row("a1", "Chrome", "1"),
                                             fleet_row("a2", "Chrome", "1"),
                                             fleet_row("a3", "Chrome", "1")};
    };
    const std::string url = std::string(kDevices) + "?name=Chrome&total=3";
    {   // TOP: nothing is pushed down, rows are complete, `of M` is available.
        InvHarness h;
        h.fleet_rows = rows();
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE_FALSE(h.last_fleet_query->agent_ids);
        REQUIRE(contains(res->body, "<b>3</b> devices run <b>Chrome</b>"));
        REQUIRE_FALSE(contains(res->body, "your management groups only"));
    }
    {   // Engaged scope within the push-down bound: the SQL carries the set.
        InvHarness h;
        h.scope = ids({"a1", "a3"});
        h.fleet_rows = rows();
        auto res = h.sink.Get(url);
        REQUIRE(h.last_fleet_query->agent_ids);
        std::set<std::string> got(h.last_fleet_query->agent_ids->begin(),
                                  h.last_fleet_query->agent_ids->end());
        REQUIRE(got == std::set<std::string>{"a1", "a3"});
        REQUIRE(contains(res->body, "/hardware/ci?id=a1"));
        REQUIRE(contains(res->body, "/hardware/ci?id=a3"));
        REQUIRE_FALSE(contains(res->body, "id=a2"));
        REQUIRE(contains(res->body, "your management groups only"));
        REQUIRE_FALSE(contains(res->body, "devices run <b>"));
    }
    {   // Present-empty (deny-all): an honest empty table, success audited with rows=0.
        InvHarness h;
        h.scope = authz::deny_all();
        h.fleet_rows = rows();
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE(contains(res->body, "No host matches."));
        REQUIRE(contains(h.audit_details.back(), "rows=0"));
    }
    {   // Wider than the push-down bound: the route filters itself and no out-of-scope ROW is
        // rendered, and the arms below pin that no cursor token names a row outside the scope.
        InvHarness h;
        authz::VisibleSet big{std::unordered_set<std::string>{}};
        for (std::size_t i = 0; i <= swc::kScopePushdownMaxIds; ++i)
            big->insert("syn" + std::to_string(i));
        big->insert("a1");
        h.scope = big;
        h.hostnames = {{"a2", "SECRET-HOST"}};
        h.fleet_rows = {fleet_row("a1", "Chrome", "1"), fleet_row("a2", "Chrome", "1")};
        auto res = h.sink.Get(url);
        REQUIRE(res);
        REQUIRE_FALSE(h.last_fleet_query->agent_ids); // not pushed down
        REQUIRE(contains(res->body, "id=a1"));
        REQUIRE_FALSE(contains(res->body, "a2"));
        REQUIRE_FALSE(contains(res->body, "SECRET-HOST"));
        REQUIRE(contains(res->body, "your management groups only"));
        REQUIRE(h.audited("inventory.software.query|denied")); // the post-filter drop is audited
        REQUIRE(h.audited("inventory.software.query|success"));
    }
    {   // A wide-scope page is REFILLED past a dropped row (bounded reads continue after the last
        // SCANNED row, in-process): a099 is dropped from the first read, a100 fills the page, and
        // the read ended exactly, so there is no sentinel and no token naming an out-of-scope row.
        InvHarness h;
        authz::VisibleSet big{std::unordered_set<std::string>{}};
        for (std::size_t i = 0; i <= swc::kScopePushdownMaxIds; ++i)
            big->insert("syn" + std::to_string(i));
        for (int i = 0; i < 99; ++i)
            big->insert(dev_id(i)); // a000..a098 in scope; a099 is not
        big->insert(dev_id(100));
        h.scope = big;
        for (int i = 0; i <= 100; ++i)
            h.fleet_rows.push_back(fleet_row(dev_id(i), "Chrome", "1"));
        auto p1 = h.sink.Get(url);
        REQUIRE(p1);
        REQUIRE_FALSE(h.last_fleet_query->agent_ids); // post-filter arm
        REQUIRE(contains(p1->body, "id=a098"));
        REQUIRE_FALSE(contains(p1->body, "id=a099"));
        REQUIRE(contains(p1->body, "id=a100"));
        REQUIRE_FALSE(contains(p1->body, "data-act=\"dmore\""));
    }
    {   // Four bounded reads, none in scope: the page is empty but NOT terminal. The cursor
        // re-anchors at the head with a skip count (never a dropped row's key); the next page
        // passes over the scanned rows in SQL and finds the in-scope row beyond them.
        InvHarness h;
        authz::VisibleSet big{std::unordered_set<std::string>{}};
        for (std::size_t i = 0; i <= swc::kScopePushdownMaxIds; ++i)
            big->insert("syn" + std::to_string(i));
        big->insert(dev_id(450)); // only a row beyond the four-read window is in scope
        h.scope = big;
        for (int i = 0; i <= 450; ++i)
            h.fleet_rows.push_back(fleet_row(dev_id(i), "Chrome", "1"));
        auto p1 = h.sink.Get(url);
        REQUIRE(p1);
        REQUIRE_FALSE(h.last_fleet_query->agent_ids); // post-filter arm
        REQUIRE_FALSE(contains(p1->body, "No host matches"));
        REQUIRE(contains(p1->body, "more may be in later pages"));
        REQUIRE(contains(p1->body, "data-act=\"dmore\""));
        REQUIRE_FALSE(contains(p1->body, "id=a0"));
        auto p2 = h.sink.Get(next_url(p1->body, "dmore"));
        REQUIRE(p2);
        REQUIRE_FALSE(h.last_fleet_query->after); // re-anchored at the head
        REQUIRE(h.last_fleet_query->skip == 400);
        REQUIRE(contains(p2->body, "id=a450"));
    }
    {   // An explicit agent_id outside the scope: nothing served, one denied row naming why.
        InvHarness h;
        h.scope = ids({"a1"});
        h.fleet_rows = {fleet_row("a2", "Chrome", "1")};
        auto res = h.sink.Get(std::string(kDevices) + "?name=Chrome&agent_id=a2");
        REQUIRE(res);
        REQUIRE(contains(res->body, "No host matches."));
        REQUIRE_FALSE(contains(res->body, "data-act=\"dmore\""));
        REQUIRE(std::ranges::count(h.audits, "inventory.software.query|denied") == 1);
        REQUIRE(h.audited("inventory.software.query|success"));
        for (std::size_t i = 0; i < h.audits.size(); ++i)
            if (h.audits[i] == "inventory.software.query|denied")
                REQUIRE(h.audit_details[i] == "scope: agent_id outside the caller's scope");
    }
}

TEST_CASE("software routes: devices parameters, cursor and audit", "[inventory][route]") {
    InvHarness h;
    h.fleet_rows = {fleet_row("a1", "Chrome", "1")};
    h.hostnames = {{"a1", "WIN-1"}};
    h.last_synced = {{"a1", 500}};
    auto res = h.sink.Get(std::string(kDevices) + "?name=Chrome&version=&kind=app&limit=5");
    REQUIRE(res);
    REQUIRE(h.last_fleet_query->version == std::optional<std::string>(""));
    REQUIRE(h.last_fleet_query->limit == 100);
    REQUIRE(h.last_fleet_query->kind == "app");
    REQUIRE(contains(res->body, ">WIN-1</a>"));
    REQUIRE(contains(res->body, "href=\"/hardware/ci?id=a1\""));
    REQUIRE(h.last_synced_ids == std::vector<std::string>{"a1"});
    REQUIRE(h.audit_full.back() ==
            "inventory.software.query|success|Inventory|" + swc::audit_target(*h.last_fleet_query));
    h.sink.Get(std::string(kDevices) + "?name=Chrome");
    REQUIRE_FALSE(h.last_fleet_query->version); // absent = any version
    // An unreadable bulk sync read dashes the cell (with its own tooltip) rather than inventing a time.
    h.last_synced_degrade = true;
    auto dash = h.sink.Get(std::string(kDevices) + "?name=Chrome");
    REQUIRE(contains(dash->body, "inv-tbl"));
    REQUIRE(contains(dash->body, "title=\"last sync time unavailable"));
    REQUIRE_FALSE(contains(dash->body, "ago"));
    // A bad cursor is a caveat, never a read.
    h.last_fleet_query.reset();
    h.audits.clear();
    auto bad = h.sink.Get(std::string(kDevices) + "?name=Chrome&cursor=garbage");
    REQUIRE(contains(bad->body, "inv-caveat"));
    REQUIRE_FALSE(h.last_fleet_query);
    REQUIRE(h.audits.empty());
    // An empty name reads nothing and audits nothing.
    auto none = h.sink.Get(std::string(kDevices) + "?name=");
    REQUIRE(contains(none->body, "inv-caveat"));
    REQUIRE_FALSE(h.last_fleet_query);
    REQUIRE(h.audits.empty());
    // Degrade: banner + audited failure.
    h.degrade = true;
    auto fail = h.sink.Get(std::string(kDevices) + "?name=Chrome");
    REQUIRE(contains(fail->body, "unavailable"));
    REQUIRE(h.audited("inventory.software.query|failure"));
}

TEST_CASE("software routes: devices paging follows the keyset and tags continuation audits",
          "[inventory][route]") {
    InvHarness h;
    for (int i = 0; i < 100; ++i) {
        char id[8];
        std::snprintf(id, sizeof(id), "a%03d", i);
        h.fleet_rows.push_back(fleet_row(id, "Chrome", "1"));
    }
    auto p1 = h.sink.Get(std::string(kDevices) + "?name=Chrome&total=250");
    REQUIRE(p1);
    const std::string url = next_url(p1->body, "dmore");
    REQUIRE(contains(url, "cursor="));
    REQUIRE(contains(url, "shown=100"));
    auto p2 = h.sink.Get(url);
    REQUIRE(p2);
    // The exact-multiple-of-100 case: the continuation is empty and final, so it appends nothing
    // (no "No host matches" beneath the hundred rows already on screen).
    REQUIRE(p2->body.empty());
    REQUIRE(h.last_fleet_query->after);
    REQUIRE(h.last_fleet_query->after->agent_id == "a099");
    REQUIRE(h.audit_details.size() == 2);
    REQUIRE(contains(h.audit_details[1], "page=continuation"));
}

TEST_CASE("software routes: a default-filter devices page issues the pre-SAM-17 cursor and the next page accepts it",
          "[inventory][route]") {
    // The devices fragment, the REST route and the MCP tool share one keyset model. SAM-17 moved
    // it onto a generic page reader and added filters; a default-filter request must keep the
    // exact fingerprint it always had, or every in-flight "Load more" cursor flips to a mismatch.
    InvHarness h;
    for (int i = 0; i < 100; ++i)
        h.fleet_rows.push_back(fleet_row(dev_id(i), "git", "1"));
    auto p1 = h.sink.Get(std::string(kDevices) + "?name=git&total=250");
    REQUIRE(p1);
    const std::string url = next_url(p1->body, "dmore");
    const auto at = url.find("cursor=");
    REQUIRE(at != std::string::npos);
    std::string cursor = url.substr(at + 7, url.find('&', at) - at - 7);
    for (auto p = cursor.find("%3A"); p != std::string::npos; p = cursor.find("%3A", p + 1))
        cursor.replace(p, 3, ":");
    // 5b6c14bc... is the fingerprint of name=git computed by the pre-SAM-17 algorithm (the same
    // golden test_software_list_model.cpp pins).
    CHECK(cursor.starts_with("d2:5b6c14bc7e221013:"));

    h.last_fleet_query.reset();
    auto p2 = h.sink.Get(url);
    REQUIRE(p2);
    CHECK_FALSE(contains(p2->body, "inv-caveat")); // accepted: no filter mismatch, no refusal
    REQUIRE(h.last_fleet_query);
    REQUIRE(h.last_fleet_query->after);
    CHECK(h.last_fleet_query->after->agent_id == "a099");
    // The query the fragment hands the store leaves every SAM-17 filter at its default.
    CHECK(h.last_fleet_query->match == NameMatch::kExact);
    CHECK(h.last_fleet_query->status.empty());
    CHECK_FALSE(h.last_fleet_query->versions.has_value());
}

TEST_CASE("software routes: a full devices page hands the last-synced read its distinct ids",
          "[inventory][route]") {
    InvHarness h;
    h.fleet_rows.push_back(fleet_row(dev_id(0), "Chrome", "1")); // a device on two sources: 2 rows
    h.fleet_rows.push_back(fleet_row(dev_id(0), "Chrome", "2"));
    h.fleet_rows.back().entry.source = "pkg_inventory.packages";
    for (int i = 1; i < 99; ++i)
        h.fleet_rows.push_back(fleet_row(dev_id(i), "Chrome", "1"));
    REQUIRE(h.fleet_rows.size() == 100); // a full page
    REQUIRE(h.sink.Get(std::string(kDevices) + "?name=Chrome"));
    std::vector<std::string> expect;
    for (int i = 0; i < 99; ++i)
        expect.push_back(dev_id(i));
    REQUIRE(h.last_synced_ids == expect);
}

TEST_CASE("software routes: device counts are distinct devices and hints are strict",
          "[inventory][route]") {
    InvHarness h;
    // One device carrying the title from two sources: two rows, ONE device.
    h.fleet_rows = {fleet_row("a1", "Chrome", "1"), fleet_row("a1", "Chrome", "2")};
    h.fleet_rows[1].entry.source = "pkg_inventory.packages";
    for (int i = 0; i < 98; ++i) // 100 rows = a full page, so a sentinel shows the running count
        h.fleet_rows.push_back(fleet_row("b" + std::to_string(i), "Chrome", "1"));
    auto res = h.sink.Get(std::string(kDevices) + "?name=Chrome&total=500&shown=7");
    REQUIRE(res);
    // 7 shown before + 99 distinct devices on this page (100 rows).
    REQUIRE(contains(res->body, "shown=106"));
    REQUIRE(contains(res->body, "106 of 500"));
    InvHarness g;
    g.fleet_rows = {fleet_row("a1", "Chrome", "1"), fleet_row("a1", "Chrome", "2")};
    auto one = g.sink.Get(std::string(kDevices) + "?name=Chrome&total=1");
    REQUIRE(contains(one->body, "<b>1</b> devices run"));
    // An absurd hint is dropped like a malformed one (never clamped, never overflowed): the
    // sentinel carries the page's own count.
    InvHarness big;
    for (int i = 0; i < 100; ++i)
        big.fleet_rows.push_back(fleet_row(dev_id(i), "Chrome", "1"));
    auto huge = big.sink.Get(std::string(kDevices) + "?name=Chrome&total=9223372036854775807&"
                                                       "shown=9223372036854775807");
    REQUIRE(huge);
    REQUIRE(contains(huge->body, "shown=100"));
    REQUIRE_FALSE(contains(huge->body, "9223372036854775807"));
    InvHarness cat;
    cat.titles = many_titles(150);
    auto crows = cat.sink.Get(std::string(kSoftware) + "?rows_only=1&shown=9223372036854775807");
    REQUIRE(crows);
    REQUIRE(contains(crows->body, "shown=100"));
    REQUIRE_FALSE(contains(crows->body, "9223372036854775807"));
    // Non-numeric / negative / exponent hints are ignored and never echoed.
    InvHarness b;
    b.fleet_rows = {fleet_row("a1", "Chrome", "1")};
    for (const char* hint : {"total=abc", "total=-1", "total=1e3", "shown=%3Cb%3E"}) {
        auto r = b.sink.Get(std::string(kDevices) + "?name=Chrome&" + hint);
        REQUIRE(r);
        REQUIRE_FALSE(contains(r->body, "1e3"));
        REQUIRE_FALSE(contains(r->body, "abc"));
        REQUIRE_FALSE(contains(r->body, "<b>-1</b>"));
    }
}

TEST_CASE("software routes: the shell carries the page script and /inventory redirects",
          "[inventory][route]") {
    InvHarness h;
    auto shell = h.sink.Get("/software");
    REQUIRE(shell);
    REQUIRE(contains(shell->body, "function swHost"));
    REQUIRE(contains(shell->body, "hx-get=\"/fragments/inventory/software\""));
    REQUIRE(contains(shell->body.substr(shell->body.rfind("function swHost")), "</body>"));
    // The route's active_key lights the Software sidebar item and ends the breadcrumb on it.
    REQUIRE(contains(shell->body, "<a class=\"shell-nav on\" href=\"/software\" aria-current=\"page\">"));
    REQUIRE(contains(shell->body, "<span class=\"shell-sep\">/</span><b>Software</b>"));
    auto redirect = h.sink.Get("/inventory");
    REQUIRE(redirect);
    REQUIRE(redirect->status == 302);
}

// #4644 (carried across the M.9 catalogue rewrite): `limit` is ONE base-10 integer. The
// software fragments no longer clamp it themselves (the page size is fixed), but a malformed
// value must still be refused by the shared model parser, not silently read as the default.
// The fragments answer 200 + caveat (htmx does not swap 4xx), with no store read.
TEST_CASE("software routes: a malformed limit is refused, not read as the default",
          "[inventory][route][numeric_params]") {
    InvHarness h;
    for (const char* bad : {"50abc", "0x10", "1e2", "99999999999999999999"}) {
        INFO("limit=" << bad);
        auto cat = h.sink.Get(std::string(kSoftware) + "?limit=" + bad);
        REQUIRE(cat);
        CHECK(cat->status == 200);
        CHECK(contains(cat->body, "inv-caveat"));
        CHECK(contains(cat->body, "invalid limit")); // the style block alone names inv-caveat
        auto dev = h.sink.Get(std::string(kDevices) + "?name=Chrome&limit=" + bad);
        REQUIRE(dev);
        CHECK(dev->status == 200);
        CHECK(contains(dev->body, "inv-caveat"));
        CHECK(contains(dev->body, "invalid limit")); // the style block alone names inv-caveat
        auto ver = h.sink.Get(std::string(kVersions) + "?name=Chrome&limit=" + bad);
        REQUIRE(ver);
        CHECK(ver->status == 200);
        CHECK(contains(ver->body, "inv-caveat"));
        CHECK(contains(ver->body, "invalid limit")); // the style block alone names inv-caveat
    }
    CHECK_FALSE(h.last_catalog_query.has_value());
    CHECK_FALSE(h.last_versions_query.has_value());
    CHECK_FALSE(h.last_fleet_query.has_value());
}

// Positive control for the refusal above: a well-formed `limit` is validated, then ignored (the
// fragments use a fixed page size), and an EMPTY `limit=` means the default, not a refusal. Both
// reach the store and render without the caveat, so the malformed case is not refused merely
// because every `limit` is.
TEST_CASE("software routes: a well-formed or empty limit reads the store without a caveat",
          "[inventory][route][numeric_params]") {
    for (const char* lim : {"50", ""}) {
        INFO("limit=" << lim);
        InvHarness h;
        auto cat = h.sink.Get(std::string(kSoftware) + "?limit=" + lim);
        REQUIRE(cat);
        CHECK(cat->status == 200);
        CHECK_FALSE(contains(cat->body, "invalid limit"));
        REQUIRE(h.last_catalog_query);
        CHECK(h.last_catalog_query->limit == 100); // fixed page size, whatever was asked
        auto ver = h.sink.Get(std::string(kVersions) + "?name=Chrome&limit=" + lim);
        REQUIRE(ver);
        CHECK(ver->status == 200);
        CHECK_FALSE(contains(ver->body, "invalid limit"));
        REQUIRE(h.last_versions_query);
        CHECK(h.last_versions_query->limit == 200);
        auto dev = h.sink.Get(std::string(kDevices) + "?name=Chrome&limit=" + lim);
        REQUIRE(dev);
        CHECK(dev->status == 200);
        CHECK_FALSE(contains(dev->body, "invalid limit"));
        CHECK(h.last_fleet_query.has_value());
    }
}

// ───────────────────── Find software (SAM-18) ──────────────────────────────────

namespace {

namespace swl = yuzu::server::software_list;

const char* kFind = "/fragments/inventory/software/find";

SoftwareFleetRow find_fleet_row(std::string agent, std::string ver) {
    auto r = fleet_row(std::move(agent), "ExampleApp", std::move(ver));
    r.facet_status = "full";
    r.entry.install_location = "C:\\Program Files\\ExampleApp";
    r.entry.install_type = "installer";
    r.last_confirmed_at = 900;
    return r;
}

SoftwareComponentRow find_component_row(std::string agent, std::string ver) {
    SoftwareComponentRow r;
    r.agent_id = std::move(agent);
    r.kind = "java";
    r.path_hash = r.agent_id;
    r.name = "log4j-core";
    r.version = std::move(ver);
    r.version_source = "pom.properties";
    r.path = "/opt/example/lib/log4j-core.jar";
    r.anchor_app = "/opt/example";
    r.facet_status = "full";
    r.last_confirmed_at = 900;
    return r;
}

/// The device ids of the table, in page order (the hostname link carries the agent id).
std::vector<std::string> table_agents(const std::string& body) {
    std::vector<std::string> out;
    const std::string key = "href=\"/hardware/ci?id=";
    for (auto p = body.find(key); p != std::string::npos; p = body.find(key, p + 1)) {
        const auto s = p + key.size();
        out.push_back(body.substr(s, body.find('"', s) - s));
    }
    return out;
}

} // namespace

TEST_CASE("find software: the fragment renders the REST lookup's rows (REST order within each "
          "version group) and its totals",
          "[inventory][route][find]") {
    InvHarness h;
    // Mixed versions: the page groups by version, newest first, so its order is not REST's.
    h.fleet_rows = {find_fleet_row("a001", "4.2.1"), find_fleet_row("a002", "4.1.0"),
                    find_fleet_row("a003", "4.2.1")};
    h.hostnames = {{"a001", "host-0001"}, {"a002", "host-0002"}, {"a003", "host-0003"}};
    h.last_synced = {{"a001", 100}, {"a002", 100}, {"a003", 100}};
    h.app_totals = SoftwareTotals{1284, 1207, 0};
    h.host_os = {{"a001", "windows"}, {"a002", "linux"}, {"a003", "darwin"}};

    auto r = h.sink.Get(std::string(kFind) + "?name=ExampleApp&kind=app");
    REQUIRE(r);
    REQUIRE(r->status == 200);

    // The REST handler's own calls with the same query.
    swl::Params rest_params;
    rest_params.emplace("name", "ExampleApp");
    auto parsed = swl::parse_list_params(rest_params);
    REQUIRE(parsed);
    parsed->base.query.limit = static_cast<int>(kSoftwareFindPageSize);
    const auto rest = swl::read_list_page(h.fleet_reader, *parsed, h.scope);
    REQUIRE(rest);
    std::vector<std::string> expect;
    for (const auto& row : rest->rows)
        expect.push_back(row.agent_id);
    CHECK(expect == std::vector<std::string>{"a001", "a002", "a003"});
    const auto got = table_agents(r->body);
    CHECK(std::ranges::is_permutation(got, expect)); // the same rows
    // Version groups, newest first (4.2.1, then 4.1.0); inside a group the REST order holds.
    CHECK(got == std::vector<std::string>{"a001", "a003", "a002"});
    REQUIRE(h.last_fleet_query);
    CHECK(h.last_fleet_query->name == "ExampleApp");
    CHECK(h.last_fleet_query->limit == kSoftwareFindPageSize);
    CHECK_FALSE(h.last_fleet_query->version.has_value()); // blank inputs are not parameters
    CHECK(contains(r->body, "host-0001"));
    // The row's own fields reach the body: install location and install type.
    CHECK(contains(r->body, ">C:\\Program Files\\ExampleApp</span>"));
    CHECK(contains(r->body, "<td class=\"inv-mono\">installer</td>"));
    CHECK(contains(r->body, "<span class=\"inv-pill lin\">Linux</span>"));
    CHECK(contains(r->body, "<span class=\"inv-pill mac\">macOS</span>"));

    // The card is the REST totals block for that query.
    const auto totals = swl::read_application_totals(h.totals_reads, parsed->base.query);
    REQUIRE(totals.status == swl::TotalsStatus::kServed);
    CHECK(totals.totals.devices == 1207);
    CHECK(contains(r->body, "<div class=\"h\">Devices</div><div class=\"big\">1,207</div>"));
    CHECK(contains(r->body, "<div class=\"h\">Installs</div><div class=\"big\">1,284</div>"));
    CHECK(h.audited("inventory.software.query|success"));
    CHECK_FALSE(h.audited("inventory.software.query|denied"));
}

TEST_CASE("find software: a service-scoped token is denied before any read", "[inventory][route][find]") {
    InvHarness h;
    h.service_scoped = true;
    h.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    auto r = h.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(r);
    CHECK(r->status == 403);
    CHECK_FALSE(h.last_fleet_query);
    CHECK_FALSE(h.last_component_query);
    CHECK(h.calls.empty());
    CHECK(h.audited("inventory.software.query|denied"));
    CHECK_FALSE(contains(r->body, "host-"));

    // A component search is denied under the components verb, as its REST twin; an unknown kind
    // (refused later, before any read) keeps the installs verb.
    InvHarness comp;
    comp.service_scoped = true;
    comp.component_rows = {find_component_row("a001", "2.14.1")};
    auto cr = comp.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java");
    REQUIRE(cr);
    CHECK(cr->status == 403);
    CHECK(comp.audited("inventory.components.view|denied"));
    CHECK_FALSE(comp.audited("inventory.software.query|denied"));
    CHECK_FALSE(comp.last_component_query);
    CHECK(comp.calls.empty());
    InvHarness odd;
    odd.service_scoped = true;
    auto orr = odd.sink.Get(std::string(kFind) + "?name=x&kind=native");
    REQUIRE(orr);
    CHECK(orr->status == 403);
    CHECK(odd.audited("inventory.software.query|denied"));
    CHECK_FALSE(odd.audited("inventory.components.view|denied"));

    // No fleet-read gate wired: 503, nothing read.
    InvHarness unwired(false);
    auto u = unwired.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(u);
    CHECK(u->status == 503);
    CHECK_FALSE(unwired.last_fleet_query);

    // A caller refused by the gate reads nothing.
    InvHarness refused;
    refused.allow_fleet_read = false;
    auto f = refused.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(f);
    CHECK(f->status == 403);
    CHECK_FALSE(refused.last_fleet_query);
}

TEST_CASE("find software: a degraded store renders the retry banner and audits failure",
          "[inventory][route][find]") {
    InvHarness h;
    h.degrade = true;
    auto r = h.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(contains(r->body, "Inventory store unavailable."));
    CHECK(contains(r->body, "data-act=\"retry\""));
    CHECK_FALSE(contains(r->body, "Nothing found"));
    CHECK_FALSE(contains(r->body, "<table"));
    CHECK(h.audited("inventory.software.query|failure"));
    CHECK_FALSE(h.audited("inventory.software.query|success"));

    // Retry re-asks the same lookup: each filter as the parsers read it (the first of a repeated
    // key), in the order every emitted URL carries them.
    InvHarness f;
    f.degrade = true;
    auto fr = f.sink.Get(std::string(kFind) +
                         "?name=ExampleApp&name=Other&kind=python&version=1.2&status=unconfirmed");
    REQUIRE(fr);
    CHECK(contains(fr->body, "find?name=ExampleApp&amp;kind=python&amp;version=1.2&amp;status="
                             "unconfirmed"));
    CHECK_FALSE(contains(fr->body, "Other"));

    // A degraded totals read, or a degraded last-poll read, is the same banner: never a table
    // without its count, never a blank last-synced column.
    InvHarness t;
    t.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    t.totals_degrade = true;
    auto tr = t.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(tr);
    CHECK(contains(tr->body, "Inventory store unavailable."));
    CHECK(t.audited("inventory.software.query|failure"));
    InvHarness s;
    s.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    s.last_synced_degrade = true;
    auto sr = s.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(sr);
    CHECK(contains(sr->body, "Inventory store unavailable."));
    CHECK_FALSE(contains(sr->body, "<table"));
}

TEST_CASE("find software: a bad cursor renders a caveat with status 200", "[inventory][route][find]") {
    InvHarness h;
    h.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    auto r = h.sink.Get(std::string(kFind) + "?name=ExampleApp&cursor=zzz");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(contains(r->body, "inv-caveat"));
    CHECK_FALSE(contains(r->body, "<table"));
    CHECK_FALSE(contains(r->body, "Nothing found"));
    // A Load-more request refused the same way answers inside its own row.
    CHECK(r->body.starts_with("<tr><td colspan=\"8\" class=\"fs-msg\">"));
    CHECK_FALSE(h.audited("inventory.software.query|success"));
}

TEST_CASE("find software: kind=java reads the components model with the kind pushed down",
          "[inventory][route][find]") {
    InvHarness h;
    h.component_rows = {find_component_row("a001", "2.14.1"), find_component_row("a002", "2.13.3")};
    h.hostnames = {{"a001", "host-0001"}, {"a002", "host-0002"}};
    h.component_totals = SoftwareTotals{214, 163, 4};
    auto r = h.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java");
    REQUIRE(r);
    REQUIRE(r->status == 200);
    REQUIRE(h.last_component_query);
    CHECK(h.last_component_query->kind == "java");
    CHECK(h.last_component_query->name == "log4j-core");
    CHECK(h.last_component_query->limit == kSoftwareFindPageSize);
    CHECK_FALSE(h.last_fleet_query); // the installs model is not read
    CHECK(h.count("find_component_totals") == 1);
    CHECK(contains(r->body, "<div class=\"h\">Components</div><div class=\"big\">214</div>"));
    CHECK(contains(r->body, "<div class=\"h\">Devices</div><div class=\"big\">163</div>"));
    CHECK(contains(r->body, "<div class=\"big\">4 devices</div>")); // unconfirmed, apart
    CHECK(contains(r->body, "pom.properties"));
    CHECK(contains(r->body, "Coverage."));
    CHECK(contains(r->body, "/api/v1/inventory/software/components?name=log4j-core&amp;kind=java"));

    // The same call REST makes for the same query.
    swl::Params rest_params;
    rest_params.emplace("name", "log4j-core");
    rest_params.emplace("kind", "java");
    auto parsed = swl::parse_components_params(rest_params);
    REQUIRE(parsed);
    const auto totals = swl::read_component_totals(h.totals_reads, parsed->query);
    REQUIRE(totals.status == swl::TotalsStatus::kServed);
    CHECK(totals.totals.devices == 163);

    // python and node push their own kind down; anything else is refused before a read.
    InvHarness py;
    (void)py.sink.Get(std::string(kFind) + "?name=requests&kind=python");
    REQUIRE(py.last_component_query);
    CHECK(py.last_component_query->kind == "python");
    InvHarness bad;
    auto b = bad.sink.Get(std::string(kFind) + "?name=x&kind=native");
    REQUIRE(b);
    CHECK(contains(b->body, "Unknown kind."));
    CHECK_FALSE(bad.last_fleet_query);
    CHECK_FALSE(bad.last_component_query);
    CHECK(bad.calls.empty());
}

TEST_CASE("find software: a row from a silent device renders unconfirmed on both models",
          "[inventory][route][find]") {
    for (const char* query : {"?name=ExampleApp&kind=app", "?name=log4j-core&kind=java"}) {
        CAPTURE(query);
        InvHarness h;
        h.fleet_rows = {find_fleet_row("a001", "4.2.1")};
        h.fleet_rows.front().device_stale = true;
        h.component_rows = {find_component_row("a001", "2.14.1")};
        h.component_rows.front().device_stale = true;
        auto r = h.sink.Get(std::string(kFind) + query);
        REQUIRE(r);
        CHECK(contains(r->body, ">unconfirmed</span>"));
        CHECK_FALSE(contains(r->body, ">current</span>"));
    }
}

TEST_CASE("find software: a confined caller gets rows on its devices and no fleet count",
          "[inventory][route][find]") {
    InvHarness h;
    h.scope = ids({"a001"});
    h.fleet_rows = {find_fleet_row("a001", "4.2.1"), find_fleet_row("a002", "4.2.1")};
    auto r = h.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(table_agents(r->body) == std::vector<std::string>{"a001"});
    CHECK(contains(r->body, "Fleet totals are not shown to an account scoped to management groups"));
    CHECK_FALSE(contains(r->body, "fs-cards"));
    CHECK(h.count("find_title_totals") == 0);
    CHECK(h.count("find_meta") == 0);
    REQUIRE(h.last_fleet_query);
    REQUIRE(h.last_fleet_query->agent_ids);
    CHECK(*h.last_fleet_query->agent_ids == std::vector<std::string>{"a001"});
}

TEST_CASE("find software: a scope wider than the push-down bound is post-filtered and audited "
          "denied beside success, under each model's verb",
          "[inventory][route][find]") {
    authz::VisibleSet big{std::unordered_set<std::string>{}};
    for (std::size_t i = 0; i <= swc::kScopePushdownMaxIds; ++i)
        big->insert("syn" + std::to_string(i));
    big->insert("a001");

    const auto dropped_row_audited = [](const InvHarness& h, const std::string& verb) {
        CHECK(std::ranges::count(h.audits, verb + "|denied") == 1);
        CHECK(h.audited(verb + "|success"));
        for (std::size_t i = 0; i < h.audits.size(); ++i)
            if (h.audits[i] == verb + "|denied")
                CHECK(contains(h.audit_details[i], "filtered 1 out-of-scope device"));
    };

    InvHarness a;
    a.scope = big;
    a.hostnames = {{"a001", "host-0001"}, {"a002", "SECRET-HOST"}};
    a.fleet_rows = {find_fleet_row("a001", "4.2.1"), find_fleet_row("a002", "4.2.1")};
    auto ar = a.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(ar);
    CHECK(ar->status == 200);
    REQUIRE(a.last_fleet_query);
    CHECK_FALSE(a.last_fleet_query->agent_ids); // the post-filter arm, not a pushed-down set
    CHECK(table_agents(ar->body) == std::vector<std::string>{"a001"});
    CHECK_FALSE(contains(ar->body, "SECRET-HOST"));
    CHECK_FALSE(contains(ar->body, "a002"));
    dropped_row_audited(a, "inventory.software.query");

    InvHarness c;
    c.scope = big;
    c.hostnames = {{"a001", "host-0001"}, {"a002", "SECRET-HOST"}};
    c.component_rows = {find_component_row("a001", "2.14.1"), find_component_row("a002", "2.14.1")};
    auto cr = c.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java");
    REQUIRE(cr);
    CHECK(cr->status == 200);
    REQUIRE(c.last_component_query);
    CHECK_FALSE(c.last_component_query->agent_ids);
    CHECK(table_agents(cr->body) == std::vector<std::string>{"a001"});
    CHECK_FALSE(contains(cr->body, "SECRET-HOST"));
    CHECK_FALSE(contains(cr->body, "a002"));
    dropped_row_audited(c, "inventory.components.view");
}

TEST_CASE("find software: a confined caller whose scope is present but empty is served an honest "
          "zero with nothing read from the fleet",
          "[inventory][route][find]") {
    InvHarness a;
    a.scope = authz::deny_all();
    a.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    a.hostnames = {{"a001", "SECRET-HOST"}};
    auto ar = a.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(ar);
    CHECK(ar->status == 200);
    REQUIRE(a.last_fleet_query);
    REQUIRE(a.last_fleet_query->agent_ids); // engaged and empty: the store answers without SQL
    CHECK(a.last_fleet_query->agent_ids->empty());
    CHECK(table_agents(ar->body).empty());
    CHECK_FALSE(contains(ar->body, "SECRET-HOST"));
    CHECK_FALSE(contains(ar->body, "fs-cards")); // no fleet figure, however small
    CHECK(contains(ar->body, "Nothing found."));
    CHECK(a.count("find_title_totals") == 0);
    CHECK(a.count("find_version_totals") == 0);
    CHECK(a.count("find_meta") == 0);
    REQUIRE(a.audit_details.size() == 1);
    CHECK(a.audits.front() == "inventory.software.query|success");
    CHECK(contains(a.audit_details.front(), "rows=0"));

    InvHarness c;
    c.scope = authz::deny_all();
    c.component_rows = {find_component_row("a001", "2.14.1")};
    c.hostnames = {{"a001", "SECRET-HOST"}};
    auto cr = c.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java");
    REQUIRE(cr);
    CHECK(cr->status == 200);
    REQUIRE(c.last_component_query);
    REQUIRE(c.last_component_query->agent_ids);
    CHECK(c.last_component_query->agent_ids->empty());
    CHECK(table_agents(cr->body).empty());
    CHECK_FALSE(contains(cr->body, "SECRET-HOST"));
    CHECK_FALSE(contains(cr->body, "fs-cards"));
    CHECK(c.count("find_component_totals") == 0);
    CHECK(c.count("find_component_meta") == 0);
    CHECK(c.audits == std::vector<std::string>{"inventory.components.view|success"});
}

TEST_CASE("find software: a cursor minted for one model is refused by the other, in a 200 caveat "
          "with no read and no success audit",
          "[inventory][route][find]") {
    const auto swap_kind = [](std::string url, const std::string& from, const std::string& to) {
        const std::string key = "kind=" + from;
        const auto p = url.find(key);
        REQUIRE(p != std::string::npos);
        url.replace(p, key.size(), "kind=" + to);
        return url;
    };

    // An application cursor replayed against the components model.
    InvHarness a;
    for (int i = 0; i < 120; ++i) {
        a.fleet_rows.push_back(find_fleet_row(dev_id(i), "4.2.1"));
        a.component_rows.push_back(find_component_row(dev_id(i), "2.14.1"));
    }
    auto first = a.sink.Get(std::string(kFind) + "?name=ExampleApp&kind=app");
    REQUIRE(first);
    const std::string app_cursor_url = next_url(first->body, "fmore");
    a.audits.clear();
    a.calls.clear();
    a.last_component_query.reset();
    auto replay = a.sink.Get(swap_kind(app_cursor_url, "app", "java"));
    REQUIRE(replay);
    CHECK(replay->status == 200);
    CHECK(replay->body.starts_with("<tr><td colspan=\"8\" class=\"fs-msg\">"));
    CHECK(contains(replay->body, "inv-caveat"));
    CHECK(table_agents(replay->body).empty());
    CHECK_FALSE(a.last_component_query); // refused before the read
    CHECK(a.count("find_component_totals") == 0);
    CHECK(a.audits.empty());

    // A component cursor replayed against the installs model.
    auto cfirst = a.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java");
    REQUIRE(cfirst);
    const std::string comp_cursor_url = next_url(cfirst->body, "fmore");
    a.audits.clear();
    a.last_fleet_query.reset();
    auto back = a.sink.Get(swap_kind(comp_cursor_url, "java", "app"));
    REQUIRE(back);
    CHECK(back->status == 200);
    CHECK(contains(back->body, "inv-caveat"));
    CHECK(table_agents(back->body).empty());
    CHECK_FALSE(a.last_fleet_query);
    CHECK(a.audits.empty());
}

TEST_CASE("find software: a version range resolves against the distinct versions and a status "
          "filter drops the count",
          "[inventory][route][find]") {
    InvHarness h;
    h.fleet_rows = {find_fleet_row("a001", "2.1")};
    h.distinct_versions = {"1.0", "2.1", "2.4", "3.0"};
    auto r = h.sink.Get(std::string(kFind) +
                        "?name=ExampleApp&kind=app&version=&version_min=2.0&version_max=2.5");
    REQUIRE(r);
    REQUIRE(h.last_fleet_query);
    REQUIRE(h.last_fleet_query->versions);
    CHECK(*h.last_fleet_query->versions == std::vector<std::string>{"2.1", "2.4"});
    CHECK_FALSE(h.last_fleet_query->version.has_value());
    CHECK(h.count("install_versions") == 1);
    CHECK(h.count("find_version_totals") == 1); // a range reads the live version-set totals
    CHECK(contains(r->body, "version_min=2.0&amp;version_max=2.5"));

    // A range with an exact version is refused by the shared parser, in a caveat.
    InvHarness both;
    auto c = both.sink.Get(std::string(kFind) + "?name=ExampleApp&version=1&version_min=2");
    REQUIRE(c);
    CHECK(c->status == 200);
    CHECK(contains(c->body, "inv-caveat"));
    CHECK_FALSE(both.last_fleet_query);

    // A degraded distinct-version read is the retry banner and a failure audit.
    InvHarness d;
    d.degrade = true;
    auto dr = d.sink.Get(std::string(kFind) + "?name=ExampleApp&version_min=2");
    REQUIRE(dr);
    CHECK(contains(dr->body, "Inventory store unavailable."));
    CHECK(d.audited("inventory.software.query|failure"));

    // The "show only these" link: a status filter is pushed down and the count is not shown.
    InvHarness s;
    s.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    auto sr = s.sink.Get(std::string(kFind) + "?name=ExampleApp&status=unconfirmed");
    REQUIRE(sr);
    REQUIRE(s.last_fleet_query);
    CHECK(s.last_fleet_query->status == "unconfirmed");
    CHECK(contains(sr->body, "No count for these filters."));
    CHECK(contains(sr->body, "status: unconfirmed"));
    CHECK(s.count("find_title_totals") == 0);
}

TEST_CASE("find software: a component range reads the component versions; a degraded or unresolvable "
          "read answers in the panel",
          "[inventory][route][find]") {
    InvHarness h;
    h.component_rows = {find_component_row("a001", "2.14.1")};
    h.distinct_versions = {"2.12.0", "2.14.1", "2.15.0"};
    auto r = h.sink.Get(std::string(kFind) +
                        "?name=log4j-core&kind=java&version_min=2.13&version_max=2.14.9");
    REQUIRE(r);
    REQUIRE(h.last_component_query);
    REQUIRE(h.last_component_query->versions);
    CHECK(*h.last_component_query->versions == std::vector<std::string>{"2.14.1"});
    CHECK(h.count("component_versions") == 1);
    CHECK(h.count("install_versions") == 0);
    CHECK_FALSE(h.last_fleet_query);
    // The component model's audit verb is the REST components lookup's, never the installs one.
    CHECK(h.audited("inventory.components.view|success"));
    CHECK_FALSE(h.audited("inventory.software.query|success"));

    // A degraded distinct-version read is the retry banner and a failure audit, with no page read.
    InvHarness d;
    d.degrade = true;
    auto dr = d.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java&version_min=2.13");
    REQUIRE(dr);
    CHECK(contains(dr->body, "Inventory store unavailable."));
    CHECK(d.audited("inventory.components.view|failure"));
    CHECK_FALSE(d.audited("inventory.software.query|failure"));
    CHECK_FALSE(d.last_component_query);

    // A distinct-version read cut at the catalogue cap cannot be resolved: a 200 caveat, no page read.
    InvHarness cut;
    for (int i = 0; i < kCatalogRowCap; ++i)
        cut.distinct_versions.push_back("1." + std::to_string(i));
    auto cr = cut.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java&version_min=1.5");
    REQUIRE(cr);
    CHECK(cr->status == 200);
    CHECK(contains(cr->body, "inv-caveat"));
    CHECK_FALSE(contains(cr->body, "Inventory store unavailable."));
    CHECK_FALSE(cut.last_component_query);
}

TEST_CASE("find software: a positive exact version reaches the page read and the totals read",
          "[inventory][route][find]") {
    // Installs: the exact version rides the fleet query, and the totals are the live version-set
    // aggregate (not the title rollup row).
    InvHarness h;
    h.fleet_rows = {find_fleet_row("a001", "4.2.1")};
    auto r = h.sink.Get(std::string(kFind) + "?name=ExampleApp&version=4.2.1");
    REQUIRE(r);
    REQUIRE(r->status == 200);
    REQUIRE(h.last_fleet_query);
    REQUIRE(h.last_fleet_query->version);
    CHECK(*h.last_fleet_query->version == "4.2.1");
    CHECK(h.count("find_version_totals") == 1);
    CHECK(h.count("find_title_totals") == 0);
    REQUIRE(h.last_app_totals_versions);
    CHECK(*h.last_app_totals_versions == std::vector<std::string>{"4.2.1"});
    CHECK(contains(r->body, "matching the exact name and version"));
    CHECK(contains(r->body, "name=ExampleApp&amp;version=4.2.1"));

    // Components: the version set rides the component query and the live component aggregate.
    InvHarness c;
    c.component_rows = {find_component_row("a001", "2.14.1")};
    auto cr = c.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java&version=2.14.1");
    REQUIRE(cr);
    REQUIRE(cr->status == 200);
    REQUIRE(c.last_component_query);
    REQUIRE(c.last_component_query->versions);
    CHECK(*c.last_component_query->versions == std::vector<std::string>{"2.14.1"});
    CHECK(c.count("find_component_totals") == 1);
    CHECK(c.count("find_component_meta") == 0); // a version filter is not the rollup row
    REQUIRE(c.last_component_totals_versions);
    CHECK(*c.last_component_totals_versions == std::vector<std::string>{"2.14.1"});
    CHECK(c.count("component_versions") == 0); // no range: no distinct-version read
}

TEST_CASE("find software: component Load more walks the cursor, reads the totals once and audits "
          "each continuation",
          "[inventory][route][find]") {
    InvHarness h;
    for (int i = 0; i < 120; ++i)
        h.component_rows.push_back(find_component_row(dev_id(i), "2.14.1"));

    auto first = h.sink.Get(std::string(kFind) + "?name=log4j-core&kind=java");
    REQUIRE(first);
    CHECK(table_agents(first->body).size() == 50);
    CHECK(contains(first->body, "fs-cards"));
    CHECK(h.count("find_component_totals") == 1);

    const std::string url2 = next_url(first->body, "fmore");
    CHECK(contains(url2, "kind=java"));
    CHECK(contains(url2, "cursor="));
    CHECK(contains(url2, "shown=50"));
    auto second = h.sink.Get(url2);
    REQUIRE(second);
    CHECK(second->body.starts_with("<tr"));
    CHECK_FALSE(contains(second->body, "fs-cards"));
    CHECK_FALSE(contains(second->body, "<table"));
    const auto ids2 = table_agents(second->body);
    REQUIRE(ids2.size() == 50);
    CHECK(ids2.front() == dev_id(50));
    CHECK(ids2.back() == dev_id(99));
    CHECK(h.count("find_component_totals") == 1); // not read again
    CHECK(h.audit_details.back().find("page=continuation") != std::string::npos);

    auto third = h.sink.Get(next_url(second->body, "fmore"));
    REQUIRE(third);
    const auto ids3 = table_agents(third->body);
    REQUIRE(ids3.size() == 20);
    CHECK(ids3.front() == dev_id(100));
    CHECK(contains(third->body, "All 120 matching rows are loaded."));
    CHECK_FALSE(contains(third->body, "data-act=\"fmore\""));
    CHECK(h.count("find_component_totals") == 1);
    CHECK(h.audit_details.back().find("page=continuation") != std::string::npos);
    // Every page, the continuations included, is audited under the components verb.
    CHECK(h.audits == std::vector<std::string>(3, "inventory.components.view|success"));
}

TEST_CASE("find software: a match count that is an exact multiple of the page size ends on an empty "
          "terminal page that says so",
          "[inventory][route][find]") {
    InvHarness h;
    for (int i = 0; i < 100; ++i)
        h.fleet_rows.push_back(find_fleet_row(dev_id(i), "4.2.1"));

    auto first = h.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(first);
    CHECK(table_agents(first->body).size() == 50);
    auto second = h.sink.Get(next_url(first->body, "fmore"));
    REQUIRE(second);
    CHECK(table_agents(second->body).size() == 50);
    // A full page mints a cursor: the store cannot tell it was the last one.
    CHECK(contains(second->body, "data-act=\"fmore\""));

    auto third = h.sink.Get(next_url(second->body, "fmore"));
    REQUIRE(third);
    CHECK(third->status == 200);
    CHECK(table_agents(third->body).empty());
    CHECK(contains(third->body, "All 100 matching rows are loaded."));
    CHECK_FALSE(contains(third->body, "later pages"));
    CHECK_FALSE(contains(third->body, "data-act=\"fmore\""));
}

TEST_CASE("find software: Load more returns the next rows only, from the cursor, without re-reading "
          "the totals",
          "[inventory][route][find]") {
    InvHarness h;
    for (int i = 0; i < 120; ++i)
        h.fleet_rows.push_back(find_fleet_row(dev_id(i), "4.2.1"));

    auto first = h.sink.Get(std::string(kFind) + "?name=ExampleApp");
    REQUIRE(first);
    CHECK(table_agents(first->body).size() == 50);
    CHECK(contains(first->body, "fs-cards"));
    CHECK(h.count("find_title_totals") == 1);

    const std::string url2 = next_url(first->body, "fmore");
    CHECK(contains(url2, "cursor="));
    CHECK(contains(url2, "shown=50"));
    auto second = h.sink.Get(url2);
    REQUIRE(second);
    CHECK(second->body.starts_with("<tr"));
    CHECK_FALSE(contains(second->body, "fs-cards"));
    CHECK_FALSE(contains(second->body, "<table"));
    const auto ids2 = table_agents(second->body);
    REQUIRE(ids2.size() == 50);
    CHECK(ids2.front() == dev_id(50));
    CHECK(h.count("find_title_totals") == 1); // not read again
    CHECK(h.audit_details.back().find("page=continuation") != std::string::npos);

    auto third = h.sink.Get(next_url(second->body, "fmore"));
    REQUIRE(third);
    CHECK(table_agents(third->body).size() == 20);
    CHECK(contains(third->body, "All 120 matching rows are loaded."));
    CHECK_FALSE(contains(third->body, "data-act=\"fmore\""));
}

TEST_CASE("find software: an empty answer is a real zero and a missing name asks for one",
          "[inventory][route][find]") {
    InvHarness h; // no rows, totals zero
    h.app_totals = SoftwareTotals{0, 0, 0};
    auto r = h.sink.Get(std::string(kFind) + "?name=Nothing");
    REQUIRE(r);
    CHECK(contains(r->body, "Nothing found."));
    CHECK(contains(r->body, "Search Java components for Nothing"));
    CHECK_FALSE(contains(r->body, "Inventory store unavailable."));
    CHECK(h.audited("inventory.software.query|success"));

    InvHarness n;
    auto m = n.sink.Get(std::string(kFind) + "?name=&kind=app");
    REQUIRE(m);
    CHECK(contains(m->body, "A package name is required."));
    CHECK_FALSE(n.last_fleet_query);
    CHECK(n.audits.empty());
}
