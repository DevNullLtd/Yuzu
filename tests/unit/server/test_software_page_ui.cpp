/// @file test_software_page_ui.cpp
/// Pure-renderer tests for the rebuilt Software page (M.9): data in, HTML out, no store, no
/// clock, no request. Structural assertions ported from the approved mock-up's checks, plus the
/// escaping / htmx-attribute / CSP guards that protect the page. The route behaviour (gate,
/// scope, cursors, audit) lives in test_inventory_routes.cpp.

#include "hardware_routes.hpp" // render_hardware_software_lens (the per-device tab columns)
#include "inventory_routes.hpp"
#include "software_catalog_rules.hpp" // software_catalog::kEcosystemFamilies

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cctype>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The shared full-page shell /software is served from (guardian_page_ui.cpp, global scope).
extern const char* const kGuardianDetailPageHtml;

using namespace yuzu::server;
namespace swc = yuzu::server::software_catalogue;

namespace {

bool has(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

std::size_t count_of(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

constexpr std::int64_t kNow = 1'000'000;

CatalogRollupMeta meta() {
    CatalogRollupMeta m;
    m.refreshed_at = kNow - 2400; // 40 m ago
    m.total_titles = 1200;
    m.total_devices = 70;
    m.total_publishers = 300;
    m.total_installs = 9000;
    m.installs_windows = 4500;
    m.installs_macos = 2700;
    m.installs_linux = 1800;
    m.current_installs = 600;
    m.current_total = 900;
    m.current_titles = 800;
    m.sprawl_titles = 140;
    m.rpm_total = 50;
    m.rpm_unsigned = 3;
    return m;
}

swc::KpiFigures kpis(std::optional<std::int64_t> connected = 80,
                     std::optional<std::int64_t> stale = 4) {
    swc::Coverage c;
    c.connected = connected;
    c.stale = stale;
    return swc::derive_kpis(meta(), c);
}

SoftwareCatalogRow row(std::string name, std::int64_t installs, std::int64_t versions = 3) {
    SoftwareCatalogRow r;
    r.name = std::move(name);
    r.publisher = "Pub";
    r.device_count = installs;
    r.version_count = versions;
    r.ecosystems = "windows,brew";
    r.kinds = "app,pkg";
    r.newest_version = "9.9";
    return r;
}

SoftwarePageData page(std::vector<SoftwareCatalogRow> rows = {row("Chrome", 1180)}) {
    SoftwarePageData d;
    d.totals = SoftwareCatalogTotals{static_cast<std::int64_t>(rows.size()), 1180};
    d.rows = std::move(rows);
    d.kpis = kpis();
    d.now_secs = kNow;
    return d;
}

SoftwareFleetRow fleet(std::string agent, std::string ver = "1.0", std::string eco = "windows") {
    SoftwareFleetRow r;
    r.agent_id = std::move(agent);
    r.entry.name = "Chrome";
    r.entry.version = std::move(ver);
    r.entry.ecosystem = std::move(eco);
    r.entry.source = "installed_apps.list_inventory";
    return r;
}

std::string full(const SoftwarePageFilters& f, const SoftwarePageData& d) {
    return render_software_page(f, d, SoftwarePageMode::Full);
}

} // namespace

TEST_CASE("software page: strip renders six tiles in mock order plus five hidden later tiles",
          "[inventory][ui]") {
    const std::string h = full({}, page());
    REQUIRE(count_of(h, "<div class=\"h\">") == 11); // six tiles + five later ones
    REQUIRE(count_of(h, "inv-kpi later\" hidden") == 5);
    const auto at = [&](const std::string& s) { return h.find(s); };
    REQUIRE(at("Inventory coverage") < at(">Titles<"));
    REQUIRE(at(">Titles<") < at(">Installs<"));
    REQUIRE(at(">Installs<") < at("Stay current"));
    REQUIRE(at("Stay current") < at("Version sprawl"));
    REQUIRE(at("Version sprawl") < at("Unsigned packages"));
    REQUIRE(has(h, "End-of-support titles"));
    REQUIRE(has(h, "needs a lifecycle feed (none today)"));
    REQUIRE(has(h, "Normalised"));
}

TEST_CASE("software page: tile texts come from KpiFigures without page arithmetic",
          "[inventory][ui]") {
    const auto k = kpis();
    const std::string h = full({}, page());
    REQUIRE(has(h, "distinct software names"));
    REQUIRE(has(h, "<b>300</b> publishers"));
    REQUIRE(has(h, "1,200"));
    // Coverage tile shows counts (v2.3 g): reporting big, connected + stale in the caption.
    REQUIRE(has(h, "devices report software"));
    REQUIRE(has(h, "<b>80</b> connected"));
    REQUIRE(has(h, "<b>4</b> stale (&gt;48 h)"));
    // OS bar widths are the model's integers.
    REQUIRE(has(h, "<span class=\"w\" style=\"width:" + std::to_string(k.windows_pct) + "%\">"));
    REQUIRE(has(h, "<span class=\"m\" style=\"width:" + std::to_string(k.macos_pct) + "%\">"));
    REQUIRE(has(h, "<span class=\"l\" style=\"width:" + std::to_string(k.linux_pct) + "%\">"));
    REQUIRE(has(h, "avg <b>" + std::to_string(k.avg_installs_per_device) + "</b> per device"));
    REQUIRE(has(h, "over <b>800</b> titles with a known version"));
    REQUIRE(has(h, "a proxy, not a vendor feed"));
    REQUIRE(has(h, "of <b>50</b> rpm packages"));
    REQUIRE(has(h, "only rpm reports signing"));
}

TEST_CASE("software page: warn classes follow stale and unsigned counts", "[inventory][ui]") {
    auto d = page();
    std::string h = full({}, d);
    // coverage warns (stale 4), unsigned warns (3)
    REQUIRE(count_of(h, "class=\"inv-kpi warn\"") == 2);
    d.kpis = kpis(80, 0);
    auto m2 = meta();
    m2.rpm_unsigned = 0;
    d.kpis = swc::derive_kpis(m2, swc::Coverage{80, 0});
    h = full({}, d);
    REQUIRE(count_of(h, "class=\"inv-kpi warn\"") == 0);
}

TEST_CASE("software page: unknown figures render a dash, never a number or a warn",
          "[inventory][ui]") {
    auto d = page();
    auto m2 = meta();
    m2.current_total = 0;
    m2.rpm_total = 0;
    m2.rpm_unsigned = 0;
    d.kpis = swc::derive_kpis(m2, swc::Coverage{std::nullopt, std::nullopt});
    const std::string h = full({}, d);
    REQUIRE_FALSE(d.kpis->stay_current_pct.has_value());
    REQUIRE(has(h, "<b>\xE2\x80\x94</b> connected"));
    REQUIRE(has(h, "<b>\xE2\x80\x94</b> stale"));
    REQUIRE(count_of(h, "class=\"inv-kpi warn\"") == 0); // null stale never warns
    REQUIRE(has(h, "no rpm packages in the fleet"));
    REQUIRE(has(h, "<div class=\"h\">Stay current</div><div class=\"big\">\xE2\x80\x94</div>"));
}

TEST_CASE("software page: sprawl tile is a toggle that flips versions_min 3 and 0",
          "[inventory][ui]") {
    SoftwarePageFilters f;
    std::string h = full(f, page());
    REQUIRE(has(h, "id=\"sw-sprawl\""));
    REQUIRE(has(h, "data-act=\"sprawl\" aria-pressed=\"false\""));
    REQUIRE(has(h, "hx-get=\"/fragments/inventory/software?results_only=1&amp;versions_min=3\""));
    f.versions_min = 3;
    h = full(f, page());
    REQUIRE(has(h, "aria-pressed=\"true\""));
    REQUIRE(has(h, "hx-get=\"/fragments/inventory/software?results_only=1\" hx-target"));
    REQUIRE(has(h, "<b>140</b>") == false); // big number is plain, not bold-wrapped
    REQUIRE(has(h, ">140<"));
}

TEST_CASE("software page: freshness line, stale prefix, building and the later toggle",
          "[inventory][ui]") {
    auto d = page();
    std::string h = full({}, d);
    REQUIRE(has(h, "Catalogue rollup updated 40m ago"));
    REQUIRE(has(h, "refreshes hourly"));
    REQUIRE(has(h, "onclick=\"swLater(this)\""));
    d.now_secs = kNow + 20000;
    REQUIRE(has(full({}, d), "Catalogue rollup stale"));
    auto m2 = meta();
    m2.refreshed_at = 0;
    d.kpis = swc::derive_kpis(m2, {});
    h = full({}, d);
    REQUIRE(has(h, "Catalogue is building"));
    REQUIRE_FALSE(has(h, "<table"));
}

TEST_CASE("software page: head, and no standing ADR-0017 scope banner", "[inventory][ui]") {
    const std::string h = full({}, page());
    REQUIRE(has(h, "<h1 class=\"inv-h1\">Software</h1>"));
    REQUIRE(has(h, "<a href=\"/hardware\">Hardware</a>"));
    REQUIRE_FALSE(has(h, "inv-subnav")); // the lone Software tab is gone
    // The scope note was a permanent banner above the table; confined callers still get their own
    // notice (the kpis region), and the gate itself is unchanged.
    REQUIRE_FALSE(has(h, "Scope (ADR-0017)"));
    REQUIRE_FALSE(has(h, "Devices tab"));
    REQUIRE_FALSE(has(h, "Find is also"));
}

TEST_CASE("software page: search box carries the CSP-safe htmx wiring", "[inventory][ui]") {
    const std::string h = full({}, page());
    REQUIRE(has(h, "id=\"sw-q\" type=\"search\""));
    REQUIRE(has(h, "name=\"q\""));
    REQUIRE(has(h, "placeholder=\"Search software, publisher, ecosystem or found-by"));
    REQUIRE(has(h, "hx-trigger=\"keyup changed delay:400ms, search\""));
    // One shared sync scope (a stable container outside every swap) for every control that
    // re-requests the results, so a slow earlier response cannot overwrite a later one.
    REQUIRE(has(h, "hx-trigger=\"keyup changed delay:400ms, search\" hx-sync=\"#sw-filters:replace\""));
    REQUIRE_FALSE(has(h, "hx-sync=\"this:replace\""));
    REQUIRE(has(h, "<div id=\"sw-filters\""));
    REQUIRE(has(h, "hx-trigger=\"change\" hx-sync=\"#sw-filters:replace\" hx-include=\"#sw-state,#sw-q,#sw-agent\""));
    REQUIRE(has(h, "hx-include=\"#sw-q,#sw-agent\" hx-sync=\"#sw-filters:replace\""));
    REQUIRE(has(h, "hx-include=\"#sw-state,#sw-agent\""));
    // The search box sits before, and outside, the swapped results region.
    REQUIRE(count_of(h, "id=\"sw-q\"") == 1);
    REQUIRE(h.find("id=\"sw-q\"") < h.find("id=\"sw-results\""));
    REQUIRE_FALSE(has(h, "hx-on"));
    // No event filter ('[' inside an hx-trigger) - the no-unsafe-eval CSP silently drops it.
    for (auto p = h.find("hx-trigger=\""); p != std::string::npos; p = h.find("hx-trigger=\"", p + 1))
        REQUIRE(h.substr(p, h.find('"', p + 12) - p).find('[') == std::string::npos);
}

TEST_CASE("software page: kind control and the ecosystem and found-by chips", "[inventory][ui]") {
    SoftwarePageFilters f;
    f.kind = "pkg";
    f.ecosystem = "brew";
    f.source = "pkg_inventory.packages";
    const std::string h = full(f, page());
    REQUIRE(has(h, "<button type=\"button\" class=\"inv-chip\" data-g=\"kind\" data-v=\"\""));
    REQUIRE(has(h, "data-g=\"kind\" data-v=\"\" aria-pressed=\"false\""));
    // One kind chip per kSoftwareKinds entry, in table order; the tooltip is the table's.
    std::size_t kpos = 0;
    for (const auto& k : software_catalog::kSoftwareKinds) {
        const std::string pre = "data-g=\"kind\" data-v=\"" + std::string(k.value) +
                                "\" aria-pressed=\"" + (k.value == "pkg" ? "true" : "false") +
                                "\" title=\"" + std::string(k.tooltip) + "\"";
        const auto p = h.find(pre);
        REQUIRE(p != std::string::npos);
        REQUIRE(p > kpos);
        kpos = p;
        // The visible label is the table's title, matched inside this chip's own button.
        const auto end = h.find("</button>", p);
        REQUIRE(end != std::string::npos);
        REQUIRE(h.substr(p, end - p).ends_with(">" + std::string(k.title)));
    }
    // One ecosystem chip per kEcosystemFamilies entry, in table order.
    std::size_t last = 0;
    for (const auto& e : software_catalog::kEcosystemFamilies) {
        const auto p = h.find("data-g=\"eco\" data-v=\"" + std::string(e.ecosystem) + "\"");
        REQUIRE(p != std::string::npos);
        REQUIRE(p > last);
        last = p;
        // The family colour cue, hard-coded here rather than derived from the page's mapping.
        const std::string cls = e.family == "windows" ? "win"
                                : e.family == "macos" ? "mac"
                                : e.family == "linux" ? "lin"
                                                      : "oth";
        const auto end = h.find("</button>", p);
        REQUIRE(end != std::string::npos);
        REQUIRE(has(h.substr(p, end - p), "data-f=\"" + cls + "\""));
    }
    REQUIRE(has(h, "data-g=\"eco\" data-v=\"brew\" aria-pressed=\"true\""));
    // One Found-by chip per kSoftwareSources entry, in table order (managers before packages).
    std::size_t spos = 0;
    for (const auto& src : software_catalog::kSoftwareSources) {
        const std::string pre = "data-g=\"src\" data-v=\"" + std::string(src.value) +
                                "\" aria-pressed=\"" +
                                (src.value == "pkg_inventory.packages" ? "true" : "false") +
                                "\" title=\"" + std::string(src.tooltip) + "\"";
        const auto p = h.find(pre);
        REQUIRE(p != std::string::npos);
        REQUIRE(p > spos);
        spos = p;
        REQUIRE(has(h, ">" + std::string(src.title) + "</button>"));
    }
    REQUIRE(count_of(h, "data-g=\"src\"") == software_catalog::kSoftwareSources.size());
    REQUIRE(has(h, "data-g=\"src\" data-v=\"pkg_inventory.store_packages\""));
    REQUIRE(has(h, "data-g=\"src\" data-v=\"msi_packages.list_inventory\""));
    REQUIRE(has(h, "data-g=\"src\" data-v=\"middleware.ibm_mq\""));
    // Ecosystem chips carry the family cue; the label stays the raw name.
    REQUIRE(has(h, "data-g=\"eco\" data-v=\"brew\" aria-pressed=\"true\" title=\"brew\" data-f=\"mac\""));
}

TEST_CASE("software page: every Found-by chip selects and clears its own source",
          "[inventory][ui]") {
    // The button for one source chip, from its data-v to its closing tag.
    const auto chip = [](const std::string& h, std::string_view value) {
        const auto p = h.find("data-g=\"src\" data-v=\"" + std::string(value) + "\"");
        REQUIRE(p != std::string::npos);
        return h.substr(p, h.find("</button>", p) - p);
    };
    for (const auto& src : software_catalog::kSoftwareSources) {
        const std::string want = "source=" + std::string(src.value);
        // Unselected: the chip's request sets its source and keeps the other filters.
        SoftwarePageFilters f;
        f.kind = "pkg";
        f.ecosystem = "brew";
        const auto off = chip(full(f, page()), src.value);
        REQUIRE(has(off, "aria-pressed=\"false\""));
        REQUIRE(has(off, want));
        REQUIRE(has(off, "kind=pkg"));
        REQUIRE(has(off, "ecosystem=brew"));
        // Selected: pressed, and the chip's request clears the source but keeps the rest.
        f.source = std::string(src.value);
        const auto on = chip(full(f, page()), src.value);
        REQUIRE(has(on, "aria-pressed=\"true\""));
        REQUIRE_FALSE(has(on, "source="));
        REQUIRE(has(on, "kind=pkg"));
        REQUIRE(has(on, "ecosystem=brew"));
    }
}

TEST_CASE("software page: an unknown source leaves every Found-by chip unpressed",
          "[inventory][ui]") {
    SoftwarePageFilters f;
    f.source = "nope.not_a_source";
    const auto h = full(f, page());
    REQUIRE(count_of(h, "data-g=\"src\" data-v=") == software_catalog::kSoftwareSources.size());
    // Each chip's pressed state sits in its own tag: none of the src chips is "true".
    std::size_t pos = 0, pressed = 0;
    while ((pos = h.find("data-g=\"src\"", pos)) != std::string::npos) {
        const auto end = h.find('>', pos);
        if (h.substr(pos, end - pos).find("aria-pressed=\"true\"") != std::string::npos) ++pressed;
        pos = end;
    }
    REQUIRE(pressed == 0);
    // The value still shows in the active pill and the hidden state input.
    REQUIRE(has(h, "found by: nope.not_a_source"));
    REQUIRE(has(h, "name=\"source\" value=\"nope.not_a_source\""));
}

TEST_CASE("software page: controls reuse hx-include and never embed q or agent_id",
          "[inventory][ui]") {
    SoftwarePageFilters f;
    f.q = "chrome";
    f.agent_id = "a1";
    f.host_display = "host-1";
    f.kind = "app";
    const std::string h = full(f, page());
    // Chips, pills and the sprawl tile re-request via hx-include for q and agent_id ...
    REQUIRE(has(h, "hx-include=\"#sw-q,#sw-agent\""));
    // ... and none of their URLs embeds those keys.
    for (auto p = h.find("hx-get=\"/fragments/inventory/software?results_only=1"); p != std::string::npos;
         p = h.find("hx-get=\"/fragments/inventory/software?results_only=1", p + 1)) {
        const auto url = h.substr(p, h.find("\" ", p) - p);
        REQUIRE(url.find("q=") == std::string::npos);
        REQUIRE(url.find("agent_id=") == std::string::npos);
    }
    // The Load-more sentinel DOES embed them (its cursor is bound to the whole filter set) and
    // has no hx-include.
    auto d = page();
    d.next_cursor = "c1:abc";
    const std::string rows = render_software_page(f, d, SoftwarePageMode::Rows);
    REQUIRE(has(rows, "rows_only=1&amp;cursor=c1%3Aabc&amp;q=chrome&amp;agent_id=a1&amp;kind=app"));
    REQUIRE_FALSE(has(rows, "hx-include"));
}

TEST_CASE("software page: host type-ahead pairs a datalist with a hidden agent id",
          "[inventory][ui]") {
    auto d = page();
    d.hosts = {{"alpha", "id-1"}, {"beta \"q\"", "id-2"}};
    const std::string h = full({}, d);
    REQUIRE(has(h, "id=\"sw-host\""));
    REQUIRE(has(h, "list=\"hostlist\""));
    REQUIRE(has(h, "id=\"sw-agent\" type=\"hidden\" name=\"agent_id\" value=\"\""));
    REQUIRE(has(h, "<option value=\"alpha\" data-id=\"id-1\">"));
    REQUIRE(has(h, "<option value=\"beta &quot;q&quot;\" data-id=\"id-2\">")); // escaped
    REQUIRE(has(h, "onchange=\"swHost(this)\""));
    REQUIRE(has(h, "oninput=\"this.setCustomValidity('')\""));
    REQUIRE_FALSE(has(h, "type-ahead lists")); // nothing was cut: no note
    // A capped list discloses the cap and the true named-host count.
    d.hosts_total = 1002;
    REQUIRE(has(full({}, d), "type-ahead lists the first 2 of 1,002 named hosts (by name); other "
                             "devices open from Hardware"));
}

TEST_CASE("software page: active pills, Clear all and the REST line", "[inventory][ui]") {
    SoftwarePageFilters f;
    f.q = "a&b c";
    f.kind = "app";
    f.ecosystem = "brew";
    f.source = "pkg_inventory.packages";
    f.agent_id = "id-1";
    f.host_display = "host-1";
    f.versions_min = 3;
    const std::string h = full(f, page());
    for (const char* p : {"search: a&amp;b c", "kind: app", "ecosystem: brew",
                          "found by: pkg_inventory.packages", "host: host-1", "on 3+ versions"})
        REQUIRE(has(h, std::string("<span class=\"inv-apill\">") + p));
    REQUIRE(count_of(h, "<span class=\"inv-apill\">") == 6);
    REQUIRE(has(h, "data-act=\"clear\""));
    REQUIRE(has(h, "hx-swap=\"outerHTML\" hx-sync=\"#sw-filters:replace\">Clear all</button>"));
    const std::string call = software_rest_call(f);
    REQUIRE(call == "/api/v1/inventory/software/catalogue?q=a%26b%20c&kind=app&ecosystem=brew&"
                    "source=pkg_inventory.packages&agent_id=id-1&versions_min=3&limit=100");
    REQUIRE(has(h, "data-copy=\"" + call.substr(0, 20))); // the copy button carries the same text
    REQUIRE(has(h, ">GET</span>"));
    // No filter -> no pills, no Clear all, the REST line is still there.
    const std::string bare = full({}, page());
    REQUIRE(count_of(bare, "<span class=\"inv-apill\">") == 0);
    REQUIRE_FALSE(has(bare, "data-act=\"clear\" onclick"));
    REQUIRE(has(bare, "limit=100"));
}

TEST_CASE("software page: table columns, row attributes and number formatting", "[inventory][ui]") {
    const std::string h = full({}, page());
    const std::array<const char*, 7> cols{"Software",    "Publisher",       "Ecosystem &middot; kind",
                                          "Installs",     "Versions",        "Newest in fleet",
                                          ""};
    std::size_t last = 0;
    for (const char* c : cols) {
        const auto p = h.find("<th scope=\"col\"", last);
        REQUIRE(p != std::string::npos);
        const auto gt = h.find('>', p);
        const auto end = h.find("</th>", gt);
        REQUIRE(gt != std::string::npos);
        REQUIRE(end != std::string::npos);
        // The header text starts with the expected label (Installs carries a trailing span).
        const std::string label = c;
        REQUIRE(h.compare(gt + 1, label.size(), label) == 0);
        if (label.empty())
            REQUIRE(end == gt + 1);
        last = end;
    }
    REQUIRE(count_of(h, "<th scope=\"col\"") == 7);
    REQUIRE(has(h, "counted exactly under the active filters"));
    REQUIRE(has(h, "aria-expanded=\"false\""));
    REQUIRE(has(h, "title=\"Click for installs per version\""));
    REQUIRE(has(h, "<td class=\"inv-num\">1,180</td>"));
    REQUIRE(has(h, "<span class=\"inv-pill win\">windows</span> <span class=\"inv-pill mac\">brew</span>"));
    REQUIRE(has(h, "<span class=\"inv-grey\">app/pkg</span>"));
    REQUIRE(has(h, "<td class=\"inv-mono\">9.9</td>"));
    // Empty publisher / newest render as a dash.
    auto r = row("Bare", 5);
    r.publisher.clear();
    r.newest_version.clear();
    const std::string h2 = full({}, page({r}));
    REQUIRE(has(h2, "<td class=\"inv-pub\"><span class=\"inv-grey\">\xE2\x80\x94</span></td>"));
    REQUIRE(has(h2, "<td class=\"inv-mono\"><span class=\"inv-grey\">\xE2\x80\x94</span></td>"));
}

TEST_CASE("software page: confined host view blanks Newest in fleet once and says why",
          "[inventory][ui]") {
    auto d = page({row("A", 1), row("B", 1)});
    d.confined = true;
    d.kpis.reset();
    SoftwarePageFilters f;
    f.agent_id = "a1";
    const std::string h = full(f, d);
    REQUIRE_FALSE(has(h, "9.9"));
    REQUIRE(count_of(h, "your management groups only") == 1);
    // P4: no fleet strip, no datalist, no counts from the fleet.
    REQUIRE(has(h, "<div id=\"sw-kpis\"><div class=\"inv-caveat\">"));
    REQUIRE_FALSE(has(h, "<div class=\"inv-kpi"));
    REQUIRE_FALSE(has(h, "<datalist"));
    REQUIRE_FALSE(has(h, "list=\"hostlist\""));
    // The fleet-wide scope banner is never drawn on a confined view (no fleet counts there).
    REQUIRE_FALSE(has(h, "Scope (ADR-0017)"));
}

TEST_CASE("software page: exports are download links; install exports omit versions_min",
          "[inventory][ui]") {
    SoftwarePageFilters f;
    f.q = "x";
    f.kind = "app";
    f.versions_min = 3;
    const std::string h = full(f, page());
    REQUIRE(count_of(h, "<a class=\"inv-btn sm\" data-act=\"export\"") == 3);
    REQUIRE(has(h, "download=\"software-installs.json\""));
    REQUIRE(has(h, "download=\"software-installs.csv\""));
    REQUIRE(has(h, "download=\"software-titles.csv\""));
    REQUIRE(has(h, "href=\"/api/v1/inventory/software?format=json&amp;q=x&amp;kind=app\""));
    REQUIRE(has(h, "href=\"/api/v1/inventory/software?format=csv&amp;q=x&amp;kind=app\""));
    REQUIRE(has(h, "href=\"/api/v1/inventory/software/catalogue?format=csv&amp;q=x&amp;kind=app&amp;"
                   "versions_min=3\""));
    REQUIRE(has(h, "the sprawl filter is not applied to install exports"));
}

TEST_CASE("software page: result bar counts and the Load-more sentinel", "[inventory][ui]") {
    auto d = page({row("Chrome", 1180), row("Zed", 7)});
    d.totals = SoftwareCatalogTotals{250, 20000};
    d.next_cursor = "c1:tok";
    d.shown_before = 100;
    SoftwarePageFilters f;
    std::string h = full(f, d);
    REQUIRE(has(h, "<b>250</b> titles &middot; <b>20,000</b> installs &middot; most installed first"));
    REQUIRE_FALSE(has(h, "match your filters"));
    REQUIRE(has(h, "data-act=\"more\" hx-get=\"/fragments/inventory/software?rows_only=1&amp;"
                   "cursor=c1%3Atok&amp;shown=102\""));
    REQUIRE(has(h, "hx-target=\"closest tr\" hx-swap=\"outerHTML\" hx-disabled-elt=\"this\">Load 100 more titles"));
    REQUIRE(has(h, "<span class=\"inv-cursor\">102 of 250 &middot; cursor after (7 installs, Zed)</span>"));
    f.q = "z";
    REQUIRE(has(full(f, d), "match your filters"));
    d.next_cursor.reset();
    d.shown_before = 0;
    REQUIRE(has(full({}, d), "All 250 matching titles are loaded."));
}

TEST_CASE("software page: modes return the right regions", "[inventory][ui]") {
    const auto d = page();
    const std::string res = render_software_page({}, d, SoftwarePageMode::Results);
    REQUIRE(res.rfind("<div id=\"sw-results\"", 0) == 0);
    REQUIRE(has(res, "id=\"sw-sprawl\" "));
    REQUIRE(has(res, "hx-swap-oob=\"true\""));
    REQUIRE(has(res, "<div id=\"sw-chips\" style=\"display:contents\" hx-swap-oob=\"true\">"));
    REQUIRE(has(res, "<div id=\"sw-active\" hx-swap-oob=\"true\">"));
    REQUIRE_FALSE(has(res, "id=\"sw-q\""));
    const std::string rows = render_software_page({}, d, SoftwarePageMode::Rows);
    REQUIRE(rows.rfind("<tr", 0) == 0);
    REQUIRE_FALSE(has(rows, "<table"));
    REQUIRE_FALSE(has(rows, "sw-results"));
    const std::string f = full({}, d);
    REQUIRE(has(f, "id=\"sw-kpis\""));
    REQUIRE(has(f, "id=\"sw-results\" data-hash=\"\""));
}

TEST_CASE("software page: panel wrappers stay balanced in every region", "[inventory][ui]") {
    // The inv-panel wrappers are concatenated by hand across both results_region return paths.
    auto balanced = [](const std::string& h) {
        INFO(h);
        REQUIRE(count_of(h, "<div ") + count_of(h, "<div>") == count_of(h, "</div>"));
    };
    auto d = page();
    balanced(full({}, d));
    balanced(render_software_page({}, d, SoftwarePageMode::Results));
    d = page({});
    d.totals = SoftwareCatalogTotals{0, 0};
    balanced(full({}, d));
    balanced(render_software_page({}, d, SoftwarePageMode::Results));
    d = page();
    d.rows.reset();
    balanced(render_software_page({}, d, SoftwarePageMode::Results));
}

TEST_CASE("software page: degrade, empty, filtered-empty and caveat states", "[inventory][ui]") {
    auto d = page();
    d.rows.reset();
    std::string h = full({}, d);
    REQUIRE(has(h, "Inventory store unavailable."));
    REQUIRE(has(h, "data-act=\"retry\""));
    REQUIRE_FALSE(has(h, "<table"));
    d = page();
    d.totals.reset();
    REQUIRE(has(full({}, d), "Inventory store unavailable."));
    d = page();
    d.kpis.reset();
    REQUIRE(has(full({}, d), "Inventory store unavailable."));
    // Results mode degrades inside the swap region, never an empty table.
    d = page();
    d.rows.reset();
    REQUIRE(has(render_software_page({}, d, SoftwarePageMode::Results), "Inventory store unavailable."));

    d = page({});
    d.totals = SoftwareCatalogTotals{0, 0};
    REQUIRE(has(full({}, d), "No device has reported installed software yet."));
    SoftwarePageFilters f;
    f.q = "nothing";
    h = full(f, d);
    REQUIRE(has(h, "No software matches these filters."));
    REQUIRE(has(h, "Clear all filters"));
    // No zero count line: the live region is drawn empty.
    REQUIRE(has(h, "<div class=\"inv-count\" aria-live=\"polite\"></div>"));

    d = page();
    d.caveat = "versions_min must be an integer";
    h = full({}, d);
    REQUIRE(has(h, "versions_min must be an integer"));
    REQUIRE_FALSE(has(h, "<table"));
    REQUIRE(has(render_software_page({}, d, SoftwarePageMode::Rows), "<tr><td colspan=\"7\">"));
    // The controls-less Full caveat offers a reset (the URL hash cannot be repaired from the page);
    // the swap regions do not.
    REQUIRE(has(h, "<a class=\"inv-link\" href=\"/software\" "
                   "onclick=\"history.replaceState(null,'',location.pathname)\">Clear all filters and reload</a>"));
    REQUIRE_FALSE(has(render_software_page({}, d, SoftwarePageMode::Results), "Clear all filters and reload"));
    REQUIRE_FALSE(has(render_software_page({}, d, SoftwarePageMode::Rows), "Clear all filters and reload"));

    d = page();
    d.confined = true;
    d.caveat = "fleet-wide aggregate";
    h = full({}, d);
    REQUIRE(has(h, "<div id=\"sw-kpis\"><div class=\"inv-caveat\">fleet-wide aggregate"));
    REQUIRE_FALSE(has(h, "<table"));
    REQUIRE_FALSE(has(h, "<div class=\"inv-kpi"));
    REQUIRE_FALSE(has(h, "Scope (ADR-0017)"));
    // A confined notice has no controls, so it carries the reset too (a bad #host= is repaired here).
    REQUIRE(has(h, "<a class=\"inv-link\" href=\"/software\" "
                   "onclick=\"history.replaceState(null,'',location.pathname)\">Clear all filters and reload</a>"));

    // Rows mode with the rows read degraded: a retry row, never a table.
    d = page();
    d.rows.reset();
    h = render_software_page({}, d, SoftwarePageMode::Rows);
    REQUIRE(h.starts_with("<tr"));
    REQUIRE(has(h, "inv-degrade"));
    REQUIRE_FALSE(has(h, "<table"));
}

TEST_CASE("software page: hostile text is escaped everywhere it lands", "[inventory][ui]") {
    const std::string evil = "<script>alert(1)</script> \"x\" 100%";
    const std::string img = "<img src=x onerror=alert(1)>";
    auto hostile = row(evil, 3);
    hostile.publisher = hostile.newest_version = hostile.ecosystems = hostile.kinds = img;
    auto d = page({hostile});
    SoftwarePageFilters f;
    f.kind = f.ecosystem = f.source = "\"><script>"; // echoed to pills and the hidden inputs
    f.q = evil;
    f.host_display = evil;
    f.agent_id = "id\"1";
    const std::string h = full(f, d);
    REQUIRE_FALSE(has(h, "<script>alert"));
    REQUIRE(has(h, "&lt;script&gt;alert(1)&lt;/script&gt;"));
    // Publisher, newest version, ecosystem and kind cells, and the kind/ecosystem/source filters.
    REQUIRE_FALSE(has(h, "<img"));
    REQUIRE(has(h, "&lt;img src=x onerror=alert(1)&gt;"));
    REQUIRE_FALSE(has(h, "\"><script>"));
    REQUIRE(has(h, "&quot;&gt;&lt;script&gt;"));
    // The row's element ids carry no raw punctuation from the title.
    const auto p = h.find("hx-target=\"#exp-");
    REQUIRE(p != std::string::npos);
    const auto id = h.substr(p + 15, h.find('"', p + 15) - p - 15);
    for (char c : id)
        REQUIRE((std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-'));
    // URLs percent-encode it.
    REQUIRE(has(h, "name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E%20%22x%22%20100%25"));
    REQUIRE(has(h, "data-hash=\"q=%3Cscript"));
}

TEST_CASE("software page: URL hash emits only the set keys", "[inventory][ui]") {
    SoftwarePageFilters f;
    REQUIRE(software_page_hash(f).empty());
    f.q = "a b";
    f.ecosystem = "brew";
    f.source = "s";
    f.agent_id = "id-1";
    f.versions_min = 3;
    f.kind = "app";
    REQUIRE(software_page_hash(f) == "q=a%20b&kind=app&eco=brew&src=s&host=id-1&vmin=3");
}

TEST_CASE("software page: versions expansion", "[inventory][ui]") {
    SoftwarePageFilters f;
    f.kind = "app";
    std::vector<SoftwareVersionCount> v{{"3.0", 100, true}, {"2.0", 50, false}, {"", 7, false}};
    std::string h = render_software_versions_expansion(f, "Chrome", v, false);
    REQUIRE(has(h, "<div class=\"inv-exp-body\"><span class=\"inv-close\" data-close"));
    REQUIRE(has(h, "close \xE2\x9C\x95"));
    REQUIRE(has(h, "<b>Chrome</b> <span class=\"inv-grey\">&middot; installs per version</span>"));
    REQUIRE(has(h, "<th>Version</th><th class=\"inv-num\">Installs</th><th>Share</th>"));
    REQUIRE(count_of(h, "newest in fleet") == 1);
    REQUIRE(has(h, "3.0 <span class=\"inv-pill on\">newest in fleet</span>"));
    REQUIRE(has(h, "style=\"width:100%\""));
    REQUIRE(has(h, "style=\"width:50%\""));
    REQUIRE(has(h, "style=\"width:7%\""));
    REQUIRE(has(h, "(unknown)"));
    // Each version's devices link carries version= (present even when empty) and total.
    REQUIRE(has(h, "version=3.0&amp;kind=app&amp;total=100"));
    REQUIRE(has(h, "name=Chrome&amp;version=&amp;kind=app&amp;total=7"));
    REQUIRE(count_of(h, "hx-target=\"#vdev-") == 3);
    // Confined: the mark is blanked.
    REQUIRE_FALSE(has(render_software_versions_expansion(f, "Chrome", v, true), "newest in fleet"));
    // L1: two (title, version) pairs that concatenate alike get distinct ids.
    const auto one = render_software_versions_expansion(f, "ab", {{{"c", 1, false}}}, false);
    const auto two = render_software_versions_expansion(f, "a", {{{"bc", 1, false}}}, false);
    const auto idof = [](const std::string& s) {
        const auto p = s.find("hx-target=\"#vdev-");
        return s.substr(p, s.find('"', p + 17) - p);
    };
    REQUIRE(idof(one) != idof(two));
    // A truncated read says so (the row's Versions column carries the true count); a full list does not.
    const std::string cut_line = "showing the 200 most-installed versions; this title may have more";
    std::vector<SoftwareVersionCount> many;
    for (int i = 0; i < 200; ++i)
        many.push_back({"v" + std::to_string(i), 200 - i, i == 0});
    REQUIRE(has(render_software_versions_expansion(f, "Chrome", many, false, true),
                "<div class=\"inv-grey\">" + cut_line + "</div>"));
    REQUIRE_FALSE(has(render_software_versions_expansion(f, "Chrome", many, false, false), "most-installed"));
    // Degrade / empty.
    REQUIRE(has(render_software_versions_expansion(f, "C", std::nullopt, false), "unavailable"));
    REQUIRE(has(render_software_versions_expansion(f, "C", std::vector<SoftwareVersionCount>{}, false),
                "No version data"));
}

TEST_CASE("software page: versions expansion escapes hostile text", "[inventory][ui]") {
    SoftwarePageFilters f;
    f.kind = f.ecosystem = f.source = "\"><script>";
    const std::string h = render_software_versions_expansion(
        f, "<img src=x onerror=alert(1)>", {{{"<b>", 3, true}, {"2.0", 1, false}}}, false);
    REQUIRE_FALSE(has(h, "<img"));
    REQUIRE_FALSE(has(h, "<td class=\"inv-mono\"><b>"));
    REQUIRE_FALSE(has(h, "\"><script>"));
    REQUIRE(has(h, "<b>&lt;img src=x onerror=alert(1)&gt;</b>"));
    REQUIRE(has(h, "<td class=\"inv-mono\">&lt;b&gt; <span class=\"inv-pill on\">newest in fleet</span>"));
}

TEST_CASE("software devices table: header, columns, host links and last synced", "[inventory][ui]") {
    SoftwareDevicesTable t;
    t.name = "Chrome";
    t.now_secs = kNow;
    t.total = 250;
    t.shown_before = 2;
    t.rows = std::vector<SoftwareFleetRow>{fleet("a1", "1.0", "windows"), fleet("a2", "2.0", "deb")};
    t.hostnames = {{"a1", "WIN-1"}};
    t.last_synced = std::unordered_map<std::string, std::int64_t>{{"a1", kNow - 3600},
                                                                  {"a2", kNow - 200000}};
    std::string h = render_software_devices_table({}, t, false);
    REQUIRE(has(h, "<b>250</b> devices run <b>Chrome</b> <span class=\"inv-grey\">(all versions)</span>"));
    REQUIRE(has(h, "<th>Host</th><th>OS</th><th>Version</th><th>Ecosystem &middot; found by</th>"
                   "<th>Installed</th><th>Last synced</th>"));
    REQUIRE(has(h, "<a class=\"inv-hostlink\" href=\"/hardware/ci?id=a1\""));
    REQUIRE(has(h, "<a class=\"inv-hostlink inv-unnamed\" href=\"/hardware/ci?id=a2\" "
                   "title=\"No host name on record; opens the device page by agent id\""));
    REQUIRE(has(h, ">a2</a>"));
    REQUIRE(has(h, "<span class=\"inv-pill win\">Windows</span>"));
    REQUIRE(has(h, "<span class=\"inv-pill lin\">Linux</span>"));
    REQUIRE(has(h, "<span class=\"inv-grey\">60m ago</span>"));
    REQUIRE(has(h, "<span class=\"inv-pill stale\" title=\"last sync more than 48h ago\">2d ago</span>"));
    REQUIRE_FALSE(has(h, "inv-devfilter")); // <= 8 rows: no filter box
    // One version: no Version column, the version shows in the head.
    t.version = "1.0";
    h = render_software_devices_table({}, t, false);
    REQUIRE_FALSE(has(h, "<th>Version</th>"));
    REQUIRE(has(h, "<span class=\"inv-mono\">1.0</span>"));
    // The empty-version bucket reads "(unknown)", as it does in the versions table.
    t.version = std::optional<std::string>("");
    h = render_software_devices_table({}, t, false);
    REQUIRE(has(h, "<span class=\"inv-mono\">(unknown)</span>"));
    REQUIRE_FALSE(has(h, "<span class=\"inv-mono\"></span>"));
    t.version = "1.0";
    // A device missing from a present map was never synced: a plain dash, no degrade tooltip.
    t.last_synced = std::unordered_map<std::string, std::int64_t>{{"a1", kNow - 3600}};
    h = render_software_devices_table({}, t, false);
    REQUIRE_FALSE(has(h, "last sync time unavailable"));
    // Bulk read degraded: every cell is a distinguishable dash, never a fake time.
    t.last_synced.reset();
    h = render_software_devices_table({}, t, false);
    REQUIRE(has(h, "<table class=\"inv-tbl inv-sub\">"));
    REQUIRE(has(h, "title=\"last sync time unavailable"));
    REQUIRE_FALSE(has(h, "ago"));
}

TEST_CASE("software devices table: filter box, sentinel, rows_only and scoped output",
          "[inventory][ui]") {
    SoftwareDevicesTable t;
    t.name = "Chrome";
    t.now_secs = kNow;
    t.total = 250;
    t.shown_before = 100;
    t.next_cursor = "d1:tok";
    std::vector<SoftwareFleetRow> rows;
    for (int i = 0; i < 9; ++i)
        rows.push_back(fleet("a" + std::to_string(i)));
    t.rows = rows;
    std::string h = render_software_devices_table({}, t, false);
    REQUIRE(has(h, "class=\"inv-hostin inv-devfilter\""));
    const auto grp = h.find("data-gpf=\"swdev-");
    REQUIRE(grp != std::string::npos);
    // The filter box and its rows share one group id.
    const auto gid = h.substr(grp, h.find('"', grp + 10) - grp);
    REQUIRE(count_of(h, gid) == 10);
    REQUIRE(has(h, "oninput=\"gpSearch(this)\""));
    REQUIRE(has(h, "data-act=\"dmore\" hx-get=\"/fragments/inventory/software/devices?name=Chrome&amp;"
                   "cursor=d1%3Atok&amp;total=250&amp;shown=100\""));
    REQUIRE(has(h, "hx-target=\"closest tr\" hx-swap=\"outerHTML\" hx-disabled-elt=\"this\">Load 100 more"));
    REQUIRE(has(h, "<span class=\"inv-cursor\">100 of 250</span>"));
    // rows_only: only <tr>s.
    const std::string r = render_software_devices_table({}, t, true);
    REQUIRE(r.rfind("<tr", 0) == 0);
    REQUIRE_FALSE(has(r, "<table"));
    // Scoped (confined caller): note, no devhead count, no `of M`.
    t.scoped = true;
    t.total.reset();
    h = render_software_devices_table({}, t, false);
    REQUIRE(has(h, "your management groups only"));
    REQUIRE(has(h, "Devices run <b>Chrome</b>"));
    REQUIRE_FALSE(has(h, "devices run <b>"));
    REQUIRE(has(h, "100 loaded"));
    REQUIRE_FALSE(has(h, " of "));
    // Degrade and empty.
    SoftwareDevicesTable bad;
    bad.name = "Chrome";
    REQUIRE(has(render_software_devices_table({}, bad, false), "unavailable"));
    // rows_only degrade: one row carrying the banner, never a table.
    const auto degraded_rows = render_software_devices_table({}, bad, true);
    REQUIRE(degraded_rows.starts_with("<tr><td colspan="));
    REQUIRE(has(degraded_rows, "unavailable"));
    REQUIRE_FALSE(has(degraded_rows, "<table"));
    bad.rows = std::vector<SoftwareFleetRow>{};
    REQUIRE(has(render_software_devices_table({}, bad, false), "No host matches."));
    // A continuation that comes back empty with no further cursor must not append the notice
    // beneath the rows already shown: it renders nothing at all.
    REQUIRE(render_software_devices_table({}, bad, true).empty());
    // Empty page but a cursor is offered (wide scope): never "No host matches", point at Load more.
    bad.next_cursor = "tok";
    for (const bool rows_only : {false, true}) {
        const auto h2 = render_software_devices_table({}, bad, rows_only);
        REQUIRE_FALSE(has(h2, "No host matches"));
        // The notice is first-page only: Load more swaps just its own row, so a continuation
        // render carries the next Load-more row alone.
        REQUIRE(has(h2, "more may be in later pages") == !rows_only);
        REQUIRE(has(h2, "data-act=\"dmore\""));
    }
}

TEST_CASE("software devices table: hostile text is escaped everywhere it lands", "[inventory][ui]") {
    SoftwareDevicesTable t;
    t.name = "<script>";
    t.now_secs = kNow;
    auto r = fleet("a&b", "<b>", "windows");
    r.entry.source = "\"x\"";
    r.entry.install_date = "<i id=d>";
    t.rows = std::vector<SoftwareFleetRow>{r};
    t.hostnames = {{"a&b", "<img src=x onerror=alert(1)>\""}};
    const std::string h = render_software_devices_table({}, t, false);
    REQUIRE_FALSE(has(h, "<img"));
    REQUIRE_FALSE(has(h, "<script"));
    REQUIRE_FALSE(has(h, "<td class=\"inv-mono\"><b>"));
    REQUIRE_FALSE(has(h, ">\"x\"<"));
    REQUIRE_FALSE(has(h, "<i id=d>"));
    REQUIRE(has(h, "&lt;i id=d&gt;"));
    REQUIRE(has(h, "&lt;img src=x onerror=alert(1)&gt;&quot;"));
    REQUIRE(has(h, "<b>&lt;script&gt;</b>"));
    REQUIRE(has(h, "<td class=\"inv-mono\">&lt;b&gt;</td>"));
    REQUIRE(has(h, "&quot;x&quot;"));
    REQUIRE(has(h, "href=\"/hardware/ci?id=a%26b\""));
    REQUIRE(has(h, "data-gpname=\"&lt;img src=x onerror=alert(1)&gt;&quot;\""));
}

TEST_CASE("software page: shell script is CSP-safe and wires the page's behaviour",
          "[inventory][ui]") {
    const std::string s = software_page_script();
    for (const char* need : {"htmx:configRequest", "htmx:afterSettle", "htmx:beforeRequest",
                             "replaceState", "swLater", "swHost", "swClear", "swClose", "gpSearch(",
                             "setCustomValidity('Not a listed host name')", "reportValidity()"})
        REQUIRE(has(s, need));
    for (const char* never : {"hx-on", "new Function", "eval("})
        REQUIRE_FALSE(has(s, never));
    REQUIRE(s.rfind("<script>", 0) == 0);
}

// "Sync now" (device / scope or group / whole fleet). The button heads the Full page only; the
// dialog is the shared one (the page shell loads it), built from the page script. Kills: dropping
// the button, pointing the script at the per-device route, and an innerHTML sink for server text.
TEST_CASE("software page: Sync now button and dialog script drive the fan-out route", "[inventory][ui]") {
    const std::string h = full({}, page());
    REQUIRE(has(h, "<div class=\"inv-titlerow\"><h1 class=\"inv-h1\">Software</h1><button type=\"button\" "
                   "class=\"gp-btn accent\" data-act=\"sync\" onclick=\"swSync()\""));
    REQUIRE(count_of(h, "data-act=\"sync\"") == 1);
    REQUIRE_FALSE(has(render_software_page({}, page(), SoftwarePageMode::Results), "data-act=\"sync\""));

    const std::string s = software_page_script();
    for (const char* need : {"function swSync()", "function swSyncDone(", "window.YuzuDialog",
                             "'/api/v1/hardware/sync'", "'/api/v1/scope/preview'", "installed_software",
                             "body.scope = '__all__'", "body.scope_expression", "'This device ('",
                             "Whole fleet", "Devices matching a scope expression or group", "'sw-agent'",
                             "d.agents_reached", "not connected to this server"})
        REQUIRE(has(s, need));
    // The 202 count is agents_reached (as on /api/command and the per-device route).
    REQUIRE_FALSE(has(s, "d.reached"));
    // One definition of "skipped" in the dialog and its confirm step: not connected to THIS server
    // (a device attached to another server included) or an agent older than 0.13.1.
    REQUIRE(has(s, "Devices not connected to this server (including one attached to another server) and "
                   "agents older than 0.13.1 are skipped."));
    REQUIRE(has(s, "This server asks the devices connected to it."));
    REQUIRE_FALSE(has(s, "Only connected devices"));
    REQUIRE_FALSE(has(s, "Offline devices and agents"));
    REQUIRE_FALSE(has(s, "Every connected device"));
    // The scope preview needs Infrastructure:Read, so a PERMISSION refusal (403, or 401) means "no
    // count" and the dialog goes on to the confirm step; any other failure (400 invalid expression,
    // 404, 503) is still returned to the dialog so it is caught before the operator confirms.
    REQUIRE(has(s, "if (!r.ok && r.status !== 403 && r.status !== 401)"));
    REQUIRE(has(s, "return r.message || ('Scope preview failed (' + r.status + ')');"));
    REQUIRE(has(s, "count = r.ok && r.data && r.data.data"));
    REQUIRE(has(s, "count === null ? 'The devices matching this scope'"));
    // Not the per-device route (that one is /api/v1/hardware/{id}/sync), and server text is
    // only ever written with textContent.
    REQUIRE_FALSE(has(s, "'/api/v1/hardware/' +"));
    const auto from = s.find("function swSyncDone(");
    const auto to = s.find("document.body.addEventListener('htmx:configRequest'");
    REQUIRE(from != std::string::npos);
    REQUIRE(to != std::string::npos);
    REQUIRE(from < to);
    const std::string sync_js = s.substr(from, to - from);
    // The route refuses a group or whole-fleet run with 400 confirmation_required unless the body
    // carries "confirm": true (software_sync_decision.hpp, confirmation_required). Pinned: those
    // two arms assign it, the spelling `body.confirm = true` occurs exactly twice in the sync
    // script, the body literal starts without it, and the script has no `confirm: true`
    // object-literal spelling.
    REQUIRE(has(s, "body.scope = '__all__'; body.confirm = true;"));
    REQUIRE(has(s, "body.scope = e; body.confirm = true;"));
    REQUIRE(count_of(sync_js, "body.confirm = true") == 2);
    REQUIRE(has(sync_js, "body = { source: 'installed_software' }, what;"));
    REQUIRE_FALSE(has(sync_js, "confirm: true"));
    // The flag is truthful only while the POST waits for the operator's OK.
    REQUIRE(has(sync_js, "return D.confirm({ title: 'Sync now?'"));
    REQUIRE(has(sync_js,
                "return ok ? D.request('POST', '/api/v1/hardware/sync', { json: body }) : null;"));
    REQUIRE(count_of(sync_js, "'/api/v1/hardware/sync'") == 1);
    // A 202 with joined true sent nothing: the toast says so.
    REQUIRE(has(sync_js, "d.joined"));
    REQUIRE(has(sync_js, "(d.joined ? 'A sync of these devices is already running"));
    REQUIRE(has(sync_js, "nothing new was sent. That run asked "));
    REQUIRE(has(sync_js, "d.agents_reached && !d.joined ? 'success' : 'warning'"));
    REQUIRE_FALSE(has(sync_js, "innerHTML"));
    // The result is a toast only: no persistent note is written into the freshness line.
    REQUIRE_FALSE(has(sync_js, "sw-sync-note"));
    REQUIRE_FALSE(has(sync_js, ".inv-fresh"));
    // The shared dialog module is loaded by the shell this script rides.
    REQUIRE(has(kGuardianDetailPageHtml, "/static/yuzu-dialog.js"));
}

// The Inventory sources panel loads once with the full page and only there: the Results and
// Rows swaps must not re-request it. Kills: moving the host into results_region.
TEST_CASE("software page: Inventory sources host loads with the full page only",
          "[inventory][ui]") {
    const auto d = page();
    const std::string html = full({}, d);
    REQUIRE(has(html, "hx-get=\"/fragments/inventory/sources\" hx-trigger=\"load\""));
    REQUIRE_FALSE(has(render_software_page({}, d, SoftwarePageMode::Results),
                      "/fragments/inventory/sources"));
    REQUIRE_FALSE(has(render_software_page({}, d, SoftwarePageMode::Rows),
                      "/fragments/inventory/sources"));
}

TEST_CASE("software page: title rows and drill controls are keyboard-operable", "[inventory][ui]") {
    const std::string h = full({}, page());
    // aria-expanded sits on a button role with a tab stop and the Enter/Space handler.
    REQUIRE(has(h, "aria-expanded=\"false\" data-tog=\"v\" role=\"button\" tabindex=\"0\" "
                   "onkeydown=\"swKey(event,this)\""));
    REQUIRE(has(h, "<button type=\"button\" class=\"inv-devbtn\" data-vers>"));
    REQUIRE(has(h, "<button type=\"button\" class=\"inv-devbtn\" data-devs"));
    REQUIRE_FALSE(has(h, "<span class=\"inv-devbtn\""));
    REQUIRE(has(h, "button.inv-devbtn{background:none;border:0;padding:0;font:inherit}"));
    const std::string v =
        render_software_versions_expansion({}, "Chrome", {{{"1.0", 3, true}}}, false);
    REQUIRE(has(v, "<button type=\"button\" class=\"inv-devbtn\" data-vdevs"));
    REQUIRE_FALSE(has(v, "<span class=\"inv-devbtn\""));
    const std::string sc = software_page_script();
    // The script: swKey ignores nested buttons and drives the row's click. Load-more focus is set
    // by the request's own htmx:afterRequest (so an empty final page and a failure are covered and
    // an unrelated swap cannot consume the marker); it lands on the first visible new row, else the
    // new Load-more button, else the devices filter.
    REQUIRE(has(sc, "function swKey(e, el)"));
    REQUIRE(has(sc, "e.target.closest('button')"));
    REQUIRE(has(sc, "e.preventDefault(); el.click();"));  // Space must not scroll the page
    REQUIRE(has(sc, "window.__swMore = { tb: tr.parentNode, i: tr.sectionRowIndex, btn: el }"));
    // The Find panel's Load more rides the same focus path as the devices table's.
    REQUIRE(has(sc, "act === 'dmore' || act === 'fmore'"));
    REQUIRE(has(sc, "addEventListener('htmx:afterRequest'"));
    REQUIRE(has(sc, "rc.elt !== mo.btn"));
    // Failed Load more: focus goes back to the re-enabled button.
    REQUIRE(has(sc, "if (mo.btn.isConnected) mo.btn.focus()"));
    // An active devices filter is re-applied before choosing the first visible new row.
    REQUIRE(has(sc, "gpSearch(flt)"));
    // The script stays well under MSVC's 16,380-byte raw-literal cap (10.5 KB today).
    REQUIRE(sc.size() < 15000);
    REQUIRE(has(sc, "rows[i].style.display !== 'none'"));
    REQUIRE(has(sc, "rows[mo.i].classList.contains('inv-more')"));
    REQUIRE(has(sc, "box.querySelector('.inv-devfilter')"));
    REQUIRE_FALSE(has(sc, "swMoreFail"));
    REQUIRE_FALSE(has(sc, "mo.tb.rows[mo.i]"));
    // The expansion toggle reads data-tog from the request's element (htmx 2 detail.elt is the target).
    REQUIRE(has(sc, "el = (rc && rc.elt) || e.detail.elt"));
    REQUIRE(has(sc, "location.assign('/login')"));
}

TEST_CASE("software page: the device pointer names the Hardware route in full", "[inventory][ui]") {
    REQUIRE(has(full({}, page()), "<a href=\"/hardware\">Hardware</a> &rarr; Installed software "
                                  "&rarr; Open in Software"));
    SoftwarePageData d = page();
    d.confined = true;
    REQUIRE(has(full({}, d), "Hardware \xE2\x86\x92 Installed software \xE2\x86\x92 Open in Software"));
}

// ───────────────────── Find software panel (SAM-18) ────────────────────────────

namespace {

SoftwareFindRow find_install(std::string agent, std::string host, std::string ver,
                             std::string status = "current") {
    SoftwareFindRow r;
    r.agent_id = std::move(agent);
    r.hostname = std::move(host);
    r.os = "windows";
    r.name = "Example Application";
    r.version = std::move(ver);
    r.path = "C:\\Program Files\\Example Application";
    r.install_type = "installer";
    r.status = std::move(status);
    r.last_confirmed_at = kNow - 3 * 3600;
    r.last_synced = kNow - 3 * 3600;
    return r;
}

SoftwareFindData find_data(std::vector<SoftwareFindRow> rows) {
    SoftwareFindData d;
    d.f.name = "Example Application";
    d.now_secs = kNow;
    d.shown_before = static_cast<std::int64_t>(rows.size());
    d.rows = std::move(rows);
    d.totals = SoftwareFindTotals{1284, 1207, 0, kNow - 1380};
    return d;
}

} // namespace

TEST_CASE("find software: the count card shows installs and devices to a global caller and no "
          "fleet figure to a confined one",
          "[inventory][ui][find]") {
    const std::string g = render_software_find(find_data({find_install("a1", "host-0188", "4.2.1")}));
    REQUIRE(has(g, "<div class=\"h\">Installs</div><div class=\"big\">1,284</div>"));
    REQUIRE(has(g, "<div class=\"h\">Devices</div><div class=\"big\">1,207</div>"));
    REQUIRE(has(g, "Counts as of 23m ago (hourly rollup)."));
    REQUIRE_FALSE(has(g, "Fleet totals are not shown"));

    SoftwareFindData c = find_data({find_install("a1", "host-0188", "4.2.1")});
    c.confined = true;
    c.totals.reset();
    c.totals_omitted = "scope";
    const std::string h = render_software_find(c);
    REQUIRE_FALSE(has(h, "class=\"fs-cards\""));
    REQUIRE_FALSE(has(h, "1,284"));
    REQUIRE(has(h, "Fleet totals are not shown to an account scoped to management groups"));
    REQUIRE(has(h, "rows on devices in your groups"));

    // The other two reasons the model gives for no count.
    SoftwareFindData f = find_data({find_install("a1", "host-0188", "4.2.1")});
    f.totals.reset();
    f.totals_omitted = "filters";
    REQUIRE(has(render_software_find(f), "No count for these filters."));
    f.totals_omitted = "building";
    REQUIRE(has(render_software_find(f), "Counts are still being built."));
}

TEST_CASE("find software: unconfirmed devices sit apart from the count cards", "[inventory][ui][find]") {
    SoftwareFindData d = find_data({find_install("a1", "host-0188", "2.14.1", "unconfirmed")});
    d.f.kind = "java";
    d.f.name = "log4j-core";
    d.totals = SoftwareFindTotals{214, 163, 4, std::nullopt};
    const std::string h = render_software_find(d);
    // The dashed box is a sibling of the card strip, not a tile inside it.
    REQUIRE(has(h, "than one copy</div></div></div><div class=\"fs-apart\" role=\"note\">"));
    REQUIRE(has(h, "<div class=\"big\">4 devices</div>"));
    REQUIRE(has(h, "status=unconfirmed"));
    REQUIRE(has(h, "<span class=\"pill warn\""));
    REQUIRE(has(h, "Counts are computed live when you search."));
    // No unconfirmed devices (or an installs search, which the model gives no such figure for): no box.
    d.totals->devices_unconfirmed = 0;
    REQUIRE_FALSE(has(render_software_find(d), "fs-apart"));
    d.f.kind = "app";
    d.totals->devices_unconfirmed = 4;
    REQUIRE_FALSE(has(render_software_find(d), "fs-apart"));
}

TEST_CASE("find software: the stale pill appears past 48 h and not before", "[inventory][ui][find]") {
    auto row = [](std::int64_t synced) {
        auto r = find_install("a1", "host-0188", "4.2.1");
        r.last_synced = synced;
        return r;
    };
    REQUIRE(has(render_software_find(find_data({row(kNow - 49 * 3600)})), "inv-pill stale"));
    REQUIRE_FALSE(has(render_software_find(find_data({row(kNow - 47 * 3600)})), "inv-pill stale"));
    // Exactly 48 h is not past the window; a device that never synced shows a dash, not a pill.
    REQUIRE_FALSE(has(render_software_find(find_data({row(kNow - 48 * 3600)})), "inv-pill stale"));
    auto never = find_install("a1", "host-0188", "4.2.1");
    never.last_synced.reset();
    REQUIRE_FALSE(has(render_software_find(find_data({never})), "inv-pill stale"));
}

TEST_CASE("find software: every dynamic value is HTML-escaped", "[inventory][ui][find]") {
    auto r = find_install("a\"><img src=x>", "<b>host</b>", "1.0<script>");
    r.path = "C:\\<i>dir</i>";
    r.install_type = "<u>t</u>";
    r.os = "<s>os</s>";
    SoftwareFindData d = find_data({r});
    d.f.name = "<script>alert(1)</script>";
    d.f.version = "\"><x>";
    d.f.status = "unconfirmed";
    const std::string h = render_software_find(d);
    for (const char* raw : {"<script>", "<img", "<b>host", "<i>dir", "<u>t", "<s>os", "<x>"})
        REQUIRE_FALSE(has(h, raw));
    REQUIRE(has(h, "&lt;b&gt;host&lt;/b&gt;"));
    REQUIRE(has(h, "1.0&lt;script&gt;"));
    // The same for a component row and the nothing-found text.
    SoftwareFindData c = find_data({r});
    c.f.kind = "java";
    c.rows->front().anchor_app = "<a>anchor</a>";
    c.rows->front().version_source = "<p>src</p>";
    REQUIRE_FALSE(has(render_software_find(c), "<a>anchor"));
    REQUIRE_FALSE(has(render_software_find(c), "<p>src"));
    SoftwareFindData none = find_data({});
    none.f.name = "<script>alert(1)</script>";
    REQUIRE_FALSE(has(render_software_find(none), "<script>"));
    SoftwareFindData cav = find_data({});
    cav.caveat = "<script>x</script>";
    REQUIRE_FALSE(has(render_software_find(cav), "<script>"));
}

TEST_CASE("find software: no hx-on attribute and no inline event handler in any output",
          "[inventory][ui][find]") {
    SoftwareFindData comp = find_data({find_install("a1", "host-0188", "2.14.1")});
    comp.f.kind = "java";
    comp.totals = SoftwareFindTotals{214, 163, 4, std::nullopt};
    comp.next_cursor = "cur";
    SoftwareFindData more = find_data({find_install("a1", "host-0188", "4.2.1")});
    more.f.cursor = "cur";
    more.next_cursor = "cur2";
    SoftwareFindData degraded;
    degraded.f.name = "x";
    const std::vector<std::string> outs{
        render_software_find(find_data({find_install("a1", "host-0188", "4.2.1")})),
        render_software_find(find_data({})),
        render_software_find(comp),
        render_software_find(more),
        render_software_find(degraded),
        full({}, page()),
    };
    for (const auto& h : outs) {
        REQUIRE_FALSE(has(h, "hx-on"));
        for (const char* handler : {" onclick=", " oninput=", " onchange=", " onsubmit=", " onkeyup="})
            if (&h != &outs.back()) // the page shell keeps its established inline calls
                REQUIRE_FALSE(has(h, handler));
    }
    // The panel's own shell (inside the Full page) adds none either.
    const std::string shell = full({}, page());
    const auto panel = shell.substr(shell.find("id=\"fs-panel\""),
                                    shell.find("id=\"fs-results\"") - shell.find("id=\"fs-panel\""));
    REQUIRE_FALSE(has(panel, "onclick="));
    REQUIRE_FALSE(has(panel, "hx-on"));
    // The chips and the copy button work through the one delegated listener.
    const std::string sc = software_page_script();
    REQUIRE(has(sc, "function fsKind(t)"));
    REQUIRE(has(sc, "closest('[data-fs-kind],[data-fs-copy]')"));
    REQUIRE(sc.size() < 15000);
}

TEST_CASE("find software: the panel is the first block of the page, with Applications, Java, "
          "Python and Node chips and no Native chip",
          "[inventory][ui][find]") {
    const std::string h = full({}, page());
    REQUIRE(has(h, "id=\"fs-panel\""));
    REQUIRE(h.find("id=\"fs-panel\"") < h.find("id=\"sw-kpis\""));
    REQUIRE(has(h, "hx-get=\"/fragments/inventory/software/find\""));
    REQUIRE(has(h, "hx-target=\"#fs-results\""));
    REQUIRE(has(h, "Scope: whole fleet"));
    for (const char* chip : {"data-fs-kind=\"app\" aria-pressed=\"true\">Applications<",
                             "data-fs-kind=\"java\" aria-pressed=\"false\">Java<",
                             "data-fs-kind=\"python\" aria-pressed=\"false\">Python<",
                             "data-fs-kind=\"node\" aria-pressed=\"false\">Node<"})
        REQUIRE(has(h, chip));
    REQUIRE_FALSE(has(h, "Native"));
    SoftwarePageData c = page();
    c.confined = true;
    REQUIRE(has(full({}, c), "Scope: your management groups"));
    REQUIRE(full({}, c).find("id=\"fs-panel\"") != std::string::npos);
}

TEST_CASE("find software: rows read application, version, device, newest version first",
          "[inventory][ui][find]") {
    const std::string h = render_software_find(find_data({find_install("a1", "host-0001", "4.2.0"),
                                                          find_install("a2", "host-0002", "4.2.1"),
                                                          find_install("a3", "host-0003", "4.2.1")}));
    const auto at = [&](const std::string& s) { return h.find(s); };
    REQUIRE(at("<span class=\"inv-mono\">4.2.1</span> <span class=\"inv-grey\">&middot; 2 installs "
               "on this page") < at("host-0001"));
    REQUIRE(at("host-0002") < at("host-0003")); // read order kept inside a version
    REQUIRE(at("host-0003") < at("<span class=\"inv-mono\">4.2.0</span>"));
    REQUIRE(at("/hardware/ci?id=a2") != std::string::npos);
    REQUIRE(has(h, "<th scope=\"col\">Install type</th>"));
    REQUIRE(has(h, ">Last confirmed</th>"));
    REQUIRE(has(h, "download=\"software-installs.csv\""));
    REQUIRE(has(h, "/api/v1/inventory/software?name=Example%20Application&amp;format=csv"));
    REQUIRE(has(h, "/api/v1/inventory/software?name=Example%20Application&amp;limit=50"));
}

TEST_CASE("find software: versions the comparator ties but that are written differently get one "
          "header each, the greater string first",
          "[inventory][ui][find]") {
    // 1.0 and 1.0.0 tie in the catalogue's version order; a sort on that alone leaves equal strings
    // interleaved (1.0, 1.0.0, 1.0) and the group loop would print three headers.
    const std::string h = render_software_find(find_data({find_install("a1", "host-0001", "1.0"),
                                                          find_install("a2", "host-0002", "1.0.0"),
                                                          find_install("a3", "host-0003", "1.0")}));
    const auto count = [&](const std::string& needle) {
        std::size_t n = 0;
        for (auto p = h.find(needle); p != std::string::npos; p = h.find(needle, p + 1))
            ++n;
        return n;
    };
    REQUIRE(count("<tr class=\"fs-vgrp\">") == 2);
    REQUIRE(count("<span class=\"inv-mono\">1.0</span> <span class=\"inv-grey\">&middot; 2 installs "
                  "on this page") == 1);
    REQUIRE(count("<span class=\"inv-mono\">1.0.0</span> <span class=\"inv-grey\">&middot; 1 installs "
                  "on this page") == 1);
    const auto at = [&](const std::string& s) { return h.find(s); };
    REQUIRE(at("host-0002") < at("host-0001")); // the greater string's group first
    REQUIRE(at("host-0001") < at("host-0003")); // read order kept inside a group
}

TEST_CASE("find software: the filters ride every emitted URL in one order; only the fragment and the "
          "component REST call carry the kind",
          "[inventory][ui][find]") {
    SoftwareFindData d = find_data({find_install("a1", "host-0188", "4.2.1")});
    d.f.kind = "python";
    d.f.version = "4.2.1";
    d.f.version_min = "2.0";
    d.f.version_max = "4.9";
    d.f.status = "unconfirmed";
    d.next_cursor = "c2:abc";
    d.shown_before = 50;
    const std::string filters = "name=Example%20Application&amp;kind=python&amp;version=4.2.1&amp;"
                                "version_min=2.0&amp;version_max=4.9&amp;status=unconfirmed";
    const std::string h = render_software_find(d);
    REQUIRE(has(h, "/fragments/inventory/software/find?" + filters + "&amp;cursor=c2%3Aabc&amp;shown=50"));
    REQUIRE(has(h, "/api/v1/inventory/software/components?" + filters + "&amp;limit=50"));
    REQUIRE(has(h, "/api/v1/inventory/software/components?" + filters + "&amp;format=csv"));

    d.f.kind = "app";
    const std::string a = render_software_find(d);
    const std::string app_filters = "name=Example%20Application&amp;version=4.2.1&amp;version_min=2.0&amp;"
                                    "version_max=4.9&amp;status=unconfirmed";
    REQUIRE(has(a, "/api/v1/inventory/software?" + app_filters + "&amp;limit=50"));
    REQUIRE(has(a, "/api/v1/inventory/software?" + app_filters + "&amp;format=csv"));
    REQUIRE(has(a, "/fragments/inventory/software/find?name=Example%20Application&amp;kind=app&amp;"
                   "version=4.2.1"));
}

TEST_CASE("find software: a degraded read renders the retry banner and a refusal a caveat, never an "
          "empty table",
          "[inventory][ui][find]") {
    SoftwareFindData d;
    d.f.name = "Example Application";
    const std::string h = render_software_find(d); // rows nullopt
    REQUIRE(has(h, "Inventory store unavailable."));
    REQUIRE(has(h, "data-act=\"retry\" hx-get=\"/fragments/inventory/software/find?name=Example%20Application"));
    REQUIRE_FALSE(has(h, "Nothing found"));
    REQUIRE_FALSE(has(h, "<table"));
    SoftwareFindData cav;
    cav.caveat = "that cursor was issued for another filter set";
    const std::string c = render_software_find(cav);
    REQUIRE(has(c, "inv-caveat"));
    REQUIRE_FALSE(has(c, "<table"));
    // A Load-more page degrades inside its own row.
    SoftwareFindData more = d;
    more.f.cursor = "cur";
    REQUIRE(render_software_find(more).starts_with("<tr><td colspan=\"8\" class=\"fs-msg\">"));
}

TEST_CASE("find software: nothing found is a real zero that offers the component search; Load more "
          "carries the filters and the cursor",
          "[inventory][ui][find]") {
    const std::string none = render_software_find(find_data({}));
    REQUIRE(has(none, "Nothing found."));
    REQUIRE(has(none, "data-fs-kind=\"java\">Search Java components for Example Application<"));
    REQUIRE_FALSE(has(none, "<table"));
    SoftwareFindData comp = find_data({});
    comp.f.kind = "java";
    const std::string cn = render_software_find(comp);
    REQUIRE(has(cn, "Nothing found."));
    REQUIRE(has(cn, "Coverage."));
    REQUIRE_FALSE(has(cn, "Search Java components"));

    SoftwareFindData d = find_data({find_install("a1", "host-0188", "4.2.1")});
    d.f.version_min = "2.0";
    d.f.version_max = "4.9";
    d.next_cursor = "c2:abc";
    d.shown_before = 50;
    const std::string h = render_software_find(d);
    REQUIRE(has(h, "data-act=\"fmore\" hx-get=\"/fragments/inventory/software/find?name=Example%20Application"
                   "&amp;kind=app&amp;version_min=2.0&amp;version_max=4.9&amp;cursor=c2%3Aabc&amp;shown=50\""));
    REQUIRE(has(h, "hx-target=\"closest tr\""));
    REQUIRE(has(h, "Load 50 more rows"));
    // The next page is rows only: no cards, no table frame.
    SoftwareFindData page2 = d;
    page2.f.cursor = "c2:abc";
    page2.next_cursor.clear();
    const std::string r = render_software_find(page2);
    REQUIRE(r.starts_with("<tr"));
    REQUIRE_FALSE(has(r, "fs-cards"));
    REQUIRE_FALSE(has(r, "<table"));
    REQUIRE(has(r, "All 50 matching rows are loaded."));
}

TEST_CASE("find software: Last confirmed and Last synced are separate cells in column order; a "
          "never-confirmed row shows a dash",
          "[inventory][ui][find]") {
    auto r = find_install("a1", "host-0188", "4.2.1");
    r.last_confirmed_at = kNow - 3 * 3600;
    r.last_synced = kNow - 5 * 3600;
    const std::string h = render_software_find(find_data({r}));
    REQUIRE(h.find(">Last confirmed</th>") < h.find(">Last synced</th>"));
    // status -> Last confirmed (3 h) -> Last synced (5 h): swapping the two columns fails here.
    REQUIRE(has(h, "<span class=\"pill ok\">current</span></td><td><span class=\"inv-grey\">3h ago</span></td>"
                   "<td><span class=\"inv-grey\">5h ago</span></td></tr>"));
    r.last_confirmed_at = 0;
    const std::string n = render_software_find(find_data({r}));
    REQUIRE(has(n, "<span class=\"pill ok\">current</span></td><td><span class=\"inv-grey\">\xE2\x80\x94</span></td>"
                   "<td><span class=\"inv-grey\">5h ago</span></td></tr>"));
}

TEST_CASE("find software: absent values render as a dash, the OS falls back to the ecosystem, and "
          "disabled and unrecognised statuses are told apart",
          "[inventory][ui][find]") {
    const std::string dash = "<span class=\"inv-grey\">\xE2\x80\x94</span>";
    const std::string disabled =
        "<span class=\"pill idle\" title=\"this source is switched off on the device\">disabled</span>";
    const std::string unconfirmed =
        "<span class=\"pill warn\" title=\"not confirmed by the last report, or the device has "
        "sent no report for 72 h\">unconfirmed</span>";
    // The cells after the host link of the page's one data row, up to its closing tag (the
    // version-group header is a different <tr>).
    const auto cells = [](const SoftwareFindRow& r) {
        const std::string h = render_software_find(find_data({r}));
        const auto b = h.find("</a></td>", h.find("<tr><td>")) + std::string_view("</a></td>").size();
        return h.substr(b, h.find("</tr>", b) - b);
    };
    SoftwareFindRow bare;
    bare.agent_id = "a1";
    bare.hostname = "host-0188";
    bare.status = "disabled";
    // Nothing known but the host and its status: every other cell is a dash, in column order
    // (OS, version, location, install type, status, last confirmed, last synced).
    REQUIRE(cells(bare) == "<td>" + dash + "</td><td class=\"inv-mono\">" + dash + "</td><td>" + dash +
                               "</td><td class=\"inv-mono\">" + dash + "</td><td>" + disabled +
                               "</td><td>" + dash + "</td><td>" + dash + "</td>");

    // No status, or one the model does not name, is the fail-safe "unconfirmed".
    bare.status = "";
    REQUIRE(has(cells(bare), "<td>" + unconfirmed + "</td>"));
    bare.status = "stale";
    REQUIRE(has(cells(bare), "<td>" + unconfirmed + "</td>"));

    // The roster's OS names the family; without one the ecosystem's family stands in; an
    // ecosystem with no OS family (python) and no roster OS has nothing to show.
    bare.ecosystem = "brew";
    REQUIRE(cells(bare).starts_with("<td><span class=\"inv-pill mac\">macOS</span></td>"));
    bare.ecosystem = "python";
    REQUIRE(cells(bare).starts_with("<td>" + dash + "</td>"));
    // An OS string that names no known family is shown as the roster wrote it.
    bare.os = "FreeBSD";
    REQUIRE(cells(bare).starts_with("<td><span class=\"inv-pill\">FreeBSD</span></td>"));
}

TEST_CASE("find software: an empty page is told apart by its cursor, so a Load button is only ever "
          "pointed at when one is there",
          "[inventory][ui][find]") {
    // Empty first page, more behind it: the notice and the button.
    SoftwareFindData first = find_data({});
    first.next_cursor = "c2:abc";
    const std::string f = render_software_find(first);
    REQUIRE(has(f, "No devices on this page; more may be in later pages."));
    REQUIRE(has(f, "data-act=\"fmore\""));
    REQUIRE_FALSE(has(f, "Nothing found"));
    // Empty continuation, more behind it: the button, and no notice piled up beside it.
    SoftwareFindData mid = first;
    mid.f.cursor = "c1:abc";
    const std::string m = render_software_find(mid);
    REQUIRE(m.starts_with("<tr"));
    REQUIRE(has(m, "data-act=\"fmore\""));
    REQUIRE_FALSE(has(m, "later pages"));
    // Empty terminal continuation (the count was an exact multiple of the page size): the
    // completion line, and nothing pointing at a button.
    SoftwareFindData end = find_data({});
    end.f.cursor = "c1:abc";
    end.shown_before = 100;
    const std::string e = render_software_find(end);
    REQUIRE(has(e, "All 100 matching rows are loaded."));
    REQUIRE_FALSE(has(e, "later pages"));
    REQUIRE_FALSE(has(e, "data-act=\"fmore\""));
}

namespace {
/// {controls whose request targets #fs-results, how many of those carry the shared sync scope}.
/// An array, not a pair: Catch2 prints a range on failure ({ 2, 1 }), a pair as {?}.
std::array<std::size_t, 2> results_controls(const std::string& h) {
    const std::string target = "hx-target=\"#fs-results\"";
    std::size_t all = 0, synced = 0;
    for (auto p = h.find(target); p != std::string::npos; p = h.find(target, p + 1)) {
        ++all;
        const auto tag = h.substr(h.rfind('<', p), h.find('>', p) - h.rfind('<', p));
        synced += tag.find("hx-sync=\"#fs-form:replace\"") != std::string::npos ? 1 : 0;
    }
    return {all, synced};
}
} // namespace

TEST_CASE("find software: every control that re-runs the search shares the form's sync scope, so a "
          "slow earlier response cannot overwrite a newer search",
          "[inventory][ui][find]") {
    using Counts = std::array<std::size_t, 2>;
    // The form (the panel on the page).
    REQUIRE(results_controls(full({}, page())) == Counts{1, 1});
    // The status pill's x on a status-filtered result.
    SoftwareFindData st = find_data({find_install("a1", "host-0188", "4.2.1", "unconfirmed")});
    st.f.status = "unconfirmed";
    REQUIRE(results_controls(render_software_find(st)) == Counts{1, 1});
    // A component result with unconfirmed devices: "show only these", and with a status filter the
    // pill's x as well.
    SoftwareFindData comp = find_data({find_install("a1", "host-0188", "2.14.1", "unconfirmed")});
    comp.f.kind = "java";
    comp.totals = SoftwareFindTotals{214, 163, 4, std::nullopt};
    REQUIRE(results_controls(render_software_find(comp)) == Counts{1, 1});
    comp.f.status = "unconfirmed";
    REQUIRE(results_controls(render_software_find(comp)) == Counts{2, 2});
    // Retry on the degraded banner, first page and inside a Load-more row.
    SoftwareFindData degraded;
    degraded.f.name = "x";
    REQUIRE(results_controls(render_software_find(degraded)) == Counts{1, 1});
    degraded.f.cursor = "cur";
    REQUIRE(results_controls(render_software_find(degraded)) == Counts{1, 1});
}

TEST_CASE("find software: the per-device software tab gains Install type and Location columns",
          "[inventory][ui][find]") {
    SoftwareEntry e;
    e.name = "Example Application";
    e.version = "4.2.1";
    e.install_type = "installer";
    e.install_location = "C:\\<b>Apps</b>";
    SoftwareEntry bare;
    bare.name = "Example Runtime";
    const std::string h = render_hardware_software_lens("a1", std::vector<SoftwareEntry>{e, bare},
                                                         false, true, {}, kNow);
    REQUIRE(has(h, "<th>Ecosystem</th><th>Install type</th><th>Location</th></tr>"));
    REQUIRE(has(h, "<td class=\"hw-mono\">installer</td>"));
    REQUIRE(has(h, "title=\"C:\\&lt;b&gt;Apps&lt;/b&gt;\""));
    REQUIRE_FALSE(has(h, "<b>Apps"));
}
