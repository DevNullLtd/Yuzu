/**
 * test_dex_perf_model.cpp — F2a fleet performance read model + renderers + routes.
 *
 *  - dex_perf_rules: forged-value posture (clamp pct lies, reject absurd-finite
 *    latency, nullopt on inf/nan/negative/garbage) + the nearest-rank pin
 *    (n=2 → p90 = MAX, the A4 grill fix — shared with recompute_metrics).
 *  - fleet_now: absent-not-zero (no reporters → nullopt stats, never 0).
 *  - cohorts: empty-cohort suppression at the one-device floor, "(untagged)" residual sorts last,
 *    population-descending order.
 *  - device_list: worst-first sort, not-reporting complement (Windows only),
 *    cohort filter incl. the untagged residual, limit cap.
 *  - renderers: real aggregations or honest placeholders; cohort values and
 *    agent ids are HTML-escaped (no stored XSS); suppression text renders.
 *  - routes: GuaranteedState:Read gate; honest "unavailable" without a provider.
 */
#include "agent_registry.hpp"
#include "dex_perf_model.hpp"
#include "dex_perf_rules.hpp"
#include "dex_routes.hpp"
#include "execution_scope_rules.hpp" // execution_owner_key: the owner-admits closure server.cpp builds
#include "guaranteed_state_store.hpp"
#include "live_outcome.hpp" // kAllLiveResultStatuses: the builders' status token set
#include "pg/pg_pool.hpp"
#include "rest_api_v1.hpp"
#include "runtime_config_store.hpp"
#include "tag_store.hpp"
#include "test_dex_perf_api_double.hpp"
#include "test_route_sink.hpp"
#include "../../../agents/plugins/echo/src/echo_schema_registry.hpp" // registry tripwire only

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <chrono>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
namespace rules = yuzu::server::detail;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own GuaranteedStateStore against a clone of this schema
// (ADR-0038 migration).
yuzu::test::PgTestTemplate guardian_pg_tpl{"guardianstate", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

DexPerfDevice dev(const std::string& id, std::optional<double> cpu, std::optional<double> commit,
                  std::optional<double> lat, const std::string& cohort = "",
                  const std::string& os = "windows") {
    DexPerfDevice d;
    d.agent_id = id;
    d.os = os;
    d.cpu_pct = cpu;
    d.commit_pct = commit;
    d.disk_lat_ms = lat;
    d.cohort = cohort;
    return d;
}

/// A snapshot with `n` reporting devices in cohort "a" and `m` in cohort "b".
DexPerfSnapshot two_cohorts(int n, int m) {
    DexPerfSnapshot snap;
    snap.cohort_key = "model";
    snap.available_keys = {"model"};
    for (int i = 0; i < n; ++i)
        snap.devices.push_back(dev("a-" + std::to_string(i), 10.0 + i, 50.0, 1.0, "a"));
    for (int i = 0; i < m; ++i)
        snap.devices.push_back(dev("b-" + std::to_string(i), 40.0 + i, 70.0, 3.0, "b"));
    return snap;
}

} // namespace

// ── dex_perf_rules ───────────────────────────────────────────────────────────

TEST_CASE("perf tag parsing: forged-value posture", "[dex][perf][rules]") {
    // Normal values pass.
    CHECK(rules::parse_perf_cpu_pct("42.5") == 42.5);
    CHECK(rules::parse_perf_disk_lat_ms("3.25") == 3.25);
    // A >100% percentage is a lie, not an outlier — CLAMP.
    CHECK(rules::parse_perf_cpu_pct("250") == 100.0);
    // Latency has no semantic bound — absurd-but-finite is REJECTED (clamping
    // would still poison the average with the ceiling).
    CHECK_FALSE(rules::parse_perf_disk_lat_ms("1e308"));
    CHECK_FALSE(rules::parse_perf_disk_lat_ms("1000001"));
    // std::stod does NOT throw on inf/nan — both must be rejected.
    CHECK_FALSE(rules::parse_perf_cpu_pct("inf"));
    CHECK_FALSE(rules::parse_perf_cpu_pct("nan"));
    CHECK_FALSE(rules::parse_perf_cpu_pct("-1"));
    CHECK_FALSE(rules::parse_perf_cpu_pct(""));
    CHECK_FALSE(rules::parse_perf_cpu_pct("garbage"));
    // Over-long inputs are rejected before parsing.
    CHECK_FALSE(rules::parse_perf_cpu_pct(std::string(64, '1')));
}

TEST_CASE("nearest-rank percentile: n=2 p90 is the MAX, not the MIN",
          "[dex][perf][rules][pin]") {
    // The A4 grill fix: floor((n−1)·p) under-reports high percentiles in small
    // fleets. This pin holds for BOTH consumers (recompute_metrics gauges and
    // the F2a read model) because they share this one function.
    std::vector<double> two{1.0, 9.0};
    CHECK(rules::nearest_rank(two, 0.90) == 9.0);
    CHECK(rules::nearest_rank(two, 0.50) == 1.0);
    std::vector<double> one{5.0};
    CHECK(rules::nearest_rank(one, 0.90) == 5.0);
}

TEST_CASE("dex_perf_os_from_session: normalizes to the closed token set",
          "[dex][perf][rules][os]") {
    CHECK(rules::dex_perf_os_from_session("windows") == "windows");
    CHECK(rules::dex_perf_os_from_session("Windows 11") == "windows");
    CHECK(rules::dex_perf_os_from_session("linux") == "linux");
    CHECK(rules::dex_perf_os_from_session("Linux 6.8") == "linux");
    CHECK(rules::dex_perf_os_from_session("darwin") == "macos");
    CHECK(rules::dex_perf_os_from_session("Darwin 24.0") == "macos");
    CHECK(rules::dex_perf_os_from_session("macos") == "macos");
    // The bug this function fixes: "darwin" CONTAINS "win" — a substring
    // match would misclassify this as Windows.
    CHECK(rules::dex_perf_os_from_session("darwin") != "windows");
    CHECK(rules::dex_perf_os_from_session("freebsd").empty());
    CHECK(rules::dex_perf_os_from_session("").empty());
}

TEST_CASE("dex_perf_os_from_session: non-shipped macOS spellings fold to macos (Apps fleet normaliser)",
          "[dex][perf][rules][os]") {
    for (const char* os : {"darwin24.1", "macos14", "Darwin", "MacOS"})
        CHECK(rules::dex_perf_os_from_session(os) == "macos");
    CHECK(rules::dex_perf_os_from_session("haiku").empty());
}

TEST_CASE("dex_fleet_os_label: normalised token; unknown passes through raw",
          "[dex][perf][rules][os]") {
    for (const char* os : {"darwin24.1", "Darwin 24.0", "macos14"})
        CHECK(rules::dex_fleet_os_label(os) == "macos");
    CHECK(rules::dex_fleet_os_label("Windows 11") == "windows");
    CHECK(rules::dex_fleet_os_label("haiku") == "haiku");
    CHECK(rules::dex_fleet_os_label("").empty());
}

TEST_CASE("dex_perf_os_collects: only OSes with a real perf collector today",
          "[dex][perf][rules][os]") {
    CHECK(rules::dex_perf_os_collects("windows"));
    CHECK(rules::dex_perf_os_collects("linux"));
    CHECK_FALSE(rules::dex_perf_os_collects("macos")); // kPlanned, not yet real
    CHECK_FALSE(rules::dex_perf_os_collects(""));
}

// ── fleet_now ────────────────────────────────────────────────────────────────

TEST_CASE("fleet_now: absent-not-zero + honest denominators", "[dex][perf][model]") {
    DexPerfSnapshot snap;
    // Two online Windows agents, neither reporting; one mac agent.
    snap.devices.push_back(dev("w1", std::nullopt, std::nullopt, std::nullopt));
    snap.devices.push_back(dev("w2", std::nullopt, std::nullopt, std::nullopt));
    snap.devices.push_back(dev("m1", std::nullopt, std::nullopt, std::nullopt, "", "macos"));
    auto now = dex_perf_fleet_now(snap);
    CHECK_FALSE(now.cpu);
    CHECK_FALSE(now.commit);
    CHECK_FALSE(now.disk_lat);
    CHECK(now.reporting == 0);
    CHECK(now.windows_online == 2);

    // One reporter: stats exist, population is honest.
    snap.devices.push_back(dev("w3", 20.0, 60.0, 2.0));
    now = dex_perf_fleet_now(snap);
    REQUIRE(now.cpu);
    CHECK(now.cpu->n == 1);
    CHECK(now.cpu->avg == 20.0);
    CHECK(now.cpu->max == 20.0);
    CHECK(now.reporting == 1);
    CHECK(now.windows_online == 3);
}

TEST_CASE("fleet_now: per-OS online + reporting denominators", "[dex][perf][model][os]") {
    DexPerfSnapshot snap;
    // Two Windows (one reporting), one Linux (reporting), two macOS (neither
    // reporting — no collector yet), one unrecognized OS (online, never
    // reporting, never counted in any *_online bucket).
    snap.devices.push_back(dev("w1", 10.0, std::nullopt, std::nullopt, "", "windows"));
    snap.devices.push_back(dev("w2", std::nullopt, std::nullopt, std::nullopt, "", "windows"));
    snap.devices.push_back(dev("l1", 20.0, std::nullopt, std::nullopt, "", "linux"));
    snap.devices.push_back(dev("m1", std::nullopt, std::nullopt, std::nullopt, "", "macos"));
    snap.devices.push_back(dev("m2", std::nullopt, std::nullopt, std::nullopt, "", "macos"));
    snap.devices.push_back(dev("u1", std::nullopt, std::nullopt, std::nullopt, "", ""));
    auto now = dex_perf_fleet_now(snap);
    CHECK(now.windows_online == 2);
    CHECK(now.linux_online == 1);
    CHECK(now.macos_online == 2);
    CHECK(now.reporting == 2); // w1 + l1
    CHECK(now.reporting_windows == 1);
    CHECK(now.reporting_linux == 1);
    CHECK(now.reporting_macos == 0);
    // OS-aware denominator (#1845): Windows + Linux only; macOS and the
    // unrecognized OS are online but have no collector. windows_online unchanged.
    CHECK(now.perf_capable_online == 3);
    CHECK(now.perf_capable_online == now.windows_online + now.linux_online);
}

TEST_CASE("fleet_now: partial reporters count once, per-metric n varies",
          "[dex][perf][model]") {
    DexPerfSnapshot snap;
    snap.devices.push_back(dev("w1", 10.0, std::nullopt, std::nullopt)); // cpu only
    snap.devices.push_back(dev("w2", 30.0, 50.0, std::nullopt));         // cpu+commit
    auto now = dex_perf_fleet_now(snap);
    CHECK(now.reporting == 2);
    REQUIRE(now.cpu);
    CHECK(now.cpu->n == 2);
    CHECK(now.cpu->avg == 20.0);
    REQUIRE(now.commit);
    CHECK(now.commit->n == 1);
    CHECK_FALSE(now.disk_lat); // nobody reported it — absent
}

// ── cohorts ──────────────────────────────────────────────────────────────────

TEST_CASE("cohorts: one-device floor publishes a small cohort + untagged residual last + "
          "population sort",
          "[dex][perf][model][cohorts]") {
    auto snap = two_cohorts(12, 4); // "b" (4 devices) was below the old floor of 10
    snap.devices.push_back(dev("u-1", 5.0, 40.0, 0.5, ""));
    snap.devices.push_back(dev("u-2", 6.0, 41.0, 0.6, ""));
    snap.devices.push_back(dev("idle", std::nullopt, std::nullopt, std::nullopt, "a"));

    auto rows = dex_perf_cohorts(snap);
    REQUIRE(rows.size() == 3);
    // Population-descending, untagged ALWAYS last.
    CHECK(rows[0].cohort == "a");
    CHECK(rows[0].devices == 12); // the non-reporting "idle" device is NOT counted
    CHECK_FALSE(rows[0].suppressed);
    REQUIRE(rows[0].cpu);
    CHECK(rows[0].cpu->n == 12);
    CHECK(rows[1].cohort == "b");
    CHECK(rows[1].devices == 4);
    CHECK_FALSE(rows[1].suppressed); // 4 >= kDexCohortFloor (1): published, stats present
    REQUIRE(rows[1].cpu);
    CHECK(rows[1].cpu->n == 4);
    CHECK(rows[2].cohort == ""); // the residual
    CHECK(rows[2].devices == 2);
    CHECK_FALSE(rows[2].suppressed); // 2 devices: published too
}

// ── device_list ──────────────────────────────────────────────────────────────

TEST_CASE("device_list: worst-first, cohort filter, untagged, limit",
          "[dex][perf][model][devices]") {
    auto snap = two_cohorts(3, 3); // cpu: a={10,11,12}, b={40,41,42}
    snap.devices.push_back(dev("u-1", 99.0, 1.0, 0.1, ""));

    auto rows = dex_perf_device_list(snap, DexPerfMetric::kCpu, false, std::nullopt, 50);
    REQUIRE(rows.size() == 7);
    CHECK(rows[0].agent_id == "u-1"); // worst first
    CHECK(rows[0].fleet_pctile == 100);
    CHECK(rows[6].agent_id == "a-0");

    // Cohort filter.
    rows = dex_perf_device_list(snap, DexPerfMetric::kCpu, false, std::string("b"), 50);
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].cpu_pct == 42.0);

    // The untagged residual is cohort_filter == "".
    rows = dex_perf_device_list(snap, DexPerfMetric::kCpu, false, std::string(""), 50);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].agent_id == "u-1");

    // Limit caps after sorting (the WORST survive).
    rows = dex_perf_device_list(snap, DexPerfMetric::kCpu, false, std::nullopt, 2);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].agent_id == "u-1");
}

TEST_CASE("device_list: not-reporting complement excludes a non-collecting OS", "[dex][perf][model][devices]") {
    DexPerfSnapshot snap;
    snap.devices.push_back(dev("w-quiet", std::nullopt, std::nullopt, std::nullopt));
    snap.devices.push_back(dev("w-loud", 10.0, 50.0, 1.0));
    snap.devices.push_back(dev("mac", std::nullopt, std::nullopt, std::nullopt, "", "macos"));
    auto rows = dex_perf_device_list(snap, DexPerfMetric::kCpu, true, std::nullopt, 50);
    REQUIRE(rows.size() == 1); // the mac is not EXPECTED to report — not listed
    CHECK(rows[0].agent_id == "w-quiet");
    CHECK(rows[0].fleet_pctile == -1); // no value for the sort metric
    CHECK(rows[0].os == "windows");
}

TEST_CASE("device_list: os field + not-reporting spans every collecting OS",
          "[dex][perf][model][devices][os]") {
    DexPerfSnapshot snap;
    snap.devices.push_back(dev("w-quiet", std::nullopt, std::nullopt, std::nullopt, "", "windows"));
    snap.devices.push_back(dev("l-quiet", std::nullopt, std::nullopt, std::nullopt, "", "linux"));
    snap.devices.push_back(dev("mac", std::nullopt, std::nullopt, std::nullopt, "", "macos"));
    auto rows = dex_perf_device_list(snap, DexPerfMetric::kCpu, true, std::nullopt, 50);
    // Both windows and linux collect today (dex_perf_os_collects); macos does not.
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].agent_id == "l-quiet"); // sorted by agent_id
    CHECK(rows[0].os == "linux");
    CHECK(rows[1].agent_id == "w-quiet");
    CHECK(rows[1].os == "windows");
}

TEST_CASE("metric token round-trip + unknown falls back to cpu", "[dex][perf][model]") {
    CHECK(dex_perf_metric_from_token("commit") == DexPerfMetric::kCommit);
    CHECK(dex_perf_metric_from_token("disk_lat") == DexPerfMetric::kDiskLat);
    CHECK(dex_perf_metric_from_token("bogus") == DexPerfMetric::kCpu);
    CHECK(std::string(dex_perf_metric_token(DexPerfMetric::kDiskLat)) == "disk_lat");
}

// ── renderers ────────────────────────────────────────────────────────────────

TEST_CASE("perf fragment: real aggregations, no suppression at the one-device floor, "
          "Performance tab",
          "[dex][perf][render]") {
    auto snap = two_cohorts(12, 4);
    auto html = render_dex_perf_fragment(snap, 7);
    CHECK(html.find("Fleet performance") != std::string::npos);
    CHECK(html.find("Performance") != std::string::npos); // the 5th subnav tab
    CHECK(html.find("n too small") == std::string::npos); // cohort "b" (4) is published
    CHECK(html.find("below the floor of 1 reporting devices") != std::string::npos);
    CHECK(html.find("Windows and Linux") != std::string::npos); // coverage honesty (C1)
    CHECK(html.find("of 16 perf-capable online") != std::string::npos);
    CHECK(html.find("/fragments/dex/perf/devices?metric=cpu") != std::string::npos); // drill
}

namespace {
// Exactly one <style> block, and it carries the DEX sheet (a known .dx- rule).
bool one_dx_style(const std::string& h) {
    const auto open = h.find("<style>");
    if (open == std::string::npos || h.find("<style>", open + 1) != std::string::npos)
        return false;
    const auto close = h.find("</style>", open);
    const auto rule = h.find(".dx-ctl{", open);
    return close != std::string::npos && rule != std::string::npos && rule < close;
}
} // namespace

TEST_CASE("perf fragment: carries exactly one DEX style block", "[dex][perf][render]") {
    CHECK(one_dx_style(render_dex_perf_fragment(two_cohorts(12, 4), 7)));
}

TEST_CASE("perf fragment: App Performance is a top-level tab, and the buried "
          "inline CTA is now a plain cross-reference to it",
          "[dex][perf][render]") {
    auto snap = two_cohorts(1, 0);
    auto html = render_dex_perf_fragment(snap, 7);
    // The new sibling tab is present alongside "Performance" (not a replacement).
    CHECK(html.find("/fragments/dex/perf/apps") != std::string::npos);
    CHECK(html.find(">App Performance<") != std::string::npos);
    // The old buried special call-to-action wording is gone...
    CHECK(html.find("Open application performance over time") == std::string::npos);
    // ...replaced by a plain mention of the tab, not an actionable link of its own.
    CHECK(html.find("App Performance</b> tab above") != std::string::npos);
}

TEST_CASE("perf fragment: empty fleet renders honest placeholders, never zeros",
          "[dex][perf][render]") {
    DexPerfSnapshot snap; // nobody online, no tags
    auto html = render_dex_perf_fragment(snap, 7);
    CHECK(html.find("No perf telemetry yet") != std::string::npos);
    CHECK(html.find("No tags on the fleet yet") != std::string::npos);
}

TEST_CASE("perf fragment: cohort values are HTML-escaped (no stored XSS)",
          "[dex][perf][render][security]") {
    DexPerfSnapshot snap;
    snap.cohort_key = "model";
    snap.available_keys = {"model"};
    for (int i = 0; i < 12; ++i)
        snap.devices.push_back(
            dev("d-" + std::to_string(i), 10.0, 50.0, 1.0, "<script>alert(1)</script>"));
    auto html = render_dex_perf_fragment(snap, 7);
    CHECK(html.find("<script>alert(1)</script>") == std::string::npos);
    CHECK(html.find("&lt;script&gt;") != std::string::npos);
}

// #7535: a cohort key or value that carries a zero-width character prints a marker in its text and
// keeps its raw bytes in every form value and URL, or the filter would stop matching its own cohort.
TEST_CASE("perf fragment: a cohort option value keeps its raw bytes while its label is marked",
          "[dex][perf][render][marking]") {
    const std::string zwsp = "\xE2\x80\x8B";
    DexPerfSnapshot snap;
    snap.cohort_key = "mo" + zwsp + "del";
    snap.available_keys = {snap.cohort_key};
    for (int i = 0; i < 3; ++i)
        snap.devices.push_back(dev("a-" + std::to_string(i), 10.0, 50.0, 1.0, "a" + zwsp));
    for (int i = 0; i < 3; ++i)
        snap.devices.push_back(dev("b-" + std::to_string(i), 40.0, 70.0, 3.0, "b"));
    const auto html = render_dex_perf_fragment(snap, 7);
    // The key picker's option: raw value, marked label.
    CHECK(html.find("<option value=\"mo" + zwsp + "del\" selected>mo&lt;U+200B&gt;del</option>") !=
          std::string::npos);
    // The cohort's cell is marked, and its drill link carries the raw bytes.
    CHECK(html.find(">a&lt;U+200B&gt;</button>") != std::string::npos);
    CHECK(html.find("cohort_value=a%E2%80%8B") != std::string::npos);
    // The A/B cohort pickers: raw option values, marked labels.
    CHECK(html.find("<option value=\"a" + zwsp + "\"") != std::string::npos);
    CHECK(html.find(">a&lt;U+200B&gt;</option>") != std::string::npos);
    // Never inside a tag.
    for (std::size_t at = html.find('<'); at != std::string::npos; at = html.find('<', at + 1)) {
        const auto end = html.find('>', at);
        REQUIRE(end != std::string::npos);
        INFO(html.substr(at, end - at));
        CHECK(html.substr(at, end - at).find("&lt;U+") == std::string::npos);
    }
}

TEST_CASE("devices fragment: titles, escape, honest empty states", "[dex][perf][render]") {
    auto snap = two_cohorts(3, 0);
    snap.devices.push_back(dev("<img src=x>", 50.0, 50.0, 1.0, "a"));

    auto worst = render_dex_perf_devices_fragment(snap, DexPerfMetric::kCpu, false, std::nullopt,
                                                  50, 7);
    CHECK(worst.find("Worst devices by current CPU") != std::string::npos);
    CHECK(worst.find("<img src=x>") == std::string::npos); // agent_id escaped
    CHECK(worst.find("&lt;img") != std::string::npos);
    // Its back link and device drills are text-link buttons, and a pane swap drops the previous
    // fragment's <style>: the shared reset rule must ride in this fragment (else they paint as
    // user-agent buttons).
    CHECK(worst.find("<button type=\"button\" class=\"dx-lk") != std::string::npos);
    CHECK(worst.find("where(button.dx-lk") != std::string::npos);

    auto nr =render_dex_perf_devices_fragment(snap, DexPerfMetric::kCpu, true, std::nullopt,
                                               50, 7);
    CHECK(nr.find("Everyone is reporting") != std::string::npos); // honest empty complement
}

// ── routes ───────────────────────────────────────────────────────────────────

TEST_CASE("perf routes: perm gating + provider degradation", "[dex][perf][routes][rbac]") {
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto noPerm = [](const httplib::Request&, httplib::Response& res, const std::string&,
                     const std::string&) {
        res.status = 403;
        return false;
    };
    auto fleet = []() { return DexFleet{}; };
    std::string requested_key;
    DexPerfFn perf = [&](const std::string& key) {
        requested_key = key;
        return two_cohorts(12, 4);
    };

    SECTION("permitted: tab + devices drill render through the provider") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        auto dex_perf_api = std::make_shared<yuzu::server::test::FnDexPerfApi>(
            perf, yuzu::server::test::FnDexPerfApi::Providers{});
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, {}, {}, {}, {}, {},
                               dex_perf_api);
        auto tab = sink.Get("/fragments/dex/perf");
        REQUIRE(tab);
        CHECK(tab->status == 200);
        CHECK(tab->body.find("Fleet performance") != std::string::npos);
        CHECK(requested_key == "model"); // the conventional default key

        auto drill = sink.Get(
            "/fragments/dex/perf/devices?metric=commit&cohort_key=model&cohort_value=a");
        REQUIRE(drill);
        CHECK(drill->status == 200);
        CHECK(drill->body.find("devices") != std::string::npos);

        // Grill pin: a card drill (no cohort params) still resolves the
        // DEFAULT key so the Cohort column shows real values — and does NOT
        // filter. Without this, every row read "(untagged)".
        requested_key.clear();
        auto card = sink.Get("/fragments/dex/perf/devices?metric=cpu");
        REQUIRE(card);
        CHECK(card->status == 200);
        CHECK(requested_key == "model");
        CHECK(card->body.find(">a<") != std::string::npos); // real cohort rendered
    }

    SECTION("an invalid ?key= falls back to the default, never reaches the provider") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        auto dex_perf_api = std::make_shared<yuzu::server::test::FnDexPerfApi>(
            perf, yuzu::server::test::FnDexPerfApi::Providers{});
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, {}, {}, {}, {}, {},
                               dex_perf_api);
        auto tab = sink.Get("/fragments/dex/perf?key=not%20a%20valid%20key%21");
        REQUIRE(tab);
        CHECK(tab->status == 200);
        CHECK(requested_key == "model");
    }

    SECTION("denied without GuaranteedState:Read") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        auto dex_perf_api = std::make_shared<yuzu::server::test::FnDexPerfApi>(
            perf, yuzu::server::test::FnDexPerfApi::Providers{});
        routes.register_routes(sink, okAuth, noPerm, nullptr, fleet, {}, {}, {}, {}, {},
                               dex_perf_api);
        auto tab = sink.Get("/fragments/dex/perf");
        REQUIRE(tab);
        CHECK(tab->status == 403);
    }

    SECTION("no provider wired → honest unavailable placeholder") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, {});
        auto tab = sink.Get("/fragments/dex/perf");
        REQUIRE(tab);
        CHECK(tab->status == 200);
        CHECK(tab->body.find("unavailable") != std::string::npos);
    }
}

// ── PR2: device context (percentile strips) ──────────────────────────────────

TEST_CASE("device_context: pctiles, cohort floor, honest absence", "[dex][perf][model][device]") {
    auto snap = two_cohorts(12, 4); // cpu: a={10..21}, b={40..43}

    SECTION("device in an above-floor cohort gets both comparisons") {
        auto ctx = dex_perf_device_context(snap, "a-11"); // cpu 21, top of cohort a
        CHECK(ctx.found);
        CHECK(ctx.reporting);
        CHECK(ctx.cohort == "a");
        CHECK(ctx.cohort_n == 12);
        REQUIRE(ctx.cpu.value);
        CHECK(*ctx.cpu.value == 21.0);
        REQUIRE(ctx.cpu.fleet);
        CHECK(ctx.cpu.fleet->n == 16);
        CHECK(ctx.cpu.fleet_pctile == 75); // 12 of 16 values <= 21
        CHECK(ctx.cpu.cohort_pctile == 100);
        REQUIRE(ctx.cpu.cohort);
        CHECK(ctx.cpu.cohort->n == 12);
    }
    SECTION("four-device cohort gets the cohort comparison — the floor is one device") {
        auto ctx = dex_perf_device_context(snap, "b-0");
        CHECK(ctx.cohort == "b");
        CHECK(ctx.cohort_n == 4);
        CHECK(ctx.cpu.fleet_pctile > 0);
        CHECK(ctx.cpu.cohort_pctile == 25); // 1 of 4 values <= 40 (withheld at the old floor of 10)
        REQUIRE(ctx.cpu.cohort);
        CHECK(ctx.cpu.cohort->n == 4);
    }
    SECTION("offline device: found=false") {
        auto ctx = dex_perf_device_context(snap, "nope");
        CHECK_FALSE(ctx.found);
    }
    SECTION("floor boundary: n=0 withholds, n=1 and n=9 grant (the off-by-one pin)") {
        auto zero = two_cohorts(0, 0); // the device itself does not report: cohort_n 0
        zero.devices.push_back(dev("idle", std::nullopt, std::nullopt, std::nullopt, "a"));
        auto c0 = dex_perf_device_context(zero, "idle");
        CHECK(c0.found);
        CHECK(c0.cohort_n == 0);
        CHECK(c0.cpu.cohort_pctile == -1);
        CHECK_FALSE(c0.cpu.cohort);

        auto one = two_cohorts(1, 0);
        auto c1 = dex_perf_device_context(one, "a-0");
        CHECK(c1.cohort_n == 1);
        CHECK(c1.cpu.cohort_pctile == 100);
        REQUIRE(c1.cpu.cohort);
        CHECK_FALSE(dex_perf_cohorts(one)[0].suppressed);

        auto nine = two_cohorts(9, 0);
        auto c9 = dex_perf_device_context(nine, "a-0");
        CHECK(c9.cohort_n == 9);
        CHECK(c9.cpu.cohort_pctile >= 0);
        REQUIRE(c9.cpu.cohort);
        CHECK_FALSE(dex_perf_cohorts(nine)[0].suppressed); // suppressed at the old floor of 10

        auto ten = two_cohorts(10, 0);
        auto c10 = dex_perf_device_context(ten, "a-0");
        CHECK(c10.cohort_n == 10);
        CHECK(c10.cpu.cohort_pctile >= 0);
        REQUIRE(c10.cpu.cohort);
        CHECK_FALSE(dex_perf_cohorts(ten)[0].suppressed);
    }
    SECTION("no cohort comparison: only a cohort under the floor is called out") {
        DexPerfDeviceContext ctx;
        ctx.found = true;
        ctx.reporting = true;
        ctx.cohort_n = 3; // cleared the one-device floor but nothing resolved to compare
        CHECK(render_dex_device_perf_context(ctx, "model", "7d").find("(floor") == std::string::npos);
        ctx.cohort_n = 0;
        CHECK(render_dex_device_perf_context(ctx, "model", "7d").find("(floor 1)") != std::string::npos);
    }
    SECTION("online but not reporting: found, not reporting, no pctiles") {
        snap.devices.push_back(dev("quiet", std::nullopt, std::nullopt, std::nullopt, "a"));
        auto ctx = dex_perf_device_context(snap, "quiet");
        CHECK(ctx.found);
        CHECK_FALSE(ctx.reporting);
        CHECK(ctx.cpu.fleet_pctile == -1);
    }
}

TEST_CASE("device context strips render: honest notes + cohort drill + escape",
          "[dex][perf][render][device]") {
    auto snap = two_cohorts(12, 0);
    SECTION("reporting device renders bands + fleet pctile + cohort link") {
        auto html = render_dex_device_perf_context(dex_perf_device_context(snap, "a-0"), "model",
                                                   "7d");
        CHECK(html.find("This device vs fleet") != std::string::npos);
        CHECK(html.find("th</b> pctile") != std::string::npos);
        CHECK(html.find("cohort_value=a") != std::string::npos); // drill to the cohort list
    }
    SECTION("not-reporting device gets an honest note, no fake bars") {
        snap.devices.push_back(dev("quiet", std::nullopt, std::nullopt, std::nullopt, "a"));
        auto html = render_dex_device_perf_context(dex_perf_device_context(snap, "quiet"),
                                                   "model", "7d");
        CHECK(html.find("No perf heartbeat") != std::string::npos);
        CHECK(html.find("pctile") == std::string::npos);
    }
    SECTION("device reporting ONLY cpu: other strips skip honestly, no fake bars") {
        auto part = two_cohorts(12, 0);
        part.devices.push_back(dev("cpu-only", 50.0, std::nullopt, std::nullopt, "a"));
        auto html = render_dex_device_perf_context(dex_perf_device_context(part, "cpu-only"),
                                                   "model", "7d");
        CHECK(html.find("CPU utilization") != std::string::npos);
        CHECK(html.find("Memory commit") == std::string::npos);   // no value → no bar
        CHECK(html.find("Disk I/O latency") == std::string::npos);
    }
    SECTION("one-device cohort: comparison shown (the floor is one device), label escaped") {
        // NB: not named `small` — windows headers #define small to char.
        auto tiny = two_cohorts(0, 4);
        tiny.devices.push_back(
            dev("solo", 50.0, 50.0, 1.0, "<i>x</i>")); // 1-device cohort, hostile value
        for (int i = 0; i < 12; ++i) // fleet context so fleet stats exist
            tiny.devices.push_back(dev("f-" + std::to_string(i), 10.0, 40.0, 1.0, "other"));
        auto html = render_dex_device_perf_context(dex_perf_device_context(tiny, "solo"),
                                                   "model", "7d");
        CHECK(html.find("Cohort comparison withheld") == std::string::npos); // withheld at 10
        CHECK(html.find("1 reporting devices") != std::string::npos);
        CHECK(html.find("<i>x</i>") == std::string::npos); // never unescaped
    }
}

// ── PR2: per-app parse + render ──────────────────────────────────────────────

TEST_CASE("procperf parse: schema-by-name, validation, clamps", "[dex][perf][procperf]") {
    const std::string ok =
        "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n"
        "Teams.exe|2880|6|8.4|41.2|2040109465|3328599654|24\n"
        "chrome.exe|2880|14|5.3|36.7|2576980377|4294967296|24\n"
        "total|2\n";
    auto rows = parse_dex_procperf_output(ok);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].name == "Teams.exe");
    CHECK(rows[0].samples == 2880);
    CHECK(rows[0].instances_max == 6);
    CHECK(rows[0].cpu_avg == 8.4);
    CHECK(rows[0].hours == 24);

    SECTION("error payload → empty") {
        CHECK(parse_dex_procperf_output("error|no such table").empty());
    }
    SECTION("wrong shape → refuse rather than guess") {
        CHECK(parse_dex_procperf_output("__schema__|name|bogus\nx|1\n").empty());
    }
    SECTION("forged rows are skipped per-field, valid rows survive") {
        const std::string forged =
            "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n"
            "inf-cpu.exe|10|1|inf|5|100|100|1\n"  // non-finite → skipped
            "pb-ws.exe|10|1|5|5|9e15|9e15|1\n"    // >1 PiB working set → skipped
            "|10|1|5|5|100|100|1\n"               // empty name → skipped
            "ok.exe|10|1|250|5|100|100|1\n";      // >100% cpu → CLAMPED, kept
        auto r = parse_dex_procperf_output(forged);
        REQUIRE(r.size() == 1);
        CHECK(r[0].name == "ok.exe");
        CHECK(r[0].cpu_avg == 100.0);
    }
    SECTION("huge-but-finite count cells are rejected BEFORE the int64 cast (UB pin)") {
        // G3 BLOCKING (cpp-safety + cpp-expert): static_cast<int64_t>(1e30) is
        // UB per [conv.fpint]. cell_double's 1e15 ceiling must reject these —
        // this row crashing under UBSan is the regression signal.
        const std::string huge =
            "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n"
            "ub.exe|1e30|1|5|5|100|100|1\n"  // samples unrepresentable in int64
            "ub2.exe|10|9e18|5|5|100|100|1\n" // instances likewise
            "ub3.exe|10|1|5|5|100|100|1e300\n" // hours likewise
            "ok.exe|10|1|5|5|100|100|1\n";
        auto r = parse_dex_procperf_output(huge);
        REQUIRE(r.size() == 1);
        CHECK(r[0].name == "ok.exe");
    }
    SECTION("trailing garbage in a numeric cell rejects the row (full-token stod)") {
        const std::string tail =
            "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n"
            "tail.exe|10xyz|1|5|5|100|100|1\n"
            "ok.exe|10|1|5.5|5.5|100|100|1\n";
        auto r = parse_dex_procperf_output(tail);
        REQUIRE(r.size() == 1);
        CHECK(r[0].name == "ok.exe");
        CHECK(r[0].cpu_avg == 5.5);
    }
    SECTION("CRLF line endings parse identically (real Windows agent output)") {
        const std::string crlf =
            "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\r\n"
            "Teams.exe|10|1|5|5|100|100|1\r\n";
        auto r = parse_dex_procperf_output(crlf);
        REQUIRE(r.size() == 1);
        CHECK(r[0].name == "Teams.exe");
    }
    SECTION("reordered schema columns resolve by NAME, not position") {
        const std::string reordered =
            "__schema__|hours|name|ws_max|ws_avg|cpu_max|cpu_avg|instances_max|samples\n"
            "24|Teams.exe|200|100|9.9|5.5|3|480\n";
        auto r = parse_dex_procperf_output(reordered);
        REQUIRE(r.size() == 1);
        CHECK(r[0].name == "Teams.exe");
        CHECK(r[0].hours == 24);
        CHECK(r[0].samples == 480);
        CHECK(r[0].instances_max == 3);
        CHECK(r[0].cpu_avg == 5.5);
    }
    SECTION("row cap: only the first 100 valid rows are kept (DoS guard pin)") {
        std::string many = "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n";
        for (int i = 0; i < 120; ++i)
            many += "app" + std::to_string(i) + ".exe|10|1|5|5|100|100|1\n";
        CHECK(parse_dex_procperf_output(many).size() == 100);
    }
}

// ── JSON builders and parse outcome (the REST and MCP twins' shared body) ───────

namespace {

const std::string kPerfHdr =
    "__schema__|hour_ts|cpu_avg|mem_avg|read_lat_us_avg|write_lat_us_avg\n";
const std::string kProcHdr =
    "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n";

} // namespace

TEST_CASE("perf parse outcome: the plain parser is the _ex rows, state tells error from empty",
          "[dex][perf][json]") {
    SECTION("rows: _ex and the plain parser agree and state is ok") {
        const std::string out = kPerfHdr + "7200|20|40|1000|2000\n3600|10|30|500|400\n__total__|2\n";
        const auto ex = parse_dex_perf_output_ex(out);
        CHECK(ex.info.state == DexEchoParseState::kOk);
        CHECK(ex.info.skipped_rows == 0); // the __total__ trailer is not a skipped row
        CHECK_FALSE(ex.info.row_cap_hit);
        const auto plain = parse_dex_perf_output(out);
        REQUIRE(plain.size() == ex.rows.size());
        REQUIRE(plain.size() == 2);
        CHECK(plain[0].hour_ts == 3600); // chronological
        CHECK(ex.rows[0].hour_ts == plain[0].hour_ts);
    }
    SECTION("error| is kDeviceError with the text; the plain parser still returns empty") {
        const auto ex = parse_dex_perf_output_ex("error|no such table: $Perf_Hourly");
        CHECK(ex.info.state == DexEchoParseState::kDeviceError);
        CHECK(ex.info.device_error == "no such table: $Perf_Hourly");
        CHECK(ex.rows.empty());
        CHECK(parse_dex_perf_output("error|x").empty());
    }
    SECTION("valid schema, no rows is kOk (no history), not an error") {
        const auto ex = parse_dex_perf_output_ex(kPerfHdr + "__total__|0\n");
        CHECK(ex.info.state == DexEchoParseState::kOk);
        CHECK(ex.rows.empty());
    }
    SECTION("wrong schema and no schema are distinct non-ok states") {
        CHECK(parse_dex_perf_output_ex("__schema__|hour_ts|bogus\n1|2\n").info.state ==
              DexEchoParseState::kBadShape);
        CHECK(parse_dex_perf_output_ex("").info.state == DexEchoParseState::kNoSchema);
        CHECK(parse_dex_perf_output_ex("garbage\nmore\n").info.state == DexEchoParseState::kNoSchema);
    }
    SECTION("a malformed row is skipped and counted; a good row survives") {
        const std::string out = kPerfHdr + "3600|nan|30|500|400\n"   // non-finite
                                           "oops\n"                    // torn row
                                           "7200|10|30|500|400\n";
        const auto ex = parse_dex_perf_output_ex(out);
        REQUIRE(ex.rows.size() == 1);
        CHECK(ex.info.skipped_rows == 2);
    }
    SECTION("row cap: 200 kept, cap_hit only when data remains; the trailer alone is not a hit") {
        std::string many = kPerfHdr;
        for (int i = 0; i < 200; ++i)
            many += std::to_string(3600 * (i + 1)) + "|1|2|3|4\n";
        const auto exact = parse_dex_perf_output_ex(many + "__total__|200\n");
        CHECK(exact.rows.size() == 200);
        CHECK_FALSE(exact.info.row_cap_hit);
        const auto over = parse_dex_perf_output_ex(many + "999999|1|2|3|4\n");
        CHECK(over.rows.size() == 200);
        CHECK(over.info.row_cap_hit);
    }
    SECTION("a long device error is cut to 200 bytes") {
        const auto ex = parse_dex_perf_output_ex("error|" + std::string(500, 'e'));
        CHECK(ex.info.device_error.size() == 200);
    }
}

TEST_CASE("procperf parse outcome: error, empty, malformed and cap", "[dex][perf][procperf][json]") {
    SECTION("error| is kDeviceError") {
        const auto ex = parse_dex_procperf_output_ex("error|echo disabled");
        CHECK(ex.info.state == DexEchoParseState::kDeviceError);
        CHECK(ex.info.device_error == "echo disabled");
        CHECK(ex.rows.empty());
    }
    SECTION("empty result is kOk with no rows") {
        const auto ex = parse_dex_procperf_output_ex(kProcHdr + "__total__|0\n");
        CHECK(ex.info.state == DexEchoParseState::kOk);
        CHECK(ex.rows.empty());
    }
    SECTION("forged rows are counted, the plain parser agrees on the rows") {
        const std::string out = kProcHdr + "inf.exe|10|1|inf|5|100|100|1\n"
                                           "pb.exe|10|1|5|5|9e15|9e15|1\n"
                                           "|10|1|5|5|100|100|1\n"
                                           "ok.exe|10|1|5|5|100|100|1\n";
        const auto ex = parse_dex_procperf_output_ex(out);
        REQUIRE(ex.rows.size() == 1);
        CHECK(ex.info.skipped_rows == 3);
        CHECK(parse_dex_procperf_output(out).size() == 1);
    }
    SECTION("row cap: 100 kept and cap_hit when more data follows") {
        std::string many = kProcHdr;
        for (int i = 0; i < 100; ++i)
            many += "app" + std::to_string(i) + ".exe|10|1|5|5|100|100|1\n";
        CHECK_FALSE(parse_dex_procperf_output_ex(many + "__total__|100\n").info.row_cap_hit);
        const auto over = parse_dex_procperf_output_ex(many + "extra.exe|10|1|5|5|100|100|1\n");
        CHECK(over.rows.size() == 100);
        CHECK(over.info.row_cap_hit);
    }
}

TEST_CASE("perf JSON: field names, units and statuses are pinned", "[dex][perf][json]") {
    const std::string out = kPerfHdr + "7200|20.5|40|1000|2000\n3600|10|30|500|400\n__total__|2\n";
    const auto j = dex_device_perf_json(parse_dex_perf_output_ex(out), {});

    CHECK(j.at("read") == "perf");
    CHECK(j.at("status") == "ok");
    CHECK(j.at("plugin_result_status") == "undeclared");
    CHECK(j.at("count") == 2);
    CHECK(j.at("query_limit") == 48);
    CHECK(j.at("row_cap") == 200);
    CHECK(j.at("truncated") == false);
    CHECK(j.at("skipped_rows") == 0);
    CHECK(j.at("device_error").is_null());
    CHECK_FALSE(j.contains("window"));
    CHECK_FALSE(j.contains("window_hours"));

    // The exact key set, so a new field is a conscious change to the contract.
    std::vector<std::string> top;
    for (auto it = j.begin(); it != j.end(); ++it)
        top.push_back(it.key());
    CHECK(top == std::vector<std::string>{"count", "device_error", "plugin_result_status", "points",
                                          "query_limit", "read", "row_cap", "skipped_rows",
                                          "status", "truncated"});

    const auto& pts = j.at("points");
    REQUIRE(pts.size() == 2);
    CHECK(pts[0].at("hour_ts") == 3600); // ascending
    CHECK(pts[0].at("hour_ts").is_number_integer());
    CHECK(pts[1].at("hour_ts") == 7200);
    CHECK(pts[1].at("cpu_avg_pct") == 20.5);
    CHECK(pts[1].at("mem_avg_pct") == 40.0);
    // worse of read/write per-IO time, microseconds -> milliseconds
    CHECK(pts[1].at("disk_latency_ms") == 2.0);
    CHECK(pts[0].at("disk_latency_ms") == 0.5);
    std::vector<std::string> pkeys;
    for (auto it = pts[0].begin(); it != pts[0].end(); ++it)
        pkeys.push_back(it.key());
    CHECK(pkeys == std::vector<std::string>{"cpu_avg_pct", "disk_latency_ms", "hour_ts",
                                            "mem_avg_pct"});
    CHECK_NOTHROW(j.dump());
}

TEST_CASE("perf JSON: device error, no history, unreadable and unavailable are distinct",
          "[dex][perf][json]") {
    SECTION("device error carries its text and empty points, status is not no_history") {
        const auto j = dex_device_perf_json(parse_dex_perf_output_ex("error|echo db closed"), {});
        CHECK(j.at("status") == "device_error");
        CHECK(j.at("device_error") == "echo db closed");
        CHECK(j.at("points").empty());
        CHECK(j.at("count") == 0);
    }
    SECTION("valid schema and no rows is no_history with a null device_error") {
        const auto j = dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr + "__total__|0\n"), {});
        CHECK(j.at("status") == "no_history");
        CHECK(j.at("device_error").is_null());
    }
    SECTION("wrong shape and missing schema are unreadable") {
        CHECK(dex_device_perf_json(parse_dex_perf_output_ex("__schema__|a|b\n"), {}).at("status") ==
              "unreadable");
        CHECK(dex_device_perf_json(parse_dex_perf_output_ex(""), {}).at("status") == "unreadable");
    }
    SECTION("an empty answer under a degraded plugin status is unavailable, not no_history") {
        for (const char* st : {"constrained", "unavailable", "permission_denied"}) {
            DexEchoReadFacts f;
            f.plugin_result_status = st;
            const auto j = dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr), f);
            CHECK(j.at("status") == "unavailable");
            CHECK(j.at("plugin_result_status") == st);
        }
        DexEchoReadFacts ok;
        ok.plugin_result_status = "ok";
        CHECK(dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr), ok).at("status") ==
              "no_history");
    }
    SECTION("rows win over a degraded plugin status") {
        DexEchoReadFacts f;
        f.plugin_result_status = "constrained";
        const auto j =
            dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr + "3600|1|2|3|4\n"), f);
        CHECK(j.at("status") == "ok");
        CHECK(j.at("plugin_result_status") == "constrained");
    }
    SECTION("an unknown plugin status token is reported as undeclared") {
        DexEchoReadFacts f;
        f.plugin_result_status = "<script>";
        CHECK(dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr), f).at("plugin_result_status") ==
              "undeclared");
    }
    SECTION("device error text is UTF-8 cleaned so dump() cannot throw") {
        const auto j = dex_device_perf_json(parse_dex_perf_output_ex(std::string("error|bad \xff\xfe byte")), {});
        CHECK_NOTHROW(j.dump());
        CHECK(j.at("status") == "device_error");
    }
}

TEST_CASE("JSON builders: a device error the caller already knows, and the status token set",
          "[dex][perf][procperf][json]") {
    SECTION("caller-supplied device error wins over any parsed rows, perf and procperf") {
        DexEchoReadFacts f;
        f.device_error = true;
        f.device_error_text = "echo is disabled";
        const auto p = dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr + "3600|1|2|3|4\n"), f);
        CHECK(p.at("status") == "device_error");
        CHECK(p.at("device_error") == "echo is disabled");
        CHECK(p.at("points").empty());
        CHECK(p.at("count") == 0);
        const auto a = dex_device_procperf_json(parse_dex_procperf_output_ex(""), f);
        CHECK(a.at("status") == "device_error");
        CHECK(a.at("device_error") == "echo is disabled");
        CHECK(a.at("apps").empty());
    }
    SECTION("a caller device error text is cleaned and cut to 200 bytes") {
        DexEchoReadFacts f;
        f.device_error = true;
        const std::string hostile = std::string(250, 'x') + "\xff";
        f.device_error_text = hostile;
        const auto j = dex_device_perf_json(DexPerfParse{}, f);
        CHECK_NOTHROW(j.dump());
        CHECK(j.at("device_error").get<std::string>().size() == 200);
    }
    SECTION("every LiveResultStatus token round-trips through the builders") {
        for (const auto st : yuzu::server::live::kAllLiveResultStatuses) {
            DexEchoReadFacts f;
            f.plugin_result_status = yuzu::server::live::to_token(st);
            CHECK(dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr), f)
                      .at("plugin_result_status") == std::string(f.plugin_result_status));
            CHECK(dex_device_procperf_json(parse_dex_procperf_output_ex(kProcHdr), f)
                      .at("plugin_result_status") == std::string(f.plugin_result_status));
        }
    }
}

TEST_CASE("perf JSON: truncated reflects the row cap and the surface cut", "[dex][perf][json]") {
    std::string many = kPerfHdr;
    for (int i = 0; i < 200; ++i)
        many += std::to_string(3600 * (i + 1)) + "|1|2|3|4\n";
    SECTION("row cap hit") {
        const auto j = dex_device_perf_json(parse_dex_perf_output_ex(many + "1|1|2|3|4\n"), {});
        CHECK(j.at("truncated") == true);
        CHECK(j.at("count") == 200);
    }
    SECTION("surface cut") {
        DexEchoReadFacts f;
        f.output_truncated = true;
        const auto j = dex_device_perf_json(parse_dex_perf_output_ex(kPerfHdr + "3600|1|2|3|4\n"), f);
        CHECK(j.at("truncated") == true);
        CHECK(j.at("status") == "ok");
    }
    SECTION("neither") {
        CHECK(dex_device_perf_json(parse_dex_perf_output_ex(many + "__total__|200\n"), {})
                  .at("truncated") == false);
    }
}

TEST_CASE("perf JSON: a malformed row is skipped and counted, never emitted", "[dex][perf][json]") {
    const std::string out = kPerfHdr + "3600|inf|30|500|400\n7200|10|30|500|400\n";
    const auto j = dex_device_perf_json(parse_dex_perf_output_ex(out), {});
    CHECK(j.at("count") == 1);
    CHECK(j.at("skipped_rows") == 1);
    CHECK(j.at("points")[0].at("hour_ts") == 7200);
}

TEST_CASE("procperf JSON: field names, units, fixed 24 h window and statuses are pinned",
          "[dex][perf][procperf][json]") {
    const std::string out = kProcHdr + "Teams.exe|2880|6|8.4|41.2|2040109465|3328599654|24\n"
                                       "chrome.exe|2880|14|5.3|36.7|2576980377|4294967296|23\n"
                                       "__total__|2\n";
    const auto j = dex_device_procperf_json(parse_dex_procperf_output_ex(out), {});

    CHECK(j.at("read") == "procperf");
    CHECK(j.at("status") == "ok");
    CHECK(j.at("count") == 2);
    CHECK(j.at("query_limit") == 25);
    CHECK(j.at("row_cap") == 100);
    CHECK(j.at("truncated") == false);
    CHECK_FALSE(j.contains("window"));
    CHECK_FALSE(j.contains("window_hours")); // fixed last 24 h, stated in the header, not a field
    std::vector<std::string> top;
    for (auto it = j.begin(); it != j.end(); ++it)
        top.push_back(it.key());
    CHECK(top == std::vector<std::string>{"apps", "count", "device_error", "plugin_result_status",
                                          "query_limit", "read", "row_cap", "skipped_rows",
                                          "status", "truncated"});

    const auto& apps = j.at("apps");
    REQUIRE(apps.size() == 2);
    CHECK(apps[0].at("name") == "Teams.exe"); // device order (CPU descending) is kept
    CHECK(apps[0].at("samples") == 2880);
    CHECK(apps[0].at("instances_max") == 6);
    CHECK(apps[0].at("cpu_avg_pct") == 8.4);
    CHECK(apps[0].at("cpu_max_pct") == 41.2);
    CHECK(apps[0].at("working_set_avg_bytes") == 2040109465.0);
    CHECK(apps[0].at("working_set_max_bytes") == 3328599654.0);
    CHECK(apps[0].at("hours") == 24);
    CHECK(apps[1].at("hours") == 23);
    std::vector<std::string> akeys;
    for (auto it = apps[0].begin(); it != apps[0].end(); ++it)
        akeys.push_back(it.key());
    CHECK(akeys == std::vector<std::string>{"cpu_avg_pct", "cpu_max_pct", "hours", "instances_max",
                                            "name", "samples", "working_set_avg_bytes",
                                            "working_set_max_bytes"});
}

TEST_CASE("procperf JSON: device error, no history, row cap, forged rows and hostile names",
          "[dex][perf][procperf][json]") {
    SECTION("device error is not no_history") {
        const auto j = dex_device_procperf_json(parse_dex_procperf_output_ex("error|procperf off"), {});
        CHECK(j.at("status") == "device_error");
        CHECK(j.at("device_error") == "procperf off");
        CHECK(j.at("apps").empty());
    }
    SECTION("empty tier is no_history") {
        const auto j =
            dex_device_procperf_json(parse_dex_procperf_output_ex(kProcHdr + "__total__|0\n"), {});
        CHECK(j.at("status") == "no_history");
        CHECK(j.at("device_error").is_null());
    }
    SECTION("row cap and surface cut set truncated") {
        std::string many = kProcHdr;
        for (int i = 0; i < 100; ++i)
            many += "app" + std::to_string(i) + ".exe|10|1|5|5|100|100|1\n";
        CHECK(dex_device_procperf_json(
                  parse_dex_procperf_output_ex(many + "x.exe|10|1|5|5|100|100|1\n"), {})
                  .at("truncated") == true);
        DexEchoReadFacts f;
        f.output_truncated = true;
        CHECK(dex_device_procperf_json(parse_dex_procperf_output_ex(many), f).at("truncated") == true);
        CHECK(dex_device_procperf_json(parse_dex_procperf_output_ex(many), {}).at("truncated") ==
              false);
    }
    SECTION("forged rows are counted and not emitted") {
        const auto j = dex_device_procperf_json(
            parse_dex_procperf_output_ex(kProcHdr + "pb.exe|10|1|5|5|9e15|9e15|1\n"
                                                    "ok.exe|10|1|5|5|100|100|1\n"),
            {});
        CHECK(j.at("count") == 1);
        CHECK(j.at("skipped_rows") == 1);
        CHECK(j.at("apps")[0].at("name") == "ok.exe");
    }
    SECTION("an invalid UTF-8 image name is cleaned so dump() cannot throw") {
        const auto j = dex_device_procperf_json(
            parse_dex_procperf_output_ex(kProcHdr + "bad\xff\xfe.exe|10|1|5|5|100|100|1\n"), {});
        REQUIRE(j.at("apps").size() == 1);
        CHECK_NOTHROW(j.dump());
        CHECK(j.at("apps")[0].at("name").get<std::string>().find('\xff') == std::string::npos);
    }
}

TEST_CASE("perf tag parsing: full-token stod pin (trailing garbage + locale shield)",
          "[dex][perf][rules][pin]") {
    // G3 cpp-expert: stod("42.5xyz") returns 42.5; under a comma-decimal
    // locale "42.5" parses as 42 with pos < size. pos==size rejects both —
    // a mis-parse becomes a rejection, never a silent value distortion.
    CHECK_FALSE(rules::parse_perf_cpu_pct("42.5xyz"));
    CHECK_FALSE(rules::parse_perf_cpu_pct("1e3;DROP"));
    CHECK(rules::parse_perf_cpu_pct("42.5") == 42.5);
}

TEST_CASE("procperf render: app drill links + escape + the soft empty state",
          "[dex][perf][procperf][render]") {
    std::vector<DexProcPerfRow> rows(1);
    rows[0].name = "<img src=x>";
    rows[0].samples = 10;
    rows[0].cpu_avg = 5.0;
    rows[0].ws_avg_bytes = 2.0e9;
    rows[0].ws_max_bytes = 3.0e9;
    rows[0].hours = 24;
    auto html = render_dex_procperf_panel(rows, "7d");
    CHECK(html.find("<img src=x>") == std::string::npos); // agent bytes escaped
    CHECK(html.find("&lt;img") != std::string::npos);
    CHECK(html.find("/fragments/dex/app?name=") != std::string::npos); // cross-link
    CHECK(html.find("names only") != std::string::npos);

    // The SOFT truthful empty state: disabled on the device OR no rollup yet — both said.
    auto empty = render_dex_procperf_panel({}, "7d");
    CHECK(empty.find("on by default") != std::string::npos);
    CHECK(empty.find("usage-class") == std::string::npos); // the removed opt-in rationale
    CHECK(empty.find("no hourly rollup has completed yet") != std::string::npos);
}

// ── PR3: per-cohort Prometheus export ────────────────────────────────────────

TEST_CASE("cohort gauge export: one-device floor, untagged label, clipped visibility, absent "
          "on disable",
          "[dex][perf][export]") {
    yuzu::MetricsRegistry metrics;
    auto snap = two_cohorts(12, 4); // both export: "b" (4) was sub-floor at the old 10
    for (int i = 0; i < 11; ++i)    // 11 untagged → exports as "(untagged)"
        snap.devices.push_back(dev("u-" + std::to_string(i), 5.0, 40.0, 0.5, ""));

    dex_perf_export_cohort_gauges(metrics, dex_perf_cohorts(snap));
    auto text = metrics.serialize();
    CHECK(text.find("yuzu_fleet_perf_cohort_cpu_pct{cohort=\"a\",stat=\"p50\"}") !=
          std::string::npos);
    CHECK(text.find("yuzu_fleet_perf_cohort_reporting{cohort=\"a\"} 12") != std::string::npos);
    CHECK(text.find("cohort=\"(untagged)\"") != std::string::npos);
    CHECK(text.find("yuzu_fleet_perf_cohort_reporting{cohort=\"b\"} 4") != std::string::npos);
    CHECK(text.find("yuzu_fleet_perf_cohort_clipped 0") != std::string::npos); // measured zero

    SECTION("clear → every cohort series goes absent (never stale)") {
        dex_perf_clear_cohort_gauges(metrics);
        auto cleared = metrics.serialize();
        CHECK(cleared.find("cohort=\"a\"") == std::string::npos);
        CHECK(cleared.find("yuzu_fleet_perf_cohort_clipped 0") == std::string::npos);
    }
    SECTION("cap: top-N by population export, the rest are counted, not silent") {
        DexPerfSnapshot big;
        big.cohort_key = "model";
        // 7 cohorts of descending population (16..10), all above the floor.
        for (int c = 0; c < 7; ++c)
            for (int i = 0; i < 16 - c; ++i)
                big.devices.push_back(dev("c" + std::to_string(c) + "-" + std::to_string(i),
                                          10.0, 50.0, 1.0, "m" + std::to_string(c)));
        dex_perf_export_cohort_gauges(metrics, dex_perf_cohorts(big), /*cap=*/5);
        auto capped = metrics.serialize();
        CHECK(capped.find("cohort=\"m0\"") != std::string::npos); // biggest survives
        CHECK(capped.find("cohort=\"m4\"") != std::string::npos);
        CHECK(capped.find("cohort=\"m5\"") == std::string::npos); // clipped
        CHECK(capped.find("cohort=\"m6\"") == std::string::npos);
        CHECK(capped.find("yuzu_fleet_perf_cohort_clipped 2") != std::string::npos);
    }
}

// ── REST surface (/api/v1/dex/perf/*) ────────────────────────────────────────

namespace {

/// Registers RestApiV1 with every dep nulled except the perf provider — the
/// perf endpoints deliberately depend on nothing else.
struct RestPerfHarness {
    yuzu::server::test::TestRouteSink sink;
    RestApiV1 api;
    bool grant_perms{true};

    explicit RestPerfHarness(DexPerfFn perf) {
        auto auth_fn = [](const httplib::Request&,
                          httplib::Response&) -> std::optional<auth::Session> {
            return auth::Session{};
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                              const std::string&) -> bool {
            if (grant_perms)
                return true;
            res.status = 403;
            return false;
        };
        auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) -> bool {
            return true;
        };
        // ADR-0031 WS-A4 (sixth family): the heartbeat-now routes now call the
        // DexPerfApi seam, not `dex_perf_fn` directly — wrap the SAME `perf`
        // provider (FnDexPerfApi, mirrors FnVerifyApi) so this harness's
        // "perf endpoints depend on nothing else" contract still holds.
        // Conditional, NOT unconditional: several existing tests construct
        // `RestPerfHarness(DexPerfFn{})` specifically to prove the "no
        // provider wired -> 503" path; an unconditionally-non-null seam would
        // make `fleet_snapshot()` degrade to an empty-but-PRESENT snapshot
        // instead (FnDexPerfApi's own null-fn contract), turning that 503
        // into a 200.
        std::shared_ptr<const yuzu::server::DexPerfApi> dex_perf_api_local;
        if (perf)
            dex_perf_api_local = std::make_shared<yuzu::server::test::FnDexPerfApi>(
                perf, yuzu::server::test::FnDexPerfApi::Providers{});
        api.register_routes(sink, auth_fn, perm_fn, audit_fn, nullptr, nullptr, nullptr, nullptr,
                            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, {},
                            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, {},
                            nullptr, nullptr, {}, {}, {}, std::move(perf),
                            /*network_api=*/nullptr, /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr, /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr, /*response_scope_fn=*/{}, /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr, /*auth_db=*/nullptr,
                            /*directory_sync=*/nullptr, /*stream_budget=*/nullptr,
                            /*exec_visible_fn=*/{}, /*list_read_fn=*/{}, /*fleet_read_fn=*/{},
                            /*agents_fn=*/{}, /*response_visible_set_fn=*/{},
                            /*verify_api=*/nullptr,
                            /*device_api=*/nullptr, /*dex_api=*/nullptr, dex_perf_api_local);
    }
};

} // namespace

TEST_CASE("REST /dex/perf/fleet: stats + denominators, absent metric is null",
          "[dex][perf][rest]") {
    DexPerfFn perf = [](const std::string&) {
        DexPerfSnapshot snap;
        snap.devices.push_back(dev("w1", 10.0, std::nullopt, std::nullopt));
        snap.devices.push_back(dev("w2", 30.0, std::nullopt, std::nullopt));
        snap.devices.push_back(dev("w3", std::nullopt, std::nullopt, std::nullopt));
        return snap;
    };
    RestPerfHarness h(perf);
    auto res = h.sink.Get("/api/v1/dex/perf/fleet");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["cpu_pct"]["n"] == 2);
    CHECK(j["data"]["cpu_pct"]["avg"] == 20.0);
    CHECK(j["data"]["cpu_pct"]["max"] == 30.0);
    CHECK(j["data"]["commit_pct"].is_null()); // nobody reported — null, never 0
    CHECK(j["data"]["reporting"] == 2);
    CHECK(j["data"]["windows_online"] == 3);
    // Additive per-OS fields (C1) — all-Windows fixture, so linux/macos are 0.
    CHECK(j["data"]["linux_online"] == 0);
    CHECK(j["data"]["macos_online"] == 0);
    CHECK(j["data"]["reporting_windows"] == 2);
    CHECK(j["data"]["reporting_linux"] == 0);
    CHECK(j["data"]["reporting_macos"] == 0);
    // OS-aware denominator (#1845); windows_online above stays byte-identical.
    CHECK(j["data"]["perf_capable_online"] == 3);
}

TEST_CASE("dex_perf_os_collects is pinned to the echo registry's perf rows (#1845 tripwire)",
          "[dex][perf][rules][registry]") {
    // The server keeps detail::dex_perf_os_collects as its runtime fact; this pins
    // it to the plugin's declared capture support. A collector landing for a new
    // OS in the registry fails here until dex_perf_rules.hpp is flipped too.
    bool saw_perf = false;
    for (const auto& src : yuzu::echo::capture_sources()) {
        if (src.name != "perf")
            continue;
        saw_perf = true;
        for (const auto& row : src.os_support) {
            const bool collects = row.status == yuzu::echo::OsSupportStatus::kSupported ||
                                  row.status == yuzu::echo::OsSupportStatus::kSupportedConstrained;
            INFO("os=" << row.os);
            CHECK(rules::dex_perf_os_collects(std::string{row.os}) == collects);
        }
    }
    CHECK(saw_perf);
    CHECK_FALSE(rules::dex_perf_os_collects(""));
}

TEST_CASE("REST /dex/perf/* A4 error bodies carry retry_after_ms + X-Correlation-Id (#1470)",
          "[dex][perf][rest][a4]") {
    DexPerfFn perf = [](const std::string&) { return DexPerfSnapshot{}; };

    SECTION("invalid cohort_key → 400 with A4 retry_after_ms:null + header") {
        RestPerfHarness h(perf);
        auto res = h.sink.Get("/api/v1/dex/perf/devices?cohort_key=not%20a%20key%21");
        REQUIRE(res);
        CHECK(res->status == 400);
        // Header present on every dex-perf response (success and error).
        CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
        auto j = nlohmann::json::parse(res->body);
        // A4 envelope: code, correlation_id, and the always-present nullable field.
        CHECK(j["error"]["code"] == 400);
        CHECK(j["error"]["correlation_id"].get<std::string>().rfind("req-", 0) == 0);
        CHECK(j["error"]["retry_after_ms"].is_null());
    }

    SECTION("invalid limit → 400 with A4 retry_after_ms:null") {
        RestPerfHarness h(perf);
        auto res = h.sink.Get("/api/v1/dex/perf/devices?limit=0");
        REQUIRE(res);
        CHECK(res->status == 400);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    }

    SECTION("invalid tag key on /cohorts → 400 A4") {
        RestPerfHarness h(perf);
        auto res = h.sink.Get("/api/v1/dex/perf/cohorts?key=not%20a%20key%21");
        REQUIRE(res);
        CHECK(res->status == 400);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["correlation_id"].get<std::string>().rfind("req-", 0) == 0);
        CHECK(j["error"]["retry_after_ms"].is_null());
    }

    SECTION("no provider → 503 with a concrete retry_after_ms (warmup)") {
        RestPerfHarness h(DexPerfFn{}); // null provider
        auto res = h.sink.Get("/api/v1/dex/perf/devices");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["retry_after_ms"] == 5000); // non-null on a retryable condition
    }
}

TEST_CASE("REST /dex/perf/cohorts: floor + suppression + untagged in the JSON",
          "[dex][perf][rest]") {
    DexPerfFn perf = [](const std::string& key) {
        auto snap = two_cohorts(12, 4);
        snap.cohort_key = key;
        snap.devices.push_back(dev("u-1", 5.0, 40.0, 0.5, ""));
        for (int i = 0; i < 9; ++i) // 10 untagged total → above floor
            snap.devices.push_back(dev("u-" + std::to_string(i + 2), 5.0, 40.0, 0.5, ""));
        return snap;
    };
    RestPerfHarness h(perf);
    auto res = h.sink.Get("/api/v1/dex/perf/cohorts?key=model");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["key"] == "model");
    CHECK(j["data"]["floor"] == kDexCohortFloor);
    const auto& cohorts = j["data"]["cohorts"];
    REQUIRE(cohorts.size() == 3);
    CHECK(cohorts[0]["cohort"] == "a");
    CHECK(cohorts[0]["suppressed"] == false);
    CHECK(cohorts[0]["cpu_pct"]["n"] == 12);
    CHECK(cohorts[1]["cohort"] == "b");
    CHECK(cohorts[1]["suppressed"] == false); // 4 devices: published (withheld at the old 10)
    REQUIRE(cohorts[1].contains("cpu_pct"));
    CHECK(cohorts[1]["cpu_pct"]["n"] == 4);
    CHECK(cohorts[2]["cohort"] == ""); // the untagged residual, last
    CHECK(cohorts[2]["devices"] == 10);

    SECTION("invalid key → 400") {
        auto bad = h.sink.Get("/api/v1/dex/perf/cohorts?key=not%20valid%21");
        REQUIRE(bad);
        CHECK(bad->status == 400);
    }
}

TEST_CASE("REST /dex/perf/devices: sort, filters, validation", "[dex][perf][rest]") {
    DexPerfFn perf = [](const std::string&) { return two_cohorts(3, 3); };
    RestPerfHarness h(perf);

    auto res = h.sink.Get("/api/v1/dex/perf/devices?metric=cpu&limit=2");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].size() == 2);
    CHECK(j["data"][0]["agent_id"] == "b-2"); // worst first
    CHECK(j["data"][0]["fleet_pctile"] == 100);
    CHECK(j["data"][0]["cohort"] == "b"); // grill pin: default key resolves cohorts
    CHECK(j["data"][0]["os"] == "windows"); // additive (C1); two_cohorts' dev() default

    SECTION("cohort_key without cohort_value resolves display but does NOT filter") {
        auto all = h.sink.Get("/api/v1/dex/perf/devices?cohort_key=model");
        REQUIRE(all);
        auto ja = nlohmann::json::parse(all->body);
        CHECK(ja["data"].size() == 6); // both cohorts present — no implicit filter
    }
    SECTION("empty cohort_value present = the untagged residual filter") {
        auto none = h.sink.Get("/api/v1/dex/perf/devices?cohort_key=model&cohort_value=");
        REQUIRE(none);
        auto jn = nlohmann::json::parse(none->body);
        CHECK(jn["data"].empty()); // two_cohorts has no untagged devices
    }

    SECTION("invalid limit → 400") {
        auto bad = h.sink.Get("/api/v1/dex/perf/devices?limit=0");
        REQUIRE(bad);
        CHECK(bad->status == 400);
    }
    SECTION("a trailing-garbage limit is a 400, not its numeric prefix (#4644)") {
        // from_chars alone accepted `2abc` as 2 (it only checked ec, not the end pointer).
        for (const char* q : {"limit=2abc", "limit=1e1", "limit=0x2", "limit=", "limit=2.5"}) {
            INFO(q);
            auto bad = h.sink.Get(std::string("/api/v1/dex/perf/devices?") + q);
            REQUIRE(bad);
            CHECK(bad->status == 400);
        }
        auto ok = h.sink.Get("/api/v1/dex/perf/devices?limit=2");
        REQUIRE(ok);
        CHECK(ok->status == 200);
    }
    SECTION("invalid cohort_key → 400") {
        auto bad = h.sink.Get("/api/v1/dex/perf/devices?cohort_key=bad%20key");
        REQUIRE(bad);
        CHECK(bad->status == 400);
    }
    SECTION("perm denied → 403") {
        h.grant_perms = false;
        auto denied = h.sink.Get("/api/v1/dex/perf/fleet");
        REQUIRE(denied);
        CHECK(denied->status == 403);
    }
}

TEST_CASE("OpenAPI spec lists the perf endpoints (A2 discovery) and stays valid JSON",
          "[dex][perf][rest][discovery][a2]") {
    RestPerfHarness h({});
    auto res = h.sink.Get("/api/v1/openapi.json");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    // The spec literal is hand-maintained — parse the WHOLE document so an
    // edit that breaks JSON validity fails here, not in a client generator.
    REQUIRE_NOTHROW(nlohmann::json::parse(res->body));
    CHECK(res->body.find(R"("/dex/perf/fleet":)") != std::string::npos);
    CHECK(res->body.find(R"("/dex/perf/cohorts":)") != std::string::npos);
    CHECK(res->body.find(R"("/dex/perf/devices":)") != std::string::npos);
}

TEST_CASE("REST /dex/perf/*: no provider wired → 503", "[dex][perf][rest]") {
    RestPerfHarness h({});
    for (const char* path : {"/api/v1/dex/perf/fleet", "/api/v1/dex/perf/cohorts",
                             "/api/v1/dex/perf/devices"}) {
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->status == 503);
    }
}

TEST_CASE("procperf routes: own audit verb, Execute gate, result narrowing",
          "[dex][perf][procperf][routes]") {
    // #9163: the result poll binds the dispatch record AND its owner, so the poller is a named
    // operator who dispatched the canned command id.
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(std::move(s));
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    // Grants Read but denies Execution:Execute — the probed-Execute posture.
    auto readOnlyPerm = [](const httplib::Request&, httplib::Response& res,
                           const std::string& type, const std::string& op) {
        if (type == "Execution" && op == "Execute") {
            res.status = 403;
            return false;
        }
        return true;
    };
    auto fleet = []() { return DexFleet{}; };
    std::vector<std::string> audited;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string&,
                     const std::string&, const std::string& tid, const std::string&) -> bool {
        audited.push_back(a + "|" + tid);
        return true;
    };
    std::string dispatched_sql;
    DexRoutes::DispatchFn dispatch =
        [&](const yuzu::server::auth::Session&, const std::string&, const std::string&,
            const std::vector<std::string>&, const std::string&,
            const std::unordered_map<std::string, std::string>& params)
        -> yuzu::server::ConfinedDispatchOutcome {
        auto it = params.find("sql");
        dispatched_sql = it != params.end() ? it->second : "";
        return {.sent = 1, .command_id = "echo-abc123"};
    };
    const std::string output =
        "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n"
        "Teams.exe|2880|6|8.4|41.2|2040109465|3328599654|24\n";
    DexRoutes::ResponsesFn responses =
        [&](const std::string& command_id, const std::string& /*agent_id*/)
        -> std::vector<DexAgentResponse> {
        if (command_id == "echo-abc123")
            return {{"WS-1", 0, output, ""}};
        return {};
    };

    SECTION("dispatch fires the usage-class audit verb + the $ProcPerf_Hourly canned SQL") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, audit, dispatch, responses);
        auto r = sink.Get("/fragments/dex/device/procperf?agent_id=WS-1&window=7d");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->body.find("/fragments/dex/device/procperf/result") != std::string::npos);
        REQUIRE(audited.size() == 1);
        CHECK(audited[0] == "dex.device.procperf.query|WS-1"); // NOT dex.device.perf.query
        CHECK(dispatched_sql.find("$ProcPerf_Hourly") != std::string::npos);
        CHECK(dispatched_sql.find("GROUP BY name") != std::string::npos);
    }
    SECTION("audit-persist failure → Sec-Audit-Failed header, panel still renders (#1549)") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        // A dropped evidence row on this usage-class dispatch must surface the gap.
        auto failAudit = [](const httplib::Request&, const std::string&, const std::string&,
                            const std::string&, const std::string&, const std::string&) -> bool {
            return false;
        };
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, failAudit, dispatch, responses);
        auto r = sink.Get("/fragments/dex/device/procperf?agent_id=WS-1&window=7d");
        REQUIRE(r);
        CHECK(r->status == 200); // HTML surface still renders
        CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("read-only operator gets the honest in-panel note, nothing dispatched/audited") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        routes.register_routes(sink, okAuth, readOnlyPerm, nullptr, fleet, audit, dispatch,
                               responses);
        auto r = sink.Get("/fragments/dex/device/procperf?agent_id=WS-1");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->body.find("Execute") != std::string::npos);
        CHECK(audited.empty());
        CHECK(dispatched_sql.empty());
    }
    SECTION("result route renders the parsed panel; non-echo command_ids are rejected") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, audit, dispatch, responses);
        routes.set_command_record_fn(
            [](const std::string& id, std::string*) -> std::optional<CommandRecord> {
                if (id != "echo-abc123")
                    return std::nullopt;
                return CommandRecord{.plugin = "echo", .execution_id = "", .action = "sql",
                                     .owner_key = "alice"};
            });
        routes.set_record_owner_admits_fn([](const auth::Session& s, const CommandRecord& r) {
            return execution_owner_key(s).owns(r);
        });
        auto ok = sink.Get(
            "/fragments/dex/device/procperf/result?command_id=echo-abc123&agent_id=WS-1&window=7d");
        REQUIRE(ok);
        CHECK(ok->status == 200);
        CHECK(ok->body.find("Teams.exe") != std::string::npos);
        auto bad = sink.Get(
            "/fragments/dex/device/procperf/result?command_id=cmd-abc123&agent_id=WS-1");
        REQUIRE(bad);
        CHECK(bad->status == 400);
    }
}

TEST_CASE("device fragment: strips + the own-click applications button ride along",
          "[pg][dex][perf][routes][device]") {
    // The device drill route feeds the strips from the perf snapshot; the
    // per-app button must carry its OWN route (not the machine-health one).
    auto snap = two_cohorts(12, 0);
    auto html = render_dex_device_fragment(nullptr, "a-0", "7d", &snap);
    // Null store → placeholder (store-gated), but the panel block isn't reached.
    CHECK(html.find("unavailable") != std::string::npos);

    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);

    PgPool pool{{.conninfo = db.dsn(), .size = 4}};

    GuaranteedStateStore store(pool);
    html = render_dex_device_fragment(&store, "a-0", "7d", &snap);
    CHECK(html.find("This device vs fleet") != std::string::npos);
    CHECK(html.find("/fragments/dex/device/procperf?agent_id=a-0") != std::string::npos);
    CHECK(html.find("Load applications") != std::string::npos);
    // Without a snapshot the strips are omitted, the button still renders.
    html = render_dex_device_fragment(&store, "a-0", "7d", nullptr);
    CHECK(html.find("This device vs fleet") == std::string::npos);
    CHECK(html.find("Load applications") != std::string::npos);
}

TEST_CASE("dex_cohort_export_key is an allowlisted runtime setting",
          "[dex][perf][export][pin]") {
    // UAT live-fire 2026-06-12 caught the settings POST 500ing because the
    // key was never added to RuntimeConfigStore's allowlist — the handler is
    // only as real as the store behind it. Pin every runtime_config key the
    // DEX settings handlers write.
    for (const char* key : {"dex_alert_routing", "dex_blast_min_devices",
                            "dex_blast_window_seconds", "dex_blast_cooldown_seconds",
                            "dex_cohort_export_key"})
        CHECK(RuntimeConfigStore::is_allowed_key(key));
}

TEST_CASE("tag-key alphabet stays pinned to TagStore::validate_key",
          "[dex][perf][routes][pin]") {
    // dex_routes.cpp validates ?key= with a local copy of the TagStore key
    // alphabet (to stay decoupled from the store). This pin breaks if either
    // side changes alone.
    CHECK(TagStore::validate_key("model"));
    CHECK(TagStore::validate_key("a.b:c-d_e"));
    CHECK_FALSE(TagStore::validate_key(""));
    CHECK_FALSE(TagStore::validate_key("has space"));
    CHECK_FALSE(TagStore::validate_key(std::string(65, 'a')));
}

TEST_CASE("the route's valid_tag_key copy AGREES with TagStore::validate_key (C-S3)",
          "[dex][perf][routes][pin]") {
    // The previous pin only exercised the TagStore side. Drive each alphabet
    // class through the FRAGMENT route and assert the provider received the
    // key iff the store would accept it — now drift in EITHER copy fails.
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    std::string requested_key;
    DexPerfFn perf = [&](const std::string& key) {
        requested_key = key;
        return DexPerfSnapshot{};
    };
    yuzu::server::test::TestRouteSink sink;
    DexRoutes routes;
    auto dex_perf_api = std::make_shared<yuzu::server::test::FnDexPerfApi>(
        perf, yuzu::server::test::FnDexPerfApi::Providers{});
    routes.register_routes(sink, okAuth, okPerm, nullptr, []() { return DexFleet{}; }, {}, {},
                           {}, {}, {}, dex_perf_api);

    struct Case {
        const char* raw;     // urlencoded query value
        const char* decoded; // what the route sees
    };
    // Accepted classes: alnum, '_', '.', ':' (%3A), '-'
    for (const Case& c : {Case{"model", "model"}, Case{"a.b%3Ac-d_e", "a.b:c-d_e"},
                          Case{"UPPER9", "UPPER9"}}) {
        requested_key.clear();
        REQUIRE(sink.Get(std::string("/fragments/dex/perf?key=") + c.raw));
        CHECK(TagStore::validate_key(c.decoded));
        CHECK(requested_key == c.decoded); // route accepted exactly what the store would
    }
    // Rejected classes fall back to the default key.
    for (const char* raw : {"has%20space", "semi%3Bcolon", "slash%2Fkey",
                            // 65 chars — over the store's 64 cap
                            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}) {
        requested_key.clear();
        REQUIRE(sink.Get(std::string("/fragments/dex/perf?key=") + raw));
        CHECK(requested_key == kDexDefaultCohortKey);
    }
}

TEST_CASE("AgentHealthStore: perf_snapshot prunes to perf tags; reporting = any-of-three",
          "[dex][perf][health][pin]") {
    yuzu::server::detail::AgentHealthStore store;
    google::protobuf::Map<std::string, std::string> commit_only;
    commit_only["yuzu.perf_commit_pct"] = "50";
    commit_only["yuzu.os"] = "windows";
    commit_only["yuzu.commands_executed"] = "7";
    store.upsert("commit-only", commit_only);
    google::protobuf::Map<std::string, std::string> no_perf;
    no_perf["yuzu.os"] = "windows";
    store.upsert("no-perf", no_perf);

    SECTION("perf_snapshot carries ONLY the perf tags (heartbeat-mutex copy bound)") {
        auto snaps = store.perf_snapshot(std::chrono::seconds{90});
        REQUIRE(snaps.size() == 2);
        for (const auto& s : snaps) {
            CHECK_FALSE(s.status_tags.contains("yuzu.os"));
            CHECK_FALSE(s.status_tags.contains("yuzu.commands_executed"));
            if (s.agent_id == "commit-only") {
                CHECK(s.status_tags.contains("yuzu.perf_commit_pct"));
            } else {
                CHECK(s.status_tags.empty());
            }
        }
    }
    SECTION("C-S2: a commit-only reporter counts in yuzu_fleet_perf_reporting") {
        yuzu::MetricsRegistry metrics;
        store.recompute_metrics(metrics, std::chrono::seconds{90});
        auto text = metrics.serialize();
        CHECK(text.find("yuzu_fleet_perf_reporting 1") != std::string::npos);
        // The cpu family is absent (nobody reported cpu) — absent, not zero.
        CHECK(text.find("yuzu_fleet_perf_cpu_pct") == std::string::npos);
    }
}

// ── dex_perf_cohort_diff (F2c, BRD rows 99/103) ──────────────────────────────

namespace {
/// Two cohorts with CONSTANT per-cohort metrics, so each cohort's p50 equals
/// its constant and the A-vs-B deltas are exact integers (no float tolerance).
/// `na`/`nb` size the cohorts (vary them to cross the suppression floor).
DexPerfSnapshot diff_snap(int na, int nb) {
    DexPerfSnapshot snap;
    snap.cohort_key = "model";
    snap.available_keys = {"model"};
    for (int i = 0; i < na; ++i) // cohort "a": cpu 20, commit 50, disk 2
        snap.devices.push_back(dev("a-" + std::to_string(i), 20.0, 50.0, 2.0, "a"));
    for (int i = 0; i < nb; ++i) // cohort "b": cpu 40, commit 100, disk 4
        snap.devices.push_back(dev("b-" + std::to_string(i), 40.0, 100.0, 4.0, "b"));
    return snap;
}
} // namespace

TEST_CASE("cohort_diff: A-vs-B p50 deltas with B as baseline", "[dex][perf][cohort_diff]") {
    auto d = dex_perf_cohort_diff(diff_snap(12, 12), "a", "b"); // both above floor
    REQUIRE(d.found_a);
    REQUIRE(d.found_b);
    CHECK(d.a.cohort == "a");
    CHECK(d.b.cohort == "b");
    CHECK_FALSE(d.a.suppressed);
    CHECK_FALSE(d.b.suppressed);
    // delta = (A.p50 - B.p50) / B.p50 * 100; constants → exact.
    REQUIRE(d.cpu_delta_pct.has_value());
    REQUIRE(d.commit_delta_pct.has_value());
    REQUIRE(d.disk_lat_delta_pct.has_value());
    CHECK(*d.cpu_delta_pct == (20.0 - 40.0) / 40.0 * 100.0);    // -50
    CHECK(*d.commit_delta_pct == (50.0 - 100.0) / 100.0 * 100.0); // -50
    CHECK(*d.disk_lat_delta_pct == (2.0 - 4.0) / 4.0 * 100.0); // -50
}

TEST_CASE("cohort_diff: swapping A/B re-baselines the delta", "[dex][perf][cohort_diff]") {
    auto snap = diff_snap(12, 12);
    auto ba = dex_perf_cohort_diff(snap, "b", "a"); // A=b, baseline=a
    REQUIRE(ba.cpu_delta_pct.has_value());
    // (40-20)/20*100 = +100 — opposite sign AND different magnitude vs a-vs-b's -50,
    // because the baseline changed (it's not a mere sign flip).
    CHECK(*ba.cpu_delta_pct == (40.0 - 20.0) / 20.0 * 100.0);
}

TEST_CASE("cohort_diff: a missing cohort yields not-found and no deltas",
          "[dex][perf][cohort_diff]") {
    auto d = dex_perf_cohort_diff(diff_snap(12, 12), "a", "does-not-exist");
    CHECK(d.found_a);
    CHECK_FALSE(d.found_b);
    CHECK_FALSE(d.cpu_delta_pct.has_value());
    CHECK_FALSE(d.commit_delta_pct.has_value());
    CHECK_FALSE(d.disk_lat_delta_pct.has_value());
}

TEST_CASE("cohort_diff: a three-device cohort is published and compared at the one-device floor",
          "[dex][perf][cohort_diff]") {
    auto d = dex_perf_cohort_diff(diff_snap(12, 3), "a", "b"); // "b" was below the old floor of 10
    REQUIRE(d.found_a);
    REQUIRE(d.found_b);
    CHECK_FALSE(d.a.suppressed);
    CHECK_FALSE(d.b.suppressed);
    CHECK(d.b.devices == 3);
    // b carries stats → every metric can diff.
    CHECK(d.cpu_delta_pct.has_value());
    CHECK(d.commit_delta_pct.has_value());
    CHECK(d.disk_lat_delta_pct.has_value());
}

TEST_CASE("cohort_diff: A==B is degenerate but safe (zero deltas)", "[dex][perf][cohort_diff]") {
    auto d = dex_perf_cohort_diff(diff_snap(12, 12), "a", "a");
    REQUIRE(d.found_a);
    REQUIRE(d.found_b);
    REQUIRE(d.cpu_delta_pct.has_value());
    CHECK(*d.cpu_delta_pct == 0.0);
    CHECK(*d.commit_delta_pct == 0.0);
    CHECK(*d.disk_lat_delta_pct == 0.0);
}

// ── cohort_diff render ───────────────────────────────────────────────────────

TEST_CASE("cohort_diff render: comparison table + populated delta", "[dex][perf][cohort_diff][render]") {
    auto html = render_dex_perf_cohort_diff_fragment(diff_snap(12, 12), "a", "b", 7);
    CHECK(html.find("a (A)") != std::string::npos); // cohort A header
    CHECK(html.find("b (B)") != std::string::npos); // cohort B header
    CHECK(html.find("(B)") != std::string::npos);
    CHECK(html.find("CPU utilization") != std::string::npos);
    CHECK(html.find("Memory commit") != std::string::npos);
    CHECK(html.find("Disk I/O latency") != std::string::npos);
    CHECK(html.find("-50%") != std::string::npos);       // A(20) vs B(40) → -50%
    CHECK(html.find("12 reporting") != std::string::npos); // population in the note
}

TEST_CASE("cohort_diff render: a three-device cohort renders its p50, never 'n too small'",
          "[dex][perf][cohort_diff][render]") {
    auto html = render_dex_perf_cohort_diff_fragment(diff_snap(12, 3), "a", "b", 7);
    CHECK(html.find("n too small") == std::string::npos); // B (3) clears the one-device floor
    CHECK(html.find("3 reporting") != std::string::npos);  // population in the note
}

TEST_CASE("Performance tab carries the CSP-safe 'Compare two cohorts' pickers",
          "[dex][perf][cohort_diff][render]") {
    auto html = render_dex_perf_fragment(diff_snap(12, 12), 7);
    CHECK(html.find("Compare two cohorts") != std::string::npos);
    CHECK(html.find("name=\"a\"") != std::string::npos);
    CHECK(html.find("name=\"b\"") != std::string::npos);
    // both selects pulled on change via the proven #id include form (the id
    // wraps both pickers); auto-load div fires on load — all htmx core attrs,
    // NO hx-on (the CSP eval path the dashboard forbids).
    CHECK(html.find("id=\"dex-cohort-pick\"") != std::string::npos);    // wraps both selects
    CHECK(html.find("hx-include=\"#dex-cohort-pick\"") != std::string::npos);
    CHECK(html.find("id=\"dex-cohort-diff\"") != std::string::npos);
    CHECK(html.find("hx-trigger=\"load\"") != std::string::npos);
    CHECK(html.find("hx-on") == std::string::npos);
}

// ── cohort_diff routes (dashboard fragment) ──────────────────────────────────

TEST_CASE("cohort_diff route: served comparison + perm gate + degraded provider",
          "[dex][perf][cohort_diff][routes][rbac]") {
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto noPerm = [](const httplib::Request&, httplib::Response& res, const std::string&,
                     const std::string&) {
        res.status = 403;
        return false;
    };
    auto fleet = []() { return DexFleet{}; };
    DexPerfFn perf = [](const std::string&) { return diff_snap(12, 12); };

    SECTION("permitted: serves the A-vs-B comparison with a populated delta") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        auto dex_perf_api = std::make_shared<yuzu::server::test::FnDexPerfApi>(
            perf, yuzu::server::test::FnDexPerfApi::Providers{});
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, {}, {}, {}, {}, {},
                               dex_perf_api);
        auto r = sink.Get("/fragments/dex/perf/cohort-diff?key=model&a=a&b=b");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(r->body.find("-50%") != std::string::npos);
    }
    SECTION("denied without GuaranteedState:Read") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        auto dex_perf_api = std::make_shared<yuzu::server::test::FnDexPerfApi>(
            perf, yuzu::server::test::FnDexPerfApi::Providers{});
        routes.register_routes(sink, okAuth, noPerm, nullptr, fleet, {}, {}, {}, {}, {},
                               dex_perf_api);
        auto r = sink.Get("/fragments/dex/perf/cohort-diff?key=model&a=a&b=b");
        REQUIRE(r);
        CHECK(r->status == 403);
    }
    SECTION("no provider wired → honest unavailable placeholder") {
        yuzu::server::test::TestRouteSink sink;
        DexRoutes routes;
        routes.register_routes(sink, okAuth, okPerm, nullptr, fleet, {});
        auto r = sink.Get("/fragments/dex/perf/cohort-diff?key=model&a=a&b=b");
        REQUIRE(r);
        CHECK(r->status == 200);
    }
}

// ── cohort_diff REST (/api/v1/dex/perf/cohort-diff) ──────────────────────────

TEST_CASE("REST /dex/perf/cohort-diff: deltas, required params, missing cohort",
          "[dex][perf][cohort_diff][rest]") {
    DexPerfFn perf = [](const std::string&) { return diff_snap(12, 12); };
    RestPerfHarness h(perf);

    auto res = h.sink.Get("/api/v1/dex/perf/cohort-diff?key=model&a=a&b=b");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["found_a"] == true);
    CHECK(j["data"]["found_b"] == true);
    CHECK(j["data"]["a"]["cohort"] == "a");
    CHECK(j["data"]["a"]["cpu_pct"]["p50"] == 20.0);
    CHECK(j["data"]["b"]["cpu_pct"]["p50"] == 40.0);
    CHECK(j["data"]["delta_pct"]["cpu_pct"] == -50.0);   // A(20) vs B(40)
    CHECK(j["data"]["delta_pct"]["commit_pct"] == -50.0); // A(50) vs B(100)

    SECTION("missing a or b → 400 (a value of \"\" is the untagged residual, not 'missing')") {
        auto bad = h.sink.Get("/api/v1/dex/perf/cohort-diff?key=model&a=a");
        REQUIRE(bad);
        CHECK(bad->status == 400);
    }
    SECTION("invalid key → 400") {
        auto bad = h.sink.Get("/api/v1/dex/perf/cohort-diff?key=not%20valid%21&a=a&b=b");
        REQUIRE(bad);
        CHECK(bad->status == 400);
    }
    SECTION("a missing cohort → found_b false, b null, deltas null") {
        auto r = h.sink.Get("/api/v1/dex/perf/cohort-diff?key=model&a=a&b=does-not-exist");
        REQUIRE(r);
        CHECK(r->status == 200);
        auto jj = nlohmann::json::parse(r->body);
        CHECK(jj["data"]["found_b"] == false);
        CHECK(jj["data"]["b"].is_null());
        CHECK(jj["data"]["delta_pct"]["cpu_pct"].is_null());
    }
}

// ── #2146: the canned device-perf SQL builders, hoisted out of dex_routes.cpp ──
// The text is the contract with the agent's read-only echo.sql chokepoint and with the
// column names the parsers locate by name, so it is pinned verbatim.
TEST_CASE("dex perf canned SQL: warehouse queries are pinned verbatim", "[dex][perf][sql]") {
    CHECK(std::string(kDexPerfSql) ==
          "SELECT hour_ts, cpu_avg, mem_avg, read_lat_us_avg, write_lat_us_avg "
          "FROM $Perf_Hourly ORDER BY hour_ts DESC LIMIT 48");
    CHECK(dex_procperf_sql_at(1700086400) ==
          "SELECT name, SUM(samples) AS samples, MAX(instances_max) AS instances_max, "
          "SUM(cpu_avg*samples)/SUM(samples) AS cpu_avg, MAX(cpu_max) AS cpu_max, "
          "CAST(SUM(ws_avg_bytes*samples)/SUM(samples) AS INTEGER) AS ws_avg, "
          "MAX(ws_max_bytes) AS ws_max, COUNT(DISTINCT hour_ts) AS hours "
          "FROM $ProcPerf_Hourly WHERE hour_ts >= 1700000000 "
          "GROUP BY name ORDER BY cpu_avg DESC LIMIT 25");
}

TEST_CASE("dex perf canned SQL: the wall-clock wrapper embeds now minus 24 h", "[dex][perf][sql]") {
    const auto before = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
    const std::string sql = dex_procperf_sql();
    const auto after = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    const std::string key = "hour_ts >= ";
    const auto at = sql.find(key);
    REQUIRE(at != std::string::npos);
    const auto cutoff = std::stoll(sql.substr(at + key.size()));
    CHECK(cutoff >= before - 86400);
    CHECK(cutoff <= after - 86400);
}

// ── Governance fix round: an `error|` line anywhere, the bounded parsers, the shared verdict ──

namespace {
// What the two reads have in common, so every case below runs for both.
struct ErrorLineRead {
    const char* name;
    const std::string& header;
    const char* row; // one full-width data row
    DexEchoParseInfo (*parse)(const std::string&);
    nlohmann::json (*build)(const std::string&);
    const char* array;
};

DexEchoParseInfo perf_info(const std::string& o) { return parse_dex_perf_output_ex(o).info; }
DexEchoParseInfo proc_info(const std::string& o) { return parse_dex_procperf_output_ex(o).info; }
nlohmann::json perf_body(const std::string& o) {
    return dex_device_perf_json(parse_dex_perf_output_ex(o), {});
}
nlohmann::json proc_body(const std::string& o) {
    return dex_device_procperf_json(parse_dex_procperf_output_ex(o), {});
}

const std::vector<ErrorLineRead>& error_line_reads() {
    static const std::vector<ErrorLineRead> reads = {
        {"perf", kPerfHdr, "3600|1|2|3|4\n", perf_info, perf_body, "points"},
        {"procperf", kProcHdr, "a.exe|10|1|5|5|100|100|1\n", proc_info, proc_body, "apps"},
    };
    return reads;
}
} // namespace

TEST_CASE("parsers: an error| line is a device error before or after the schema line, never a skipped row",
          "[dex][perf][procperf][parse][error]") {
    for (const auto& r : error_line_reads()) {
        DYNAMIC_SECTION(r.name << ": behind other output") {
            const auto info = r.parse("x\nerror|y");
            CHECK(info.state == DexEchoParseState::kDeviceError);
            CHECK(info.device_error == "y");
            const auto j = r.build("x\nerror|y");
            CHECK(j.at("status") == "device_error");
            CHECK(j.at("device_error") == "y");
            CHECK(j.at(r.array).empty());
            CHECK(j.at("count") == 0);
        }
        DYNAMIC_SECTION(r.name << ": after blank lines") {
            const auto info = r.parse("\n\nerror|y");
            CHECK(info.state == DexEchoParseState::kDeviceError);
            CHECK(info.device_error == "y");
        }
        DYNAMIC_SECTION(r.name << ": after the schema line") {
            const auto info = r.parse(r.header + "error|late");
            CHECK(info.state == DexEchoParseState::kDeviceError);
            CHECK(info.device_error == "late");
            const auto j = r.build(r.header + "error|late");
            CHECK(j.at("status") == "device_error");
            CHECK(j.at("device_error") == "late");
        }
        DYNAMIC_SECTION(r.name << ": after rows already parsed, which are then withheld") {
            const std::string out = r.header + r.row + "error|late\n";
            CHECK(r.parse(out).state == DexEchoParseState::kDeviceError);
            const auto j = r.build(out);
            CHECK(j.at("status") == "device_error");
            CHECK(j.at(r.array).empty());
            CHECK(j.at("count") == 0);
        }
        DYNAMIC_SECTION(r.name << ": the same lines split over two chunks and joined") {
            // The poll joins stored chunks with nothing between them, so this is what the parser reads.
            const std::string joined = std::string("x\n") + "error|y";
            CHECK(r.parse(joined).state == DexEchoParseState::kDeviceError);
            CHECK(r.parse(joined).device_error == "y");
        }
        DYNAMIC_SECTION(r.name << ": a long error line after the schema is still a device error, clamped") {
            const auto info = r.parse(r.header + "error|" + std::string(10000, 'e') + "\n");
            CHECK(info.state == DexEchoParseState::kDeviceError);
            CHECK(info.device_error.size() == 200);
        }
        DYNAMIC_SECTION(r.name << ": the plain parser returns no rows for it") {
            const std::string out = r.header + r.row + "error|late\n";
            if (std::string_view(r.name) == "perf")
                CHECK(parse_dex_perf_output(out).empty());
            else
                CHECK(parse_dex_procperf_output(out).empty());
        }
    }
}

TEST_CASE("parsers: a late error| line is a device error even when it is as wide as a row, unless it parses as one",
          "[dex][perf][procperf][parse][error]") {
    SECTION("perf: error| lines of every width after good rows are a device error, never a skipped row") {
        int n = 0;
        for (const std::string tail : {"error|a|b|c|d\n",         // exactly five cells, none numeric
                                       "error|a|b|c|d|e|f\n",     // wider than the schema
                                       "error|1|2|3|4\n",         // numeric tail, first cell is the word
                                       "error|a|b\n", "error|\n", "error|late"}) {
            DYNAMIC_SECTION("perf tail " << n++) {
                const auto parsed = parse_dex_perf_output_ex(kPerfHdr + "3600|1|2|3|4\n" + tail);
                CHECK(parsed.info.state == DexEchoParseState::kDeviceError);
                CHECK(parsed.rows.empty());
                CHECK(parsed.info.skipped_rows == 0);
                CHECK(dex_device_perf_json(parsed, {}).at("status") == "device_error");
            }
        }
    }
    SECTION("procperf: an eight-cell error| line that does not parse numerically is a device error") {
        int n = 0;
        for (const std::string tail : {"error|x|y|z|1|2|3|4\n", "error|10|1|5|5|100|100|bad\n",
                                       "error|10|1|5|5|100|100\n", // seven cells: too short
                                       "error|a|b|c|d|e|f|g|h\n",
                                       // every cell numeric, but the working set is over the sanity cap
                                       "error|10|1|5|5|99999999999999999|99999999999999999|1\n"}) {
            DYNAMIC_SECTION("procperf tail " << n++) {
                const auto parsed = parse_dex_procperf_output_ex(
                    kProcHdr + "a.exe|10|1|5|5|100|100|1\n" + tail);
                CHECK(parsed.info.state == DexEchoParseState::kDeviceError);
                CHECK(parsed.rows.empty());
                CHECK(parsed.info.skipped_rows == 0);
                CHECK(dex_device_procperf_json(parsed, {}).at("status") == "device_error");
            }
        }
    }
    SECTION("procperf: an application named error with valid numbers stays a row, beside others") {
        const auto parsed = parse_dex_procperf_output_ex(
            kProcHdr + "a.exe|10|1|5|5|100|100|1\nerror|10|1|5|5|100|100|1\nb.exe|10|1|5|5|100|100|1\n");
        CHECK(parsed.info.state == DexEchoParseState::kOk);
        CHECK(parsed.rows.size() == 3);
        CHECK(parsed.info.skipped_rows == 0);
    }
    SECTION("a non-error torn row is still skipped and counted, not a device error") {
        const auto perf = parse_dex_perf_output_ex(kPerfHdr + "3600|1|2|3|4\nbad|a|b|c|d\n7200|1|2|3|4\n");
        CHECK(perf.info.state == DexEchoParseState::kOk);
        CHECK(perf.rows.size() == 2);
        CHECK(perf.info.skipped_rows == 1);
        const auto proc = parse_dex_procperf_output_ex(kProcHdr + "a.exe|10|1|5|5|100|100|1\nb.exe|x|y|z|1|2|3|4\n");
        CHECK(proc.info.state == DexEchoParseState::kOk);
        CHECK(proc.rows.size() == 1);
        CHECK(proc.info.skipped_rows == 1);
    }
    SECTION("error| before the schema line and a too-short line keep their device-error answer") {
        CHECK(parse_dex_perf_output_ex("error|before").info.state == DexEchoParseState::kDeviceError);
        CHECK(parse_dex_procperf_output_ex("error|before").info.state == DexEchoParseState::kDeviceError);
        CHECK(parse_dex_perf_output_ex(kPerfHdr + "error|x").info.state == DexEchoParseState::kDeviceError);
        CHECK(parse_dex_procperf_output_ex(kProcHdr + "error|x").info.state == DexEchoParseState::kDeviceError);
    }
}

TEST_CASE("procperf parser: a full-width row whose first cell is error and parses as a row is a row, not a device error",
          "[dex][procperf][parse][error]") {
    const auto parsed = parse_dex_procperf_output_ex(kProcHdr + "error|10|1|5|5|100|100|1\n");
    CHECK(parsed.info.state == DexEchoParseState::kOk);
    REQUIRE(parsed.rows.size() == 1);
    CHECK(parsed.rows[0].name == "error");
    const auto j = dex_device_procperf_json(parsed, {});
    CHECK(j.at("status") == "ok");
    CHECK(j.at("apps")[0].at("name") == "error");
}

TEST_CASE("parsers: output before the schema line is counted in skipped_rows",
          "[dex][perf][procperf][parse]") {
    for (const auto& r : error_line_reads()) {
        DYNAMIC_SECTION(r.name) {
            const std::string out = std::string("junk one\nanother|junk\n") + r.header + r.row;
            const auto info = r.parse(out);
            CHECK(info.state == DexEchoParseState::kOk);
            CHECK(info.skipped_rows == 2);
            CHECK(r.build(out).at("skipped_rows") == 2);
            // Blank lines are not output; the trailer after the schema is expected.
            CHECK(r.parse(std::string("\n\n") + r.header + r.row + "__total__|1\n").skipped_rows == 0);
        }
    }
}

TEST_CASE("parsers: a line over 4096 bytes is skipped and counted without being split, and the work is bounded",
          "[dex][perf][procperf][parse][bound]") {
    using clock = std::chrono::steady_clock;
    for (const auto& r : error_line_reads()) {
        DYNAMIC_SECTION(r.name << ": one 5 MiB line of pipes after the schema") {
            const std::string out = r.header + std::string(5u * 1024u * 1024u, '|') + "\n" + r.row;
            const auto t0 = clock::now();
            const auto info = r.parse(out);
            const auto elapsed = clock::now() - t0;
            CHECK(info.state == DexEchoParseState::kOk);
            CHECK(info.skipped_rows == 1); // the long line, counted once
            CHECK(r.build(out).at("count") == 1); // the row after it is still read
            CHECK(elapsed < std::chrono::seconds(2));
        }
        DYNAMIC_SECTION(r.name << ": one 5 MiB line of pipes before the schema") {
            const std::string out = std::string(5u * 1024u * 1024u, '|') + "\n" + r.header + r.row;
            const auto t0 = clock::now();
            const auto info = r.parse(out);
            CHECK(clock::now() - t0 < std::chrono::seconds(2));
            CHECK(info.state == DexEchoParseState::kOk);
            CHECK(info.skipped_rows == 1);
        }
        DYNAMIC_SECTION(r.name << ": 2 MiB of tiny lines stops at the skipped-line cap") {
            std::string out = r.header;
            for (int i = 0; i < 1024 * 1024; ++i)
                out += "|\n";
            REQUIRE(out.size() > 2u * 1024u * 1024u);
            const auto t0 = clock::now();
            const auto info = r.parse(out);
            CHECK(clock::now() - t0 < std::chrono::seconds(2));
            CHECK(info.state == DexEchoParseState::kOk);
            CHECK(info.skipped_rows == 10000);
            CHECK(info.row_cap_hit); // data was left unread
            CHECK(r.build(out).at("truncated") == true);
        }
        DYNAMIC_SECTION(r.name << ": exactly the cap of skipped lines and nothing after is not truncated") {
            std::string out = r.header;
            for (int i = 0; i < 10000; ++i)
                out += "|\n";
            const auto info = r.parse(out);
            CHECK(info.skipped_rows == 10000);
            CHECK_FALSE(info.row_cap_hit);
        }
        DYNAMIC_SECTION(r.name << ": 2 MiB of tiny lines before the schema stops at the cap too") {
            std::string out;
            for (int i = 0; i < 1024 * 1024; ++i)
                out += "|\n";
            const auto info = r.parse(out);
            CHECK(info.state == DexEchoParseState::kNoSchema);
            CHECK(info.skipped_rows == 10000);
            CHECK(info.row_cap_hit);
        }
    }
}

TEST_CASE("perf parser: rows of one hour keep the order the device sent them in (stable sort)",
          "[dex][perf][parse]") {
    const auto rows = parse_dex_perf_output_ex(kPerfHdr + "7200|1|0|0|0\n3600|10|0|0|0\n3600|20|0|0|0\n"
                                                          "3600|30|0|0|0\n")
                          .rows;
    REQUIRE(rows.size() == 4);
    CHECK(rows[0].hour_ts == 3600);
    CHECK(rows[0].cpu_avg == 10);
    CHECK(rows[1].cpu_avg == 20);
    CHECK(rows[2].cpu_avg == 30);
    CHECK(rows[3].hour_ts == 7200);
}

TEST_CASE("dex_clean_device_text drops controls, DEL, C1 and direction-steering characters",
          "[dex][perf][procperf][parse][sanitise]") {
    CHECK(dex_clean_device_text("plain.exe", 256) == "plain.exe");
    CHECK(dex_clean_device_text("a\x1b[31mb", 256) == "a[31mb");          // ESC
    CHECK(dex_clean_device_text(std::string("a\0b", 3), 256) == "ab");     // NUL
    CHECK(dex_clean_device_text("a\r\n\tb\x7f", 256) == "ab");            // CR, LF, TAB, DEL
    CHECK(dex_clean_device_text("a\xc2\x85z\xc2\x9f", 256) == "az");      // U+0085, U+009F
    CHECK(dex_clean_device_text("a\xc2\xa0z", 256) == "a\xc2\xa0z");      // U+00A0 is kept
    CHECK(dex_clean_device_text("a\xe2\x80\xaez", 256) == "az");          // U+202E
    CHECK(dex_clean_device_text("a\xe2\x80\x8e\xe2\x80\x8f\xe2\x80\xaa\xe2\x80\xabz", 256) == "az");
    CHECK(dex_clean_device_text("a\xe2\x81\xa6\xe2\x81\xa9z", 256) == "az"); // U+2066, U+2069
    CHECK(dex_clean_device_text("a\xd8\x9cz", 256) == "az");              // U+061C
    // Invisible format characters are dropped: zero-width space, non-joiner, joiner.
    CHECK(dex_clean_device_text("a\xe2\x80\x8bz", 256) == "az");                     // U+200B
    CHECK(dex_clean_device_text("a\xe2\x80\x8c\xe2\x80\x8dz", 256) == "az");         // U+200C, U+200D
    CHECK(dex_clean_device_text("a\xe2\x80\xa8\xe2\x80\xa9z", 256) == "az");         // U+2028, U+2029
    CHECK(dex_clean_device_text("a\xe2\x81\xa0\xe2\x81\xa4z", 256) == "az");         // U+2060, U+2064
    CHECK(dex_clean_device_text("a\xef\xbb\xbfz", 256) == "az");                     // U+FEFF
    CHECK(dex_clean_device_text("a\xf3\xa0\x80\x80z", 256) == "az");                 // U+E0000
    CHECK(dex_clean_device_text("a\xf3\xa0\x80\xa1\xf3\xa0\x81\xbfz", 256) == "az"); // U+E0021, U+E007F
    // Neighbours of each dropped range are kept.
    CHECK(dex_clean_device_text("a\xe2\x80\x8az", 256) == "a\xe2\x80\x8az");         // U+200A
    CHECK(dex_clean_device_text("a\xe2\x80\xa7z", 256) == "a\xe2\x80\xa7z");         // U+2027
    CHECK(dex_clean_device_text("a\xe2\x81\xa5z", 256) == "a\xe2\x81\xa5z");         // U+2065
    CHECK(dex_clean_device_text("a\xef\xbb\xbez", 256) == "a\xef\xbb\xbez");         // U+FEFE
    CHECK(dex_clean_device_text("a\xf3\xa0\x82\x80z", 256) == "a\xf3\xa0\x82\x80z"); // U+E0080
    CHECK(dex_clean_device_text("a\xf3\x9f\xbf\xbfz", 256) == "a\xf3\x9f\xbf\xbfz"); // U+DFFFF
    CHECK(dex_clean_device_text("caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80", 256) ==
          "caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80");
    CHECK(dex_clean_device_text("bad\xff\xfe", 256) == "bad\xef\xbf\xbd\xef\xbf\xbd"); // invalid UTF-8
    // Cut on a character boundary, after the drops.
    CHECK(dex_clean_device_text(std::string("\x1b") + "ab\xc3\xa9", 3) == "ab");
    CHECK(dex_clean_device_text("", 10).empty());
}

TEST_CASE("procperf JSON: app names are cleaned, and a row cleaned to nothing is dropped and counted",
          "[dex][procperf][json][sanitise]") {
    const std::string out = kProcHdr + "ev\x1b[2Jil\xe2\x80\xae" "gpj.exe|10|1|5|5|100|100|1\n"
                                       "\x1b\xe2\x80\xae|10|1|5|5|100|100|1\n"
                                       "ok.exe|10|1|5|5|100|100|1\n";
    const auto j = dex_device_procperf_json(parse_dex_procperf_output_ex(out), {});
    REQUIRE(j.at("apps").size() == 2);
    CHECK(j.at("apps")[0].at("name") == "ev[2Jilgpj.exe");
    CHECK(j.at("apps")[1].at("name") == "ok.exe");
    CHECK(j.at("count") == 2);
    CHECK(j.at("skipped_rows") == 1);
    CHECK(j.at("status") == "ok");
    // Every row cleaned to nothing is "no history", not rows.
    const auto none = dex_device_procperf_json(
        parse_dex_procperf_output_ex(kProcHdr + "\x1b|10|1|5|5|100|100|1\n"), {});
    CHECK(none.at("count") == 0);
    CHECK(none.at("skipped_rows") == 1);
    CHECK(none.at("status") == "no_history");
}

TEST_CASE("procperf JSON: a name made only of invisible format characters is dropped and counted",
          "[dex][procperf][json][sanitise]") {
    const std::string out = kProcHdr +
                            "\xe2\x80\x8b\xef\xbb\xbf\xf3\xa0\x80\x80|10|1|5|5|100|100|1\n"
                            "\xe2\x80\xa8\xe2\x81\xa0|10|1|5|5|100|100|1\n";
    const auto j = dex_device_procperf_json(parse_dex_procperf_output_ex(out), {});
    CHECK(j.at("count") == 0);
    CHECK(j.at("skipped_rows") == 2);
    CHECK(j.at("status") == "no_history");
}

TEST_CASE("line guard: a row over 4096 bytes is skipped and counted, a schema line over 4096 bytes opens nothing",
          "[dex][perf][procperf][parse]") {
    const std::string pad(5000, '|'); // trailing empty cells, each valid-looking to a naive splitter
    SECTION("perf: a valid row padded past 4096 bytes is not a row") {
        const auto ex = parse_dex_perf_output_ex(kPerfHdr + "3600|10|30|500|400" + pad + "\n7200|20|40|1000|2000\n");
        REQUIRE(ex.rows.size() == 1);
        CHECK(ex.rows[0].hour_ts == 7200);
        CHECK(ex.info.skipped_rows == 1);
        CHECK(ex.info.state == DexEchoParseState::kOk);
    }
    SECTION("procperf: a valid row padded past 4096 bytes is not a row") {
        const auto ex = parse_dex_procperf_output_ex(kProcHdr + "big.exe|10|1|5|5|100|100|1" + pad +
                                                     "\nok.exe|10|1|5|5|100|100|1\n");
        REQUIRE(ex.rows.size() == 1);
        CHECK(ex.rows[0].name == "ok.exe");
        CHECK(ex.info.skipped_rows == 1);
        CHECK(ex.info.state == DexEchoParseState::kOk);
    }
    SECTION("a row of exactly 4096 bytes is still parsed") {
        std::string row = "3600|10|30|500|400";
        row.append(4096 - row.size(), '|');
        REQUIRE(row.size() == 4096);
        const auto ex = parse_dex_perf_output_ex(kPerfHdr + row + "\n");
        CHECK(ex.rows.size() == 1);
        CHECK(ex.info.skipped_rows == 0);
    }
    SECTION("an over-long schema line is counted as skipped and no rows follow from it (no schema)") {
        const std::string long_schema = kPerfHdr.substr(0, kPerfHdr.size() - 1) + pad + "\n";
        const auto perf = parse_dex_perf_output_ex(long_schema + "3600|10|30|500|400\n");
        CHECK(perf.rows.empty());
        CHECK(perf.info.state == DexEchoParseState::kNoSchema);
        CHECK(perf.info.skipped_rows == 2); // the schema line and the row before any schema
        const std::string long_proc = kProcHdr.substr(0, kProcHdr.size() - 1) + pad + "\n";
        const auto proc = parse_dex_procperf_output_ex(long_proc + "ok.exe|10|1|5|5|100|100|1\n");
        CHECK(proc.rows.empty());
        CHECK(proc.info.state == DexEchoParseState::kNoSchema);
        CHECK(proc.info.skipped_rows == 2);
    }
}

TEST_CASE("JSON builders: the device error text is cleaned the same way", "[dex][perf][procperf][json][sanitise]") {
    const auto j = dex_device_perf_json(
        parse_dex_perf_output_ex(std::string("error|bad\x1b[0m \xe2\x80\xae" "text")), {});
    CHECK(j.at("device_error") == "bad[0m text");
    DexEchoReadFacts f;
    f.device_error = true;
    f.device_error_text = "a\x1b" "b";
    CHECK(dex_device_perf_json(DexPerfParse{}, f).at("device_error") == "ab");
}

TEST_CASE("status token: no schema line under a degraded plugin status is unavailable; a bad shape never is",
          "[dex][perf][procperf][json][status]") {
    for (const char* degraded : {"constrained", "unavailable", "permission_denied"}) {
        DYNAMIC_SECTION(degraded) {
            DexEchoReadFacts f;
            f.plugin_result_status = degraded;
            CHECK(dex_device_perf_json(parse_dex_perf_output_ex(""), f).at("status") == "unavailable");
            CHECK(dex_device_procperf_json(parse_dex_procperf_output_ex("not a schema\n"), f)
                      .at("status") == "unavailable");
            // A wrong schema is a shape the parser refused, whatever the plugin said.
            CHECK(dex_device_perf_json(parse_dex_perf_output_ex("__schema__|bogus|cols\n"), f)
                      .at("status") == "unreadable");
            CHECK(dex_device_procperf_json(parse_dex_procperf_output_ex("__schema__|bogus\n"), f)
                      .at("status") == "unreadable");
        }
    }
    for (const char* fine : {"ok", "undeclared"}) {
        DYNAMIC_SECTION(fine) {
            DexEchoReadFacts f;
            f.plugin_result_status = fine;
            CHECK(dex_device_perf_json(parse_dex_perf_output_ex(""), f).at("status") == "unreadable");
            CHECK(dex_device_procperf_json(parse_dex_procperf_output_ex(""), f).at("status") ==
                  "unreadable");
        }
    }
}

TEST_CASE("dex_echo_read_verdict: device_error and unreadable are failures, every answer is not",
          "[dex][perf][procperf][json][verdict]") {
    for (const auto& r : error_line_reads()) {
        DYNAMIC_SECTION(r.name) {
            const auto err = dex_echo_read_verdict(r.build("x\nerror|why"));
            CHECK(err.failed);
            CHECK(err.device_error);
            CHECK(err.device_text == "why");
            const auto empty_text = dex_echo_read_verdict(r.build(std::string("error|")));
            CHECK(empty_text.failed);
            CHECK(empty_text.device_error);
            CHECK(empty_text.device_text.empty());
            const auto unreadable = dex_echo_read_verdict(r.build("__schema__|bogus\n"));
            CHECK(unreadable.failed);
            CHECK_FALSE(unreadable.device_error);
            CHECK(unreadable.device_text.empty());
            CHECK_FALSE(dex_echo_read_verdict(r.build(r.header + r.row)).failed);   // ok
            CHECK_FALSE(dex_echo_read_verdict(r.build(r.header)).failed);           // no_history
        }
    }
    DexEchoReadFacts constrained;
    constrained.plugin_result_status = "constrained";
    CHECK_FALSE(dex_echo_read_verdict(dex_device_perf_json(parse_dex_perf_output_ex(""), constrained)).failed);
    CHECK_FALSE(dex_echo_read_verdict(nlohmann::json::array()).failed);
    CHECK_FALSE(dex_echo_read_verdict(nlohmann::json::object()).failed);
    CHECK_FALSE(dex_echo_read_verdict(nlohmann::json{{"status", 3}}).failed);
}
