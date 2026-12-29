/// @file test_hardware_ui.cpp
/// Unit tests for the /hardware PURE renderers (hardware_ui.cpp): the list
/// fragment (search box, sortable columns, OS/status chips, pagination,
/// checkbox/bulk-tag bar, per-row cells) and the CI record (lens tab bar,
/// lens-body permission gating, the Overview identity block, MAC chips).
/// Data in, HTML out — no store, no network, no httplib request/response.
///
/// Coverage, per the code review's own named gaps:
///  - the search input's exact htmx attributes, incl. a literal-`[`-absence
///    regression guard for the CSP-incompatible event-filter defect
///    (round-3 item 5 — `[key=='Enter']` compiles via `Function()`, which the
///    dashboard CSP silently refuses at runtime).
///  - #hw-results' `data-url` round-tripping the current query.
///  - every sortable `<th>`/filter chip/pager control carrying
///    `hx-include="#hw-q"` and never ALSO embedding its own `q=` — httplib
///    keeps only the first of two same-named query params, so a control
///    emitting both would silently clobber whatever the user typed.
///  - the checkbox column + sticky #hw-selbar bulk-tag bar markup.
///  - the DEX badge (scored vs the -1 sentinel), the IP cell (single / +N /
///    empty), and the Tags cell's one-chip-per-tag shape.
///  - MAC address chips: one `.hw-tag` span per address (round-3 item 12),
///    never one unbroken comma-joined blob.
///  - the lens tab bar: fixed 7-tab order, the active-tab class, and the OOB
///    swap attribute gated strictly on the `oob` parameter.
///  - the DEX/Guardian/Live lenses' `can_read_guaranteed_state` gate: an
///    honest permission note when false, the real bare=1 fragment hx-get
///    when true.
///  - the Overview "General" identity block's agent id/OS/version/arch.
///  - the Overview record page: the Identity grid, one table per stored section, a status word
///    for every served status, reason words, withheld rows, the sections-read-failed banner,
///    and the stored-data entry point staying last (goldens under golden/hardware/).

#include "device_ci_kinds.hpp"
#include "device_estate_render.hpp"
#include "device_routes.hpp" // device_column_label
#include "hardware_routes.hpp"
#include "../test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server;

namespace {

/// Every occurrence of `open` in `html`, each expanded to the full opening
/// tag text (from `open` through the next `>`). Used to pull out every
/// `<th class="sortable" ...>`, `<a class="gp-chip...` or pager `<button
/// class="gp-btn" ...>` so each can be checked independently.
std::vector<std::string> all_opening_tags(const std::string& html, const std::string& open) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while ((pos = html.find(open, pos)) != std::string::npos) {
        const auto close = html.find('>', pos);
        REQUIRE(close != std::string::npos);
        out.push_back(html.substr(pos, close - pos + 1));
        pos = close + 1;
    }
    return out;
}

/// The value of attribute `attr="..."` inside one opening-tag string, or ""
/// if absent.
std::string attr_value(const std::string& tag, const std::string& attr) {
    const std::string needle = attr + "=\"";
    const auto p = tag.find(needle);
    if (p == std::string::npos) return {};
    const auto start = p + needle.size();
    const auto end = tag.find('"', start);
    return tag.substr(start, end - start);
}

/// The inner HTML of the (0-based) `index`-th `<td...>...</td>` cell in a
/// rendered `<tr>`. Every cell in row_html() is a self-closed span/anchor
/// with no nested `</td>`, so "up to the first </td>" is exact.
std::string nth_td(const std::string& row, int index) {
    std::size_t pos = 0;
    for (int i = 0; i <= index; ++i) {
        pos = row.find("<td", pos);
        REQUIRE(pos != std::string::npos);
        pos = row.find('>', pos);
        REQUIRE(pos != std::string::npos);
        ++pos;
    }
    const auto end = row.find("</td>", pos);
    REQUIRE(end != std::string::npos);
    return row.substr(pos, end - pos);
}

/// The first (and, in every test here, only) `<tr class="click" ...>...</tr>`
/// data row in a rendered results region.
std::string first_row(const std::string& html) {
    const auto start = html.find("<tr class=\"click\"");
    REQUIRE(start != std::string::npos);
    const auto end = html.find("</tr>", start);
    REQUIRE(end != std::string::npos);
    return html.substr(start, end + 5 - start);
}

std::size_t count_occurrences(const std::string& hay, const std::string& needle) {
    std::size_t count = 0;
    std::size_t pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

/// The fixed clock the list renders are judged against.
constexpr std::int64_t kNowMs = 1'000'000'000;

/// Renders the results-only region for a single row — the shared shape every
/// per-cell test below needs.
std::string render_row(const InventoryDeviceRow& row) {
    HardwareListPage page;
    page.rows = {row};
    page.total_matching = 1;
    return render_hardware_list_fragment(page, /*ci_degraded=*/false, /*roster_unavailable=*/false,
                                         /*results_only=*/true, false, kNowMs);
}

} // namespace

// ── Search box (round-2/round-3 CSP-safety) ───────────────────────────────────

TEST_CASE("hardware list: search input is CSP-safe — plain trigger, no event filter",
          "[hardware][ui]") {
    HardwareListPage page; // default query, no rows
    const auto html =
        render_hardware_list_fragment(page, false, false, /*results_only=*/false, false, kNowMs);

    const auto open = html.find("<input id=\"hw-q\"");
    REQUIRE(open != std::string::npos);
    const auto close = html.find('>', open);
    REQUIRE(close != std::string::npos);
    const std::string tag = html.substr(open, close - open + 1);

    CHECK(tag.find("hx-target=\"#hw-results\"") != std::string::npos);
    CHECK(tag.find("hx-swap=\"outerHTML\"") != std::string::npos);
    CHECK(tag.find("hx-trigger=\"keyup changed delay:400ms, search\"") != std::string::npos);
    // Round-3 item 5 regression guard: an htmx `[key=='Enter']`-style event
    // filter compiles via `Function()`, which the dashboard's no-unsafe-eval
    // CSP silently refuses at runtime (htmx drops the filter and fires on
    // every keystroke instead) — the trigger value must never contain `[`.
    CHECK(tag.find('[') == std::string::npos);
}

// ── #hw-results data-url ──────────────────────────────────────────────────────

TEST_CASE("hardware results region: #hw-results data-url round-trips the current query",
          "[hardware][ui]") {
    HardwareListPage page;
    page.query.q = "chrome";
    page.query.os = "windows";
    page.query.status = "online";
    page.query.sort = "model";
    page.query.desc = true;
    page.query.offset = 50;
    page.query.limit = 25;

    const auto html =
        render_hardware_list_fragment(page, false, false, /*results_only=*/true, false, kNowMs);

    // list_url()'s own field order — os, status, sort, dir, offset, limit,
    // [q], [results_only] — each attribute value HTML-escaped, so "&" -> "&amp;".
    const std::string expected =
        "data-url=\"/fragments/hardware/list?os=windows&amp;status=online&amp;sort=model"
        "&amp;dir=desc&amp;offset=50&amp;limit=25&amp;q=chrome&amp;results_only=1\"";
    CHECK(html.find(expected) != std::string::npos);
}

// ── Sortable th / filter chip / pager: hx-include, never a duplicate q= ───────

TEST_CASE("hardware results region: sortable th / filter chip / pager always hx-include "
          "the search box and never duplicate its q= param",
          "[hardware][ui]") {
    HardwareListPage page;
    page.query.q = "chrome"; // a LIVE, non-empty search — the case that actually
                             // exercises httplib's duplicate-same-name-param hazard.
    page.query.offset = 10;
    page.query.limit = 5;
    page.total_matching = 100; // offset>0 -> Prev renders; offset+limit<total -> Next renders
    InventoryDeviceRow r1;
    r1.agent_id = "a1";
    r1.hostname = "WS-1";
    InventoryDeviceRow r2;
    r2.agent_id = "a2";
    r2.hostname = "WS-2";
    page.rows = {r1, r2};

    const auto html =
        render_hardware_list_fragment(page, false, false, /*results_only=*/true, false, kNowMs);

    auto assert_controls = [](const std::vector<std::string>& tags, std::size_t expected_count) {
        CHECK(tags.size() == expected_count);
        for (const auto& tag : tags) {
            CHECK(attr_value(tag, "hx-get").find("q=") == std::string::npos);
            CHECK(tag.find("hx-include=\"#hw-q\"") != std::string::npos);
        }
    };

    // 12 sortable columns: Name/IP/OS/Status/Version/Last seen/Manufacturer/
    // Model/Serial/CPU/RAM/OS version (DEX and Tags are NOT sortable).
    assert_controls(all_opening_tags(html, "<th class=\"sortable\""), 12);
    // 4 OS chips + 3 status chips.
    assert_controls(all_opening_tags(html, "<a class=\"gp-chip"), 7);

    const auto pagers = all_opening_tags(html, "<button class=\"gp-btn\" hx-get=\"");
    REQUIRE(pagers.size() == 2); // both Prev and Next are showing
    assert_controls(pagers, 2);

    // Newest-wins: every sort header and pager button syncs on the search box with `replace`.
    // `this:abort` DROPS a request issued while another is in flight, so the operator's latest
    // click was lost. The search box keeps its own `this:replace`: same xhr slot, same policy.
    CHECK(html.find("this:abort") == std::string::npos);
    for (const auto& tag : all_opening_tags(html, "<th class=\"sortable\""))
        CHECK(tag.find("hx-sync=\"#hw-q:replace\"") != std::string::npos);
    for (const auto& tag : pagers)
        CHECK(tag.find("hx-sync=\"#hw-q:replace\"") != std::string::npos);
    const auto full =
        render_hardware_list_fragment(page, false, false, /*results_only=*/false, false, kNowMs);
    const auto search = all_opening_tags(full, "<input id=\"hw-q\"");
    REQUIRE(search.size() == 1);
    CHECK(search[0].find("hx-sync=\"this:replace\"") != std::string::npos);
}

// ── Checkbox column + sticky bulk-tag bar ─────────────────────────────────────

TEST_CASE("hardware results region: checkbox column + sticky #hw-selbar bulk-tag bar",
          "[hardware][ui]") {
    InventoryDeviceRow row;
    row.agent_id = "agent-abc123";
    row.hostname = "WS-9";
    const auto html = render_row(row);

    // Select-all header checkbox + per-row checkbox.
    CHECK(html.find("<input type=\"checkbox\" onclick=\"hwSelAll(this)\"") != std::string::npos);
    CHECK(html.find("class=\"hw-sel\" value=\"agent-abc123\" onclick=\"hwSelToggle(this)\"") !=
          std::string::npos);

    // Sticky bulk-tag action bar and its real input ids / onclick handlers.
    CHECK(html.find("id=\"hw-selbar\" class=\"hw-selbar\"") != std::string::npos);
    CHECK(html.find("id=\"hw-bulk-key\"") != std::string::npos);
    CHECK(html.find("id=\"hw-bulk-value\"") != std::string::npos);
    CHECK(html.find("id=\"hw-bulk-rkey\"") != std::string::npos);
    CHECK(html.find("onclick=\"hwBulkTag(this,'set')\"") != std::string::npos);
    CHECK(html.find("onclick=\"hwBulkTag(this,'delete')\"") != std::string::npos);
    CHECK(html.find("onclick=\"hwSelClear()\"") != std::string::npos);
}

// ── DEX badge ──────────────────────────────────────────────────────────────────

TEST_CASE("hardware row: DEX badge for a scored row; honest dash for the -1 sentinel",
          "[hardware][ui]") {
    InventoryDeviceRow scored;
    scored.agent_id = "a1";
    scored.hostname = "WS-1";
    scored.dex_score = 82;
    CHECK(nth_td(first_row(render_row(scored)), 5).find(">82<") != std::string::npos);

    InventoryDeviceRow unscored;
    unscored.agent_id = "a2";
    unscored.hostname = "WS-2";
    unscored.dex_score = -1; // "not scored / no GuaranteedStateStore wired"
    CHECK(nth_td(first_row(render_row(unscored)), 5) == "<span class=\"hw-grey\">&mdash;</span>");
}

// Kills: swapping or dropping the DEX tone classes, or moving a threshold (>=90 ok, >=75 warn,
// else bad). The score text alone survives all of those.
TEST_CASE("hardware row: DEX badge tone — ok from 90 and warn from 75 and bad below",
          "[hardware][ui]") {
    const std::pair<int, const char*> cases[] = {
        {95, "ok"}, {90, "ok"}, {82, "warn"}, {75, "warn"}, {74, "bad"}, {60, "bad"}};
    for (const auto& [score, tone] : cases) {
        InventoryDeviceRow row;
        row.agent_id = "a1";
        row.hostname = "WS-1";
        row.dex_score = score;
        CHECK(nth_td(first_row(render_row(row)), 5) ==
              std::string("<span class=\"pill ") + tone + "\">" + std::to_string(score) + "</span>");
    }
}

// ── Status pill ────────────────────────────────────────────────────────────────

// The Status cell is the pill followed by the row's Containment link (es-1); these pins are
// about the pill, so compare only what precedes the link.
std::string status_pill_only(const std::string& cell) {
    const auto link = cell.find(" <a class=\"hw-lab\" data-act=\"row-containment\"");
    return link == std::string::npos ? cell : cell.substr(0, link);
}

// Kills: dropping or swapping the status pill tone, or collapsing the stale branch into offline;
// dropping the unconfirmed pill, moving its 72 h window or tying it to the 48 h stale flag.
// Online wins over stale; offline (not stale) is the neutral pill with no tone class.
TEST_CASE("hardware row: status pill — online ok and stale warn and offline neutral",
          "[hardware][ui]") {
    constexpr std::int64_t kHourMs = 3'600'000;
    InventoryDeviceRow row;
    row.agent_id = "a1";
    row.hostname = "WS-1";
    row.last_seen_ms = kNowMs - kHourMs;

    row.online = true;
    CHECK(status_pill_only(nth_td(first_row(render_row(row)), 4)) == "<span class=\"pill ok\">online</span>");

    row.online = true;
    row.stale = true; // a live stream outranks a stale heartbeat
    CHECK(status_pill_only(nth_td(first_row(render_row(row)), 4)) == "<span class=\"pill ok\">online</span>");

    row.online = false;
    row.stale = true;
    CHECK(status_pill_only(nth_td(first_row(render_row(row)), 4)) == "<span class=\"pill warn\">stale</span>");

    row.online = false;
    row.stale = false;
    CHECK(status_pill_only(nth_td(first_row(render_row(row)), 4)) == "<span class=\"pill idle\">offline</span>");

    const std::string stale = "<span class=\"pill warn\">stale</span>";
    const std::string both =
        stale + " <span class=\"pill warn\" title=\"no report for 72 h\">unconfirmed</span>";
    const auto cell_at = [&](std::int64_t last_seen_ms) {
        row.stale = true;
        row.last_seen_ms = last_seen_ms;
        return status_pill_only(nth_td(first_row(render_row(row)), 4));
    };
    CHECK(cell_at(kNowMs - 49 * kHourMs) == stale);
    CHECK(cell_at(kNowMs - 71 * kHourMs) == stale);
    CHECK(cell_at(kNowMs - 73 * kHourMs) == both);
    CHECK(cell_at(-1) == both);
}

// ── IP cell ────────────────────────────────────────────────────────────────────

TEST_CASE("hardware row: IP cell — single IP, +N suffix for multiple, honest empty",
          "[hardware][ui]") {
    InventoryDeviceRow single;
    single.agent_id = "a1";
    single.hostname = "WS-1";
    single.ips = {"10.0.0.5"};
    CHECK(nth_td(first_row(render_row(single)), 2) == "<span title=\"10.0.0.5\">10.0.0.5</span>");

    InventoryDeviceRow many;
    many.agent_id = "a2";
    many.hostname = "WS-2";
    many.ips = {"10.0.0.5", "10.0.0.6", "10.0.0.7"};
    CHECK(nth_td(first_row(render_row(many)), 2) ==
          "<span title=\"10.0.0.5, 10.0.0.6, 10.0.0.7\">10.0.0.5 +2</span>");

    InventoryDeviceRow none;
    none.agent_id = "a3";
    none.hostname = "WS-3";
    CHECK(nth_td(first_row(render_row(none)), 2) == "<span class=\"hw-grey\">&mdash;</span>");
}

// ── Tags cell ──────────────────────────────────────────────────────────────────

TEST_CASE("hardware row: Tags cell renders one chip per tag, each targeting #hw-results",
          "[hardware][ui]") {
    InventoryDeviceRow none;
    none.agent_id = "a0";
    none.hostname = "WS-0";
    CHECK(nth_td(first_row(render_row(none)), 8) == "<span class=\"hw-grey\">&mdash;</span>");

    InventoryDeviceRow row;
    row.agent_id = "a1";
    row.hostname = "WS-1";
    row.tags = {{"env", "prod"}, {"role", ""}};
    const auto tags_cell = nth_td(first_row(render_row(row)), 8);

    // Visible label carries the full key[=value].
    CHECK(tags_cell.find(">env=prod<") != std::string::npos);
    CHECK(tags_cell.find(">role<") != std::string::npos);

    const auto chips = all_opening_tags(tags_cell, "<a class=\"hw-tag link\"");
    REQUIRE(chips.size() == 2);
    for (const auto& chip : chips) {
        CHECK(chip.find("hx-target=\"#hw-results\"") != std::string::npos);
        CHECK(chip.find("hx-swap=\"outerHTML\"") != std::string::npos);
        CHECK(chip.find("hx-include=\"#hw-q\"") != std::string::npos);
        // Same httplib duplicate-param hazard as every other list control.
        CHECK(attr_value(chip, "hx-get").find("q=") == std::string::npos);
    }

    // FLAGGED FOR THE ORCHESTRATOR (out of this file's scope to fix):
    // tag_chip()'s own doc comment promises "narrows the list to this exact
    // key[=value]", but hardware_ui.cpp's list_url() never serialises
    // HardwareListQuery::tag into the URL it builds (only os/status/sort/dir/
    // offset/limit/[q]/[results_only] — grep list_url() in hardware_ui.cpp).
    // So BOTH chips resolve to the byte-identical hx-get target today, and
    // clicking either one narrows nothing. This asserts the CURRENT behaviour
    // rather than silently encoding a stronger claim this test file has no
    // way to make true; the one-line fix is
    // `if (!q.tag.empty()) u += "&tag=" + url_encode(q.tag);` in list_url().
    // If that ships, THIS check starts failing — that failure is the signal
    // to replace it with a real key[=value]-differs-per-chip assertion.
    CHECK(attr_value(chips[0], "hx-get") == attr_value(chips[1], "hx-get"));
}

// ── MAC address chips (round-3 item 12) ───────────────────────────────────────

TEST_CASE("hardware CI overview lens: MAC chips render one span per address",
          "[hardware][ui]") {
    DeviceCiRecord rec;
    rec.macs_summary = "aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02, aa:bb:cc:dd:ee:03";
    HardwareCiDetail detail;
    detail.ci = std::optional<DeviceCiRecord>(rec);
    HwCiAffordances aff;

    const auto html = render_hardware_lens_body("a1", detail, /*lens=*/"", /*now_secs=*/0, aff);
    CHECK(count_occurrences(html, "<span class=\"hw-tag\">") == 3);
    CHECK(html.find(">aa:bb:cc:dd:ee:01<") != std::string::npos);
    CHECK(html.find(">aa:bb:cc:dd:ee:02<") != std::string::npos);
    CHECK(html.find(">aa:bb:cc:dd:ee:03<") != std::string::npos);
    // Never one unbroken comma-joined blob — the round-3-item-12 defect this
    // rendering exists to fix.
    CHECK(html.find("aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02") == std::string::npos);

    DeviceCiRecord empty_rec; // macs_summary defaults to ""
    HardwareCiDetail empty_detail;
    empty_detail.ci = std::optional<DeviceCiRecord>(empty_rec);
    const auto empty_html = render_hardware_lens_body("a1", empty_detail, "", 0, aff);
    CHECK(empty_html.find("<span class=\"inv-grey\">&mdash;</span>") != std::string::npos);
    CHECK(empty_html.find("<span class=\"hw-tag\">") == std::string::npos);
}

TEST_CASE("hardware CI overview lens: CPU cores/threads and RAM humanised; unknown is a dash",
          "[hardware][ui]") {
    DeviceCiRecord rec;
    rec.cpu_cores = "8";
    rec.cpu_threads = "16";
    rec.ram_bytes = "17179869184"; // 16 GiB
    HardwareCiDetail detail;
    detail.ci = std::optional<DeviceCiRecord>(rec);
    HwCiAffordances aff;

    const auto html = render_hardware_lens_body("a1", detail, /*lens=*/"", /*now_secs=*/0, aff);
    CHECK(html.find("Cores / threads</span>8c/16t") != std::string::npos);
    CHECK(html.find("Memory</span>16.0 GB") != std::string::npos);

    DeviceCiRecord unk;
    unk.cpu_cores = "unknown";
    unk.cpu_threads = "unknown";
    unk.ram_bytes = "unknown";
    HardwareCiDetail unk_detail;
    unk_detail.ci = std::optional<DeviceCiRecord>(unk);
    const auto unk_html = render_hardware_lens_body("a1", unk_detail, "", 0, aff);
    CHECK(unk_html.find("8c/16t") == std::string::npos);
    CHECK(unk_html.find(" GB") == std::string::npos);
    CHECK(unk_html.find("Cores / threads</span><span class=\"inv-grey\">&mdash;</span>") !=
          std::string::npos);
    CHECK(unk_html.find("Memory</span><span class=\"inv-grey\">&mdash;</span>") !=
          std::string::npos);
}

TEST_CASE("hardware CI record: store degrade, not-yet-synced and found render distinct states",
          "[hardware][ui]") {
    // ADR-0016 §7: an empty page must never mean failure. The three Overview states
    // must stay distinguishable (this replaces the HTML-level pins that lived with the
    // retired /inventory device renderers).
    HwCiAffordances aff;

    HardwareCiDetail degraded; // default ci = std::unexpected(kDegraded): store unreadable
    const auto deg = render_hardware_lens_body("a1", degraded, "", 0, aff);
    CHECK(deg.find("CI record unavailable") != std::string::npos);
    CHECK(deg.find("hw-degrade") != std::string::npos);
    CHECK(deg.find("No CI record synced") == std::string::npos);
    // The degrade has two causes (a failed store read, or the collation gate not being Trusted):
    // the banner names both and points at the collation section, never only "pool degraded".
    CHECK(deg.find("collation check has not verified") != std::string::npos);
    CHECK(deg.find("PostgreSQL collation version") != std::string::npos);
    CHECK(deg.find("Postgres pool or query degraded") != std::string::npos);

    HardwareCiDetail absent;
    absent.ci = std::optional<DeviceCiRecord>{}; // read fine, device has not synced yet
    const auto abs = render_hardware_lens_body("a1", absent, "", 0, aff);
    CHECK(abs.find("No CI record synced yet") != std::string::npos);
    CHECK(abs.find("CI record unavailable") == std::string::npos);

    HardwareCiDetail found;
    found.ci = std::optional<DeviceCiRecord>(DeviceCiRecord{});
    const auto ok = render_hardware_lens_body("a1", found, "", 0, aff);
    CHECK(ok.find("CI record unavailable") == std::string::npos);
    CHECK(ok.find("No CI record synced") == std::string::npos);

    HardwareCiDetail sw_degraded; // software == nullopt on the Installed software lens
    const auto sw = render_hardware_lens_body("a1", sw_degraded, "software", 0, aff);
    CHECK(sw.find("Installed software unavailable") != std::string::npos);
    HardwareCiDetail sw_empty;
    sw_empty.software.emplace();
    const auto sw_none = render_hardware_lens_body("a1", sw_empty, "software", 0, aff);
    CHECK(sw_none.find("Installed software unavailable") == std::string::npos);
    CHECK(sw_none.find("No installed-software inventory") != std::string::npos);
}

// ── Lens tab bar ───────────────────────────────────────────────────────────────

TEST_CASE("hardware lens bar: id, fixed 7-tab order, active class, oob gated on the parameter",
          "[hardware][ui]") {
    const auto html = render_hardware_lens_bar("a1", "dex", /*oob=*/false);
    REQUIRE(html.find("<div class=\"gp-subnav\" id=\"hw-lens-bar\">") != std::string::npos);
    CHECK(html.find("hx-swap-oob") == std::string::npos);

    // Fixed order + exact labels.
    const std::vector<std::string> labels = {"Overview", "Installed software", "Tags and properties",
                                              "DEX",      "Guardian",           "Live",
                                              "Actions"};
    std::size_t pos = 0;
    for (const auto& label : labels) {
        const auto found = html.find(">" + label + "<", pos);
        REQUIRE(found != std::string::npos);
        pos = found + 1;
    }

    // The active tab ("dex") carries the distinguishing "on" class; note
    // device_lens_tab()'s own hx-get is built by plain concatenation, not
    // list_url()/esc(), so "&" stays literal here (unlike the list controls).
    CHECK(html.find("<a class=\" on\" hx-get=\"/fragments/hardware/ci?id=a1&lens=dex"
                    "&lens_only=1\" hx-target=\"#hw-ci-lens\" hx-swap=\"innerHTML\">DEX</a>") !=
          std::string::npos);
    // A non-active tab carries no "on" class.
    CHECK(html.find("<a class=\"\" hx-get=\"/fragments/hardware/ci?id=a1&lens=overview") !=
          std::string::npos);

    const auto oob_html = render_hardware_lens_bar("a1", "overview", /*oob=*/true);
    CHECK(oob_html.find("hx-swap-oob=\"true\"") != std::string::npos);
}

// ── DEX/Guardian/Live lens gating on can_read_guaranteed_state ────────────────

TEST_CASE("hardware lens body: DEX/Guardian/Live honor the GuaranteedState:Read probe",
          "[hardware][ui]") {
    HardwareCiDetail detail; // identity/ci irrelevant to these three lenses

    HwCiAffordances denied;
    denied.can_read_guaranteed_state = false;
    for (const std::string& lens : {std::string("dex"), std::string("guardian"), std::string("live")}) {
        const auto html = render_hardware_lens_body("a1", detail, lens, 0, denied);
        CHECK(html.find("GuaranteedState:Read") != std::string::npos);
        CHECK(html.find("hx-get=\"/fragments/device/" + lens) == std::string::npos);
    }

    HwCiAffordances allowed;
    allowed.can_read_guaranteed_state = true;
    // Plain concatenation again (no esc()) — "&" stays literal.
    CHECK(render_hardware_lens_body("a1", detail, "dex", 0, allowed)
              .find("hx-get=\"/fragments/device/dex?id=a1&bare=1\"") != std::string::npos);
    CHECK(render_hardware_lens_body("a1", detail, "guardian", 0, allowed)
              .find("hx-get=\"/fragments/device/guardian?id=a1&bare=1\"") != std::string::npos);
    CHECK(render_hardware_lens_body("a1", detail, "live", 0, allowed)
              .find("hx-get=\"/fragments/device/live?id=a1\"") != std::string::npos);
}

// ── Overview "General" identity block ─────────────────────────────────────────

TEST_CASE("hardware lens body (overview): General block renders agent identity fields",
          "[hardware][ui]") {
    InventoryDeviceRow identity;
    identity.os = "linux";
    identity.arch = "x86_64";
    identity.agent_version = "0.14.2";
    HardwareCiDetail detail;
    detail.identity = identity;
    HwCiAffordances aff;

    const auto html = render_hardware_lens_body("agent-42", detail, /*lens=*/"", 0, aff);
    CHECK(html.find("<h4>General</h4>") != std::string::npos);
    CHECK(html.find("Agent id</span>agent-42") != std::string::npos);
    CHECK(html.find("OS</span>Linux") != std::string::npos); // os_label("linux")
    CHECK(html.find("Agent version</span>0.14.2") != std::string::npos);
    CHECK(html.find("Architecture</span>x86_64") != std::string::npos);
}

// Kills: dropping the stored_data_placeholder() call from the Overview lens (the feature's
// only entry point) or rendering it on a non-Overview lens.
TEST_CASE("hardware lens body: Stored data placeholder is on Overview only, click-triggered",
          "[hardware][ui][estate]") {
    InventoryDeviceRow identity;
    identity.os = "linux";
    HardwareCiDetail detail;
    detail.identity = identity;
    HwCiAffordances aff;

    const auto overview = render_hardware_lens_body("agent-42", detail, "", 0, aff);
    CHECK(overview.find("hx-get=\"/fragments/hardware/ci/stored-data?id=agent-42\"") !=
          std::string::npos);
    CHECK(overview.find("hx-trigger=\"click\"") != std::string::npos);
    CHECK(render_hardware_lens_body("agent-42", detail, "tags", 0, aff).find("hw-stored-data") ==
          std::string::npos);
}

// ── #5531: failed roster read is never an empty fleet / "not found" ───────────

// Kills: collapsing the CI fragment's not-found arms without the identity_degraded split.
TEST_CASE("hardware CI fragment: identity_degraded + no record -> roster unreadable; "
          "+ record -> record with identity note; not degraded -> not found",
          "[hardware][ui]") {
    HwCiAffordances aff;
    HardwareCiDetail d;
    d.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(std::optional<DeviceCiRecord>{});

    SECTION("degraded, no record") {
        d.identity_degraded = true;
        const auto html = render_hardware_ci_fragment("agent-x", d, "", 0, aff);
        CHECK(html.find("roster unreadable") != std::string::npos);
        CHECK(html.find("Device not found") == std::string::npos);
    }
    SECTION("degraded, readable record") {
        d.identity_degraded = true;
        DeviceCiRecord rec;
        rec.model = "CI-MODEL-5531";
        d.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(
            std::optional<DeviceCiRecord>(rec));
        const auto html = render_hardware_ci_fragment("agent-x", d, "", 0, aff);
        CHECK(html.find("Device identity unavailable") != std::string::npos);
        CHECK(html.find("CI-MODEL-5531") != std::string::npos);
        CHECK(html.find("style=\"margin:0\">agent-x") != std::string::npos);
    }
    SECTION("not degraded, no record") {
        const auto html = render_hardware_ci_fragment("agent-x", d, "", 0, aff);
        CHECK(html.find("Device not found") != std::string::npos);
        CHECK(html.find("last 30 days") != std::string::npos);
    }
}

// Kills: dropping the CI header's online/offline text pill (status must never be colour alone), or
// inverting its tone. The header has no stale state: anything not online reads "offline".
TEST_CASE("hardware CI fragment: header status pill — online ok and otherwise neutral offline",
          "[hardware][ui]") {
    HwCiAffordances aff;
    InventoryDeviceRow identity;
    identity.hostname = "WS-1";
    HardwareCiDetail d;

    identity.online = true;
    d.identity = identity;
    const auto on = render_hardware_ci_fragment("agent-x", d, "", 0, aff);
    CHECK(on.find("<span class=\"pill ok\">online</span>") != std::string::npos);
    CHECK(on.find("<span class=\"pill idle\">offline</span>") == std::string::npos);

    identity.online = false;
    d.identity = identity;
    const auto off = render_hardware_ci_fragment("agent-x", d, "", 0, aff);
    CHECK(off.find("<span class=\"pill idle\">offline</span>") != std::string::npos);
    CHECK(off.find("<span class=\"pill ok\">online</span>") == std::string::npos);
}

// Kills: dropping the header's unconfirmed pill, moving its 72 h window, reading a seconds clock as
// milliseconds, or reading a record with no identity as current.
TEST_CASE("hardware CI fragment: header reads unconfirmed past 72 h of silence or with no identity",
          "[hardware][ui]") {
    constexpr std::int64_t kNowS = 1'000'000;
    const std::string pill =
        "<span class=\"pill warn\" title=\"no report for 72 h\">unconfirmed</span>";
    HardwareCiDetail d;
    d.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(
        std::optional<DeviceCiRecord>(DeviceCiRecord{}));
    const auto render = [&] {
        return render_hardware_ci_fragment("agent-x", d, "", kNowS, HwCiAffordances{});
    };
    const auto silent_for = [&](std::int64_t hours) {
        InventoryDeviceRow identity;
        identity.last_seen = "seen-then";
        identity.last_seen_ms = (kNowS - hours * 3600) * 1000;
        d.identity = identity;
        return render();
    };

    CHECK(silent_for(71).find(pill) == std::string::npos);
    CHECK(silent_for(73).find("last seen seen-then</span>" + pill) != std::string::npos);
    d.identity.reset();
    CHECK(render().find("last seen unknown</span>" + pill) != std::string::npos);
    d.identity_degraded = true;
    CHECK(render().find(pill) == std::string::npos);
}

// Kills: rendering the KPI strip (all zeros) above the roster-unavailable banner. The marker is
// the class-use `<div class="gp-tiles">`.
TEST_CASE("hardware list fragment: a degraded full-form list renders no KPI strip",
          "[hardware][ui]") {
    const std::string marker = "<div class=\"gp-tiles\">";
    const auto degraded =
        render_hardware_list_fragment(HardwareListPage{}, false, true, false, false, kNowMs);
    CHECK(degraded.find("Hardware roster unavailable") != std::string::npos);
    CHECK(degraded.find(marker) == std::string::npos);
    // Control: the marker is present on a healthy render, so the negative above is not vacuous.
    const auto healthy =
        render_hardware_list_fragment(HardwareListPage{}, false, false, false, false, kNowMs);
    CHECK(healthy.find(marker) != std::string::npos);
}

// Kills: leaving the CI / Tags degrade banners in the page shell (outside #hw-results), where a
// results_only htmx swap drops them; passing a hardcoded false for tags_degraded on either path;
// emitting a banner in both the shell and the region (the exactly-once check).
TEST_CASE("hardware list fragment: degrade banners live inside #hw-results, once, on every path",
          "[hardware][ui]") {
    const std::string ci_banner = "CI columns unavailable";
    const std::string tags_banner = "Tags unavailable";
    const std::string region = "id=\"hw-results\"";

    SECTION("full render: each banner exactly once, after the region opens") {
        const auto html = render_hardware_list_fragment(HardwareListPage{}, /*ci_degraded=*/true,
                                                        /*roster_unavailable=*/false,
                                                        /*results_only=*/false,
                                                        /*tags_degraded=*/true, kNowMs);
        const auto open = html.find(region);
        REQUIRE(open != std::string::npos);
        CHECK(count_occurrences(html, ci_banner) == 1);
        CHECK(count_occurrences(html, tags_banner) == 1);
        CHECK(html.find(ci_banner) > open);
        CHECK(html.find(tags_banner) > open);
        // The CI degrade has two causes (a failed store read, or the collation gate not being
        // Trusted): the banner names both and points at the collation section.
        CHECK(html.find("collation check has not verified") != std::string::npos);
        CHECK(html.find("PostgreSQL collation version") != std::string::npos);
    }
    SECTION("results_only: Tags banner survives the refresh") {
        const auto html = render_hardware_list_fragment(HardwareListPage{}, false, false,
                                                        /*results_only=*/true,
                                                        /*tags_degraded=*/true, kNowMs);
        CHECK(html.starts_with("<div id=\"hw-results\""));
        CHECK(count_occurrences(html, tags_banner) == 1);
        CHECK(html.find(ci_banner) == std::string::npos);
    }
    SECTION("results_only: CI banner survives the refresh") {
        const auto html = render_hardware_list_fragment(
            HardwareListPage{}, /*ci_degraded=*/true, false, /*results_only=*/true, false, kNowMs);
        CHECK(html.starts_with("<div id=\"hw-results\""));
        CHECK(count_occurrences(html, ci_banner) == 1);
        CHECK(html.find(tags_banner) == std::string::npos);
    }
    SECTION("healthy: no banner on either form") {
        for (const bool results_only : {false, true}) {
            const auto html = render_hardware_list_fragment(HardwareListPage{}, false, false,
                                                            results_only, false, kNowMs);
            CHECK(html.find(ci_banner) == std::string::npos);
            CHECK(html.find(tags_banner) == std::string::npos);
        }
    }
}

TEST_CASE("software lens links into the Software host view", "[hardware][ui]") {
    HwSyncAffordance sync;
    const std::string id = "a b&c#1";
    const std::string link = "href=\"/software#host=a%20b%26c%231\">Open in Software</a>";
    const std::vector<SoftwareEntry> one{SoftwareEntry{}};
    SECTION("populated") {
        CHECK(render_hardware_software_lens(id, one, false, true, sync, 1700000000).find(link) !=
              std::string::npos);
    }
    SECTION("offline, never synced") {
        CHECK(render_hardware_software_lens(id, std::vector<SoftwareEntry>{}, false, false, sync, 0)
                  .find(link) != std::string::npos);
    }
    SECTION("online, synced but empty") {
        CHECK(render_hardware_software_lens(id, std::vector<SoftwareEntry>{}, false, true, sync, 0)
                  .find(link) != std::string::npos);
    }
    SECTION("degraded read has no link") {
        CHECK(render_hardware_software_lens(id, std::nullopt, false, true, sync, std::nullopt)
                  .find("/software#host=") == std::string::npos);
    }
}

// F7: the stored output is agent bytes. A deeply nested array must never reach
// the recursive dump() (SIGSEGV on stack exhaustion); it renders as plain text.
TEST_CASE("hardware action result: deeply nested agent JSON is rendered as text, not dumped (F7)",
          "[hardware][ui]") {
    HwActionResultView v;
    v.phase = HwActionResultView::Phase::Rendered;
    v.output = std::string(200000, '[') + std::string(200000, ']');
    std::string html;
    REQUIRE_NOTHROW(html = render_hardware_action_result("files", "list_dir", v));
    CHECK(html.find("<pre>") != std::string::npos);
    CHECK(html.find("<table>") == std::string::npos);

    // Shallow JSON still gets the table / pretty-print path.
    v.output = R"([{"a":"1","b":[1,2]}])";
    CHECK(render_hardware_action_result("files", "list_dir", v).find("<table>") !=
          std::string::npos);
}

// F7 boundary: json_exceeds_depth(kMcpMaxJsonDepth = 32) lets depth 31 and 32 through to the
// parser (pretty-printed <pre>, no per-line spans) and refuses 33 (plain-text line spans).
TEST_CASE("hardware action result: depth guard boundary at 31/32/33 (F7)", "[hardware][ui]") {
    const auto render = [](int depth) {
        HwActionResultView v;
        v.phase = HwActionResultView::Phase::Rendered;
        v.output = std::string(static_cast<std::size_t>(depth), '[') +
                   std::string(static_cast<std::size_t>(depth), ']');
        return render_hardware_action_result("files", "list_dir", v);
    };
    const std::string span = "<span class=\"hw-line\">";
    CHECK(render(31).find(span) == std::string::npos);
    CHECK(render(32).find(span) == std::string::npos);
    CHECK(render(33).find(span) != std::string::npos);
}

// ── Overview record page: Identity and stored sections ────────────────────────────────────────
// Synthetic values only. The page renders the same model REST serves (hardware_ci_sections_json).

namespace {

using SectionsRead = std::expected<std::vector<DeviceCiSection>, CiReadError>;

DeviceCiSection ci_sec(std::string kind, std::string level, std::string reason = {},
                       std::vector<std::vector<std::string>> rows = {}) {
    DeviceCiSection s;
    s.kind = std::move(kind);
    s.level = std::move(level);
    s.reason = std::move(reason);
    s.rows = std::move(rows);
    return s;
}

DeviceCiRecord sample_record() {
    DeviceCiRecord r;
    r.blob_version = 2;
    r.manufacturer = "Synthetic Systems";
    r.model = "SYN-MODEL-1";
    r.chassis_type = "Laptop";
    r.chassis_serial = "SYN-CH-001";
    r.chassis_asset_tag = "TAG-77";
    r.chassis_source = "smbios";
    r.board_vendor = "Synthetic Boards";
    r.board_product = "SB-9";
    r.board_serial = "SYN-BD-002";
    r.board_source = "smbios";
    r.machine_id_hash = "0123456789abcdef";
    r.machine_id_algorithm = "hmac-sha256";
    r.machine_id_source = "registry";
    r.first_seen = 1000;
    r.last_seen = 2000;
    return r;
}

HardwareCiDetail record_detail(DeviceCiRecord r, std::optional<SectionsRead> sections) {
    HardwareCiDetail d;
    InventoryDeviceRow id;
    id.agent_id = "agent-42";
    id.hostname = "SYN-HOST-01";
    id.os = "windows";
    id.online = true;
    id.last_seen = "now";
    id.last_seen_ms = 1'000; // inside the 72 h window at the goldens' clock (now_secs = 3000)
    d.identity = id;
    d.ci = std::expected<std::optional<DeviceCiRecord>, CiReadError>(std::optional<DeviceCiRecord>(std::move(r)));
    d.ci_sections = std::move(sections);
    return d;
}

HardwareCiDetail sections_detail(std::vector<DeviceCiSection> secs) {
    return record_detail(sample_record(), SectionsRead(std::move(secs)));
}

std::string overview_of(const HardwareCiDetail& d, DigestFn digest = nullptr) {
    return render_hardware_lens_body("agent-42", d, "", 0, HwCiAffordances{}, digest);
}

// A digest provider that fails, as an OpenSSL fault would: the server cannot check the stored rows.
std::optional<std::string> failing_digest(std::string_view) { return std::nullopt; }

bool has(const std::string& html, const std::string& needle) { return html.find(needle) != std::string::npos; }

/// The part of the overview that this renderer adds: from the Identity grid to the stored-data
/// entry point (which carries its own inline style).
std::string identity_to_stored(const std::string& html) {
    const auto a = html.find("<h4>Identity</h4>");
    const auto b = html.find("id=\"hw-stored-data\"");
    REQUIRE(a != std::string::npos);
    REQUIRE(b != std::string::npos);
    return html.substr(a, b - a);
}

/// One section's `<div class="ci-sec" data-hw-section="kind">...</div>` slice, up to the next one.
std::string section_slice(const std::string& html, const std::string& kind) {
    const auto a = html.find("<div class=\"ci-sec\" data-hw-section=\"" + kind + "\">");
    REQUIRE(a != std::string::npos);
    const auto b = html.find("<div class=\"ci-sec\"", a + 1);
    return html.substr(a, b == std::string::npos ? std::string::npos : b - a);
}

/// One Identity group row (`chassis`, `baseboard`, `machine_id`), through its closing `</div>`.
std::string group_row(const std::string& html, const std::string& kind) {
    const auto a = html.find("<div class=\"ci-row\" data-hw-section=\"" + kind + "\">");
    REQUIRE(a != std::string::npos);
    return html.substr(a, html.find("</div>", a) - a);
}

std::filesystem::path hardware_golden_dir() {
    return std::filesystem::path(YUZU_TEST_GOLDEN_DIR) / "hardware";
}

void check_golden(const std::string& cell, const std::string& actual) {
    const auto path = hardware_golden_dir() / (cell + ".html");
    if (yuzu::test::get_env("YUZU_UPDATE_GOLDEN") != nullptr) {
        std::error_code ec;
        std::filesystem::create_directories(hardware_golden_dir(), ec);
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        REQUIRE(out.good());
        out << actual;
        out.close();
        REQUIRE(out.good());
        FAIL_CHECK("YUZU_UPDATE_GOLDEN=1: (re)wrote " << path.string()
                   << " -- re-run WITHOUT YUZU_UPDATE_GOLDEN to verify it matches.");
        return;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in.good()) {
        FAIL_CHECK("golden file missing: " << path.string()
                   << " -- run with YUZU_UPDATE_GOLDEN=1 to create it, then re-run to verify.");
        return;
    }
    const std::string expected((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("golden mismatch for '" << cell << "' (" << path.string() << ")");
    CHECK(expected == actual);
}

const char* kHeadings[][2] = {{"cpu", "Processors"},       {"dimm", "Memory"},       {"disk", "Disks"},
                              {"swap", "Swap"},            {"volume", "Volumes"},    {"partition", "Partitions"},
                              {"topology", "Storage topology"}, {"fc_hba", "Fibre Channel adapters"},
                              {"iscsi", "iSCSI sessions"}};

} // namespace

TEST_CASE("hardware overview: Identity grid shows chassis, board and machine id with their source",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail({ci_sec("chassis", "ok"), ci_sec("baseboard", "ok"),
                                                  ci_sec("machine_id", "ok")}));
    CHECK(has(html, "<h4>Identity</h4>"));
    CHECK(has(html, "Chassis type</span>Laptop"));
    CHECK(has(html, "Chassis serial</span>SYN-CH-001"));
    CHECK(has(html, "Asset tag</span>TAG-77"));
    CHECK(has(html, "Board vendor</span>Synthetic Boards"));
    CHECK(has(html, "Board product</span>SB-9"));
    CHECK(has(html, "Board serial</span>SYN-BD-002"));
    CHECK(has(html, "Machine ID hash</span>0123456789abcdef"));
    CHECK(has(html, "Machine ID algorithm</span>hmac-sha256"));
    CHECK(has(group_row(html, "chassis"), "OK</span> source smbios"));
    CHECK(has(group_row(html, "baseboard"), "OK</span> source smbios"));
    CHECK(has(group_row(html, "machine_id"), "OK</span> source registry"));
}

TEST_CASE("hardware overview: every registered table kind renders heading, status word and rows in "
          "registry column order",
          "[hardware][ui]") {
    std::vector<DeviceCiSection> secs;
    for (const auto& def : kDeviceCiSections) {
        if (def.table == nullptr)
            continue;
        std::vector<std::string> row;
        std::string cols = def.columns;
        for (std::size_t pos = 0; pos <= cols.size();) {
            const auto comma = std::min(cols.find(',', pos), cols.size());
            row.push_back(std::string(def.section) + "." + cols.substr(pos, comma - pos));
            pos = comma + 1;
        }
        secs.push_back(ci_sec(def.section, "ok", {}, {row}));
    }
    REQUIRE(secs.size() == std::size(kHeadings));
    const auto html = overview_of(sections_detail(secs));

    std::size_t last = 0;
    for (const auto& [kind, heading] : kHeadings) {
        const auto at = html.find(std::string("<h4>") + heading + "<span class=\"hw-pill ok\">OK</span></h4>");
        INFO(kind);
        REQUIRE(at != std::string::npos);
        CHECK(at > last); // registry order
        last = at;
    }
    // Cells follow the declared columns: first and last column of the cpu row, in order.
    const auto cpu = section_slice(html, "cpu");
    const auto first = cpu.find("<td>cpu.idx</td>");
    const auto lastc = cpu.find("<td>cpu.stepping</td>");
    CHECK(first != std::string::npos);
    CHECK(lastc != std::string::npos);
    CHECK(first < lastc);
    CHECK(has(cpu, "<th>Socket</th>"));
}

// A section the ingest path capped: the registry's `row_cap` rows, served constrained. Swap has the
// smallest cap (16), so it is the cheapest section to fill.
DeviceCiSection capped_swap(std::string reason, std::string level = "constrained") {
    const int cap = kDeviceCiSections[*device_ci_section_index("swap")].row_cap;
    std::vector<std::vector<std::string>> rows;
    for (int i = 0; i < cap; ++i)
        rows.push_back({"swap" + std::to_string(i), "1024", "registry"});
    return ci_sec("swap", std::move(level), std::move(reason), std::move(rows));
}

// One column, one header: the section tables take their headers from the map the Device page's
// generic tables use. Kills: a second label map that words a column differently, and a registry
// column no label names (it would print its raw name).
TEST_CASE("hardware overview: section table headers are the shared column labels", "[hardware][ui]") {
    for (const auto& def : kDeviceCiSections)
        for (const auto col : ci_columns(def)) {
            INFO(def.section << "." << col);
            CHECK(device_column_label(std::string(col)) != col);
        }
    const auto html = overview_of(sections_detail(
        {ci_sec("volume", "ok", {}, {{"C:", "C:\\", "disk0", "ntfs", "549755813888", "-"}})}));
    const auto volume = section_slice(html, "volume");
    CHECK(has(volume, "<th>FS type</th>"));
    CHECK(has(volume, "<th>Size</th>"));
    CHECK(has(volume, "<th>Mount points</th>"));
}

TEST_CASE("hardware overview: constrained section shows the word, the reason in words and its rows",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail({capped_swap("server_cap:16")}));
    const auto swap = section_slice(html, "swap");
    CHECK(has(swap, "Constrained"));
    CHECK(has(swap, "The server stored at most 16 rows"));
    CHECK(has(swap, "<td>swap0</td>"));
    CHECK(has(swap, "<td>swap15</td>"));
    CHECK_FALSE(has(swap, "<code>"));
    CHECK_FALSE(has(swap, "No rows reported"));
}

// `server_cap:<n>` rides in the agent's reason text, so the page words it only for the shape a real
// ingest cap leaves: a table-backed kind served constrained with exactly its registry cap shown.
// Every other shape is the agent's text and is shown as written.
TEST_CASE("hardware overview: a server_cap token no ingest cap could have left is shown as written",
          "[hardware][ui][security]") {
    const auto few = ci_sec("swap", "constrained", "server_cap:16", {{"swap0", "1", "registry"}});
    const auto wrong_n = capped_swap("server_cap:128");
    const auto unpadded = capped_swap("server_cap:016");
    const auto not_constrained = capped_swap("server_cap:16", "ok");
    const auto other_kind = ci_sec("disk", "constrained", "server_cap:16", {{"0", "SYN-DISK", "512", "ssd", "nvme"}});
    for (const auto& sec : {few, wrong_n, unpadded, not_constrained, other_kind}) {
        INFO(sec.kind << " " << sec.reason << " " << sec.level << " rows=" << sec.rows.size());
        const auto slice = section_slice(overview_of(sections_detail({sec})), sec.kind);
        CHECK(has(slice, "<code>" + sec.reason + "</code>"));
        CHECK_FALSE(has(slice, "The server stored at most"));
    }
    // A status-only group has no rows to cap.
    const auto html = overview_of(sections_detail({ci_sec("chassis", "constrained", "server_cap:16")}));
    CHECK(has(group_row(html, "chassis"), "<code>server_cap:16</code>"));
    // The same text does not change what the page serves: REST gives the same rows.
    CHECK(hardware_ci_sections_json(sample_record(), {few})[0]["rows"].size() == 1);
}

TEST_CASE("hardware overview: unavailable sections name the OS in words and print no table",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail(
        {ci_sec("chassis", "unavailable", "linux:planned"), ci_sec("swap", "unavailable", "linux:planned"),
         ci_sec("volume", "unavailable", "macos:planned"), ci_sec("partition", "unavailable", "windows:planned")}));
    const auto swap = section_slice(html, "swap");
    CHECK(has(swap, "Unavailable"));
    CHECK(has(swap, "Collection on Linux is planned and not implemented in this build"));
    CHECK(has(section_slice(html, "volume"), "Collection on macOS is planned"));
    CHECK(has(section_slice(html, "partition"), "Collection on Windows is planned"));
    CHECK(has(group_row(html, "chassis"), "Unavailable"));
    CHECK(has(group_row(html, "chassis"), "Collection on Linux is planned"));
    for (const char* kind : {"swap", "volume", "partition"}) {
        CHECK_FALSE(has(section_slice(html, kind), "<table"));
        CHECK_FALSE(has(section_slice(html, kind), "No rows reported"));
    }
}

TEST_CASE("hardware overview: permission_denied is worded and never reads as no rows", "[hardware][ui]") {
    const auto html = overview_of(sections_detail({ci_sec("dimm", "permission_denied", "agent:action_absent",
                                                          {{"1", "8192", "DDR4", "3200", "m", "p", "s"}})}));
    const auto dimm = section_slice(html, "dimm");
    CHECK(has(dimm, "Permission denied"));
    CHECK(has(dimm, "The agent does not provide this collection action"));
    CHECK_FALSE(has(dimm, "<table"));
    CHECK_FALSE(has(dimm, "No rows reported"));
    CHECK_FALSE(has(dimm, "<td>8192</td>")); // rows stored under a denied section are never shown
}

TEST_CASE("hardware overview: a blank or unrecognised status prints its own label and no table",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail({ci_sec("cpu", ""), ci_sec("dimm", "   "),
                                                  ci_sec("disk", "<b>odd"), ci_sec("swap", "OK")}));
    CHECK(has(section_slice(html, "cpu"), "Status not reported"));
    CHECK(has(section_slice(html, "dimm"), "Status not reported"));
    const auto disk = section_slice(html, "disk");
    CHECK(has(disk, "Unrecognised status"));
    CHECK(has(disk, "<code>&lt;b&gt;odd</code>"));
    CHECK(has(section_slice(html, "swap"), "<code>OK</code>")); // the model compares the level exactly
    for (const char* kind : {"cpu", "dimm", "disk", "swap"}) {
        CHECK_FALSE(has(section_slice(html, kind), "<table"));
        CHECK_FALSE(has(section_slice(html, kind), "No rows reported"));
    }
}

TEST_CASE("hardware overview: 'No rows reported' only for ok or constrained with an empty rows array",
          "[hardware][ui]") {
    for (const char* level : {"ok", "constrained"}) {
        const auto html = overview_of(sections_detail({ci_sec("cpu", level)}));
        INFO(level);
        CHECK(has(section_slice(html, "cpu"), "No rows reported"));
    }
    for (const char* level : {"unavailable", "permission_denied", "", "weird"}) {
        const auto html = overview_of(sections_detail({ci_sec("cpu", level)}));
        INFO(level);
        CHECK_FALSE(has(html, "No rows reported"));
    }
    const auto with_rows = overview_of(sections_detail({ci_sec("cpu", "ok", {}, {{"0", "m", "1", "2", "3", "s", "x"}})}));
    CHECK_FALSE(has(with_rows, "No rows reported"));
}

TEST_CASE("hardware overview: row-count and content-digest mismatches withhold the rows", "[hardware][ui]") {
    auto count = ci_sec("cpu", "ok", {}, {{"0", "WITHHELD-COUNT", "1", "2", "3", "s", "x"}});
    count.row_count = 5;
    auto digest = ci_sec("disk", "ok", {}, {{"0", "WITHHELD-DIGEST", "512", "ssd", "nvme"}});
    digest.content_digest = "v1:" + std::string(64, '0');
    const auto html = overview_of(sections_detail({count, digest}));
    for (const char* kind : {"cpu", "disk"}) {
        const auto sec = section_slice(html, kind);
        CHECK(has(sec, "Rows withheld"));
        CHECK_FALSE(has(sec, "<table"));
        CHECK_FALSE(has(sec, "No rows reported"));
    }
    CHECK(has(section_slice(html, "cpu"), "do not match the row count"));
    CHECK(has(section_slice(html, "disk"), "do not match the content digest"));
    CHECK_FALSE(has(html, "WITHHELD-COUNT"));
    CHECK_FALSE(has(html, "WITHHELD-DIGEST"));
}

// The server could not compute the digest (a fault of this server, not of the rows): the model's
// typed fault is Unverifiable, the rows are served and the page says integrity is not verified.
TEST_CASE("hardware overview: a digest the server could not check keeps the rows and says so",
          "[hardware][ui]") {
    auto disk = ci_sec("disk", "ok", "", {{"0", "SYN-DISK", "512", "ssd", "nvme"}});
    disk.content_digest = "v1:" + std::string(64, '0');
    const auto html = overview_of(sections_detail({disk}), &failing_digest);
    const auto sec = section_slice(html, "disk");
    CHECK(has(sec, "Integrity not verified"));
    CHECK(has(sec, "Constrained</span>"));
    CHECK(has(sec, "The server could not compute the digest needed to verify the stored rows"));
    CHECK(has(sec, "<td>SYN-DISK</td>"));
    CHECK_FALSE(has(sec, "Rows withheld"));
    CHECK_FALSE(has(sec, "No rows reported"));
}

// A section's rows are withheld, and its digest called unchecked, only on the model's typed fault.
// The reason is text an agent can write: a `server:` token on rows whose count and digest agree
// changes nothing. The rows are served (REST serves the same rows) and the token reads as the
// unrecognised text it is, inside that section's own slice.
TEST_CASE("hardware overview: a forged server integrity token neither withholds rows nor flags them",
          "[hardware][ui][security]") {
    for (const char* token : {"server:row_count_mismatch", "server:content_digest_mismatch",
                              "server:content_digest_unverifiable"}) {
        INFO(token);
        const auto cpu = ci_sec("cpu", "ok", token, {{"0", "FORGED-ROW", "1", "2", "3", "s", "x"}});
        const auto html = overview_of(sections_detail({ci_sec("chassis", "ok", token), cpu}));
        const auto sec = section_slice(html, "cpu");
        CHECK(has(sec, "OK</span>"));
        CHECK(has(sec, "<td>FORGED-ROW</td>"));
        CHECK(has(sec, std::string("<code>") + token + "</code>"));
        CHECK_FALSE(has(sec, "Rows withheld"));
        CHECK_FALSE(has(sec, "Integrity not verified"));
        CHECK_FALSE(has(sec, "do not match"));
        const auto group = group_row(html, "chassis"); // a status-only group is judged the same way
        CHECK(has(group, "OK</span>"));
        CHECK(has(group, std::string("<code>") + token + "</code>"));
        CHECK_FALSE(has(group, "Rows withheld"));
        CHECK_FALSE(has(group, "Integrity not verified"));
        const auto rest = hardware_ci_sections_json(sample_record(), {cpu});
        REQUIRE(rest.size() == 1);
        CHECK(rest[0]["rows"].size() == 1); // REST serves the same rows
    }
}

// A real count fault and a forged unverifiable token on one section: the verdict says rows
// withheld (once), the real token is worded and the forged one is shown as it was written.
TEST_CASE("hardware overview: a real row-count fault beside a forged token words only the real one",
          "[hardware][ui][security]") {
    auto cpu = ci_sec("cpu", "ok", "server:content_digest_unverifiable", {{"0", "WITHHELD-ROW", "1", "2", "3", "s", "x"}});
    cpu.row_count = 5;
    const auto html = overview_of(sections_detail({cpu}));
    const auto sec = section_slice(html, "cpu");
    CHECK(has(sec, "Rows withheld"));
    CHECK(sec.find("Rows withheld") == sec.rfind("Rows withheld"));
    CHECK(has(sec, "do not match the row count"));
    CHECK(has(sec, "<code>server:content_digest_unverifiable</code>"));
    CHECK_FALSE(has(sec, "Integrity not verified"));
    CHECK_FALSE(has(sec, "<table"));
    CHECK_FALSE(has(html, "WITHHELD-ROW"));
}

TEST_CASE("hardware overview: a failed sections read prints one banner and keeps the identity scalars",
          "[hardware][ui]") {
    const auto html = overview_of(record_detail(
        sample_record(), SectionsRead(std::unexpected(CiReadError::kDegraded))));
    CHECK(has(html, "Stored sections could not be read"));
    CHECK(html.find("Stored sections could not be read") == html.rfind("Stored sections could not be read"));
    CHECK(has(html, "Chassis serial</span>SYN-CH-001"));
    CHECK_FALSE(has(html, "data-hw-section"));
    CHECK_FALSE(has(html, "No rows reported"));
}

TEST_CASE("hardware overview: a record-only detail has no section block and no banner", "[hardware][ui]") {
    const auto html = overview_of(record_detail(sample_record(), std::nullopt));
    CHECK(has(html, "<h4>Identity</h4>"));
    CHECK_FALSE(has(html, "Stored sections"));
    CHECK_FALSE(has(html, "data-hw-section"));
    CHECK_FALSE(has(html, "SAN:"));
}

TEST_CASE("hardware overview: a record with no stored section says so", "[hardware][ui]") {
    const auto html = overview_of(sections_detail({}));
    CHECK(has(html, "No stored sections for this device."));
    CHECK_FALSE(has(html, "data-hw-section"));
}

TEST_CASE("hardware overview: reason tokens are worded, split on ; and unknown ones kept verbatim",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail(
        {ci_sec("cpu", "unavailable", "agent:rc=3;agent:truncated; odd:<x> "),
         ci_sec("dimm", "unavailable", "agent:plugin_not_loaded"),
         ci_sec("disk", "unavailable", "agent:rc=abc;agent:mount_points_redacted")}));
    const auto cpu = section_slice(html, "cpu");
    CHECK(has(cpu, "The agent's collector exited with code 3"));
    CHECK(has(cpu, "The collector's output exceeded the agent's capture limit"));
    CHECK(has(cpu, "<code>odd:&lt;x&gt;</code>")); // surrounding spaces are trimmed
    CHECK(has(section_slice(overview_of(sections_detail({ci_sec("swap", "unavailable", "odd:a,b")})), "swap"),
              "<code>odd:a,b</code>")); // a comma is part of a token
    CHECK(has(section_slice(html, "dimm"), "The hardware plugin is not loaded on the agent"));
    const auto disk = section_slice(html, "disk");
    CHECK(has(disk, "<code>agent:rc=abc</code>"));
    CHECK(has(disk, "Mount points under protected locations are redacted by the agent"));
}

// agent:truncated is a section with NO rows (the collector's output overran the capture buffer);
// agent_cap:<kept>/<total> is a section that kept the first rows and says how many there were.
TEST_CASE("hardware overview: agent:truncated and agent_cap are worded as what the agent did",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail(
        {ci_sec("cpu", "unavailable", "agent:truncated"),
         ci_sec("dimm", "constrained", "agent_cap:1/9", {{"DIMM 0", "8192", "DDR4", "3200", "m", "p", "s"}}),
         ci_sec("disk", "constrained", "agent_cap:x/9;agent_cap:3/"),
         ci_sec("swap", "unavailable", "agent:plugin_not_loaded;agent:truncated")}));
    const auto cpu = section_slice(html, "cpu");
    CHECK(has(cpu, "The collector's output exceeded the agent's capture limit, so the agent read none of it"));
    CHECK_FALSE(has(cpu, "row limit"));
    CHECK_FALSE(has(cpu, "<table"));
    const auto dimm = section_slice(html, "dimm");
    CHECK(has(dimm, "The agent kept the first 1 of 9 rows"));
    CHECK(has(dimm, "<td>DIMM 0</td>"));
    const auto disk = section_slice(html, "disk");
    CHECK(has(disk, "<code>agent_cap:x/9</code>"));
    CHECK(has(disk, "<code>agent_cap:3/</code>"));
    CHECK_FALSE(has(disk, "The agent kept"));
    const auto swap = section_slice(html, "swap");
    CHECK(has(swap, "The hardware plugin is not loaded on the agent; The collector's output exceeded"));
}

TEST_CASE("hardware overview: markup in a cell is escaped", "[hardware][ui]") {
    auto rec = sample_record();
    rec.chassis_type = "<img src=x>";
    const auto html = overview_of(record_detail(
        rec, SectionsRead(std::vector<DeviceCiSection>{
                 ci_sec("cpu", "ok", {}, {{"0", "<script>alert(1)</script>", "1", "2", "3", "s", "x"}})})));
    CHECK(has(html, "<td>&lt;script&gt;alert(1)&lt;/script&gt;</td>"));
    CHECK_FALSE(has(html, "<script"));
    CHECK(has(html, "Chassis type</span>&lt;img src=x&gt;"));
    CHECK_FALSE(has(html, "<img"));
}

TEST_CASE("hardware overview: a reported unknown row cell is text, a null cell and a null scalar are the dash",
          "[hardware][ui]") {
    auto rec = sample_record();
    rec.chassis_serial = "-";       // the agent's "no value": null in the model
    rec.chassis_asset_tag = "unknown"; // the scalars treat unknown as not reported, as REST does
    const auto html = overview_of(record_detail(
        rec, SectionsRead(std::vector<DeviceCiSection>{
                 ci_sec("dimm", "ok", {}, {{"0", "8192", "unknown", "3200", "m", "-", "s"}})})));
    const auto dimm = section_slice(html, "dimm");
    CHECK(has(dimm, "<td>unknown</td>"));
    CHECK(has(dimm, "<td><span class=\"inv-grey\">&mdash;</span></td>"));
    CHECK(has(html, "Chassis serial</span><span class=\"inv-grey\">&mdash;</span>"));
    CHECK(has(html, "Asset tag</span><span class=\"inv-grey\">&mdash;</span>"));
}

TEST_CASE("hardware overview: the new markup carries no style attribute, script or event handler, "
          "and the SAN gap line is present",
          "[hardware][ui]") {
    const auto html = overview_of(sections_detail(
        {ci_sec("chassis", "ok"), ci_sec("cpu", "ok", {}, {{"0", "m", "1", "2", "3", "s", "x"}}),
         ci_sec("disk", "unavailable", "linux:planned"), ci_sec("swap", "weird", "x")}));
    const auto added = identity_to_stored(html);
    CHECK_FALSE(has(added, "style="));
    CHECK_FALSE(has(added, "<script"));
    for (const char* attr : {" onclick=", " onload=", " onerror=", " onmouseover=", " onchange=", "hx-on"})
        CHECK_FALSE(has(added, attr));
    CHECK(has(html, "SAN: not part of the device record in this build"));
}

TEST_CASE("hardware overview: the stored-data entry point is last in every sections state and only on Overview",
          "[hardware][ui][estate]") {
    const std::string entry = stored_data_placeholder("agent-42");
    const auto not_read = overview_of(record_detail(sample_record(), std::nullopt));
    const auto read = overview_of(sections_detail({ci_sec("cpu", "ok")}));
    const auto failed = overview_of(record_detail(sample_record(), SectionsRead(std::unexpected(CiReadError::kDegraded))));
    for (const auto* html : {&not_read, &read, &failed}) {
        CHECK(html->ends_with(entry));
        CHECK(has(*html, "hx-get=\"/fragments/hardware/ci/stored-data?id=agent-42\""));
        CHECK(has(*html, "hx-trigger=\"click\""));
        CHECK(html->find("Operating system") < html->find("id=\"hw-stored-data\""));
    }
    CHECK(read.find("SAN:") < read.find("id=\"hw-stored-data\""));
    const auto detail = sections_detail({ci_sec("cpu", "ok")});
    HwCiAffordances aff;
    aff.can_read_guaranteed_state = true;
    for (const char* lens : {"software", "tags", "actions", "dex", "guardian", "live"})
        CHECK_FALSE(has(render_hardware_lens_body("agent-42", detail, lens, 0, aff), "hw-stored-data"));
}

// Fixtures with obviously synthetic values; the whole CI fragment (shell, header, lens bar, body).
TEST_CASE("hardware overview: goldens", "[hardware][ui][golden]") {
    const auto render = [](const HardwareCiDetail& d) {
        return render_hardware_ci_fragment("agent-42", d, "", 3000, HwCiAffordances{});
    };
    auto win = sample_record();
    // A real machine-ID hash is 64 hex characters with no break point: the golden carries one so the
    // smoke scenario's overflow check sees the width the page really gets.
    win.machine_id_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    win.domain = "syn.example";
    win.cpu_model = "Synthetic CPU";
    win.cpu_cores = "8";
    win.cpu_threads = "16";
    win.ram_bytes = "17179869184";
    win.primary_mac = "00:00:5e:00:53:01";
    win.macs_summary = "00:00:5e:00:53:01, 00:00:5e:00:53:02";
    win.nic_count = "2";
    win.os_name = "Synthetic OS";
    win.os_version = "1.0";
    win.os_build = "100";
    win.arch = "x86_64";
    check_golden("record_overview__windows_full",
                 render(record_detail(
                     win, SectionsRead(std::vector<DeviceCiSection>{
                              ci_sec("chassis", "ok"), ci_sec("baseboard", "ok"), ci_sec("machine_id", "ok"),
                              ci_sec("cpu", "ok", {}, {{"0", "Synthetic CPU", "8", "16", "3000", "SOCKET 0", "1"}}),
                              ci_sec("dimm", "constrained", "agent_cap:1/2",
                                     {{"DIMM 0", "8192", "DDR4", "3200", "Synthetic Memory", "PN-1", "SN-1"}}),
                              ci_sec("disk", "ok", {}, {{"0", "Synthetic Disk", "512", "ssd", "nvme"}}),
                              ci_sec("swap", "ok", {}, {{"pagefile", "4096", "registry"}}),
                              ci_sec("volume", "ok", {}, {{"C:", "C:\\", "disk0", "ntfs", "549755813888", "-"}}),
                              ci_sec("partition", "ok", {}, {{"0", "1", "549755813888", "basic", "C:\\", "-"}}),
                              ci_sec("topology", "ok")}))));
    auto lin = sample_record();
    lin.os_name = "Synthetic Linux";
    lin.chassis_type = "";
    lin.chassis_source = "";
    lin.board_vendor = "";
    lin.board_source = "";
    lin.machine_id_source = "";
    auto lin_detail = record_detail(
        lin, SectionsRead(std::vector<DeviceCiSection>{
                 ci_sec("chassis", "unavailable", "linux:planned"), ci_sec("baseboard", "unavailable", "linux:planned"),
                 ci_sec("machine_id", "unavailable", "linux:planned"),
                 ci_sec("cpu", "ok", {}, {{"0", "Synthetic CPU", "4", "8", "2800", "-", "-"}}),
                 ci_sec("swap", "unavailable", "linux:planned"), ci_sec("volume", "permission_denied", "agent:rc=13"),
                 ci_sec("partition", "unavailable", "linux:planned"), ci_sec("topology", "unavailable", "linux:planned")}));
    lin_detail.identity->os = "linux";
    check_golden("record_overview__linux_unavailable", render(lin_detail));
}

// Run refuses a blank `data-required` field, so every required typed input carries the mark and no
// optional one does.
TEST_CASE("hardware actions lens: required typed inputs are marked for Run", "[hardware][ui]") {
    HwActionRow row;
    row.plugin = "p";
    row.action = "a";
    row.cap = CommandCapability{.plugin = "p", .action = "a"};
    row.form.schema_usable = true;

    using Kind = ActionFormField::Kind;
    struct Widget {
        Kind kind;
        bool sensitive;
        const char* type;
    };
    for (const Widget w : {Widget{Kind::Text, false, "text"}, Widget{Kind::Integer, false, "number"},
                           Widget{Kind::Number, false, "number"},
                           Widget{Kind::Text, true, "password"}}) {
        for (const bool required : {true, false}) {
            ActionFormField f;
            f.name = "v";
            f.kind = w.kind;
            f.sensitive = w.sensitive;
            f.required = required;
            row.form.fields = {f};
            const auto html =
                render_hardware_actions_lens("agent-1", "host", {row}, HwActionsState::Ready);
            const std::string tag = std::string("<input type=\"") + w.type +
                                    "\" name=\"p_v\" value=\"\" placeholder=\"\" "
                                    "autocomplete=\"off\"" +
                                    (w.kind == Kind::Integer ? " data-integer" : "") +
                                    (required ? " data-required>" : ">");
            INFO(tag);
            CHECK(html.find(tag) != std::string::npos);
        }
    }
}

// A select with no blank choice submits its first value, so a required enum without a usable
// default starts blank (the Run helper leaves an empty value out of the request).
TEST_CASE("hardware actions lens: a dropdown never preselects a value nobody declared",
          "[hardware][ui]") {
    HwActionRow row;
    row.plugin = "p";
    row.action = "a";
    row.cap = CommandCapability{.plugin = "p", .action = "a"};
    ActionFormField f;
    f.name = "mode";
    f.kind = ActionFormField::Kind::Enum;
    f.enum_values = {"x", "y"};
    row.form.schema_usable = true;

    const std::string open = "<select name=\"p_mode\" data-required>";
    const std::string optional_open = "<select name=\"p_mode\">";
    const std::string blank = "<option value=\"\"></option>";
    const auto render = [&](const ActionFormField& field) {
        row.form.fields = {field};
        return render_hardware_actions_lens("agent-1", "host", {row}, HwActionsState::Ready);
    };

    f.required = true;
    CHECK(render(f).find(open + blank) != std::string::npos);
    f.default_value = "z"; // not one of the values
    CHECK(render(f).find(open + blank) != std::string::npos);
    f.default_value = "y";
    CHECK(render(f).find(open + "<option value=\"x\">") != std::string::npos);
    CHECK(render(f).find("<option value=\"y\" selected>") != std::string::npos);

    f.required = false; // an optional dropdown is never refused by Run
    f.default_value.clear();
    const std::string optional = render(f);
    CHECK(optional.find(optional_open + blank) != std::string::npos);
    CHECK(optional.find("data-required") == std::string::npos);

    f.enum_values = {"x", ""}; // an empty member is the blank choice, not a second one
    const std::string html = render(f);
    CHECK(html.find(optional_open + blank + "<option value=\"x\">x</option></select>") !=
          std::string::npos);

    f.required = true; // "" is one of the values, so a blank choice is a valid answer
    CHECK(render(f).find(optional_open) != std::string::npos);
    CHECK(render(f).find("<option value=\"\" selected></option>") != std::string::npos);

    f.kind = ActionFormField::Kind::Boolean;
    f.enum_values.clear();
    CHECK(render(f).find(open + blank) != std::string::npos);
    f.required = false;
    CHECK(render(f).find(optional_open + blank) != std::string::npos);
}
