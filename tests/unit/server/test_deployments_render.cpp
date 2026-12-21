// Pure vocabulary, builders and fragment renderers for the read-only deployment list and
// detail. Always runs (no PG): deployment_state's table, the shared JSON builders' secret
// exclusion, and the HTML renderers' escaping and degraded copy.

#include <catch2/catch_test_macros.hpp>

#include "deployment_routes.hpp" // deployment_row_json / deployment_device_json / detail json
#include "deployments_render.hpp"

#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

DeploymentRow row(const std::string& status = "complete") {
    DeploymentRow d;
    d.deployment_id = "00112233aabbccdd";
    d.source_run_id = "run-1";
    d.created_by = "alice";
    d.name = "Chrome 132";
    d.artifact_url = "https://repo.example/pkg.msi?sig=SECRETTOKEN";
    d.artifact_filename = "pkg.msi";
    d.artifact_sha256 = std::string(64, 'a');
    d.exec_args = "/qn LICENSE=SECRETKEY";
    d.status = status;
    d.created_at_ms = 1'700'000'000'000;
    d.total = 10;
    d.succeeded = 7;
    d.failed = 2;
    d.skipped = 1;
    return d;
}

} // namespace

TEST_CASE("deployment_state: the live model's vocabulary and nothing else",
          "[deployment][state][render]") {
    struct Case {
        const char* status;
        int failed, skipped;
        const char* code;
        const char* label;
        const char* tone;
    };
    const Case cases[] = {
        {"running", 0, 0, "running", "Running", "info"},
        {"running", 3, 1, "running", "Running", "info"}, // counts never leak into a live row
        {"complete", 0, 0, "complete", "Complete", "ok"},
        {"complete", 2, 0, "complete_failed", "Complete, 2 failed", "warn"},
        {"complete", 0, 4, "complete_skipped", "Complete, 4 skipped", "warn"},
        {"complete", 1, 4, "complete_failed", "Complete, 1 failed", "warn"}, // failures win
        {"staged", 0, 0, "unknown", "Unknown", "idle"},      // never invented
        {"cancelled", 0, 0, "unknown", "Unknown", "idle"},
        {"rolled_back", 0, 0, "unknown", "Unknown", "idle"},
        {"", 0, 0, "unknown", "Unknown", "idle"},
    };
    for (const auto& c : cases) {
        INFO(c.status << " failed=" << c.failed << " skipped=" << c.skipped);
        const auto s = deployment_state(c.status, c.failed, c.skipped);
        CHECK(s.code == c.code);
        CHECK(s.label == c.label);
        CHECK(s.tone == c.tone);
    }
}

TEST_CASE("deployment JSON builders never carry the installer URL or arguments",
          "[deployment][builder][security]") {
    const auto j = deployment_row_json(row());
    const std::string dump = j.dump();
    CHECK(dump.find("SECRETTOKEN") == std::string::npos);
    CHECK(dump.find("SECRETKEY") == std::string::npos);
    CHECK_FALSE(j.contains("artifact_url"));
    CHECK_FALSE(j.contains("exec_args"));
    CHECK_FALSE(j.contains("created_by")); // the owner-scope key is not a payload field
    CHECK(j["has_args"] == true);
    CHECK(j["state"]["label"] == "Complete, 2 failed");
    CHECK(j["total"] == 10);

    auto none = row();
    none.exec_args.clear();
    CHECK(deployment_row_json(none)["has_args"] == false);
}

TEST_CASE("deployment_detail_json: truncated reflects the exact run total",
          "[deployment][builder]") {
    DeploymentDeviceRow a;
    a.agent_id = "a1";
    a.hostname = "h1";
    a.step = "succeeded";
    DeploymentDeviceRow b = a;
    b.agent_id = "a2";
    b.step = "no-such-step"; // an unknown token never reaches the wire as-is

    auto full = row();
    full.total = 2;
    auto j = deployment_detail_json(full, {a, b}, 500, std::nullopt);
    CHECK(j["truncated"] == false);
    CHECK(j["device_limit"] == 500);
    REQUIRE(j["devices"].size() == 2);
    CHECK(j["devices"][1]["step"] == "skipped"); // the parser's fail-safe: never claimed to have run

    auto part = row(); // total 10, only two device rows returned
    j = deployment_detail_json(part, {a, b}, 2, std::nullopt);
    CHECK(j["truncated"] == true);
}

TEST_CASE("render_deployments_list: a cut list says so, a whole list does not",
          "[deployment][render]") {
    DeploymentRow d;
    d.deployment_id = "00000000000000a1";
    d.name = "n";
    const std::string cut = render_deployments_list({d, d}, {"", ""}, /*truncated=*/true);
    CHECK(cut.find("data-truncated=\"1\"") != std::string::npos);
    CHECK(cut.find("Showing the newest 2 deployments") != std::string::npos);
    const std::string whole = render_deployments_list({d, d}, {"", ""});
    CHECK(whole.find("data-truncated") == std::string::npos);
    // An empty list shows the empty copy and no cut note, even if asked.
    CHECK(render_deployments_list({}, {}, true).find("data-truncated") == std::string::npos);
}

TEST_CASE("render_deployments_list: empty copy, escaping, aged-out target",
          "[deployment][render]") {
    const std::string empty = render_deployments_list({}, {});
    CHECK(empty.find("No deployments in the last 14 days. A deployment starts from a "
                     "pre-flight run.") != std::string::npos);
    CHECK(empty.find("failbox") == std::string::npos); // empty is not an error

    auto d = row("running");
    d.name = "<script>alert(1)</script>";
    d.artifact_filename = "a\"b.msi";
    const std::string h = render_deployments_list({d, row()}, {"Finance <laptops>", ""});
    CHECK(h.find("<script>") == std::string::npos);
    CHECK(h.find("&lt;script&gt;") != std::string::npos);
    CHECK(h.find("Finance &lt;laptops&gt;") != std::string::npos);
    CHECK(h.find("Run no longer kept") != std::string::npos);
    CHECK(h.find("Running") != std::string::npos);
    CHECK(h.find("Complete, 2 failed") != std::string::npos);
    CHECK(h.find("SECRET") == std::string::npos);
}

TEST_CASE("render_deployment_detail: exact counts, no secrets, truncation note",
          "[deployment][render]") {
    DeploymentDeviceRow dev;
    dev.agent_id = "agent-1";
    dev.hostname = "<b>host</b>";
    dev.os = "windows";
    dev.step = "failed";
    dev.exit_code = 1603;
    dev.error = std::string(500, 'x') + "<img src=x>";
    const std::string h = render_deployment_detail(row("running"), {dev}, "");
    CHECK(h.find("SECRET") == std::string::npos);
    CHECK(h.find("Set (not shown)") != std::string::npos);
    CHECK(h.find("&lt;b&gt;host&lt;/b&gt;") != std::string::npos);
    CHECK(h.find("<img") == std::string::npos);
    CHECK(h.find("1603") != std::string::npos);
    CHECK(h.find("data-truncated") != std::string::npos);
    CHECK(h.find("this Deployments tab is read-only") != std::string::npos);
    CHECK(h.find("deploy results view") != std::string::npos);
    CHECK(h.find("only while a Deployments page is open") == std::string::npos);
    // The error text is bounded: 500 'x' must not appear in full.
    CHECK(h.find(std::string(300, 'x')) == std::string::npos);

    auto full_row = row();
    full_row.total = 0;
    const std::string done = render_deployment_detail(full_row, {}, "");
    CHECK(done.find("Deployments tab is read-only") == std::string::npos);
    CHECK(done.find("data-truncated") == std::string::npos);
    CHECK(h.find("data-four-eyes-hold") == std::string::npos);

    // Four-eyes P2 (F2): a hold message is shown, escaped, above the grid.
    const std::string held = render_deployment_detail(row("running"), {dev}, "held <now>");
    const auto note = held.find("data-four-eyes-hold=\"1\"");
    REQUIRE(note != std::string::npos);
    CHECK(held.find("held &lt;now&gt;") != std::string::npos);
    CHECK(note < held.find("<table"));
}

TEST_CASE("render_deployments_failbox escapes its text and is never a table",
          "[deployment][render]") {
    const std::string h = render_deployments_failbox("could not <read>");
    CHECK(h.find("failbox") != std::string::npos);
    CHECK(h.find("&lt;read&gt;") != std::string::npos);
    CHECK(h.find("<table") == std::string::npos);
}

TEST_CASE("render_deployments_list: each name drills into the detail fragment with the id "
          "query-encoded and escaped",
          "[deployments][render]") {
    auto plain = row("running");
    const std::string h = render_deployments_list({plain}, {"Run one"}, false);
    CHECK(h.find("<a href=\"#\" hx-get=\"/fragments/auto/deployments/detail?dep=00112233aabbccdd\" "
                 "hx-target=\"#auto-detail\" hx-swap=\"innerHTML\" hx-sync=\"#auto-detail:replace\">Chrome 132</a>") !=
          std::string::npos);
    CHECK(h.find("data-dep=\"00112233aabbccdd\"") != std::string::npos);

    auto odd = row();
    odd.deployment_id = "a&b c\"<x>";
    const std::string e = render_deployments_list({odd}, {"t"}, false);
    CHECK(e.find("detail?dep=a%26b%20c%22%3Cx%3E\"") != std::string::npos);
    CHECK(e.find("<x>") == std::string::npos);
    CHECK(e.find("data-dep=\"a&amp;b c&quot;&lt;x&gt;\"") != std::string::npos);

    CHECK(render_deployments_list({}, {}, false).find("data-empty=\"deployments\"") != std::string::npos);
    CHECK(render_deployments_list({plain}, {"t"}, true).find("data-truncated=\"1\"") != std::string::npos);
}

TEST_CASE("deployment_detail_json and deployment_four_eyes_hold: a running run held by four-eyes "
          "carries the typed reason; a finished run and an unset seam carry none (four-eyes P2)",
          "[deployment][builder][four_eyes]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const FourEyesRefusalFn refusing = [](const std::string&, const std::string&) {
        return std::optional<Reason>{Reason::SecondPersonRequired};
    };
    auto running = row("running");
    const auto hold = deployment_four_eyes_hold(refusing, running, {});
    REQUIRE(hold.has_value());
    auto j = deployment_detail_json(running, {}, 500, hold);
    CHECK(j["four_eyes_hold"]["reason"] == "second_person_required");
    CHECK(j["four_eyes_hold"]["message"].get<std::string>().find("four-eyes is enforcing") !=
          std::string::npos);
    CHECK(j["status"] == "running"); // the run row is unchanged

    CHECK_FALSE(deployment_four_eyes_hold(refusing, row("complete"), {}).has_value());
    CHECK_FALSE(deployment_four_eyes_hold(FourEyesRefusalFn{}, running, {}).has_value());

    // F2: with the whole grid read, the hold is asked only while a device waits to be staged or
    // run, as advance() asks; a grid cut short of the run's total asks anyway.
    auto one = row("running");
    one.total = 1;
    DeploymentDeviceRow dev;
    dev.agent_id = "a1";
    for (const char* step : {"pending", "staged"}) {
        dev.step = step;
        CHECK(deployment_four_eyes_hold(refusing, one, {dev}) == Reason::SecondPersonRequired);
    }
    for (const char* step : {"staging", "executing", "succeeded", "failed", "skipped"}) {
        dev.step = step;
        CHECK_FALSE(deployment_four_eyes_hold(refusing, one, {dev}).has_value());
    }
    auto two = row("running");
    two.total = 2;
    dev.step = "executing";
    CHECK(deployment_four_eyes_hold(refusing, two, {dev}) == Reason::SecondPersonRequired);
    j = deployment_detail_json(running, {}, 500, std::nullopt);
    CHECK(j["four_eyes_hold"].is_null());
}
