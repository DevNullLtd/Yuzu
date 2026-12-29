/**
 * test_guardian_baseline_lifecycle_metric.cpp - the counter
 * `yuzu_server_guardian_baseline_lifecycle_total{action,surface,result}`
 * (guardian_baseline_lifecycle_metric.hpp): the registration seeds all 30 series at zero, the
 * per-surface hook increments exactly the series it names, and a surface with no registry counts
 * nothing. The operation seam's own calls of the hook are pinned in
 * test_guardian_baseline_ops.cpp; the REST and dashboard routes in their route tests.
 *
 * No database: everything here runs on a MetricsRegistry alone.
 */

#include "guardian_baseline_lifecycle_metric.hpp"

#include <catch2/catch_test_macros.hpp>

#include <yuzu/metrics.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

using namespace yuzu::server::guardian;

namespace {

constexpr BaselineLifecycleAction kActions[] = {BaselineLifecycleAction::Deploy,
                                                BaselineLifecycleAction::Delete};
constexpr BaselineOpSurface kSurfaces[] = {BaselineOpSurface::Rest, BaselineOpSurface::Mcp,
                                           BaselineOpSurface::Dashboard};
constexpr BaselineLifecycleResult kResults[] = {
    BaselineLifecycleResult::Applied, BaselineLifecycleResult::Refused,
    BaselineLifecycleResult::Failed, BaselineLifecycleResult::Unconfirmed,
    BaselineLifecycleResult::BumpFailed};

std::uint64_t value_of(yuzu::MetricsRegistry& m, BaselineLifecycleAction a, BaselineOpSurface s,
                       BaselineLifecycleResult r) {
    return static_cast<std::uint64_t>(
        m.counter(kBaselineLifecycleMetric,
                  {{"action", std::string(baseline_lifecycle_action_name(a))},
                   {"surface", std::string(baseline_op_surface_name(s))},
                   {"result", std::string(baseline_lifecycle_result_name(r))}})
            .value());
}

std::size_t series_lines(const std::string& text) {
    std::size_t n = 0;
    std::size_t at = 0;
    const std::string prefix = std::string(kBaselineLifecycleMetric) + "{";
    while ((at = text.find(prefix, at)) != std::string::npos) {
        // Only a line that starts with the name is a series (HELP and TYPE lines start with #).
        if (at == 0 || text[at - 1] == '\n')
            ++n;
        at += prefix.size();
    }
    return n;
}

} // namespace

TEST_CASE("lifecycle metric: registration creates all 30 series at zero",
          "[guardian][baseline_lifecycle][metrics]") {
    yuzu::MetricsRegistry m;
    register_baseline_lifecycle_metric(m);
    const auto text = m.serialize();
    CHECK(series_lines(text) == 30);
    CHECK(text.find("# HELP yuzu_server_guardian_baseline_lifecycle_total ") != std::string::npos);
    CHECK(text.find("# TYPE yuzu_server_guardian_baseline_lifecycle_total counter") !=
          std::string::npos);
    for (const auto a : kActions)
        for (const auto s : kSurfaces)
            for (const auto r : kResults)
                CHECK(value_of(m, a, s, r) == 0);
    // Reading the series above created none: the set is still exactly the 30 seeded.
    CHECK(series_lines(m.serialize()) == 30);
    // The HELP text is ASCII (Prometheus text format, and check-metrics-help-ascii.sh).
    for (const char c : text)
        CHECK(static_cast<unsigned char>(c) < 0x80);
}

TEST_CASE("lifecycle metric: the hook of a surface increments exactly the series it names",
          "[guardian][baseline_lifecycle][metrics]") {
    yuzu::MetricsRegistry m;
    register_baseline_lifecycle_metric(m);
    for (const auto s : kSurfaces) {
        const auto hook = baseline_lifecycle_counter_hook(&m, s);
        REQUIRE(hook);
        for (const auto a : kActions)
            for (const auto r : kResults) {
                const auto before = value_of(m, a, s, r);
                hook(a, r);
                CHECK(value_of(m, a, s, r) == before + 1);
            }
    }
    // Every one of the 30 series was incremented once and only once, and no 31st series appeared.
    for (const auto a : kActions)
        for (const auto s : kSurfaces)
            for (const auto r : kResults)
                CHECK(value_of(m, a, s, r) == 1);
    CHECK(series_lines(m.serialize()) == 30);
}

TEST_CASE("lifecycle metric: a repeated result adds one each time and leaves its neighbours",
          "[guardian][baseline_lifecycle][metrics]") {
    yuzu::MetricsRegistry m;
    register_baseline_lifecycle_metric(m);
    const auto hook = baseline_lifecycle_counter_hook(&m, BaselineOpSurface::Rest);
    hook(BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Refused);
    hook(BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Refused);
    hook(BaselineLifecycleAction::Delete, BaselineLifecycleResult::Unconfirmed);
    CHECK(value_of(m, BaselineLifecycleAction::Deploy, BaselineOpSurface::Rest,
                   BaselineLifecycleResult::Refused) == 2);
    CHECK(value_of(m, BaselineLifecycleAction::Delete, BaselineOpSurface::Rest,
                   BaselineLifecycleResult::Unconfirmed) == 1);
    CHECK(value_of(m, BaselineLifecycleAction::Deploy, BaselineOpSurface::Rest,
                   BaselineLifecycleResult::Applied) == 0);
    CHECK(value_of(m, BaselineLifecycleAction::Deploy, BaselineOpSurface::Dashboard,
                   BaselineLifecycleResult::Refused) == 0);
}

TEST_CASE("lifecycle metric: a surface with no registry has no hook and counts nothing",
          "[guardian][baseline_lifecycle][metrics]") {
    const auto hook = baseline_lifecycle_counter_hook(nullptr, BaselineOpSurface::Mcp);
    CHECK_FALSE(hook);
}

TEST_CASE("lifecycle metric: label values are the closed names",
          "[guardian][baseline_lifecycle][metrics]") {
    CHECK(baseline_lifecycle_action_name(BaselineLifecycleAction::Deploy) == "deploy");
    CHECK(baseline_lifecycle_action_name(BaselineLifecycleAction::Delete) == "delete");
    CHECK(baseline_op_surface_name(BaselineOpSurface::Rest) == "rest");
    CHECK(baseline_op_surface_name(BaselineOpSurface::Mcp) == "mcp");
    CHECK(baseline_op_surface_name(BaselineOpSurface::Dashboard) == "dashboard");
    CHECK(baseline_lifecycle_result_name(BaselineLifecycleResult::Applied) == "applied");
    CHECK(baseline_lifecycle_result_name(BaselineLifecycleResult::Refused) == "refused");
    CHECK(baseline_lifecycle_result_name(BaselineLifecycleResult::Failed) == "failed");
    CHECK(baseline_lifecycle_result_name(BaselineLifecycleResult::Unconfirmed) == "unconfirmed");
    CHECK(baseline_lifecycle_result_name(BaselineLifecycleResult::BumpFailed) == "bump_failed");
}
