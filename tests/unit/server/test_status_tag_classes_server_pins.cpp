// test_status_tag_classes_server_pins.cpp -- compile-time pin (ADR-0073 D1) that the six INTERVAL
// keys of common/include/yuzu/status_tag_classes.hpp are exactly the keys the server's interval
// consumers read: `kPerfTag*` (dex_perf_rules.hpp, /dex and yuzu_fleet_perf_*) and `kNetTag*`
// (network_perf_rules.hpp, /network and yuzu_fleet_net_*). A key renamed on one side and not the
// other would make the server REPLACE-or-MERGE it under the wrong rule: an interval value carried
// forward as state publishes a stale rate as current. The shared header cannot include server
// headers (common/include firewall, #2549), so the pin lives here, in the server suite.

#include "dex_perf_rules.hpp"
#include "network_perf_rules.hpp"

#include <yuzu/status_tag_classes.hpp>

#include <catch2/catch_test_macros.hpp>

#include <string_view>

namespace {

namespace st = yuzu::status_tags;
namespace sd = yuzu::server::detail;

constexpr bool interval_has(std::string_view key) {
    for (const auto k : st::kIntervalKeys) {
        if (k == key)
            return true;
    }
    return false;
}

static_assert(st::kIntervalKeys.size() == 6, "ADR-0073 D1: exactly six interval keys");
static_assert(interval_has(sd::kPerfTagCpuPct));
static_assert(interval_has(sd::kPerfTagCommitPct));
static_assert(interval_has(sd::kPerfTagDiskLatMs));
static_assert(interval_has(sd::kNetTagRttP50Ms));
static_assert(interval_has(sd::kNetTagRetransPct));
static_assert(interval_has(sd::kNetTagThroughputBps));
// Retired (network.md, "yuzu.net_degraded is RETIRED"): never an interval key again.
static_assert(!interval_has(sd::kNetTagDegraded));

} // namespace

TEST_CASE("ADR-0073 D1: the interval keys are the server's perf and network tag constants",
          "[status_tags][classes]") {
    // The static_asserts above are the pin; this case exists so the file shows in the suite.
    CHECK(st::classify(sd::kPerfTagCpuPct).cls == st::TagClass::Interval);
    CHECK(st::classify(sd::kNetTagThroughputBps).cls == st::TagClass::Interval);
}
