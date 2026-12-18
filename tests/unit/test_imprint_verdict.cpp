// imprint_verdict.hpp: the pure decisions about how current the index is.

#include "imprint_verdict.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::imprint;

TEST_CASE("imprint verdict: a pass is due once the interval has passed since the last ended", "[imprint][verdict]") {
    constexpr int64_t ended = 1'000'000;
    CHECK_FALSE(reconcile_due(ended, ended, kReconcileIntervalSeconds));
    CHECK_FALSE(reconcile_due(ended + kReconcileIntervalSeconds - 1, ended, kReconcileIntervalSeconds));
    CHECK(reconcile_due(ended + kReconcileIntervalSeconds, ended, kReconcileIntervalSeconds));
    CHECK(reconcile_due(ended + 10 * kReconcileIntervalSeconds, ended, kReconcileIntervalSeconds));
}

TEST_CASE("imprint verdict: a clock set back from the pass end is due at once", "[imprint][verdict]") {
    constexpr int64_t ended = 1'000'000;
    CHECK(reconcile_due(ended - 1, ended, kReconcileIntervalSeconds));
    CHECK(reconcile_due(0, ended, kReconcileIntervalSeconds));
    // A volume that never ended a pass reads as ended at the epoch.
    CHECK(reconcile_due(kReconcileIntervalSeconds, 0, kReconcileIntervalSeconds));
}
