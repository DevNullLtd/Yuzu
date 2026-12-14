/**
 * test_spark_fleet_tags.cpp — SparkEngine fleet-telemetry heartbeat contract
 * (ADR-0021 Stage-2 rung 1).
 *
 *  - Tag-key PIN: the server constants in spark_fleet_tags.hpp are pinned to the
 *    exact literal strings the agent emits (agents/core/src/agent.cpp, the
 *    yuzu.spark_* heartbeat block). A drift is silent zero-reporting.
 *  - MECHANISM-TOKEN BIND: the `mechanism` label tokens are cross-checked against
 *    spark_type_token() — the agent's canonical token source — so agent and server
 *    cannot disagree on file/registry/service. This is a compile-time bind the
 *    net-tag pin lacks (there the agent literal is only comment-coupled).
 *  - parse_spark_count forged-value posture: full-token non-negative integer only;
 *    empty / garbage / negative / fractional / overflow -> nullopt (never 0).
 *  - spark_type_metric_tag composes "yuzu.spark_<type>_<metric>".
 */
#include "spark_fleet_tags.hpp"
#include "spark_count_set_fleet_tags.hpp" // #7658: the shared closed-set helper
#include "spark_file_verify_fleet_tags.hpp" // #7658: the File verification set
#include "spark_registry_verify_fleet_tags.hpp" // #7658: the Registry verification set

#include "guardian_unsupported_heartbeat.hpp" // agent emitter for the F7 unsupported gauge
#include "spark_heartbeat.hpp"  // agent emitter — bind its ACTUAL emitted keys to the reader
#include <yuzu/agent/spark.hpp> // spark_type_token — the agent's canonical tokens

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace detail = yuzu::server::detail;
using yuzu::agent::SparkType;
using yuzu::agent::spark_type_token;

// TAG-KEY PIN (fixed keys): these server constants MUST equal the literals the
// agent emits in agents/core/src/agent.cpp. The agent composes the same strings
// inline (it cannot include this header) — change both together.
static_assert(std::string_view(detail::kSparkTagRunning) == "yuzu.spark_running");
static_assert(std::string_view(detail::kSparkTagDisabled) == "yuzu.spark_disabled");
static_assert(std::string_view(detail::kSparkTagMechs) == "yuzu.spark_mechs");
static_assert(std::string_view(detail::kSparkTagArmedFaulted) == "yuzu.spark_armed_faulted");
static_assert(std::string_view(detail::kSparkTagWatchFaults) == "yuzu.spark_watch_faults");
static_assert(std::string_view(detail::kSparkTagQueuedDropped) == "yuzu.spark_queued_dropped");
static_assert(std::string_view(detail::kSparkTagConsumerErrors) == "yuzu.spark_consumer_errors");
static_assert(std::string_view(detail::kSparkTagArmRaceUnwatchFailures) ==
              "yuzu.spark_arm_race_unwatch_failures");
static_assert(std::string_view(detail::kSparkTagDisarmUnwatchFailures) ==
              "yuzu.spark_disarm_unwatch_failures");
static_assert(std::string_view(detail::kSparkTagPrefix) == "yuzu.spark_");

// MECHANISM-TOKEN BIND: the fleet `mechanism` label values MUST equal the agent's
// spark_type_token() output — the agent buckets per type with exactly these tokens.
static_assert(std::string_view(detail::kSparkMechFile) ==
              std::string_view(spark_type_token(SparkType::File)));
static_assert(std::string_view(detail::kSparkMechRegistry) ==
              std::string_view(spark_type_token(SparkType::Registry)));
static_assert(std::string_view(detail::kSparkMechService) ==
              std::string_view(spark_type_token(SparkType::Service)));

// Metric suffixes — the SparkMechanismStats health counters surfaced per type.
static_assert(std::string_view(detail::kSparkMetricWatchRejected) == "watch_rejected");
static_assert(std::string_view(detail::kSparkMetricQuarantined) == "quarantined");
static_assert(std::string_view(detail::kSparkMetricSlowOp) == "slow_op");
// F7 (#2298 rung 2): NOT a SparkMechanismStats counter like its three siblings above -
// its data source is GuardianEngine::unsupported_counts_by_type(). See the header note.
static_assert(std::string_view(detail::kSparkMetricUnsupported) == "unsupported");

TEST_CASE("spark_type_metric_tag composes yuzu.spark_<type>_<metric>", "[spark][fleet]") {
    using detail::spark_type_metric_tag;
    CHECK(spark_type_metric_tag("file", "watch_rejected") == "yuzu.spark_file_watch_rejected");
    CHECK(spark_type_metric_tag("registry", "quarantined") == "yuzu.spark_registry_quarantined");
    CHECK(spark_type_metric_tag("service", "slow_op") == "yuzu.spark_service_slow_op");
    CHECK(spark_type_metric_tag("file", "unsupported") == "yuzu.spark_file_unsupported");
    // Composed from the token + metric arrays must round-trip identically.
    CHECK(spark_type_metric_tag(detail::kSparkMechFile, detail::kSparkMetricSlowOp) ==
          "yuzu.spark_file_slow_op");
    CHECK(spark_type_metric_tag(detail::kSparkMechFile, detail::kSparkMetricUnsupported) ==
          "yuzu.spark_file_unsupported");
}

TEST_CASE("spark_mechs_from_csv keeps recognised tokens and drops the rest", "[spark][fleet]") {
    using detail::spark_mechs_from_csv;
    CHECK(spark_mechs_from_csv("file,registry,service") ==
          std::vector<std::string>{"file", "registry", "service"});
    CHECK(spark_mechs_from_csv("service") == std::vector<std::string>{"service"});
    CHECK(spark_mechs_from_csv("").empty());                        // no mechanisms (e.g. macOS)
    CHECK(spark_mechs_from_csv("bogus").empty());                   // unknown token dropped
    CHECK(spark_mechs_from_csv("file,bogus,service") ==            // forged token in the middle
          std::vector<std::string>{"file", "service"});
    CHECK(spark_mechs_from_csv(",file,").empty() == false);         // stray commas tolerated
    CHECK(spark_mechs_from_csv(",file,") == std::vector<std::string>{"file"});
    // De-dup: a forged/buggy repeated CSV must not double-count in the capability
    // gauge (gov sec-L1 / UP-3). An honest agent never repeats.
    CHECK(spark_mechs_from_csv("file,file,file") == std::vector<std::string>{"file"});
    CHECK(spark_mechs_from_csv("service,file,service") ==
          std::vector<std::string>{"service", "file"});
}

// FULL WRITER↔READER BIND: emit through the agent's real emit_spark_heartbeat_tags
// and assert every key it produces is one the server reader recognises. This closes
// the gap that the static_asserts above leave open — they pin server-const == literal,
// but the agent composes its own literals; a rename on the agent side that isn't
// mirrored here would ship silent zero-reporting. (gov ca-S1 / qe-S2)
TEST_CASE("agent emit keys bind exactly to the server tag constants", "[spark][fleet]") {
    using yuzu::agent::emit_spark_heartbeat_tags;
    using yuzu::agent::SparkEngineStats;
    using yuzu::agent::SparkMechanismStats;

    // The set of keys the server READER recognises: the fixed keys + every composed
    // per-{mechanism,metric} key. Deliberately uncounted - the count was stale at
    // seven before #2270 added an eighth (Gate 9, doc9-4).
    std::set<std::string> reader_keys = {
        detail::kSparkTagRunning,        detail::kSparkTagDisabled,
        detail::kSparkTagMechs,          detail::kSparkTagArmedFaulted,
        detail::kSparkTagWatchFaults,    detail::kSparkTagQueuedDropped,
        detail::kSparkTagConsumerErrors, detail::kSparkTagArmRaceUnwatchFailures,
        detail::kSparkTagDisarmUnwatchFailures};
    for (const char* mech : detail::kSparkMechTokens)
        for (const char* metric : detail::kSparkMetricTokens)
            reader_keys.insert(detail::spark_type_metric_tag(mech, metric));
    // #7658: the closed File verification set is ALSO a set of keys the reader recognises (through
    // the count table, not the per-{mechanism,metric} family), so an emitted key of that set must
    // not read as unrecognised here.
    for (const auto& row : detail::kSparkFileVerifyRows)
        reader_keys.insert(row.tag);
    // #7658 PR 3: the Registry verification set (seven count rows and one MAX row), same reason.
    for (const auto& row : detail::kSparkRegistryVerifyRows)
        reader_keys.insert(row.tag);
    for (const auto& row : detail::kSparkRegistryVerifyMaxRows)
        reader_keys.insert(row.tag);

    // Emit with EVERY counter non-zero for all three mechanisms, so every key the
    // agent can produce is exercised. THAT IS THE WHOLE POINT OF THIS CASE, and it is
    // only true if this list is extended whenever the agent gains a counter: #2270
    // added arm_race_unwatch_failures_total, left it out here, and the case passed
    // green against a key it never emitted (Gate 8 — sec8-1, doc8-3). A new counter
    // that is emitted sparsely is INVISIBLE to this bind unless it is set non-zero.
    SparkEngineStats ss;
    ss.armed_faulted = 1;
    ss.watch_faults_total = 2;
    ss.queued_dropped_total = 3;
    ss.consumer_errors_total = 4;
    ss.arm_race_unwatch_failures_total = 8;
    // The SECOND sparse counter. Left at zero this key is never emitted and this case
    // goes green without ever seeing it - which is exactly what happened to its sibling
    // and is recorded in the comment above. The trap caught #2270 twice; setting it is
    // the only thing that makes the bind real.
    ss.disarm_unwatch_failures_total = 9;
    std::map<SparkType, SparkMechanismStats> by_type;
    for (SparkType t : {SparkType::File, SparkType::Registry, SparkType::Service}) {
        SparkMechanismStats ms;
        ms.watch_rejected_total = 5;
        ms.quarantined_total = 6;
        ms.slow_op_total = 7;
        by_type[t] = ms;
    }
    // #7658: an ENGAGED File verification set with every row non-zero, so every key of the closed
    // set is exercised by this bind as well (an unset optional is "not measured", emits nothing).
    by_type[SparkType::File].file_verify = yuzu::agent::SparkFileVerifyStats{
        .verify_launched_total = 1,
        .verify_unverifiable_total = 2,
        .verify_refused_total = 3,
        .verify_launch_failed_total = 4,
        .path_lost_stuck_total = 5,
        .verify_starved_total = 6};
    // #7658 PR 3: an ENGAGED Registry verification set with every row non-zero.
    by_type[SparkType::Registry].registry_verify = yuzu::agent::SparkRegistryVerifyStats{
        .verify_launched_total = 1,
        .verify_admission_rejected_total = 2,
        .verify_lost_total = 3,
        .verify_undecided_total = 4,
        .verify_name_undecided_total = 5,
        .commit_name_missing_total = 6,
        .verify_strike_faults_total = 7,
        .verify_workers_active = 4};
    std::map<std::string, std::string> tags;
    emit_spark_heartbeat_tags(tags, /*running=*/true, ss, by_type);

    // Every emitted key must be recognised by the reader — else silent zero-reporting.
    for (const auto& [key, val] : tags) {
        INFO("emitted key not recognised by the server reader: " << key);
        CHECK(reader_keys.count(key) == 1);
    }
    // And the always-present + all non-zero keys are actually emitted (no over-suppression).
    CHECK(tags.count(detail::kSparkTagRunning) == 1);
    CHECK(tags.count(detail::kSparkTagMechs) == 1);
    CHECK(tags.at(detail::kSparkTagMechs) == "file,service,registry"); // SparkType enum order
    CHECK(tags.count(detail::kSparkTagArmedFaulted) == 1);
    CHECK(tags.count(detail::kSparkTagConsumerErrors) == 1);
    CHECK(tags.count(detail::kSparkTagArmRaceUnwatchFailures) == 1);
    CHECK(tags.count(detail::spark_type_metric_tag("registry", "quarantined")) == 1);
    // #7658: all six File verification keys are emitted, every one is a row of the server table.
    for (const auto& row : detail::kSparkFileVerifyRows)
        CHECK(tags.count(row.tag) == 1);
    // #7658 PR 3: all eight Registry verification keys are emitted, every one a table row.
    for (const auto& row : detail::kSparkRegistryVerifyRows)
        CHECK(tags.count(row.tag) == 1);
    for (const auto& row : detail::kSparkRegistryVerifyMaxRows)
        CHECK(tags.count(row.tag) == 1);
}

// F7 (#2298 rung 2) WRITER<->READER BIND for the unsupported gauge - a SEPARATE case
// from the one above, deliberately: emit_guardian_unsupported_heartbeat_tags's data
// source is GuardianEngine::unsupported_counts_by_type(), not SparkEngineStats/
// SparkMechanismStats, so it cannot be folded into emit_spark_heartbeat_tags's own
// bind without pretending the two share an input shape. Same discipline as its
// sibling: emit through the REAL agent function, assert every produced key is
// recognised via the SAME kSparkMechTokens x kSparkMetricTokens closed set, so a
// rename on either side is caught here rather than shipping silent zero-reporting.
TEST_CASE("guardian unsupported-gauge emit keys bind exactly to the server tag "
          "constants",
          "[spark][fleet][guardian]") {
    using yuzu::agent::emit_guardian_unsupported_heartbeat_tags;

    std::set<std::string> reader_keys;
    for (const char* mech : detail::kSparkMechTokens)
        for (const char* metric : detail::kSparkMetricTokens)
            reader_keys.insert(detail::spark_type_metric_tag(mech, metric));

    std::map<SparkType, std::uint64_t> counts = {
        {SparkType::File, 1}, {SparkType::Registry, 2}, {SparkType::Service, 3}};
    std::map<std::string, std::string> tags;
    emit_guardian_unsupported_heartbeat_tags(tags, counts);

    REQUIRE(tags.size() == 3); // every mechanism was set non-zero above
    for (const auto& [key, val] : tags) {
        INFO("emitted key not recognised by the server reader: " << key);
        CHECK(reader_keys.count(key) == 1);
    }
    CHECK(tags.count(detail::spark_type_metric_tag("file", "unsupported")) == 1);
    CHECK(tags.at(detail::spark_type_metric_tag("registry", "unsupported")) == "2");
}

TEST_CASE("parse_spark_count enforces the forged-value posture", "[spark][fleet]") {
    using detail::parse_spark_count;
    // Valid full-token non-negative integers.
    CHECK(parse_spark_count("0") == 0.0);
    CHECK(parse_spark_count("42") == 42.0);
    // UINT64_MAX is now REJECTED, not accepted. This assertion previously demanded the
    // opposite — it encoded the pre-hardening contract "anything up to uint64 max is a
    // valid count". Governance Gate-4 UP-7 showed that contract is the bug: these gauges
    // are a fleet SUM in a double, and ~1.8e19 does not merely dominate the sum, it
    // ANNIHILATES it (1.8e19 + 1 == 1.8e19 in IEEE-754), so one compromised endpoint
    // permanently destroys the fleet signal for every honest agent. See the implausible-
    // magnitude test below for the full rationale.
    CHECK_FALSE(parse_spark_count("18446744073709551615").has_value());

    // Absent / garbage / signed / fractional / overflow -> nullopt (never 0).
    CHECK_FALSE(parse_spark_count("").has_value());
    // LENGTH CAP (governance Gate-3 performance S1): >10 digits is rejected in O(1),
    // before from_chars scans it — a hostile multi-megabyte all-digit value must not
    // be O(n)-scanned under AgentHealthStore::mu_ every sweep. 10-digit values still
    // parse (then hit the 1e9 plausibility clamp where applicable).
    CHECK(parse_spark_count("1000000000") == 1e9);        // kMax itself: 10 digits, allowed
    CHECK_FALSE(parse_spark_count("9999999999").has_value()); // 10 digits, > kMax: clamped
    CHECK_FALSE(parse_spark_count("10000000000").has_value()); // 11 digits: length-capped
    CHECK_FALSE(parse_spark_count(std::string(4u << 20, '7')).has_value()); // 4 MiB of digits
    CHECK_FALSE(parse_spark_count("-1").has_value());
    CHECK_FALSE(parse_spark_count("12x").has_value());  // trailing garbage
    CHECK_FALSE(parse_spark_count("x12").has_value());  // leading garbage
    CHECK_FALSE(parse_spark_count("3.5").has_value());  // not an integer
    CHECK_FALSE(parse_spark_count(" 5").has_value());   // leading space is not a full token
    CHECK_FALSE(parse_spark_count("18446744073709551616").has_value()); // overflow
}

// ── Hostile input ─────────────────────────────────────────────────────────────
// Every spark tag value is fully agent-controlled. A single compromised or buggy
// enrolled endpoint must not be able to stall the fleet or poison the gauges.

TEST_CASE("spark_mechs_from_csv: an oversized CSV is rejected, not scanned", "[spark][fleet]") {
    // Governance Gate-2 sec-LOW-1, quantified by Gate-3 performance and extended by
    // Gate-4 UP-15. The value is re-scanned on EVERY ~15s recompute_metrics sweep,
    // under AgentHealthStore::mu_ — the same lock heartbeat ingest and every dashboard
    // /REST fleet read take. Unbounded, a multi-MB value (up to the 4MB gRPC frame) is
    // memcpy'd and scanned forever: ~10k such agents saturate the sweep budget and
    // stall fleet reads. Honest max is 21 bytes ("file,registry,service").
    CHECK(detail::kMaxSparkMechsCsvBytes >= std::string("file,registry,service").size());

    const std::string huge(4 * 1024 * 1024, 'a'); // 4 MB of garbage
    CHECK(detail::spark_mechs_from_csv(huge).empty());

    // Even a CSV of VALID tokens is rejected once it exceeds the cap — an honest agent
    // cannot produce one, so over-cap means "forged", and a partial parse would be a
    // half-trusted result.
    std::string repeated;
    while (repeated.size() <= detail::kMaxSparkMechsCsvBytes)
        repeated += "service,";
    CHECK(detail::spark_mechs_from_csv(repeated).empty());

    // At the cap it still parses normally.
    CHECK(detail::spark_mechs_from_csv("file,registry,service") ==
          std::vector<std::string>{"file", "registry", "service"});
}

TEST_CASE("parse_spark_count: an implausible magnitude is rejected, never summed",
          "[spark][fleet]") {
    // Governance Gate-4 UP-7. These gauges are a fleet SUM accumulated into a double.
    // A single agent reporting near-UINT64_MAX (~1.8e19) does not merely dominate the
    // sum — it ANNIHILATES it: 1.8e19 + 1 == 1.8e19 in IEEE-754 double, so every honest
    // agent's contribution becomes a no-op and the fleet signal is destroyed for
    // everyone. Rejecting (rather than clamping) keeps the value out of the sum
    // entirely, and the caller reads nullopt as "did not report", never as 0.
    CHECK(detail::parse_spark_count("18446744073709551615") == std::nullopt); // UINT64_MAX
    CHECK(detail::parse_spark_count(std::to_string(detail::kMaxPlausibleSparkCount + 1)) ==
          std::nullopt);

    // The cap itself, and ordinary values, still parse.
    CHECK(detail::parse_spark_count(std::to_string(detail::kMaxPlausibleSparkCount)).has_value());
    CHECK(detail::parse_spark_count("0") == 0.0);
    CHECK(detail::parse_spark_count("7") == 7.0);

    // A poisoned value must not survive as a partial/clamped number.
    const auto poisoned = detail::parse_spark_count("99999999999999999999");
    CHECK_FALSE(poisoned.has_value());
}

TEST_CASE("the not-running postures bind to reader constants too", "[spark][fleet]") {
    // FAILED and DISABLED are the postures that make a fleet-wide spark boot failure
    // OBSERVABLE (Gate-4 consistency + UP-10). Their keys must be in the reader's
    // vocabulary, or the server silently ignores exactly the signal that matters.
    std::map<std::string, std::string> failed;
    yuzu::agent::emit_spark_absent_tags(failed, /*disabled=*/false);
    CHECK(failed.at(detail::kSparkTagRunning) == "0");
    CHECK(failed.count(detail::kSparkTagDisabled) == 0);

    std::map<std::string, std::string> disabled;
    yuzu::agent::emit_spark_absent_tags(disabled, /*disabled=*/true);
    CHECK(disabled.at(detail::kSparkTagRunning) == "0");
    CHECK(disabled.at(detail::kSparkTagDisabled) == "1");
}

TEST_CASE("parse_spark_running is STRICT — only the exact tokens mean anything",
          "[spark][fleet]") {
    // Governance Gate-4 UP-6 / consistency C-2. The rollup used to treat ANY non-empty
    // value that was not "1" as not-running, which — with no `spark_disabled` key — dropped
    // it into yuzu_fleet_spark_failed{os}, the ONE gauge documented "alert on it". So a
    // single buggy or forked agent build emitting "true" could page on-call.
    //
    // It is also a forward-compat trap: if a later rung adds a third posture value, an OLD
    // server must NOT read it as FAILED and alarm the fleet mid-rolling-upgrade. Unknown
    // means "did not report" — contribute to nothing.
    using detail::parse_spark_running;
    using detail::SparkRunState;

    CHECK(parse_spark_running("1") == SparkRunState::Running);
    CHECK(parse_spark_running("0") == SparkRunState::NotRunning);

    // Everything else is NotReported — never Running, and never NotRunning (which would
    // bucket as FAILED).
    for (const char* garbage : {"", " ", "01", " 1", "1 ", "2", "true", "TRUE", "yes", "x",
                                "-1", "1.0", "00"}) {
        INFO("value: '" << garbage << "'");
        CHECK(parse_spark_running(garbage) == SparkRunState::NotReported);
    }
}

TEST_CASE("parse_spark_disabled is STRICT — a garbage discriminator pages on neither bucket",
          "[spark][fleet]") {
    // Governance Gate-4 UP-3. Once spark_running parses as NotRunning, the DISABLED vs FAILED
    // split used to be a bare `spark_disabled == "1" ? disabled : failed`, so a buggy/forked
    // agent emitting `spark_disabled="01"`/`"true"` while genuinely opted-out landed in
    // yuzu_fleet_spark_failed{os} — the ONE gauge with an active alert. Same forged-value
    // class parse_spark_running was hardened against, one level down.
    using detail::parse_spark_disabled;
    using detail::SparkDisabledState;

    // The two conforming inputs: DISABLED emits "1"; FAILED omits the key entirely (empty view).
    CHECK(parse_spark_disabled("1") == SparkDisabledState::Disabled);
    CHECK(parse_spark_disabled("") == SparkDisabledState::NotDisabled);
    // "0" is accepted as an explicit not-disabled for symmetry, though the writer never emits it.
    CHECK(parse_spark_disabled("0") == SparkDisabledState::NotDisabled);

    // Everything else is Unknown — counted in NEITHER bucket, so it can never fabricate a
    // FAILED alert (nor a phantom DISABLED that would hide a real boot failure).
    for (const char* garbage : {" ", "01", " 1", "1 ", "2", "true", "TRUE", "yes", "x", "-1",
                                "1.0", "00", "disabled"}) {
        INFO("value: '" << garbage << "'");
        CHECK(parse_spark_disabled(garbage) == SparkDisabledState::Unknown);
    }
}

// ── #7658: the File verification closed set ─────────────────────────────────────────────────────
// WRITER<->READER BIND for the six-tag set: the agent's REAL emitter, the server's table, and the
// value domains each side promises the other. A rename or a reorder on either side is a red test
// here, not a silently dead gauge.

namespace {
using yuzu::agent::SparkFileVerifyStats;

std::map<std::string, std::string> emit_file_verify(const std::optional<SparkFileVerifyStats>& fv,
                                                    bool inert = false) {
    std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
    by_type[SparkType::File].file_verify = fv;
    by_type[SparkType::File].inert = inert;
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_spark_heartbeat_tags(tags, /*running=*/true, yuzu::agent::SparkEngineStats{},
                                           by_type);
    return tags;
}

/// A tag map whose Nth assignment throws, to exercise the emitter's write ordering.
struct ThrowingTags {
    std::map<std::string, std::string> m;
    int writes_before_throw;
    struct Slot {
        ThrowingTags* owner;
        std::string key;
        Slot& operator=(std::string v) {
            if (owner->writes_before_throw-- <= 0)
                throw std::runtime_error("injected tag-map failure");
            owner->m[key] = std::move(v);
            return *this;
        }
    };
    Slot operator[](const std::string& k) { return Slot{this, k}; }
    Slot operator[](const char* k) { return Slot{this, k}; }
};
} // namespace

TEST_CASE("file verify: the agent's tag constants equal the server table, in wire order",
          "[spark][fleet][file_verify]") {
    namespace ya = yuzu::agent;
    CHECK(std::string_view(ya::kSparkFileVerifyLaunchedTag) ==
          detail::kSparkFileVerifyRows[0].tag);
    CHECK(std::string_view(ya::kSparkFileVerifyUnverifiableTag) ==
          detail::kSparkFileVerifyRows[1].tag);
    CHECK(std::string_view(ya::kSparkFileVerifyRefusedTag) == detail::kSparkFileVerifyRows[2].tag);
    CHECK(std::string_view(ya::kSparkFileVerifyLaunchFailedTag) ==
          detail::kSparkFileVerifyRows[3].tag);
    CHECK(std::string_view(ya::kSparkFilePathLostStuckTag) ==
          detail::kSparkFileVerifyRows[4].tag);
    CHECK(std::string_view(ya::kSparkFileVerifyStarvedTag) ==
          detail::kSparkFileVerifyRows[5].tag);
    // The presence row is row 0 and the agent's wire ceiling is the server's implausibility bound.
    CHECK(detail::kSparkFileVerifyPresenceIndex == 0);
    CHECK(ya::kSparkVerifyWireCeiling == detail::kMaxPlausibleSparkCount);
    // The agent struct has exactly the six table rows' worth of values.
    static_assert(sizeof(SparkFileVerifyStats) ==
                      detail::kNSparkFileVerifyRows * sizeof(std::uint64_t),
                  "the agent's File verification struct and the server table are one closed set");
}

TEST_CASE("file verify: an unengaged mechanism emits NOTHING, an engaged one emits all six incl. 0",
          "[spark][fleet][file_verify]") {
    SECTION("nullopt: not measured, no key") {
        const auto tags = emit_file_verify(std::nullopt);
        for (const auto& row : detail::kSparkFileVerifyRows)
            CHECK(tags.count(row.tag) == 0);
    }
    SECTION("engaged at all zeros: six keys, the witness is 0") {
        const auto tags = emit_file_verify(SparkFileVerifyStats{});
        for (const auto& row : detail::kSparkFileVerifyRows)
            CHECK(tags.at(row.tag) == "0");
    }
    SECTION("not gated on inert") {
        const auto tags = emit_file_verify(SparkFileVerifyStats{}, /*inert=*/true);
        for (const auto& row : detail::kSparkFileVerifyRows)
            CHECK(tags.count(row.tag) == 1);
    }
    SECTION("a mechanism that is not File never emits the set") {
        std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
        by_type[SparkType::Registry].quarantined_total = 1;
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_spark_heartbeat_tags(tags, true, yuzu::agent::SparkEngineStats{},
                                               by_type);
        for (const auto& row : detail::kSparkFileVerifyRows)
            CHECK(tags.count(row.tag) == 0);
    }
}

TEST_CASE("file verify: the witness is exactly 0 or 1, counts saturate at the ceiling",
          "[spark][fleet][file_verify]") {
    SparkFileVerifyStats st;
    st.verify_launched_total = 1;
    CHECK(emit_file_verify(st).at(yuzu::agent::kSparkFileVerifyLaunchedTag) == "1");
    st.verify_launched_total = 123456;
    CHECK(emit_file_verify(st).at(yuzu::agent::kSparkFileVerifyLaunchedTag) == "1");
    st.verify_launched_total = ~0ULL;
    CHECK(emit_file_verify(st).at(yuzu::agent::kSparkFileVerifyLaunchedTag) == "1");

    st = SparkFileVerifyStats{.verify_unverifiable_total = 1'000'000'000ULL,
                              .verify_refused_total = 1'000'000'001ULL,
                              .verify_launch_failed_total = ~0ULL,
                              .path_lost_stuck_total = 999'999'999ULL,
                              .verify_starved_total = 7};
    const auto tags = emit_file_verify(st);
    CHECK(tags.at(yuzu::agent::kSparkFileVerifyUnverifiableTag) == "1000000000");
    CHECK(tags.at(yuzu::agent::kSparkFileVerifyRefusedTag) == "1000000000");
    CHECK(tags.at(yuzu::agent::kSparkFileVerifyLaunchFailedTag) == "1000000000");
    CHECK(tags.at(yuzu::agent::kSparkFilePathLostStuckTag) == "999999999");
    CHECK(tags.at(yuzu::agent::kSparkFileVerifyStarvedTag) == "7");
    // Every value the agent can emit is one the server accepts as a valid reading.
    for (const auto& [k, v] : tags) {
        if (k == yuzu::agent::kSparkFileVerifyLaunchedTag)
            CHECK(detail::classify_spark_witness(v) != detail::SparkCountVerdict::kRejected);
        else if (k.starts_with("yuzu.spark_file_"))
            CHECK(detail::classify_spark_count(v).verdict != detail::SparkCountVerdict::kRejected);
    }
}

TEST_CASE("file verify: each field feeds ITS OWN row (distinct values, none saturated)",
          "[spark][fleet][file_verify]") {
    // Distinct sub-ceiling values, so a swap of two rows cannot pass. Table order is the struct
    // field order: launched (witness, 1), unverifiable, refused, launch_failed, path_lost_stuck,
    // starved.
    const auto tags = emit_file_verify(SparkFileVerifyStats{.verify_launched_total = 9,
                                                            .verify_unverifiable_total = 11,
                                                            .verify_refused_total = 22,
                                                            .verify_launch_failed_total = 33,
                                                            .path_lost_stuck_total = 44,
                                                            .verify_starved_total = 55});
    const char* expect[] = {"1", "11", "22", "33", "44", "55"};
    for (std::size_t i = 0; i < detail::kNSparkFileVerifyRows; ++i) {
        INFO("row " << i << " " << detail::kSparkFileVerifyRows[i].tag);
        CHECK(tags.at(detail::kSparkFileVerifyRows[i].tag) == expect[i]);
    }
}

TEST_CASE("file verify: a set that fails inside the REAL composer is contained, legacy tags stay",
          "[spark][fleet][file_verify]") {
    // The composer-level wrapper, not the helper alone: a tag map that throws ONLY on the six
    // closed-set keys must not stop emit_spark_heartbeat_tags, and the legacy per-mechanism keys
    // written before the set must survive.
    struct FileSetFailTags {
        std::map<std::string, std::string> m;
        struct Slot {
            FileSetFailTags* owner;
            std::string key;
            Slot& operator=(std::string v) {
                for (const auto& row : detail::kSparkFileVerifyRows)
                    if (key == row.tag)
                        throw std::runtime_error("injected closed-set failure");
                owner->m[key] = std::move(v);
                return *this;
            }
        };
        Slot operator[](const std::string& k) { return Slot{this, k}; }
        Slot operator[](const char* k) { return Slot{this, k}; }
    };
    std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
    by_type[SparkType::File].slow_op_total = 4;
    by_type[SparkType::File].file_verify = SparkFileVerifyStats{.verify_launched_total = 1};
    FileSetFailTags tags;
    CHECK_NOTHROW(yuzu::agent::emit_spark_heartbeat_tags(tags, /*running=*/true,
                                                         yuzu::agent::SparkEngineStats{}, by_type));
    CHECK(tags.m.count("yuzu.spark_file_slow_op") == 1);
    for (const auto& row : detail::kSparkFileVerifyRows)
        CHECK(tags.m.count(row.tag) == 0);
}

TEST_CASE("count set: the publisher never shows _reporting without that os's counts",
          "[spark][fleet][file_verify]") {
    // The registry locks per operation, so a scrape (or a throw) can land between any two
    // operations. Inject a throw at EVERY operation and check the state it leaves.
    using Bucket = detail::SparkCountOsBucket<detail::kNSparkFileVerifyRows>;
    struct FakeMetrics {
        std::map<std::string, std::map<std::string, double>> fam; // gauge -> os -> value
        int ops_before_throw;
        struct Gauge {
            FakeMetrics* owner;
            std::string name;
            std::string os;
            void set(double v) {
                if (owner->ops_before_throw-- <= 0)
                    throw std::runtime_error("injected publish failure");
                owner->fam[name][os] = v;
            }
        };
        void clear_gauge_family(const std::string& name) {
            if (ops_before_throw-- <= 0)
                throw std::runtime_error("injected publish failure");
            fam[name].clear();
        }
        Gauge gauge(const std::string& name,
                    const std::vector<std::pair<std::string, std::string>>& labels) {
            return Gauge{this, name, labels.at(0).second};
        }
    };
    std::map<std::string, Bucket> by_os;
    by_os["windows"].reporting = 3;
    by_os["windows"].rejected = 1;
    by_os["windows"].counts = {1, 2, 0, 0, 1, 0};
    by_os["linux"].reporting = 2;
    by_os["other"].reporting = 0; // seen, nobody measured: meta gauges only
    by_os["other"].rejected = 4;

    for (int budget = 0; budget < 64; ++budget) {
        FakeMetrics m{{}, budget};
        // Seed the previous sweep's state, so a clear that never ran would show as stale series.
        for (const auto& r : detail::kSparkFileVerifyRows)
            m.fam[r.gauge]["windows"] = 99;
        m.fam[detail::kSparkFileVerifyReportingGauge]["windows"] = 99;
        bool threw = false;
        try {
            detail::publish_spark_count_set(m, detail::kSparkFileVerifyRows,
                                            detail::kSparkFileVerifyReportingGauge,
                                            detail::kSparkFileVerifyTagRejectedGauge, by_os);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        INFO("operations allowed before the throw: " << budget);
        // THE invariant: an os with _reporting above 0 has every count series.
        for (const auto& [os, rep] : m.fam[detail::kSparkFileVerifyReportingGauge]) {
            if (rep > 0)
                for (const auto& r : detail::kSparkFileVerifyRows)
                    CHECK(m.fam[r.gauge].count(os) == 1);
        }
        if (!threw) {
            CHECK(m.fam[detail::kSparkFileVerifyReportingGauge].at("windows") == 3);
            CHECK(m.fam[detail::kSparkFileVerifyReportingGauge].at("other") == 0);
            CHECK(m.fam[detail::kSparkFileVerifyTagRejectedGauge].at("other") == 4);
            CHECK(m.fam[detail::kSparkFileVerifyRows[1].gauge].at("windows") == 2);
            // Not measured: no count series for an os with reporting 0.
            for (const auto& r : detail::kSparkFileVerifyRows)
                CHECK(m.fam[r.gauge].count("other") == 0);
        }
    }
}

TEST_CASE("file verify: the presence row is written LAST, so a failed write never leaves it alone",
          "[spark][fleet][file_verify]") {
    const std::optional<SparkFileVerifyStats> fv = SparkFileVerifyStats{.verify_launched_total = 1};
    // A throw at every possible write position: the presence row is present only if all six wrote.
    for (int ok_writes = 0; ok_writes <= 6; ++ok_writes) {
        ThrowingTags tags{{}, ok_writes};
        bool threw = false;
        try {
            yuzu::agent::emit_spark_file_verify_tags(tags, fv);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        INFO("writes allowed before the throw: " << ok_writes);
        CHECK(threw == (ok_writes < 6));
        const bool presence = tags.m.count(yuzu::agent::kSparkFileVerifyLaunchedTag) == 1;
        CHECK(presence == (ok_writes == 6));
        CHECK(tags.m.size() == static_cast<std::size_t>((std::min)(ok_writes, 6)));
    }
}

TEST_CASE("file verify: a failing set is contained and cannot skip a set emitted after it",
          "[spark][fleet][file_verify]") {
    bool second_ran = false;
    yuzu::agent::spark_emit_set_contained([] { throw std::runtime_error("first set failed"); });
    yuzu::agent::spark_emit_set_contained([&] { second_ran = true; });
    CHECK(second_ran);
    static_assert(noexcept(yuzu::agent::spark_emit_set_contained([] {})),
                  "containment must not let an exception escape the heartbeat composer");
}

TEST_CASE("file verify: table names, HELP wording and ASCII", "[spark][fleet][file_verify]") {
    std::set<std::string> gauges;
    for (const auto& row : detail::kSparkFileVerifyRows) {
        const std::string tag = row.tag;
        REQUIRE(tag.starts_with("yuzu."));
        // The mechanical name rule: gauge == yuzu_fleet_agents_ + the tag minus "yuzu.".
        CHECK(std::string(row.gauge) == "yuzu_fleet_agents_" + tag.substr(5));
        CHECK(gauges.insert(row.gauge).second);
        const std::string help = row.help;
        CHECK(help.starts_with("Agents that "));
        CHECK(help.find("yuzu_fleet_agents_spark_file_verify_reporting") != std::string::npos);
        CHECK(help.find(tag) != std::string::npos);
        for (unsigned char c : help)
            CHECK(c < 0x80);
    }
    for (const char* meta : {detail::kSparkFileVerifyReportingGauge,
                             detail::kSparkFileVerifyTagRejectedGauge})
        CHECK(gauges.insert(meta).second);
    CHECK(std::string(detail::kSparkFileVerifyReportingHelp).starts_with("Agents of that os"));
    CHECK(std::string(detail::kSparkFileVerifyTagRejectedHelp).starts_with("Agents of that os"));
    for (unsigned char c : std::string(detail::kSparkFileVerifyReportingHelp) +
                               detail::kSparkFileVerifyTagRejectedHelp)
        CHECK(c < 0x80);
}

TEST_CASE("count set: the witness validator accepts exactly the tokens 0 and 1",
          "[spark][fleet][file_verify]") {
    using V = detail::SparkCountVerdict;
    CHECK(detail::classify_spark_witness("0") == V::kNotCounted);
    CHECK(detail::classify_spark_witness("1") == V::kCounted);
    for (const char* bad : {"", "2", "10", "01", "00", "+1", "-1", "0x1", " 1", "1 ", "true", "1e0",
                            "1000000000", "1.0"})
        CHECK(detail::classify_spark_witness(bad) == V::kRejected);
    CHECK(detail::classify_spark_witness(std::string_view("1\0", 2)) == V::kRejected);
}

TEST_CASE("count set: a count row is strict, rejected and never clamped",
          "[spark][fleet][file_verify]") {
    using V = detail::SparkCountVerdict;
    CHECK(detail::classify_spark_count("0").verdict == V::kNotCounted);
    CHECK(detail::classify_spark_count("007").verdict == V::kCounted);
    CHECK(detail::classify_spark_count("1000000000").verdict == V::kCounted);
    for (const char* bad : {"", "+1", "-1", "1e3", "0x10", " 1", "1 ", "1000000001", "12345678901",
                            "NaN", "inf"})
        CHECK(detail::classify_spark_count(bad).verdict == V::kRejected);
}

TEST_CASE("count set: tally measured and rejected rules", "[spark][fleet][file_verify]") {
    constexpr std::size_t N = detail::kNSparkFileVerifyRows;
    std::array<std::string, N> keys;
    for (std::size_t i = 0; i < N; ++i)
        keys[i] = detail::kSparkFileVerifyRows[i].tag;
    const auto read = [&](const std::map<std::string, std::string>& tags) {
        detail::SparkCountSetTally t;
        std::array<bool, N> counted{};
        detail::tally_spark_count_rows(tags, keys, detail::kSparkFileVerifyPresenceIndex, t,
                                       counted);
        return std::pair{t, counted};
    };
    std::map<std::string, std::string> full;
    for (std::size_t i = 0; i < N; ++i)
        full[keys[i]] = "0";

    SECTION("an absent set is not measured and not rejected") {
        const auto [t, c] = read({});
        CHECK_FALSE(t.measured(N));
        CHECK_FALSE(t.rejected(N));
    }
    SECTION("a complete clean set is measured, not rejected, and counts only values above 0") {
        auto tags = full;
        tags[keys[0]] = "1";
        tags[keys[3]] = "2";
        const auto [t, c] = read(tags);
        CHECK(t.measured(N));
        CHECK_FALSE(t.rejected(N));
        CHECK(c[0]);
        CHECK_FALSE(c[1]);
        CHECK(c[3]);
    }
    SECTION("the presence row missing: partial, rejected, in no count") {
        auto tags = full;
        tags.erase(keys[0]);
        const auto [t, c] = read(tags);
        CHECK_FALSE(t.measured(N));
        CHECK(t.rejected(N));
    }
    SECTION("a sibling missing: partial, rejected") {
        auto tags = full;
        tags.erase(keys[4]);
        const auto [t, c] = read(tags);
        CHECK_FALSE(t.measured(N));
        CHECK(t.rejected(N));
    }
    SECTION("the witness out of contract ('2'): not measured, rejected") {
        auto tags = full;
        tags[keys[0]] = "2";
        const auto [t, c] = read(tags);
        CHECK_FALSE(t.measured(N));
        CHECK(t.rejected(N));
    }
    SECTION("a sibling value refused: measured AND rejected, the refused row is not counted") {
        auto tags = full;
        tags[keys[2]] = "1000000001";
        tags[keys[5]] = "3";
        const auto [t, c] = read(tags);
        CHECK(t.measured(N));
        CHECK(t.rejected(N));
        CHECK_FALSE(c[2]);
        CHECK(c[5]);
    }
}

// ── #7658 PR 3: MAX rows, the accumulate step and the ordered publisher ──────────────────────────
// A synthetic set (three count rows with the witness first, one MAX row) so the helper is pinned
// without any production table.

namespace {
constexpr detail::SparkCountRow kMaxSetRows[] = {
    {"t.witness", "g_witness", "h"},
    {"t.alpha", "g_alpha", "h"},
    {"t.beta", "g_beta", "h"},
};
constexpr detail::SparkMaxRow kMaxSetMax[] = {{"t.lane", "g_lane_max", "h", 16, 2}};
constexpr std::size_t kMaxSetN = std::size(kMaxSetRows);
constexpr std::size_t kMaxSetM = std::size(kMaxSetMax);
constexpr const char* kMaxSetReporting = "g_reporting";
constexpr const char* kMaxSetRejected = "g_rejected";
using MaxBucket = detail::SparkCountMaxOsBucket<kMaxSetN, kMaxSetM>;

std::array<std::string, kMaxSetN> max_set_count_keys() {
    std::array<std::string, kMaxSetN> k;
    for (std::size_t i = 0; i < kMaxSetN; ++i)
        k[i] = kMaxSetRows[i].tag;
    return k;
}
std::array<std::string, kMaxSetM> max_set_max_keys() {
    std::array<std::string, kMaxSetM> k;
    for (std::size_t i = 0; i < kMaxSetM; ++i)
        k[i] = kMaxSetMax[i].tag;
    return k;
}

/// One agent's tags for the synthetic set. `lane` empty means "leave the MAX key out".
std::map<std::string, std::string> max_set_tags(const std::string& witness,
                                                const std::string& alpha, const std::string& beta,
                                                const std::string& lane) {
    std::map<std::string, std::string> t;
    t["t.witness"] = witness;
    t["t.alpha"] = alpha;
    t["t.beta"] = beta;
    if (!lane.empty())
        t["t.lane"] = lane;
    return t;
}

void accumulate_one(const std::map<std::string, std::string>& tags, MaxBucket& b) {
    static const auto ck = max_set_count_keys();
    static const auto mk = max_set_max_keys();
    detail::accumulate_spark_count_max_set(tags, ck, 0, mk, kMaxSetMax, b);
}

/// A metrics fake that logs EVERY operation (the throwing one too) and throws at operation
/// `throw_at` BEFORE mutating anything, so a throw at k leaves exactly the effects of 0..k-1.
struct OpLogMetrics {
    std::map<std::string, std::map<std::string, double>> fam; // gauge -> os -> value
    std::vector<std::string> log;
    int throw_at; // -1: never
    struct Gauge {
        OpLogMetrics* owner;
        std::string name;
        std::string os;
        void set(double v) {
            owner->step("set:" + name + ":" + os);
            owner->fam[name][os] = v;
        }
    };
    void step(const std::string& what) {
        log.push_back(what);
        if (static_cast<int>(log.size()) - 1 == throw_at)
            throw std::runtime_error("injected publish failure");
    }
    void clear_gauge_family(const std::string& name) {
        step("clear:" + name);
        fam[name].clear();
    }
    Gauge gauge(const std::string& name,
                const std::vector<std::pair<std::string, std::string>>& labels) {
        return Gauge{this, name, labels.at(0).second};
    }
    bool has(const std::string& g, const std::string& os) const {
        const auto it = fam.find(g);
        return it != fam.end() && it->second.count(os) == 1;
    }
    double val(const std::string& g, const std::string& os) const { return fam.at(g).at(os); }
};

/// Seeds the state a PREVIOUS sweep left for `os` (reporting 5, counts 3/2/1, MAX 3).
void seed_previous_sweep(OpLogMetrics& m, const std::string& os) {
    m.fam[kMaxSetReporting][os] = 5;
    m.fam[kMaxSetRejected][os] = 1;
    m.fam["g_witness"][os] = 3;
    m.fam["g_alpha"][os] = 2;
    m.fam["g_beta"][os] = 1;
    m.fam["g_lane_max"][os] = 3;
}

MaxBucket measured_bucket(int reporting, int rejected, std::array<int, kMaxSetN> counts,
                          std::optional<double> max) {
    MaxBucket b;
    b.counts.reporting = reporting;
    b.counts.rejected = rejected;
    b.counts.counts = counts;
    if (max) {
        b.max[0] = *max;
        b.max_seen[0] = true;
    }
    return b;
}

void publish_max_set(OpLogMetrics& m, const std::map<std::string, MaxBucket>& by_os) {
    detail::publish_spark_count_max_set(m, kMaxSetRows, kMaxSetMax, kMaxSetReporting,
                                        kMaxSetRejected, by_os);
}
} // namespace

TEST_CASE("count set MAX: a bounded gauge is digits only, canonical, never clamped",
          "[spark][fleet][count_set]") {
    using detail::parse_spark_bounded_gauge;
    for (const char* ok : {"0", "4", "16"}) {
        INFO("value: '" << ok << "'");
        CHECK(parse_spark_bounded_gauge(ok, 16, 2).has_value());
    }
    CHECK(*parse_spark_bounded_gauge("16", 16, 2) == 16.0);
    CHECK(*parse_spark_bounded_gauge("4", 16, 2) == 4.0);
    for (const char* bad : {"17", "99", "100", "", "-1", "4 ", " 4", "+4", "04", "04x", "1e1", "4x",
                            "0x4", "4.0", "00"}) {
        INFO("value: '" << bad << "'");
        CHECK_FALSE(parse_spark_bounded_gauge(bad, 16, 2).has_value());
    }
    CHECK_FALSE(parse_spark_bounded_gauge(std::string_view("4\0", 2), 16, 2).has_value());
    // The 7-digit nodes domain: the ceiling is the largest 7-digit value.
    CHECK(*parse_spark_bounded_gauge("9999999", 9999999, 7) == 9999999.0);
    CHECK_FALSE(parse_spark_bounded_gauge("10000000", 9999999, 7).has_value());
    CHECK_FALSE(parse_spark_bounded_gauge("99999999", 9999999, 7).has_value());
    // A gate wider than the ceiling still rejects above the ceiling (never clamps).
    CHECK_FALSE(parse_spark_bounded_gauge("5", 4, 2).has_value());
    // A gate wider than 19 digits cannot overflow the accumulator into a small value.
    CHECK_FALSE(parse_spark_bounded_gauge("99999999999999999999", 16, 30).has_value());
}

TEST_CASE("count set MAX: the accumulate step", "[spark][fleet][count_set]") {
    SECTION("an absent set is skipped") {
        MaxBucket b;
        accumulate_one({}, b);
        CHECK(b.counts.reporting == 0);
        CHECK(b.counts.rejected == 0);
        CHECK_FALSE(b.max_seen[0]);
    }
    SECTION("a complete valid set is measured, counts above 0, keeps the maximum") {
        MaxBucket b;
        accumulate_one(max_set_tags("1", "2", "0", "3"), b);
        accumulate_one(max_set_tags("0", "0", "0", "9"), b);
        accumulate_one(max_set_tags("0", "0", "5", "4"), b);
        CHECK(b.counts.reporting == 3);
        CHECK(b.counts.rejected == 0);
        CHECK(b.counts.counts == std::array<int, kMaxSetN>{1, 1, 1});
        CHECK(b.max_seen[0]);
        CHECK(b.max[0] == 9.0);
    }
    SECTION("an absent MAX key is a partial set: rejected once, in no count, no MAX") {
        MaxBucket b;
        accumulate_one(max_set_tags("1", "2", "3", ""), b);
        CHECK(b.counts.reporting == 0);
        CHECK(b.counts.rejected == 1);
        CHECK(b.counts.counts == std::array<int, kMaxSetN>{0, 0, 0});
        CHECK_FALSE(b.max_seen[0]);
    }
    SECTION("a MAX key without the witness is partial too") {
        MaxBucket b;
        auto t = max_set_tags("1", "2", "3", "4");
        t.erase("t.witness");
        accumulate_one(t, b);
        CHECK(b.counts.reporting == 0);
        CHECK(b.counts.rejected == 1);
        CHECK_FALSE(b.max_seen[0]);
    }
    SECTION("a refused MAX value on a measured agent: counted, rejected, MAX unused") {
        for (const char* bad : {"17", "04", "x", "-1", "100"}) {
            INFO("lane: '" << bad << "'");
            MaxBucket b;
            accumulate_one(max_set_tags("1", "2", "0", bad), b);
            CHECK(b.counts.reporting == 1);
            CHECK(b.counts.rejected == 1);
            CHECK(b.counts.counts == std::array<int, kMaxSetN>{1, 1, 0});
            CHECK_FALSE(b.max_seen[0]);
            CHECK(b.max[0] == 0.0);
        }
    }
    SECTION("a forged agent cannot own the maximum") {
        MaxBucket b;
        accumulate_one(max_set_tags("0", "0", "0", "1"), b);
        accumulate_one(max_set_tags("0", "0", "0", "3"), b);
        accumulate_one(max_set_tags("0", "0", "0", "17"), b);
        CHECK(b.counts.reporting == 3);
        CHECK(b.counts.rejected == 1);
        CHECK(b.max[0] == 3.0);
    }
    SECTION("a forged witness: not measured, rejected, no MAX") {
        for (const char* bad : {"2", "x", "01", ""}) {
            INFO("witness: '" << bad << "'");
            MaxBucket b;
            accumulate_one(max_set_tags(bad, "0", "0", "4"), b);
            CHECK(b.counts.reporting == 0);
            CHECK(b.counts.rejected == 1);
            CHECK_FALSE(b.max_seen[0]);
        }
    }
    SECTION("a valid zero is a measured value") {
        MaxBucket b;
        accumulate_one(max_set_tags("0", "0", "0", "0"), b);
        CHECK(b.counts.reporting == 1);
        CHECK(b.max_seen[0]);
        CHECK(b.max[0] == 0.0);
    }
}

TEST_CASE("count set MAX: the ordered publisher, happy path", "[spark][fleet][count_set]") {
    SECTION("a measured os publishes counts, the MAX, rejected and reporting") {
        OpLogMetrics m{{}, {}, -1};
        publish_max_set(m, {{"windows", measured_bucket(3, 1, {1, 2, 0}, 4.0)}});
        CHECK(m.val(kMaxSetReporting, "windows") == 3);
        CHECK(m.val(kMaxSetRejected, "windows") == 1);
        CHECK(m.val("g_alpha", "windows") == 2);
        CHECK(m.val("g_beta", "windows") == 0);
        CHECK(m.val("g_lane_max", "windows") == 4);
    }
    SECTION("reporting above 0 but no valid MAX seen: no MAX series, never a fabricated 0") {
        OpLogMetrics m{{}, {}, -1};
        publish_max_set(m, {{"windows", measured_bucket(2, 2, {1, 0, 0}, std::nullopt)}});
        CHECK(m.val(kMaxSetReporting, "windows") == 2);
        CHECK(m.has("g_alpha", "windows"));
        CHECK_FALSE(m.has("g_lane_max", "windows"));
    }
    SECTION("reporting 0: both meta gauges and nothing else") {
        OpLogMetrics m{{}, {}, -1};
        // max_seen set on purpose: an unmeasured os must still publish no MAX.
        publish_max_set(m, {{"other", measured_bucket(0, 4, {0, 0, 0}, 7.0)}});
        CHECK(m.val(kMaxSetReporting, "other") == 0);
        CHECK(m.val(kMaxSetRejected, "other") == 4);
        for (const char* g : {"g_witness", "g_alpha", "g_beta", "g_lane_max"})
            CHECK_FALSE(m.has(g, "other"));
    }
    SECTION("the order: reporting cleared first and set last") {
        OpLogMetrics m{{}, {}, -1};
        publish_max_set(m, {{"linux", measured_bucket(1, 0, {0, 0, 0}, 0.0)},
                            {"windows", measured_bucket(3, 1, {1, 2, 0}, 4.0)}});
        REQUIRE_FALSE(m.log.empty());
        CHECK(m.log.front() == std::string("clear:") + kMaxSetReporting);
        CHECK(m.log.back() == std::string("set:") + kMaxSetReporting + ":windows");
        // Within each os, `_reporting` is the last operation for that os.
        std::size_t last_clear = 0;
        for (std::size_t i = 0; i < m.log.size(); ++i)
            if (m.log[i].rfind("clear:", 0) == 0)
                last_clear = i;
        CHECK(m.log[0] == std::string("clear:") + kMaxSetReporting);
        // Every clear precedes every set (no family is cleared after a series was published).
        for (std::size_t i = last_clear + 1; i < m.log.size(); ++i)
            CHECK(m.log[i].rfind("set:", 0) == 0);
    }
}

TEST_CASE("count set MAX: a throw at every operation never shows _reporting without its data",
          "[spark][fleet][count_set]") {
    // The registry locks per operation, so a scrape (or a throw) can land between any two
    // operations. Seed a PREVIOUS sweep, publish a NEW one with different values, and throw at
    // every operation index.
    const std::map<std::string, MaxBucket> fresh = {
        {"windows", measured_bucket(7, 2, {7, 4, 0}, 9.0)}};
    OpLogMetrics probe{{}, {}, -1};
    publish_max_set(probe, fresh);
    const int total_ops = static_cast<int>(probe.log.size());
    REQUIRE(total_ops > 0);

    for (int k = 0; k <= total_ops; ++k) { // k == total_ops: no throw
        OpLogMetrics m{{}, {}, k};
        seed_previous_sweep(m, "windows");
        bool threw = false;
        try {
            publish_max_set(m, fresh);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        INFO("throw at operation " << k << " of " << total_ops);
        CHECK(threw == (k < total_ops));
        if (k == 0) {
            // The first operation (the _reporting clear) threw before changing anything: the
            // previous sweep is whole, old _reporting beside old counts and the old MAX.
            CHECK(m.val(kMaxSetReporting, "windows") == 5);
            CHECK(m.val("g_alpha", "windows") == 2);
            CHECK(m.val("g_lane_max", "windows") == 3);
            continue;
        }
        // From the first mutation on, the previous _reporting is gone.
        if (m.has(kMaxSetReporting, "windows") && m.val(kMaxSetReporting, "windows") > 0) {
            CHECK(m.val(kMaxSetReporting, "windows") == 7);
            CHECK(m.val("g_witness", "windows") == 7);
            CHECK(m.val("g_alpha", "windows") == 4);
            CHECK(m.val("g_beta", "windows") == 0);
            REQUIRE(m.has("g_lane_max", "windows"));
            CHECK(m.val("g_lane_max", "windows") == 9);
        }
        if (!threw) {
            CHECK(m.val(kMaxSetRejected, "windows") == 2);
        }
    }
}

TEST_CASE("count set MAX: the same throw sweep with two os buckets", "[spark][fleet][count_set]") {
    // windows measured with a MAX, linux seen but not measured, plus an os that publishes no MAX.
    const std::map<std::string, MaxBucket> fresh = {
        {"linux", measured_bucket(0, 3, {0, 0, 0}, std::nullopt)},
        {"macos", measured_bucket(2, 0, {1, 0, 1}, std::nullopt)},
        {"windows", measured_bucket(7, 2, {7, 4, 0}, 9.0)}};
    OpLogMetrics probe{{}, {}, -1};
    publish_max_set(probe, fresh);
    const int total_ops = static_cast<int>(probe.log.size());

    for (int k = 0; k <= total_ops; ++k) {
        OpLogMetrics m{{}, {}, k};
        seed_previous_sweep(m, "windows");
        seed_previous_sweep(m, "linux");
        seed_previous_sweep(m, "macos");
        try {
            publish_max_set(m, fresh);
        } catch (const std::runtime_error&) {}
        INFO("throw at operation " << k << " of " << total_ops);
        if (k == 0) {
            CHECK(m.val(kMaxSetReporting, "linux") == 5); // untouched previous sweep
            continue;
        }
        for (const std::string os : {"linux", "macos", "windows"}) {
            if (!m.has(kMaxSetReporting, os) || m.val(kMaxSetReporting, os) <= 0)
                continue;
            // Positive _reporting: THIS sweep's counts are all there, never the previous sweep's.
            if (os == "windows") {
                CHECK(m.val(kMaxSetReporting, os) == 7);
                CHECK(m.val("g_alpha", os) == 4);
                REQUIRE(m.has("g_lane_max", os));
                CHECK(m.val("g_lane_max", os) == 9);
            } else {
                CHECK(os == "macos");
                CHECK(m.val(kMaxSetReporting, os) == 2);
                CHECK(m.val("g_witness", os) == 1);
                CHECK(m.val("g_beta", os) == 1);
                CHECK_FALSE(m.has("g_lane_max", os)); // no MAX was seen: never the old 3
            }
        }
        if (k == total_ops) {
            CHECK(m.val(kMaxSetReporting, "linux") == 0);
            CHECK(m.val(kMaxSetRejected, "linux") == 3);
            for (const char* g : {"g_witness", "g_alpha", "g_beta", "g_lane_max"})
                CHECK_FALSE(m.has(g, "linux"));
        }
    }
}

// ── #7658 PR 3: the Registry verification closed set (seven count rows, one MAX row) ────────────
// WRITER<->READER BIND for the eight-tag set: the agent's REAL emitter (alone and through the REAL
// composer), the server's table, and the value domains each side promises the other. A rename, a
// reorder or a changed domain on either side is a red test here, not a silently dead gauge. The
// chain set is a separate PR 3 commit and is not covered here.

namespace {
using yuzu::agent::SparkRegistryVerifyStats;

constexpr std::size_t kRvN = detail::kNSparkRegistryVerifyRows;
constexpr std::size_t kRvM = detail::kNSparkRegistryVerifyMaxRows;
constexpr std::size_t kRvAll = kRvN + kRvM;

std::map<std::string, std::string> emit_registry_verify(
    const std::optional<SparkRegistryVerifyStats>& rv, bool inert = false) {
    std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
    by_type[SparkType::Registry].registry_verify = rv;
    by_type[SparkType::Registry].inert = inert;
    std::map<std::string, std::string> tags;
    yuzu::agent::emit_spark_heartbeat_tags(tags, /*running=*/true, yuzu::agent::SparkEngineStats{},
                                           by_type);
    return tags;
}

/// The eight table tags in wire order: the seven count rows, then the MAX row.
std::array<std::string, kRvAll> rv_wire_tags() {
    std::array<std::string, kRvAll> t;
    for (std::size_t i = 0; i < kRvN; ++i)
        t[i] = detail::kSparkRegistryVerifyRows[i].tag;
    for (std::size_t k = 0; k < kRvM; ++k)
        t[kRvN + k] = detail::kSparkRegistryVerifyMaxRows[k].tag;
    return t;
}

std::array<std::string, kRvN> rv_count_keys() {
    std::array<std::string, kRvN> t;
    for (std::size_t i = 0; i < kRvN; ++i)
        t[i] = detail::kSparkRegistryVerifyRows[i].tag;
    return t;
}

std::array<std::string, kRvM> rv_max_keys() {
    std::array<std::string, kRvM> t;
    for (std::size_t k = 0; k < kRvM; ++k)
        t[k] = detail::kSparkRegistryVerifyMaxRows[k].tag;
    return t;
}

/// One server accumulate step over `tags`, into a fresh bucket.
detail::SparkCountMaxOsBucket<kRvN, kRvM>
rv_accumulate(const std::map<std::string, std::string>& tags) {
    static const auto ck = rv_count_keys();
    static const auto mk = rv_max_keys();
    detail::SparkCountMaxOsBucket<kRvN, kRvM> b;
    detail::accumulate_spark_count_max_set(tags, ck, detail::kSparkRegistryVerifyPresenceIndex, mk,
                                           detail::kSparkRegistryVerifyMaxRows, b);
    return b;
}

/// A tag map that records the ORDER of every successful write and throws on the Nth write of a
/// GATED key (`throw_at` < 0: never). Only gated keys can throw, so a test can fail one closed set
/// without failing the legacy writes, which the composer does not contain by design.
struct GatedTags {
    std::map<std::string, std::string> m;
    std::vector<std::string> order;
    std::set<std::string> gated;
    int throw_at{-1};
    int gated_seen{0};
    struct Slot {
        GatedTags* owner;
        std::string key;
        Slot& operator=(std::string v) {
            if (owner->gated.count(key) == 1 && owner->throw_at >= 0 &&
                owner->gated_seen++ == owner->throw_at)
                throw std::runtime_error("injected gated tag-map failure");
            owner->order.push_back(key);
            owner->m[key] = std::move(v);
            return *this;
        }
    };
    Slot operator[](const std::string& k) { return Slot{this, k}; }
    Slot operator[](const char* k) { return Slot{this, k}; }
    [[nodiscard]] std::ptrdiff_t index_of(const std::string& k) const {
        const auto it = std::find(order.begin(), order.end(), k);
        return it == order.end() ? -1 : it - order.begin();
    }
};

/// The File and Registry verification tags, for gating.
std::set<std::string> file_verify_tag_set() {
    std::set<std::string> s;
    for (const auto& r : detail::kSparkFileVerifyRows)
        s.insert(r.tag);
    return s;
}

std::set<std::string> rv_tag_set() {
    std::set<std::string> s;
    for (const auto& t : rv_wire_tags())
        s.insert(t);
    return s;
}

/// Engaged File and Registry sets at once, every legacy counter 0.
std::map<SparkType, yuzu::agent::SparkMechanismStats> both_sets_engaged() {
    std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
    by_type[SparkType::File].file_verify = yuzu::agent::SparkFileVerifyStats{
        .verify_launched_total = 1,
        .verify_unverifiable_total = 2,
        .verify_refused_total = 3,
        .verify_launch_failed_total = 4,
        .path_lost_stuck_total = 5,
        .verify_starved_total = 6};
    by_type[SparkType::Registry].registry_verify = SparkRegistryVerifyStats{
        .verify_launched_total = 9,
        .verify_admission_rejected_total = 11,
        .verify_lost_total = 22,
        .verify_undecided_total = 33,
        .verify_name_undecided_total = 44,
        .commit_name_missing_total = 55,
        .verify_strike_faults_total = 66,
        .verify_workers_active = 3};
    return by_type;
}
} // namespace

TEST_CASE("registry verify: the agent's tag constants equal the server table, in wire order",
          "[spark][fleet][registry_verify]") {
    namespace ya = yuzu::agent;
    const auto wire = rv_wire_tags();
    CHECK(std::string_view(ya::kSparkRegistryVerifyLaunchedTag) == wire[0]);
    CHECK(std::string_view(ya::kSparkRegistryVerifyAdmissionRejectedTag) == wire[1]);
    CHECK(std::string_view(ya::kSparkRegistryVerifyLostTag) == wire[2]);
    CHECK(std::string_view(ya::kSparkRegistryVerifyUndecidedTag) == wire[3]);
    CHECK(std::string_view(ya::kSparkRegistryVerifyNameUndecidedTag) == wire[4]);
    CHECK(std::string_view(ya::kSparkRegistryCommitNameMissingTag) == wire[5]);
    CHECK(std::string_view(ya::kSparkRegistryVerifyStrikeFaultsTag) == wire[6]);
    CHECK(std::string_view(ya::kSparkRegistryVerifyWorkersActiveTag) == wire[7]); // the MAX row
    // The presence row is row 0, and the agent's wire ceiling is the server's implausibility bound.
    CHECK(detail::kSparkRegistryVerifyPresenceIndex == 0);
    CHECK(ya::kSparkVerifyWireCeiling == detail::kMaxPlausibleSparkCount);
    // The agent struct has exactly one uint64_t per table row (seven count rows plus the MAX row).
    static_assert(sizeof(SparkRegistryVerifyStats) ==
                      (detail::kNSparkRegistryVerifyRows + detail::kNSparkRegistryVerifyMaxRows) *
                          sizeof(std::uint64_t),
                  "the agent's Registry verification struct and the server tables are one closed "
                  "set");
    static_assert(sizeof(SparkRegistryVerifyStats) == 8 * sizeof(std::uint64_t));
    static_assert(detail::kNSparkRegistryVerifyRows + detail::kNSparkRegistryVerifyMaxRows == 8);
    // Every wire tag is distinct.
    CHECK(std::set<std::string>(wire.begin(), wire.end()).size() == kRvAll);
}

TEST_CASE("registry verify: an unengaged mechanism emits NOTHING, an engaged one emits all eight "
          "incl. 0",
          "[spark][fleet][registry_verify]") {
    SECTION("nullopt: not measured, no key") {
        const auto tags = emit_registry_verify(std::nullopt);
        for (const auto& t : rv_wire_tags())
            CHECK(tags.count(t) == 0);
    }
    SECTION("engaged at all zeros: eight keys, every value 0") {
        const auto tags = emit_registry_verify(SparkRegistryVerifyStats{});
        for (const auto& t : rv_wire_tags())
            CHECK(tags.at(t) == "0");
    }
    SECTION("not gated on inert") {
        const auto tags = emit_registry_verify(SparkRegistryVerifyStats{}, /*inert=*/true);
        for (const auto& t : rv_wire_tags())
            CHECK(tags.count(t) == 1);
    }
}

TEST_CASE("registry verify: each field feeds ITS OWN row (distinct values, none saturated)",
          "[spark][fleet][registry_verify]") {
    // Distinct sub-ceiling values, so a swap of two rows cannot pass. Table order is the struct
    // field order: launched (witness, 1), admission_rejected, lost, undecided, name_undecided,
    // commit_name_missing, strike_faults, then the MAX row (workers_active).
    const auto tags = emit_registry_verify(SparkRegistryVerifyStats{
        .verify_launched_total = 9,
        .verify_admission_rejected_total = 11,
        .verify_lost_total = 22,
        .verify_undecided_total = 33,
        .verify_name_undecided_total = 44,
        .commit_name_missing_total = 55,
        .verify_strike_faults_total = 66,
        .verify_workers_active = 3});
    const char* expect[] = {"1", "11", "22", "33", "44", "55", "66", "3"};
    const auto wire = rv_wire_tags();
    for (std::size_t i = 0; i < kRvAll; ++i) {
        INFO("row " << i << " " << wire[i]);
        CHECK(tags.at(wire[i]) == expect[i]);
    }
    // The server accepts exactly what the agent sent: measured, nothing refused, every count row
    // above 0 counted, and the lane value kept as the maximum.
    const auto b = rv_accumulate(tags);
    CHECK(b.counts.reporting == 1);
    CHECK(b.counts.rejected == 0);
    for (std::size_t i = 0; i < kRvN; ++i) {
        INFO("count row " << i);
        CHECK(b.counts.counts[i] == 1);
    }
    CHECK(b.max_seen[0]);
    CHECK(b.max[0] == 3.0);
}

TEST_CASE("registry verify: the witness is exactly 0 or 1, counts saturate, the lane gauge does not",
          "[spark][fleet][registry_verify]") {
    namespace ya = yuzu::agent;
    SparkRegistryVerifyStats st;
    for (const std::uint64_t launched : {std::uint64_t{1}, std::uint64_t{123456}, ~std::uint64_t{0}}) {
        st.verify_launched_total = launched;
        CHECK(emit_registry_verify(st).at(ya::kSparkRegistryVerifyLaunchedTag) == "1");
    }
    st.verify_launched_total = 0;
    CHECK(emit_registry_verify(st).at(ya::kSparkRegistryVerifyLaunchedTag) == "0");

    st = SparkRegistryVerifyStats{.verify_admission_rejected_total = 1'000'000'000ULL,
                                  .verify_lost_total = 1'000'000'001ULL,
                                  .verify_undecided_total = ~0ULL,
                                  .verify_name_undecided_total = 999'999'999ULL,
                                  .commit_name_missing_total = 7,
                                  .verify_strike_faults_total = 1'000'000'000ULL,
                                  .verify_workers_active = 17};
    auto tags = emit_registry_verify(st);
    CHECK(tags.at(ya::kSparkRegistryVerifyAdmissionRejectedTag) == "1000000000");
    CHECK(tags.at(ya::kSparkRegistryVerifyLostTag) == "1000000000");
    CHECK(tags.at(ya::kSparkRegistryVerifyUndecidedTag) == "1000000000");
    CHECK(tags.at(ya::kSparkRegistryVerifyNameUndecidedTag) == "999999999");
    CHECK(tags.at(ya::kSparkRegistryCommitNameMissingTag) == "7");
    CHECK(tags.at(ya::kSparkRegistryVerifyStrikeFaultsTag) == "1000000000");
    // The MAX row is a gauge: sent as is, NOT saturated, so the server sees (and refuses) 17.
    CHECK(tags.at(ya::kSparkRegistryVerifyWorkersActiveTag) == "17");
    st.verify_workers_active = 123456789012ULL;
    CHECK(emit_registry_verify(st).at(ya::kSparkRegistryVerifyWorkersActiveTag) == "123456789012");

    // Every count value the agent can emit is one the server accepts as a valid reading.
    st.verify_workers_active = 4;
    tags = emit_registry_verify(st);
    for (std::size_t i = 0; i < kRvN; ++i) {
        const std::string& k = detail::kSparkRegistryVerifyRows[i].tag;
        if (i == detail::kSparkRegistryVerifyPresenceIndex)
            CHECK(detail::classify_spark_witness(tags.at(k)) != detail::SparkCountVerdict::kRejected);
        else
            CHECK(detail::classify_spark_count(tags.at(k)).verdict !=
                  detail::SparkCountVerdict::kRejected);
    }
    // A lane value above the ceiling is sent verbatim and the server REJECTS it, never clamps.
    st.verify_workers_active = 17;
    const auto b = rv_accumulate(emit_registry_verify(st));
    CHECK(b.counts.reporting == 1);
    CHECK(b.counts.rejected == 1);
    CHECK_FALSE(b.max_seen[0]);
}

TEST_CASE("registry verify: through the REAL composer, the set appears only when engaged and "
          "running",
          "[spark][fleet][registry_verify]") {
    const auto wire = rv_wire_tags();
    const auto count_set = [&](const std::map<std::string, std::string>& tags) {
        std::size_t n = 0;
        for (const auto& t : wire)
            n += tags.count(t);
        return n;
    };
    SECTION("an engaged Registry entry with every legacy counter 0 emits the whole set") {
        const auto tags = emit_registry_verify(SparkRegistryVerifyStats{});
        CHECK(count_set(tags) == kRvAll);
        // No legacy per-type key was written: the set is the only Registry content.
        for (const char* legacy : {"watch_rejected", "quarantined", "slow_op"})
            CHECK(tags.count(detail::spark_type_metric_tag("registry", legacy)) == 0);
    }
    SECTION("not running emits nothing at all") {
        std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
        by_type[SparkType::Registry].registry_verify = SparkRegistryVerifyStats{};
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_spark_heartbeat_tags(tags, /*running=*/false,
                                               yuzu::agent::SparkEngineStats{}, by_type);
        CHECK(tags.empty());
    }
    SECTION("an engaged optional on a File entry emits nothing: the set is read from Registry only") {
        std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
        by_type[SparkType::File].registry_verify = SparkRegistryVerifyStats{};
        by_type[SparkType::Service].registry_verify = SparkRegistryVerifyStats{};
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_spark_heartbeat_tags(tags, true, yuzu::agent::SparkEngineStats{},
                                               by_type);
        CHECK(count_set(tags) == 0);
    }
    SECTION("an inert Registry entry still emits the set") {
        CHECK(count_set(emit_registry_verify(SparkRegistryVerifyStats{}, /*inert=*/true)) ==
              kRvAll);
    }
    SECTION("no Registry entry at all emits nothing") {
        std::map<SparkType, yuzu::agent::SparkMechanismStats> by_type;
        by_type[SparkType::File].slow_op_total = 1;
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_spark_heartbeat_tags(tags, true, yuzu::agent::SparkEngineStats{},
                                               by_type);
        CHECK(count_set(tags) == 0);
    }
    SECTION("both closed sets engaged: both are emitted, neither disturbs the other") {
        std::map<std::string, std::string> tags;
        yuzu::agent::emit_spark_heartbeat_tags(tags, true, yuzu::agent::SparkEngineStats{},
                                               both_sets_engaged());
        CHECK(count_set(tags) == kRvAll);
        for (const auto& r : detail::kSparkFileVerifyRows)
            CHECK(tags.count(r.tag) == 1);
        CHECK(tags.at(detail::kSparkFileVerifyRows[1].tag) == "2");
        CHECK(tags.at(wire[1]) == "11");
    }
}

TEST_CASE("registry verify: the presence row is written LAST, after File's set, through the real "
          "composer",
          "[spark][fleet][registry_verify]") {
    GatedTags tags;
    yuzu::agent::emit_spark_heartbeat_tags(tags, /*running=*/true, yuzu::agent::SparkEngineStats{},
                                           both_sets_engaged());
    const auto wire = rv_wire_tags();
    const std::string presence = wire[detail::kSparkRegistryVerifyPresenceIndex];
    const auto presence_at = tags.index_of(presence);
    REQUIRE(presence_at >= 0);
    // Every sibling of the Registry set was written before its presence row.
    for (const auto& t : wire) {
        if (t == presence)
            continue;
        INFO("sibling " << t);
        const auto at = tags.index_of(t);
        REQUIRE(at >= 0);
        CHECK(at < presence_at);
    }
    // The presence row is the very last write of the whole beat (the Registry set is emitted last).
    CHECK(tags.order.back() == presence);
    // The File set is written first, and as a whole before the Registry set starts.
    std::ptrdiff_t last_file = -1;
    for (const auto& r : detail::kSparkFileVerifyRows)
        last_file = (std::max)(last_file, tags.index_of(r.tag));
    std::ptrdiff_t first_reg = static_cast<std::ptrdiff_t>(tags.order.size());
    for (const auto& t : wire)
        first_reg = (std::min)(first_reg, tags.index_of(t));
    CHECK(last_file < first_reg);
    // Each key is written exactly once (a duplicate write would make "last" ambiguous).
    CHECK(std::set<std::string>(tags.order.begin(), tags.order.end()).size() == tags.order.size());
}

TEST_CASE("registry verify: a throw at EVERY insert never leaves the presence row alone",
          "[spark][fleet][registry_verify]") {
    const std::optional<SparkRegistryVerifyStats> rv = SparkRegistryVerifyStats{.verify_launched_total = 1};
    const auto wire = rv_wire_tags();
    for (int ok_writes = 0; ok_writes <= static_cast<int>(kRvAll); ++ok_writes) {
        ThrowingTags tags{{}, ok_writes};
        bool threw = false;
        try {
            yuzu::agent::emit_spark_registry_verify_tags(tags, rv);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        INFO("writes allowed before the throw: " << ok_writes);
        CHECK(threw == (ok_writes < static_cast<int>(kRvAll)));
        const bool presence = tags.m.count(yuzu::agent::kSparkRegistryVerifyLaunchedTag) == 1;
        CHECK(presence == (ok_writes == static_cast<int>(kRvAll)));
        CHECK(tags.m.size() == static_cast<std::size_t>((std::min)(ok_writes, static_cast<int>(kRvAll))));
        // A server that reads what is left calls a partial set rejected, never measured.
        std::map<std::string, std::string> left = tags.m;
        const auto b = rv_accumulate(left);
        if (ok_writes < static_cast<int>(kRvAll)) {
            CHECK(b.counts.reporting == 0);
            CHECK(b.counts.rejected == (ok_writes == 0 ? 0 : 1));
        } else {
            CHECK(b.counts.reporting == 1);
            CHECK(b.counts.rejected == 0);
        }
    }
    // nullopt writes nothing, even through a tag map that would throw on the first write.
    ThrowingTags none{{}, 0};
    CHECK_NOTHROW(yuzu::agent::emit_spark_registry_verify_tags(none, std::nullopt));
    CHECK(none.m.empty());
}

TEST_CASE("registry verify: the emitter writes EXACTLY the eight tags, the witness last, into a "
          "map of any size",
          "[spark][fleet][registry_verify]") {
    const std::optional<SparkRegistryVerifyStats> rv = SparkRegistryVerifyStats{
        .verify_launched_total = 1,
        .verify_admission_rejected_total = 2,
        .verify_lost_total = 3,
        .verify_undecided_total = 4,
        .verify_name_undecided_total = 5,
        .commit_name_missing_total = 6,
        .verify_strike_faults_total = 7,
        .verify_workers_active = 3};
    const std::set<std::string> wire = rv_tag_set();
    REQUIRE(wire.size() == kRvAll);
    const std::string witness = yuzu::agent::kSparkRegistryVerifyLaunchedTag;
    // A map that already holds MANY unrelated tags (an engaged agent near the gateway's tag
    // limit): the emitter must not size-gate itself and skip the set.
    const auto seed = [](GatedTags& t, int n) {
        for (int i = 0; i < n; ++i)
            t.m["yuzu.zz_unrelated_" + std::to_string(i)] = "x";
    };

    SECTION("no failure: exactly the eight keys are written, once each, the witness last") {
        for (const int preexisting : {0, 120, 400}) {
            INFO("pre-existing tags: " << preexisting);
            GatedTags tags;
            seed(tags, preexisting);
            yuzu::agent::emit_spark_registry_verify_tags(tags, rv);
            CHECK(tags.m.size() == static_cast<std::size_t>(preexisting) + kRvAll);
            REQUIRE(tags.order.size() == kRvAll);
            CHECK(std::set<std::string>(tags.order.begin(), tags.order.end()) == wire);
            CHECK(tags.order.back() == witness);
            CHECK(tags.index_of(witness) == static_cast<std::ptrdiff_t>(kRvAll) - 1);
        }
    }
    SECTION("a sink that fails after k writes leaves k siblings and never the witness") {
        for (int k = 0; k < static_cast<int>(kRvAll); ++k) {
            INFO("writes before the failure: " << k);
            GatedTags tags;
            tags.gated = wire;
            tags.throw_at = k; // the (k+1)th gated write throws, so k succeed
            seed(tags, 120);
            CHECK_THROWS_AS(yuzu::agent::emit_spark_registry_verify_tags(tags, rv), std::runtime_error);
            CHECK(tags.m.count(witness) == 0);
            CHECK(tags.index_of(witness) == -1);
            REQUIRE(tags.order.size() == static_cast<std::size_t>(k));
            for (const auto& key : tags.order)
                CHECK(wire.count(key) == 1);
            // What was left is a partial set: the server counts it rejected (or, with nothing
            // written, not at all), never measured.
            std::map<std::string, std::string> left = tags.m;
            const auto b = rv_accumulate(left);
            CHECK(b.counts.reporting == 0);
            CHECK(b.counts.rejected == (k == 0 ? 0 : 1));
        }
    }
}

TEST_CASE("registry verify: a failing set inside the REAL composer is contained and cannot skip "
          "the other set",
          "[spark][fleet][registry_verify]") {
    const auto rv_tags = rv_tag_set();
    const auto file_tags = file_verify_tag_set();
    const auto wire = rv_wire_tags();

    SECTION("a failure at every insert of the Registry set: File and the legacy keys survive") {
        for (int n = 0; n < static_cast<int>(kRvAll); ++n) {
            GatedTags tags;
            tags.gated = rv_tags;
            tags.throw_at = n;
            auto by_type = both_sets_engaged();
            by_type[SparkType::Registry].slow_op_total = 4; // a legacy key written BEFORE the sets
            INFO("Registry insert that throws: " << n);
            CHECK_NOTHROW(yuzu::agent::emit_spark_heartbeat_tags(
                tags, /*running=*/true, yuzu::agent::SparkEngineStats{}, by_type));
            CHECK(tags.m.count("yuzu.spark_registry_slow_op") == 1);
            for (const auto& r : detail::kSparkFileVerifyRows)
                CHECK(tags.m.count(r.tag) == 1);
            // Exactly n siblings were written; the presence row is among them only if none threw.
            std::size_t written = 0;
            for (const auto& t : wire)
                written += tags.m.count(t);
            CHECK(written == static_cast<std::size_t>(n));
            CHECK(tags.m.count(wire[0]) == 0);
        }
    }
    SECTION("a failure at every insert of the File set does not skip the Registry set") {
        for (int n = 0; n < static_cast<int>(detail::kNSparkFileVerifyRows); ++n) {
            GatedTags tags;
            tags.gated = file_tags;
            tags.throw_at = n;
            INFO("File insert that throws: " << n);
            CHECK_NOTHROW(yuzu::agent::emit_spark_heartbeat_tags(
                tags, /*running=*/true, yuzu::agent::SparkEngineStats{}, both_sets_engaged()));
            for (const auto& t : wire)
                CHECK(tags.m.count(t) == 1);
            // The File presence row is absent (its set failed part-way); the Registry one is not.
            CHECK(tags.m.count(detail::kSparkFileVerifyRows[0].tag) == 0);
        }
    }
}

TEST_CASE("registry verify: table names, HELP wording, ASCII and frozen domains",
          "[spark][fleet][registry_verify]") {
    std::set<std::string> gauges;
    for (const auto& row : detail::kSparkRegistryVerifyRows) {
        const std::string tag = row.tag;
        REQUIRE(tag.starts_with("yuzu."));
        // The mechanical name rule: gauge == yuzu_fleet_agents_ + the tag minus "yuzu.".
        CHECK(std::string(row.gauge) == "yuzu_fleet_agents_" + tag.substr(5));
        CHECK(gauges.insert(row.gauge).second);
        const std::string help = row.help;
        CHECK(help.starts_with("Agents that "));
        CHECK(help.find("yuzu_fleet_agents_spark_registry_verify_reporting") != std::string::npos);
        CHECK(help.find(tag) != std::string::npos);
        for (unsigned char c : help)
            CHECK(c < 0x80);
    }
    for (const auto& row : detail::kSparkRegistryVerifyMaxRows) {
        const std::string tag = row.tag;
        REQUIRE(tag.starts_with("yuzu."));
        // The MAX name rule: yuzu_fleet_ + the tag minus "yuzu." + "_max".
        CHECK(std::string(row.gauge) == "yuzu_fleet_" + tag.substr(5) + "_max");
        CHECK(gauges.insert(row.gauge).second);
        const std::string help = row.help;
        CHECK_FALSE(help.empty());
        CHECK(help.find(tag) != std::string::npos);
        for (unsigned char c : help)
            CHECK(c < 0x80);
    }
    for (const char* meta : {detail::kSparkRegistryVerifyReportingGauge,
                             detail::kSparkRegistryVerifyTagRejectedGauge})
        CHECK(gauges.insert(meta).second);
    CHECK(std::string(detail::kSparkRegistryVerifyReportingHelp).starts_with("Agents of that os"));
    CHECK(std::string(detail::kSparkRegistryVerifyTagRejectedHelp).starts_with("Agents of that os"));
    for (unsigned char c : std::string(detail::kSparkRegistryVerifyReportingHelp) +
                               detail::kSparkRegistryVerifyTagRejectedHelp)
        CHECK(c < 0x80);
    // Distinct from every File gauge (a shared name would let one set clear the other's family).
    for (const auto& row : detail::kSparkFileVerifyRows)
        CHECK(gauges.count(row.gauge) == 0);
    CHECK(gauges.count(detail::kSparkFileVerifyReportingGauge) == 0);
    CHECK(gauges.count(detail::kSparkFileVerifyTagRejectedGauge) == 0);

    // The lane domain is the frozen one and the table row enforces it (ceiling 16, two digits).
    const auto& lane = detail::kSparkRegistryVerifyMaxRows[0];
    CHECK(lane.ceiling == 16);
    CHECK(lane.max_digits == 2);
    for (const char* ok : {"0", "4", "16"}) {
        INFO("lane value: '" << ok << "'");
        CHECK(detail::parse_spark_bounded_gauge(ok, lane.ceiling, lane.max_digits).has_value());
    }
    for (const char* bad : {"17", "99", "100", "", "-1", "+4", " 4", "4 ", "04", "1e1"}) {
        INFO("lane value: '" << bad << "'");
        CHECK_FALSE(detail::parse_spark_bounded_gauge(bad, lane.ceiling, lane.max_digits).has_value());
    }
}

TEST_CASE("registry verify: no legacy composed key or fixed key equals a closed-set tag",
          "[spark][fleet][registry_verify]") {
    // #10043 AC3 pin: a collision would let a legacy write and a closed-set write overwrite each
    // other in one tag map. The chain set joins this pin in its own commit.
    std::set<std::string> closed;
    for (const auto& r : detail::kSparkFileVerifyRows)
        CHECK(closed.insert(r.tag).second);
    for (const auto& t : rv_wire_tags())
        CHECK(closed.insert(t).second);
    CHECK(closed.size() == detail::kNSparkFileVerifyRows + kRvAll);

    for (const char* mech : detail::kSparkMechTokens)
        for (const char* metric : detail::kSparkMetricTokens) {
            const std::string composed = detail::spark_type_metric_tag(mech, metric);
            INFO("composed legacy key: " << composed);
            CHECK(closed.count(composed) == 0);
        }
    for (const char* fixed :
         {detail::kSparkTagRunning, detail::kSparkTagDisabled, detail::kSparkTagMechs,
          detail::kSparkTagArmedFaulted, detail::kSparkTagWatchFaults,
          detail::kSparkTagQueuedDropped, detail::kSparkTagConsumerErrors,
          detail::kSparkTagArmRaceUnwatchFailures, detail::kSparkTagDisarmUnwatchFailures}) {
        INFO("fixed key: " << fixed);
        CHECK(closed.count(fixed) == 0);
    }
}
