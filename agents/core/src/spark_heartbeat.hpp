#pragma once

/// @file spark_heartbeat.hpp
/// Pure composition of the SparkEngine fleet-telemetry heartbeat tags (ADR-0021
/// Stage-2 rung 1). Extracted from the agent heartbeat lambda so the exact emitted
/// keys + the sparse-emit rule are unit-testable without standing up a heartbeat
/// thread. The keys are pinned to server/core/src/spark_fleet_tags.hpp by
/// tests/unit/server/test_spark_fleet_tags.cpp (the reader side); this header is the
/// writer side.
///
/// ── THE FOUR POSTURES ────────────────────────────────────────────────────────────
/// A spark-capable agent is always in exactly one of these, and each is DISTINGUISHABLE
/// on the wire. That distinguishability is the point of rung 1 — an engine that failed
/// to boot must not look like one that was never asked to (governance Gate-4
/// consistency + UP-10):
///
///   RUNNING   yuzu.spark_running=1, yuzu.spark_mechs=<CSV>, sparse counters (except the closed
///             verification sets, #7658, which ship every row including 0 while engaged)
///   FAILED    yuzu.spark_running=0                       (enabled, but boot threw)
///   DISABLED  yuzu.spark_running=0, yuzu.spark_disabled=1  (--spark-disable)
///   ABSENT    no yuzu.spark_* key at all (a pre-rung-1 agent, a dead one, or the
///             final beats of a gracefully-stopping one — see the stop_requested_
///             guard in agent.cpp's heartbeat block)
///
/// Before this, FAILED emitted nothing — byte-identical to DISABLED and to ABSENT. A
/// fleet where spark failed to boot on 30% of endpoints was therefore *unobservable*,
/// which defeats rung 1's stated purpose ("prove the engine runs and reports at rest").
/// The DEX sibling already got this right: it emits `yuzu.dex_observer_armed = "0"`
/// when enabled-but-deaf rather than going quiet.

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>

#include <yuzu/agent/spark.hpp> // spark_type_token

#include "spark_engine.hpp"    // SparkEngineStats, SparkType
#include "spark_mechanism.hpp" // SparkMechanismStats

namespace yuzu::agent {

// ── The File verification set (#7658) ─────────────────────────────────────────────
// A CLOSED set of six tags. `SparkFileVerifyStats` field order is the wire row order;
// `verify_launched` is row 0 and the presence row, written LAST. The server's reader is
// server/core/src/spark_file_verify_fleet_tags.hpp (a count of agents per `os`); the pairing is
// pinned by tests/unit/server/test_spark_fleet_tags.cpp and
// tests/test_spark_file_verify_lexical.py.
// The set is closed, value domains included: row 0 is only "0" or "1" (a latched witness that
// periodic identity checks have launched, never a per-beat counter), rows 1 to 5 are counts
// saturated at kSparkVerifyWireCeiling. None collides with the composed legacy keys
// `yuzu.spark_<type>_{watch_rejected,quarantined,slow_op}` written by the loop below, or with
// `yuzu.spark_<type>_unsupported` written by guardian_unsupported_heartbeat.hpp.
inline constexpr char kSparkFileVerifyLaunchedTag[] = "yuzu.spark_file_verify_launched"; // row 0
inline constexpr char kSparkFileVerifyUnverifiableTag[] = "yuzu.spark_file_verify_unverifiable";
inline constexpr char kSparkFileVerifyRefusedTag[] = "yuzu.spark_file_verify_refused";
inline constexpr char kSparkFileVerifyLaunchFailedTag[] = "yuzu.spark_file_verify_launch_failed";
inline constexpr char kSparkFilePathLostStuckTag[] = "yuzu.spark_file_path_lost_stuck";
inline constexpr char kSparkFileVerifyStarvedTag[] = "yuzu.spark_file_verify_starved";
/// The largest value a count row is sent as. Equal to the server's kMaxPlausibleSparkCount; the
/// equality is pinned by tests/unit/server/test_spark_fleet_tags.cpp.
inline constexpr std::uint64_t kSparkVerifyWireCeiling = 1'000'000'000ULL;

/// Writes the File verification set. `nullopt` (the mechanism has never committed a registration:
/// not measured) writes NOTHING. Engaged: all six rows are written, INCLUDING 0, every value string
/// built BEFORE any row is assigned and row 0 assigned LAST, so a throw before a write leaves
/// nothing and a throw after one leaves siblings without the presence row, never the presence row
/// without its siblings. Not gated on `inert`.
template <typename TagMap>
void emit_spark_file_verify_tags(TagMap& tags, const std::optional<SparkFileVerifyStats>& s) {
    if (!s)
        return;
    // `(std::min)` is parenthesised on purpose: Windows translation units include windows.h without
    // NOMINMAX (spark_file_sentinel.hpp states the repo rule), where a bare `std::min(` is a macro.
    const auto sat = [](std::uint64_t v) {
        return std::to_string((std::min)(v, kSparkVerifyWireCeiling));
    };
    std::string unverifiable = sat(s->verify_unverifiable_total);
    std::string refused = sat(s->verify_refused_total);
    std::string launch_failed = sat(s->verify_launch_failed_total);
    std::string path_lost = sat(s->path_lost_stuck_total);
    std::string starved = sat(s->verify_starved_total);
    std::string launched = s->verify_launched_total > 0 ? "1" : "0";
    tags[kSparkFileVerifyUnverifiableTag] = std::move(unverifiable);
    tags[kSparkFileVerifyRefusedTag] = std::move(refused);
    tags[kSparkFileVerifyLaunchFailedTag] = std::move(launch_failed);
    tags[kSparkFilePathLostStuckTag] = std::move(path_lost);
    tags[kSparkFileVerifyStarvedTag] = std::move(starved);
    tags[kSparkFileVerifyLaunchedTag] = std::move(launched); // row 0, last
}

// ── The Registry verification set (#7658) ─────────────────────────────────────────
// A CLOSED set of eight tags. `SparkRegistryVerifyStats` field order is the wire row order;
// `verify_launched` is row 0 and the presence row, written LAST. Rows 1 to 6 are counts saturated
// at kSparkVerifyWireCeiling; row 7 (`verify_workers_active`) is the verification lane's gauge,
// sent as a plain decimal and NOT saturated (the server keeps its fleet maximum and rejects, never
// clamps, a value above its ceiling). Row 0 is only "0" or "1" (a latched witness that periodic
// path checks have launched, never a per-beat counter). None collides with the composed legacy
// keys `yuzu.spark_<type>_{watch_rejected,quarantined,slow_op}` written by the loop below, or with
// `yuzu.spark_<type>_unsupported` written by guardian_unsupported_heartbeat.hpp. Note that the
// four legacy Registry keys share the `yuzu.spark_registry_` prefix with these eight tags, so a
// prefix match is not a way to select the verification set.
inline constexpr char kSparkRegistryVerifyLaunchedTag[] =
    "yuzu.spark_registry_verify_launched"; // row 0
inline constexpr char kSparkRegistryVerifyAdmissionRejectedTag[] =
    "yuzu.spark_registry_verify_admission_rejected";
inline constexpr char kSparkRegistryVerifyLostTag[] = "yuzu.spark_registry_verify_lost";
inline constexpr char kSparkRegistryVerifyUndecidedTag[] = "yuzu.spark_registry_verify_undecided";
inline constexpr char kSparkRegistryVerifyNameUndecidedTag[] =
    "yuzu.spark_registry_verify_name_undecided";
inline constexpr char kSparkRegistryCommitNameMissingTag[] =
    "yuzu.spark_registry_commit_name_missing";
inline constexpr char kSparkRegistryVerifyStrikeFaultsTag[] =
    "yuzu.spark_registry_verify_strike_faults";
inline constexpr char kSparkRegistryVerifyWorkersActiveTag[] =
    "yuzu.spark_registry_verify_workers_active";

/// Writes the Registry verification set. `nullopt` (the path check is configured off, or the
/// mechanism has never committed a registration: not measured) writes NOTHING. Engaged: all eight
/// rows are written, INCLUDING 0, every value string built BEFORE any row is assigned and row 0
/// assigned LAST, so a throw before a write leaves nothing and a throw after one leaves siblings
/// without the presence row, never the presence row without its siblings. Not gated on `inert`.
template <typename TagMap>
void emit_spark_registry_verify_tags(TagMap& tags,
                                     const std::optional<SparkRegistryVerifyStats>& s) {
    if (!s)
        return;
    // `(std::min)` is parenthesised on purpose: see emit_spark_file_verify_tags.
    const auto sat = [](std::uint64_t v) {
        return std::to_string((std::min)(v, kSparkVerifyWireCeiling));
    };
    std::string admission_rejected = sat(s->verify_admission_rejected_total);
    std::string lost = sat(s->verify_lost_total);
    std::string undecided = sat(s->verify_undecided_total);
    std::string name_undecided = sat(s->verify_name_undecided_total);
    std::string name_missing = sat(s->commit_name_missing_total);
    std::string strike_faults = sat(s->verify_strike_faults_total);
    std::string workers_active = std::to_string(s->verify_workers_active); // a gauge: not saturated
    std::string launched = s->verify_launched_total > 0 ? "1" : "0";
    tags[kSparkRegistryVerifyAdmissionRejectedTag] = std::move(admission_rejected);
    tags[kSparkRegistryVerifyLostTag] = std::move(lost);
    tags[kSparkRegistryVerifyUndecidedTag] = std::move(undecided);
    tags[kSparkRegistryVerifyNameUndecidedTag] = std::move(name_undecided);
    tags[kSparkRegistryCommitNameMissingTag] = std::move(name_missing);
    tags[kSparkRegistryVerifyStrikeFaultsTag] = std::move(strike_faults);
    tags[kSparkRegistryVerifyWorkersActiveTag] = std::move(workers_active);
    tags[kSparkRegistryVerifyLaunchedTag] = std::move(launched); // row 0, last
}

/// Runs one closed set's emitter so that its failure cannot skip the sets emitted AFTER it (#7658).
/// Swallows: this header has no logger. A partial set stays in the map (no rollback) and the
/// server counts it once in that set's _tag_rejected for the beat. It does NOT cover an exception
/// while the call's arguments are built, nor one in the capability emission, the engine-level
/// counters or the legacy loop (those run before the wrappers: a throw there skips every closed
/// set for the beat).
template <typename Fn>
void spark_emit_set_contained(Fn&& emit) noexcept {
    try {
        std::forward<Fn>(emit)();
    } catch (...) {
    }
}

/// FAILED / DISABLED: the engine is not running, so there is nothing to report but the
/// fact itself. `disabled` distinguishes the deliberate opt-out from a boot failure.
template <typename TagMap>
void emit_spark_absent_tags(TagMap& tags, bool disabled) {
    tags["yuzu.spark_running"] = "0";
    if (disabled)
        tags["yuzu.spark_disabled"] = "1";
}

/// RUNNING: populate `tags` with the spark fleet telemetry. `TagMap` is any map with a
/// string `operator[]` (the protobuf status_tags map in production, std::map in tests).
///
/// `running` MUST come from `SparkEngine::is_running()` — never from "the pointer is
/// non-null". After Agent::stop() calls spark_engine_->stop() the pointer is still
/// non-null, so a hardcoded "1" would ship a healthy-looking capability report from a
/// STOPPED engine (governance Gate-4 UP-4).
///
/// SPARSE: a counter tag is omitted when 0 (fleet-scale, and every counter is 0 at
/// rung 1), so a quiescent agent ships only the two always-present capability keys, except the
/// closed verification sets (#7658), which ship every row including 0 while their mechanism is
/// engaged.
///
/// #2833 — WHAT THIS FUNCTION CANNOT REPORT, AND WHY THE FIX IS NOT HERE. The !running
/// early-return below is not the only gate, and it is not the binding one. The agent's
/// heartbeat composer emits NOTHING AT ALL once stop_requested_ is set
/// (agent.cpp:2582 / :3311). The two shutdown paths' spark-stop and heartbeat-join calls
/// (agent.cpp:1086 / :3345 vs :3125 / :3774) run on different threads and are not
/// ordered relative to each other, but that ordering isn't what makes this
/// unreachable — the stop_requested_ gate above and emit_spark_heartbeat_tags()'s own
/// !running early-return each independently suppress it regardless of interleaving. So
/// every counter that can ONLY increment during teardown — the two unwatch-failure
/// counters' shutdown-window
/// increments, and teardown_join_timeouts_total in its entirety — is structurally
/// unreachable from here no matter what this function does. Adding a tag for one of them
/// would be inert on the wire.
///
/// Consequence for whoever comes looking: a zero reading for `yuzu.spark_*_unwatch_failures`
/// during a shutdown is NOT evidence that nothing was orphaned; the journal
/// (spdlog::error at each increment site in spark_engine.cpp) is the only egress in that
/// window. If a future change genuinely needs teardown telemetry off the box, the gate to
/// move is the AGENT's, and it is there on purpose — STOPPED is not FAILED, and bucketing
/// a cleanly-stopping agent into yuzu_fleet_spark_failed{os} would page on-call on every
/// restart. Pinned by "#2833 — a shutdown-window unwatch failure is counted but has NO
/// heartbeat egress" in test_spark_mechanism.cpp.
///
/// The `yuzu.spark_mechs` CSV lists only mechanisms that are registered AND NOT REPORTED INERT.
/// An inert mechanism, one that started but could not bind its OS facility (no systemd
/// system bus in a container, OpenSCManager denied, IOCP creation failed), or one whose
/// worker is in persistent pass failure (Registry and File; three consecutive failed passes,
/// cleared on the next success), or a File worker stalled inside one pass (#8985), or a Service
/// worker that is dead, has lost its system bus or is stalled inside one pass (#8985), is
/// EXCLUDED, because it is not currently serviceable:
/// a boot-inert mechanism and a DEAD Service worker refuse every watch(); a failed-pass File or
/// Registry episode, a bus-lost Service worker and a stalled Service worker still accept it but
/// cannot serve it until the cause clears. A stalled File worker never sets boot_inert, so
/// Guardian still treats it as armable. If the mechanism lock is held across the stalled
/// interval, either by the worker's own pass or by a caller thread the worker is waiting on,
/// watch() waits for it (neither refused nor completed until it is released). At the Guardian
/// layer (dormant while prefer_spark_ is false) the arm is a non-waiting attach whose backend
/// call runs on a detached runtime worker: a claim unresolved after backend_op_deadline (5 s
/// default) is abandoned as Wedged on the next heartbeat maintenance tick, and a worker
/// blocked inside watch() holds the per-type mechanism-operations mutex, so other File arms
/// and disarms queue behind it. The stall itself clears when the pass ends; a pass that never
/// ends needs an agent restart. Listing it would advertise a capability the agent cannot honour:
/// "looks healthy, can detect nothing" (governance Gate-3 cross-platform + Gate-6 sre,
/// reached independently). The converse is not claimed: a mechanism that is listed was seen
/// bound, not failing and not stuck past the stall deadline, which is not proof its worker is
/// serving (a worker deaf in its idle wait, or one whose passes keep completing but starve an
/// obligation, reads listed).
///
/// HOW AN INERT MECHANISM IS OBSERVED, precisely. Inertness suppresses the CAPABILITY CLAIM
/// (the CSV above), not the telemetry: the per-type counter loop below does NOT skip inert
/// mechanisms, so a non-zero counter on one IS reported. The Service mechanism tracks none
/// of those counters, so its stats are all-zero and the sparse rule drops every tag. File
/// and Registry do track them (slow_op, watch_rejected, quarantined), so a File or Registry
/// runtime-inert episode can carry non-zero cumulative counters. That is a property of which
/// counters exist, NOT a rule the code enforces: do not rely on an inert mechanism emitting
/// nothing.
///
/// An inert mechanism is therefore visible as a CAPABILITY GAP on the server, per mechanism:
/// the agents reporting for an OS minus the agents listing that mechanism. That comparison is
/// only valid where the mechanism is expected on every agent of that OS, and an OS reports
/// several mechanism series per agent, so comparing `reporting` with their SUM never fires.
/// The absent-safe query form (a bare subtraction returns nothing when the mechanism series
/// is missing on every agent) is documented in `docs/user-manual/metrics.md`.
///
/// (Two earlier versions of this comment contradicted each other here — one claimed inert
/// mechanisms "still report their counters", the next that they "emit NOTHING of their own"
/// as an invariant. The reconciled statement above is what the code actually does.
/// governance Gate-8 round 7 consistency N-3.)
template <typename TagMap>
void emit_spark_heartbeat_tags(TagMap& tags, bool running, const SparkEngineStats& ss,
                               const std::map<SparkType, SparkMechanismStats>& by_type) {
    if (!running) {
        // CONSTRUCTED BUT NOT RUNNING → emit NOTHING (the ABSENT posture). Do NOT fall
        // through to FAILED.
        //
        // The overwhelmingly common way to reach this is a GRACEFUL SHUTDOWN: Agent::stop()
        // and run()'s ScopeExit both call spark_engine_->stop(), and the heartbeat thread
        // can compose one more beat before it is joined. Reporting FAILED there would have
        // the server count a cleanly-stopping agent into yuzu_fleet_spark_failed{os} — the
        // ONE gauge documented "alert on it" — so every `systemctl restart`, every reboot
        // and every OTA cycle would page on-call with a fault that never happened.
        // STOPPED is not FAILED (governance Gate-2 security + Gate-3 cross-platform, found
        // independently).
        //
        // FAILED is therefore reserved for exactly one condition, decided by the CALLER:
        // spark was ENABLED but the engine is NULL because boot-time instantiation threw.
        return;
    }
    tags["yuzu.spark_running"] = "1";
    // Capability: the registered AND not-reported-inert mechanism types, as a CSV.
    std::string mechs;
    for (const auto& [type, ms] : by_type) {
        // `.inert` here is deliberately the UNION of boot-inert and every runtime cause
        // (all reasons this CSV should stop advertising the type as a capability) -
        // NOT the narrower boot-inert-only signal Guardian's capability filter reads
        // (guardian_engine.cpp's reconcile_rule_locked, #4685): a failed-pass File or
        // Registry episode, and a File worker stalled inside a pass (#8985; boot_inert
        // untouched), stay armable there (a failed-pass episode accepts the watch and serves
        // it once a pass succeeds; a stall across which the mechanism lock is held makes
        // watch() wait until the lock is released), but have nothing to serve right now, so
        // they correctly drop out of THIS CSV for that same window. A DEAD Service worker is
        // inert yet its rule also
        // stays in Guardian's supported set (#8985): boot_inert is never set by a runtime cause, and a
        // new arm attempt is refused by watch() and logged (design doc R5.7 (g)(5)).
        if (ms.inert)
            continue; // registered but not currently serviceable: not a capability
        if (!mechs.empty())
            mechs += ',';
        mechs += spark_type_token(type);
    }
    tags["yuzu.spark_mechs"] = std::move(mechs); // last use
    // Engine-level counters (sparse).
    if (ss.armed_faulted > 0)
        tags["yuzu.spark_armed_faulted"] = std::to_string(ss.armed_faulted);
    if (ss.watch_faults_total > 0)
        tags["yuzu.spark_watch_faults"] = std::to_string(ss.watch_faults_total);
    // #2270: a throwing unwatch during the arm-race teardown orphans an OS watch, and
    // the fallback log line is inside a catch-all so it is dropped under the very OOM
    // that triggers the path. Without this tag the residual has NO egress at all — the
    // agent has no /metrics, so heartbeat tags are the only route off the box. Covers
    // teardown_arm_race ONLY; see the field doc. The fleet rollup is deferred to the
    // prefer_spark flip, as retiring/retiring_cap already is.
    if (ss.arm_race_unwatch_failures_total > 0)
        tags["yuzu.spark_arm_race_unwatch_failures"] =
            std::to_string(ss.arm_race_unwatch_failures_total);
    // The same residual on the ordinary disarm() teardown, counted separately because the
    // scope is in each name on purpose. Neither covers unregister_consumer(), which still
    // propagates — so a zero across both is not a fleet-wide all-clear.
    if (ss.disarm_unwatch_failures_total > 0)
        tags["yuzu.spark_disarm_unwatch_failures"] =
            std::to_string(ss.disarm_unwatch_failures_total);
    if (ss.queued_dropped_total > 0)
        tags["yuzu.spark_queued_dropped"] = std::to_string(ss.queued_dropped_total);
    if (ss.consumer_errors_total > 0)
        tags["yuzu.spark_consumer_errors"] = std::to_string(ss.consumer_errors_total);
    // Per-mechanism-type health counters (sparse). Key = "yuzu.spark_<type>_<metric>",
    // composed identically to spark_type_metric_tag() in spark_fleet_tags.hpp.
    // Deliberately NOT skipped for inert mechanisms; inertness suppresses the capability
    // claim (the CSV above), not the telemetry. See the header note: Service tracks none of
    // these counters, but File and Registry do, so a File or Registry runtime-inert episode
    // can report non-zero cumulative values here.
    for (const auto& [type, ms] : by_type) {
        if (ms.watch_rejected_total == 0 && ms.quarantined_total == 0 && ms.slow_op_total == 0)
            continue; // nothing to say — don't build the key prefix (all-zero at rung 1)
        const std::string p = std::string("yuzu.spark_") + spark_type_token(type) + "_";
        if (ms.watch_rejected_total > 0)
            tags[p + "watch_rejected"] = std::to_string(ms.watch_rejected_total);
        if (ms.quarantined_total > 0)
            tags[p + "quarantined"] = std::to_string(ms.quarantined_total);
        if (ms.slow_op_total > 0)
            tags[p + "slow_op"] = std::to_string(ms.slow_op_total);
    }
    // The closed verification sets (#7658), after the legacy loop, each contained in its own
    // wrapper so one set's failure cannot skip the next: File, then Registry (the LAST
    // statement).
    spark_emit_set_contained([&] {
        if (const auto it = by_type.find(SparkType::File); it != by_type.end())
            emit_spark_file_verify_tags(tags, it->second.file_verify);
    });
    spark_emit_set_contained([&] {
        if (const auto it = by_type.find(SparkType::Registry); it != by_type.end())
            emit_spark_registry_verify_tags(tags, it->second.registry_verify);
    });
}

} // namespace yuzu::agent
