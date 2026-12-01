#pragma once

/// @file guardian_baseline_heartbeat.hpp
/// Writer side of the Spark baseline-persistence failure signal (#4045): the cumulative count
/// of the channels by which a Spark baseline-on-arm capture failed to reach the #4021 KV
/// record (GuardianEngine::baseline_persist_failures()): failed persist passes (one per pass,
/// however many of its writes failed), firewalled throws, staging attempts that failed (an
/// allocation failure, counted once per attempt; the rule keeps its baseline and retries
/// staging at its next evaluations) or displaced a capture (a retarget over a
/// still-unpersisted capture) and a capture staged with no store. Every stop() call runs a
/// flush (#5641). A stop-time shortfall that is not a failed write (a flush ran out of wall
/// budget, which a later call may make up, or was skipped because it started late AND there
/// was evidence of a slow store) is logged, not counted. A capture that could not be staged
/// again at a stop() call is counted (per failed attempt) AND logged (that line once), but the
/// count dies with the exiting process, so the log line is the evidence. A stop cut off by
/// the shutdown watchdog leaves not even a log line (exit code 4).
///
/// SCOPE, stated plainly: this tag covers the SPARK path only. A legacy FileGuard persist
/// failure is logged and not counted, so an ABSENT tag is not evidence that baselines
/// persisted. It is cumulative since boot (a flat non-zero value does not say whether a
/// failure is still open), and it mixes retryable failures with permanent losses. #5605 adds the
/// two tags below beside it (the CURRENT unpersisted backlog and the boot-scan count) and a
/// server-side rollup of all three into fleet gauges; the agent's own error log
/// ("failed to persist captured baseline") remains the per-incident evidence, and this tag
/// stays the monitor-only cumulative signal, never a sustained-condition alert source.
///
/// A persist failure is a DELIBERATE fail-open (the rule keeps running on its in-memory
/// baseline, and the capture stays staged for a retry), so it must not be silent. Until the
/// capture is persisted, a crash or full_sync can recapture current content, which is the
/// drift-laundering gap #4045 closes; this tag is how an operator sees a box where that window
/// has been open at least once.
///
/// Sparse single counter, 0 omits the tag, the shape of guardian_io_ceiling_heartbeat.hpp, and
/// deliberately NOT a field of GuardianJournalStats: that struct is pinned 1:1 to the server's
/// kGuardianJournalMetrics fleet-gauge table by a sizeof static_assert
/// (tests/unit/server/test_guardian_journal_fleet_tags.cpp), so a field there would force a
/// journal-table gauge. All five baseline tags have their own table instead.
///
/// The two #5605 tags and what each does NOT say:
///  - kGuardianBaselineUnpersistedTag is a CURRENT value (GuardianEngine::baseline_unpersisted():
///    captures staged and not yet written), optional-gated like the arm pair: ABSENT means
///    dormant (prefer_spark off, or no published persister), a present 0 means "no capture
///    waiting at this persister", never "Spark is healthy". It covers the Spark path only.
///  - kGuardianBaselineRebaselinedAtBootTag is sparse (0 omits;
///    GuardianEngine::baseline_rebaselined_at_boot()): rules whose boot re-arm seed lookup found
///    no persisted baseline. It is live on every agent, legacy path included, and is NOT proof
///    that a capture was lost. It counts ONLY a genuinely absent record; a malformed record is the
///    separate tag below.
///  - kGuardianBaselineMalformedAtBootTag (#8019) is sparse (0 omits;
///    GuardianEngine::baseline_malformed_at_boot()): rules whose boot re-arm seed lookup found a
///    record that was present but unusable (bad JSON, a wrong schema version or an invalid hash). Like
///    the tag above it is live on every agent, legacy path included, and is NOT proof that a
///    capture was lost. A boot read error is counted by neither of these two tags.
///  - kGuardianBaselineUnreadableAtBootTag (#5718) is sparse (0 omits;
///    GuardianEngine::baseline_unreadable_at_boot()): rules whose boot re-arm seed lookup got a
///    READ ERROR on that rule's baseline record, so the record could not be judged at all, for a
///    rule whose row the same boot walk had already read. Disjoint from the two tags above: bad
///    data is malformed, a failed read is this one. Like them it is a per-boot count, not
///    retained (the next boot reports only what that boot's walk found), live on every agent, and
///    NOT proof that a capture was lost. Two cases are NOT counted: a store-wide fault (the walk
///    lists the cached rules through KvStore::list(), which returns an empty list on an error, so
///    an unreadable store presents zero rules and no seed lookup runs) and a read error on a
///    later push re-arm (only the boot walk counts).

#include <cstdint>
#include <optional>
#include <string>

namespace yuzu::agent {

/// The heartbeat key. A named constant (like the kGuardian*Tag siblings in
/// guardian_health_heartbeat.hpp) so a future server reader or pin test cannot re-type it.
inline constexpr char kGuardianBaselinePersistFailuresTag[] =
    "yuzu.guardian_baseline_persist_failures";

/// Populate `tags` with the cumulative baseline-persist failure count. Sparse: 0 omits the tag.
/// `TagMap` is any map with a string `operator[]` (the protobuf status_tags map in production,
/// std::map in tests).
template <typename TagMap>
void emit_guardian_baseline_persist_heartbeat_tags(TagMap& tags, std::uint64_t persist_failures) {
    if (persist_failures != 0)
        tags[kGuardianBaselinePersistFailuresTag] = std::to_string(persist_failures);
}

/// #5605: the heartbeat key for the CURRENT unpersisted-capture count.
inline constexpr char kGuardianBaselineUnpersistedTag[] = "yuzu.guardian_baseline_unpersisted";

/// #5605: the heartbeat key for the boot-scan "no persisted baseline" count.
inline constexpr char kGuardianBaselineRebaselinedAtBootTag[] =
    "yuzu.guardian_baseline_rebaselined_at_boot";

/// #8019: the heartbeat key for the boot-scan "malformed persisted baseline" count.
inline constexpr char kGuardianBaselineMalformedAtBootTag[] =
    "yuzu.guardian_baseline_malformed_at_boot";

/// #5718: the heartbeat key for the boot-scan "persisted baseline unreadable" count.
inline constexpr char kGuardianBaselineUnreadableAtBootTag[] =
    "yuzu.guardian_baseline_unreadable_at_boot";

/// Populate `tags` with GuardianEngine::baseline_unpersisted(). std::nullopt (dormant) emits
/// NOTHING; a present value emits INCLUDING a genuine 0, so "checked, nothing waiting" reads
/// differently from "dormant" (the guardian_arm_heartbeat.hpp pattern).
template <typename TagMap>
void emit_guardian_baseline_unpersisted_heartbeat_tag(TagMap& tags,
                                                      const std::optional<std::uint64_t>& v) {
    if (v)
        tags[kGuardianBaselineUnpersistedTag] = std::to_string(*v);
}

/// Populate `tags` with GuardianEngine::baseline_rebaselined_at_boot(). Sparse: 0 omits the tag.
template <typename TagMap>
void emit_guardian_baseline_rebaselined_heartbeat_tag(TagMap& tags, std::uint64_t count) {
    if (count != 0)
        tags[kGuardianBaselineRebaselinedAtBootTag] = std::to_string(count);
}

/// #8019: populate `tags` with GuardianEngine::baseline_malformed_at_boot(). Sparse: 0 omits the
/// tag.
template <typename TagMap>
void emit_guardian_baseline_malformed_heartbeat_tag(TagMap& tags, std::uint64_t count) {
    if (count != 0)
        tags[kGuardianBaselineMalformedAtBootTag] = std::to_string(count);
}

/// #5718: populate `tags` with GuardianEngine::baseline_unreadable_at_boot(). Sparse: 0 omits the
/// tag.
template <typename TagMap>
void emit_guardian_baseline_unreadable_heartbeat_tag(TagMap& tags, std::uint64_t count) {
    if (count != 0)
        tags[kGuardianBaselineUnreadableAtBootTag] = std::to_string(count);
}

} // namespace yuzu::agent
