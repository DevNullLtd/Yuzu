#pragma once

// Status-tag classes and tag caps (ADR-0073 D1).
//
// Every status-tag key belongs to exactly one class:
//
//   - INTERVAL: the six per-interval measurements (`yuzu.perf_*`, `yuzu.net_*`).
//     Each value is a measurement over this heartbeat's interval, so the whole
//     interval set rides every beat and the server REPLACES its interval map.
//     Absent means "not measured this interval" (absent-not-zero gauges).
//   - STATE: every other key. The full set is sent at Register; after that a
//     heartbeat carries only the state keys that changed, plus explicit
//     removals and a digest of the full state set (status_tag_digest.hpp).
//
// A key the table below does not list is classified STATE by default, so an
// unlisted plugin fact degrades to "sent on change" instead of being dropped.
// The default is a fallback, not a licence: tests/test_status_tag_classes_complete.py
// fails when a complete agent-core key literal is not listed exactly, or when a
// literal that is a key PREFIX (it ends in `.` or `_` and is concatenated at
// runtime) is not a declared prefix. A new key is added to this table in the
// same change that emits it.
//
// The class of a key is part of the wire contract between agent and server
// builds, not only within one build: a key whose class differs between the
// agent's and the server's table makes the server reject the payload (ADR-0073
// D3). So an existing key never changes class, and an addition to
// kIntervalKeys ships in the server first. A new STATE key is safe in either
// order (unlisted means state).
//
// The tag caps (D1) live here, next to the class table: at most 512 keys, at
// most 64 KiB per key or value, at most 256 KiB of keys and values in total,
// every key and value valid UTF-8. The three numeric caps are the gateway's
// today (yuzu_gw_heartbeat_buffer.erl: MAX_STATUS_TAGS, MAX_TAG_ITEM_BYTES,
// MAX_TAG_BYTES_TOTAL); the gateway REPAIRS invalid UTF-8 where this header
// DROPS it, which is safe because a dropped value never reaches the gateway.
// The agent applies the caps with apply_tag_caps() BEFORE it diffs against its
// base and computes the digest, so the digest covers exactly the set that is
// sent. A value is dropped, never truncated: a truncated value would be
// published as a real one.
//
// Pure: no I/O, no store or wire types, no clock. Allowed under the
// common/include firewall (#2549); shared by the agent (emitter) and the server
// (ADR-0073 D3 checks), so within one build the two cannot disagree about a
// key's class (across builds, see the wire-contract note above).

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::status_tags {

enum class TagClass : std::uint8_t { Interval, State };

// clang-format off
// BEGIN kIntervalKeys (parsed by tests/test_status_tag_classes_complete.py; one literal per line)
/// The six interval keys. They must equal the server's `kPerfTag*`
/// (server/core/src/dex_perf_rules.hpp) and `kNetTag*`
/// (server/core/src/network_perf_rules.hpp) constants; the server suite pins it.
inline constexpr std::array<std::string_view, 6> kIntervalKeys = {
    "yuzu.perf_cpu_pct",
    "yuzu.perf_commit_pct",
    "yuzu.perf_disk_lat_ms",
    "yuzu.net_rtt_p50_ms",
    "yuzu.net_retrans_pct",
    "yuzu.net_throughput_bps",
};
// END kIntervalKeys
// clang-format on

// clang-format off
// BEGIN kStateKeys (parsed by tests/test_status_tag_classes_complete.py; one literal per line)
/// Every static state key the agent core emits, in byte order. `yuzu.uptime_s`
/// is listed while the agent still emits it; ADR-0073 D1 retires it in slice 5
/// (for `yuzu.started_at`), and that change edits this list.
inline constexpr std::array<std::string_view, 147> kStateKeys = {
    "yuzu.agent_version",
    "yuzu.arch",
    "yuzu.clock_jumps",
    "yuzu.clock_last_jump_ms",
    "yuzu.clock_offset_ms",
    "yuzu.clock_uncert_ms",
    "yuzu.command_pool_busy",
    "yuzu.command_pool_queued",
    "yuzu.commands_executed",
    "yuzu.dedup_claim_errors",
    "yuzu.dedup_degraded",
    "yuzu.dedup_quarantined",
    "yuzu.dedup_record_errors",
    "yuzu.dedup_record_terminal_misses",
    "yuzu.dedup_release_errors",
    "yuzu.dedup_replays",
    "yuzu.dedup_rows",
    "yuzu.dex_observed",
    "yuzu.dex_observer_armed",
    "yuzu.guardian_ack_maint_exceptions",
    "yuzu.guardian_arm_failed",
    "yuzu.guardian_arm_pending",
    "yuzu.guardian_arm_retries",
    "yuzu.guardian_arms_expired_behind_retained_disarm",
    "yuzu.guardian_backend",
    "yuzu.guardian_baseline_malformed_at_boot",
    "yuzu.guardian_baseline_persist_failures",
    "yuzu.guardian_baseline_rebaselined_at_boot",
    "yuzu.guardian_baseline_unpersisted",
    "yuzu.guardian_baseline_unreadable_at_boot",
    "yuzu.guardian_boot_rearm_unresolved",
    "yuzu.guardian_claim_drain_failures",
    "yuzu.guardian_claim_index_release_failures",
    "yuzu.guardian_claims_dropped_at_stop",
    "yuzu.guardian_compensation_deadline_elapsed",
    "yuzu.guardian_compensation_pending_age_seconds",
    "yuzu.guardian_dead_watchers_erased_on_lost",
    "yuzu.guardian_detach_claim_failures",
    "yuzu.guardian_detach_post_commit_failures",
    "yuzu.guardian_detach_sweep_left_residue",
    "yuzu.guardian_disarm_deadline_elapsed",
    "yuzu.guardian_disarm_pending_age_seconds",
    "yuzu.guardian_disarms_retained",
    "yuzu.guardian_drain_exceptions",
    "yuzu.guardian_evicted",
    "yuzu.guardian_fix_disabled",
    "yuzu.guardian_fix_reports_dropped",
    "yuzu.guardian_fix_writes_stalled",
    "yuzu.guardian_generation",
    "yuzu.guardian_health_probe_failures",
    "yuzu.guardian_io_arm_disarm_rejected_ceiling",
    "yuzu.guardian_io_file_arm_rejected_capacity",
    "yuzu.guardian_io_file_disarm_rejected_capacity",
    "yuzu.guardian_io_registry_arm_rejected_capacity",
    "yuzu.guardian_io_registry_disarm_rejected_capacity",
    "yuzu.guardian_io_service_arm_rejected_capacity",
    "yuzu.guardian_io_service_disarm_rejected_capacity",
    "yuzu.guardian_journal_backpressure_drops",
    "yuzu.guardian_journal_batch_count",
    "yuzu.guardian_journal_batches_written",
    "yuzu.guardian_journal_bytes",
    "yuzu.guardian_journal_clock_jump_skips",
    "yuzu.guardian_journal_clock_rejected",
    "yuzu.guardian_journal_evicted_no_send_evidence",
    "yuzu.guardian_journal_evicted_sent_unacked",
    "yuzu.guardian_journal_evicted_unclassified",
    "yuzu.guardian_journal_field_rejected",
    "yuzu.guardian_journal_gauge_underflow",
    "yuzu.guardian_journal_headroom_blocked_seconds",
    "yuzu.guardian_journal_key_collisions",
    "yuzu.guardian_journal_maint_exceptions",
    "yuzu.guardian_journal_page_read_failures",
    "yuzu.guardian_journal_page_stale_seconds",
    "yuzu.guardian_journal_pages",
    "yuzu.guardian_journal_pending",
    "yuzu.guardian_journal_prune_failures",
    "yuzu.guardian_journal_prune_stale_seconds",
    "yuzu.guardian_journal_pruned",
    "yuzu.guardian_journal_quarantine_capacity_evicted",
    "yuzu.guardian_journal_quarantine_failures",
    "yuzu.guardian_journal_quarantined",
    "yuzu.guardian_journal_records_paged",
    "yuzu.guardian_journal_sent_labels",
    "yuzu.guardian_journal_stage_dropped",
    "yuzu.guardian_journal_stage_failures",
    "yuzu.guardian_journal_write_capacity_rejected",
    "yuzu.guardian_journal_write_failures",
    "yuzu.guardian_legacy_sink_dropped_unwired",
    "yuzu.guardian_legacy_sink_events_lost",
    "yuzu.guardian_legacy_sink_gap_rules",
    "yuzu.guardian_orphan_disarms_started",
    "yuzu.guardian_outbox_backpressure_drops",
    "yuzu.guardian_priority_demoted",
    "yuzu.guardian_replay_stuck",
    "yuzu.guardian_retained_tombstones",
    "yuzu.guardian_rules_rebuilt_unhealthy",
    "yuzu.guardian_rules_skipped",
    "yuzu.guardian_send_exceptions",
    "yuzu.guardian_send_order_hold_releases",
    "yuzu.guardian_send_orphan_exceptions",
    "yuzu.guardian_send_stalls",
    "yuzu.guardian_sweep_exceptions",
    "yuzu.guardian_sweep_health_query_failures",
    "yuzu.guardian_sweep_snapshot_failures",
    "yuzu.guardian_tombstones_released_by_reaper",
    "yuzu.guardian_unacked",
    "yuzu.guardian_unhealthy_refreshed",
    "yuzu.guardian_unhealthy_suppressed",
    "yuzu.guardian_valve_forced_reapplies",
    "yuzu.healthy",
    "yuzu.inv_settings_tz",
    "yuzu.inv_settings_version",
    "yuzu.kv_store_reset",
    "yuzu.kv_store_unavailable",
    "yuzu.os",
    "yuzu.ota_signature_mode",
    "yuzu.ota_signature_refused",
    "yuzu.output_dropped",
    "yuzu.plugins_failed",
    "yuzu.plugins_loaded",
    "yuzu.spark_arm_race_unwatch_failures",
    "yuzu.spark_armed_faulted",
    "yuzu.spark_consumer_errors",
    "yuzu.spark_disabled",
    "yuzu.spark_disarm_unwatch_failures",
    "yuzu.spark_file_path_lost_stuck",
    "yuzu.spark_file_verify_launch_failed",
    "yuzu.spark_file_verify_launched",
    "yuzu.spark_file_verify_refused",
    "yuzu.spark_file_verify_starved",
    "yuzu.spark_file_verify_unverifiable",
    "yuzu.spark_mechs",
    "yuzu.spark_queued_dropped",
    "yuzu.spark_registry_commit_name_missing",
    "yuzu.spark_registry_verify_admission_rejected",
    "yuzu.spark_registry_verify_launched",
    "yuzu.spark_registry_verify_lost",
    "yuzu.spark_registry_verify_name_undecided",
    "yuzu.spark_registry_verify_strike_faults",
    "yuzu.spark_registry_verify_undecided",
    "yuzu.spark_registry_verify_workers_active",
    "yuzu.spark_running",
    "yuzu.spark_watch_faults",
    "yuzu.sync.installed_software.completeness_unknown_total",
    "yuzu.sync.installed_software.components_busy_slices_total",
    "yuzu.sync.installed_software.components_refused_slices_total",
    "yuzu.uptime_s",
};
// END kStateKeys
// clang-format on

// clang-format off
// BEGIN kStatePrefixes (parsed by tests/test_status_tag_classes_complete.py; one literal per line)
/// Declared dynamic families, all STATE: plugin facts (`yuzu.plugin.<p>.<k>`,
/// plugin_heartbeat_tags.hpp), daily-sync skips (`yuzu.sync.<source>.<k>`,
/// sync_scheduler.hpp) and per-mechanism Spark keys (`yuzu.spark_<type>_<k>`,
/// spark_heartbeat.hpp and guardian_unsupported_heartbeat.hpp).
inline constexpr std::array<std::string_view, 3> kStatePrefixes = {
    "yuzu.plugin.",
    "yuzu.sync.",
    "yuzu.spark_",
};
// END kStatePrefixes
// clang-format on

namespace detail {
template <std::size_t N> consteval bool all_non_empty(const std::array<std::string_view, N>& keys) {
    for (const auto k : keys) {
        if (k.empty())
            return false;
    }
    return true;
}
} // namespace detail

// The extents above are hand-counted: a removed key with an unchanged count would
// leave an empty trailing entry, so refuse that at compile time.
static_assert(detail::all_non_empty(kIntervalKeys), "kIntervalKeys extent is wrong");
static_assert(detail::all_non_empty(kStateKeys), "kStateKeys extent is wrong");
static_assert(detail::all_non_empty(kStatePrefixes), "kStatePrefixes extent is wrong");

/// How a key was classified. `listed` is false only for the STATE default.
struct Classification {
    TagClass cls;
    bool listed;
};

/// Classify one key. Exact interval keys first, then exact state keys, then
/// the declared prefixes; anything else is STATE, unlisted.
[[nodiscard]] constexpr Classification classify(std::string_view key) noexcept {
    for (const auto k : kIntervalKeys) {
        if (key == k)
            return {TagClass::Interval, true};
    }
    for (const auto k : kStateKeys) {
        if (key == k)
            return {TagClass::State, true};
    }
    for (const auto p : kStatePrefixes) {
        if (key.size() > p.size() && key.starts_with(p))
            return {TagClass::State, true};
    }
    return {TagClass::State, false};
}

/// The one declared prefix whose keys come from plugins, not the agent core;
/// apply_tag_caps() admits its keys after every agent-core key.
inline constexpr std::string_view kPluginFactPrefix = "yuzu.plugin.";
static_assert(kStatePrefixes[0] == kPluginFactPrefix,
              "kPluginFactPrefix must be a declared prefix");
static_assert(kStatePrefixes.size() == 3,
              "a new declared prefix must be given its admission tier in apply_tag_caps(), which "
              "otherwise ranks it with the agent-core prefixes");

/// True for a key listed exactly in kStateKeys (not merely under a prefix).
[[nodiscard]] constexpr bool is_exact_state_key(std::string_view key) noexcept {
    for (const auto k : kStateKeys) {
        if (key == k)
            return true;
    }
    return false;
}

[[nodiscard]] constexpr bool is_interval(std::string_view key) noexcept {
    return classify(key).cls == TagClass::Interval;
}

// ── Tag caps ────────────────────────────────────────────────────────────────

inline constexpr std::size_t kMaxTags = 512;
inline constexpr std::size_t kMaxItemBytes = 65536;   // per key, and per value
inline constexpr std::size_t kMaxTotalBytes = 262144; // keys and values together

/// Why apply_tag_caps() dropped a key. The closed label set of
/// `yuzu_agent_status_tags_dropped_total{reason}` (ADR-0073 D13).
enum class DropReason : std::uint8_t {
    KeyOversize,
    ValueOversize,
    InvalidUtf8,
    CountCap,
    TotalCap
};

inline constexpr std::array<DropReason, 5> kDropReasons = {
    DropReason::KeyOversize, DropReason::ValueOversize, DropReason::InvalidUtf8,
    DropReason::CountCap, DropReason::TotalCap};

[[nodiscard]] constexpr std::string_view drop_reason_label(DropReason r) noexcept {
    switch (r) {
    case DropReason::KeyOversize:
        return "key_oversize";
    case DropReason::ValueOversize:
        return "value_oversize";
    case DropReason::InvalidUtf8:
        return "invalid_utf8";
    case DropReason::CountCap:
        return "count_cap";
    case DropReason::TotalCap:
        return "total_cap";
    }
    return "total_cap"; // unreachable: every enumerator is handled above
}

/// Strict UTF-8: rejects overlong forms, UTF-16 surrogates (U+D800..U+DFFF),
/// code points above U+10FFFF and truncated sequences. This is the rule a
/// proto3 `string` field's C++ parser applies, so a set that passes here
/// parses on the server (ADR-0073 D3, step 2: invalid UTF-8 is rejected there,
/// never repaired).
[[nodiscard]] constexpr bool is_valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    const std::size_t n = s.size();
    while (i < n) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t len = 0;
        unsigned char lo = 0x80; // allowed range of the first continuation byte
        unsigned char hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF) {
            len = 2;
        } else if (c == 0xE0) {
            len = 3;
            lo = 0xA0; // no overlongs
        } else if (c >= 0xE1 && c <= 0xEC) {
            len = 3;
        } else if (c == 0xED) {
            len = 3;
            hi = 0x9F; // no surrogates
        } else if (c >= 0xEE && c <= 0xEF) {
            len = 3;
        } else if (c == 0xF0) {
            len = 4;
            lo = 0x90; // no overlongs
        } else if (c >= 0xF1 && c <= 0xF3) {
            len = 4;
        } else if (c == 0xF4) {
            len = 4;
            hi = 0x8F; // nothing above U+10FFFF
        } else {
            return false; // 0x80..0xC1 lead, or 0xF5..0xFF
        }
        if (n - i < len)
            return false;
        const auto c1 = static_cast<unsigned char>(s[i + 1]);
        if (c1 < lo || c1 > hi)
            return false;
        for (std::size_t k = 2; k < len; ++k) {
            const auto ck = static_cast<unsigned char>(s[i + k]);
            if (ck < 0x80 || ck > 0xBF)
                return false;
        }
        i += len;
    }
    return true;
}

/// One dropped key and why.
struct DroppedTag {
    std::string key;
    DropReason reason;
};

/// The set the agent is about to emit, after the caps, split by class.
struct CappedTags {
    std::map<std::string, std::string> interval;
    std::map<std::string, std::string> state;
    std::vector<DroppedTag> dropped;
};

/// Apply the D1 caps to the full set the agent is about to emit (interval and
/// state together), in this order:
///   1. a key or value over kMaxItemBytes, or a key or value that is not valid
///      UTF-8, is dropped (key_oversize, value_oversize, invalid_utf8, checked
///      in that order);
///   2. the rest are admitted in five tiers, each in key byte order: INTERVAL
///      keys; exactly listed STATE keys; STATE keys under an agent-core prefix
///      (`yuzu.spark_`, `yuzu.sync.`); plugin facts (`yuzu.plugin.`); unlisted
///      STATE keys. Admission stops at the first key that would pass kMaxTags
///      keys or kMaxTotalBytes of keys and values; that key and every key after
///      it are dropped with the reason that stopped admission (count_cap or
///      total_cap).
/// The tiers keep every agent-core key the server reads (`yuzu.plugins_failed`,
/// `yuzu.dedup_degraded`, the per-mechanism `yuzu.spark_<type>_*` keys, the
/// `yuzu.sync.<source>.*` skip keys, ...) ahead of plugin facts, which sort
/// before most of them in byte order: an overflow drops plugin facts and
/// unlisted keys, never an agent-core key, while the core set (112 listed keys
/// plus the core prefix families) stays far below the caps.
/// The order is the agent's local choice; the server checks the caps but never
/// re-runs this function, so it does not affect the digest contract.
/// Deterministic: the same input gives the same output, so the digest the
/// agent computes over `state` is reproducible.
[[nodiscard]] inline CappedTags apply_tag_caps(const std::map<std::string, std::string>& tags) {
    CappedTags out;
    using Entry = const std::pair<const std::string, std::string>*;
    // One vector per admission tier, admitted in this order.
    std::vector<Entry> interval;    // kIntervalKeys
    std::vector<Entry> listed;      // exact kStateKeys
    std::vector<Entry> core_prefix; // under yuzu.spark_ or yuzu.sync.
    std::vector<Entry> plugin;      // under yuzu.plugin.
    std::vector<Entry> unlisted;    // the STATE default
    for (const auto& kv : tags) {
        if (kv.first.size() > kMaxItemBytes) {
            out.dropped.push_back({kv.first, DropReason::KeyOversize});
        } else if (kv.second.size() > kMaxItemBytes) {
            out.dropped.push_back({kv.first, DropReason::ValueOversize});
        } else if (!is_valid_utf8(kv.first) || !is_valid_utf8(kv.second)) {
            out.dropped.push_back({kv.first, DropReason::InvalidUtf8});
        } else if (const auto c = classify(kv.first); c.cls == TagClass::Interval) {
            interval.push_back(&kv);
        } else if (!c.listed) {
            unlisted.push_back(&kv);
        } else if (is_exact_state_key(kv.first)) {
            listed.push_back(&kv);
        } else if (kv.first.starts_with(kPluginFactPrefix)) {
            plugin.push_back(&kv);
        } else {
            core_prefix.push_back(&kv);
        }
    }
    // std::map iterates in std::string order, which compares as unsigned char
    // (byte order), so every tier is already in key byte order.
    std::size_t count = 0;
    std::size_t total = 0;
    bool stopped = false;
    DropReason stop_reason = DropReason::CountCap;
    const auto admit = [&](const std::vector<Entry>& from,
                           std::map<std::string, std::string>& into) {
        for (const auto* kv : from) {
            if (!stopped) {
                const std::size_t bytes = kv->first.size() + kv->second.size();
                if (count + 1 > kMaxTags) {
                    stopped = true;
                    stop_reason = DropReason::CountCap;
                } else if (total + bytes > kMaxTotalBytes) {
                    stopped = true;
                    stop_reason = DropReason::TotalCap;
                } else {
                    ++count;
                    total += bytes;
                    into.emplace(kv->first, kv->second);
                    continue;
                }
            }
            out.dropped.push_back({kv->first, stop_reason});
        }
    };
    admit(interval, out.interval);
    admit(listed, out.state);
    admit(core_prefix, out.state);
    admit(plugin, out.state);
    admit(unlisted, out.state);
    return out;
}

} // namespace yuzu::status_tags
