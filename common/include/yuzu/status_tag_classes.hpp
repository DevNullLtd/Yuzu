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
// fails when an agent-core key literal is neither listed exactly nor covered by
// a declared dynamic prefix. A new key is added to this table in the same
// change that emits it.
//
// The tag caps (D1) live here, next to the class table: at most 512 keys, at
// most 64 KiB per key or value, at most 256 KiB of keys and values in total,
// every key and value valid UTF-8. They are the gateway's caps today
// (yuzu_gw_heartbeat_buffer.erl: MAX_STATUS_TAGS, MAX_TAG_ITEM_BYTES,
// MAX_TAG_BYTES_TOTAL). The agent applies them with apply_tag_caps() BEFORE it
// diffs against its base and computes the digest, so the digest covers exactly
// the set that is sent. A value is dropped, never truncated: a truncated value
// would be published as a real one.
//
// Pure: no I/O, no store or wire types, no clock. Allowed under the
// common/include firewall (#2549); shared by the agent (emitter) and the server
// (ADR-0073 D3 checks), so the two cannot disagree about a key's class.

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
inline constexpr std::array<std::string_view, 106> kStateKeys = {
    "yuzu.agent_version",
    "yuzu.arch",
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
    "yuzu.guardian_drain_exceptions",
    "yuzu.guardian_generation",
    "yuzu.guardian_io_arm_disarm_rejected_ceiling",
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
    "yuzu.guardian_retained_tombstones",
    "yuzu.guardian_send_exceptions",
    "yuzu.guardian_send_order_hold_releases",
    "yuzu.guardian_send_orphan_exceptions",
    "yuzu.guardian_send_stalls",
    "yuzu.guardian_sweep_exceptions",
    "yuzu.guardian_tombstones_released_by_reaper",
    "yuzu.guardian_unhealthy_refreshed",
    "yuzu.guardian_unhealthy_suppressed",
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
    "yuzu.spark_mechs",
    "yuzu.spark_queued_dropped",
    "yuzu.spark_running",
    "yuzu.spark_watch_faults",
    "yuzu.sync.installed_software.completeness_unknown_total",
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
///   2. the rest are admitted in key byte order, INTERVAL keys first, until the
///      next one would pass kMaxTags keys or kMaxTotalBytes of keys and values;
///      that key and every key after it are dropped with the reason that
///      stopped admission (count_cap or total_cap).
/// Deterministic: the same input gives the same output, so the digest the
/// agent computes over `state` is reproducible.
[[nodiscard]] inline CappedTags apply_tag_caps(const std::map<std::string, std::string>& tags) {
    CappedTags out;
    std::vector<const std::pair<const std::string, std::string>*> interval;
    std::vector<const std::pair<const std::string, std::string>*> state;
    for (const auto& kv : tags) {
        if (kv.first.size() > kMaxItemBytes) {
            out.dropped.push_back({kv.first, DropReason::KeyOversize});
        } else if (kv.second.size() > kMaxItemBytes) {
            out.dropped.push_back({kv.first, DropReason::ValueOversize});
        } else if (!is_valid_utf8(kv.first) || !is_valid_utf8(kv.second)) {
            out.dropped.push_back({kv.first, DropReason::InvalidUtf8});
        } else if (is_interval(kv.first)) {
            interval.push_back(&kv);
        } else {
            state.push_back(&kv);
        }
    }
    // std::map iterates in std::string order, which compares as unsigned char
    // (byte order), so both vectors are already in key byte order.
    std::size_t count = 0;
    std::size_t total = 0;
    bool stopped = false;
    DropReason stop_reason = DropReason::CountCap;
    const auto admit =
        [&](const std::vector<const std::pair<const std::string, std::string>*>& from,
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
    admit(state, out.state);
    return out;
}

} // namespace yuzu::status_tags
