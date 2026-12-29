/**
 * test_agent_health_store.cpp — Unit tests for AgentHealthStore fleet health aggregation
 *
 * TWO KINDS OF TEST LIVE HERE, AND THE DIFFERENCE MATTERS.
 *
 * 1. `TestAgentHealthStore` (below) is a standalone REPRODUCTION. The real store's upsert()
 *    takes a `google::protobuf::Map`, so the reproduction exists to exercise the
 *    MetricsRegistry output contract without dragging protobuf into every case. It reuses the
 *    SHIPPED helpers (network_perf_rules.hpp, spark_fleet_tags.hpp) rather than re-deriving
 *    their logic, so helper drift IS caught.
 *
 *    But a reproduction can only ever catch MODEL drift, never a COVERAGE gap: delete the
 *    spark rollup from agent_registry.cpp and every mirror-based case here still passes. A
 *    previous version of this file carried a comment asserting the opposite — that the
 *    four-posture bucketing was covered because the mirror had been taught the four postures.
 *    It was not. Overclaiming coverage in a comment is how this branch shipped bugs through
 *    five review rounds; do not do it again.
 *
 * 2. The `[spark][rollup][real]` case at the bottom drives the REAL
 *    `yuzu::server::detail::AgentHealthStore::recompute_metrics` through a real
 *    `protobuf::Map` upsert. That is the only case in this file that would fail if the
 *    shipped rollup were deleted — and it has been verified to do so.
 *    (governance Gate-8 round 7 consistency S-1.)
 *
 * The real store lives in `server/core/src/agent_registry.hpp` (namespace
 * yuzu::server::detail) — NOT inside server.cpp, as this header used to claim.
 */

#include "agent_registry.hpp"     // the REAL AgentHealthStore (detail namespace)
#include "capability_fragments.hpp" // the SHIPPED composed catalogue (plugin_init_failed label bound)
#include "dedup_fleet_tags.hpp"   // #3663: the SHIPPED dedup tag table (no parallel repro)
#include "guardian_health_fleet_tags.hpp" // #5403: the SHIPPED age-table row (no parallel repro)
#include "guardian_fix_fleet_tags.hpp"   // #10159: the SHIPPED fix path rows
#include "network_perf_rules.hpp" // SHIPPED net-fact validators (no parallel repro)
#include "plugin_init_failed_labels.hpp" // SHIPPED catalogue bound + rejected-gauge names
#include "spark_fleet_tags.hpp"   // SHIPPED spark helpers (no parallel repro)
#include "spark_file_verify_fleet_tags.hpp" // #7658: the SHIPPED File verification table
#include "spark_registry_verify_fleet_tags.hpp" // #7658 PR 3: the SHIPPED Registry verification table
#include "echo_corruption_audit.hpp" // #1567 SHIPPED audit gate + tag keys
#include "echo_storage_offline_tag.hpp" // #7290 SHIPPED storage-offline tag + parser

#include <yuzu/metrics.hpp>

#include <google/protobuf/map.h>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <functional>
#include <iterator>
#include <latch>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <format>
#include <vector>

// ── Standalone reproduction of AgentHealthStore ─────────────────────────────

class TestAgentHealthStore {
public:
    void upsert(const std::string& agent_id,
                const std::unordered_map<std::string, std::string>& tags) {
        std::lock_guard lock(mu_);
        auto& snap = snapshots_[agent_id];
        snap.agent_id = agent_id;
        snap.status_tags = tags;
        snap.last_seen = std::chrono::steady_clock::now();
    }

    void remove(const std::string& agent_id) {
        std::lock_guard lock(mu_);
        snapshots_.erase(agent_id);
    }

    void recompute_metrics(yuzu::MetricsRegistry& metrics, std::chrono::seconds staleness) {
        std::lock_guard lock(mu_);
        auto now = std::chrono::steady_clock::now();

        std::erase_if(snapshots_,
                      [&](const auto& pair) { return (now - pair.second.last_seen) > staleness; });

        metrics.clear_gauge_family("yuzu_fleet_agents_by_os");
        metrics.clear_gauge_family("yuzu_fleet_agents_by_arch");
        metrics.clear_gauge_family("yuzu_fleet_agents_by_version");
        metrics.clear_gauge_family("yuzu_fleet_perf_cpu_pct");
        metrics.clear_gauge_family("yuzu_fleet_perf_commit_pct");
        metrics.clear_gauge_family("yuzu_fleet_perf_disk_lat_ms");
        metrics.clear_gauge_family("yuzu_fleet_net_rtt_ms");
        metrics.clear_gauge_family("yuzu_fleet_net_retrans_pct");
        metrics.clear_gauge_family("yuzu_fleet_net_throughput_bps");
        metrics.clear_gauge_family("yuzu_fleet_net_degraded");
        metrics.clear_gauge_family("yuzu_fleet_net_reporting");
        metrics.clear_gauge_family("yuzu_fleet_net_retrans_reporting");

        std::unordered_map<std::string, int> os_counts, arch_counts, version_counts;
        double total_commands = 0.0;
        int healthy_count = 0;
        int dex_observer_disarmed = 0;
        double total_dex_observed = 0.0;
        std::vector<double> perf_cpu, perf_commit, perf_disk_lat;
        // Per-OS net buckets (mirrors AgentRegistry::recompute_metrics — no blend).
        std::unordered_map<std::string, std::vector<double>> net_rtt_os, net_retrans_os,
            net_tput_os;
        std::unordered_map<std::string, int> net_reporting_os, net_degraded_os,
            net_degraded_reporting_os;
        // Mirrors the production retransmit gauge-eligibility gate (Windows rate is
        // unvalidated — #1465 — so withheld from the gauge; Linux is validated).
        auto retrans_gauge_eligible = [](const std::string& os) { return os == "linux"; };
        // Mirrors the production os-label allowlist (agent-controlled yuzu.os →
        // bounded label, anti cardinality-injection).
        auto normalize_os = [](const std::string& os) -> std::string {
            if (os == "windows" || os == "linux" || os == "darwin")
                return os;
            return os.empty() ? "unknown" : "other";
        };

        for (const auto& [id, snap] : snapshots_) {
            ++healthy_count;

            auto get = [&](const std::string& key) -> std::string {
                auto it = snap.status_tags.find(key);
                return it != snap.status_tags.end() ? it->second : "";
            };

            auto os_val = get("yuzu.os");
            if (!os_val.empty())
                os_counts[normalize_os(os_val)]++;

            auto arch_val = get("yuzu.arch");
            if (!arch_val.empty())
                arch_counts[arch_val]++;

            auto ver_val = get("yuzu.agent_version");
            if (!ver_val.empty())
                version_counts[ver_val]++;

            // Mirrors AgentRegistry::recompute_metrics: std::stod does NOT throw on
            // "inf"/"nan", so guard finite + non-negative or one rogue agent poisons the
            // fleet gauge.
            auto add_finite_count = [](double& acc, const std::string& s) {
                try {
                    double v = std::stod(s);
                    if (std::isfinite(v) && v >= 0.0)
                        acc += v;
                } catch (...) {}
            };

            auto cmd_val = get("yuzu.commands_executed");
            if (!cmd_val.empty())
                add_finite_count(total_commands, cmd_val);

            if (get("yuzu.dex_observer_armed") == "0")
                ++dex_observer_disarmed;

            auto dex_val = get("yuzu.dex_observed");
            if (!dex_val.empty())
                add_finite_count(total_dex_observed, dex_val);

            // A4 perf tags — finite, non-negative; percentages clamp at 100,
            // latency rejects above the sanity ceiling (absurd-but-finite).
            auto collect_finite = [&](std::vector<double>& out, const std::string& key,
                                      double clamp_hi, double reject_above) {
                const auto s = get(key);
                if (s.empty())
                    return;
                try {
                    double v = std::stod(s);
                    if (std::isfinite(v) && v >= 0.0 && v <= reject_above)
                        out.push_back(clamp_hi > 0.0 ? (std::min)(v, clamp_hi) : v);
                } catch (...) {}
            };
            collect_finite(perf_cpu, "yuzu.perf_cpu_pct", 100.0, 1.0e6);
            collect_finite(perf_commit, "yuzu.perf_commit_pct", 100.0, 1.0e6);
            collect_finite(perf_disk_lat, "yuzu.perf_disk_lat_ms", 0.0, 1.0e6);

            // Use the SHIPPED validators (network_perf_rules.hpp) — not a
            // hand-rolled parallel copy — so this repro can't drift from
            // production's forged-value posture (full-token parse, locale
            // hardening, ceilings/clamps). Mirrors agent_registry.cpp incl. the
            // UP-9 gate (degraded counted only for metric-reporting devices).
            namespace rules = yuzu::server::detail;
            const std::string net_os = normalize_os(os_val);
            bool net_any = false;
            if (auto v = rules::parse_net_rtt_ms(get(rules::kNetTagRttP50Ms))) {
                net_rtt_os[net_os].push_back(*v);
                net_any = true;
            }
            if (auto v = rules::parse_net_retrans_pct(get(rules::kNetTagRetransPct))) {
                if (retrans_gauge_eligible(net_os))
                    net_retrans_os[net_os].push_back(*v);
                net_any = true;
            }
            if (auto v = rules::parse_net_throughput_bps(get(rules::kNetTagThroughputBps))) {
                net_tput_os[net_os].push_back(*v);
                net_any = true;
            }
            if (net_any) {
                ++net_reporting_os[net_os];
                if (auto d = rules::parse_net_degraded(get(rules::kNetTagDegraded))) {
                    ++net_degraded_reporting_os[net_os];
                    if (*d)
                        ++net_degraded_os[net_os];
                }
            }
        }

        metrics.gauge("yuzu_fleet_agents_healthy").set(static_cast<double>(healthy_count));
        metrics.gauge("yuzu_fleet_agents_dex_observer_disarmed")
            .set(static_cast<double>(dex_observer_disarmed));
        metrics.gauge("yuzu_fleet_dex_observed_total").set(total_dex_observed);

        for (const auto& [os, count] : os_counts)
            metrics.gauge("yuzu_fleet_agents_by_os", {{"os", os}}).set(static_cast<double>(count));

        for (const auto& [arch, count] : arch_counts)
            metrics.gauge("yuzu_fleet_agents_by_arch", {{"arch", arch}})
                .set(static_cast<double>(count));

        for (const auto& [ver, count] : version_counts)
            metrics.gauge("yuzu_fleet_agents_by_version", {{"version", ver}})
                .set(static_cast<double>(count));

        metrics.gauge("yuzu_fleet_commands_executed_total").set(total_commands);

        // A4 fleet perf rollup — mirrors AgentHealthStore::recompute_metrics.
        auto set_stats = [&](const char* family, std::vector<double>& vals) {
            if (vals.empty())
                return;
            std::sort(vals.begin(), vals.end());
            const auto n = vals.size();
            double sum = 0.0;
            for (double v : vals)
                sum += v;
            auto rank = [&](double p) {
                const auto idx =
                    static_cast<std::size_t>(std::ceil(p * static_cast<double>(n)));
                return vals[(std::min)(idx == 0 ? 0 : idx - 1, n - 1)];
            };
            metrics.gauge(family, {{"stat", "avg"}}).set(sum / static_cast<double>(n));
            metrics.gauge(family, {{"stat", "p50"}}).set(rank(0.50));
            metrics.gauge(family, {{"stat", "p90"}}).set(rank(0.90));
            metrics.gauge(family, {{"stat", "max"}}).set(vals.back());
        };
        metrics.gauge("yuzu_fleet_perf_reporting").set(static_cast<double>(perf_cpu.size()));
        set_stats("yuzu_fleet_perf_cpu_pct", perf_cpu);
        set_stats("yuzu_fleet_perf_commit_pct", perf_commit);
        set_stats("yuzu_fleet_perf_disk_lat_ms", perf_disk_lat);

        auto set_stats_os = [&](const char* family, const std::string& os,
                                std::vector<double>& vals) {
            if (vals.empty())
                return;
            std::sort(vals.begin(), vals.end());
            const auto n = vals.size();
            double sum = 0.0;
            for (double v : vals)
                sum += v;
            auto rank = [&](double p) {
                const auto idx = static_cast<std::size_t>(std::ceil(p * static_cast<double>(n)));
                return vals[(std::min)(idx == 0 ? 0 : idx - 1, n - 1)];
            };
            metrics.gauge(family, {{"stat", "avg"}, {"os", os}}).set(sum / static_cast<double>(n));
            metrics.gauge(family, {{"stat", "p50"}, {"os", os}}).set(rank(0.50));
            metrics.gauge(family, {{"stat", "p90"}, {"os", os}}).set(rank(0.90));
            metrics.gauge(family, {{"stat", "max"}, {"os", os}}).set(vals.back());
        };
        for (auto& [os, n] : net_reporting_os)
            metrics.gauge("yuzu_fleet_net_reporting", {{"os", os}}).set(static_cast<double>(n));
        for (auto& [os, vals] : net_retrans_os)
            metrics.gauge("yuzu_fleet_net_retrans_reporting", {{"os", os}})
                .set(static_cast<double>(vals.size()));
        for (auto& [os, n] : net_degraded_reporting_os)
            if (n > 0)
                metrics.gauge("yuzu_fleet_net_degraded", {{"os", os}})
                    .set(static_cast<double>(net_degraded_os[os]));
        for (auto& [os, vals] : net_rtt_os)
            set_stats_os("yuzu_fleet_net_rtt_ms", os, vals);
        for (auto& [os, vals] : net_retrans_os)
            set_stats_os("yuzu_fleet_net_retrans_pct", os, vals);
        for (auto& [os, vals] : net_tput_os)
            set_stats_os("yuzu_fleet_net_throughput_bps", os, vals);
    }

    // Spark rollup MIRROR (gov qe-S1) — the same bucketing + gauge glue as
    // AgentRegistry::recompute_metrics, reusing the SHIPPED spark_fleet_tags.hpp
    // helpers (no parallel repro of the parse logic, per the net precedent above).
    //
    // It mirrors the FOUR-POSTURE split (running / disabled / failed / absent), so MODEL
    // drift between the mirror and the shipped helpers is caught.
    //
    // WHAT IT CANNOT CATCH: a coverage gap. This is a reproduction — deleting the spark
    // rollup from agent_registry.cpp leaves every case that uses it green. The
    // "[spark][rollup][real]" case at the bottom of this file is the one that pins the
    // SHIPPED code. See the file header. (governance Gate-8 round 7 consistency S-1.)
    void recompute_spark(yuzu::MetricsRegistry& metrics) {
        namespace sd = yuzu::server::detail;
        std::lock_guard lock(mu_);
        for (const char* f : {"yuzu_fleet_spark_reporting", "yuzu_fleet_spark_disabled",
                              "yuzu_fleet_spark_failed", "yuzu_fleet_spark_mechanisms",
                              "yuzu_fleet_spark_watch_rejected"})
            metrics.clear_gauge_family(f);
        auto norm_os = [](const std::string& os) -> std::string {
            if (os == "windows" || os == "linux" || os == "darwin")
                return os;
            return os.empty() ? "unknown" : "other";
        };
        std::unordered_map<std::string, int> reporting;
        std::unordered_map<std::string, std::unordered_map<std::string, int>> mechs;
        std::unordered_map<std::string, std::unordered_map<std::string, double>> rejected;
        std::unordered_map<std::string, int> disabled;
        std::unordered_map<std::string, int> failed;
        for (auto& [id, snap] : snapshots_) {
            auto get = [&](const std::string& k) -> std::string {
                auto it = snap.status_tags.find(k);
                return it != snap.status_tags.end() ? it->second : "";
            };
            const std::string os = norm_os(get("yuzu.os"));
            // STRICT: only "1"/"0" mean anything. Garbage is NotReported and contributes
            // to nothing — it must NOT fall into `failed`, the gauge operators alert on.
            const sd::SparkRunState state = sd::parse_spark_running(get(sd::kSparkTagRunning));
            if (state == sd::SparkRunState::NotRunning) {
                // The DISABLED vs FAILED split — a deliberate opt-out must never be
                // confused with an engine that threw at boot. STRICT (Gate-4 UP-3): a
                // non-conforming discriminator is Unknown → neither bucket, mirroring the
                // shipped store so this model does not drift.
                switch (sd::parse_spark_disabled(get(sd::kSparkTagDisabled))) {
                case sd::SparkDisabledState::Disabled:
                    ++disabled[os];
                    break;
                case sd::SparkDisabledState::NotDisabled:
                    ++failed[os];
                    break;
                case sd::SparkDisabledState::Unknown:
                    break;
                }
                continue;
            }
            if (state != sd::SparkRunState::Running)
                continue; // ABSENT / unparseable — contributes to nothing at all
            ++reporting[os];
            for (const auto& tok : sd::spark_mechs_from_csv(get(sd::kSparkTagMechs)))
                ++mechs[os][tok];
            for (const char* m : sd::kSparkMechTokens)
                if (auto v = sd::parse_spark_count(
                        get(sd::spark_type_metric_tag(m, sd::kSparkMetricWatchRejected))))
                    rejected[os][m] += *v;
        }
        for (auto& [os, n] : reporting)
            metrics.gauge("yuzu_fleet_spark_reporting", {{"os", os}}).set(n);
        for (auto& [os, n] : disabled)
            metrics.gauge("yuzu_fleet_spark_disabled", {{"os", os}}).set(n);
        for (auto& [os, n] : failed)
            metrics.gauge("yuzu_fleet_spark_failed", {{"os", os}}).set(n);
        for (auto& [os, mm] : mechs)
            for (auto& [mech, n] : mm)
                metrics.gauge("yuzu_fleet_spark_mechanisms", {{"os", os}, {"mechanism", mech}})
                    .set(n);
        for (auto& [os, mm] : rejected)
            for (auto& [mech, v] : mm)
                metrics.gauge("yuzu_fleet_spark_watch_rejected", {{"os", os}, {"mechanism", mech}})
                    .set(v);
    }

private:
    struct Snapshot {
        std::string agent_id;
        std::unordered_map<std::string, std::string> status_tags;
        std::chrono::steady_clock::time_point last_seen;
    };

    std::mutex mu_;
    std::unordered_map<std::string, Snapshot> snapshots_;
};

// ── Tests ───────────────────────────────────────────────────────────────────

TEST_CASE("AgentHealthStore: upsert stores health data", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.os", "linux"}, {"yuzu.arch", "x86_64"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    REQUIRE(metrics.gauge("yuzu_fleet_agents_healthy").value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "linux"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_arch", {{"arch", "x86_64"}}).value() == 1.0);
}

TEST_CASE("AgentHealthStore: multiple agents aggregate correctly", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.os", "linux"}, {"yuzu.arch", "x86_64"}});
    store.upsert("agent-2", {{"yuzu.os", "windows"}, {"yuzu.arch", "x86_64"}});
    store.upsert("agent-3", {{"yuzu.os", "linux"}, {"yuzu.arch", "aarch64"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    REQUIRE(metrics.gauge("yuzu_fleet_agents_healthy").value() == 3.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "linux"}}).value() == 2.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "windows"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_arch", {{"arch", "x86_64"}}).value() == 2.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_arch", {{"arch", "aarch64"}}).value() == 1.0);
}

TEST_CASE("AgentHealthStore: spark rollup buckets per os and mechanism", "[health_store][spark]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // linux agent: service only, one watch rejection.
    store.upsert("a1", {{"yuzu.os", "linux"},
                        {"yuzu.spark_running", "1"},
                        {"yuzu.spark_mechs", "service"},
                        {"yuzu.spark_service_watch_rejected", "2"}});
    // windows agent: all three mechanisms, quiescent (no counters).
    store.upsert("a2", {{"yuzu.os", "windows"},
                        {"yuzu.spark_running", "1"},
                        {"yuzu.spark_mechs", "file,service,registry"}});
    // ABSENT: no spark tags at all (a pre-rung-1 agent, or one mid-graceful-shutdown) —
    // contributes to NOTHING, not even the disabled bucket.
    store.upsert("a3", {{"yuzu.os", "linux"}});
    store.recompute_spark(metrics);

    CHECK(metrics.gauge("yuzu_fleet_spark_reporting", {{"os", "linux"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_spark_reporting", {{"os", "windows"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_spark_mechanisms", {{"os", "linux"}, {"mechanism", "service"}})
              .value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_spark_mechanisms", {{"os", "windows"}, {"mechanism", "file"}})
              .value() == 1.0);
    CHECK(metrics
              .gauge("yuzu_fleet_spark_watch_rejected", {{"os", "linux"}, {"mechanism", "service"}})
              .value() == 2.0);
}

TEST_CASE("AgentHealthStore: stale entries are pruned", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.os", "linux"}});

    // Sleep long enough to exceed the staleness window
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    store.recompute_metrics(metrics, std::chrono::seconds(0));

    REQUIRE(metrics.gauge("yuzu_fleet_agents_healthy").value() == 0.0);
}

TEST_CASE("AgentHealthStore: remove deletes agent", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.os", "linux"}});
    store.remove("agent-1");
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    REQUIRE(metrics.gauge("yuzu_fleet_agents_healthy").value() == 0.0);
}

TEST_CASE("AgentHealthStore: recompute clears stale label combinations", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.os", "linux"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));
    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "linux"}}).value() == 1.0);

    // Same agent switches OS
    store.upsert("agent-1", {{"yuzu.os", "windows"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "windows"}}).value() == 1.0);

    // The old "linux" label combination must have been cleared
    auto output = metrics.serialize();
    CHECK(output.find("os=\"linux\"") == std::string::npos);
}

TEST_CASE("AgentHealthStore: commands_executed sums across fleet", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.commands_executed", "10"}});
    store.upsert("agent-2", {{"yuzu.commands_executed", "20"}});
    store.upsert("agent-3", {{"yuzu.commands_executed", "30"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    REQUIRE(metrics.gauge("yuzu_fleet_commands_executed_total").value() == 60.0);
}

TEST_CASE("AgentHealthStore: DEX signal observer disarmed count + signals summed",
          "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // Armed Windows agent — must NOT count as disarmed; contributes its signal count.
    store.upsert("win-armed", {{"yuzu.dex_observer_armed", "1"}, {"yuzu.dex_observed", "3"}});
    // Windows agent that FAILED to arm — the fault we want visible; 0 signals.
    store.upsert("win-deaf", {{"yuzu.dex_observer_armed", "0"}, {"yuzu.dex_observed", "0"}});
    // Non-Windows / --dex-disable agent never emits the tag — must NOT count as disarmed.
    store.upsert("lin-1", {{"yuzu.os", "linux"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    // Exactly one genuine arm FAILURE — absent tag and armed=1 are not counted.
    CHECK(metrics.gauge("yuzu_fleet_agents_dex_observer_disarmed").value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_dex_observed_total").value() == 3.0);
}

TEST_CASE("AgentHealthStore: non-finite/garbage signal count does not poison the fleet gauge",
          "[health_store]") {
    // std::stod("inf"/"nan") returns a non-finite value WITHOUT throwing, so a single
    // rogue/buggy agent could push the fleet-wide gauge to +/-Inf or NaN for every
    // operator. The finite+non-negative guard rejects those; well-formed counts still sum.
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("good", {{"yuzu.dex_observed", "5"}, {"yuzu.commands_executed", "10"}});
    store.upsert("inf", {{"yuzu.dex_observed", "inf"}, {"yuzu.commands_executed", "inf"}});
    store.upsert("nan", {{"yuzu.dex_observed", "nan"}});
    store.upsert("neg", {{"yuzu.dex_observed", "-4"}}); // negative count is nonsense
    store.upsert("junk", {{"yuzu.dex_observed", "garbage"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    // Only the well-formed counts survive; the gauges stay finite.
    const double signals = metrics.gauge("yuzu_fleet_dex_observed_total").value();
    const double cmds = metrics.gauge("yuzu_fleet_commands_executed_total").value();
    CHECK(signals == 5.0);
    CHECK(cmds == 10.0);
    CHECK(std::isfinite(signals));
    CHECK(std::isfinite(cmds));
}

TEST_CASE("AgentHealthStore: version breakdown", "[health_store]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("agent-1", {{"yuzu.agent_version", "1.0.0"}});
    store.upsert("agent-2", {{"yuzu.agent_version", "1.0.0"}});
    store.upsert("agent-3", {{"yuzu.agent_version", "1.1.0"}});
    store.upsert("agent-4", {{"yuzu.agent_version", "2.0.0"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    CHECK(metrics.gauge("yuzu_fleet_agents_by_version", {{"version", "1.0.0"}}).value() == 2.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_version", {{"version", "1.1.0"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_agents_by_version", {{"version", "2.0.0"}}).value() == 1.0);
}

// ── A4 fleet perf rollup ─────────────────────────────────────────────────────

TEST_CASE("AgentHealthStore: perf tags aggregate to avg/p50/p90/max + population",
          "[health_store][perf]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // Ten agents with CPU 10..100 — known percentile answers (nearest-rank,
    // floor((n-1)*p): p50 -> index 4 = 50, p90 -> index 8 = 90).
    for (int i = 1; i <= 10; ++i)
        store.upsert("a" + std::to_string(i),
                     {{"yuzu.perf_cpu_pct", std::to_string(i * 10) + ".0"},
                      {"yuzu.perf_commit_pct", "40.0"},
                      {"yuzu.perf_disk_lat_ms", "2.50"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    CHECK(metrics.gauge("yuzu_fleet_perf_reporting").value() == 10.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "avg"}}).value() == 55.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "p50"}}).value() == 50.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "p90"}}).value() == 90.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "max"}}).value() == 100.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_commit_pct", {{"stat", "avg"}}).value() == 40.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_disk_lat_ms", {{"stat", "max"}}).value() == 2.5);
}

TEST_CASE("AgentHealthStore: perf gauges go absent (not zero) when nobody reports",
          "[health_store][perf]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // First cycle: one reporter populates the family.
    store.upsert("w1", {{"yuzu.perf_cpu_pct", "42.0"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));
    REQUIRE(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "avg"}}).value() == 42.0);

    // Second cycle: the agent stops reporting the tag (e.g. --dex-disable or a
    // non-Windows fleet). The family must be CLEARED — a stale 42% or a
    // fabricated 0% would both be lies; only the population gauge reads 0.
    store.upsert("w1", {{"yuzu.os", "windows"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));
    CHECK(metrics.gauge("yuzu_fleet_perf_reporting").value() == 0.0);
    const auto text = metrics.serialize();
    CHECK(text.find("yuzu_fleet_perf_cpu_pct{") == std::string::npos);
}

TEST_CASE("AgentHealthStore: rogue perf values cannot poison fleet percentiles",
          "[health_store][perf]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("good", {{"yuzu.perf_cpu_pct", "50.0"}, {"yuzu.perf_disk_lat_ms", "3.0"}});
    store.upsert("inf", {{"yuzu.perf_cpu_pct", "inf"}, {"yuzu.perf_disk_lat_ms", "nan"}});
    store.upsert("neg", {{"yuzu.perf_cpu_pct", "-5"}});
    store.upsert("junk", {{"yuzu.perf_cpu_pct", "garbage"}});
    // A >100% CPU claim is a lie, not an outlier — clamped to 100, so it can
    // shift max to the clamp but never to an absurd magnitude.
    store.upsert("liar", {{"yuzu.perf_cpu_pct", "9000"}});
    // Latency has NO semantic bound to clamp to — an absurd-but-finite claim
    // (1e308 passes the isfinite check!) is REJECTED above the sanity ceiling,
    // otherwise one agent drags avg/max to nonsense (grill finding 2).
    store.upsert("lat-liar", {{"yuzu.perf_disk_lat_ms", "1e308"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    CHECK(metrics.gauge("yuzu_fleet_perf_reporting").value() == 2.0); // good + liar
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "max"}}).value() == 100.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "avg"}}).value() == 75.0);
    CHECK(std::isfinite(metrics.gauge("yuzu_fleet_perf_disk_lat_ms", {{"stat", "avg"}}).value()));
    CHECK(metrics.gauge("yuzu_fleet_perf_disk_lat_ms", {{"stat", "avg"}}).value() == 3.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_disk_lat_ms", {{"stat", "max"}}).value() == 3.0);
}

TEST_CASE("AgentHealthStore: true nearest-rank percentiles in tiny fleets",
          "[health_store][perf]") {
    // floor((n-1)·p) would return the MIN as p90 for n=2 — the regression the
    // grill caught. True nearest-rank (ceil(p·n)−1) returns the max.
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    store.upsert("a", {{"yuzu.perf_cpu_pct", "10.0"}});
    store.upsert("b", {{"yuzu.perf_cpu_pct", "90.0"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "p50"}}).value() == 10.0);
    CHECK(metrics.gauge("yuzu_fleet_perf_cpu_pct", {{"stat", "p90"}}).value() == 90.0);
}

// ── network fleet rollup (slice 3) ───────────────────────────────────────────

TEST_CASE("AgentHealthStore: network facts aggregate to gauges + degraded count",
          "[health_store][network]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // a/c are Linux (RTT + retransmit + a's degraded); b is Windows (throughput +
    // a retransmit that is WITHHELD from the gauge until validated, #1465). Per-OS,
    // never blended; Windows throughput (a real counter) DOES reach the gauge.
    store.upsert("a", {{"yuzu.net_rtt_p50_ms", "100.0"},
                       {"yuzu.net_retrans_pct", "1.0"},
                       {"yuzu.net_degraded", "1"},
                       {"yuzu.os", "linux"}});
    store.upsert("c", {{"yuzu.net_rtt_p50_ms", "200.0"},
                       {"yuzu.net_retrans_pct", "3.0"},
                       {"yuzu.os", "linux"}});
    store.upsert("b", {{"yuzu.net_throughput_bps", "1000000"},
                       {"yuzu.net_retrans_pct", "250"}, // withheld from the gauge (unvalidated)
                       {"yuzu.os", "windows"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    // Reporting is per-OS (a/c via rtt+retrans; b via throughput).
    CHECK(metrics.gauge("yuzu_fleet_net_reporting", {{"os", "linux"}}).value() == 2.0);
    CHECK(metrics.gauge("yuzu_fleet_net_reporting", {{"os", "windows"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_net_degraded", {{"os", "linux"}}).value() == 1.0); // a
    // Linux retransmit + RTT reach the gauge; Windows throughput reaches it.
    CHECK(metrics.gauge("yuzu_fleet_net_rtt_ms", {{"stat", "max"}, {"os", "linux"}}).value() ==
          200.0);
    CHECK(metrics.gauge("yuzu_fleet_net_retrans_pct", {{"stat", "max"}, {"os", "linux"}}).value() ==
          3.0);
    CHECK(metrics.gauge("yuzu_fleet_net_throughput_bps", {{"stat", "max"}, {"os", "windows"}})
              .value() == 1000000.0);
    // The unvalidated Windows retransmit is WITHHELD — a linux retransmit series
    // exists (format pinned) but NO windows one (it would read artificially healthy).
    const auto text = metrics.serialize();
    CHECK(text.find("yuzu_fleet_net_retrans_pct{stat=\"max\",os=\"linux\"}") != std::string::npos);
    CHECK(text.find("yuzu_fleet_net_retrans_pct{stat=\"max\",os=\"windows\"}") ==
          std::string::npos);
}

TEST_CASE("AgentHealthStore: network gauges go absent (not zero) when nobody reports",
          "[health_store][network]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("a", {{"yuzu.net_rtt_p50_ms", "50.0"}, {"yuzu.os", "linux"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));
    REQUIRE(metrics.gauge("yuzu_fleet_net_rtt_ms", {{"stat", "avg"}, {"os", "linux"}}).value() ==
            50.0);

    // The agent stops reporting network facts — every net family must CLEAR (a
    // stale 50 or a fabricated 0 would both be lies); no per-os series should
    // remain, including the reporting denominator.
    store.upsert("a", {{"yuzu.os", "linux"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));
    const auto text = metrics.serialize();
    CHECK(text.find("yuzu_fleet_net_reporting{") == std::string::npos);
    CHECK(text.find("yuzu_fleet_net_rtt_ms{") == std::string::npos);
}

TEST_CASE("AgentHealthStore: agent-controlled os is allowlisted (anti cardinality-injection)",
          "[health_store][network]") {
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // `yuzu.os` is agent-controlled. A hostile/buggy agent sprays a junk value; it
    // must collapse to "other", never create an attacker-named series (a Prometheus
    // cardinality DoS) — across both yuzu_fleet_agents_by_os and the net families.
    store.upsert("evil", {{"yuzu.os", "pwn-uniquely-named-series"},
                          {"yuzu.net_throughput_bps", "1000"}});
    store.upsert("good", {{"yuzu.os", "linux"}, {"yuzu.net_rtt_p50_ms", "10.0"}});
    store.recompute_metrics(metrics, std::chrono::seconds(60));

    const auto text = metrics.serialize();
    CHECK(text.find("pwn-") == std::string::npos); // the junk value never becomes a label
    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "other"}}).value() == 1.0);  // collapsed
    CHECK(metrics.gauge("yuzu_fleet_agents_by_os", {{"os", "linux"}}).value() == 1.0);  // canonical kept
    CHECK(metrics.gauge("yuzu_fleet_net_reporting", {{"os", "other"}}).value() == 1.0); // net too
}

TEST_CASE("spark rollup: the four postures bucket separately", "[spark][fleet][health]") {
    // Governance Gate-4 consistency C-1. Before this, the disabled/failed bucketing — the
    // whole justification of the round — had ZERO coverage: you could delete that branch
    // from agent_registry.cpp's rollup and every test still passed.
    //
    // The split is what makes a fleet-wide spark BOOT FAILURE visible. Conflate FAILED with
    // DISABLED and a failed fleet looks like a deliberate opt-out; conflate FAILED with
    // ABSENT and it emits nothing at all.
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // RUNNING x2 (windows)
    store.upsert("run1", {{"yuzu.os", "windows"},
                          {"yuzu.spark_running", "1"},
                          {"yuzu.spark_mechs", "file,registry,service"}});
    store.upsert("run2", {{"yuzu.os", "windows"},
                          {"yuzu.spark_running", "1"},
                          {"yuzu.spark_mechs", "file,registry,service"}});
    // DISABLED — a deliberate opt-out. Expected to be non-zero; never alert on it.
    store.upsert("off1", {{"yuzu.os", "windows"},
                          {"yuzu.spark_running", "0"},
                          {"yuzu.spark_disabled", "1"}});
    // FAILED — enabled, but the engine threw at boot. THE gauge operators alert on.
    store.upsert("bad1", {{"yuzu.os", "windows"}, {"yuzu.spark_running", "0"}});
    // ABSENT — no spark tags at all (pre-rung-1 agent, or mid-graceful-shutdown).
    store.upsert("old1", {{"yuzu.os", "windows"}});
    // A CONTAINER: running, but its only mechanism is inert -> empty capability CSV.
    store.upsert("ctr1", {{"yuzu.os", "linux"},
                          {"yuzu.spark_running", "1"},
                          {"yuzu.spark_mechs", ""}});

    store.recompute_spark(metrics);

    // Assert on VALUES, not on serialize() substrings: `find("} 1")` also matches "} 10"
    // and "} 12", so a substring assertion silently passes on a wrong count the moment the
    // fixture grows past 9 agents (governance Gate-8 quality).
    CHECK(metrics.gauge("yuzu_fleet_spark_reporting", {{"os", "windows"}}).value() == 2.0);
    CHECK(metrics.gauge("yuzu_fleet_spark_disabled", {{"os", "windows"}}).value() == 1.0);
    CHECK(metrics.gauge("yuzu_fleet_spark_failed", {{"os", "windows"}}).value() == 1.0);
    // The container reports, but claims no capability: no {os=linux,mechanism=*} series.
    CHECK(metrics.gauge("yuzu_fleet_spark_reporting", {{"os", "linux"}}).value() == 1.0);
    const bool linux_mech_series =
        metrics.serialize().find("yuzu_fleet_spark_mechanisms{os=\"linux\"") != std::string::npos;
    CHECK_FALSE(linux_mech_series);
}

TEST_CASE("spark rollup: a garbage spark_running value must NOT page as FAILED",
          "[spark][fleet][health]") {
    // Governance Gate-4 UP-6 / consistency C-2. The rollup used to bucket `== "1"` as
    // running and ANY other non-empty string as not-running -> with no `spark_disabled` key
    // that landed in yuzu_fleet_spark_failed{os}, the ONE gauge documented "alert on it".
    // So "true", " 1", "01", "2" or "x" from a single buggy or forked agent build could page
    // on-call. It is also a forward-compat trap: a third posture value added in a later rung
    // would make an OLD server alarm the whole fleet during a rolling upgrade.
    TestAgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    store.upsert("g1", {{"yuzu.os", "windows"}, {"yuzu.spark_running", "true"}});
    store.upsert("g2", {{"yuzu.os", "windows"}, {"yuzu.spark_running", " 1"}});
    store.upsert("g3", {{"yuzu.os", "windows"}, {"yuzu.spark_running", "01"}});
    store.upsert("g4", {{"yuzu.os", "windows"}, {"yuzu.spark_running", "2"}});
    store.upsert("g5", {{"yuzu.os", "windows"}, {"yuzu.spark_running", "x"}});
    // ...and one agent that HAS genuinely failed, to prove the gauge still works.
    store.upsert("real", {{"yuzu.os", "windows"}, {"yuzu.spark_running", "0"}});

    store.recompute_spark(metrics);

    // Exactly ONE failure — the real one. The five garbage values contribute NOTHING: not to
    // failed (which would page), not to reporting, not to disabled.
    CHECK(metrics.gauge("yuzu_fleet_spark_failed", {{"os", "windows"}}).value() == 1.0);
    const bool any_reporting =
        metrics.serialize().find("yuzu_fleet_spark_reporting{os=\"windows\"}") !=
        std::string::npos;
    CHECK_FALSE(any_reporting);
}

// ── The REAL rollup ─────────────────────────────────────────────────────────
//
// Everything above this line drives TestAgentHealthStore, a reproduction. This case drives
// the SHIPPED yuzu::server::detail::AgentHealthStore through a real protobuf::Map upsert, so
// it is the only one that fails if the spark bucketing is deleted from agent_registry.cpp.
//
// VERIFIED to fail without the shipped code: commenting out the spark block in
// recompute_metrics turns this red (the reproduction-based cases stay green — which is
// exactly the blind spot this case exists to remove). governance Gate-8 round 7, S-1.
TEST_CASE("REAL AgentHealthStore: the four spark postures reach the shipped gauges",
          "[spark][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // RUNNING — reports spark_running=1 and a capability CSV.
    beat("run-1", {{"yuzu.spark_running", "1"}, {"yuzu.spark_mechs", "file,registry"}});
    beat("run-2", {{"yuzu.spark_running", "1"}, {"yuzu.spark_mechs", "file"}});
    // DISABLED — spark_running=0 AND spark_disabled=1 (operator turned it off).
    beat("dis-1", {{"yuzu.spark_running", "0"}, {"yuzu.spark_disabled", "1"}});
    // FAILED — spark_running=0 with NO spark_disabled (boot-time instantiation threw).
    beat("fail-1", {{"yuzu.spark_running", "0"}});
    // ABSENT — no spark keys at all (a pre-rung-1 agent, or one shutting down). Must land in
    // NO bucket: absent-not-zero.
    beat("absent-1", {});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    auto val = [&](const std::string& series) -> double {
        const auto pos = out.find(series);
        REQUIRE(pos != std::string::npos);
        return std::stod(out.substr(pos + series.size()));
    };

    // The bucketing this round exists to add. Deleting it from agent_registry.cpp makes
    // these three lines fail — which no mirror-based case in this file can do.
    CHECK(val("yuzu_fleet_spark_reporting{os=\"linux\"} ") == 2.0); // RUNNING only
    CHECK(val("yuzu_fleet_spark_disabled{os=\"linux\"} ") == 1.0);
    CHECK(val("yuzu_fleet_spark_failed{os=\"linux\"} ") == 1.0);

    // Capability CSV fans out per mechanism, and only from RUNNING agents.
    // Label order is the gauge's own ({os}, then {mechanism}) — asserted against the shipped
    // serialization, not a guess. (My first draft guessed the reverse order and this test
    // caught it, which is the point of driving the real store.)
    CHECK(val("yuzu_fleet_spark_mechanisms{os=\"linux\",mechanism=\"file\"} ") == 2.0);
    CHECK(val("yuzu_fleet_spark_mechanisms{os=\"linux\",mechanism=\"registry\"} ") == 1.0);

    // ABSENT is not a zero: the absent agent must not appear in any spark bucket, and a
    // never-seen OS must not be seeded at 0 (the absent-not-zero convention).
    CHECK(out.find("yuzu_fleet_spark_reporting{os=\"windows\"}") == std::string::npos);
    CHECK(out.find("yuzu_fleet_spark_failed{os=\"windows\"}") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: a garbage spark_disabled value pages on neither bucket",
          "[spark][rollup][real]") {
    // Governance Gate-4 UP-3. spark_running parses NotRunning (strict "0"), but the DISABLED
    // vs FAILED discriminator used to be a bare `spark_disabled == "1" ? disabled : failed`,
    // so an opted-out agent whose forked build emits `spark_disabled="01"`/`"true"` was bucketed
    // FAILED, the gauge YuzuSparkBootFailed alerts on. parse_spark_disabled now treats any non-
    // conforming discriminator as Unknown → NEITHER bucket. Driven through the SHIPPED store.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "windows";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // Five opted-out agents with a NON-conforming disabled value — must count in neither bucket.
    beat("g1", {{"yuzu.spark_running", "0"}, {"yuzu.spark_disabled", "01"}});
    beat("g2", {{"yuzu.spark_running", "0"}, {"yuzu.spark_disabled", "true"}});
    beat("g3", {{"yuzu.spark_running", "0"}, {"yuzu.spark_disabled", " 1"}});
    beat("g4", {{"yuzu.spark_running", "0"}, {"yuzu.spark_disabled", "2"}});
    beat("g5", {{"yuzu.spark_running", "0"}, {"yuzu.spark_disabled", "yes"}});
    // ...and one genuinely failed agent (no disabled key), to prove the gauge still works.
    beat("real", {{"yuzu.spark_running", "0"}});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    auto val = [&](const std::string& series) -> double {
        const auto pos = out.find(series);
        REQUIRE(pos != std::string::npos);
        return std::stod(out.substr(pos + series.size()));
    };

    // Exactly ONE failure — the real one. The five garbage discriminators page on NOTHING.
    CHECK(val("yuzu_fleet_spark_failed{os=\"windows\"} ") == 1.0);
    CHECK(out.find("yuzu_fleet_spark_disabled{os=\"windows\"}") == std::string::npos);
}

// F7 (#2298 rung 2): the yuzu_fleet_spark_unsupported gauge, driven through the REAL
// shipped AgentHealthStore (not the TestAgentHealthStore reproduction above), so this
// case would fail if the 4th-token parse/accumulate/publish were deleted from
// agent_registry.cpp - the exact coverage gap this file's header warns a mirror-based
// case cannot catch.
TEST_CASE("REAL AgentHealthStore: yuzu_fleet_spark_unsupported sums across agents and "
          "goes absent after staleness",
          "[spark][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        tags["yuzu.spark_running"] = "1";
        tags["yuzu.spark_mechs"] = "file,registry";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // Two agents, both reporting File as unsupported - the fleet gauge is their SUM,
    // not either one alone.
    beat("a1", {{"yuzu.spark_file_unsupported", "1"}});
    beat("a2", {{"yuzu.spark_file_unsupported", "2"}, {"yuzu.spark_registry_unsupported", "5"}});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    std::string out = metrics.serialize();

    auto val = [&](const std::string& series) -> double {
        const auto pos = out.find(series);
        REQUIRE(pos != std::string::npos);
        return std::stod(out.substr(pos + series.size()));
    };
    CHECK(val("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"file\"} ") == 3.0);
    CHECK(val("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"registry\"} ") == 5.0);
    // A mechanism nobody reported must not be seeded at 0 (absent-not-zero, same
    // convention as every other spark gauge in this file).
    CHECK(out.find("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"service\"}") ==
          std::string::npos);

    // CURRENT gauge, not cumulative: a2 dropping to 0 must bring the fleet sum down to
    // exactly a1's contribution, never stay latched at the old total. Governance
    // finding (consistency-auditor C2, F7/#2298): production's sparse-emit contract
    // OMITS the key at zero-count (guardian_unsupported_heartbeat.hpp), it never
    // sends an explicit "0" - so this drives the shrink the same way, via an empty
    // kv (upsert() REPLACES the whole per-agent tag snapshot, never merges), rather
    // than an explicit "0" tag production never actually emits. This also drops a2's
    // registry=5 report, not just file - a2 was registry's ONLY reporter.
    beat("a2", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(val("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"file\"} ") == 1.0);
    // Registry now has no reporter at all - fully ABSENT, not a present 0 (the
    // series line does not exist; find() must fail). Contrast with the explicit-"0"
    // case immediately below.
    CHECK(out.find("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"registry\"}") ==
          std::string::npos);

    // A THIRD agent, sent an explicit "0" for registry, keeps this integration path
    // exercising parse_spark_count's explicit-zero branch too (governance finding,
    // F7/#2298 Gate 8: fixing the shrink above to use omission silently dropped this
    // file's only integration-level coverage of that branch - the raw parser's
    // unit-level "0" case is separately covered in test_spark_fleet_tags.cpp, but a
    // real explicit "0" arriving through the real AgentHealthStore was untested
    // anywhere after that fix). This also proves explicit-zero and omission are NOT
    // the same wire shape even though they parse to the same value: an explicit "0"
    // creates a PRESENT series reading 0 (parse_spark_count succeeds and the map
    // entry is created), where the full omission just above left the series fully
    // ABSENT - the exact absent-not-zero distinction this file's other rollups
    // already rely on.
    beat("a3", {{"yuzu.spark_registry_unsupported", "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(val("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"file\"} ") == 1.0);
    CHECK(val("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"registry\"} ") == 0.0);

    // Staleness: an agent that stops reporting entirely (aged past the window) must
    // vanish from the fleet sum, same absent-not-zero contract the other rollups here
    // already have tests for. A short sleep first (matching this file's other
    // staleness case) makes the strict "(now - last_seen) > staleness" comparison
    // unambiguous rather than relying on sub-millisecond clock resolution alone.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0}); // everything now "stale"
    out = metrics.serialize();
    CHECK(out.find("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"file\"}") ==
          std::string::npos);
}

// Governance finding (consistency-auditor C1 / architect, F7 #2298): the reader loop
// in agent_registry.cpp used to index kSparkMetricTokens by bare literal (0/1/2/3),
// bound to its declared order only by a comment. A future reorder would still
// compile (the writer composes keys by NAME) but silently misattribute one health
// signal's fleet sum into another gauge family - e.g. quarantined counts reported
// under watch_rejected, corrupting the family backing the CRITICAL
// YuzuSparkMechanismQuarantined alert. Fixed with named indices + static_asserts in
// spark_fleet_tags.hpp; this test is the regression proof - all four metrics set to
// DISTINCT non-zero values on one mechanism, each asserted to land in its own gauge,
// none of the others.
TEST_CASE("REAL AgentHealthStore: the four per-mechanism spark metrics never "
          "cross-attribute",
          "[spark][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.spark_running"] = "1";
    tags["yuzu.spark_mechs"] = "service";
    tags["yuzu.spark_service_watch_rejected"] = "11";
    tags["yuzu.spark_service_quarantined"] = "22";
    tags["yuzu.spark_service_slow_op"] = "33";
    tags["yuzu.spark_service_unsupported"] = "44";
    store.upsert("a1", tags);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    auto val = [&](const std::string& series) -> double {
        const auto pos = out.find(series);
        REQUIRE(pos != std::string::npos);
        return std::stod(out.substr(pos + series.size()));
    };
    CHECK(val("yuzu_fleet_spark_watch_rejected{os=\"linux\",mechanism=\"service\"} ") == 11.0);
    CHECK(val("yuzu_fleet_spark_quarantined{os=\"linux\",mechanism=\"service\"} ") == 22.0);
    CHECK(val("yuzu_fleet_spark_slow_op{os=\"linux\",mechanism=\"service\"} ") == 33.0);
    CHECK(val("yuzu_fleet_spark_unsupported{os=\"linux\",mechanism=\"service\"} ") == 44.0);
}

// ── Guardian durable lifecycle-journal fleet rollup (#2298 gate 3) ────────────
//
// Driven through the REAL AgentHealthStore, never the reproduction at the top of this
// file: a mirror-based case here would still pass with the rollup deleted from
// agent_registry.cpp, which is the coverage gap this file's header records.
//
// The gauges are UNLABELLED, so a series lookup must anchor to the start of a line -
// "yuzu_fleet_guardian_journal_bytes " also matches the "# HELP yuzu_fleet_..." line,
// and parsing a number off THAT throws. The labelled spark cases above are immune only
// because their `{os="..."}` fragment never appears in a HELP line.

namespace {

/// Value of an unlabelled fleet series, anchored to line start (see note above).
double unlabelled_series(const std::string& out, const std::string& name) {
    const auto pos = out.find("\n" + name + " ");
    REQUIRE(pos != std::string::npos);
    return std::stod(out.substr(pos + 1 + name.size()));
}

/// True if the series has a SAMPLE line. A described-but-empty family still emits its
/// "# HELP"/"# TYPE" lines, so a bare find(name) would report a cleared family as present.
bool has_unlabelled_series(const std::string& out, const std::string& name) {
    return out.find("\n" + name + " ") != std::string::npos;
}

} // namespace

TEST_CASE("REAL AgentHealthStore: guardian journal tags sum into unlabelled fleet gauges",
          "[guardian][journal][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "windows";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // Two agents whose journals have something to report...
    beat("j1", {{"yuzu.guardian_journal_stage_dropped", "1"},
                {"yuzu.guardian_journal_batches_written", "10"},
                {"yuzu.guardian_journal_evicted_no_send_evidence", "2"},
                {"yuzu.guardian_journal_bytes", "4096"},
                {"yuzu.guardian_send_order_hold_releases", "2"}});
    beat("j2", {{"yuzu.guardian_journal_stage_dropped", "4"},
                {"yuzu.guardian_journal_batches_written", "20"},
                {"yuzu.guardian_journal_bytes", "8192"},
                {"yuzu.guardian_send_order_hold_releases", "3"}});
    // ...and one whose journal is quiescent or inert (prefer_spark off): the writer is
    // sparse, so it ships NO journal tag. It must contribute nothing - not a 0 that
    // drags a family into existence.
    beat("quiet", {});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    // Fleet sums, unlabelled. Deleting the rollup from agent_registry.cpp fails these.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_stage_dropped") == 5.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_batches_written") == 30.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_bytes") == 12288.0);
    // #3972: the order-hold release counter is a table row like the rest (no _journal_ infix).
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_send_order_hold_releases") == 5.0);
    // Only one agent reported the integrity-gap counter - it still publishes, at ITS value.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_evicted_no_send_evidence") == 2.0);

    // A signal NOBODY reported stays absent. This is the whole point: a fabricated 0 on
    // a loss counter reads as "checked, nothing lost" when nothing was ever checked.
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_write_failures"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_quarantined"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_maint_exceptions"));

    // No agent-controlled label anywhere in this family (it is flat by design), so the
    // fleet cardinality is exactly one series per reported signal.
    CHECK(out.find("yuzu_fleet_guardian_journal_stage_dropped{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: journal AGE tags roll up as MAX (worst endpoint), never SUM",
          "[guardian][journal][rollup][real]") {
    // The age family (item 6 + #2364) is the first non-SUM fleet rollup: a SUM of ages
    // is meaningless (two 30 s-stale agents are not one 60 s-stale agent), and the
    // fleet question is "how bad is the WORST endpoint". Deleting the MAX block from
    // agent_registry.cpp fails these.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    beat("a1", {{"yuzu.guardian_journal_page_stale_seconds", "30"},
                {"yuzu.guardian_journal_prune_stale_seconds", "100"}});
    beat("a2", {{"yuzu.guardian_journal_page_stale_seconds", "200"},
                {"yuzu.guardian_journal_prune_stale_seconds", "50"},
                {"yuzu.guardian_journal_headroom_blocked_seconds", "700000"}});
    beat("quiet", {}); // dormant (prefer_spark off): ships no age tag, contends for no MAX

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    // MAX per signal, independently - NOT 230/150 (the SUM), and not one agent owning both.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_page_stale_seconds_max") == 200.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_prune_stale_seconds_max") == 100.0);
    // A single reporter owns its MAX (the sparse blocked gauge, near its 7-day threshold).
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_headroom_blocked_seconds_max") ==
          700000.0);
    // Flat family: no labels.
    CHECK(out.find("yuzu_fleet_guardian_journal_page_stale_seconds_max{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: age gauges publish an explicit 0, reject forged values, "
          "stay absent unreported",
          "[guardian][journal][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // A live fresh fleet: the writer emits the staleness pair INCLUDING 0, so the fleet
    // MAX publishes AT 0 - "every worker alive and fresh" is a real measurement, distinct
    // from the dormant fleet where the family is absent.
    beat("fresh", {{"yuzu.guardian_journal_page_stale_seconds", "0"},
                   {"yuzu.guardian_journal_prune_stale_seconds", "0"}});
    // A forged age above the plausibility ceiling is REJECTED (counted), never clamped -
    // one rogue agent must not own the fleet MAX forever.
    beat("rogue", {{"yuzu.guardian_journal_headroom_blocked_seconds", "9999999999"}});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_page_stale_seconds_max") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_prune_stale_seconds_max") == 0.0);
    // The rogue value was rejected: the blocked gauge stays ABSENT and the rejection is
    // visible on the family's existing meta-signal.
    CHECK_FALSE(
        has_unlabelled_series(out, "yuzu_fleet_guardian_journal_headroom_blocked_seconds_max"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_tag_rejected") == 1.0);
}

TEST_CASE("REAL AgentHealthStore: a stale agent's age reading leaves the fleet MAX",
          "[guardian][journal][rollup][real]") {
    // The MAX sibling of the counter family's staleness-eviction test below: the
    // staleness prune runs before accumulation, so an aged-out agent's staleness
    // reading drops out of the MAX on the next sweep. For MAX this is double-edged and
    // deliberate (governance UP-11/UP-12): eviction can only LOWER the max - the
    // honest reading, since a silent agent's age is unknowable - but it also means the
    // worst endpoint leaving the reporting population resolves the fleet signal
    // without the endpoint healing. Driven with a zero window for determinism.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_journal_page_stale_seconds"] = "900";
    store.upsert("doomed", tags);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(),
                              "yuzu_fleet_guardian_journal_page_stale_seconds_max") == 900.0);

    store.recompute_metrics(metrics, std::chrono::seconds{0});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(),
                                      "yuzu_fleet_guardian_journal_page_stale_seconds_max"));
}

TEST_CASE("REAL AgentHealthStore: guardian journal gauges go absent (not zero) when nobody reports",
          "[guardian][journal][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> reporting;
    reporting["yuzu.os"] = "linux";
    reporting["yuzu.guardian_journal_write_failures"] = "7";
    store.upsert("j1", reporting);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(), "yuzu_fleet_guardian_journal_write_failures") ==
            7.0);

    // The journal recovers (or the agent is downgraded / prefer_spark turned off), so the
    // sparse writer stops emitting the tag. A stale 7 and a fabricated 0 are BOTH lies -
    // the family must clear. The 0 is the more dangerous of the two: it is the reading an
    // operator would accept as evidence the journal was checked and found clean.
    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "linux";
    store.upsert("j1", quiet);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_write_failures"));
    // Nothing else in the family was conjured either.
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_batches_written"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_pending"));
}

TEST_CASE("REAL AgentHealthStore: a rogue agent cannot poison a guardian journal fleet gauge",
          "[guardian][journal][rollup][real]") {
    // The tag values are fully agent-controlled. std::stod (the idiom the older tag
    // families use) accepts "inf"/"nan" WITHOUT throwing, and a near-UINT64_MAX value
    // would annihilate every honest agent's contribution in the double-precision sum
    // (1.8e19 + 1 == 1.8e19). parse_guardian_journal_count rejects all of it as "did not
    // report". Driven through the SHIPPED store so the wiring, not just the parser, is
    // covered.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id, const std::string& value) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        tags["yuzu.guardian_journal_stage_dropped"] = value;
        store.upsert(id, tags);
    };

    beat("honest", "5");
    beat("inf", "inf");
    beat("nan", "nan");
    beat("neg", "-1");
    beat("frac", "1.5");
    beat("junk", "garbage");
    beat("huge", "18446744073709551615"); // UINT64_MAX
    beat("over", "1000000001");           // one past the implausibility ceiling
    beat("long", std::string(4096, '9'));

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    const double sum = unlabelled_series(out, "yuzu_fleet_guardian_journal_stage_dropped");
    CHECK(sum == 5.0); // only the honest agent contributed
    CHECK(std::isfinite(sum));
}

TEST_CASE("REAL AgentHealthStore: guardian journal meta-signals publish even at zero",
          "[guardian][journal][rollup][real]") {
    // The 22 counters are absent-not-zero; these two are the OPPOSITE and deliberately
    // so. They are server-owned counts that always have a true value, so publishing 0
    // is a measurement ("nothing is reporting") rather than a fabricated zero. Without
    // them, a dark telemetry pipeline is indistinguishable from a healthy quiet fleet
    // (governance Gate-4 UP-9 / Gate-6 sre).
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "linux";
    store.upsert("no-journal", quiet);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_reporting") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_tag_rejected") == 0.0);
    // ...while the counters themselves stay absent, as before.
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_batches_written"));
}

TEST_CASE("REAL AgentHealthStore: guardian journal reporting counts agents, not tags",
          "[guardian][journal][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // Two reporters (one with four tags, one with one) and two non-reporters.
    beat("j1", {{"yuzu.guardian_journal_batches_written", "10"},
                {"yuzu.guardian_journal_pruned", "3"},
                {"yuzu.guardian_journal_pages", "7"},
                {"yuzu.guardian_journal_bytes", "2048"}});
    beat("j2", {{"yuzu.guardian_journal_batches_written", "5"}});
    beat("quiet-1", {});
    beat("quiet-2", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    // AGENTS, not tags: j1's four tags count once.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_reporting") == 2.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_batches_written") == 15.0);
}

TEST_CASE("REAL AgentHealthStore: a rejected journal tag is counted, not silently dropped",
          "[guardian][journal][rollup][real]") {
    // Gate-5 CH-6 / Gate-4 UP-16. A value that fails the forged-value parse used to
    // vanish without trace: if the rejecting agent was the ONLY reporter, its family
    // went absent, and absent reads as "checked, nothing lost". Now the drop is
    // counted, so an operator can tell "nothing to report" from "something unreadable".
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "linux";
    rogue["yuzu.guardian_journal_evicted_no_send_evidence"] = "1000000001"; // past the ceiling
    rogue["yuzu.guardian_journal_stage_dropped"] = "garbage";
    store.upsert("rogue", rogue);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_tag_rejected") == 2.0);
    // The families stay ABSENT (the values were never admitted) - but the rejection
    // counter is what stops that absence being misread as health.
    CHECK_FALSE(
        has_unlabelled_series(out, "yuzu_fleet_guardian_journal_evicted_no_send_evidence"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_stage_dropped"));
    // The agent reported nothing PARSEABLE, so it is not in the coverage denominator.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_reporting") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: an explicit journal zero publishes as zero",
          "[guardian][journal][rollup][real]") {
    // The `reported` flag is tracked separately from the sum precisely so this case
    // stays honest: the real writer is sparse and never emits "0", but a non-conforming
    // or forked agent build can. An explicit "0" IS a report of zero, so it publishes
    // as 0 rather than being suppressed into absence (which would misreport a
    // reporting fleet as silent). Documented divergence, now covered.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_journal_stage_dropped"] = "0";
    store.upsert("nonconforming", tags);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_stage_dropped") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_reporting") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_tag_rejected") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: a stale agent's journal counters leave the fleet sum",
          "[guardian][journal][rollup][real]") {
    // The staleness prune runs BEFORE the accumulation loop, so an aged-out agent's
    // counters silently drop out of the sum - which is the mechanism behind the whole
    // absent-not-zero story and was previously untested here (and is still untested for
    // the sibling spark rollup). Driven with a zero staleness window so the prune is
    // deterministic rather than timing-dependent.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_journal_evicted_no_send_evidence"] = "9";
    store.upsert("doomed", tags);

    // Generous window: the agent is fresh, so it counts.
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(),
                              "yuzu_fleet_guardian_journal_evicted_no_send_evidence") == 9.0);

    // Zero window: every snapshot is stale, so the agent is pruned before accumulation.
    // Its integrity counter vanishes from the fleet view even though the loss it
    // recorded really happened - the alert-resolves-without-the-gap-healing case.
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    const std::string out = metrics.serialize();
    CHECK_FALSE(
        has_unlabelled_series(out, "yuzu_fleet_guardian_journal_evicted_no_send_evidence"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_reporting") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: one agent mixing parseable and rejected journal tags",
          "[guardian][journal][rollup][real]") {
    // Gate-3 re-run (quality-engineer): every prior case gave an agent EITHER good tags
    // or bad ones, so the interaction of the two meta-signals on a SINGLE agent was
    // untested - and they are computed from the same loop pass. Also covers the
    // over-long token through the STORE (previously parser-level only): the 10-digit
    // length gate runs before the plausibility ceiling, so an 11-digit value is refused
    // unread rather than by the ceiling.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_journal_batches_written"] = "40";       // parseable
    tags["yuzu.guardian_journal_pruned"] = "9";                 // parseable
    tags["yuzu.guardian_journal_stage_dropped"] = "999999999999"; // 12 digits: length gate
    tags["yuzu.guardian_journal_write_failures"] = "1000000001";  // 10 digits: ceiling
    tags["yuzu.guardian_journal_pages"] = "not-a-number";         // malformed
    store.upsert("mixed", tags);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    // The parseable half lands in its own gauges...
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_batches_written") == 40.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_pruned") == 9.0);
    // ...the rejected half leaves its families ABSENT and is counted instead.
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_stage_dropped"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_write_failures"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_journal_pages"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_tag_rejected") == 3.0);
    // One agent, and it DID report something parseable, so it counts once toward
    // coverage even though three of its five journal tags were refused.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_journal_reporting") == 1.0);
}

// ── Guardian arm-ledger + io-ceiling rollup (rung 9c PR-3) ─────────────────────────
// Same coverage shape as the journal family above (SUM rollup, absent-not-zero), plus
// a case specific to the arm gauges: a non-spark agent NEVER emits the pair at all
// (Check A - see guardian_arm_heartbeat.hpp), so it must contribute nothing, same as
// journal's "quiescent" case but for a structurally different reason.

TEST_CASE("REAL AgentHealthStore: guardian arm tags sum into unlabelled fleet gauges",
          "[guardian][arm][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // Two spark-live agents, each reporting a real snapshot...
    beat("a1", {{"yuzu.guardian_arm_pending", "2"}, {"yuzu.guardian_arm_failed", "1"}});
    beat("a2", {{"yuzu.guardian_arm_pending", "3"}, {"yuzu.guardian_arm_failed", "0"}});
    // ...and one non-spark agent (prefer_spark_ off): the writer's Check A gate means it
    // NEVER emits this pair at all - not a zero, an absence.
    beat("legacy", {});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    // SUM of CURRENT values, not MAX and not a delta accumulation.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_pending") == 5.0);
    // a2's explicit "0" still counts (present, not absent) - SUM correctly includes it.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_failed") == 1.0);
    // No agent-controlled label anywhere in this family.
    CHECK(out.find("yuzu_fleet_guardian_arm_pending{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: guardian arm gauges go absent (not zero) on a "
          "fleet with nobody running spark",
          "[guardian][arm][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // Every agent is prefer_spark_=false: none of them ever emits the pair.
    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    store.upsert("legacy1", tags);
    store.upsert("legacy2", tags);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_arm_pending"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_arm_failed"));
    // The reporting meta still publishes, honestly, at 0 - distinguishing "checked, no
    // spark fleet-wide" from "telemetry path dark" is left to a cross-check against
    // yuzu_fleet_spark_reporting, per this gauge's own HELP text.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_reporting") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: an explicit arm-gauge zero publishes as zero, not "
          "absent",
          "[guardian][arm][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_arm_pending"] = "0";
    tags["yuzu.guardian_arm_failed"] = "0";
    store.upsert("clean", tags);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_pending") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_failed") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_reporting") == 1.0);
}

TEST_CASE("REAL AgentHealthStore: a rogue agent cannot poison a guardian arm fleet "
          "gauge",
          "[guardian][arm][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> honest;
    honest["yuzu.os"] = "linux";
    honest["yuzu.guardian_arm_pending"] = "4";
    store.upsert("honest", honest);

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "linux";
    rogue["yuzu.guardian_arm_pending"] = "99999999999999999999"; // far above the ceiling
    store.upsert("rogue", rogue);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    // The rogue value is rejected, not clamped - the honest agent's 4 survives intact.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_pending") == 4.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_tag_rejected") == 1.0);
}

TEST_CASE("REAL AgentHealthStore: guardian io-ceiling counter sums into an "
          "unlabelled fleet gauge, absent when nobody has ever hit it",
          "[guardian][io][ceiling][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> a1;
    a1["yuzu.os"] = "linux";
    a1["yuzu.guardian_io_arm_disarm_rejected_ceiling"] = "2";
    store.upsert("a1", a1);
    google::protobuf::Map<std::string, std::string> a2;
    a2["yuzu.os"] = "linux";
    a2["yuzu.guardian_io_arm_disarm_rejected_ceiling"] = "3";
    store.upsert("a2", a2);
    // A third agent has never hit the ceiling - sparse writer, no tag at all.
    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "linux";
    store.upsert("quiet", quiet);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_arm_disarm_rejected_ceiling") == 5.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_ceiling_reporting") == 2.0);

    // Now nobody reports it (quiescent fleet) - must go fully ABSENT, never a stale 5
    // or a fabricated 0.
    store.upsert("a1", quiet);
    store.upsert("a2", quiet);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out2 = metrics.serialize();
    CHECK_FALSE(
        has_unlabelled_series(out2, "yuzu_fleet_guardian_io_arm_disarm_rejected_ceiling"));
    CHECK(unlabelled_series(out2, "yuzu_fleet_guardian_io_ceiling_reporting") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: a rogue agent cannot poison the guardian io-ceiling "
          "fleet gauge",
          "[guardian][io][ceiling][rollup][real]") {
    // Governance Gate 4/5 fix: the io-ceiling family had this rogue-value test at the
    // parse-function level (test_guardian_arm_fleet_tags.cpp) but no end-to-end
    // AgentHealthStore-level integration test proving the wiring, unlike its 3 sibling
    // families (journal/health/arm) which each carry one - mirrors
    // "a rogue agent cannot poison a guardian arm fleet gauge" above.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> honest;
    honest["yuzu.os"] = "linux";
    honest["yuzu.guardian_io_arm_disarm_rejected_ceiling"] = "7";
    store.upsert("honest", honest);

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "linux";
    rogue["yuzu.guardian_io_arm_disarm_rejected_ceiling"] = "99999999999999999999"; // far above 1e9
    store.upsert("rogue", rogue);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    // The rogue value is rejected, not clamped - the honest agent's 7 survives intact.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_arm_disarm_rejected_ceiling") == 7.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_ceiling_tag_rejected") == 1.0);
    // The rogue agent's malformed tag does not count it as a reporting endpoint.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_ceiling_reporting") == 1.0);
}

TEST_CASE("REAL AgentHealthStore: a capacity-refusal tag alone rolls up, and a forged "
          "value is rejected",
          "[guardian][io][ceiling][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> honest;
    honest["yuzu.os"] = "linux";
    honest["yuzu.guardian_io_file_disarm_rejected_capacity"] = "4";
    store.upsert("honest", honest);

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "linux";
    rogue["yuzu.guardian_io_file_disarm_rejected_capacity"] = "99999999999999999999";
    store.upsert("rogue", rogue);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_file_disarm_rejected_capacity") == 4.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_ceiling_reporting") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_io_ceiling_tag_rejected") == 1.0);
    CHECK_FALSE(
        has_unlabelled_series(out, "yuzu_fleet_guardian_io_arm_disarm_rejected_ceiling"));
}

TEST_CASE("REAL AgentHealthStore: a torn arm-gauge pair (one key present, its "
          "partner missing) reads each gauge independently - absent stays absent, "
          "present stays present, the reporting count still fires",
          "[guardian][arm][rollup][real]") {
    // Governance Gate 4/5 (UP-4/CH-2): arm_pending and arm_failed are parsed as two
    // fully independent keys - a normal writer always sets both back-to-back with no
    // yield point in between, so this state is reachable only via a non-conforming or
    // compromised agent, or an exceedingly rare partial-write. This test pins the
    // CURRENT, documented behavior (each gauge reads independently; reporting fires on
    // ANY key present) as a known, low-severity, accepted shape - not a regression to
    // catch, a contract to keep from silently changing.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> torn;
    torn["yuzu.os"] = "linux";
    torn["yuzu.guardian_arm_pending"] = "1"; // arm_failed deliberately absent from this heartbeat
    store.upsert("torn", torn);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_pending") == 1.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_arm_failed"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_reporting") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_arm_tag_rejected") == 0.0);
}

// ── Guardian baseline-persistence rollup (#5605) ───────────────────────────────────
// Three SUM gauges (unpersisted / rebaselined_at_boot / persist_failures), each absent-not-zero,
// plus _reporting (keyed on the unpersisted tag ONLY) and _tag_rejected, both published every
// sweep including 0.

TEST_CASE("REAL AgentHealthStore: guardian baseline tags sum into unlabelled fleet gauges and "
          "_reporting counts only agents that carried the unpersisted tag",
          "[guardian][baseline][fleet][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    beat("s1", {{"yuzu.guardian_baseline_unpersisted", "2"}});
    beat("s2", {{"yuzu.guardian_baseline_unpersisted", "3"},
                {"yuzu.guardian_baseline_rebaselined_at_boot", "1"}});
    // A legacy agent (prefer_spark off) emits only the cumulative counter: it feeds that gauge
    // but must NOT count toward _reporting, the denominator of the unpersisted gauge.
    beat("legacy", {{"yuzu.guardian_baseline_persist_failures", "4"}});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_unpersisted") == 5.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_rebaselined_at_boot") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_persist_failures") == 4.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 2.0); // not 3
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 0.0);
    // No agent-controlled label anywhere in this family.
    CHECK(out.find("yuzu_fleet_guardian_baseline_unpersisted{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: a malformed baseline tag is counted as rejected and excluded "
          "from its sum",
          "[guardian][baseline][fleet][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> honest;
    honest["yuzu.os"] = "linux";
    honest["yuzu.guardian_baseline_unpersisted"] = "4";
    store.upsert("honest", honest);

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "linux";
    rogue["yuzu.guardian_baseline_unpersisted"] = "abc";
    store.upsert("rogue", rogue);

    google::protobuf::Map<std::string, std::string> huge;
    huge["yuzu.os"] = "linux";
    huge["yuzu.guardian_baseline_persist_failures"] = "1000000001"; // above the 1e9 ceiling
    store.upsert("huge", huge);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    // Rejected, not clamped: the honest agent's 4 survives; the rogue is not in _reporting.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_unpersisted") == 4.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 2.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_persist_failures"));
}

TEST_CASE("REAL AgentHealthStore: guardian baseline gauges go absent (not zero) when nobody "
          "reports, and a stale reporter ages out; the meta gauges still publish 0",
          "[guardian][baseline][fleet][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_baseline_unpersisted"] = "6";
    tags["yuzu.guardian_baseline_rebaselined_at_boot"] = "2";
    tags["yuzu.guardian_baseline_persist_failures"] = "3";
    store.upsert("a1", tags);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    REQUIRE(unlabelled_series(out, "yuzu_fleet_guardian_baseline_unpersisted") == 6.0);
    REQUIRE(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 1.0);

    // The reporter is now beyond the staleness window: all three SUM gauges must vanish (the
    // clear at the top of the sweep), never linger or turn into a fabricated 0.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_unpersisted"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_rebaselined_at_boot"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_persist_failures"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: an explicit baseline unpersisted 0 publishes as zero, not "
          "absent",
          "[guardian][baseline][fleet][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_baseline_unpersisted"] = "0";
    store.upsert("clean", tags);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_unpersisted") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 1.0);
    // The sparse rows were not reported, so they stay absent.
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_rebaselined_at_boot"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_persist_failures"));
}

// #8019: the fourth baseline row, malformed_at_boot: sparse like rebaselined_at_boot, so it is a
// SUM that is absent (not zero) when nobody reports, and it never counts toward _reporting.
TEST_CASE("REAL AgentHealthStore: guardian baseline malformed_at_boot sums sparse per-agent counts "
          "and does not count toward _reporting",
          "[guardian][baseline][fleet][rollup][real][8019]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "windows";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    beat("m1", {{"yuzu.guardian_baseline_malformed_at_boot", "2"}});
    beat("m2", {{"yuzu.guardian_baseline_malformed_at_boot", "5"},
                {"yuzu.guardian_baseline_rebaselined_at_boot", "1"}});
    beat("clean", {{"yuzu.guardian_baseline_unpersisted", "0"}}); // the tag is omitted at 0

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_malformed_at_boot") == 7.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_rebaselined_at_boot") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 1.0); // only "clean"
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 0.0);
    CHECK(out.find("yuzu_fleet_guardian_baseline_malformed_at_boot{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: guardian baseline malformed_at_boot is absent (not zero) when no "
          "agent reports it, and a malformed value is rejected, not summed",
          "[guardian][baseline][fleet][rollup][real][8019]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "windows";
    quiet["yuzu.guardian_baseline_unpersisted"] = "0";
    quiet["yuzu.guardian_baseline_rebaselined_at_boot"] = "3";
    store.upsert("quiet", quiet);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_malformed_at_boot"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_rebaselined_at_boot") == 3.0);

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "windows";
    rogue["yuzu.guardian_baseline_malformed_at_boot"] = "-1";
    store.upsert("rogue", rogue);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_malformed_at_boot"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 1.0);

    // A reporter that ages out takes the gauge with it (cleared at the top of the sweep).
    google::protobuf::Map<std::string, std::string> real;
    real["yuzu.os"] = "windows";
    real["yuzu.guardian_baseline_malformed_at_boot"] = "9";
    store.upsert("real", real);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(),
                              "yuzu_fleet_guardian_baseline_malformed_at_boot") == 9.0);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(),
                                      "yuzu_fleet_guardian_baseline_malformed_at_boot"));
}

// #5718: the fifth baseline row, unreadable_at_boot: the same sparse-SUM shape as malformed_at_boot,
// and its sum never mixes into the malformed or Absent gauges.
TEST_CASE("REAL AgentHealthStore: guardian baseline unreadable_at_boot sums sparse per-agent counts, "
          "stays separate from malformed_at_boot and does not count toward _reporting",
          "[guardian][baseline][fleet][rollup][real][5718]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "windows";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    beat("u1", {{"yuzu.guardian_baseline_unreadable_at_boot", "3"}});
    beat("u2", {{"yuzu.guardian_baseline_unreadable_at_boot", "4"},
                {"yuzu.guardian_baseline_malformed_at_boot", "1"}});
    beat("clean", {{"yuzu.guardian_baseline_unpersisted", "0"}}); // the tag is omitted at 0

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_unreadable_at_boot") == 7.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_malformed_at_boot") == 1.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_rebaselined_at_boot"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_reporting") == 1.0); // only "clean"
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 0.0);
    CHECK(out.find("yuzu_fleet_guardian_baseline_unreadable_at_boot{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: guardian baseline unreadable_at_boot is absent (not zero) when no "
          "agent reports it, and a malformed value is rejected, not summed",
          "[guardian][baseline][fleet][rollup][real][5718]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "windows";
    quiet["yuzu.guardian_baseline_unpersisted"] = "0";
    quiet["yuzu.guardian_baseline_malformed_at_boot"] = "3";
    store.upsert("quiet", quiet);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_unreadable_at_boot"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_malformed_at_boot") == 3.0);

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "windows";
    rogue["yuzu.guardian_baseline_unreadable_at_boot"] = "-1";
    store.upsert("rogue", rogue);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_baseline_unreadable_at_boot"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_baseline_tag_rejected") == 1.0);

    // A reporter that ages out takes the gauge with it (cleared at the top of the sweep).
    google::protobuf::Map<std::string, std::string> real;
    real["yuzu.os"] = "windows";
    real["yuzu.guardian_baseline_unreadable_at_boot"] = "9";
    store.upsert("real", real);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(),
                              "yuzu_fleet_guardian_baseline_unreadable_at_boot") == 9.0);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(),
                                      "yuzu_fleet_guardian_baseline_unreadable_at_boot"));
}

// ── Guardian M1 health-stream rollup (#2298 gate 3, item 6d) ──────────────────────
// Same coverage set as the journal family above, scoped to the 3-counter table.

TEST_CASE("REAL AgentHealthStore: guardian health tags sum into unlabelled fleet gauges",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "windows";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    beat("h1", {{"yuzu.guardian_unhealthy_suppressed", "1"},
                {"yuzu.guardian_unhealthy_refreshed", "3"}});
    beat("h2", {{"yuzu.guardian_unhealthy_suppressed", "4"},
                {"yuzu.guardian_priority_demoted", "2"}});
    // A quiescent or inert (prefer_spark off) agent: the writer is sparse, ships no
    // health tag, contributes nothing - not a fabricated 0.
    beat("quiet", {});

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed") == 5.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_refreshed") == 3.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_priority_demoted") == 2.0);

    // No agent-controlled label anywhere in this family (flat by design).
    CHECK(out.find("yuzu_fleet_guardian_unhealthy_suppressed{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: guardian health gauges go absent (not zero) when nobody "
          "reports",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> reporting;
    reporting["yuzu.os"] = "linux";
    reporting["yuzu.guardian_unhealthy_suppressed"] = "7";
    store.upsert("h1", reporting);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(), "yuzu_fleet_guardian_unhealthy_suppressed") ==
            7.0);

    // The rule recovers (or prefer_spark turned off), so the sparse writer stops
    // emitting the tag. A stale 7 and a fabricated 0 are BOTH lies - the family must
    // clear.
    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "linux";
    store.upsert("h1", quiet);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_refreshed"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_priority_demoted"));
}

TEST_CASE("REAL AgentHealthStore: a rogue agent cannot poison a guardian health fleet gauge",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id, const std::string& value) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        tags["yuzu.guardian_unhealthy_suppressed"] = value;
        store.upsert(id, tags);
    };

    beat("honest", "5");
    beat("inf", "inf");
    beat("nan", "nan");
    beat("neg", "-1");
    beat("frac", "1.5");
    beat("junk", "garbage");
    beat("huge", "18446744073709551615"); // UINT64_MAX
    beat("over", "1000000001");           // one past the implausibility ceiling
    beat("long", std::string(4096, '9'));

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    const double sum = unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed");
    CHECK(sum == 5.0); // only the honest agent contributed
    CHECK(std::isfinite(sum));
}

TEST_CASE("REAL AgentHealthStore: guardian health meta-signals publish even at zero",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> quiet;
    quiet["yuzu.os"] = "linux";
    store.upsert("no-health-tags", quiet);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 0.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed"));
}

TEST_CASE("REAL AgentHealthStore: guardian health reporting counts agents, not tags",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    // Two reporters (one with all three tags, one with one) and two non-reporters.
    beat("h1", {{"yuzu.guardian_unhealthy_suppressed", "10"},
                {"yuzu.guardian_unhealthy_refreshed", "3"},
                {"yuzu.guardian_priority_demoted", "1"}});
    beat("h2", {{"yuzu.guardian_unhealthy_suppressed", "5"}});
    beat("quiet-1", {});
    beat("quiet-2", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 2.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed") == 15.0);
}

TEST_CASE("REAL AgentHealthStore: a rejected health tag is counted, not silently dropped",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> rogue;
    rogue["yuzu.os"] = "linux";
    rogue["yuzu.guardian_unhealthy_suppressed"] = "1000000001"; // past the ceiling
    rogue["yuzu.guardian_priority_demoted"] = "garbage";
    store.upsert("rogue", rogue);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 2.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_priority_demoted"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: an explicit health zero publishes as zero",
          "[guardian][health][rollup][real]") {
    // The real writer is sparse and never emits "0", but a non-conforming build can -
    // an explicit "0" IS a report of zero, so it publishes as 0 rather than being
    // suppressed into absence.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_unhealthy_suppressed"] = "0";
    store.upsert("nonconforming", tags);
    store.recompute_metrics(metrics, std::chrono::seconds{300});

    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed") == 0.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 1.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: a stale agent's health counters leave the fleet sum",
          "[guardian][health][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_priority_demoted"] = "9";
    store.upsert("doomed", tags);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(unlabelled_series(metrics.serialize(), "yuzu_fleet_guardian_priority_demoted") ==
            9.0);

    // Zero window: every snapshot is stale, so the agent is pruned before accumulation.
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    const std::string out = metrics.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_priority_demoted"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: per-OS perf gauges (C1) reach the shipped families",
          "[perf][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    auto beat = [&](const std::string& id, const std::string& os,
                    const std::vector<std::pair<std::string, std::string>>& kv) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = os;
        for (const auto& [k, v] : kv)
            tags[k] = v;
        store.upsert(id, tags);
    };

    beat("w1", "windows", {{"yuzu.perf_cpu_pct", "10.0"}});
    beat("w2", "windows", {{"yuzu.perf_cpu_pct", "30.0"}});
    beat("l1", "linux", {{"yuzu.perf_cpu_pct", "50.0"}});
    beat("mac1", "darwin", {}); // online, no perf collector yet — must not appear below

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();

    auto val = [&](const std::string& series) -> double {
        const auto pos = out.find(series);
        REQUIRE(pos != std::string::npos);
        return std::stod(out.substr(pos + series.size()));
    };

    // The families this round adds. Deleting recompute_perf_os_gauges from
    // agent_registry.cpp makes these fail — which no mirror-based case can do.
    CHECK(val("yuzu_fleet_perf_os_reporting{os=\"windows\"} ") == 2.0);
    CHECK(val("yuzu_fleet_perf_os_reporting{os=\"linux\"} ") == 1.0);
    CHECK(val("yuzu_fleet_perf_os_cpu_pct{stat=\"avg\",os=\"windows\"} ") == 20.0);
    CHECK(val("yuzu_fleet_perf_os_cpu_pct{stat=\"max\",os=\"windows\"} ") == 30.0);
    CHECK(val("yuzu_fleet_perf_os_cpu_pct{stat=\"avg\",os=\"linux\"} ") == 50.0);
    // The existing four fleet-wide families stay untouched (byte-identical mix).
    CHECK(val("yuzu_fleet_perf_cpu_pct{stat=\"avg\"} ") == 30.0); // (10+30+50)/3

    // ABSENT is not a zero: darwin reported no perf tag, so no darwin series at all.
    CHECK(out.find("yuzu_fleet_perf_os_reporting{os=\"darwin\"}") == std::string::npos);
    CHECK(out.find("yuzu_fleet_perf_os_cpu_pct{stat=\"avg\",os=\"darwin\"}") == std::string::npos);
}

// ── #1567: echo.db corruption fleet signal (REAL store) ────────────────────────

namespace {
using yuzu::server::detail::AgentHealthStore;

void beat_tags(AgentHealthStore& store, const std::string& id,
               const std::vector<std::pair<std::string, std::string>>& kv) {
    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    for (const auto& [k, v] : kv)
        tags[k] = v;
    store.upsert(id, tags);
}

double series_val(const std::string& out, const std::string& series) {
    // Anchor at line start so the "# TYPE <name> gauge" line cannot match first.
    const auto pos = out.find("\n" + series);
    REQUIRE(pos != std::string::npos);
    return std::stod(out.substr(pos + 1 + series.size()));
}
} // namespace

TEST_CASE("REAL AgentHealthStore: yuzu_fleet_echo_db_corruption_agents counts valid totals > 0",
          "[health_store][echo][corruption][real]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    const char* k = "yuzu.plugin.echo.db_corruption_total";
    beat_tags(store, "a", {{k, "2"}});
    beat_tags(store, "b", {{k, "0"}});
    beat_tags(store, "c", {});
    beat_tags(store, "d", {{k, "garbage"}});
    beat_tags(store, "e", {{k, "-1"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), "yuzu_fleet_echo_db_corruption_agents ") == 1.0);
}

// #7290: Echo loaded offline (a failed or space-starved v10 migration, retried by the agent). The
// agent's heartbeat tag maps to a CLOSED label set; the strings below are pinned literally and
// mirror agents/plugins/echo/src/echo_status_format.hpp's offline_reason_token().
TEST_CASE("REAL AgentHealthStore: yuzu_fleet_echo_storage_offline counts agents by reason, 0 included",
          "[health_store][echo][storage_offline][real]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    const char* const k = "yuzu.plugin.echo.storage_offline";
    const auto gauge = [&](const char* reason) {
        return series_val(metrics.serialize(),
                          std::string{"yuzu_fleet_echo_storage_offline{reason=\""} + reason + "\"} ");
    };
    beat_tags(store, "a", {{k, "free_space"}});
    beat_tags(store, "b", {{k, "migration_failed"}});
    beat_tags(store, "c", {{k, "migration_failed"}});
    beat_tags(store, "d", {{k, "open_failed"}});
    beat_tags(store, "e", {});
    beat_tags(store, "f", {{k, ""}});
    beat_tags(store, "g", {{k, "rollback_wedged"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(gauge("free_space") == 1.0);
    CHECK(gauge("migration_failed") == 2.0);
    CHECK(gauge("open_failed") == 1.0);
    CHECK(gauge("rollback_wedged") == 1.0);
    CHECK(gauge("unknown") == 0.0);

    // An agent that recovers (its next heartbeat drops the tag) leaves the count.
    beat_tags(store, "b", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(gauge("migration_failed") == 1.0);

    // Every snapshot pruned: all five series are still PUBLISHED, at 0 (server-owned counts).
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    CHECK(gauge("free_space") == 0.0);
    CHECK(gauge("migration_failed") == 0.0);
    CHECK(gauge("open_failed") == 0.0);
    CHECK(gauge("rollback_wedged") == 0.0);
    CHECK(gauge("unknown") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: an unrecognised storage-offline value counts under unknown, never as a new label",
          "[health_store][echo][storage_offline][real]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    const char* const k = "yuzu.plugin.echo.storage_offline";
    beat_tags(store, "a", {{k, "disk_on_fire"}});
    beat_tags(store, "b", {{k, std::string(4096, 'x')}});
    beat_tags(store, "c", {{k, "migration_failed\nINJECTED"}});
    beat_tags(store, "d", {{k, "Free_Space"}}); // the match is exact and case sensitive
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto text = metrics.serialize();
    CHECK(series_val(text, "yuzu_fleet_echo_storage_offline{reason=\"unknown\"} ") == 4.0);
    CHECK(series_val(text, "yuzu_fleet_echo_storage_offline{reason=\"free_space\"} ") == 0.0);
    CHECK(series_val(text, "yuzu_fleet_echo_storage_offline{reason=\"migration_failed\"} ") == 0.0);
    CHECK(text.find("disk_on_fire") == std::string::npos);
    CHECK(text.find("INJECTED") == std::string::npos);
}

TEST_CASE("parse_echo_storage_offline: the tag and the four tokens are pinned, anything else is unknown",
          "[health_store][echo][storage_offline]") {
    using namespace yuzu::server::detail;
    CHECK(std::string_view{kEchoTagStorageOffline} == "yuzu.plugin.echo.storage_offline");
    CHECK(parse_echo_storage_offline("free_space") == std::optional<std::size_t>{0});
    CHECK(parse_echo_storage_offline("migration_failed") == std::optional<std::size_t>{1});
    CHECK(parse_echo_storage_offline("open_failed") == std::optional<std::size_t>{2});
    // rollback_wedged has its own index, not the last (unknown) one
    CHECK(parse_echo_storage_offline("rollback_wedged") == std::optional<std::size_t>{3});
    CHECK(parse_echo_storage_offline("") == std::nullopt);
    CHECK(parse_echo_storage_offline("garbage") == std::optional<std::size_t>{4});
    CHECK(kEchoStorageOfflineReasons.size() == 5);
    CHECK(kEchoStorageOfflineReasons[3] == "rollback_wedged");
    CHECK(kEchoStorageOfflineReasons[4] == "unknown");
}

// The corruption gate and the fleet gauge read the `yuzu.plugin.echo.` tag keys only: the retired
// `yuzu.plugin.tar.` spelling is an unrelated key. The retired keys below are the point of the case.
TEST_CASE("REAL AgentHealthStore: retired yuzu.plugin.tar.* tags are not read as yuzu.plugin.echo.*",
          "[health_store][echo][corruption][real][echo_rename]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    struct Call {
        std::string agent;
        int64_t total;
        std::string q;
    };
    std::vector<Call> calls;
    store.set_corruption_sink([&](const std::string& a, int64_t t, const std::string& q) {
        calls.push_back({a, t, q});
    });

    beat_tags(store, "retired", {{"yuzu.plugin.tar.db_corruption_total", "2"},
                                 {"yuzu.plugin.tar.db_quarantine_last", "100:f1"}});
    beat_tags(store, "current", {{"yuzu.plugin.echo.db_corruption_total", "1"},
                                 {"yuzu.plugin.echo.db_quarantine_last", "200:f2"}});
    REQUIRE(calls.size() == 1);
    CHECK(calls[0].agent == "current");
    CHECK(calls[0].total == 1);
    CHECK(calls[0].q == "200:f2");

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), "yuzu_fleet_echo_db_corruption_agents ") == 1.0);
}

TEST_CASE("REAL AgentHealthStore: unrelated tag keys are not read as Echo tags",
          "[health_store][echo][real][echo_rename]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // A key merely containing the retired prefix text, and another plugin's corruption tag, must
    // not be mistaken for an Echo tag.
    beat_tags(store, "a", {{"yuzu.plugin.other.db_corruption_total", "5"},
                           {"x.yuzu.plugin.tar.db_corruption_total", "5"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), "yuzu_fleet_echo_db_corruption_agents ") == 0.0);
}

// ── yuzu_fleet_plugin_init_failed: the `plugin` label is bounded to the server's catalogue ──
//
// The heartbeat tag is agent-supplied, so these tests wire the REAL composed catalogue
// (YUZU_ALL_CAPABILITY_FRAGMENTS, the set server.cpp wires) and use its plugin names, never
// invented ones: a name invented here would test the filter against a set no server holds.

namespace {
const std::vector<std::string>& catalogue_names() {
    static const yuzu::server::CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    static const auto names = yuzu::server::catalogue_plugin_names(registry);
    return names;
}

/// Catalogue plugins that are neither `echo` nor `wmi` (the two the cases below count by name),
/// in catalogue order, so a list of them cannot add to either count.
std::vector<std::string> other_catalogue_names() {
    std::vector<std::string> out;
    for (const auto& n : catalogue_names())
        if (n != "echo" && n != "wmi")
            out.push_back(n);
    return out;
}

std::string join_names(const std::vector<std::string>& names, std::size_t count) {
    std::string out;
    for (std::size_t i = 0; i < count; ++i)
        out += (i ? "," : "") + names.at(i);
    return out;
}

constexpr const char* kInitFailed = "yuzu_fleet_plugin_init_failed";

std::string init_failed_series(const std::string& plugin) {
    return std::string{kInitFailed} + "{plugin=\"" + plugin + "\"} ";
}

std::string rejected_series(const char* reason) {
    return std::string{yuzu::server::kPluginInitFailedRejectedGauge} + "{reason=\"" + reason +
           "\"} ";
}

bool has_series(const std::string& out, const std::string& series) {
    return out.find("\n" + series) != std::string::npos;
}

std::size_t count_init_failed_series(const std::string& out) {
    std::size_t n = 0;
    const std::string needle = "\n" + std::string{kInitFailed} + "{";
    for (auto p = out.find(needle); p != std::string::npos; p = out.find(needle, p + 1))
        ++n;
    return n;
}
} // namespace

TEST_CASE("catalogue_plugin_names skips the __-prefixed protocol names",
          "[health_store][echo][real]") {
    const auto& names = catalogue_names();
    CHECK(std::ranges::find(names, "__guard__") == names.end());
    CHECK(std::ranges::find(names, "__sync__") == names.end());
    CHECK(std::ranges::find(names, "echo") != names.end());
    for (const auto& n : names)
        CHECK_FALSE(n.starts_with("__"));
}

TEST_CASE("every catalogue row's plugin name is already lowercase",
          "[health_store][echo][real]") {
    // Dispatch folds plugin-name case, but the label match is an exact lookup against the
    // lowercased catalogue set. That is sound only while every shipped name is lowercase: a
    // future mixed-case plugin name would never get its own series, so fail loudly here.
    static const yuzu::server::CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    std::size_t rows = 0;
    registry.for_each_row([&](const yuzu::server::CommandCapability& cap) {
        ++rows;
        INFO("plugin: " << std::string{cap.plugin});
        CHECK(yuzu::server::ascii_lower(cap.plugin) == std::string{cap.plugin});
        // The two words the family reserves: "unknown" is the sum label (a catalogue plugin of
        // that name would be silently overwritten by it) and "other" was the retired overflow.
        CHECK(cap.plugin != yuzu::server::kUnknownPluginLabel);
        CHECK(cap.plugin != "other");
    });
    CHECK(rows > 0);
}

TEST_CASE("REAL AgentHealthStore: yuzu_fleet_plugin_init_failed is per plugin, bounded by the catalogue, absent-not-zero",
          "[health_store][echo][corruption][real]") {
    REQUIRE(catalogue_names().size() > 70); // the fleet-wide case below uses 70 distinct names
    const auto others = other_catalogue_names();
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;

    beat_tags(store, "a", {{"yuzu.plugins_failed", "echo,wmi"}});
    beat_tags(store, "b", {{"yuzu.plugins_failed", "echo"}});
    beat_tags(store, "c", {});
    // 40 real names: only the first 32 are read.
    beat_tags(store, "d", {{"yuzu.plugins_failed", join_names(others, 40)}});
    // 40 empty tokens then a real name: the 32-split cap bites first, no label.
    beat_tags(store, "e", {{"yuzu.plugins_failed", std::string(40, ',') + others.back()}});
    // #1567 round-2: a repeated token from ONE agent counts once, not once per
    // repeat — plugins_failed_ is a set on an honest agent, so this only fires
    // for a malformed/compromised one. MUTATION-TESTED: dropping the
    // agent_registry.cpp dedup (seen_this_agent) makes echo's count 4.0 here
    // instead of 3.0, red-first-confirmed then restored.
    beat_tags(store, "f", {{"yuzu.plugins_failed", "echo,echo"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, init_failed_series("echo")) == 3.0);
    CHECK(series_val(out, init_failed_series("wmi")) == 1.0);
    // At most 32 tokens counted from the 40-token agent: [31] present, [32] not.
    CHECK(has_series(out, init_failed_series(others[31])));
    CHECK_FALSE(has_series(out, init_failed_series(others[32])));
    CHECK_FALSE(has_series(out, init_failed_series(others.back())));
    // Both the 40-token agent and the all-commas agent were cut at the cap.
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectOverCap)) == 2.0);

    // Fleet-wide, with a catalogue wired: 70 agents each failing a distinct catalogue plugin are
    // ALL labelled by name (the label set is bounded by the catalogue, so there is no cap an
    // agent can fill to push a later real plugin into "unknown"), and nothing joins "other".
    AgentHealthStore many;
    many.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry m2;
    const auto& names = catalogue_names();
    for (int i = 0; i < 70; ++i)
        beat_tags(many, "agent" + std::to_string(i), {{"yuzu.plugins_failed", names[i]}});
    many.recompute_metrics(m2, std::chrono::seconds{300});
    auto out2 = m2.serialize();
    CHECK(count_init_failed_series(out2) == 70);
    CHECK_FALSE(has_series(out2, init_failed_series("unknown")));
    CHECK_FALSE(has_series(out2, init_failed_series("other")));
    CHECK(has_series(out2, init_failed_series(names[63])));
    CHECK(has_series(out2, init_failed_series(names[69]))); // past the old 64-label cap, still named

    // Absent-not-zero: once the reporters are gone the family is cleared.
    for (int i = 0; i < 70; ++i)
        many.remove("agent" + std::to_string(i));
    many.recompute_metrics(m2, std::chrono::seconds{300});
    CHECK(count_init_failed_series(m2.serialize()) == 0);
}

TEST_CASE("REAL AgentHealthStore: agent-minted plugin names cannot displace a catalogue plugin",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;

    // Two enrolled agents each report 32 distinct names that sort before lowercase "echo": the
    // shape that filled the old first-64-in-byte-order label cap and pushed a real echo failure
    // into plugin="other". Rotating the names every sweep must not change the outcome.
    for (int sweep = 0; sweep < 2; ++sweep) {
        std::string fake_a;
        std::string fake_b;
        for (int i = 0; i < 32; ++i) {
            fake_a += std::format("{}A{}{:02d}", i ? "," : "", sweep, i);
            fake_b += std::format("{}B{}{:02d}", i ? "," : "", sweep, i);
        }
        beat_tags(store, "hostile-1", {{"yuzu.plugins_failed", fake_a}});
        beat_tags(store, "hostile-2", {{"yuzu.plugins_failed", fake_b}});
        beat_tags(store, "honest", {{"yuzu.plugins_failed", "echo"}});
        store.recompute_metrics(metrics, std::chrono::seconds{300});
        const auto out = metrics.serialize();

        CHECK(series_val(out, init_failed_series("echo")) == 1.0);
        CHECK(series_val(out, init_failed_series("unknown")) == 64.0);
        CHECK(count_init_failed_series(out) == 2); // echo + unknown, no minted series
        CHECK(out.find("plugin=\"A") == std::string::npos);
        CHECK(out.find("plugin=\"B") == std::string::npos);
        CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 2.0);
    }
}

TEST_CASE("REAL AgentHealthStore: a token named other or unknown cannot collide with a label",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;

    // Neither word is a catalogue plugin, so neither earns a series of its own: both are summed
    // under "unknown" with the other unknown name, and "other" is never emitted. (Before the
    // fix a real plugin called "other" was overwritten by the overflow sum.) Matching is exact:
    // the catalogue set is lowercase, so a case variant of a real name is unknown too.
    beat_tags(store, "a", {{"yuzu.plugins_failed", "other,unknown,echo"}});
    beat_tags(store, "b", {{"yuzu.plugins_failed", "ECHO"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, init_failed_series("echo")) == 1.0);
    CHECK(series_val(out, init_failed_series("unknown")) == 3.0);
    CHECK_FALSE(has_series(out, init_failed_series("other")));
    CHECK_FALSE(has_series(out, init_failed_series("ECHO")));
    CHECK(count_init_failed_series(out) == 2);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 2.0);
}

TEST_CASE("REAL AgentHealthStore: plugin_init_failed_rejected is published every sweep, zero included",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;
    const auto reasons = {yuzu::server::kRejectUnknownPlugin, yuzu::server::kRejectMalformed,
                          yuzu::server::kRejectOverCap};

    // No agents at all: every reason is a real 0, not an absent series.
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    for (const char* r : reasons)
        CHECK(series_val(metrics.serialize(), rejected_series(r)) == 0.0);

    // Clean reporting: still 0, and the failure family is present (the two are independent).
    beat_tags(store, "clean", {{"yuzu.plugins_failed", "echo"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    for (const char* r : reasons)
        CHECK(series_val(metrics.serialize(), rejected_series(r)) == 0.0);

    // One agent per reason; an agent is counted once per reason however many tokens it sends.
    beat_tags(store, "unk", {{"yuzu.plugins_failed", "nosuchplugin_1,nosuchplugin_2"}});
    beat_tags(store, "bad", {{"yuzu.plugins_failed", "echo,has-dash," + std::string(65, 'x')}});
    beat_tags(store, "cap", {{"yuzu.plugins_failed", std::string(32, ',') + "echo"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectMalformed)) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectOverCap)) == 1.0);
    // The two unknown names of "unk" are summed, not labelled.
    CHECK(series_val(out, init_failed_series("unknown")) == 2.0);

    // The reporters go away: back to 0, not stale and not absent.
    for (const char* id : {"unk", "bad", "cap"})
        store.remove(id);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    for (const char* r : reasons)
        CHECK(series_val(metrics.serialize(), rejected_series(r)) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: a 64-character token is accepted, a 65-character one is malformed",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;
    // Exactly 64 well-formed characters is a token: not malformed, and (not in the catalogue)
    // counted once as unknown_plugin, summed under plugin="unknown".
    beat_tags(store, "edge", {{"yuzu.plugins_failed", std::string(64, 'x')}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectMalformed)) == 0.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 1.0);
    CHECK(series_val(out, init_failed_series("unknown")) == 1.0);

    beat_tags(store, "edge", {{"yuzu.plugins_failed", std::string(65, 'x')}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectMalformed)) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 0.0);
    CHECK_FALSE(has_series(out, init_failed_series("unknown")));
}

TEST_CASE("REAL AgentHealthStore: one agent with two rejection reasons is counted once per reason",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;
    // Two unknown names and two malformed ones from the SAME agent: each reason counts that
    // agent once, not once per token; the unknown tokens still sum to 2 under plugin="unknown".
    beat_tags(store, "both", {{"yuzu.plugins_failed", "nosuchplugin_1,bad-name,nosuchplugin_2,also bad,echo"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectMalformed)) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectOverCap)) == 0.0);
    CHECK(series_val(out, init_failed_series("unknown")) == 2.0);
    CHECK(series_val(out, init_failed_series("echo")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: the 32-slot boundary, a repeated unknown token, and the literal reason series",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;
    const auto others = other_catalogue_names();
    REQUIRE(others.size() >= 33);

    // Exactly 32 real tokens: all read, none over the cap.
    beat_tags(store, "exact", {{"yuzu.plugins_failed", join_names(others, 32)}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(count_init_failed_series(out) == 32);
    CHECK(has_series(out, init_failed_series(others[31])));
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectOverCap)) == 0.0);

    // 33 tokens: the 33rd is not read, and the agent is over the cap once.
    beat_tags(store, "exact", {{"yuzu.plugins_failed", join_names(others, 33)}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(count_init_failed_series(out) == 32);
    CHECK_FALSE(has_series(out, init_failed_series(others[32])));
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectOverCap)) == 1.0);

    // The same unknown token twice from ONE agent is deduped before the catalogue test: it adds
    // one to plugin="unknown" and the agent is counted once.
    store.remove("exact");
    beat_tags(store, "dup", {{"yuzu.plugins_failed", "nosuchplugin,nosuchplugin"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(series_val(out, init_failed_series("unknown")) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 1.0);

    // The reason label values are the documented words, spelt out here so renaming or swapping
    // a kReject* constant cannot stay green.
    CHECK(has_series(out, "yuzu_fleet_plugin_init_failed_rejected{reason=\"unknown_plugin\"} 1"));
    CHECK(has_series(out, "yuzu_fleet_plugin_init_failed_rejected{reason=\"malformed\"} 0"));
    CHECK(has_series(out, "yuzu_fleet_plugin_init_failed_rejected{reason=\"over_cap\"} 0"));
}

TEST_CASE("REAL AgentHealthStore: an empty token carries no name and is not malformed",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;
    // An empty token between commas and a trailing comma are ignored: both real names are
    // labelled and no reason counts the agent.
    beat_tags(store, "a", {{"yuzu.plugins_failed", "echo,,wmi,"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, init_failed_series("echo")) == 1.0);
    CHECK(series_val(out, init_failed_series("wmi")) == 1.0);
    CHECK(count_init_failed_series(out) == 2);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectMalformed)) == 0.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 0.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectOverCap)) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: plugin_init_failed stays absent-not-zero beside the rejected gauge",
          "[health_store][echo][real]") {
    AgentHealthStore store;
    store.set_known_plugins(catalogue_names());
    yuzu::MetricsRegistry metrics;
    beat_tags(store, "a", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    // No failure reported: no per-plugin series (and no "unknown" one), but the rejected gauge
    // is a measured 0.
    CHECK(count_init_failed_series(out) == 0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 0.0);

    // Only unknown names reported: just the "unknown" series.
    beat_tags(store, "a", {{"yuzu.plugins_failed", "nosuchplugin"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(count_init_failed_series(out) == 1);
    CHECK(series_val(out, init_failed_series("unknown")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: a store with no catalogue wired fails closed, every name unknown",
          "[health_store][echo][real]") {
    AgentHealthStore store; // set_known_plugins never called
    yuzu::MetricsRegistry metrics;
    beat_tags(store, "a", {{"yuzu.plugins_failed", "not_in_any_catalogue"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK_FALSE(has_series(out, init_failed_series("not_in_any_catalogue")));
    CHECK(series_val(out, init_failed_series("unknown")) == 1.0);
    CHECK(series_val(out, rejected_series(yuzu::server::kRejectUnknownPlugin)) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: corruption candidates are surfaced, not deduped",
          "[health_store][echo][corruption][real]") {
    AgentHealthStore store;
    struct Call {
        std::string agent;
        int64_t total;
        std::string q;
    };
    std::vector<Call> calls;

    // No sink set: must not crash.
    beat_tags(store, "x", {{"yuzu.plugin.echo.db_corruption_total", "1"},
                           {"yuzu.plugin.echo.db_quarantine_last", "1:f"}});

    store.set_corruption_sink([&](const std::string& a, int64_t t, const std::string& q) {
        calls.push_back({a, t, q});
    });
    const char* tot = "yuzu.plugin.echo.db_corruption_total";
    const char* ql = "yuzu.plugin.echo.db_quarantine_last";

    beat_tags(store, "a", {{tot, "1"}, {ql, "100:f1"}});
    REQUIRE(calls.size() == 1);
    CHECK(calls[0].agent == "a");
    CHECK(calls[0].total == 1);
    CHECK(calls[0].q == "100:f1");

    // Same identity surfaces AGAIN: a failed/skipped audit write is retried on
    // the next heartbeat (the gate, not the store, dedups).
    beat_tags(store, "a", {{tot, "1"}, {ql, "100:f1"}});
    REQUIRE(calls.size() == 2);
    beat_tags(store, "a", {{tot, "2"}, {ql, "200:f2"}}); // new quarantine
    REQUIRE(calls.size() == 3);
    CHECK(calls[2].total == 2);
    CHECK(calls[2].q == "200:f2");

    beat_tags(store, "b", {{tot, "0"}, {ql, "1:f"}});                     // zero total
    beat_tags(store, "c", {{tot, "1"}});                                   // no quarantine_last
    beat_tags(store, "d", {{tot, "1"}, {ql, std::string(200, 'q')}});      // oversized
    beat_tags(store, "d", {{tot, "1"}, {ql, "1:a/b"}});                    // path separator
    beat_tags(store, "d", {{tot, "1"}, {ql, "100f1"}});                    // missing colon
    beat_tags(store, "d", {{tot, "1"}, {ql, "x1:f1"}});                    // non-digit epoch
    CHECK(calls.size() == 3);

    // remove() then re-upsert surfaces too.
    store.remove("a");
    beat_tags(store, "a", {{tot, "2"}, {ql, "200:f2"}});
    CHECK(calls.size() == 4);
}

namespace {
// The message of the std::exception `fn` throws, or "<none>" (Catch2's *_THROWS_WITH needs the
// matchers header, which this file does not otherwise pull in).
std::string what_of(const std::function<void()>& fn) {
    try {
        fn();
    } catch (const std::exception& e) {
        return e.what();
    }
    return "<none>";
}
} // namespace

TEST_CASE("EchoCorruptionAuditGate: durable dedup against the audit store's newest row",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    std::optional<std::optional<std::string>> answer = std::optional<std::string>{}; // no row
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            return answer;
        },
        [&] { return clock; });

    // No prior row -> log; mark -> no further lookup.
    CHECK(gate.should_log("a", "1:f"));
    CHECK(lookups == 1);
    gate.mark_logged("a", "1:f");
    CHECK_FALSE(gate.should_log("a", "1:f"));
    CHECK(lookups == 1);

    // Newest row already carries this identity (prior run / other HA node): no
    // write, marked, and the second call makes no lookup.
    answer = std::optional<std::string>{"2:g"};
    CHECK_FALSE(gate.should_log("b", "2:g"));
    CHECK(lookups == 2);
    CHECK_FALSE(gate.should_log("b", "2:g"));
    CHECK(lookups == 2);

    // Newest row is a different quarantine -> log.
    CHECK(gate.should_log("b", "3:h"));
    gate.mark_logged("b", "3:h");

    // Degraded store: no write, NOT marked; one probe, then no lookups inside
    // the retry window, and a probe again after it.
    answer = std::nullopt;
    const int before = lookups;
    CHECK_FALSE(gate.should_log("c", "4:i"));
    CHECK_FALSE(gate.should_log("c", "4:i"));
    CHECK(lookups == before + 1);
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(gate.should_log("c", "4:i"));
    CHECK(lookups == before + 2);
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;

    // Two agents with the same quarantine string are independent.
    answer = std::optional<std::string>{};
    CHECK(gate.should_log("d", "9:z"));
    gate.mark_logged("d", "9:z");
    CHECK(gate.should_log("e", "9:z"));
    gate.mark_logged("e", "9:z");
}

TEST_CASE("EchoCorruptionAuditGate: a failed audit write is retried, a durable one is not",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    std::optional<std::optional<std::string>> answer = std::nullopt; // degraded
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            return answer;
        },
        [&] { return clock; });
    // Degraded store: no write, not marked.
    CHECK_FALSE(gate.should_log("a", "1:f"));
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    // Healthy, no row -> log; the caller's log() fails -> mark_failed. "a" failed on its last
    // try too, so only "a" waits: no lookup for it inside its wait, admitted again after it.
    answer = std::optional<std::string>{};
    REQUIRE(gate.should_log("a", "1:f"));
    const int before_fail = lookups;
    gate.mark_failed("a");
    CHECK_FALSE(gate.should_log("a", "1:f"));
    CHECK(lookups == before_fail);
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    REQUIRE(gate.should_log("a", "1:f"));
    // log() succeeds -> marked; no further lookup.
    gate.mark_logged("a", "1:f");
    const int before = lookups;
    CHECK_FALSE(gate.should_log("a", "1:f"));
    CHECK(lookups == before);
}

TEST_CASE("EchoCorruptionAuditGate: a second call for the same agent while its lookup is in "
          "flight is refused; a different agent is admitted (#5033)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    int64_t clock = 1000;
    std::optional<std::optional<std::string>> answer = std::optional<std::string>{};
    EchoCorruptionAuditGate* gp = nullptr;
    bool reenter = true;
    bool inner_same = true, inner_other = false;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            if (reenter) {
                reenter = false;
                inner_same = gp->should_log("a", "1:f");
                inner_other = gp->should_log("b", "2:g");
            }
            return answer;
        },
        [&] { return clock; });
    gp = &gate;

    // From inside a's lookup: the same agent is refused (no lookup), another agent is admitted.
    REQUIRE(gate.should_log("a", "1:f"));
    CHECK_FALSE(inner_same);
    CHECK(inner_other);
    CHECK(lookups == 2);
    CHECK_FALSE(gate.should_log("a", "1:f")); // a's slot still held until completion
    CHECK_FALSE(gate.should_log("b", "2:g")); // so is b's
    CHECK(lookups == 2);
    gate.mark_logged("a", "1:f");
    CHECK_FALSE(gate.should_log("a", "1:f")); // the map answers now
    CHECK_FALSE(gate.should_log("b", "2:g")); // a's completion leaves b's slot held
    CHECK(lookups == 2);

    // mark_failed releases the agent's slot (after the degraded window).
    gate.mark_failed("b");
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    CHECK(gate.should_log("b", "2:g"));
    gate.mark_logged("b", "2:g");

    // Degraded lookup for a third agent: exactly one probe, re-admitted after the window.
    answer = std::nullopt;
    reenter = true;
    const int before = lookups;
    CHECK_FALSE(gate.should_log("c", "3:h"));
    CHECK(lookups == before + 1);
    answer = std::optional<std::string>{};
    CHECK_FALSE(gate.should_log("c", "3:h")); // inside the window
    CHECK(lookups == before + 1);
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    CHECK(gate.should_log("c", "3:h"));
    gate.mark_logged("c", "3:h");
}

TEST_CASE("EchoCorruptionAuditGate: a degraded store is probed once per admitted agent; the first "
          "failure re-opens the gate-wide window (#5033)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    int64_t clock = 1000;
    EchoCorruptionAuditGate* gp = nullptr;
    bool reenter = true;
    bool inner_b = true, inner_c = true, inner_a = true;
    int lookups_after_b = 0, lookups_after_a = 0;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            if (reenter) {
                reenter = false;
                inner_b = gp->should_log("b", "2:g"); // distinct agent: admitted, probes too
                lookups_after_b = lookups;
                inner_c = gp->should_log("c", "3:h"); // b's failure already re-opened the window
                // Step past the window: a is still in flight, and b's degraded release must
                // not have freed a's slot, so a is refused without a lookup.
                clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
                inner_a = gp->should_log("a", "1:f");
                lookups_after_a = lookups;
            }
            return std::optional<std::optional<std::string>>{}; // degraded store
        },
        [&] { return clock; });
    gp = &gate;

    // Both distinct agents enter latest_() inside one degraded interval (the stated bound is
    // per admitted agent, not one probe gate-wide) ...
    CHECK_FALSE(gate.should_log("a", "1:f"));
    CHECK_FALSE(inner_b);
    CHECK(lookups_after_b == 2);
    // ... but the first nullopt re-opened the window, so a third agent is refused without a
    // lookup, from inside a's still-in-flight probe and afterwards.
    CHECK_FALSE(inner_c);
    CHECK_FALSE(inner_a);
    CHECK(lookups_after_a == 2);
    CHECK(lookups == 2);
    CHECK_FALSE(gate.should_log("c", "3:h"));
    CHECK(lookups == 2);
    // After the window the next probe runs again (and re-opens it on failure).
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(gate.should_log("c", "3:h"));
    CHECK(lookups == 3);
    CHECK_FALSE(gate.should_log("d", "4:i"));
    CHECK(lookups == 3);
}

TEST_CASE("EchoCorruptionAuditGate::Reservation: logged() and failed() complete once; a second "
          "completion is a no-op (#7476)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            return std::optional<std::string>{}; // no prior row
        },
        [&] { return clock; });
    const std::string a = "a";
    const std::string b = "b";

    SECTION("logged() after failed(): the failure stands, nothing is remembered") {
        REQUIRE(gate.should_log(a, "1:f"));
        {
            EchoCorruptionAuditGate::Reservation r(gate, a);
            r.failed();
            r.logged("1:f"); // no-op: must not record a row that was never written
        }
        clock += kEchoCorruptionAuditDegradedRetry;
        CHECK(gate.should_log(a, "1:f")); // not remembered, so a retry is admitted
    }
    SECTION("failed() after logged(): no degraded window opens") {
        REQUIRE(gate.should_log(a, "1:f"));
        {
            EchoCorruptionAuditGate::Reservation r(gate, a);
            r.logged("1:f");
            r.failed(); // no-op: must not open a window for a durable row
        }
        CHECK(gate.should_log(b, "2:g")); // admitted at once, same clock
        CHECK_FALSE(gate.should_log(a, "1:f")); // and a stays durable
    }
    SECTION("a second logged() or failed() does not release a slot the agent re-took") {
        REQUIRE(gate.should_log(a, "1:f"));
        {
            EchoCorruptionAuditGate::Reservation r(gate, a);
            r.logged("1:f");
            clock += yuzu::server::detail::kEchoCorruptionAuditMinRowInterval;
            REQUIRE(gate.should_log(a, "2:g")); // a re-takes its slot for a new identity
            r.logged("1:f");                    // stale token: no-op, a's new slot stays held
            r.failed();
        }
        CHECK_FALSE(gate.should_log(a, "3:h")); // still held (not freed by the stale token)
        gate.mark_logged(a, "2:g");
    }
}

TEST_CASE("EchoCorruptionAuditGate::Reservation: a clock that throws inside logged() propagates, "
          "opens no window and still releases the slot (#7476)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int64_t clock = 1000;
    bool clock_throws = false;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            return std::optional<std::string>{};
        },
        [&]() -> int64_t {
            if (clock_throws)
                throw std::runtime_error("clock failed");
            return clock;
        });
    const std::string a = "a";
    REQUIRE(gate.should_log(a, "1:f"));
    {
        EchoCorruptionAuditGate::Reservation r(gate, a);
        clock_throws = true;
        CHECK_THROWS_AS(r.logged("1:f"), std::runtime_error);
        // The throw already consumed the completion: the destructor must not call mark_failed
        // (which would throw again from a destructor and terminate).
    }
    clock_throws = false;
    CHECK(gate.should_log("b", "2:g")); // no degraded window
    CHECK(gate.should_log(a, "1:f"));   // slot released, identity not remembered
}

TEST_CASE("EchoCorruptionAuditGate: the in-flight set refuses at kMaxInFlight, never evicts",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [] { return int64_t{1000}; });
    // #7474: the lookup and the write each hold a lease of the shared PG pool, so the gate
    // admits at most four agents at once, not one per entry the map can hold.
    constexpr int kBound = static_cast<int>(EchoCorruptionAuditGate::kMaxInFlight);
    static_assert(kBound == 4);
    for (int i = 0; i < kBound; ++i)
        REQUIRE(gate.should_log("agent-" + std::to_string(i), "1:f"));
    CHECK(lookups == kBound);
    // At the bound a new agent is refused without a lookup; no held slot was evicted.
    CHECK_FALSE(gate.should_log("extra", "1:f"));
    CHECK_FALSE(gate.should_log("agent-0", "1:f"));
    CHECK(lookups == kBound);
    // Completing one frees exactly one slot.
    gate.mark_logged("agent-0", "1:f");
    CHECK(gate.should_log("extra", "1:f"));
    CHECK(lookups == kBound + 1);
    CHECK_FALSE(gate.should_log("extra-2", "1:f"));
    CHECK(lookups == kBound + 1);
}

TEST_CASE("EchoCorruptionAuditGate: a mass quarantine of distinct agents is admitted four at a time",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [] { return int64_t{1000}; });
    // Sixteen agents arrive while each admitted write is still pending: only four get a lease.
    int admitted = 0;
    for (int i = 0; i < 16; ++i)
        if (gate.should_log("agent-" + std::to_string(i), "1:f"))
            ++admitted;
    CHECK(admitted == static_cast<int>(EchoCorruptionAuditGate::kMaxInFlight));
    CHECK(lookups == admitted);
}

TEST_CASE("EchoCorruptionAuditGate::Reservation: a throw between reservation and "
          "completion releases only its own agent's slot",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            return std::optional<std::string>{}; // no prior row
        },
        [&] { return clock; });

    REQUIRE(gate.should_log("a", "1:f"));
    REQUIRE(gate.should_log("b", "2:g"));
    try {
        const std::string agent = "a";
        EchoCorruptionAuditGate::Reservation r(gate, agent);
        throw std::runtime_error("boom");
    } catch (...) {
    }
    // The unwind completed the reservation as failed(): degraded window open, so a fresh
    // agent is refused.
    CHECK_FALSE(gate.should_log("c", "3:h"));
    clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(gate.should_log("b", "2:g")); // b's slot is untouched by a's unwind
    CHECK(gate.should_log("a", "1:f"));       // a's slot was released, not stranded

    {
        const std::string agent = "b";
        EchoCorruptionAuditGate::Reservation r(gate, agent);
        r.logged("2:g");
    }
    // A committed reservation opens no degraded window: admitted immediately.
    CHECK(gate.should_log("c", "3:h"));
}

TEST_CASE("EchoCorruptionAuditGate: a throwing lookup releases only its own agent's slot and "
          "opens the degraded window (#7475)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    int64_t clock = 1000;
    EchoCorruptionAuditGate* gp = nullptr;
    bool throw_in_a = true;
    bool inner_b = true;
    EchoCorruptionAuditGate gate(
        [&](const std::string& agent) -> std::optional<std::optional<std::string>> {
            if (agent == "a" && throw_in_a) {
                throw_in_a = false;
                inner_b = gp->should_log("b", "2:g"); // b's slot is held: refused, no lookup
                throw std::runtime_error("lookup failed");
            }
            return std::optional<std::string>{}; // no prior row
        },
        [&] { return clock; });
    gp = &gate;

    REQUIRE(gate.should_log("b", "2:g")); // b holds its slot across a's failing lookup
    REQUIRE_THROWS_AS(gate.should_log("a", "1:f"), std::runtime_error);
    CHECK_FALSE(inner_b);
    CHECK_FALSE(gate.should_log("b", "2:g")); // refused by the window a's throw opened
    // A throwing store opens the degraded window like a degraded answer, so it is not retried
    // on every heartbeat: with the clock unchanged a is refused ...
    CHECK_FALSE(gate.should_log("a", "1:f"));
    clock += kEchoCorruptionAuditDegradedRetry;
    // ... once the window ends only b's held slot can refuse b: a's throw released a's slot
    // alone ...
    CHECK_FALSE(gate.should_log("b", "2:g"));
    // ... and a's slot was released, not stranded.
    CHECK(gate.should_log("a", "1:f"));
    gate.mark_logged("a", "1:f");
    gate.mark_logged("b", "2:g");
}

TEST_CASE("EchoCorruptionAuditGate: the window is dated from the throw, not from admission (#7475)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            clock += 61; // the lookup blocks for longer than a whole window, then throws
            throw std::runtime_error("lookup failed");
        },
        [&] { return clock; });
    REQUIRE_THROWS_AS(gate.should_log("a", "1:f"), std::runtime_error);
    REQUIRE(clock == 1061);
    // A window dated from admission (1000) would already be over at 1061.
    CHECK_FALSE(gate.should_log("b", "2:g"));
    clock = 1061 + kEchoCorruptionAuditDegradedRetry - 1;
    CHECK_FALSE(gate.should_log("b", "2:g"));
}

TEST_CASE("EchoCorruptionAuditGate: the degraded window only extends (#7475)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    int lookups = 0;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            ++lookups;
            return std::optional<std::string>{};
        },
        [&] { return clock; });
    REQUIRE(gate.should_log("a", "1:f"));
    REQUIRE(gate.should_log("b", "2:g"));
    gate.mark_failed("a"); // window until 1000 + retry
    clock = 900;           // a later failure stamped earlier (a stepped-back injected clock)
    gate.mark_failed("b"); // would date the window to 900 + retry: it must not shorten it
    const int before = lookups;
    clock = 1000 + kEchoCorruptionAuditDegradedRetry - 1;
    CHECK_FALSE(gate.should_log("c", "3:h"));
    CHECK(lookups == before);
    clock = 1000 + kEchoCorruptionAuditDegradedRetry;
    CHECK(gate.should_log("c", "3:h"));
}

TEST_CASE("EchoCorruptionAuditGate: a clock that throws in the lookup's catch path still releases "
          "the slot, opens the window from entry time, and the lookup's exception propagates "
          "(#7475)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    int64_t clock = 1000;
    bool clock_throws = false;
    bool first = true;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            if (first) {
                first = false;
                clock_throws = true; // the clock fails exactly when the failure handler reads it
                throw std::runtime_error("lookup failed");
            }
            return std::optional<std::string>{}; // no prior row
        },
        [&]() -> int64_t {
            if (clock_throws)
                throw std::runtime_error("clock failed");
            return clock;
        });
    CHECK(what_of([&] { (void)gate.should_log("a", "1:f"); }) == "lookup failed");
    clock_throws = false;
    CHECK_FALSE(gate.should_log("b", "2:g")); // window opened from the entry time (1000)
    clock = 1000 + kEchoCorruptionAuditDegradedRetry;
    CHECK(gate.should_log("a", "1:f")); // a's slot was released, not stranded
    gate.mark_logged("a", "1:f");
}

namespace {
// A gate with a scripted lookup and write per agent, an injected clock and a recording observer,
// shared by the repeat-failure cases below. No threads, no sleeps.
struct RepeatFailureGate {
    enum class Answer { no_row, degraded, throws, durable };
    int64_t clock = 1000;
    int lookups = 0;
    std::unordered_map<std::string, Answer> answer; // an agent not listed answers no_row
    std::string write_fails_for;                    // the one agent whose audit write fails
    std::vector<yuzu::server::detail::DegradedCause> seen;
    yuzu::server::detail::EchoCorruptionAuditGate gate{
        [this](const std::string& agent) -> std::optional<std::optional<std::string>> {
            ++lookups;
            switch (answer[agent]) {
            case Answer::degraded:
                return std::nullopt;
            case Answer::throws:
                throw std::runtime_error("lookup failed");
            case Answer::durable:
                return std::optional<std::string>{"1:f"};
            case Answer::no_row:
                break;
            }
            return std::optional<std::string>{};
        },
        [this] { return clock; },
        [this](yuzu::server::detail::DegradedCause cause) { seen.push_back(cause); }};

    // One heartbeat's audit step for `agent`: true iff a row was written (a throwing lookup is
    // swallowed and counts as not written).
    bool beat(const std::string& agent, const std::string& quarantine = "1:f") {
        try {
            return yuzu::server::detail::log_echo_corruption_once(
                gate, agent, quarantine, [&] { return agent != write_fails_for; });
        } catch (const std::runtime_error&) {
            return false;
        }
    }
};
} // namespace

TEST_CASE("EchoCorruptionAuditGate: one agent whose lookup or write keeps failing never holds the "
          "gate shut for healthy agents",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::DegradedCause;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    RepeatFailureGate f;
    const std::string bad = "bad";
    DegradedCause cause = DegradedCause::lookup_degraded;
    SECTION("the audit store answers degraded for it") {
        f.answer[bad] = RepeatFailureGate::Answer::degraded;
    }
    SECTION("its lookup throws") {
        f.answer[bad] = RepeatFailureGate::Answer::throws;
        cause = DegradedCause::lookup_threw;
    }
    SECTION("its audit write fails") {
        f.write_fails_for = bad;
        cause = DegradedCause::write_failed;
    }

    // The first failure cannot be told from a store fault, so it pauses every agent once.
    CHECK_FALSE(f.beat(bad));
    CHECK_FALSE(f.beat("healthy-0"));
    for (int round = 1; round <= 5; ++round) {
        // Just inside its own wait the bad agent is refused with no lookup at all.
        f.clock += kEchoCorruptionAuditDegradedRetry - 1;
        int before = f.lookups;
        CHECK_FALSE(f.beat(bad));
        CHECK(f.lookups == before);
        // The wait is over: it is tried again and fails again, and in the same second a new
        // healthy agent is audited (its row is written, so a counter on the row moves).
        f.clock += 1;
        CHECK_FALSE(f.beat(bad));
        CHECK(f.lookups == before + 1);
        CHECK(f.beat("healthy-" + std::to_string(round)));
    }
    // Every failure was reported, a contained repeat included.
    REQUIRE(f.seen.size() == 6);
    for (const auto c : f.seen)
        CHECK(c == cause);
}

TEST_CASE("EchoCorruptionAuditGate: agents that fail in turn each pause every agent once, after "
          "which all of them are contained",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    RepeatFailureGate f;
    f.answer["bad"] = RepeatFailureGate::Answer::degraded;
    f.answer["other"] = RepeatFailureGate::Answer::degraded;

    CHECK_FALSE(f.beat("bad")); // its first failure opens the window at 1000
    f.clock += kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(f.beat("bad")); // it is remembered: contained, so a healthy agent is audited
    CHECK(f.beat("healthy-1"));

    // A first failure by another agent is a store signal as far as the gate can tell: the window
    // opens once more, and that agent is remembered beside the first.
    CHECK_FALSE(f.beat("other"));
    CHECK_FALSE(f.beat("healthy-2"));

    // From here neither re-opens the window, in whichever order they fail: each is tried once a
    // retry period, and a healthy agent is audited in the same second as each failure.
    for (int round = 0; round < 6; ++round) {
        f.clock += kEchoCorruptionAuditDegradedRetry;
        const std::string first = round % 2 ? "bad" : "other";
        const std::string second = round % 2 ? "other" : "bad";
        const int before = f.lookups;
        CHECK_FALSE(f.beat(first));
        CHECK(f.beat("healthy-a" + std::to_string(round)));
        CHECK_FALSE(f.beat(second));
        CHECK(f.beat("healthy-b" + std::to_string(round)));
        CHECK(f.lookups == before + 4);
        CHECK_FALSE(f.beat(first)); // inside its own wait: no lookup
        CHECK_FALSE(f.beat(second));
        CHECK(f.lookups == before + 4);
    }
}

TEST_CASE("EchoCorruptionAuditGate: kMaxFailing failing agents are contained; one more re-opens "
          "the window and the agent whose wait ends earliest is forgotten",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    constexpr int kCap = static_cast<int>(EchoCorruptionAuditGate::kMaxFailing);
    RepeatFailureGate f;
    const auto bad = [](int i) { return "bad-" + std::to_string(i); };
    for (int i = 0; i <= kCap; ++i)
        f.answer[bad(i)] = RepeatFailureGate::Answer::degraded;

    // Each agent's first failure pauses every agent once.
    for (int i = 0; i < kCap; ++i) {
        CHECK_FALSE(f.beat(bad(i)));
        CHECK_FALSE(f.beat("healthy-w" + std::to_string(i)));
        f.clock += kEchoCorruptionAuditDegradedRetry + 1;
    }
    // All are remembered: a whole round of failures (1 s apart, so their waits end in order)
    // opens no window, and a healthy agent is audited straight after.
    for (int i = 0; i < kCap; ++i) {
        CHECK_FALSE(f.beat(bad(i)));
        f.clock += 1;
    }
    CHECK(f.beat("healthy-all"));

    // One more failing agent than the table holds: its first failure opens the window, and the
    // table forgets the agent whose wait ends earliest (bad-0).
    f.clock += kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(f.beat(bad(kCap)));
    CHECK_FALSE(f.beat("healthy-x"));
    f.clock += kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(f.beat(bad(1))); // still remembered: contained
    CHECK(f.beat("healthy-y"));
    CHECK_FALSE(f.beat(bad(0))); // forgotten: a first failure again, so the window re-opens
    CHECK_FALSE(f.beat("healthy-z"));
}

TEST_CASE("EchoCorruptionAuditGate: a success forgets only the agent that succeeded",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    using yuzu::server::detail::kEchoCorruptionAuditMinRowInterval;
    RepeatFailureGate f;
    f.answer["bad"] = RepeatFailureGate::Answer::degraded;
    f.answer["other"] = RepeatFailureGate::Answer::degraded;
    CHECK_FALSE(f.beat("bad"));
    f.clock += kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(f.beat("other")); // both remembered now
    f.clock += kEchoCorruptionAuditDegradedRetry;

    f.answer["other"] = RepeatFailureGate::Answer::no_row;
    CHECK(f.beat("other"));     // its row is written: forgotten
    CHECK_FALSE(f.beat("bad")); // still remembered: contained
    CHECK(f.beat("healthy-1"));

    f.clock += kEchoCorruptionAuditMinRowInterval;
    f.answer["other"] = RepeatFailureGate::Answer::degraded;
    CHECK_FALSE(f.beat("other", "2:g")); // a first failure again: the window opens
    CHECK_FALSE(f.beat("healthy-2"));
    f.clock += kEchoCorruptionAuditDegradedRetry;
    CHECK_FALSE(f.beat("bad")); // and "bad" was never forgotten
    CHECK(f.beat("healthy-3"));
}

TEST_CASE("EchoCorruptionAuditGate: a success forgets a failing agent, so its next failure opens "
          "the window again",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    using yuzu::server::detail::kEchoCorruptionAuditMinRowInterval;
    RepeatFailureGate f;
    const std::string bad = "bad";
    f.answer[bad] = RepeatFailureGate::Answer::degraded;
    CHECK_FALSE(f.beat(bad)); // opens the window, remembers "bad"
    f.clock += kEchoCorruptionAuditDegradedRetry;

    SECTION("after its row is written") {
        f.answer[bad] = RepeatFailureGate::Answer::no_row;
        CHECK(f.beat(bad)); // mark_logged forgets it
        f.clock += kEchoCorruptionAuditMinRowInterval;
        f.answer[bad] = RepeatFailureGate::Answer::degraded;
        CHECK_FALSE(f.beat(bad, "2:g")); // a first failure again, not a repeat
        CHECK_FALSE(f.beat("healthy-1"));
    }
    SECTION("after a durable lookup hit") {
        f.answer[bad] = RepeatFailureGate::Answer::durable; // the audit store holds "1:f"
        CHECK_FALSE(f.beat(bad));                           // remember_locked forgets it, no write
        f.answer[bad] = RepeatFailureGate::Answer::degraded;
        CHECK_FALSE(f.beat(bad, "2:g"));
        CHECK_FALSE(f.beat("healthy-1"));
    }
}

TEST_CASE("EchoCorruptionAuditGate: a repeating agent's own wait is dated from its failure and a "
          "failure stamped earlier never shortens it",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    RepeatFailureGate f;
    auto& gate = f.gate;
    const std::string bad = "bad";

    REQUIRE(gate.should_log(bad, "1:f"));
    gate.mark_failed(bad); // first failure at 1000: the window opens and "bad" is remembered
    f.clock = 1060;
    REQUIRE(gate.should_log(bad, "1:f"));
    f.clock = 1100; // the write took 40 s, then failed
    gate.mark_failed(bad); // a repeat: its own wait runs to 1160, no gate-wide window
    CHECK(gate.should_log("healthy", "1:f"));
    gate.mark_logged("healthy", "1:f");
    const int before = f.lookups;
    f.clock = 1160 - 1;
    CHECK_FALSE(gate.should_log(bad, "1:f")); // dated from the failure (1100), not admission (1060)
    CHECK(f.lookups == before);
    f.clock = 1160;
    REQUIRE(gate.should_log(bad, "1:f"));

    // A repeat failure stamped earlier (a stepped-back injected clock) keeps the later deadline.
    f.clock = 1000;
    gate.mark_failed(bad); // would date the wait to 1060
    f.clock = 1160 - kEchoCorruptionAuditDegradedRetry + 1; // 1101: past 1060, before 1160
    CHECK_FALSE(gate.should_log(bad, "1:f"));
    f.clock = 1160;
    CHECK(gate.should_log(bad, "1:f"));
}

TEST_CASE("EchoCorruptionAuditGate: per-agent map is bounded by fleet, never wiped; when every "
          "entry is inside its window one is still evicted (#5034)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int lookups = 0;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [&] { return clock; });
    // One past the 65,536 cap: exactly one entry is evicted, never a wholesale clear. Every
    // entry here was just written (all inside the rate-limit window), so this is the fallback
    // arm: no entry is evictable by age, one is still evicted and the map never exceeds the cap.
    constexpr int kAgents = static_cast<int>(EchoCorruptionAuditGate::kMaxAgents) + 1;
    for (int i = 0; i < kAgents; ++i)
        gate.mark_logged("agent-" + std::to_string(i), "1:f");
    // The single evicted entry is admitted (order-independent). Release the
    // slot (and clear the degraded window) after every admission so each of
    // the 65,537 probes actually reaches the map instead of being rejected
    // by a held in-flight slot before the map is even consulted — with a
    // stranded slot, admitted==1/lookups==1 would hold vacuously even if the
    // map itself were wrong (e.g. a clear() regression, which now admits
    // 65,536+ instead).
    int admitted = 0;
    for (int i = 0; i < kAgents; ++i) {
        if (gate.should_log("agent-" + std::to_string(i), "1:f")) {
            ++admitted;
            gate.mark_failed("agent-" + std::to_string(i));
            clock += yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
        }
    }
    CHECK(admitted == 1);
    CHECK(lookups == 1);
}

TEST_CASE("EchoCorruptionAuditGate: the eviction search at the cap is a bounded prefix, however "
          "many identities arrive (heartbeat path holds the gate mutex)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [&] { return clock; });
    constexpr int kFill = static_cast<int>(EchoCorruptionAuditGate::kMaxAgents);
    // The earlier guarantee that an agent still inside its rate-limit window is never the victim
    // (#5034) is now best effort: only the first kVictimScan entries are searched, and which
    // entries those are depends on the standard library's iteration order, so it is not asserted.
    // Sustained all-fresh at the cap: every entry is inside its rate-limit window, so no
    // eviction finds an elapsed victim; each one must stop at the prefix bound and fall back to
    // the oldest examined entry. A whole-map scan per new identity (about 10 ms each at this
    // size) would have examined 65,536 entries here.
    for (int i = 0; i < kFill; ++i)
        gate.mark_logged("fresh-" + std::to_string(i), "1:f");
    CHECK(gate.max_victim_probe() == 0); // exactly at the cap, nothing evicted yet
    constexpr int kFlood = 2000;
    for (int i = 0; i < kFlood; ++i)
        gate.mark_logged("flood-" + std::to_string(i), "1:f");
    CHECK(gate.max_victim_probe() == EchoCorruptionAuditGate::kVictimScan);
}

TEST_CASE("EchoCorruptionAuditGate: agents writing at the cap do not evict each other's live "
          "window",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [&] { return clock; });
    constexpr int kFill = static_cast<int>(EchoCorruptionAuditGate::kMaxAgents);
    for (int i = 0; i < kFill; ++i)
        gate.mark_logged("fresh-" + std::to_string(i), "1:f"); // every window opened at 1000
    // New agents write one second later, so each is the NEWEST entry in the map. When the
    // examined prefix has no elapsed window the victim must be the oldest entry, never the one
    // just inserted: evicting the newest node let two agents erase each other's window, so each
    // wrote a row on every call.
    constexpr int kRounds = 8;
    // Two new entries per round against a 32-entry examined prefix: old entries stay in view.
    static_assert(2 * kRounds < static_cast<int>(EchoCorruptionAuditGate::kVictimScan));
    for (int r = 1; r <= kRounds; ++r) {
        clock = 1000 + r;
        const std::string a = "a-" + std::to_string(r);
        const std::string b = "b-" + std::to_string(r);
        REQUIRE(gate.should_log(a, "1:f"));
        gate.mark_logged(a, "1:f");
        REQUIRE(gate.should_log(b, "1:f"));
        gate.mark_logged(b, "1:f");
    }
    for (int r = 1; r <= kRounds; ++r) {
        // Each new agent's window is still live: a rotated identity is refused, not admitted.
        CHECK_FALSE(gate.should_log("a-" + std::to_string(r), "2:g"));
        CHECK_FALSE(gate.should_log("b-" + std::to_string(r), "2:g"));
    }
}

TEST_CASE("EchoCorruptionAuditGate: at the cap an agent with a live window survives a table of "
          "elapsed and never-windowed entries",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditMinRowInterval;
    int64_t clock = 1000;
    // Ids starting "dur-" are already durable (found by the lookup only: no row of ours, so no
    // window at all); every other id has no audit row yet.
    EchoCorruptionAuditGate gate(
        [&](const std::string& id) {
            return std::optional<std::optional<std::string>>{
                id.starts_with("dur-") ? std::optional<std::string>{"1:f"}
                                       : std::optional<std::string>{}};
        },
        [&] { return clock; });
    constexpr int kFill = static_cast<int>(EchoCorruptionAuditGate::kMaxAgents);
    for (int i = 0; i < kFill; ++i) {
        if (i % 2 == 0) {
            gate.mark_logged("old-" + std::to_string(i), "1:f"); // window opened at 1000
        } else {
            REQUIRE_FALSE(gate.should_log("dur-" + std::to_string(i), "1:f")); // no window
        }
    }
    clock += kEchoCorruptionAuditMinRowInterval; // every old window has elapsed
    // "limited" opens a live window at the cap. The examined prefix of each later insert holds at
    // most 9 of the new entries, so it always holds an elapsed or never-windowed entry, and the
    // search stops at the first of those: "limited" is never the victim.
    REQUIRE(gate.should_log("limited", "1:f"));
    gate.mark_logged("limited", "1:f");
    for (int i = 0; i < 8; ++i)
        gate.mark_logged("newcomer-" + std::to_string(i), "1:f");
    CHECK_FALSE(gate.should_log("limited", "2:g")); // still inside its window: refused
}

TEST_CASE("EchoCorruptionAuditGate: agents written in the same second at the cap keep their window",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [&] { return clock; });
    constexpr int kFill = static_cast<int>(EchoCorruptionAuditGate::kMaxAgents);
    for (int i = 0; i < kFill; ++i)
        gate.mark_logged("fresh-" + std::to_string(i), "1:f");
    // The clock does not move: whole-second stamps tie, and the first examined entry (often a
    // just-inserted node) must not win a tie against an older-or-equal one.
    // Enough pairs that a strict comparison (first examined wins ties) loses a window on
    // libstdc++ as well as libc++; two new entries per round stay inside the examined prefix.
    constexpr int kRounds = 15;
    static_assert(2 * kRounds < static_cast<int>(EchoCorruptionAuditGate::kVictimScan));
    for (int r = 0; r < kRounds; ++r) {
        const std::string a = "pa-" + std::to_string(r);
        const std::string b = "pb-" + std::to_string(r);
        REQUIRE(gate.should_log(a, "1:f"));
        gate.mark_logged(a, "1:f");
        REQUIRE(gate.should_log(b, "1:f"));
        gate.mark_logged(b, "1:f");
    }
    for (int r = 0; r < kRounds; ++r) {
        CHECK_FALSE(gate.should_log("pa-" + std::to_string(r), "2:g"));
        CHECK_FALSE(gate.should_log("pb-" + std::to_string(r), "2:g"));
    }
}

TEST_CASE("EchoCorruptionAuditGate: a rotating identity is rate-limited per agent",
          "[health_store][echo][corruption][gate]") {
    using namespace yuzu::server::detail;
    int lookups = 0;
    int64_t clock = 5000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) {
            ++lookups;
            return std::optional<std::optional<std::string>>{std::optional<std::string>{}};
        },
        [&] { return clock; });
    REQUIRE(gate.should_log("a", "1:f"));
    gate.mark_logged("a", "1:f");
    const int before = lookups;
    // Rotating identities inside the window: no row, no lookup.
    clock += 1;
    CHECK_FALSE(gate.should_log("a", "2:g"));
    clock += 1;
    CHECK_FALSE(gate.should_log("a", "3:h"));
    CHECK(lookups == before);
    // A different agent is unaffected.
    REQUIRE(gate.should_log("b", "2:g"));
    gate.mark_logged("b", "2:g");
    // Past the window the next identity logs.
    clock += kEchoCorruptionAuditMinRowInterval;
    CHECK(gate.should_log("a", "3:h"));
    CHECK(lookups == before + 2);
}

TEST_CASE("EchoCorruptionAuditGate: the degraded observer fires on every failure, outside the "
          "lock, and a throwing observer is swallowed (#5066)",
          "[health_store][echo][corruption][gate]") {
    using namespace yuzu::server::detail;
    int64_t clock = 1000;
    enum class Mode { degraded, throws, ok } mode = Mode::degraded;
    bool observer_throws = false;
    std::vector<DegradedCause> seen;
    EchoCorruptionAuditGate* gp = nullptr;
    bool reentered = true;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            if (mode == Mode::degraded)
                return std::nullopt;
            if (mode == Mode::throws)
                throw std::runtime_error("lookup failed");
            return std::optional<std::string>{};
        },
        [&] { return clock; },
        [&](DegradedCause cause) {
            seen.push_back(cause);
            // Re-entering the gate from the callback would self-deadlock if the observer ran
            // under the gate's lock; the window is already open, so this answers false.
            reentered = gp->should_log("reenter", "9:z");
            if (observer_throws)
                throw std::runtime_error("observer failed");
        });
    gp = &gate;

    CHECK_FALSE(gate.should_log("a", "1:f"));
    REQUIRE(seen.size() == 1);
    CHECK(seen.back() == DegradedCause::lookup_degraded);
    CHECK_FALSE(reentered);

    clock += kEchoCorruptionAuditDegradedRetry;
    mode = Mode::throws;
    reentered = true;
    CHECK_THROWS_AS(gate.should_log("b", "2:g"), std::runtime_error);
    REQUIRE(seen.size() == 2);
    CHECK(seen.back() == DegradedCause::lookup_threw);
    CHECK_FALSE(reentered);

    clock += kEchoCorruptionAuditDegradedRetry;
    mode = Mode::ok;
    REQUIRE(gate.should_log("c", "3:h"));
    const std::string c = "c";
    reentered = true;
    {
        EchoCorruptionAuditGate::Reservation r(gate, c);
        r.failed();
    }
    REQUIRE(seen.size() == 3);
    CHECK(seen.back() == DegradedCause::write_failed);
    CHECK_FALSE(reentered);

    // A committed write opens no window and reports nothing.
    clock += kEchoCorruptionAuditDegradedRetry;
    REQUIRE(gate.should_log("d", "4:i"));
    gate.mark_logged("d", "4:i");
    CHECK(seen.size() == 3);

    // A throwing observer neither loses the lookup's own exception nor breaks completion.
    observer_throws = true;
    mode = Mode::throws;
    clock += kEchoCorruptionAuditDegradedRetry;
    CHECK(what_of([&] { (void)gate.should_log("e", "5:j"); }) == "lookup failed");
    mode = Mode::ok;
    clock += kEchoCorruptionAuditDegradedRetry;
    REQUIRE(gate.should_log("f", "6:k"));
    CHECK_NOTHROW(gate.mark_failed("f"));
    CHECK(seen.size() == 5);

    CHECK(std::string(echo_corruption_degraded_cause_token(DegradedCause::lookup_degraded)) ==
          "lookup_degraded");
    CHECK(std::string(echo_corruption_degraded_cause_token(DegradedCause::lookup_threw)) ==
          "lookup_threw");
    CHECK(std::string(echo_corruption_degraded_cause_token(DegradedCause::write_failed)) ==
          "write_failed");
}

TEST_CASE("EchoCorruptionAuditGate: completing one agent's slot never frees another's (#7478)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    int lookups = 0;
    int64_t clock = 1000;
    bool degraded = false;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            ++lookups;
            if (degraded)
                return std::nullopt;
            return std::optional<std::string>{};
        },
        [&] { return clock; });

    SECTION("mark_logged(a) leaves b's slot held") {
        REQUIRE(gate.should_log("a", "1:f"));
        REQUIRE(gate.should_log("b", "2:g"));
        gate.mark_logged("a", "1:f");
        const int before = lookups;
        CHECK_FALSE(gate.should_log("b", "2:g")); // b still holds its slot: no lookup
        CHECK(lookups == before);
    }
    SECTION("a's degraded lookup leaves b's slot held") {
        REQUIRE(gate.should_log("b", "2:g"));
        degraded = true;
        CHECK_FALSE(gate.should_log("a", "1:f")); // a's lookup answers degraded, releasing a
        degraded = false;
        clock += kEchoCorruptionAuditDegradedRetry;
        const int before = lookups;
        CHECK_FALSE(gate.should_log("b", "2:g")); // window over; b is refused only by its slot
        CHECK(lookups == before);
        CHECK(gate.should_log("a", "1:f")); // a's own slot was released
    }
}

TEST_CASE("EchoCorruptionAuditGate: concurrent ingest threads never exceed kMaxInFlight and "
          "strand no slot (#7478)",
          "[health_store][echo][corruption][gate]") {
    using yuzu::server::detail::EchoCorruptionAuditGate;
    using yuzu::server::detail::kEchoCorruptionAuditDegradedRetry;
    constexpr int kThreads = 8;
    constexpr int kPerThread = 200;
    constexpr int kBound = static_cast<int>(EchoCorruptionAuditGate::kMaxInFlight);
    // Each clock read advances past the degraded window, so a failure never blocks the next
    // admission for long and every outcome below is exercised without any sleeping.
    std::atomic<int64_t> clock{1000};
    std::atomic<int> in_lookup{0}, peak_lookup{0}, admitted{0};
    const auto raise = [](std::atomic<int>& peak, int v) {
        int p = peak.load();
        while (v > p && !peak.compare_exchange_weak(p, v)) {
        }
    };
    EchoCorruptionAuditGate gate(
        [&](const std::string&) -> std::optional<std::optional<std::string>> {
            raise(peak_lookup, ++in_lookup);
            std::this_thread::yield(); // widens the overlap; correctness never depends on it
            --in_lookup;
            return std::optional<std::string>{};
        },
        [&] { return clock.fetch_add(kEchoCorruptionAuditDegradedRetry); });

    std::latch start(kThreads);
    {
        std::vector<std::jthread> threads;
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t] {
                start.arrive_and_wait();
                for (int k = 0; k < kPerThread; ++k) {
                    const std::string agent = "t" + std::to_string(t) + "-" + std::to_string(k);
                    if (!gate.should_log(agent, "1:f"))
                        continue;
                    ++admitted;
                    EchoCorruptionAuditGate::Reservation r(gate, agent);
                    switch ((t + k) % 3) {
                    case 0:
                        r.logged("1:f");
                        break;
                    case 1:
                        r.failed();
                        break;
                    default:
                        break; // the destructor completes it as failed
                    }
                }
            });
        }
    } // jthreads join here
    CHECK(admitted.load() > 0);
    CHECK(peak_lookup.load() <= kBound);

    // No slot leaked: after the storm a full set of fresh agents is admitted, and one more is
    // refused. A stranded slot would admit fewer.
    clock.fetch_add(10 * kEchoCorruptionAuditDegradedRetry);
    for (int i = 0; i < kBound; ++i)
        REQUIRE(gate.should_log("fresh-" + std::to_string(i), "1:f"));
    CHECK_FALSE(gate.should_log("fresh-extra", "1:f"));
}

TEST_CASE("log_echo_corruption_once: returns true once per identity, never for a durable or "
          "failed write (#7486)",
          "[health_store][echo][corruption][gate]") {
    using namespace yuzu::server::detail;
    std::optional<std::optional<std::string>> answer = std::optional<std::string>{}; // no row
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate(
        [&](const std::string&) { return answer; }, [&] { return clock; });
    int writes = 0;
    bool write_ok = true;
    const auto write = [&] {
        ++writes;
        return write_ok;
    };
    const std::string a = "a";

    // A new identity is written and counted once; the same identity again is not.
    CHECK(log_echo_corruption_once(gate, a, "1:f", write));
    CHECK_FALSE(log_echo_corruption_once(gate, a, "1:f", write));
    CHECK(writes == 1);

    // The lookup already holds the identity (failover, or an agent returning from offline):
    // no write, no count.
    answer = std::optional<std::string>{"2:g"};
    CHECK_FALSE(log_echo_corruption_once(gate, "b", "2:g", write));
    CHECK(writes == 1);

    // A failed write is not counted; the retry after the degraded window is.
    answer = std::optional<std::string>{};
    write_ok = false;
    CHECK_FALSE(log_echo_corruption_once(gate, "c", "3:h", write));
    CHECK(writes == 2);
    write_ok = true;
    CHECK_FALSE(log_echo_corruption_once(gate, "c", "3:h", write)); // inside the window
    CHECK(writes == 2);
    clock += kEchoCorruptionAuditDegradedRetry;
    CHECK(log_echo_corruption_once(gate, "c", "3:h", write));
    CHECK(writes == 3);

    // A throwing write completes the reservation as failed and propagates, uncounted.
    clock += kEchoCorruptionAuditDegradedRetry;
    CHECK_THROWS_AS(log_echo_corruption_once(gate, "d", "4:i",
                                             []() -> bool { throw std::runtime_error("log"); }),
                    std::runtime_error);
    clock += kEchoCorruptionAuditDegradedRetry;
    CHECK(log_echo_corruption_once(gate, "d", "4:i", write)); // slot was released
}

TEST_CASE("echo corruption audit detail: encode/decode round-trip and sink composition",
          "[health_store][echo][corruption][gate]") {
    using namespace yuzu::server::detail;
    // Pins the verb/target documented in audit-log.md; server.cpp uses the same constants.
    CHECK(std::string(kEchoCorruptionAuditAction) == "echo.db.corruption_quarantined");
    CHECK(std::string(kEchoCorruptionAuditTargetType) == "Agent");
    const auto d = encode_echo_corruption_detail(3, "1700000000:echo.db.corrupt-1700000000");
    CHECK(d == "corruption_total=3 quarantine=1700000000:echo.db.corrupt-1700000000");
    CHECK(decode_echo_quarantine_from_detail(d) == "1700000000:echo.db.corrupt-1700000000");
    CHECK_FALSE(decode_echo_quarantine_from_detail("corruption_total=3").has_value());
    CHECK(valid_echo_quarantine_last("1700000000:echo.db.corrupt-1700000000-2"));

    // Store surfaces -> gate decides -> sink logs; the "audit store" is a vector.
    std::vector<std::string> rows; // encoded details, newest last
    bool log_ok = false;
    int64_t clock = 1000;
    EchoCorruptionAuditGate gate([&](const std::string&) -> std::optional<std::optional<std::string>> {
        if (rows.empty())
            return std::optional<std::string>{};
        return decode_echo_quarantine_from_detail(rows.back());
    }, [&] { return clock; });
    AgentHealthStore store;
    store.set_corruption_sink([&](const std::string& a, int64_t t, const std::string& q) {
        // The same helper server.cpp's sink calls: admit, write, complete the reservation.
        (void)log_echo_corruption_once(gate, a, q, [&] {
            if (!log_ok)
                return false;
            rows.push_back(encode_echo_corruption_detail(t, q));
            return true;
        });
    });
    const auto beat = [&] {
        beat_tags(store, "a", {{kEchoTagCorruptionTotal, "1"}, {kEchoTagQuarantineLast, "5:f"}});
    };
    beat(); // log fails: not marked
    CHECK(rows.empty());
    log_ok = true;
    clock += kEchoCorruptionAuditDegradedRetry;
    beat(); // retried after the degraded window
    REQUIRE(rows.size() == 1);
    beat(); // durable now: no further row
    CHECK(rows.size() == 1);
}

// ── #5332: daily-sync skip fleet gauge (REAL store) ───────────────────────────

TEST_CASE("REAL AgentHealthStore: yuzu_fleet_inventory_sync_skipping counts valid streaks > 0",
          "[health_store][sync][skip][real]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // The wire key the agent writes, pinned literally (not re-derived through a builder).
    const char* const k = "yuzu.sync.installed_software.skip_streak";
    const char* const gauge = "yuzu_fleet_inventory_sync_skipping{source=\"installed_software\"} ";
    beat_tags(store, "a", {{k, "9"}});  // accepted: digits only, > 0 (9 = last digit)
    beat_tags(store, "b", {{k, "10"}}); // accepted: multi-digit, contains a 0
    beat_tags(store, "i", {{k, "999999999999999999"}}); // exactly 18 chars: accepted (the cap)
    beat_tags(store, "c", {{k, "0"}});
    beat_tags(store, "d", {});
    beat_tags(store, "e", {{k, "abc"}});
    beat_tags(store, "f", {{k, "-1"}});
    beat_tags(store, "g", {{k, "1234567890123456789"}}); // > 18 chars: over-long, rejected
    beat_tags(store, "h", {{k, ""}});
    beat_tags(store, "j", {{k, "1x"}}); // trailing garbage: the whole value must be digits
    beat_tags(store, "l", {{k, " 5"}}); // leading space: rejected
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), gauge) == 3.0);

    // Recovery: agent "a" heartbeats again without the tag. upsert replaces its tag map, so the
    // count drops (a merge-instead-of-replace regression would leave it at 3).
    beat_tags(store, "a", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), gauge) == 2.0);

    // Every snapshot pruned (0 s window): still PUBLISHED, at 0 - never absent (a
    // server-owned count over the reporting population, the deliberate exception to
    // absent-not-zero, like yuzu_fleet_echo_db_corruption_agents); series_val REQUIREs the
    // series exists.
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    CHECK(series_val(metrics.serialize(), gauge) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: yuzu_fleet_inventory_sync_skipping counts each source on its own series",
          "[health_store][sync][skip][real]") {
    AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // The wire keys the agent writes, pinned literally (not re-derived through a builder).
    const char* const sw = "yuzu.sync.installed_software.skip_streak";
    const char* const prot = "yuzu.sync.protection.skip_streak";
    const char* const sw_gauge = "yuzu_fleet_inventory_sync_skipping{source=\"installed_software\"} ";
    const char* const prot_gauge = "yuzu_fleet_inventory_sync_skipping{source=\"protection\"} ";
    beat_tags(store, "only-protection", {{prot, "3"}});
    beat_tags(store, "both", {{sw, "2"}, {prot, "1"}});
    beat_tags(store, "zero", {{sw, "0"}, {prot, "0"}});
    beat_tags(store, "none", {});
    beat_tags(store, "bad", {{prot, "x"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), sw_gauge) == 1.0);
    CHECK(series_val(metrics.serialize(), prot_gauge) == 2.0);

    // Every snapshot pruned: both series are still published, at 0.
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    CHECK(series_val(metrics.serialize(), sw_gauge) == 0.0);
    CHECK(series_val(metrics.serialize(), prot_gauge) == 0.0);
}

// ── #5403: pending-Spark-Disarm age (fleet MAX) and deadline count (fleet SUM) ────────────
//
// Driven through the REAL AgentHealthStore (see the journal block above for why). The age
// gauge is the one non-SUM row in the health family: a sum of ages is meaningless, so the
// consumer takes the MAX, and "no agent has a Disarm pending" must read ABSENT, never 0.

namespace {

constexpr const char* kDisarmAgeTag = "yuzu.guardian_disarm_pending_age_seconds";
constexpr const char* kDisarmAgeGauge = "yuzu_fleet_guardian_disarm_pending_age_seconds_max";
constexpr const char* kDisarmElapsedTag = "yuzu.guardian_disarm_deadline_elapsed";
constexpr const char* kDisarmElapsedGauge = "yuzu_fleet_guardian_disarm_deadline_elapsed";

void disarm_beat(yuzu::server::detail::AgentHealthStore& store, const std::string& id,
                 const std::vector<std::pair<std::string, std::string>>& kv) {
    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    for (const auto& [k, v] : kv)
        tags[k] = v;
    store.upsert(id, tags);
}

} // namespace

TEST_CASE("REAL AgentHealthStore: pending-Disarm age rolls up as the fleet MAX, not the sum",
          "[guardian][health][rollup][real][disarm]") {
    // The shipped table row is the same string the test drives, so a server-side rename
    // fails here as well as in the pin test.
    REQUIRE(std::string_view(yuzu::server::detail::kGuardianHealthAgeMetrics[0].tag) ==
            kDisarmAgeTag);
    REQUIRE(std::string_view(yuzu::server::detail::kGuardianHealthAgeMetrics[0].gauge) ==
            kDisarmAgeGauge);

    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    disarm_beat(store, "a1", {{kDisarmAgeTag, "30"}});
    disarm_beat(store, "a2", {{kDisarmAgeTag, "200"}});
    disarm_beat(store, "quiet", {}); // no Disarm pending: no tag, contends for no MAX

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, kDisarmAgeGauge) == 200.0); // not 230 (sum), not 30
    CHECK(out.find(std::string(kDisarmAgeGauge) + "{") == std::string::npos); // no labels
}

TEST_CASE("REAL AgentHealthStore: pending-Disarm age is absent (not 0) when no agent reports, "
          "and a published 0 is a real reading",
          "[guardian][health][rollup][real][disarm]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    disarm_beat(store, "quiet1", {});
    disarm_beat(store, "quiet2", {{"yuzu.guardian_unhealthy_suppressed", "3"}}); // other family
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(), kDisarmAgeGauge));

    // An agent whose Disarm has been pending for under a second reports 0: that IS a value.
    disarm_beat(store, "young", {{kDisarmAgeTag, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    REQUIRE(has_unlabelled_series(out, kDisarmAgeGauge));
    CHECK(unlabelled_series(out, kDisarmAgeGauge) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: pending-Disarm age lifecycle - pending, aging, completion, "
          "disappearance",
          "[guardian][health][rollup][real][disarm]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto sweep = [&]() -> std::string {
        store.recompute_metrics(metrics, std::chrono::seconds{300});
        return metrics.serialize();
    };

    disarm_beat(store, "a", {}); // before: nothing pending
    CHECK_FALSE(has_unlabelled_series(sweep(), kDisarmAgeGauge));

    disarm_beat(store, "a", {{kDisarmAgeTag, "2"}}); // a Disarm becomes pending
    CHECK(unlabelled_series(sweep(), kDisarmAgeGauge) == 2.0);

    disarm_beat(store, "a", {{kDisarmAgeTag, "41"}, {kDisarmElapsedTag, "1"}}); // aging, observed
    const std::string aged = sweep();
    CHECK(unlabelled_series(aged, kDisarmAgeGauge) == 41.0);
    CHECK(unlabelled_series(aged, kDisarmElapsedGauge) == 1.0);

    // Completion: the agent stops emitting the age. The gauge disappears; the cumulative
    // count is not undone.
    disarm_beat(store, "a", {{kDisarmElapsedTag, "1"}});
    const std::string done = sweep();
    CHECK_FALSE(has_unlabelled_series(done, kDisarmAgeGauge));
    CHECK(unlabelled_series(done, kDisarmElapsedGauge) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: malformed pending-Disarm age values are rejected, counted, "
          "and never throw or own the MAX",
          "[guardian][health][rollup][real][disarm]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    // Each malformed value from its own agent; none may contribute to the MAX.
    const std::vector<std::string> bad = {"-5",          "abc",        "1.5",        "12x",
                                          " 7",          "1e3",        "inf",        "nan",
                                          "1000000001",  "9999999999", "18446744073709551615",
                                          std::string(4096, '9')};
    int i = 0;
    for (const auto& v : bad)
        disarm_beat(store, "bad" + std::to_string(i++), {{kDisarmAgeTag, v}});
    disarm_beat(store, "good", {{kDisarmAgeTag, "12"}});

    REQUIRE_NOTHROW(store.recompute_metrics(metrics, std::chrono::seconds{300}));
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, kDisarmAgeGauge) == 12.0); // only the honest agent
    // Every rejected value is visible on the family's existing rejection meta-gauge.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") ==
          static_cast<double>(bad.size()));

    // With ONLY malformed reporters the gauge stays absent rather than reading 0.
    yuzu::server::detail::AgentHealthStore only_bad;
    yuzu::MetricsRegistry m2;
    disarm_beat(only_bad, "x", {{kDisarmAgeTag, "-1"}});
    only_bad.recompute_metrics(m2, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(m2.serialize(), kDisarmAgeGauge));
}

TEST_CASE("REAL AgentHealthStore: Disarm deadline count sums across agents and is absent "
          "when nobody reports; the age tag does not widen the counter coverage gauge",
          "[guardian][health][rollup][real][disarm]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    disarm_beat(store, "a1", {{kDisarmElapsedTag, "2"}});
    disarm_beat(store, "a2", {{kDisarmElapsedTag, "5"}, {kDisarmAgeTag, "90"}});
    disarm_beat(store, "age_only", {{kDisarmAgeTag, "10"}}); // age, no counter
    disarm_beat(store, "quiet", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, kDisarmElapsedGauge) == 7.0); // SUM
    CHECK(unlabelled_series(out, kDisarmAgeGauge) == 90.0);    // MAX, over all three tags
    // health_reporting counts agents with a COUNTER tag: a1 and a2, not age_only/quiet.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 2.0);

    yuzu::server::detail::AgentHealthStore none;
    yuzu::MetricsRegistry m2;
    disarm_beat(none, "q", {});
    none.recompute_metrics(m2, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(m2.serialize(), kDisarmElapsedGauge));
}

// ── #5404: the Spark claim-lifecycle counters and the retained-tombstone count (fleet SUM) ──
//
// Driven through the REAL AgentHealthStore, table-driven off the SHIPPED
// kGuardianHealthMetrics, so a row dropped from or mistyped in the table fails here, and a
// literal list pins the eleven #5404 gauge names so a one-sided rename on either side is red.

namespace {

struct ClaimRow {
    const char* tag;
    const char* gauge;
};

constexpr ClaimRow kClaimRows[] = {
    {"yuzu.guardian_orphan_disarms_started", "yuzu_fleet_guardian_orphan_disarms_started"},
    {"yuzu.guardian_dead_watchers_erased_on_lost",
     "yuzu_fleet_guardian_dead_watchers_erased_on_lost"},
    {"yuzu.guardian_tombstones_released_by_reaper",
     "yuzu_fleet_guardian_tombstones_released_by_reaper"},
    {"yuzu.guardian_claim_index_release_failures",
     "yuzu_fleet_guardian_claim_index_release_failures"},
    {"yuzu.guardian_claim_drain_failures", "yuzu_fleet_guardian_claim_drain_failures"},
    {"yuzu.guardian_retained_tombstones", "yuzu_fleet_guardian_retained_tombstones"},
    {"yuzu.guardian_detach_sweep_left_residue", "yuzu_fleet_guardian_detach_sweep_left_residue"},
    {"yuzu.guardian_detach_claim_failures", "yuzu_fleet_guardian_detach_claim_failures"},
    {"yuzu.guardian_detach_post_commit_failures",
     "yuzu_fleet_guardian_detach_post_commit_failures"},
    {"yuzu.guardian_claims_dropped_at_stop", "yuzu_fleet_guardian_claims_dropped_at_stop"},
    {"yuzu.guardian_ack_maint_exceptions", "yuzu_fleet_guardian_ack_maint_exceptions"},
};

bool shipped_table_has(std::string_view tag, std::string_view gauge) {
    for (const auto& m : yuzu::server::detail::kGuardianHealthMetrics)
        if (std::string_view(m.tag) == tag && std::string_view(m.gauge) == gauge)
            return true;
    return false;
}

} // namespace

TEST_CASE("REAL AgentHealthStore: every #5404 claim-lifecycle row sums across agents and "
          "carries its own value",
          "[guardian][health][rollup][real][spark-claim]") {
    for (const auto& r : kClaimRows)
        REQUIRE(shipped_table_has(r.tag, r.gauge)); // the shipped table, not a parallel copy

    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // Row i: agent a1 reports 10+i, agent a2 reports 100*(i+1), so the SUM of every row is
    // distinct from every other row's and from either addend (a MAX or a swapped row is red).
    std::vector<std::pair<std::string, std::string>> a1, a2;
    for (std::size_t i = 0; i < std::size(kClaimRows); ++i) {
        a1.emplace_back(kClaimRows[i].tag, std::to_string(10 + i));
        a2.emplace_back(kClaimRows[i].tag, std::to_string(100 * (i + 1)));
    }
    disarm_beat(store, "a1", a1);
    disarm_beat(store, "a2", a2);
    disarm_beat(store, "quiet", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    for (std::size_t i = 0; i < std::size(kClaimRows); ++i) {
        INFO("gauge " << kClaimRows[i].gauge);
        REQUIRE(has_unlabelled_series(out, kClaimRows[i].gauge));
        CHECK(unlabelled_series(out, kClaimRows[i].gauge) ==
              static_cast<double>((10 + i) + 100 * (i + 1)));
        CHECK(out.find(std::string(kClaimRows[i].gauge) + "{") == std::string::npos); // no labels
    }
    // Two reporters of the counter family; the quiet agent is not one.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 2.0);
}

TEST_CASE("REAL AgentHealthStore: #5404 gauges are absent (not 0) when no agent reports, and "
          "a stale series does not outlive its reporter",
          "[guardian][health][rollup][real][spark-claim]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    disarm_beat(store, "quiet", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    for (const auto& r : kClaimRows)
        CHECK_FALSE(has_unlabelled_series(metrics.serialize(), r.gauge));

    // One agent reports a single row; ONLY that gauge appears.
    disarm_beat(store, "a", {{"yuzu.guardian_retained_tombstones", "4"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    std::string out = metrics.serialize();
    for (const auto& r : kClaimRows) {
        INFO("gauge " << r.gauge);
        if (std::string_view(r.tag) == "yuzu.guardian_retained_tombstones")
            CHECK(unlabelled_series(out, r.gauge) == 4.0);
        else
            CHECK_FALSE(has_unlabelled_series(out, r.gauge));
    }

    // The tombstones are released: the agent stops emitting the tag (sparse 0). The gauge
    // disappears on the next sweep instead of holding its last value.
    disarm_beat(store, "a", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(), "yuzu_fleet_guardian_retained_tombstones"));
}

TEST_CASE("REAL AgentHealthStore: malformed #5404 values are rejected, counted, and never "
          "throw or reach a gauge",
          "[guardian][health][rollup][real][spark-claim]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;

    const std::vector<std::string> bad = {"-5",         "abc",        "1.5",
                                          "12x",        " 7",         "inf",
                                          "1000000001", "18446744073709551615",
                                          std::string(4096, '9')};
    int n = 0;
    for (const auto& r : kClaimRows)
        for (const auto& v : bad)
            disarm_beat(store, "bad" + std::to_string(n++), {{r.tag, v}});

    REQUIRE_NOTHROW(store.recompute_metrics(metrics, std::chrono::seconds{300}));
    const std::string out = metrics.serialize();
    for (const auto& r : kClaimRows) {
        INFO("gauge " << r.gauge);
        CHECK_FALSE(has_unlabelled_series(out, r.gauge)); // only malformed reporters: absent
    }
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") ==
          static_cast<double>(std::size(kClaimRows) * bad.size()));
    // A malformed value is not a parseable counter tag, so nobody counts as reporting.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 0.0);
}

// ── #4472: outstanding-compensation age (fleet MAX) and deadline count (fleet SUM) ────────
//
// Driven through the REAL AgentHealthStore. The age is the age table's second row: a MAX, with
// "no agent has a compensating teardown outstanding" reading ABSENT, never 0. It is a family
// of its own, independent of the pending-Disarm age.

namespace {

constexpr const char* kCompAgeTag = "yuzu.guardian_compensation_pending_age_seconds";
constexpr const char* kCompAgeGauge = "yuzu_fleet_guardian_compensation_pending_age_seconds_max";
constexpr const char* kCompElapsedTag = "yuzu.guardian_compensation_deadline_elapsed";
constexpr const char* kCompElapsedGauge = "yuzu_fleet_guardian_compensation_deadline_elapsed";

} // namespace

TEST_CASE("REAL AgentHealthStore: compensation age rolls up as the fleet MAX, not the sum, "
          "independent of the Disarm age",
          "[guardian][health][rollup][real][compensation]") {
    REQUIRE(std::string_view(yuzu::server::detail::kGuardianHealthAgeMetrics[1].tag) ==
            kCompAgeTag);
    REQUIRE(std::string_view(yuzu::server::detail::kGuardianHealthAgeMetrics[1].gauge) ==
            kCompAgeGauge);

    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    disarm_beat(store, "a1", {{kCompAgeTag, "30"}});
    disarm_beat(store, "a2", {{kCompAgeTag, "200"}, {kDisarmAgeTag, "7"}});
    disarm_beat(store, "quiet", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, kCompAgeGauge) == 200.0); // not 230 (sum), not 30
    CHECK(out.find(std::string(kCompAgeGauge) + "{") == std::string::npos); // no labels
    CHECK(unlabelled_series(out, kDisarmAgeGauge) == 7.0); // its own MAX, not widened by it
}

TEST_CASE("REAL AgentHealthStore: compensation age is absent (not 0) when no agent reports, "
          "and a published 0 is a real reading",
          "[guardian][health][rollup][real][compensation]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    disarm_beat(store, "quiet1", {});
    disarm_beat(store, "quiet2", {{kDisarmAgeTag, "9"}}); // the Disarm age is a different family
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(), kCompAgeGauge));

    disarm_beat(store, "young", {{kCompAgeTag, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    REQUIRE(has_unlabelled_series(out, kCompAgeGauge));
    CHECK(unlabelled_series(out, kCompAgeGauge) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: compensation age lifecycle - owed, aging, finished, "
          "disappearance",
          "[guardian][health][rollup][real][compensation]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto sweep = [&]() -> std::string {
        store.recompute_metrics(metrics, std::chrono::seconds{300});
        return metrics.serialize();
    };

    disarm_beat(store, "a", {});
    CHECK_FALSE(has_unlabelled_series(sweep(), kCompAgeGauge));

    disarm_beat(store, "a", {{kCompAgeTag, "2"}});
    CHECK(unlabelled_series(sweep(), kCompAgeGauge) == 2.0);

    disarm_beat(store, "a", {{kCompAgeTag, "41"}, {kCompElapsedTag, "1"}});
    const std::string aged = sweep();
    CHECK(unlabelled_series(aged, kCompAgeGauge) == 41.0);
    CHECK(unlabelled_series(aged, kCompElapsedGauge) == 1.0);

    // The teardown finishes: the agent stops emitting the age, the gauge disappears, the
    // cumulative count is not undone.
    disarm_beat(store, "a", {{kCompElapsedTag, "1"}});
    const std::string done = sweep();
    CHECK_FALSE(has_unlabelled_series(done, kCompAgeGauge));
    CHECK(unlabelled_series(done, kCompElapsedGauge) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: malformed compensation age values are rejected into "
          "yuzu_fleet_guardian_health_tag_rejected, never throw, never own the MAX",
          "[guardian][health][rollup][real][compensation]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    const std::vector<std::string> bad = {"-5",         "abc",        "1.5",        "12x",
                                          " 7",         "1e3",        "inf",        "nan",
                                          "1000000001", "9999999999", "18446744073709551615",
                                          std::string(4096, '9')};
    int i = 0;
    for (const auto& v : bad)
        disarm_beat(store, "bad" + std::to_string(i++), {{kCompAgeTag, v}});
    disarm_beat(store, "good", {{kCompAgeTag, "12"}});

    REQUIRE_NOTHROW(store.recompute_metrics(metrics, std::chrono::seconds{300}));
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, kCompAgeGauge) == 12.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") ==
          static_cast<double>(bad.size()));

    yuzu::server::detail::AgentHealthStore only_bad;
    yuzu::MetricsRegistry m2;
    disarm_beat(only_bad, "x", {{kCompAgeTag, "-1"}});
    only_bad.recompute_metrics(m2, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(m2.serialize(), kCompAgeGauge));
}

TEST_CASE("REAL AgentHealthStore: compensation deadline count sums across agents, is absent "
          "when nobody reports, and the age tag does not widen the counter coverage gauge",
          "[guardian][health][rollup][real][compensation]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    disarm_beat(store, "a1", {{kCompElapsedTag, "2"}});
    disarm_beat(store, "a2", {{kCompElapsedTag, "5"}, {kCompAgeTag, "90"}});
    disarm_beat(store, "age_only", {{kCompAgeTag, "10"}});
    disarm_beat(store, "quiet", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const std::string out = metrics.serialize();
    CHECK(unlabelled_series(out, kCompElapsedGauge) == 7.0); // SUM
    CHECK(unlabelled_series(out, kCompAgeGauge) == 90.0);    // MAX over all three tags
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 2.0);

    yuzu::server::detail::AgentHealthStore none;
    yuzu::MetricsRegistry m2;
    disarm_beat(none, "q", {});
    none.recompute_metrics(m2, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(m2.serialize(), kCompElapsedGauge));
}

// ── Wire-format edge values of the health tag parse ──────────────────────
//
// Pinned for BOTH a SUM row (a #5404 counter) and an AGE row (the #5403 Disarm age): each goes
// through the shared parse_guardian_health_count, but the two accumulate in different loops of
// AgentHealthStore::recompute_metrics, so a regression in one loop is only visible here.

TEST_CASE("REAL AgentHealthStore: health tag wire-format edge values - sign / radix / padding "
          "rejected, the 1e9 ceiling inclusive, an EMPTY value skipped uncounted",
          "[guardian][health][rollup][real][spark-claim]") {
    struct Edge {
        const char* tag;
        const char* gauge;
        bool is_age;
    };
    // One SUM row and one AGE row.
    const Edge edges[] = {
        {"yuzu.guardian_retained_tombstones", "yuzu_fleet_guardian_retained_tombstones", false},
        {kDisarmAgeTag, kDisarmAgeGauge, true},
    };
    // Each is parsed as a FULL token: a leading '+', a hex prefix and ANY padding are rejected,
    // not trimmed; 1e9 + 1 and an 11-digit value are over the ceiling / digit cap. All are
    // counted in yuzu_fleet_guardian_health_tag_rejected and none reaches a gauge.
    // "00000000001" is 11 characters: the digit cap rejects it before its value is considered.
    const std::vector<std::string> rejected = {"+5",         "0x10",        " 5",
                                               "5 ",         "1000000001",  "10000000000",
                                               "00000000001"};
    for (const auto& e : edges) {
        INFO("row " << e.tag);
        {
            yuzu::server::detail::AgentHealthStore store;
            yuzu::MetricsRegistry metrics;
            int i = 0;
            for (const auto& v : rejected)
                disarm_beat(store, "bad" + std::to_string(i++), {{e.tag, v}});
            REQUIRE_NOTHROW(store.recompute_metrics(metrics, std::chrono::seconds{300}));
            const std::string out = metrics.serialize();
            CHECK_FALSE(has_unlabelled_series(out, e.gauge));
            CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") ==
                  static_cast<double>(rejected.size()));
        }
        {
            // The ceiling itself (1e9) is accepted: the bound is inclusive.
            yuzu::server::detail::AgentHealthStore store;
            yuzu::MetricsRegistry metrics;
            disarm_beat(store, "ceiling", {{e.tag, "1000000000"}});
            store.recompute_metrics(metrics, std::chrono::seconds{300});
            const std::string out = metrics.serialize();
            REQUIRE(has_unlabelled_series(out, e.gauge));
            CHECK(unlabelled_series(out, e.gauge) == 1'000'000'000.0);
            CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 0.0);
        }
        {
            // DELIBERATE, ACCEPTED behaviour: an EMPTY value is skipped before the
            // parse, so it is neither a report nor a rejection. The agent's emitters never write
            // an empty value (a zero counter writes NO tag, an absent age writes NO tag), so an
            // empty value can only come from a hand-forged heartbeat; it is therefore a no-op,
            // not a signal. The HELP text of yuzu_fleet_guardian_health_tag_rejected and
            // metrics.md state this; if it is ever tightened to count empties, change this
            // test, that HELP and metrics.md together.
            yuzu::server::detail::AgentHealthStore store;
            yuzu::MetricsRegistry metrics;
            disarm_beat(store, "empty", {{e.tag, ""}});
            store.recompute_metrics(metrics, std::chrono::seconds{300});
            const std::string out = metrics.serialize();
            CHECK_FALSE(has_unlabelled_series(out, e.gauge));
            CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 0.0);
        }
    }
}

// ── #3663: agent command-dedup store fleet telemetry (REAL store) ───────────────
//
// The dedup gauges COUNT AGENTS (not sum per-process counters) and are published every sweep,
// 0 included; only the capacity MAX is absent-not-zero. See server/core/src/dedup_fleet_tags.hpp.

namespace {
std::string dedup_sweep(const std::vector<
                        std::pair<std::string, std::vector<std::pair<std::string, std::string>>>>&
                            agents) {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    for (const auto& [id, kv] : agents)
        beat_tags(store, id, kv);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    return metrics.serialize();
}
} // namespace

TEST_CASE("REAL AgentHealthStore: dedup_degraded is a live 0/1 flag; reporting and rejected "
          "are the denominators",
          "[health_store][dedup_fleet][real]") {
    const auto out = dedup_sweep({
        {"a", {{"yuzu.dedup_degraded", "1"}}},       // counted + reporting
        {"b", {{"yuzu.dedup_degraded", "0"}}},       // reporting, not counted
        {"c", {}},                                   // older agent: not reporting, not rejected
        {"d", {{"yuzu.dedup_degraded", "2"}}},       // a flag that reads 2 is forged: rejected
        {"e", {{"yuzu.dedup_degraded", "garbage"}}}, // rejected
        {"f", {{"yuzu.dedup_degraded", ""}}},        // present-but-empty: rejected
    });
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_store_degraded ") == 1.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_reporting ") == 2.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 3.0);
}

TEST_CASE("REAL AgentHealthStore: every dedup count gauge is published at 0 on an empty fleet",
          "[health_store][dedup_fleet][real]") {
    // Server-owned counts over the reporting population: a flat 0 is a measurement, and
    // `reporting` = 0 is what says nobody is being measured. Only rows_max is absent.
    const auto out = dedup_sweep({});
    for (const auto& m : yuzu::server::detail::kDedupAgentCountMetrics)
        CHECK(series_val(out, std::string(m.gauge) + " ") == 0.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_reporting ") == 0.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 0.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_dedup_rows_max"));
}

TEST_CASE("REAL AgentHealthStore: dedup counter gauges count agents with a value > 0",
          "[health_store][dedup_fleet][real]") {
    for (const auto& m : yuzu::server::detail::kDedupAgentCountMetrics) {
        if (m.kind != yuzu::server::detail::DedupCountKind::kPositiveCounter)
            continue;
        INFO("tag: " << m.tag);
        const auto out = dedup_sweep({
            {"a", {{m.tag, "5"}}},           // counted (and one agent only once, however large)
            {"b", {{m.tag, "1"}}},           // counted
            {"c", {{m.tag, "0"}}},           // valid reading, not counted
            {"d", {}},                       // absent: not counted, not rejected
            {"e", {{m.tag, "-1"}}},          // rejected
            {"f", {{m.tag, "garbage"}}},     // rejected
            {"g", {{m.tag, "1000000001"}}},  // above the plausibility ceiling: rejected, not clamped
            {"h", {{m.tag, "12345678901"}}}, // over 10 chars: rejected
            {"i", {{m.tag, "18446744073709551617"}}}, // 2^64+1: wraps to 1 without the cap
        });
        CHECK(series_val(out, std::string(m.gauge) + " ") == 2.0);
        CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 5.0);
        // No cross-talk: every OTHER count gauge stays 0 when only this tag is set.
        for (const auto& other : yuzu::server::detail::kDedupAgentCountMetrics)
            if (std::string(other.gauge) != m.gauge)
                CHECK(series_val(out, std::string(other.gauge) + " ") == 0.0);
    }
}

TEST_CASE("REAL AgentHealthStore: an agent restart (counter back to 0) leaves the count",
          "[health_store][dedup_fleet][real]") {
    // The reason this is an agent COUNT rather than a fleet sum: the counters are per-process,
    // so a restart that zeroes one must not look like a negative increment - it just stops
    // being counted.
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    beat_tags(store, "a", {{"yuzu.dedup_degraded", "0"}, {"yuzu.dedup_record_errors", "7"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), "yuzu_fleet_agents_dedup_record_erroring ") == 1.0);

    beat_tags(store, "a", {{"yuzu.dedup_degraded", "0"}, {"yuzu.dedup_record_errors", "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), "yuzu_fleet_agents_dedup_record_erroring ") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: dedup_rows_max is the fleet MAX and absent when unreported",
          "[health_store][dedup_fleet][real]") {
    const char* k = "yuzu.dedup_rows";
    {
        const auto out = dedup_sweep({
            {"a", {{k, "100"}}},
            {"b", {{k, "20512"}}},
            {"c", {{k, "0"}}},        // a valid reading: an empty store is still a reading
            {"d", {}},                // absent
            {"e", {{k, "garbage"}}},  // rejected: must not win the MAX nor be clamped into it
            {"f", {{k, "4000000000"}}}, // above the ceiling: rejected
        });
        CHECK(series_val(out, "yuzu_fleet_dedup_rows_max ") == 20512.0);
        CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 2.0);
    }
    {
        // Only a zero reading: the gauge exists and is 0 - a measurement, not an absence.
        const auto out = dedup_sweep({{"a", {{k, "0"}}}});
        CHECK(series_val(out, "yuzu_fleet_dedup_rows_max ") == 0.0);
    }
    {
        // Nobody reported a VALID value (one agent sent only garbage): ABSENT, never a
        // fabricated 0, and the garbage is visible in the rejected meta-gauge instead.
        const auto out = dedup_sweep({{"a", {{k, "garbage"}}}, {"b", {}}});
        CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_dedup_rows_max"));
        CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 1.0);
    }
}

TEST_CASE("REAL AgentHealthStore: a stale dedup_rows_max series does not outlive its reporter",
          "[health_store][dedup_fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    beat_tags(store, "a", {{"yuzu.dedup_rows", "500"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), "yuzu_fleet_dedup_rows_max ") == 500.0);

    // The same agent's next heartbeat no longer carries the tag (e.g. its count went unknown).
    beat_tags(store, "a", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(metrics.serialize(), "yuzu_fleet_dedup_rows_max"));
}

TEST_CASE("REAL AgentHealthStore: one agent with several bad dedup tags is rejected once",
          "[health_store][dedup_fleet][real]") {
    const auto out = dedup_sweep({
        {"a",
         {{"yuzu.dedup_degraded", "7"},
          {"yuzu.dedup_replays", "x"},
          {"yuzu.dedup_rows", "-3"}}},
    });
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 1.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_reporting ") == 0.0); // its flag was rejected
}

TEST_CASE("REAL AgentHealthStore: a valid degraded flag with a rejected rows tag counts once each",
          "[health_store][dedup_fleet][real]") {
    // reporting = 1 (the flag is valid), rejected = 1 (the rows tag is not), and an absent rows
    // series (nothing valid to take a MAX of).
    const auto out = dedup_sweep({
        {"a", {{"yuzu.dedup_degraded", "0"}, {"yuzu.dedup_rows", "garbage"}}},
    });
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_reporting ") == 1.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 1.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_dedup_rows_max"));
}

TEST_CASE("REAL AgentHealthStore: a counter can count an agent whose flag was rejected",
          "[health_store][dedup_fleet][real]") {
    // Documented in the reporting HELP: the counts are NOT bounded by `reporting`. An agent whose
    // degraded flag is forged (2) is not reporting, but its valid claim_errors still counts.
    const auto out = dedup_sweep({
        {"a", {{"yuzu.dedup_degraded", "2"}, {"yuzu.dedup_claim_errors", "5"}}},
    });
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_reporting ") == 0.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_claim_erroring ") == 1.0);
    CHECK(series_val(out, "yuzu_fleet_agents_dedup_tag_rejected ") == 1.0);
}

// ── #2240: yuzu_fleet_guardian_backend{os,backend} ──────────────────────────────────────
//
// REAL AgentHealthStore, not TestAgentHealthStore (header rule, lines 4-23): the mirror has no
// guardian_backend code, so only the shipped store can make these red when the publisher is
// deleted. The gauge is a CATEGORICAL partition count: each recognised agent lands in exactly
// one {os,backend} series. A missing tag is NotReported (never `legacy`), a non-empty value
// outside the closed table is REJECTED (counted in _tag_rejected, in no bucket). Gauge and meta
// gauge names are typed out here on purpose: the pin test
// (test_guardian_backend_fleet_tags.cpp) binds them to the shipped header constants.

namespace {

struct BackendBeat {
    std::string id;
    std::string os; // empty => omit yuzu.os
    std::optional<std::string> backend; // nullopt => omit the tag
};

std::string backend_sweep(const std::vector<BackendBeat>& beats,
                          std::chrono::seconds staleness = std::chrono::seconds{300}) {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    for (const auto& b : beats) {
        google::protobuf::Map<std::string, std::string> tags;
        if (!b.os.empty())
            tags["yuzu.os"] = b.os;
        if (b.backend)
            tags["yuzu.guardian_backend"] = *b.backend;
        store.upsert(b.id, tags);
    }
    store.recompute_metrics(metrics, staleness);
    return metrics.serialize();
}

std::string backend_series(const std::string& os, const std::string& backend) {
    return "yuzu_fleet_guardian_backend{os=\"" + os + "\",backend=\"" + backend + "\"} ";
}

bool has_backend_sample(const std::string& out, const std::string& series) {
    return out.find("\n" + series) != std::string::npos;
}

} // namespace

TEST_CASE("REAL AgentHealthStore: guardian backend is a per-os partition count",
          "[guardian][backend][rollup][real]") {
    const auto out = backend_sweep({
        {"l1", "linux", "legacy"},
        {"l2", "linux", "legacy"},
        {"l3", "linux", "spark"},
        {"l4", "linux", "spark_failed"},
        {"w1", "windows", "unwired"},
        {"w2", "windows", "legacy"},
    });
    CHECK(series_val(out, backend_series("linux", "legacy")) == 2.0);
    CHECK(series_val(out, backend_series("linux", "spark")) == 1.0);
    CHECK(series_val(out, backend_series("linux", "spark_failed")) == 1.0);
    CHECK(series_val(out, backend_series("windows", "unwired")) == 1.0);
    CHECK(series_val(out, backend_series("windows", "legacy")) == 1.0);
    // Partition: reporting is the sum of every series, one agent in exactly one bucket.
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_reporting ") == 6.0);
    // Absent-not-zero: a (os,backend) pair nobody reports is never pre-seeded, and an OS with
    // no reporting agent has no series at all.
    CHECK_FALSE(has_backend_sample(out, backend_series("linux", "unwired")));
    CHECK_FALSE(has_backend_sample(out, backend_series("windows", "spark")));
    CHECK(out.find("yuzu_fleet_guardian_backend{os=\"darwin\"") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: a missing guardian backend tag is NotReported, never legacy",
          "[guardian][backend][rollup][real]") {
    // Two agents that never send the tag (old agent, no Guardian, a faulted Group C beat, a
    // stopping agent) and one honest legacy. Reading absence as `legacy` would make the
    // pre-flip fleet look 100 percent reporting legacy when it is not.
    const auto out = backend_sweep({
        {"old-1", "linux", std::nullopt},
        {"old-2", "linux", std::nullopt},
        {"honest", "linux", "legacy"},
    });
    CHECK(series_val(out, backend_series("linux", "legacy")) == 1.0);
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_reporting ") == 1.0);
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_tag_rejected ") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: a forged guardian backend value pages on no bucket",
          "[guardian][backend][rollup][real]") {
    // Strict, case-sensitive, closed-set parse: unknown, differently cased, padded, numeric,
    // oversized and unterminated values contribute to NO bucket (never `legacy`, never
    // `spark_failed`) and are counted once each in _tag_rejected. A present-empty value is
    // NotReported, not rejected.
    std::vector<BackendBeat> beats = {
        {"honest", "linux", "spark_failed"},
        {"empty", "linux", std::string{}},
        {"f1", "linux", "Legacy"},
        {"f2", "linux", "LEGACY"},
        {"f3", "linux", " legacy"},
        {"f4", "linux", "legacy "},
        {"f5", "linux", "spark_failed\n"},
        {"f6", "linux", "0"},
        {"f7", "linux", "true"},
        {"f8", "linux", "spark-failed"},
        {"f9", "linux", "a-future-backend"},
        {"f10", "linux", "legacy,spark"},
        {"f11", "linux", std::string("legacy\0x", 8)},
        {"huge", "linux", std::string(4u * 1024u * 1024u, 'x')},
    };
    const auto out = backend_sweep(beats);
    CHECK(series_val(out, backend_series("linux", "spark_failed")) == 1.0);
    CHECK_FALSE(has_backend_sample(out, backend_series("linux", "legacy")));
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_tag_rejected ") == 12.0);
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_reporting ") == 1.0);
    // The forged payload never becomes a label value.
    CHECK(out.find("a-future-backend") == std::string::npos);
    CHECK(out.find("xxxxxxxx") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: a stale agent leaves the guardian backend gauge",
          "[guardian][backend][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    tags["yuzu.guardian_backend"] = "legacy";
    store.upsert("doomed", tags);

    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(series_val(metrics.serialize(), backend_series("linux", "legacy")) == 1.0);

    // Zero window: the prune runs before accumulation, so the aged-out agent is not counted.
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    const auto out = metrics.serialize();
    CHECK_FALSE(has_backend_sample(out, backend_series("linux", "legacy")));
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_reporting ") == 0.0);
}

TEST_CASE("REAL AgentHealthStore: a backend change moves the agent between series",
          "[guardian][backend][rollup][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto beat = [&](const std::string& backend) {
        google::protobuf::Map<std::string, std::string> tags;
        tags["yuzu.os"] = "linux";
        tags["yuzu.guardian_backend"] = backend;
        store.upsert("flip", tags); // upsert REPLACES the whole tag map
    };
    beat("legacy");
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    REQUIRE(series_val(metrics.serialize(), backend_series("linux", "legacy")) == 1.0);

    beat("spark");
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, backend_series("linux", "spark")) == 1.0);
    // The old series is cleared each sweep, not left at a stale 1.
    CHECK_FALSE(has_backend_sample(out, backend_series("linux", "legacy")));
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_reporting ") == 1.0);
}

TEST_CASE("REAL AgentHealthStore: guardian backend os label is allowlisted",
          "[guardian][backend][rollup][real]") {
    const auto out = backend_sweep({
        {"a", "freebsd", "legacy"},
        {"b", "Windows", "legacy"},
        {"c", "", "legacy"},
        {"d", "pwn-uniquely-named-series", "legacy"},
    });
    CHECK(series_val(out, backend_series("other", "legacy")) == 3.0);
    CHECK(series_val(out, backend_series("unknown", "legacy")) == 1.0);
    CHECK(out.find("pwn-") == std::string::npos);
    CHECK(out.find("freebsd") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: guardian backend meta gauges publish at zero, family stays absent",
          "[guardian][backend][rollup][real]") {
    // Quiet fleet: nobody reports. The two unlabelled meta gauges are published every sweep
    // (including 0, so their absence means the sweep did not run); the labelled family has no
    // sample at all.
    const auto out = backend_sweep({{"a", "linux", std::nullopt}});
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_reporting ") == 0.0);
    CHECK(series_val(out, "yuzu_fleet_guardian_backend_tag_rejected ") == 0.0);
    CHECK(out.find("\nyuzu_fleet_guardian_backend{") == std::string::npos);
}

// ── dex_observer_for (the Apps page's live observer split) ───────────────────

namespace {
void observer_beat(yuzu::server::detail::AgentHealthStore& store, const std::string& id,
                   const std::optional<std::string>& armed) {
    google::protobuf::Map<std::string, std::string> tags;
    tags["yuzu.os"] = "linux";
    if (armed)
        tags[std::string(yuzu::server::detail::kDexObserverArmedTag)] = *armed;
    store.upsert(id, tags);
}
} // namespace

TEST_CASE("REAL AgentHealthStore dex_observer_for: tag 1 is Armed, 0 is Disarmed, everything else "
          "is NoneReported",
          "[dex][observer][real]") {
    using yuzu::server::DexObserverState;
    yuzu::server::detail::AgentHealthStore store;
    observer_beat(store, "armed", "1");
    observer_beat(store, "disarmed", "0");
    observer_beat(store, "absent", std::nullopt);
    observer_beat(store, "other", "yes");
    observer_beat(store, "empty", "");
    const std::vector<std::string> ids{"armed", "disarmed", "absent", "other", "empty", "unknown"};
    const auto out = store.dex_observer_for(ids, std::chrono::seconds{300});
    REQUIRE(out.size() == ids.size());
    CHECK(out[0] == DexObserverState::Armed);
    CHECK(out[1] == DexObserverState::Disarmed);
    CHECK(out[2] == DexObserverState::NoneReported);
    CHECK(out[3] == DexObserverState::NoneReported);
    CHECK(out[4] == DexObserverState::NoneReported);
    CHECK(out[5] == DexObserverState::NoneReported); // an id the store has never seen
    // A negative window makes every snapshot stale, deterministically (no clock to wait on).
    for (const auto s : store.dex_observer_for(ids, std::chrono::seconds{-1}))
        CHECK(s == DexObserverState::NoneReported);
}

TEST_CASE("REAL AgentHealthStore dex_observer_for: aligned with the input, duplicates and all, and "
          "one entry per id across more than one slice",
          "[dex][observer][real]") {
    using yuzu::server::DexObserverState;
    using yuzu::server::detail::kGuardianBackendSlice;
    yuzu::server::detail::AgentHealthStore store;
    CHECK(store.dex_observer_for({}, std::chrono::seconds{300}).empty());
    observer_beat(store, "a", "1");
    observer_beat(store, "b", "0");
    const std::vector<std::string> dup{"b", "a", "b", "missing", "a"};
    const auto small = store.dex_observer_for(dup, std::chrono::seconds{300});
    REQUIRE(small.size() == dup.size());
    CHECK(small[0] == DexObserverState::Disarmed);
    CHECK(small[1] == DexObserverState::Armed);
    CHECK(small[2] == DexObserverState::Disarmed);
    CHECK(small[3] == DexObserverState::NoneReported);
    CHECK(small[4] == DexObserverState::Armed);

    const std::size_t n = (2 * kGuardianBackendSlice) + 7;
    std::vector<std::string> ids;
    ids.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        ids.push_back("sl-" + std::to_string(i));
        if (i % 3 != 2)
            observer_beat(store, ids.back(), i % 3 == 0 ? "1" : "0");
    }
    const auto big = store.dex_observer_for(ids, std::chrono::seconds{300});
    REQUIRE(big.size() == n);
    for (std::size_t i = 0; i < n; ++i)
        CHECK(big[i] == (i % 3 == 0   ? DexObserverState::Armed
                         : i % 3 == 1 ? DexObserverState::Disarmed
                                      : DexObserverState::NoneReported));
}

TEST_CASE("REAL AgentHealthStore: the disarmed gauge reads the same tag constant",
          "[dex][observer][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    observer_beat(store, "x", "0");
    observer_beat(store, "y", "1");
    observer_beat(store, "z", "0");
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(metrics.serialize().find("yuzu_fleet_agents_dex_observer_disarmed 2") != std::string::npos);
}

// ── #7658: the Spark runtime catch-counter fault trio (REAL store) ─────────────────────────────
//
// A COUNT OF AGENTS per `os`, in the dedup shape: `_reporting{os}` (the denominator: agents whose
// presence tag parsed) and `_tag_rejected{os}` publish for every os the sweep saw INCLUDING 0; a
// count publishes (0 included) only where `_reporting{os}` is above 0, and is ABSENT elsewhere.
// See server/core/src/guardian_health_fleet_tags.hpp (kGuardianSparkFaultMetrics).

namespace {

using FaultBeat = std::pair<std::string, std::vector<std::pair<std::string, std::string>>>;

constexpr const char* kFaultProbe = "yuzu.guardian_health_probe_failures";
constexpr const char* kFaultSnap = "yuzu.guardian_sweep_snapshot_failures";
constexpr const char* kFaultQuery = "yuzu.guardian_sweep_health_query_failures";

/// One heartbeat with an EXPLICIT os (an empty os omits yuzu.os, which buckets as "unknown").
void fault_beat(yuzu::server::detail::AgentHealthStore& store, const std::string& id,
                const std::string& os, const std::vector<std::pair<std::string, std::string>>& kv) {
    google::protobuf::Map<std::string, std::string> tags;
    if (!os.empty())
        tags["yuzu.os"] = os;
    for (const auto& [k, v] : kv)
        tags[k] = v;
    store.upsert(id, tags);
}

/// `name{os="<os>"} `: the exact series prefix, so a value read cannot match the HELP line.
std::string fault_series(const std::string& gauge, const std::string& os) {
    return gauge + "{os=\"" + os + "\"} ";
}

bool fault_has_series(const std::string& out, const std::string& gauge, const std::string& os) {
    return out.find("\n" + fault_series(gauge, os)) != std::string::npos;
}

/// Every one of the five fault families' series names for one os, for an "all absent" check.
std::vector<std::string> fault_all_gauges() {
    std::vector<std::string> g{yuzu::server::detail::kGuardianSparkFaultReportingGauge,
                               yuzu::server::detail::kGuardianSparkFaultTagRejectedGauge};
    for (const auto& m : yuzu::server::detail::kGuardianSparkFaultMetrics)
        g.emplace_back(m.gauge);
    return g;
}

const std::string kRep = yuzu::server::detail::kGuardianSparkFaultReportingGauge;
const std::string kRej = yuzu::server::detail::kGuardianSparkFaultTagRejectedGauge;
const std::string kProbeG = "yuzu_fleet_agents_guardian_health_probe_failures";
const std::string kSnapG = "yuzu_fleet_agents_guardian_sweep_snapshot_failures";
const std::string kQueryG = "yuzu_fleet_agents_guardian_sweep_health_query_failures";

} // namespace

TEST_CASE("REAL AgentHealthStore: guardian spark fault counts publish 0 once an agent reports and "
          "none has faulted",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // Two measured-clean Spark-path agents: all three tags present at 0.
    fault_beat(store, "a", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "b", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, fault_series(kRep, "linux")) == 2.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) == 0.0);
    // A measured clean fleet is a published 0, not an absent series.
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kSnapG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault counts are ABSENT when nobody reports "
          "(a build with no export is never a clean fleet)",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // Agents that predate the export or run the legacy path ship none of the three tags.
    fault_beat(store, "old1", "linux", {});
    fault_beat(store, "old2", "windows", {{"yuzu.guardian_unhealthy_suppressed", "3"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    // The denominator and rejected meta publish 0 for each os the sweep saw ...
    CHECK(series_val(out, fault_series(kRep, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kRep, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kRej, "windows")) == 0.0);
    // ... and the counts do not exist anywhere: absent means "not measured".
    for (const auto& os : {"linux", "windows", "darwin", "other", "unknown"})
        for (const auto* g : {&kProbeG, &kSnapG, &kQueryG})
            CHECK_FALSE(fault_has_series(out, *g, os));
    // An empty fleet has no os to publish: nothing at all, no fabricated series.
    yuzu::server::detail::AgentHealthStore empty;
    yuzu::MetricsRegistry m2;
    empty.recompute_metrics(m2, std::chrono::seconds{300});
    const auto out2 = m2.serialize();
    for (const auto& g : fault_all_gauges())
        CHECK(out2.find("\n" + g + "{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault counts count agents with a value above 0, "
          "each tag on its own gauge",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // Distinct per-tag populations (3 / 2 / 1) so a swapped column in the accumulate shows.
    fault_beat(store, "a", "linux", {{kFaultProbe, "5"}, {kFaultSnap, "1"}, {kFaultQuery, "9"}});
    fault_beat(store, "b", "linux", {{kFaultProbe, "1"}, {kFaultSnap, "7"}, {kFaultQuery, "0"}});
    fault_beat(store, "c", "linux", {{kFaultProbe, "2"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "d", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, fault_series(kRep, "linux")) == 4.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 3.0); // a, b, c; "5" is one agent
    CHECK(series_val(out, fault_series(kSnapG, "linux")) == 2.0);  // a, b
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 1.0); // a
    CHECK(series_val(out, fault_series(kRej, "linux")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault forged values are counted in tag_rejected "
          "and never summed or clamped",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "linux", {{kFaultProbe, "1"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    // A forged value on a NON-presence tag: the agent is still measured (presence parsed) and is
    // counted ONCE in tag_rejected, however many of its tags are bad; the valid probe value counts.
    fault_beat(store, "bad_query", "linux",
               {{kFaultProbe, "1"}, {kFaultSnap, "-1"}, {kFaultQuery, "garbage"}});
    // A forged PRESENCE tag: the agent is not measured and contributes to no count, even though
    // its other tag is valid and above 0.
    fault_beat(store, "bad_presence", "linux", {{kFaultProbe, "1000000001"}, {kFaultSnap, "5"}});
    // Over-length, 2^64+1 (wraps to 1 without the digit cap) and present-but-empty are all refused.
    // Each sends the FULL trio with the bad value on exactly ONE tag, so the classifier (not the
    // partial-set rule) is what refuses it: "long" on the presence tag (not measured), "wrap" and
    // "empty" on a sibling (measured, the refused row left out of its count).
    fault_beat(store, "long", "linux",
               {{kFaultProbe, "12345678901"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "wrap", "linux",
               {{kFaultProbe, "0"}, {kFaultSnap, "18446744073709551617"}, {kFaultQuery, "0"}});
    fault_beat(store, "empty", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, ""}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, fault_series(kRej, "linux")) == 5.0); // everyone but "ok"
    // ok, bad_query, wrap, empty: a refused SIBLING value stays measured; a refused presence tag
    // ("long", "bad_presence") does not.
    CHECK(series_val(out, fault_series(kRep, "linux")) == 4.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 2.0); // ok, bad_query: never 1e9+1
    CHECK(series_val(out, fault_series(kSnapG, "linux")) ==
          0.0); // "-1", wrap's 2^64+1 and bad_presence's 5 dropped
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 0.0); // "garbage" dropped
}

TEST_CASE(
    "REAL AgentHealthStore: guardian spark fault count drops on an agent restart and on age-out",
    "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "linux", {{kFaultProbe, "4"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    CHECK(series_val(metrics.serialize(), fault_series(kProbeG, "linux")) == 1.0);

    // Restart: the process counters are back at 0 on the next heartbeat, so the agent just stops
    // being counted (still measured, so the series is a published 0, not absent).
    fault_beat(store, "a", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kRep, "linux")) == 1.0);

    // Age-out: an agent beyond the staleness window leaves the population. The os it was the only
    // reporter for loses every series (the family is cleared just before the republish).
    fault_beat(store, "a", "linux", {{kFaultProbe, "4"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    out = metrics.serialize();
    for (const auto& g : fault_all_gauges())
        CHECK_FALSE(fault_has_series(out, g, "linux"));
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault gauges are bucketed per normalized os",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "w", "windows", {{kFaultProbe, "2"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "l1", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "1"}});
    fault_beat(store, "l2", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "d", "darwin", {{kFaultProbe, "0"}, {kFaultSnap, "3"}, {kFaultQuery, "0"}});
    // An agent-controlled os string collapses to "other", a missing one to "unknown": the label
    // value is never agent bytes, so a spray cannot mint series.
    fault_beat(store, "o", "plan9\"} injected",
               {{kFaultProbe, "1"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "u", "", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, fault_series(kRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kRep, "linux")) == 2.0);
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kRep, "darwin")) == 1.0);
    CHECK(series_val(out, fault_series(kSnapG, "darwin")) == 1.0); // one agent, once
    CHECK(series_val(out, fault_series(kRep, "other")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "other")) == 1.0);
    CHECK(series_val(out, fault_series(kRep, "unknown")) == 1.0);
    CHECK(out.find("injected") == std::string::npos);
    // A cross-os bucket never leaks: windows has no snapshot-failure agent.
    CHECK(series_val(out, fault_series(kSnapG, "windows")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault count rows are absent for an os with no "
          "measured agent even beside a measured os",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "w", "windows", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "l", "linux", {}); // an old agent: seen, not measured
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kRep, "linux")) == 0.0);
    for (const auto* g : {&kProbeG, &kSnapG, &kQueryG})
        CHECK_FALSE(fault_has_series(out, *g, "linux"));
}

TEST_CASE("REAL AgentHealthStore: the two routine guardian counters sum, sparse and absent when "
          "unreported",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(
        store, "a", "linux",
        {{"yuzu.guardian_rules_skipped", "10"}, {"yuzu.guardian_rules_rebuilt_unhealthy", "2"}});
    fault_beat(store, "b", "linux", {{"yuzu.guardian_rules_skipped", "5"}});
    fault_beat(store, "c", "linux", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_skipped") == 15.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_rebuilt_unhealthy") == 2.0);

    yuzu::server::detail::AgentHealthStore none;
    yuzu::MetricsRegistry m2;
    fault_beat(none, "c", "linux", {});
    none.recompute_metrics(m2, std::chrono::seconds{300});
    out = m2.serialize();
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_rules_skipped"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_rules_rebuilt_unhealthy"));
}

// ── #7658 fix round: a PARTIAL fault tag set (CH-1 / UP-2) ─────────────────────────────────────
//
// An agent is measured only if the presence tag parsed AND both siblings are present (the agent
// writes the presence tag LAST, so a half-written set is the signature of a failed emit or a
// forged heartbeat). A partial set counts the agent once in `_tag_rejected` and in NO count and NOT
// in `_reporting`: never a clean 0 for a counter nobody sent.

TEST_CASE("REAL AgentHealthStore: guardian spark fault presence valid with a sibling ABSENT is "
          "rejected, not reporting, not counted",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "full", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    // Presence tag above 0 but BOTH siblings missing, and a one-sibling-missing variant.
    fault_beat(store, "no_sibs", "linux", {{kFaultProbe, "5"}});
    fault_beat(store, "no_query", "linux", {{kFaultProbe, "5"}, {kFaultSnap, "2"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, fault_series(kRep, "linux")) == 1.0); // only "full"
    CHECK(series_val(out, fault_series(kRej, "linux")) == 2.0); // each partial agent once
    // The partial agents' above-0 values are in NO count.
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kSnapG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 0.0);
}

TEST_CASE(
    "REAL AgentHealthStore: guardian spark fault sibling present with the presence tag ABSENT "
    "is rejected, not silently lost",
    "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "full", "linux", {{kFaultProbe, "1"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "snap_only", "linux", {{kFaultSnap, "5"}});
    fault_beat(store, "query_only", "linux", {{kFaultQuery, "0"}});
    fault_beat(store, "both_sibs", "linux", {{kFaultSnap, "1"}, {kFaultQuery, "1"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();

    CHECK(series_val(out, fault_series(kRep, "linux")) == 1.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) == 3.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 1.0);
    CHECK(series_val(out, fault_series(kSnapG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault a fully absent trio is skipped, never "
          "rejected",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "old", "linux", {{"yuzu.guardian_rules_skipped", "3"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: guardian spark fault counts never exceed reporting under any "
          "partial or forged mix",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "linux", {{kFaultProbe, "3"}, {kFaultSnap, "3"}, {kFaultQuery, "3"}});
    fault_beat(store, "b", "linux", {{kFaultProbe, "3"}, {kFaultSnap, "3"}});
    fault_beat(store, "c", "linux", {{kFaultSnap, "3"}, {kFaultQuery, "3"}});
    fault_beat(store, "d", "linux", {{kFaultProbe, "3"}, {kFaultSnap, "x"}, {kFaultQuery, "3"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "linux")) ==
          2.0); // a, and d (presence valid, both siblings present, one malformed)
    // Exact values, not a bound: only a and d are measured; d's malformed snap row is dropped.
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 2.0);
    CHECK(series_val(out, fault_series(kSnapG, "linux")) == 1.0);
    CHECK(series_val(out, fault_series(kQueryG, "linux")) == 2.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) == 3.0); // b, c, d once each
}

// ── #7658 fix round: the volume rows' own bound (CH-2 / UP-5) ──────────────────────────────────
//
// rules_skipped / rules_rebuilt_unhealthy are cumulative VOLUME, not faults: a long-lived Spark
// agent legitimately passes the 1e9 fault plausibility ceiling. They get their own ceiling
// (2^53-1, exact in a double gauge). Every other row keeps the 1e9 ceiling.

namespace {
constexpr const char* kVolSkipped = "yuzu.guardian_rules_skipped";
constexpr const char* kVolRebuilt = "yuzu.guardian_rules_rebuilt_unhealthy";
constexpr double kTwo53m1 = 9007199254740991.0;
} // namespace

TEST_CASE("REAL AgentHealthStore: guardian volume rows accept values past 1e9 up to 2^53-1",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "linux", {{kVolSkipped, "999999999"}});
    fault_beat(store, "b", "linux", {{kVolSkipped, "1000000001"}});
    fault_beat(store, "c", "linux", {{kVolSkipped, "2000000000"}, {kVolRebuilt, "1000000001"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_skipped") == 4000000000.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_rebuilt_unhealthy") == 1000000001.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 0.0);

    yuzu::server::detail::AgentHealthStore top;
    yuzu::MetricsRegistry m2;
    fault_beat(top, "max", "linux", {{kVolSkipped, "9007199254740991"}});
    top.recompute_metrics(m2, std::chrono::seconds{300});
    CHECK(unlabelled_series(m2.serialize(), "yuzu_fleet_guardian_rules_skipped") == kTwo53m1);
}

TEST_CASE("REAL AgentHealthStore: guardian volume rows reject 2^53 and above, counted in "
          "tag_rejected, never clamped",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "linux", {{kVolSkipped, "7"}});
    fault_beat(store, "two53", "linux", {{kVolSkipped, "9007199254740992"}});
    fault_beat(store, "17dig", "linux", {{kVolRebuilt, "10000000000000000"}});
    fault_beat(store, "wrap", "linux", {{kVolSkipped, "18446744073709551617"}});
    fault_beat(store, "neg", "linux", {{kVolSkipped, "-1"}});
    fault_beat(store, "junk", "linux", {{kVolRebuilt, "12abc"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_skipped") == 7.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_rules_rebuilt_unhealthy"));
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 5.0);
}

TEST_CASE("REAL AgentHealthStore: the valve-forced Reapply volume row sums, is sparse, rejects 2^53, "
          "and does not count an agent as reporting a guardian health fault (#10475)",
          "[guardian][spark_fault][fleet][real][10475]") {
    constexpr const char* kValve = "yuzu.guardian_valve_forced_reapplies";
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "linux", {{kValve, "12"}});
    fault_beat(store, "b", "linux", {{kValve, "30"}, {kVolSkipped, "5"}});
    fault_beat(store, "c", "linux", {});
    fault_beat(store, "big", "linux", {{kValve, "9007199254740992"}}); // 2^53: rejected
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_valve_forced_reapplies") == 42.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_skipped") == 5.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 1.0);
    // A volume row is routine, so an agent reporting only it is not "reporting" a health problem.
    yuzu::server::detail::AgentHealthStore only;
    yuzu::MetricsRegistry m_only;
    fault_beat(only, "v", "linux", {{kValve, "3"}});
    only.recompute_metrics(m_only, std::chrono::seconds{300});
    out = m_only.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_valve_forced_reapplies") == 3.0);
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 0.0);

    yuzu::server::detail::AgentHealthStore none;
    yuzu::MetricsRegistry m_none;
    fault_beat(none, "c", "linux", {});
    none.recompute_metrics(m_none, std::chrono::seconds{300});
    CHECK_FALSE(has_unlabelled_series(m_none.serialize(), "yuzu_fleet_guardian_valve_forced_reapplies"));
}

TEST_CASE("REAL AgentHealthStore: guardian volume fleet sum saturates at 2^53-1 and is monotonic "
          "in the agent set",
          "[guardian][spark_fault][fleet][real]") {
    auto sum_with = [](int agents, const std::string& each) {
        yuzu::server::detail::AgentHealthStore store;
        yuzu::MetricsRegistry metrics;
        for (int i = 0; i < agents; ++i)
            fault_beat(store, "v" + std::to_string(i), "linux", {{kVolSkipped, each}});
        store.recompute_metrics(metrics, std::chrono::seconds{300});
        return unlabelled_series(metrics.serialize(), "yuzu_fleet_guardian_rules_skipped");
    };
    double prev = 0.0;
    for (int n = 1; n <= 6; ++n) {
        const double s = sum_with(n, "9007199254740991");
        CHECK(s >= prev); // adding an agent never lowers the fleet sum
        CHECK(s <= kTwo53m1);
        prev = s;
    }
    CHECK(sum_with(6, "9007199254740991") == kTwo53m1);
    // Below the saturation point the sum stays exact.
    CHECK(sum_with(3, "1000000001") == 3000000003.0);
}

TEST_CASE("REAL AgentHealthStore: guardian pre-existing rows keep the 1e9 ceiling byte-identically",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // A representative pre-existing SUM row, an AGE row and the fault trio all keep 1e9 / 10
    // digits.
    fault_beat(store, "ok_edge", "linux", {{"yuzu.guardian_unhealthy_suppressed", "1000000000"}});
    fault_beat(store, "over", "linux", {{"yuzu.guardian_unhealthy_suppressed", "1000000001"}});
    fault_beat(store, "eleven", "linux", {{"yuzu.guardian_priority_demoted", "12345678901"}});
    fault_beat(store, "age_over", "linux",
               {{"yuzu.guardian_disarm_pending_age_seconds", "1000000001"}});
    fault_beat(store, "trio_over", "linux",
               {{kFaultProbe, "1000000001"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_unhealthy_suppressed") == 1000000000.0);
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_priority_demoted"));
    CHECK_FALSE(has_unlabelled_series(out, "yuzu_fleet_guardian_disarm_pending_age_seconds_max"));
    // over + eleven + age_over (health_tag_rejected) ; trio_over counts in the spark_fault meta.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_tag_rejected") == 3.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: the volume rows do not feed yuzu_fleet_guardian_health_reporting",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // An agent reporting ONLY the routine volume rows is not "an agent with a health counter".
    fault_beat(store, "vol_only", "linux", {{kVolSkipped, "40"}, {kVolRebuilt, "3"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 0.0);
    // The rows themselves still sum.
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_rules_skipped") == 40.0);

    // An agent that ALSO reports a pre-existing counter does count, once.
    fault_beat(store, "both", "linux",
               {{kVolSkipped, "1"}, {"yuzu.guardian_unhealthy_suppressed", "2"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(unlabelled_series(out, "yuzu_fleet_guardian_health_reporting") == 1.0);
}

// ── #7658 fix round: meta-gauge continuity, the nullopt transition, a contained sweep throw ─────

TEST_CASE("REAL AgentHealthStore: guardian spark fault meta gauges are republished every sweep "
          "for an os seen on the previous sweep",
          "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "w", "windows", {{kFaultProbe, "1"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "l", "linux", {}); // seen, not measured
    for (int sweep = 0; sweep < 5; ++sweep) {
        store.recompute_metrics(metrics, std::chrono::seconds{300});
        const auto out = metrics.serialize();
        // Both labelled meta gauges are present (0 included) for every os the previous sweep saw.
        for (const auto* os : {"windows", "linux"}) {
            CHECK(fault_has_series(out, kRep, os));
            CHECK(fault_has_series(out, kRej, os));
        }
        CHECK(series_val(out, fault_series(kRep, "windows")) == 1.0);
        CHECK(series_val(out, fault_series(kRep, "linux")) == 0.0);
    }
    // An os that leaves the population does lose its series (no stale label), at the next sweep.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    const auto gone = metrics.serialize();
    CHECK_FALSE(fault_has_series(gone, kRep, "windows"));
    CHECK_FALSE(fault_has_series(gone, kRej, "linux"));
}

TEST_CASE(
    "REAL AgentHealthStore: guardian spark fault an agent whose next heartbeat drops the tags "
    "leaves reporting and the counts at the next sweep",
    "[guardian][spark_fault][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "linux", {{kFaultProbe, "4"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(store, "b", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "linux")) == 2.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 1.0);

    // The agent's runtime went away (SparkFailed / stop): its next heartbeat carries NONE of the
    // three tags. upsert replaces the whole tag map, so it is simply not measured any more.
    fault_beat(store, "a", "linux", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "linux")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kRej, "linux")) ==
          0.0); // not rejected: absent, not malformed

    // The last measured agent goes too: reporting publishes 0 and every count is absent.
    fault_beat(store, "b", "linux", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "linux")) == 0.0);
    for (const auto* g : {&kProbeG, &kSnapG, &kQueryG})
        CHECK_FALSE(fault_has_series(out, *g, "linux"));
}

TEST_CASE("REAL AgentHealthStore: run_health_sweep_contained contains a throw, counts every "
          "caught failure and the next sweep runs",
          "[guardian][spark_fault][fleet][real]") {
    namespace d = yuzu::server::detail;
    yuzu::MetricsRegistry metrics;
    d::HealthSweepLogLimiter limiter;
    const auto failures = [&] {
        return series_val(metrics.serialize(), std::string(d::kHealthSweepFailuresCounter) + " ");
    };
    // A std::exception and a non-std throw are both contained (an uncontained one would terminate
    // this test binary), each counted once, and reported as "did not complete".
    CHECK_FALSE(d::run_health_sweep_contained([] { throw std::runtime_error("allocation failed"); },
                                              metrics, limiter));
    CHECK(failures() == 1.0);
    CHECK_FALSE(d::run_health_sweep_contained([] { throw 42; }, metrics, limiter));
    CHECK(failures() == 2.0);
    // Past the log rate limit the counter keeps counting and the helper keeps containing.
    for (int i = 0; i < 150; ++i)
        CHECK_FALSE(d::run_health_sweep_contained([] { throw std::runtime_error("persistent"); },
                                                  metrics, limiter));
    CHECK(failures() == 152.0);
    CHECK(limiter.total() == 152);

    // The NEXT sweep is a normal one: it completes, publishes, and the failure counter is
    // untouched.
    d::AgentHealthStore store;
    fault_beat(store, "a", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    CHECK(d::run_health_sweep_contained(
        [&] { store.recompute_metrics(metrics, std::chrono::seconds{300}); }, metrics, limiter));
    CHECK(failures() == 152.0);
    CHECK(series_val(metrics.serialize(), fault_series(kRep, "linux")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: the sweep log limiter logs the first failure, then at most once "
          "per five minutes",
          "[guardian][spark_fault][fleet][real]") {
    namespace d = yuzu::server::detail;
    using namespace std::chrono_literals;
    d::HealthSweepLogLimiter limiter;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(limiter.should_log(t0));             // the first failure logs
    CHECK_FALSE(limiter.should_log(t0 + 15s)); // the next ticks are suppressed ...
    CHECK_FALSE(limiter.should_log(t0 + 150s));
    CHECK_FALSE(limiter.should_log(t0 + 299s));
    CHECK(limiter.should_log(t0 + 300s));       // ... until the interval has elapsed
    CHECK_FALSE(limiter.should_log(t0 + 301s)); // and the window restarts from that line
    CHECK(limiter.should_log(t0 + 600s));
    CHECK(limiter.total() == 7); // every failure is counted, logged or not
}

TEST_CASE("REAL AgentHealthStore: the last-success gauge advances after a good sweep and not after "
          "a throwing one",
          "[guardian][spark_fault][fleet][real]") {
    namespace d = yuzu::server::detail;
    d::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    d::HealthSweepLogLimiter limiter;
    // Absent until the first success: never a fabricated 0 for a sweep that has not completed.
    const std::string last_success = std::string(d::kHealthSweepLastSuccessGauge) + " ";
    CHECK(metrics.serialize().find("\n" + last_success) == std::string::npos);

    const auto before = static_cast<double>(std::chrono::duration_cast<std::chrono::seconds>(
                                                std::chrono::system_clock::now().time_since_epoch())
                                                .count());
    REQUIRE(d::run_health_sweep_contained(
        [&] { store.recompute_metrics(metrics, std::chrono::seconds{300}); }, metrics, limiter));
    const double first = series_val(metrics.serialize(), last_success);
    CHECK(first >= before); // unix seconds, set at the end of the sweep
    CHECK(first < before + 60.0);

    // A throwing sweep does not touch it (and is not cleared): the value stays at the last success.
    CHECK_FALSE(
        d::run_health_sweep_contained([] { throw std::runtime_error("x"); }, metrics, limiter));
    CHECK(series_val(metrics.serialize(), last_success) == first);

    // A later good sweep advances it (second resolution, so wait past one tick).
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    REQUIRE(d::run_health_sweep_contained(
        [&] { store.recompute_metrics(metrics, std::chrono::seconds{300}); }, metrics, limiter));
    CHECK(series_val(metrics.serialize(), last_success) > first);
}

TEST_CASE("REAL AgentHealthStore: two stores publishing into one registry keep per-os meta gauges "
          "last-writer-wins, never summed",
          "[guardian][spark_fault][fleet][real]") {
    // Per core replica (sum across replicas) is a Prometheus-side sum over per-replica series; one
    // process has ONE store, so two stores into one registry is not a supported shape. This pins
    // the documented behaviour: the later sweep's family replaces the earlier one (cleared, not
    // added).
    yuzu::server::detail::AgentHealthStore a, b;
    yuzu::MetricsRegistry metrics;
    fault_beat(a, "x", "linux", {{kFaultProbe, "1"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(b, "y", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    fault_beat(b, "z", "linux", {{kFaultProbe, "0"}, {kFaultSnap, "0"}, {kFaultQuery, "0"}});
    a.recompute_metrics(metrics, std::chrono::seconds{300});
    b.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "linux")) == 2.0);
    CHECK(series_val(out, fault_series(kProbeG, "linux")) == 0.0);
}

// ── #7658: the File verification closed set (kSparkFileVerifyRows) ──────────────────────────────
// A COUNT OF AGENTS per normalized os through the REAL store, never the helper in isolation.
// See server/core/src/spark_file_verify_fleet_tags.hpp and spark_count_set_fleet_tags.hpp.

namespace {

using FileVerifyKv = std::vector<std::pair<std::string, std::string>>;
namespace sd = yuzu::server::detail;

const std::string kSfvRep = sd::kSparkFileVerifyReportingGauge;
const std::string kSfvRej = sd::kSparkFileVerifyTagRejectedGauge;

std::string sfv_gauge(std::size_t row) {
    return sd::kSparkFileVerifyRows[row].gauge;
}

/// The six tags, in table order, from six values.
FileVerifyKv sfv_set(const std::array<std::string, sd::kNSparkFileVerifyRows>& v) {
    FileVerifyKv kv;
    for (std::size_t i = 0; i < sd::kNSparkFileVerifyRows; ++i)
        kv.emplace_back(sd::kSparkFileVerifyRows[i].tag, v[i]);
    return kv;
}

FileVerifyKv sfv_all(const std::string& v) {
    return sfv_set({v, v, v, v, v, v});
}

std::vector<std::string> sfv_all_gauges() {
    std::vector<std::string> g{sfv_gauge(0), sfv_gauge(1), sfv_gauge(2),
                               sfv_gauge(3), sfv_gauge(4), sfv_gauge(5),
                               kSfvRep,      kSfvRej};
    return g;
}

} // namespace

TEST_CASE("REAL AgentHealthStore: the Spark fix path tags roll up as counts of agents per os",
          "[guardian][spark_fix][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    const auto beat = [&store](const char* id, const char* os, const char* disabled,
                               const char* dropped) {
        fault_beat(store, id, os,
                   {{"yuzu.guardian_fix_disabled", disabled},
                    {"yuzu.guardian_fix_reports_dropped", dropped}});
    };
    beat("a", "windows", "1", "0");
    beat("b", "windows", "0", "12");
    beat("c", "windows", "0", "0");
    fault_beat(store, "half", "windows", {{"yuzu.guardian_fix_disabled", "1"}}); // partial
    fault_beat(store, "old", "linux", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    const auto at = [&out](const char* gauge, const char* os) {
        return series_val(out, fault_series(gauge, os));
    };
    CHECK(at(sd::kGuardianSparkFixReportingGauge, "windows") == 3.0);
    CHECK(at(sd::kGuardianSparkFixTagRejectedGauge, "windows") == 1.0);
    CHECK(at(sd::kGuardianSparkFixRows[0].gauge, "windows") == 1.0);
    CHECK(at(sd::kGuardianSparkFixRows[1].gauge, "windows") == 1.0); // agents, not reports
    CHECK(at(sd::kGuardianSparkFixReportingGauge, "linux") == 0.0);
    CHECK_FALSE(fault_has_series(out, sd::kGuardianSparkFixRows[0].gauge, "linux"));
}

TEST_CASE("REAL AgentHealthStore: file verify counts publish 0 once an agent reports and none "
          "has anything to count",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "windows", sfv_all("0"));
    fault_beat(store, "b", "windows", sfv_all("0"));
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSfvRej, "windows")) == 0.0);
    for (std::size_t i = 0; i < sd::kNSparkFileVerifyRows; ++i)
        CHECK(series_val(out, fault_series(sfv_gauge(i), "windows")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: file verify counts are ABSENT when no agent sends the set (every "
          "released agent today)",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "old1", "windows", {});
    fault_beat(store, "old2", "linux", {{"yuzu.spark_running", "1"}});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    // The denominator and the rejected meta publish 0 for each os the sweep saw ...
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSfvRep, "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kSfvRej, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSfvRej, "linux")) == 0.0);
    // ... and no count exists anywhere: absent means "not measured", never a clean 0.
    for (std::size_t i = 0; i < sd::kNSparkFileVerifyRows; ++i)
        for (const auto* os : {"windows", "linux", "darwin", "other", "unknown"})
            CHECK_FALSE(fault_has_series(out, sfv_gauge(i), os));
    // An empty fleet publishes nothing at all.
    yuzu::server::detail::AgentHealthStore empty;
    yuzu::MetricsRegistry m2;
    empty.recompute_metrics(m2, std::chrono::seconds{300});
    const auto out2 = m2.serialize();
    for (const auto& g : sfv_all_gauges())
        CHECK(out2.find("\n" + g + "{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: file verify counts each row on its own gauge, as a count of "
          "agents above 0",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // Distinct per-row populations (witness 5 agents ... starved 0) so a swapped column shows. A
    // large value counts as ONE agent, never as its magnitude.
    fault_beat(store, "a", "windows", sfv_set({"1", "9", "1", "1", "1", "0"}));
    fault_beat(store, "b", "windows", sfv_set({"1", "1", "1", "1", "0", "0"}));
    fault_beat(store, "c", "windows", sfv_set({"1", "1", "1", "0", "0", "0"}));
    fault_beat(store, "d", "windows", sfv_set({"1", "1", "0", "0", "0", "0"}));
    fault_beat(store, "e", "windows", sfv_set({"1", "0", "0", "0", "0", "0"}));
    fault_beat(store, "f", "windows", sfv_set({"0", "0", "0", "0", "0", "0"}));
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 6.0);
    CHECK(series_val(out, fault_series(sfv_gauge(0), "windows")) == 5.0);
    CHECK(series_val(out, fault_series(sfv_gauge(1), "windows")) == 4.0);
    CHECK(series_val(out, fault_series(sfv_gauge(2), "windows")) == 3.0);
    CHECK(series_val(out, fault_series(sfv_gauge(3), "windows")) == 2.0);
    CHECK(series_val(out, fault_series(sfv_gauge(4), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(sfv_gauge(5), "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSfvRej, "windows")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: file verify out-of-contract and partial sets are rejected once, "
          "never clamped, and a partial set is in no count",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "windows", sfv_set({"1", "0", "0", "0", "0", "0"}));
    // A count above the ceiling on a sibling row: still measured (the presence row is valid), in
    // `rejected` once however many rows are bad, and the refused row does not count.
    fault_beat(store, "bad_count", "windows",
               sfv_set({"1", "1000000001", "garbage", "1", "0", "0"}));
    // The witness out of contract: the set is not measured and counts nowhere, even though its
    // other rows are valid and above 0.
    fault_beat(store, "bad_witness", "windows", sfv_set({"2", "5", "5", "5", "5", "5"}));
    fault_beat(store, "bad_witness_big", "windows",
               sfv_set({"1000000000", "5", "5", "5", "5", "5"}));
    // The presence row missing and a sibling missing: partial sets.
    {
        auto kv = sfv_all("3");
        kv.erase(kv.begin());
        fault_beat(store, "no_presence", "windows", kv);
    }
    {
        auto kv = sfv_all("1");
        kv.pop_back();
        fault_beat(store, "no_sibling", "windows", kv);
    }
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    // Measured: ok and bad_count. Rejected: bad_count, bad_witness, bad_witness_big, no_presence,
    // no_sibling.
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSfvRej, "windows")) == 5.0);
    CHECK(series_val(out, fault_series(sfv_gauge(0), "windows")) == 2.0);
    CHECK(series_val(out, fault_series(sfv_gauge(1), "windows")) == 0.0); // refused, never clamped
    CHECK(series_val(out, fault_series(sfv_gauge(2), "windows")) == 0.0);
    CHECK(series_val(out, fault_series(sfv_gauge(3), "windows")) == 1.0);
    // A count never exceeds the denominator.
    for (std::size_t i = 0; i < sd::kNSparkFileVerifyRows; ++i)
        CHECK(series_val(out, fault_series(sfv_gauge(i), "windows")) <=
              series_val(out, fault_series(kSfvRep, "windows")));
}

TEST_CASE("REAL AgentHealthStore: file verify buckets per normalized os and drops with the last "
          "fresh agent of an os",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "w", "windows", sfv_set({"1", "0", "0", "0", "0", "0"}));
    fault_beat(store, "l", "linux", sfv_all("0"));
    fault_beat(store, "x", "plan9", sfv_all("0")); // normalizes to "other"
    fault_beat(store, "n", "", {});                // no yuzu.os: "unknown", no set
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(sfv_gauge(0), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(sfv_gauge(0), "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kSfvRep, "other")) == 1.0);
    // "unknown" was seen but nobody there reports: meta published, no counts.
    CHECK(series_val(out, fault_series(kSfvRep, "unknown")) == 0.0);
    CHECK_FALSE(fault_has_series(out, sfv_gauge(0), "unknown"));
    CHECK_FALSE(fault_has_series(out, kSfvRep, "plan9")); // never an agent-controlled label value

    // Age-out: every series of every os leaves with its last fresh agent.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    store.recompute_metrics(metrics, std::chrono::seconds{0});
    out = metrics.serialize();
    for (const auto& g : sfv_all_gauges())
        for (const auto* os : {"windows", "linux", "other", "unknown"})
            CHECK_FALSE(fault_has_series(out, g, os));
}

TEST_CASE("REAL AgentHealthStore: a File verification set does not disturb the Guardian fault trio "
          "or the legacy per-mechanism family",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto kv = sfv_set({"1", "2", "0", "0", "0", "0"});
    kv.emplace_back(kFaultProbe, "3");
    kv.emplace_back(kFaultSnap, "0");
    kv.emplace_back(kFaultQuery, "0");
    fault_beat(store, "a", "windows", kv);
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    const auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(sfv_gauge(1), "windows")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: file verify a later beat without the set removes the agent from "
          "the count, never merges with the old one",
          "[spark][file_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "windows", sfv_set({"1", "3", "0", "0", "0", "0"}));
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    auto out = metrics.serialize();
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(sfv_gauge(1), "windows")) == 1.0);
    // The SAME agent id sends its next beat without the set: the stored tags are replaced, not
    // merged, so the agent leaves _reporting and the counts leave with it.
    fault_beat(store, "a", "windows", {});
    store.recompute_metrics(metrics, std::chrono::seconds{300});
    out = metrics.serialize();
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 0.0);
    CHECK_FALSE(fault_has_series(out, sfv_gauge(1), "windows"));
}

// ── #7658 PR 3: the Registry verification closed set (kSparkRegistryVerifyRows + its MAX row) ───
// Seven count rows published as a COUNT OF AGENTS per normalized os, plus the lane gauge published
// as the fleet MAXIMUM per os (absent, never 0, where no measured agent sent a valid value). All
// through the REAL store, never the helper in isolation. See
// server/core/src/spark_registry_verify_fleet_tags.hpp and spark_count_set_fleet_tags.hpp.

namespace {

constexpr std::size_t kSrvN = sd::kNSparkRegistryVerifyRows;
constexpr std::size_t kSrvAll = kSrvN + sd::kNSparkRegistryVerifyMaxRows;

const std::string kSrvRep = sd::kSparkRegistryVerifyReportingGauge;
const std::string kSrvRej = sd::kSparkRegistryVerifyTagRejectedGauge;
const std::string kSrvLane = sd::kSparkRegistryVerifyMaxRows[0].gauge;

std::string srv_gauge(std::size_t row) {
    return sd::kSparkRegistryVerifyRows[row].gauge;
}

/// The eight tags in table order (seven count rows, then the lane MAX row) from eight values.
FileVerifyKv srv_set(const std::array<std::string, kSrvAll>& v) {
    FileVerifyKv kv;
    for (std::size_t i = 0; i < kSrvN; ++i)
        kv.emplace_back(sd::kSparkRegistryVerifyRows[i].tag, v[i]);
    kv.emplace_back(sd::kSparkRegistryVerifyMaxRows[0].tag, v[kSrvN]);
    return kv;
}

/// A complete set: witness, six counts and the lane value.
FileVerifyKv srv_full(const std::string& witness, const std::string& count,
                      const std::string& lane) {
    return srv_set({witness, count, count, count, count, count, count, lane});
}

std::vector<std::string> srv_all_gauges() {
    std::vector<std::string> g{kSrvRep, kSrvRej, kSrvLane};
    for (std::size_t i = 0; i < kSrvN; ++i)
        g.push_back(srv_gauge(i));
    return g;
}

/// Publishes one sweep over `store` and returns the serialized text.
std::string srv_sweep(yuzu::server::detail::AgentHealthStore& store, yuzu::MetricsRegistry& metrics,
                      std::chrono::seconds staleness = std::chrono::seconds{300}) {
    store.recompute_metrics(metrics, staleness);
    return metrics.serialize();
}

} // namespace

TEST_CASE("REAL AgentHealthStore: registry verify publishes 0 once an agent reports and none has "
          "anything to count",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // A valid "0" witness is a MEASURED agent (it is in `reporting`): the zero reading is real.
    fault_beat(store, "a", "windows", srv_full("0", "0", "0"));
    fault_beat(store, "b", "windows", srv_full("0", "0", "0"));
    const auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 0.0);
    for (std::size_t i = 0; i < kSrvN; ++i)
        CHECK(series_val(out, fault_series(srv_gauge(i), "windows")) == 0.0);
    // A measured agent that sent a valid 0 lane value: the MAX series exists and reads 0.
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 0.0);
}

TEST_CASE("REAL AgentHealthStore: registry verify is ABSENT when no agent sends the set (every "
          "released agent today)",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "old1", "windows", {});
    fault_beat(store, "old2", "linux", {{"yuzu.spark_running", "1"}});
    const auto out = srv_sweep(store, metrics);
    // The denominator and the rejected meta publish 0 for each os the sweep saw ...
    for (const auto* os : {"windows", "linux"}) {
        CHECK(series_val(out, fault_series(kSrvRep, os)) == 0.0);
        CHECK(series_val(out, fault_series(kSrvRej, os)) == 0.0);
    }
    // ... and no count and no MAX exists anywhere: absent means "not measured", never a clean 0.
    for (std::size_t i = 0; i < kSrvN; ++i)
        for (const auto* os : {"windows", "linux", "darwin", "other", "unknown"})
            CHECK_FALSE(fault_has_series(out, srv_gauge(i), os));
    for (const auto* os : {"windows", "linux", "darwin", "other", "unknown"})
        CHECK_FALSE(fault_has_series(out, kSrvLane, os));
    // An empty fleet publishes nothing at all.
    yuzu::server::detail::AgentHealthStore empty;
    yuzu::MetricsRegistry m2;
    const auto out2 = srv_sweep(empty, m2);
    for (const auto& g : srv_all_gauges())
        CHECK(out2.find("\n" + g + "{") == std::string::npos);
}

TEST_CASE("REAL AgentHealthStore: registry verify counts land on their own gauge, as a count of "
          "agents above 0",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // Distinct per-row populations (witness 7 agents ... strike_faults 1) so a swapped column shows.
    // A large value counts as ONE agent, never as its magnitude.
    fault_beat(store, "a", "windows", srv_set({"1", "9", "1", "1", "1", "1", "1", "2"}));
    fault_beat(store, "b", "windows", srv_set({"1", "1", "1", "1", "1", "1", "0", "1"}));
    fault_beat(store, "c", "windows", srv_set({"1", "1", "1", "1", "1", "0", "0", "0"}));
    fault_beat(store, "d", "windows", srv_set({"1", "1", "1", "1", "0", "0", "0", "4"}));
    fault_beat(store, "e", "windows", srv_set({"1", "1", "1", "0", "0", "0", "0", "3"}));
    fault_beat(store, "f", "windows", srv_set({"1", "1", "0", "0", "0", "0", "0", "0"}));
    fault_beat(store, "g", "windows", srv_set({"1", "0", "0", "0", "0", "0", "0", "1"}));
    fault_beat(store, "h", "windows", srv_set({"0", "0", "0", "0", "0", "0", "0", "0"}));
    const auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 8.0);
    CHECK(series_val(out, fault_series(srv_gauge(0), "windows")) == 7.0); // witness
    CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 6.0);
    CHECK(series_val(out, fault_series(srv_gauge(2), "windows")) == 5.0);
    CHECK(series_val(out, fault_series(srv_gauge(3), "windows")) == 4.0);
    CHECK(series_val(out, fault_series(srv_gauge(4), "windows")) == 3.0);
    CHECK(series_val(out, fault_series(srv_gauge(5), "windows")) == 2.0);
    CHECK(series_val(out, fault_series(srv_gauge(6), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 4.0); // the maximum, not the sum
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 0.0);
    // No count ever exceeds the denominator.
    for (std::size_t i = 0; i < kSrvN; ++i)
        CHECK(series_val(out, fault_series(srv_gauge(i), "windows")) <=
              series_val(out, fault_series(kSrvRep, "windows")));
}

TEST_CASE("REAL AgentHealthStore: registry verify lane MAX keeps the largest valid value; a forged "
          "17 is rejected, never clamped, and never owns the gauge",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "windows", srv_full("1", "0", "1"));
    fault_beat(store, "b", "windows", srv_full("1", "0", "3"));
    auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 3.0);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 0.0);

    // A third agent forges 17 (above the ceiling 16): the maximum stays 3, the agent is still
    // reporting (its witness and counts are valid) and is counted once as rejected.
    fault_beat(store, "c", "windows", srv_full("1", "2", "17"));
    out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 3.0);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 3.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 1.0);
    // Its valid count rows still count (it is measured), its refused lane value is unused.
    CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: registry verify lane value domain: 0, 4, 16 accepted; 17, 99, "
          "empty, signed, spaced, exponent and padded values rejected and counted",
          "[spark][registry_verify][fleet][real]") {
    for (const char* ok : {"0", "4", "16"}) {
        INFO("accepted lane value: '" << ok << "'");
        yuzu::server::detail::AgentHealthStore store;
        yuzu::MetricsRegistry metrics;
        fault_beat(store, "a", "windows", srv_full("1", "0", ok));
        const auto out = srv_sweep(store, metrics);
        CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
        CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 0.0);
        CHECK(series_val(out, fault_series(kSrvLane, "windows")) == std::stod(ok));
    }
    for (const char* bad : {"17", "99", "100", "", "-1", "+4", " 4", "4 ", "1e1", "04", "4.0", "0x4",
                            "abc", "4x"}) {
        INFO("rejected lane value: '" << bad << "'");
        yuzu::server::detail::AgentHealthStore store;
        yuzu::MetricsRegistry metrics;
        fault_beat(store, "a", "windows", srv_full("1", "5", bad));
        const auto out = srv_sweep(store, metrics);
        // Measured and rejected once: its valid count rows count, no MAX series is fabricated.
        CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
        CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 1.0);
        CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 1.0);
        CHECK_FALSE(fault_has_series(out, kSrvLane, "windows"));
    }
}

TEST_CASE("REAL AgentHealthStore: registry verify partial sets are rejected once, are in no count "
          "and no MAX, and are not reporting",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "windows", srv_full("1", "0", "2"));
    {   // the witness (row 0) missing
        auto kv = srv_full("1", "3", "9");
        kv.erase(kv.begin());
        fault_beat(store, "no_witness", "windows", kv);
    }
    {   // one count sibling missing
        auto kv = srv_full("1", "3", "9");
        kv.erase(kv.begin() + 4);
        fault_beat(store, "no_count", "windows", kv);
    }
    {   // the MAX key missing
        auto kv = srv_full("1", "3", "9");
        kv.pop_back();
        fault_beat(store, "no_lane", "windows", kv);
    }
    {   // only the witness
        fault_beat(store, "only_witness", "windows", {{sd::kSparkRegistryVerifyRows[0].tag, "1"}});
    }
    const auto out = srv_sweep(store, metrics);
    // Only `ok` is measured. The four partial sets are rejected once each, in no count, no MAX.
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 4.0);
    CHECK(series_val(out, fault_series(srv_gauge(0), "windows")) == 1.0);
    for (std::size_t i = 1; i < kSrvN; ++i)
        CHECK(series_val(out, fault_series(srv_gauge(i), "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 2.0); // never the forged 9
}

TEST_CASE("REAL AgentHealthStore: registry verify a forged witness is rejected and the set counts "
          "nowhere",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "windows", srv_full("1", "0", "1"));
    // Every other row is valid and above 0: only the witness is out of contract.
    int i = 0;
    for (const char* bad : {"2", "x", "01", "", "1000000000", "-1", "1 ", "true"})
        fault_beat(store, "forged" + std::to_string(i++), "windows", srv_full(bad, "5", "9"));
    const auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == static_cast<double>(i));
    for (std::size_t r = 1; r < kSrvN; ++r)
        CHECK(series_val(out, fault_series(srv_gauge(r), "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: registry verify count rows are strict, never clamped, and a "
          "refused row does not count",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "windows", srv_set({"1", "1", "0", "0", "0", "0", "0", "1"}));
    // A count above the ceiling, garbage and a signed value: measured (the witness is valid), in
    // `rejected` once however many rows are bad, and the refused rows do not count.
    fault_beat(store, "bad", "windows",
               srv_set({"1", "1000000001", "garbage", "-3", "1", "0", "0", "2"}));
    const auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(srv_gauge(0), "windows")) == 2.0);
    CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 1.0); // only `ok`
    CHECK(series_val(out, fault_series(srv_gauge(2), "windows")) == 0.0);
    CHECK(series_val(out, fault_series(srv_gauge(3), "windows")) == 0.0);
    CHECK(series_val(out, fault_series(srv_gauge(4), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 2.0); // `bad`'s lane value is valid
}

TEST_CASE("REAL AgentHealthStore: registry verify count rows refuse a sign, a space, an empty "
          "value and 11 digits exactly as they refuse garbage",
          "[spark][registry_verify][fleet][real]") {
    // Each value is one that a lax parser (strtoull, from_chars after a trim, an empty-as-zero
    // fallback, a length cap on the number rather than the token) could accept. The accounting
    // must match the existing garbage row: the agent is measured (its witness is valid), counted
    // in `rejected` once, and the refused row does not count while its siblings do.
    const std::vector<std::string> refused{"+1", " 1", "1 ", "", "12345678901", "00000000001"};
    for (const auto& bad : refused) {
        INFO("refused count value: '" << bad << "'");
        yuzu::server::detail::AgentHealthStore store;
        yuzu::MetricsRegistry metrics;
        fault_beat(store, "ok", "windows", srv_full("1", "1", "1"));
        fault_beat(store, "bad", "windows", srv_set({"1", bad, "1", "1", "1", "1", "1", "1"}));
        const auto out = srv_sweep(store, metrics);
        CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 2.0);
        CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 1.0);
        CHECK(series_val(out, fault_series(srv_gauge(0), "windows")) == 2.0); // the witness row
        CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 1.0); // only `ok`
        for (std::size_t row = 2; row < kSrvN; ++row)
            CHECK(series_val(out, fault_series(srv_gauge(row), "windows")) == 2.0);
        CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 1.0);
    }
}

TEST_CASE("REAL AgentHealthStore: registry verify buckets per normalized os and drops with the "
          "last fresh agent of an os",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "w", "windows", srv_set({"1", "0", "0", "0", "0", "0", "0", "4"}));
    fault_beat(store, "l", "linux", srv_full("0", "0", "1"));
    fault_beat(store, "x", "plan9", srv_full("0", "0", "2")); // normalizes to "other"
    fault_beat(store, "n", "", {});                           // no yuzu.os: "unknown", no set
    auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(srv_gauge(0), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(srv_gauge(0), "linux")) == 0.0);
    CHECK(series_val(out, fault_series(kSrvRep, "other")) == 1.0);
    // The MAX is per os: each os keeps ITS OWN maximum, never a blend.
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 4.0);
    CHECK(series_val(out, fault_series(kSrvLane, "linux")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvLane, "other")) == 2.0);
    // "unknown" was seen but nobody there reports: meta published, no counts, no MAX.
    CHECK(series_val(out, fault_series(kSrvRep, "unknown")) == 0.0);
    CHECK_FALSE(fault_has_series(out, srv_gauge(0), "unknown"));
    CHECK_FALSE(fault_has_series(out, kSrvLane, "unknown"));
    CHECK_FALSE(fault_has_series(out, kSrvRep, "plan9")); // never an agent-controlled label value

    // Age-out through the store's staleness argument (the production sweep passes
    // kAgentHealthStaleness, 90 s). A heartbeat younger than the window is kept ...
    static_assert(yuzu::server::detail::kAgentHealthStaleness == std::chrono::seconds{90});
    out = srv_sweep(store, metrics, yuzu::server::detail::kAgentHealthStaleness);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
    // ... and past the window every series of every os leaves with its last fresh agent.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    out = srv_sweep(store, metrics, std::chrono::seconds{0});
    for (const auto& g : srv_all_gauges())
        for (const auto* os : {"windows", "linux", "other", "unknown"})
            CHECK_FALSE(fault_has_series(out, g, os));
}

TEST_CASE("REAL AgentHealthStore: registry verify a later beat without the set removes the agent "
          "from the counts and the MAX, never merges with the old one",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "a", "windows", srv_set({"1", "3", "0", "0", "0", "0", "0", "4"}));
    auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 4.0);
    // The SAME agent id sends its next beat without the set: the stored tags are replaced, not
    // merged, so the agent leaves _reporting and its counts and its MAX leave with it.
    fault_beat(store, "a", "windows", {});
    out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 0.0);
    CHECK_FALSE(fault_has_series(out, srv_gauge(1), "windows"));
    CHECK_FALSE(fault_has_series(out, kSrvLane, "windows"));
    // A later beat with a LOWER lane value lowers the maximum (it is live, not a high-water mark).
    fault_beat(store, "a", "windows", srv_set({"1", "0", "0", "0", "0", "0", "0", "1"}));
    out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 1.0);
}

TEST_CASE("REAL AgentHealthStore: registry verify version skew: File set only, Registry set only, "
          "both",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    // A File-only agent (an agent from before PR 3), a Registry-only agent, and one with both.
    fault_beat(store, "file_only", "windows", sfv_set({"1", "1", "0", "0", "0", "0"}));
    fault_beat(store, "reg_only", "windows", srv_set({"1", "0", "2", "0", "0", "0", "0", "3"}));
    {
        auto kv = sfv_set({"1", "0", "1", "0", "0", "0"});
        for (auto& e : srv_set({"1", "0", "0", "5", "0", "0", "0", "2"}))
            kv.push_back(e);
        fault_beat(store, "both", "windows", kv);
    }
    const auto out = srv_sweep(store, metrics);
    // File: two agents measured (file_only, both). Registry: two agents measured (reg_only, both).
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 2.0);
    CHECK(series_val(out, fault_series(kSfvRej, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(sfv_gauge(1), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(srv_gauge(2), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(srv_gauge(3), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 3.0);
}

TEST_CASE("REAL AgentHealthStore: registry verify an agent whose tag map is empty (the gateway's "
          "oversize result) is in neither _reporting nor _tag_rejected",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    fault_beat(store, "ok", "windows", srv_full("1", "0", "1"));
    // No yuzu.os either: the whole tag map was dropped, so the agent buckets as "unknown".
    fault_beat(store, "stripped", "", {});
    const auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvRej, "windows")) == 0.0);
    CHECK(series_val(out, fault_series(kSrvRep, "unknown")) == 0.0);
    CHECK(series_val(out, fault_series(kSrvRej, "unknown")) == 0.0);
    CHECK_FALSE(fault_has_series(out, kSrvLane, "unknown"));
}

TEST_CASE("REAL AgentHealthStore: a Registry verification set does not disturb the Guardian "
          "fault trio, the legacy Spark families or the File set",
          "[spark][registry_verify][fleet][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry metrics;
    auto kv = srv_set({"1", "2", "0", "0", "0", "0", "0", "3"});
    for (auto& e : sfv_set({"1", "4", "0", "0", "0", "0"}))
        kv.push_back(e);
    kv.emplace_back(kFaultProbe, "3");
    kv.emplace_back(kFaultSnap, "0");
    kv.emplace_back(kFaultQuery, "0");
    kv.emplace_back("yuzu.spark_running", "1");
    kv.emplace_back("yuzu.spark_mechs", "registry");
    fault_beat(store, "a", "windows", kv);
    const auto out = srv_sweep(store, metrics);
    CHECK(series_val(out, fault_series(kRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kProbeG, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSnapG, "windows")) == 0.0);
    CHECK(series_val(out, fault_series("yuzu_fleet_spark_reporting", "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSfvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(sfv_gauge(1), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvRep, "windows")) == 1.0);
    CHECK(series_val(out, fault_series(srv_gauge(1), "windows")) == 1.0);
    CHECK(series_val(out, fault_series(kSrvLane, "windows")) == 3.0);
    // The two sets share no gauge name: each is its own family.
    for (const auto& g : srv_all_gauges())
        for (const auto& f : sfv_all_gauges())
            CHECK(g != f);
}

TEST_CASE("REAL AgentHealthStore: connection reports replace samples and expire",
          "[health_store][connections][real]") {
    yuzu::server::detail::AgentHealthStore store;
    yuzu::MetricsRegistry registry;
    const auto sweep=[&] {
        store.recompute_metrics(registry,std::chrono::seconds{300});
        return registry.serialize();
    };
    const std::string key="yuzu.connections.v1";
    beat_tags(store,"a",{{key,"1,1,55,15,40,0,0,0,55,11,0,1"}});
    beat_tags(store,"b",{{key,"1,1,20,0,20,20,1,1,19,3,2,0"}});
    beat_tags(store,"c",{{key,std::string(200,'9')}});
    for(int i=0;i<2;++i) {
        const auto text=sweep();
        CHECK(series_val(text,"yuzu_fleet_connections_reporting ")==2);
        CHECK(series_val(text,"yuzu_fleet_connections_rejected ")==1);
        CHECK(series_val(text,"yuzu_fleet_connections_observed ")==75);
        CHECK(series_val(text,"yuzu_fleet_connections_established ")==15);
        CHECK(series_val(text,"yuzu_fleet_connections_active ")==12);
        CHECK(series_val(text,"yuzu_fleet_connections_dropped_agents ")==1);
    }
    beat_tags(store,"a",{{key,"1,1,1,0,1,1,0,0,1,0,0,0"}});
    CHECK(series_val(sweep(),"yuzu_fleet_connections_observed ")==21);
    store.recompute_metrics(registry,std::chrono::seconds{-1});
    const auto empty=registry.serialize();
    CHECK(series_val(empty,"yuzu_fleet_connections_reporting ")==0);
    CHECK(empty.find("\nyuzu_fleet_connections_observed ")==std::string::npos);
}
