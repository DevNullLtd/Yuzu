#include "dex_perf_model.hpp"

#include "dex_perf_rules.hpp"
#include "utf8_clamp.hpp"

#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <format>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

namespace {

using detail::nearest_rank;

/// Build a DexPerfStat from raw values (unsorted). Returns nullopt when empty.
std::optional<DexPerfStat> make_stat(std::vector<double>& vals) {
    if (vals.empty())
        return std::nullopt;
    std::sort(vals.begin(), vals.end());
    double sum = 0.0;
    for (double v : vals)
        sum += v;
    DexPerfStat s;
    s.n = static_cast<int64_t>(vals.size());
    s.avg = sum / static_cast<double>(vals.size());
    s.p50 = nearest_rank(vals, 0.50);
    s.p90 = nearest_rank(vals, 0.90);
    s.max = vals.back();
    return s;
}

bool reports_any(const DexPerfDevice& d) {
    return d.cpu_pct.has_value() || d.commit_pct.has_value() || d.disk_lat_ms.has_value();
}

std::optional<double> metric_value(const DexPerfDevice& d, DexPerfMetric m) {
    switch (m) {
    case DexPerfMetric::kCommit:
        return d.commit_pct;
    case DexPerfMetric::kDiskLat:
        return d.disk_lat_ms;
    case DexPerfMetric::kCpu:
    default:
        return d.cpu_pct;
    }
}

} // namespace

DexPerfMetric dex_perf_metric_from_token(const std::string& token) {
    if (token == "commit")
        return DexPerfMetric::kCommit;
    if (token == "disk_lat")
        return DexPerfMetric::kDiskLat;
    return DexPerfMetric::kCpu;
}

const char* dex_perf_metric_token(DexPerfMetric m) {
    switch (m) {
    case DexPerfMetric::kCommit:
        return "commit";
    case DexPerfMetric::kDiskLat:
        return "disk_lat";
    case DexPerfMetric::kCpu:
    default:
        return "cpu";
    }
}

DexPerfFleetNow dex_perf_fleet_now(const DexPerfSnapshot& snap) {
    DexPerfFleetNow out;
    std::vector<double> cpu, commit, disk;
    for (const auto& d : snap.devices) {
        // *_online: every online device of that OS, regardless of whether it
        // reported anything this cycle. perf_capable_online (below) is the
        // coverage-honest denominator: only OSes that collect perf.
        if (d.os == "windows")
            ++out.windows_online;
        else if (d.os == "linux")
            ++out.linux_online;
        else if (d.os == "macos")
            ++out.macos_online;
        if (detail::dex_perf_os_collects(d.os))
            ++out.perf_capable_online;
        const bool reported = reports_any(d);
        if (reported) {
            ++out.reporting;
            if (d.os == "windows")
                ++out.reporting_windows;
            else if (d.os == "linux")
                ++out.reporting_linux;
            else if (d.os == "macos")
                ++out.reporting_macos;
        }
        if (d.cpu_pct)
            cpu.push_back(*d.cpu_pct);
        if (d.commit_pct)
            commit.push_back(*d.commit_pct);
        if (d.disk_lat_ms)
            disk.push_back(*d.disk_lat_ms);
    }
    out.cpu = make_stat(cpu);
    out.commit = make_stat(commit);
    out.disk_lat = make_stat(disk);
    return out;
}

std::vector<DexPerfCohortRow> dex_perf_cohorts(const DexPerfSnapshot& snap) {
    // Group REPORTING devices only — a cohort of enrolled-but-silent devices
    // has nothing to benchmark (they appear via the not-reporting drill).
    struct Acc {
        std::vector<double> cpu, commit, disk;
        int64_t devices{0};
    };
    std::map<std::string, Acc> groups; // ordered: deterministic output
    for (const auto& d : snap.devices) {
        if (!reports_any(d))
            continue;
        auto& g = groups[d.cohort];
        ++g.devices;
        if (d.cpu_pct)
            g.cpu.push_back(*d.cpu_pct);
        if (d.commit_pct)
            g.commit.push_back(*d.commit_pct);
        if (d.disk_lat_ms)
            g.disk.push_back(*d.disk_lat_ms);
    }

    std::vector<DexPerfCohortRow> rows;
    rows.reserve(groups.size());
    for (auto& [cohort, acc] : groups) {
        DexPerfCohortRow r;
        r.cohort = cohort;
        r.devices = acc.devices;
        if (acc.devices < kDexCohortFloor) {
            r.suppressed = true; // population shown, percentiles withheld
        } else {
            r.cpu = make_stat(acc.cpu);
            r.commit = make_stat(acc.commit);
            r.disk_lat = make_stat(acc.disk);
        }
        rows.push_back(std::move(r));
    }
    // Population-descending; the "(untagged)" residual (cohort == "") last so
    // it reads as the residual it is, not a competing cohort.
    std::stable_sort(rows.begin(), rows.end(),
                     [](const DexPerfCohortRow& a, const DexPerfCohortRow& b) {
                         const bool a_untagged = a.cohort.empty();
                         const bool b_untagged = b.cohort.empty();
                         if (a_untagged != b_untagged)
                             return b_untagged;
                         return a.devices > b.devices;
                     });
    return rows;
}

namespace {
/// A's p50 relative to B's p50, as a percentage (B is the baseline). Absent when
/// either side lacks the stat or B's p50 is ~0 — mirrors delta_pill's guard so
/// the diff number and the pill agree.
std::optional<double> p50_delta_pct(const std::optional<DexPerfStat>& a,
                                    const std::optional<DexPerfStat>& b) {
    if (!a || !b || b->p50 < 1e-9)
        return std::nullopt;
    return (a->p50 - b->p50) / b->p50 * 100.0;
}
} // namespace

DexPerfCohortDiff dex_perf_cohort_diff(const DexPerfSnapshot& snap, const std::string& cohort_a,
                                       const std::string& cohort_b) {
    DexPerfCohortDiff d;
    d.cohort_a = cohort_a;
    d.cohort_b = cohort_b;
    // Reuse the single cohort aggregation so the diff and the cohort table can
    // never disagree; select the two requested cohort values from its output.
    // (A == B sets both to the same row via the first match — zero deltas.)
    for (const auto& r : dex_perf_cohorts(snap)) {
        if (!d.found_a && r.cohort == cohort_a) {
            d.a = r;
            d.found_a = true;
        }
        if (!d.found_b && r.cohort == cohort_b) {
            d.b = r;
            d.found_b = true;
        }
    }
    if (d.found_a && d.found_b) {
        d.cpu_delta_pct = p50_delta_pct(d.a.cpu, d.b.cpu);
        d.commit_delta_pct = p50_delta_pct(d.a.commit, d.b.commit);
        d.disk_lat_delta_pct = p50_delta_pct(d.a.disk_lat, d.b.disk_lat);
    }
    return d;
}

void dex_perf_clear_cohort_gauges(yuzu::MetricsRegistry& metrics) {
    metrics.clear_gauge_family("yuzu_fleet_perf_cohort_cpu_pct");
    metrics.clear_gauge_family("yuzu_fleet_perf_cohort_commit_pct");
    metrics.clear_gauge_family("yuzu_fleet_perf_cohort_disk_lat_ms");
    metrics.clear_gauge_family("yuzu_fleet_perf_cohort_reporting");
    metrics.clear_gauge_family("yuzu_fleet_perf_cohort_clipped");
}

void dex_perf_export_cohort_gauges(yuzu::MetricsRegistry& metrics,
                                   const std::vector<DexPerfCohortRow>& rows, int cap) {
    dex_perf_clear_cohort_gauges(metrics);
    int exported = 0;
    int clipped = 0;
    auto set_stats = [&](const char* family, const std::string& cohort,
                         const std::optional<DexPerfStat>& s) {
        if (!s)
            return; // metric nobody in the cohort reported — absent, never 0
        metrics.gauge(family, {{"cohort", cohort}, {"stat", "avg"}}).set(s->avg);
        metrics.gauge(family, {{"cohort", cohort}, {"stat", "p50"}}).set(s->p50);
        metrics.gauge(family, {{"cohort", cohort}, {"stat", "p90"}}).set(s->p90);
        metrics.gauge(family, {{"cohort", cohort}, {"stat", "max"}}).set(s->max);
    };
    for (const auto& r : rows) {
        if (r.suppressed)
            continue; // below the statistical floor — withheld everywhere
        if (exported >= cap) {
            ++clipped;
            continue;
        }
        const std::string label = r.cohort.empty() ? "(untagged)" : r.cohort;
        set_stats("yuzu_fleet_perf_cohort_cpu_pct", label, r.cpu);
        set_stats("yuzu_fleet_perf_cohort_commit_pct", label, r.commit);
        set_stats("yuzu_fleet_perf_cohort_disk_lat_ms", label, r.disk_lat);
        metrics.gauge("yuzu_fleet_perf_cohort_reporting", {{"cohort", label}})
            .set(static_cast<double>(r.devices));
        ++exported;
    }
    // A measured zero once the export is active: "nothing was clipped" is a
    // fact Grafana alerts can rely on.
    metrics.gauge("yuzu_fleet_perf_cohort_clipped").set(static_cast<double>(clipped));
}

DexPerfDeviceContext dex_perf_device_context(const DexPerfSnapshot& snap,
                                             const std::string& agent_id) {
    DexPerfDeviceContext ctx;
    const DexPerfDevice* me = nullptr;
    for (const auto& d : snap.devices) {
        if (d.agent_id == agent_id) {
            me = &d;
            break;
        }
    }
    if (!me)
        return ctx;
    ctx.found = true;
    ctx.reporting = reports_any(*me);
    ctx.cohort = me->cohort;

    std::vector<double> fleet_cpu, fleet_commit, fleet_disk;
    std::vector<double> coh_cpu, coh_commit, coh_disk;
    for (const auto& d : snap.devices) {
        if (!reports_any(d))
            continue;
        const bool in_cohort = (d.cohort == me->cohort);
        if (in_cohort)
            ++ctx.cohort_n;
        if (d.cpu_pct) {
            fleet_cpu.push_back(*d.cpu_pct);
            if (in_cohort)
                coh_cpu.push_back(*d.cpu_pct);
        }
        if (d.commit_pct) {
            fleet_commit.push_back(*d.commit_pct);
            if (in_cohort)
                coh_commit.push_back(*d.commit_pct);
        }
        if (d.disk_lat_ms) {
            fleet_disk.push_back(*d.disk_lat_ms);
            if (in_cohort)
                coh_disk.push_back(*d.disk_lat_ms);
        }
    }

    const bool cohort_ok = ctx.cohort_n >= kDexCohortFloor;
    auto fill = [&](DexPerfMetricContext& m, std::optional<double> v, std::vector<double>& fleet,
                    std::vector<double>& cohort) {
        m.value = v;
        // Sort once; make_stat's internal sort is then a no-op pass and
        // percentile_rank (the shared value→rank helper, dex_perf_rules.hpp)
        // requires sorted input.
        std::sort(fleet.begin(), fleet.end());
        std::sort(cohort.begin(), cohort.end());
        if (v) {
            m.fleet_pctile = detail::percentile_rank(fleet, *v);
            if (cohort_ok)
                m.cohort_pctile = detail::percentile_rank(cohort, *v);
        }
        m.fleet = make_stat(fleet);
        m.cohort = cohort_ok ? make_stat(cohort) : std::nullopt;
    };
    fill(ctx.cpu, me->cpu_pct, fleet_cpu, coh_cpu);
    fill(ctx.commit, me->commit_pct, fleet_commit, coh_commit);
    fill(ctx.disk_lat, me->disk_lat_ms, fleet_disk, coh_disk);
    return ctx;
}

std::vector<DexPerfDeviceRow> dex_perf_device_list(const DexPerfSnapshot& snap, DexPerfMetric metric,
                                                   bool not_reporting,
                                                   const std::optional<std::string>& cohort_filter,
                                                   int limit) {
    if (limit <= 0)
        return {};

    // Percentile context: every reported value of the sort metric, fleet-wide
    // (NOT filtered) — "this device sits at the fleet's Nth percentile" must
    // mean the same thing from every drill. Rank via the shared
    // detail::percentile_rank (value→rank; see dex_perf_rules.hpp).
    std::vector<double> fleet_vals;
    for (const auto& d : snap.devices)
        if (auto v = metric_value(d, metric))
            fleet_vals.push_back(*v);
    std::sort(fleet_vals.begin(), fleet_vals.end());

    std::vector<DexPerfDeviceRow> rows;
    for (const auto& d : snap.devices) {
        if (cohort_filter && d.cohort != *cohort_filter)
            continue;
        if (not_reporting) {
            // The complement list: devices whose OS has a real perf collector
            // (dex_perf_os_collects) but contributed nothing this cycle.
            if (!detail::dex_perf_os_collects(d.os) || reports_any(d))
                continue;
        } else {
            if (!metric_value(d, metric))
                continue;
        }
        DexPerfDeviceRow r;
        r.agent_id = d.agent_id;
        r.cohort = d.cohort;
        r.cpu_pct = d.cpu_pct;
        r.commit_pct = d.commit_pct;
        r.disk_lat_ms = d.disk_lat_ms;
        r.os = d.os;
        if (auto v = metric_value(d, metric))
            r.fleet_pctile = detail::percentile_rank(fleet_vals, *v);
        rows.push_back(std::move(r));
    }

    if (not_reporting) {
        std::sort(rows.begin(), rows.end(), [](const DexPerfDeviceRow& a, const DexPerfDeviceRow& b) {
            return a.agent_id < b.agent_id;
        });
    } else {
        std::stable_sort(rows.begin(), rows.end(),
                         [&](const DexPerfDeviceRow& a, const DexPerfDeviceRow& b) {
                             // Both have the metric (filtered above); worst first.
                             double x = 0.0, y = 0.0;
                             switch (metric) {
                             case DexPerfMetric::kCommit:
                                 x = *a.commit_pct;
                                 y = *b.commit_pct;
                                 break;
                             case DexPerfMetric::kDiskLat:
                                 x = *a.disk_lat_ms;
                                 y = *b.disk_lat_ms;
                                 break;
                             case DexPerfMetric::kCpu:
                             default:
                                 x = *a.cpu_pct;
                                 y = *b.cpu_pct;
                                 break;
                             }
                             return x > y;
                         });
    }

    if (rows.size() > static_cast<std::size_t>(limit))
        rows.resize(static_cast<std::size_t>(limit));
    return rows;
}

// ── A4: device perf sparklines (federated Echo query) — hoisted from dex_routes.cpp
//    (#2146). The parser bodies are unchanged; dex_procperf_sql() is now a thin wrapper
//    over dex_procperf_sql_at() (which takes the clock reading as an argument) and emits
//    identical text ───────────────────────────────────────────────────────────────

namespace {

std::vector<std::string> split_pipe(const std::string& line) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (true) {
        const auto bar = line.find('|', pos);
        if (bar == std::string::npos) {
            out.push_back(line.substr(pos));
            return out;
        }
        out.push_back(line.substr(pos, bar - pos));
        pos = bar + 1;
    }
}

// One finite, non-negative double out of an agent-supplied cell; nullopt on
// garbage so the whole row is skipped (a forged cell must not render).
//
// Bounded above by kMaxSaneCell (1e15): every consumer either renders the
// value or casts it to int64_t, and a finite-but-huge double (1e30) makes the
// float→int conversion UNDEFINED BEHAVIOR per [conv.fpint] — remote-agent-
// controlled UB (governance G3 BLOCKING, cpp-safety + cpp-expert consensus).
// 1e15 comfortably covers every legitimate cell (epoch seconds, sample
// counts, working-set bytes up to ~1 PB) and is exactly representable.
//
// Full-token parse: stod("42.5xyz") returns 42.5 and stod is LC_NUMERIC-
// sensitive; requiring pos == size() rejects trailing garbage AND turns a
// comma-decimal-locale mis-parse of "42.5" into a rejection instead of a
// silent value distortion (G3 cpp-expert). libc++ on Apple Clang has no FP
// from_chars, so stod+pos is the portable form.
std::optional<double> cell_double(const std::string& s) {
    constexpr double kMaxSaneCell = 1.0e15;
    if (s.empty() || s.size() > 32)
        return std::nullopt;
    try {
        std::size_t pos = 0;
        const double v = std::stod(s, &pos);
        if (pos == s.size() && std::isfinite(v) && v >= 0.0 && v <= kMaxSaneCell)
            return v;
    } catch (...) {}
    return std::nullopt;
}

// A trailer line the echo.sql output ends with (`__total__|N`; older fixtures use `total|N`):
// expected, not a skipped row.
bool is_trailer_line(const std::string& line) {
    return line.starts_with("__total__|") || line.starts_with("total|");
}

// True when `output` holds a non-blank, non-trailer line at or after `pos`: the parser stopped
// at its row cap with data still unread.
bool remainder_has_data(const std::string& output, std::size_t pos) {
    while (pos < output.size()) {
        const auto nl = output.find('\n', pos);
        std::string line = output.substr(pos, (nl == std::string::npos ? output.size() : nl) - pos);
        pos = (nl == std::string::npos) ? output.size() : nl + 1;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty() && !is_trailer_line(line))
            return true;
    }
    return false;
}

// Bytes of agent `error|` text kept in the parse outcome.
constexpr std::size_t kDeviceErrorMaxBytes = 200;

std::string device_error_text(const std::string& line) {
    // line starts with "error|"; keep the text after it, cut on a UTF-8 boundary.
    return std::string(utf8_clamp_prefix(std::string_view(line).substr(6), kDeviceErrorMaxBytes));
}

} // namespace

std::string dex_procperf_sql_at(std::int64_t now_epoch_s) {
    const auto cutoff = now_epoch_s - 86400;
    return std::format(
        // COUNT(DISTINCT hour_ts), not COUNT(*): the rollup now keys on
        // (hour, name, version), so one app can have >1 row per hour during an
        // in-place version change. "Hours seen" must count distinct hourly windows,
        // not (hour x version) tuples, or it over-counts across a version flip.
        "SELECT name, SUM(samples) AS samples, MAX(instances_max) AS instances_max, "
        "SUM(cpu_avg*samples)/SUM(samples) AS cpu_avg, MAX(cpu_max) AS cpu_max, "
        "CAST(SUM(ws_avg_bytes*samples)/SUM(samples) AS INTEGER) AS ws_avg, "
        "MAX(ws_max_bytes) AS ws_max, COUNT(DISTINCT hour_ts) AS hours "
        "FROM $ProcPerf_Hourly WHERE hour_ts >= {} "
        "GROUP BY name ORDER BY cpu_avg DESC LIMIT 25",
        cutoff);
}

std::string dex_procperf_sql() {
    return dex_procperf_sql_at(std::chrono::duration_cast<std::chrono::seconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count());
}

DexPerfParse parse_dex_perf_output_ex(const std::string& output) {
    DexPerfParse res;
    auto& out = res.rows;
    auto& info = res.info;
    info.state = DexEchoParseState::kNoSchema;
    // Column indices into DATA rows, located by name from the __schema__ line
    // (schema cell i names data cell i-1 — the "__schema__" marker is cell 0).
    int col_ts = -1, col_cpu = -1, col_mem = -1, col_rlat = -1, col_wlat = -1;
    bool have_schema = false;
    std::size_t pos = 0;
    int rows = 0;
    while (pos < output.size() && rows < 200) {
        const auto nl = output.find('\n', pos);
        std::string line =
            output.substr(pos, (nl == std::string::npos ? output.size() : nl) - pos);
        pos = (nl == std::string::npos) ? output.size() : nl + 1;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            continue;
        if (!have_schema) {
            if (line.starts_with("error|")) {
                // agent-side error payload: nothing to parse
                info.state = DexEchoParseState::kDeviceError;
                info.device_error = device_error_text(line);
                return res;
            }
            if (!line.starts_with("__schema__|"))
                continue;
            const auto cols = split_pipe(line);
            for (int i = 1; i < static_cast<int>(cols.size()); ++i) {
                if (cols[i] == "hour_ts") col_ts = i - 1;
                else if (cols[i] == "cpu_avg") col_cpu = i - 1;
                else if (cols[i] == "mem_avg") col_mem = i - 1;
                else if (cols[i] == "read_lat_us_avg") col_rlat = i - 1;
                else if (cols[i] == "write_lat_us_avg") col_wlat = i - 1;
            }
            if (col_ts < 0 || col_cpu < 0 || col_mem < 0 || col_rlat < 0 || col_wlat < 0) {
                // wrong shape: refuse rather than guess
                info.state = DexEchoParseState::kBadShape;
                return res;
            }
            have_schema = true;
            info.state = DexEchoParseState::kOk;
            continue;
        }
        const auto cells = split_pipe(line);
        const int need = (std::max)({col_ts, col_cpu, col_mem, col_rlat, col_wlat});
        if (static_cast<int>(cells.size()) <= need) {
            // trailer ("__total__|N") or a torn row
            if (!is_trailer_line(line))
                ++info.skipped_rows;
            continue;
        }
        const auto ts = cell_double(cells[static_cast<std::size_t>(col_ts)]);
        const auto cpu = cell_double(cells[static_cast<std::size_t>(col_cpu)]);
        const auto mem = cell_double(cells[static_cast<std::size_t>(col_mem)]);
        const auto rl = cell_double(cells[static_cast<std::size_t>(col_rlat)]);
        const auto wl = cell_double(cells[static_cast<std::size_t>(col_wlat)]);
        if (!ts || !cpu || !mem || !rl || !wl) {
            ++info.skipped_rows;
            continue;
        }
        ++rows;
        DexPerfPoint p;
        p.hour_ts = static_cast<std::int64_t>(*ts);
        p.cpu_avg = std::clamp(*cpu, 0.0, 100.0);
        p.mem_avg = std::clamp(*mem, 0.0, 100.0);
        // Worse of read/write avg per-IO service time, µs → ms. Clamped to a
        // sane ceiling (1000 ms/IO is already pathological): the SVG y-axis
        // auto-scales to the series range, so a single forged agent row of
        // 1e9 µs would otherwise crush every real point to an invisible flat
        // line (gov quality-engineer B1).
        p.disk_lat_ms = std::clamp((std::max)(*rl, *wl) / 1000.0, 0.0, 1000.0);
        out.push_back(p);
    }
    info.row_cap_hit = rows >= 200 && remainder_has_data(output, pos);
    std::sort(out.begin(), out.end(),
              [](const DexPerfPoint& a, const DexPerfPoint& b) { return a.hour_ts < b.hour_ts; });
    return res;
}

std::vector<DexPerfPoint> parse_dex_perf_output(const std::string& output) {
    return parse_dex_perf_output_ex(output).rows;
}

DexProcPerfParse parse_dex_procperf_output_ex(const std::string& output) {
    DexProcPerfParse res;
    auto& out = res.rows;
    auto& info = res.info;
    info.state = DexEchoParseState::kNoSchema;
    // Same defensive contract as parse_dex_perf_output: columns by NAME from
    // the __schema__ line (schema cell i names data cell i-1), per-field
    // validation, malformed rows skipped, bounded row count.
    int col_name = -1, col_samples = -1, col_inst = -1, col_cpu_avg = -1, col_cpu_max = -1,
        col_ws_avg = -1, col_ws_max = -1, col_hours = -1;
    bool have_schema = false;
    std::size_t pos = 0;
    int rows = 0;
    constexpr double kMaxSaneWsBytes = 1.125899906842624e15; // 1 PiB — beyond absurd
    while (pos < output.size() && rows < 100) {
        const auto nl = output.find('\n', pos);
        std::string line =
            output.substr(pos, (nl == std::string::npos ? output.size() : nl) - pos);
        pos = (nl == std::string::npos) ? output.size() : nl + 1;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            continue;
        if (!have_schema) {
            if (line.starts_with("error|")) {
                // agent-side error payload: nothing to parse
                info.state = DexEchoParseState::kDeviceError;
                info.device_error = device_error_text(line);
                return res;
            }
            if (!line.starts_with("__schema__|"))
                continue;
            const auto cols = split_pipe(line);
            for (int i = 1; i < static_cast<int>(cols.size()); ++i) {
                if (cols[i] == "name") col_name = i - 1;
                else if (cols[i] == "samples") col_samples = i - 1;
                else if (cols[i] == "instances_max") col_inst = i - 1;
                else if (cols[i] == "cpu_avg") col_cpu_avg = i - 1;
                else if (cols[i] == "cpu_max") col_cpu_max = i - 1;
                else if (cols[i] == "ws_avg") col_ws_avg = i - 1;
                else if (cols[i] == "ws_max") col_ws_max = i - 1;
                else if (cols[i] == "hours") col_hours = i - 1;
            }
            if (col_name < 0 || col_samples < 0 || col_inst < 0 || col_cpu_avg < 0 ||
                col_cpu_max < 0 || col_ws_avg < 0 || col_ws_max < 0 || col_hours < 0) {
                // wrong shape: refuse rather than guess
                info.state = DexEchoParseState::kBadShape;
                return res;
            }
            have_schema = true;
            info.state = DexEchoParseState::kOk;
            continue;
        }
        const auto cells = split_pipe(line);
        const int need = (std::max)({col_name, col_samples, col_inst, col_cpu_avg, col_cpu_max,
                                     col_ws_avg, col_ws_max, col_hours});
        if (static_cast<int>(cells.size()) <= need) {
            // trailer ("__total__|N") or a torn row
            if (!is_trailer_line(line))
                ++info.skipped_rows;
            continue;
        }
        const auto& name = cells[static_cast<std::size_t>(col_name)];
        if (name.empty() || name.size() > 256) {
            // a forged/torn name cell must not render
            ++info.skipped_rows;
            continue;
        }
        const auto samples = cell_double(cells[static_cast<std::size_t>(col_samples)]);
        const auto inst = cell_double(cells[static_cast<std::size_t>(col_inst)]);
        const auto cpu_avg = cell_double(cells[static_cast<std::size_t>(col_cpu_avg)]);
        const auto cpu_max = cell_double(cells[static_cast<std::size_t>(col_cpu_max)]);
        const auto ws_avg = cell_double(cells[static_cast<std::size_t>(col_ws_avg)]);
        const auto ws_max = cell_double(cells[static_cast<std::size_t>(col_ws_max)]);
        const auto hours = cell_double(cells[static_cast<std::size_t>(col_hours)]);
        if (!samples || !inst || !cpu_avg || !cpu_max || !ws_avg || !ws_max || !hours) {
            ++info.skipped_rows;
            continue;
        }
        if (*ws_avg > kMaxSaneWsBytes || *ws_max > kMaxSaneWsBytes) {
            // forged working-set claim: reject the row
            ++info.skipped_rows;
            continue;
        }
        ++rows;
        DexProcPerfRow r;
        r.name = name;
        r.samples = static_cast<std::int64_t>(*samples);
        r.instances_max = static_cast<std::int64_t>(*inst);
        r.cpu_avg = std::clamp(*cpu_avg, 0.0, 100.0); // a >100% share is a lie
        r.cpu_max = std::clamp(*cpu_max, 0.0, 100.0);
        r.ws_avg_bytes = *ws_avg;
        r.ws_max_bytes = *ws_max;
        r.hours = static_cast<std::int64_t>(*hours);
        out.push_back(std::move(r));
    }
    info.row_cap_hit = rows >= 100 && remainder_has_data(output, pos);
    return res;
}

std::vector<DexProcPerfRow> parse_dex_procperf_output(const std::string& output) {
    return parse_dex_procperf_output_ex(output).rows;
}

// ── JSON result builders (see the header for the field contract) ─────────────

namespace {

constexpr std::size_t kAppNameJsonMaxBytes = 256;

std::string_view plugin_status_token(std::string_view s) {
    for (const std::string_view known :
         {"undeclared", "ok", "constrained", "unavailable", "permission_denied"}) {
        if (s == known)
            return known;
    }
    return "undeclared";
}

const char* read_status_token(const DexEchoParseInfo& info, bool have_rows,
                              std::string_view plugin_status) {
    switch (info.state) {
    case DexEchoParseState::kDeviceError:
        return "device_error";
    case DexEchoParseState::kBadShape:
    case DexEchoParseState::kNoSchema:
        return "unreadable";
    case DexEchoParseState::kOk:
        break;
    }
    if (have_rows)
        return "ok";
    if (plugin_status == "constrained" || plugin_status == "unavailable" ||
        plugin_status == "permission_denied")
        return "unavailable";
    return "no_history";
}

// The parse facts with the caller's own device-error fact folded in: the shared live poll
// answers an `error|` reply as a device error and hands over no output, so the caller can know
// the device failed without ever having text to parse.
DexEchoParseInfo effective_info(const DexEchoParseInfo& parsed, const DexEchoReadFacts& facts) {
    DexEchoParseInfo info = parsed;
    if (facts.device_error) {
        info.state = DexEchoParseState::kDeviceError;
        info.device_error = std::string(facts.device_error_text);
    }
    return info;
}

// Fields common to both reads, in the order they are built (nlohmann::json sorts keys on dump).
nlohmann::json read_envelope(const char* read, const DexEchoParseInfo& info, bool have_rows,
                             const DexEchoReadFacts& facts) {
    const auto plugin_status = plugin_status_token(facts.plugin_result_status);
    nlohmann::json j = nlohmann::json::object();
    j["read"] = read;
    j["status"] = read_status_token(info, have_rows, plugin_status);
    j["plugin_result_status"] = std::string(plugin_status);
    return j;
}

void read_trailer(nlohmann::json& j, const DexEchoParseInfo& info, const DexEchoReadFacts& facts,
                  int query_limit, int row_cap) {
    j["query_limit"] = query_limit;
    j["row_cap"] = row_cap;
    j["truncated"] = info.row_cap_hit || facts.output_truncated;
    j["skipped_rows"] = info.skipped_rows;
    if (info.state == DexEchoParseState::kDeviceError)
        j["device_error"] = utf8_clean_clamp(info.device_error, 200);
    else
        j["device_error"] = nullptr;
}

} // namespace

nlohmann::json dex_device_perf_json(const DexPerfParse& parsed, const DexEchoReadFacts& facts) {
    const auto info = effective_info(parsed.info, facts);
    const bool failed = info.state == DexEchoParseState::kDeviceError;
    const auto rows = failed ? std::vector<DexPerfPoint>{} : parsed.rows;
    auto j = read_envelope("perf", info, !rows.empty(), facts);
    auto points = nlohmann::json::array();
    for (const auto& p : rows) {
        points.push_back({{"hour_ts", p.hour_ts},
                          {"cpu_avg_pct", p.cpu_avg},
                          {"mem_avg_pct", p.mem_avg},
                          {"disk_latency_ms", p.disk_lat_ms}});
    }
    j["points"] = std::move(points);
    j["count"] = rows.size();
    read_trailer(j, info, facts, kDexPerfQueryLimit, kDexPerfRowCap);
    return j;
}

nlohmann::json dex_device_procperf_json(const DexProcPerfParse& parsed,
                                        const DexEchoReadFacts& facts) {
    const auto info = effective_info(parsed.info, facts);
    const bool failed = info.state == DexEchoParseState::kDeviceError;
    const auto rows = failed ? std::vector<DexProcPerfRow>{} : parsed.rows;
    auto j = read_envelope("procperf", info, !rows.empty(), facts);
    auto apps = nlohmann::json::array();
    for (const auto& r : rows) {
        apps.push_back({{"name", utf8_clean_clamp(r.name, kAppNameJsonMaxBytes)},
                        {"samples", r.samples},
                        {"instances_max", r.instances_max},
                        {"cpu_avg_pct", r.cpu_avg},
                        {"cpu_max_pct", r.cpu_max},
                        {"working_set_avg_bytes", r.ws_avg_bytes},
                        {"working_set_max_bytes", r.ws_max_bytes},
                        {"hours", r.hours}});
    }
    j["apps"] = std::move(apps);
    j["count"] = rows.size();
    read_trailer(j, info, facts, kDexProcPerfQueryLimit, kDexProcPerfRowCap);
    return j;
}

} // namespace yuzu::server
