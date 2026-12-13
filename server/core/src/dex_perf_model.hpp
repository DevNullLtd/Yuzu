#pragma once

/// @file dex_perf_model.hpp
/// F2a fleet performance read model — PURE aggregation over per-device
/// current heartbeat perf samples (BRD rows 13–15 residual + 98–100/103
/// cohort benchmarking; docs/dex-brd-coverage.md F-row).
///
/// Everything here is computed at render/request time over registry heartbeat
/// state — ZERO new storage (the F2a decision; retained trend series are F2b,
/// blocked on the Postgres substrate). Validation and percentile ranking come
/// from dex_perf_rules.hpp, shared with the Prometheus rollup, so the fleet
/// cards and the `yuzu_fleet_perf_*` gauges can never disagree.
///
/// One exception to the heartbeat-only description: the two sections at the end of this
/// header ("A4: device perf sparklines" and "F2a PR2: device drill perf extensions") hold
/// the DexPerfPoint and DexProcPerfRow parsers, which parse the per-device Echo
/// `echo.sql` output, and the canned SQL strings that produce it. They are still pure
/// functions over strings (no I/O, no store) apart from the wall-clock read in
/// dex_procperf_sql(), whose pure form is dex_procperf_sql_at(); the query itself is
/// dispatched by dex_routes.cpp.
///
/// Honesty rules: a metric nobody reported is ABSENT (std::nullopt), never 0;
/// every aggregate carries its reporting population; cohorts below
/// kDexCohortFloor (one device: only an empty cohort) are suppressed ("n too
/// small"), and devices without the
/// chosen tag key form an explicit "(untagged)" residual, never a silent
/// omission. A Cohort is a read-side analytical grouping over an
/// operator-chosen tag key (CONTEXT.md "Cohort") — no authorization meaning.

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

/// One device's current perf sample, joined with its resolved cohort value.
/// Values are already validated through dex_perf_rules.hpp by the provider;
/// nullopt = the device did not report that metric this cycle.
struct DexPerfDevice {
    std::string agent_id;
    /// Normalized OS token from dex_perf_rules.hpp's dex_perf_os_from_session:
    /// "windows" | "linux" | "macos" | "" (unrecognized/session-less). Denominator
    /// scoping — see dex_perf_os_collects for which of these have a real
    /// heartbeat perf collector today.
    std::string os;
    std::optional<double> cpu_pct;
    std::optional<double> commit_pct;
    std::optional<double> disk_lat_ms;
    std::string cohort; ///< resolved value for the requested tag key; "" = untagged
};

/// Provider result: every ONLINE agent (reporting or not — the not-reporting
/// drill needs the complement), plus the tag keys available for the cohort
/// picker. Assembled in server.cpp from AgentHealthStore + AgentRegistry +
/// TagStore; a struct (not store deps) keeps the model and renderers pure.
struct DexPerfSnapshot {
    std::vector<DexPerfDevice> devices;
    std::vector<std::string> available_keys; ///< distinct tag keys (cohort select options)
    std::string cohort_key;                  ///< the key `cohort` values were resolved for
};

/// Provider seam: resolve a snapshot for one cohort tag key ("" = no cohort
/// resolution needed). May be empty in tests / degraded wiring.
using DexPerfFn = std::function<DexPerfSnapshot(const std::string& cohort_key)>;

/// Statistical floor: cohorts with fewer reporting devices than this render
/// "n too small" instead of noisy percentiles. Deliberately a constant, not a
/// setting (grill 2026-06-12) — make it tunable only if a real fleet asks.
/// One device since the maintainer ruling of 2026-10-14 (previously 10): a
/// cohort, point or figure is published whenever at least one device
/// contributed, so suppression only ever marks an empty cohort or point. Every
/// consumer derives from this ONE constant; none carries its own threshold.
inline constexpr int64_t kDexCohortFloor = 1;

/// The conventional default cohort key (the asset-tagging recipe's key) —
/// the ONE spelling shared by the fragment, REST and MCP defaults so the
/// three surfaces cannot drift.
inline constexpr const char* kDexDefaultCohortKey = "model";

/// One metric's fleet stats. Only constructed when n > 0 (absent-not-zero).
struct DexPerfStat {
    double avg{0.0};
    double p50{0.0};
    double p90{0.0};
    double max{0.0};
    int64_t n{0};
};

/// Fleet-now: the same numbers the yuzu_fleet_perf_* gauges carry, plus the
/// honest denominators.
struct DexPerfFleetNow {
    std::optional<DexPerfStat> cpu;
    std::optional<DexPerfStat> commit;
    std::optional<DexPerfStat> disk_lat;
    int64_t reporting{0};      ///< devices contributing at least one metric
    int64_t windows_online{0}; ///< online Windows devices (unchanged wire field; keep first)
    // Trailing per-OS breakdown (C1, additive — REST/MCP responses only ever
    // APPEND fields; windows_online/reporting above stay byte-identical).
    // *_online counts every online device of that OS (collector or not);
    // reporting_* counts only those that ALSO reported ≥1 metric this cycle
    // (dex_perf_os_collects gates which OSes can appear here at all today).
    int64_t linux_online{0};
    int64_t macos_online{0};
    int64_t reporting_windows{0};
    int64_t reporting_linux{0};
    int64_t reporting_macos{0};
    /// Online devices whose OS has a real perf collector per
    /// detail::dex_perf_os_collects -- the OS-aware "of N" denominator for
    /// `reporting`. windows_online stays as-is for wire compatibility. Trailing.
    int64_t perf_capable_online{0};
};

DexPerfFleetNow dex_perf_fleet_now(const DexPerfSnapshot& snap);

/// One cohort row. `suppressed` rows carry `devices` but no stats.
/// The "(untagged)" residual has cohort == "" and sorts last.
struct DexPerfCohortRow {
    std::string cohort;
    int64_t devices{0}; ///< reporting devices in this cohort
    bool suppressed{false};
    std::optional<DexPerfStat> cpu;
    std::optional<DexPerfStat> commit;
    std::optional<DexPerfStat> disk_lat;
};

/// Group reporting devices by cohort value. Rows sorted by population
/// descending; the untagged residual (if any) always last.
std::vector<DexPerfCohortRow> dex_perf_cohorts(const DexPerfSnapshot& snap);

/// One cohort-vs-cohort comparison (F2c, BRD rows 99/103). F2a benchmarks each
/// cohort against the FLEET; this is the direct A-vs-B diff (e.g. image_type
/// vanilla vs layered, or model X vs Y). Reuses dex_perf_cohorts so the diff
/// and the cohort table share ONE aggregation path and cannot disagree.
/// `found_*` is false when that cohort has no reporting devices in the
/// snapshot; `a`/`b` carry the full cohort row (population, suppression, stats).
/// Each `*_delta_pct` is A's p50 RELATIVE to B's p50 (B is the baseline,
/// mirroring delta_pill's cohort-vs-reference convention; positive = A higher
/// than B, i.e. worse for cpu/commit/latency) — present only when BOTH cohorts
/// expose that metric (neither suppressed below kDexCohortFloor, both reported
/// it). The fleet-per-app benchmark half of the BRD F2c residual (row 100) is
/// NOT here: per-app data is device-drill-only (federated), not on the
/// heartbeat, so a fleet-wide per-app view is not render-time and is deferred.
struct DexPerfCohortDiff {
    std::string cohort_a;
    std::string cohort_b;
    bool found_a{false};
    bool found_b{false};
    DexPerfCohortRow a;
    DexPerfCohortRow b;
    std::optional<double> cpu_delta_pct;
    std::optional<double> commit_delta_pct;
    std::optional<double> disk_lat_delta_pct;
};

/// PURE: compare two cohorts of the snapshot's cohort_key. `cohort_a`/`cohort_b`
/// are resolved tag values ("" = the untagged residual, a legitimate cohort to
/// diff). A == B yields equal rows and zero deltas (degenerate but harmless).
DexPerfCohortDiff dex_perf_cohort_diff(const DexPerfSnapshot& snap,
                                       const std::string& cohort_a,
                                       const std::string& cohort_b);

/// One row of the devices drill (worst-by-metric / cohort membership /
/// not-reporting). `fleet_pctile` is the device's PERCENTILE RANK (share of
/// reported values ≤ v, via detail::percentile_rank — the inverse of the
/// nearest_rank quantile the {stat} gauges use) for the sort metric across
/// all reporting devices; -1 when the device did not report that metric.
struct DexPerfDeviceRow {
    std::string agent_id;
    std::string cohort;
    std::optional<double> cpu_pct;
    std::optional<double> commit_pct;
    std::optional<double> disk_lat_ms;
    int fleet_pctile{-1};
    std::string os; ///< normalized OS token (dex_perf_os_from_session); trailing, additive (C1)
};

/// Sort metrics for the devices drill. Anything else resolves to kCpu.
enum class DexPerfMetric { kCpu, kCommit, kDiskLat };
DexPerfMetric dex_perf_metric_from_token(const std::string& token);
const char* dex_perf_metric_token(DexPerfMetric m);

// ── PR3: per-cohort Prometheus export (Grafana) ──────────────────────────────

/// Cardinality cap for the cohort gauge export: top N cohorts by population.
/// Clipping is made visible via yuzu_fleet_perf_cohort_clipped, never silent.
inline constexpr int kDexCohortExportCap = 50;

/// Clear the five yuzu_fleet_perf_cohort_* families — series go ABSENT, never
/// stale (called every sweep; the disabled path stops here).
void dex_perf_clear_cohort_gauges(yuzu::MetricsRegistry& metrics);

/// Publish the per-cohort gauge families from cohort rows (clears first).
/// Suppressed (sub-floor) rows never export; rows beyond `cap` count into the
/// clipped gauge; the untagged residual exports as cohort="(untagged)".
/// `clipped` is a measured 0 when the export is active and nothing was cut.
void dex_perf_export_cohort_gauges(yuzu::MetricsRegistry& metrics,
                                   const std::vector<DexPerfCohortRow>& rows,
                                   int cap = kDexCohortExportCap);

/// One metric of a device's now-vs-now comparison (PR2 percentile strips):
/// the device's current heartbeat value against the CURRENT fleet and cohort
/// distributions from the same snapshot — no retained history, no extra
/// federated query (grill decision 7).
struct DexPerfMetricContext {
    std::optional<double> value;        ///< the device's current sample
    std::optional<DexPerfStat> fleet;   ///< fleet distribution (all reporters)
    std::optional<DexPerfStat> cohort;  ///< cohort distribution; nullopt below floor
    int fleet_pctile{-1};               ///< percentile rank (share ≤ v); -1 = no value
    int cohort_pctile{-1};
};

/// A device's comparison context for the drill-down strips. `cohort` is the
/// device's value for snap.cohort_key (""= untagged); `cohort_n` counts the
/// cohort's REPORTING devices (the same count dex_perf_cohorts shows), and
/// cohort stats/percentiles are withheld below kDexCohortFloor — the floor
/// rule applies everywhere or nowhere.
struct DexPerfDeviceContext {
    bool found{false};     ///< agent_id present in the snapshot (online)
    bool reporting{false}; ///< contributed at least one metric this cycle
    std::string cohort;
    int64_t cohort_n{0};
    DexPerfMetricContext cpu;
    DexPerfMetricContext commit;
    DexPerfMetricContext disk_lat;
};

DexPerfDeviceContext dex_perf_device_context(const DexPerfSnapshot& snap,
                                             const std::string& agent_id);

/// The ONE device list that serves every drill (grill decision: metric card →
/// worst devices; Reporting card → not-reporting; cohort/untagged row → that
/// cohort's devices):
///  - `not_reporting=true`  → devices of an OS with a perf collector with NO metric this cycle
///    (sorted by agent_id; metric/cohort filters still apply if given).
///  - `cohort_filter` set   → only devices whose resolved cohort equals it
///    ("" = the untagged residual). nullopt = no cohort filtering.
///  - otherwise             → devices reporting the sort metric, worst first.
/// `limit` caps rows (callers pass a validated 1..500).
std::vector<DexPerfDeviceRow> dex_perf_device_list(const DexPerfSnapshot& snap, DexPerfMetric metric,
                                                   bool not_reporting,
                                                   const std::optional<std::string>& cohort_filter,
                                                   int limit);

// ── A4: device perf sparklines (federated Echo query) — hoisted from dex_routes
//    (#2146) so the dashboard fragments and a future REST/MCP twin share ONE copy of
//    the canned SQL and the defensive parsers ──────────────────────────────────

/// How a per-device Echo read's output parsed. The plain parsers below return an empty vector
/// for every one of these but kOk, so a caller that must tell a device error from "no history"
/// uses the `_ex` parsers, which keep this state beside the rows.
enum class DexEchoParseState {
    kOk,          ///< the `__schema__|...` line was found and had every column the read needs
    kDeviceError, ///< the agent answered `error|<text>`, before or after the schema line
    kBadShape,    ///< a schema line without every needed column: refused, never guessed at
    kNoSchema,    ///< neither an `error|` line nor a schema line (empty or foreign output)
};

/// The parse facts that are not rows. `device_error` is the agent's text after `error|`, cut to
/// 200 bytes on a UTF-8 boundary (raw agent bytes: JSON output must clean it again).
struct DexEchoParseInfo {
    DexEchoParseState state{DexEchoParseState::kNoSchema};
    /// The parser stopped at its row cap or its skipped-line cap with non-trailer data still unread.
    bool row_cap_hit{false};
    /// Lines the parser dropped: a torn row, a row with a rejected or forged cell, an over-long line,
    /// or any output before the schema line. The `__total__|N` trailer is not counted.
    std::int64_t skipped_rows{0};
    std::string device_error; ///< kDeviceError only
};

/// One parsed hourly perf point out of the device's Echo edge warehouse
/// (`$Perf_Hourly` — see agents/plugins/echo perf tier, BRD A1).
struct DexPerfPoint {
    std::int64_t hour_ts{0};
    double cpu_avg{0.0};      ///< % busy, clamped 0..100
    double mem_avg{0.0};      ///< % physical used, clamped 0..100
    double disk_lat_ms{0.0};  ///< worse of read/write avg per-IO service time
};

/// The canned per-device warehouse query — last 48 hourly rollups, reversed to
/// chronological at parse. `$Perf_Hourly` is the operator-SQL dollar name; the agent
/// translates it and runs it through EchoDatabase::execute_user_query (the read-only
/// authorizer chokepoint, #760/#631), exactly like operator SQL from the Echo page. The
/// raw samples never leave the device until this on-demand, per-device,
/// permission-gated query (ADR-0004 federated model).
inline constexpr const char* kDexPerfSql =
    "SELECT hour_ts, cpu_avg, mem_avg, read_lat_us_avg, write_lat_us_avg "
    "FROM $Perf_Hourly ORDER BY hour_ts DESC LIMIT 48";

/// The canned per-app query (A2 `$ProcPerf_Hourly` tier) — last 24 h aggregated per
/// application, top 25 by sample-weighted CPU. Runs through the same read-only
/// authorizer chokepoint (aggregate functions are permitted; #760/#631). The epoch
/// cutoff is `now_epoch_s - 86400`, computed server-side and embedded as a literal — no
/// SQL date functions, no user input. AS aliases pin the schema line names
/// parse_dex_procperf_output locates columns by.
std::string dex_procperf_sql_at(std::int64_t now_epoch_s);

/// dex_procperf_sql_at() for the current wall-clock time.
std::string dex_procperf_sql();

/// PURE: parse the `echo.sql` pipe-delimited output (`__schema__|col|…` header +
/// data rows) into perf points, chronologically sorted. Defensive against
/// agent-controlled bytes: columns are located by NAME from the schema line,
/// non-finite/negative numbers are rejected per-field, malformed rows are
/// skipped, and at most 200 rows are read. Returns empty on an `error|…`
/// payload or a missing schema line.
std::vector<DexPerfPoint> parse_dex_perf_output(const std::string& output);

/// parse_dex_perf_output() plus the parse facts. Same rows, same order, same caps: the plain
/// function is `.rows` of this one. Rows with one `hour_ts` keep the order the device sent them in.
/// Bounded work on any input: a line over 4096 bytes is counted and skipped without being split, and
/// the parser stops once 10000 lines have been skipped (`row_cap_hit` says data was left unread).
/// An `error|<text>` line is a device error wherever it sits, unless it is wide enough AND every
/// required cell passes the row validation (a complete data row whose first cell happens to read
/// `error`); a line that starts `error|` and does not parse as a row is never a skipped row. A
/// device error leaves `rows` empty.
struct DexPerfParse {
    std::vector<DexPerfPoint> rows;
    DexEchoParseInfo info;
};
DexPerfParse parse_dex_perf_output_ex(const std::string& output);

// ── F2a PR2: device drill perf extensions (relocated from dex_routes.hpp,
//    #4626 Concern B — dex_perf_ui.cpp needs this pure struct without pulling
//    in the httplib-coupled route header) ──────────────────────────────────

/// One per-application row out of the device's `$ProcPerf_Hourly` edge tier
/// (A2 — names only, NEVER command lines; `procperf_enabled`).
struct DexProcPerfRow {
    std::string name; ///< image name — agent bytes, HTML-escape at render
    std::int64_t samples{0};
    std::int64_t instances_max{0};
    double cpu_avg{0.0}; ///< % share of total capacity, clamped 0..100
    double cpu_max{0.0};
    double ws_avg_bytes{0.0};
    double ws_max_bytes{0.0};
    std::int64_t hours{0}; ///< distinct hourly rollups the app appeared in
};

/// PURE: parse the canned per-app `echo.sql` output (same defensive contract as
/// parse_dex_perf_output: columns by NAME from the `__schema__|…` line,
/// non-finite/negative rejected per-field, malformed rows skipped, ≤100 rows,
/// empty on `error|…`). cpu percentages clamp to 0..100 (a lie, not an
/// outlier); working-set bytes above 1 PiB are rejected as forged.
std::vector<DexProcPerfRow> parse_dex_procperf_output(const std::string& output);

/// parse_dex_procperf_output() plus the parse facts (the plain function is `.rows` of this one).
struct DexProcPerfParse {
    std::vector<DexProcPerfRow> rows;
    DexEchoParseInfo info;
};
DexProcPerfParse parse_dex_procperf_output_ex(const std::string& output);

// ── JSON result builders for the per-device perf and procperf reads ──────────────────
//    The one serializer REST (POST /api/v1/dex/devices/{id}/perf-live and /procperf-live)
//    and the MCP tools (get_dex_device_perf_live, get_dex_device_procperf_live) share, so the
//    two surfaces cannot drift. Pure: no I/O, no server types.
//
// What the caller supplies besides the parse outcome: the agent's typed plugin result status
// and whether its own surface cut the device output (MCP's byte cap). Neither read takes a
// window parameter and the JSON carries no window field: the perf read is always the device's
// last 48 hourly rollups, and the procperf read always covers the FIXED LAST 24 HOURS
// (dex_procperf_sql_at uses `now - 86400`), aggregated per application and cut to the top 25 by
// CPU. A surface states that fixed lookback in its own description.

/// Facts about the answer that are not in the parsed output.
struct DexEchoReadFacts {
    /// The typed plugin result status token: "undeclared" | "ok" | "constrained" | "unavailable" |
    /// "permission_denied" (`to_token(LiveResultStatus)`). Echoed verbatim when it is one of
    /// those, otherwise reported as "undeclared": the field is a closed set on the wire.
    std::string_view plugin_result_status{"undeclared"};
    /// The calling surface cut the device output before it reached the parser (a byte cap). The
    /// rows are then a prefix of the answer and `truncated` is true whatever the parser saw.
    bool output_truncated{false};
    /// The caller already knows the device answered `error|<text>`. Forces status "device_error"
    /// with `device_error_text` (UTF-8 cleaned and cut to 200 bytes) and no rows. NO production
    /// surface sets this today: the REST and MCP handlers answer the shared poll's device error
    /// themselves (a 502, a tool error) before they call a builder, so only the unit tests
    /// exercise it. It is kept, and tested, for a caller that learns of the failure without text
    /// to parse; delete it if none appears.
    bool device_error{false};
    std::string_view device_error_text{};
};

/// Fixed limits of the two reads, in the JSON as `query_limit` (rows the SQL asks for) and
/// `row_cap` (rows the parser keeps).
inline constexpr int kDexPerfQueryLimit = 48;
inline constexpr int kDexPerfRowCap = 200;
inline constexpr int kDexProcPerfQueryLimit = 25;
inline constexpr int kDexProcPerfRowCap = 100;

/// The `status` field of both reads, one token each:
///   "ok"            at least one row parsed
///   "no_history"    the device answered with a valid schema and no usable row; a device that has
///                   collected nothing yet, or whose rollup tier is empty, reads this way
///   "device_error"  the agent answered `error|<text>`; `device_error` carries the text. Rows are
///                   empty and this is NOT "no history"
///   "unreadable"    output the parser refused (wrong schema, or no schema line under an ok or
///                   undeclared plugin status): not "no history"
///   "unavailable"   no row, and the agent's typed plugin status is constrained, unavailable or
///                   permission_denied, so an empty list is not evidence of anything. This includes
///                   an answer with no schema line at all, which is how a degraded read looks
/// `skipped_rows` counts rows dropped as torn or forged, whatever the status.

/// The perf read body (`data` of both surfaces). Shape (nlohmann::json dumps keys sorted; the
/// order below is for reading):
///   read                  "perf"
///   status                see above
///   plugin_result_status  "undeclared" | "ok" | "constrained" | "unavailable" | "permission_denied"
///   points                array, ascending by `hour_ts`, each object:
///                           hour_ts          integer, epoch seconds of the hour bucket
///                           cpu_avg_pct      number 0..100, CPU busy average over the hour
///                           mem_avg_pct      number 0..100, physical memory used, hour average
///                           disk_latency_ms  number 0..1000, the worse of the read and write
///                                            average per-IO service time, milliseconds
///   count                 integer, points.size()
///   query_limit           integer, 48: the SQL's hourly row limit
///   row_cap               integer, 200: the parser's row cap
///   truncated             bool: the parser hit its row cap with data left, or the surface cut the
///                         output (`DexEchoReadFacts::output_truncated`)
///   skipped_rows          integer, lines dropped as torn or forged
///   device_error          string (agent text, cleaned by dex_clean_device_text, at most 200 bytes) or null
/// Always a JSON object, never throws on agent bytes.
[[nodiscard]] nlohmann::json dex_device_perf_json(const DexPerfParse& parsed,
                                                  const DexEchoReadFacts& facts);

/// Device-supplied text made safe for a reader of an API answer (an app name, a device error): invalid
/// UTF-8 is replaced with U+FFFD, then these are DROPPED: the C0 controls (so also CR, LF and TAB),
/// DEL, the C1 controls (U+0080..U+009F), the direction-steering characters U+061C, U+200E, U+200F,
/// U+202A..U+202E and U+2066..U+2069, and the invisible format characters U+200B..U+200D,
/// U+2028, U+2029, U+2060..U+2064, U+FEFF and the Tag block U+E0000..U+E007F. The result is cut to at most `max_bytes` on a character
/// boundary. Pure; `dex_device_perf_json` and `dex_device_procperf_json` apply it to every device
/// string they emit, and the REST and MCP surfaces apply it to the device text in an error message.
[[nodiscard]] std::string dex_clean_device_text(std::string_view s, std::size_t max_bytes);

/// The verdict on a body built by `dex_device_perf_json` or `dex_device_procperf_json`, shared by the
/// REST and MCP surfaces so a failed read is answered as a failure on both and never as a 200 or a
/// tool success. `failed` is true for status `device_error` (the agent answered an `error|` line,
/// wherever it sat in the output) and `unreadable` (a wrong schema, or no schema line).
/// `device_error` is true only for the first of those, and `device_text` is then the cleaned agent
/// text (at most 200 bytes, possibly empty); for `unreadable` it stays empty. Any other status, or a
/// value that is not a body of this shape, is not a failure.
struct DexEchoReadVerdict {
    bool failed{false};
    bool device_error{false};
    std::string device_text;
};
[[nodiscard]] DexEchoReadVerdict dex_echo_read_verdict(const nlohmann::json& body);

/// The procperf read body. Same envelope as perf, covering the fixed last 24 hours with no window
/// field, with these differences:
///   read                  "procperf"
///   apps                  array in the device's order (CPU average descending), each object:
///                           name                    string, image name (agent bytes, cleaned by
///                                                   dex_clean_device_text, at most 256 bytes); never
///                                                   a command line. A row whose cleaned name is empty
///                                                   is dropped and counted in `skipped_rows`
///                           samples                 integer, rollup samples behind the row
///                           instances_max           integer, most concurrent instances seen
///                           cpu_avg_pct             number 0..100, sample-weighted CPU share of
///                                                   total capacity
///                           cpu_max_pct             number 0..100
///                           working_set_avg_bytes   number, bytes
///                           working_set_max_bytes   number, bytes
///                           hours                   integer, distinct hourly rollups it appeared in
///   count                 integer, apps.size()
///   query_limit           integer, 25; row_cap integer, 100
[[nodiscard]] nlohmann::json dex_device_procperf_json(const DexProcPerfParse& parsed,
                                                      const DexEchoReadFacts& facts);

} // namespace yuzu::server
