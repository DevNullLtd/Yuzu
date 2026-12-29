#pragma once

/// @file software_inventory_store.hpp
/// Born-on-Postgres typed inventory projection (ADR-0016, schema
/// `software_inventory_store`). The read-optimized home for the daily-sync
/// framework's `installed_software` source — normalized rows so fleet-wide
/// queries ("which devices run X < v") are first-class and the schema ports off
/// Postgres easily.
///
/// COEXISTS with the generic per-source `InventoryStore` (the sync framework's
/// baseline blob store, which also backs the scope-walking `kInventoryQuery`
/// source + the eval engine). This class is NOT a replacement — it is the typed
/// projection for the one source that needs structured fleet queries today.
/// Future high-query sources get their own typed table in this same store.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at
/// construction on a pinned lease, schema-qualifies every runtime statement,
/// uses `RETURNING`. Normalized rows only — NO JSONB/GIN. Failure posture splits by
/// axis (ADR-0012 §1 + ADR-0016 §7) — unlike `OfflineEndpointStore` there is NO
/// in-memory authoritative read layer; this store IS the only server-side read
/// representation of installed software, so it is NOT durability-on-top for reads:
///   - **Data:** a projection — the agent + weekly full-floor are the source of truth.
///   - **Ingest:** fail-soft — a transient PG outage returns kError + nacks; the next
///     sync + the floor self-heal (the agent re-pushes). A blip degrades durability,
///     never correctness.
///   - **Reads:** AUTHORITATIVE — a store/pool/query failure returns `std::nullopt`
///     (logged at warn), NEVER a silent empty. A silent-empty read on a fleet vuln
///     query ("which devices run <CVE>") reads as "installed nowhere" — the fail-open
///     A4 violation ADR-0016 §7 forbids ("surface errors, never silent-empty").
///     `nullopt` = degraded (could not read); an empty *value* = a genuine zero-row
///     result. Staleness is acceptable (return the last projection); failure-as-empty
///     is not.

#include "inventory_blob_v3.hpp"        // V3Report (pure blob-v3 grammar types)
#include "inventory_ingest_outcome.hpp" // InventoryIngestOutcome
#include "software_inventory_types.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

/// One fleet-query row: which agent carries which entry.
struct SoftwareFleetRow {
    std::string agent_id;
    SoftwareEntry entry;
    std::int64_t install_id{0}; ///< row id (BIGSERIAL); keyset tiebreak, churns on full replace
    /// The row's facet state (`software_facet_state` for the row's own `source`), filled by
    /// `query_software` only. facet_status is the raw status ('' = no state row); facet_enabled
    /// is TRUE when there is no state row. The wire `status` is derived from the pair by ONE
    /// rule, kRowStatusCaseSql (SQL) and its C++ twin software_list_model.hpp derive_status
    /// (the component facet's twin is derive_component_status), with `device_stale`.
    std::string facet_status;
    bool facet_enabled{true};
    std::int64_t last_confirmed_at{0}; ///< facet last_confirmed_at; 0 = never confirmed / no row
    /// TRUE when the device has sent no installed-software report within the window of
    /// kRowStatusCaseSql (database clock), or the row has no facet state.
    bool device_stale{false};
};

/// How `SoftwareFleetQuery::name` / `SoftwareComponentQuery::name` is matched.
enum class NameMatch { kExact, kPrefix, kContains };

/// Keyset position for `SoftwareFleetQuery::after`: the last row of the previous page.
struct SoftwareCursor {
    std::string name;
    std::string agent_id;
    std::int64_t install_id{0};
};

/// One fleet-catalogue row — a software title rolled up across the WHOLE fleet
/// (`software_catalog`). **FLEET-WIDE aggregate, NOT management-group scoped:** the
/// GROUP BY runs in Postgres and cannot apply the per-agent C++ scope predicate the
/// flat-row reads use, so `device_count` spans every management group. Under the
/// GLOBAL `Inventory:Read` gate this matches today's behaviour (ADR-0017 confinement
/// is inert — a confined operator is denied at the gate, a global one sees all), but
/// the day list-view confinement lands this aggregate MUST become scope-aware or stay
/// global-gated. Callers caveat the counts, exactly like the `query_software` route.
struct SoftwareCatalogRow {
    std::string name;
    /// Representative publisher of the group: the greatest non-empty publisher that is not a
    /// `via:` label (a declared vendor), else the greatest publisher overall (a
    /// `via:<ecosystem>` label, or '' when every row has none). A label never wins over a
    /// vendor. May vary across the group's rows.
    std::string publisher;
    /// EXACT count of distinct devices carrying the title under the active
    /// kind/ecosystem/source filters (a device carrying it through two sources counts
    /// ONCE). One precomputed row per (title, filter grain, distinct dimension
    /// combination) — see `software_catalog_rules.hpp` grain_mask — so nothing is summed.
    std::int64_t device_count{0};
    std::int64_t version_count{0}; ///< COUNT(DISTINCT version) of the title under the filters
    std::string ecosystems; ///< comma-joined distinct ecosystems of the filtered slice
    std::string kinds;      ///< comma-joined distinct kinds of the filtered slice
    /// Fleet-wide newest version of the title (catalogue order, see
    /// `software_catalog::catalog_version_compare`); '' when no version is known.
    std::string newest_version;
};

/// Keyset cursor for `software_catalog`: the LAST row of the previous page. A walk spanning
/// an hourly refresh may skip or repeat rows (the snapshot is replaced atomically).
struct SoftwareCatalogCursor {
    /// Must be >= 0 (the only producer is a previous page's last row, whose count is >= 1);
    /// a negative value is a precondition miss -> empty value, no SQL.
    std::int64_t installs{0};
    std::string name;
};

/// One version's install count for a title — the "installs per version" drill.
struct SoftwareVersionCount {
    std::string version;
    std::int64_t device_count{0}; ///< COUNT(DISTINCT agent_id) on this version under the filters
    /// True on the title's fleet-wide newest version (never on an empty version).
    bool newest{false};
};

/// Hard ceiling on catalogue / version-drill rows one store read returns, independent of the
/// caller's `limit` (the catalogue is one row per distinct title; the drill one per distinct
/// version of a title - both bounded sets). The single source for the store clamp AND the
/// catalogue model's export walk (a read shorter than asked for must mean "no more rows").
inline constexpr int kCatalogRowCap = 2000;

/// Fleet catalogue query. `q` is a case-insensitive LITERAL title-level predicate over
/// name | publisher | ecosystems | sources of the (filtered) slice — `%` and `_` are not
/// wildcards; it is clamped to 128 bytes at a UTF-8 boundary. A matched title keeps its
/// whole filtered slice. It is matched against the comma-joined distinct lists on BOTH the
/// fleet and the host path, so a literal "brew,macos_pkgutil" behaves identically.
/// `kind`/`ecosystem`/`source` are exact one-value filters. `agent_id` set = the per-device
/// view (reads installed_software; installs are 1 by construction). `versions_min` keeps
/// titles with at least that many distinct versions. Rows are ordered (installs DESC, name)
/// on the fleet path and (name) on the host path; `limit` is clamped to a hard ceiling
/// independent of the caller; `after` resumes strictly after the cursor. The read runs under
/// a 5 s execution bound: a timeout is `nullopt` (degrade), never an empty page. `limit`
/// defaults to 100 (`<= 0` also means 100).
struct SoftwareCatalogQuery {
    std::string q;
    std::string kind;
    std::string ecosystem;
    std::string source;
    std::string agent_id;
    int versions_min{0};
    int limit{100};
    std::optional<SoftwareCatalogCursor> after;
};

/// Totals for a catalogue query's filters, ignoring `limit`/`after`: matching titles and
/// installs = SUM of the per-title exact distinct-device counts (a device carrying two
/// matching titles counts twice; unfiltered fleet installs equal CatalogRollupMeta::total_installs).
struct SoftwareCatalogTotals {
    std::int64_t titles{0};
    std::int64_t installs{0};
};

/// Installs-per-version drill for one title under the same filters as the catalogue.
/// No kind/ecosystem/source/agent_id -> precomputed `version_rollup` (exact fleet counts);
/// any of them -> `installed_software` for that one title (exact distinct devices under the
/// filters, 5 s bound). `newest` is always the fleet-wide mark.
struct SoftwareVersionsQuery {
    std::string name;
    std::string kind;
    std::string ecosystem;
    std::string source;
    std::string agent_id;
    int limit{200};
};

/// Freshness + headline numbers for the catalogue rollup (the `/inventory` Software-tab
/// "as of" stamp + KPI strip, so the page never runs a COUNT). `refreshed_at == 0`
/// means the rollup has never been computed yet ("building" state) — distinct from a
/// refreshed-but-empty fleet (`refreshed_at > 0`, `total_titles == 0`, every KPI 0).
/// Every number is computed by the hourly refresh from ONE REPEATABLE READ snapshot.
struct CatalogRollupMeta {
    std::int64_t refreshed_at{0}; ///< epoch seconds of the last successful refresh; 0 = never
    std::int64_t total_titles{0};
    std::int64_t total_devices{0};
    std::int64_t total_publishers{0};  ///< distinct non-empty publishers; no `via:` labels
    std::int64_t total_installs{0};    ///< distinct (device, title) pairs
    std::int64_t installs_windows{0};  ///< EXACT distinct (device, title) pairs per OS family
    std::int64_t installs_macos{0};
    std::int64_t installs_linux{0};
    std::int64_t installs_other{0};
    /// Stay-current numerator: distinct devices on each title's exact newest version string,
    /// summed over `current_titles` titles (equivalent spellings are NOT merged).
    std::int64_t current_installs{0};
    /// Stay-current denominator: distinct devices carrying those same titles (a device on
    /// 1.0 and 2.0 side by side is one install and counts as current).
    std::int64_t current_total{0};
    std::int64_t current_titles{0};    ///< titles with a known (non-empty) version, whole fleet
    std::int64_t sprawl_titles{0};     ///< titles on >= 3 distinct versions
    std::int64_t rpm_total{0};         ///< distinct devices x titles on the rpm ecosystem
    std::int64_t rpm_unsigned{0};
};

/// Fleet-wide software query. Empty filters match all; results are ordered by
/// (name, agent_id, install_id).
struct SoftwareFleetQuery {
    std::string agent_id; ///< exact agent filter ("" = all agents)
    std::string name;     ///< exact software-name filter ("" = all names)
    /// Page size. Silently clamped to kFleetQueryRowCap by the store, so a
    /// short page is NOT proof of exhaustion: page until an EMPTY page.
    int limit{1000};
    /// Case-insensitive LITERAL substring over name|publisher|ecosystem|source (`%`/`_` are
    /// not wildcards), clamped to 128 bytes; non-empty q runs under a 5 s execution bound.
    std::string q;
    std::string kind;      ///< exact kind filter
    std::string ecosystem; ///< exact ecosystem filter
    std::string source;    ///< exact source filter
    /// Exact purl filter ("" = none): byte equality with the stored canonical purl, served by the
    /// partial index `installed_software_purl_idx`. Only blob-v3 rows carry a purl.
    std::string purl;
    /// Exact version filter: nullopt = any version; present (including "") = that exact
    /// version, so "" selects only the empty-version rows.
    std::optional<std::string> version;
    /// How `name` is matched (default exact). kPrefix is a LIKE-escaped `name LIKE term%`, which
    /// installed_software_name_idx serves only under the C collation (under a locale collation it
    /// is a sequential scan the row LIMIT does not bound); kContains is a literal ILIKE. Both run
    /// under the 5 s bound, like `q`; only kExact is index-driven everywhere.
    NameMatch match{NameMatch::kExact};
    /// Exact version SET (`version = ANY(...)`), the resolved form of a version range. nullopt =
    /// any; present-empty selects nothing (empty value, no SQL). ANDed with `version` if both set.
    std::optional<std::vector<std::string>> versions;
    /// Row status filter over the derived status ("current" | "unconfirmed" | "disabled");
    /// "" = no filter. The same CASE the response `status` is derived from (kRowStatusCaseSql);
    /// no index serves it, so a non-empty status runs the read under the 5 s bound, like `q`.
    std::string status;
    /// Scope push-down (ADR-0033): nullopt = unfiltered; PRESENT-EMPTY = deny-all -> empty
    /// value with no SQL; non-empty -> `agent_id = ANY(...)` in SQL, so the last returned row
    /// is the cursor and a scoped caller never gets a short page.
    std::optional<std::vector<std::string>> agent_ids;
    /// Resume strictly after this (name, agent_id, install_id) in result order. Page with
    /// `after = {last.entry.name, last.agent_id, last.install_id}` until an empty page.
    /// install_id churns when an agent's list is fully replaced, so a walk concurrent with
    /// one agent's resync can repeat or skip that agent's same-name rows.
    std::optional<SoftwareCursor> after;
    /// Rows to pass over AFTER `after` (SQL OFFSET, only when > 0) - the skipped rows never cross
    /// the wire. Used by the post-filtered scope walk to re-anchor at the last row it served.
    /// It counts positions, so that walk is best-effort under concurrent change: deleting an
    /// out-of-scope row in the skipped span, or widening the caller's scope, between pages can
    /// make the next page skip or repeat a row (same class as the install_id churn above).
    std::int64_t skip{0};
};

/// One component row (`software_components`, SAM-14) with its facet state
/// (`components`). Agents send components with the daily software sync; a device whose
/// section is flagged partial lists what the walk reached and reads `unconfirmed`.
struct SoftwareComponentRow {
    std::string agent_id;
    std::string kind;
    std::string path_hash; ///< keyset tiebreak (SHA-256 of the exact path bytes)
    std::string name;
    std::string version;
    std::string version_source;
    std::string path;
    std::string anchor_app;
    std::int64_t first_seen{0};
    std::string facet_status; ///< as SoftwareFleetRow::facet_status, for `components`
    bool facet_enabled{true};
    std::int64_t last_confirmed_at{0};
    /// software_facet_state.token of `components` ('' = no state row): the partial
    /// markers `<kind>=part` / `cut=` the status derivation reads (derive_component_status).
    std::string facet_token;
    bool device_stale{false}; ///< as SoftwareFleetRow::device_stale
};

/// Keyset position for `SoftwareComponentQuery::after`.
struct SoftwareComponentCursor {
    std::string name;
    std::string agent_id;
    std::string kind;
    std::string path_hash;
};

/// Fleet component query. Empty filters match all. Ordered (name, agent_id, kind, path_hash).
/// `q` is a literal case-insensitive substring over name | path | anchor_app (clamped to 128
/// bytes, 5 s bound). `limit` is clamped to kFleetQueryRowCap's ceiling inside the store.
struct SoftwareComponentQuery {
    std::string kind;
    std::string name;
    NameMatch match{NameMatch::kExact};
    std::optional<std::vector<std::string>> versions; ///< as SoftwareFleetQuery::versions
    std::string agent_id;
    std::string q;
    std::string status; ///< as SoftwareFleetQuery::status
    std::optional<std::vector<std::string>> agent_ids; ///< scope push-down, as SoftwareFleetQuery
    int limit{1000};
    std::optional<SoftwareComponentCursor> after;
    std::int64_t skip{0};
};

/// Exact fleet totals for one title or component. `installs` counts INSTALL ROWS (a device with
/// two architectures counts twice) and `devices` DISTINCT devices, the same two definitions for a
/// rollup-served and a live-computed figure. `devices_unconfirmed` (components only, else 0) is
/// the distinct devices whose row status is not `current`.
struct SoftwareTotals {
    /// Install rows; on the components route, component instances (serialised as `instances`).
    std::int64_t installs{0};
    std::int64_t devices{0};
    std::int64_t devices_unconfirmed{0};
};

/// Freshness stamp of the components rollup (refreshed_at == 0: never computed, "building").
struct ComponentRollupMeta {
    std::int64_t refreshed_at{0};
};

/// One `software_facet_state` row as `query_hosts` returns it (the raw stored status; the wire
/// `status` is that stored value as is, and the route derives only `row_status` from it).
struct SoftwareHostFacet {
    std::string facet;
    std::string status;
    std::string token;
    bool enabled{true};
    std::int64_t last_confirmed_at{0};
    std::int64_t duration_ms{0};
    std::int64_t bytes_read{0};
    bool device_stale{false}; ///< as SoftwareFleetRow::device_stale
};

/// One reporting device: its `installed_software` receipt time and its facet state rows
/// (name-sorted; empty for a device that has no state row yet).
struct SoftwareHostRow {
    std::string agent_id;
    std::int64_t last_seen{0}; ///< inventory_state.last_seen: server receipt epoch seconds
    std::vector<SoftwareHostFacet> facets;
};

/// Keyset page of reporting devices, ordered by agent_id. `agent_ids` is the scope push-down
/// (SoftwareFleetQuery::agent_ids rule: nullopt = unfiltered, PRESENT-EMPTY = empty value with
/// no SQL). `last_synced_before` > 0 keeps devices with last_seen < that epoch. Resume with
/// `after_agent_id` = the last row's agent_id ("" = head). `limit` <= 0 means 100 and is clamped
/// to kFleetQueryRowCap. `skip` > 0 passes over that many rows after the anchor.
/// `component_incomplete` keeps only devices WITHOUT a `components` facet row that reads
/// `current` under kRowStatusCaseSql: a device that has stopped reporting, one that never sent
/// the section, one whose collector
/// is disabled, one whose last section was status-only (constrained, timeout, not_collected,
/// oversize or the first-cycle `awaiting_settings`), and one flagged `=part` or `cut=`. With
/// `component_kind` (java | native | python | node) a device whose current row's token carries
/// any marker for that kind (`<kind>=part`, `=off`, `=na`) is kept too; "" = no kind. Ignored
/// unless `component_incomplete` is set.
struct SoftwareHostQuery {
    std::optional<std::vector<std::string>> agent_ids;
    std::int64_t last_synced_before{0};
    bool component_incomplete{false};
    std::string component_kind;
    std::string after_agent_id;
    int limit{100};
    std::int64_t skip{0};
};

/// One change-ledger row (`software_changes`).
struct SoftwareChangeRow {
    std::int64_t change_id{0};
    std::string agent_id;
    std::string facet;
    std::string kind; ///< install | remove | upgrade
    std::string name;
    std::string publisher;
    std::string instance_key;
    std::string from_version;
    std::string to_version;
    std::int64_t observed_at{0}; ///< the writing replica's clock, whole seconds
};

/// Change-feed page, ordered (observed_at, change_id). `agent_ids` is the scope push-down (same
/// rule as SoftwareHostQuery); `agent_id`/`kind` are exact filters ("" = any). `since` > 0 keeps
/// observed_at >= since. `stable_before` is REQUIRED > 0 (the settle horizon: rows with
/// observed_at >= it are not yet published); <= 0 is a precondition miss -> empty value, no SQL.
/// The keyset anchor is the composite (after_observed_at, after_change_id) of the previous
/// page's last row; 0 and 0 = head. `limit` <= 0 means 100, clamped to kFleetQueryRowCap.
struct SoftwareChangesQuery {
    std::optional<std::vector<std::string>> agent_ids;
    std::string agent_id;
    std::string kind;
    std::int64_t since{0};
    std::int64_t stable_before{0};
    std::int64_t after_observed_at{0};
    std::int64_t after_change_id{0};
    int limit{100};
    std::int64_t skip{0};
};

/// One slow device in a facet's top-10 collection durations.
struct FacetSlowDevice {
    std::string agent_id;
    std::int64_t duration_ms{0};
};

/// Fleet health of one facet (`software_facet_state` grouped by facet). `devices_by_status`
/// always carries all seven v3 statuses (zero when none); a row with enabled = false counts as
/// `disabled`. The duration/bytes figures are over MEASURED rows only: enabled and status one of
/// full | delta | constrained | timeout | oversize (a disabled or not_collected row collected
/// nothing, so its zeros must not drag the percentiles down). `slowest` is the top 10 measured
/// rows by duration_ms (agent_id breaks ties).
struct FacetHealth {
    std::string facet;
    std::map<std::string, std::int64_t> devices_by_status;
    /// Devices whose enabled full | delta section's token carries `lim=1` (a bound was reached).
    std::int64_t devices_at_limit{0};
    std::int64_t duration_ms_p50{0};
    std::int64_t duration_ms_p95{0};
    std::int64_t duration_ms_max{0};
    std::int64_t bytes_read_p50{0};
    std::int64_t bytes_read_p95{0};
    std::int64_t bytes_read_max{0};
    std::vector<FacetSlowDevice> slowest;
};

/// install | remove | upgrade ledger-row counts.
struct SoftwareChangeCounts {
    std::int64_t install{0};
    std::int64_t remove{0};
    std::int64_t upgrade{0};
};

/// Headline numbers for the software summary. `devices_stale` = reporting devices with
/// last_seen < now - 172800 (48 h). The 24 h counts are a subset of the 7 d counts.
struct SoftwareSummary {
    std::int64_t devices_reporting{0};
    std::int64_t devices_stale{0};
    SoftwareChangeCounts changes_24h;
    SoftwareChangeCounts changes_7d;
};

/// The report row of the device behind the facet state joined as `fs`, joined as `st`: at most
/// one row (primary key (agent_id, source)). Every read that uses kRowStatusCaseSql or
/// YUZU_SW_DEVICE_FRESH_SQL adds it after the `fs` join. A join and not a per-row subquery: a
/// correlated subquery is parallel-restricted, and the status filter needs the parallel walk to
/// stay inside its bound.
#define YUZU_SW_DEVICE_STATE_JOIN_SQL                                                              \
    "LEFT JOIN software_inventory_store.inventory_state st "                                       \
    "ON st.agent_id = fs.agent_id AND st.source = 'installed_software'"

/// TRUE when that device has sent an installed-software report within
/// software_list::kRowUnconfirmedAfterS (259200 s), on the database clock; no state row is
/// FALSE. A macro so kRowStatusCaseSql and the row reads share one literal. Every accepted
/// report, hash-only included, moves inventory_state.last_seen.
#define YUZU_SW_DEVICE_FRESH_SQL                                                                   \
    "COALESCE(st.last_seen >= (EXTRACT(EPOCH FROM now()))::bigint - 259200, FALSE)"

/// The row-status rule, ONE SQL fragment shared by every read and the rollup. Needs the facet
/// state joined as `fs` (LEFT JOIN: a missing row is unconfirmed) followed by
/// YUZU_SW_DEVICE_STATE_JOIN_SQL. Its C++ twin is
/// software_list_model.hpp derive_status (derive_component_status for the component facet); a
/// [pg] case runs one case table through both.
/// A device that has not reported within the window is never `current` (its rows are the last
/// ones it sent); `disabled` wins over that.
/// A components section whose token carries a partial marker (`=part`: a kind's walk
/// stopped at a bound; `cut=`: the section was cut by rows or bytes) is never `current`. The two
/// literals are mirrored in software_list_model.cpp derive_component_status; `=off`, `=na` and
/// `lim=1` are not partial markers.
inline constexpr std::string_view kRowStatusCaseSql =
    "CASE WHEN fs.enabled IS FALSE OR fs.status = 'disabled' THEN 'disabled' "
    "WHEN fs.status IN ('full', 'delta') "
    "AND NOT (fs.facet = 'components' "
    "AND (position('=part' in fs.token) > 0 OR position('cut=' in fs.token) > 0)) "
    "AND " YUZU_SW_DEVICE_FRESH_SQL " "
    "THEN 'current' ELSE 'unconfirmed' END";

/// The cadence of the background catalogue refresh (server.cpp constructs SoftwareCatalogRollup
/// with it).
inline constexpr std::int64_t kCatalogueRefreshIntervalSeconds = 3600;

/// A catalogue is FRESH for the name-pattern reads when its `refreshed_at` is at most this many
/// seconds old (DB clock): twice the refresh cadence (the refresh STARTED at most two hours ago),
/// the same threshold as the YuzuInventoryCatalogRollupStale alert (docs/prometheus/yuzu-alerts.yml
/// carries it as a literal: keep them in step). Older or never built -> step 1 reads the names live.
inline constexpr std::int64_t kCatalogueFreshSeconds = 7200;
static_assert(kCatalogueFreshSeconds == 2 * kCatalogueRefreshIntervalSeconds,
              "the freshness window is twice the refresh cadence");

/// A stamp this far ahead of the DB clock is tolerated (clock skew between the refresh's writer
/// and the reader); one further in the future counts as stale -> live.
inline constexpr std::int64_t kCatalogueFutureSkewSeconds = 300;

/// Length, in characters, of every `leads[i]` of a NamePatternQuery. It is a LITERAL in the step-1
/// SQL (`left(dn.name, 3)`), never `length(p.lead)`: with a per-row length the join condition
/// is not hashable, Postgres falls back to a nested loop (patterns x distinct names) and a
/// fresh catalogue of ~1M names times out where the literal form takes ~0.3 s. A lead of any
/// other length is a caller bug -> nullopt.
inline constexpr std::size_t kNamePatternLeadChars = 3;

/// Hard ceilings of the name-pattern reads (independent of the caller). One-past-cap reads set
/// the `truncated` / `has_more` flag instead of silently dropping.
inline constexpr int kNamePatternRollupRowCap = 2000;
inline constexpr int kNamePatternNamesPerRow = 8;
inline constexpr int kNamePatternPageMax = 1000;

/// Name-pattern rollup ("how many distinct devices carry a package whose name matches a
/// labelled pattern"). Domain-free: the store never learns what a label means. `patterns[i]`
/// is a LIKE pattern (backslash escape) matched against `lower(name)`, labelled `labels[i]`;
/// the two arrays are parallel (a size mismatch is a caller bug -> nullopt, never a guess).
struct NamePatternQuery {
    std::vector<std::string> patterns;
    std::vector<std::string> labels;
    /// Parallel to `patterns`: the leading kNamePatternLeadChars (3) characters of each
    /// pattern's literal, lowercase ASCII. EXACTLY that length - any other length is a caller
    /// bug and the read answers nullopt. Step 1 compares `lower(left(name, 3))` (a literal
    /// length, so the join stays hashable) with it before applying the LIKE.
    std::vector<std::string> leads;
    std::optional<std::string> ecosystem; ///< exact ecosystem filter
    /// Scope push-down (ADR-0033): nullopt = unfiltered; PRESENT-EMPTY = deny-all -> empty
    /// value (names_as_of 0) with no SQL; non-empty -> `agent_id = ANY(...)` in SQL BEFORE the grouping.
    std::optional<std::vector<std::string>> agent_ids;
};

/// One (label, version, ecosystem) bucket. `device_count` is COUNT(DISTINCT agent_id).
struct NamePatternRollupRow {
    std::string label;
    std::string version;
    std::string ecosystem;
    std::int64_t device_count{0};
    std::vector<std::string> names; ///< distinct matched package names, at most kNamePatternNamesPerRow
    /// More than kNamePatternNamesPerRow distinct names matched this bucket (the SQL reads one
    /// past the cap to tell): `names` is a cut list, flagged rather than silently short.
    bool names_truncated{false};
};

struct NamePatternLabelCount {
    std::string label;
    std::int64_t device_count{0}; ///< DISTINCT devices matching ANY pattern of the label
};

struct NamePatternRollup {
    std::vector<NamePatternRollupRow> rows; ///< ordered (label, device_count DESC, version, ecosystem)
    std::vector<NamePatternLabelCount> label_counts;
    std::int64_t total_devices{0}; ///< DISTINCT devices matching ANY pattern of ANY label
    /// In-scope devices with an installed_software inventory_state row, counted in the SAME
    /// statement (one snapshot) as `total_devices`.
    std::int64_t reporting_agents{0};
    bool truncated{false};         ///< more than kNamePatternRollupRowCap version rows matched
    /// Where step 1 got the package NAMES, decided in the SAME statement as the data (one
    /// snapshot): > 0 = the hourly catalogue was FRESH and this is its `refreshed_at` (epoch
    /// seconds; a name first reported after it is not listed until the next refresh); 0 = the
    /// names were read LIVE from installed_software (catalogue never built, or older than
    /// kCatalogueFreshSeconds). Counts and versions of a listed name are live either way.
    std::int64_t names_as_of{0};
};

/// One page of the devices behind one pattern set. `patterns` are the LIKE patterns of ONE
/// label (a row matching two patterns is returned once). `version` nullopt = any, present
/// (including "") = that exact version. Ordered (agent_id, name, install_id); `after` resumes
/// strictly after that position; `limit` is clamped to [1, kNamePatternPageMax].
struct NamePatternDevicesQuery {
    std::vector<std::string> patterns;
    std::vector<std::string> leads; ///< parallel to `patterns`, as NamePatternQuery::leads
    std::optional<std::string> version;
    std::optional<std::string> ecosystem;
    std::optional<std::vector<std::string>> agent_ids; ///< as NamePatternQuery::agent_ids
    std::optional<SoftwareCursor> after;               ///< name, agent_id, install_id of the last row
    int limit{100};
};

struct NamePatternDevicesPage {
    std::vector<SoftwareFleetRow> rows; ///< at most `limit`; the entry carries name/version/release/ecosystem/kind
    bool has_more{false};               ///< a row exists beyond `rows` (read limit+1)
    /// As NamePatternRollup::names_as_of (> 0 = catalogue names, 0 = live names).
    std::int64_t names_as_of{0};
};

/// What one blob-v3 section became (`apply_installed_software_v3`). The ingest seam maps it to
/// the `yuzu_inventory_section_ingest_total{facet,outcome}` label and to the per-section nack.
enum class V3SectionOutcome {
    kStored,     ///< full section replaced the facet's rows, or a delta section was applied
    kStatusOnly, ///< status-only section: facet state recorded, rows untouched
    kNeedFull,   ///< not applied: a delta on a base the server does not hold
    kMismatch,   ///< a section that did not verify (a `-` naming a row not held, a key or path
                 ///< collision, a facet left over the per-call record cap, or a post-apply hash !=
                 ///< the agent's `expect`): rolled back, the facet is nacked
    kRejected,   ///< the section broke the grammar and was refused
    kError,      ///< the transaction failed; nothing of this call was applied
};

/// Every outcome, in the enum's order: the closed `outcome` label set the section counter is
/// pre-seeded from.
inline constexpr std::array<V3SectionOutcome, 6> kV3SectionOutcomes = {
    V3SectionOutcome::kStored,   V3SectionOutcome::kStatusOnly,
    V3SectionOutcome::kNeedFull, V3SectionOutcome::kMismatch,
    V3SectionOutcome::kRejected, V3SectionOutcome::kError};

[[nodiscard]] constexpr std::string_view v3_section_outcome_name(V3SectionOutcome o) noexcept {
    switch (o) {
    case V3SectionOutcome::kStored:
        return "stored";
    case V3SectionOutcome::kStatusOnly:
        return "status_only";
    case V3SectionOutcome::kNeedFull:
        return "need_full";
    case V3SectionOutcome::kMismatch:
        return "mismatch";
    case V3SectionOutcome::kRejected:
        return "rejected";
    case V3SectionOutcome::kError:
        return "error";
    }
    return "error";
}

/// True when the agent must resend the section in full (every outcome except an applied one).
[[nodiscard]] constexpr bool v3_section_needs_full(V3SectionOutcome o) noexcept {
    return o != V3SectionOutcome::kStored && o != V3SectionOutcome::kStatusOnly;
}

/// What one applied section did to the device's install history (`software_changes`).
enum class SoftwareChangeKind { kInstall, kRemove, kUpgrade };

[[nodiscard]] constexpr std::string_view software_change_kind_name(SoftwareChangeKind k) noexcept {
    switch (k) {
    case SoftwareChangeKind::kInstall:
        return "install";
    case SoftwareChangeKind::kRemove:
        return "remove";
    case SoftwareChangeKind::kUpgrade:
        return "upgrade";
    }
    return "install";
}

/// Every kind, the closed `kind` label set `yuzu_software_changes_total` is pre-seeded from.
inline constexpr std::array<SoftwareChangeKind, 3> kSoftwareChangeKinds = {
    SoftwareChangeKind::kInstall, SoftwareChangeKind::kRemove, SoftwareChangeKind::kUpgrade};

/// One ledger row (see `SoftwareInventoryStore::diff_changes`). `instance_key` is the NEW row's
/// for install/upgrade and the removed row's for remove. A version is compared as written, so a row
/// whose version could not be read ('') moves to or from a real version as an `upgrade` with an
/// empty `from_version` or `to_version` (when the row has no epoch or release either); a reader
/// that wants only real version steps skips the upgrades that have an empty side.
struct SoftwareChange {
    SoftwareChangeKind kind{SoftwareChangeKind::kInstall};
    std::string name;
    std::string publisher;
    std::string identity_key;
    std::string instance_key;
    std::string from_version; ///< remove/upgrade: `[epoch:]version[-release]`
    std::string to_version;   ///< install/upgrade: `[epoch:]version[-release]`
};

struct V3SectionResult {
    std::string facet;
    V3SectionOutcome outcome{V3SectionOutcome::kError};
};

class SoftwareInventoryStore {
public:
    /// Borrows the shared pool and runs the `software_inventory_store` schema
    /// migration on a pinned lease. `is_open()` is false if the lease was empty,
    /// the migration failed, or the post-migration LIMIT 0 projection failed
    /// (typically a column the queries use is missing although schema_meta is
    /// current; the guard refuses on any probe error); the server fails closed
    /// before reaching here.
    explicit SoftwareInventoryStore(pg::PgPool& pool);

    SoftwareInventoryStore(const SoftwareInventoryStore&) = delete;
    SoftwareInventoryStore& operator=(const SoftwareInventoryStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire a metrics registry for the read-degrade counter
    /// (`yuzu_inventory_read_degrade_total{reason, source="installed_software"}`, #1675) and any future
    /// store-internal metric. Set ONCE during single-threaded startup, before
    /// the gRPC/REST surfaces begin serving — the pointer is read without
    /// synchronisation on the serving threads, so a later swap would race. A
    /// null registry (the default, e.g. in unit tests) disables emission; every
    /// emit site is null-guarded.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// Count one /crypto read refused by the API's admission bound BEFORE any store call:
    /// `yuzu_inventory_read_degrade_total{reason="admission_full", source="installed_software"}`.
    /// A shed is not a store fault, so it takes its own closed reason value and bumps nothing
    /// else (no episode sampler, no log line). Null-guarded like every emit site.
    void note_read_shed() const noexcept;

    /// Canonical content hash over a machine-scope software list (sorted +
    /// deduplicated; fields unit-separated 0x1F, entries record-separated 0x1E;
    /// SHA-256 hex). The agent's builder walks the first 12 fields today; the
    /// tail rule is the agent's to mirror, so the agent's claimed hash and the
    /// server's recomputed/stored hash stay comparable (ADR-0016 §4).
    /// Pure/deterministic; takes its argument by value.
    [[nodiscard]] static std::string canonical_hash(std::vector<SoftwareEntry> entries);

    /// Hash-skip ingest for the `installed_software` source (ADR-0016 §4).
    ///  - `rows == std::nullopt` → hash-only report: compare `claimed_hash`
    ///    against the stored hash. Match → bump last_seen (kTouched); no record
    ///    or mismatch → kNeedFull.
    ///  - `rows` set → full payload: the server **recomputes** the canonical
    ///    hash from these rows and stores THAT (never trusts `claimed_hash`),
    ///    replacing all of this agent's rows + upserting the parent in one
    ///    transaction → kStored.
    /// `collected_at` (epoch seconds, agent-supplied) is part of the ingest
    /// contract but is **intentionally NOT used to stamp `last_seen`/`first_seen`**
    /// — those are the SERVER receipt time so the staleness gauge is immune to
    /// agent clock skew (#1685, ADR-0016 Update 2026-06-27). Retained on the wire
    /// (proto-carried) for a future content-age signal.
    /// `rows` is taken BY VALUE so the full-payload path can `std::move` the
    /// entries into normalization instead of copying up to kMaxEntries structs on
    /// the ingest hot path (UP-8); pass `std::move` at the call site.
    /// Blob v2 vs v3: this is the v2 path and is unchanged by v3 except that it stamps the
    /// server-derived key columns on each row and deletes the agent's `software_facet_state`
    /// rows in the same transaction (v2 rows and facet state never describe one agent at once). A hash-only
    /// report works for both: a v3 agent claims its `v3:` report hash, which only a v3 state
    /// can match, and a v2 claim (plain hex) never matches a v3 state.
    InventoryIngestOutcome apply_installed_software(std::string_view agent_id,
                                                    std::string_view claimed_hash,
                                                    std::optional<std::vector<SoftwareEntry>> rows,
                                                    std::int64_t collected_at);

    /// Blob v3 ingest (ADR-0016 Update 2026-11-04). ONE transaction under the SAME per-agent
    /// advisory lock as the v2 replace; one DELETE/INSERT pair per `full` section, so a section
    /// replaces only its own facet's rows. The agent's first v3 call (its stored hash does not
    /// start with `v3:`) first deletes every pre-existing row of the agent, so no v2 leftover
    /// outlives the switch. A call may carry only some of the agent's sections (a first contact
    /// split over several calls): after each call the stored report hash is recomputed from the
    /// `software_facet_state` table, so the split converges to the same hash as one call.
    ///  - `full`: replace the facet's rows (an honest-empty full deletes them) and record
    ///    {status, token, recomputed section_hash, last_confirmed_at, duration, bytes}.
    ///  - status-only (constrained|timeout|oversize|not_collected|disabled): record the status
    ///    only; rows, section_hash and last_confirmed_at are left alone.
    ///  - `delta`: applied as row-hash `-` / `+` changes against the rows the server already holds,
    ///    inside a SAVEPOINT per section. The facet must be held with status full|delta and a
    ///    section hash equal to the delta's `base`, else kNeedFull (nothing written). The `-` set
    ///    is ONE DELETE ... instance_key = ANY(...) RETURNING; the rows it returns must equal the
    ///    unique `-` count. The facet's rows are then re-read and their section hash must equal the
    ///    agent's `expect`. A stale `-`, an instance_key collision on a `+`, a facet left over
    ///    the per-call record cap, or a hash that differs rolls that section back to its
    ///    savepoint and answers kMismatch (the other sections of the call still apply and the
    ///    facet is nacked); on success the facet state carries status 'delta' and `expect` as
    ///    its section hash.
    ///  - LEDGER: every applied section writes `software_changes` rows (install | remove |
    ///    upgrade) in the same transaction, from `diff_changes` over the rows that went out and
    ///    came in. A full section is a BASELINE (no ledger rows) when its facet holds no section
    ///    hash (first contact, which includes the first v3 call that applies a section; a facet
    ///    only ever reported status-only; a hash cleared by a status-only section over a
    ///    'disabled' facet), has 'disabled' as its last status, or holds rows that do not hash to
    ///    its held section hash (an out-of-band change to the table); otherwise it is diffed
    ///    against the held rows, so a status-only section followed by a full one, or an
    ///    honest-empty full followed by a populated one, yields the right rows. There are
    ///    NO tombstones on `installed_software`: a removal is a hard delete plus a `remove` row.
    ///  - `components`: full replaces the agent's `software_components` rows, delta
    ///    applies `-` row_hash / `comp` changes (same verification), in THIS store's schema and
    ///    transaction so the section hash joins the report hash atomically. An honest-empty full
    ///    deletes the rows. A primary-key collision inside one section is a producer defect:
    ///    kMismatch, as is a component set left over the per-call cap.
    ///  - a refused section (V3Section::refusal) is kRejected; the others still apply.
    /// A SQL failure rolls the whole call back and answers kError for every section in it that
    /// was not refused (a refused section stays kRejected).
    /// Returns one result per `report.sections` entry, in order. The stored section hash is
    /// always recomputed from the applied rows, never taken from the wire.
    [[nodiscard]] std::vector<V3SectionResult>
    apply_installed_software_v3(std::string_view agent_id, V3Report report);

    /// Ledger rows for a set of rows that left (`old_rows`) and a set that arrived (`new_rows`),
    /// both with derived keys. removed = old-not-new, added = new-not-old, keyed by instance_key.
    /// A row's version is the (epoch, version, release) tuple, so a release-only or epoch-only
    /// change is an update. Within one identity stem (identity_key with its version segment
    /// blanked), both sides sorted by (tuple, instance_key): a removed and an added row with an
    /// EQUAL tuple pair first and write NO row (install_date, signature, or a location spelling
    /// that normalises equal); the rest pair k-th to k-th as `upgrade(from, to)`; leftovers are
    /// `remove` / `install`. from/to are `[epoch:]version[-release]`, non-empty parts only. Pure.
    [[nodiscard]] static std::vector<SoftwareChange>
    diff_changes(const std::vector<SoftwareEntry>& old_rows,
                 const std::vector<SoftwareEntry>& new_rows);

    /// Canonical form of one component (`kind US name US version US version_source US path US size
    /// US mtime US anchor_app RS`), its row hash (SHA-256 hex; the value a delta `-` names) and the
    /// hash of a whole component section (records sorted by those fields, size and mtime
    /// numerically, de-duplicated by whole record, SHA-256 hex over the concatenated records).
    /// Pure; the agent writer mirrors it byte for byte.
    [[nodiscard]] static std::string component_row_hash(const V3Component& c);
    [[nodiscard]] static std::string canonical_component_section_hash(std::vector<V3Component> rows);

    /// Clock-guarded, capped prune of `software_changes` older than kChangesRetentionSeconds
    /// (docs/clock-guarded-retention.md, all seven parts through `pg::run_clock_guarded_prune`).
    /// Returns rows deleted, 0 on a decline or a lost lock race, -1 when the store is not open
    /// or the pass failed. A pass that hit the cap may have more: the caller re-arms.
    int run_retention_prune_changes();

    static constexpr std::int64_t kChangesRetentionSeconds = 400LL * 24 * 60 * 60;
    static constexpr int kChangesPruneCapPerPass = 50'000;

    /// Hash of one section's rows: SHA-256 hex over the sorted, de-duplicated rows, each written
    /// as ALL 16 wire slots (slot 14 is the attribute field, empty when a row has none; no
    /// conditional tail), 0x1F-joined and 0x1E-terminated. Pure; the agent's builder mirrors it
    /// byte for byte. NOT the v2 `canonical_hash` (whose tail is conditional and whose slots 13
    /// and 14 are always empty).
    [[nodiscard]] static std::string canonical_section_hash(std::vector<SoftwareEntry> rows);

    /// The v3 report hash stored in `inventory_state.content_hash`: `v3:` + SHA-256 hex over
    /// `facet 0x1F section_hash 0x1E` for each (facet, section_hash) pair, byte-order sorted by
    /// facet. Callers pass the held sections only (status full or delta, non-empty hash). The
    /// `v3:` prefix keeps a v2 hash-only claim from ever matching a v3 state. Pure.
    [[nodiscard]] static std::string
    v3_report_hash(std::vector<std::pair<std::string, std::string>> facet_section_hashes);

    /// Fill the server-derived columns of `e` (install_type, install_scope, identity_key,
    /// instance_key) from its wire fields. The ONE place they are computed: both insert paths
    /// call it. `purl` is NOT among them: only the v3 apply path composes it (`compose_purl`),
    /// so a v2-reported row stays ''. `instance_key` is the SHA-256 hex of the row's single canonical record (the
    /// section-hash serialisation of that one row), unique per agent after normalisation, and
    /// the value a `-` record names. `identity_key` is `norm_key(name, publisher)` US version
    /// US arch US install_location (lower-cased, trailing separators stripped); it is stored
    /// and not indexed, and deliberately NOT unique.
    static void derive_install_keys(SoftwareEntry& e);

    /// All installed software for one agent (per-device drill-down), name-sorted.
    /// AUTHORITATIVE read: `std::nullopt` on a store/pool/query failure (degraded —
    /// distinct from an empty value = genuinely no rows). An empty `agent_id` is a
    /// precondition miss, not a degrade → empty value. Callers MUST surface a `nullopt`
    /// degrade (e.g. an error/banner), NOT `.value_or({})` it back into a silent empty —
    /// that re-opens the fail-open A4 violation this contract closes (gov UP-5).
    [[nodiscard]] std::optional<std::vector<SoftwareEntry>>
    get_agent_software(std::string_view agent_id);

    /// Fleet-wide exact lookup of a Package URL ("which agents carry exactly this package"),
    /// served by the partial index `installed_software_purl_idx`. Matching is by byte equality
    /// with the purl `compose_purl` stored, so callers pass the canonical form (percent-encoded,
    /// qualifiers sorted); only blob-v3 rows carry a purl. Rows are ordered (agent_id,
    /// install_id); `limit` defaults to 100 when <= 0 and is clamped to kFleetQueryRowCap, so a
    /// short page is not proof of exhaustion. Returns agent_id, name, version, ecosystem, purl
    /// and install_id per row. FLEET-WIDE and unscoped like `software_catalog`, and it returns
    /// `agent_id` per row, so a caller that exposes it must NOT rest on a bare global
    /// `Inventory:Read`: it must admit then filter the rows to the agents the caller may read
    /// (`authorize_list_read` / `require_fleet_read`, ADR-0017), as `query_software` does with
    /// its `agent_ids` push-down (this method has none yet). AUTHORITATIVE read:
    /// `std::nullopt` on a store/pool/query degrade; an empty `purl` is a precondition miss ->
    /// empty value. No route, tool or page calls this yet.
    [[nodiscard]] std::optional<std::vector<SoftwareFleetRow>> find_by_purl(std::string_view purl,
                                                                            int limit = 100);

    /// The `find_by_purl` statement (`$1` = purl, `$2` = limit). Exposed so a test can EXPLAIN it
    /// and pin that it reaches `installed_software_purl_idx`.
    [[nodiscard]] static std::string find_by_purl_sql();
    /// The `purl` predicate `query_software` appends for `SoftwareFleetQuery::purl`
    /// (`$<param>` = the purl, alias `i` = installed_software). Exposed so a test can EXPLAIN it
    /// and pin that it reaches `installed_software_purl_idx`.
    [[nodiscard]] static std::string query_software_purl_predicate_sql(int param);

    /// `inventory_state.last_seen` for one (agent, source) — the SERVER receipt
    /// epoch-seconds of the last ACCEPTED report (full or hash-only touch).
    /// AUTHORITATIVE read: `std::nullopt` on a store/pool/query degrade; `0` = no
    /// row yet (never synced). Backs the Hardware CI record's "Sync now" poll.
    [[nodiscard]] std::optional<std::int64_t> source_last_seen(std::string_view agent_id,
                                                               std::string_view source);

    /// `source_last_seen` for a page of agents in one read: agent_id -> server-receipt
    /// epoch-seconds of its last accepted `source` report (the value the Hardware record
    /// shows as `software_last_seen`). An agent with no row is ABSENT from the map (never a
    /// 0). Empty `source`/`agent_ids` -> empty map (precondition miss).
    /// AUTHORITATIVE read: `std::nullopt` on a degrade. The caller bounds `agent_ids` (the
    /// Software page passes at most one page, 100 ids); nothing here caps it.
    [[nodiscard]] std::optional<std::unordered_map<std::string, std::int64_t>>
    source_last_seen_bulk(std::string_view source, const std::vector<std::string>& agent_ids);

    /// Fleet-wide query ("which agents run X"). Capped at a hard ceiling regardless
    /// of `limit`. AUTHORITATIVE read: `std::nullopt` on a store/pool/query failure
    /// (degraded — NEVER a silent empty; ADR-0016 §7). An empty value = no matches.
    [[nodiscard]] std::optional<std::vector<SoftwareFleetRow>>
    query_software(const SoftwareFleetQuery& q);

    /// Fleet component query (see SoftwareComponentQuery). Same AUTHORITATIVE contract and scope
    /// push-down as query_software: nullopt on any degrade, never a silent empty; a present-empty
    /// `agent_ids` or `versions` is an empty value with no SQL.
    [[nodiscard]] std::optional<std::vector<SoftwareComponentRow>>
    query_components(const SoftwareComponentQuery& q);

    /// Keyset page of the devices that have reported `installed_software`, with each device's
    /// facet state rows (SAM-33). Two statements: the agent-id page from `inventory_state`
    /// (ORDER BY agent_id, served by inventory_state_source_agent_idx), then ONE read of those
    /// ids' `software_facet_state` rows on the primary key. AUTHORITATIVE read: `std::nullopt`
    /// on any store/pool/query degrade (incl. the 5 s bound), NEVER a silent empty; an empty
    /// value = no devices. A present-empty `agent_ids` runs no SQL. Facet rows are not
    /// transactionally tied to the page, so a concurrent sync may show a device's facets newer
    /// than its `last_seen`.
    [[nodiscard]] std::optional<std::vector<SoftwareHostRow>>
    query_hosts(const SoftwareHostQuery& q);

    /// The change feed (SAM-33): ledger rows ordered (observed_at, change_id) and paged by the
    /// row-value keyset (observed_at, change_id) > (after_observed_at, after_change_id), so the
    /// page order EQUALS the eligibility order (`observed_at < stable_before`). change_id is a
    /// BIGSERIAL taken at insert while observed_at is the writing replica's own clock, so the two
    /// can disagree; a change_id-only cursor would step over a lower id that becomes eligible
    /// later. software_changes_observed_idx serves the fleet read and software_changes_agent_idx
    /// the per-device (`agent_id`) read. LATENESS CONTRACT: a row is published once it is older
    /// than the settle window on the serving replica's clock (the caller derives `stable_before`
    /// from it). A row whose transaction commits later than that after its own observed_at lands
    /// behind any cursor that already passed its position; it is recovered only by a re-read
    /// with `since` at or before its observed_at, de-duplicated on change_id (unique and
    /// stable). `limit` is clamped to kFleetQueryRowCap. AUTHORITATIVE: nullopt on any degrade;
    /// a present-empty `agent_ids` or `stable_before` <= 0 -> empty value, no SQL.
    [[nodiscard]] std::optional<std::vector<SoftwareChangeRow>>
    query_changes(const SoftwareChangesQuery& q);

    /// Per-facet fleet health (SAM-33), ordered by facet: ONE GROUP BY facet statement (status
    /// counts via count(*) FILTER, percentile_disc over measured rows) and one windowed statement
    /// for the top-10 slowest. No index serves it, so both run under the 5 s bound. `agent_ids`
    /// is the scope push-down (nullopt = whole fleet; present-empty -> empty value, no SQL).
    /// The two statements are separate snapshots: a facet that appears between them has no
    /// `slowest`. AUTHORITATIVE: nullopt on any degrade.
    [[nodiscard]] std::optional<std::vector<FacetHealth>>
    facet_health(const std::optional<std::vector<std::string>>& agent_ids);

    /// Headline summary (SAM-33) in ONE statement: reporting/stale devices from `inventory_state`
    /// (stale = last_seen < now - 172800) plus the ledger counts over observed_at >= now - 7 d,
    /// 24 h split from the same rows. `now` is the caller's epoch seconds (the same clock the
    /// ledger's observed_at uses). 5 s bound. `agent_ids` as facet_health (present-empty ->
    /// zeroed value, no SQL). AUTHORITATIVE: nullopt on any degrade.
    [[nodiscard]] std::optional<SoftwareSummary>
    software_summary(std::int64_t now, const std::optional<std::vector<std::string>>& agent_ids);

    /// Distinct non-empty versions of one installed title, LIVE from `installed_software` (served
    /// by installed_software_name_idx), ordered, at most kCatalogRowCap rows: a read that returns
    /// that many may have been cut (the caller must treat it as unresolvable). Live, not the hourly
    /// version_rollup, so a version first reported since the last refresh is never missing from a
    /// range resolved against it. `agent_ids` is the caller's scope pushed into the WHERE (the
    /// SoftwareFleetQuery::agent_ids rule: nullopt = the whole fleet; present-empty = an empty
    /// value with no SQL), so the cap and the set a confined caller's range resolves against are
    /// about its own rows only. 5 s bound; nullopt on degrade. Empty name -> empty value.
    [[nodiscard]] std::optional<std::vector<std::string>>
    installed_software_distinct_versions(std::string_view name,
                                         const std::optional<std::vector<std::string>>& agent_ids);

    /// Distinct non-empty versions of one component (kind may be empty = any kind), LIVE from
    /// `software_components` (served by software_components_name_idx), ordered, at most
    /// kCatalogRowCap rows (the same cut-read and `agent_ids` scope rules as
    /// installed_software_distinct_versions). 5 s bound; nullopt on degrade. Empty name -> empty
    /// value.
    [[nodiscard]] std::optional<std::vector<std::string>>
    component_versions(std::string_view kind, std::string_view name,
                       const std::optional<std::vector<std::string>>& agent_ids);

    /// Exact application totals for one title (name-only grain of the catalogue rollup):
    /// installs = install rows, devices = distinct devices. nullopt on degrade; a title absent
    /// from the rollup is a genuine zero (pair with catalog_rollup_meta() for "building").
    [[nodiscard]] std::optional<SoftwareTotals> catalog_title_totals(std::string_view name);

    /// Live exact totals for one title restricted to a version set: COUNT(*) rows and COUNT(DISTINCT
    /// agent_id) in ONE statement (never a sum of per-version distinct counts: a device on two
    /// selected versions counts once). 5 s bound; nullopt on degrade; empty set -> zeros.
    [[nodiscard]] std::optional<SoftwareTotals>
    installed_software_version_set_totals(std::string_view name,
                                          const std::vector<std::string>& versions);

    /// Exact component totals. A non-empty `kind` with no `versions` is served by the (kind, name)
    /// rollup row (a missing row is a genuine zero; pair with component_rollup_meta() for
    /// "building"); every other shape (a version set, or no kind: distinct devices are not
    /// additive across kinds) is ONE live aggregate over software_components (5 s bound,
    /// name-index driven).
    [[nodiscard]] std::optional<SoftwareTotals>
    component_totals(std::string_view kind, std::string_view name,
                     const std::optional<std::vector<std::string>>& versions);

    /// Name-pattern rollup over `installed_software` (see `NamePatternQuery`): per-(label,
    /// version, ecosystem) distinct-device counts, per-label and grand-total distinct-device
    /// counts (a device carrying two packages of one label counts ONCE for it). Scope is
    /// pushed into the WHERE before the grouping. Counts and versions are LIVE; only the
    /// candidate package NAMES (step 1) come from the hourly catalogue when it is fresh
    /// (kCatalogueFreshSeconds), else from a live skip-scan of installed_software_name_idx -
    /// decided inside the one 5 s-bounded statement and reported as `names_as_of` (> 0 =
    /// catalogue, 0 = live). The matching folds ASCII case only. The reporting count rides in
    /// the same statement (`NamePatternRollup::reporting_agents`). AUTHORITATIVE read:
    /// `std::nullopt` on any store/pool/query degrade incl. the bound - NEVER a silent empty.
    /// Empty `patterns` or a present-empty `agent_ids` -> an empty value with no SQL.
    [[nodiscard]] std::optional<NamePatternRollup>
    software_name_pattern_rollup(const NamePatternQuery& q);

    /// The step-1 SQL (`$1` = a text[] of LIKE patterns, `$2` = the parallel text[] of leads;
    /// yields `name`) both name-pattern reads share. Exposed so a test can EXPLAIN it in both
    /// catalogue states (fresh: the skip-scan is gated off; stale: the catalogue scan is).
    [[nodiscard]] static std::string name_pattern_matched_names_sql();

    /// The composed rollup statement and its bind parameters for `q` (validated, non-empty
    /// patterns). Exposed so a test can EXPLAIN the confined plan and pin that the name-driven
    /// join stays fenced (OFFSET 0) and reaches installed_software by index.
    [[nodiscard]] static std::pair<std::string, std::vector<std::string>>
    name_pattern_rollup_sql(const NamePatternQuery& q);

    /// As `name_pattern_rollup_sql`, for the devices drill (validated, non-empty patterns).
    [[nodiscard]] static std::pair<std::string, std::vector<std::string>>
    name_pattern_devices_sql(const NamePatternDevicesQuery& q);

    /// Test seam: the one-dimensional text[] literal parser behind the rollup's per-bucket
    /// package names ({a,"b c",NULL}; quoted elements honour \" and \\; an unquoted NULL is
    /// skipped; malformed input yields what parsed so far, never throws).
    [[nodiscard]] static std::vector<std::string> parse_name_array_for_test(std::string_view text);

    /// One keyset page of the devices behind a pattern set (see `NamePatternDevicesQuery`).
    /// Same AUTHORITATIVE / bounded / scope contract as `software_name_pattern_rollup`.
    [[nodiscard]] std::optional<NamePatternDevicesPage>
    software_name_pattern_devices(const NamePatternDevicesQuery& q);

    /// Fleet software catalogue — one row per title under the active filters, most-installed
    /// first (the `/inventory` Software list). Reads the PRECOMPUTED `catalog_rollup` (one
    /// row per title x filter grain x distinct dimension combination; the read picks the grain
    /// matching the active filters, so every count is one exact lookup) — or, with
    /// `agent_id`, the per-device view straight from `installed_software`. NOT an on-demand
    /// fleet GROUP BY. **FLEET-WIDE** (see `SoftwareCatalogRow`): the rollup is global by
    /// construction and CANNOT be per-operator scoped, so the caller MUST gate on the GLOBAL
    /// `Inventory:Read` (ADR-0017). AUTHORITATIVE read: `std::nullopt` on a store/pool/query
    /// degrade (including the 5 s execution bound), NEVER a silent empty. An empty value means
    /// no rows match (or a negative cursor — a precondition miss); pair with
    /// `catalog_rollup_meta()` to tell a never-refreshed ("building") rollup from a genuinely
    /// empty fleet.
    /// With `agent_id` the read is per-device: the route must additionally admit the device
    /// through the scope chokepoint (`authorize_list_read`, routed-concerns-access-control
    /// row 1) — the global gate alone is not sufficient for the host view.
    [[nodiscard]] std::optional<std::vector<SoftwareCatalogRow>>
    software_catalog(const SoftwareCatalogQuery& q);
    /// Totals for the same filters as `software_catalog` (shared predicate; host `after` lives in
    /// HAVING). Ignores `limit`/`after`. installs = sum of per-title exact distinct-device
    /// counts. `std::nullopt` on degrade (incl. the 5 s bound), never a zero.
    [[nodiscard]] std::optional<SoftwareCatalogTotals>
    software_catalog_totals(const SoftwareCatalogQuery& q);

    /// Installs-per-version for ONE title under the filters of `SoftwareVersionsQuery`, most
    /// installed first, with the fleet-wide newest mark. The newest version is chosen by
    /// `software_catalog::catalog_version_compare` (transitive; NOT the NVD comparator) with
    /// the installs-then-string tie rule, and is never an empty version. AUTHORITATIVE read:
    /// `std::nullopt` on a store/pool/query degrade (the filtered path is bounded to 5 s). An
    /// empty `name` is a precondition miss -> empty value (not a degrade).
    /// With `agent_id` the read is per-device: the route must additionally admit the device
    /// through the scope chokepoint (`authorize_list_read`, routed-concerns-access-control
    /// row 1) — the global gate alone is not sufficient for the host view.
    [[nodiscard]] std::optional<std::vector<SoftwareVersionCount>>
    software_versions(const SoftwareVersionsQuery& q);

    /// Recompute the catalogue rollup from `installed_software` and atomically replace
    /// `catalog_rollup` / `version_rollup` / `catalog_rollup_meta` in ONE REPEATABLE READ
    /// transaction — the expensive passes (one GROUPING SETS statement for every filter
    /// grain, the exact per-OS-family pass, the newest-version stream), run OFF the request
    /// path by the background `SoftwareCatalogRollup` thread on a cadence. The fleet-newest
    /// pass streams `version_rollup` through a server-side cursor in (name, version) order into
    /// a transaction-scoped temp table with bounded memory, independent of title count.
    /// KEEP-LAST-GOOD: on any lease/SQL failure (incl. the generous background
    /// `statement_timeout`), cancellation or budget exhaustion the transaction rolls back,
    /// leaving the prior rollup + its freshness stamp intact (the stamp visibly ages). Returns
    /// false on failure (the caller logs/metrics it). Idempotent.
    /// `cancelled` is polled between statements and between every cursor FETCH / temp-table
    /// INSERT batch, together with the `kRollupRefreshBudget` wall budget; true (or budget
    /// exhausted) rolls back and returns false, so stop() -> join is bounded by one statement
    /// plus one batch. An empty predicate means not cancellable (tests).
    /// The same transaction also rebuilds `title_triples` (the distinct
    /// (name, publisher, ecosystem) triples with exact device counts): the candidate
    /// source of the SAM.4 title normalisation job, so that job never scans
    /// `installed_software` itself.
    /// A second replica's serialization conflict also rolls back to last-good (benign; the
    /// mechanism is documented at the advisory-lock statement in the .cpp).
    bool refresh_catalog_rollup(const std::function<bool()>& cancelled = {});

    /// The catalogue rollup's freshness stamp + headline counts (the Software-tab "as of"
    /// stamp + KPI strip). AUTHORITATIVE read: `std::nullopt` on a store/pool/query
    /// degrade. The singleton meta row is seeded at migration with `refreshed_at = 0`
    /// (the "building" sentinel), so a successful read always returns a value.
    [[nodiscard]] std::optional<CatalogRollupMeta> catalog_rollup_meta();

    /// Recompute the components rollup (`component_rollup`, `component_rollup_meta`) from
    /// software_components with the same shape and guarantees as refresh_catalog_rollup: ONE
    /// REPEATABLE READ transaction, a non-blocking cluster-wide advisory lock (a peer holding it
    /// is a skip, success), KEEP-LAST-GOOD on failure/cancel/budget. One row per (kind, name);
    /// instances = rows, devices = distinct devices, devices_unconfirmed = distinct devices whose
    /// row status is not `current`.
    bool refresh_component_rollup(const std::function<bool()>& cancelled = {});

    /// The components rollup freshness stamp; refreshed_at == 0 = never computed. AUTHORITATIVE:
    /// nullopt on degrade.
    [[nodiscard]] std::optional<ComponentRollupMeta> component_rollup_meta();

    /// Drop an agent's software inventory (e.g. on agent removal). Returns true
    /// iff the transaction committed both deletes; false on a closed store, a
    /// lease timeout, or a SQL failure — so the decommission cascade records the
    /// store Failed rather than a false "erased".
    [[nodiscard]] bool delete_agent(std::string_view agent_id);

    /// KEYSET-paged enumeration of the agent_ids that have reported a given
    /// `source` (`inventory_state.source`). Returns up to `limit` ids with
    /// `agent_id > after_id`, ascending. The PK (agent_id, source) makes agent_id
    /// unique per source, so NO DISTINCT is needed. The caller loops with
    /// `after_id = ` the last returned id until it gets a short page. Bounded
    /// lease; returns an empty vector on a degrade (a caller that must distinguish
    /// end-of-pages from degrade should check the page length vs `limit`). The
    /// PR-4 CAVM backfill trigger walks the fleet through this.
    [[nodiscard]] std::vector<std::string>
    list_agent_ids(std::string_view source, std::string_view after_id, int limit);

    /// Count agents whose `installed_software` inventory has not been refreshed
    /// since `stale_before_secs` (epoch seconds) — i.e. `last_seen <
    /// stale_before_secs`. Feeds the `yuzu_inventory_stale_agents` freshness
    /// gauge from the metrics sweep, which shares its serial thread with the
    /// security-relevant revocation-teardown backstop. BOTH the lease acquire
    /// AND the query execution are bounded so neither can stall that teardown
    /// (CH-IN3/UP-2): a 250ms bounded acquire, and a per-statement
    /// `SET LOCAL statement_timeout = '250ms'` inside the txn (the acquire alone
    /// does NOT bound execution — a bloated-table seq-scan would otherwise run to
    /// the pool's 30s statement_timeout). `std::nullopt` on a store/pool/query
    /// degrade (incl. the execution-timeout) — the caller leaves the gauge at its
    /// previous value rather than publishing a false zero, and increments
    /// `yuzu_inventory_stale_count_unavailable_total` so a frozen gauge is
    /// distinguishable from a true low.
    [[nodiscard]] std::optional<std::int64_t> count_stale_agents(std::int64_t stale_before_secs);

private:
    pg::PgPool& pool_;
    bool open_{false};
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server
