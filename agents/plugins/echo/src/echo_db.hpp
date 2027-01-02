#pragma once

/**
 * echo_db.hpp -- SQLite-backed Echo activity record database
 *
 * Stores what the capture sources observe (process births/deaths, network connections,
 * service state changes, user sessions, ...) as ROLL-UP tiers: hourly / daily / monthly
 * counters keyed by what happened, never as raw event rows. Roll-up is the ONLY storage model;
 * no setting, flag or environment variable selects between it and raw rows.
 *
 * Schema:
 *   echo_state  — last-known state per collector for diff computation
 *   echo_config — key/value config (the per-source switches, intervals, redaction patterns, etc.)
 *   echo_cursor — last-persisted cursor JSON per cursor-model source
 *                (echo_cursor.hpp: power, removable, registry)
 *   <src>_<tier>_r, echo_dict, echo_fold_seen — the roll-up tables, and the
 *                <src>_<tier> views over them (echo_fold_schema.hpp)
 *   netqual_boot, usage_live/usage_daily/usage_daily_user — the tables the roll-up does not own
 *
 * The legacy tar_events event log was retired by schema v3; it is neither
 * created nor queryable (#760 UP-8).
 *
 * Thread-safe: a std::mutex guards all sqlite3* operations. The ONE exception is
 * the `db_`/`query_db_` liveness probes (is_open / query_engine_available),
 * which read the handle without the mutex on purpose so a status query cannot
 * block behind a rollup; `db_` is atomic for that reason. See the member
 * declarations for why that is safe and what it does not promise.
 * Uses WAL mode, busy_timeout=5000, secure_delete=ON.
 */

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <sqlite_quarantine.hpp> // FsOps, the quarantine's filesystem seam carried by OpenSeams

struct sqlite3; // Forward declaration

namespace yuzu::echo {

/// Default wall-clock bound on one operator statement (execute_user_query).
inline constexpr std::chrono::milliseconds kUserQueryDeadline{10'000};

class EchoFold; // echo_fold.hpp: the roll-up writer every fold_* wrapper below drives

/**
 * Transaction-scoped handle passed to an `EchoDatabase::checked_transaction`
 * operation. Wraps the live connection for the duration of ONE strict
 * transaction; never store it, never use it after the operation returns.
 *
 * `exec()` is the safe path: it refuses to touch SQLite once the handle is
 * already `poisoned()`, which is how "stop issuing statements once the
 * transaction has aborted" is enforced without every caller having to
 * remember to check first. A caller driving `raw()` directly (parameterized
 * prepare/bind/step, unavoidable for anything with bound values) owns that
 * same discipline itself: check `poisoned()` before issuing more SQL, and
 * call `fail()` on any non-success return so the failure is recorded even
 * though `exec()` never saw it.
 *
 * `poisoned()` is deliberately independent of the operation callback's own
 * return value. `checked_transaction` commits only when BOTH the callback
 * returned success AND the handle was never poisoned -- so a callback that
 * forgets to check one intermediate `raw()` step and returns success anyway
 * cannot erase that step's failure. That is the whole point of this type:
 * a later success must never be able to paper over an earlier one.
 */
class TransactionHandle {
public:
    TransactionHandle(const TransactionHandle&) = delete;
    TransactionHandle& operator=(const TransactionHandle&) = delete;

    /**
     * Run one complete SQL statement (no bound parameters -- use `raw()` for
     * those). No-ops and returns false immediately, without touching SQLite,
     * once the handle is already poisoned: a statement issued after an
     * aborted transaction would run as an autocommit the eventual ROLLBACK
     * cannot undo (the same hazard `execute_atomic_batch`'s doc comment
     * describes).
     */
    [[nodiscard]] bool exec(const std::string& sql);

    /**
     * The live connection, for prepare/bind/step call sites that need bound
     * parameters. The caller MUST call `fail()` on any non-success return
     * from that sequence -- `checked_transaction` only ever sees failures
     * reported through this handle, never SQLite return codes it didn't
     * witness itself.
     */
    [[nodiscard]] sqlite3* raw() const noexcept { return db_; }

    /**
     * Record a failure from a `raw()`-driven statement. Poisons the handle
     * exactly like a failed `exec()`. `reason` becomes the transaction's
     * reported error if this is the first failure recorded; keep it
     * diagnostic (the SQLite error text) and never include a bound
     * parameter's value -- this store holds usernames.
     */
    void fail(std::string reason);

    /// True once `exec()` or `fail()` has recorded a failure.
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

    [[nodiscard]] const std::string& error() const noexcept { return error_; }

private:
    friend class EchoDatabase;
    explicit TransactionHandle(sqlite3* db) : db_(db) {}

    sqlite3* db_;
    bool poisoned_{false};
    std::string error_;
};

struct EchoEvent {
    int64_t id{0};            // row id (0 for new events)
    int64_t timestamp{0};     // epoch seconds
    std::string event_type;   // process, network, service, user
    std::string event_action; // started, stopped, connected, disconnected, state_changed,
                              // login, logout
    std::string detail_json;  // JSON object with type-specific details
    int64_t snapshot_id{0};   // groups events from same collection cycle
};

// ── Typed event structs for warehouse tables ────────────────────────────────

struct ProcessEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // started, stopped
    uint32_t pid{0};
    uint32_t ppid{0};
    std::string name;
    std::string cmdline;
    std::string user;
    /// Exit status of a `stopped` event from a stream that carries one (ETW, Endpoint Security);
    /// the poll cannot see it and leaves 0. A non-zero status counts as an abnormal exit.
    int32_t exit_code{0};
    /// Image name of the parent (resolved from the pid -> name map by the collector), "" if unknown.
    std::string parent_name;
};

struct NetworkEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // connected, disconnected
    std::string proto;
    std::string local_addr;
    int local_port{0};
    std::string remote_addr;
    std::string remote_host;
    int remote_port{0};
    std::string state;
    uint32_t pid{0};
    std::string process_name;
};

struct ServiceEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // started, stopped, state_changed
    std::string name;
    std::string display_name;
    std::string status;
    std::string prev_status;
    std::string startup_type;
    std::string prev_startup_type;
};

struct UserEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // login, logout
    std::string user;
    std::string domain;
    std::string logon_type;
    std::string session_id;
};

/// One software_live row — an install / uninstall / upgrade event derived by
/// diffing the installed-software inventory (Phase 8 Wave 1). Machine scope only
/// (HKLM Uninstall): a row is the host's software, never attributed to a Windows
/// profile, so it carries no per-user identity (#1620). `prev_version` is
/// populated only for 'upgraded'.
struct SoftwareEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // installed, removed, upgraded
    std::string name;
    std::string version;
    std::string prev_version;
    std::string publisher;
    std::string install_date;
};

/// One arp_live row (ADR-3016 — host ARP / neighbour table). One row per
/// appeared/removed transition of an (interface, ip_address, mac_address)
/// binding; `entry_type` is a value field, not part of the diff key.
struct ArpEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // appeared, removed
    std::string iface;  // NB: 'interface' is a Win32 COM macro under full <windows.h>
    std::string ip_address;
    std::string mac_address;
    std::string entry_type; // dynamic, static, incomplete, other, unknown
};

/// One dns_live row (ADR-3016 — host DNS resolver-cache state, NOT per-process
/// queries). One row per appeared/removed transition of a (name, record_type,
/// data) resolution; `ttl_remaining_s` is a value field, not part of the diff
/// key (it decrements every tick). `source` ∈ {cache, hosts_file, unknown}.
struct DnsEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // appeared, removed
    std::string name;
    std::string record_type; // A, AAAA, CNAME, PTR, ...
    std::string data;
    int64_t ttl_remaining_s{0};
    std::string source;
};

/// One mapdrive_live row (capability-map §3.8 — network-share mappings, both
/// directions). One row per appeared/removed transition of a (direction,
/// local_mount, remote_path, remote_host, username) mapping; `provider` is a
/// value field, not part of the diff key. `origin` ∈ {live, historical}:
/// `live` rows come from the snapshot-diff (action appeared/removed); `historical`
/// rows come from the one-time init backfill (action='historical', ts = the
/// source artifact's time or 0) and bypass the diff entirely.
struct MapDriveEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action;    // appeared, removed, historical
    std::string direction; // outbound, inbound
    std::string local_mount;
    std::string remote_path;
    std::string remote_host;
    std::string username;
    std::string provider;
    std::string origin;    // live, historical
};

/// One perf_live row (BRD A1 — continuous device performance sampling).
struct PerfRow {
    int64_t ts{0};
    int64_t snapshot_id{0};
    double cpu_pct{0.0};
    double mem_used_pct{0.0};
    double commit_pct{0.0};
    int64_t disk_read_bps{0};
    int64_t disk_write_bps{0};
    int64_t disk_read_lat_us{0};
    int64_t disk_write_lat_us{0};
    int64_t net_rx_bps{0};
    int64_t net_tx_bps{0};
};

/// One procperf_live row (BRD A2 — top-N per-application samples). One row
/// per (tick, app); `name` is the image name only (never a command line),
/// `version` the on-disk image file version ("" if unresolved / off-Windows).
struct ProcPerfRow {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string name;
    std::string version;
    int instances{0};
    double cpu_pct{0.0};
    int64_t ws_bytes{0};
    /// Kernel thread (Linux PF_KTHREAD) / Windows System process (pid 4) —
    /// see echo_proc_perf.hpp's "Kernel-thread marker" note. Recorded
    /// unfiltered here (this tier keeps kernel threads); the daily app-perf
    /// rollup (sync_source_app_perf.cpp) filters on it.
    bool is_kthread{false};
};

/// One module_live row (M2 — image/DLL/driver load capture). `action` and
/// `signed_state` hold the warehouse tokens (module_action_token /
/// module_signed_token from echo_module_stream.hpp); `module_dir` is already
/// redacted of any user-profile prefix by the collector (redact_module_dir).
/// `module_name` is the loaded image basename only (names-only posture; the
/// directory is the deliberate, narrow exception — the search-order-hijack
/// signal). `signer` is the code-signing publisher / team id, "" if unknown.
struct ModuleRow {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action;       // loaded / unloaded / seed / blocked
    uint32_t pid{0};
    std::string process_name;
    std::string module_name;
    std::string module_dir;
    std::string signed_state; // signed / unsigned / invalid / revoked / unknown
    std::string signer;
    bool is_kernel{false};
};

/// One netqual_live row — per-connection TCP quality sample for the /network
/// warehouse tier (BRD Workstream E). Linux-first via netlink INET_DIAG
/// TCP_INFO, joined to the connection's owning process. One row per
/// (tick, connection); co-sampled with the `tcp` source so it shares the
/// snapshot_id and joins to process/perf on `ts`.
///
/// SIGNAL DISCIPLINE — `lost` is the CURRENT-loss gauge (tcpi_lost: segments
/// lost and not yet recovered AT SAMPLE TIME) and is the only field that moves
/// with current network conditions, so it is the degraded driver. `retrans`
/// and `segs_out` are LIFETIME-CUMULATIVE context only: a fresh loss burst
/// barely moves their ratio (diluted by all the historical clean segments),
/// which is exactly why the earlier device-aggregate retransmit signal was
/// empirically disproven — do NOT rebuild a "current loss" signal from their
/// ratio. Per-tick degraded = fraction of a device's rows with current loss,
/// computed server-side as a query (a later slice), never a heartbeat boolean.
///
/// PRIVACY — only `remote_bucket` (a coarse destination CLASS: loopback /
/// private / public / unknown — see remote_bucket() in echo_netqual.hpp) leaves
/// the connection's destination on the row; the raw remote address / hostname is
/// NOT stored in this tier. Collection is gated by its own toggle and a
/// per-tick top-N cap (collector slice).
struct NetQualRow {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string proto;         // tcp, tcp6
    std::string remote_bucket; // destination class: loopback/private/public/unknown (never a raw IP)
    std::string process_name;  // owning process image name only
    int64_t rtt_us{0};         // smoothed RTT (tcpi_rtt), microseconds
    int64_t rtt_var_us{0};     // RTT variance / jitter (tcpi_rttvar), microseconds
    int64_t lost{0};           // CURRENT lost segments (tcpi_lost) — instantaneous degraded driver
    int64_t retrans{0};        // lifetime retransmits (tcpi_total_retrans) — context only
    int64_t segs_out{0};       // lifetime segments out (tcpi_segs_out) — context / denominator
    int64_t ca_state{0};       // tcpi_ca_state: 0=Open 1=Disorder 2=CWR 3=Recovery 4=Loss — a
                               // "struggling right now" gauge that HOLDS across a whole recovery
                               // episode (unlike tcpi_lost, which is gone within an RTT), so it
                               // survives a coarse poll cadence better. Captured to compare
                               // degraded-signal candidates before committing 4b.3's query.
};

/// One netqual_boot row (ADR-3017) — the per-boot RETROSPECTIVE baseline,
/// written once per boot at plugin init from cumulative-since-boot OS counters
/// (Windows: GetTcpStatisticsEx2 IPv4+IPv6 + GetIfTable2 non-loopback totals).
/// `window_s = ts - boot_ts` is the pre-Echo window the counters summarize:
/// "what was network quality like this boot, before Echo was running".
///
/// SIGNAL DISCIPLINE — these are since-boot cumulative TOTALS: one average over
/// the whole window, coarse retrospective CONTEXT only. Never derive a
/// current-loss verdict from their ratio (see NetQualRow above — the
/// device-aggregate live signal was empirically disproven). Host-wide, no
/// per-connection or per-process attribution, no addresses: nothing usage-class
/// on the row, but it ships under netqual's own toggle regardless.
struct NetQualBootRow {
    int64_t ts{0};              // t_live: when Echo started observing this boot
    int64_t snapshot_id{0};
    int64_t boot_ts{0};         // epoch seconds of system boot
    int64_t window_s{0};        // ts - boot_ts (clamped >= 0)
    int64_t retrans_segs{0};    // TCP segments retransmitted since boot (v4+v6)
    int64_t segs_out{0};        // TCP segments sent since boot (v4+v6)
    int64_t estab_resets{0};    // established->reset transitions since boot
    int64_t if_in_errors{0};    // non-loopback interface totals since boot
    int64_t if_in_discards{0};
    int64_t if_out_errors{0};
    int64_t if_out_discards{0};
    int64_t if_in_octets{0};
    int64_t if_out_octets{0};
};

/// One netconn_live row (ADR-3017) — a single OS-logged connectivity
/// transition (network connect/disconnect, NCSI capability change, Wi-Fi
/// connect/fail/disconnect). `ts` is the EVENT's timestamp, not the read
/// time: backfilled rows carry timestamps from before Echo existed on the box.
///
/// PRIVACY — every TEXT field is a closed enum token produced by the
/// allow-list parser in echo_netconn.hpp; no SSID, BSSID, profile name,
/// interface GUID, MAC, or any other free-text event field is ever extracted
/// from the source event (test-pinned in test_echo_netconn.cpp).
struct NetConnRow {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action;     // connected/disconnected/wifi_connected/
                            // wifi_connect_failed/wifi_disconnected/capability_changed
    std::string channel;    // networkprofile/ncsi/wlan
    std::string category;   // public/private/domain ("" when n/a)
    std::string capability; // none/local/internet ("" when n/a)
    std::string iface_kind; // wifi ("" when unknown)
    int64_t reason_code{0}; // WLAN disconnect/fail reason or NCSI change reason
};

/// One power_live row (cursor-model seam, echo_cursor.hpp) -- a sleep/wake/
/// AC-power transition. FROZEN by the cursor seam: wave-2 collectors and the
/// schema registry consume this shape exactly; changing a field is a
/// contract change, not a refactor. `record_key` is the replay-idempotence key
/// the fold's bounded replay ring checks (echo_cursor.hpp rule 3) -- a
/// value-only field for every OTHER purpose, never re-derived by a query.
struct PowerEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // sleep, wake, ac_attached, ac_detached, capture_gap
    std::string detail;
    std::string record_key; // replay idempotence through the 4096-key replay ring
};

/// One removable_live row (cursor-model seam, echo_cursor.hpp) -- an
/// attach/detach transition of removable media, or a process observed
/// executing from removable media. FROZEN, same rationale as PowerEvent.
/// `image_path` + `pid` are TYPED identity-adjacent columns (P-004) added
/// specifically so `exec_from_removable` rows can be correlated to a running
/// process (ProcessInfo::exec_path, agents/core process_enum.hpp) — NOT
/// derived from `evidence`, which (like `record_key`) is a value/forensic
/// field only, never an identity carrier.
struct RemovableEvent {
    int64_t ts{0};
    int64_t snapshot_id{0};
    std::string action; // attached, detached, present_at_baseline,
                        // exec_from_removable, capture_gap
    std::string device_key;
    std::string vendor;
    std::string product;
    std::string serial;
    std::string bus;
    std::string volume;
    int64_t size_bytes{0};
    std::string image_path; // typed identity column (P-004); "" when n/a
    int64_t pid{0};         // typed identity column (P-004); 0 when n/a
    std::string evidence;   // forensic/value field only — NOT identity
    std::string record_key; // replay idempotence through the 4096-key replay ring
    int64_t partition_count{0}; // partitions the OS reported (Windows attach record); 0 when n/a.
                                // Appended after the frozen fields; not part of the identity digest.
};

/// One registry event (cursor-model seam, echo_cursor.hpp) -- a value or key
/// change the key watch observed (echo_registry_parsers.hpp). The actor fields hold
/// the writer correlated to the change (a lead to verify, not proof): actor_pid is 0
/// and actor_image '' when no writer is named, and `detail` says why (attr:*).
/// `data` is the rendered new value, except under a sensitive value name (is_sensitive_reg_value),
/// where it is the fixed placeholder kRegistryMaskedData; `prev_data` is empty for an event this build
/// makes (the old value is not carried; `prev_data_type`/`prev_data_size` are). The fold keeps
/// only hive, key_path, value_name, action, a count, the newest data (512 bytes), its type,
/// the actor image and ts; actor_pid, `detail`, `source` (notify | reconcile | offline),
/// observed_at and the old-value fields are the collector's and are not stored.
/// "Not applicable" (removals, key removals, gaps; the old value of an addition) is '' / 0,
/// and `data_type`/`prev_data_type` == '' is what tells an absent value from an empty one.
struct RegistryEvent {
    int64_t ts{0}; // unix seconds
    int64_t snapshot_id{0};
    std::string hive;     // HKLM | HKU
    std::string key_path; // below the hive (HKU rows lead with the SID)
    std::string value_name;
    std::string action; // added, changed, removed, key_removed, capture_gap
    std::string data_type;
    std::string data;
    int64_t data_size{0};
    int data_truncated{0};
    std::string prev_data_type;
    std::string prev_data;
    int64_t prev_data_size{0};
    int prev_data_truncated{0};
    int64_t actor_pid{0}; // 0 = no writer named
    std::string actor_image;
    std::string source;     // notify | reconcile | offline
    int64_t observed_at{0}; // unix ms
    std::string detail;     // attr:* on a change row; the gap description on a gap
    std::string record_key; // replay idempotence through the 4096-key replay ring
};

/// Row from an arbitrary SQL query (used by echo.sql action).
using QueryRow = std::vector<std::string>;

struct QueryResult {
    std::vector<std::string> columns; // column names
    std::vector<QueryRow> rows;
    bool truncated{false}; // execute_user_query observed a row beyond its limit
};

struct EchoStats {
    int64_t record_count{0};
    int64_t oldest_timestamp{0};
    int64_t newest_timestamp{0};
    /// Bytes the database holds: used pages ((page_count - freelist_count) * page_size) plus
    /// the WAL file. Free pages are excluded because they are reusable, so this is the figure
    /// the byte budget is enforced against; it is NOT the on-disk file size.
    int64_t db_size_bytes{0};
};

/// Room the WAL file is allowed beyond the data pages: `PRAGMA journal_size_limit` at open, and
/// the amount the byte budget keeps out of its data target (see run_budget).
inline constexpr int64_t kEchoWalAllowanceBytes = 16 * 1024 * 1024;

/// Raw storage figures behind `db_size_bytes`, read in one pass under the database lock.
struct StorageBytes {
    int64_t page_count{0};
    int64_t freelist_count{0};
    int64_t page_size{0};
    int64_t wal_bytes{0};   ///< -wal file size; 0 only when it does not exist
    int64_t auto_vacuum{0}; ///< 0 = none, 1 = full, 2 = incremental
    /// The page-count read succeeded AND the -wal file's size was readable (absent is a size of
    /// 0, an I/O or permission error is not: #6889 review B6). False for a closed store or a
    /// failed read: the figures above are then incomplete, which must never be read as "an empty
    /// database" (a failed measurement that reads as within-budget stops eviction and publishes a 0
    /// overage). Callers branch on this before using the sizes.
    bool ok{false};

    /// Used pages in bytes (free pages are reusable and not counted).
    [[nodiscard]] int64_t data_bytes() const noexcept {
        return (page_count - freelist_count) * page_size;
    }
    [[nodiscard]] int64_t freelist_bytes() const noexcept { return freelist_count * page_size; }
    /// Main database file size (used plus free pages), excluding the WAL.
    [[nodiscard]] int64_t file_bytes() const noexcept { return page_count * page_size; }
};

/// The size of `<main_file>-wal`: 0 when that file does not exist (a checkpointed database has
/// none), nullopt when it cannot be read (an I/O or permission error, or something that is not a
/// file). A failed measurement must not read as "no log".
[[nodiscard]] std::optional<int64_t> wal_file_bytes(const std::filesystem::path& main_file);

enum class CheckpointMode { kPassive, kTruncate };
/// kBusy: a reader pins the WAL (or another writer holds it); nothing was waited for.
enum class CheckpointResult { kOk, kBusy, kError };

/// Optional baseline write that commits atomically with a diff-source insert.
struct StateWrite {
    std::string collector;
    std::string json;
};

/// Seams for the open path's two environment reads, so a test can drive the v10 migration's
/// refusal, rollback and deferral branches without filling a disk or crashing a process. Every
/// member defaults to the production behaviour; production never sets one.
struct OpenSeams {
    /// Free bytes on the volume holding the database, or nullopt when unknown. Consulted twice by
    /// the v10 migration: before it starts (refuse below 2 x the file size plus its write-ahead log) and again before its
    /// one VACUUM. Empty = std::filesystem::space().available.
    std::function<std::optional<std::uintmax_t>(const std::filesystem::path&)> free_bytes;
    /// Called inside the v10 transaction right after the retired tables are dropped; an error it
    /// returns rolls the whole migration back (the crash/rollback test's fault point).
    std::function<std::expected<void, std::string>()> v10_after_drop;
    /// Called after a corrupt database was quarantined and before the names are checked for a
    /// link again and reopened (the link-swap test's fault point, #1527).
    std::function<void()> after_quarantine;
    /// Called right before every sqlite3_open_v2 on the database name: the main open, the reopen
    /// after a quarantine and the read-only query connection. It stands in for a swap made after
    /// the last name check, which is what SQLITE_OPEN_NOFOLLOW closes (#1527). Production never
    /// sets it.
    std::function<void()> before_sqlite_open;
    /// Called after the main connection opened and its file's identity was read, right before
    /// `PRAGMA integrity_check` runs. It stands in for a name swapped while the check runs: the
    /// quarantine must then refuse, because the file at the name is not the one SQLite judged
    /// (#1527). Production never sets it.
    std::function<void()> before_integrity_check;
    /// The filesystem steps of the quarantine that follows a corrupt verdict (the hard-link
    /// claim, a sidecar move, a sidecar copy, a remove), forwarded to `quarantine_corrupt_db`. An
    /// empty member is the real call. A test's `link` runs between the verdict and the claim, which
    /// is where a swapped-in link has to be caught (#1527). Production never sets one.
    yuzu::shared::sqlite_quarantine::FsOps quarantine_ops;
    /// Called by the v10 migration after its pre-transaction reads, right before BEGIN IMMEDIATE,
    /// with the migrating connection. It stands in for another process acting in the gap between
    /// the pre-checks and the write lock (a second opener, a held lock, a full volume). Production
    /// never sets it.
    std::function<void(sqlite3*)> v10_before_begin;
    /// Override of the v10 migration's wall-clock deadline (default: v10_migration_deadline of the
    /// file size). A test sets 0 to hit it at once; production leaves it empty.
    std::optional<std::chrono::milliseconds> v10_deadline;
    /// True = abandon the v10 migration (rolled back, the file untouched). Production: the open
    /// retry loop's stop flag, so a shutdown does not wait out a long attempt.
    std::function<bool()> v10_cancel;
    /// Runs in place of the plain `ROLLBACK` that `execute_atomic_batch` and `checked_transaction`
    /// (the v10 step included) issue after a failed transaction, and returns its result code. A
    /// test returns an error WITHOUT rolling back, which leaves the connection inside the
    /// transaction and takes the real close path; one that rolls back and then reports an error
    /// takes the benign branch. Copied into the database by open() before the schema steps, so it
    /// covers the open itself. Covers those two sites only: the open-time helpers (the DDL batch,
    /// the rename step and the v3 to v8 ladder) issue their own plain ROLLBACK, and a failure there
    /// is an open failure, never a run-time wedge. The production sites test the result code before
    /// they ask for autocommit, so a seam returning SQLITE_OK with the transaction still open is
    /// not caught. Empty = the real ROLLBACK; production never sets it.
    std::function<int(sqlite3*)> rollback;
    /// Makes one store file owner-only (POSIX; Windows has its own DACL pass). Empty = mode 0600 by
    /// `std::filesystem::permissions`, replacing the mode and refusing to follow a link. Called for
    /// echo.db and each sidecar at both passes (before SQLite opens anything, and at the end of
    /// open), so a test counts the calls and fails one. Production never sets it.
    std::function<std::error_code(const std::filesystem::path&)> set_owner_only;
    /// Windows: makes the owner-only DACL read as not built, with this Win32 error (the fault point
    /// of the refusal made before anything is touched). Consulted only on Windows. Production
    /// never sets it.
    std::optional<unsigned long> dacl_build_error;
};

/// What `PRAGMA integrity_check` says about echo.db at open (#559, #7286). Only `corrupt` moves the
/// file aside; `busy` and `unreadable` refuse to open and quarantine nothing (a quarantine plus a
/// fresh file would re-enable every source an operator paused).
enum class IntegrityCheck {
    ok,        ///< the check passed
    busy,      ///< another connection holds the file past the busy timeout (BUSY / LOCKED)
    corrupt,   ///< a non-"ok" integrity row, or SQLITE_CORRUPT / SQLITE_NOTADB
    unreadable ///< any other failure to read the file (IOERR, CANTOPEN, PERM, READONLY, FULL, ...)
};

/// Classify the sqlite result code that a failed `PRAGMA integrity_check` (prepare or step) ended
/// with. Pure; `rc` may be an extended code, only its primary (low) byte counts. Never returns `ok`.
IntegrityCheck classify_integrity_rc(int rc) noexcept;

/// The integer in an echo_config `schema_version` value; an unparseable one reads as 0. Shared by
/// the open path and the v10 migration's in-transaction re-read so both agree on malformed text.
int parse_schema_version(const std::string& text);

class EchoDatabase {
public:
    /**
     * Open (or create) the Echo database at the given path.
     * Creates tables if they don't exist. Sets WAL mode, busy_timeout,
     * and secure_delete pragmas.
     *
     * On failure the error text says WHY and, where there is one, the remedy: the directory
     * cannot be created, SQLite cannot open the file, a corrupt echo.db could not be moved aside
     * (#559, refused rather than trusted), the file is busy or could not be read for a reason
     * that is not corruption (refused, nothing quarantined, retried on the next start, #7286), a
     * schema transaction wedged, or -- on Windows only --
     * a planted echo.db (refused) or a planted -wal, -shm or -journal that could not be replaced
     * (foreign owner or extra hard link), or a store that cannot be shown to be owner-only (the
     * DACL was not built, or a file kept the ACL it had), or -- for a database that still holds the retired raw
     * tables -- a volume with less than twice the file's size (plus its log) free, or a v10 migration that
     * rolled back (the retired tables are then intact and the next open retries). The plugin ABI
     * carries only an error CODE, so the caller must log this text.
     *
     * A database below schema v10 is migrated here, in ONE transaction, to the roll-up tables
     * (echo_db_v10_migration.cpp); a fresh one gets the roll-up schema directly.
     */
    static std::expected<EchoDatabase, std::string> open(const std::filesystem::path& path);
    static std::expected<EchoDatabase, std::string> open(const std::filesystem::path& path,
                                                         const OpenSeams& seams);

    ~EchoDatabase();

    EchoDatabase(EchoDatabase&& other) noexcept;
    EchoDatabase& operator=(EchoDatabase&& other) noexcept;

    EchoDatabase(const EchoDatabase&) = delete;
    EchoDatabase& operator=(const EchoDatabase&) = delete;

    /**
     * Get database statistics: rows and bucket range summed over each roll-up source's finest
     * tier (a bucket is its hour's start, not an event's own time).
     */
    EchoStats stats();

    /// The roll-up writer this database owns (never null on an opened database). The dictionary
    /// GC is its one caller outside this class: `db.fold().gc_dictionary(db, deadline)`.
    [[nodiscard]] EchoFold& fold() noexcept { return *fold_; }

    // ── Storage budget primitives (echo_aggregator.cpp run_budget) ───────────

    /// Page counts, page size, WAL file size and auto_vacuum mode, read under the lock.
    /// All zero and `ok == false` when the store is closed or the pragma read failed.
    [[nodiscard]] StorageBytes storage_bytes();

    /**
     * Run a DELETE ... RETURNING statement and a counter bump as ONE transaction.
     * The row count comes from stepping the RETURNING rows, never sqlite3_changes() (that
     * read races on the shared FULLMUTEX handle, #1033). The echo_config row `counter_key`
     * is incremented by that count inside the same transaction, so a crash can never lose
     * or double a count. Any failure rolls back both and returns the error.
     * `sql` must be a complete statement ending in RETURNING; it is never built from
     * operator input.
     */
    [[nodiscard]] std::expected<int64_t, std::string> delete_counted(const std::string& sql,
                                                                     std::string_view counter_key);

    /// Return up to `pages` free pages to the OS (no-op unless auto_vacuum is incremental).
    /// False when the call did not run (closed handle, `pages <= 0`) or the PRAGMA failed.
    bool incremental_vacuum(int pages);

    /// WAL checkpoint with the busy timeout dropped to 0 for the call, so a reader that pins
    /// the WAL yields kBusy at once instead of stalling the lock for the 5 s busy timeout.
    CheckpointResult checkpoint(CheckpointMode mode);

    /// Convert a database created before auto_vacuum was enabled to incremental mode with
    /// one VACUUM. The rebuilt file passes through the WAL; the caller's post-pass checkpoint
    /// reclaims it (TRUNCATE once the WAL outgrows its allowance). Holds the database lock for
    /// the whole run. True on success. Caller gates it (free disk, size, the deferral marker) --
    /// see vacuum_decision().
    [[nodiscard]] bool vacuum_to_incremental();

    /// If a raw BEGIN left the write connection inside a transaction (an exception unwound
    /// past it), roll it back. No-op in autocommit.
    void rollback_open_transaction() noexcept;

    // ── Snapshot state management ────────────────────────────────────────────

    /**
     * Get the last-known state JSON for a collector (e.g. "process", "network").
     * Returns empty string if no state is stored.
     */
    std::string get_state(const std::string& collector);

    /**
     * Store the last-known state JSON for a collector.
     * @return true on success; false if the write failed (e.g. SQLITE_BUSY /
     *         disk full / prepare error). Callers that must not proceed on a
     *         failed write (the #538 disable baseline-clear) check this;
     *         best-effort collector writes may ignore it.
     */
    /// The bool is load-bearing: callers must treat false as "baseline not saved".
    bool set_state(const std::string& collector, const std::string& json);

    /**
     * Tri-state state read, for callers where "unreadable" and "absent" must not
     * mean the same thing. `get_state` returns an empty string for BOTH, so a
     * source that treated that as "no baseline" would turn a transient SQLite
     * failure into a silent re-baseline (every change since the last good tick
     * lost without a gap). nullopt = the query SUCCEEDED and matched no row; an
     * error = the read failed. Same shape as try_get_config / get_cursor.
     */
    std::expected<std::optional<std::string>, std::string> try_get_state(
        const std::string& collector);

    // ── Cursor-model persistence (echo_cursor.hpp) ────────────────────────────

    /**
     * Get the last-persisted cursor JSON for a cursor-model source (e.g.
     * "power", "removable"). Returns std::nullopt if no cursor has ever been
     * persisted for that source -- distinct from an EMPTY string, so a
     * CursorSource can tell "never run" from "ran and persisted an empty
     * cursor" (echo_cursor.hpp rule 4: the cursor is always a versioned JSON
     * document, so a genuinely empty one is not expected, but the API stays
     * honest either way).
     *
     * A READ FAILURE is an error, never a nullopt. Collapsing the two would let
     * a transient SQLite failure look identical to "this source has never run":
     * the driver would hand nullopt to collect(), the source would treat the
     * tick as a first-ever baseline, and it would commit the CURRENT log
     * position -- silently skipping everything between the durable old cursor
     * and now, with no capture_gap, because nothing involved ever knew a cursor
     * existed. nullopt therefore means exactly one thing: the query succeeded
     * and matched no row.
     */
    std::expected<std::optional<std::string>, std::string> get_cursor(const std::string& source);

    /**
     * Why the atomic inserts do not return a bare bool.
     *
     * They can fail two ways that demand OPPOSITE responses, and a bool
     * collapses them:
     *
     *  - `Transient` — BEGIN/COMMIT/step failed (SQLITE_BUSY, I/O, disk full).
     *    Nothing is wrong with the batch. Rule 1 applies: retain the cursor and
     *    retry next tick, and the retry will eventually succeed.
     *
     *  - `KeyCollision` — a `record_key` in the batch names a row that already
     *    exists with a DIFFERENT payload, so accepting it would advance the
     *    cursor past an event that was never stored. This is a SOURCE DEFECT
     *    (rule 3(a): every persisted field must be deterministically
     *    re-derivable), and it is PERMANENT: the source re-derives the same
     *    poison batch every tick, the store refuses it every tick, the cursor
     *    never advances and the queue never drains. Capture is dead, and if the
     *    caller treats it as transient the only symptom is a repeating log line.
     *    A caller MUST NOT retry a KeyCollision indefinitely — surface it.
     */
    ///  - `Misuse` — a programming error (not a cursor source, a column the source lacks): also
    ///    PERMANENT, and logged at the fold. Collectors that only test for KeyCollision retry it
    ///    like a transient fault; the repeating error line is the signal.
    enum class CursorInsertError { Transient, KeyCollision, Misuse };

    /**
     * Atomically fold a batch of power events into the roll-up tiers AND persist the new
     * cursor for the "power" source in ONE transaction (mu_ held for the whole batch --
     * echo_cursor.hpp rule 6 / this header's execute_atomic_batch doc below explains why a
     * per-call-locked helper cannot give this guarantee). Each event passes the digest-checked
     * REPLAY RING of its source (EchoFold::fold_cursor_rows): a replayed event (same record_key,
     * same digest) is a silent no-op, never a second count. The ring holds the newest 4096 keys
     * of a source, so a record re-offered after 4096 newer ones folds again (a sum counts it
     * twice) -- the cost of not keeping the raw rows. On ANY statement failure the whole
     * transaction rolls back — events and cursor commit or fail together, never one without the
     * other. `events` may be empty (a tick that only advances the cursor, e.g. a Baseline collect
     * with nothing to report); the cursor is still persisted.
     * @return {} iff the transaction committed; otherwise the discriminant
     *         above, which the caller MUST act on differently.
     */
    std::expected<void, CursorInsertError> insert_power_events_and_cursor(
        const std::vector<PowerEvent>& events, const std::string& cursor_json);

    /** Same contract as insert_power_events_and_cursor, for "removable". */
    std::expected<void, CursorInsertError> insert_removable_events_and_cursor(
        const std::vector<RemovableEvent>& events, const std::string& cursor_json);

    /**
     * Same contract as insert_power_events_and_cursor, for "registry", plus the
     * per-root baselines (`registry:<root>` echo_state rows) in the SAME
     * transaction: a baseline can never advance without the rows it explains, nor
     * the rows without the baseline (a failed commit rolls all three back).
     * The collision check compares IDENTITY columns only (what changed), never
     * the actor/detail columns (the key is attribution-independent: see
     * registry_diff_record_key).
     */
    std::expected<void, CursorInsertError> insert_registry_events_and_cursor(
        const std::vector<RegistryEvent>& events, const std::string& cursor_json,
        const std::vector<StateWrite>& baseline_writes);

    // ── Config management ────────────────────────────────────────────────────

    /**
     * Get a config value by key, with an optional default.
     */
    std::string get_config(const std::string& key, const std::string& default_val = "");

    /**
     * Tri-state config read, for callers where "unreadable" and "unset" must not
     * mean the same thing.
     *
     * `get_config` above returns the caller's default for BOTH, which is fine
     * for a cosmetic setting and wrong for a control. The lookback privacy key
     * is the case that forced this: a transient SQLite failure would otherwise
     * turn an operator's `<name>_lookback_seconds=0` into the 7-day default and
     * read OS-retained history on a host where that is not lawful — the control
     * failing OPEN. Same shape, and same reason, as get_cursor's tri-state:
     * nullopt means the query SUCCEEDED and matched no row; an error means the
     * read failed and the caller must decide for itself, not inherit a default.
     */
    std::expected<std::optional<std::string>, std::string> try_get_config(const std::string& key);

    /**
     * Set a config value.
     */
    /// False once the store has failed closed -- either it never opened, or a
    /// wedged transaction forced `execute_atomic_batch` to close it. Callers that
    /// REPORT state (rather than just read it) must consult this: with the
    /// connection gone every getter returns its default, so an unguarded status
    /// surface describes a dead store as a healthy empty one (#2361 Gate 8). The Echo plugin's
    /// slow collect tick also reads it to publish the closed-at-run-time store as storage offline
    /// with reason `rollback_wedged` (echo_status_format.hpp online_offline_tag_action).
    [[nodiscard]] bool is_open() const noexcept { return db_ != nullptr; }

    /// True while the read-only query connection (`echo sql`) is usable.
    /// DELIBERATELY independent of is_open(): the wedged-transaction close takes
    /// down the WRITE connection only, so historical data stays readable through
    /// this one. A status surface that PROMISES that read path must consult this
    /// rather than assume it -- the connection is optional at open time (a
    /// failure there is warned and tolerated, echo_db.cpp), and promising a read
    /// path that is not there is worse than admitting the store is dark.
    [[nodiscard]] bool query_engine_available() const noexcept { return query_db_ != nullptr; }

    /// False when open() succeeded but `create_warehouse_tables` failed (a broken
    /// table or index DDL on an otherwise readable file): the store is open and
    /// its config and state rows work, but the registry-declared warehouse tables
    /// are incomplete. Set once in open() before the object is published, so it
    /// needs no lock. Reported on the `echo status` surface as
    /// `config|warehouse_tables_ok` (#2626).
    [[nodiscard]] bool warehouse_tables_ok() const noexcept { return warehouse_tables_ok_; }

    /// Epoch at which THIS open() quarantined a corrupt echo.db; nullopt for a
    /// clean open. Drives only the echo.status db_health value — the durable
    /// record is echo_config `db_health_last_quarantine_*`.
    [[nodiscard]] std::optional<int64_t> quarantined_this_open() const noexcept {
        return quarantined_at_;
    }

    /// Returns false if the write did not persist. Retention's clock guard
    /// depends on this: a silently-dropped write leaves the guard with no
    /// comparison point on the next pass, forever, with nothing to report
    /// (#2361 Gate 8 / Sol). Most callers may still ignore the result.
    bool set_config(const std::string& key, const std::string& value);

    // ── Warehouse schema management ─────────────────────────────────────────

    /** Get the current schema version (0 = legacy-only, 2 = typed tables). */
    int schema_version();

    /** Create all typed warehouse tables from the schema registry. */
    bool create_warehouse_tables();

    // ── Roll-up folds ───────────────────────────────────────────────────────
    //
    // Each wrapper turns a batch of already-derived events into the source's tiers (the matching
    // *_delta of echo_fold.hpp) and upserts them through the one EchoFold, in ONE transaction. The
    // eight snapshot-diff folds take an optional StateWrite: the echo_state baseline UPSERT then
    // commits in the SAME transaction as the tiers, so a failed baseline save can never leave
    // counts durable with a stale baseline (which would re-diff and double-count). Any failure
    // rolls back both and returns false. With no events and a StateWrite only the state is
    // written; with neither, nothing happens and true is returned.

    /// `usage_now` is the clock the joint usage fold uses (default: the wall clock). The same
    /// transaction folds the events into the usage tables (echo_usage.hpp usage_fold_in): a
    /// failure of either rolls back both, and the caller re-offers the same events.
    bool fold_process_events(const std::vector<ProcessEvent>& events,
                             const std::optional<StateWrite>& state = std::nullopt,
                             std::optional<int64_t> usage_now = std::nullopt);
    bool fold_network_events(const std::vector<NetworkEvent>& events,
                             const std::optional<StateWrite>& state = std::nullopt);
    bool fold_service_events(const std::vector<ServiceEvent>& events,
                             const std::optional<StateWrite>& state = std::nullopt);
    bool fold_user_events(const std::vector<UserEvent>& events,
                          const std::optional<StateWrite>& state = std::nullopt);
    bool fold_software_events(const std::vector<SoftwareEvent>& events,
                              const std::optional<StateWrite>& state = std::nullopt);
    bool fold_arp_events(const std::vector<ArpEvent>& events,
                         const std::optional<StateWrite>& state = std::nullopt);
    bool fold_dns_events(const std::vector<DnsEvent>& events,
                         const std::optional<StateWrite>& state = std::nullopt);
    /// A `historical` event's mapping identity (direction, local_mount, remote_path, remote_host,
    /// username) is remembered, as a hash, in the replay ring's table (source `mapdrive_historical`)
    /// in the SAME transaction as its count, and forgotten by purge_source("mapdrive").
    /// `skip_known_historical` (the bounded per-profile retry's own call) skips a historical event
    /// whose identity is already remembered, so a retried enumeration of one profile adds no second
    /// count. The raw table this once asked ("does a historical row of this identity exist?") is
    /// gone, and `historical_count` is additive, so without this a retry would count the mapping
    /// twice.
    bool fold_mapdrive_events(const std::vector<MapDriveEvent>& events,
                              const std::optional<StateWrite>& state = std::nullopt,
                              bool skip_known_historical = false);
    bool fold_perf_sample(const PerfRow& row);
    bool fold_proc_perf_samples(const std::vector<ProcPerfRow>& rows);
    bool fold_netqual_samples(const std::vector<NetQualRow>& rows);
    bool fold_netconn_events(const std::vector<NetConnRow>& rows);
    bool fold_module_events(const std::vector<ModuleRow>& rows);
    /// netqual_boot is a plain table (one row per boot), not a roll-up.
    bool insert_netqual_boot_row(const NetQualBootRow& row);

    // ── Generic SQL execution (for warehouse queries and aggregation) ────────

    /**
     * Execute TRUSTED, internally-constructed read-only SQL on the read-write
     * connection (NO authorizer). For internal callers ONLY — rollup / stats /
     * diff queries built from constants and integer-parsed values, never operator
     * or network input. For any UNTRUSTED operator SQL use execute_user_query
     * instead (#760). Enforces a maximum row limit to prevent agent DoS.
     */
    std::expected<QueryResult, std::string> execute_query(const std::string& sql,
                                                          int max_rows = 10000);

    /**
     * Execute UNTRUSTED operator SQL (the echo.sql action) in a sandbox: a
     * dedicated read-only SQLite connection with an authorizer that permits
     * only SELECT / READ of registry-known warehouse tables. Writes are
     * structurally impossible (read-only handle); non-SELECT statements,
     * ATTACH/PRAGMA, unknown tables, and trailing statements are rejected at
     * prepare time. Fails closed (returns an error) if the sandbox connection
     * is unavailable. Callers must still pre-validate via
     * validate_and_translate_sql — this is defence in depth, not a substitute.
     * Recovery: if the read-only connection cannot be opened at startup it stays
     * unavailable for the process lifetime (fail closed); restart the agent to
     * retry.
     *
     * `deadline` is elapsed time on the steady clock, checked every 1000 VM
     * instructions. It does not include the wait for query_mu_ (bounded by the
     * holder's own deadline and busy wait) or a busy wait (bounded by busy_timeout).
     * A hit returns an error and discards any rows read so far; a short result is
     * never presented as complete.
     */
    std::expected<QueryResult, std::string>
    execute_user_query(const std::string& sql, int max_rows = 10000,
                       std::chrono::milliseconds deadline = kUserQueryDeadline);

    /**
     * Execute arbitrary DDL/DML SQL (for rollup inserts, retention deletes).
     * Returns true on success.
     *
     * NOTE this takes `mu_` PER CALL. A caller that issues `BEGIN` through this
     * method does NOT own the transaction: another thread's write on this same
     * connection lands between statements and joins it, so a later ROLLBACK
     * discards that write too. Use `execute_atomic_batch` for anything
     * transactional.
     */
    bool execute_sql(const std::string& sql);

    /// Outcome of `execute_atomic_batch`.
    struct BatchResult {
        bool began{false};     ///< BEGIN IMMEDIATE succeeded
        bool committed{false}; ///< COMMIT succeeded (false => rolled back)
        /// Per-statement flags, sized to the input. `failed[i]` means statement
        /// i did not COMPLETE.
        ///
        /// READ THIS WITH `committed`, because the batch is NOT all-or-nothing:
        ///  - `committed == false`: the transaction rolled back, so every entry
        ///    is set and no statement had any effect.
        ///  - `committed == true`: statement i was skipped, and every OTHER
        ///    statement IS DURABLE. A statement whose error left the transaction
        ///    intact is flagged and stepped over so one broken table cannot stop
        ///    retention for the rest.
        ///
        /// So `failed[i] == 1` does NOT imply "no effect": a `RAISE(FAIL)`-style
        /// error can leave statement i partly applied and still flagged. Do not
        /// treat a set flag as a licence to re-run a non-idempotent statement.
        std::vector<char> failed;
    };

    /**
     * Run `statements` as ONE transaction while holding `mu_` for the whole
     * thing, so no other writer on this connection can join it.
     *
     * That isolation is the point (#2361 Gate 8 / Kimi). `execute_sql` releases
     * `mu_` between statements, so a caller-driven BEGIN/COMMIT silently
     * enrolled any concurrent collector INSERT or `set_config` write into the
     * transaction -- and once retention started rolling back on failure, that
     * rollback silently discarded those writes after their callers had already
     * been told they succeeded. `purge_source` already holds `mu_` across
     * `BEGIN IMMEDIATE`; this is the same pattern, exposed for reuse.
     *
     * On a statement error, whether the pass STOPS depends on the error:
     *  - Errors that abort the transaction themselves (SQLITE_FULL,
     *    SQLITE_IOERR, SQLITE_CORRUPT, SQLITE_BUSY, a RAISE(ROLLBACK) trigger)
     *    abandon the whole batch. Continuing would run the rest as autocommits
     *    the rollback cannot undo, or would commit onto a damaged database.
     *  - Errors that leave the transaction intact (a plain SQLITE_ERROR from a
     *    missing column, a corrupt index on ONE table, a RAISE(ABORT) trigger)
     *    flag that statement and CONTINUE. Stopping there meant one
     *    permanently-broken table rolled back every pass forever, so nothing was
     *    ever retained and echo.db grew without bound.
     *
     * The discriminator is `sqlite3_get_autocommit()` plus the error code -- see
     * the implementation. Callers MUST read `failed` together with `committed`;
     * see BatchResult.
     *
     * Cost: collectors and every other user of this connection block for the
     * batch's duration, so the CALLER must bound each statement. `run_retention`
     * caps every statement it queues, including the row-count prunes -- an
     * uncapped `DELETE` here would hold the lock for an unbounded time and stall
     * the whole plugin (#2361 Gate 8 / Sol). Same trade `purge_source` accepts,
     * but purge is operator-initiated and rare; this runs every 900 seconds.
     *
     * If a ROLLBACK fails with the transaction still OPEN, the connection is
     * CLOSED (`db_` nulled). Every write on a connection stuck inside a
     * transaction that will never commit would be reported durable and then lost
     * at restart, so failing all of them closed -- via the `if (!db_)` check
     * every method already has -- is the honest outcome. Echo storage is then
     * offline on that endpoint until the agent restarts.
     */
    BatchResult execute_atomic_batch(const std::vector<std::string>& statements);

    /**
     * Run `operation` as ONE strict, all-or-nothing transaction while holding
     * `mu_` for the whole thing -- same isolation rationale as
     * `execute_atomic_batch` above, but a STRONGER contract: there is no
     * per-statement-tolerant data segment here. `execute_atomic_batch`'s
     * tolerance (one broken table must not stop every other table's
     * retention) is deliberate and correct for that use; it is wrong for a
     * caller where a partial commit is a silent, permanent loss of the only
     * copy of something -- a consent-boundary marker, an identity-bearing
     * row's sole re-derivation state. Use `checked_transaction` for those;
     * leave `execute_atomic_batch`/`execute_atomic_batch_gated`-style callers
     * on the tolerant path they were built for.
     *
     * `operation` receives a `TransactionHandle` scoped to this transaction.
     * It must not call any OTHER `EchoDatabase` method that takes `mu_` --
     * that would deadlock (`mu_` is not reentrant) -- and must not perform
     * collection, network calls, or any other external I/O while the
     * transaction is held open; drive it from already-materialized data.
     *
     * Commits iff `operation` returns a value AND the handle was never
     * poisoned (see `TransactionHandle`) AND `COMMIT` itself succeeds.
     * Rolls back on any other outcome, including an exception unwinding out
     * of `operation` -- caught here, never propagated, always converted to a
     * rollback. If `ROLLBACK` itself fails with the transaction still open,
     * this closes the connection exactly the way `execute_atomic_batch`
     * does (`db_` nulled under `mu_`, reusing the `if (!db_)` fail-closed
     * check every method already has) -- see that method's doc comment for
     * why that is the honest outcome rather than leaving a wedged
     * transaction for the next writer to silently join.
     *
     * There is no `CommittedResult` carried in the return type: a caller
     * that needs to report what it wrote should capture into a variable it
     * owns from inside `operation` and trust that variable only once this
     * call returns a value -- a `checked_transaction` success IS the
     * commit-happened signal. Keeping the primitive's own return type void
     * avoids coupling its contract to any one caller's result shape (the
     * first real user is Wave 7 PR7.2b's usage fold; it is not the last).
     *
     * @return {} iff the transaction committed; otherwise a diagnostic
     *         string (SQLite error text or `operation`'s own postcondition
     *         message) -- never a bound parameter's value, per
     *         `TransactionHandle::fail`.
     */
    [[nodiscard]] std::expected<void, std::string>
    checked_transaction(const std::function<std::expected<void, std::string>(TransactionHandle&)>&
                            operation);

    /**
     * Execute parameterized SQL with two int64 bind values.
     * Used by rollup engine for time-range-bounded aggregation.
     */
    bool execute_sql_range(const std::string& sql, int64_t from, int64_t to);

    /**
     * Purge ALL rows for a capture source across every warehouse tier (its `<src>_<tier>_r`
     * tables, resolved from the roll-up declaration, never hardcoded; a cursor source's replay
     * ring; the usage tables for `usage`), then the dictionary strings only that data
     * referenced. Backs the `echo.purge_source` action (retention-paused frame, Phase 15.A): it
     * drops a deliberately paused source's accumulated forensic data WITHOUT re-enabling
     * collection. The rows go in one transaction (all or none); the dictionary sweep follows
     * it under `dictionary_deadline` (kPurgeDictionaryDeadline: operator-initiated and rare) and,
     * if it outruns the deadline or fails, the strings stay until the weekly GC: that is REPORTED
     * (`dictionary_pending`, counted in `dict_gc_starved_total`), never a silent success, since
     * the purge is promised as forensic erasure and the strings of the purged rows are forensic
     * data too. The deadline is a parameter so a test can drive that path (gc_dictionary's
     * deadline is the seam). `cancelled`, when set, is the caller's stop request (agent
     * shutdown): the sweep gives up at its next check, as at a deadline, and the TRUNCATE
     * checkpoint is skipped, both reported as pending. A sweep ended by a stop request is not
     * counted in `dict_gc_starved_total`: it was not starved. The final TRUNCATE checkpoint never
     * waits (busy timeout 0): a reader that pins the WAL leaves the pre-delete page images in the
     * -wal file, which is REPORTED too (`wal_pending`), as the forensic residue it is.
     * @return the rows deleted and whether the dictionary sweep and the WAL checkpoint are
     *         pending, or an error string (unknown source / SQL error).
     */
    struct PurgeResult {
        int rows_deleted{0};
        bool dictionary_pending{false}; ///< strings of the purged rows remain until the weekly GC
        bool wal_pending{false};        ///< the WAL was not truncated: purged pages may linger in it
    };
    static constexpr std::chrono::seconds kPurgeDictionaryDeadline{60};
    std::expected<PurgeResult, std::string> purge_source(
        const std::string& source,
        std::chrono::steady_clock::duration dictionary_deadline = kPurgeDictionaryDeadline,
        const std::function<bool()>& cancelled = {});

private:
    explicit EchoDatabase(sqlite3* db);
    friend class EchoFold; // upsert_state_locked, inside the fold's transaction (echo_fold.cpp)

    /// The v10 step of open(): move a database's retired raw and summary tables into the roll-up
    /// tables in ONE transaction, or install the roll-up schema on a database that has none.
    /// Defined in echo_db_v10_migration.cpp.
    static std::expected<void, std::string> migrate_to_v10(EchoDatabase& db,
                                                           const std::filesystem::path& path,
                                                           const OpenSeams& seams);

    /// echo_state UPSERT on an already-locked handle; shared by set_state() and
    /// the diff-source inserts (which run it inside their transaction).
    static bool upsert_state_locked(sqlite3* db, const std::string& collector,
                                    const std::string& json);

    /// storage_bytes() on an already-locked handle (shared with stats()).
    [[nodiscard]] StorageBytes storage_bytes_locked();

    /// Internal set_config that assumes caller already holds mu_.
    bool set_config_locked(const std::string& key, const std::string& value);
    /// True (after a warn) when the write connection is inside a transaction. Only the two
    /// standalone writers (set_config, set_state) ask: mu_ held, db_ non-null.
    bool refuse_open_transaction_locked(const char* what) const;

    // ATOMIC because it is written at RUNTIME, not only at open/close: the
    // wedged-rollback paths null it under mu_ -- execute_atomic_batch, checked_transaction and
    // rollback_open_transaction, the last of which runs a plain ROLLBACK that is not behind the
    // OpenSeams::rollback seam, so no test can force that close -- while is_open() reads it
    // WITHOUT mu_ from other threads (do_status runs on the command-dispatch thread and the slow
    // collect tick reconciles the offline tag, the wedge on the rollup thread). Before that
    // runtime write existed the unlocked read was benign; adding it made this a
    // data race (#2361 governance Gate 2).
    //
    // Atomic rather than "lock mu_ in is_open()" on purpose: do_status
    // deliberately avoids taking rollup-scale locks so the diagnostic an
    // operator runs WHEN Echo IS MISBEHAVING cannot block behind a rollup pass
    // (see echo_plugin.cpp do_status). A lock-free probe keeps that property and
    // keeps is_open() const noexcept.
    //
    // The probe is still only a POINT-IN-TIME answer: a caller can see `true`
    // and have the connection close underneath it. That is safe because every
    // method re-tests `if (!db_)` under mu_ and fails closed, so the worst case
    // is one status reply that reports ok for a store that died microseconds
    // later -- self-correcting on the next call.
    std::atomic<sqlite3*> db_{nullptr};
    // Read-only, authorizer-sandboxed connection used only by execute_user_query
    // for untrusted operator SQL (#760). Null if it could not be opened, in
    // which case user queries fail closed. NOT atomic: unlike db_ it is never
    // written after construction publishes the object (no runtime close path),
    // so there is no concurrent writer to race with.
    sqlite3* query_db_{nullptr};
    std::optional<int64_t> quarantined_at_{};
    bool warehouse_tables_ok_{true}; // cleared by open() when create_warehouse_tables fails (#2626)
    /// The ONE roll-up writer for this database (echo_fold.hpp: one instance per database is a
    /// construction rule, so it lives here). Built by open(); null only in a moved-from object.
    std::unique_ptr<EchoFold> fold_;
    /// Issues the rollback of a failed transaction on `db_` (mu_ held): the OpenSeams::rollback
    /// seam when one was given, else a plain ROLLBACK. Always empty in production.
    int rollback_locked(char** errmsg);
    std::function<int(sqlite3*)> rollback_;
    std::mutex mu_;
    std::mutex query_mu_;
};

} // namespace yuzu::echo
