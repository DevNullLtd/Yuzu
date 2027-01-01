#pragma once

#include <yuzu/plugin.hpp>

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace yuzu::agent {

struct Config {
    std::string server_address;       // e.g. "server.example.com:50051"
    std::string agent_id;             // Stable UUID; generated on first run if empty
    std::filesystem::path plugin_dir; // Directory to scan for plugin .so/.dll
    std::filesystem::path data_dir;   // Directory for persistent state (agent.db)
    // Resolved agent log file (empty = none). Published to plugins as `agent.log_file` so the
    // files plugin can refuse it (WP06 F55) and agent_logging reads the real path.
    std::filesystem::path log_file;
    std::chrono::seconds heartbeat_interval{30};
    bool tls_enabled{true};
    std::filesystem::path tls_ca_cert;     // PEM CA certificate for server verification
    std::filesystem::path tls_client_cert; // Optional mTLS client cert (PEM file)
    std::filesystem::path tls_client_key;  // Optional mTLS client key (PEM file)
    std::string cert_store;                // Windows cert store name (e.g. "MY")
    std::string cert_subject;              // Subject CN match for cert store lookup
    std::string cert_thumbprint;           // SHA-1 thumbprint for cert store lookup
    bool cert_auto_discovery{true};        // Auto-discover certs from well-known paths
    // PKI #1303: fail-closed posture. When TLS is on but NO CA can be pinned (no
    // --ca-cert AND no install CA auto-discovered, #1289), the agent refuses to start
    // rather than silently falling back to the system trust store (which does NOT
    // trust a Yuzu self-signed install CA — a fail-open MITM window on the command
    // fan-out plane). Set this ONLY when the server leaf chains to a CA already in the
    // system store (public CA / corporate root) — a deliberate operator choice.
    bool tls_allow_system_trust{false};    // --tls-system-roots / YUZU_TLS_SYSTEM_ROOTS
    // PKI PR3: directory for the auto-provisioned per-agent mTLS credential
    // (agent-client.{key,pem} + agent-ca.pem). When tls is enabled with a CA but
    // no explicit client cert/store, the agent generates a CSR at enrollment,
    // persists the server-issued leaf here (key 0600), and reconnects with mTLS.
    // Empty → defaults to data_dir/"certs". --no-auto-provision-cert disables it.
    std::filesystem::path cert_dir;
    bool auto_provision_cert{true};        // PKI PR3: enable CSR-at-enrollment flow
    std::string enrollment_token;          // Pre-shared enrollment token (Tier 2)
    // --enrollment-token-file: path to a file holding the enrollment token
    // (first line). main() reads it once at start; a token read from it wins
    // over --enrollment-token (enrollment_token_file.hpp). The path stays set
    // ONLY while a token was consumed from it; the agent removes that file
    // after the first accepted registration, or when the server refuses the
    // token itself (is_enrollment_token_refusal), so the next start registers
    // without it when the removal succeeded; otherwise it is presented again.
    // resolve_enrollment_token (called from main()) clears the path
    // on every other outcome and the agent never removes a path it did not read
    // a token from. The removal is by path (a non-following, non-recursive
    // delete): whatever sits at that path at that moment is removed.
    std::filesystem::path enrollment_token_file;
    std::string log_level{"info"};         // Current log level
    bool debug_mode{false};                // Debug mode flag (diagnostic features)
    bool verbose_logging{false};           // Verbose logging flag

    // Plugin security
    std::filesystem::path plugin_allowlist;     // --plugin-allowlist (sha256sum-format file)
    std::filesystem::path plugin_trust_bundle;  // --plugin-trust-bundle (PEM CA bundle for code-sig)
    bool plugin_require_signature{false};       // --plugin-require-signature

    /// OTA update signing (#416/#3807). Deliberately SEPARATE from the plugin
    /// bundle above: a site may trust one signer for plugins and another for
    /// agent builds, and collapsing them would silently widen whichever is
    /// narrower. Point both at the same file if that is what you want.
    std::filesystem::path update_trust_bundle;  // --update-trust-bundle
    bool update_require_signature{false};       // --update-require-signature

    // OTA updates
    bool auto_update{true};                               // --no-auto-update disables
    std::chrono::seconds update_check_interval{6 * 3600}; // --update-check-interval


    // Container-runtime posture (virtualization.runtime_posture, Linux only): the ONE
    // operator-provided read-only unix-socket endpoint the plugin may connect to.
    // --container-runtime-endpoint / YUZU_AGENT_CONTAINER_RUNTIME_ENDPOINT. EMPTY (default) = the
    // plugin never opens a socket. Not validated here (CLI11 silently drops a rejected env value):
    // the plugin's parse_endpoint decides and reports a typed endpoint_refused row.
    std::string container_runtime_endpoint;

    // Outbound destination guard (#8277): one endpoint-wide opt-in that lets the caller-named
    // sinks (netprobe icmp/tcp, network_actions.ping, wol.check, content_dist.stage,
    // discovery.scan_subnet) reach a LOOPBACK address. --allow-loopback-destinations /
    // YUZU_AGENT_ALLOW_LOOPBACK_DESTINATIONS. Default off. It never opens link-local, cloud
    // metadata, unspecified, multicast or reserved addresses, and is never a per-call parameter.
    bool allow_loopback_destinations{false};

    // Guardian DEX (Digital Experience) — fleet-wide crash recorder (slice 1)
    bool dex_disable{false}; // --dex-disable / YUZU_AGENT_DEX_DISABLE: deploy-time opt-out;
                             // when set, the crash recorder never arms and no crash
                             // telemetry is collected.

    // Agent daily-sync (ADR-0016) — installed-software inventory to central Postgres.
    bool inventory_disable{false}; // --inventory-disable / YUZU_AGENT_INVENTORY_DISABLE:
                                   // deploy-time opt-out; when set, the daily-sync thread
                                   // never starts and no installed-software inventory is
                                   // collected or pushed. On personally-assigned devices,
                                   // installed-software enumeration may be works-council
                                   // co-determination-relevant — this is the control for
                                   // jurisdictions/agreements that require it off.

    // Endpoint clock-offset measurement on the heartbeat (clock_offset.hpp).
    bool clock_offset_disable{false}; // --clock-offset-disable /
                                      // YUZU_AGENT_CLOCK_OFFSET_DISABLE: deploy-time opt-out;
                                      // when set, no offset is computed and no yuzu.clock_*
                                      // heartbeat tag is sent.

    // SparkEngine (ADR-0021 Stage-2, rung 1) — next-gen event-driven detection engine,
    // instantiated observe-only alongside the enforcing legacy IGuard path.
    // --spark-fix-disable / YUZU_AGENT_SPARK_FIX_DISABLE: enforce rules detected on
    // the Spark path are reported and never fixed. The legacy guards are unaffected.
    bool spark_fix_disable{false};
    bool spark_disable{false}; // --spark-disable / YUZU_AGENT_SPARK_DISABLE: boot-time
                               // deploy opt-out. SparkEngine is never instantiated, watches
                               // nothing, and reports no capability or health counters — but
                               // the heartbeat DOES still carry the posture itself
                               // (spark_running=0 + spark_disabled=1), so the fleet can tell
                               // a deliberate opt-out apart from an engine that FAILED to
                               // start. Emitting nothing at all is what made a fleet-wide
                               // boot failure invisible. The enforcing legacy Guardian path
                               // is unaffected.
    // File spark periodic path verification (#5719 item 5, #7877 item 48):
    // --spark-file-path-verify-interval SECONDS /
    // YUZU_AGENT_SPARK_FILE_PATH_VERIFY_INTERVAL, boot-time. The DEFAULT is 5 (verification
    // ON, every 5 s) and an unset setting changes nothing. Windows only; the File spark is
    // not enabled in production. 0 switches off the periodic check only; the parent-directory
    // watch (#7877 F2) has no setting, opens each watched directory's parent at any interval
    // including 0 (Security-log audit cost unmeasured), and only --spark-disable removes it;
    // where the parent watch is not armed (more causes than a network share or a parent the
    // agent may not list) nothing but the periodic check (which needs a directory file id) applies, and a shelter
    // has only a 300 s re-confirmation. The setting is per agent and covers every File watch on it. Each
    // check re-opens every idle watched directory by path, and on a directory with an auditing
    // SACL an open can write a Security-log event. A value of 1..4 is raised to 5 s; the CLI
    // refuses a negative or a value above 86400 on every OS (also under --spark-disable).
    // Rollback: set it back or unset it and restart the agent, nothing persists. Windows
    // only: accepted and ignored on Linux and macOS, where there is no File mechanism.
    // Operator text: docs/user-manual/guaranteed-state.md.
    int spark_file_path_verify_interval_s{5};

    // Registry spark periodic path verification (#5719 item 5, #7836, REG-15-I2):
    // --spark-registry-path-verify-interval SECONDS /
    // YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL, boot-time. 0 (the default) = OFF:
    // the Registry mechanism runs no verification, because each check re-opens the key by
    // path and reads canonical names (a watch whose target key
    // does not exist yet holds its nearest existing ancestor and re-walks the path instead,
    // one open per level). A check registers no change notification on the key it opens (#9604).
    // Measured on the code of PR #10845 (dev 7f125aabfa carries it, and the audit-run record
    // measured 7.6 again on dev itself): every verification opens the key by path and a periodic
    // check also duplicates the held handle. One box (Windows 11 build 26100.2605,
    // 2026-12-20, debug build, measured by the author, a Notify-only audit rule on a scratch hive
    // root, 10 watches at depth 8, 60 checks, one run per cell): a periodic check that succeeds and
    // leaves the watch where it is wrote 0 Security-log records with Registry auditing alone (1
    // on dev 553604cdec, the merge of PR #10632, for a healthy watch, 7 for an Ancestor-mode
    // watch) and 7.6 with Handle Manipulation also on (per check about 1 open (4656), 3.8
    // closes (4658) and 2.8 duplicate-handle records (4690), and no 4663; 8.6 on dev
    // 553604cdec for a healthy watch, 38.6 for an Ancestor-mode watch). No code of this build
    // duplicates the held handle: a healthy periodic check measured 0 and 4.0, of which about one
    // record per check is a duplicate-handle record (4690) not attributed to a cause (the audit rig
    // of docs/spark-rebuild-baselines/9604-h1-held-check-audit-run.md, 3 runs). A check of a watch
    // whose chain is partial that repaired it wrote 6 (38.6 with Handle Manipulation) and an event
    // verification of the chain 7.2 (41.3) (both on the code of PR #10845, not repeated on this
    // build), because both reinstall the chain. A moved shelter or an appeared target
    // re-establishes the watch, and a check that faults the watch is followed by a retry that
    // re-establishes it; both write events (by construction from the code, not measured). Real
    // fleet SACLs, many keys and boot-time bursts are not covered; those events can evict older
    // ones. With the check ON, three checks in a row that cannot decide fault the watch
    // ("registry watch unverifiable"), and each establishment, re-arm and retry of a non-root
    // Target watch whose first name read succeeds also opens the key a second time to confirm its
    // name (derived from the per-operation measurement of an open, name read and close, not
    // measured on this code for this second open: no event with Registry auditing alone, about four
    // with Handle Manipulation on; the same per-operation derivation put a whole periodic check at
    // about four with Handle Manipulation, and a periodic check on dev 7f125aabfa measured 7.6 (it
    // also duplicated the held handle), so about four is a derivation, not an estimate of the
    // measured cost). With it OFF there is no second open: only one name read per
    // establishment, on the handle already held. A positive value ALSO arms the ancestor event
    // chain (#7877 R3 PR-A; not for HKCR watches or root keys): a name-only change notification on
    // each ancestor of the path that can be opened and registered (up to K-1 opens for a path of K
    // components) at every establishment, re-arm, retry, event verification and fire of the watched
    // key, and at the periodic check of a partial-chain watch when a retry can help: every check
    // for a transient, stale or install-failed chain, and for a permanent cause (an ancestor
    // refused, absent or unreadable, a registration error that is not a resource error, a path too
    // deep) only while the watch's warning is unclaimed, so once, and a chain whose armed nodes
    // have no wait is repaired at every check whatever its cause. Measured on one box in one run of
    // 46 s on the repair-once build 562f88d685: 6 records at that check (repair count inferred) and
    // 0 at every later one with Registry auditing alone, 38.6 then 7.6 with Handle Manipulation
    // also on; the every-check cases are by construction from the code, not measured. After that
    // one repair a periodic check does not retry a permanent partial chain: loosening the
    // ancestor's ACL is noticed only by an event verification, a fire of the watched key, the retry
    // after a fault, a move of the shelter, a fresh watch (the rule pushed again) or an agent
    // restart. The chain adds up to one event verification per watch per 5 s whatever
    // the interval. One that the held check answers opens nothing, so what only an open by path
    // sees (a re-pointed registry link, an HKCR merge, an access rule that refuses a new open)
    // waits for the next verification that opens by path (the periodic check, a fall-through or a
    // fire). A rename away and back CAN be noticed through those
    // ancestors; a partial chain and a spent wait are not covered
    // (docs/user-manual/guaranteed-state.md). An event verification the held check answered wrote
    // 0 Security-log records in the one case measured (60 of 60, with Registry auditing alone and
    // with Handle Manipulation also on; a debug build, one box, three runs, a Notify-only audit
    // rule on a scratch hive root, so other audited rights are not covered). The Security-log
    // cost of opens by path on audited keys (figures measured on dev 553604cdec and on the code of
    // PR #10845) is measured for an event verification of the chain, a repair attempt of a partial
    // chain, a fire re-arm (8 records per launch with Registry auditing alone, about 44 with Handle
    // Manipulation also on) and a shelter-fire re-arm (7 and about 36); not measured for
    // establishment, retry, a moved shelter that a check finds, or an appeared target. The chain
    // has no switch of its own (0 turns it off together with the check). Leave it at 0 where SACLs
    // audit object access. Rollback: unset or 0 and restart the agent, nothing persists. A value
    // of 1..4 is raised to 5 s; the CLI refuses a negative or a value above 86400. Windows only:
    // accepted and ignored on Linux and macOS, where there is no Registry mechanism. Operator text:
    // docs/user-manual/guaranteed-state.md.
    int spark_registry_path_verify_interval_s{0};

    // Software Licensing & Entitlements (SLE, ADR-3018) — the per-user `user_ref`
    // knob for the `software_licensing` daily-sync source (Decision 11). One of
    // "collect" | "hash" | "omit"; default "hash" (a per-agent keyed pseudonym).
    // --license-scan-user-ref / YUZU_AGENT_LICENSE_SCAN_USER_REF. Validated to
    // the closed set at parse (main.cpp). This governs only how a detected
    // per-user licence's local profile name is recorded; it does not disable the
    // per-user probe (that shares the inventory_disable opt-out above, roadmap R2).
    std::string license_scan_user_ref{"hash"};
};

/**
 * Agent is the main object that manages the plugin lifecycle, gRPC connection
 * to the server, and the heartbeat/command dispatch loop.
 *
 * Usage:
 *   auto agent = yuzu::agent::Agent::create(config);
 *   agent->run();  // blocks until shutdown is requested
 */
class YUZU_EXPORT Agent {
public:
    virtual ~Agent() = default;

    [[nodiscard]] static std::unique_ptr<Agent> create(Config config);

    /** Block and run until stop() is called or a fatal error occurs. */
    virtual void run() = 0;

    /** Signal the agent to gracefully shut down. Thread-safe. */
    virtual void stop() noexcept = 0;

    /** Returns the stable agent ID (may be auto-generated). */
    [[nodiscard]] virtual std::string_view agent_id() const noexcept = 0;

    /** Returns the list of loaded plugins. */
    [[nodiscard]] virtual std::vector<std::string> loaded_plugins() const = 0;

    /**
     * True if run() returned because of a FATAL FAILURE rather than a normal stop() — so main()
     * maps it to a non-zero exit and systemd Restart= / Docker / the Windows SCM observe the
     * failure instead of a silent EXIT_SUCCESS.
     *
     * NOT ONLY A STARTUP FAILURE, DESPITE THE NAME. It covers:
     *   * a fatal startup failure (e.g. the #1303 fail-closed TLS posture refused to connect with
     *     no pinnable CA), AND
     *   * a fatal MID-LIFE failure: a dispatch-thread-pool re-creation that fails on the reconnect
     *     path (host out of threads). That used to return EXIT_SUCCESS, so the agent simply
     *     vanished from the fleet — a clean exit fires no Restart=on-failure / k8s OnFailure
     *     policy, and on Windows it denies FAILURE_ACTIONS the failure exit those actions key on.
     * The name is a historical narrowing; `Agent` is an exported interface, so it is not renamed
     * here. If you widen it further, widen this contract and the Windows SCM mapping with it
     * (service_win.cpp reports specific-error 1 for BOTH). (governance: consistency-auditor.)
     */
    [[nodiscard]] virtual bool startup_failed() const noexcept = 0;

    /**
     * Live count of every detached worker the process must not race normal
     * C++ teardown against (F3). Two additive sources, summed:
     *   - Guardian's own bounded-I/O workers (ADR-0021 rung 7.6 - see
     *     guardian_io_executor.hpp's "ORPHAN PROCESS-EXIT CONTRACT"). Zero
     *     whenever Guardian's spark path was never wired (today's default -
     *     rung 7.7 is what wires it).
     *   - Spark mechanisms' own detached probe/arm workers (#2012/#3840
     *     plan, "F3 orphan-exit accounting - Route A (corrected)" -
     *     spark_detached_call.hpp's SparkDetachedLane). Summed from an
     *     agent-lifetime counter that is NEVER read through the SparkEngine
     *     pointer or its boot-completion latch - a source gated behind
     *     either of those would go uncounted in exactly the windows (pre-
     *     boot, mid-boot, post-exception-reset, post-sticky-stop-skip-
     *     wiring) where an orphaned worker is most likely to exist.
     * main()/the Windows SCM path poll this after run() returns and
     * hard_exit() with a nonzero code if it has not reached zero within a
     * bounded grace, rather than let normal process exit run C++
     * static/DSO teardown concurrently with a worker that may still be
     * executing library code through a wedged syscall.
     */
    [[nodiscard]] virtual std::size_t guardian_active_io_workers() const noexcept = 0;
};

} // namespace yuzu::agent
