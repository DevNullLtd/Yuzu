#pragma once

/**
 * spark_mechanism.hpp — the injectable watch-mechanism seam for event-driven
 * spark types (ADR-0021 Stage 1 PR 1b).
 *
 * Interval / Startup / Disk are timer-driven and serviced by the SparkEngine's
 * wheel (spark_engine.cpp). File / Registry / Service are EVENT-driven: they do
 * not sit on the wheel — a kernel notification, not a deadline, is the trigger,
 * with one Windows File exception stated below.
 * Each such type is serviced by one `ISparkMechanism` that multiplexes EVERY
 * armed spark of its type onto O(mechanism) OS resources — one IOCP + thread
 * for file changes, one TP_WAIT pool for registry changes, one sd-bus
 * connection + thread (Linux) or one alertable-wait thread + one SCM
 * connection (Windows) for service changes, never O(rules). That bound is on
 * the resident watch resources: since #5719 item 5 the Windows File mechanism
 * ALSO does O(watched directories) periodic work (one short-lived detached
 * identity-verification thread per watched directory per path_verify_interval),
 * so its steady-state CPU and thread-creation cost is not O(mechanism). That
 * verification is deadline-driven, not notification-driven: each watched
 * directory is sampled on its own schedule (5 s by default, operator-settable at
 * boot, 0 = off; path_verify_interval), run by the
 * File mechanism itself and NOT coalesced onto the SparkEngine's timer wheel.
 * Since #7877 F2 the File mechanism also holds one extra directory handle and one
 * small read per DISTINCT parent of the directories it holds (the parent watch),
 * and runs one identity check per watched directory per namespace change that
 * names it, at most one per 5 s per directory: O(distinct parents) resident,
 * event-driven work on top.
 * The Windows Registry mechanism does the same per idle, healthy watch of either mode (an
 * Ancestor-mode watch since #7877 item 33; not the empty-subkey root-key watch, which has no
 * path to resolve) (#7836) WHEN ENABLED (off by default; opt-in at boot, floor 5 s): at the
 * operator's interval it re-opens the key's path on its own verification lane (one
 * short-lived detached worker per watched key per interval; the detection bound is
 * one interval plus a sweep wake plus the probe latency, plus the admission backoff
 * when the lane refused a launch).
 * With an interval above 0 the Registry mechanism also arms the ancestor event chain (#7877 R3
 * PR-A): a NAME-only notification on each ancestor of a watched path that can be opened and
 * registered (one open per level per arm; the chain can be partial), so a rename or delete of such
 * an ancestor is an event, answered by one event verification per watch per 5 s at most. The
 * interval is the one enable switch, not a rate governor: 0 means no chain and no extra open.
 * The "O(mechanism)" bound above holds for the Registry mechanism only with the chain off: with
 * it on, each watch also holds one pool wait, up to K events (one per ancestor node and one shared)
 * and up to K-1 ancestor key handles (K = the components of its path), so the pool waits are two
 * per watch and the handles grow with the watches times (K-1) (the ADR-0021 amendment is owed,
 * #9658). See the ANCESTOR EVENT CHAIN paragraph in spark_registry.cpp.
 *
 * The seam is what keeps this PR testable off Windows: the real IOCP / TP_WAIT
 * impls are Windows-only (spark_file.cpp / spark_registry.cpp), but a test
 * fake wired via SparkEngine::register_mechanism() exercises the whole
 * arm / dedup / fan-out / disarm-teardown path on any platform (the
 * DiskReaderFn seam precedent, generalised to a stateful, thread-owning
 * mechanism — the echo ProcStreamCollector shape). Service (spark_service.cpp,
 * Stage-1 PR 1c) is the first mechanism real on TWO platforms at once (Linux
 * sd-bus + Windows SCM) rather than Windows-only.
 *
 * Platform contract (why arm() rejects rather than succeeds-inert off Windows):
 * `make_file_mechanism()` / `make_registry_mechanism()` return a real
 * mechanism on Windows and `nullptr` elsewhere; `make_service_mechanism()`
 * returns a real mechanism on Windows AND on Linux built with libsystemd
 * (`-DYUZU_HAVE_LIBSYSTEMD`, gated by the `systemd_guard` meson feature option
 * — the same option that gates guard_systemd.cpp), `nullptr` on macOS or a
 * Linux build without libsystemd. A SparkEngine with no mechanism for a type
 * REJECTS arm() of that type — preserving the spark.hpp invariant "Armed means
 * the engine is running a watcher for the spec" (a succeed-but-inert arm would
 * be armed with no watcher). This mirrors the guard_file / guard_registry /
 * guard_systemd precedent (no-op off-platform → never reads as armed). The
 * "Linux agent receives a cross-platform Baseline containing a file guard" UX
 * is Guardian's concern (Stage 2), not the detection primitive's.
 */

#include <yuzu/agent/spark.hpp>

#include "spark_file_sentinel.hpp"
#include "spark_registry_chain.hpp" // ChainCause and kChainCauseCount (pure, every platform)

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::agent {

/// The engine's fire callback, handed to a mechanism at start(). The mechanism
/// calls it — from its OWN thread — when the watched condition for `key` fires.
/// `data` is std::monostate for file/registry (the event itself is the fact;
/// the consumer re-reads whatever state it asserts over). The engine's
/// implementation (SparkEngine::emit_event) looks the key up under its lock,
/// snapshots subscribers, releases the lock, then delivers — so a mechanism may
/// call emit() freely without risking the engine's lock (an inline consumer
/// that re-arms takes that lock).
///
/// MAY THROW - guard it on any thread where an escaping exception is fatal
/// (an OS callback, a detached worker): the engine's implementation copies the
/// key and the subscriber snapshot under its lock (spark_engine.cpp emit_event)
/// and the queued tier's deque push allocates (deliver()), none of it caught, so
/// std::bad_alloc can escape; only the Inline handler's own throw is contained
/// by deliver(). Returns void: there is no delivery acknowledgement, "submitted
/// without throwing" is all a mechanism can know (#2012/#3840 PR-B1).
using SparkEmitFn = std::function<void(const std::string& key, SparkData data)>;

/// The engine's fault/health callback (ADR-0021 Stage 1, governance B1). A
/// mechanism calls it — from its OWN thread — when a watch it had SUCCESSFULLY
/// armed can no longer be maintained (`faulted=true`: the watched key/dir was
/// deleted and re-arm failed, a registry re-arm returned an error, a future
/// sd-bus/SCM connection collapsed), and again when that watch recovers
/// (`faulted=false`). `reason` is a short human string for the log. This closes
/// the gap where "armed == a watcher is running" (spark.hpp) could silently
/// drift AFTER a successful arm: the engine folds the fault into per-key health
/// (SparkEngineStats::armed_faulted + watch_faults_total) so a deaf watch is
/// observable, never silent. Called with the engine lock released (like emit).
/// Idempotent per state — repeating the same faulted value is a no-op edge.
using SparkFaultFn =
    std::function<void(const std::string& key, bool faulted, std::string_view reason)>;

/// The engine's establishment-signal callback (rung 9c PR-6 item 1) — a positive
/// answer to "does live OS-level notification coverage exist for this watch right
/// now," distinct from both `SparkEmitFn` (a real detection fire) and `SparkFaultFn`
/// (post-arm health, which explicitly no-ops on a same-state call and so cannot
/// carry a first-establishment edge — see spark.hpp's `SubscriptionEstablishment`
/// doc comment). A mechanism calls it — from its OWN thread, lock released, NEVER
/// from inside watch()/unwatch() (the same reentrancy prohibition as emit()/fault()
/// above) — reporting EVERY coverage transition for `key`, not only the first: a
/// mechanism that later loses coverage (a fault, a backend error) calls this again
/// with `SparkCoverage::None`. Registry and File deliberately report nothing for
/// unwatch() (the engine has already erased armed_[key], so the report would be
/// dropped by the identity check by construction) or for an orderly stop() (neither
/// marks a coverage transition; the engine's cache is left as it was). The engine's
/// cache is therefore the LAST DELIVERED value, not an authoritative live state: a
/// report dropped by a throwing sink, or a Registry sweeper or File worker that keeps
/// failing before it flips `inert`, leaves it stale. `incarnation` identifies WHICH
/// watch this report is about (the engine drops a report whose incarnation no longer
/// matches the key's current one — a stale report against a superseded or torn-down
/// watch); `at` is the mechanism's own timestamp taken at the point it committed the
/// transition (source, never delivery — a queued/polled mechanism's dispatch latency
/// must not leak into the recorded value). Exception: an adoption/join re-report
/// (Registry, File) is stamped now(), not at the original commit. Optional: default
/// `ISparkMechanism::set_established_sink` installs no sink, so a mechanism that never
/// calls this is unaffected — Registry, File and both Service classes override it;
/// only a bare test fake leaves it default. Called with the engine lock released,
/// like emit()/fault() — MAY THROW under the same #2012/#3840 allocation posture as
/// those two; a mechanism that owns one calls it from a context that can tolerate the
/// throw. Registry and File wrap each call in their own try/catch and count the dropped
/// report (`established_failed`); Service has no per-call catch, so a throw there reaches
/// its run() catch, which invalidates every tracked key's coverage to `None` and stops the
/// mechanism accepting new watches (spark_service.cpp).
using SparkEstablishedFn = std::function<void(const std::string& key, SparkIncarnation incarnation,
                                              std::chrono::steady_clock::time_point at,
                                              SparkCoverage coverage)>;

/// The File mechanism's directory-identity verification values (#7658). A CLOSED SET: never add,
/// remove, reorder or re-mean a field; consumers treat the six as one set. A later value ships
/// as its own struct and its own optional member of SparkMechanismStats.
/// Independently sampled atomics, point-in-time skew, like every SparkMechanismStats field:
/// never derive an invariant across two fields, and never treat "engaged" plus these six as one
/// coherent snapshot (seven separate relaxed loads). Cumulative over the mechanism object's
/// lifetime (the agent process).
struct SparkFileVerifyStats {
    /// The witness: periodic checks that started a worker.
    std::uint64_t verify_launched_total{0};
    std::uint64_t verify_unverifiable_total{0};
    std::uint64_t verify_refused_total{0};
    std::uint64_t verify_launch_failed_total{0};
    std::uint64_t path_lost_stuck_total{0};
    std::uint64_t verify_starved_total{0};
};

/// The Registry mechanism's path-verification values (#7658). A CLOSED SET: never add, remove,
/// reorder or re-mean a field; consumers treat the eight as one set. A later value ships as its
/// own struct and its own optional member of SparkMechanismStats. Field order is the wire row
/// order (spark_heartbeat.hpp); `verify_launched_total` is row 0, the presence witness, written
/// last. Seven cumulative counters over the mechanism object's lifetime (the agent process) and
/// one gauge, `verify_workers_active`, the verification lane's own outstanding-worker count (not
/// cumulative; the server publishes its fleet maximum). Independently sampled atomics,
/// point-in-time skew like every SparkMechanismStats field: never derive an invariant across two
/// fields, and never treat "engaged" plus these eight as one coherent snapshot (eight separate
/// loads: seven relaxed, one acquire inside the lane's `active_workers()`).
/// Both periodic path checks and chain event checks run on the verification lane and share the
/// result counters below (`verify_lost_total`, `verify_undecided_total`,
/// `verify_name_undecided_total`, `verify_strike_faults_total`); only `verify_launched_total`
/// is periodic-only (event launches are counted in the chain's own counter).
struct SparkRegistryVerifyStats {
    /// The witness: periodic path checks that started a worker (event checks are not counted).
    std::uint64_t verify_launched_total{0};
    /// Verification launches refused, either status (lane at its cap, or a launch failure).
    std::uint64_t verify_admission_rejected_total{0};
    /// Verifications (periodic or chain event) that found the path lost.
    std::uint64_t verify_lost_total{0};
    /// Verifications (periodic or chain event) whose probe could not decide.
    std::uint64_t verify_undecided_total{0};
    /// Verifications where a name query was attempted and yielded no comparable pair.
    std::uint64_t verify_name_undecided_total{0};
    /// Commits of a non-root watch that recorded no canonical name.
    std::uint64_t commit_name_missing_total{0};
    /// Threshold-triggered strike faults: the third consecutive undecided result, or the third
    /// decided chain event strike on a non-root watch with no recorded name (the unnamed-watch
    /// ladder also reaches kRegVerifyUnverifiableFaultStreak, and decided results between those
    /// strikes do not reset it).
    std::uint64_t verify_strike_faults_total{0};
    /// Workers parked or running on the verification lane now. A gauge, normally 0 to the lane cap.
    std::uint64_t verify_workers_active{0};
};
static_assert(sizeof(SparkRegistryVerifyStats) == 8 * sizeof(std::uint64_t),
              "SparkRegistryVerifyStats is a closed set of eight uint64_t (#7658): a field "
              "added or removed here must also change the emitter, the server reader and the "
              "closed-set gates");

/// Point-in-time mechanism-internal counters (#1979), folded into
/// SparkEngineStats' mech_* fields by SparkEngine::stats() and surfaced the
/// same way (agent heartbeat status_tags — no /metrics endpoint). Every field
/// defaults to 0, so a mechanism with nothing to report (the cross-platform
/// test fake, spark_service today) needs no code; only
/// spark_file.cpp's teardown-quarantine machinery and its `file_verify` values, and
/// spark_registry's `registry_verify` values (#7658), have anything to say yet.
///
/// CONSISTENCY CONTRACT: the fields are backed by independent atomics read
/// without a shared lock, so a returned SparkMechanismStats is a point-in-time
/// SKEW, not a coherent snapshot — never derive an invariant across two fields.
/// Note in particular that `retiring` CAN exceed `retiring_cap`: the cap gates
/// only new watch() calls, while teardown (unwatch / superseded-ancestor) is
/// deliberately never gated, so in-flight teardowns can overshoot the cap
/// (spark_file's watch() documents this) — it is NOT a `retiring <= retiring_cap`
/// invariant. Treat each field as its own independent gauge. The three cause fields
/// after `boot_inert` (`stalled`, `worker_dead`, `backend_down`, #8985) follow the same rule
/// against each other and across two stats() calls: each is read from its own atomic (`stalled`
/// from the pulse word plus a monotonic clock read), so two causes can skew, and a later call
/// can differ from an earlier one. The Service mechanisms and the File mechanism compute `inert`
/// from the very loads they return (File also folds its runtime failed-pass flag, which no
/// returned field carries), so WITHIN one returned struct each returned cause (`boot_inert`,
/// `stalled`, `worker_dead`, `backend_down`) implies `inert`.
struct SparkMechanismStats {
    /// Watches cancelled (unwatch() or a superseded ancestor) but not yet
    /// drained by the mechanism's own worker — the #1979 retiring_ gauge.
    std::uint64_t retiring{0};
    /// The mechanism's fixed cap on `retiring` past which new watch() calls
    /// are refused (#1979); 0 means "no cap / not applicable". Exposed so an
    /// operator (and the test) can read how close `retiring` is to the limit
    /// rather than hardcoding the constant.
    std::uint64_t retiring_cap{0};
    /// New watches refused because retiring_ was at its cap (#1979) — a
    /// failed arm() call at the SparkEngine layer, never silent.
    std::uint64_t watch_rejected_total{0};
    /// Work the mechanism had to abandon at stop() instead of completing:
    /// File - watches leaked to process lifetime because a cancelled I/O's
    /// completion never arrived within the shutdown budget (#1982); Registry -
    /// establishment probes still parked on a detached worker when stop()
    /// returned (leaked-and-counted, the worker self-disposes and is F3-counted).
    /// Should stay 0 in practice; the retiring_ cap bounds File's structurally.
    std::uint64_t quarantined_total{0};
    /// Watch-establishment work that exceeded the mechanism's own threshold
    /// (#1980): File - an arm-path OS operation over its slow threshold while
    /// holding its lock; Registry - an accepted establishment or re-arm
    /// obligation still unestablished past its health grace (counted by the
    /// sweeper, the OS call itself runs off-lock). An early warning for a
    /// stalled or refused watcher, not a hard fault.
    std::uint64_t slow_op_total{0};
    /// TRUE when the mechanism is registered but is not currently a capability. Two
    /// cases, and only the first refuses watch():
    ///  - BOOT-TIME: start() could NOT bind its OS facility (no systemd system bus, e.g. in
    ///    a container: Dockerfile.agent ships libsystemd0, but a container has no bus;
    ///    OpenSCManager denied; the IOCP/threadpool could not be created), so
    ///    every watch() is refused. Known at start(), NOT at arm(), which is why it lands at rung 1
    ///    rather than waiting on #2084's armed-but-deaf liveness (governance Gate-3
    ///    cross-platform + Gate-6 sre, reached independently). Mirrored by `boot_inert`
    ///    below (#4685).
    ///  - RUNTIME: Registry (its sweeper, the sole producer of late commits and health
    ///    edges; #2012 PR-B1) and File (its IOCP worker; #4658) raise it after three
    ///    consecutive failed passes and clear it on the next successful pass, both while
    ///    running. watch() is still accepted (the obligation is served when a pass next
    ///    succeeds), so `inert` then means "not a capability right now", not "refusing
    ///    arms". The Service mechanisms raise it when their worker thread has died
    ///    (`worker_dead`, #8985: the Linux poll thread, the Windows SCM thread). That cause
    ///    DOES refuse watch() ("service mechanism not started" on Linux, "SCM unavailable"
    ///    on Windows) and never clears while the mechanism runs: only stop() resets it.
    ///    They also raise it while one pass of that worker has run longer than the stall
    ///    deadline (`stalled`; the Windows SCM thread's alertable wait is its one parked
    ///    stretch), and the Linux one while its system bus is lost, or has no
    ///    org.freedesktop.systemd1 owner, and no reconnect has yet passed (`backend_down`: the
    ///    worker's own owner check at start, and on every reopen, answered that an owner
    ///    exists, and the re-arm pass saw no transport failure; a bus with no systemd1 owner
    ///    is a bus fault, never boot-inert). Neither of those refuses watch(), and
    ///    each clears itself.
    ///    File raises it the same way while its IOCP worker has been inside one pass longer than
    ///    the stall deadline (`stalled`, #8985; the worker's one parked stretch is its
    ///    GetQueuedCompletionStatus wait). A File worker stalled in a pass is NOT boot-inert:
    ///    a stall never sets `boot_inert`, so Guardian still treats the mechanism as armable.
    ///    If the mechanism lock is held across the stalled interval, either by the worker's own
    ///    pass or by a caller thread the worker is waiting on, watch() waits for it rather than
    ///    failing: it is neither refused nor completed until the lock is released. The flag
    ///    clears by itself when the pass ends; a pass that never ends needs an agent restart.
    ///    A File worker parked in that wait never reads `stalled` (it reads `inert` only
    ///    through a failed-pass episode, above).
    /// The mechanism stays REGISTERED in both cases (so a boot-time refusal is an honest
    /// rejection rather than "unknown type"), which is exactly why this bit is needed:
    /// without it, `registered` and `functional` are indistinguishable on the wire, and an
    /// inert mechanism reports byte-identically to a healthy idle one: "looks healthy, can
    /// detect nothing". A Service worker thread that has died (the Linux poll thread, the
    /// Windows SCM thread) is reported through `inert` and `worker_dead` (#8985), never
    /// through `boot_inert`: the mechanism also stops accepting watches (Linux clears
    /// `started_`, Windows clears `scm_ok_`) and invalidates every tracked coverage. `inert` stays
    /// the UNION of every cause, boot-time and runtime alike — what the heartbeat CSV
    /// (spark_heartbeat.hpp) and the subscription_establishment() coverage overlay
    /// (spark_engine.cpp) both read, since any kind of gap means "not currently
    /// serviceable" for their purposes.
    /// `inert == false` means only that none of the causes listed above that apply to this
    /// mechanism was seen (a boot-time refusal, a failed-pass episode, a dead worker, a lost
    /// bus, a pass past the stall deadline; Registry has no pulse, so the stall clause does
    /// not apply to it). It is not proof the worker is serving: a worker
    /// deaf in its idle wait (owner ruling 67) and a worker whose passes keep completing but
    /// starve an obligation (the pulse measures an interval, not progress) both read not inert.
    bool inert{false};
    /// TRUE for the BOOT-TIME case above ONLY (#4685) — start() could not bind this
    /// mechanism's OS facility, so every watch() is refused; a mechanism mid a RUNTIME
    /// episode is NOT boot-inert (a failed-pass episode still accepts watch() and serves it
    /// once a pass next succeeds; a File stall across which the mechanism lock is held makes
    /// watch() wait until the lock is released), and no RUNTIME cause (`stalled`,
    /// `worker_dead`, `backend_down`, #8985) ever sets it. Declared AFTER `inert`
    /// deliberately: every stats() implementation (spark_file.cpp, spark_registry.cpp,
    /// spark_service.cpp) uses a designated initializer, and C++20 requires
    /// designated-initializer order to match declaration order. The sole consumer today is
    /// Guardian's capability filter
    /// (guardian_engine.cpp's reconcile_rule_locked): arming against `!boot_inert` rather
    /// than `!inert` keeps a rule ARMED through a transient runtime-degraded episode
    /// instead of misclassifying it Unsupported and stranding it there with no
    /// re-reconcile on recovery (the bug this field exists to close). Invariant
    /// `boot_inert => inert` holds per mechanism but is never asserted across the two
    /// independently-read atomics that back these fields (matches the skew-tolerance
    /// contract above) — each mechanism's stats() instead derives both fields from the
    /// SAME local loads (the Linux Service one reads four values, the Windows Service one
    /// three, the File one three: `boot_inert_`, `degraded_` and the worker pulse), so the
    /// implication holds within one returned snapshot without needing a lock or a cross-field
    /// assert.
    bool boot_inert{false};
    /// The mechanism's worker is inside one pass (the stretch of its loop that is not a
    /// deliberate wait) that has run longer than the stall deadline (#8985). A measured
    /// interval, not proof of a deadlock; see spark_worker_pulse.hpp for exactly what it means.
    /// `stalled == false` means a pass was not seen past the deadline, not that the worker is
    /// serving.
    /// Raised and cleared by the mechanism's own pulse: it clears when the pass ends. A worker
    /// blocked on the mechanism's own lock while a caller thread holds it counts as inside a pass
    /// (File). Folded into `inert`, never into `boot_inert`. Today the Service mechanisms and the
    /// File mechanism report it (the Registry sweeper does not yet).
    bool stalled{false};
    /// The mechanism's worker thread has terminated on an error and will not run again until
    /// the agent restarts (#8985). Never cleared while the mechanism runs; reset by stop().
    /// Folded into `inert`, never into `boot_inert`. Today only the Service mechanisms report it.
    /// File has no writer: its run() has no outer try, so an escaping exception ends the
    /// process rather than leaving a silent dead worker, and the worker leaves run() only
    /// when stop_ is set. Any future File death path must publish `worker_dead` and must not
    /// bypass the pulse.
    bool worker_dead{false};
    /// The Linux Service mechanism has lost its system-bus connection, or the bus has no
    /// org.freedesktop.systemd1 owner (at the worker's first check, on a reopen, or when the
    /// owner vanishes on a live connection), and no reconnect has yet passed (#8985): the reopen
    /// connected, the bus answered the NameHasOwner probe with an owner for
    /// org.freedesktop.systemd1, and the re-arm pass saw no transport failure. Retried every
    /// absent_retry (30 s in production), so a systemd that registers late heals. Folded into
    /// `inert`, never into `boot_inert`.
    /// Always false for every other mechanism: Windows has no bus concept.
    bool backend_down{false};
    /// Engaged only by the File mechanism and only once it has COMMITTED a watch registration
    /// (#7658); nullopt everywhere else: every other mechanism, every non-Windows build, and a
    /// File mechanism that has never committed one. nullopt means "not measured", never zero.
    /// Engaged does not mean established, watching now, or checked. Declared after
    /// `backend_down`: designated-initializer order must match declaration order.
    std::optional<SparkFileVerifyStats> file_verify{};
    /// Engaged only by the Registry mechanism, only when its path check is configured (an
    /// interval above 0) AND it has COMMITTED a watch registration (#7658); nullopt everywhere
    /// else: every other mechanism, every non-Windows build, and a Registry mechanism that is
    /// either configured off or has never committed one. nullopt means "not measured", never
    /// zero. Engaged does not mean established, watching now, or checked. Declared after
    /// `file_verify`: designated-initializer order must match declaration order.
    std::optional<SparkRegistryVerifyStats> registry_verify{};
};

/// One watch mechanism for one event-driven SparkType. Lifecycle mirrors the
/// engine: register (pre-start) → start(emit, fault) → watch/unwatch as sparks
/// arm/disarm while running → stop(). The engine calls start / watch / unwatch
/// / stop with its own `mu_` released - but NOT lock-free: every watch() and
/// unwatch() runs under `SparkEngine::mech_ops_mu_by_type_[type]`, the per-TYPE
/// serialiser (#1994 M2 / #2011), so a mechanism method that blocks on an OS
/// call stalls every other arm/disarm of the SAME type for exactly that long
/// (#2012/#3840). Two contract points follow (corrected in PR-B1; the previous
/// wording here claimed watch() "may block on OS handle setup without stalling
/// every other arm/disarm", which was true only across TYPES):
///   1. A mechanism is responsible for BOUNDING its own watch()/unwatch(): run
///      the blocking OS call on a worker it owns, wait at most a short budget
///      on the control path, and commit or hand the result off later. Registry
///      does this since PR-B1 (spark_registry.cpp, "Ownership / dispatch
///      protocol"); File does this since PR-B2 (spark_file.cpp, watch()'s own
///      caller-wait-budget + off-lock discovery probe). Service does this
///      since PR-B3 (spark_service.cpp, Windows half only — the Linux sd-bus
///      mechanism has no head-of-line OS call to isolate in the first place):
///      watch()/unwatch() were already O(1) queue pushes, and the SCM
///      establishment call (OpenServiceW) now runs on a bounded, F3-counted
///      probe lane rather than head-of-line on the mechanism's one thread.
///   2. A mechanism must NEVER call emit()/fault() synchronously from inside
///      watch()/unwatch() - not even on an immediate-success path. The engine's
///      per-type lock is on that call stack, and an Inline consumer reacting by
///      re-arming the same type would self-deadlock the non-recursive lock.
///      Deliver from a mechanism-owned thread, with the mechanism's own lock
///      released.
class ISparkMechanism {
public:
    virtual ~ISparkMechanism() = default;

    ISparkMechanism() = default;
    ISparkMechanism(const ISparkMechanism&) = delete;
    ISparkMechanism& operator=(const ISparkMechanism&) = delete;

    /// Begin the mechanism thread(s). `emit` and `fault` are retained for the
    /// mechanism's lifetime. Called exactly once by SparkEngine::start(), BEFORE
    /// the engine replays any watch() for a spark armed before start.
    virtual void start(SparkEmitFn emit, SparkFaultFn fault) = 0;

    /// Begin watching one armed spark. `params` is the variant alternative
    /// matching this mechanism's type (the engine guarantees the match).
    /// Called only while the mechanism is started. Distinct armed specs carry
    /// distinct keys; a mechanism MAY coalesce them onto shared OS resources
    /// (e.g. one ReadDirectoryChangesW per parent directory) and route a raw
    /// notification back to the matching key(s). Returns an error string on
    /// unrecoverable setup failure (the engine rolls the arm back).
    [[nodiscard]] virtual std::expected<void, std::string>
    watch(const std::string& key, const SparkParams& params) = 0;

    /// Stop watching one spark (its last subscription went). Idempotent; an
    /// unknown key is ignored. May be invoked concurrently with another
    /// unwatch(), with watch(), and with stop() — implementations must
    /// tolerate an unwatch() that arrives after stop() as an idempotent no-op
    /// (#1994 L3).
    virtual void unwatch(const std::string& key) = 0;

    /// Join the mechanism thread(s). Idempotent. Called by SparkEngine::stop()
    /// BEFORE consumer dispatch threads — a mechanism is a producer, like the
    /// wheel, so it must quiesce before its downstream consumers.
    virtual void stop() = 0;

    /// Point-in-time counters (#1979). Callable from any thread without
    /// engine-lock coordination — an implementation with counters to report
    /// backs them with atomics, never a lock shared with watch/unwatch/stop.
    /// Defaulted so existing/fake mechanisms need no change.
    ///
    /// MUST STAY LOCK-FREE — this is now LOAD-BEARING, not merely a preference
    /// (governance Gate-2 security). `SparkEngine::stats_by_type()` calls this while
    /// holding the engine's `mu_`, and a mechanism worker can hold its own lock while
    /// calling `emit_event()`, which takes `mu_`. A mechanism that acquires a lock in
    /// stats() therefore closes an ABBA cycle and can deadlock the agent. The three
    /// shipped mechanisms read only `std::atomic`s plus a monotonic clock read here (the
    /// #8985 stall check). Keep it that way.
    [[nodiscard]] virtual SparkMechanismStats stats() const { return {}; }

    /// Additive establishment-signal seam (rung 9c PR-6 item 1). Default forwards to
    /// watch() so a mechanism with no need to override it (a bare test fake) compiles
    /// and behaves unchanged — Registry, File and both Service classes override this
    /// instead, to correlate their establishment reports (see SparkEstablishedFn)
    /// against a stable identity. The engine ALWAYS calls THIS overload, never the
    /// plain watch() above.
    /// A DISTINCT NAME, deliberately not an overload of watch(): an overload would be
    /// a change to the frozen watch()/unwatch() seam this class's own header comment
    /// documents as reviewed and settled; a new name is purely additive.
    [[nodiscard]] virtual std::expected<void, std::string>
    watch_incarnation(const std::string& key, const SparkParams& params,
                      SparkIncarnation incarnation) {
        return watch(key, params);
    }

    /// Install the establishment-signal sink (rung 9c PR-6 item 1). Default: no sink
    /// exists to install, returns false — a mechanism that never overrides this has
    /// nothing to report and every watch_incarnation() call above simply forwards to
    /// watch(), so there is nothing for a caller to be surprised is missing. A
    /// mechanism that DOES implement this must seal it at its own start(): once
    /// started, a later call returns false rather than silently swapping the sink out
    /// from under an in-flight report (the engine calls this exactly once, before
    /// start(), so the seal is a defensive one-way latch, not a live requirement).
    /// [[nodiscard]]: a `false` return means the sink installation was REFUSED
    /// (already sealed) — the caller must not silently ignore it, since that
    /// mechanism's establishment reporting is then unavailable for good.
    [[nodiscard]] virtual bool set_established_sink(SparkEstablishedFn /*sink*/) { return false; }
};

/// The File mechanism's periodic directory-identity verification (#5719 item 5) is ON
/// by default, every 5 s, and the operator can set the interval at boot with
/// --spark-file-path-verify-interval SECONDS (#7877 item 48); the value reaches the
/// factory below through this pure helper. The default does NOT change here: 5 s.
/// Zero switches the PERIODIC check off. It does not switch off the mechanism's watch on each
/// watched directory's parent (#7877 F2), which has no setting: where that watch is armed a
/// renamed, moved or replaced directory is still noticed at zero (one check at each
/// establishment, and at most one per floor for a run of changes that name the directory);
/// where it is not armed, such a directory stays healthy with no fault reported, and a
/// directory that cannot be verified is not faulted. A value of 1..4 is raised to the 5 s floor, a value above the ceiling
/// is lowered to it. A NEGATIVE value maps to the default (verification stays ON): that
/// is defence for a direct caller of this helper, because the command-line check refuses
/// a negative value before it can reach here. Unlike the Registry helper below, where a
/// negative value means off, a mistaken negative here must not silently remove
/// detection.
inline constexpr std::chrono::milliseconds kFilePathVerifyDefault{5'000};
inline constexpr std::chrono::milliseconds kFilePathVerifyFloor{5'000};

// Ordering dependency (#7877 F2): the parent watch spaces its own checks by
// file_sentinel::kSentinelFloor, and a periodic check that finds that debt owed but not yet due
// (the floor holds it back) takes it over and revalidates the parent (stage_verify_locked).
// That is only sound while the periodic cadence is never faster than the sentinel floor, so a
// periodic check never lands inside a window the floor still holds shut for a SHORTER time than
// the floor itself. Neither constant can see the other in its own header, and the lexical gate
// on the sentinel header (tests/test_file_sentinel_floor_lexical.py) cannot see this relation;
// this is the one place both are visible.
static_assert(kFilePathVerifyFloor >= file_sentinel::kSentinelFloor,
              "the periodic check's floor must be at least the parent watch's floor");
inline constexpr std::int64_t kFilePathVerifyMaxSeconds = 86'400;

[[nodiscard]] constexpr std::chrono::milliseconds
clamp_file_path_verify(std::int64_t seconds) noexcept {
    if (seconds == 0)
        return std::chrono::milliseconds{0};
    if (seconds < 0)
        return kFilePathVerifyDefault;
    if (seconds > kFilePathVerifyMaxSeconds)
        seconds = kFilePathVerifyMaxSeconds;
    const std::chrono::milliseconds requested{seconds * 1000};
    return requested < kFilePathVerifyFloor ? kFilePathVerifyFloor : requested;
}
static_assert(clamp_file_path_verify(5) == kFilePathVerifyDefault,
              "an operator who sets 5 s gets exactly the default, so the default is expressible");

/// Platform factory: a real IOCP + ReadDirectoryChangesW file-change mechanism
/// on Windows, `nullptr` on every other platform. This zero-argument form
/// constructs the mechanism with NO shared F3 counter (its detached discovery
/// probes are then counted only lane-locally) - it exists for tests and the
/// platform-capability cross-check; production wiring uses the counter-taking
/// overload below (#2012/#3840 PR-B2, mirrors make_registry_mechanism's split).
[[nodiscard]] YUZU_EXPORT std::unique_ptr<ISparkMechanism> make_file_mechanism();

/// Production factory (#2012/#3840 PR-B2): the same mechanism, with its
/// discovery-probe SparkDetachedLane constructed over `f3_counter` - the
/// agent-lifetime orphan-exit counter (AgentImpl::spark_detached_workers_)
/// that guardian_active_io_workers() sums, so a probe still parked at
/// shutdown is visible to the F3 hard-exit decision (spark_detached_call.hpp,
/// "F3 / §24"). Same platform contract as the zero-argument form: real on
/// Windows, `nullptr` elsewhere (the arguments are ignored off Windows). A null
/// counter is accepted and behaves like the zero-argument form.
/// `path_verify` (#7877 item 48) is the directory-identity verification interval,
/// normally clamp_file_path_verify(cfg seconds): zero is OFF. The default argument is
/// the 5 s default and must NEVER be zero, so a caller that passes only the counter
/// keeps verification on; production passes the clamped operator value explicitly.
[[nodiscard]] YUZU_EXPORT std::unique_ptr<ISparkMechanism>
make_file_mechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter,
                    std::chrono::milliseconds path_verify = kFilePathVerifyDefault);

/// The Registry mechanism's periodic path verification (#5719 item 5, #7836) is OFF
/// by default: each verification opens the watched key by path. It registers no
/// change notification on that handle (#9604). On a key carrying an auditing
/// SACL the cost was measured on the code of PR #10845 (dev 7f125aabfa carries it; the audit-run
/// record measured 7.6 again on dev itself), where every verification opens the key by path and a
/// periodic check also duplicates the held handle, on one box (Windows 11 build
/// 26100.2605, 2026-12-20, debug build, measured by the author, a Notify-only audit rule on a
/// scratch hive root, 10 watches at depth 8, 60 checks): a periodic check that succeeds
/// and leaves the watch where it is wrote 0 Security-log records with Registry auditing
/// alone (1 on dev 553604cdec, the merge of PR #10632, for a healthy watch, 7 for an Ancestor-mode
/// watch) and 7.6 with Handle Manipulation also on (per check about 1 open (4656), 3.8 closes
/// (4658) and 2.8 duplicate-handle records (4690), and no 4663; 8.6 on dev 553604cdec for a healthy
/// watch, 38.6 for an Ancestor-mode watch). No code of this build duplicates the held handle: a
/// healthy periodic check measured 0 and 4.0, of which about one record per check is a
/// duplicate-handle record (4690) not attributed to a cause (same rig, 3 runs). A check of a watch
/// whose chain is partial that repaired it wrote 6 (38.6 with Handle Manipulation) and an event
/// verification of the chain 7.2 (41.3) (both on the code of PR #10845, not repeated on this
/// build), because both reinstall the chain. A periodic check repairs a partial chain at every
/// check for a transient, stale or install-failed cause, and for a permanent cause only while the
/// watch's warning is unclaimed, so once, and for a chain whose armed nodes have no wait at every
/// check whatever its cause; measured on the same box in one run of 46 s: 6 records at that check
/// (repair count inferred) and 0 at every later one with Registry auditing alone, 38.6 then 7.6
/// with Handle Manipulation also on (the every-check cases are by construction from the code, not
/// measured). After that one repair a periodic check does not retry a permanent partial chain:
/// loosening the ancestor's ACL is noticed only by an event verification, a fire of the watched
/// key, the retry after a fault, a move of the shelter, a fresh watch (the rule pushed again) or an
/// agent restart (docs/user-manual/guaranteed-state.md). A moved shelter or an appeared target
/// re-establishes the watch, and a check that faults the watch is followed by a retry that
/// re-establishes it; these write events (by construction from the code, not measured). Real fleet
/// SACLs, many keys and boot-time bursts are not covered. Those events can evict older ones
/// (irreversible). The operator opts in at boot with --spark-registry-path-verify-interval SECONDS;
/// the value reaches the factory below through this pure helper. Zero is off. A non-zero value
/// below the floor is raised to it (a 1 s setting would be five times the audit volume of the
/// documented minimum), a value above the ceiling is lowered to it, and a negative value is treated
/// as off (the CLI validator already refuses one). The flag governs only these periodic
/// verification opens: the failure-driven retry opens (30 s doubling to 300 s) are unchanged by it
/// and can write failure-audit events on an audited key.
inline constexpr std::chrono::milliseconds kRegistryPathVerifyFloor{5'000};
inline constexpr std::int64_t kRegistryPathVerifyMaxSeconds = 86'400;

[[nodiscard]] constexpr std::chrono::milliseconds
clamp_registry_path_verify(std::int64_t seconds) noexcept {
    if (seconds <= 0)
        return std::chrono::milliseconds{0};
    if (seconds > kRegistryPathVerifyMaxSeconds)
        seconds = kRegistryPathVerifyMaxSeconds;
    const std::chrono::milliseconds requested{seconds * 1000};
    return requested < kRegistryPathVerifyFloor ? kRegistryPathVerifyFloor : requested;
}

/// Platform factory: a real TP_WAIT + RegNotifyChangeKeyValue registry-change
/// mechanism on Windows, `nullptr` on every other platform. This zero-argument
/// form constructs the mechanism with NO shared F3 counter (its detached probe
/// and drain workers are then counted only lane-locally) and with periodic path
/// verification OFF - it exists for tests and for the platform-capability
/// cross-check; production wiring uses the counter-taking overload below.
[[nodiscard]] YUZU_EXPORT std::unique_ptr<ISparkMechanism> make_registry_mechanism();

/// Production factory (#2012/#3840 PR-B1): the same mechanism, with every
/// SparkDetachedLane it owns constructed over `f3_counter` - the agent-lifetime
/// orphan-exit counter (AgentImpl::spark_detached_workers_) that
/// guardian_active_io_workers() sums, so a probe or drain worker still parked at
/// shutdown is visible to the F3 hard-exit decision (spark_detached_call.hpp,
/// "F3 / §24"). Same platform contract as the zero-argument form: real on
/// Windows, `nullptr` elsewhere (the argument is ignored off Windows). A null
/// counter is accepted and behaves like the zero-argument form.
///
/// `path_verify` seeds the periodic path verification interval at construction
/// (#5719 item 5, #7836). The DEFAULT, zero, is OFF: the mechanism opens no key
/// for verification. A caller passes clamp_registry_path_verify(seconds) of the
/// operator's opt-in. The default lives HERE (not in the agent.cpp glue) so a test
/// calling this exact factory observes what production gets when the operator
/// sets nothing. Ignored off Windows.
[[nodiscard]] YUZU_EXPORT std::unique_ptr<ISparkMechanism>
make_registry_mechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter,
                        std::chrono::milliseconds path_verify = std::chrono::milliseconds{0});

/// Platform factory: a real multiplexed service/unit run-state mechanism — one
/// sd-bus connection servicing N `PropertiesChanged` matches on Linux built
/// with libsystemd, one alertable-wait thread + one SCM connection servicing N
/// `NotifyServiceStatusChangeW` registrations on Windows — and `nullptr` on
/// macOS or a Linux build without libsystemd (`systemd_guard` meson option),
/// where arm(Service) is then rejected per the platform contract above. This
/// zero-argument form constructs the mechanism with NO shared F3 counter (on
/// Windows, its detached establishment probes are then counted only
/// lane-locally; the Linux mechanism has no detached workers at all, so the
/// counter is unused there regardless) - it exists for tests and the
/// platform-capability cross-check; production wiring uses the counter-taking
/// overload below (#2012/#3840 PR-B3, mirrors make_registry_mechanism's split).
[[nodiscard]] YUZU_EXPORT std::unique_ptr<ISparkMechanism> make_service_mechanism();

/// Production factory (#2012/#3840 PR-B3): the same mechanism, with the
/// Windows mechanism's discovery-probe SparkDetachedLane constructed over
/// `f3_counter` - the agent-lifetime orphan-exit counter
/// (AgentImpl::spark_detached_workers_) that guardian_active_io_workers()
/// sums, so a probe still parked at shutdown is visible to the F3 hard-exit
/// decision (spark_detached_call.hpp, "F3 / §24"). Same platform contract as
/// the zero-argument form: real on Windows and on Linux-with-libsystemd,
/// `nullptr` on macOS or Linux-without-libsystemd. The Linux mechanism
/// accepts and ignores `f3_counter` (it launches no detached workers - only
/// the Windows SCM half restructures off `mech_ops_mu_by_type_`, per
/// #3840's Windows-only scope). A null counter is accepted and behaves like
/// the zero-argument form.
[[nodiscard]] YUZU_EXPORT std::unique_ptr<ISparkMechanism>
make_service_mechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter);

/// Test seam (#2839): make the NEXT retire of a cancelled DirWatch run `hook` immediately
/// before the file mechanism grows `retiring_` to take ownership of it — the one statement
/// in that transfer that can allocate, and so the one place a std::bad_alloc could once
/// destroy a DirWatch with a live kernel read still pointing at its buffer and OVERLAPPED.
///
/// A FREE FUNCTION AT THE TU BOUNDARY, not a member, because WindowsFileMechanism lives in
/// spark_file.cpp's anonymous namespace: there is no per-mechanism header to hang a
/// `*_for_test` method on, and adding one would export an implementation detail from a
/// file whose whole point is that it stays private to its translation unit. Same "fault
/// phase" contract as SparkEngine::set_arm_fault_hook_for_test — the hook exists so a test
/// can AIM an allocation failure at one statement, which a real std::bad_alloc cannot be.
///
/// Returns true if the hook was installed — i.e. `mech` really is the Windows file
/// mechanism. FALSE on every non-Windows platform (where make_file_mechanism() returns
/// nullptr and there is nothing to hook) and for any other mechanism type, so a caller
/// that forgets to check gets a visible false rather than a silent no-op. Pass a null
/// `hook` to clear. Single-shot: the hook is consumed by the retire it fires on. Same
/// set-then-use contract as the engine's seams — no concurrent-access support.
[[nodiscard]] YUZU_EXPORT bool
set_file_retire_fault_hook_for_test(ISparkMechanism& mech, std::function<void()> hook);

/// The steps of arming or keeping a File parent-directory watch (the "sentinel", #7877 F2)
/// that FileMechanismTestControls::sentinel_fail_hook can fail.
enum class FileSentinelStage : std::uint8_t {
    Allocate,  ///< allocating the slot or its notify buffer (reads as std::bad_alloc)
    Associate, ///< associating the parent handle with the completion port
    Issue,     ///< issuing the slot's first read
    Reissue    ///< issuing the next read after a completion
};

/// Test controls for the Windows File mechanism (#2012/#3840 PR-B2 - the
/// off-lock discovery/open restructure, mirroring RegistryMechanismTestControls
/// below for the same reason: WindowsFileMechanism lives in spark_file.cpp's
/// anonymous namespace, so this is a TU-boundary free-function seam, not a
/// method. Zero / empty means "leave unchanged"; a null `probe_hook` clears any
/// installed hook. Set-then-use: no concurrent-access support. A later call does
/// NOT reset a field left at zero/empty in that call's own struct - a multi-phase
/// test that lowers a cap (or any other scalar here) in one call must raise it
/// again explicitly in a later call, or it stays lowered for the rest of the
/// test (see the #2012 PR-B2 "admission refusal is never counted as a backend
/// failure" test in test_spark_mechanism.cpp for a flake this caused). This
/// holds for `stall_deadline` (#8985, last member): positive applies, zero leaves it unchanged.
struct FileMechanismTestControls {
    /// Runs on the detached discovery-probe worker, BEFORE its OS calls, with
    /// the directory path being probed (the ORIGINAL target path passed to
    /// reserve_probe_locked() - not each ancestor candidate the walk visits).
    /// Parking here models a hung/unresponsive filesystem path; throwing models
    /// a probe that failed inside the worker (surfaces as a WorkerThrew backend
    /// failure). Null clears it.
    std::function<void(std::wstring_view dir)> probe_hook;
    /// Runs on run()'s own worker thread inside run_off_lock(), off-lock, on
    /// any pass that staged at least one probe launch - right after that
    /// launch loop, before dispatch. Throwing here models an allocation
    /// failure landing after a probe in the SAME pass has already launched
    /// successfully but before publish_pass_locked() can commit it (the same
    /// interleaving PR #4225's review found for spark_registry.cpp). Fires
    /// only when a launch was actually staged, so a test can arm it once, up
    /// front, with no timing race against run()'s own cadence. Null clears it.
    std::function<void()> emit_bookkeeping_hook;
    /// Runs on run()'s own worker thread inside run_off_lock(), off-lock, on any pass that
    /// launched at least one identity VERIFICATION, right after the launch loop and before the
    /// pass is published (#7658). Parking here holds a launched verification between its launch
    /// and its reconcile, so a test can remove or restage the watch in that window and observe
    /// which launch class the reconcile counts. Set it with the FIRST control call, before
    /// engine.start(), like the other run-thread hooks. Null clears it.
    std::function<void()> verify_launch_hook;
    /// Every launch on the VERIFICATION lane answers LaunchFailed (a deterministic worker-thread
    /// start failure, counted in `verify_launch_failed`; the lane's cap rejection, counted in
    /// `verify_refused`, is the separate `verify_lane_cap` control). Assigned (not "leave
    /// unchanged") on every control call, so a later call clears it (#7658).
    bool verify_lane_fail_launch{false};
    /// Runs on run()'s own worker thread, under mu_, at the very top of
    /// route_noop_rearm() (an ancestor watch's fire -> reissue path) - BEFORE
    /// the real ReadDirectoryChangesW reissue - with the ancestor's own `dir`
    /// (the resolved path a DEPENDENT shelters under, i.e. DirWatch::dir on
    /// the ancestors_ entry, not a dependent's own target path). Returning
    /// true forces this reissue to be treated as FAILED without making the
    /// real OS call: io_pending is cleared and the handle dropped exactly as
    /// a genuine synchronous ReadDirectoryChangesW failure would leave them,
    /// so the caller's existing `if (!route_noop_rearm(w))
    /// invalidate_ancestor_locked(w);` branch runs for real - this is
    /// the only way to deterministically exercise the #829 fix (a failed
    /// reissue must invalidate the ancestor and every dependent, not leave
    /// nothing to trigger recovery) without racing a real filesystem delete
    /// against the kernel's own completion timing. Returning false (or a
    /// null hook) lets the real reissue proceed normally. Null clears it.
    std::function<bool(std::wstring_view ancestor_dir)> ancestor_rearm_fail_hook;
    /// Runs on run()'s own worker thread, under mu_, right after a REAL
    /// completion is dequeued and its owning DirWatch identified - BEFORE
    /// `ok` is used for anything (process_completion_locked's own dispatch,
    /// work.consumed_ok) - with the watch's own `dir` (real target or
    /// ancestor). Returning true overrides `ok` to FALSE for this pass,
    /// regardless of what GetQueuedCompletionStatus actually reported:
    /// `bytes`/`ov` are untouched, so a real notification's data is still
    /// whatever the kernel delivered, but process_completion_locked's `!ok`
    /// branch runs exactly as it would for a genuine backend failure. This
    /// is the deterministic way to reach that branch - forcing a REAL
    /// ReadDirectoryChangesW failure (deleting the watched directory,
    /// closing its handle) is neither reliable across filesystems nor
    /// reproducible without racing the kernel's own completion timing; this
    /// hook needs a real completion to already be in flight (a file
    /// write/rename under the watched dir, or an ancestor's own read), it
    /// only overrides how that arrival is INTERPRETED. Returning false (or a
    /// null hook) leaves `ok` as the kernel reported it. Null clears it.
    /// MUST NOT THROW (unlike every other hook in this struct): this call
    /// site sits before run()'s per-pass try block, on the worker thread
    /// with no catch-all — an escaping exception here terminates the
    /// process rather than modeling a contained pass failure.
    std::function<bool(std::wstring_view dir)> notify_fail_hook;
    /// Runs on run()'s own worker thread, under mu_, as the FIRST statement
    /// of invalidate_ancestor_locked() (#2012/#3840 PR-B2 review round-3
    /// closure pass) - before `dependents.reserve()`, the one allocating
    /// statement in that function - with the ancestor's own `dir`. Throwing
    /// here models that reserve() failing, exercising process_completion_
    /// locked()'s two local catches around invalidate_ancestor_locked()
    /// (the `!ok` ancestor branch and the failed-rearm branch), each of
    /// which falls back to stamping `dead_pending_invalidate` directly
    /// rather than propagating - and, combined with multiple dependents
    /// sharing the ancestor, exercises attach_ancestor_locked()'s own
    /// dead_pending_invalidate check (a later probe resolving to the same
    /// ancestor key must invalidate-then-recreate, never bare-erase while
    /// other dependents still reference the entry). Null clears it.
    std::function<void(std::wstring_view ancestor_dir)> ancestor_invalidate_fail_hook;
    /// Runs on run()'s own worker thread, under mu_, immediately BEFORE the
    /// real-directory reissue's ReadDirectoryChangesW call in
    /// process_completion_locked()'s ordinary-notification branch (AFTER
    /// stage_fire_locked() has already staged this pass's real notice) -
    /// with the watch's own target `dir`. Returning true forces this
    /// reissue to be treated as FAILED without making the real OS call
    /// (io_pending cleared, handle dropped), the real-directory mirror of
    /// ancestor_rearm_fail_hook above. This is the deterministic way to
    /// land a probe-launch (the reissue-fail recovery path) in the SAME
    /// pass as an already-staged ordinary notice, without racing a second
    /// watch's independent retry schedule against this one's real
    /// completion timing. Returning false (or a null hook) lets the real
    /// reissue proceed normally. Null clears it.
    std::function<bool(std::wstring_view dir)> real_rearm_fail_hook;
    /// Runs on run()'s own worker thread, under mu_, as the FIRST statement
    /// of process_completion_locked() - before the `removing` check, before
    /// any notice is staged, before the read is reissued - with the watch's
    /// own `dir` (real target or ancestor, whichever DirWatch owns the
    /// completion just dequeued). Throwing here models an allocation failure
    /// landing immediately after IOCP hands back a completion, before this
    /// pass has done anything with it - the "consumed completion" recovery
    /// surface (this file's header comment, rule 6 / the PR-B2 plan's trap
    /// table entry for run()): the completion is already gone from the IOCP
    /// queue and will never be redelivered, so whatever this hook interrupts
    /// must be recoverable WITHOUT another packet ever arriving. Null clears
    /// it.
    std::function<void(std::wstring_view dir)> completion_hook;
    /// Runs at the very top of reserve_probe_locked() (#2012/#3840 PR-B2
    /// review finding 5), after the "already Pending" early-return but
    /// BEFORE `job.dir = w.dir` (the one allocating statement in that
    /// function), with the watch's own `dir`. Throwing here models that
    /// allocation failing, exercising the fix that fully constructs `job`
    /// before stamping any Pending/generation state on `w`. Null clears it.
    std::function<void(std::wstring_view dir)> reserve_probe_fail_hook;
    /// Runs in resolve_probe_locked(), immediately before its own
    /// spdlog::warn (#2012/#3840 PR-B2 review finding 6) - AFTER the state
    /// transition (fail_backend_locked/defer_backend_retry_locked already
    /// ran) but before the log line, with the watch's own `dir`. Only
    /// reached on the r.has_value() && !r->ok branch (a resolved-but-failed
    /// probe, not a WorkerThrew/boxing failure) - throwing here models the
    /// log call's own allocation (fs::path(...).string(), the format
    /// buffer) failing. Null clears it.
    std::function<void(std::wstring_view dir)> resolve_log_fail_hook;
    /// Runs in create_ancestor_from_probe_locked(), immediately before
    /// `ancestors_.try_emplace(akey)` (#2012/#3840 PR-B2 review finding 1) -
    /// AFTER the new ancestor's local bookkeeping strings are copied but
    /// BEFORE any OS call (IOCP associate / ReadDirectoryChangesW) is
    /// issued, with the resolved ancestor directory. Throwing here models
    /// the map insertion itself failing (a rehash bad_alloc); the fix's
    /// insert-then-arm ordering means that can no longer destroy a
    /// kernel-referenced DirWatch, since no read has been issued yet at this
    /// point. Null clears it.
    std::function<void(std::wstring_view resolved_dir)> ancestor_insert_fail_hook;
    /// Runs in watch()'s brand-new-DirWatch registration path (#2012/#3840
    /// PR-B2 review finding 4), as the first statement of the transactional
    /// try block (before `slot = std::make_unique<DirWatch>()`), with the
    /// directory being registered. Throwing here models an allocation
    /// failing anywhere in that block; the fix rolls the just-inserted
    /// `dirs_[dirkey]` entry back so a later watch() for the same directory
    /// retries cleanly instead of riding along with a permanently-deaf slot
    /// (fresh == false, no probe ever reserved). Null clears it.
    std::function<void(std::wstring_view dir)> watch_register_fail_hook;
    /// Runs at the top of attach_dir_locked() (#2012/#3840 PR-B2 review
    /// finding 7), under mu_, with the watch's own `dir`. Returning true
    /// forces the commit to be treated as a FAILED backend establishment
    /// WITHOUT making the real CreateIoCompletionPort/ReadDirectoryChangesW
    /// calls - models a field condition (e.g. an SMB share or filter driver
    /// refusing the association) resolving inside watch()'s own caller-wait
    /// window, exercising the fix that routes a fast-resolve commit failure
    /// through defer_backend_retry_locked (no health stamping into a
    /// discards sink that is never dispatched) instead of the unconditional
    /// fail_backend_locked. Returning false (or a null hook) lets the real
    /// calls proceed normally. Null clears it.
    std::function<bool(std::wstring_view dir)> attach_fail_hook;
    /// Runs at the very top of commit_probe_locked(), under mu_, with the
    /// watch's own `dir`, immediately AFTER w.probe/w.call are reset to
    /// Idle/empty but BEFORE attach_dir_locked()/attach_ancestor_locked()
    /// runs (#2012/#3840 PR-B2 review, round-3 table opine). Throwing here
    /// models an allocation failing inside attach_*_locked's own early,
    /// pre-OS-call work (e.g. attach_ancestor_locked's
    /// fold_ci(res.resolved_dir)) — the exact window commit_probe_locked's
    /// own catch closes: without it, the watch would be left looking fully
    /// Idle-at-rest with the just-consumed discovery result silently
    /// dropped and no owner for establishment. Null clears it.
    std::function<void(std::wstring_view dir)> commit_attach_fail_hook;
    /// Runs on run()'s own worker thread at the top of EVERY pass (a real
    /// completion's pass and a control-wake/timeout sweep pass alike), under
    /// mu_, after the pass has reserved its FilePassWork containers and before
    /// process_completion_locked()/sweep_probes_locked() (#4658). In a real
    /// completion's pass the dequeue bookkeeping precedes it; that is what
    /// unwind_pass_locked() recovers. Throwing here models an allocation
    /// failure at that point: the pass is unwound, counted (`pass_failed`), and
    /// retried on a doubling backoff from `sweep_cadence` capped at 30 s; after
    /// kFileWorkerInertAfterFailures (3) consecutive failures the mechanism
    /// reports `inert` until a pass succeeds. The hook runs under mu_, so it must
    /// not call any member that takes mu_ (watch(), watch_incarnation(), unwatch(),
    /// stop(), apply_test_controls(), debug_counters(): self-deadlock). Mirrors
    /// RegistryMechanismTestControls::sweep_hook. Null clears it.
    std::function<void()> pass_fail_hook;
    std::size_t probe_lane_cap{0};
    std::size_t retiring_cap{0};
    std::chrono::milliseconds caller_wait_budget{0};
    std::chrono::milliseconds health_grace{0};
    std::chrono::milliseconds sweep_cadence{0};
    std::chrono::milliseconds backend_retry_base{0};
    std::chrono::milliseconds admission_backoff_seed{0};
    std::chrono::milliseconds traversal_budget{0};
    /// How often an idle, healthy watch re-opens its directory PATH and compares
    /// the identity of what it finds with the identity its handle was opened on
    /// (#5719 item 5: a renamed or replaced parent directory is otherwise silent).
    /// Production default 5 s (operator-settable at boot, #7877 item 48). Zero leaves
    /// the current value unchanged: it can NOT switch verification off (a mechanism
    /// built with an interval of zero, via make_file_mechanism's second argument, is
    /// off, and a positive value here turns it on). A shortened value takes effect at
    /// the next wake (the control call nudges the worker), so a test can hold it long,
    /// change the world, then shorten it.
    std::chrono::milliseconds path_verify_interval{0};
    /// How long a lost path may wait for its cancelled read's completion before
    /// it is treated as stuck: counted and warned once, then the read is set aside
    /// (lost path or retired watch) within the parked-read bounds. Production
    /// default 30 s. Zero leaves the current value unchanged.
    std::chrono::milliseconds path_lost_stuck_deadline{0};
    /// Runs on the detached verification worker, with no lock, before the real
    /// check. Returns 0 to run the real check, or a Win32 error to fail the open
    /// step with (ERROR_PATH_NOT_FOUND or ERROR_FILE_NOT_FOUND reads as lost,
    /// anything else as undecidable). May park (a hung path); the test must
    /// release it before stopping. Throwing reads as undecidable. The worker is
    /// detached and never joined, and the hook is copied into it: capture shared
    /// state by value, never a test local by reference. Null clears it.
    std::function<unsigned long(std::wstring_view dir)> verify_hook;
    /// Runs on the owner worker for every dequeued completion of a watched
    /// directory or of an ancestor shelter, under the mechanism's lock (it must not
    /// call back into the mechanism), with the completion's result and byte count.
    /// Returning true swallows the completion: nothing processes it, as if the OS
    /// never delivered it (the read is not outstanding any more, and not reissued).
    /// Hand swallowed completions back with release_suppressed_completions. Null
    /// clears it (swallowed ones stay). It runs inside run() but outside run()'s
    /// try, so it must NEVER throw (a throw ends the process): a test-only seam.
    /// It is consulted only for a completion that is NOT itself a handed-back one,
    /// whose watch is not being removed, while the mechanism is not stopping, and
    /// only while fewer than the stash capacity are stashed (8 on the MSVC STL, the
    /// reserve(8) result; the stash is sized once, so the worker never allocates): a
    /// swallow beyond that does not happen, the completion is processed normally. The
    /// stash names a watch by a never-reused id, never by address, and nothing is
    /// posted to the IOCP, so releasing after the watch was unwatched or after stop()
    /// is memory-safe: nothing is dereferenced for an entry whose watch is gone. An
    /// entry whose watch is gone, is being removed, or has been re-armed since (a read
    /// outstanding) is dropped, not replayed, and counted in
    /// FileMechanismDebugCounters::stash_dropped. An entry for a watch that was
    /// unwatched still occupies a stash slot until a release or stop() clears it, so
    /// such stale entries count against the capacity. stop() discards the stash.
    /// By-construction hardening: the removing and io_pending predicates of the lookup
    /// have no test observer (a mutation to id-only keeps every case green).
    std::function<bool(std::wstring_view dir, bool ok, unsigned long bytes)> completion_suppress_hook;
    /// One-shot: hand every swallowed completion back so the worker processes it
    /// with its original result and byte count, in the order swallowed, when its
    /// watch is still armed. Memory-safe at any time (see completion_suppress_hook:
    /// what it guarantees and when an entry is dropped). A completion handed back
    /// for a watch that has since been retired to the drain list is dropped, not
    /// replayed.
    bool release_suppressed_completions{false};

    // ── Parent-directory watch, the "sentinel" (#7877 F2) ────────────────────────────────────
    // Each comment below is the contract spark_file.cpp implements.

    /// Forces the unarmed state for every probe built after the call: no parent directory is
    /// opened and the member records the reason `disabled`. Replaced on every call, like the
    /// hooks (false clears it). A watch held this way behaves as every watch did before the
    /// parent watch existed, which is also what production does where a parent cannot be
    /// watched, so a case that sets it pins a production state.
    bool parent_sentinel_off{false};
    /// The minimum spacing between two sentinel-driven identity checks of one directory, and
    /// between two sentinel-driven invalidations of one shelter. Production value
    /// file_sentinel::kSentinelFloor (5 s). Zero leaves the current value unchanged, so no
    /// control can make the floor zero; a negative value is ignored the same way.
    std::chrono::milliseconds sentinel_floor{0};
    /// Size of the notify buffer of sentinel slots armed after the call. Production value
    /// file_sentinel::kSentinelBufBytes. Zero leaves the current value unchanged; any other
    /// value is raised to at least file_sentinel::kSentinelBufMinBytes. A small buffer is how
    /// a test forces an overflow.
    std::size_t sentinel_buffer_bytes{0};
    /// Runs on the detached probe worker, with no lock, before the open of a PARENT directory
    /// (in a discovery probe, in a standalone re-arm job, and in a sentinel-driven identity
    /// check or a periodic one that found debt owed, which re-open the parent to revalidate the
    /// slot). Returns 0 to run the real open,
    /// or a Win32 error to fail it with (ERROR_ACCESS_DENIED reads as the reason `denied`).
    /// May park (a hung parent open); the test must release it before stopping. The worker is
    /// detached and never joined, and the hook is copied into it: capture shared state by
    /// value, never a test local by reference. Null clears it.
    std::function<unsigned long(std::wstring_view parent_dir)> sentinel_open_hook;
    /// Runs under the mechanism's lock (it must not call back into the mechanism) at each
    /// named stage of a sentinel slot, with the parent directory. Returning true fails that
    /// stage. A failed stage must leave the member unarmed with a reason and must never fail a
    /// worker pass or the commit of the watched directory. Null clears it.
    std::function<bool(FileSentinelStage stage, std::wstring_view parent_dir)> sentinel_fail_hook;
    /// Lowers the identity-check lane's own cap below its production value, so a staged check
    /// is refused: the only deterministic route to the refused-launch branch. Zero leaves the
    /// current value unchanged. Like probe_lane_cap, a lowered value stays lowered until a
    /// later call raises it.
    std::size_t verify_lane_cap{0};
    /// Runs on the detached discovery-probe worker, with no lock, AFTER its opens (the parent
    /// and the directory or shelter) and before it returns its result, with the directory
    /// path being probed. Parking here holds a probe that has already looked, so a test can
    /// change the world between the probe's opens and its commit. The test must release it
    /// before stopping. The worker is detached and never joined, and the hook is copied into
    /// it: capture shared state by value, never a test local by reference. Null clears it.
    std::function<void(std::wstring_view dir)> probe_post_open_hook;
    /// #7875: runs under the mechanism's lock before each CancelIoEx the File mechanism
    /// issues for a watched or shelter directory's read outside stop() (a path loss, the
    /// sweep's re-cancel of a lost path or of a parked stuck read, an unwatch, a superseded
    /// shelter), with that directory. Returning true skips that cancel, so the read stays
    /// outstanding as it would on a redirector that never completes a cancelled read; a real
    /// change in the directory still completes it. It must not call into the mechanism.
    /// Null clears it.
    std::function<bool(std::wstring_view dir)> cancel_block_hook;
    /// #7875: while true, stop()'s own cancels are skipped for directories the
    /// cancel_block_hook names too, so stop() waits out its drain budget and takes its
    /// quarantine route. Replaced on every call.
    bool cancel_block_in_stop{false};
    /// #7875: the cap on reads parked as stuck (production kStuckReadCap). Zero leaves it
    /// unchanged.
    std::size_t stuck_read_cap{0};
    /// Added to the retiring count in the half-cap gate of sentinel-driven shelter
    /// invalidation ONLY (never in the refusal of a new watch, and never in the exported
    /// retiring figure), so a test can hold that gate closed without a real undrained read.
    /// Replaced on every call (zero clears it).
    std::size_t shelter_gate_retiring_bias{0};
    /// Runs under the mechanism's lock, in check_health_edge_locked, ONLY when a health edge is
    /// about to be staged (desired differs from reported), before anything is staged, with the
    /// watch's directory. Throwing models that function's own allocation failing; the commit
    /// of an establishment reaches it when it recovers a faulted watch, which is how a test
    /// lands a throw between the commit's coverage marks and its confirming-check debt. The
    /// hook runs on every such edge, so a test that wants one throw arms its own flag. Null
    /// clears it (replaced on every call).
    std::function<void(std::wstring_view dir)> health_edge_fail_hook;
    /// Makes the NEXT extended-layout first read of a parent-watch slot fail with this Win32
    /// error, without calling the system: the read is never issued, so the slot behaves exactly
    /// as if the extended request had been refused with that error. Consumed by the first slot
    /// armed after the call that finds an extended read to issue, then cleared (after
    /// sentinel_extended_read_fail_count such reads). Zero (the default) leaves it off.
    /// Replaced on every call, like the hooks.
    unsigned long sentinel_extended_read_fail{0};
    /// How many consecutive extended first reads fail with that error before the next one is
    /// really issued (default 1: the first slot armed only). More than
    /// fsn::kSentinelExtendedTransientStrikes drives a member into the strike bound. Ignored
    /// while sentinel_extended_read_fail is zero. Replaced on every call.
    unsigned sentinel_extended_read_fail_count{1};
    /// Overrides the stall deadline (kSparkWorkerStallDeadline, 180 s) for the File worker's
    /// `stalled` stat (#8985). A positive value applies; zero (the default) leaves the deadline
    /// unchanged, like ServiceMechanismTestControls::stall_deadline. Unlike the hooks above it is
    /// NOT replaced on every call: a later call whose struct leaves it at zero keeps the value an
    /// earlier call set. Declared LAST in the struct (C++20 designated initializers must follow
    /// declaration order).
    std::chrono::milliseconds stall_deadline{0};
};

/// Mechanism-internal counters the public SparkMechanismStats does not carry.
/// Point-in-time skew like SparkMechanismStats - never derive an invariant
/// across two fields. Test-visible surface, except the six fields that are also surfaced as
/// `SparkMechanismStats::file_verify` (#7658). Shape follows RegistryMechanismDebugCounters.
struct FileMechanismDebugCounters {
    std::uint64_t probe_launched{0};
    std::uint64_t probe_admission_rejected{0};
    std::uint64_t probe_launch_failed{0};
    std::uint64_t probe_backend_failed{0};
    std::uint64_t probe_discarded{0};
    std::uint64_t synthetic_fires{0};
    std::uint64_t health_edges{0};
    std::uint64_t emit_failed{0};    ///< emit() threw on submit
    std::uint64_t fault_failed{0};   ///< fault() threw on submit
    std::uint64_t resync_retries{0}; ///< restored resync debt re-staged on a later pass
    std::uint64_t established_failed{0}; ///< established() threw when invoked
    std::uint64_t pass_failed{0};               ///< worker passes that threw, all-time (#4658)
    std::uint64_t pass_failures_consecutive{0}; ///< current failure episode length; 0 = last ok
    std::int64_t pass_backoff_ms{0};            ///< delay computed for the last failed pass
    std::size_t probe_workers_active{0};
    std::size_t live_dirs{0};
    std::size_t live_ancestors{0};
    std::size_t retiring{0};
    /// Directory-identity verification results (#5719 item 5), all-time. `same`:
    /// the path still names the directory the watch holds. `lost`: it names a
    /// different directory or nothing (the watch is faulted). `unverifiable`: the
    /// check could not decide (open refused, identity unavailable, worker threw);
    /// a fault only when kVerifyUnverifiableFaultStreak of them come in a row.
    /// `verify_launched`, `verify_unverifiable`, `verify_refused`, `verify_launch_failed`,
    /// `path_lost_stuck` and `verify_starved` are also surfaced on
    /// `SparkMechanismStats::file_verify` (#7658).
    std::uint64_t verify_same{0};
    std::uint64_t verify_lost{0};
    std::uint64_t verify_unverifiable{0};
    std::uint64_t verify_launched{0};      ///< verify launches that started a worker (stays 0 with the
                                           ///< interval off; counted before the publish-or-stale decision)
    std::int64_t path_verify_ms{0};        ///< the effective verification interval, ms; 0 = off
    std::uint64_t verify_refused{0};       ///< verify launches refused by a full lane (expected 0:
                                           ///< admission is room-aware, so a nonzero value is a tripwire)
    std::uint64_t verify_launch_failed{0}; ///< verify launches attempted and failed to start a thread
                                           ///< (retried); a launch never attempted is not counted
    std::uint64_t path_lost_stuck{0};      ///< lost paths whose drain outlasted the stuck deadline
    /// #7875: a lost path whose cancelled read outlasted the stuck deadline is handed to a fresh
    /// watch object, which re-establishes; the old object keeps the read, its buffer and its
    /// handle, parked as a stuck read until the read completes (or stop() quarantines it).
    std::uint64_t path_lost_escalated{0};  ///< stuck lost-path reads handed to a fresh watch object
    std::uint64_t stuck_read_refused{0};   ///< escalations refused (that path already has a parked
                                           ///< stuck read, or the parked set is at its cap); once per episode
    std::uint64_t stuck_read_from_retiring{0}; ///< retired watches whose cancelled read outlasted the stuck
                                               ///< deadline, moved out of retiring_ into the parked set
    std::uint64_t stuck_read_drained{0};   ///< parked stuck reads whose completion finally arrived
    std::uint64_t stuck_read_reaped_in_stop{0}; ///< parked reads stop() found outstanding and counted in its reap
    std::uint64_t stuck_read_quarantined{0};    ///< parked stuck reads stop() quarantined (completion never seen)
    std::size_t stuck_reads{0};            ///< gauge: reads parked as stuck (counted apart from retiring)
    std::uint64_t path_lost_drained_ok{0}; ///< lost-path drains whose completion carried `ok`
    std::uint64_t path_lost_flaps{0};      ///< path losses with no decided verify since the re-establishment
                                           ///< (the retry doubles 30 s to 300 s across them)
    std::uint64_t verify_starved{0};       ///< due verifications not launched for 3 intervals (once per episode)
    std::uint64_t sweep_passes{0};         ///< sweep passes run (debug: a test asserts the sweep does not spin)
    std::uint64_t stash_dropped{0};        ///< test-control stash entries handed back but dropped, not replayed
                                           ///< (watch gone, removing or re-armed); a replayed entry is not counted.
                                           ///< A second entry for the same watch id (swallow, re-arm, swallow
                                           ///< again) is legitimately dropped after the first replay re-arms it,
                                           ///< so a test asserting an exact count must allow for it

    // ── Parent-directory watch, the "sentinel" (#7877 F2) ────────────────────────────────────
    // Test-visible only; nothing here is exported as a metric.
    // "Sentinel-driven" checks are counted apart from verify_launched and its siblings above,
    // which keep meaning "periodic". The exceptions are verify_refused and verify_launch_failed,
    // which count EVERY launch, periodic or sentinel-driven.

    std::size_t live_sentinels{0};    ///< gauge: sentinel slots armed (one per distinct parent directory)
    std::size_t sentinel_members{0};  ///< gauge: members attached across all slots
    std::size_t sentinel_retiring{0}; ///< gauge: slots waiting for their cancelled read to drain
    std::uint64_t sentinel_armed{0};  ///< slots armed, in a commit or by a re-arm job
    /// Arms refused, by reason (index: file_sentinel::UnarmedReason).
    std::array<std::uint64_t, file_sentinel::kUnarmedReasonCount> sentinel_unarmed{};
    std::size_t sentinel_unarmed_now_target{0};  ///< gauge: watched directories with no sentinel (they
                                                 ///< rest on the periodic check, or on nothing when it is off)
    std::size_t sentinel_unarmed_now_shelter{0}; ///< gauge: shelters with no sentinel (they rest on the
                                                 ///< slow re-confirmation only)
    std::uint64_t sentinel_gate_deferred{0};     ///< due items a gate refused and restamped
    std::uint64_t sentinel_shelter_reconfirms{0}; ///< slow re-confirmations staged for an unarmed shelter
    std::uint64_t sentinel_freed_with_read_outstanding{0}; ///< process-global: slots destroyed while their
                                                           ///< read was still outstanding (expected 0)
    std::size_t sentinel_name_only{0};           ///< gauge: slots matching by name only (no file ids)
    std::uint64_t sentinel_records{0};           ///< records read from sentinel buffers
    std::uint64_t sentinel_records_matched{0};   ///< of those, records that named a member
    std::uint64_t sentinel_overflows{0};         ///< completions with zero bytes, or a malformed buffer
    std::uint64_t sentinel_debt_created{0};      ///< debt-creating facts noted on members
    std::uint64_t sentinel_debt_starved{0};      ///< due debt unlaunched for three floors (once per episode)
    std::uint64_t sentinel_verify_launched{0};   ///< sentinel-driven checks that started a worker
    std::uint64_t sentinel_verify_same{0};
    std::uint64_t sentinel_verify_lost{0};
    std::uint64_t sentinel_verify_unverifiable{0};
    std::uint64_t sentinel_same_resync{0};       ///< resync fires staged from a Same
    std::uint64_t sentinel_retry_pulled{0};      ///< lost-directory retries pulled forward by a record
    std::uint64_t sentinel_shelter_invalidations{0}; ///< sentinel-driven shelter invalidations
    std::uint64_t sentinel_completion_failed{0}; ///< sentinel reads that completed in error or could not be reissued
    std::uint64_t sentinel_rearm_launched{0};    ///< standalone re-arm jobs launched on the re-arm lane
                                                 ///< (never in probe_launched)
    std::uint64_t sentinel_rearm_failed{0};      ///< re-arm jobs or in-commit arms that failed
    std::uint64_t sentinel_stale_slot{0};        ///< members found on a slot that is no longer their parent
    std::uint64_t sentinel_stray_completion{0};  ///< completions for an unknown sentinel id (expected 0)
    std::uint64_t sentinel_refcount_mismatch{0}; ///< computed at read time: slots whose member count
                                                 ///< differs from a recount (expected 0)
    std::uint64_t sentinel_records_matched_id_only{0}; ///< members a record reached by file id and not
                                                       ///< by leaf name (an alias report)
    std::uint64_t sentinel_shelter_live_teardowns{0};  ///< shelter invalidations that found the shelter's
                                                       ///< read still live and retired it
    std::uint64_t sentinel_maintenance_forced{0};      ///< unrelated completions that ran a full pass
                                                       ///< because the owed maintenance deadline had passed
    std::uint64_t sentinel_local_failures{0};          ///< sentinel failures caught inside a pass and
                                                       ///< restamped with the doubling backoff
    std::size_t sentinel_rearm_workers{0};             ///< gauge: re-arm lane workers alive, abandoned
                                                       ///< ones included
    // Observability closures of the #7877 F2 governance fix round. Test-visible only, one per
    // latched warning, so a case can assert the warning's condition without capturing a log.
    // They are the counters #7658 can export if the warnings are promoted to metrics.
    std::uint64_t sentinel_extended_downgraded{0};     ///< slots armed in the plain (name-only) layout
                                                       ///< after the extended read was refused; each
                                                       ///< logs one warning naming an alias rename
    std::uint64_t sentinel_extended_transient{0};      ///< extended reads refused with a resource-class
                                                       ///< error on a watched directory: the arm failed
                                                       ///< (retried); no downgrade until the strike bound
                                                       ///< (after three retried refusals, on the fourth).
                                                       ///< A shelter never counts here (it downgrades)
    std::uint64_t sentinel_verify_hung_warned{0};      ///< check workers in flight for more than three
                                                       ///< floors, once per member per episode
    std::uint64_t sentinel_shelter_gate_warned{0};     ///< shelters whose sentinel-driven invalidation
                                                       ///< was held by the retiring half-cap, once per
                                                       ///< hold
    std::uint64_t sentinel_retiring_cap_warned{0};     ///< times the sentinel retiring list reached its
                                                       ///< cap (re-armed below half)
};

/// Returns true if `mech` is the Windows File mechanism and the controls were
/// applied; false on every non-Windows platform and for any other mechanism
/// type (a caller that forgets to check gets a visible false).
[[nodiscard]] YUZU_EXPORT bool
set_file_test_controls_for_test(ISparkMechanism& mech, FileMechanismTestControls controls);

/// nullopt on every non-Windows platform and for any other mechanism type.
[[nodiscard]] YUZU_EXPORT std::optional<FileMechanismDebugCounters>
file_debug_counters_for_test(const ISparkMechanism& mech);

/// The stages of the Registry ancestor event chain that a test can intercept (#7877 R3 PR-A). The
/// hook type lives here, beside the other hook types, and not in spark_registry_chain.hpp: the
/// chain header stays the pure decision half and names nothing a test seam needs. Worker side
/// (run on the detached probe worker before each step; the hook may park, throw or return a
/// code): `reserve`, `event`, `wait`, `open` (with the level) and `notify` (with the level).
/// Install side: `install` runs at the entry of the chain install under the mechanism's lock on
/// the calling thread (it may throw or park); `repoint`, `disarm` and `retire` RECORD only (they
/// never throw and never park). The worker stages run from the chain arm and the install stages
/// from the chain install; they are reached only for a watch with a positive verification
/// interval (the seed is TRUE, the one switch keeps interval 0 chain-free), and `install` alone is
/// also called at the entry of the install's keep branch, for a test that installed a hook.
enum class RegistryChainStage : std::uint8_t {
    reserve,
    event,
    wait,
    open,
    notify,
    install,
    repoint,
    disarm,
    retire,
};

/// The per-watch diagnostics the Registry mechanism logs off-lock, one value per kind of warning
/// (#7877 R3 PR-A, #8848). Mirrors the mechanism's own staged-warning kinds one for one, in the
/// same order; a test sees it through `RegistryMechanismTestControls::log_hook`.
enum class StagedWarnKind : std::uint8_t {
    NameMissing,
    Undecided,
    CommitUnconfirmed,
    ShelterConstrained,
    ChainPartial,
    DebtStarved,
};

/// The chain test hook: called with the stage and, for `open` and `notify`, the level (the node's
/// index in configured-path order; zero for every other stage). Returning a code injects that raw
/// status for the stage (the node open's or the registration's); `nullopt` runs the real step.
/// State must be owned by value (the hook is captured into the job as a shared_ptr, like
/// `name_hook`). A call that leaves it null clears any installed hook.
using RegistryChainHook =
    std::function<std::optional<long>(RegistryChainStage stage, std::size_t level)>;

/// Test controls for the Windows Registry mechanism (#2012/#3840 PR-B1). Same
/// TU-boundary free-function shape as set_file_retire_fault_hook_for_test above,
/// for the same reason (the class lives in spark_registry.cpp's anonymous
/// namespace). Each field's own comment says what an unset value does. For the older numeric
/// tunables zero or empty leaves the current value unchanged; but `chain`, `warn_holdoff`, the
/// chain's and the warn's hooks and the other fields marked "Assigned on every control call" are
/// ASSIGNED each time (an unset value restores the default and a null hook clears the installed
/// one). The chain seed is TRUE, so a later control call that leaves `chain` unset re-enables the
/// chain for a case that pinned it off: pin it in every call. "chain" names three things: this
/// control (the seed override), the mechanism's chain (the armed ancestor notifications) and the
/// chain debt. Set-then-use: no concurrent-access support.
struct RegistryMechanismTestControls {
    /// Runs on the detached probe worker, BEFORE its OS calls, with the subkey
    /// being probed. Parking here models a hung hive; throwing models a probe
    /// that failed inside the worker (surfaces as a WorkerThrew backend failure).
    std::function<void(std::string_view subkey)> probe_hook;
    /// Runs on the sweeper thread at the top of every pass, under the
    /// mechanism's lock, AFTER the pass has reserved its containers and BEFORE
    /// it mutates any watch. Throwing here models a pass that failed on
    /// allocation (the pass is unwound, counted and retried on a backoff;
    /// persistent failure reports the mechanism inert). Null clears it.
    std::function<void()> sweep_hook;
    /// Runs on the sweeper thread inside run_off_lock(), off-lock, on any pass
    /// that staged at least one probe launch - right after that launch loop,
    /// before drain/dispatch processing. Throwing here models an allocation
    /// failure landing after a probe in the SAME pass has already launched
    /// successfully but before publish_locked() can commit it - the exact
    /// interleaving PR #4225's review found could otherwise strand that
    /// probe's watch permanently. Fires only when a launch was actually
    /// staged, so a test can arm it once, up front, with no timing race
    /// against the sweeper's own cadence. Null clears it.
    std::function<void()> emit_bookkeeping_hook;
    std::size_t probe_lane_cap{0};
    /// The cap of the VERIFICATION lane (periodic path checks and chain event verifications;
    /// production value 4). It does not reach the chain's own room test, which compares the
    /// constant kRegVerifyLaneCap (see chain_due_locked).
    /// Zero leaves it unchanged, like `probe_lane_cap`.
    std::size_t verify_lane_cap{0};
    std::size_t drain_lane_cap{0};
    std::size_t retiring_cap{0};
    std::chrono::milliseconds caller_wait_budget{0};
    std::chrono::milliseconds health_grace{0};
    std::chrono::milliseconds backend_retry_base{0};
    std::chrono::milliseconds admission_backoff_seed{0};
    std::chrono::milliseconds sweep_cadence{0};
    /// How often an idle, healthy watch re-opens its registered path and checks it still
    /// resolves as it did (#5719 item 5, #7836; an Ancestor-mode watch, whose target does not
    /// exist, re-walks the path to its shelter since #7877 item 33: a renamed
    /// parent key is otherwise silent; since #7877 item 31 R1 the check also compares the
    /// held handle's canonical name with the name recorded at commit, and the fresh
    /// open's name with the held one - see resolve_verify_locked in spark_registry.cpp).
    /// Production default is OFF (zero, opt-in
    /// at boot: see clamp_registry_path_verify). Zero here leaves the
    /// current value unchanged (it cannot switch verification off); a shortened value takes effect
    /// at the next wake (the control call nudges the sweeper), so a test can hold it long, change
    /// the world, then shorten it.
    std::chrono::milliseconds path_verify_interval{0};
    /// Name-capture seam (#7877 item 31, R1). Runs on a detached worker
    /// IMMEDIATELY BEFORE each NtQueryKey name query, after the open (and after the notify arm,
    /// for a job that arms; a verification registers none, #9604):
    /// `held == false` is the fresh key a probe just opened, `held == true` is the watch's
    /// HELD handle (a by-path verification, after its fresh read; a held check, after it has
    /// registered the fired chain nodes again, #9604). Parking here lets
    /// a test land a rename between the fresh open and the fresh-name query, or between the
    /// two queries. Return `nullopt` to run the real query; return a value to SKIP the query
    /// and use that raw NTSTATUS (and, when the status is 0, that name). A throw is a
    /// capture failure (status set, name empty), never a probe failure. State must be owned
    /// by value (the hook is captured into the job as a shared_ptr, like `probe_hook`). Like
    /// `probe_hook`, a call that leaves it null clears any installed hook.
    ///
    /// CALL ORDER for a result that can be COMMITTED (an establishment, a re-arm, a retry:
    /// a probe that is not a verification, whose fresh key is a Target and whose first read
    /// succeeded), WHILE THE CHECK IS ON at launch (`path_verify_ms > 0`): the fresh read
    /// (`held == false`), then the CONFIRMING read (`held == false` again), which runs
    /// BEFORE its second by-path open, so a parked test lands a change between the first read
    /// and the second open. With the check OFF there is the fresh read only: no confirming
    /// read, no second open. The interval is fixed when each probe is launched. A value
    /// returned for the confirming read is its name and skips the open (it confirms when its
    /// status is 0 and the name equals the first read); `nullopt` runs the real open and
    /// query. A by-path verification makes the fresh read, then the held read
    /// (`held == true`) when the watch has a held name to read, and no confirming read; a held
    /// check makes the held read only. Because the first read follows the probe's own open, parking
    /// the FIRST `held == false` call is how a test lands a rename between the open and the read
    /// that a confirmed commit must survive.
    std::function<std::optional<std::pair<long, std::wstring>>(std::string_view subkey, bool held)>
        name_hook;
    /// Every launch on the VERIFICATION lane answers LaunchFailed (a deterministic refusal of a
    /// path check (periodic or chain event), counted in `verify_admission_rejected`;
    /// establishments, re-arms and retries use the probe lane and are unaffected). Assigned (not
    /// "leave unchanged") on every control call, so a later call clears it.
    bool verify_lane_fail_launch{false};
    /// Added to the watch serial recorded in every staged health edge (a Fault action), so a
    /// test can stage an edge for "another incarnation of the same key at the SAME address"
    /// without depending on the allocator reusing one (#8849). Nonzero makes the dispatch-time
    /// check in fault_action_still_current judge the edge stale although the pointer matches.
    /// Assigned (not "leave unchanged") on every control call, so a later call clears it.
    std::uint64_t staged_fault_serial_skew{0};
    /// Overrides the SEED of the chain switch only (#7877 R3 PR-A): `false` pins the pre-chain
    /// behaviour, `true` lets the chain run where its structural conditions hold, unset leaves the
    /// seed. The seed is TRUE, and the structural terms (a non-HKCR root, a non-empty subkey, a
    /// positive verification interval) hold under `true` too. Assigned (not "leave unchanged") on
    /// every control call, so a later call that leaves it unset restores the seed.
    std::optional<bool> chain{};
    /// The floor between two event verifications of one watch. Zero leaves the current value
    /// unchanged (kRegChainFloor in spark_registry_chain.hpp until a test sets one); a positive
    /// value replaces it, like `sweep_cadence`.
    std::chrono::milliseconds chain_floor{0};
    /// The wall-clock budget of one chain arm. Zero leaves the current value unchanged
    /// (kRegChainTraversalBudget until a test sets one); a positive value replaces it.
    /// Independent of the shelter walk's own budget.
    std::chrono::milliseconds chain_traversal_budget{0};
    /// The chain stage hook (see RegistryChainStage). Like `name_hook`, a call that leaves it
    /// null clears any installed hook. A held check also asks it, at the `notify` stage, before
    /// it registers a fired node again (#9604).
    RegistryChainHook chain_hook;
    /// Runs on the sweeper thread, under the mechanism's lock, INSIDE the contained diagnostic of a
    /// failed probe result (a present result whose fresh open failed: the "probe ... failed at"
    /// line of resolve_probe_locked), before that line is formatted. Throwing here models an
    /// allocation failure while the diagnostic is built (its key token and its log line allocate):
    /// the watch must still be failed onto the backend retry ladder, never left Pending with no
    /// call. It runs under the lock, so it must not park. A call that leaves it null clears any
    /// installed hook, like `sweep_hook`.
    std::function<void()> failed_result_hook;
    /// The warn hold-off (#8848): the minimum time between two emissions of the same kind of
    /// per-watch warning on one watch (default one hour). `0ms` disables it (every episode warns,
    /// as before the hold-off). ASSIGNED on every control call, like `chain`: a later call that
    /// leaves it unset restores the default, so a case that needs another value passes it at every
    /// call.
    std::optional<std::chrono::milliseconds> warn_holdoff{};
    /// Runs off the mechanism's lock, on the sweeper, inside the logging of one staged warning,
    /// immediately before the log call of that kind. Throwing here models a log call that failed:
    /// the claim is given back (flag and hold-off stamp), so the next occurrence warns. Null clears
    /// any installed hook; it never runs outside tests.
    std::function<void(StagedWarnKind)> log_hook;
};

/// Mechanism-internal counters the public SparkMechanismStats does not carry
/// (admission refusals, backend failures, discards, drains, synthetic fires).
/// Point-in-time skew like SparkMechanismStats - never derive an invariant
/// across two fields. Test-visible surface, except the eight fields that are also surfaced as
/// `SparkMechanismStats::registry_verify` (#7658): `verify_launched`, `verify_admission_rejected`,
/// `verify_lost`, `verify_undecided`, `verify_name_undecided`, `commit_name_missing`,
/// `verify_strike_faults` and `verify_workers_active`. Exposure of any other field on the
/// heartbeat is a separate decision.
struct RegistryMechanismDebugCounters {
    std::uint64_t probe_launched{0};
    std::uint64_t probe_admission_rejected{0};
    std::uint64_t probe_launch_failed{0};
    std::uint64_t probe_backend_failed{0};
    std::uint64_t probe_discarded{0};
    std::uint64_t drains_launched{0};
    std::uint64_t drains_completed{0};
    std::uint64_t drains_admission_rejected{0};
    std::uint64_t drains_untracked{0}; ///< launched drains stop() cannot wait for (tracking alloc failed)
    std::uint64_t fault_failed{0};      ///< fault() threw on submit (sweeper path)
    std::uint64_t sweep_pass_failed{0}; ///< sweeper passes that threw and were retried
    std::uint64_t synthetic_fires{0};
    /// Health edges STAGED by the sweeper (a re-staged failed edge counts again), not
    /// distinct transitions.
    std::uint64_t health_edges{0};
    std::uint64_t emit_failed{0};    ///< emit() threw on submit (fire callback or sweeper)
    std::uint64_t resync_retries{0}; ///< restored resync debt re-staged by the sweeper
    std::uint64_t established_failed{0}; ///< established() threw when invoked
    /// Periodic path verification probes actually launched on the verification lane. It also
    /// counts a verification that a fire converts into the re-arm AFTER it launched (a fire
    /// while its job is Pending or running: the job is still a verification job, and its
    /// result is never committed (it holds no notification, #9604): the watch is then
    /// retried as an ordinary re-arm). A verification a fire converts while it is still
    /// DEFERRED is not counted: it relaunches as an ordinary re-arm on the probe lane. A
    /// test asserting an exact number of opens per key must not run a fire concurrently. An EVENT
    /// verification (staged for owed chain debt) is counted in `chain_verify_launched`, never here.
    /// Also surfaced as `SparkMechanismStats::registry_verify` (#7658), as is each of the next
    /// seven fields marked "also surfaced".
    std::uint64_t verify_launched{0};
    /// Verification launches refused, of EITHER status (the lane at its cap, or a launch
    /// failure), counted here INSTEAD of `probe_admission_rejected` / `probe_launch_failed`,
    /// which count the refusals of arms, re-arms and retries only. Also surfaced (#7658).
    std::uint64_t verify_admission_rejected{0};
    /// Path verifications, periodic or chain event, that found the path lost. Also surfaced
    /// (#7658).
    std::uint64_t verify_lost{0};
    /// Path verifications, periodic or chain event, that could not decide. Also surfaced (#7658).
    std::uint64_t verify_undecided{0};
    /// Name verdicts (#7877 item 31, R1); `verify_name_undecided` and `commit_name_missing` are
    /// also surfaced (#7658), the other name counters are test-only. `verify_lost` and
    /// `verify_undecided` keep their PATH-level meaning: `verify_undecided` is counted for
    /// every verification whose probe did not produce an `ok` result, BEFORE the name verdict,
    /// so it is also counted when that verdict then faults. `verify_name_lost` counts the name
    /// verdicts that FAULT: the held-versus-commit-time verdict, the fresh-versus-held verdict
    /// and the hive-unloaded verdict of a Target watch, and an Ancestor watch's proven loss with
    /// nothing committable, a shallower or unrelated fresh shelter, and a walk that reaches the
    /// hive root while the held shelter is still readable (the path no longer reaches the held
    /// key at all: the table's Held::Readable x FAr cell, FaultRepointed). It never counts an
    /// Ancestor re-arm staged for a moved shelter (`verify_ancestor_recommitted` does).
    /// `verify_name_undecided` counts a by-path verification where a name query
    /// was attempted and could not yield a comparable pair; equal names, a root-key (empty subkey)
    /// watch, and a held name that reads fine against an EMPTY committed name (the
    /// held-versus-commit-time compare is disabled for that watch, and `commit_name_missing` is its
    /// discriminator) increment nothing.
    std::uint64_t verify_name_lost{0};
    std::uint64_t verify_name_undecided{0};
    /// Commits that recorded a non-empty canonical name on the watch, and commits of a non-root
    /// watch that could not (a Target key, or an Ancestor shelter that is not a predefined hive
    /// root: capture failed, and the held-versus-commit-time compare is then disabled for that
    /// watch until a later commit records a name).
    std::uint64_t commit_name_recorded{0};
    std::uint64_t commit_name_missing{0}; ///< also surfaced (#7658)
    /// Commits not accepted and retried (#7877 item 31, R1). It counts BOTH of two different
    /// causes: an UNCONFIRMED deferral (a probe result whose confirming second by-path name
    /// read did not agree with the first, or could not be made; retried on the admission
    /// schedule), and a FIRE-CONVERTED verification retry (an ok verification result that a
    /// concurrent fire converted into the re-arm; it ran no confirming read and is retried
    /// at once as an ordinary re-arm; only a confirmable one counts: the check is on and a
    /// commit would have had to confirm its name). This counter alone cannot tell a flapping
    /// path from a
    /// benign fire collision, and only one direction is decisive: a NONZERO
    /// `warns_claimed_commit_unconfirmed` proves the unconfirmed cause occurred (only that
    /// cause warns), but a ZERO does NOT prove the fire-converted cause (a deferral made
    /// inside watch() is counted here and never warns, and the warn is once per episode), so
    /// also look at whether a fire preceded the retry. The confirming read runs
    /// only while the check is on (`path_verify_ms > 0` at launch). Counts retries, not
    /// watches.
    std::uint64_t commit_capture_retry{0};
    /// Per-watch warnings (test-only), counted when the per-watch flag was claimed and the log
    /// call returned without throwing (the counter cannot see whether a sink wrote the line):
    /// a watch with no recorded canonical name (at a commit, or at a verification; only while
    /// verification is on), a verification that could not decide (once per blind episode of a
    /// watch), and a commit that could not be confirmed (once per
    /// deferral episode; never from watch(), which logs nothing).
    std::uint64_t warns_claimed_name_missing{0};
    std::uint64_t warns_claimed_undecided{0};
    std::uint64_t warns_claimed_commit_unconfirmed{0};
    /// Registry R2 (#7877 items 32 and 33); `verify_strike_faults` is also surfaced (#7658), the
    /// rest are test-only like the other counters here. None of these is a
    /// resolution fence: several are launch-time or staging-time milestones, so a test that needs
    /// "exactly this many results were judged" proves it per watch (a Faulted or Recovered event, a
    /// committed name, a `warns_claimed_*` edge) and not from a mechanism-wide count.
    /// Threshold-triggered fault transitions: a watch whose third consecutive undecided
    /// verification result, or whose third unnamed-watch chain event strike (decided results
    /// between those strikes do not reset it), was turned into a fault. Counted when the
    /// transition is decided, so a fault whose dispatch later fails is still counted (see
    /// `fault_failed`). Also surfaced (#7658).
    std::uint64_t verify_strike_faults{0};
    /// Verification results excused because the held key answered "deleted" and that was the only
    /// indecision, once per installed handle (a second such answer on the same handle is a strike).
    std::uint64_t verify_deleted_excused{0};
    /// Ancestor-mode verifications that found the watch must re-arm on the shelter it then finds
    /// (the held one moved or was lost, or a deeper intermediate appeared) and STAGED an ordinary
    /// re-arm. Counted at staging: the verification installs nothing (#9604), and the re-arm's own
    /// commit follows and can still fail.
    std::uint64_t verify_ancestor_recommitted{0};
    /// Ancestor-mode verifications that found the target itself present and staged an ordinary
    /// confirmed re-arm to pick it up. A staging-time milestone, not a resolution; it never
    /// counts toward `commit_capture_retry`.
    std::uint64_t verify_ancestor_appeared{0};
    /// Verification results whose fresh walk was refused at an ancestor (access denied or any
    /// other open error that is not "absent"): both the steady-state case (the shelter was already
    /// constrained when it was committed) and the case that counts as a strike.
    std::uint64_t verify_walk_constrained{0};
    /// Commits that installed a shelter after the ancestor walk had been refused at a level
    /// (the shelter is then possibly shallower than the path allows).
    std::uint64_t commit_shelter_constrained{0};
    /// The warning for such a constrained shelter (at most once per commit),
    /// counted when the per-watch flag was claimed and the log call returned without throwing
    /// (as the other `warns_claimed_*`).
    std::uint64_t warns_claimed_shelter_constrained{0};
    /// Change notifications consumed by the mechanism: every fire callback that reached the point
    /// where the watch is marked disarmed. A fence for "how many times did the notify fire", and
    /// the primary oracle for a root-sheltered watch looping on a shared hive handle. It misses a
    /// fire whose handler threw on an allocation failure before that point.
    std::uint64_t notifications_consumed{0};
    /// Registry ancestor event chain (#7877 R3 PR-A), all test-only like the rest; they stay zero
    /// while no chain is armed (an interval of 0 arms none). Gauges: nodes armed across live
    /// watches; watches whose installed chain is partial (is_partial(cause): neither complete,
    /// root nor off); watches with unsettled event debt.
    std::uint64_t chain_nodes_live{0};
    std::uint64_t chain_partial_now{0};
    std::uint64_t chain_debt_owed_now{0};
    /// ChainPartial warn lines whose per-watch flag was claimed and whose log call returned (the
    /// same meaning as the other `warns_claimed_*`: a line is counted when claimed and logged, and
    /// the counter cannot see whether the sink wrote it).
    std::uint64_t warns_claimed_chain_partial{0};
    /// The same, for the DebtStarved warn (owed chain debt unlaunched for three floors: at most one
    /// claimed line per starvation episode and per watch per hold-off; a claimed line is not
    /// repeated within an episode; one that was held off or not emitted is tried again, after the
    /// hold-off where one applies; its trigger also counts `chain_debt_starved`).
    std::uint64_t warns_claimed_chain_debt_starved{0};
    /// Per-watch warnings that were due (their episode flag was clear) but held off because the
    /// same kind had been emitted on the same watch inside the hold-off (#8848). Each is a line
    /// not logged; the flag stays clear, so the next occurrence after the hold-off warns (for the
    /// DebtStarved kind, a visit of the still-starved watch once the hold-off has elapsed).
    std::uint64_t warns_suppressed_holdoff{0};
    /// Installs by outcome: `chain_installed_total` counts each replacement install (a KEEP over
    /// the installed chain and an install that failed at its entry are not installs) and
    /// `chain_installed_partial` those whose recorded cause is_partial.
    std::uint64_t chain_installed_total{0};
    std::uint64_t chain_installed_partial{0};
    /// Chain outcomes by cause, indexed by static_cast<std::size_t>(registry_chain::ChainCause).
    /// Three sites count into it (spark_registry.cpp): every replacement install, under the cause
    /// it recorded (`complete`, `root` or a partial cause, the same installs as
    /// `chain_installed_total`); an install that failed at its entry, under `install_failed`
    /// (counted every time, and not an install; the watch keeps its old chain); and a KEEP over a
    /// chain that no longer fits the held depth (a complete, root or stale chain is measured by its
    /// node count, a kept partial chain by the held depth it was armed for), under `stale` (once
    /// per episode, the same events as `chain_kept_stale`, and not an install). So the table sums
    /// to `chain_installed_total` plus the `install_failed` slot plus `chain_kept_stale`, not to
    /// `chain_installed_total` alone, and the slot of `off` stays 0 (no install records `off`).
    /// `complete` and `root` are not partial causes; `stale` and `install_failed` are.
    std::array<std::uint64_t, registry_chain::kChainCauseCount> chain_partial_total{};
    std::uint64_t chain_signals{0};           ///< a chain callback reached the point where debt was recorded
    std::uint64_t chain_callbacks_entered{0}; ///< a chain callback was entered, before it took the lock
    std::uint64_t chain_unnamed_strikes{0}; ///< an event verification of a watch with no recorded name, taken as a strike
    std::uint64_t chain_repair_pulls{0}; ///< a transient partial install pulled the periodic verification forward (once per episode)
    std::uint64_t chain_kept_stale{0};   ///< a KEPT chain armed for another depth
    /// Event verifications (the sweeper's answer to owed chain debt, staged by chain_due_locked),
    /// kept apart from `verify_launched` and its siblings: an event verification launches on the
    /// verification lane but is counted here, from the purpose recorded at staging. `launched`
    /// and `refused` are counted at the launch and the refusal (a refusal count includes a launch
    /// that was never attempted, like the other refusal counters); `same`, `lost` and
    /// `unverifiable` at the harvest.
    std::uint64_t chain_verify_launched{0};
    std::uint64_t chain_verify_same{0};
    std::uint64_t chain_verify_lost{0};
    std::uint64_t chain_verify_unverifiable{0};
    std::uint64_t chain_verify_refused{0};
    std::uint64_t chain_same_resync{0};  ///< resyncs staged from a Same verdict after a signal
    /// Owed debt that was due and unlaunched for three floors, counted once per starvation episode
    /// at the sweeper's Idle visits only. Observation only: it faults nothing (its warn line has
    /// its own counter, `warns_claimed_chain_debt_starved`).
    std::uint64_t chain_debt_starved{0};
    /// The held check (#9604): an event verification answered on the handles the watch already
    /// holds. `chain_held_launched` are those launched (also counted in
    /// `chain_verify_launched`), `chain_held_same` those that settled (also counted in
    /// `chain_verify_same`), `chain_held_fallthrough` every other answer of an armed watch (each
    /// is followed by a by-path event verification), and `chain_held_no_fired_node` the
    /// fall-throughs where no node's own event was signalled. `chain_event_path_launched` are
    /// the event verifications launched by path (each opens the watched key by path): under
    /// changes beside the watched path, a watch eligible for the held check adds none.
    std::uint64_t chain_held_launched{0};
    std::uint64_t chain_held_same{0};
    std::uint64_t chain_held_fallthrough{0};
    std::uint64_t chain_held_no_fired_node{0};
    std::uint64_t chain_event_path_launched{0};
    /// The effective verification interval in ms (0 = off). Production default 0.
    std::int64_t path_verify_ms{0};
    std::size_t probe_workers_active{0};
    /// Workers parked or running on the verification lane. Also surfaced (#7658).
    std::size_t verify_workers_active{0};
    std::size_t drain_workers_active{0};
    std::size_t live_watches{0};
    std::size_t retiring{0};
    std::size_t drain_backlog{0};
};

static_assert(std::tuple_size_v<decltype(RegistryMechanismDebugCounters::chain_partial_total)> ==
                  registry_chain::kChainCauseCount,
              "chain_partial_total has exactly one slot per ChainCause");

/// Returns true if `mech` is the Windows Registry mechanism and the controls
/// were applied; false on every non-Windows platform and for any other
/// mechanism type (a caller that forgets to check gets a visible false).
[[nodiscard]] YUZU_EXPORT bool
set_registry_test_controls_for_test(ISparkMechanism& mech, RegistryMechanismTestControls controls);

/// nullopt on every non-Windows platform and for any other mechanism type.
[[nodiscard]] YUZU_EXPORT std::optional<RegistryMechanismDebugCounters>
registry_debug_counters_for_test(const ISparkMechanism& mech);

/// The canonical NT name (UTF-16, `\REGISTRY\...`) the Registry mechanism recorded at the
/// last commit of `spark_key`'s watch (#7877 item 31, R1): `nullopt` if `mech` is not the
/// Windows Registry mechanism or holds no watch for the key; an EMPTY string if the watch
/// exists but its last commit recorded no name (capture failed, or a root-key watch). Read
/// under the mechanism's lock. Exists so a test can tell a dropped store from a compare that
/// merely still faults through the other path. (An owning std::wstring crosses the DLL boundary
/// here, which relies on the agent library and its caller sharing the dynamic CRT, as the other
/// std:: types in this header do.)
[[nodiscard]] YUZU_EXPORT std::optional<std::wstring>
registry_committed_name_for_test(const ISparkMechanism& mech, const std::string& spark_key);

/// How many times a Registry chain wait callback was entered (#7877 R3 PR-A), read with a relaxed
/// load and NO lock: the one test read that does not go through the debug counters, which take
/// the mechanism's lock (a test must be able to read it while a thread it parked holds that
/// lock). `nullopt` if `mech` is not the Windows Registry mechanism, on every non-Windows
/// platform included. Zero while no chain is armed (an interval of 0 arms none).
[[nodiscard]] YUZU_EXPORT std::optional<std::uint64_t>
registry_chain_callbacks_entered_for_test(const ISparkMechanism& mech);

/// A copy of the scalars that decide how a Registry watch's launch is admitted and retried
/// (test observer; none of them is reachable through the counters). Taken under the
/// mechanism's lock on the caller's thread, so it must not be read while a thread parked by
/// a test hook holds that lock.
struct RegistryWatchAdmission {
    enum class Probe : std::uint8_t { Idle, Deferred, Pending };
    Probe probe{Probe::Idle};
    bool verify_probe{false};
    bool armed{false};
    unsigned admission_attempts{0};
    unsigned verify_admission_attempts{0};
    std::chrono::milliseconds next_retry_in{0}; // next_retry_at - now, signed, negative when due
};

/// `nullopt` if `mech` is not the Windows Registry mechanism (every non-Windows platform
/// included) or holds no watch for the key.
[[nodiscard]] YUZU_EXPORT std::optional<RegistryWatchAdmission>
registry_watch_admission_for_test(const ISparkMechanism& mech, const std::string& spark_key);

/// Test controls for the Windows Service mechanism (#2012/#3840 PR-B3 - the
/// probe-only `OpenServiceW` establishment restructure; unlike Registry/File
/// there is deliberately NO drain lane here - see spark_service.cpp's header
/// comment for why). Same TU-boundary free-function shape as
/// RegistryMechanismTestControls above, for the same reason (the class lives
/// in spark_service.cpp's anonymous namespace). Zero / empty means "leave
/// unchanged"; a null `probe_hook` clears any installed hook. Set-then-use: no
/// concurrent-access support. Most fields are meaningful for the WINDOWS Service mechanism
/// only. `stall_deadline` applies to both Service mechanisms; `absent_retry` applies to the
/// Linux one only (the Windows mechanism accepts it and ignores it). The Linux sd-bus
/// mechanism honours `stall_deadline` and `absent_retry` only (it has no probe lane, no SCM
/// wait to fail), and refuses a control that sets any other Windows-only field (`probe_hook`,
/// `probe_lane_cap`, `health_grace`, `admission_backoff_seed`, `fail_next_wait`).
struct ServiceMechanismTestControls {
    /// Runs on the detached probe worker, BEFORE its own OpenServiceW call,
    /// with the service name being probed (the original, unfolded name).
    /// Parking here models a hung/unresponsive SCM; throwing models a probe
    /// that failed inside the worker (surfaces as a WorkerThrew backend
    /// failure). Null clears it.
    std::function<void(std::wstring_view name)> probe_hook;
    std::size_t probe_lane_cap{0};
    std::chrono::milliseconds health_grace{0};
    std::chrono::milliseconds admission_backoff_seed{0};
    /// Overrides the stall deadline (kSparkWorkerStallDeadline, 180 s) for the Service worker's
    /// `stalled` stat (#8985). Zero leaves it unchanged.
    std::chrono::milliseconds stall_deadline{0};
    /// One-shot (Windows Service): the next wait the worker performs is treated as if it had
    /// failed (WAIT_FAILED), so a test can reach that branch without breaking a real handle.
    /// False leaves it unchanged. (#8985)
    bool fail_next_wait{false};
    /// Overrides how long the Linux Service mechanism waits before re-trying an absent unit or
    /// a lost bus (kAbsentRetryMs, 30 s) (#8985); the Linux mechanism honours it, like
    /// `stall_deadline`. Zero leaves it unchanged. The Windows Service mechanism has its own,
    /// separate constant and ignores this field.
    std::chrono::milliseconds absent_retry{0};
};

/// Mechanism-internal counters the public SparkMechanismStats does not carry.
/// Point-in-time skew like SparkMechanismStats - never derive an invariant
/// across two fields. Test-visible surface only (mirrors
/// RegistryMechanismDebugCounters's probe-side fields; Service has no drain
/// lane, so there is no drains_* equivalent here).
struct ServiceMechanismDebugCounters {
    std::uint64_t probe_launched{0};
    std::uint64_t probe_admission_rejected{0};
    std::uint64_t probe_launch_failed{0};
    std::uint64_t probe_backend_failed{0};
    std::uint64_t probe_discarded{0};
    std::uint64_t health_edges{0};
    std::size_t probe_workers_active{0};
    // Deliberately NO live_watches/retiring fields, unlike
    // RegistryMechanismDebugCounters above: Service's svcs_/retiring_ are
    // mechanism-thread-confined with NO lock (unlike Registry's watches_,
    // which is mu_-guarded), so reading their .size() from this struct's
    // caller thread while run() concurrently inserts/erases would be a real
    // data race, not merely a point-in-time skew like every other field
    // here. See WindowsServiceMechanism::debug_counters()'s own comment.
};

/// Returns true if `mech` is the Windows Service mechanism and the controls
/// were applied, or the Linux sd-bus mechanism and the controls carry only fields it
/// honours (`stall_deadline`, `absent_retry`); false on a platform with no Service mechanism, for a Linux
/// control that sets any Windows-only field (`probe_hook`, `probe_lane_cap`, `health_grace`,
/// `admission_backoff_seed`, `fail_next_wait`; nothing is applied then), and for any other
/// mechanism type (a caller that forgets to check gets a visible false).
[[nodiscard]] YUZU_EXPORT bool
set_service_test_controls_for_test(ISparkMechanism& mech, ServiceMechanismTestControls controls);

/// nullopt on every non-Windows platform, for the Linux sd-bus mechanism, and
/// for any other mechanism type.
[[nodiscard]] YUZU_EXPORT std::optional<ServiceMechanismDebugCounters>
service_debug_counters_for_test(const ISparkMechanism& mech);

} // namespace yuzu::agent
