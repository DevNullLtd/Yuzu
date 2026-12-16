#include "four_eyes_state.hpp"

#include <spdlog/spdlog.h>

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>

#include "audit_store.hpp"
#include "background_jobs.hpp" // YUZU_ASSERT_BACKGROUND_JOB
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "server_four_eyes_options.hpp" // the flag names in the refusal message

namespace yuzu::server {

namespace {

/// Every runtime acquire here is bounded (ADR-0012 §2).
constexpr std::chrono::milliseconds kAcquireTimeout{2000};

/// The advisory lock every transition takes, so two servers decide one at a time.
constexpr const char* kLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('yuzu.four_eyes_state', 0))";

constexpr const char* kSelectSql =
    "SELECT enforcing, since_ms, build, changed_by FROM approval_manager.four_eyes_state "
    "WHERE id = 1";

constexpr const char* kUpsertSql =
    "INSERT INTO approval_manager.four_eyes_state (id, enforcing, since_ms, build, changed_by) "
    "VALUES (1, $1::boolean, (extract(epoch from now())*1000)::bigint, $2, $3) "
    "ON CONFLICT (id) DO UPDATE SET enforcing = EXCLUDED.enforcing, since_ms = EXCLUDED.since_ms, "
    "build = EXCLUDED.build, changed_by = EXCLUDED.changed_by";

/// Tells the database guard (approval_manager migration v6) that this transaction is the audited
/// transition, so a turn-off is allowed. Transaction-local (set_config's third argument), so it
/// ends with the transaction. A raw SQL turn-off that does not set it is refused.
constexpr const char* kTransitionSettingSql =
    "SELECT set_config('yuzu.four_eyes_transition', 'four_eyes_state', true)";

constexpr const char* kSystemPrincipal = "system:four-eyes";

/// Statement timeouts of a transition, set first inside its transaction (SET LOCAL), so a held
/// lock or a stuck statement cannot pin the connection or the refresh thread for long.
constexpr const char* kLockTimeoutSql = "SET LOCAL lock_timeout = '5s'";
constexpr const char* kStatementTimeoutSql = "SET LOCAL statement_timeout = '10s'";

/// The longest database error kept in a refusal or warning line.
constexpr std::size_t kMaxErrorChars = 200;

/// One line, folded and bounded: the database error as it is written into a log line and into
/// the boot refusal.
std::string one_line_error(std::string_view raw) {
    std::string out = yuzu::log_key_token(raw);
    if (out.size() > kMaxErrorChars)
        out.resize(kMaxErrorChars);
    return out;
}

FourEyesRowRead parse_row(const pg::PgResult& r) {
    FourEyesRowRead out;
    if (!r.ok()) {
        const char* msg = PQresultErrorMessage(r.get());
        out.error = one_line_error(msg != nullptr && msg[0] != '\0' ? std::string_view(msg)
                                                                    : std::string_view(PQresStatus(r.status())));
        return out;
    }
    out.readable = true;
    if (PQntuples(r.get()) == 0)
        return out;
    out.present = true;
    const char* on = PQgetvalue(r.get(), 0, 0);
    out.enforcing = on != nullptr && on[0] == 't';
    try {
        out.since_ms = std::stoll(PQgetvalue(r.get(), 0, 1));
    } catch (...) {
        out.since_ms = 0;
    }
    out.build = PQgetvalue(r.get(), 0, 2);
    out.changed_by = PQgetvalue(r.get(), 0, 3);
    return out;
}

void set_gauge(yuzu::MetricsRegistry* m, const char* name, double v) {
    if (m == nullptr)
        return;
    try {
        m->gauge(name).set(v);
    } catch (...) { // NOLINT(bugprone-empty-catch)
        // observability must never fail the state machine
    }
}

} // namespace

FourEyesState::FourEyesState(pg::PgPool& pool, AuditStore* audit, yuzu::MetricsRegistry* metrics,
                             Options options, SteadyNowFn steady_now)
    : pool_(pool), audit_(audit), metrics_(metrics), options_(std::move(options)),
      steady_now_(steady_now ? std::move(steady_now)
                             : SteadyNowFn{[] { return std::chrono::steady_clock::now(); }}) {
    if (metrics_ != nullptr)
        seed_four_eyes_critical_metrics(*metrics_);
}

FourEyesState::~FourEyesState() { stop(); }

FourEyesRowRead FourEyesState::read_row() {
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        FourEyesRowRead out;
        out.error = "no database connection within " + std::to_string(kAcquireTimeout.count()) + " ms";
        return out;
    }
    return parse_row(pg::exec_params(lease.get(), kSelectSql, std::vector<std::string>{}));
}

FourEyesTransitionResult FourEyesState::transition(bool to_on, std::string_view changed_by) {
    if (audit_ == nullptr) {
        spdlog::error("four-eyes: no audit store, so the four-eyes state cannot be changed "
                      "(a change needs its critical audit row)");
        return FourEyesTransitionResult::Failed;
    }
    const auto event = to_on ? FourEyesCriticalEvent::Enabled : FourEyesCriticalEvent::Disabled;
    bool already = false;
    std::string previous = "absent";
    const bool committed = pool_.with_txn_for(kAcquireTimeout, [&](PGconn* conn) {
        if (!pg::exec_params(conn, kLockTimeoutSql, std::vector<std::string>{}).ok() ||
            !pg::exec_params(conn, kStatementTimeoutSql, std::vector<std::string>{}).ok())
            return false;
        if (!pg::exec_params(conn, kLockSql, std::vector<std::string>{}).ok())
            return false;
        const auto row = parse_row(pg::exec_params(conn, kSelectSql, std::vector<std::string>{}));
        if (!row.readable)
            return false;
        if (row.present)
            previous = row.enforcing ? "on" : "off";
        // An absent row already reads as off.
        if ((row.present && row.enforcing == to_on) || (!row.present && !to_on)) {
            already = true;
            return true;
        }
        if (!pg::exec_params(conn, kTransitionSettingSql, std::vector<std::string>{}).ok())
            return false;
        if (!pg::exec_params(conn, kUpsertSql,
                             std::vector<std::string>{to_on ? "true" : "false", options_.build,
                                                      std::string(changed_by)})
                 .ok())
            return false;
        // The critical row on the SAME connection: if it fails, the caller's transaction is
        // aborted and returning false rolls the state change back with it.
        return write_four_eyes_critical_in_txn(
            *audit_, conn,
            FourEyesCriticalRow{event, kSystemPrincipal,
                                "previous=" + previous + " build=" + options_.build +
                                    " changed_by=" + std::string(changed_by)});
    });
    if (!committed) {
        // A failure before the commit changed nothing; a failure AT the commit cannot tell, so the
        // outcome is not claimed. A restart (or the next refresh) reads the row again.
        spdlog::error("four-eyes: turning the durable state {} failed; it may not have been "
                      "committed (a failure at the commit itself cannot tell), and the next read "
                      "of the row shows which",
                      to_on ? "on" : "off");
        return FourEyesTransitionResult::Failed;
    }
    if (already) {
        // The row was read under the lock: it already holds the target (an absent row reads off).
        last_row_on_.store(to_on, std::memory_order_release);
        return FourEyesTransitionResult::AlreadySet;
    }
    count_four_eyes_critical_committed(*audit_, metrics_, event);
    last_row_on_.store(to_on, std::memory_order_release);
    spdlog::warn("four-eyes: durable state turned {} (previous={}, changed_by={})",
                 to_on ? "ON" : "OFF", previous, changed_by);
    return FourEyesTransitionResult::Changed;
}

void FourEyesState::record_read(const FourEyesRowRead& r) {
    last_read_ok_.store(r.readable, std::memory_order_release);
    if (!r.readable)
        return;
    last_row_on_.store(r.present && r.enforcing, std::memory_order_release);
    last_ok_ticks_.store(steady_now_().time_since_epoch().count(), std::memory_order_release);
    ever_ok_.store(true, std::memory_order_release);
}

FourEyesMode FourEyesState::mode() const noexcept {
    std::optional<std::chrono::steady_clock::duration> since;
    if (ever_ok_.load(std::memory_order_acquire)) {
        const auto last = std::chrono::steady_clock::time_point{std::chrono::steady_clock::duration{
            last_ok_ticks_.load(std::memory_order_acquire)}};
        since = steady_now_() - last;
    }
    return decide_four_eyes_mode(options_.flag_on, last_row_on_.load(std::memory_order_acquire),
                                 since, options_.stale_after);
}

void FourEyesState::publish_gauges() {
    const auto m = mode();
    set_gauge(metrics_, "yuzu_four_eyes_mandatory", m == FourEyesMode::NotEnforcing ? 0.0 : 1.0);
    set_gauge(metrics_, "yuzu_four_eyes_state_mismatch",
              options_.flag_on != last_row_on_.load(std::memory_order_acquire) ? 1.0 : 0.0);
    double stale = -1.0;
    if (ever_ok_.load(std::memory_order_acquire)) {
        const auto last = std::chrono::steady_clock::time_point{std::chrono::steady_clock::duration{
            last_ok_ticks_.load(std::memory_order_acquire)}};
        stale = std::chrono::duration<double>(steady_now_() - last).count();
    }
    set_gauge(metrics_, "yuzu_four_eyes_state_stale", stale);
}

std::optional<std::string> FourEyesState::boot() {
    const auto r = read_row();
    record_read(r);
    const auto decision = decide_four_eyes_boot(options_.flag_on, options_.acknowledge_disable,
                                                r.readable, r.present && r.enforcing);
    std::optional<std::string> refusal;
    switch (decision) {
    case FourEyesBootDecision::RefuseUnreadable:
        refusal = "four-eyes: the durable four-eyes state (approval_manager.four_eyes_state) could "
                  "not be read (" + r.error + "); refusing to start";
        break;
    case FourEyesBootDecision::RefuseRowOn:
        refusal = "four-eyes: the database records four-eyes as ON (since_ms=" +
                  std::to_string(r.since_ms) + ", changed_by=" + r.changed_by +
                  ") but this server was started without " + std::string(kFourEyesMandatoryFlag) +
                  "; refusing to start. Start with " + std::string(kFourEyesMandatoryFlag) +
                  " to keep it on, or with " + std::string(kFourEyesAcknowledgeDisableFlag) +
                  " (" + std::string(kFourEyesAcknowledgeDisableEnv) +
                  ") to turn it off, which is audited and alerted";
        break;
    case FourEyesBootDecision::TurnOff:
        if (transition(false, "boot:acknowledge-disable") == FourEyesTransitionResult::Failed) {
            refusal = "four-eyes: " + std::string(kFourEyesAcknowledgeDisableFlag) +
                      " was given but turning the durable state off (with its critical audit "
                      "row) did not complete, and its commit outcome may be unknown; this server "
                      "refuses to start, and a restart reads the state again";
        }
        break;
    case FourEyesBootDecision::TurnOn:
        // A failure is not fatal: the own flag is on, so the server enforces anyway, and the next
        // refresh tries again.
        (void)transition(true, "boot:four-eyes-mandatory");
        break;
    case FourEyesBootDecision::Serve:
        break;
    }
    if (!refusal && options_.flag_on) {
        spdlog::warn("four-eyes: ENFORCING (PREVIEW, do not enable in production). Every action "
                     "that changes a device is refused: this build has no way to approve one");
    } else if (!refusal && mode() != FourEyesMode::NotEnforcing) {
        spdlog::warn("four-eyes: ENFORCING because the database records four-eyes as on");
    }
    publish_gauges();
    if (refusal)
        spdlog::error("{}", *refusal);
    return refusal;
}

void FourEyesState::refresh() {
    const auto r = read_row();
    record_read(r);
    if (!r.readable) {
        spdlog::warn("four-eyes: reading the durable four-eyes state failed ({}); the last value "
                     "read is kept for at most {} s, then this server enforces",
                     r.error,
                     std::chrono::duration_cast<std::chrono::seconds>(options_.stale_after).count());
    } else if (options_.flag_on && !(r.present && r.enforcing)) {
        // A stop that arrived while the read ran must not start a write that ~ServerImpl then
        // has to wait for (the join in stop() is still ahead of the store teardown).
        if (!stop_was_requested())
            (void)transition(true, "refresh:four-eyes-mandatory");
    }
    publish_gauges();
}

bool FourEyesState::stop_was_requested() {
    std::lock_guard lk(thread_mu_);
    return stop_requested_;
}

void FourEyesState::start() {
    std::lock_guard lk(thread_mu_);
    if (thread_.joinable())
        return;
    stop_requested_ = false;
    thread_ = std::thread([this] {
        std::unique_lock lk(thread_mu_);
        // The first read comes at once, not after a full period: the thread starts in run(),
        // possibly long after the constructor's own read, and a wait first would leave the state
        // aging toward the stale limit in that gap.
        bool first = true;
        while (!stop_requested_) {
            if (!first) {
                // The normal period, or the shorter one while the last read failed.
                const auto wait = decide_next_wait(last_read_ok_.load(std::memory_order_acquire),
                                                   options_.refresh_every,
                                                   options_.retry_after_failure);
                if (thread_cv_.wait_for(lk, wait, [this] { return stop_requested_; }))
                    break;
            }
            first = false;
            lk.unlock();
            try {
                YUZU_ASSERT_BACKGROUND_JOB("four_eyes_state.refresh"); // WS-10 ReplicaSafe (per-replica)
                refresh();
            } catch (const std::exception& e) {
                spdlog::error("four-eyes: refresh threw: {}", e.what());
            } catch (...) {
                spdlog::error("four-eyes: refresh threw");
            }
            lk.lock();
        }
    });
}

void FourEyesState::stop() {
    // Take the thread out under the lock and join the local outside it: two concurrent stops (the
    // server's stop() and the destructor) never join one std::thread twice, and the thread itself
    // takes thread_mu_ inside refresh() and the wait, so a join under the lock could not finish.
    std::thread to_join;
    {
        std::lock_guard lk(thread_mu_);
        stop_requested_ = true;
        to_join = std::move(thread_);
    }
    thread_cv_.notify_all();
    if (to_join.joinable())
        to_join.join();
}

} // namespace yuzu::server
