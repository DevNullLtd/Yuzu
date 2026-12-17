#pragma once

/// @file four_eyes_state.hpp
/// Four-eyes (two-person integrity) P1, ADR-1009 ruling (c): the DURABLE four-eyes state and the
/// enforcing decision every dispatch reads (`mode()`, passed to the chokepoint).
///
/// THE ROW. One row, `approval_manager.four_eyes_state` (id 1: enforcing, since, build, changed
/// by), created by the approval store's migration v5. Absent reads as off.
///
/// THE DATABASE GUARD (migration v6). A trigger on the table refuses an UPDATE that turns an
/// enforcing row off, a DELETE of an enforcing row, and any TRUNCATE, unless the transaction set
/// `yuzu.four_eyes_transition = 'four_eyes_state'`, which `transition` does (transaction-local).
/// So a direct SQL turn-off or delete that does not go through `transition` fails loudly. It is
/// not tamper-proof: a database role that sets the same setting, drops or disables the trigger or
/// the table, restores an older backup, or an older server build (which ignores the row) can still
/// turn four-eyes off without an audit row. Detection of that is a later phase (P10).
///
/// EVERY TRANSITION IS ONE TRANSACTION (`transition`): `pg_advisory_xact_lock`, read the row,
/// and only when it differs from the target write it and the critical audit row
/// (`four_eyes_critical_audit.hpp`, on the same connection), then commit. A failed audit row
/// rolls the whole transaction back, so the row keeps its old value. Counters move only after the
/// commit. Two servers starting at once therefore leave one value and one audit row.
///
/// BOOT (`boot()`, the pure rule is `decide_four_eyes_boot`; the server constructor calls it
/// right after the approval store opens, and the refresh thread is started later, in `run()`):
///   * the row cannot be read: refuse to start (the message carries the database error);
///   * own flag on: serve; turn the row on first if it is off or absent (`four_eyes.enabled`). If
///     that transaction fails the server still serves and enforces (its own flag is on) and the
///     next refresh tries again;
///   * own flag off, row on: refuse to start, naming `--four-eyes-acknowledge-disable`; with that
///     option turn the row off (`four_eyes.disabled`) before serving, and if that transaction
///     fails (the audit row included) refuse to start: the turn-off did not complete, its commit
///     outcome may be unknown (a failure at the commit itself cannot tell), and a restart reads
///     the state again;
///   * own flag off, row off or absent: serve (the acknowledge option does nothing).
///
/// ENFORCING (`mode()`, lock-free): own flag on, OR the last successful read said on, OR the
/// state is unknown. Unknown means the own flag is off and either no read has ever succeeded
/// (`mode()` answers it at once) or no read has succeeded for more than `kStaleAfter` (180 s):
/// the chokepoint then refuses with `four_eyes_state_unknown` until a read succeeds. The
/// background refresh re-reads the row every `kRefreshEvery` (60 s), and every
/// `kRetryAfterFailure` (10 s) while the last read failed. Stated residual: for up to 180 s of
/// failed reads a server keeps acting on a last-known "off"; one server is the supported shape
/// (ADR-1009 ruling N2 A).
///
/// NOT a leader-driven claim (fenced leader election row): every server reads the row; only boot
/// and the flag-on refresh write it, each under the transaction above.
///
/// Gauges: `yuzu_four_eyes_mandatory` (1 while `mode()` enforces), `yuzu_four_eyes_state_mismatch`
/// (1 while the own flag differs from the last row read; before any read the last row counts as
/// off), `yuzu_four_eyes_state_stale` (seconds since the last successful read, -1 before the
/// first one). Set at boot and at every refresh.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include <libpq-fe.h>

#include "four_eyes_critical_audit.hpp"
#include "four_eyes_gate.hpp" // FourEyesMode

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

class AuditStore;

namespace pg {
class PgPool;
}

/// The four-eyes flag names and environment spellings. They live here, not in
/// `server_four_eyes_options.hpp`, because the boot refusal message (`four_eyes_state.cpp`, in
/// `yuzu_server_core`) names them and that header includes CLI11: a source file in that library
/// that includes CLI11 references its compiled symbols, which `yuzu_server_core` does not link.
inline constexpr std::string_view kFourEyesMandatoryFlag = "--four-eyes-mandatory";
inline constexpr std::string_view kFourEyesMandatoryEnv{"YUZU_FOUR_EYES_MANDATORY"};
inline constexpr std::string_view kFourEyesAcknowledgeDisableFlag =
    "--four-eyes-acknowledge-disable";
inline constexpr std::string_view kFourEyesAcknowledgeDisableEnv{
    "YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE"};

/// What a start does with the durable state. Pure, so every case is a table test.
enum class FourEyesBootDecision : uint8_t {
    Serve,              ///< nothing to write
    TurnOn,             ///< own flag on, row off or absent: write on, then serve (enforcing)
    TurnOff,            ///< own flag off, row on, acknowledge option given: write off, then serve
    RefuseRowOn,        ///< own flag off, row on, no acknowledge option: refuse to start
    RefuseUnreadable,   ///< the row could not be read: refuse to start
};

[[nodiscard]] constexpr FourEyesBootDecision
decide_four_eyes_boot(bool flag_on, bool acknowledge_disable, bool readable,
                      bool row_on) noexcept {
    if (!readable)
        return FourEyesBootDecision::RefuseUnreadable;
    if (flag_on)
        return row_on ? FourEyesBootDecision::Serve : FourEyesBootDecision::TurnOn;
    if (!row_on)
        return FourEyesBootDecision::Serve;
    return acknowledge_disable ? FourEyesBootDecision::TurnOff : FourEyesBootDecision::RefuseRowOn;
}

/// The enforcing decision from the three inputs `mode()` reads. Pure, so the stale rule is a
/// table test. `since_last_ok` is empty when no read has ever succeeded.
[[nodiscard]] constexpr FourEyesMode
decide_four_eyes_mode(bool flag_on, bool last_row_on,
                      std::optional<std::chrono::steady_clock::duration> since_last_ok,
                      std::chrono::steady_clock::duration stale_after) noexcept {
    if (flag_on || last_row_on)
        return FourEyesMode::Enforcing;
    if (!since_last_ok || *since_last_ok > stale_after)
        return FourEyesMode::StateUnknown;
    return FourEyesMode::NotEnforcing;
}

/// How long the refresh thread waits before its next read. Pure, so the rule is a table test:
/// the normal period while the last read succeeded, the shorter retry period (never longer than
/// the normal one) while it failed.
[[nodiscard]] constexpr std::chrono::steady_clock::duration
decide_next_wait(bool last_read_ok, std::chrono::steady_clock::duration refresh_every,
                 std::chrono::steady_clock::duration retry_after_failure) noexcept {
    if (last_read_ok)
        return refresh_every;
    return retry_after_failure < refresh_every ? retry_after_failure : refresh_every;
}

/// One read of the row. `readable == false` is a failed read (`error` then says why, on one
/// line, bounded); a readable absent row is off.
struct FourEyesRowRead {
    bool readable{false};
    std::string error;
    bool present{false};
    bool enforcing{false};
    std::int64_t since_ms{0};
    std::string build;
    std::string changed_by;
};

enum class FourEyesTransitionResult : uint8_t {
    Changed,    ///< the row and its critical audit row were committed
    AlreadySet, ///< the row already held the target value; nothing written
    Failed,     ///< did not complete (no connection, a statement or the audit row failed); a failure at
                ///< the COMMIT itself leaves the outcome unknown, so read the row to know
};

class FourEyesState {
public:
    static constexpr std::chrono::seconds kRefreshEvery{60};
    static constexpr std::chrono::seconds kStaleAfter{180};
    static constexpr std::chrono::seconds kRetryAfterFailure{10};

    struct Options {
        bool flag_on{false};
        bool acknowledge_disable{false};
        std::string build; ///< recorded in the row and the audit detail
        std::chrono::steady_clock::duration refresh_every{kRefreshEvery};
        std::chrono::steady_clock::duration stale_after{kStaleAfter};
        /// The wait before the next read while the last read failed (see `decide_next_wait`).
        std::chrono::steady_clock::duration retry_after_failure{kRetryAfterFailure};
    };
    using SteadyNowFn = std::function<std::chrono::steady_clock::time_point()>;

    /// `audit` may be null: then no transition can be recorded and every transition FAILS (fail
    /// closed: no change of the state without its critical row). `metrics` may be null.
    FourEyesState(pg::PgPool& pool, AuditStore* audit, yuzu::MetricsRegistry* metrics,
                  Options options, SteadyNowFn steady_now = {});
    ~FourEyesState();
    FourEyesState(const FourEyesState&) = delete;
    FourEyesState& operator=(const FourEyesState&) = delete;

    /// The boot decision, applied. Returns an error message (the server must refuse to start and
    /// exit non-zero) or nothing. Logs the "preview" warning when the own flag is on.
    [[nodiscard]] std::optional<std::string> boot();

    /// One refresh: read the row, record the result for `mode()`, set the gauges, and when the
    /// own flag is on and the row is off or absent, try to turn it on. Called by the background
    /// thread and by tests.
    void refresh();

    /// Starts / stops the background refresh thread: one read at once, then every
    /// `refresh_every`, or `retry_after_failure` while the last read failed. `start` does
    /// nothing when the thread is already running. `stop` joins, is idempotent and may be called
    /// before `start`; the destructor calls it. The server starts the thread in `run()`, never in
    /// its constructor. `start` and `stop` must not race each other (one owner calls both, or
    /// the caller serialises them: the server does, under `lifecycle_mu_`): a `start` that
    /// overlaps a `stop` can clear the stop request the old thread has not yet seen. Two
    /// concurrent `stop` calls are safe.
    void start();
    void stop();

    /// The enforcing decision. Lock-free; safe from any thread.
    [[nodiscard]] FourEyesMode mode() const noexcept;

    /// One bounded read of the row (no state change). Exposed for tests and for `refresh`.
    [[nodiscard]] FourEyesRowRead read_row();

    /// The one transition (see the file comment). `changed_by` is recorded in the row and in the
    /// audit detail.
    [[nodiscard]] FourEyesTransitionResult transition(bool to_on, std::string_view changed_by);

private:
    void record_read(const FourEyesRowRead& r);
    [[nodiscard]] bool stop_was_requested();
    void publish_gauges();

    pg::PgPool& pool_;
    AuditStore* audit_;
    yuzu::MetricsRegistry* metrics_;
    Options options_;
    SteadyNowFn steady_now_;

    std::atomic<bool> last_row_on_{false};
    /// Whether the last read succeeded (the thread's wait selection). True until one fails.
    std::atomic<bool> last_read_ok_{true};
    /// Whether any read has succeeded, and the steady_clock ticks of the last one.
    std::atomic<bool> ever_ok_{false};
    std::atomic<std::int64_t> last_ok_ticks_{0};

    std::mutex thread_mu_;
    std::condition_variable thread_cv_;
    bool stop_requested_{false};
    std::thread thread_;
};

} // namespace yuzu::server
