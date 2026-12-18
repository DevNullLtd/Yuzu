// certificates_governor.hpp -- what the certificates actions share about running at all: whether a call is admitted,
// before any plan is built and before any read is made. Pure: STL only; the slot's answer and the device-load check are
// handed in, so no OS call, clock or file lives here (the heartbeat counters' locks aside) and every OS runs the same
// cases.
//
// ONE ADMISSION RULE, for `discover`, `scan`, `walk` and `protocols` alike: the action's family slot first (agent-core's
// action slot, yuzu/agent/action_slot.hpp: a family runs one action at a time per process), the device-load check
// second. A call the slot refuses reads no load, because the action that holds the slot is the one the load belongs to.
// A call the load check refuses reads nothing else. Either answer is `busy` with the cursor the call was given.
//
// ONE LOG LINE PER GOVERNED EVENT: a call's start, its answer (a plain `ok` at debug), and a load check that refused,
// slowed or ended a slice. Every line is `certificates: <action> <token>` (or the load text below): the action is one of
// the four action names and the token is the trailer's status and reason, both closed vocabularies. A path, a cursor, a
// row, a certificate name or an exception's text is never an argument, and a token that is not plain lower-case words is
// logged as `unlisted`, so a caller cannot put one in. A refusal is ONE line: a call the slot refused logs its
// `busy|action_in_progress` answer (with the holder's age), and a call the load check refused logs the load line, which
// names the answer and the signals, so its `busy|device_busy` answer writes no second line. A load reading that did not
// finish is a refusal too (LoadWatch): the device's load is unknown, not clear, and the line says the reading did not finish.
//
// EIGHT HEARTBEAT COUNTERS, one per kind of answer: the totals since the plugin was loaded, published into the plugin's
// own KV namespace under `heartbeat.<key>` (docs/observability-conventions.md, "Plugin heartbeat-tag bridge") when a
// total changes; a write the host refuses is made again with the next count. A key is absent until its event happens.
// A count is a number: no path, cursor, row text or reason string.
// `ok` and `gapped` are judged per slice (SliceResult::whole): by the gaps that slice's own rows name, not by the
// trailer's `coverage`, which also carries the gaps of prior slices, and a slice a read of which did not answer is
// `gapped` and writes one `unanswered|<cause>` line (log_unanswered). A continuation answered `busy` with the cause of a plan read that did not
// answer (certificates_discover.hpp, Source::unanswered) names that read's cause (`deadline_exceeded`, `call_in_progress`
// or `abandoned_call_pending`), which is a coverage reason and never an admission's: no counter holds it.
#pragma once

#include <file_search_load.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::certificates_governor {

/// The `busy` reasons of an admission, a closed pair: another action of the family holds the slot, or the device reads busy.
/// Neither is a coverage reason: `call_in_progress` (a bounded read was already running) names a read's cause.
namespace busy {
inline constexpr std::string_view kActionInProgress = "action_in_progress";
inline constexpr std::string_view kDevice = "device_busy";
} // namespace busy

using SteadyClock = std::chrono::steady_clock;

/// When a family's slot was taken: the busy line of a call the slot refused says how long the holder has had it, so a
/// call that has not returned shows in the log. One per family; empty while no holder has stamped it.
class HeldSince {
public:
    void set(SteadyClock::time_point now) noexcept { at_.store(now.time_since_epoch().count()); }
    void clear() noexcept { at_.store(kEmpty); }
    [[nodiscard]] std::optional<std::chrono::milliseconds> age(SteadyClock::time_point now) const noexcept {
        const auto at = at_.load();
        if (at == kEmpty)
            return std::nullopt;
        const auto held = now - SteadyClock::time_point(SteadyClock::duration(at));
        return std::max(std::chrono::duration_cast<std::chrono::milliseconds>(held), std::chrono::milliseconds::zero());
    }

private:
    static constexpr auto kEmpty = std::numeric_limits<SteadyClock::rep>::min();
    std::atomic<SteadyClock::rep> at_{kEmpty};
};

/// One call's part in its family's stamp, for as long as the call runs. Declare it AFTER the slot's hold, so it is
/// cleared while the slot is still this call's. A call that holds the slot stamps it; a call the slot refused reads the
/// holder's age (`held_for`) and stamps nothing.
class HoldStamp {
public:
    HoldStamp(HeldSince& since, bool held, SteadyClock::time_point now) noexcept
        : since_(held ? &since : nullptr), refused_(held ? std::nullopt : since.age(now)) {
        if (since_)
            since_->set(now);
    }
    ~HoldStamp() {
        if (since_)
            since_->clear();
    }
    HoldStamp(const HoldStamp&) = delete;
    HoldStamp& operator=(const HoldStamp&) = delete;

    /// How long the holder had the slot when this call was refused; empty for a holder or an unstamped slot.
    [[nodiscard]] std::optional<std::chrono::milliseconds> held_for() const noexcept { return refused_; }

private:
    HeldSince* since_;
    std::optional<std::chrono::milliseconds> refused_;
};

/// The admission of one call. `slot_admitted` is the family slot's answer (the hold is true); `device_busy` runs the load
/// check and answers true when it refuses the call, and is asked only of a call the slot admitted. Empty `device_busy`:
/// the load is never checked. Returns the `busy` reason, or empty when the call runs.
[[nodiscard]] inline std::string_view admit(bool slot_admitted, const std::function<bool()>& device_busy) {
    if (!slot_admitted)
        return busy::kActionInProgress;
    if (device_busy && device_busy())
        return busy::kDevice;
    return {};
}

/// The load readings of one admission check, and whether the last of them finished. The agent reads the device load
/// through a bounded call; one that did not complete (its slot is held, or its worker did not return) is a reading with
/// nothing readable, which the tracker judges as every signal unchecked and so as not busy. A device whose load could not
/// be read is not known to be clear: a check whose last reading did not finish refuses the call (`refuses`). Declare it
/// before the tracker that holds its `reader()`; it is neither copied nor moved.
class LoadWatch {
public:
    /// One reading; empty when the bounded call did not complete.
    using Read = std::function<std::optional<yuzu::shared::DeviceLoadReading>()>;

    explicit LoadWatch(Read read) : read_(std::move(read)) {}
    LoadWatch(const LoadWatch&) = delete;
    LoadWatch& operator=(const LoadWatch&) = delete;

    /// The reader the tracker takes: every reading it makes updates `unfinished`.
    [[nodiscard]] yuzu::shared::file_search::LoadReader reader() {
        return [this]() -> yuzu::shared::DeviceLoadReading {
            auto reading = read_();
            unfinished_ = !reading.has_value();
            return reading ? *reading : yuzu::shared::DeviceLoadReading{};
        };
    }

    /// True when the last reading did not finish.
    [[nodiscard]] bool unfinished() const noexcept { return unfinished_; }

private:
    Read read_;
    bool unfinished_{false};
};

namespace detail {

/// A token a log line may carry: 1 to 64 of lower-case letters, digits, underscore and the bar that joins a trailer's
/// status to its reason.
[[nodiscard]] constexpr bool is_log_token(std::string_view s) noexcept {
    if (s.empty() || s.size() > 64)
        return false;
    for (const char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '|'))
            return false;
    return true;
}

/// The level of a token: a failure and a secret the server did not deliver are warnings, a call's start and a plain
/// `ok` answer are debug lines, every other answer (busy, invalid) is information.
[[nodiscard]] constexpr spdlog::level::level_enum level_of(std::string_view token) noexcept {
    if (token == "start" || token == "ok")
        return spdlog::level::debug;
    if (token.starts_with("internal_error") || token.starts_with("invalid|secret_not_delivered"))
        return spdlog::level::warn;
    return spdlog::level::info;
}

} // namespace detail

/// One line for one governed event of a call; `held` adds `held_ms=<n>`, a number. Never throws: a log that cannot be
/// written is not worth ending a call.
inline void log_event(std::string_view action, std::string_view token,
                      std::optional<std::chrono::milliseconds> held = std::nullopt) noexcept {
    try {
        if (!detail::is_log_token(action))
            action = "unlisted";
        if (!detail::is_log_token(token))
            token = "unlisted";
        if (held)
            spdlog::log(detail::level_of(token), "certificates: {} {} held_ms={}", action, token, held->count());
        else
            spdlog::log(detail::level_of(token), "certificates: {} {}", action, token);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The line for a call's answer: the trailer's status, then its reason when it has one. A `busy|action_in_progress` line
/// carries `held`, the age of the holder's slot, when the call read one. A `busy|device_busy` answer writes nothing: its
/// one line is the load line (log_load) the refusal wrote, which names the answer and the signals.
inline void log_answer(std::string_view action, std::string_view status, std::string_view reason,
                       std::optional<std::chrono::milliseconds> held = std::nullopt) noexcept {
    try {
        if (status == "busy" && reason == busy::kDevice)
            return;
        std::string token(status);
        if (!reason.empty() && reason != "-") {
            token += '|';
            token += reason;
        }
        const bool refused_by_slot = status == "busy" && reason == busy::kActionInProgress;
        log_event(action, token, refused_by_slot ? held : std::nullopt);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The line for a slice a read of which did not answer: `unanswered|<cause>`, the cause one of the bounded-call tokens
/// (`deadline_exceeded`, `call_in_progress`, `abandoned_call_pending`). It is how a content reader that holds its slot, or
/// a mount that does not answer, shows in the log, since the next slice's coverage row is the only other place the cause is
/// named. One line per slice.
inline void log_unanswered(std::string_view action, std::string_view cause) noexcept {
    try {
        std::string token = "unanswered|";
        token += cause;
        log_event(action, token);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The line for a slice the device-load check refused, ended early or slowed: which of the three, the status the slice
/// answered with, then the signals and the values of the last reading judged busy. Nothing when no reading was busy.
inline void log_load(std::string_view action, const yuzu::shared::file_search::LoadReport& report,
                     std::string_view answer) noexcept {
    try {
        if (!detail::is_log_token(action))
            action = "unlisted";
        const std::string text = yuzu::shared::file_search::load_log_text(report, detail::is_log_token(answer) ? answer : "unlisted");
        if (!text.empty())
            spdlog::info("certificates: {} device busy, {}", action, text);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The line for a call refused because the load reading did not finish: the refusal's one line, in the form of the load
/// line (log_load), which a refusal by a busy signal writes.
inline void log_load_unfinished(std::string_view action) noexcept {
    try {
        if (!detail::is_log_token(action))
            action = "unlisted";
        spdlog::info("certificates: {} device busy, load reading unfinished, answered busy", action);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The load check's verdict for one admission: `busy` is the tracker's answer, `watch` says whether the reading it judged
/// finished. A reading that did not finish refuses the call and writes the refusal's line; a busy device's line is
/// the caller's (log_load).
[[nodiscard]] inline bool refused_by_load(std::string_view action, bool busy, const LoadWatch& watch) noexcept {
    const bool refused = busy || watch.unfinished();
    if (refused && !busy)
        log_load_unfinished(action);
    return refused;
}

/// What a governed call ended as, one counter each. A call is counted once: an answer is one of the first seven, and the
/// eighth counts a walk slice the device load ended early on top of its answer.
enum class Outcome : std::size_t {
    ok,             ///< answered `ok` with no gap named in its coverage rows
    gapped,         ///< answered `ok` with at least one gap
    busy_slot,      ///< `busy`, the family slot was held
    busy_device,    ///< `busy`, the device-load check refused the call
    invalid,        ///< `invalid` (a refused request or cursor)
    secret_refused, ///< `invalid`, a keystore password the server did not deliver
    failed,         ///< `internal_error`
    load_yield,     ///< a walk slice ended early because the device stayed busy
};

inline constexpr std::size_t kOutcomeCount = 8;

/// The KV keys of the counters, indexed by `Outcome`: `heartbeat.` and a key of `[a-z0-9_]{1,32}`.
inline constexpr std::array<const char*, kOutcomeCount> kHeartbeatKeys = {
    "heartbeat.ok",          "heartbeat.gapped",  "heartbeat.busy_slot", "heartbeat.busy_device",
    "heartbeat.invalid",     "heartbeat.secret_refused", "heartbeat.failed", "heartbeat.load_yields"};

/// The counter of one trailer: its status, its reason and whether the slice named no gap. Nothing for a pair the trailer
/// does not make (a `busy` reason outside the admission pair, a plan read's cause, is not counted).
[[nodiscard]] constexpr std::optional<Outcome> outcome_of(std::string_view status, std::string_view reason,
                                                          bool complete) noexcept {
    if (status == "ok")
        return complete ? Outcome::ok : Outcome::gapped;
    if (status == "busy") {
        if (reason == busy::kActionInProgress)
            return Outcome::busy_slot;
        if (reason == busy::kDevice)
            return Outcome::busy_device;
        return std::nullopt;
    }
    if (status == "invalid")
        return reason == "secret_not_delivered" ? Outcome::secret_refused : Outcome::invalid;
    if (status == "internal_error")
        return Outcome::failed;
    return std::nullopt;
}

/// The totals since the plugin was loaded and their publication. `bind` (the plugin's `init`) zeroes the totals and
/// deletes every key, so a key this process never counts is absent and not the last process's value; `count` publishes
/// every total that differs from its last published value, so a write the host refused goes out with the next count;
/// `unbind` (`shutdown`) ends publication. The publish (true: stored) and delete steps are handed in, so a test feeds a
/// fake context and the plugin feeds the host's storage calls.
///
/// Thread-safe: actions run on pool threads, and a call that holds a family slot counts its own answer. A count adds to
/// its total under the lock and writes nothing under it: the thread that finds no publisher takes the role and writes the
/// keys whose total differs from the published one, in key order (the order of `kHeartbeatKeys`), with no lock held; a
/// count made meanwhile finds the role taken and returns, and the publisher reads the totals again before it gives the
/// role up, so that count is written by the pass that is running. A host write that blocks therefore holds back the
/// publishing thread alone, not the other counts. `bind` and `unbind` wait for a write in flight, so none reaches the
/// host after `unbind` returns.
class Heartbeat {
public:
    using SetFn = std::function<bool(const char* key, const std::string& value)>;
    using DeleteFn = std::function<void(const char* key)>;

    void bind(SetFn set, const DeleteFn& remove) noexcept {
        try {
            std::unique_lock<std::mutex> lock(mutex_);
            idle_.wait(lock, [this] { return !publishing_; });
            totals_.fill(0);
            published_.fill(0);
            set_ = std::move(set);
            if (remove)
                for (const char* key : kHeartbeatKeys)
                    remove(key);
        } catch (...) { // NOLINT(bugprone-empty-catch): a counter that cannot be kept is not worth a failed init
        }
    }

    void unbind() noexcept {
        try {
            std::unique_lock<std::mutex> lock(mutex_);
            idle_.wait(lock, [this] { return !publishing_; });
            set_ = nullptr;
        } catch (...) { // NOLINT(bugprone-empty-catch)
        }
    }

    void count(Outcome outcome) noexcept {
        try {
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                ++totals_[static_cast<std::size_t>(outcome)];
                if (publishing_)
                    return; // the publisher reads the totals again before it gives the role up
                publishing_ = true;
            }
            publish();
        } catch (...) { // NOLINT(bugprone-empty-catch)
        }
    }

    /// Counts a trailer's answer; nothing for a pair `outcome_of` does not name.
    void count_answer(std::string_view status, std::string_view reason, bool complete) noexcept {
        if (const auto outcome = outcome_of(status, reason, complete))
            count(*outcome);
    }

    [[nodiscard]] std::uint64_t total(Outcome outcome) const {
        const std::lock_guard<std::mutex> lock(mutex_);
        return totals_[static_cast<std::size_t>(outcome)];
    }

private:
    /// Called by the thread that took the publisher role (`publishing_` is true). Gives the role up, and wakes `bind` and
    /// `unbind`, whatever ends the loop.
    void publish() noexcept {
        const auto give_up = [this] {
            const std::lock_guard<std::mutex> lock(mutex_);
            publishing_ = false;
            idle_.notify_all();
        };
        try {
            for (;;) {
                std::array<std::uint64_t, kOutcomeCount> totals;
                SetFn set;
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    totals = totals_;
                    set = set_;
                }
                for (std::size_t i = 0; set && i < kOutcomeCount; ++i)
                    if (totals[i] != published_[i] && set(kHeartbeatKeys[i], std::to_string(totals[i])))
                        published_[i] = totals[i];
                const std::lock_guard<std::mutex> lock(mutex_);
                if (!set || totals_ == totals) { // nothing was counted while the keys were written
                    publishing_ = false;
                    idle_.notify_all();
                    return;
                }
            }
        } catch (...) { // NOLINT(bugprone-empty-catch): a counter that cannot be published goes out with the next count
            give_up();
        }
    }

    mutable std::mutex mutex_;
    std::condition_variable idle_; ///< `publishing_` turned false
    bool publishing_{false};       ///< a thread holds the publisher role; `published_` is its alone
    std::array<std::uint64_t, kOutcomeCount> totals_{};
    std::array<std::uint64_t, kOutcomeCount> published_{};
    SetFn set_;
};

} // namespace yuzu::certificates_governor
