#pragma once

/// @file guardian_resend_tail.hpp
/// The agent's memory copy of the Guardian reports it has sent, and the one thread that sends them
/// again (#11101, design doc section 7.3). The gateway answers a report it has settled with a
/// `__guard__` `ack` command naming it by `ref`; `hold` and `replay` are the gateway's custody
/// signals. "Settled" includes a report the server refused for good: an ack never means "stored".
///
/// TWO LAYERS. `GuardianResendTail` is pure and unsynchronised: the clock reading and the random
/// draw are passed in, and it does no I/O. `GuardianResender` owns one tail, its mutex and the one
/// joined thread. The mutex is never held across a write. A caller may hold the stream write mutex
/// when it calls keep(); nothing here takes that mutex while holding this one.
///
/// WHAT RELEASES A COPY: an ack naming it, the size cap, the resend cap (observations and
/// superseded verdicts only), or its age: a copy first
/// kept more than 7 days ago is never sent again by any path and is dropped (the server's retention
/// may already have removed the report, and a resend would store it as new). A `done` releases
/// nothing. The copy is memory only, so a restart or a clean stop loses it.
///
/// UNPROMPTED RESENDS NEED AN ACK. A reconnect resends the copy only once an ack has been received
/// at any time since the agent process started (it stays set across reconnects); THE 15 MINUTE
/// RESEND, the resend cap and the size-cap loss counter need one on the current connection. A
/// `replay` is always honoured. So an agent that gets no acks (a directly connected one) resends
/// only when a gateway asks.

#include <atomic>
#include <sha256.hpp> // agents/shared
#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <iterator>
#include <list>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace yuzu::agent {

namespace guardian_resend {

// The bounds the gateway counts on (yuzu_gw_guardian_constants; its test writes the same numbers).
inline constexpr std::size_t kTailEntries = 384;
inline constexpr std::size_t kTailBytes = 786'432;
inline constexpr std::size_t kMaxPayloadBytes = 131'072;
/// Counted per entry on top of the payload, for the frame around it (with `output` = "ack1", as the
/// gateway measures it).
inline constexpr std::size_t kFrameOverheadBytes = 172;
inline constexpr std::size_t kRefBytes = 16;
inline constexpr std::size_t kMaxAckRefs = 256;

inline constexpr std::chrono::seconds kReplayFloor{30};
inline constexpr std::chrono::milliseconds kReplayStagger{10'000};
inline constexpr std::chrono::milliseconds kReconnectStagger{30'000};
/// Between two resent reports: 100 a second.
inline constexpr std::chrono::milliseconds kPace{10};
inline constexpr std::chrono::seconds kRetryAge{900};
inline constexpr std::chrono::milliseconds kRetryJitter{90'000};
/// A report sent again this many times while acks were arriving is counted. An observation or a
/// superseded verdict is then dropped instead of sent again. A rule's latest held verdict and a fix
/// result are never dropped for the count.
inline constexpr std::uint32_t kResendCap = 8;
/// A copy first kept longer ago than this is dropped, never sent again.
inline constexpr std::chrono::hours kMaxAge{7 * 24};

/// `CommandResponse.output` of a report frame the agent keeps: "send me an ack for it".
inline constexpr char kAckOptIn[] = "ack1";

/// The report's name in an ack: the first 16 bytes of the SHA-256 of the report's payload bytes.
[[nodiscard]] inline std::string report_ref(std::string_view payload) {
    ::yuzu::shared::Sha256 sha;
    sha.update(payload.data(), payload.size());
    const auto digest = sha.raw_digest();
    return std::string(reinterpret_cast<const char*>(digest.data()), kRefBytes);
}

enum class ReportClass : std::uint8_t { Observation, Verdict, FixResult };

struct ReportInfo {
    ReportClass cls{ReportClass::Verdict};
    std::string slot; ///< verdicts only: rule and family, to find a superseded one
};

/// What a wire event is to the copy. nullopt for a lifecycle report, which is not kept: the
/// lifecycle journal replays those itself. A template so this header needs no protobuf.
template <typename Event>
[[nodiscard]] std::optional<ReportInfo> classify_report(const Event& ev) {
    const auto& type = ev.event_type(); // a binding, so an event_type() by value stays alive
    if (type == "guard.armed" || type == "guard.disarmed" || type == "guard.errored")
        return std::nullopt;
    if (ev.rule_id() == "__observation__")
        return ReportInfo{ReportClass::Observation, {}};
    if (type == "drift.remediated" || type == "remediation.failed")
        return ReportInfo{ReportClass::FixResult, ev.rule_id()};
    const bool health = type == "guard.healthy" || type == "guard.unhealthy";
    return ReportInfo{ReportClass::Verdict, ev.rule_id() + (health ? "\x1fh" : "\x1fv")};
}

// The frames the resend paths write. Templates so this header needs no protobuf.

/// A report the copy holds, written again: the same frame the first send built, asking for an ack.
template <typename Response> [[nodiscard]] Response make_resend_frame(const std::string& payload) {
    Response resp;
    resp.set_plugin("__guard__");
    resp.set_action("event");
    resp.set_status(Response::SUCCESS);
    resp.set_payload(payload);
    resp.set_output(kAckOptIn);
    return resp;
}

/// The one reply to a custody signal (`held`, `busy`, `done`). The caller sets the command id.
template <typename Response>
void fill_signal_reply(Response& resp, const std::string& action, const char* output) {
    resp.set_plugin("__guard__");
    resp.set_action(action);
    resp.set_status(Response::SUCCESS);
    resp.set_output(output);
}

/// The `done` the resender thread writes after the last report of a replay round.
template <typename Response>
[[nodiscard]] Response make_done_frame(const std::string& command_id, std::int64_t sent_at_ms) {
    Response resp;
    resp.set_command_id(command_id);
    fill_signal_reply(resp, "replay", "done");
    resp.mutable_sent_at()->set_millis_epoch(sent_at_ms);
    return resp;
}

} // namespace guardian_resend

struct GuardianResendStats {
    std::uint64_t evicted{0}; ///< cumulative: lost to the size or age cap (or too large to copy)
    std::uint64_t capped{0};  ///< cumulative: reports that reached kResendCap, dropped or not
    std::uint64_t unacked{0}; ///< current entries held
};

class GuardianResendTail {
public:
    using Clock = std::chrono::steady_clock;
    /// A uniform draw in [0, bound].
    using Rng = std::function<std::uint64_t(std::uint64_t)>;
    /// The wall clock, read only for the age cap: a steady clock need not count suspend.
    using Wall = std::function<std::chrono::system_clock::time_point()>;

    struct Step {
        enum class Kind { Idle, Send, Done };
        Kind kind{Kind::Idle};
        std::string ref;
        std::string payload;
        std::string command_id; ///< Done: the replay command's id
        std::uint64_t round{0}; ///< 0: a timer resend
    };

    explicit GuardianResendTail(Rng rng,
                                Wall wall = [] { return std::chrono::system_clock::now(); })
        : rng_(std::move(rng)), wall_(std::move(wall)) {}

    /// Keep a copy of a report about to be written. False when it is not held.
    bool keep(std::string_view payload, guardian_resend::ReportInfo info, Clock::time_point now) {
        namespace gr = guardian_resend;
        if (payload.size() > gr::kMaxPayloadBytes) {
            count_loss();
            return false;
        }
        std::string ref = gr::report_ref(payload);
        if (const auto it = index_.find(ref); it != index_.end()) {
            stamp(*it->second, now); // the same bytes are the same report: its age is not reset
            return true;
        }
        Entry entry{ref, std::string(payload), std::move(info), ++seq_};
        entry.first_kept = now;
        entry.first_wall = wall_();
        stamp(entry, now);
        entries_.push_back(std::move(entry));
        try {
            index_.emplace(ref, std::prev(entries_.end()));
        } catch (...) {
            entries_.pop_back(); // never an entry the index does not know
            throw;
        }
        bytes_ += payload.size() + gr::kFrameOverheadBytes;
        while (!entries_.empty() &&
               (entries_.size() > gr::kTailEntries || bytes_ > gr::kTailBytes))
            evict_one();
        return index_.contains(ref);
    }

    /// The payload of an `ack` command. Ignored whole when it is not 1 to 256 refs.
    bool ack(std::string_view refs) {
        namespace gr = guardian_resend;
        if (refs.empty() || refs.size() % gr::kRefBytes != 0 ||
            refs.size() > gr::kRefBytes * gr::kMaxAckRefs)
            return false;
        acks_seen_ = true;
        ack_ever_ = true;
        ++acks_total_;
        for (std::size_t at = 0; at < refs.size(); at += gr::kRefBytes) {
            if (const auto it = index_.find(std::string(refs.substr(at, gr::kRefBytes)));
                it != index_.end())
                erase(it->second);
        }
        return true;
    }

    void hold() noexcept { held_ = true; }

    /// A `replay`. False: inside the replay floor, answer `busy`.
    bool replay(std::string command_id, Clock::time_point now) {
        namespace gr = guardian_resend;
        if (last_replay_ && now - *last_replay_ < gr::kReplayFloor)
            return false;
        Round r;
        r.replay = true;
        r.command_id = std::move(command_id);
        r.next_at = now + draw(gr::kReplayStagger);
        r.id = ++round_ids_;
        round_ = std::move(r);
        reconnect_.reset(); // the replay sends everything
        held_ = false;      // a `hold` that arrives during the round stays set
        last_replay_ = now;
        return true;
    }

    /// A new stream is up. If any ack has ever been received, what is held now is resent on it,
    /// after the reconnect start delay.
    void connected(Clock::time_point now) {
        disconnected();
        held_ = false;
        if (ack_ever_)
            reconnect_ = Reconnect{now + draw(guardian_resend::kReconnectStagger), seq_};
    }

    void disconnected() noexcept {
        acks_seen_ = false;
        round_.reset();
        reconnect_.reset();
    }

    /// What to do at `now`. After a Send, report the write with sent().
    Step next(Clock::time_point now) {
        drop_expired(now); // before any path can pick one
        if (!round_ && reconnect_) {
            Round r;
            r.next_at = reconnect_->at;
            r.boundary = reconnect_->boundary;
            r.id = ++round_ids_;
            round_ = std::move(r);
            reconnect_.reset();
        }
        if (round_)
            return next_in_round(now);
        if (!acks_seen_ || held_ || now < timer_next_)
            return {};
        for (auto it = entries_.begin(); it != entries_.end();) {
            const auto cur = it++;
            if (cur->due > now || drop_if_capped(cur))
                continue;
            return Step{Step::Kind::Send, cur->ref, cur->payload, {}, 0};
        }
        return {};
    }

    void sent(const Step& step, bool ok, Clock::time_point now) {
        const bool current_round = round_ && step.round == round_->id;
        const auto it = index_.find(step.ref);
        if (!ok) {
            if (current_round)
                round_.reset(); // the stream is ending: no `done`
            if (it != index_.end())
                it->second->due = now + guardian_resend::kRetryAge;
            return;
        }
        if (it != index_.end()) {
            // Counted against the cap only when an ack arrived since it was last sent.
            if (acks_total_ > it->second->acks_mark)
                ++it->second->resends;
            stamp(*it->second, now);
        }
        if (current_round)
            round_->next_at = now + guardian_resend::kPace;
        timer_next_ = now + guardian_resend::kPace;
    }

    /// When next() may next have work; nullopt until something else happens.
    [[nodiscard]] std::optional<Clock::time_point> next_wake() const {
        if (round_)
            return round_->next_at;
        if (reconnect_)
            return reconnect_->at;
        if (!acks_seen_ || held_ || entries_.empty())
            return std::nullopt;
        auto due = Clock::time_point::max();
        for (const auto& e : entries_)
            due = std::min(due, e.due);
        return std::max(due, timer_next_);
    }

    [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }
    [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }
    [[nodiscard]] GuardianResendStats stats() const noexcept {
        return {evicted_, capped_, entries_.size()};
    }

private:
    struct Entry {
        std::string ref;
        std::string payload;
        guardian_resend::ReportInfo info;
        std::uint64_t seq{0};
        Clock::time_point due{};
        Clock::time_point first_kept{};
        std::chrono::system_clock::time_point first_wall{};
        std::uint64_t acks_mark{0};
        std::uint32_t resends{0};
        bool counted_capped{false};
    };
    using Iter = std::list<Entry>::iterator;
    struct Round {
        bool replay{false};
        std::string command_id;
        Clock::time_point next_at{};
        std::uint64_t boundary{~std::uint64_t{0}}; ///< highest seq the round covers
        std::uint64_t id{0};
        bool listed{false};
        std::deque<std::string> refs;
    };
    struct Reconnect {
        Clock::time_point at;
        std::uint64_t boundary;
    };

    Step next_in_round(Clock::time_point now) {
        if (now < round_->next_at)
            return {};
        if (!round_->listed) {
            for (const auto& e : entries_)
                if (e.seq <= round_->boundary)
                    round_->refs.push_back(e.ref);
            round_->listed = true;
        }
        while (!round_->refs.empty()) {
            const std::string ref = std::move(round_->refs.front());
            round_->refs.pop_front();
            const auto it = index_.find(ref);
            if (it == index_.end() || drop_if_capped(it->second))
                continue; // acked, evicted or dropped since the round was listed
            return Step{Step::Kind::Send, ref, it->second->payload, {}, round_->id};
        }
        Step step;
        if (round_->replay) {
            step.kind = Step::Kind::Done;
            step.command_id = round_->command_id;
        }
        round_.reset();
        return step;
    }

    /// Older than kMaxAge on either clock. Counted once any ack has ever been received, not only
    /// on this stream: an age drop usually follows a long outage, before the new stream's first ack.
    void drop_expired(Clock::time_point now) {
        namespace gr = guardian_resend;
        const auto wall = wall_();
        for (auto it = entries_.begin(); it != entries_.end();) {
            const auto cur = it++;
            if (now - cur->first_kept <= gr::kMaxAge && wall - cur->first_wall <= gr::kMaxAge)
                continue;
            if (ack_ever_)
                ++evicted_;
            erase(cur);
        }
    }

    /// At the resend cap a report is counted once; true when it was also dropped.
    bool drop_if_capped(Iter it) {
        if (!acks_seen_ || it->resends < guardian_resend::kResendCap ||
            acks_total_ <= it->acks_mark)
            return false;
        if (!it->counted_capped) {
            it->counted_capped = true;
            ++capped_;
        }
        if (!droppable_at_cap(it))
            return false;
        erase(it);
        return true;
    }

    /// An observation, or a verdict a later held one of the same rule and family supersedes.
    [[nodiscard]] bool droppable_at_cap(Iter it) {
        using guardian_resend::ReportClass;
        if (it->info.cls == ReportClass::Observation)
            return true;
        if (it->info.cls == ReportClass::FixResult)
            return false;
        return std::any_of(std::next(it), entries_.end(), [&](const Entry& e) {
            return e.info.cls == ReportClass::Verdict && e.info.slot == it->info.slot;
        });
    }

    void stamp(Entry& e, Clock::time_point now) {
        e.due = now + guardian_resend::kRetryAge + draw(guardian_resend::kRetryJitter);
        e.acks_mark = acks_total_;
    }

    [[nodiscard]] std::chrono::milliseconds draw(std::chrono::milliseconds window) {
        const auto bound = static_cast<std::uint64_t>(window.count());
        return std::chrono::milliseconds(std::min(rng_(bound), bound));
    }

    void count_loss() noexcept {
        if (acks_seen_)
            ++evicted_;
    }

    void erase(Iter it) {
        bytes_ -= it->payload.size() + guardian_resend::kFrameOverheadBytes;
        index_.erase(it->ref);
        entries_.erase(it);
    }

    /// DEX observations first, then a verdict a later one of the same rule supersedes, then any
    /// other verdict, and fix results last (the oldest of the rule that has most of them).
    void evict_one() {
        using guardian_resend::ReportClass;
        if (entries_.empty())
            return;
        auto victim = std::find_if(entries_.begin(), entries_.end(), [](const Entry& e) {
            return e.info.cls == ReportClass::Observation;
        });
        if (victim == entries_.end()) {
            std::unordered_set<std::string_view> later;
            for (auto it = entries_.end(); it != entries_.begin();) {
                --it;
                if (it->info.cls == ReportClass::Verdict && !later.insert(it->info.slot).second)
                    victim = it; // walking back, so the last assignment is the oldest
            }
        }
        if (victim == entries_.end())
            victim = std::find_if(entries_.begin(), entries_.end(), [](const Entry& e) {
                return e.info.cls == ReportClass::Verdict;
            });
        if (victim == entries_.end()) {
            std::unordered_map<std::string_view, std::size_t> per_rule;
            std::size_t most = 0;
            for (const auto& e : entries_)
                most = std::max(most, ++per_rule[e.info.slot]);
            victim = std::find_if(entries_.begin(), entries_.end(),
                                  [&](const Entry& e) { return per_rule[e.info.slot] == most; });
        }
        count_loss();
        erase(victim);
    }

    Rng rng_;
    Wall wall_;
    std::list<Entry> entries_; ///< in the order first sent
    std::unordered_map<std::string, Iter> index_;
    std::size_t bytes_{0};
    std::uint64_t seq_{0};
    std::uint64_t round_ids_{0};
    std::uint64_t acks_total_{0};
    bool acks_seen_{false}; ///< on the current connection
    bool ack_ever_{false};  ///< since the process started
    bool held_{false};
    std::optional<Round> round_;
    std::optional<Reconnect> reconnect_;
    std::optional<Clock::time_point> last_replay_;
    Clock::time_point timer_next_{};
    std::uint64_t evicted_{0};
    std::uint64_t capped_{0};
};

/// The tail, its mutex and the one resender thread. Every method is safe from any thread.
/// Never takes a GuardianEngine lock.
class GuardianResender {
public:
    /// `stream` names the stream the frame was chosen for: ask on_stream() under the lock that
    /// publishes the sink, and write nothing when it says no.
    using Write = std::function<bool(const std::string& payload, std::uint64_t stream)>;
    using Done = std::function<bool(const std::string& command_id, std::uint64_t stream)>;

    struct SignalReply {
        bool handled{false};
        const char* reply{nullptr}; ///< nullptr: send nothing now
    };

    explicit GuardianResender(GuardianResendTail::Rng rng = random_draw()) : tail_(std::move(rng)) {}
    ~GuardianResender() { stop(); }
    GuardianResender(const GuardianResender&) = delete;
    GuardianResender& operator=(const GuardianResender&) = delete;

    /// Start the thread once. Throws if it cannot be created. A no-op after stop().
    void start(Write write, Done done) {
        std::lock_guard lock(tail_mu_);
        if (stop_ || thread_.joinable())
            return;
        write_ = std::move(write);
        done_ = std::move(done);
        thread_ = std::thread([this] { run(); });
        running_ = true;
    }

    /// Terminal: asks the thread to stop (it checks between reports) and joins it.
    void stop() noexcept {
        {
            std::lock_guard lock(tail_mu_);
            stop_ = true;
            running_ = false;
        }
        cv_.notify_all();
        if (thread_.joinable())
            thread_.join();
    }

    /// Call BEFORE writing the report frame. True: the frame is held, so ask for an ack.
    /// Never throws: a copy that cannot be made does not stop the send.
    template <typename Event>
    bool keep(const Event& ev, std::string_view payload) noexcept {
        try {
            auto info = guardian_resend::classify_report(ev);
            if (!info)
                return false;
            bool kept = false;
            {
                std::lock_guard lock(tail_mu_);
                kept = tail_.keep(payload, std::move(*info), Clock::now());
            }
            cv_.notify_all();
            return kept;
        } catch (...) {
            return false;
        }
    }

    /// The `__guard__` custody actions. A passing fault is answered by silence, never a FAILURE.
    /// With no engine nothing can have been sent, so an empty tail answers a replay at once.
    /// With no resender thread nothing would write the round, so a replay is answered `busy`.
    [[nodiscard]] SignalReply on_signal(std::string_view action, const std::string& command_id,
                                        std::string_view payload, bool has_engine) noexcept {
        SignalReply out;
        out.handled = action == "ack" || action == "hold" || action == "replay";
        if (!out.handled)
            return out;
        try {
            {
                std::lock_guard lock(tail_mu_);
                if (action == "ack")
                    tail_.ack(payload);
                else if (action == "hold") {
                    tail_.hold();
                    out.reply = "held";
                } else if (!has_engine && tail_.empty())
                    out.reply = "done";
                else if (!running_ || !tail_.replay(command_id, Clock::now()))
                    out.reply = "busy";
            }
            cv_.notify_all();
        } catch (...) {
            out.reply = nullptr;
        }
        return out;
    }

    void connected() noexcept {
        try {
            {
                std::lock_guard lock(tail_mu_);
                ++stream_;
                tail_.connected(Clock::now());
            }
            cv_.notify_all();
        } catch (...) {
        }
    }

    void disconnected() noexcept {
        {
            std::lock_guard lock(tail_mu_);
            ++stream_;
            tail_.disconnected();
        }
        cv_.notify_all();
    }

    /// False once connected() or disconnected() ran after the frame was chosen.
    [[nodiscard]] bool on_stream(std::uint64_t stream) const noexcept { return stream_ == stream; }

    /// True once stop() has asked the thread to end, before it is joined.
    [[nodiscard]] bool stop_requested() const {
        std::lock_guard lock(tail_mu_);
        return stop_;
    }

    [[nodiscard]] GuardianResendStats stats() const {
        std::lock_guard lock(tail_mu_);
        return tail_.stats();
    }

private:
    using Clock = GuardianResendTail::Clock;
    using Step = GuardianResendTail::Step;

    static GuardianResendTail::Rng random_draw() {
        return [gen = std::mt19937_64(std::random_device{}())](std::uint64_t bound) mutable {
            return std::uniform_int_distribution<std::uint64_t>(0, bound)(gen);
        };
    }

    void run() noexcept {
        std::unique_lock lock(tail_mu_);
        while (!stop_) {
            try {
                const Step step = tail_.next(Clock::now());
                const std::uint64_t stream = stream_; // taken before any unlock
                if (const auto capped = tail_.stats().capped; capped != capped_logged_) {
                    const auto fresh = capped - capped_logged_;
                    capped_logged_ = capped;
                    lock.unlock(); // never log under tail_mu_: keep() waits on it
                    spdlog::warn("Guardian: {} report(s) sent {} times without an ack; an "
                                 "observation or superseded verdict is dropped, a current verdict "
                                 "or fix result is kept",
                                 fresh, guardian_resend::kResendCap);
                    lock.lock();
                    if (step.kind == Step::Kind::Idle)
                        continue; // a notify may have passed while unlocked: look again
                }
                if (step.kind == Step::Kind::Idle) {
                    if (const auto wake = tail_.next_wake())
                        cv_.wait_for(lock, std::max<Clock::duration>(*wake - Clock::now(),
                                                                     std::chrono::milliseconds(1)));
                    else
                        cv_.wait(lock);
                    continue;
                }
                lock.unlock(); // never held across a write
                bool ok = false;
                try {
                    ok = step.kind == Step::Kind::Send ? write_(step.payload, stream)
                                                      : done_(step.command_id, stream);
                } catch (...) {
                    spdlog::warn("Guardian: writing a resent report or replay reply threw");
                }
                lock.lock();
                // A refusal for a stream that is gone says nothing about the report.
                if (step.kind == Step::Kind::Send && (ok || on_stream(stream)))
                    tail_.sent(step, ok, Clock::now());
            } catch (...) { // an allocation failure: drop the round (no `done`) and wait
                if (lock.owns_lock())
                    lock.unlock();
                spdlog::warn("Guardian: the resender failed; its current round is dropped");
                lock.lock();
                tail_.disconnected();
                cv_.wait_for(lock, std::chrono::seconds(1));
            }
        }
    }

    mutable std::mutex tail_mu_;
    std::condition_variable cv_;
    GuardianResendTail tail_;
    Write write_;
    Done done_;
    std::atomic<std::uint64_t> stream_{0}; ///< written under tail_mu_
    std::uint64_t capped_logged_{0};      ///< resender thread only
    bool stop_{false};
    bool running_{false}; ///< the thread was started and not asked to stop
    std::thread thread_;
};

} // namespace yuzu::agent
