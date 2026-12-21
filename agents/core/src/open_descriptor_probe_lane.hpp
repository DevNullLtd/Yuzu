#pragma once

/**
 * open_descriptor_probe_lane.hpp -- one probe thread for the queries on a duplicated File handle.
 * A query on a file opened for synchronous I/O waits for as long as another thread's operation on
 * it does, and cannot be cancelled. Internal to agent-core; std only, so it is tested on every
 * host.
 *
 * The job owns what it queries. It is a local of the lane thread, destroyed there after its last
 * use and before its answer is posted, so nothing is released under a running query and no other
 * thread releases it: releasing can block too. The lane makes a job only once a thread can take it,
 * so the caller never holds what a job owns. The thread is detached and never joined, holds its own
 * state, logs nothing and touches no object with static storage.
 *
 * A probe with no answer inside its stall wait retires its thread: its probe is listed as stuck,
 * and the thread is counted as parked until its job is destroyed. The probe is unlisted when its
 * query returns, before the job is destroyed; a retire that lands while the job is being destroyed
 * lists it until that destruction ends. The thread ends by itself and posts nothing; the next ask
 * starts another. The parked count is capped, so a lane never gathers stuck threads without limit.
 *
 * A duplicate is itself a handle, of the process that reads. A job names its own in the registry
 * (HeldProbeHandle), and every lane of that registry reads it as stuck while it is named, so no
 * listing duplicates or queries a duplicate a probe holds, parked or running. The name outlives the
 * close of the duplicate, and the lane ends its parked mark before the close starts, so a duplicate
 * is compared only while it is open.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <iterator>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace yuzu::agent::detail {

/// What names the handle one probe asks about.
struct ProbeKey {
    std::uint32_t pid{0};     ///< the process that holds the handle
    std::uint64_t created{0}; ///< that process's creation stamp
    std::uint64_t value{0};   ///< the handle value in that process
};

/// Whether two keys name one stuck handle: the same handle of the same process, the creation stamp
/// telling a reused pid apart. A second handle of the same object is not known by its key: it is
/// found by comparing the duplicate made of it with the parked ones (ProbeRegistry::same_as_parked).
constexpr bool same_stuck_handle(const ProbeKey& a, const ProbeKey& b) noexcept {
    return a.pid == b.pid && a.created == b.created && a.value == b.value;
}

enum class ProbeMiss {
    stalled, ///< no answer inside the stall wait
    no_lane, ///< no thread could take a job (the parked cap, or none starts), so none was made
    no_job   ///< the factory answered nothing
};

/// Starts a thread that runs `body` and is never joined. Throws when the OS cannot start one.
using ProbeThreadStart = std::function<void(std::function<void()> body)>;

inline void start_detached_probe_thread(std::function<void()> body) {
    std::thread(std::move(body)).detach();
}

/// One duplicate some job holds, by its handle value in the process that reads. `ticket` is never
/// reused, so a mark made late cannot land on another duplicate that got the value afterwards.
struct HeldEntry {
    std::uint32_t pid{0};
    std::uint64_t value{0};
    std::uint64_t ticket{0};
    bool parked{false};  ///< the job that holds it was retired and the duplicate is still open
    bool closing{false}; ///< its job is being destroyed: the duplicate is closed from now on
};

/// The parked threads of every lane given it, their stuck probes, and how many lane threads exist.
/// Each lane and each lane thread holds a reference, so it outlives a parked thread.
class ProbeRegistry {
public:
    /// One ask's place among the parked threads, held until the ask ends: after a retire counted
    /// its thread, so the place is never free while the thread is uncounted.
    class Admission {
    public:
        explicit Admission(ProbeRegistry& registry) noexcept : registry_(registry) {}
        Admission(const Admission&) = delete;
        Admission& operator=(const Admission&) = delete;
        ~Admission() {
            const std::lock_guard lock{registry_.mutex_};
            --registry_.asking_;
        }

    private:
        ProbeRegistry& registry_;
    };

    /// The retired threads whose job is not destroyed yet: what the cap counts.
    [[nodiscard]] std::size_t parked() const {
        const std::lock_guard lock{mutex_};
        return parked_;
    }
    /// One reservation across every lane of this registry: the parked threads and the asks in
    /// flight, each of which may park, together stay under `max`. Empty at the cap.
    [[nodiscard]] std::optional<Admission> admit(std::size_t max) {
        {
            const std::lock_guard lock{mutex_};
            if (parked_ + asking_ >= max)
                return std::nullopt;
            ++asking_;
        }
        return std::optional<Admission>{std::in_place, *this};
    }
    /// Whether a listed probe is of the handle `key` names, or `key` is a handle some job holds
    /// (the same pid and value, until its close returned). A probe is unlisted before its job
    /// releases what it holds, unless the retire lands during that release: it then stays listed
    /// until the job is destroyed.
    [[nodiscard]] bool stuck(const ProbeKey& key) const {
        const std::lock_guard lock{mutex_};
        return std::ranges::any_of(
                   listed_,
                   [&key](const ProbeKey& entry) { return same_stuck_handle(entry, key); }) ||
               std::ranges::any_of(held_, [&key](const HeldEntry& entry) {
                   return entry.pid == key.pid && entry.value == key.value;
               });
    }
    /// Whether the open duplicate `duplicate` is of the same object as one a retired job still
    /// holds open: `same_object` (nothrow, `bool(void*, void*)`) is asked of it and each such
    /// duplicate, under the registry lock, which a close waits for (HeldProbeHandle), so only an
    /// open one is compared. A running job's duplicate is never compared, and neither is the one
    /// with `own_value`.
    template <class Same>
    [[nodiscard]] bool same_as_parked(void* duplicate, std::uint64_t own_value,
                                      Same&& same_object) const {
        static_assert(std::is_nothrow_invocable_r_v<bool, Same&, void*, void*>,
                      "a throw under the registry lock would leave it taken");
        const std::lock_guard lock{mutex_};
        return std::ranges::any_of(held_, [&](const HeldEntry& entry) {
            return entry.parked && entry.value != own_value &&
                   same_object(duplicate,
                               reinterpret_cast<void*>(static_cast<std::uintptr_t>(entry.value)));
        });
    }
    /// The job with `ticket` starts to release its duplicate: its parked mark ends, and a retire
    /// that lands later marks nothing. A comparison under way has finished by the time this returns.
    void closing(std::uint64_t ticket) noexcept {
        const std::lock_guard lock{mutex_};
        for (HeldEntry& entry : held_)
            if (entry.ticket == ticket) {
                entry.closing = true;
                entry.parked = false;
            }
    }
    /// Names `node`'s one entry as held and gives it a ticket. The node exists beforehand, so this
    /// never allocates.
    std::list<HeldEntry>::iterator hold(std::list<HeldEntry>& node) noexcept {
        const std::lock_guard lock{mutex_};
        node.front().ticket = ++last_ticket_;
        held_.splice(held_.end(), node);
        return std::prev(held_.end());
    }
    void forget(std::list<HeldEntry>::iterator entry) noexcept {
        const std::lock_guard lock{mutex_};
        held_.erase(entry);
    }
    /// Waits until at most `at_most` lane threads exist or `until` passes; returns how many do.
    [[nodiscard]] std::size_t wait_until_at_most(std::chrono::steady_clock::time_point until,
                                                 std::size_t at_most) const {
        std::unique_lock lock{mutex_};
        changed_.wait_until(lock, until, [this, at_most] { return threads_ <= at_most; });
        return threads_;
    }
    /// Waits until no lane thread exists or `until` passes; returns how many still do.
    [[nodiscard]] std::size_t wait_idle(std::chrono::steady_clock::time_point until) const {
        return wait_until_at_most(until, 0);
    }
    void thread_started() {
        const std::lock_guard lock{mutex_};
        ++threads_;
    }
    void thread_ended() noexcept {
        const std::lock_guard lock{mutex_};
        --threads_;
        changed_.notify_all();
    }
    /// Counts one parked thread, lists `node`'s one entry, and marks the duplicate with `ticket`
    /// (0: none) as parked. The node exists beforehand, so parking never allocates.
    std::list<ProbeKey>::iterator park(std::list<ProbeKey>& node, std::uint64_t ticket) noexcept {
        const std::lock_guard lock{mutex_};
        ++parked_;
        listed_.splice(listed_.end(), node);
        if (ticket != 0)
            for (HeldEntry& entry : held_)
                if (entry.ticket == ticket && !entry.closing)
                    entry.parked = true;
        return std::prev(listed_.end());
    }
    void unlist(std::list<ProbeKey>::iterator entry) noexcept {
        const std::lock_guard lock{mutex_};
        listed_.erase(entry);
    }
    /// Takes one parked thread out of the count.
    void unpark() noexcept {
        const std::lock_guard lock{mutex_};
        --parked_;
    }

private:
    mutable std::mutex mutex_;
    mutable std::condition_variable changed_;
    std::list<ProbeKey> listed_;
    std::list<HeldEntry> held_;
    std::size_t parked_{0};
    std::size_t asking_{0}; ///< the asks that hold an Admission
    std::size_t threads_{0};
    std::uint64_t last_ticket_{0};
};

/// The name of one duplicate a job holds, for as long as this lives. Built before the duplicate is
/// made, so naming it never allocates. Its owner destroys it after the duplicate is closed: the
/// value stays named while the close runs, which can block, so a listing never duplicates a handle
/// about to close. A value the OS reuses is skipped only until this is destroyed, just after.
class HeldProbeHandle {
public:
    explicit HeldProbeHandle(std::shared_ptr<ProbeRegistry> registry)
        : registry_(std::move(registry)) {}
    HeldProbeHandle(const HeldProbeHandle&) = delete;
    HeldProbeHandle& operator=(const HeldProbeHandle&) = delete;
    ~HeldProbeHandle() {
        if (entry_)
            registry_->forget(*entry_);
    }
    /// Once: `value` is the handle value in the process `pid`, the one that holds the duplicate.
    void hold(std::uint32_t pid, std::uint64_t value) noexcept {
        node_.front() = {.pid = pid, .value = value};
        entry_ = registry_->hold(node_);
    }
    /// The entry's ticket, 0 before `hold`. Fixed when the entry is made, so it is read unlocked.
    [[nodiscard]] std::uint64_t ticket() const noexcept { return entry_ ? (*entry_)->ticket : 0; }
    /// ProbeRegistry::same_as_parked for `duplicate`, the duplicate this holds the name of: the
    /// value is fixed when the entry is made, so it is read unlocked.
    template <class Same>
    [[nodiscard]] bool same_as_parked(void* duplicate, Same&& same_object) const {
        return registry_->same_as_parked(duplicate, entry_ ? (*entry_)->value : 0,
                                         std::forward<Same>(same_object));
    }

private:
    const std::shared_ptr<ProbeRegistry> registry_;
    std::list<HeldEntry> node_ = std::list<HeldEntry>(1);
    std::optional<std::list<HeldEntry>::iterator> entry_;
};

/// One lane thread counted in its registry for as long as this lives.
struct ProbeThreadCount {
    explicit ProbeThreadCount(std::shared_ptr<ProbeRegistry> r) : registry(std::move(r)) {
        registry->thread_started();
    }
    ProbeThreadCount(const ProbeThreadCount&) = delete;
    ProbeThreadCount& operator=(const ProbeThreadCount&) = delete;
    ~ProbeThreadCount() { registry->thread_ended(); }

    const std::shared_ptr<ProbeRegistry> registry;
};

/// One job at a time, from one caller thread. `Job::run(const std::atomic<bool>& retired) noexcept`
/// answers, `Job::held_ticket() const noexcept` is the ticket of the duplicate it holds (0: none),
/// read once the factory has run; its destructor releases what the job owns. The thread starts at the
/// first ask and ends when the lane is destroyed. `run` reads `retired` before its first query and
/// between the others, and stops once it is set. An ask takes an Admission from the registry before
/// any job is made, so the parked threads of every lane on it stay at or under the cap together.
template <class Job> class ProbeLane {
public:
    using Answer = std::invoke_result_t<decltype(&Job::run), Job&, const std::atomic<bool>&>;
    static_assert(std::is_nothrow_move_constructible_v<Job> &&
                      std::is_nothrow_move_constructible_v<Answer>,
                  "a throw on the detached thread ends the process");

    ProbeLane(std::shared_ptr<ProbeRegistry> registry, std::size_t max_parked,
              ProbeThreadStart start = start_detached_probe_thread)
        : registry_(std::move(registry)), max_parked_(max_parked), start_(std::move(start)) {}
    ProbeLane(const ProbeLane&) = delete;
    ProbeLane& operator=(const ProbeLane&) = delete;

    ~ProbeLane() {
        if (!state_)
            return;
        const std::lock_guard lock{state_->mutex};
        state_->stop = true;
        state_->wake.notify_all();
    }

    /// Whether to skip `key` as stuck. Never waits and starts no thread.
    [[nodiscard]] bool stuck(const ProbeKey& key) const { return registry_->stuck(key); }

    /// Runs the job `make` answers on the lane thread. `make` is called only once a thread can take
    /// that job, so the job's thread is the one that releases what it owns; it returns
    /// `std::optional<Job>` and does not throw.
    template <class Make>
    std::expected<Answer, ProbeMiss> ask(const ProbeKey& key, std::chrono::milliseconds stall,
                                         Make&& make) {
        static_assert(std::is_nothrow_invocable_r_v<std::optional<Job>, Make&>,
                      "a throw would release a half-made job on this thread");
        const auto admission = registry_->admit(max_parked_); // held until this ask ends
        if (!admission || (!state_ && !start()))
            return std::unexpected(ProbeMiss::no_lane);
        const std::shared_ptr<State> state = state_; // held past a retire
        std::unique_lock lock{state->mutex};         // before the job: nothing may fail after it
        std::optional<Job> made = make();
        if (!made)
            return std::unexpected(ProbeMiss::no_job);
        const std::uint64_t held = made->held_ticket();
        state->job.emplace(std::move(*made));
        state->wake.notify_all();
        // An answer that is there when the wait ends is taken, however late.
        if (!state->wake.wait_for(lock, stall, [&state] { return state->answer.has_value(); })) {
            retire(*state, key, held);
            return std::unexpected(ProbeMiss::stalled);
        }
        return *std::exchange(state->answer, std::nullopt);
    }

private:
    /// Shared by the lane and its thread, so either may outlive the other.
    struct State {
        std::mutex mutex;
        std::condition_variable wake;
        std::optional<Job> job;       ///< handed over, not yet taken
        std::optional<Answer> answer; ///< posted, not yet read
        std::atomic<bool> retired{false};
        bool stop{false};
        std::list<ProbeKey> node = std::list<ProbeKey>(1); ///< moved to the registry at a retire
        std::optional<std::list<ProbeKey>::iterator> listed; ///< its probe, while it is listed
    };

    /// The whole stall policy, under the lane's mutex: the thread is left to end by itself.
    void retire(State& state, const ProbeKey& key, std::uint64_t held) noexcept {
        state.retired = true;
        state.node.front() = key;
        state.listed = registry_->park(state.node, held);
        state_ = nullptr;
    }

    static void unlist(State& state, ProbeRegistry& registry) noexcept {
        const std::lock_guard lock{state.mutex};
        if (state.listed)
            registry.unlist(*std::exchange(state.listed, std::nullopt));
    }
    /// Declared after a job, so it runs before the job releases what it holds: the probe is
    /// unlisted and its duplicate's parked mark ends, so none is compared once the close may start.
    struct UnlistFirst {
        State& state;
        ProbeRegistry& registry;
        const std::optional<Job>& job;
        ~UnlistFirst() {
            unlist(state, registry);
            if (job)
                registry.closing(job->held_ticket());
        }
    };
    /// Declared before every job, so it runs after the last one is destroyed: a retired thread stays
    /// counted until then. A retire may land while a job is being destroyed, so it unlists too.
    struct UnparkLast {
        State& state;
        ProbeRegistry& registry;
        ~UnparkLast() {
            if (!state.retired)
                return;
            unlist(state, registry);
            registry.unpark();
        }
    };

    static void serve(State& state, ProbeRegistry& registry) {
        const UnparkLast unpark_last{state, registry};
        for (;;) {
            std::optional<Answer> answer;
            { // the job ends with this block, on this thread, before its answer is posted
                std::optional<Job> job;
                const UnlistFirst unlist_first{state, registry, job};
                {
                    std::unique_lock lock{state.mutex};
                    state.wake.wait(lock, [&state] { return state.stop || state.job; });
                    if (!state.job)
                        return;
                    job.emplace(std::move(*state.job));
                    state.job = std::nullopt;
                }
                answer.emplace(job->run(state.retired));
            }
            const std::lock_guard lock{state.mutex};
            if (state.retired)
                return;
            state.answer = std::move(answer);
            state.wake.notify_all();
        }
    }

    bool start() noexcept {
        try {
            auto state = std::make_shared<State>();
            auto count = std::make_shared<ProbeThreadCount>(registry_);
            start_([state, count] { serve(*state, *count->registry); });
            state_ = std::move(state);
            return true;
        } catch (...) {
            return false;
        }
    }

    std::shared_ptr<ProbeRegistry> registry_;
    std::size_t max_parked_;
    ProbeThreadStart start_;
    std::shared_ptr<State> state_;
};

} // namespace yuzu::agent::detail
