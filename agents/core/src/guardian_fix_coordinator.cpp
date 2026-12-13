#include "guardian_fix_coordinator.hpp"

#include "guardian_io_executor.hpp"
#include "guardian_joined_thread_role.hpp"

#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace yuzu::agent {

namespace {

using TimePoint = std::chrono::steady_clock::time_point;

/// Ceiling on any scheduled wait, so an authored resume or backoff delay near
/// u64 max cannot overflow the time_point arithmetic.
constexpr std::chrono::milliseconds kMaxWait = std::chrono::hours{24 * 365};

struct Completion {
    std::uint64_t job{0};
    FixOutcome outcome;
};

struct Job {
    std::string rule_id;
    std::uint64_t generation{0};
    IoClass cls{IoClass::Registry};
    std::string key;
    GuardDrift drift;
    std::int64_t detected_wall_ns{0};
    TimePoint deadline;
    bool overdue{false};
    bool owes_alert{false}; ///< a would_report signal is waiting for this write's record
};

struct Rule {
    std::uint64_t generation{0};
    std::optional<ResilienceStrategy> strategy;
    ComplianceVerdict last_verdict{ComplianceVerdict::Unknown};
    std::string key;
    std::uint64_t job{0};          ///< the write in flight for this generation, or 0
    bool dirty{false};             ///< drift seen while that write was in flight
    bool waiting{false};           ///< refused admission; recheck when any write finishes
    bool act_on_next_drift{false}; ///< sticky: survives Unknown and a lost pass
    std::optional<TimePoint> wake_at;
    std::optional<TimePoint> last_write;
};

struct Record {
    std::string rule_id;
    std::uint64_t generation{0};
    GuardDrift drift;
    std::int64_t detected_wall_ns{0};
    std::string recheck_key; ///< re-read this key once the record is stored, or empty
};

} // namespace

struct GuardianFixCoordinator::Core : std::enable_shared_from_this<GuardianFixCoordinator::Core> {
    Core(std::shared_ptr<IFixActions> a, std::shared_ptr<IFixPort> p, Config c, Clock k)
        : actions(std::move(a)), port(std::move(p)), cfg(c),
          clock(k ? std::move(k) : Clock{[] { return std::chrono::steady_clock::now(); }}),
          executor(GuardianIoExecutor::Config{.file_quota = 1,
                                              .registry_quota = c.registry_quota,
                                              .service_quota = c.service_quota}) {}

    const std::shared_ptr<IFixActions> actions;
    const std::shared_ptr<IFixPort> port;
    const Config cfg;
    const Clock clock;
    GuardianIoExecutor executor;
    std::atomic<bool> stopping{false};
    std::atomic<bool> enabled{true};
    std::atomic<std::uint64_t> dropped{0};

    // Inbox - the only state shared between threads. `mu` is a leaf.
    mutable std::mutex mu;
    std::condition_variable policy_cv;
    std::condition_variable recheck_cv;
    std::vector<FixSignal> signals;
    std::vector<Completion> completions;
    std::set<std::string> rechecks;
    bool poked{false};
    bool policy_busy{true};
    bool recheck_busy{true};

    // Policy thread only.
    std::map<std::string, Rule> rules;
    std::map<std::uint64_t, Job> jobs;
    std::set<std::pair<IoClass, std::string>> busy_keys;
    std::array<int, kIoClassCount> in_flight{};
    std::deque<Record> pending;
    std::optional<TimePoint> report_retry_at;
    std::uint64_t next_job{0};

    void post_signals(const std::vector<FixSignal>& batch) {
        std::size_t unsent = 0;
        {
            std::lock_guard<std::mutex> lk{mu};
            if (stopping.load())
                unsent = static_cast<std::size_t>(std::count_if(
                    batch.begin(), batch.end(), [](const FixSignal& s) { return s.would_report; }));
            else
                signals.insert(signals.end(), batch.begin(), batch.end());
        }
        if (unsent != 0)
            spdlog::warn("Guardian: {} drift report(s) not sent, the fix path is stopping", unsent);
        policy_cv.notify_one();
    }

    void post_completion(std::uint64_t job, FixOutcome outcome) {
        if (stopping.load())
            return;
        {
            std::lock_guard<std::mutex> lk{mu};
            completions.push_back(Completion{job, std::move(outcome)});
        }
        policy_cv.notify_one();
    }

    void post_recheck(const std::string& key) {
        {
            std::lock_guard<std::mutex> lk{mu};
            rechecks.insert(key);
        }
        recheck_cv.notify_one();
    }

    // ── records ─────────────────────────────────────────────────────────────

    void queue_record(const std::string& rule_id, std::uint64_t generation, GuardDrift drift,
                      std::int64_t detected_wall_ns, std::string recheck_key = {}) {
        // Plain drifts of one rule fold while they wait; result records never do.
        if (!drift.remediation_attempted) {
            for (Record& r : pending) {
                if (r.rule_id == rule_id && r.generation == generation &&
                    !r.drift.remediation_attempted) {
                    drift.collapsed_count += r.drift.collapsed_count + 1;
                    r.drift = std::move(drift);
                    if (!recheck_key.empty())
                        r.recheck_key = std::move(recheck_key);
                    return;
                }
            }
        }
        pending.push_back(Record{rule_id, generation, std::move(drift), detected_wall_ns,
                                 std::move(recheck_key)});
        if (pending.size() > cfg.max_pending_records) {
            // A lost report is an audit gap: say so (first, then every 100th).
            if (dropped.fetch_add(1) % 100 == 0)
                spdlog::warn("Guardian: fix report backlog is full; dropped the oldest record, "
                             "for rule '{}'",
                             yuzu::log_id_token(pending.front().rule_id));
            pending.pop_front();
        }
    }

    void alert_if_due(const FixSignal& s) {
        if (s.would_report)
            queue_record(s.rule_id, s.generation, s.drift, s.detected_wall_ns);
    }

    /// In order; a refusal stops the flush until retry_delay has passed.
    void flush(TimePoint now) {
        if (report_retry_at && now < *report_retry_at)
            return;
        report_retry_at.reset();
        while (!pending.empty()) {
            const Record& r = pending.front();
            bool stored = false;
            try {
                stored = port->report(r.rule_id, r.generation, r.drift, r.detected_wall_ns);
            } catch (...) {}
            if (!stored) {
                report_retry_at = now + cfg.retry_delay;
                return;
            }
            // Only now: the record must be in the outbox before the re-read's verdict.
            const std::string key = std::move(pending.front().recheck_key);
            pending.pop_front();
            if (!key.empty())
                post_recheck(key);
        }
    }

    // ── policy ──────────────────────────────────────────────────────────────

    void prune_stale_rules() {
        for (auto it = rules.begin(); it != rules.end();) {
            if (port->still_current(it->first, it->second.generation))
                ++it;
            else
                it = rules.erase(it); // any write of it is still tracked in `jobs`
        }
    }

    void on_signal(const FixSignal& s) {
        if (!port->still_current(s.rule_id, s.generation))
            return;
        if (!rules.contains(s.rule_id))
            prune_stale_rules();
        Rule& r = rules[s.rule_id];
        if (r.generation != s.generation || !r.strategy) {
            r = Rule{};
            r.generation = s.generation;
            r.strategy.emplace(s.assertion.resilience);
        }
        r.key = s.key;
        if (s.verdict == ComplianceVerdict::Unknown)
            return; // never acts, never changes the previous verdict
        if (s.verdict == ComplianceVerdict::Compliant) {
            r.last_verdict = ComplianceVerdict::Compliant;
            r.act_on_next_drift = false;
            r.waiting = false;
            r.wake_at.reset();
            return;
        }
        const bool act = s.reason == EvalReason::Event ||
                         r.last_verdict != ComplianceVerdict::Drifted || r.act_on_next_drift;
        r.last_verdict = ComplianceVerdict::Drifted;
        if (r.job != 0) {
            r.dirty = true;
            if (s.would_report) {
                const auto it = jobs.find(r.job);
                if (it != jobs.end() && !it->second.overdue)
                    it->second.owes_alert = true;
                else
                    alert_if_due(s);
            }
            return;
        }
        if (!act) {
            alert_if_due(s);
            return;
        }
        try_act(r, s);
    }

    void try_act(Rule& r, const FixSignal& s) {
        const TimePoint now = clock();
        if (!enabled.load()) {
            r.act_on_next_drift = true;
            alert_if_due(s);
            return;
        }
        if (r.last_write && now < *r.last_write + cfg.min_write_spacing) {
            r.wake_at = *r.last_write + cfg.min_write_spacing;
            alert_if_due(s);
            return;
        }
        // Admission is predicted before decide(), so a refusal does not burn an attempt.
        const IoClass cls = s.assertion.kind == AssertionKind::RegistryEquals ? IoClass::Registry
                                                                              : IoClass::Service;
        const int quota = cls == IoClass::Registry ? cfg.registry_quota : cfg.service_quota;
        if (busy_keys.contains({cls, s.key}) || in_flight[io_class_index(cls)] >= quota) {
            r.waiting = true;
            r.act_on_next_drift = true;
            alert_if_due(s);
            return;
        }
        const ResilienceDecision dec = r.strategy->decide(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count()));
        r.act_on_next_drift = false;
        r.waiting = false;
        r.wake_at.reset();
        if (dec.next_wake_ms)
            r.wake_at =
                now + std::chrono::milliseconds{static_cast<std::int64_t>(std::min(
                          *dec.next_wake_ms, static_cast<std::uint64_t>(kMaxWait.count())))};
        if (!dec.remediate) {
            alert_if_due(s);
            return;
        }
        submit(r, s, cls, now);
    }

    void submit(Rule& r, const FixSignal& s, IoClass cls, TimePoint now) {
        const std::uint64_t id = ++next_job;
        jobs.emplace(id, Job{.rule_id = s.rule_id,
                             .generation = s.generation,
                             .cls = cls,
                             .key = s.key,
                             .drift = s.drift,
                             .detected_wall_ns = s.detected_wall_ns,
                             .deadline = now + cfg.write_deadline,
                             .owes_alert = s.would_report});
        busy_keys.insert({cls, s.key});
        ++in_flight[io_class_index(cls)];
        r.job = id;

        bool launched = false;
        try {
            auto self = shared_from_this();
            auto write = [self, rule_id = s.rule_id, generation = s.generation, spec = s.spec,
                          desired = s.assertion]() -> FixOutcome {
                // Re-checked on the worker: a disable, push or stop may have landed since.
                if (self->stopping.load() || !self->enabled.load() ||
                    !self->port->still_current(rule_id, generation))
                    return FixOutcome{};
                return self->actions->apply(spec, desired);
            };
            auto done = [self, id](IoResult<FixOutcome>&& res) {
                self->post_completion(id, res ? std::move(*res)
                                              : FixOutcome{.attempted = true, .success = false});
            };
            launched = executor.submit(cls, s.key, std::move(write), std::move(done)).has_value();
        } catch (...) {
            // Falls through to the rollback: a job left behind would hold its key for good.
        }
        if (launched) {
            r.last_write = now;
            return;
        }
        // Not launched (thread or memory exhaustion): alert now, try again later.
        jobs.erase(id);
        busy_keys.erase({cls, s.key});
        --in_flight[io_class_index(cls)];
        r.job = 0;
        r.wake_at = now + cfg.retry_delay;
        alert_if_due(s);
    }

    void on_completion(const Completion& c) {
        const auto jit = jobs.find(c.job);
        if (jit == jobs.end())
            return;
        Job j = std::move(jit->second);
        jobs.erase(jit);
        busy_keys.erase({j.cls, j.key});
        --in_flight[io_class_index(j.cls)];

        const FixOutcome& out = c.outcome;
        // After any write, or a value found already right, re-read: a write that raises
        // no event would otherwise leave the rule Drifted, and a later drift unfixed.
        bool recheck = out.attempted || out.already_compliant;
        const auto rit = rules.find(j.rule_id);
        if (rit != rules.end() && rit->second.job == c.job) {
            Rule& r = rit->second;
            r.job = 0;
            if (!out.attempted && !out.already_compliant)
                r.act_on_next_drift = true; // skipped on the worker: still owed a write
            if (r.dirty) {
                r.dirty = false;
                r.act_on_next_drift = true;
                recheck = true;
            }
            if (out.target_absent)
                r.wake_at = clock() + cfg.absent_retry;
        }
        const std::string key = recheck ? j.key : std::string{};
        if (out.attempted) {
            GuardDrift rec = j.drift;
            rec.remediation_attempted = true;
            rec.remediation_success = out.success;
            rec.remediation_latency_us = out.latency_us;
            rec.remediation_action = out.action;
            queue_record(j.rule_id, j.generation, std::move(rec), j.detected_wall_ns, key);
        } else if (j.owes_alert) {
            queue_record(j.rule_id, j.generation, std::move(j.drift), j.detected_wall_ns, key);
        } else if (recheck) {
            post_recheck(j.key);
        }
        for (auto& [rule_id, other] : rules) {
            if (other.waiting) {
                other.waiting = false;
                post_recheck(other.key);
            }
        }
    }

    void fire_due(TimePoint now) {
        for (auto& [id, j] : jobs) {
            if (j.overdue || now < j.deadline)
                continue;
            j.overdue = true;
            if (std::exchange(j.owes_alert, false))
                queue_record(j.rule_id, j.generation, j.drift, j.detected_wall_ns);
        }
        for (auto& [rule_id, r] : rules) {
            if (!r.wake_at || now < *r.wake_at)
                continue;
            r.wake_at.reset();
            r.act_on_next_drift = true;
            post_recheck(r.key);
        }
    }

    [[nodiscard]] std::optional<TimePoint> next_due() const {
        std::optional<TimePoint> next;
        const auto consider = [&next](TimePoint t) {
            if (!next || t < *next)
                next = t;
        };
        for (const auto& [id, j] : jobs)
            if (!j.overdue)
                consider(j.deadline);
        for (const auto& [rule_id, r] : rules)
            if (r.wake_at)
                consider(*r.wake_at);
        if (report_retry_at)
            consider(*report_retry_at);
        return next;
    }

    /// After the threads are joined: say what the stop leaves unreported.
    void log_unsent() noexcept {
        try {
            std::size_t signalled = 0;
            {
                std::lock_guard<std::mutex> lk{mu};
                signalled = static_cast<std::size_t>(
                    std::count_if(signals.begin(), signals.end(),
                                  [](const FixSignal& s) { return s.would_report; }));
                signals.clear();
            }
            if (!pending.empty() || !jobs.empty() || signalled != 0)
                spdlog::warn("Guardian: fix path stopped with {} report(s) unsent, {} write(s) "
                             "with no result recorded and {} drift(s) not yet handled",
                             pending.size(), jobs.size(), signalled);
            pending.clear();
            jobs.clear();
        } catch (...) {}
    }

    // ── threads ─────────────────────────────────────────────────────────────

    void run_policy() noexcept {
        const GuardianJoinedThreadRole role_marker; // GuardianEngine::stop() joins this thread
        while (true) {
            std::vector<FixSignal> batch; // vector: constructing one cannot throw
            std::vector<Completion> done;
            try {
                const std::optional<TimePoint> next = next_due();
                std::unique_lock<std::mutex> lk{mu};
                const auto ready = [this] {
                    return stopping.load() || poked || !signals.empty() || !completions.empty();
                };
                policy_busy = false;
                if (next) {
                    const auto wait =
                        std::clamp(std::chrono::ceil<std::chrono::milliseconds>(*next - clock()),
                                   std::chrono::milliseconds{0}, kMaxWait);
                    policy_cv.wait_for(lk, wait, ready);
                } else {
                    policy_cv.wait(lk, ready);
                }
                if (stopping.load())
                    return;
                policy_busy = true;
                poked = false;
                batch.swap(signals);
                done.swap(completions);
            } catch (...) {
                continue;
            }
            // Signals before completions: a drift read while a write was in flight
            // marks the rule dirty instead of starting a second write. Each item is
            // isolated, so one failure does not lose the rest of the batch.
            for (const FixSignal& s : batch) {
                try {
                    on_signal(s);
                } catch (...) {}
            }
            for (const Completion& c : done) {
                try {
                    on_completion(c);
                } catch (...) {}
            }
            try {
                const TimePoint now = clock();
                fire_due(now);
                flush(now);
            } catch (...) {}
        }
    }

    void run_rechecks() noexcept {
        const GuardianJoinedThreadRole role_marker; // GuardianEngine::stop() joins this thread
        while (true) {
            std::string key;
            try {
                std::unique_lock<std::mutex> lk{mu};
                recheck_busy = false;
                recheck_cv.wait(lk, [this] { return stopping.load() || !rechecks.empty(); });
                if (stopping.load())
                    return;
                recheck_busy = true;
                key = std::move(rechecks.extract(rechecks.begin()).value());
            } catch (...) {
                continue;
            }
            try {
                port->request_recheck(key);
            } catch (...) {}
        }
    }
};

GuardianFixCoordinator::GuardianFixCoordinator(std::shared_ptr<IFixActions> actions,
                                               std::shared_ptr<IFixPort> port)
    : GuardianFixCoordinator(std::move(actions), std::move(port), Config{}, Clock{}) {}

GuardianFixCoordinator::GuardianFixCoordinator(std::shared_ptr<IFixActions> actions,
                                               std::shared_ptr<IFixPort> port, Config cfg,
                                               Clock clock)
    : core_(std::make_shared<Core>(std::move(actions), std::move(port), cfg, std::move(clock))) {
    policy_thread_ = std::thread{[core = core_] { core->run_policy(); }};
    try {
        recheck_thread_ = std::thread{[core = core_] { core->run_rechecks(); }};
    } catch (...) {
        stop();
        throw;
    }
}

GuardianFixCoordinator::~GuardianFixCoordinator() {
    stop();
}

std::function<void(const std::vector<FixSignal>&)> GuardianFixCoordinator::observer() {
    return [core = core_](const std::vector<FixSignal>& batch) {
        core->post_signals(batch);
    };
}

void GuardianFixCoordinator::set_enabled(bool enabled) noexcept {
    core_->enabled.store(enabled);
}

void GuardianFixCoordinator::request_stop() noexcept {
    core_->stopping.store(true);
    core_->executor.stop();
    {
        // Taken and released so a thread between its predicate and its wait sees the flag.
        std::lock_guard<std::mutex> lk{core_->mu};
    }
    core_->policy_cv.notify_all();
    core_->recheck_cv.notify_all();
}

void GuardianFixCoordinator::stop() noexcept {
    request_stop();
    if (policy_thread_.joinable())
        policy_thread_.join();
    if (recheck_thread_.joinable())
        recheck_thread_.join();
    core_->log_unsent();
}

std::size_t GuardianFixCoordinator::active_workers() const {
    return core_->executor.active_worker_count();
}

std::uint64_t GuardianFixCoordinator::dropped_records() const noexcept {
    return core_->dropped.load();
}

void GuardianFixCoordinator::fail_launch_for_test(bool fail) {
    core_->executor.set_fail_launch_for_test(fail);
}

void GuardianFixCoordinator::wake_for_test() {
    {
        std::lock_guard<std::mutex> lk{core_->mu};
        core_->poked = true;
    }
    core_->policy_cv.notify_one();
}

bool GuardianFixCoordinator::idle_for_test() const {
    std::lock_guard<std::mutex> lk{core_->mu};
    return !core_->poked && !core_->policy_busy && !core_->recheck_busy && core_->signals.empty() &&
           core_->completions.empty() && core_->rechecks.empty();
}

} // namespace yuzu::agent
