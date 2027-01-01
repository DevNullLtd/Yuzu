#include "guardian_fix_coordinator.hpp"

#include "guardian_detached_worker_role.hpp"
#include "guardian_io_executor.hpp"
#include "guardian_joined_thread_role.hpp"

#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#ifdef _WIN32
#include <win_str.hpp> // yuzu::win::to_wide / from_wide; brings windows.h
#endif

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

/// The object a spec writes, spelled one way: Windows compares key paths and service names
/// without case, and skips empty path parts. Holding two spellings of one object only delays.
std::string target_of(const SparkSpec& spec) {
    std::string out;
    if (const auto* reg = std::get_if<RegistrySparkParams>(&spec.params)) {
        out = reg->hive + '|';
        bool separated = false;
        for (const char ch : reg->key) {
            if (ch == '\\') {
                separated = out.back() != '|';
                continue;
            }
            if (separated)
                out += '\\';
            separated = false;
            out += ch;
        }
    } else if (const auto* svc = std::get_if<ServiceSparkParams>(&spec.params)) {
        out = svc->service_name;
    }
#ifdef _WIN32
    std::wstring wide = yuzu::win::to_wide(out);
    if (!wide.empty()) {
        ::CharUpperBuffW(wide.data(), static_cast<DWORD>(wide.size()));
        out = yuzu::win::from_wide(wide.data(), static_cast<int>(wide.size()));
    }
#else
    for (char& ch : out)
        if (ch >= 'a' && ch <= 'z')
            ch = static_cast<char>(ch - 'a' + 'A');
#endif
    return out;
}

struct Job {
    std::string rule_id;
    std::uint64_t generation{0};
    IoClass cls{IoClass::Registry};
    std::string key;    ///< the spark key, for the recheck
    std::string target; ///< target_of(), what the write holds
    GuardDrift drift;
    std::int64_t detected_wall_ns{0};
    TimePoint deadline;
    bool overdue{false};
    bool returned{false}; ///< its write call is back; only the completion is still to come
    bool counted{false};  ///< in `stalled`
    bool stall_owed{false}; ///< the stall report is not queued yet
    FixOutcome result;    ///< set with `returned`
    bool recorded{false}; ///< its result record is already queued
    bool owes_alert{false}; ///< a would_report signal is waiting for this write's record
    /// The policy as it was before this write was admitted: put back if the write is
    /// not made after all, so a skipped or withdrawn write costs no attempt.
    std::optional<ResilienceStrategy> prior_strategy;
    std::optional<TimePoint> prior_last_write;
    bool reserved{false}; ///< the two above are recorded, to give back
    std::optional<TimePoint> admitted; ///< the `last_write` this write set
};

using FixReport = std::function<void(const FixPreRead&)>;

/// One parked thread per watched key: it runs that key's event evaluations and every
/// write on it, so neither starts a thread.
struct Fixer {
    std::string key;
    std::condition_variable cv;
    // Guarded by the inbox mutex.
    FixReport eval; ///< latest event evaluation owed; newer replaces older
    std::deque<std::function<void()>> writes;
    bool evaluating{false};
    bool running{false}; ///< inside an evaluation or a write
    bool retire{false};
    bool abandoned{false}; ///< a stalled overflow thread that has been replaced
    TimePoint busy_since{};
};

/// A rule of a key, as a fix pass needs it.
struct Target {
    std::string rule_id;
    std::uint64_t generation{0};
    SparkSpec spec;
    RuleAssertion assertion;
};
using Targets = std::shared_ptr<const std::vector<Target>>;

/// One fix pass on a fixer thread: what it wrote, waiting for the evaluation that reports it.
struct Pass {
    struct Done {
        std::uint64_t job{0};
        std::string rule_id;
        FixOutcome outcome;
    };
    std::vector<Done> done;
    /// Rule generations whose gate already decided this drift.
    std::set<std::pair<std::string, std::uint64_t>> judged;
};

/// The coordinator state this thread is a fixer of, or null.
thread_local const void* t_owner = nullptr;
/// The pass this thread's evaluation belongs to, or null.
thread_local Pass* t_pass = nullptr;

/// How long stop() waits for parked threads to leave.
constexpr std::chrono::seconds kFixerExitWait{1};

/// What is owed to a rule held behind a stuck call.
enum class Stall : std::uint8_t {
    None, ///< nothing to say
    Owed, ///< to be reported, not queued yet
    Said, ///< queued, or stored
};

struct Rule {
    std::uint64_t generation{0};
    std::optional<ResilienceStrategy> strategy;
    ComplianceVerdict last_verdict{ComplianceVerdict::Unknown};
    std::string key;
    std::string target;            ///< target_of() of `spec`
    std::uint64_t job{0};          ///< the write in flight for this generation, or 0
    bool dirty{false};             ///< drift seen while that write was in flight
    bool waiting{false};           ///< refused admission; recheck when any write finishes
    bool refused{false};           ///< behind a call not yet complete; outlives `waiting`
    Stall stall{Stall::None};      ///< the held report; a write's own is kept on its Job
    bool stall_stored{false};      ///< it reached the outbox, so release sends the verdict again
    bool act_on_next_drift{false}; ///< sticky: survives Unknown and a lost pass
    SparkSpec spec;                ///< with `assertion`, what a fix pass applies
    RuleAssertion assertion;
    GuardDrift drift;              ///< identity fields of the last Known verdict
    std::optional<TimePoint> wake_at;
    std::optional<TimePoint> last_write;
};

struct Record {
    std::string rule_id;
    std::uint64_t generation{0};
    GuardDrift drift;
    std::int64_t detected_wall_ns{0};
    std::string recheck_key; ///< re-read this key once the record is stored, or empty
    bool stalled{false};     ///< report_stalled() rather than report(); `drift` is unused
    /// The successful result of a write that passed its deadline: once stored, have the
    /// rule's verdict sent again. A stall report is stamped later than the result's
    /// detection time, so on that stamp alone the server would keep "errored".
    bool restate{false};
};

/// Stalled overflow threads replaced and still inside their write.
constexpr std::size_t kMaxAbandonedFixers = 8;

/// The local record of a write, made where it happens: the outbox record can be folded,
/// dropped or lost at stop.
void log_withheld(const std::string& rule_id, bool gave_up) noexcept {
    try {
        spdlog::info("Guardian: drift for rule '{}' not fixed: {}", yuzu::log_id_token(rule_id),
                     gave_up ? "given up (alert)" : "backing off");
    } catch (...) {}
}

void log_write(const std::string& rule_id, const FixOutcome& out) noexcept {
    if (!out.attempted)
        return;
    try {
        spdlog::log(out.success ? spdlog::level::info : spdlog::level::warn,
                    "Guardian: {} for rule '{}' {} ({} us)", out.action,
                    yuzu::log_id_token(rule_id), out.success ? "succeeded" : "failed",
                    out.latency_us);
        // The agent log flushes on warn by itself; a success line would sit unflushed and be
        // lost to a hard kill. This queues a request, it does not confirm delivery.
        spdlog::default_logger_raw()->flush();
    } catch (...) {}
}

} // namespace

struct GuardianFixCoordinator::Core : std::enable_shared_from_this<GuardianFixCoordinator::Core> {
    Core(std::shared_ptr<IFixActions> a, std::shared_ptr<IFixPort> p, Config c, Clock k)
        : actions(std::move(a)), port(std::move(p)), cfg(c),
          clock(k ? std::move(k) : Clock{[] { return std::chrono::steady_clock::now(); }}) {}

    const std::shared_ptr<IFixActions> actions;
    const std::shared_ptr<IFixPort> port;
    const Config cfg;
    const Clock clock;
    std::atomic<bool> stopping{false};
    std::atomic<bool> fail_launch{false};
    std::atomic<bool> fail_open{false};
    std::atomic<bool> fail_stall{false};
    std::atomic<bool> fail_record{false};
    std::atomic<bool> enabled{true};
    std::atomic<std::uint64_t> dropped{0};
    std::atomic<std::uint64_t> stalled{0}; ///< `jobs` marked `counted`: overdue, not back

    /// Guards the policy state below. Order: a key's eval_mu, then this, then anything the
    /// port takes in still_current(). Never held across report(), a recheck or a write.
    std::mutex state_mu;

    // Inbox and fixer threads. `mu` is a leaf.
    mutable std::mutex mu;
    std::map<std::string, std::shared_ptr<Fixer>> fixers;
    std::condition_variable exit_cv;
    std::size_t fixers_alive{0};
    std::size_t fixers_running{0};
    std::size_t abandoned_alive{0};
    std::condition_variable policy_cv;
    std::condition_variable recheck_cv;
    std::vector<FixSignal> signals;
    std::vector<Completion> completions;
    std::set<std::string> rechecks;
    bool poked{false};
    bool policy_busy{true};
    bool recheck_busy{true};

    // Guarded by state_mu.
    std::map<std::string, Rule> rules;
    /// Each key's rules, ready for its next event. Erased when they change, rebuilt on use.
    std::map<std::string, Targets> targets;
    TimePoint next_prune{};
    std::map<std::uint64_t, Job> jobs;
    std::set<std::pair<IoClass, std::string>> busy_keys;
    std::list<Record> pending; ///< a list: flush() takes the head and puts it back
    std::optional<TimePoint> report_retry_at;
    std::uint64_t next_job{0};

    void post_signals(const std::vector<FixSignal>& batch) {
        if (t_owner == this && !stopping.load()) { // raised on a fixer thread
            decide_here(batch);
            return;
        }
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

    /// On a fixer thread: decide now, so the write follows with no hand-off. Queued
    /// signals go first, which keeps one key's verdicts in order.
    void decide_here(const std::vector<FixSignal>& batch) {
        std::vector<FixSignal> earlier;
        std::vector<const FixSignal*> unhandled;
        {
            const std::lock_guard<std::mutex> state{state_mu};
            {
                std::lock_guard<std::mutex> lk{mu};
                earlier.swap(signals);
            }
            for (const std::vector<FixSignal>* list :
                 {static_cast<const std::vector<FixSignal>*>(&earlier), &batch}) {
                for (const FixSignal& s : *list) {
                    try {
                        note_repush(s);
                        if (list != &batch || !report_pass(s))
                            on_signal(s);
                    } catch (...) {
                        unhandled.push_back(&s);
                    }
                }
            }
        }
        for (const FixSignal* s : unhandled)
            report_unhandled(*s);
        poke(); // new records, wake times and deadlines
    }

    /// A push that re-delivered this unchanged rule restarts its retry policy, as a
    /// re-push rebuilds a legacy guard. Under state_mu.
    void note_repush(const FixSignal& s) {
        if (!s.repushed)
            return;
        const auto it = rules.find(s.rule_id);
        if (it == rules.end() || it->second.generation != s.generation)
            return;
        it->second.strategy.emplace(policy_of(s.assertion));
        it->second.act_on_next_drift = true;
        // A write already queued must not put the old policy back if it is skipped.
        if (const auto job = jobs.find(it->second.job); job != jobs.end())
            job->second.prior_strategy.reset();
    }

    /// decide() sees only admitted writes, min_write_spacing apart, so a shorter quiet
    /// window would make every one of them look like a new fight.
    [[nodiscard]] ResilienceConfig policy_of(const RuleAssertion& a) const {
        ResilienceConfig out = a.resilience;
        out.quiet_reset_ms = std::max<std::uint64_t>(
            out.quiet_reset_ms, 2 * static_cast<std::uint64_t>(cfg.min_write_spacing.count()));
        return out;
    }

    /// The evaluation that follows a fix pass. True = this signal is spoken for. Under state_mu.
    bool report_pass(const FixSignal& s) {
        if (!t_pass)
            return false;
        const auto done = std::find_if(t_pass->done.begin(), t_pass->done.end(),
                                       [&s](const Pass::Done& d) { return d.rule_id == s.rule_id; });
        if (done != t_pass->done.end()) {
            const auto job = jobs.find(done->job);
            if (job != jobs.end() && job->second.generation == s.generation &&
                s.verdict == ComplianceVerdict::Drifted) {
                job->second.drift = s.drift; // the time stays that of the pre-write read
                const Pass::Done d = std::move(*done);
                t_pass->done.erase(done);
                on_completion(Completion{d.job, d.outcome});
                return true;
            }
        }
        if (s.verdict != ComplianceVerdict::Drifted || s.repushed || // judge it afresh
            !t_pass->judged.contains({s.rule_id, s.generation}))
            return false;
        queue_owed_drift(s.rule_id);
        alert_if_due(s); // the gate refused it, and has set any wake
        return true;
    }

    /// A newer drift of this rule is about to be queued: one an overdue write still owes
    /// goes first, so that the retry cannot put it after. Under state_mu.
    void queue_owed_drift(const std::string& rule_id) noexcept {
        const auto rit = rules.find(rule_id);
        if (rit == rules.end())
            return;
        const auto it = jobs.find(rit->second.job);
        if (it == jobs.end() || !it->second.overdue || !std::exchange(it->second.owes_alert, false))
            return;
        Job& j = it->second;
        try {
            queue_record(j.rule_id, j.generation, j.drift, j.detected_wall_ns);
        } catch (...) {
            count_lost(j.rule_id);
        }
    }

    /// A signal the policy could not handle still owes its drift report. No lock held.
    void report_unhandled(const FixSignal& s) noexcept {
        if (!s.would_report)
            return;
        try {
            if (!port->report(s.rule_id, s.generation, s.drift, s.detected_wall_ns))
                count_lost(s.rule_id);
        } catch (...) {
            count_lost(s.rule_id);
        }
    }

    /// A lost report is an audit gap: counted, and logged for the first and every 100th.
    void count_lost(const std::string& rule_id) noexcept {
        if (dropped.fetch_add(1) % 100 != 0)
            return;
        try {
            spdlog::warn("Guardian: a drift report for rule '{}' could not be stored",
                         yuzu::log_id_token(rule_id));
        } catch (...) {}
    }

    // ── the fix pass ────────────────────────────────────────────────────────

    /// The rules of `key`. Under state_mu.
    Targets targets_of(const std::string& key) {
        if (const auto it = targets.find(key); it != targets.end())
            return it->second;
        auto built = std::make_shared<std::vector<Target>>();
        for (const auto& [rule_id, r] : rules)
            if (r.key == key)
                built->push_back({rule_id, r.generation, r.spec, r.assertion});
        if (!built->empty())
            targets.emplace(key, built);
        return built;
    }

    /// On the key's thread, for an event: write what needs writing, then let the runtime
    /// evaluate it, using for a written value what was read before the write.
    void fix_then_report(const std::string& key, const FixReport& report) {
        Targets current;
        {
            const std::lock_guard<std::mutex> state{state_mu};
            current = targets_of(key);
        }
        Pass pass;
        // On every way out, a job the evaluation did not report is completed: one left
        // behind would hold its rule and its key for good.
        struct Finish {
            Core& core;
            Pass& pass;
            ~Finish() {
                t_pass = nullptr;
                if (pass.done.empty())
                    return;
                {
                    const std::lock_guard<std::mutex> state{core.state_mu};
                    for (const Pass::Done& d : pass.done) {
                        try {
                            core.on_completion(Completion{d.job, d.outcome});
                        } catch (...) {}
                    }
                }
                core.poke();
            }
        } finish{*this, pass};
        FixPreRead pre;
        for (const Target& t : *current) {
            std::uint64_t job = 0;
            bool asked = false;
            FixOutcome out = actions->apply(
                t.spec, t.assertion, [this, &t, &pass, &job, &asked](const FixObservation& seen) {
                    // A repeat must not run admit_write again: it would find this job,
                    // refuse, and mark the rule dirty. It only asks whether the write is
                    // still wanted.
                    if (std::exchange(asked, true)) {
                        try {
                            return job != 0 && !stopping.load() && enabled.load() &&
                                   port->still_current(t.rule_id, t.generation);
                        } catch (...) {
                            return false; // as the first ask: unsure means no write
                        }
                    }
                    job = admit_write(t.rule_id, t.generation, seen, pass);
                    return job != 0;
                });
            if (job == 0)
                continue;
            {
                const std::lock_guard<std::mutex> state{state_mu};
                write_returned(job, out);
            }
            const bool wrote = out.success;
            if (wrote)
                mark_fixed(t.rule_id, t.generation);
            pass.done.back().outcome = out; // admit_write added this job's entry
            log_write(t.rule_id, out);
            // What this rule read before its write is handed on, so the evaluation reports it.
            try {
                pre.written.insert_or_assign(
                    t.rule_id, FixPreRead::Written{t.generation, out.registry_seen,
                                                   out.service_seen, out.read_latency_us, wrote});
            } catch (...) {} // evaluated live; the job is still completed below
        }
        t_pass = &pass;
        try {
            report(pre);
        } catch (...) {}
    }

    /// A pass completes its jobs together, so one that is back must not be called stuck
    /// while a later write of the same pass hangs. Under state_mu.
    void write_returned(std::uint64_t job, const FixOutcome& out) noexcept {
        const auto it = jobs.find(job);
        if (it == jobs.end())
            return;
        it->second.returned = true;
        // Spaced from here: the rule's cross-key hold ends with `returned`, long before the
        // completion that follows the pass.
        try {
            if (const auto rit = rules.find(it->second.rule_id);
                out.attempted && rit != rules.end())
                rit->second.last_write = clock();
        } catch (...) {}
        try {
            FixOutcome copy = out; // whole or not at all
            it->second.result = std::move(copy);
        } catch (...) {} // no result: the deadline sends the plain drift
        Job& j = it->second;
        if (std::exchange(j.counted, false))
            stalled.fetch_sub(1);
        if (j.overdue)
            drop_stall_report(j);
        // Overdue: queued here at once; fire_due() retries it each tick if this fails.
        if (!j.overdue || j.recorded || !j.result.attempted)
            return;
        try {
            queue_result(j, j.result);
            j.recorded = true;
            j.owes_alert = false;
            poke();
        } catch (...) {} // not recorded: a later tick or the pass's end records it
    }

    void restate(const std::string& rule_id, std::uint64_t generation) noexcept {
        try {
            port->restate(rule_id, generation);
        } catch (...) {}
    }

    void mark_fixed(const std::string& rule_id, std::uint64_t generation) noexcept {
        try {
            port->mark_fixed(rule_id, generation);
        } catch (...) {}
    }

    /// Under state_mu.
    void drop_stall_report(const Job& j) noexcept {
        if (erase_stall(j.rule_id, j.generation) == 0)
            return;
        // It may have been the report of the rule held behind another call: owed again,
        // and release_held() clears that if nothing holds the rule any more.
        if (const auto it = rules.find(j.rule_id); it != rules.end() &&
                                                   it->second.generation == j.generation &&
                                                   it->second.stall == Stall::Said)
            it->second.stall = Stall::Owed;
    }

    [[nodiscard]] static IoClass class_of(const Rule& r) {
        return r.assertion.kind == AssertionKind::RegistryEquals ? IoClass::Registry
                                                                 : IoClass::Service;
    }

    /// A job past its deadline whose key this rule's target is, or null. A write that is
    /// back counts until its pass completes: the key is held until then. Under state_mu.
    [[nodiscard]] const Job* overdue_holder(const Rule& r) const {
        const IoClass cls = class_of(r);
        for (const auto& e : jobs)
            if (e.second.overdue && e.second.cls == cls && e.second.target == r.target)
                return &e.second;
        return nullptr;
    }

    /// A write of this rule's generation that has not come back. Under state_mu.
    [[nodiscard]] bool own_unreturned(const std::string& rule_id, std::uint64_t generation) const {
        return std::any_of(jobs.begin(), jobs.end(), [&](const auto& e) {
            return !e.second.returned && e.second.rule_id == rule_id &&
                   e.second.generation == generation;
        });
    }

    /// Under state_mu.
    std::size_t erase_stall(const std::string& rule_id, std::uint64_t generation) noexcept {
        return std::erase_if(pending, [&](const Record& rec) {
            return rec.stalled && rec.rule_id == rule_id && rec.generation == generation;
        });
    }

    /// The reports of generations no longer armed. `keep` is the armed one, or 0 for none:
    /// without this every edit of a held rule would leave one more behind. Under state_mu.
    void drop_stale_stalls(const std::string& rule_id, std::uint64_t keep) noexcept {
        std::erase_if(pending, [&](const Record& rec) {
            return rec.stalled && rec.rule_id == rule_id && rec.generation != keep;
        });
    }

    /// Queue the report a held rule is owed. It stays owed while it cannot be queued, and
    /// fire_due() tries again. Under state_mu.
    void queue_owed(const std::string& rule_id, Rule& r) noexcept {
        if (r.stall != Stall::Owed || overdue_holder(r) == nullptr)
            return;
        try {
            pending.push_back(Record{
                .rule_id = rule_id, .generation = r.generation, .drift = {}, .stalled = true});
            r.stall = Stall::Said;
        } catch (...) {}
    }

    /// A rule that is refused, or put off, behind a call past its deadline is reported
    /// stalled, as that call's own rule is: nothing else says why it is not fixed (#10470).
    /// Not while its own write is out: that write has its report from fire_due(). Under
    /// state_mu.
    void note_held(const std::string& rule_id, Rule& r) noexcept {
        if (r.stall != Stall::None || own_unreturned(rule_id, r.generation) ||
            overdue_holder(r) == nullptr)
            return;
        r.stall = Stall::Owed;
        queue_owed(rule_id, r);
    }

    /// A later verdict of a held rule replaces "errored" on the server, so what is queued
    /// is dropped, and with `say_again` owed anew behind that verdict: errored stays the
    /// last word while the rule is held. A write's own report is left alone. Under state_mu.
    void supersede_stall(const std::string& rule_id, std::uint64_t generation,
                         bool say_again) noexcept {
        const auto it = rules.find(rule_id);
        if (it == rules.end() || it->second.generation != generation ||
            it->second.stall == Stall::None || own_unreturned(rule_id, generation))
            return;
        erase_stall(rule_id, generation);
        if (say_again) {
            it->second.stall = Stall::Owed;
            queue_owed(rule_id, it->second);
        } else {
            it->second.stall = Stall::None;
            // The runtime stores a verdict before it signals it here, so a report stored
            // in between is the later of the two: send the verdict again.
            if (std::exchange(it->second.stall_stored, false)) {
                restate(rule_id, generation);
                try {
                    post_recheck(it->second.key);
                } catch (...) {}
            }
        }
    }

    /// The call that held these rules is back, or its pass is over. A report not yet stored
    /// is dropped, one stored is replaced by sending the verdict again, and one being
    /// stored now is left to flush(). `own_restated` says the holder's own rule has just
    /// had its verdict sent again. Under state_mu.
    void release_held(const Job& j, bool own_restated) noexcept {
        for (auto& [rule_id, r] : rules) {
            if (r.stall == Stall::None || class_of(r) != j.cls || r.target != j.target ||
                overdue_holder(r) != nullptr)
                continue;
            r.stall = Stall::None;
            erase_stall(rule_id, r.generation);
            const bool own = rule_id == j.rule_id && r.generation == j.generation;
            if (!std::exchange(r.stall_stored, false) || (own && own_restated))
                continue;
            restate(rule_id, r.generation);
            try {
                post_recheck(r.key);
            } catch (...) {}
        }
    }

    /// A job on this target whose pass is not complete, returned or not. Under state_mu.
    [[nodiscard]] bool tracked(IoClass cls, const std::string& target) const {
        return std::any_of(jobs.begin(), jobs.end(), [&](const auto& e) {
            return e.second.cls == cls && e.second.target == target;
        });
    }

    /// A write of this target has not come back, whichever path started it. Under state_mu.
    [[nodiscard]] bool write_out(IoClass cls, const std::string& target) const {
        return std::any_of(jobs.begin(), jobs.end(), [&](const auto& e) {
            return !e.second.returned && e.second.cls == cls && e.second.target == target;
        });
    }

    /// A write of this rule is out and within its deadline, on this key or the one it had
    /// before an edit. Past the deadline the rule's new target is not held. Under state_mu.
    [[nodiscard]] bool rule_writing(const std::string& rule_id) const {
        return std::any_of(jobs.begin(), jobs.end(), [&](const auto& e) {
            return !e.second.returned && !e.second.overdue && e.second.rule_id == rule_id;
        });
    }

    /// The gate of a fix pass: the job to write under, or 0 for no write.
    std::uint64_t admit_write(const std::string& rule_id, std::uint64_t generation,
                              const FixObservation& seen, Pass& pass) noexcept {
        try {
            if (seen.verdict != ComplianceVerdict::Drifted || stopping.load() ||
                !port->still_current(rule_id, generation))
                return 0;
            const std::lock_guard<std::mutex> state{state_mu};
            const auto it = rules.find(rule_id);
            if (it == rules.end() || it->second.generation != generation || !it->second.strategy)
                return 0;
            Rule& r = it->second;
            pass.judged.insert({rule_id, generation});
            r.last_verdict = ComplianceVerdict::Drifted;
            if (r.job != 0) {
                r.dirty = true;
                note_held(rule_id, r);
                return 0;
            }
            const IoClass cls = class_of(r);
            // A write still out on another thread (the key has moved off the overflow
            // thread) holds the key. Writes of this pass are all back.
            if (write_out(cls, r.target) || rule_writing(rule_id)) {
                r.waiting = true;
                r.refused = true;
                r.act_on_next_drift = true;
                note_held(rule_id, r);
                return 0;
            }
            const TimePoint now = clock();
            const auto strategy_before = r.strategy;
            if (!admit(rule_id, r, now))
                return 0;
            // Anything that throws from here to the job hands the attempt back.
            struct Refund {
                Rule& r;
                const std::optional<ResilienceStrategy>& before;
                bool armed{true};
                ~Refund() {
                    if (!armed)
                        return;
                    r.strategy = before;
                    r.act_on_next_drift = true;
                }
            } refund{r, strategy_before};
            GuardDrift drift = r.drift;
            drift.rule_id = rule_id;
            drift.compliant = false;
            drift.detected_value = seen.detected;
            drift.collapsed_count = 0;
            const auto wall = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
            // Recorded before the write, so a write that hangs still alerts: the policy
            // thread sees the job at its next tick. Waking it here would delay the write.
            pass.done.push_back({0, rule_id, {}}); // before the job, so it cannot be orphaned
            try {
                pass.done.back().job = open_job(rule_id, r, cls, std::move(drift), wall, now,
                                                /*owes_alert=*/true);
            } catch (...) {
                pass.done.pop_back();
                throw;
            }
            const auto write_before = r.last_write;
            r.last_write = now;
            refund.armed = false;
            // Handed back if the gate's repeat refuses and nothing is written.
            if (const auto jit = jobs.find(pass.done.back().job); jit != jobs.end()) {
                jit->second.prior_strategy = strategy_before;
                jit->second.prior_last_write = write_before;
                jit->second.reserved = true;
                jit->second.admitted = r.last_write;
            }
            return pass.done.back().job;
        } catch (...) {
            return 0;
        }
    }

    void poke() {
        {
            std::lock_guard<std::mutex> lk{mu};
            poked = true;
        }
        policy_cv.notify_one();
    }

    // ── fixer threads ───────────────────────────────────────────────────────

    /// The key's fixer, started if it has none. Null when stopping or no thread.
    std::shared_ptr<Fixer> ensure_fixer_locked(const std::string& wanted) {
        if (stopping.load())
            return nullptr;
        // Past the cap, keys share one overflow thread ("") and their events are not dispatched.
        const std::string key =
            fixers.contains(wanted) || fixers.size() < cfg.max_fixers ? wanted : std::string{};
        if (const auto it = fixers.find(key); it != fixers.end()) {
            it->second->retire = false;
            return it->second;
        }
        try {
            auto f = std::make_shared<Fixer>();
            f->key = key;
            fixers.emplace(key, f);
            auto run = [self = shared_from_this(), f] { self->run_fixer(f); };
            if (!io_detail::spawn_detached(std::move(run))) {
                fixers.erase(key);
                return nullptr;
            }
            ++fixers_alive; // the thread cannot leave before `mu` is released
            return f;
        } catch (...) {
            fixers.erase(key);
            return nullptr;
        }
    }

    /// Run `job` (an event evaluation of `key`) on the key's thread. False = not taken.
    bool dispatch(const std::string& key, FixReport report) {
        FixReport replaced; // destroyed after the lock
        std::shared_ptr<Fixer> f;
        {
            std::lock_guard<std::mutex> lk{mu};
            if (stopping.load() || !enabled.load())
                return false;
            const auto it = fixers.find(key);
            if (it == fixers.end() || it->second->retire)
                return false;
            f = it->second;
            if (f->running && std::chrono::steady_clock::now() - f->busy_since > cfg.fixer_stall)
                return false;
            replaced.swap(f->eval);
            f->eval.swap(report);
        }
        f->cv.notify_one();
        return true;
    }

    void run_fixer(const std::shared_ptr<Fixer>& f) noexcept {
        const GuardianDetachedWorkerRole role_marker; // never takes GuardianEngine::mtx_
        t_owner = this;
        std::unique_lock<std::mutex> lk{mu};
        while (true) {
            f->cv.wait(lk, [&] {
                return stopping.load() || f->retire || f->eval || !f->writes.empty();
            });
            if (stopping.load())
                break;
            std::function<void()> write;
            FixReport event;
            if (!f->writes.empty()) {
                write.swap(f->writes.front());
                f->writes.pop_front();
            } else if (f->eval) {
                event.swap(f->eval);
                f->evaluating = true;
            } else {
                break; // retired with nothing left
            }
            f->running = true;
            f->busy_since = std::chrono::steady_clock::now();
            ++fixers_running;
            lk.unlock();
            try {
                if (write)
                    write();
                else
                    fix_then_report(f->key, event);
            } catch (...) {}
            write = nullptr; // release what they hold before relocking
            event = nullptr;
            lk.lock();
            f->running = false;
            f->evaluating = false;
            --fixers_running;
        }
        if (const auto it = fixers.find(f->key); it != fixers.end() && it->second == f)
            fixers.erase(it);
        // Work never started holds the runtime and this state: drop it, outside the lock.
        FixReport unrun;
        unrun.swap(f->eval);
        std::deque<std::function<void()>> unwritten;
        unwritten.swap(f->writes);
        lk.unlock();
        unrun = nullptr;
        unwritten.clear();
        lk.lock();
        --fixers_alive;
        if (f->abandoned)
            --abandoned_alive;
        exit_cv.notify_all();
    }

    void post_completion(std::uint64_t job, FixOutcome outcome) {
        if (stopping.load())
            return;
        Completion done{job, std::move(outcome)};
        try {
            std::lock_guard<std::mutex> lk{mu};
            completions.push_back(std::move(done));
        } catch (...) {
            // Out of memory: complete it here, or the job holds its key for good.
            try {
                const std::lock_guard<std::mutex> state{state_mu};
                on_completion(done);
            } catch (...) {}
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
                      std::int64_t detected_wall_ns, std::string recheck_key = {},
                      bool restate_after = false) {
        if (fail_record.exchange(false))
            throw std::bad_alloc{}; // test seam
        // Plain drifts of one rule fold while they wait; result records never do.
        if (!drift.remediation_attempted) {
            for (Record& r : pending) {
                if (r.rule_id == rule_id && r.generation == generation && !r.stalled &&
                    !r.drift.remediation_attempted) {
                    drift.collapsed_count += r.drift.collapsed_count + 1;
                    r.drift = std::move(drift);
                    if (!recheck_key.empty())
                        r.recheck_key = std::move(recheck_key);
                    r.restate = r.restate || restate_after;
                    supersede_stall(rule_id, generation, true);
                    return;
                }
            }
        }
        pending.push_back(Record{rule_id, generation, std::move(drift), detected_wall_ns,
                                 std::move(recheck_key)});
        pending.back().restate = restate_after; // before a stall report can queue behind it
        supersede_stall(rule_id, generation, true);
    }

    /// Bounds the records the port is refusing. One batch may be larger than the cap, so
    /// it is not applied while queuing. Under state_mu.
    void trim_pending() {
        // A stall report is never dropped, and takes none of the cap: there is at most one
        // waiting per write and one per held rule, since a new generation drops the old one's.
        auto droppable = static_cast<std::size_t>(std::count_if(
            pending.begin(), pending.end(), [](const Record& r) { return !r.stalled; }));
        while (droppable > cfg.max_pending_records) {
            --droppable;
            const auto oldest = std::find_if(pending.begin(), pending.end(),
                                             [](const Record& r) { return !r.stalled; });
            // A lost report is an audit gap: say so (first, then every 100th).
            if (dropped.fetch_add(1) % 100 == 0)
                spdlog::warn("Guardian: fix report backlog is full; dropped the oldest record, "
                             "for rule '{}'",
                             yuzu::log_id_token(oldest->rule_id));
            // The record is lost; the re-read it was holding back is still owed. A lost
            // result must not leave the server on an earlier verdict either.
            if (oldest->drift.remediation_attempted)
                restate(oldest->rule_id, oldest->generation);
            if (!oldest->recheck_key.empty()) {
                try {
                    post_recheck(oldest->recheck_key);
                } catch (...) {}
            }
            pending.erase(oldest);
        }
    }

    void alert_if_due(const FixSignal& s) {
        if (s.would_report)
            queue_record(s.rule_id, s.generation, s.drift, s.detected_wall_ns);
    }

    /// Is this stall report still true: its own write out, or its rule held? Under state_mu.
    [[nodiscard]] bool stall_true(const Record& rec) const {
        // A write's own report: true while that write is overdue and not back. A newer write
        // of the rule, within its deadline, is not the one reported.
        if (std::any_of(jobs.begin(), jobs.end(), [&rec](const auto& e) {
                return e.second.overdue && !e.second.returned && e.second.rule_id == rec.rule_id &&
                       e.second.generation == rec.generation;
            }))
            return true;
        const auto it = rules.find(rec.rule_id);
        return it != rules.end() && it->second.generation == rec.generation &&
               it->second.stall != Stall::None && overdue_holder(it->second) != nullptr;
    }

    /// A stall report has reached the outbox. It is offered with no lock held, so its rule
    /// may have been released or given a later verdict meanwhile: then the verdict is sent
    /// again and the rule read, or the server would keep "errored". Under state_mu.
    void settle_stall(const Record& rec) noexcept {
        const auto it = rules.find(rec.rule_id);
        const bool armed = it != rules.end() && it->second.generation == rec.generation;
        if (stall_true(rec)) {
            if (armed && it->second.stall != Stall::None)
                it->second.stall_stored = true;
            return;
        }
        restate(rec.rule_id, rec.generation);
        if (!armed)
            return;
        try {
            post_recheck(it->second.key);
        } catch (...) {}
    }

    /// In order; a refusal stops the flush until retry_delay has passed. Takes state_mu
    /// itself and releases it around report().
    void flush(TimePoint now) {
        std::unique_lock<std::mutex> state{state_mu};
        if (report_retry_at && now < *report_retry_at) {
            trim_pending();
            return;
        }
        report_retry_at.reset();
        while (!pending.empty()) {
            // Made before the splice, so a record put back below costs no allocation and
            // cannot be lost to one.
            std::list<Record> offered;
            offered.splice(offered.begin(), pending, pending.begin());
            Record& r = offered.front();
            state.unlock();
            bool stored = false;
            try {
                stored = r.stalled ? port->report_stalled(r.rule_id, r.generation)
                                   : port->report(r.rule_id, r.generation, r.drift,
                                                  r.detected_wall_ns);
            } catch (...) {}
            state.lock();
            if (!stored) {
                // A stall report no longer true is done, as is one queued anew meanwhile.
                const bool anew =
                    r.stalled && std::any_of(pending.begin(), pending.end(), [&r](const Record& o) {
                        return o.stalled && o.rule_id == r.rule_id && o.generation == r.generation;
                    });
                if (!r.stalled || (!anew && stall_true(r)))
                    pending.splice(pending.begin(), offered);
                report_retry_at = now + cfg.retry_delay;
                trim_pending();
                return;
            }
            // Only now: the record must be in the outbox before the re-read's verdict.
            if (r.stalled)
                settle_stall(r);
            if (r.restate)
                restate(r.rule_id, r.generation);
            if (!r.recheck_key.empty())
                post_recheck(r.recheck_key);
        }
    }

    // ── policy ──────────────────────────────────────────────────────────────

    void prune_stale_rules() {
        const TimePoint now = clock();
        for (auto it = rules.begin(); it != rules.end();) {
            if (port->still_current(it->first, it->second.generation)) {
                ++it;
                continue;
            }
            targets.erase(it->second.key);
            drop_stale_stalls(it->first, 0);
            const auto last = it->second.last_write;
            const bool writing = std::any_of(jobs.begin(), jobs.end(), [&it](const auto& e) {
                return e.second.rule_id == it->first;
            });
            // A write still out records its time here when it returns.
            if (writing || (last && now < *last + cfg.min_write_spacing)) {
                // Only the time of its write is kept: an edited rule is spaced from it too.
                it->second = Rule{};
                it->second.last_write = last;
                ++it;
            } else {
                it = rules.erase(it); // any write of it is still tracked in `jobs`
            }
        }
        std::lock_guard<std::mutex> lk{mu};
        for (auto& [key, f] : fixers) {
            // The overflow thread ("") serves every key without a thread of its own.
            const auto serves = [this, &key](const std::string& k) {
                return key.empty() ? !fixers.contains(k) : k == key;
            };
            const bool used =
                std::any_of(rules.begin(), rules.end(),
                            [&serves](const auto& r) { return serves(r.second.key); }) ||
                std::any_of(jobs.begin(), jobs.end(),
                            [&serves](const auto& j) { return serves(j.second.key); });
            if (!used) {
                f->retire = true;
                f->cv.notify_one();
            }
        }
    }

    void on_signal(const FixSignal& s) {
        if (!port->still_current(s.rule_id, s.generation))
            return;
        if (!rules.contains(s.rule_id))
            prune_stale_rules();
        Rule& r = rules[s.rule_id];
        if (r.generation != s.generation || !r.strategy) {
            targets.erase(r.key);
            drop_stale_stalls(s.rule_id, s.generation);
            const auto last_write = r.last_write;
            r = Rule{};
            r.last_write = last_write; // an edit does not reset the spacing
            r.generation = s.generation;
            r.strategy.emplace(policy_of(s.assertion));
        }
        if (r.key != s.key) {
            targets.erase(r.key);
            targets.erase(s.key);
            r.spec = s.spec;
            r.assertion = s.assertion;
            r.target = target_of(s.spec);
            r.key = s.key; // last: a throw above is retried by the next signal
        }
        if (s.verdict != ComplianceVerdict::Unknown)
            r.drift = s.drift;
        {
            // Ready before the first event: the next one goes straight to this thread.
            std::lock_guard<std::mutex> lk{mu};
            (void)ensure_fixer_locked(s.key);
        }
        if (s.verdict == ComplianceVerdict::Unknown)
            return; // never acts, never changes the previous verdict
        if (s.verdict == ComplianceVerdict::Compliant) {
            r.last_verdict = ComplianceVerdict::Compliant;
            r.act_on_next_drift = false;
            r.waiting = false;
            r.wake_at.reset();
            supersede_stall(s.rule_id, s.generation, false);
            return;
        }
        const bool act = s.reason == EvalReason::Event ||
                         r.last_verdict != ComplianceVerdict::Drifted || r.act_on_next_drift;
        r.last_verdict = ComplianceVerdict::Drifted;
        if (r.job != 0) {
            r.dirty = true;
            if (s.would_report) {
                const auto it = jobs.find(r.job);
                if (it != jobs.end() && !it->second.overdue) {
                    it->second.owes_alert = true;
                } else {
                    queue_owed_drift(s.rule_id);
                    alert_if_due(s);
                }
            }
            note_held(s.rule_id, r);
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
        // Admission is predicted before decide(), so a refusal does not burn an attempt.
        const IoClass cls = s.assertion.kind == AssertionKind::RegistryEquals ? IoClass::Registry
                                                                              : IoClass::Service;
        if (enabled.load() && (busy_keys.contains({cls, r.target}) || write_out(cls, r.target) ||
                               rule_writing(s.rule_id))) {
            r.waiting = true;
            r.refused = true;
            r.act_on_next_drift = true;
            alert_if_due(s);
            note_held(s.rule_id, r);
            return;
        }
        const auto strategy_before = r.strategy;
        const auto write_before = r.last_write;
        if (!admit(s.rule_id, r, now)) {
            alert_if_due(s);
            return;
        }
        if (!submit(r, s, cls, now)) {
            r.strategy = strategy_before; // never launched: it cost no attempt
            r.last_write = write_before;
            alert_if_due(s); // after the give-back: this can throw
            return;
        }
        if (const auto it = jobs.find(r.job); it != jobs.end()) {
            it->second.prior_strategy = strategy_before;
            it->second.prior_last_write = write_before;
            it->second.reserved = true;
            it->second.admitted = r.last_write;
        }
    }

    /// May this rule write now? Sets the wake a refusal needs.
    bool admit(const std::string& rule_id, Rule& r, TimePoint now) {
        if (!enabled.load()) {
            r.act_on_next_drift = true;
            return false;
        }
        if (r.last_write && now < *r.last_write + cfg.min_write_spacing) {
            r.wake_at = *r.last_write + cfg.min_write_spacing;
            return false;
        }
        const ResilienceDecision dec = r.strategy->decide(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count()));
        r.act_on_next_drift = false;
        r.waiting = false;
        r.wake_at.reset();
        if (!dec.remediate)
            log_withheld(rule_id, dec.gave_up);
        if (dec.remediate)
            r.refused = false; // a write is going ahead: nothing holds this rule back
        if (dec.next_wake_ms)
            r.wake_at =
                now + std::chrono::milliseconds{static_cast<std::int64_t>(std::min(
                          *dec.next_wake_ms, static_cast<std::uint64_t>(kMaxWait.count())))};
        return dec.remediate;
    }

    std::uint64_t open_job(const std::string& rule_id, Rule& r, IoClass cls, GuardDrift drift,
                           std::int64_t detected_wall_ns, TimePoint now, bool owes_alert) {
        if (fail_open.exchange(false))
            throw std::bad_alloc{}; // test seam: as if the job could not be allocated
        const std::uint64_t id = ++next_job;
        const auto added = jobs.emplace(id, Job{.rule_id = rule_id,
                             .generation = r.generation,
                             .cls = cls,
                             .key = r.key,
                             .target = r.target,
                             .drift = std::move(drift),
                             .detected_wall_ns = detected_wall_ns,
                             .deadline = now + cfg.write_deadline,
                             .owes_alert = owes_alert});
        try {
            busy_keys.insert({cls, r.target});
        } catch (...) {
            jobs.erase(added.first);
            throw;
        }
        r.job = id;
        if (r.stall != Stall::None) { // admitted: not held any more
            erase_stall(rule_id, r.generation);
            r.stall = Stall::None;
            if (std::exchange(r.stall_stored, false))
                restate(rule_id, r.generation);
        }
        return id;
    }

    bool submit(Rule& r, const FixSignal& s, IoClass cls, TimePoint now) {
        std::uint64_t id = 0;
        bool launched = false;
        try {
            id = open_job(s.rule_id, r, cls, s.drift, s.detected_wall_ns, now, s.would_report);
            auto self = shared_from_this();
            auto write = [self, rule_id = s.rule_id, generation = s.generation, spec = s.spec,
                          desired = s.assertion]() -> FixOutcome {
                // Re-checked on the worker: a disable, push or stop may have landed since.
                if (self->stopping.load() || !self->enabled.load() ||
                    !self->port->still_current(rule_id, generation))
                    return FixOutcome{};
                // And again between the read and the write: the read can block for long.
                // A registry value that could not be read is not written blind. A service
                // that could not be opened is let through: nothing is controlled, and the
                // failure is what gets reported.
                FixOutcome done = self->actions->apply(
                    spec, desired, [&](const FixObservation& seen) {
                        return (desired.kind != AssertionKind::RegistryEquals ||
                                seen.verdict == ComplianceVerdict::Drifted) &&
                               !self->stopping.load() && self->enabled.load() &&
                               self->port->still_current(rule_id, generation);
                    });
                if (done.success)
                    self->mark_fixed(rule_id, generation);
                log_write(rule_id, done);
                return done;
            };
            auto run = [self, id, write = std::move(write)] {
                FixOutcome out{.attempted = true, .success = false};
                try {
                    out = write();
                } catch (...) {}
                self->post_completion(id, std::move(out));
            };
            launched = queue_write(s.key, std::move(run));
        } catch (...) {
            // Falls through to the rollback: a job left behind would hold its key for good.
        }
        if (launched) {
            r.last_write = now;
            return true;
        }
        // Not launched (thread or memory exhaustion): the caller alerts; try again later.
        if (id != 0) {
            jobs.erase(id);
            busy_keys.erase({cls, r.target});
            r.job = 0;
        }
        r.wake_at = now + cfg.retry_delay;
        return false;
    }

    /// On the key's own thread it runs as soon as the current evaluation returns.
    bool queue_write(const std::string& key, std::function<void()> write) {
        if (fail_launch.load())
            return false;
        std::shared_ptr<Fixer> f;
        {
            std::lock_guard<std::mutex> lk{mu};
            f = ensure_fixer_locked(key);
            if (!f)
                return false;
            f->writes.push_back(std::move(write));
        }
        f->cv.notify_one();
        return true;
    }

    void queue_result(const Job& j, const FixOutcome& out, std::string recheck_key = {}) {
        GuardDrift rec = j.drift;
        rec.remediation_attempted = true;
        rec.remediation_success = out.success;
        rec.remediation_latency_us = out.latency_us;
        rec.remediation_action = out.action;
        if (j.overdue && recheck_key.empty())
            recheck_key = j.key; // an overdue write is read again, pass hung or not
        // A result record never folds into an earlier one, so it takes the flag itself.
        queue_record(j.rule_id, j.generation, std::move(rec), j.detected_wall_ns,
                     std::move(recheck_key), j.overdue && out.success);
    }

    void on_completion(const Completion& c) {
        const auto jit = jobs.find(c.job);
        if (jit == jobs.end())
            return;
        Job j = std::move(jit->second);
        jobs.erase(jit);
        busy_keys.erase({j.cls, j.target});
        if (j.counted)
            stalled.fetch_sub(1);

        const FixOutcome& out = c.outcome;
        if (j.overdue) {
            // The write is back, so a stall report not yet stored is no longer true. With
            // no result record to replace "errored", the runtime sends the verdict again.
            drop_stall_report(j);
            if (!out.attempted)
                restate(j.rule_id, j.generation);
        }
        // After any write, or a value found already right, re-read: a write that raises
        // no event would otherwise leave the rule Drifted, and a later drift unfixed.
        // An overdue write was reported stalled, so a fresh read follows even a skip.
        bool recheck = out.attempted || out.already_compliant || j.overdue;
        const auto rit = rules.find(j.rule_id);
        // A queued write can run long after it was admitted: space from its return.
        if (out.attempted && !j.returned && rit != rules.end())
            rit->second.last_write = clock();
        // The rule was edited while this write was queued and it wrote nothing: the new
        // generation inherited its spacing, which is given back too.
        if (!out.attempted && j.reserved && rit != rules.end() && rit->second.job != c.job &&
            rit->second.last_write == j.admitted)
            rit->second.last_write = j.prior_last_write;
        if (rit != rules.end() && rit->second.job == c.job) {
            Rule& r = rit->second;
            r.job = 0;
            if (!out.attempted) {
                if (!out.already_compliant)
                    r.act_on_next_drift = true; // skipped on the worker: still owed a write
                // Nothing was written: no attempt, no spacing. A re-push during the write
                // has already given the rule a fresh policy, which stays.
                if (j.prior_strategy)
                    r.strategy = j.prior_strategy;
                if (j.reserved)
                    r.last_write = j.prior_last_write;
            }
            if (r.dirty) {
                r.dirty = false;
                r.act_on_next_drift = true;
                recheck = true;
            }
            if (out.target_absent)
                r.wake_at = clock() + cfg.absent_retry;
        }
        // Stored while its pass ran: the pass's own evaluation, made with the values read
        // before the write, has since taken the verdict that was to be sent again.
        if (j.overdue && j.recorded && out.success)
            restate(j.rule_id, j.generation);
        if (j.overdue)
            release_held(j, !out.attempted || (j.recorded && out.success));
        try {
            const std::string key = recheck ? j.key : std::string{};
            if (out.attempted && !j.recorded) {
                queue_result(j, out, key);
            } else if (j.owes_alert) {
                queue_record(j.rule_id, j.generation, std::move(j.drift), j.detected_wall_ns, key);
            } else if (recheck) {
                // An early result still waiting to be stored takes the recheck with it, so
                // the re-read's verdict does not get ahead of it.
                const auto waiting = std::find_if(pending.rbegin(), pending.rend(), [&j](const Record& r) {
                    return r.rule_id == j.rule_id && r.generation == j.generation &&
                           r.drift.remediation_attempted;
                });
                if (j.recorded && waiting != pending.rend())
                    waiting->recheck_key = j.key;
                else
                    post_recheck(j.key);
            }
        } catch (...) {
            // The job is gone, so the record is lost: count it and have the rule read again.
            count_lost(j.rule_id);
            restate(j.rule_id, j.generation);
            try {
                post_recheck(j.key);
            } catch (...) {}
        }
        for (auto& [rule_id, other] : rules) {
            // The refusal stands while any call on the target is still tracked.
            if (other.refused && !tracked(class_of(other), other.target))
                other.refused = false;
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
            if (!j.returned) {
                j.stall_owed = true;
                j.counted = true;
                stalled.fetch_add(1);
            }
            // The rules already refused behind this call owe a report. Marked here, which
            // allocates nothing, and before the wait below ends, so that an edited
            // generation of the job's own rule is marked too.
            for (auto& [rule_id, r] : rules)
                // Not one that has read compliant since: `dirty` outlives that verdict.
                if ((r.refused || r.dirty) && r.last_verdict != ComplianceVerdict::Compliant &&
                    r.stall == Stall::None && class_of(r) == j.cls && r.target == j.target &&
                    !own_unreturned(rule_id, r.generation))
                    r.stall = Stall::Owed;
            // A rule moved off this target waited for the write: the wait ends here.
            if (const auto rit = rules.find(j.rule_id); rit != rules.end() && rit->second.waiting) {
                rit->second.waiting = false;
                post_recheck(rit->second.key);
            }
            try {
                if (!j.returned)
                spdlog::warn("Guardian: a write for rule '{}' has not finished; its registry key or "
                             "service is not written again until it does",
                             yuzu::log_id_token(j.rule_id));
            } catch (...) {}
        }
        // What an overdue job has to say. Owed until it is queued, so the next tick tries
        // again after a failed allocation.
        for (auto& [id, j] : jobs) {
            if (!j.overdue || j.recorded)
                continue;
            // One job's failure must not end the tick: the rules below still get their
            // wake and report.
            try {
                if (j.returned && j.result.attempted) {
                    // Back, but its pass is not: send what it did, not an unfixed drift.
                    queue_result(j, j.result);
                    j.recorded = true;
                    j.owes_alert = false;
                } else if (j.owes_alert) {
                    // Read compliant since: the drift still goes, and compliant is sent
                    // again after it.
                    const auto rit = rules.find(j.rule_id);
                    const bool stale = rit != rules.end() &&
                                       rit->second.generation == j.generation &&
                                       rit->second.last_verdict == ComplianceVerdict::Compliant;
                    queue_record(j.rule_id, j.generation, j.drift, j.detected_wall_ns,
                                 stale ? j.key : std::string{}, stale);
                    j.owes_alert = false;
                }
            } catch (...) {} // still owed: the next tick tries again
        }
        // After the drift records, so "errored" replaces them. A later verdict of the rule
        // replaces "errored" in turn; the stalled count stays until the call returns. Still
        // owed if it could not be queued, so the next tick tries again.
        for (auto& [id, j] : jobs) {
            // Not ahead of the job's own drift record, or that would replace "errored".
            if (!j.stall_owed || j.returned || j.owes_alert)
                continue;
            if (fail_stall.exchange(false))
                throw std::bad_alloc{}; // test seam
            pending.push_back(Record{.rule_id = j.rule_id,
                                 .generation = j.generation,
                                 .drift = {},
                                 .stalled = true});
            j.stall_owed = false;
        }
        for (auto& [rule_id, r] : rules) {
            // After the drift records above, so "errored" replaces them.
            queue_owed(rule_id, r);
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

    /// After the owned threads are joined: say what the stop leaves unreported. A fixer
    /// left inside a write still completes it, so the same locks apply.
    void log_unsent() noexcept {
        try {
            std::size_t signalled = 0;
            std::size_t unsent = 0;
            std::size_t unrecorded = 0;
            std::string rule_names;
            {
                const std::lock_guard<std::mutex> state{state_mu};
                {
                    std::lock_guard<std::mutex> lk{mu};
                    signalled = static_cast<std::size_t>(
                        std::count_if(signals.begin(), signals.end(),
                                      [](const FixSignal& s) { return s.would_report; }));
                    signals.clear();
                }
                unsent = pending.size();
                for (const auto& [id, j] : jobs) {
                    if (j.recorded)
                        continue;
                    if (++unrecorded <= 5)
                        rule_names += " '" + std::string{yuzu::log_id_token(j.rule_id)} + "'";
                }
                pending.clear();
                jobs.clear();
            }
            if (unsent != 0 || unrecorded != 0 || signalled != 0)
                spdlog::warn("Guardian: fix path stopped with {} report(s) unsent, {} write(s) "
                             "with no result recorded{} and {} drift(s) not yet handled",
                             unsent, unrecorded, rule_names, signalled);
        } catch (...) {}
    }

    /// An event parked behind a read or write that is not returning would not be evaluated
    /// until a sweep: give it to the recheck thread instead.
    void hand_back_stalled() {
        std::vector<FixReport> dropped_events; // destroyed after the locks
        bool any = false;
        {
            const std::lock_guard<std::mutex> state{state_mu};
            const std::lock_guard<std::mutex> lk{mu};
            const auto now = std::chrono::steady_clock::now();
            for (auto& [key, f] : fixers) {
                if (!f->running || !f->eval || now - f->busy_since <= cfg.fixer_stall)
                    continue;
                rechecks.insert(key);
                dropped_events.emplace_back();
                dropped_events.back().swap(f->eval);
                for (auto& [rule_id, r] : rules)
                    if (r.key == key)
                        r.act_on_next_drift = true; // an event asked for a write
                any = true;
            }
            replace_stalled_overflow_locked(now);
        }
        if (any)
            recheck_cv.notify_one();
    }

    /// The overflow thread serves many keys, so one write that does not return must not
    /// hold the others: a new thread takes its queue. Under state_mu and mu.
    void replace_stalled_overflow_locked(TimePoint now) {
        const auto it = fixers.find(std::string{});
        if (it == fixers.end() || abandoned_alive >= kMaxAbandonedFixers)
            return;
        const std::shared_ptr<Fixer> old = it->second;
        if (!old->running || old->writes.empty() || now - old->busy_since <= cfg.fixer_stall)
            return;
        auto node = fixers.extract(it); // putting it back allocates nothing
        const std::shared_ptr<Fixer> next = ensure_fixer_locked(std::string{});
        if (!next) {
            fixers.insert(std::move(node));
            return;
        }
        next->writes.swap(old->writes);
        old->retire = true;
        old->abandoned = true;
        ++abandoned_alive;
        next->cv.notify_one();
    }

    // ── threads ─────────────────────────────────────────────────────────────

    void run_policy() noexcept {
        const GuardianJoinedThreadRole role_marker; // GuardianEngine::stop() joins this thread
        // While any key has a thread, wake at least this often: for a write's deadline, a
        // stalled thread and rules that were removed.
        const auto tick = std::min(cfg.fixer_stall, std::chrono::milliseconds{1000});
        try {
            next_prune = clock() + cfg.prune_interval;
        } catch (...) {}
        while (true) {
            std::vector<FixSignal> batch; // vector: constructing one cannot throw
            std::vector<Completion> done;
            std::vector<FixSignal> unhandled;
            try {
                std::optional<TimePoint> next;
                {
                    const std::lock_guard<std::mutex> state{state_mu};
                    next = next_due();
                }
                std::unique_lock<std::mutex> lk{mu};
                const auto ready = [this] {
                    return stopping.load() || poked || !signals.empty() || !completions.empty();
                };
                policy_busy = false;
                if (next || !fixers.empty()) {
                    auto wait = kMaxWait;
                    if (next)
                        wait = std::clamp(
                            std::chrono::ceil<std::chrono::milliseconds>(*next - clock()),
                            std::chrono::milliseconds{0}, kMaxWait);
                    if (!fixers.empty())
                        wait = std::min(wait, tick);
                    policy_cv.wait_for(lk, wait, ready);
                } else {
                    policy_cv.wait(lk, ready);
                }
                if (stopping.load())
                    return;
                policy_busy = true;
                poked = false;
            } catch (...) {
                continue;
            }
            // Signals before completions: a drift read while a write was in flight
            // marks the rule dirty instead of starting a second write. Each item is
            // isolated, so one failure does not lose the rest of the batch.
            try {
                // Taken together with the swap, so a fixer cannot decide a newer verdict
                // between this thread taking an older one and handling it.
                const std::lock_guard<std::mutex> state{state_mu};
                {
                    std::lock_guard<std::mutex> lk{mu};
                    batch.swap(signals);
                    done.swap(completions);
                }
                for (const FixSignal& s : batch) {
                    try {
                        note_repush(s);
                        on_signal(s);
                    } catch (...) {
                        unhandled.push_back(s);
                    }
                }
                for (const Completion& c : done) {
                    try {
                        on_completion(c);
                    } catch (...) {}
                }
                fire_due(clock());
                if (const TimePoint now = clock(); now >= next_prune) {
                    next_prune = now + cfg.prune_interval;
                    prune_stale_rules();
                }
            } catch (...) {}
            try {
                hand_back_stalled();
            } catch (...) {}
            for (const FixSignal& s : unhandled)
                report_unhandled(s);
            try {
                flush(clock());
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
    {
        // Held so a thread between its predicate and its wait sees the flag.
        std::lock_guard<std::mutex> lk{core_->mu};
        for (auto& [key, f] : core_->fixers)
            f->cv.notify_all();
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
    try {
        // Parked threads leave at once; one inside a read or a write is left running.
        std::unique_lock<std::mutex> lk{core_->mu};
        core_->exit_cv.wait_for(lk, kFixerExitWait, [this] {
            return core_->fixers_alive == core_->fixers_running;
        });
    } catch (...) {}
    core_->log_unsent();
}

std::size_t GuardianFixCoordinator::active_workers() const {
    std::lock_guard<std::mutex> lk{core_->mu};
    // Once stopping, a thread that has not left yet counts too.
    return core_->stopping.load() ? core_->fixers_alive : core_->fixers_running;
}

std::function<bool(const std::string&, std::function<void(const FixPreRead&)>)>
GuardianFixCoordinator::dispatcher() {
    return [core = core_](const std::string& key, std::function<void(const FixPreRead&)> report) {
        return core->dispatch(key, std::move(report));
    };
}

std::uint64_t GuardianFixCoordinator::stalled_writes() const noexcept {
    return core_->stalled.load();
}

std::uint64_t GuardianFixCoordinator::dropped_records() const noexcept {
    return core_->dropped.load();
}

void GuardianFixCoordinator::fail_next_stall_report_for_test() {
    core_->fail_stall.store(true);
}

void GuardianFixCoordinator::fail_next_record_for_test() {
    core_->fail_record.store(true);
}

void GuardianFixCoordinator::add_stalled_for_test() {
    core_->stalled.fetch_add(1);
}

void GuardianFixCoordinator::fail_next_job_for_test() {
    core_->fail_open.store(true);
}

void GuardianFixCoordinator::fail_launch_for_test(bool fail) {
    core_->fail_launch.store(fail);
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
    for (const auto& [key, f] : core_->fixers)
        if (f->eval || f->evaluating || !f->writes.empty())
            return false;
    return !core_->poked && !core_->policy_busy && !core_->recheck_busy && core_->signals.empty() &&
           core_->completions.empty() && core_->rechecks.empty();
}

} // namespace yuzu::agent
