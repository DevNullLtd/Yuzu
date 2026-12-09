#include "bounded_collectors.hpp"

#include "hard_exit.hpp" // wait_for_workers_to_drain

#include <spdlog/spdlog.h>

namespace yuzu::agent {

bool CollectorWorkers::try_begin(std::string_view plugin) {
    std::lock_guard<std::mutex> lk(mu_);
    return busy_.emplace(std::string(plugin)).second;
}

void CollectorWorkers::end(std::string_view plugin) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    if (const auto it = busy_.find(plugin); it != busy_.end())
        busy_.erase(it);
}

CollectorWorkers::Ticket CollectorWorkers::admit(std::shared_ptr<CollectorWorkers> self,
                                                 std::string_view plugin) {
    if (!self)
        return {};
    struct Held {
        std::shared_ptr<CollectorWorkers> w;
        std::string plugin;
        bool held{false};
        ~Held() {
            if (held)
                w->end(plugin);
        }
    };
    // Allocate BEFORE the flag is taken: a bad_alloc here leaves nothing to clean up, and once
    // try_begin succeeds the flag is already owned by `held`.
    auto held = std::make_shared<Held>();
    held->w = std::move(self);
    held->plugin = std::string(plugin);
    held->held = held->w->try_begin(held->plugin);
    if (!held->held)
        return {};
    return Ticket{std::shared_ptr<void>(std::move(held))};
}

std::size_t CollectorWorkers::outstanding() const {
    std::lock_guard<std::mutex> lk(mu_);
    return busy_.size();
}

bool drain_collector_workers(const CollectorWorkers& workers, std::chrono::milliseconds grace,
                             const std::function<void(std::size_t)>& on_stuck) {
    if (wait_for_workers_to_drain([&workers] { return workers.outstanding(); }, grace))
        return true;
    if (on_stuck)
        on_stuck(workers.outstanding());
    return false;
}

CollectorCall bounded_collector_call(std::shared_ptr<CollectorWorkers> workers,
                                     std::string_view plugin, const YuzuPluginDescriptor* desc,
                                     std::string_view action,
                                     std::vector<std::pair<std::string, std::string>> params,
                                     std::chrono::milliseconds limit, std::size_t capture_cap,
                                     const CollectorRunner& runner) {
    CollectorCall out;
    if (desc == nullptr)
        return out;
    const std::string source = std::string(plugin) + '.' + std::string(action);
    // Single-flight per PLUGIN, not per action: a worker of ANY action of this plugin that
    // outlived its time limit is still inside it, and a plugin is one shared object with
    // shared state. A second bounded call, of the same action or a sibling, would pile another
    // thread into the same wedged plugin. Every bounded call into a busy plugin reports `busy`;
    // the required device_ci actions and an operator-triggered dispatch do not take the flag.
    CollectorWorkers::Ticket ticket = CollectorWorkers::admit(std::move(workers), plugin);
    if (!ticket) {
        spdlog::warn("sync: plugin {} still has a worker running from an earlier pass — {} "
                     "reported busy",
                     plugin, source);
        out.outcome = CollectorCall::Outcome::busy;
        return out;
    }
    const auto t0 = std::chrono::steady_clock::now();
    // The dispatcher is built INSIDE the worker, and the plugin's single-flight ticket rides
    // in the closure: at the worker's entry it is moved into a local of the call, so whichever
    // of Completed and TimedOut the caller sees, the flag ends when the worker physically
    // returns (or throws), never before. A closure never invoked (Rejected, or a throw while
    // building it or the strings below) ends the flag when it is destroyed: there is no path
    // on which the caller has to clear it by hand.
    using Result = LocalDispatcher::Result;
    std::function<Result()> fn = [ticket = std::move(ticket), desc, action = std::string(action),
                                  params = std::move(params), capture_cap]() mutable -> Result {
        const CollectorWorkers::Ticket in_flight = std::move(ticket);
        try {
            std::vector<YuzuParam> pairs;
            pairs.reserve(params.size());
            for (const auto& [k, v] : params)
                pairs.push_back({k.c_str(), v.c_str()});
            LocalDispatcher d;
            return d.run(desc, action, pairs, capture_cap);
        } catch (...) {
            Result failed_run;
            failed_run.rc = -1;
            return failed_run;
        }
    };
    auto call = runner ? runner(limit, std::move(fn))
                       : yuzu::shared::bounded_call_ex(limit, std::move(fn));
    out.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();
    if (call.status == yuzu::shared::BoundedCallStatus::Rejected) {
        spdlog::warn("sync: {} could not start a worker (outstanding-call ceiling or thread "
                     "creation) — rejected",
                     source);
        out.outcome = CollectorCall::Outcome::rejected;
        return out;
    }
    if (call.status == yuzu::shared::BoundedCallStatus::TimedOut) {
        spdlog::warn("sync: {} did not return within {} ms — timeout; the worker is left to "
                     "finish",
                     source, limit.count());
        out.outcome = CollectorCall::Outcome::timed_out;
        return out;
    }
    out.outcome = CollectorCall::Outcome::completed;
    out.result = std::move(*call.value);
    return out;
}

} // namespace yuzu::agent
