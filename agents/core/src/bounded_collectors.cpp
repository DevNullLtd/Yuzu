#include "bounded_collectors.hpp"

#include "hard_exit.hpp" // wait_for_workers_to_drain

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

} // namespace yuzu::agent
