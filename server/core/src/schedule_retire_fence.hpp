#pragma once

#include <cstdint>
#include <string>

namespace yuzu::server {

/// The leader term a fenced schedule retire is valid for: the lock name and the epoch the
/// caller holds. ApprovalManager::retire_schedule_tickets_fenced renders both into the retire's
/// own UPDATE (LeaderElector::epoch_fence_share_sql, the strict form), so the retire
/// applies only while that epoch is current. ScheduleRunner gets one from its
/// `leader_fence_fn` seam (server.cpp binds it to the LeaderElector), so neither the runner
/// nor this header depends on the elector type.
struct ScheduleRetireFence {
    std::string lock_name;
    std::int64_t epoch{0};
};

} // namespace yuzu::server
