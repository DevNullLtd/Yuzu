#include "result_set_model.hpp"

namespace yuzu::server {

nlohmann::json result_set_json(const ResultSet& r) {
    return {
        {"id", r.id},
        {"name", r.name},
        {"owner_principal", r.owner_principal},
        {"created_at", r.created_at},
        {"ttl_at", r.ttl_at},
        {"last_used_at", r.last_used_at},
        {"pinned", r.pinned},
        {"parent_id", r.parent_id.value_or("")},
        {"source_kind", r.source_kind},
        {"status", to_string(r.status)},
        {"source_execution_id", r.source_execution_id},
        {"device_count", r.device_count},
        {"agents_failed", r.agents_failed},
        {"agents_unanswered", r.agents_unanswered},
        // Partial when any agent may be missing from the membership: one that answered with a
        // failure, one that never answered (or whose answer was not stored), or a device left out
        // of an inventory read for the per-device limit.
        {"partial", r.agents_failed > 0 || r.agents_unanswered > 0},
    };
}

} // namespace yuzu::server
