#pragma once

/// @file guardian_baseline_store_map.hpp
/// The one mapping from the BaselineStore row types to the plain inputs of
/// `guardian_baseline_model.hpp`. Core-only: it names store types, so it is included only by
/// translation units that already reach the stores (`guardian_api.cpp`, `guardian_routes.cpp`),
/// never by a seam header.

#include "baseline_store.hpp"
#include "guardian_baseline_model.hpp"

#include <vector>

namespace yuzu::server {

[[nodiscard]] inline BaselineRecord baseline_record_from_store(const Baseline& b) {
    return BaselineRecord{b.baseline_id, b.name,       b.description, b.lifecycle,
                          b.deployed_snapshot, b.created_by, b.updated_by, b.deployed_by,
                          b.created_at, b.updated_at, b.deployed_at};
}

[[nodiscard]] inline std::vector<BaselineGroupRef>
baseline_group_refs_from_store(const std::vector<BaselineGroupAssignment>& assignment) {
    std::vector<BaselineGroupRef> refs;
    refs.reserve(assignment.size());
    for (const auto& a : assignment)
        refs.push_back(BaselineGroupRef{a.group_id, a.disposition});
    return refs;
}

} // namespace yuzu::server
