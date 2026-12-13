#pragma once

// Withholds approval review content from a STORED analytics event when it is read back (#4654,
// owner ruling 2026-12-13 "strip on read").
//
// The approval routes no longer put the reviewer's comment or the approval id into an
// `approval.*` analytics event (R9). Events written BEFORE that change are already in the buffer
// with `attributes.comment` (the old `approval.rejected` emitter) and `payload.approval_id` (both
// old emitters), and the buffer is kept indefinitely. Stored rows are NOT rewritten; instead every
// path that reads a stored event back strips these keys through this ONE function:
//   - `AnalyticsEventStore::query_recent` (GET /api/analytics/recent), and
//   - `AnalyticsEventStore::drain_batch` (what the JSONL and ClickHouse sinks receive),
// both through `parse_event` in analytics_event_store.cpp. A new reader of `analytics_buffer`
// must call it too.
//
// Only events whose type starts with `approval.` are touched, and only the three named keys, at the
// top level of `attributes` and of `payload`. Every other field is kept.
//
// Pure: no I/O.

#include "analytics_event.hpp"

#include <array>
#include <string_view>

namespace yuzu::server {

/// `comment` is the old `approval.rejected` attribute name; `review_comment` is the field name the
/// approval row uses everywhere else; `approval_id` is the old payload key.
inline constexpr std::array<std::string_view, 3> kWithheldApprovalEventKeys = {
    "review_comment", "approval_id", "comment"};

inline void withhold_approval_review_fields(AnalyticsEvent& e) {
    if (!std::string_view(e.event_type).starts_with("approval."))
        return;
    for (nlohmann::json* section : {&e.attributes, &e.payload}) {
        if (!section->is_object())
            continue;
        for (const auto key : kWithheldApprovalEventKeys)
            section->erase(std::string(key));
    }
}

} // namespace yuzu::server
