#pragma once

/// @file os_support_ingestion.hpp
/// The `os_support` daily-sync source on the server (ADR-0016): the trust-boundary check of the
/// support-end date an operating system declares, and the one ingest seam both entry points call
/// (the direct `ReportInventory` and the gateway `ProxyInventory`).
///
/// The report is untrusted external input. Its wire form is the agent's
/// (agents/core/src/sync_source_os_support.cpp): one record `v1`, os id, os version, date, with
/// 0x1F between fields and 0x1E at the end. It carries no agent field.
///
/// AUTHORITY: the date is evidence about the endpoint that reported it and about no other. The
/// fact is stored under the `agent_id` the entry point authenticated, never a value from the blob.

#include <string>
#include <string_view>

namespace yuzu::agent::v1 {
class InventoryReport;
class InventoryAck;
} // namespace yuzu::agent::v1

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

class SoftwareLifecycleStore;

/// Ingest the `os_support` source of `report` for `agent_id`: one declared end-of-support fact,
/// stamped with the server's receipt time. A hash-only claim is answered `need_full`. A malformed
/// report stores nothing and is acknowledged (no `need_full`: a resend would be refused the same
/// way). A store failure is fail-soft, as the store header states: the next report repeats the
/// fact. Does NOT set `ack.received`. No-op when `agent_id` is empty or the source is not present.
/// `metrics` (nullable) receives `yuzu_inventory_ingest_total{source="os_support",outcome}`.
void ingest_os_support_report(SoftwareLifecycleStore& store, const std::string& agent_id,
                              const ::yuzu::agent::v1::InventoryReport& report,
                              ::yuzu::agent::v1::InventoryAck& ack,
                              ::yuzu::MetricsRegistry* metrics = nullptr);

} // namespace yuzu::server
