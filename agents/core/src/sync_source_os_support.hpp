#pragma once

/// @file sync_source_os_support.hpp
/// The `os_support` daily-sync source (ADR-0016): the end-of-support date the operating system
/// itself declares, read from `os_info.support_end` and recorded by the server as a host-declared
/// lifecycle fact (os_support_ingestion).
///
/// The report is one record: `v1`, os id, version id, date (YYYY-MM-DD), unit separator (0x1F)
/// between fields and record separator (0x1E) at the end. A host that declares no date, or whose
/// OS answers unsupported, sends nothing.

#include "bounded_collectors.hpp"
#include "sync_scheduler.hpp"

#include <chrono>
#include <memory>

#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// The limit of the source's one plugin call.
inline constexpr std::chrono::seconds kOsSupportActionLimit{60};

/// Build the `os_support` SyncSource (24 h). `os_info.support_end` runs on a detached worker under
/// kOsSupportActionLimit through `workers` (the agent-lifetime CollectorWorkers every collector
/// shares). A call that is busy, rejected, timed out or has no plugin sends nothing and sets the
/// skip reason. The report is sent every cycle (wants_blob), so the server keeps no per-device
/// state to answer a hash. `runner`, when set, replaces the real bounded call (a test seam).
/// `workers` must be non-null.
YUZU_EXPORT SyncSource make_os_support_source(const YuzuPluginDescriptor* os_info,
                                              std::shared_ptr<CollectorWorkers> workers,
                                              CollectorRunner runner = {});

} // namespace yuzu::agent
