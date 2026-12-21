#pragma once

/**
 * open_descriptor_read_win.hpp -- the Windows read behind read_open_descriptors
 * (open_descriptor_read_win.cpp). Internal to agent-core; it runs on the bounded worker.
 */

#include <chrono>
#include <cstdint>
#include <optional>

#include <open_descriptors.hpp>

namespace yuzu::agent::detail {

/// The process `only`, or every process; `started` and `deadline` give the time budget.
yuzu::shared::OpenDescriptorList
read_windows_descriptors(std::optional<std::uint32_t> only,
                         std::chrono::steady_clock::time_point started,
                         std::chrono::milliseconds deadline);

} // namespace yuzu::agent::detail
