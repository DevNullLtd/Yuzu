#pragma once

/**
 * process_detail_read_seam.hpp -- the test seam of read_process_details (the whole read, named pid
 * included, is replaced by the reader). No plugin may name it. Same
 * driver and the same process-wide slot as the production function; the injected reader replaces
 * the whole read, and it must own everything it touches.
 */

#include <chrono>
#include <functional>

#include <yuzu/agent/process_detail_read.hpp>

namespace yuzu::agent {

YUZU_EXPORT ProcessDetailRead
read_process_details_for_test(std::chrono::milliseconds deadline,
                              const std::function<yuzu::shared::ProcessDetailList()>& reader);

} // namespace yuzu::agent
