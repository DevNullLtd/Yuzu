#pragma once

/**
 * open_descriptor_read_seam.hpp -- the test seam of read_open_descriptors. It lives in agent-core's
 * src/, which no plugin's include path reaches, so a plugin cannot call it. Same driver and the same
 * process-wide slot as the production function; the injected reader replaces the whole read, and it
 * must own everything it touches.
 */

#include <chrono>
#include <functional>

#include <yuzu/agent/open_descriptor_read.hpp>

namespace yuzu::agent {

YUZU_EXPORT OpenDescriptorRead read_open_descriptors_for_test(
    std::chrono::milliseconds deadline,
    const std::function<yuzu::shared::OpenDescriptorList()>& reader);

} // namespace yuzu::agent
