#pragma once

/**
 * open_descriptor_read_seam.hpp -- the test seam of read_open_descriptors. No plugin may name it or
 * the reader: tests/test_open_descriptors_lexical.py fails on any plugin text that does. Same driver
 * and the same process-wide slot as the production function; the injected reader replaces the whole
 * read, and it must own everything it touches.
 */

#include <chrono>
#include <cstddef>
#include <functional>

#include <yuzu/agent/open_descriptor_read.hpp>

namespace yuzu::agent {

YUZU_EXPORT OpenDescriptorRead read_open_descriptors_for_test(
    std::chrono::milliseconds deadline,
    const std::function<yuzu::shared::OpenDescriptorList()>& reader);

#ifdef _WIN32
/// Waits up to `wait` for no probe thread, live or parked, and returns how many remain. A parked
/// one holds a duplicated handle, so the real-listing test counts handles only at zero.
YUZU_EXPORT std::size_t parked_descriptor_probes_for_test(std::chrono::milliseconds wait);
#endif

} // namespace yuzu::agent
