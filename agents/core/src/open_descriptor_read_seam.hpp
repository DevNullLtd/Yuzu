#pragma once

/**
 * open_descriptor_read_seam.hpp -- the test seam of read_open_descriptors. No plugin may name it or
 * the reader: tests/test_open_descriptors_lexical.py fails on any plugin text that does. Same driver
 * and the same process-wide slot as the production function; the injected reader replaces the whole
 * read, and it must own everything it touches.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>

#include <yuzu/agent/open_descriptor_read.hpp>

namespace yuzu::agent {

YUZU_EXPORT OpenDescriptorRead read_open_descriptors_for_test(
    std::chrono::milliseconds deadline,
    const std::function<yuzu::shared::OpenDescriptorList()>& reader);

#if defined(__linux__)
/// The real Linux binding over the directory `pid_dirfd` instead of /proc/<pid>: its `stat` file and
/// `fd` directory are read exactly as production reads them. `after_open` (may be null) runs between
/// the open of the `fd` directory and its walk, so a test can change the directory under the reader.
YUZU_EXPORT yuzu::shared::ProcessDescriptors read_linux_descriptors_at_for_test(
    int pid_dirfd, std::uint32_t pid, void (*after_open)());
#endif

#ifdef _WIN32
/// Waits up to `wait` for at most `baseline` probe threads, live or parked, and returns how many
/// exist then. A case samples its baseline once, at its start, with the count it finds after the
/// first listing's threads have ended: threads a host already has (objects that never answer) are
/// then never counted against the case. A parked thread holds a duplicated handle, so the stalled
/// pipe's duplicate is checked only when the count is back at the baseline.
YUZU_EXPORT std::size_t parked_descriptor_probes_for_test(std::chrono::milliseconds wait,
                                                          std::size_t baseline);
#endif

} // namespace yuzu::agent
