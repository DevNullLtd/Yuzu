#pragma once

/**
 * mapped_file_read_seam.hpp -- the test seam of read_mapped_files. No plugin may name it: the
 * lexical gate fails on any plugin text that does. Same driver and deadline clamp as the production
 * function; the injected reader replaces the whole read, and it must own everything it touches. The
 * slot is the test's own and must outlive any abandoned worker (bounded_run::new_slot()).
 */

#include <chrono>
#include <functional>

#include <yuzu/agent/bounded_single_flight.hpp>
#include <yuzu/agent/mapped_file_read.hpp>

namespace yuzu::agent {

YUZU_EXPORT OpenDescriptorRead read_mapped_files_for_test(
    SingleFlightSlot& slot, const std::function<yuzu::shared::OpenDescriptorList()>& reader,
    std::chrono::milliseconds deadline);

} // namespace yuzu::agent
