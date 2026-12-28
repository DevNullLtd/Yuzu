#pragma once

/**
 * mapped_file_read_seam.hpp -- the test seams of read_mapped_files and hash_mapped_file. No plugin may name it: the
 * lexical gate fails on any plugin text that does. Same driver and deadline clamp as the production
 * function; the injected reader replaces the whole read, and it must own everything it touches. The
 * slot is the test's own and must outlive any abandoned worker (bounded_run::new_slot()).
 */

#include <chrono>
#include <functional>

#include <yuzu/agent/bounded_single_flight.hpp>
#include <yuzu/agent/mapped_file_read.hpp>

#include "open_descriptor_hash_seam.hpp" // DescriptorHashBody

namespace yuzu::agent {

YUZU_EXPORT OpenDescriptorRead read_mapped_files_for_test(
    SingleFlightSlot& slot, const std::function<yuzu::shared::OpenDescriptorList()>& reader,
    std::chrono::milliseconds deadline);

/// hash_mapped_file with `body` in place of the open and the read, on `slot`.
YUZU_EXPORT DescriptorHashRead hash_mapped_file_for_test(SingleFlightSlot& slot,
                                                         const DescriptorHashBody& body,
                                                         const MappedFileHashRequest& request,
                                                         std::chrono::milliseconds deadline);

} // namespace yuzu::agent
