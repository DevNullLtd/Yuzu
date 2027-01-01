#pragma once

/**
 * open_descriptor_hash_internal.hpp -- what the hash of a mapped file (mapped_file_hash.cpp) shares
 * with the descriptor hash: its one slot and driver, the one action's digest cache and, on Windows,
 * the tail over a handle the agent opened itself. Defined in open_descriptor_hash.cpp. Internal to
 * agent-core; no plugin names it.
 */

#include "open_descriptor_hash_seam.hpp" // DescriptorHashBody

#include <chrono>
#include <cstdint>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace yuzu::agent::detail {

/// `body` on the descriptor hash's slot, under its deadline and byte clamps: one hash in flight,
/// whichever of the two kinds asked. `started` is taken by the caller before any wait.
[[nodiscard]] DescriptorHashRead
run_on_descriptor_hash_slot(std::chrono::steady_clock::time_point started,
                            std::chrono::milliseconds deadline,
                            const DescriptorHashRequest& request, DescriptorHashBody body);

/// The cache of the action that owns `token` (0: the caller passes no cache), keyed on the identity
/// of the opened file.
[[nodiscard]] yuzu::shared::DescriptorHashCache action_cache_hooks(std::uint64_t token);

#if defined(_WIN32)
/// The hash over `own`, a handle of the agent's own that holds no data right: the refusals the
/// handle itself gives (identity, default stream, NTFS), then the shared hash body with the cache.
[[nodiscard]] DescriptorHashRead hash_own_file_handle(HANDLE own,
                                                      const DescriptorHashRequest& request,
                                                      std::chrono::steady_clock::time_point stop_at);
#endif

} // namespace yuzu::agent::detail
