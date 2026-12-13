// win_file_hash.cpp -- hash_file_handle_bounded(): bounded, cancellable SHA-256 of a file the caller holds
// open. See yuzu/agent/win_file_hash.hpp for what one call does, what it refuses and why this lives in
// agent-core.

#include <yuzu/agent/win_file_hash.hpp>

namespace yuzu::agent::win {

HandleHashResult hash_file_handle_bounded(void* /*file_handle*/, std::uint64_t /*max_bytes*/,
                                          std::chrono::milliseconds /*deadline*/,
                                          std::shared_ptr<const std::atomic<bool>> /*cancel*/,
                                          HashIoMode /*io_mode*/) {
    // This build has no handle to hash: answered before any worker starts.
    HandleHashResult out;
    out.status = BoundedStatus::Completed;
    out.outcome = HandleHashOutcome::unsupported;
    return out;
}

} // namespace yuzu::agent::win
