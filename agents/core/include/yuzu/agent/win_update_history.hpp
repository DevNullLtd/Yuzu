#pragma once

/**
 * win_update_history.hpp -- bounded read of the Windows Update Agent's install history
 * (IUpdateSearcher::GetTotalHistoryCount and QueryHistory).
 *
 * WHY THIS LIVES IN AGENT-CORE (ADR-3008): QueryHistory is a synchronous cross-process COM call into
 * the update service with no deadline, and it starts that service when it is stopped. Bounding the
 * wait needs a detached worker, whose code must not live in a plugin the agent can unload (see
 * bounded_single_flight.hpp). The plugin calls the exported function only.
 *
 * One read is in flight process-wide; a second caller waits for a healthy one inside its own
 * deadline, and after a deadline hit callers are answered Abandoned until the blocked worker returns.
 * Everything but `status` is meaningful only when status == Completed. A read that fails part-way
 * keeps no entries: `stage` and `hresult` name the failed step, and the answer is never an empty
 * success (a read that completed and found no history has stage none).
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// One history entry, copied out of the COM objects. Text is UTF-8.
struct UpdateHistoryEntry {
    std::string title;
    std::string update_id;       ///< the update identity's GUID text; empty when the entry has none
    double date = 0.0;           ///< the API's OLE automation date, UTC
    std::uint32_t operation = 0; ///< UpdateOperation (1 installation, 2 uninstallation)
    std::uint32_t result_code = 0; ///< OperationResultCode (2 succeeded, 3 succeeded with errors)
};

/// The step of the walk that failed.
enum class UpdateHistoryStage {
    none,
    com_init,
    create_session,
    create_searcher,
    count,
    query,
    entry
};

struct UpdateHistoryRead {
    BoundedStatus status = BoundedStatus::Rejected;
    bool api_available = true; ///< false: no Windows Update Agent in this build (not Windows)
    UpdateHistoryStage stage = UpdateHistoryStage::none; ///< the failed step, or none
    std::int32_t hresult = 0;  ///< HRESULT of the failed step; 0 for com_init
    bool truncated = false;    ///< the service reports more than kMaxUpdateHistoryEntries; the newest are kept
    bool short_collection = false; ///< the collection held fewer entries than the walk asked for
    std::vector<UpdateHistoryEntry> entries; ///< newest first (index 0 of the history is the newest)
};

inline constexpr std::chrono::milliseconds kUpdateHistoryDeadline{20000};
inline constexpr std::size_t kMaxUpdateHistoryEntries = 2000;

/// The install history, in ONE bounded call. Non-Windows builds answer Completed with
/// api_available = false. A deadline longer than kUpdateHistoryDeadline is cut to it. Out-of-line
/// (agent-core only).
YUZU_EXPORT UpdateHistoryRead read_update_history(std::chrono::milliseconds deadline);

/// Test seam: its own process-wide slot (never the production one), injected reader. The reader
/// must own everything it touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT UpdateHistoryRead read_update_history_for_test(
    std::chrono::milliseconds deadline, const std::function<UpdateHistoryRead()>& reader);

} // namespace yuzu::agent::win
