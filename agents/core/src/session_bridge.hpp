#pragma once

// session_bridge.hpp -- the agent daemon's side of the user-session bridge: the seams to the
// operating system (SessionBackend, HelperChannel), the process-wide bridge agent.cpp hands session
// actions to, and the bridge that runs them in one helper process per user session.

#include "session_bridge_route.hpp"

#include <yuzu/agent/command_dedup_store.hpp> // RecordOutcome
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/plugin.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::agent {

/// The bridge's own KvStore namespace (reserved: plugin_loader.hpp).
inline constexpr std::string_view kBridgeKvNamespace = "__bridge__";
inline constexpr std::chrono::seconds kHelperIdle{60};   ///< an idle helper exits after this
inline constexpr std::chrono::seconds kHelloTimeout{10}; ///< for the HelloAck, inside the deadline
inline constexpr std::chrono::seconds kStopGrace{10};    ///< a run told to stop must end within it
inline constexpr std::chrono::seconds kHelperSendBound{1}; ///< for a Cancel, or all the Byes
inline constexpr std::chrono::seconds kStartBound{15};     ///< to start a helper for a collector
inline constexpr std::chrono::seconds kStoreWait{10};      ///< a stream action waits this for the store
inline constexpr std::chrono::seconds kDeferBound{30};     ///< to set up a survey
inline constexpr std::chrono::seconds kPurgeEvery{3600};   ///< steady time between purge passes
inline constexpr std::size_t kMaxCallsPerHelper = 4;
inline constexpr std::size_t kMaxRejectedFrames = 256; ///< one more closes the channel

inline constexpr std::string_view kBridgeEventsMetric = "yuzu_agent_session_bridge_events_total";

/// The closed set of values of the metric's `event` label.
enum class BridgeEvent {
    helper_started,
    start_failed,
    wrong_session,
    frame_rejected,
    row_dropped,
    call_timeout,
    store_failed,
    admission_refused,
    stream_cancelled,
    purge_declined,
    claim_resolved,
    stop_ignored,
    reopen_deferred,
};
inline constexpr std::string_view kBridgeEventNames[] = {
    "helper_started",    "start_failed",   "wrong_session",  "frame_rejected", "row_dropped",
    "call_timeout",      "store_failed",   "admission_refused",
    "stream_cancelled",  "purge_declined", "claim_resolved", "stop_ignored",
    "reopen_deferred"};

enum class ChannelStatus { ok, closed, timeout };

struct ChannelRead {
    ChannelStatus status{ChannelStatus::closed};
    std::size_t bytes{0};
};

/// One pipe to one helper. send() writes all of the data; recv() returns at least one byte when ok.
/// A deadline of time_point::max() means none. One thread may send while another receives. A send()
/// that finds the helper's end gone, or that runs after the channel closed, returns closed and leaves
/// recv() able to return what the helper sent before it left. close() is safe from any thread, may be called again, does not block, and
/// makes a blocked send() or recv() return.
class YUZU_EXPORT HelperChannel {
public:
    virtual ~HelperChannel() = default;
    /// The session the operating system says the peer is in; nullopt when it cannot say.
    [[nodiscard]] virtual std::optional<std::uint32_t> peer_session_id() = 0;
    [[nodiscard]] virtual ChannelStatus send(std::span<const std::byte> data,
                                        std::chrono::steady_clock::time_point until) = 0;
    [[nodiscard]] virtual ChannelRead recv(std::span<std::byte> buffer,
                                        std::chrono::steady_clock::time_point until) = 0;
    virtual void close() noexcept = 0;
};

struct StartError {
    std::string provenance; ///< the target's not_reachable provenance token
};

/// The operating system's part. Both calls return by `until` and may run on several threads at
/// once.
class YUZU_EXPORT SessionBackend {
public:
    virtual ~SessionBackend() = default;
    [[nodiscard]] virtual SessionListing
    list_sessions(std::chrono::steady_clock::time_point until) = 0;
    /// Start a helper in the target's session and return the connected pipe to it.
    [[nodiscard]] virtual std::expected<std::unique_ptr<HelperChannel>, StartError>
    start_helper(const SessionTarget& target, std::chrono::steady_clock::time_point until) = 0;
};

enum class FrameReadError { closed, timeout, bad_length };

/// Read one whole frame (session_bridge_wire.hpp), length prefix included. The announced length is
/// checked before room is made for the body.
[[nodiscard]] YUZU_EXPORT std::expected<std::string, FrameReadError>
read_frame(HelperChannel& channel, std::chrono::steady_clock::time_point until);

struct RouteRequest {
    RouteKind kind{RouteKind::session_call};
    const YuzuPluginDescriptor* descriptor{nullptr};
    std::string_view action;
    std::span<const YuzuParam> params;
    std::string_view origin_command_id; ///< empty when no server command asked
};

class YUZU_EXPORT SessionBridge;

/// The process-wide bridge the daemon hands session actions to. Null: they answer not_reachable.
YUZU_EXPORT void set_session_router(SessionBridge* bridge) noexcept;
[[nodiscard]] YUZU_EXPORT SessionBridge* session_router() noexcept;

/// Poke the process-wide bridge, if there is one. For the service control handler, which calls it
/// from the SCM's thread while the agent is alive (service_win.cpp holds the agent's lock).
YUZU_EXPORT void poke_session_bridge() noexcept;

/// This platform's backend, or null when it has none.
[[nodiscard]] std::unique_ptr<SessionBackend> make_platform_session_backend();

/// Resolves the durable claim of a command in the agent's command dedup store, with the serialised
/// terminal frame it should replay. Empty when there is no dedup store.
using ClaimRecorder =
    std::function<RecordOutcome(std::string_view command_id, std::string_view response)>;

/// The clocks and the random source of the bridge, and its one reach into the dedup store, all
/// injected so a test can move time and script a store.
struct BridgeEnv {
    std::chrono::steady_clock::time_point (*steady)();
    std::int64_t (*wall)();                           ///< seconds since the Unix epoch
    void (*random)(std::uint8_t* out, std::size_t n); ///< the OS CSPRNG; throws when it cannot
    ClaimRecorder record_claim;
    /// The agent's store was moved aside and started empty at this start, so a survey stored
    /// before it is gone from this device: a read that finds none says so (`bridge:store_reset`).
    /// The same holds for a standing collector's switch and day records: a read that holds neither
    /// says so.
    bool store_reset{false};
};

/// The real clocks and the OS CSPRNG.
[[nodiscard]] YUZU_EXPORT BridgeEnv system_bridge_env(ClaimRecorder record_claim);

/// A plugin file a helper may load, and the descriptor of the copy the daemon has loaded (kept to
/// find a collector's storage keys when a stored survey is started again after a restart).
struct BridgePlugin {
    ListedPlugin file;
    const YuzuPluginDescriptor* descriptor{nullptr};
};

class YUZU_EXPORT SessionBridge final {
public:
    /// `store` and `metrics` must outlive the bridge, and so must the descriptors in `plugins`.
    /// Returns once the stored surveys have been read (or after kStoreWait): a command redelivered
    /// after a crash finds its claim already resolved.
    SessionBridge(std::vector<BridgePlugin> plugins, std::unique_ptr<SessionBackend> backend,
                  IJournalStore& store, yuzu::MetricsRegistry& metrics, BridgeEnv env);
    ~SessionBridge();
    SessionBridge(const SessionBridge&) = delete;
    SessionBridge& operator=(const SessionBridge&) = delete;

    [[nodiscard]] RouteReply route(const RouteRequest& request);

    /// The answer a survey command gave when it created its stream, for a delivery of the same
    /// command id that has no answer of its own: the stored terminal replay (`is_replay_stored`),
    /// or a claim a crash left in flight on a record loaded at start. Empty otherwise.
    [[nodiscard]] std::vector<std::string> replay_rows(std::string_view command_id,
                                                       bool is_replay_stored);

    /// Say goodbye to every helper, close the channels, fail the pending calls and join the
    /// bridge's threads; clears the process router if it is this bridge. Safe to call again. A
    /// route() still running returns not_reachable, so the object must outlive it.
    void stop() noexcept;

    /// Look at the deadlines again now: the clock has moved, or a session has changed (a sign-in, a
    /// sign-out, an unlock). Safe from any thread.
    void poke() noexcept;

    /// End the wait of every call parked on a helper's answer, as if its time had run out: the
    /// helper is told to stop (Cancel, then the stop grace) and the call answers `status|timeout`
    /// with provenance `bridge:released`. For a command stream that has ended: the answer could not
    /// be delivered, and the pool join waits for the thread. Calls that begin afterwards are not
    /// affected. Safe from any thread.
    void release_calls() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace yuzu::agent
