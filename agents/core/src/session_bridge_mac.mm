// session_bridge_mac.mm -- the macOS user-session backend: the helper's channel to the daemon over XPC, and
// the daemon's side that starts a helper in a user's session and accepts its connection.
//
// The daemon LISTENS on a Mach service in the system domain (the LaunchDaemon plist declares it), the OS
// starts the helper in the user's session (mac_session_trigger.cpp, launchctl kickstart), and the helper
// DIALS the service: the same shape as the Windows pipe and task. No public call reaches another user's
// login session from a root daemon, so the helper cannot be dialled from the daemon's side.
//
//   * One XPC message carries one whole wire frame (session_bridge_wire.hpp) as one data value: the one
//     shared decoder reads it, never a field of the message.
//   * A frame is sent with a reply expected. The receiver answers once the frame is in its bounded
//     inbox, so a peer that stops reading costs its sender one frame and its deadline, never an
//     unbounded queue in the XPC library. One frame per direction is unacknowledged at a time.
//   * XPC shows the listener a peer only when the peer's first message arrives, so the helper's first
//     message is a knock: an empty dictionary.
//   * The peer is proved by the operating system, never by a process id: the listener's code-signing
//     requirement (session_bridge_mac_rules.hpp, peer_requirement) refuses every connection whose code
//     does not meet it, and the peer's effective user id and audit session id come from the public
//     getters. The audit session id is the bridge's session id; the portable check refuses a helper that
//     is in another session (wrong_session).
//
// ARC owns every XPC object here: no xpc_release is spelled. Every block body is contained(): nothing
// thrown reaches the XPC library's frames.

#include "hard_exit.hpp"
#include "mac_gui_sessions.hpp"
#include "mac_session_trigger.hpp"
#include "session_bridge.hpp"
#include "session_bridge_mac_rules.hpp"
#include "session_bridge_mac_state.hpp"
#include "session_helper.hpp"

#include <spdlog/spdlog.h>

#include <dispatch/dispatch.h>
#include <xpc/xpc.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::agent {

namespace {

using Clock = std::chrono::steady_clock;
using SteadyTime = Clock::time_point;

/// How long a start waits for the helper to dial in after launchd was told to start it. A start that
/// replaces a running instance took 1.04 s with the helper's launchd throttle set to one second (stand-in
/// measurement on one Mac, memo outcome 6), a first start 28 ms; the bound is ten times the slower.
constexpr std::chrono::seconds kMacConnectBound{10};
/// How long a received frame may wait for room in the inbox. A reader that does not drain two frames in
/// this time is wedged: the channel is closed rather than hold the connection's queue for ever.
constexpr std::chrono::seconds kMacInboxPushBound{10};

std::chrono::milliseconds time_left(SteadyTime until) {
    return (std::max)(std::chrono::milliseconds::zero(),
                      std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now()));
}

std::unexpected<StartError> start_error(std::string_view token) {
    return std::unexpected{StartError{std::string{token}}};
}

// ── One connection's shared state ────────────────────────────────────────────

/// What the connection's event handler, the reply blocks and the channel share. Held by shared_ptr by
/// every one of them, so a block that runs after the channel has gone finds it alive.
class ChannelState {
public:
    /// `expect_knock`: the peer's first message is its knock (the daemon's side of a connection).
    explicit ChannelState(bool expect_knock) : first_{expect_knock} {}

    FrameInbox inbox{kMaxInboxBytes};

    /// True once, for the first message of an `expect_knock` connection; false for every later one.
    bool take_first() noexcept { return first_.exchange(false); }

    /// The waiter for the next send's acknowledgement, or null when the channel is closed.
    std::shared_ptr<AckWaiter> begin_send() {
        const std::lock_guard lock{mu_};
        if (closed_)
            return nullptr;
        pending_ = std::make_shared<AckWaiter>();
        return pending_;
    }

    /// The channel is over: nothing more is accepted, every waiter returns, queued frames stay
    /// readable. Idempotent, never blocks.
    void shut() noexcept {
        std::shared_ptr<AckWaiter> pending;
        {
            const std::lock_guard lock{mu_};
            closed_ = true;
            pending = std::move(pending_);
        }
        inbox.close();
        if (pending)
            pending->settle(AckResult::closed);
    }

private:
    std::atomic<bool> first_;
    std::mutex mu_;
    std::shared_ptr<AckWaiter> pending_;
    bool closed_{false};
};

/// What to do with the connection a bad event came from: end it, so the peer's blocked send returns.
void refuse(const std::shared_ptr<ChannelState>& state, xpc_connection_t from) {
    state->shut();
    if (from != nullptr)
        xpc_connection_cancel(from);
}

/// The body of every event of a connection: an error ends the channel, the knock is taken, a frame goes
/// into the inbox and is acknowledged, and anything else ends the connection.
void on_event(const std::shared_ptr<ChannelState>& state, xpc_object_t event) {
    const xpc_type_t type = xpc_get_type(event);
    if (type == XPC_TYPE_ERROR) {
        state->shut(); // the peer went away, or the connection was cancelled
        return;
    }
    if (type != XPC_TYPE_DICTIONARY) {
        refuse(state, nullptr);
        return;
    }
    xpc_connection_t from = xpc_dictionary_get_remote_connection(event);
    std::optional<std::span<const std::byte>> frame;
    std::size_t length = 0;
    if (const void* data = xpc_dictionary_get_data(event, kMacFrameKey.data(), &length))
        frame = std::span<const std::byte>{static_cast<const std::byte*>(data), length};
    switch (classify_message(state->take_first(), xpc_dictionary_get_count(event), frame)) {
    case MessageClass::knock:
        return;
    case MessageClass::reject:
        refuse(state, from);
        return;
    case MessageClass::frame:
        break;
    }
    // A frame is sent with a reply expected; a message that cannot be answered is not the protocol.
    xpc_object_t reply = xpc_dictionary_create_reply(event);
    if (reply == nullptr) {
        refuse(state, from);
        return;
    }
    const PushResult pushed = state->inbox.push_wait(
        std::string{reinterpret_cast<const char*>(frame->data()), frame->size()},
        Clock::now() + kMacInboxPushBound);
    if (pushed != PushResult::pushed) {
        refuse(state, from);
        return;
    }
    xpc_connection_send_message(from, reply);
}

// ── One connection, owned ────────────────────────────────────────────────────

/// An XPC connection with its state, its reply queue and the audit session id of its peer. The
/// destructor ends the connection, so a link that is dropped (a peer nobody expected, a start that gave
/// up) cannot outlive its owner.
class XpcLink {
public:
    XpcLink(xpc_connection_t connection, std::shared_ptr<ChannelState> state,
            dispatch_queue_t reply_queue, std::optional<std::uint32_t> asid)
        : connection_{connection}, reply_queue_{reply_queue}, state_{std::move(state)}, asid_{asid} {}
    XpcLink(const XpcLink&) = delete;
    XpcLink& operator=(const XpcLink&) = delete;
    XpcLink(XpcLink&& other) noexcept
        : connection_{other.connection_}, reply_queue_{other.reply_queue_},
          state_{std::move(other.state_)}, asid_{other.asid_} {
        other.connection_ = nullptr;
        other.reply_queue_ = nullptr;
    }
    XpcLink& operator=(XpcLink&&) = delete;
    ~XpcLink() { shut(); }

    /// End the channel and cancel the connection. Idempotent; safe from any thread.
    void shut() noexcept {
        if (connection_ == nullptr)
            return;
        state_->shut();
        xpc_connection_cancel(connection_);
    }

    [[nodiscard]] xpc_connection_t connection() const { return connection_; }
    [[nodiscard]] dispatch_queue_t reply_queue() const { return reply_queue_; }
    [[nodiscard]] const std::shared_ptr<ChannelState>& state() const { return state_; }
    [[nodiscard]] std::optional<std::uint32_t> asid() const { return asid_; }

private:
    xpc_connection_t connection_;
    dispatch_queue_t reply_queue_;
    std::shared_ptr<ChannelState> state_;
    std::optional<std::uint32_t> asid_;
};

/// Wire one connection into a link and activate it: its event handler on its own serial queue, its
/// reply queue made. A connection is never left inactive: the library crashes on the last release of
/// one that was not activated, so the link takes ownership and the activation in one function.
XpcLink make_link(xpc_connection_t connection, bool expect_knock, std::optional<std::uint32_t> asid) {
    auto state = std::make_shared<ChannelState>(expect_knock);
    xpc_connection_set_target_queue(
        connection, dispatch_queue_create("com.yuzu.session-bridge.events", DISPATCH_QUEUE_SERIAL));
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        contained([&] { on_event(state, event); }, [&] { state->shut(); });
    });
    XpcLink link{connection, std::move(state),
                 dispatch_queue_create("com.yuzu.session-bridge.replies", DISPATCH_QUEUE_SERIAL), asid};
    xpc_connection_activate(connection);
    return link;
}

// ── The channel ──────────────────────────────────────────────────────────────

/// The HelperChannel contract (session_bridge.hpp) over one XPC connection.
class XpcChannel final : public HelperChannel {
public:
    explicit XpcChannel(XpcLink link) : link_{std::move(link)} {}

    std::optional<std::uint32_t> peer_session_id() override { return link_.asid(); }

    /// One whole frame per call (every caller passes one), sent with a reply expected, and answered
    /// when the receiver has it in its inbox: ok on that reply, closed on an error reply or once the
    /// channel is closed, timeout at `until`. A reply that is not the acknowledgement closes it.
    ChannelStatus send(std::span<const std::byte> data, SteadyTime until) override {
        const std::lock_guard lock{send_mu_};
        if (!is_whole_frame(data)) {
            close();
            return ChannelStatus::closed;
        }
        const std::shared_ptr<AckWaiter> waiter = link_.state()->begin_send();
        if (!waiter)
            return ChannelStatus::closed;
        xpc_object_t message = xpc_dictionary_create(nullptr, nullptr, 0);
        xpc_dictionary_set_data(message, kMacFrameKey.data(), data.data(), data.size());
        const std::shared_ptr<ChannelState> state = link_.state();
        xpc_connection_send_message_with_reply(
            link_.connection(), message, link_.reply_queue(), ^(xpc_object_t reply) {
                contained(
                    [&] {
                        const bool is_dictionary = xpc_get_type(reply) == XPC_TYPE_DICTIONARY;
                        const std::size_t keys = is_dictionary ? xpc_dictionary_get_count(reply) : 0;
                        switch (classify_reply(xpc_get_type(reply) == XPC_TYPE_ERROR, is_dictionary, keys)) {
                        case ReplyClass::ack:
                            waiter->settle(AckResult::ok);
                            break;
                        case ReplyClass::closed:
                            waiter->settle(AckResult::closed);
                            break;
                        case ReplyClass::reject:
                            state->shut(); // settles this waiter too; send() cancels the connection
                            break;
                        }
                    },
                    [&] { waiter->settle(AckResult::closed); });
            });
        switch (waiter->wait(until)) {
        case AckResult::ok:
            return ChannelStatus::ok;
        case AckResult::timeout:
            return ChannelStatus::timeout;
        case AckResult::closed:
            break;
        }
        close();
        return ChannelStatus::closed;
    }

    ChannelRead recv(std::span<std::byte> buffer, SteadyTime until) override {
        return link_.state()->inbox.pop_into(buffer, until);
    }

    /// Never takes the send mutex: it ends the channel, which wakes a blocked send(), recv() and a
    /// handler waiting for room in the inbox.
    void close() noexcept override { link_.shut(); }

private:
    XpcLink link_;
    std::mutex send_mu_;
};

// ── The daemon's side ────────────────────────────────────────────────────────

/// The listener's shared state: the helpers expected to dial in, and whether the listener is dead.
struct ListenerCore {
    PeerWaiters<XpcLink> waiters;
    std::atomic<bool> broken{false};
};

/// A connection the listener accepted: its identity from the public getters, handed to the start that
/// expects a helper of that user id. A peer nobody expects, or any peer of a listener that is broken (its
/// code-signing requirement was refused), is dropped: its link ends the connection.
void accept_peer(const std::shared_ptr<ListenerCore>& core, xpc_connection_t peer) {
    const auto uid = static_cast<std::uint32_t>(xpc_connection_get_euid(peer));
    const auto asid = static_cast<std::uint32_t>(xpc_connection_get_asid(peer));
    XpcLink link = make_link(peer, /*expect_knock=*/true, asid);
    if (core->broken.load() || !core->waiters.deliver(uid, link))
        spdlog::warn("session bridge: a helper that no start expects dialled in (uid {})", uid);
}

/// The listener connection, cancelled by its destructor: a connection must be cancelled before its last
/// release.
class ListenerHandle {
public:
    ListenerHandle() = default;
    explicit ListenerHandle(xpc_connection_t connection) : connection_{connection} {}
    ListenerHandle(const ListenerHandle&) = delete;
    ListenerHandle& operator=(const ListenerHandle&) = delete;
    ListenerHandle(ListenerHandle&& other) noexcept : connection_{other.connection_} {
        other.connection_ = nullptr;
    }
    ListenerHandle& operator=(ListenerHandle&& other) noexcept {
        // Swap: what this held is cancelled when `other` goes.
        xpc_connection_t held = connection_;
        connection_ = other.connection_;
        other.connection_ = held;
        return *this;
    }
    ~ListenerHandle() {
        if (connection_ != nullptr)
            xpc_connection_cancel(connection_);
    }
    [[nodiscard]] xpc_connection_t get() const { return connection_; }

private:
    xpc_connection_t connection_{nullptr};
};

class MacSessionBackend final : public SessionBackend {
public:
    MacSessionBackend() = default;
    MacSessionBackend(const MacSessionBackend&) = delete;
    MacSessionBackend& operator=(const MacSessionBackend&) = delete;

    SessionListing list_sessions(SteadyTime until) override {
        const auto bound = (std::min)(kGuiSessionsDeadline, time_left(until));
        if (bound.count() <= 0)
            return {}; // no time left: the list is unknown, which no rule trusts
        return resolve_mac_sessions(read_gui_sessions(bound));
    }

    std::expected<std::unique_ptr<HelperChannel>, StartError>
    start_helper(const SessionTarget& target, SteadyTime until) override {
        const auto uid = uid_of_user_key(target.user_key);
        if (!uid)
            return start_error(kMacNoUserKey);
        // Before any listener or launchctl run: a build with no signing identity never spawns or
        // opens XPC.
        const auto requirement = peer_requirement(YUZU_MAC_SESSION_PEER_IDENTITY);
        if (!requirement)
            return start_error(kMacPeerIdentityUnset);
        if (!ensure_listener(*requirement))
            return start_error(kMacServiceUnavailable);
        // The slot first, so a helper that dials in at once finds it.
        auto slot = core_->waiters.expect(*uid);
        if (!slot)
            return start_error(kMacStartInProgress);
        const auto kick_bound = (std::min)(kSessionKickDeadline, time_left(until));
        if (kick_bound.count() <= 0)
            return start_error(kMacTriggerDeadline);
        if (std::string failure = kick_session_helper(*uid, kick_bound); !failure.empty())
            return start_error(failure);
        auto peer = slot->wait((std::min)(until, Clock::now() + kMacConnectBound));
        if (!peer)
            return start_error(core_->broken.load() ? kMacServiceUnavailable : kMacConnectTimeout);
        return std::unique_ptr<HelperChannel>{std::make_unique<XpcChannel>(std::move(*peer))};
    }

private:
    /// The listener, made once on first use: the code-signing requirement set before it is activated.
    /// False when the service cannot be listened on (a requirement the library refuses, or a name
    /// launchd does not give this process).
    bool ensure_listener(const std::string& requirement) {
        const std::lock_guard lock{listener_mu_};
        if (listener_tried_)
            return listener_.get() != nullptr && !core_->broken.load();
        listener_tried_ = true;
        ListenerHandle listener{xpc_connection_create_mach_service(
            kMacBridgeService.data(),
            dispatch_queue_create("com.yuzu.session-bridge.listener", DISPATCH_QUEUE_SERIAL),
            XPC_CONNECTION_MACH_SERVICE_LISTENER)};
        if (listener.get() == nullptr)
            return false;
        const std::shared_ptr<ListenerCore> core = core_;
        xpc_connection_set_event_handler(listener.get(), ^(xpc_object_t event) {
            contained(
                [&] {
                    if (xpc_get_type(event) == XPC_TYPE_CONNECTION)
                        accept_peer(core, (xpc_connection_t)event);
                    else if (event == XPC_ERROR_CONNECTION_INVALID)
                        core->broken.store(true); // launchd does not own the name, or it was cancelled
                },
                [&] {});
        });
        const bool accepted =
            xpc_connection_set_peer_code_signing_requirement(listener.get(), requirement.c_str()) == 0;
        if (!accepted) {
            // Broken before it is active, so no peer reaches a start through a listener with no
            // requirement; it is activated only because the library crashes on the release of a
            // connection that never was, and the handle cancels it on the way out.
            core_->broken.store(true);
            spdlog::error("session bridge: the peer code-signing requirement was refused");
        }
        xpc_connection_activate(listener.get());
        if (!accepted)
            return false;
        listener_ = std::move(listener);
        return true;
    }

    const std::shared_ptr<ListenerCore> core_{std::make_shared<ListenerCore>()};
    std::mutex listener_mu_;
    bool listener_tried_{false};
    ListenerHandle listener_;
};

} // namespace

std::unique_ptr<SessionBackend> make_platform_session_backend() {
    return std::make_unique<MacSessionBackend>();
}

// ── The helper's side ────────────────────────────────────────────────────────

namespace {
// What the helper process answers with when its loop does not end cleanly. The argument refusal, 2, is
// the program's own (session_helper_mac_main.mm), as the Windows helper's.
constexpr int kExitProtocolError = 4;
constexpr int kExitWedged = 5;
} // namespace

int run_mac_session_helper() {
    // The daemon's Mach service, in the system domain. A name nobody owns is an invalid connection: the
    // loop's first read then ends it.
    XpcLink link = make_link(
        xpc_connection_create_mach_service(kMacBridgeService.data(), nullptr,
                                           XPC_CONNECTION_MACH_SERVICE_PRIVILEGED),
        /*expect_knock=*/false, std::nullopt);
    // XPC shows the daemon this peer only at its first message: the knock, an empty dictionary.
    xpc_connection_send_message(link.connection(), xpc_dictionary_create(nullptr, nullptr, 0));
    XpcChannel channel{std::move(link)};

    HelperExit ended = run_session_helper(channel, HelperTimes{});
    int code = 0;
    switch (ended.end) {
    case HelperEnd::idle:
    case HelperEnd::channel_closed:
        code = 0;
        break;
    case HelperEnd::protocol_error:
        code = kExitProtocolError;
        break;
    case HelperEnd::wedged:
        code = kExitWedged;
        break;
    }
    // A worker still running (a form on screen, a wedged plugin call) cannot be stopped from outside its
    // own thread, and a std::thread destroyed while joinable ends the process badly. The helper's whole
    // job is over: end the process, which takes the workers with it (hard_exit.hpp).
    if (!ended.workers.empty())
        hard_exit(code);
    return code;
}

} // namespace yuzu::agent
