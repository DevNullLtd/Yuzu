// session_bridge.cpp -- see session_bridge.hpp. One absolute deadline covers every phase of a call;
// one reader thread per channel; one bridge thread for the daemon's own deadlines.

#include "session_bridge.hpp"

#include <session_bridge_wire.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <thread>
#include <utility>

namespace yuzu::agent {

static_assert(is_reserved_plugin_name(kBridgeKvNamespace),
              "kBridgeKvNamespace must be a reserved plugin name (plugin_loader.hpp)");
static_assert(std::size(kBridgeEventNames) ==
              static_cast<std::size_t>(BridgeEvent::reopen_deferred) + 1);

namespace {

namespace wire = yuzu::shared::session_wire;
using SteadyTime = std::chrono::steady_clock::time_point;

std::atomic<SessionRouter*> g_session_router{nullptr};

std::span<const std::byte> bytes_of(std::string_view s) {
    return std::as_bytes(std::span{s.data(), s.size()});
}

/// A call a helper was asked to run, until its Result arrives or the channel ends.
struct PendingCall {
    bool done{false};
    std::optional<wire::Result> result;
    std::optional<SteadyTime> stop_by; // told to stop: the channel is closed when this passes
};

struct Channel {
    Channel(std::string sid, std::unique_ptr<HelperChannel> pipe)
        : user_sid{std::move(sid)}, io{std::move(pipe)} {}
    ~Channel() { shut(); }
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;

    /// Close the pipe and join the reader.
    void shut() noexcept {
        io->close();
        const std::lock_guard lock(join_mu);
        if (reader.joinable())
            reader.join();
    }

    const std::string user_sid;
    const std::unique_ptr<HelperChannel> io;
    std::timed_mutex send_mu; // a call's storage snapshot is read and its frame sent under one hold
    std::mutex mu;            // guards the five members below
    std::condition_variable changed;
    std::map<std::uint32_t, std::shared_ptr<PendingCall>> pending;
    std::uint32_t last_id{0};
    bool dead{false};     // the reader has ended
    bool idle_bye{false}; // the helper said it was leaving because it was idle
    std::mutex join_mu;
    std::thread reader;
};

/// What every target of one call shares.
struct CallContext {
    const char* plugin;
    std::string action;
    std::span<const char* const> storage_keys;
    std::vector<wire::KeyValue> params;
    SteadyTime until;
};

void unreachable_target(TargetReport& report, std::string provenance) {
    report.outcome = TargetOutcome::not_reachable;
    report.provenance = std::move(provenance);
}

void failed_target(TargetReport& report, std::string error, std::string provenance) {
    report.outcome = TargetOutcome::failed;
    report.error = std::move(error);
    report.provenance = std::move(provenance);
}

} // namespace

void set_session_router(SessionRouter* router) noexcept { g_session_router.store(router); }

SessionRouter* session_router() noexcept { return g_session_router.load(); }

std::unique_ptr<SessionBackend> make_platform_session_backend() { return nullptr; }

std::expected<std::string, FrameReadError> read_frame(HelperChannel& channel, SteadyTime until) {
    std::string frame(wire::kLengthBytes, '\0');
    std::size_t have = 0;
    const auto fill = [&]() -> std::optional<FrameReadError> {
        while (have < frame.size()) {
            const auto room = std::as_writable_bytes(std::span{frame}).subspan(have);
            const ChannelRead r = channel.recv(room, until);
            if (r.status == ChannelStatus::timeout)
                return FrameReadError::timeout;
            if (r.status != ChannelStatus::ok || r.bytes == 0 || r.bytes > room.size())
                return FrameReadError::closed;
            have += r.bytes;
        }
        return std::nullopt;
    };
    if (const auto error = fill())
        return std::unexpected(*error);
    const auto body = wire::body_length(bytes_of(frame));
    if (!body)
        return std::unexpected(FrameReadError::bad_length);
    frame.resize(wire::kLengthBytes + *body);
    if (const auto error = fill())
        return std::unexpected(*error);
    return frame;
}

struct SessionBridge::Impl {
    Impl(std::unique_ptr<SessionBackend> b, IJournalStore& s, yuzu::MetricsRegistry& m, SteadyNow n)
        : backend{std::move(b)}, store{s}, metrics{m}, now{n} {}

    const std::unique_ptr<SessionBackend> backend;
    IJournalStore& store;
    yuzu::MetricsRegistry& metrics;
    const SteadyNow now;
    std::string hello; // encoded once; empty when the plugin list cannot be sent

    std::mutex mu; // guards the four members below; taken before any Channel::mu
    std::condition_variable wake;
    std::map<std::uint32_t, std::shared_ptr<Channel>> channels; // by session id
    std::map<std::uint32_t, std::shared_ptr<std::timed_mutex>> session_locks;
    bool stopping{false};
    bool poked{false};
    std::thread timer;

    void count(BridgeEvent event, std::size_t n = 1) {
        const auto name = kBridgeEventNames[static_cast<std::size_t>(event)];
        metrics.counter(std::string{kBridgeEventsMetric}, {{"event", std::string{name}}})
            .increment(static_cast<double>(n));
    }

    void wake_timer() {
        {
            const std::lock_guard lock(mu);
            poked = true;
        }
        wake.notify_all();
    }

    RouteReply call(const RouteRequest& request);
    TargetReport run_target(const SessionTarget& target, const CallContext& ctx) noexcept;
    std::shared_ptr<Channel> acquire(const SessionTarget& target, SteadyTime until,
                                     TargetReport& report);
    bool exchange(Channel& channel, const CallContext& ctx, TargetReport& report);
    bool send_call(Channel& channel, std::uint32_t id, const CallContext& ctx,
                   TargetReport& report);
    void send_bounded(Channel& channel, std::uint32_t id, wire::Body body, SteadyTime until);
    void read_loop(Channel& channel) noexcept;
    void timer_loop();
};

RouteReply SessionBridge::Impl::call(const RouteRequest& request) {
    const SessionDeclarations decl = session_declarations(request.descriptor);
    const YuzuSessionAction* action = find_session_action(decl, request.action, kHostSessionOs);
    if (action == nullptr)
        return not_reachable_reply("bridge:not_a_session_action");
    // One absolute deadline over every phase.
    const std::chrono::seconds deadline{
        action->deadline_seconds != 0 ? action->deadline_seconds : kDefaultSessionDeadlineSeconds};
    CallContext ctx{request.descriptor->name, std::string{request.action}, decl.storage_keys, {},
                    now() + deadline};

    std::string_view session_user;
    for (const YuzuParam& p : request.params) {
        if (p.key == nullptr)
            continue;
        const std::string_view key{p.key};
        const std::string_view value{p.value ? p.value : ""};
        if (key == kParamSessionUser)
            session_user = value;
        else if (key != kParamAnswerWindow)
            ctx.params.push_back({std::string{key}, std::string{value}});
    }

    const SessionListing listing = backend->list_sessions(ctx.until);
    if (listing.state == ListingState::unavailable)
        return not_reachable_reply(now() >= ctx.until ? "bridge:list_timeout"
                                                      : "bridge:sessions_unavailable");
    const auto targets = select_targets(listing, session_user);
    if (!targets)
        return error_reply(targets.error(), YUZU_RESULT_STATUS_CONSTRAINED,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:too_many_sessions");
    if (targets->empty())
        return not_reachable_reply("bridge:no_session");

    // Every target at once: a dialog open in one session must not use up another's time.
    std::vector<TargetReport> reports(targets->size());
    std::vector<std::thread> others;
    others.reserve(targets->size() - 1);
    for (std::size_t i = 1; i < targets->size(); ++i) {
        const SessionTarget& target = (*targets)[i];
        try {
            others.emplace_back(
                [this, &ctx, &target, &report = reports[i]] { report = run_target(target, ctx); });
        } catch (const std::exception& e) {
            spdlog::warn("session bridge: no thread for session {} ({}); running it in turn",
                         target.session_id, e.what());
            reports[i] = run_target(target, ctx);
        }
    }
    reports[0] = run_target(targets->front(), ctx);
    for (auto& thread : others)
        thread.join();
    return compose_call_output(reports);
}

TargetReport SessionBridge::Impl::run_target(const SessionTarget& target,
                                             const CallContext& ctx) noexcept {
    TargetReport report;
    try {
        report.target = target;
        if (target.user_sid.empty()) {
            // No SID, no pipe access rule: nothing is started, and the session is never left out.
            unreachable_target(report, "bridge:sid_unresolved");
            return report;
        }
        // A helper that left because it was idle, before answering, is replaced once.
        for (int attempt = 0; attempt < 2; ++attempt) {
            const auto channel = acquire(target, ctx.until, report);
            if (!channel || exchange(*channel, ctx, report))
                return report;
        }
        unreachable_target(report, "bridge:helper_idle_exit");
    } catch (const std::exception& e) {
        spdlog::error("session bridge: session {}: {}", target.session_id, e.what());
        failed_target(report, "bridge error", "bridge:error");
    } catch (...) {
        failed_target(report, "bridge error", "bridge:error");
    }
    return report;
}

/// The live channel for the target's session and user, or a new one whose helper has been checked
/// and greeted. Null: `report` says why.
std::shared_ptr<Channel> SessionBridge::Impl::acquire(const SessionTarget& target, SteadyTime until,
                                                      TargetReport& report) {
    std::shared_ptr<std::timed_mutex> session;
    {
        const std::lock_guard lock(mu);
        auto& slot = session_locks[target.session_id];
        if (!slot)
            slot = std::make_shared<std::timed_mutex>();
        session = slot;
    }
    const std::unique_lock held(*session, until - now());
    if (!held) {
        unreachable_target(report, "bridge:lock_timeout");
        return nullptr;
    }

    {
        std::vector<std::shared_ptr<Channel>> gone; // dropped after mu: the last owner joins
        const std::lock_guard lock(mu);
        if (stopping) {
            unreachable_target(report, "bridge:stopped");
            return nullptr;
        }
        // Drop every channel that has ended, so a signed-out session leaves no reader to be
        // joined later, and this session's when the session is another user's now.
        std::erase_if(channels, [&](const auto& entry) {
            const auto& [session_id, channel] = entry;
            const std::lock_guard channel_lock(channel->mu);
            const bool another_user =
                session_id == target.session_id && channel->user_sid != target.user_sid;
            if (!another_user && !channel->dead && !channel->idle_bye)
                return false;
            channel->io->close();
            gone.push_back(channel);
            return true;
        });
        if (const auto it = channels.find(target.session_id); it != channels.end())
            return it->second;
    }

    auto started = backend->start_helper(target, kHelperIdle, until);
    if (!started) {
        count(BridgeEvent::start_failed);
        unreachable_target(report, now() >= until ? "bridge:start_timeout"
                                                  : started.error().provenance);
        return nullptr;
    }
    auto channel = std::make_shared<Channel>(target.user_sid, std::move(*started));
    HelperChannel& io = *channel->io;
    // On any refusal the channel goes out of scope, which closes the pipe.
    const auto refuse = [&](BridgeEvent event, std::string why) {
        count(event);
        unreachable_target(report, std::move(why));
        return std::shared_ptr<Channel>{};
    };
    // The helper must be in the session it was started for.
    if (io.peer_session_id() != target.session_id)
        return refuse(BridgeEvent::wrong_session, "bridge:wrong_session");
    if (now() >= until)
        return refuse(BridgeEvent::start_failed, "bridge:peer_timeout");
    if (hello.empty())
        return refuse(BridgeEvent::start_failed, "bridge:hello_refused");
    if (const ChannelStatus sent = io.send(bytes_of(hello), until); sent != ChannelStatus::ok)
        return refuse(BridgeEvent::start_failed, sent == ChannelStatus::timeout
                                                     ? "bridge:hello_timeout"
                                                     : "bridge:hello_failed");
    const auto answer = read_frame(io, (std::min)(until, now() + kHelloTimeout));
    if (!answer) {
        if (answer.error() == FrameReadError::bad_length)
            count(BridgeEvent::frame_rejected);
        return refuse(BridgeEvent::start_failed, answer.error() == FrameReadError::timeout
                                                     ? "bridge:hello_ack_timeout"
                                                     : "bridge:hello_failed");
    }
    const auto frame = wire::decode_frame(bytes_of(*answer));
    const auto* ack = frame ? std::get_if<wire::HelloAck>(&frame->body) : nullptr;
    if (ack == nullptr || ack->version != wire::kProtocolVersion) {
        count(BridgeEvent::frame_rejected);
        return refuse(BridgeEvent::start_failed, "bridge:hello_refused");
    }
    count(BridgeEvent::helper_started);

    const std::lock_guard lock(mu);
    if (stopping) {
        unreachable_target(report, "bridge:stopped");
        return nullptr;
    }
    channel->reader = std::thread([this, raw = channel.get()] { read_loop(*raw); });
    channels.insert_or_assign(target.session_id, channel);
    return channel;
}

/// Run the call on an open channel. False: the helper left idle before answering.
bool SessionBridge::Impl::exchange(Channel& channel, const CallContext& ctx, TargetReport& report) {
    const auto call = std::make_shared<PendingCall>();
    std::uint32_t id = 0;
    {
        const std::lock_guard lock(channel.mu);
        if (channel.idle_bye)
            return false;
        if (channel.dead) {
            unreachable_target(report, "bridge:channel_closed");
            return true;
        }
        if (channel.pending.size() >= kMaxCallsPerHelper) {
            report.outcome = TargetOutcome::busy;
            report.provenance = "bridge:busy";
            return true;
        }
        id = ++channel.last_id;
        channel.pending.emplace(id, call);
    }
    if (!send_call(channel, id, ctx, report)) {
        const std::lock_guard lock(channel.mu);
        channel.pending.erase(id);
        return true;
    }

    std::unique_lock lock(channel.mu);
    while (!call->done && now() < ctx.until)
        channel.changed.wait_for(lock, ctx.until - now());
    if (!call->done) {
        // The call keeps its slot until it answers or the channel closes.
        call->stop_by = now() + kStopGrace;
        lock.unlock();
        count(BridgeEvent::call_timeout);
        send_bounded(channel, id, wire::Cancel{}, now() + kHelperSendBound);
        wake_timer();
        report.outcome = TargetOutcome::timeout;
        report.provenance = "bridge:call_timeout";
        return true;
    }
    if (!call->result) {
        if (channel.idle_bye)
            return false;
        unreachable_target(report, "bridge:channel_closed");
        return true;
    }
    const wire::Result result = std::move(*call->result);
    lock.unlock();

    // Everything from the helper is untrusted: clamp it, and reduce its rows before they are kept.
    auto rows = wire::sanitize_output(result.output);
    if (rows.dropped != 0)
        count(BridgeEvent::row_dropped, rows.dropped);
    report.outcome = TargetOutcome::result;
    report.rc = result.rc;
    report.status = wire::clamp_status(result.status);
    report.completeness = wire::clamp_completeness(result.completeness);
    report.truncated = result.truncated != 0;
    report.dropped_lines = rows.dropped;
    report.provenance = wire::printable_text(result.provenance);
    report.lines = std::move(rows.lines);
    return true;
}

/// Send the Call frame. True: an answer, or the end of the channel, will settle the call. False:
/// nothing more will come and `report` says why.
bool SessionBridge::Impl::send_call(Channel& channel, std::uint32_t id, const CallContext& ctx,
                                    TargetReport& report) {
    const std::unique_lock held(channel.send_mu, ctx.until - now());
    if (!held) {
        unreachable_target(report, "bridge:send_timeout");
        return false;
    }
    wire::Call call{ctx.plugin, ctx.action, 0, ctx.params, {}};
    // Read under the send mutex, so frames reach a helper in the order their values were read.
    for (const char* key : ctx.storage_keys) {
        auto value = store.get_entry(ctx.plugin, key);
        if (!value || (*value && (*value)->size() > wire::kMaxStorageValueBytes)) {
            // Never left out: a setting such as do-not-disturb must not be lost to a read error.
            count(BridgeEvent::store_failed);
            failed_target(report, "agent store unavailable", "bridge:store_unavailable");
            return false;
        }
        if (*value)
            call.kv.push_back({key, std::move(**value)});
    }
    const SteadyTime at = now();
    if (at >= ctx.until) {
        unreachable_target(report, "bridge:send_timeout");
        return false;
    }
    call.deadline_s = static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(ctx.until - at).count());
    const auto frame = wire::encode_frame({id, std::move(call)});
    if (!frame) {
        failed_target(report, "command cannot be sent to a session helper", "bridge:bad_request");
        return false;
    }
    // closed: the helper's end is gone. The pipe is left open, so the reader still gets what the
    // helper sent before it left (an idle goodbye means: retry) and then settles the call.
    if (channel.io->send(bytes_of(*frame), ctx.until) != ChannelStatus::timeout)
        return true;
    channel.io->close(); // a partly written frame leaves the pipe unusable
    unreachable_target(report, "bridge:send_timeout");
    return false;
}

/// A Cancel or Bye owed to a helper, given up at `until`.
void SessionBridge::Impl::send_bounded(Channel& channel, std::uint32_t id, wire::Body body,
                                       SteadyTime until) {
    const std::unique_lock held(channel.send_mu, until - now());
    if (!held)
        return; // the stop grace still ends a helper that was not told
    const auto frame = wire::encode_frame({id, std::move(body)});
    if (frame && channel.io->send(bytes_of(*frame), until) != ChannelStatus::ok)
        channel.io->close();
}

void SessionBridge::Impl::read_loop(Channel& channel) noexcept {
    try {
        std::size_t rejected = 0;
        while (rejected <= kMaxRejectedFrames) {
            const auto bytes = read_frame(*channel.io, (SteadyTime::max)());
            if (!bytes) {
                // An impossible length leaves no next frame to find.
                if (bytes.error() == FrameReadError::bad_length)
                    count(BridgeEvent::frame_rejected);
                break;
            }
            auto frame = wire::decode_frame(bytes_of(*bytes));
            const std::lock_guard lock(channel.mu);
            if (frame && std::holds_alternative<wire::HelperBye>(frame->body)) {
                channel.idle_bye = true;
                break;
            }
            auto* result = frame ? std::get_if<wire::Result>(&frame->body) : nullptr;
            const auto it = result ? channel.pending.find(frame->id) : channel.pending.end();
            if (it == channel.pending.end()) {
                // Undecodable, not a call's answer, or an answer nothing waits for.
                ++rejected;
                count(BridgeEvent::frame_rejected);
                continue;
            }
            it->second->result = std::move(*result);
            it->second->done = true;
            channel.pending.erase(it);
            channel.changed.notify_all();
        }
    } catch (const std::exception& e) {
        spdlog::error("session bridge: reading from a helper failed: {}", e.what());
    } catch (...) {
        spdlog::error("session bridge: reading from a helper failed");
    }
    channel.io->close();
    const std::lock_guard lock(channel.mu);
    channel.dead = true;
    for (auto& [id, call] : channel.pending)
        call->done = true;
    channel.pending.clear();
    channel.changed.notify_all();
}

/// The bridge thread: closes the channel of a helper that ignored a stop for kStopGrace. It sleeps
/// until the earliest such deadline, and without one until it is woken.
void SessionBridge::Impl::timer_loop() {
    std::unique_lock lock(mu);
    while (!stopping) {
        poked = false;
        SteadyTime next = (SteadyTime::max)();
        std::vector<std::shared_ptr<Channel>> overdue;
        for (const auto& [session_id, channel] : channels) {
            const std::lock_guard channel_lock(channel->mu);
            bool late = false;
            for (const auto& [id, call] : channel->pending) {
                if (!call->stop_by)
                    continue;
                if (*call->stop_by <= now())
                    late = true;
                else
                    next = (std::min)(next, *call->stop_by);
            }
            if (!late)
                continue;
            for (auto& [id, call] : channel->pending)
                call->stop_by.reset(); // counted and closed once
            overdue.push_back(channel);
        }
        if (!overdue.empty()) {
            lock.unlock();
            for (const auto& channel : overdue) {
                // The daemon never relies on a helper to end itself.
                count(BridgeEvent::stop_ignored);
                channel->io->close();
            }
            overdue.clear();
            lock.lock();
            continue;
        }
        const auto woken = [this] { return stopping || poked; };
        if (next == (SteadyTime::max)())
            wake.wait(lock, woken);
        else
            wake.wait_for(lock, next - now(), woken);
    }
}

SessionBridge::SessionBridge(std::vector<ListedPlugin> plugins,
                             std::unique_ptr<SessionBackend> backend, IJournalStore& store,
                             yuzu::MetricsRegistry& metrics, SteadyNow now)
    : impl_{std::make_unique<Impl>(std::move(backend), store, metrics, now)} {
    for (const auto name : kBridgeEventNames) // every series exists from the start, at zero
        metrics.counter(std::string{kBridgeEventsMetric}, {{"event", std::string{name}}});
    wire::Hello hello{wire::kProtocolVersion, static_cast<std::uint32_t>(kHelperIdle.count()), {}};
    for (const auto& plugin : plugins) {
        const std::u8string path = plugin.path.u8string();
        hello.plugins.push_back({std::string{path.begin(), path.end()}, plugin.sha256});
    }
    if (auto frame = wire::encode_frame({0, std::move(hello)}))
        impl_->hello = std::move(*frame);
    else
        spdlog::error("session bridge: the list of {} plugins cannot be sent to a helper; session "
                      "actions will not be reachable",
                      plugins.size());
    impl_->timer = std::thread([impl = impl_.get()] { impl->timer_loop(); });
}

SessionBridge::~SessionBridge() { stop(); }

RouteReply SessionBridge::route(const RouteRequest& request) {
    if (request.kind != RouteKind::session_call)
        return not_reachable_reply("bridge:streams_unavailable");
    return impl_->call(request);
}

void SessionBridge::stop() noexcept {
    SessionRouter* self = this;
    g_session_router.compare_exchange_strong(self, nullptr);
    std::map<std::uint32_t, std::shared_ptr<Channel>> open;
    {
        const std::lock_guard lock(impl_->mu);
        if (impl_->stopping)
            return;
        impl_->stopping = true;
        open.swap(impl_->channels);
    }
    impl_->wake.notify_all();
    if (impl_->timer.joinable())
        impl_->timer.join();
    // One bound for all the goodbyes, however many helpers do not take theirs: shutdown is timed.
    const SteadyTime until = impl_->now() + kHelperSendBound;
    for (auto& [session_id, channel] : open) {
        try {
            impl_->send_bounded(*channel, 0, wire::Bye{}, until);
        } catch (...) { // NOLINT(bugprone-empty-catch) -- the close below ends the helper anyway
        }
        channel->shut();
    }
}

void SessionBridge::poke() noexcept {
    {
        const std::lock_guard lock(impl_->mu);
        for (const auto& [session_id, channel] : impl_->channels) {
            const std::lock_guard channel_lock(channel->mu);
            channel->changed.notify_all();
        }
    }
    impl_->wake_timer();
}

} // namespace yuzu::agent
