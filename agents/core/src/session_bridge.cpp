// session_bridge.cpp -- see session_bridge.hpp. One absolute deadline covers every phase of a call;
// one reader thread per channel; one bridge thread for everything the daemon itself must do on a
// timer: the stop grace, starting collectors for pending surveys, retrying writes and claims, and the
// purge. The pure rules of surveys are in session_stream_state.hpp.
//
// Locks: `mu` (channels), `smu` (the stream tables), then a Channel's `mu`; `smu` is never taken while
// `mu` is held. A store call under `smu` is local but can wait out the store's own busy budget
// (5 s): the stream actions' waits on `smu` are not bounded by their own deadlines (#8976). A
// Channel is never destroyed while `smu` is held: ~Channel joins its reader, which ends by taking
// `smu`.

#include "session_bridge.hpp"

#include "command_frames.hpp"
#include "session_bridge_win_rules.hpp"
#include "session_standing_state.hpp"
#include "session_stream_state.hpp"

#include <session_bridge_wire.hpp>

#include <spdlog/spdlog.h>

#ifdef _WIN32
// clang-format off
#include <windows.h> // must precede bcrypt.h (defines NTSTATUS)
// clang-format on
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <openssl/rand.h>
#endif
#include <openssl/evp.h> // service_sid (SHA-1)

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <utility>

namespace yuzu::agent {

static_assert(is_reserved_plugin_name(kBridgeKvNamespace),
              "kBridgeKvNamespace must be a reserved plugin name (plugin_loader.hpp)");
static_assert(std::size(kBridgeEventNames) ==
              static_cast<std::size_t>(BridgeEvent::reopen_deferred) + 1);

namespace {

namespace wire = yuzu::shared::session_wire;
namespace standing = yuzu::agent::standing;
using SteadyTime = std::chrono::steady_clock::time_point;

constexpr std::string_view kStreamPrefix = "stream/";
constexpr std::string_view kRetentionKey = "retention";

std::atomic<SessionBridge*> g_session_router{nullptr};

std::span<const std::byte> bytes_of(std::string_view s) {
    return std::as_bytes(std::span{s.data(), s.size()});
}

void crypto_random_bytes(std::uint8_t* out, std::size_t n) {
#ifdef _WIN32
    const auto status =
        BCryptGenRandom(nullptr, out, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status))
        throw std::runtime_error("BCryptGenRandom failed");
#else
    if (RAND_bytes(out, static_cast<int>(n)) != 1)
        throw std::runtime_error("RAND_bytes failed");
#endif
}

SteadyTime system_steady() { return std::chrono::steady_clock::now(); }

std::int64_t system_wall() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

/// A call a helper was asked to run, until its Result arrives or the channel ends.
struct PendingCall {
    bool done{false};
    std::optional<wire::Result> result;
    std::optional<SteadyTime> stop_by; // told to stop: the channel is closed when this passes
};

struct Channel {
    Channel(std::string sid, std::unique_ptr<HelperChannel> pipe)
        : user_key{std::move(sid)}, io{std::move(pipe)} {}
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

    const std::string user_key;
    const std::unique_ptr<HelperChannel> io;
    std::vector<std::string> loaded; // the plugins the helper loaded (its HelloAck): set before the
                                     // channel is published, never changed after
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
    std::uint64_t epoch; // the bridge's call_epoch when the call began
};

/// Whether the helper on `channel` loaded `plugin`.
bool loaded_in(const Channel& channel, std::string_view plugin) {
    return std::ranges::find(channel.loaded, plugin) != channel.loaded.end();
}

void unreachable_target(TargetReport& report, std::string provenance) {
    report.outcome = TargetOutcome::not_reachable;
    report.provenance = std::move(provenance);
}

void failed_target(TargetReport& report, std::string error, std::string provenance) {
    report.outcome = TargetOutcome::failed;
    report.error = std::move(error);
    report.provenance = std::move(provenance);
}

// ── What the bridge holds about surveys ──────────────────────────────────────

/// What is running for one member of an open survey, and what waits for the store.
struct MemberRun {
    std::weak_ptr<Channel> channel; // never an owner: the reader thread must not own its channel
    std::uint32_t run_id{0};
    bool live{false};
    bool cancel_sent{false};
    std::optional<SteadyTime> stop_by; // told to stop: the channel is closed when this passes
    std::optional<stream::StagedRun> staged;
    struct Commit {
        stream::Outcome outcome;
        stream::StagedRun run;
    };
    std::optional<Commit> commit; // a final outcome the store has not yet taken
    std::uint32_t commit_attempts{0};
    std::int64_t commit_retry_at{0};
};

struct OpenRecord {
    stream::Record rec;
    std::vector<MemberRun> runs;
    bool dirty{false}; // memory has what the store does not (a failed run's gap and backoff)
};

struct RunRef {
    std::string stream_id;
    std::size_t member{0};
    std::uint32_t generation{0};
};

/// What one attempt to start a collector in a session came to (send_stream_start).
struct StartAttempt {
    std::shared_ptr<Channel> channel; // set once a channel was had, whether or not the frame went
    std::uint32_t run_id{0};
    bool sent{false};
    bool helper_failed{false};
    bool abandoned{false}; // the caller's registration said not to go on; nothing was registered
};

/// A standing collector's slice that is running: one per (channel, run id), the run-id table of the
/// standing half. The day it started on is where its rows go, whatever the time is when it ends.
struct LiveSlice {
    standing::RunKey key;
    std::string day;      ///< YYYYMMDD of the slice's start
    std::string user_key; ///< the account the slice runs for, proved by the daemon
    std::int64_t started_w{0};
    standing::StagedSlice staged;
    std::weak_ptr<Channel> channel;
    std::uint32_t run_id{0};
    bool deliberate{false};              ///< told to stop because it is switched off or its session left
    bool distrusted{false};              ///< its end is a gap whatever it answers (switch-off, stop)
    std::optional<SteadyTime> stop_by;   ///< when a slice told to stop must have ended
    SteadyTime due_s{};                  ///< when it must have ended and been given its grace, on the
                                         ///< monotonic clock: a wall step cannot hold a stalled one
};

/// How a standing slice is settled in its day record.
enum class Settle { folded, refused, lost };

/// A fold the store did not take, kept whole until it can be written.
struct HeldSlice {
    LiveSlice slice;
    std::int64_t ended_w{0};
};

/// The plugin, collector and descriptor a standing collector's name stands for.
struct StandingCollector {
    std::string plugin;
    std::string collector;
    const YuzuPluginDescriptor* descriptor{nullptr};
};

struct ClaimRetry {
    std::string action;
    std::uint32_t attempts{1};
    SteadyTime retry_at{};
};

/// Why a stored survey could not be had: the store failed, or the row is not there.
enum class ReadError { failed, absent };

OpenRecord make_open(stream::Record rec) {
    OpenRecord o;
    o.runs.resize(rec.members.size());
    o.rec = std::move(rec);
    return o;
}

bool live_or_staged(const OpenRecord& o) {
    return std::ranges::any_of(o.runs, [](const MemberRun& r) { return r.live || r.commit; });
}

std::vector<stream::MemberRuntime> runtime_of(const OpenRecord& o) {
    std::vector<stream::MemberRuntime> out;
    for (const auto& r : o.runs)
        out.push_back({r.live, r.cancel_sent, r.commit.has_value()});
    return out;
}

RouteReply store_unavailable_reply() {
    return error_reply("stream store unavailable", YUZU_RESULT_STATUS_UNAVAILABLE,
                       YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:store_unavailable");
}

RouteReply bad_request_reply(std::string_view message) {
    return error_reply(message, YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                       "bridge:bad_request");
}

RouteReply ok_reply(std::vector<std::string> lines) {
    return {0, std::move(lines), YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, {}};
}

/// A device that holds no such survey: answered, not failed, so a fleet read is not a wall of errors.
RouteReply not_found_reply(const stream::Selector& sel) {
    std::vector<std::string> lines;
    if (!sel.stream_id.empty())
        lines.push_back("stream_id|" + sel.stream_id);
    lines.emplace_back("state|not_found");
    return ok_reply(std::move(lines));
}

/// The parameters of a session action, split once: the two names the bridge reserves, and the rest,
/// which go on to the plugin.
struct SplitParams {
    std::string_view session_user;
    std::string_view window;
    std::vector<wire::KeyValue> params;
};

SplitParams split_params(std::span<const YuzuParam> in) {
    SplitParams out;
    for (const YuzuParam& p : in) {
        if (p.key == nullptr)
            continue;
        const std::string_view key{p.key};
        const std::string_view value{p.value ? p.value : ""};
        if (key == kParamSessionUser)
            out.session_user = value;
        else if (key == kParamAnswerWindow)
            out.window = value;
        else
            out.params.push_back({std::string{key}, std::string{value}});
    }
    return out;
}

/// `seconds` from `from`, held to 0..24 h: nothing the bridge schedules is further off, a later
/// deadline is worked out again at that wake, and a corrupt time can never overflow the clock.
SteadyTime after_seconds(SteadyTime from, std::int64_t seconds) {
    return from + std::chrono::seconds{std::clamp<std::int64_t>(seconds, 0, 86400)};
}

} // namespace

void set_session_router(SessionBridge* bridge) noexcept { g_session_router.store(bridge); }

SessionBridge* session_router() noexcept { return g_session_router.load(); }

void poke_session_bridge() noexcept {
    if (SessionBridge* bridge = g_session_router.load())
        bridge->poke();
}

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__linux__)
// Windows defines its own in session_bridge_win.cpp, macOS in session_bridge_mac.mm, Linux in
// session_bridge_linux.cpp.
std::unique_ptr<SessionBackend> make_platform_session_backend() { return nullptr; }
#endif

std::string service_sid(std::string_view service_name) {
    if (service_name.empty() ||
        std::ranges::any_of(service_name, [](char c) { return static_cast<unsigned char>(c) >= 0x80; }))
        return {};
    // UTF-16LE of the upper-cased name: for ASCII, each byte then a zero byte. SHA-1 here is the
    // operating system's naming rule for service SIDs, a name derivation and not a protection.
    std::string utf16;
    for (const char c : service_name) {
        utf16.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c);
        utf16.push_back('\0');
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    if (EVP_Digest(utf16.data(), utf16.size(), digest, &length, EVP_sha1(), nullptr) != 1 ||
        length != 20)
        return {};
    std::string sid = "S-1-5-80";
    for (std::size_t word = 0; word < 5; ++word) {
        const unsigned char* d = digest + word * 4;
        const std::uint32_t value = static_cast<std::uint32_t>(d[0]) |
                                    (static_cast<std::uint32_t>(d[1]) << 8) |
                                    (static_cast<std::uint32_t>(d[2]) << 16) |
                                    (static_cast<std::uint32_t>(d[3]) << 24);
        sid += '-' + std::to_string(value);
    }
    return sid;
}

BridgeEnv system_bridge_env(ClaimRecorder record_claim) {
    return {&system_steady, &system_wall, &crypto_random_bytes, std::move(record_claim)};
}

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
    Impl(std::unique_ptr<SessionBackend> b, IJournalStore& s, yuzu::MetricsRegistry& m,
         BridgeEnv e)
        : backend{std::move(b)}, store{s}, metrics{m}, env{std::move(e)} {}

    const std::unique_ptr<SessionBackend> backend;
    IJournalStore& store;
    yuzu::MetricsRegistry& metrics;
    const BridgeEnv env;
    std::string hello; // encoded once; empty when the plugin list cannot be sent
    std::map<std::string, const YuzuPluginDescriptor*, std::less<>> descriptors;

    std::mutex mu; // guards the members below; taken before any Channel::mu
    std::condition_variable wake;
    std::map<std::uint32_t, std::shared_ptr<Channel>> channels; // by session id
    std::map<std::uint32_t, std::shared_ptr<std::timed_mutex>> session_locks;
    bool stopping{false};
    bool poked{false};
    bool relist{false}; // the sessions may have changed: look at them again
    std::thread timer;
    std::atomic<bool> halted{false}; // stop() has begun: stream actions fail at once
    std::atomic<std::uint64_t> call_epoch{0}; // release_calls() moves it: parked calls stop waiting

    // Surveys: everything below is guarded by smu.
    std::mutex smu;
    std::condition_variable loaded_cv;
    bool loaded{false};         // the stored surveys have been read
    std::uint32_t load_attempts{0}; // failed tries in a row, for the backoff
    std::uint64_t load_tries{0};    // tries that have ended
    SteadyTime load_retry_at{};
    stream::Index index;
    std::map<std::string, OpenRecord> open;
    std::set<std::string> deferred;
    std::map<std::pair<const Channel*, std::uint32_t>, RunRef> by_run;
    std::map<std::string, ClaimRetry> unresolved_claims;
    SteadyTime next_purge{};
    SteadyTime last_list{};
    std::int64_t last_list_w{0}; // the wall second of that listing
    bool listed_once{false};

    // Standing collectors: guarded by smu.
    standing::Wants standing_wanted;       // the switches that are on, by `<plugin>.<collector>`
    std::size_t standing_unreadable{0};    // stored switches that could not be read: kept, counted, off
    // The sessions a switched-on collector runs in: the targets of the last USABLE listing, kept so a
    // slice starts without a new listing, and the state of the last listing, whatever it was.
    std::vector<SessionTarget> standing_targets;
    ListingState standing_listing{ListingState::usable};
    standing::Runs standing_runs;
    standing::Held standing_held;
    standing::Writes standing_writes;
    std::vector<standing::SessionRow> standing_sessions; // what the last plan made of each session
    std::map<std::pair<const Channel*, std::uint32_t>, LiveSlice> standing_live;
    // The wall second up to which a session's time has been accounted for (a slice's rows or a gap),
    // kept per run while the collector is on and the session is among the targets.
    std::map<standing::RunKey, std::int64_t> standing_covered;
    /// Slices whose marker is stored and whose run is not registered yet: running, for a read and for
    /// the stale check, so neither takes them for a slice nobody settled.
    std::map<standing::RunKey, standing::LiveRef> standing_starting;
    std::map<standing::RunKey, HeldSlice> standing_held_slices; // the slices behind `standing_held`
    standing::UsageIndex usage_index;      // the day records by store key, parsed
    std::uint64_t usage_bytes{0};          // every usage key in the store, parsed or not
    std::size_t usage_unparsed{0};         // usage keys that name nothing: kept, counted, never deleted

    SteadyTime now() const { return env.steady(); }

    void count(BridgeEvent event, std::size_t n = 1) {
        const auto name = kBridgeEventNames[static_cast<std::size_t>(event)];
        metrics.counter(std::string{kBridgeEventsMetric}, {{"event", std::string{name}}})
            .increment(static_cast<double>(n));
    }

    void wake_timer(bool sessions_may_have_changed = true) {
        {
            const std::lock_guard lock(mu);
            poked = true;
            relist = relist || sessions_may_have_changed;
        }
        wake.notify_all();
    }

    // ── Calls ──
    RouteReply call(const RouteRequest& request);
    TargetReport run_target(const SessionTarget& target, const CallContext& ctx) noexcept;
    std::shared_ptr<Channel> acquire(const SessionTarget& target, SteadyTime until,
                                     TargetReport& report);
    bool exchange(Channel& channel, const CallContext& ctx, TargetReport& report);
    bool send_call(Channel& channel, std::uint32_t id, const CallContext& ctx,
                   TargetReport& report);
    void send_bounded(Channel& channel, std::uint32_t id, wire::Body body, SteadyTime until);
    bool read_kv(std::string_view plugin, std::span<const char* const> keys,
                 std::vector<wire::KeyValue>& out);
    void read_loop(Channel& channel) noexcept;
    void timer_loop();
    void close_overdue_calls(SteadyTime& next);
    void notify_channels();

    // ── Surveys ──
    RouteReply defer(const RouteRequest& request);
    RouteReply not_found(const stream::Selector& sel) const;
    RouteReply result(const RouteRequest& request);
    RouteReply cancel(const RouteRequest& request);
    RouteReply standing_switch(const RouteRequest& request, const YuzuSessionCollector& collector);
    RouteReply standing_result(const RouteRequest& request, const YuzuSessionCollector& collector);
    standing::WriteResult write_day_record_locked(const std::string& key, const standing::DayRecord& rec);
    std::expected<standing::DayRecord, ReadError> read_day_record_locked(const std::string& key);
    bool delete_key_locked(const std::string& key);
    std::vector<std::string> replay_rows(std::string_view command_id, bool is_replay_stored);

    bool await_loaded(std::unique_lock<std::mutex>& lock, SteadyTime until);
    bool write_record_locked(const stream::Record& rec);
    std::expected<stream::Record, ReadError> read_record_locked(std::string id);
    const stream::IndexEntry* find_entry_locked(const stream::Selector& sel) const;
    stream::OpenSet refresh_open_locked(std::int64_t now_w);
    bool try_load_locked(std::int64_t now_w, SteadyTime now_s);
    void resolve_claim_locked(const std::string& command_id, const std::string& action,
                              std::int64_t now_w, SteadyTime now_s);
    void retry_claims_locked(std::int64_t now_w, SteadyTime now_s, SteadyTime& next);
    void run_purge_locked(std::int64_t now_w);
    void run_standing_purge_locked(std::int64_t now_w);
    void retry_commits_locked(std::int64_t now_w, SteadyTime& next);
    void step_streams(bool relist_now, SteadyTime& next);
    standing::Plan step_standing_locked(std::int64_t now_w, SteadyTime now_s,
                                        std::vector<std::pair<std::shared_ptr<Channel>, std::uint32_t>>& cancels);
    bool start_standing(const standing::RunKey& key, bool helper_down);
    standing::WriteResult settle_standing_locked(const LiveSlice& slice, Settle how, std::int64_t ended_w);
    void end_standing_slice_locked(LiveSlice slice, std::int32_t rc, bool disconnect, std::int64_t ended_w);
    bool try_held_fold_locked(const standing::RunKey& key);
    void retry_standing_folds_locked(std::int64_t now_w);
    void flush_standing_folds_locked();
    void fail_standing_start_locked(const standing::RunKey& key, std::int64_t now_w);
    void distrust_standing_locked(std::string_view collector);
    void unmark_locked(const std::string& record_key, std::uint32_t session_id);
    std::optional<StandingCollector> find_standing_collector(std::string_view name) const;
    bool start_member(const std::string& stream_id, const stream::Action& action, bool helper_down);
    StartAttempt send_stream_start(
        const SessionTarget& target, const std::string& plugin, const std::string& collector,
        std::int64_t expires_at, const std::vector<wire::KeyValue>& params,
        const YuzuPluginDescriptor* descriptor, SteadyTime until,
        const std::function<bool(const std::shared_ptr<Channel>&, std::uint32_t)>& register_run);
    void fail_start_locked(const std::string& stream_id, std::size_t member, std::string reason,
                           std::int64_t now_w);
    void close_overdue_runs(SteadyTime& next);
    bool stream_row(const Channel& channel, std::uint32_t id, std::string_view text);
    bool stream_end(const Channel& channel, std::uint32_t id, std::int32_t rc);
    void stream_channel_closed(const Channel& channel);
    void end_member_run_locked(OpenRecord& o, std::size_t member, std::int32_t rc, bool disconnect,
                               std::int64_t now_w);
    bool try_commit_locked(OpenRecord& o, std::size_t member, std::int64_t now_w);
    void flush_commits_locked(std::int64_t now_w);
    void send_cancels(const std::vector<std::pair<std::shared_ptr<Channel>, std::uint32_t>>& to);
    std::uint32_t allocate_id(Channel& channel);
};

// ── Calls ────────────────────────────────────────────────────────────────────

RouteReply SessionBridge::Impl::call(const RouteRequest& request) {
    const SessionDeclarations decl = session_declarations(request.descriptor);
    const YuzuSessionAction* action = find_session_action(decl, request.action, kHostSessionOs);
    if (action == nullptr)
        return not_reachable_reply("bridge:not_a_session_action");
    // One absolute deadline over every phase.
    const std::chrono::seconds deadline{
        action->deadline_seconds != 0 ? action->deadline_seconds : kDefaultSessionDeadlineSeconds};
    auto split = split_params(request.params);
    const std::string_view session_user = split.session_user;
    CallContext ctx{request.descriptor->name, std::string{request.action}, decl.storage_keys,
                    std::move(split.params), now() + deadline, call_epoch.load()};

    const SessionListing listing = backend->list_sessions(ctx.until);
    if (listing.state == ListingState::unavailable)
        return not_reachable_reply(now() >= ctx.until ? "bridge:list_timeout"
                                                      : "bridge:sessions_unavailable");
    // A survey's ask-now leg reads the console targets only; it has a collector.
    const auto targets = select_targets(listing, session_user, action->deferred_collector == nullptr);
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
        if (target.user_key.empty()) {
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
                session_id == target.session_id && channel->user_key != target.user_key;
            if (!another_user && !channel->dead && !channel->idle_bye)
                return false;
            channel->io->close();
            gone.push_back(channel);
            return true;
        });
        if (const auto it = channels.find(target.session_id); it != channels.end())
            return it->second;
    }

    auto started = backend->start_helper(target, until);
    if (!started) {
        count(BridgeEvent::start_failed);
        unreachable_target(report, now() >= until ? "bridge:start_timeout"
                                                  : started.error().provenance);
        return nullptr;
    }
    auto channel = std::make_shared<Channel>(target.user_key, std::move(*started));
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
    if (ack == nullptr) {
        count(BridgeEvent::frame_rejected);
        return refuse(BridgeEvent::start_failed, "bridge:hello_refused");
    }
    count(BridgeEvent::helper_started);
    channel->loaded = ack->names;
    for (const auto& [name, descriptor] : descriptors)
        if (!loaded_in(*channel, name))
            spdlog::warn("session bridge: the helper in session {} did not load plugin {} (is the "
                         "file readable by the user, unchanged since the agent started, and not "
                         "blocked?)",
                         target.session_id, name);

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
    if (!loaded_in(channel, ctx.plugin)) { // a call the helper would answer with the wrong cause
        unreachable_target(report, "bridge:plugin_not_loaded");
        return true;
    }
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
    while (!call->done && now() < ctx.until && call_epoch.load() == ctx.epoch)
        channel.changed.wait_for(lock, ctx.until - now());
    if (!call->done) {
        // The call keeps its slot until it answers or the channel closes. Out of time, or released
        // (release_calls): the helper is told to stop either way.
        const bool released = call_epoch.load() != ctx.epoch;
        call->stop_by = now() + kStopGrace;
        lock.unlock();
        count(BridgeEvent::call_timeout);
        send_bounded(channel, id, wire::Cancel{}, now() + kHelperSendBound);
        wake_timer(false);
        report.outcome = TargetOutcome::timeout;
        report.provenance = released ? "bridge:released" : "bridge:call_timeout";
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

/// The current values of a plugin's session storage keys, for a frame about to be sent. False when
/// any read failed or a value is over its limit: a setting such as do-not-disturb must never be
/// left out of a snapshot because it could not be read.
bool SessionBridge::Impl::read_kv(std::string_view plugin, std::span<const char* const> keys,
                                  std::vector<wire::KeyValue>& out) {
    for (const char* key : keys) {
        auto value = store.get_entry(plugin, key);
        if (!value || (*value && (*value)->size() > wire::kMaxStorageValueBytes)) {
            count(BridgeEvent::store_failed);
            return false;
        }
        if (*value)
            out.push_back({key, std::move(**value)});
    }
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
    if (!read_kv(ctx.plugin, ctx.storage_keys, call.kv)) {
        failed_target(report, "agent store unavailable", "bridge:store_unavailable");
        return false;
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
            if (frame) {
                // A collector's rows and its end belong to the survey tables, not to a call.
                if (const auto* row = std::get_if<wire::Row>(&frame->body)) {
                    if (!stream_row(channel, frame->id, row->text))
                        ++rejected;
                    continue;
                }
                if (const auto* end = std::get_if<wire::StreamEnd>(&frame->body)) {
                    if (!stream_end(channel, frame->id, end->rc)) {
                        ++rejected;
                        count(BridgeEvent::frame_rejected);
                    }
                    continue;
                }
            }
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
    {
        const std::lock_guard lock(channel.mu);
        channel.dead = true;
        for (auto& [id, call] : channel.pending)
            call->done = true;
        channel.pending.clear();
        channel.changed.notify_all();
    }
    try {
        stream_channel_closed(channel); // not under channel.mu: it takes smu
    } catch (...) { // NOLINT(bugprone-empty-catch) -- the stop grace and the window still end the runs
    }
}

/// Close the channel of a call that was told to stop and has not ended kStopGrace later.
void SessionBridge::Impl::close_overdue_calls(SteadyTime& next) {
    std::vector<std::shared_ptr<Channel>> overdue;
    {
        const std::lock_guard lock(mu);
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
    }
    for (const auto& channel : overdue) {
        // The daemon never relies on a helper to end itself.
        count(BridgeEvent::stop_ignored);
        channel->io->close();
    }
}

/// Wake every thread waiting on a channel (a call's wait, or its deadline, may have changed).
void SessionBridge::Impl::notify_channels() {
    const std::lock_guard lock(mu);
    for (const auto& [session_id, channel] : channels) {
        const std::lock_guard channel_lock(channel->mu);
        channel->changed.notify_all();
    }
}

/// The bridge thread. It sleeps until the earliest deadline of anything it must do (a stop grace, a
/// backoff, a window's end, a retried write or claim, the next purge, the next look at the sessions
/// while a standing collector is on), or until it is woken, and has nothing to do when no survey is
/// open, no standing collector is on and none of those is pending.
void SessionBridge::Impl::timer_loop() {
    std::unique_lock lock(mu);
    while (!stopping) {
        poked = false;
        const bool relist_now = std::exchange(relist, false);
        lock.unlock();
        SteadyTime next = (SteadyTime::max)();
        try {
            close_overdue_calls(next);
            close_overdue_runs(next);
            step_streams(relist_now, next);
        } catch (const std::exception& e) {
            spdlog::error("session bridge: {}", e.what());
            next = (std::min)(next, now() + std::chrono::seconds{stream::kBackoffBaseSeconds});
        } catch (...) {
            spdlog::error("session bridge: unexpected error");
            next = (std::min)(next, now() + std::chrono::seconds{stream::kBackoffBaseSeconds});
        }
        lock.lock();
        if (stopping)
            break;
        const auto woken = [this] { return stopping || poked; };
        if (next == (SteadyTime::max)())
            wake.wait(lock, woken);
        else
            wake.wait_until(lock, next, woken);
    }
}

// ── Surveys: the store ───────────────────────────────────────────────────────

/// Wait, inside `until`, for the stored surveys to have been read. A stream action is a trigger: when
/// they have not been, a new try is asked for and waited for (a try already running is waited for), so
/// a store that is down answers at once instead of using up the action's time.
bool SessionBridge::Impl::await_loaded(std::unique_lock<std::mutex>& lock, SteadyTime until) {
    if (!loaded) {
        const auto seen = load_tries;
        load_retry_at = {};
        lock.unlock();
        wake_timer(false);
        lock.lock();
        const auto limit = std::chrono::steady_clock::now() + (until - now());
        loaded_cv.wait_until(lock, limit, [this, seen] {
            return loaded || halted.load() || load_tries != seen;
        });
    }
    return loaded && !halted.load();
}

/// Write a record's stored form with ONE set(), and make the index follow. False: nothing changed.
bool SessionBridge::Impl::write_record_locked(const stream::Record& rec) {
    const std::string json = stream::record_to_json(rec);
    if (!store.set(kBridgeKvNamespace, std::string{kStreamPrefix} + rec.id, json)) {
        count(BridgeEvent::store_failed);
        return false;
    }
    auto entry = stream::index_entry(rec, json.size());
    if (const auto it = index.find(rec.id); it != index.end())
        entry.loaded_at_start = it->second.loaded_at_start;
    index.insert_or_assign(rec.id, std::move(entry));
    return true;
}

/// The record as stored or as held open: the open copy has what the store has not been given yet. A
/// row that is not in the store (removed outside the bridge) is dropped from the tables, and the
/// caller must not touch an index entry it held for it afterwards: the id is taken by value.
std::expected<stream::Record, ReadError> SessionBridge::Impl::read_record_locked(std::string id) {
    if (const auto it = open.find(id); it != open.end())
        return it->second.rec;
    const auto body = store.get_entry(kBridgeKvNamespace, std::string{kStreamPrefix} + id);
    if (!body) {
        count(BridgeEvent::store_failed);
        return std::unexpected(ReadError::failed);
    }
    if (!*body) {
        index.erase(id);
        deferred.erase(id);
        return std::unexpected(ReadError::absent);
    }
    auto rec = stream::record_from_json(**body);
    if (!rec) {
        count(BridgeEvent::store_failed);
        return std::unexpected(ReadError::failed);
    }
    return std::move(*rec);
}

const stream::IndexEntry* SessionBridge::Impl::find_entry_locked(const stream::Selector& sel) const {
    if (!sel.stream_id.empty()) {
        const auto it = index.find(sel.stream_id);
        return it == index.end() ? nullptr : &it->second;
    }
    for (const auto& [id, entry] : index)
        if (entry.command_id == sel.command_id)
            return &entry;
    return nullptr;
}

/// Apply the ONE open-set rule: bodies of records that left it are dropped, bodies of those that
/// joined it are read, and a record that now has to wait for room is counted once.
stream::OpenSet SessionBridge::Impl::refresh_open_locked(std::int64_t now_w) {
    std::map<std::string, bool> open_now;
    for (const auto& [id, o] : open)
        open_now[id] = live_or_staged(o);
    auto selected = stream::select_open(index, open_now, now_w);
    const std::set<std::string> keep(selected.open.begin(), selected.open.end());
    for (auto it = open.begin(); it != open.end();) {
        if (keep.contains(it->first)) {
            ++it;
            continue;
        }
        if (it->second.dirty) // what only memory has is written once more, as the record is let go
            (void)write_record_locked(it->second.rec);
        it = open.erase(it);
    }
    std::erase_if(selected.open, [this](const std::string& id) {
        if (open.contains(id))
            return false;
        auto rec = read_record_locked(id);
        if (!rec)
            return true; // not readable now: not open, and tried again at the next trigger
        open.emplace(id, make_open(std::move(*rec)));
        return false;
    });
    std::set<std::string> waiting;
    for (const auto& d : selected.deferred)
        waiting.insert(d.id);
    for (const auto& id : waiting)
        if (!deferred.contains(id))
            count(BridgeEvent::reopen_deferred);
    deferred = std::move(waiting);
    return selected;
}

bool SessionBridge::Impl::try_load_locked(std::int64_t now_w, SteadyTime now_s) {
    // The switches first: a store that cannot be read at all is not loaded.
    const auto switches = store.list_keys_sized(kBridgeKvNamespace, standing::kStandingPrefix);
    if (!switches) {
        count(BridgeEvent::store_failed);
        return false;
    }
    standing::Wants wanted;
    std::size_t unreadable = 0;
    for (const auto& k : *switches) {
        const auto body = store.get_entry(kBridgeKvNamespace, k.key);
        if (!body) {
            count(BridgeEvent::store_failed);
            return false;
        }
        if (!*body)
            continue;
        const std::string name = k.key.substr(standing::kStandingPrefix.size());
        const auto w = standing::wanted_from_json(**body);
        if (w && wanted.size() < standing::kMaxStandingCollectors)
            wanted.emplace(name, *w);
        else {
            count(BridgeEvent::store_failed); // kept in the store, counted, and the collector is off
            ++unreadable;
        }
    }
    standing_wanted = std::move(wanted);
    standing_unreadable = unreadable;

    // The day records are sized, not read: only their keys and byte counts are needed to hold the caps.
    const auto usage = store.list_keys_sized(kBridgeKvNamespace, standing::kUsagePrefix);
    if (!usage) {
        count(BridgeEvent::store_failed);
        return false;
    }
    standing::UsageIndex days;
    std::uint64_t total = 0;
    std::size_t unparsed = 0;
    for (const auto& k : *usage) {
        total += k.bytes;
        if (auto parts = standing::parse_usage_key(k.key))
            days.insert_or_assign(k.key, standing::UsageEntry{std::move(*parts),
                                                              static_cast<std::size_t>(k.bytes)});
        else {
            count(BridgeEvent::store_failed); // kept: the purge never deletes a key it cannot name
            ++unparsed;
        }
    }
    usage_index = std::move(days);
    usage_bytes = total;
    usage_unparsed = unparsed;

    const auto keys = store.list_keys_sized(kBridgeKvNamespace, kStreamPrefix);
    if (!keys) {
        count(BridgeEvent::store_failed);
        return false;
    }
    stream::Index fresh;
    for (const auto& k : *keys) {
        const auto body = store.get_entry(kBridgeKvNamespace, k.key);
        if (!body) {
            count(BridgeEvent::store_failed);
            return false;
        }
        if (!*body)
            continue;
        const std::string id = k.key.substr(kStreamPrefix.size());
        auto rec = stream::record_from_json(**body);
        stream::IndexEntry entry;
        if (rec && rec->id == id) {
            entry = stream::index_entry(*rec, static_cast<std::size_t>(k.bytes));
            // A crash may have left its claim in flight. Then the body is let go: one record in
            // memory at a time, and only the open ones are read again below.
            if (!rec->command_id.empty())
                resolve_claim_locked(rec->command_id, rec->action, now_w, now_s);
        } else {
            // Kept, and never opened: only the purge deletes it.
            count(BridgeEvent::store_failed);
            entry.id = id;
            entry.unreadable = true;
            entry.stored_bytes = static_cast<std::size_t>(k.bytes);
            entry.expires_at = stream::salvage_expires_at(**body).value_or(now_w);
        }
        entry.loaded_at_start = true;
        fresh.insert_or_assign(id, std::move(entry));
    }
    index = std::move(fresh);
    open.clear();
    deferred.clear();
    refresh_open_locked(now_w); // the one open-set rule: reads the selected bodies, counts the waiting
    return true;
}

/// Record the answer a stream-owning command gave (handle rows, success) as its terminal outcome
/// when a crash left its claim in flight. First write wins in the dedup store, so a claim that is
/// already terminal is a Miss and stays as it is.
void SessionBridge::Impl::resolve_claim_locked(const std::string& command_id,
                                               const std::string& action, std::int64_t now_w,
                                               SteadyTime now_s) {
    if (!env.record_claim)
        return;
    auto frame = make_final_frame(command_id, action, 0);
    frame.set_plugin_result_status(::yuzu::agent::v1::CommandResponse::PLUGIN_RESULT_OK);
    frame.mutable_sent_at()->set_millis_epoch(now_w * 1000);
    switch (env.record_claim(command_id, frame.SerializeAsString())) {
    case RecordOutcome::Recorded:
        count(BridgeEvent::claim_resolved);
        unresolved_claims.erase(command_id);
        break;
    case RecordOutcome::Miss:
        unresolved_claims.erase(command_id);
        break;
    case RecordOutcome::Error: {
        // Not final: tried again on the backoff schedule, and a restart runs the whole pass again.
        count(BridgeEvent::store_failed);
        auto& retry = unresolved_claims[command_id];
        retry.action = action;
        retry.retry_at = after_seconds(now_s, stream::backoff_seconds(retry.attempts));
        break;
    }
    }
}

void SessionBridge::Impl::retry_claims_locked(std::int64_t now_w, SteadyTime now_s,
                                              SteadyTime& next) {
    std::vector<std::pair<std::string, ClaimRetry>> due;
    for (const auto& [command_id, retry] : unresolved_claims)
        if (retry.retry_at <= now_s)
            due.emplace_back(command_id, retry);
    for (auto& [command_id, retry] : due) {
        unresolved_claims[command_id].attempts = retry.attempts + 1;
        resolve_claim_locked(command_id, retry.action, now_w, now_s);
    }
    for (const auto& [command_id, retry] : unresolved_claims)
        next = (std::min)(next, retry.retry_at);
}

/// One clock-guarded purge pass (docs/clock-guarded-retention.md): nothing is deleted before the
/// pass's clock reading has been stored, and any anomaly deletes nothing at all.
void SessionBridge::Impl::run_purge_locked(std::int64_t now_w) {
    stream::RetentionMeta meta;
    const auto stored = store.get_entry(kBridgeKvNamespace, kRetentionKey);
    if (!stored) {
        count(BridgeEvent::store_failed);
        return; // an unknown reading is never taken for "no reading"
    }
    if (*stored)
        meta = stream::meta_from_json(**stored);
    const auto plan = stream::plan_purge(now_w, meta, index);
    if (!store.set(kBridgeKvNamespace, kRetentionKey, stream::meta_to_json(plan.meta))) {
        count(BridgeEvent::store_failed);
        return; // the reading must be stored before anything is deleted
    }
    if (plan.kind == stream::PurgePlan::Kind::decline) {
        count(BridgeEvent::purge_declined);
        spdlog::warn("session bridge: the purge of old surveys is held back (has_expired={} "
                     "would_wipe={} big_step={} prev_unusable={} no_anchor={}); it goes ahead if "
                     "the next pass finds the same",
                     plan.facts.has_expired, plan.facts.would_wipe, plan.facts.big_step,
                     plan.facts.prev_unusable, plan.facts.no_anchor);
        return;
    }
    // A survey with a live collector or an answer the store has not taken is never purged here,
    // whatever the clock says (a skewed one can get past the guard's repeat-decline); a later pass
    // finds it again.
    std::vector<std::string> ids;
    for (const auto& id : plan.ids)
        if (const auto it = open.find(id); it == open.end() || !live_or_staged(it->second))
            ids.push_back(id);
    if (ids.empty())
        return;
    std::vector<std::string> keys;
    for (const auto& id : ids)
        keys.push_back(std::string{kStreamPrefix} + id);
    // The delete is one transaction: a positive count is a commit, so every listed key is gone
    // however many were there. Zero is a failure or nothing there, and the listing says which.
    std::set<std::string> gone;
    if (store.del_keys(kBridgeKvNamespace, keys) > 0) {
        gone.insert(ids.begin(), ids.end());
    } else if (const auto left = store.list_keys_sized(kBridgeKvNamespace, kStreamPrefix)) {
        std::set<std::string> stored;
        for (const auto& k : *left)
            stored.insert(k.key);
        for (const auto& id : ids)
            if (!stored.contains(std::string{kStreamPrefix} + id))
                gone.insert(id);
    }
    std::string removed; // survey ids are random hex: no answer or account name is in the line
    for (const auto& id : gone) {
        index.erase(id);
        open.erase(id);
        deferred.erase(id);
        removed += (removed.empty() ? "" : ", ") + id;
    }
    if (!gone.empty())
        spdlog::info("session bridge: purged {} survey(s) past retention: {}", gone.size(), removed);
    if (gone.size() != ids.size())
        count(BridgeEvent::store_failed); // some stay; the next pass finds them again
}

/// The purge of standing day records: the same clock guard as the surveys' (stream::plan_purge) over
/// an index of the day records, each expiring when its UTC day ends, with its own stored reading.
/// The reading is stored before anything is deleted; at most kPurgeBatch records go in a pass; a
/// record a running slice or a held fold belongs to is never deleted; a key that names nothing is
/// not in the index and so is never touched.
void SessionBridge::Impl::run_standing_purge_locked(std::int64_t now_w) {
    stream::RetentionMeta meta;
    const auto stored = store.get_entry(kBridgeKvNamespace, standing::kRetentionAnchorKey);
    if (!stored) {
        count(BridgeEvent::store_failed);
        return; // an unknown reading is never taken for "no reading"
    }
    if (*stored)
        meta = stream::meta_from_json(**stored);
    stream::Index days;
    for (const auto& [key, entry] : usage_index) {
        stream::IndexEntry e;
        e.id = key;
        e.expires_at = standing::day_end_epoch(entry.key.day).value_or(0);
        e.stored_bytes = entry.bytes;
        days.emplace(key, std::move(e));
    }
    const auto plan = stream::plan_purge(now_w, meta, days);
    if (!store.set(kBridgeKvNamespace, standing::kRetentionAnchorKey, stream::meta_to_json(plan.meta))) {
        count(BridgeEvent::store_failed);
        return; // the reading must be stored before anything is deleted
    }
    if (plan.kind == stream::PurgePlan::Kind::decline) {
        count(BridgeEvent::purge_declined);
        spdlog::warn("session bridge: the purge of old standing records is held back (has_expired={} "
                     "would_wipe={} big_step={} prev_unusable={} no_anchor={}); it goes ahead if "
                     "the next pass finds the same",
                     plan.facts.has_expired, plan.facts.would_wipe, plan.facts.big_step,
                     plan.facts.prev_unusable, plan.facts.no_anchor);
        return;
    }
    std::set<std::string> busy; // the records a slice is running for, or a fold is waiting to enter
    for (const auto& [id, slice] : standing_live)
        busy.insert(standing::usage_key(slice.key.collector, slice.day, slice.user_key));
    for (const auto& [key, held] : standing_held_slices)
        busy.insert(standing::usage_key(key.collector, held.slice.day, held.slice.user_key));
    std::vector<std::string> keys;
    for (const auto& key : plan.ids)
        if (!busy.contains(key))
            keys.push_back(key);
    if (keys.empty())
        return;
    // One transaction: a positive count is a commit. Zero is a failure or nothing there, and the
    // listing says which.
    std::set<std::string> gone;
    if (store.del_keys(kBridgeKvNamespace, keys) > 0) {
        gone.insert(keys.begin(), keys.end());
    } else if (const auto left = store.list_keys_sized(kBridgeKvNamespace, standing::kUsagePrefix)) {
        std::set<std::string> present;
        for (const auto& k : *left)
            present.insert(k.key);
        for (const auto& key : keys)
            if (!present.contains(key))
                gone.insert(key);
    }
    for (const auto& key : gone)
        if (const auto it = usage_index.find(key); it != usage_index.end()) {
            usage_bytes -= (std::min)(usage_bytes, static_cast<std::uint64_t>(it->second.bytes));
            usage_index.erase(it);
        }
    if (!gone.empty())
        spdlog::info("session bridge: purged {} standing day record(s) past retention", gone.size());
    if (gone.size() != keys.size())
        count(BridgeEvent::store_failed); // some stay; the next pass finds them again
}

/// A final outcome the store has not taken is written again on the backoff schedule; the collector
/// is not started again meanwhile and the result action reads pending.
void SessionBridge::Impl::retry_commits_locked(std::int64_t now_w, SteadyTime& next) {
    for (auto& [id, o] : open)
        for (std::size_t i = 0; i < o.runs.size(); ++i) {
            if (halted.load()) // a stop has begun: it stores what is held, and this pass must not wait
                return;
            auto& run = o.runs[i];
            if (!run.commit)
                continue;
            if (stream::attempt_due(run.commit_retry_at, now_w)) // also when the clock went back
                (void)try_commit_locked(o, i, now_w);
            if (run.commit) { // still waiting
                const auto wait = std::clamp(run.commit_retry_at - now_w, std::int64_t{1},
                                             stream::kBackoffMaxSeconds);
                next = (std::min)(next, after_seconds(now(), wait));
            }
        }
}

/// Write the member's final outcome with its rows and state in ONE set(). Else it stays staged.
bool SessionBridge::Impl::try_commit_locked(OpenRecord& o, std::size_t member,
                                            std::int64_t now_w) {
    auto& run = o.runs[member];
    stream::Record candidate = o.rec;
    stream::StagedRun staged = run.commit->run;
    if (!stream::commit_final(candidate.members[member], run.commit->outcome, std::move(staged),
                              now_w)) {
        // The member was cancelled meanwhile and is not pending: the rows are dropped and counted.
        count(BridgeEvent::row_dropped, run.commit->run.rows.size());
        run.commit.reset();
        return false;
    }
    if (write_record_locked(candidate)) {
        if (run.commit_attempts != 0)
            spdlog::info("session bridge: the outcome of survey {} was stored after {} failed tries",
                         o.rec.id, run.commit_attempts);
        o.rec = std::move(candidate);
        o.dirty = false;
        run.commit.reset();
        run.commit_attempts = 0;
        return true;
    }
    if (++run.commit_attempts == 1)
        spdlog::warn("session bridge: the outcome of survey {} could not be stored; it is kept and "
                     "tried again",
                     o.rec.id);
    run.commit_retry_at = now_w + stream::backoff_seconds(run.commit_attempts);
    return false;
}

/// One more try for every outcome the store has not taken, at shutdown: it ends at the first that
/// fails, so a store that is still down does not hold shutdown up.
void SessionBridge::Impl::flush_commits_locked(std::int64_t now_w) {
    for (auto& [id, o] : open)
        for (std::size_t i = 0; i < o.runs.size(); ++i)
            if (o.runs[i].commit && !try_commit_locked(o, i, now_w) && o.runs[i].commit)
                return;
}

// ── Surveys: the frames of a running collector ───────────────────────────────

bool SessionBridge::Impl::stream_row(const Channel& channel, std::uint32_t id,
                                     std::string_view text) {
    const std::lock_guard lock(smu);
    if (const auto live = standing_live.find({&channel, id}); live != standing_live.end()) {
        // One frame is one row of the slice. A frame the stager refuses poisons the whole slice,
        // which is then refused at its end; every frame that is not taken counts against the helper.
        standing::stage_frame(live->second.staged, wire::sanitize_row(text), live->second.key.collector);
        if (!live->second.staged.poisoned)
            return true;
        count(BridgeEvent::row_dropped);
        return false;
    }
    const auto ref = by_run.find({&channel, id});
    if (ref != by_run.end()) {
        if (const auto it = open.find(ref->second.stream_id); it != open.end()) {
            auto& run = it->second.runs[ref->second.member];
            const auto& member = it->second.rec.members[ref->second.member];
            if (run.live && run.staged && run.staged->generation == ref->second.generation &&
                member.state == stream::MemberState::pending) {
                const auto dropped = stream::accept_row(*run.staged, text);
                if (dropped != 0)
                    count(BridgeEvent::row_dropped, dropped);
                return dropped == 0; // a cut row counts toward the frames that close the channel
            }
        }
    }
    count(BridgeEvent::row_dropped); // no live collector, another generation, or after its end
    return false;
}

bool SessionBridge::Impl::stream_end(const Channel& channel, std::uint32_t id, std::int32_t rc) {
    bool standing_ended = false;
    {
        const std::lock_guard lock(smu);
        if (const auto live = standing_live.find({&channel, id}); live != standing_live.end()) {
            LiveSlice slice = std::move(live->second);
            standing_live.erase(live);
            end_standing_slice_locked(std::move(slice), rc, false, env.wall());
            // Not under smu: wake_timer takes mu. The next slice starts from the kept targets.
            standing_ended = true;
        }
    }
    if (standing_ended) {
        wake_timer(false);
        return true;
    }
    {
        const std::lock_guard lock(smu);
        const auto ref = by_run.find({&channel, id});
        if (ref == by_run.end())
            return false;
        const RunRef run_ref = ref->second;
        by_run.erase(ref);
        const auto it = open.find(run_ref.stream_id);
        if (it == open.end() || !it->second.runs[run_ref.member].live ||
            it->second.rec.members[run_ref.member].generation != run_ref.generation)
            return false;
        end_member_run_locked(it->second, run_ref.member, rc, false, env.wall());
    }
    wake_timer(true);
    return true;
}

void SessionBridge::Impl::stream_channel_closed(const Channel& channel) {
    {
        const std::lock_guard lock(smu);
        for (auto it = standing_live.lower_bound({&channel, 0});
             it != standing_live.end() && it->first.first == &channel;) {
            LiveSlice slice = std::move(it->second);
            it = standing_live.erase(it);
            end_standing_slice_locked(std::move(slice), 0, true, env.wall());
        }
        for (auto it = by_run.begin(); it != by_run.end();) {
            if (it->first.first != &channel) {
                ++it;
                continue;
            }
            const RunRef ref = it->second;
            it = by_run.erase(it);
            if (const auto o = open.find(ref.stream_id); o != open.end() &&
                                                         o->second.runs[ref.member].live)
                end_member_run_locked(o->second, ref.member, 0, true, env.wall());
        }
    }
    wake_timer(true);
}

/// A collector ended with `rc`, or its channel closed under it (`disconnect`).
void SessionBridge::Impl::end_member_run_locked(OpenRecord& o, std::size_t member, std::int32_t rc,
                                                bool disconnect, std::int64_t now_w) {
    auto& run = o.runs[member];
    stream::StagedRun staged = run.staged.value_or(stream::StagedRun{});
    run.live = false;
    run.cancel_sent = false;
    run.stop_by.reset();
    run.staged.reset();
    run.channel.reset();
    stream::Member& m = o.rec.members[member];
    if (m.state != stream::MemberState::pending) {
        // Not waiting for an answer any more (cancelled): ignored, and what it staged is dropped.
        count(BridgeEvent::row_dropped, staged.rows.size());
        return;
    }
    const stream::Outcome outcome =
        disconnect ? stream::Outcome::retry : stream::outcome_of(wire::clamp_collect_rc(rc));
    if (outcome == stream::Outcome::retry) {
        stream::fail_run(m, staged, disconnect ? "disconnect" : "retry", now_w);
        o.dirty = true;
        return;
    }
    run.commit = MemberRun::Commit{outcome, std::move(staged)};
    run.commit_attempts = 0;
    (void)try_commit_locked(o, member, now_w);
}

/// Tell collectors to stop, and give each kStopGrace to end; the bridge thread closes the channel of
/// one that does not. The Cancel is sent outside smu: it may wait on a pipe.
void SessionBridge::Impl::send_cancels(
    const std::vector<std::pair<std::shared_ptr<Channel>, std::uint32_t>>& to) {
    for (const auto& [channel, run_id] : to)
        send_bounded(*channel, run_id, wire::Cancel{}, now() + kHelperSendBound);
}

/// Close the channel of a collector that was told to stop and has not ended kStopGrace later.
void SessionBridge::Impl::close_overdue_runs(SteadyTime& next) {
    std::vector<std::shared_ptr<Channel>> overdue;
    {
        const std::lock_guard lock(smu);
        const SteadyTime at = now();
        for (auto& [id, o] : open)
            for (auto& run : o.runs) {
                if (!run.live || !run.stop_by)
                    continue;
                if (*run.stop_by > at) {
                    next = (std::min)(next, *run.stop_by);
                    continue;
                }
                run.stop_by.reset(); // counted and closed once
                if (auto channel = run.channel.lock())
                    overdue.push_back(std::move(channel));
            }
        for (auto& [run_key, slice] : standing_live) {
            if (!slice.stop_by)
                continue;
            if (*slice.stop_by > at) {
                next = (std::min)(next, *slice.stop_by);
                continue;
            }
            slice.stop_by.reset();
            if (auto channel = slice.channel.lock())
                overdue.push_back(std::move(channel));
        }
    }
    count(BridgeEvent::stop_ignored, overdue.size()); // one per run that would not stop
    for (const auto& channel : overdue)
        channel->io->close(); // its reader ends every run on it as a disconnect
}

std::uint32_t SessionBridge::Impl::allocate_id(Channel& channel) {
    const std::lock_guard lock(channel.mu);
    return ++channel.last_id;
}

// ── Surveys: starting collectors ─────────────────────────────────────────────

/// A start that did not get a form on its way: the gap, the backoff, nothing else.
void SessionBridge::Impl::fail_start_locked(const std::string& stream_id, std::size_t member,
                                            std::string reason, std::int64_t now_w) {
    const auto it = open.find(stream_id);
    if (it == open.end())
        return;
    stream::StagedRun none;
    none.started_at = now_w;
    stream::fail_run(it->second.rec.members[member], none, std::move(reason), now_w);
    it->second.dirty = true;
}

/// Start the collector of one pending member. The delivery trail is written BEFORE anything is
/// sent: when it cannot be, no form is shown and the start is tried again on the backoff schedule.
/// True when the session's helper itself could not be started, reached or written to: the caller
/// then passes `helper_down` for that session's other members, which are failed without a second
/// attempt (one dead session costs one start a pass, not one per survey).
bool SessionBridge::Impl::start_member(const std::string& stream_id, const stream::Action& action,
                                       bool helper_down) {
    const std::int64_t now_w = env.wall();
    std::string plugin, collector;
    std::vector<wire::KeyValue> params;
    std::int64_t expires_at = 0;
    std::uint32_t generation = 0;
    SessionTarget target;
    const YuzuPluginDescriptor* descriptor = nullptr;
    {
        const std::lock_guard lock(smu);
        const auto it = open.find(stream_id);
        if (it == open.end() || halted.load())
            return false;
        OpenRecord& o = it->second;
        stream::Member& m = o.rec.members[action.member];
        if (o.runs[action.member].live || o.runs[action.member].commit ||
            m.state != stream::MemberState::pending || !stream::is_open_for_start(o.rec, now_w))
            return false; // it changed since the reducer looked
        if (helper_down) {
            fail_start_locked(stream_id, action.member, "start_failed", now_w);
            return false;
        }
        const auto known = descriptors.find(o.rec.plugin);
        if (known == descriptors.end()) {
            // The plugin is gone (or lacks this collector): it stays pending, not spinning.
            ++m.attempts;
            m.next_attempt_at = now_w + stream::backoff_seconds(m.attempts);
            return false;
        }
        descriptor = known->second;
        stream::Record candidate = o.rec;
        stream::Member& cm = candidate.members[action.member];
        if (!action.bind_key.empty())
            cm.user_key = action.bind_key; // bound at the first session seen for the account
        stream::add_requested(cm, now_w);
        if (!write_record_locked(candidate)) {
            ++m.attempts; // fail closed: no form without its trail
            m.next_attempt_at = now_w + stream::backoff_seconds(m.attempts);
            return false;
        }
        o.rec = std::move(candidate);
        o.dirty = false;
        target = {action.session_id, o.rec.members[action.member].account,
                  o.rec.members[action.member].user_key};
        plugin = o.rec.plugin;
        collector = o.rec.collector;
        params = o.rec.params;
        expires_at = o.rec.expires_at;
        generation = o.rec.members[action.member].generation;
    }

    const SteadyTime until = now() + kStartBound;
    const auto register_run = [&](const std::shared_ptr<Channel>& channel, std::uint32_t run_id) {
        // Registered BEFORE the frame goes out: the helper's first row may beat us back.
        const std::lock_guard lock(smu);
        const auto it = open.find(stream_id);
        bool alive = false;
        if (it != open.end()) {
            const std::lock_guard channel_lock(channel->mu);
            alive = !channel->dead && !channel->idle_bye;
        }
        if (it == open.end() ||
            it->second.rec.members[action.member].state != stream::MemberState::pending ||
            !stream::is_open_for_start(it->second.rec, env.wall()) || !alive) {
            if (it != open.end() && !alive)
                fail_start_locked(stream_id, action.member, "start_failed", env.wall());
            return false; // cancelled, or the helper went, meanwhile
        }
        MemberRun& run = it->second.runs[action.member];
        run.channel = channel;
        run.run_id = run_id;
        run.live = true;
        run.cancel_sent = false;
        run.stop_by.reset();
        run.staged = stream::StagedRun{};
        run.staged->generation = generation;
        run.staged->started_at = env.wall();
        by_run[{channel.get(), run_id}] = {stream_id, action.member, generation};
        return true;
    };
    const StartAttempt attempt =
        send_stream_start(target, plugin, collector, expires_at, params, descriptor, until, register_run);
    if (attempt.abandoned)
        return false;
    const std::shared_ptr<Channel>& channel = attempt.channel;
    const std::uint32_t run_id = attempt.run_id;
    const bool helper_failed = attempt.helper_failed;
    if (attempt.sent)
        return false;
    // Not started: undo the registration, record the gap, wait out the backoff.
    const std::lock_guard lock(smu);
    if (channel)
        by_run.erase({channel.get(), run_id});
    if (const auto it = open.find(stream_id); it != open.end()) {
        MemberRun& run = it->second.runs[action.member];
        if (channel && run.live && run.run_id == run_id) {
            run.live = false;
            run.staged.reset();
            run.channel.reset();
        }
        if (it->second.rec.members[action.member].state == stream::MemberState::pending &&
            it->second.rec.members[action.member].generation == generation)
            fail_start_locked(stream_id, action.member, "start_failed", env.wall());
    }
    return helper_failed;
}

/// Acquire the target's channel and send one StreamStart for `collector`. `register_run` is called with
/// the channel and the new run id BEFORE the frame goes out (the helper's first row may beat us
/// back); it returns false to go no further. Nothing here ends a registration: the caller undoes
/// its own when `sent` is false.
StartAttempt SessionBridge::Impl::send_stream_start(
    const SessionTarget& target, const std::string& plugin, const std::string& collector,
    std::int64_t expires_at, const std::vector<wire::KeyValue>& params,
    const YuzuPluginDescriptor* descriptor, SteadyTime until,
    const std::function<bool(const std::shared_ptr<Channel>&, std::uint32_t)>& register_run) {
    StartAttempt out;
    TargetReport report;
    // Whatever throws between the registration and the send leaves `sent` false, so the caller's undo
    // runs: a run must never stay live with no collector behind it.
    try {
        out.channel = acquire(target, until, report);
        out.helper_failed = !out.channel;
        // A helper that did not load the plugin cannot run its collector: a failed start, and the
        // fault is the plugin's (named in the warning at its HelloAck), not the session's.
        if (out.channel && loaded_in(*out.channel, plugin)) {
            const auto& channel = out.channel;
            out.run_id = allocate_id(*channel);
            if (!register_run(channel, out.run_id)) {
                out.abandoned = true;
                return out;
            }
            const std::unique_lock held(channel->send_mu, until - now());
            if (held) {
                // The snapshot is read and the frame sent under one hold of the send mutex.
                wire::StreamStart start{plugin, collector, expires_at, params, {}};
                const auto keys = session_declarations(descriptor).storage_keys;
                // A read that fails starts nothing: do-not-disturb is never skipped on an error.
                if (read_kv(plugin, keys, start.kv))
                    if (const auto frame = wire::encode_frame({out.run_id, std::move(start)})) {
                        const ChannelStatus status = channel->io->send(bytes_of(*frame), until);
                        if (status == ChannelStatus::timeout)
                            channel->io->close(); // a partly written frame leaves the pipe unusable
                        out.sent = status == ChannelStatus::ok;
                        out.helper_failed = !out.sent;
                    }
            } else {
                out.helper_failed = true; // the pipe's send mutex was not free within the bound
            }
        }
    } catch (...) {
        out.sent = false;
        spdlog::warn("session bridge: a collector could not be started in session {}",
                     target.session_id);
    }
    return out;
}

/// One pass over everything the daemon itself has to do for surveys.
void SessionBridge::Impl::step_streams(bool relist_now, SteadyTime& next) {
    std::unique_lock sl(smu);
    SteadyTime now_s = now();
    std::int64_t now_w = env.wall();
    if (halted.load())
        return;
    if (!loaded) {
        if (now_s >= load_retry_at) {
            if (try_load_locked(now_w, now_s)) {
                loaded = true;
                load_attempts = 0;
            } else {
                ++load_attempts;
                load_retry_at = after_seconds(now_s, stream::backoff_seconds(load_attempts));
            }
            ++load_tries;
            loaded_cv.notify_all();
        }
        if (!loaded) {
            next = (std::min)(next, load_retry_at);
            return;
        }
    }

    retry_claims_locked(now_w, now_s, next);
    retry_commits_locked(now_w, next);
    retry_standing_folds_locked(now_w);
    if (halted.load())
        return;
    // One schedule for both kinds of record; each pass runs only when its own kind is there, so a
    // device with no survey never writes the survey anchor and one with no standing data never
    // writes the standing one.
    if ((!index.empty() || !usage_index.empty()) && now_s >= next_purge) {
        if (!index.empty())
            run_purge_locked(now_w);
        if (!usage_index.empty())
            run_standing_purge_locked(now_w);
        next_purge = now_s + kPurgeEvery;
    }
    if (!index.empty() || !usage_index.empty())
        next = (std::min)(next, next_purge);
    refresh_open_locked(now_w);

    // The sessions: looked at when a trigger says they may have changed, and at least every five
    // minutes while a member is waiting for one (a missed or absent session notification).
    const auto waiting = [&] {
        return std::ranges::any_of(open, [&](const auto& entry) {
            return stream::wants_session(entry.second.rec, runtime_of(entry.second), now_w);
        });
    };
    // A backoff that ran out since the last listing is a trigger too: nothing else wakes the thread
    // for it, and the five-minute look would make the 5, 15, 45 and 135 s retries dead letters.
    const auto backoff_ended = [&] {
        return std::ranges::any_of(open, [&](const auto& entry) {
            return stream::backoff_ended_since(entry.second.rec, runtime_of(entry.second),
                                               last_list_w, now_w);
        });
    };
    // A switched-on standing collector looks at the sessions by itself, with no survey open and with
    // every run live: a session that signs in later is found by the next look.
    const bool looks = waiting() || standing::wants_sessions(standing_wanted);
    std::vector<stream::ActiveSession> sessions;
    bool have_sessions = false;
    if (looks && (relist_now || !listed_once || backoff_ended() ||
                  standing::backoff_ended_since(standing_runs, last_list_w, now_w) ||
                  now_s >= last_list + std::chrono::seconds{stream::kRelistSeconds})) {
        if (halted.load())
            return;
        sl.unlock();
        const SessionListing listing = backend->list_sessions(now() + kStartBound);
        sl.lock();
        if (halted.load())
            return;
        listed_once = true;
        last_list = now();
        last_list_w = env.wall();
        standing_listing = listing.state;
        if (listing.state == ListingState::usable) {
            standing_targets = listing.targets; // a listing that is not usable leaves the last as it was
            have_sessions = true;
            // `.targets` only: a survey never reaches a background session (SessionListing::background).
            for (const auto& t : listing.targets)
                sessions.push_back({t.session_id, t.account, t.user_key});
        }
        now_s = now();
        now_w = env.wall();
        refresh_open_locked(now_w); // a call may have created or ended a survey meanwhile
    }

    std::vector<std::pair<std::string, stream::Action>> starts;
    std::vector<std::pair<std::shared_ptr<Channel>, std::uint32_t>> cancels;
    const standing::Plan standing_plan = step_standing_locked(now_w, now_s, cancels);
    for (auto& [id, o] : open) {
        for (auto& action : stream::reconcile(o.rec, runtime_of(o), have_sessions ? &sessions : nullptr,
                                              now_w)) {
            if (action.kind == stream::Action::Kind::start) {
                starts.emplace_back(id, std::move(action));
                continue;
            }
            MemberRun& run = o.runs[action.member];
            run.cancel_sent = true;
            run.stop_by = now_s + kStopGrace;
            if (o.rec.cancelled_at == 0 && now_w >= o.rec.expires_at) {
                stream::close_at_window_end(o.rec.members[action.member], now_w);
                o.dirty = true;
            }
            if (auto channel = run.channel.lock())
                cancels.emplace_back(std::move(channel), run.run_id);
        }
    }
    sl.unlock();
    send_cancels(cancels);
    // A Channel whose last owner is `cancels` must not be destroyed under smu (see the lock note).
    cancels.clear();
    // Each start can take kStartBound, so a stop that fell due meanwhile is enforced before the
    // next one: it is never late by more than one start. A session whose helper failed a start is
    // not tried again in this pass: its other members fail without another attempt.
    std::set<std::uint32_t> helper_down;
    for (const auto& [id, action] : starts) {
        if (halted.load())
            return;
        close_overdue_calls(next);
        close_overdue_runs(next);
        if (start_member(id, action, helper_down.contains(action.session_id)))
            helper_down.insert(action.session_id);
    }
    // A standing slice goes the same way, after the surveys: the same bound on a start, and a session
    // whose helper just failed is not tried again in this pass.
    for (const auto& key : standing_plan.starts) {
        if (halted.load())
            return;
        close_overdue_calls(next);
        close_overdue_runs(next);
        if (start_standing(key, helper_down.contains(key.session_id)))
            helper_down.insert(key.session_id);
    }

    sl.lock();
    now_s = now();
    now_w = env.wall();
    // What each session reads as, once the starts are done: only a slice that is running reads
    // `collecting`; a start that was refused or failed reads as the write result that caused it.
    standing_sessions = standing::plan_runs(standing_wanted, standing_targets, standing_runs,
                                            standing_held, standing_writes, now_w)
                            .sessions;
    for (const auto& [id, o] : open) {
        if (const auto at = stream::next_wake(o.rec, runtime_of(o), now_w))
            next = (std::min)(next, after_seconds(now_s, (std::max)(std::int64_t{1}, *at - now_w)));
        for (const auto& run : o.runs)
            if (run.live && run.stop_by)
                next = (std::min)(next, *run.stop_by);
    }
    if (waiting() || standing::wants_sessions(standing_wanted))
        next = (std::min)(next, last_list + std::chrono::seconds{stream::kRelistSeconds});
    for (const auto& [run_key, slice] : standing_live) {
        if (slice.stop_by)
            next = (std::min)(next, *slice.stop_by);
        else if (!standing_runs[slice.key].cancel_sent)
            next = (std::min)(next, slice.due_s);
    }
    if (const auto at = standing::next_wake(standing_runs, standing_held, now_w,
                                            std::chrono::duration_cast<std::chrono::seconds>(kStopGrace).count()))
        next = (std::min)(next, after_seconds(now_s, (std::max)(std::int64_t{1}, *at - now_w)));
    // A start that did not get a form on its way leaves a backoff in the record; and a body that
    // could not be read is tried again soon.
    for (const auto& [id, entry] : index)
        if (!entry.unreadable && !open.contains(id) && stream::is_candidate(entry, false, now_w) &&
            !deferred.contains(id))
            next = (std::min)(next, after_seconds(now_s, stream::kBackoffBaseSeconds));
}

/// The standing half of a pass, under smu: which runs the switches and the kept targets call for, and
/// the status of every session the read shows. What a run was last doing, and the second its time was
/// last accounted for, are kept only while its collector is on and its session is a target.
standing::Plan SessionBridge::Impl::step_standing_locked(
    std::int64_t now_w, SteadyTime now_s,
    std::vector<std::pair<std::shared_ptr<Channel>, std::uint32_t>>& cancels) {
    auto plan = standing::plan_runs(standing_wanted, standing_targets, standing_runs, standing_held,
                                    standing_writes, now_w);
    standing_sessions = plan.sessions;
    // Told to stop: the runs the plan names (switched off, session gone: deliberate) and the slices
    // that did not return within the grace after their end. Each gets kStopGrace to end; the bridge
    // thread closes the channel of one that does not.
    const auto grace = std::chrono::duration_cast<std::chrono::seconds>(kStopGrace).count();
    std::set<standing::RunKey> stopping(plan.stops.begin(), plan.stops.end());
    for (const auto& [key, run] : standing_runs)
        if (standing::is_overdue(run, now_w, grace))
            stopping.insert(key);
    for (const auto& [id, slice] : standing_live) // the monotonic twin: a backward wall step
        if (!standing_runs[slice.key].cancel_sent && now_s >= slice.due_s) // cannot delay the Cancel
            stopping.insert(slice.key);
    for (auto& [id, slice] : standing_live) {
        if (!stopping.contains(slice.key))
            continue;
        auto& run = standing_runs[slice.key];
        const bool deliberate = std::ranges::find(plan.stops, slice.key) != plan.stops.end();
        run.cancel_sent = true;
        slice.deliberate = slice.deliberate || deliberate;
        slice.stop_by = now_s + kStopGrace;
        if (auto channel = slice.channel.lock())
            cancels.emplace_back(std::move(channel), slice.run_id);
    }
    std::set<standing::RunKey> current;
    for (const auto& row : plan.sessions)
        current.insert(row.run);
    for (const auto& key : current)
        standing_covered.try_emplace(key, now_w); // a session's first sight owes nothing before it
    std::erase_if(standing_covered, [&](const auto& e) { return !current.contains(e.first); });
    std::erase_if(standing_writes, [&](const auto& e) { return !current.contains(e.first); });
    std::erase_if(standing_runs,
                  [&](const auto& e) { return !e.second.live && !current.contains(e.first); });
    return plan;
}

std::optional<StandingCollector>
SessionBridge::Impl::find_standing_collector(std::string_view name) const {
    for (const auto& [plugin, descriptor] : descriptors) {
        const SessionDeclarations decl = session_declarations(descriptor);
        for (const auto& c : decl.collectors)
            if ((c.os_mask & kHostSessionOs) != 0 && is_standing_collector(decl, c) &&
                standing::collector_name(plugin, c.name) == name)
                return StandingCollector{plugin, c.name, descriptor};
    }
    return std::nullopt;
}

/// A slice that did not start: one more failure in a row, and the wait before the next try.
void SessionBridge::Impl::fail_standing_start_locked(const standing::RunKey& key, std::int64_t now_w) {
    auto& run = standing_runs[key];
    ++run.attempts;
    run.next_attempt_at = standing::next_attempt_at(run.attempts, now_w);
    run.start_failed = true;
}

/// Every live slice of `collector` (every collector when it is empty) is not to be trusted from this
/// moment: its end settles as a gap, whatever it answers, and its time away is no gap. Done under smu
/// BEFORE the switch-off is answered, not left to the next timer pass: a slice that ends in between
/// must not fold. The timer pass still sends the Cancel.
void SessionBridge::Impl::distrust_standing_locked(std::string_view collector) {
    for (auto& [id, slice] : standing_live)
        if (collector.empty() || slice.key.collector == collector) {
            slice.distrusted = true;
            slice.deliberate = true;
        }
}

/// A marked slice that never started: its marker goes and nothing else changes. A write that does not
/// land leaves the marker, which reads as slice_lost.
void SessionBridge::Impl::unmark_locked(const std::string& record_key, std::uint32_t session_id) {
    auto rec = read_day_record_locked(record_key);
    if (!rec || rec->open.erase(session_id) == 0)
        return;
    (void)write_day_record_locked(record_key, *rec);
}

/// Settle a slice that ended, in one write of its day record: its rows folded in, or its time
/// recorded as a gap, and its marker cleared in the same record. The record is the one of the day
/// the slice STARTED on. An unreadable record is never overwritten.
standing::WriteResult SessionBridge::Impl::settle_standing_locked(const LiveSlice& slice, Settle how,
                                                                   std::int64_t ended_w) {
    const std::string record_key = standing::usage_key(slice.key.collector, slice.day, slice.user_key);
    standing::DayRecord rec;
    if (auto stored = read_day_record_locked(record_key))
        rec = std::move(*stored);
    else if (stored.error() != ReadError::absent)
        return standing::WriteResult::store_failed;
    const std::uint32_t session = slice.key.session_id;
    const auto elapsed_ms = static_cast<std::uint64_t>((std::max)(std::int64_t{0}, ended_w - slice.started_w)) * 1000;
    switch (how) {
    case Settle::folded:
        standing::settle_folded(rec, session, slice.staged, elapsed_ms);
        break;
    case Settle::refused:
        standing::settle_lost(rec, session, standing::GapReason::slice_refused, elapsed_ms);
        break;
    case Settle::lost:
        standing::settle_lost(rec, session, standing::GapReason::slice_lost, elapsed_ms);
        break;
    }
    return write_day_record_locked(record_key, rec);
}

/// A standing slice ended with `rc` (or its channel closed under it). Whole and acceptable: folded. A
/// slice the stager refused, or one that carries nothing: its time is gap slice_refused. Any other end:
/// gap slice_lost. A slice that did not fold, or that ended well before its time, counts as a failure
/// for the backoff, so a collector can never be restarted in a tight loop.
void SessionBridge::Impl::end_standing_slice_locked(LiveSlice slice, std::int32_t rc, bool disconnect,
                                                    std::int64_t ended_w) {
    auto& run = standing_runs[slice.key];
    // A slice the bridge told to stop is not trusted for its rows, whatever it answers: it is a gap.
    const bool told_to_stop = run.cancel_sent || slice.distrusted;
    run.live = false;
    run.cancel_sent = false;
    const bool whole = !disconnect && !told_to_stop &&
                       stream::outcome_of(wire::clamp_collect_rc(rc)) == stream::Outcome::done;
    const Settle how = !whole ? Settle::lost
                       : standing::acceptable(slice.staged) ? Settle::folded
                                                            : Settle::refused;
    const auto written = settle_standing_locked(slice, how, ended_w);
    standing_writes[slice.key] = written;
    if (slice.deliberate) // switched off, or its session left: the time away is no gap
        standing_covered.erase(slice.key);
    else if (written == standing::WriteResult::ok)
        standing_covered[slice.key] = ended_w;
    // Rows the store did not take are kept and tried again; no new slice starts for the session
    // meanwhile. A refused or lost slice that cannot be settled leaves its marker, which reads as a
    // gap, and one more than the table holds is dropped and counted the same way.
    bool held = false;
    if (how == Settle::folded && written == standing::WriteResult::store_failed) {
        if (const standing::RunKey key = slice.key; standing::can_hold(standing_held, key)) {
            standing_held[key] = {1, ended_w + stream::backoff_seconds(1)};
            standing_held_slices[key] = {std::move(slice), ended_w};
            held = true;
        } else {
            count(BridgeEvent::admission_refused);
        }
    }
    if (how == Settle::folded && (written == standing::WriteResult::ok || held) &&
        !standing::ended_early(run.slice_end_w, ended_w)) {
        run.attempts = 0;
        run.next_attempt_at = 0;
        return;
    }
    ++run.attempts;
    run.next_attempt_at = standing::next_attempt_at(run.attempts, ended_w);
}

/// Try one held fold. True when it is done with: it landed (the wait since the slice ended then shows
/// as not_collected at the next start), or a cap refused it and it is dropped with its marker left.
bool SessionBridge::Impl::try_held_fold_locked(const standing::RunKey& key) {
    const auto held = standing_held_slices.find(key);
    if (held != standing_held_slices.end()) {
        const auto written = settle_standing_locked(held->second.slice, Settle::folded, held->second.ended_w);
        standing_writes[key] = written;
        if (written == standing::WriteResult::store_failed)
            return false;
        if (written == standing::WriteResult::ok)
            standing_covered[key] = held->second.ended_w;
        standing_held_slices.erase(held);
    }
    standing_held.erase(key);
    return true;
}

/// The held folds that are due, each tried once; a failure waits on the survey backoff schedule.
void SessionBridge::Impl::retry_standing_folds_locked(std::int64_t now_w) {
    std::vector<standing::RunKey> due;
    for (const auto& [key, held] : standing_held)
        if (stream::attempt_due(held.next_attempt_at, now_w))
            due.push_back(key);
    for (const auto& key : due)
        if (!try_held_fold_locked(key)) {
            auto& held = standing_held[key];
            ++held.attempts;
            held.next_attempt_at = standing::next_attempt_at(held.attempts, now_w);
        }
}

/// Every held fold once more, due or not: the stop's last try.
void SessionBridge::Impl::flush_standing_folds_locked() {
    std::vector<standing::RunKey> all;
    for (const auto& [key, held] : standing_held)
        all.push_back(key);
    for (const auto& key : all)
        (void)try_held_fold_locked(key);
}

/// Start one slice of a standing collector in one session. The slice is marked in its day record
/// BEFORE anything is sent, so a slice nobody settles (a refused write, a killed agent) still reads
/// as a gap. True when the session's helper could not be started, reached or written to.
bool SessionBridge::Impl::start_standing(const standing::RunKey& key, bool helper_down) {
    StandingCollector which;
    SessionTarget target;
    std::string day, record_key;
    std::int64_t start_w = 0;
    {
        const std::lock_guard lock(smu);
        start_w = env.wall();
        if (halted.load() || !standing_wanted.contains(key.collector))
            return false;
        const auto kept = std::ranges::find_if(standing_targets, [&](const SessionTarget& t) {
            return t.session_id == key.session_id;
        });
        const auto run = standing_runs.find(key);
        if (kept == standing_targets.end() || !standing::valid_user_key(kept->user_key) ||
            (run != standing_runs.end() &&
             (run->second.live || !stream::attempt_due(run->second.next_attempt_at, start_w))) ||
            standing_held.contains(key))
            return false; // it changed since the plan
        const auto found = find_standing_collector(key.collector);
        if (!found || helper_down) { // the plugin is gone, or the session's helper just failed
            fail_standing_start_locked(key, start_w);
            return false;
        }
        which = *found;
        target = *kept;
        day = standing::day_of(start_w);
        record_key = standing::usage_key(key.collector, day, target.user_key);

        // Slices of this collector, for this user and day, that really are running.
        std::set<std::uint32_t> live;
        for (const auto& [id, slice] : standing_live)
            if (slice.key.collector == key.collector && slice.user_key == target.user_key &&
                slice.day == day)
                live.insert(slice.key.session_id);
        for (const auto& [starting_key, ref] : standing_starting)
            if (starting_key.collector == key.collector && ref.user_key == target.user_key && ref.day == day)
                live.insert(starting_key.session_id);
        // A fold still waiting for the store is not a lost slice: its marker is its own to clear.
        for (const auto& [held_key, held] : standing_held_slices)
            if (held_key.collector == key.collector && held.slice.user_key == target.user_key &&
                held.slice.day == day)
                live.insert(held_key.session_id);
        standing::DayRecord rec;
        if (auto stored = read_day_record_locked(record_key))
            rec = std::move(*stored);
        else if (stored.error() != ReadError::absent) { // never overwrite what cannot be read
            standing_writes[key] = standing::WriteResult::store_failed;
            fail_standing_start_locked(key, start_w);
            return false;
        }
        (void)standing::settle_stale(rec, live);
        if (const auto covered = standing_covered.find(key); covered != standing_covered.end())
            if (const auto owed = standing::owed_ms(covered->second, start_w); owed != 0)
                standing::add_gap(rec, standing::GapReason::not_collected, owed);
        const auto written = standing::mark_open(rec, key.session_id, start_w)
                                 ? write_day_record_locked(record_key, rec)
                                 : standing::WriteResult::store_full;
        standing_writes[key] = written;
        if (written != standing::WriteResult::ok) { // refused or failed: nothing is sent
            fail_standing_start_locked(key, start_w);
            return false;
        }
        standing_covered[key] = start_w;
        standing_starting[key] = {day, target.user_key, key.session_id};
    }

    const std::int64_t end_w = standing::slice_end(start_w);
    const SteadyTime until = now() + kStartBound;
    const auto register_run = [&](const std::shared_ptr<Channel>& channel, std::uint32_t run_id) {
        // Registered BEFORE the frame goes out: the helper's first row may beat us back.
        const std::lock_guard lock(smu);
        bool alive = false;
        {
            const std::lock_guard channel_lock(channel->mu);
            alive = !channel->dead && !channel->idle_bye;
        }
        const bool wanted = standing_wanted.contains(key.collector) &&
                            std::ranges::any_of(standing_targets, [&](const SessionTarget& t) {
                                return t.session_id == key.session_id;
                            });
        if (halted.load() || !wanted || !alive)
            return false; // switched off, or the session or its helper went, meanwhile
        LiveSlice slice;
        slice.key = key;
        slice.day = day;
        slice.user_key = target.user_key;
        slice.started_w = start_w;
        slice.channel = channel;
        slice.run_id = run_id;
        slice.due_s = now() + std::chrono::seconds{(std::max)(std::int64_t{0}, end_w - start_w)} + kStopGrace;
        standing_live[{channel.get(), run_id}] = std::move(slice);
        auto& run = standing_runs[key];
        run.live = true;
        run.start_failed = false;
        run.cancel_sent = false;
        run.slice_end_w = end_w;
        return true;
    };
    const StartAttempt attempt = send_stream_start(target, which.plugin, which.collector, end_w, {},
                                                   which.descriptor, until, register_run);
    if (attempt.sent) {
        const std::lock_guard lock(smu);
        standing_starting.erase(key);
        return false;
    }
    // Not started: undo what was registered, take the marker back, and wait out the backoff.
    const std::lock_guard lock(smu);
    standing_starting.erase(key);
    if (attempt.channel)
        standing_live.erase({attempt.channel.get(), attempt.run_id});
    if (auto run = standing_runs.find(key); run != standing_runs.end())
        run->second.live = false;
    unmark_locked(record_key, key.session_id);
    fail_standing_start_locked(key, env.wall());
    return attempt.helper_failed;
}

// ── Surveys: the actions ─────────────────────────────────────────────────────

RouteReply SessionBridge::Impl::defer(const RouteRequest& request) {
    const SessionDeclarations decl = session_declarations(request.descriptor);
    const YuzuSessionAction* flagged = find_session_action(decl, request.action, kHostSessionOs);
    const YuzuSessionCollector* collector = nullptr;
    if (flagged != nullptr && flagged->deferred_collector != nullptr)
        for (const auto& c : decl.collectors)
            if ((c.os_mask & kHostSessionOs) != 0 &&
                std::string_view{c.name} == flagged->deferred_collector)
                collector = &c;
    if (collector == nullptr)
        return bad_request_reply("answer_window_minutes is not accepted by this action");

    auto split = split_params(request.params);
    const std::string_view session_user = split.session_user;
    auto& params = split.params;
    std::size_t param_bytes = 0;
    for (const auto& p : params)
        param_bytes += p.key.size() + p.value.size();
    const auto minutes = stream::parse_window_minutes(split.window);
    if (!minutes)
        return bad_request_reply("answer_window_minutes must be a whole number of minutes from 1 "
                                 "to 1440");
    if (param_bytes > stream::kMaxParamsBytes || params.size() > wire::kMaxParams)
        return bad_request_reply("the parameters are over the 16 KiB limit");

    const SteadyTime until = now() + kDeferBound;
    const std::string command_id{request.origin_command_id};
    // Under smu. A record with this command id: its handle again, and nothing new.
    const auto existing = [&]() -> std::optional<RouteReply> {
        if (command_id.empty())
            return std::nullopt;
        const auto* entry = find_entry_locked({"", command_id});
        if (entry == nullptr)
            return std::nullopt;
        const auto rec = read_record_locked(entry->id);
        if (!rec && rec.error() == ReadError::absent)
            return std::nullopt; // its row is gone: nothing to answer with, a new survey may go
        return rec ? ok_reply(stream::handle_rows(*rec)) : store_unavailable_reply();
    };
    {
        std::unique_lock lock(smu);
        if (!await_loaded(lock, until))
            return store_unavailable_reply();
        if (const auto again = existing())
            return *again;
    }

    const SessionListing listing = backend->list_sessions(until);
    if (listing.state == ListingState::unavailable)
        return not_reachable_reply(now() >= until ? "bridge:list_timeout"
                                                  : "bridge:sessions_unavailable");
    if (listing.state == ListingState::too_many)
        return error_reply("too many sessions (limit 32)", YUZU_RESULT_STATUS_CONSTRAINED,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:too_many_sessions");
    // `.targets` only: a survey never reaches a background session (SessionListing::background).
    auto members = stream::plan_audience(listing.targets, session_user);
    if (!members)
        return error_reply(members.error(), YUZU_RESULT_STATUS_CONSTRAINED,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:too_many_sessions");
    if (members->empty())
        return not_reachable_reply("bridge:no_session");

    std::uint8_t random[16];
    try {
        env.random(random, sizeof random);
    } catch (const std::exception& e) {
        spdlog::error("session bridge: no random bytes for a stream id: {}", e.what());
        return error_reply("could not create a stream id", YUZU_RESULT_STATUS_UNAVAILABLE,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:error");
    }
    const std::int64_t now_w = env.wall();
    auto rec = stream::make_record(wire::hex_lower(random), command_id, request.descriptor->name,
                                   request.action, collector->name, std::move(params),
                                   std::move(*members), now_w, *minutes);
    const std::string json = stream::record_to_json(rec);
    if (json.size() > stream::kFirstRecordMax)
        return bad_request_reply("the survey is over the 64 KiB limit");

    std::unique_lock lock(smu);
    if (!await_loaded(lock, until))
        return store_unavailable_reply();
    if (const auto again = existing())
        return *again;
    const auto open_set = refresh_open_locked(now_w);
    if (const auto refusal = stream::admit(index, open_set, json.size(), rec.members.size())) {
        count(BridgeEvent::admission_refused);
        return error_reply(*refusal, YUZU_RESULT_STATUS_CONSTRAINED,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:store_full");
    }
    // ONE set(): nothing is kept, and no collector started, unless it lands.
    if (!write_record_locked(rec))
        return store_unavailable_reply();
    auto lines = stream::handle_rows(rec);
    open.emplace(rec.id, make_open(std::move(rec)));
    lock.unlock();
    wake_timer(true); // collectors start only after the answer is in hand
    return ok_reply(std::move(lines));
}

/// A device that holds no such survey. After a store reset it cannot tell one it never held from
/// one that went with the old store, so the answer keeps its rows and says it is not the whole story.
RouteReply SessionBridge::Impl::not_found(const stream::Selector& sel) const {
    auto reply = not_found_reply(sel);
    if (env.store_reset) {
        reply.status = YUZU_RESULT_STATUS_CONSTRAINED;
        reply.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        reply.provenance = "bridge:store_reset";
    }
    return reply;
}

RouteReply SessionBridge::Impl::result(const RouteRequest& request) {
    const SessionDeclarations decl = session_declarations(request.descriptor);
    if (const auto* c = find_collector_for_action(decl, request.action, kHostSessionOs);
        c != nullptr && is_standing_collector(decl, *c))
        return standing_result(request, *c);
    const auto sel = stream::parse_selector(request.params);
    if (!sel)
        return bad_request_reply("give stream_id or survey_command_id");
    std::unique_lock lock(smu);
    if (!await_loaded(lock, now() + kStoreWait))
        return store_unavailable_reply();
    const auto* entry = find_entry_locked(*sel);
    if (entry == nullptr)
        return not_found(*sel);
    const std::string id = entry->id;
    const auto rec = read_record_locked(id);
    if (!rec)
        return rec.error() == ReadError::absent ? not_found(*sel) : store_unavailable_reply();
    if (rec->plugin != request.descriptor->name) // another plugin's survey is not this one's
        return not_found(*sel);
    auto reply = stream::render_result(*rec, deferred.contains(id) && !open.contains(id), env.wall());
    // An answer the store has not taken is given to no one yet: the read says it is held, with the
    // same typed shape as a survey waiting for room.
    if (reply.provenance.empty()) {
        const auto held = open.find(id);
        if (held != open.end() &&
            std::ranges::any_of(held->second.runs, [](const MemberRun& r) { return r.commit.has_value(); })) {
            reply.status = YUZU_RESULT_STATUS_CONSTRAINED;
            reply.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
            reply.provenance = "bridge:answer_held";
        }
    }
    return reply;
}

/// The result action of a standing collector: the switch, the sessions, the days asked for and
/// every gap. What it needs from memory is copied under smu; the records are read outside it (one
/// store write is atomic, so a read beside a fold sees the old record or the new one).
RouteReply SessionBridge::Impl::standing_result(const RouteRequest& request,
                                                const YuzuSessionCollector& collector) {
    const auto days = standing::parse_days(request.params);
    if (!days)
        return {1, {"error|bad_param|days"}, YUZU_RESULT_STATUS_CONSTRAINED,
                YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:bad_request"};
    const std::string name = standing::collector_name(request.descriptor->name, collector.name);
    standing::View view;
    std::vector<std::pair<std::string, standing::UsageKey>> keys;
    {
        std::unique_lock lock(smu);
        if (!await_loaded(lock, now() + kStoreWait))
            return store_unavailable_reply();
        if (const auto it = standing_wanted.find(name); it != standing_wanted.end())
            view.wanted = it->second;
        view.listing = standing_listing;
        for (const auto& row : standing_sessions)
            if (row.run.collector == name)
                view.sessions.push_back(row);
        for (const auto& [id, slice] : standing_live)
            if (slice.key.collector == name)
                view.live.insert({slice.day, slice.user_key, slice.key.session_id});
        for (const auto& [starting_key, ref] : standing_starting)
            if (starting_key.collector == name)
                view.live.insert(ref);
        const auto window = standing::window_days(env.wall(), *days);
        for (const auto& [key, entry] : usage_index)
            if (entry.key.name == name && std::ranges::find(window, entry.key.day) != window.end())
                keys.emplace_back(key, entry.key);
    }
    std::vector<standing::StoredDay> stored;
    for (auto& [key, parts] : keys) {
        const auto body = store.get_entry(kBridgeKvNamespace, key);
        if (!body) {
            count(BridgeEvent::store_failed);
            return store_unavailable_reply(); // never an empty success
        }
        if (!*body)
            continue; // purged since the index was read
        stored.push_back({std::move(parts), standing::day_record_from_json(**body)});
    }
    // After a store reset a switch and day records that went with the old store cannot be told from
    // ones this device never held, so an answer that holds neither says it is not the whole story,
    // as a survey read that finds none does (not_found).
    const bool nothing_held = !view.wanted && stored.empty();
    auto reply = standing::render(view, std::move(stored));
    if (nothing_held && env.store_reset) {
        reply.status = YUZU_RESULT_STATUS_CONSTRAINED;
        reply.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        reply.provenance = "bridge:store_reset";
        reply.lines.push_back("constrained|store_reset");
    }
    return reply;
}

/// The ONE call that stores a day record, under smu. Every cap is decided here, before anything is
/// written: a refusal changes nothing and counts admission_refused (or store_failed when the store
/// did not take the write). A record the reader cannot read is never overwritten by the callers.
standing::WriteResult SessionBridge::Impl::write_day_record_locked(const std::string& key,
                                                                    const standing::DayRecord& rec) {
    const auto parts = standing::parse_usage_key(key);
    if (!parts) { // a key the bridge built always parses; one that does not is never written
        count(BridgeEvent::store_failed);
        return standing::WriteResult::store_failed;
    }
    const std::string json = standing::day_record_to_json(rec);
    switch (standing::admit_write(usage_index, usage_bytes, *parts, key, json.size())) {
    case standing::Admit::ok:
        break;
    case standing::Admit::user_cap:
        count(BridgeEvent::admission_refused);
        return standing::WriteResult::user_cap;
    case standing::Admit::record_cap:
    case standing::Admit::store_full:
        count(BridgeEvent::admission_refused);
        return standing::WriteResult::store_full;
    }
    if (!store.set(kBridgeKvNamespace, key, json)) {
        count(BridgeEvent::store_failed);
        return standing::WriteResult::store_failed;
    }
    const auto it = usage_index.find(key);
    usage_bytes = usage_bytes - (it == usage_index.end() ? 0 : it->second.bytes) + json.size();
    usage_index.insert_or_assign(key, standing::UsageEntry{*parts, json.size()});
    return standing::WriteResult::ok;
}

/// A stored day record: `absent` when there is none, `failed` when the store could not be read or
/// the record does not parse (it is kept as it is, and shown as unreadable by the read).
std::expected<standing::DayRecord, ReadError>
SessionBridge::Impl::read_day_record_locked(const std::string& key) {
    const auto body = store.get_entry(kBridgeKvNamespace, key);
    if (!body) {
        count(BridgeEvent::store_failed);
        return std::unexpected(ReadError::failed);
    }
    if (!*body)
        return std::unexpected(ReadError::absent);
    auto rec = standing::day_record_from_json(**body);
    if (!rec) {
        count(BridgeEvent::store_failed);
        return std::unexpected(ReadError::failed);
    }
    return std::move(*rec);
}

/// A key deleted, or found not to be there. del_keys answers the count it deleted: zero is a failure
/// or an absent key, and a read says which.
bool SessionBridge::Impl::delete_key_locked(const std::string& key) {
    if (store.del_keys(kBridgeKvNamespace, {key}) > 0)
        return true;
    const auto left = store.get_entry(kBridgeKvNamespace, key);
    return left && !*left;
}

/// The switch of a standing collector: state=on writes its key and state=off deletes it, and the
/// bridge looks at the sessions again. The store is changed first: a failure changes nothing here
/// and answers a typed error, and what the store holds is what a restart resumes.
RouteReply SessionBridge::Impl::standing_switch(const RouteRequest& request,
                                                const YuzuSessionCollector& collector) {
    const auto state = standing::parse_switch(request.params);
    if (!state)
        return {1, {"error|bad_param|state"}, YUZU_RESULT_STATUS_CONSTRAINED,
                YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:bad_request"};
    const std::string name = standing::collector_name(request.descriptor->name, collector.name);
    RouteReply reply;
    {
        std::unique_lock lock(smu);
        if (!await_loaded(lock, now() + kStoreWait))
            return store_unavailable_reply();
        const auto it = standing_wanted.find(name);
        const bool was_on = it != standing_wanted.end();
        if (*state == standing::Switch::on) {
            if (!was_on) {
                if (standing_wanted.size() >= standing::kMaxStandingCollectors) {
                    count(BridgeEvent::admission_refused);
                    return error_reply("too many standing collectors (limit 4)",
                                       YUZU_RESULT_STATUS_CONSTRAINED,
                                       YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:store_full");
                }
                const standing::Wanted wanted{env.wall()};
                if (!store.set(kBridgeKvNamespace, standing::standing_key(name),
                               standing::wanted_to_json(wanted))) {
                    count(BridgeEvent::store_failed);
                    return store_unavailable_reply();
                }
                standing_wanted.emplace(name, wanted);
            }
            reply = ok_reply({"state|on|" + std::to_string(standing_wanted.at(name).since),
                              was_on ? "status|unchanged" : "status|changed"});
        } else {
            if (was_on) {
                if (!delete_key_locked(standing::standing_key(name))) {
                    count(BridgeEvent::store_failed);
                    return store_unavailable_reply();
                }
                standing_wanted.erase(name);
            }
            std::erase_if(standing_covered, [&](const auto& e) { return e.first.collector == name; });
            distrust_standing_locked(name);
            reply = ok_reply({"state|off|0", was_on ? "status|changed" : "status|unchanged"});
        }
    }
    wake_timer(true);
    return reply;
}

RouteReply SessionBridge::Impl::cancel(const RouteRequest& request) {
    const SessionDeclarations decl = session_declarations(request.descriptor);
    if (const auto* c = find_collector_for_action(decl, request.action, kHostSessionOs);
        c != nullptr && is_standing_collector(decl, *c))
        return standing_switch(request, *c);
    const auto sel = stream::parse_selector(request.params);
    if (!sel)
        return bad_request_reply("give stream_id or survey_command_id");
    std::vector<std::pair<std::shared_ptr<Channel>, std::uint32_t>> to_stop;
    RouteReply reply;
    {
        std::unique_lock lock(smu);
        if (!await_loaded(lock, now() + kStoreWait))
            return store_unavailable_reply();
        const auto* entry = find_entry_locked(*sel);
        if (entry == nullptr)
            return not_found(*sel);
        const std::string id = entry->id;
        const auto rec = read_record_locked(id);
        if (!rec)
            return rec.error() == ReadError::absent ? not_found(*sel)
                                                    : store_unavailable_reply();
        if (rec->plugin != request.descriptor->name) // another plugin's survey is not this one's
            return not_found(*sel);
        const std::int64_t now_w = env.wall();
        stream::Record candidate = *rec;
        // An answer the store has not taken yet is not lost to the cancel: it goes into the same
        // write (what was collected before a cancel is kept).
        const auto open_it = open.find(id);
        std::vector<bool> folded(open_it == open.end() ? 0 : open_it->second.runs.size(), false);
        for (std::size_t i = 0; i < folded.size(); ++i) {
            const MemberRun& run = open_it->second.runs[i];
            if (!run.commit)
                continue;
            stream::StagedRun staged = run.commit->run;
            folded[i] = stream::commit_final(candidate.members[i], run.commit->outcome,
                                             std::move(staged), now_w);
        }
        const std::size_t cancelled = stream::cancel_record(candidate, now_w);
        const bool keeps_answer = std::ranges::find(folded, true) != folded.end();
        if (cancelled == 0 && !keeps_answer) { // complete, expired or already cancelled
            return ok_reply({"stream_id|" + id,
                             "state|" + std::string{stream::name_of(stream::state_of(*rec, now_w))},
                             "cancelled_members|0"});
        }
        // ONE set(): on a failure memory is unchanged and the collectors keep running.
        if (!write_record_locked(candidate))
            return store_unavailable_reply();
        const std::string state{stream::name_of(stream::state_of(candidate, now_w))};
        if (open_it != open.end()) {
            OpenRecord& o = open_it->second;
            o.rec = std::move(candidate);
            o.dirty = false;
            for (std::size_t i = 0; i < o.runs.size(); ++i) {
                MemberRun& run = o.runs[i];
                if (run.commit) { // stored with the cancel, or its member is not pending
                    if (!folded[i])
                        count(BridgeEvent::row_dropped, run.commit->run.rows.size());
                    run.commit.reset();
                    run.commit_attempts = 0;
                }
                if (run.live && !run.cancel_sent) {
                    run.cancel_sent = true;
                    run.stop_by = now() + kStopGrace;
                    if (auto channel = run.channel.lock())
                        to_stop.emplace_back(std::move(channel), run.run_id);
                }
            }
        }
        if (cancelled != 0)
            count(BridgeEvent::stream_cancelled);
        reply = ok_reply({"stream_id|" + id, "state|" + state,
                          "cancelled_members|" + std::to_string(cancelled)});
    }
    send_cancels(to_stop);
    wake_timer(false);
    return reply;
}

std::vector<std::string> SessionBridge::Impl::replay_rows(std::string_view command_id,
                                                          bool is_replay_stored) {
    if (command_id.empty())
        return {};
    const std::lock_guard lock(smu);
    if (!loaded)
        return {};
    const auto* entry = find_entry_locked({"", std::string{command_id}});
    // A duplicate still in flight, of a stream made in this process, is answered by the original.
    if (entry == nullptr || (!is_replay_stored && !entry->loaded_at_start))
        return {};
    const auto rec = read_record_locked(entry->id); // by value: `entry` may go
    return rec ? stream::handle_rows(*rec) : std::vector<std::string>{};
}

// ── The bridge ───────────────────────────────────────────────────────────────

SessionBridge::SessionBridge(std::vector<BridgePlugin> plugins,
                             std::unique_ptr<SessionBackend> backend, IJournalStore& store,
                             yuzu::MetricsRegistry& metrics, BridgeEnv env)
    : impl_{std::make_unique<Impl>(std::move(backend), store, metrics, std::move(env))} {
    for (const auto name : kBridgeEventNames) // every series exists from the start, at zero
        metrics.counter(std::string{kBridgeEventsMetric}, {{"event", std::string{name}}});
    if (impl_->env.store_reset)
        spdlog::warn("session bridge: the agent's store was moved aside and started empty at this "
                     // cutover-ok: a store reset at this agent start, not an earlier build
                     "start; surveys stored before it are no longer on this device");
    wire::Hello hello;
    for (const auto& plugin : plugins) {
        const std::u8string path = plugin.file.path.u8string();
        hello.plugins.push_back({std::string{path.begin(), path.end()}, plugin.file.sha256});
        if (plugin.descriptor != nullptr)
            impl_->descriptors.emplace(plugin.descriptor->name, plugin.descriptor);
    }
    if (auto frame = wire::encode_frame({0, std::move(hello)}))
        impl_->hello = std::move(*frame);
    else
        spdlog::error("session bridge: the list of {} plugins cannot be sent to a helper; session "
                      "actions will not be reachable",
                      plugins.size());
    impl_->timer = std::thread([impl = impl_.get()] { impl->timer_loop(); });
    // The stored surveys are read on the bridge thread; the command stream is not opened before
    // their claims have been looked at (bounded: a slow store does not hold the agent back).
    std::unique_lock lock(impl_->smu);
    impl_->loaded_cv.wait_for(lock, kStoreWait, [this] { return impl_->load_tries != 0; });
}

SessionBridge::~SessionBridge() { stop(); }

RouteReply SessionBridge::route(const RouteRequest& request) {
    try {
        if (impl_->halted.load() && request.kind != RouteKind::session_call)
            return not_reachable_reply("bridge:stopped");
        switch (request.kind) {
        case RouteKind::session_call:
            return impl_->call(request);
        case RouteKind::session_defer:
            return impl_->defer(request);
        case RouteKind::stream_result:
            return impl_->result(request);
        case RouteKind::stream_cancel:
            return impl_->cancel(request);
        default:
            return not_reachable_reply("bridge:bad_route");
        }
    } catch (const std::exception& e) {
        spdlog::error("session bridge: {}", e.what());
        return error_reply("bridge error", YUZU_RESULT_STATUS_UNAVAILABLE,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:error");
    }
}

std::vector<std::string> SessionBridge::replay_rows(std::string_view command_id,
                                                    bool is_replay_stored) {
    try {
        return impl_->replay_rows(command_id, is_replay_stored);
    } catch (const std::exception& e) {
        spdlog::error("session bridge: {}", e.what());
        return {};
    }
}

void SessionBridge::stop() noexcept {
    SessionBridge* self = this;
    g_session_router.compare_exchange_strong(self, nullptr);
    std::map<std::uint32_t, std::shared_ptr<Channel>> open;
    {
        const std::lock_guard lock(impl_->mu);
        if (impl_->stopping)
            return;
        impl_->stopping = true;
        open.swap(impl_->channels);
    }
    impl_->halted = true;
    {
        const std::lock_guard lock(impl_->smu); // a stream action waiting for the store
        // A slice that ends from here on is a gap: the stop is not trusted for rows.
        impl_->distrust_standing_locked({}); // the goodbye below ends them
        // The answers the store has not taken are tried first, before anything waits on the timer
        // thread: a pass parked in a listing or a helper start would otherwise hold them past
        // the shutdown deadline, and a hard exit skips every later try.
        try {
            impl_->flush_commits_locked(impl_->env.wall());
            impl_->flush_standing_folds_locked();
        } catch (...) { // NOLINT(bugprone-empty-catch) -- a lost write is what a crash would have cost
        }
    }
    impl_->loaded_cv.notify_all();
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
    // Their readers have ended every run: an outcome the store has not yet taken gets one more
    // try, so a clean stop loses no answer a restart could have kept. What the store still has not
    // taken is lost, and the log says which surveys it was.
    try {
        const std::lock_guard lock(impl_->smu);
        impl_->flush_commits_locked(impl_->env.wall());
        impl_->flush_standing_folds_locked();
        if (!impl_->standing_held.empty())
            spdlog::error("session bridge: {} standing slice(s) were not stored and are lost: the "
                          "store was still failing at the stop",
                          impl_->standing_held.size());
        std::size_t held = 0;
        std::string surveys;
        for (const auto& [id, o] : impl_->open) {
            const auto n = std::ranges::count_if(o.runs, [](const MemberRun& r) { return r.commit.has_value(); });
            if (n == 0)
                continue;
            held += static_cast<std::size_t>(n);
            surveys += (surveys.empty() ? "" : ", ") + id;
        }
        if (held != 0)
            spdlog::error("session bridge: {} answer(s) for survey(s) {} were not stored and are lost: "
                          "the store was still failing at the stop",
                          held, surveys);
    } catch (...) { // NOLINT(bugprone-empty-catch) -- a lost write is what a crash would have cost
    }
}

void SessionBridge::poke() noexcept {
    impl_->notify_channels();
    impl_->wake_timer(true);
}

void SessionBridge::release_calls() noexcept {
    impl_->call_epoch.fetch_add(1);
    impl_->notify_channels(); // the epoch moves first: a waiter that has not yet slept sees it
}

} // namespace yuzu::agent
