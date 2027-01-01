// test_session_bridge.cpp -- the daemon side of the user-session bridge over a scripted backend and
// pipe: fan-out, the helper checks, the one deadline, channel reuse, the stop grace and shutdown,
// and agent.cpp's routing of a dispatch to it. No process, pipe or network: the "helper" is a
// function, the clock is real time plus an offset the test moves, and every wait is on a condition
// variable (the long limit on those waits only turns a hang into a failure). Two cases use a real
// store: the claim-recovery case opens a command-dedup store (a file shape) in a yuzu_test_ temp
// directory, and the capacity case opens a real in-memory KV store.

#include "command_frames.hpp"
#include "fake_journal_store.hpp"
#include "local_dispatcher.hpp"
#include "session_bridge.hpp"
#include "session_helper.hpp"
#include "session_standing_state.hpp"
#include "session_stream_state.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <session_bridge_wire.hpp>
#include <yuzu/agent/command_dedup_store.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/updater.hpp> // current_executable_path: fixtures belong to this build
#include <yuzu/metrics.hpp>
#include <yuzu/plugin.h>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <format>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;
namespace wire = yuzu::shared::session_wire;
namespace standing = yuzu::agent::standing;

namespace {

using SteadyTime = std::chrono::steady_clock::time_point;

constexpr auto kHang = 30s; // only a broken bridge ever waits this long
constexpr const char* kSidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr const char* kSidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
constexpr const char* kSidC = "S-1-5-21-1111111111-2222222222-3333333333-1003";
const std::string kSha(64, 'b');

std::atomic<std::int64_t> g_clock_offset{0};
SteadyTime test_now() {
    return std::chrono::steady_clock::now() +
           std::chrono::steady_clock::duration{g_clock_offset.load()};
}
void advance(std::chrono::steady_clock::duration by) { g_clock_offset += by.count(); }
// The wall clock moves with it: one test clock, two views.
std::atomic<std::int64_t> g_wall_back{0}; // seconds the wall clock was stepped back, alone
std::int64_t test_wall() {
    return 1'800'000'000 + g_clock_offset.load() / 1'000'000'000 - g_wall_back.load();
}
std::atomic<std::uint64_t> g_random{0};
/// Stream ids that count: 0000...0001, 0000...0002, ...
void test_random(std::uint8_t* out, std::size_t n) {
    std::memset(out, 0, n);
    std::uint64_t v = ++g_random;
    for (std::size_t i = 0; i < 8 && i < n; ++i, v >>= 8)
        out[n - 1 - i] = static_cast<std::uint8_t>(v & 0xFF);
}

/// One fake helper and its pipe, shared by the test and the channel the bridge owns.
struct Pipe {
    std::mutex mu;
    std::condition_variable changed;
    std::string inbound; // bytes the daemon has yet to read
    bool closed{false};  // the daemon closed the pipe
    bool hung_up{false}; // the helper closed its end: reads end after the queued bytes
    bool drained{false}; // the reader came back for more: every queued frame has been handled
    bool released{false}; // the bridge destroyed the channel, so its reader has been joined
    std::vector<wire::Frame> sent;
    std::vector<SteadyTime> send_until, recv_until; // recv: finite deadlines only
    // Script. Set before the bridge can use the pipe.
    std::uint32_t session_id{0};
    std::function<ChannelStatus(const wire::Frame&)> send_outcome;
    std::function<void(Pipe&, const wire::Frame&)> helper;

    void push_bytes(const std::string& bytes) {
        const std::lock_guard lock(mu);
        inbound += bytes;
        drained = false;
        changed.notify_all();
    }
    void push(std::uint32_t id, wire::Body body) {
        const auto frame = wire::encode_frame({id, std::move(body)});
        if (frame) // an unencodable answer would show as a hang, never silently pass
            push_bytes(*frame);
    }
    void hang_up() {
        const std::lock_guard lock(mu);
        hung_up = true;
        changed.notify_all();
    }
    template <class Pred> bool wait(Pred pred) {
        std::unique_lock lock(mu);
        return changed.wait_for(lock, kHang, [&] { return pred(*this); });
    }
    template <class T> std::vector<std::pair<std::uint32_t, T>> sent_of() {
        const std::lock_guard lock(mu);
        std::vector<std::pair<std::uint32_t, T>> out;
        for (const auto& f : sent)
            if (const auto* body = std::get_if<T>(&f.body))
                out.emplace_back(f.id, *body);
        return out;
    }
    bool wait_calls(std::size_t n) {
        return wait([n](Pipe& p) {
            return static_cast<std::size_t>(std::ranges::count_if(p.sent, [](const auto& f) {
                       return std::holds_alternative<wire::Call>(f.body);
                   })) >= n;
        });
    }
    bool wait_closed() {
        return wait([](Pipe& p) { return p.closed; });
    }
    bool wait_drained() {
        return wait([](Pipe& p) { return p.drained && p.inbound.empty(); });
    }
};

/// The well-behaved helper: greets, and answers every call.
void answer_ok(Pipe& pipe, const wire::Frame& frame) {
    if (std::holds_alternative<wire::Hello>(frame.body))
        pipe.push(0, wire::HelloAck{{"fake_plugin", "survey_plugin"}}); // both loaded
    else if (std::holds_alternative<wire::Call>(frame.body))
        pipe.push(frame.id, wire::Result{0, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, 0,
                                         "fake:ok", "response|ok"});
}

/// Greets, then says nothing more.
void greet_only(Pipe& pipe, const wire::Frame& frame) {
    if (std::holds_alternative<wire::Hello>(frame.body))
        answer_ok(pipe, frame);
}

class FakeChannel final : public HelperChannel {
public:
    explicit FakeChannel(std::shared_ptr<Pipe> pipe) : pipe_{std::move(pipe)} {}
    ~FakeChannel() override {
        const std::lock_guard lock(pipe_->mu);
        pipe_->released = true;
    }
    std::optional<std::uint32_t> peer_session_id() override { return pipe_->session_id; }
    ChannelStatus send(std::span<const std::byte> data, SteadyTime until) override {
        const auto frame = wire::decode_frame(data);
        if (!frame)
            return ChannelStatus::closed;
        {
            const std::lock_guard lock(pipe_->mu);
            if (pipe_->closed)
                return ChannelStatus::closed;
            pipe_->sent.push_back(*frame);
            pipe_->send_until.push_back(until);
            pipe_->changed.notify_all();
        }
        if (pipe_->send_outcome)
            if (const auto outcome = pipe_->send_outcome(*frame); outcome != ChannelStatus::ok)
                return outcome;
        if (pipe_->helper)
            pipe_->helper(*pipe_, *frame);
        return ChannelStatus::ok;
    }
    ChannelRead recv(std::span<std::byte> buffer, SteadyTime until) override {
        std::unique_lock lock(pipe_->mu);
        const bool bounded = until != (SteadyTime::max)();
        if (bounded)
            pipe_->recv_until.push_back(until);
        const auto ready = [this] {
            return pipe_->closed || pipe_->hung_up || !pipe_->inbound.empty();
        };
        if (!ready()) {
            if (bounded) // a bounded read with nothing to come is a helper that stays silent
                return {ChannelStatus::timeout, 0};
            pipe_->drained = true;
            pipe_->changed.notify_all();
            pipe_->changed.wait(lock, ready);
        }
        if (pipe_->closed || pipe_->inbound.empty())
            return {ChannelStatus::closed, 0};
        const std::size_t n = (std::min)(buffer.size(), pipe_->inbound.size());
        std::memcpy(buffer.data(), pipe_->inbound.data(), n);
        pipe_->inbound.erase(0, n);
        return {ChannelStatus::ok, n};
    }
    void close() noexcept override {
        const std::lock_guard lock(pipe_->mu);
        pipe_->closed = true;
        pipe_->changed.notify_all();
    }

private:
    std::shared_ptr<Pipe> pipe_;
};

struct FakeBackend final : SessionBackend {
    // Script. Change it only while no call is running.
    SessionListing listing;
    std::function<void()> on_list;
    std::function<void(const SessionTarget&)> on_start;
    std::optional<std::string> start_error;
    std::function<void(Pipe&, std::size_t index)> setup;

    std::mutex mu;
    std::condition_variable opened;
    std::vector<std::shared_ptr<Pipe>> pipes;
    std::vector<SessionTarget> started;
    std::vector<SteadyTime> list_until, start_until;

    SessionListing list_sessions(SteadyTime until) override {
        {
            const std::lock_guard lock(mu);
            list_until.push_back(until);
        }
        if (on_list)
            on_list();
        return listing;
    }
    std::expected<std::unique_ptr<HelperChannel>, StartError>
    start_helper(const SessionTarget& target, SteadyTime until) override {
        {
            const std::lock_guard lock(mu);
            started.push_back(target);
            start_until.push_back(until);
        }
        if (on_start)
            on_start(target);
        if (start_error)
            return std::unexpected(StartError{*start_error});
        auto pipe = std::make_shared<Pipe>();
        pipe->session_id = target.session_id;
        pipe->helper = answer_ok;
        std::size_t index = 0;
        {
            const std::lock_guard lock(mu);
            index = pipes.size();
            pipes.push_back(pipe);
            opened.notify_all();
        }
        if (setup)
            setup(*pipe, index);
        return std::make_unique<FakeChannel>(pipe);
    }
    /// The i-th pipe, waiting for it when a call on another thread has yet to open it.
    std::shared_ptr<Pipe> pipe(std::size_t i) {
        std::unique_lock lock(mu);
        opened.wait_for(lock, kHang, [&] { return pipes.size() > i; });
        return pipes.at(i);
    }
    std::size_t starts() {
        const std::lock_guard lock(mu);
        return started.size();
    }
};

std::atomic<int> g_executed{0}; // execute() calls in this process
int fake_execute(YuzuCommandContext* ctx, const char*, const YuzuParam*, size_t) {
    ++g_executed;
    yuzu_ctx_write_output(ctx, "in_process|yes");
    return 0;
}

const char* const kActions[] = {"ask", "local", nullptr};
const YuzuSessionAction kSessionActions[] = {{"ask", kHostSessionOs, 120, nullptr}};
const char* const kStorageKeys[] = {"pref", nullptr};

const YuzuPluginDescriptor* fake_plugin() {
    static const YuzuPluginDescriptor descriptor = [] {
        YuzuPluginDescriptor d{};
        d.abi_version = YUZU_PLUGIN_ABI_VERSION;
        d.name = "fake_plugin";
        d.actions = kActions;
        d.execute = fake_execute;
        d.session_actions = kSessionActions;
        d.session_action_count = 1;
        d.session_storage_keys = kStorageKeys;
        return d;
    }();
    return &descriptor;
}

SessionListing one_user() {
    return {ListingState::usable, {{1, "CORP\\jsmith", kSidA}}};
}
SessionListing two_users() {
    return {ListingState::usable, {{1, "CORP\\jsmith", kSidA}, {2, "CORP\\adoe", kSidB}}};
}
/// The macOS shape: one user on the console, one signed in off it.
SessionListing console_and_background() {
    SessionListing l;
    l.state = ListingState::usable;
    l.targets = {{1, "kim", "uid:501"}};
    l.background.add({3, "sam", "uid:502"});
    return l;
}

// A plugin with a survey: the action `ask` may take an answer window, and `ask_collector` serves it.
const char* const kSurveyActions[] = {"ask",         "local",       "ask_result",
                                      "ask_cancel",  "tick_result", "tick_switch", nullptr};
const YuzuSessionAction kSurveyActionTable[] = {{"ask", kHostSessionOs, 30, "ask_collector"}};
int unused_collect(YuzuPluginContext*, YuzuStreamContext*, const YuzuParam*, size_t) {
    return YUZU_COLLECT_DONE; // only a helper ever runs it
}
// `tick` is a standing collector: no session action names it, and its cancel action is its switch.
const YuzuSessionCollector kSurveyCollectors[] = {
    {"ask_collector", kHostSessionOs, unused_collect, "ask_result", "ask_cancel"},
    {"tick", kHostSessionOs, unused_collect, "tick_result", "tick_switch"}};

const YuzuPluginDescriptor* survey_plugin() {
    static const YuzuPluginDescriptor descriptor = [] {
        YuzuPluginDescriptor d{};
        d.abi_version = YUZU_PLUGIN_ABI_VERSION;
        d.name = "survey_plugin";
        d.actions = kSurveyActions;
        d.execute = fake_execute;
        d.session_actions = kSurveyActionTable;
        d.session_action_count = 1;
        d.session_collectors = kSurveyCollectors;
        d.session_collector_count = 2;
        d.session_storage_keys = kStorageKeys;
        return d;
    }();
    return &descriptor;
}

std::vector<BridgePlugin> fake_plugins() {
    return {{{"/opt/yuzu/plugins/fake_plugin.so", kSha}, fake_plugin()},
            {{"/opt/yuzu/plugins/survey_plugin.so", kSha}, survey_plugin()}};
}

BridgeEnv test_env(ClaimRecorder recorder = {}) {
    return {&test_now, &test_wall, &test_random, std::move(recorder)};
}

/// Waits for writes and deletes to a store, without sleeping: a test passes what it is waiting for as a
/// predicate, which is looked at again after every write that lands.
struct WriteWatch {
    std::mutex mu;
    std::condition_variable changed;
    std::atomic<std::uint64_t> writes{0};

    void attach(yuzu::test::FakeJournalStore& store) {
        const auto bump = [this] {
            ++writes;
            {
                const std::lock_guard lock(mu);
            }
            changed.notify_all();
        };
        store.after_set = [bump](std::string_view, std::string_view) { bump(); };
        store.after_del = [bump](std::string_view) { bump(); }; // a purge deletes, it does not write
    }
    template <class Pred> bool until(Pred pred) {
        for (;;) {
            const auto seen = writes.load();
            if (pred())
                return true;
            std::unique_lock lock(mu);
            if (!changed.wait_for(lock, kHang, [&] { return writes.load() != seen; }))
                return false;
        }
    }
};

struct Harness {
    yuzu::test::FakeJournalStore store;
    yuzu::MetricsRegistry metrics;
    FakeBackend* backend{nullptr};
    std::unique_ptr<SessionBridge> bridge;
    ClaimRecorder recorder;
    WriteWatch watch;
    bool store_reset{false}; ///< read by the next make(): the store was moved aside at that start

    /// `prepare` sets the store's fault knobs before the bridge exists (they are not for use while
    /// it runs).
    explicit Harness(SessionListing listing = one_user(), ClaimRecorder claims = {},
                     const std::function<void(yuzu::test::FakeJournalStore&)>& prepare = {})
        : recorder{std::move(claims)} {
        g_clock_offset = 0;
        watch.attach(store);
        if (prepare)
            prepare(store);
        make(std::move(listing));
    }
    ~Harness() { bridge.reset(); }
    /// A new bridge over the same store, as after a daemon restart.
    void restart(SessionListing listing = one_user()) {
        bridge.reset();
        make(std::move(listing));
    }
    RouteReply call(std::vector<YuzuParam> params = {}) {
        return bridge->route({RouteKind::session_call, fake_plugin(), "ask", params, "cmd-1"});
    }
    std::future<RouteReply> call_async() {
        return std::async(std::launch::async, [this] { return call(); });
    }
    double events(const char* event) {
        return metrics.counter(std::string{kBridgeEventsMetric}, {{"event", event}}).value();
    }

    // ── Surveys ──
    RouteReply defer(std::vector<YuzuParam> extra = {}, const char* command_id = "cmd-s1",
                     const char* minutes = "10") {
        std::vector<YuzuParam> params{{"answer_window_minutes", minutes}};
        params.insert(params.end(), extra.begin(), extra.end());
        return bridge->route({RouteKind::session_defer, survey_plugin(), "ask", params, command_id});
    }
    RouteReply result(std::vector<YuzuParam> selector) {
        return bridge->route({RouteKind::stream_result, survey_plugin(), "ask_result", selector, "cmd-r"});
    }
    RouteReply cancel(std::vector<YuzuParam> selector) {
        return bridge->route({RouteKind::stream_cancel, survey_plugin(), "ask_cancel", selector, "cmd-c"});
    }
    // ── Standing collector `tick` of the survey plugin ──
    RouteReply tick_switch(std::vector<YuzuParam> params) {
        return bridge->route({RouteKind::stream_cancel, survey_plugin(), "tick_switch", params, "cmd-t"});
    }
    RouteReply tick_on() { return tick_switch({{"state", "on"}}); }
    RouteReply tick_off() { return tick_switch({{"state", "off"}}); }
    RouteReply tick_result(std::vector<YuzuParam> params = {}) {
        return bridge->route({RouteKind::stream_result, survey_plugin(), "tick_result", params, "cmd-tr"});
    }
    std::optional<std::string> stored(const std::string& key) {
        const auto body = store.get_entry(kBridgeKvNamespace, key);
        return body ? *body : std::optional<std::string>{};
    }
    RouteReply result_of(const std::string& id) { return result({{"stream_id", id.c_str()}}); }
    RouteReply cancel_of(const std::string& id) { return cancel({{"stream_id", id.c_str()}}); }

private:
    void make(SessionListing listing) {
        auto owned = std::make_unique<FakeBackend>();
        backend = owned.get();
        backend->listing = std::move(listing);
        auto env = test_env(recorder);
        env.store_reset = store_reset;
        bridge = std::make_unique<SessionBridge>(fake_plugins(), std::move(owned), store, metrics,
                                                 std::move(env));
    }
};

bool has_line(const RouteReply& reply, const std::string& line) {
    return std::ranges::find(reply.lines, line) != reply.lines.end();
}

/// A one-time gate a test opens to let a blocked fake continue.
struct Gate {
    std::promise<void> promise;
    std::shared_future<void> future{promise.get_future().share()};
    void open() { promise.set_value(); }
    bool wait() { return future.wait_for(kHang) == std::future_status::ready; }
};

/// Counts the bridge thread's listings of the sessions (each pass makes one when poked) and holds one
/// of them before the pass has done anything else: what a read sees then is exactly what the pass
/// before it left. Declare it before the Harness (the bridge thread calls it until the Harness is
/// gone) and attach it before the collector is switched on.
struct ListGate {
    std::atomic<int> lists{0};
    std::atomic<int> hold_at{0}; ///< the listing, by count, to hold; 0 holds none
    Gate gate;
    void attach(Harness& h) {
        h.backend->on_list = [this] {
            if (++lists == hold_at.load())
                (void)gate.wait();
        };
    }
    /// The clock moves on by `by`, a poke starts one whole pass, and a second poke starts the next,
    /// which is held at its listing. Returns with the first pass over and the second not begun.
    void run_one_pass_then_hold(Harness& h, std::chrono::steady_clock::duration by) {
        const int first = lists;
        hold_at = first + 2;
        advance(by);
        h.bridge->poke();
        REQUIRE(yuzu::test::spin_until([&] { return lists > first; }, kHang));
        h.bridge->poke(); // the thread takes it only when the first pass has ended
        REQUIRE(yuzu::test::spin_until([&] { return lists == first + 2; }, kHang));
    }
    void release() { gate.open(); }
};

} // namespace

TEST_CASE("session bridge: a call reaches every session", "[session_bridge][call]") {
    Harness h{two_users()};
    const auto reply = h.call({{"title", "hello"}});
    CHECK(reply.rc == 0);
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(reply.provenance == "fake:ok");
    CHECK(reply.lines == std::vector<std::string>{"user|CORP\\jsmith", "session|1", "response|ok",
                                                  "user|CORP\\adoe", "session|2", "response|ok"});
    REQUIRE(h.backend->starts() == 2);
    CHECK(h.events("helper_started") == 2);
    for (std::size_t i = 0; i < 2; ++i) {
        auto pipe = h.backend->pipe(i);
        const auto hellos = pipe->sent_of<wire::Hello>();
        REQUIRE(hellos.size() == 1);
        REQUIRE(hellos[0].second.plugins.size() == 2); // the harness's two plugins, in order
        CHECK(hellos[0].second.plugins[0].path == "/opt/yuzu/plugins/fake_plugin.so");
        CHECK(hellos[0].second.plugins[0].sha256 == kSha);
        const auto calls = pipe->sent_of<wire::Call>();
        REQUIRE(calls.size() == 1);
        CHECK(calls[0].second.plugin == "fake_plugin");
        CHECK(calls[0].second.action == "ask");
        CHECK(calls[0].second.deadline_s > 100); // the time left of 120 s
        CHECK(calls[0].second.deadline_s <= 120);
        CHECK(calls[0].second.kv.empty()); // an absent key is not sent
    }
}

TEST_CASE("session bridge: a named user, and the host's own parameters stay with the host",
          "[session_bridge][call]") {
    Harness h{two_users()};
    const auto reply = h.call(
        {{"session_user", "corp\\ADOE"}, {"title", "hi"}, {"answer_window_minutes", "5"}});
    CHECK(reply.rc == 0);
    CHECK(reply.lines.front() == "user|CORP\\adoe");
    REQUIRE(h.backend->starts() == 1);
    CHECK(h.backend->started[0].session_id == 2);
    const auto calls = h.backend->pipe(0)->sent_of<wire::Call>();
    REQUIRE(calls.size() == 1);
    REQUIRE(calls[0].second.params.size() == 1);
    CHECK(calls[0].second.params[0].key == "title");

    const auto absent = h.call({{"session_user", "CORP\\nobody"}});
    CHECK(absent.lines == std::vector<std::string>{"status|not_reachable"});
    CHECK(absent.provenance == "bridge:no_session");
}

TEST_CASE("session bridge: an unusable session list starts nothing", "[session_bridge][call]") {
    SECTION("unavailable") {
        Harness h{{ListingState::unavailable, {}}};
        const auto reply = h.call();
        CHECK(reply.rc == 1);
        CHECK(reply.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(reply.provenance == "bridge:sessions_unavailable");
        CHECK(h.backend->starts() == 0);
    }
    SECTION("too many") {
        Harness h{{ListingState::too_many, {}}};
        const auto reply = h.call();
        CHECK(reply.lines ==
              std::vector<std::string>{"status|error|too many sessions (limit 32)"});
        CHECK(reply.rc == 1);
        CHECK(h.backend->starts() == 0);
    }
}

TEST_CASE("session bridge: a helper in another session is refused", "[session_bridge][call]") {
    Harness h;
    h.backend->setup = [](Pipe& pipe, std::size_t) { pipe.session_id = 99; };
    const auto reply = h.call();
    CHECK(reply.rc == 1);
    CHECK(has_line(reply, "status|not_reachable"));
    CHECK(reply.provenance == "bridge:wrong_session");
    CHECK(h.events("wrong_session") == 1);
    auto pipe = h.backend->pipe(0);
    CHECK(pipe->wait_closed());
    CHECK(pipe->sent.empty()); // not even the Hello
}

TEST_CASE("session bridge: an account with no SID is reported and nothing is started for it",
          "[session_bridge][call]") {
    Harness h{{ListingState::usable, {{1, "CORP\\jsmith", kSidA}, {2, "CORP\\late", ""}}}};
    const auto reply = h.call();
    CHECK(reply.rc == 1);
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(has_line(reply, "user|CORP\\late"));
    CHECK(has_line(reply, "status|not_reachable"));
    CHECK(h.backend->starts() == 1);
}

TEST_CASE("session bridge: a call that names a background user reaches that session only",
          "[session_bridge][call]") {
    Harness h{console_and_background()};
    const auto reply = h.call({{"session_user", "SAM"}});
    CHECK(reply.rc == 0);
    CHECK(reply.lines == std::vector<std::string>{"user|sam", "session|3", "response|ok"});
    REQUIRE(h.backend->starts() == 1);
    CHECK(h.backend->started[0].user_key == "uid:502");
    CHECK(h.backend->started[0].session_id == 3);
    CHECK(h.backend->pipe(0)->sent_of<wire::Call>().size() == 1);
}

TEST_CASE("session bridge: an ask-now survey reaches the console session only, even when it names a background user",
          "[session_bridge][call]") {
    Harness h{console_and_background()};
    const auto ask = [&](const char* user) {
        const std::vector<YuzuParam> params{{"session_user", user}};
        return h.bridge->route({RouteKind::session_call, survey_plugin(), "ask", params, "cmd-1"});
    };
    const auto background = ask("sam");
    CHECK(has_line(background, "status|not_reachable"));
    CHECK(background.provenance == "bridge:no_session");
    CHECK(h.backend->starts() == 0);
    // A named console user is reached.
    const auto console = ask("kim");
    CHECK(console.rc == 0);
    CHECK(console.lines == std::vector<std::string>{"user|kim", "session|1", "response|ok"});
    REQUIRE(h.backend->starts() == 1);
    CHECK(h.backend->started[0].user_key == "uid:501");
}

TEST_CASE("session bridge: a call that names nobody never reaches a background session",
          "[session_bridge][call]") {
    Harness h{console_and_background()};
    const auto reply = h.call();
    CHECK(reply.rc == 0);
    CHECK(reply.lines == std::vector<std::string>{"user|kim", "session|1", "response|ok"});
    REQUIRE(h.backend->starts() == 1);
    CHECK(h.backend->started[0].user_key == "uid:501");
}

TEST_CASE("session bridge: a named background user is reached when the console has no session",
          "[session_bridge][call]") {
    SessionListing l;
    l.state = ListingState::usable;
    l.background.add({3, "sam", "uid:502"});
    Harness h{l};
    // Naming nobody: the background session is never a fallback for the console.
    const auto unnamed = h.call();
    CHECK(has_line(unnamed, "status|not_reachable"));
    CHECK(unnamed.provenance == "bridge:no_session");
    CHECK(h.backend->starts() == 0);
    const auto reply = h.call({{"session_user", "sam"}});
    CHECK(reply.rc == 0);
    CHECK(reply.lines == std::vector<std::string>{"user|sam", "session|3", "response|ok"});
    REQUIRE(h.backend->starts() == 1);
    CHECK(h.backend->started[0].user_key == "uid:502");
}

TEST_CASE("session bridge: a background user whose helper cannot start is reported, never left out",
          "[session_bridge][call]") {
    Harness h{console_and_background()};
    h.backend->start_error = "mac:helper_connect_timeout";
    const auto reply = h.call({{"session_user", "sam"}});
    CHECK(reply.rc == 1);
    CHECK(reply.lines.front() == "user|sam");
    CHECK(has_line(reply, "status|not_reachable"));
    CHECK(reply.provenance == "mac:helper_connect_timeout");
    CHECK(h.backend->starts() == 1);
}

TEST_CASE("session bridge: a name that is in neither list is not reachable, with no background list too",
          "[session_bridge][call]") {
    Harness shaped{console_and_background()};
    CHECK(shaped.call({{"session_user", "nobody"}}).provenance == "bridge:no_session");
    Harness plain{one_user()}; // a Windows or Linux listing has no background list
    CHECK(plain.call({{"session_user", "sam"}}).provenance == "bridge:no_session");
    CHECK(shaped.backend->starts() == 0);
    CHECK(plain.backend->starts() == 0);
}

namespace {

/// The helper's end of a pipe as a script: `stream` is what it sends, handed out in pieces no
/// larger than `chunks` says (then whatever fits), and `after` is what recv() says once it is used
/// up. `claim` makes every ok recv() report that many bytes, whatever it copied.
class ScriptedChannel final : public HelperChannel {
public:
    std::string stream;
    std::vector<std::size_t> chunks;
    ChannelStatus after{ChannelStatus::closed};
    std::optional<std::size_t> claim;

    std::optional<std::uint32_t> peer_session_id() override { return std::nullopt; }
    ChannelStatus send(std::span<const std::byte>, SteadyTime) override {
        return ChannelStatus::closed;
    }
    ChannelRead recv(std::span<std::byte> buffer, SteadyTime) override {
        if (used_ >= stream.size())
            return {after, 0};
        std::size_t n = (std::min)(buffer.size(), stream.size() - used_);
        if (reads_ < chunks.size())
            n = (std::min)(n, chunks[reads_]);
        ++reads_;
        std::memcpy(buffer.data(), stream.data() + used_, n);
        used_ += n;
        return {ChannelStatus::ok, claim.value_or(n)};
    }
    void close() noexcept override {}

private:
    std::size_t used_{0};
    std::size_t reads_{0};
};

std::string a_frame() {
    wire::Call call{"fake_plugin", "ask", 30, {{"title", "hello"}}, {{"pref", "on"}}};
    const auto frame = wire::encode_frame({5, std::move(call)});
    REQUIRE(frame);
    return *frame;
}

} // namespace

TEST_CASE("session bridge: a frame is put together from whatever a pipe returns",
          "[session_bridge][frame]") {
    const std::string frame = a_frame();
    REQUIRE(frame.size() > wire::kLengthBytes + 8);
    ScriptedChannel channel;

    SECTION("one byte at a time") {
        channel.stream = frame;
        channel.chunks.assign(frame.size(), 1);
        const auto read = read_frame(channel, (SteadyTime::max)());
        REQUIRE(read);
        CHECK(*read == frame);
    }
    SECTION("in two pieces, cut at any point") {
        for (std::size_t cut = 1; cut < frame.size(); ++cut) {
            INFO("cut at " << cut);
            ScriptedChannel two;
            two.stream = frame;
            two.chunks = {cut};
            const auto read = read_frame(two, (SteadyTime::max)());
            REQUIRE(read);
            CHECK(*read == frame);
        }
    }
    SECTION("a hang-up inside the length, or inside the body, is a closed pipe") {
        for (const std::size_t have : {std::size_t{0}, std::size_t{2}, wire::kLengthBytes + 3,
                                       frame.size() - 1}) {
            INFO("hang-up after " << have << " bytes");
            ScriptedChannel gone;
            gone.stream = frame.substr(0, have);
            gone.after = ChannelStatus::closed;
            const auto read = read_frame(gone, (SteadyTime::max)());
            REQUIRE_FALSE(read);
            CHECK(read.error() == FrameReadError::closed);
        }
    }
    SECTION("a deadline after part of a frame is a timeout, never a short frame") {
        for (const std::size_t have : {std::size_t{2}, wire::kLengthBytes + 3, frame.size() - 1}) {
            INFO("deadline after " << have << " bytes");
            ScriptedChannel slow;
            slow.stream = frame.substr(0, have);
            slow.after = ChannelStatus::timeout;
            const auto read = read_frame(slow, (SteadyTime::max)());
            REQUIRE_FALSE(read);
            CHECK(read.error() == FrameReadError::timeout);
        }
    }
    SECTION("a read that says ok and gives no byte, or more than there was room for, is closed") {
        for (const std::size_t claimed : {std::size_t{0}, std::size_t{wire::kLengthBytes + 1},
                                          std::size_t{1} << 20}) {
            INFO("claims " << claimed);
            ScriptedChannel liar;
            liar.stream = frame;
            liar.claim = claimed;
            const auto read = read_frame(liar, (SteadyTime::max)());
            REQUIRE_FALSE(read);
            CHECK(read.error() == FrameReadError::closed);
        }
    }
}

TEST_CASE("session bridge: helper output is untrusted", "[session_bridge][call]") {
    Harness h;
    h.backend->setup = [](Pipe& pipe, std::size_t) {
        pipe.helper = [](Pipe& p, const wire::Frame& f) {
            if (std::holds_alternative<wire::Call>(f.body))
                p.push(f.id, wire::Result{0, 99, 7, 0, "evil\nline",
                                          "us\rer|CORP\\root\nresponse|ok"});
            else
                answer_ok(p, f);
        };
    };
    const auto reply = h.call();
    CHECK(reply.lines ==
          std::vector<std::string>{"user|CORP\\jsmith", "session|1", "response|ok"});
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(reply.provenance == "evilline");
    CHECK(h.events("row_dropped") == 1);
}

TEST_CASE("session bridge: stray frames are dropped, and one too many closes the channel",
          "[session_bridge][call]") {
    Harness h;
    h.backend->setup = [](Pipe& pipe, std::size_t) {
        pipe.helper = [](Pipe& p, const wire::Frame& f) {
            if (std::holds_alternative<wire::Call>(f.body))
                for (std::size_t i = 0; i < kMaxRejectedFrames; ++i)
                    p.push(999, wire::Result{});
            answer_ok(p, f);
        };
    };
    CHECK(h.call().rc == 0); // the real answer still arrives behind the strays
    CHECK(h.events("frame_rejected") == kMaxRejectedFrames);
    auto pipe = h.backend->pipe(0);
    {
        const std::lock_guard lock(pipe->mu);
        CHECK_FALSE(pipe->closed);
    }
    pipe->push(999, wire::Row{"k|v"}); // number 257: a row for no collector, dropped and counted
    CHECK(pipe->wait_closed());
    CHECK(h.events("frame_rejected") == kMaxRejectedFrames);
    CHECK(h.events("row_dropped") == 1);
}

TEST_CASE("session bridge: an impossible frame length closes the channel",
          "[session_bridge][call]") {
    Harness h;
    h.backend->setup = [](Pipe& pipe, std::size_t) {
        pipe.helper = [](Pipe& p, const wire::Frame& f) {
            if (std::holds_alternative<wire::Call>(f.body))
                p.push_bytes(std::string{"\x00\x00\x00\x7f", 4}); // about 2 GiB
            else
                answer_ok(p, f);
        };
    };
    const auto reply = h.call();
    CHECK(reply.provenance == "bridge:channel_closed");
    CHECK(h.events("frame_rejected") == 1);
    CHECK(h.backend->pipe(0)->wait_closed());
}

TEST_CASE("session bridge: a channel is reused for one user and replaced for another",
          "[session_bridge][call]") {
    Harness h;
    CHECK(h.call().rc == 0);
    CHECK(h.call().rc == 0);
    CHECK(h.backend->starts() == 1);
    auto first = h.backend->pipe(0);
    CHECK(first->sent_of<wire::Hello>().size() == 1); // one Hello however often it is used
    const auto calls = first->sent_of<wire::Call>();
    REQUIRE(calls.size() == 2);
    CHECK(calls[0].first != calls[1].first);

    h.backend->listing.targets = {{1, "CORP\\adoe", kSidB}}; // session 1 changed hands
    const auto reply = h.call();
    CHECK(reply.rc == 0);
    CHECK(h.backend->starts() == 2);
    CHECK(first->wait_closed());
    CHECK(h.backend->pipe(1)->sent_of<wire::Hello>().size() == 1);
}

TEST_CASE("session bridge: an ended channel is released by the next call to any session",
          "[session_bridge][call]") {
    Harness h;
    h.backend->setup = [](Pipe& p, std::size_t i) {
        if (i == 0)
            p.helper = [](Pipe& pipe, const wire::Frame& f) {
                if (std::holds_alternative<wire::Call>(f.body))
                    pipe.hang_up();
                else
                    answer_ok(pipe, f);
            };
    };
    CHECK(h.call().provenance == "bridge:channel_closed"); // the channel has ended
    h.backend->listing.targets = {{2, "CORP\\adoe", kSidB}}; // session 1 is gone
    CHECK(h.call().rc == 0);
    auto ended = h.backend->pipe(0);
    const std::lock_guard lock(ended->mu);
    CHECK(ended->released);
}

TEST_CASE("session bridge: a helper that left idle is replaced once", "[session_bridge][call]") {
    const auto leave = [](Pipe& p, const wire::Frame& f) {
        if (std::holds_alternative<wire::Call>(f.body)) {
            p.push(0, wire::HelperBye{});
            p.hang_up();
        } else {
            answer_ok(p, f);
        }
    };
    SECTION("the second helper answers") {
        Harness h;
        h.backend->setup = [leave](Pipe& p, std::size_t i) {
            if (i == 0)
                p.helper = leave;
        };
        CHECK(h.call().rc == 0);
        CHECK(h.backend->starts() == 2);
    }
    SECTION("never more than one retry") {
        Harness h;
        h.backend->setup = [leave](Pipe& p, std::size_t) { p.helper = leave; };
        CHECK(h.call().provenance == "bridge:helper_idle_exit");
        CHECK(h.backend->starts() == 2);
    }
    SECTION("it had already left when the next call was sent") {
        Harness h;
        CHECK(h.call().rc == 0);
        auto first = h.backend->pipe(0);
        first->send_outcome = [pipe = first.get()](const wire::Frame&) {
            pipe->push(0, wire::HelperBye{});
            pipe->hang_up();
            return ChannelStatus::closed; // its goodbye is still there to be read
        };
        CHECK(h.call().rc == 0);
        CHECK(h.backend->starts() == 2);
    }
    SECTION("closed without a goodbye is not retried") {
        Harness h;
        h.backend->setup = [](Pipe& p, std::size_t) {
            p.helper = [](Pipe& pipe, const wire::Frame& f) {
                if (std::holds_alternative<wire::Call>(f.body))
                    pipe.hang_up();
                else
                    answer_ok(pipe, f);
            };
        };
        const auto reply = h.call();
        CHECK(has_line(reply, "status|not_reachable"));
        CHECK(reply.provenance == "bridge:channel_closed");
        CHECK(h.backend->starts() == 1);
    }
}

TEST_CASE("session bridge: a failed storage read fails the target and sends no call",
          "[session_bridge][store]") {
    Harness h;
    REQUIRE(h.store.set("fake_plugin", "pref", "on"));
    CHECK(h.call().rc == 0);
    auto calls = h.backend->pipe(0)->sent_of<wire::Call>();
    REQUIRE(calls.size() == 1);
    REQUIRE(calls[0].second.kv.size() == 1);
    CHECK(calls[0].second.kv[0].key == "pref");
    CHECK(calls[0].second.kv[0].value == "on");

    const auto refused = [&h] {
        const auto reply = h.call();
        CHECK(reply.rc == 1);
        CHECK(reply.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(has_line(reply, "status|error|agent store unavailable"));
        CHECK(h.backend->pipe(0)->sent_of<wire::Call>().size() == 1);
    };
    REQUIRE(h.store.set("fake_plugin", "pref", std::string(wire::kMaxStorageValueBytes + 1, 'x')));
    refused(); // a value too long to send is a failed read, never a missing one
    h.store.on_get_entry = [](std::string_view, std::string_view) {
        return std::optional<yuzu::test::FakeJournalStore::ReadResult>{
            std::unexpected(KvStoreError{"injected"})};
    };
    refused();
    CHECK(h.events("store_failed") == 2);
}

TEST_CASE("session bridge: storage values reach a helper in the order they were read",
          "[session_bridge][store]") {
    // Declared before the harness: its scripted fakes use them until it is gone.
    std::mutex mu;
    std::condition_variable changed;
    std::vector<std::string> log;
    int reads = 0;
    int lists = 0;
    Harness h;
    CHECK(h.call().rc == 0); // the channel exists before the two racing calls
    h.backend->on_list = [&] { // no call is running: the script may change
        const std::lock_guard lock(mu);
        ++lists;
        changed.notify_all();
    };
    h.store.on_get_entry = [&](std::string_view, std::string_view) {
        std::unique_lock lock(mu);
        const int n = ++reads;
        log.push_back("read " + std::to_string(n));
        changed.notify_all();
        if (n == 1) {
            // The second call is on its way to its own read once it has listed the sessions, so
            // starting it late (a loaded host) cannot shorten the window below.
            changed.wait_for(lock, kHang, [&] { return lists >= 2; });
            // Give a second read every chance to overtake. The send mutex makes this wait run
            // out (100 ms, the one deliberate pause here); without it the log shows the overtake.
            changed.wait_for(lock, 100ms, [&] { return reads >= 2; });
        }
        return std::optional<yuzu::test::FakeJournalStore::ReadResult>{
            std::optional<std::string>{std::to_string(n)}};
    };
    auto pipe = h.backend->pipe(0);
    pipe->send_outcome = [&](const wire::Frame& f) {
        if (const auto* c = std::get_if<wire::Call>(&f.body)) {
            const std::lock_guard lock(mu);
            log.push_back("send " + c->kv.at(0).value);
        }
        return ChannelStatus::ok;
    };
    auto first = h.call_async();
    {
        std::unique_lock lock(mu);
        REQUIRE(changed.wait_for(lock, kHang, [&] { return reads >= 1; }));
    }
    auto second = h.call_async();
    CHECK(first.get().rc == 0);
    CHECK(second.get().rc == 0);
    CHECK(log == std::vector<std::string>{"read 1", "send 1", "read 2", "send 2"});
}

TEST_CASE("session bridge: a call past its deadline times out and an ignored stop closes it",
          "[session_bridge][deadline]") {
    Harness h;
    h.backend->setup = [](Pipe& p, std::size_t) { p.helper = greet_only; };
    auto pending = h.call_async();
    auto pipe = h.backend->pipe(0);
    REQUIRE(pipe->wait_calls(1));
    advance(121s);
    h.bridge->poke();
    const auto reply = pending.get();
    CHECK(reply.rc == 1);
    CHECK(has_line(reply, "status|timeout"));
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(reply.provenance == "bridge:call_timeout");
    CHECK(h.events("call_timeout") == 1);
    const auto cancels = pipe->sent_of<wire::Cancel>();
    REQUIRE(cancels.size() == 1);
    CHECK(cancels[0].first == pipe->sent_of<wire::Call>()[0].first);
    {
        const std::lock_guard lock(pipe->mu);
        CHECK_FALSE(pipe->closed); // the helper has its grace
    }
    advance(kStopGrace);
    h.bridge->poke();
    CHECK(pipe->wait_closed());
    CHECK(h.events("stop_ignored") == 1);
}

TEST_CASE("session bridge: release_calls ends the wait of a parked call and tells the helper to stop",
          "[session_bridge][deadline]") {
    Harness h;
    h.backend->setup = [](Pipe& p, std::size_t) { p.helper = greet_only; };
    auto pending = h.call_async();
    auto pipe = h.backend->pipe(0);
    REQUIRE(pipe->wait_calls(1));
    h.bridge->release_calls(); // the command stream ended: the helper's answer has nowhere to go
    const auto reply = pending.get();
    CHECK(reply.rc == 1);
    CHECK(has_line(reply, "status|timeout"));
    CHECK(reply.provenance == "bridge:released");
    CHECK(h.events("call_timeout") == 1);
    const auto cancels = pipe->sent_of<wire::Cancel>();
    REQUIRE(cancels.size() == 1);
    CHECK(cancels[0].first == pipe->sent_of<wire::Call>()[0].first);
    {
        const std::lock_guard lock(pipe->mu);
        CHECK_FALSE(pipe->closed); // the helper has its grace, as for a call that ran out of time
    }

    // A call that begins afterwards waits too.
    pipe->helper = answer_ok;
    CHECK(h.call().rc == 0);
}

namespace {

/// A helper that greets with exactly these plugin names, and says nothing more.
void acks_only(Harness& h, std::vector<std::string> names) {
    h.backend->setup = [names = std::move(names)](Pipe& p, std::size_t) {
        p.helper = [names](Pipe& pipe, const wire::Frame& frame) {
            if (std::holds_alternative<wire::Hello>(frame.body))
                pipe.push(0, wire::HelloAck{names});
        };
    };
}

} // namespace

TEST_CASE("session bridge: a helper that did not load the plugin is sent no call for it",
          "[session_bridge][call]") {
    Harness h;
    acks_only(h, {"survey_plugin"}); // fake_plugin is listed in the Hello, and absent from this
    const auto reply = h.call();
    CHECK(reply.rc == 1);
    CHECK(has_line(reply, "status|not_reachable"));
    CHECK(reply.provenance == "bridge:plugin_not_loaded");
    CHECK(h.backend->pipe(0)->sent_of<wire::Call>().empty());
}

TEST_CASE("session bridge: four calls per helper, and a late answer spares the channel",
          "[session_bridge][deadline]") {
    Gate ready;
    Harness h;
    h.backend->setup = [&ready](Pipe& p, std::size_t) {
        p.helper = [&ready](Pipe& pipe, const wire::Frame& f) {
            if (std::holds_alternative<wire::Hello>(f.body)) {
                answer_ok(pipe, f);
                ready.open();
            }
        };
    };
    std::vector<std::future<RouteReply>> four;
    four.push_back(h.call_async());
    REQUIRE(ready.wait());
    auto pipe = h.backend->pipe(0);
    for (int i = 0; i < 3; ++i)
        four.push_back(h.call_async());
    REQUIRE(pipe->wait_calls(kMaxCallsPerHelper));

    const auto fifth = h.call();
    CHECK(has_line(fifth, "status|busy"));
    CHECK(fifth.status == YUZU_RESULT_STATUS_UNAVAILABLE);

    advance(121s);
    h.bridge->poke();
    for (auto& call : four)
        CHECK(call.get().provenance == "bridge:call_timeout");
    // A timed-out call holds its slot until it answers.
    CHECK(has_line(h.call(), "status|busy"));

    // The helper ends all four in time, then answers new calls again.
    pipe->helper = answer_ok;
    for (const auto& [id, call] : pipe->sent_of<wire::Call>())
        pipe->push(id, wire::Result{});
    REQUIRE(pipe->wait_drained());
    CHECK(h.call().rc == 0);
    CHECK(h.events("frame_rejected") == 0);
    advance(kStopGrace);
    h.bridge->poke();
    CHECK(h.call().rc == 0);
    CHECK(h.backend->starts() == 1);
    CHECK(h.events("stop_ignored") == 0);
}

TEST_CASE("session bridge: every phase ends at the one deadline", "[session_bridge][deadline]") {
    SECTION("a call that succeeds passes the same deadline to every phase") {
        Harness h;
        CHECK(h.call().rc == 0);
        auto pipe = h.backend->pipe(0);
        const SteadyTime until = h.backend->list_until.at(0);
        CHECK(h.backend->start_until.at(0) == until);
        REQUIRE(pipe->send_until.size() == 2); // Hello, Call
        CHECK(pipe->send_until[0] == until);
        CHECK(pipe->send_until[1] == until);
        REQUIRE_FALSE(pipe->recv_until.empty()); // the HelloAck read: 10 s, inside the deadline
        CHECK(pipe->recv_until[0] <= until);
        CHECK(until - pipe->recv_until[0] >= 100s);
    }
    SECTION("a helper that never greets") {
        Harness h;
        h.backend->setup = [](Pipe& p, std::size_t) { p.helper = nullptr; };
        const auto reply = h.call();
        CHECK(has_line(reply, "status|not_reachable"));
        CHECK(reply.provenance == "bridge:hello_ack_timeout");
        CHECK(h.events("start_failed") == 1);
        CHECK(h.backend->pipe(0)->wait_closed());
        CHECK(h.backend->pipe(0)->recv_until.at(0) <= h.backend->list_until.at(0));
    }
    SECTION("a greeting that is not a HelloAck") {
        Harness h;
        h.backend->setup = [](Pipe& p, std::size_t) {
            p.helper = [](Pipe& pipe, const wire::Frame&) {
                pipe.push(0, wire::HelperBye{}); // a frame, but not the HelloAck
            };
        };
        CHECK(h.call().provenance == "bridge:hello_refused");
        CHECK(h.events("frame_rejected") == 1);
    }
    SECTION("a slow session list") {
        Harness h{{ListingState::unavailable, {}}};
        h.backend->on_list = [] { advance(121s); };
        CHECK(h.call().provenance == "bridge:list_timeout");
        CHECK(h.backend->starts() == 0);
    }
    SECTION("a slow start") {
        Harness h;
        h.backend->on_start = [](const SessionTarget&) { advance(121s); };
        h.backend->start_error = "fake:start";
        CHECK(h.call().provenance == "bridge:start_timeout");
    }
    SECTION("a start that fails in time keeps the backend's reason") {
        Harness h;
        h.backend->start_error = "windows:session_task_missing";
        CHECK(h.call().provenance == "windows:session_task_missing");
        CHECK(h.events("start_failed") == 1);
    }
    SECTION("a start that used up the time") {
        Harness h;
        h.backend->on_start = [](const SessionTarget&) { advance(121s); };
        CHECK(h.call().provenance == "bridge:peer_timeout");
        CHECK(h.backend->pipe(0)->wait_closed());
    }
    SECTION("a slow Hello or Call send") {
        for (const bool slow_hello : {true, false}) {
            Harness h;
            h.backend->setup = [slow_hello](Pipe& p, std::size_t) {
                p.send_outcome = [slow_hello](const wire::Frame& f) {
                    const bool is_hello = std::holds_alternative<wire::Hello>(f.body);
                    return is_hello == slow_hello ? ChannelStatus::timeout : ChannelStatus::ok;
                };
            };
            const auto reply = h.call();
            CHECK(has_line(reply, "status|not_reachable"));
            CHECK(reply.provenance ==
                  (slow_hello ? "bridge:hello_timeout" : "bridge:send_timeout"));
            CHECK(h.backend->pipe(0)->wait_closed());
        }
    }
    SECTION("a session another call is still opening") {
        Gate in_start, release;
        Harness h;
        h.backend->on_start = [&](const SessionTarget&) {
            in_start.open();
            release.wait();
        };
        auto first = h.call_async();
        REQUIRE(in_start.wait());
        // The second call's session list leaves it 50 ms of its deadline for the session lock.
        h.backend->on_list = [] { advance(120s - 50ms); };
        const auto second = h.call();
        CHECK(second.provenance == "bridge:lock_timeout");
        release.open();
        (void)first.get();
        CHECK(h.backend->starts() == 1);
    }
}

TEST_CASE("session bridge: stop fails pending calls and refuses new ones",
          "[session_bridge][stop]") {
    Gate greeted;
    Harness h;
    h.backend->setup = [&greeted](Pipe& p, std::size_t) {
        p.helper = [&greeted](Pipe& pipe, const wire::Frame& f) {
            greet_only(pipe, f);
            if (std::holds_alternative<wire::Call>(f.body))
                greeted.open();
        };
    };
    auto pending = h.call_async();
    REQUIRE(greeted.wait());
    set_session_router(h.bridge.get());
    h.bridge->stop();
    CHECK(session_router() == nullptr);
    const auto reply = pending.get();
    CHECK(has_line(reply, "status|not_reachable"));
    auto pipe = h.backend->pipe(0);
    CHECK(pipe->wait_closed());
    CHECK(pipe->sent_of<wire::Bye>().size() == 1);
    CHECK(h.call().provenance == "bridge:stopped");
    CHECK(h.backend->starts() == 1);
    h.bridge->stop(); // again: nothing to do
}

TEST_CASE("session bridge: stop gives all its goodbyes one bound", "[session_bridge][stop]") {
    Harness h{two_users()};
    CHECK(h.call().rc == 0);
    h.bridge->stop();
    std::vector<SteadyTime> byes;
    for (std::size_t i = 0; i < 2; ++i) {
        auto pipe = h.backend->pipe(i);
        const std::lock_guard lock(pipe->mu);
        REQUIRE(std::holds_alternative<wire::Bye>(pipe->sent.back().body));
        byes.push_back(pipe->send_until.back());
    }
    CHECK(byes[0] == byes[1]);
    CHECK(byes[0] != (SteadyTime::max)()); // a bound, not an unbounded wait
    CHECK(byes[0] <= test_now() + kHelperSendBound); // and the one stop() takes, no later
}

// ── Surveys ──────────────────────────────────────────────────────────────────

namespace {

std::string stream_id_in(const RouteReply& reply) {
    for (const auto& line : reply.lines)
        if (line.starts_with("stream_id|"))
            return line.substr(10);
    return {};
}

std::string state_in(const RouteReply& reply) {
    for (const auto& line : reply.lines)
        if (line.starts_with("state|"))
            return line.substr(6);
    return {};
}

/// A fake helper that answers every collector it is started with: the rows, then the end code.
void helper_answers(Harness& h, std::vector<std::string> rows, std::int32_t rc) {
    h.backend->setup = [rows = std::move(rows), rc](Pipe& p, std::size_t) {
        p.helper = [rows, rc](Pipe& pipe, const wire::Frame& frame) {
            answer_ok(pipe, frame);
            if (std::holds_alternative<wire::StreamStart>(frame.body)) {
                for (const auto& row : rows)
                    pipe.push(frame.id, wire::Row{row});
                pipe.push(frame.id, wire::StreamEnd{rc});
            }
        };
    };
}

bool wait_stream_starts(const std::shared_ptr<Pipe>& pipe, std::size_t n) {
    return pipe->wait([n](Pipe& p) {
        return static_cast<std::size_t>(std::ranges::count_if(p.sent, [](const auto& f) {
                   return std::holds_alternative<wire::StreamStart>(f.body);
               })) >= n;
    });
}

std::size_t count_sent(const std::shared_ptr<Pipe>& pipe, auto holds) {
    const std::lock_guard lock(pipe->mu);
    return static_cast<std::size_t>(std::ranges::count_if(pipe->sent, holds));
}

std::size_t stored_streams(yuzu::test::FakeJournalStore& store) {
    const auto keys = store.list_keys_sized("__bridge__", "stream/");
    return keys ? keys->size() : 0;
}

bool is_stream_write(std::string_view plugin, std::string_view key) {
    return plugin == "__bridge__" && key.starts_with("stream/");
}

} // namespace

TEST_CASE("session bridge: a survey is stored, started in every session and answered",
          "[session_bridge][stream]") {
    Harness h{two_users()};
    h.store.set("survey_plugin", "pref", "dnd-off");
    helper_answers(h, {"answer|yes"}, YUZU_COLLECT_DONE);
    const std::int64_t created = test_wall();

    const auto reply = h.defer({{"title", "Hello"}});
    REQUIRE(reply.rc == 0);
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    const std::string id = stream_id_in(reply);
    REQUIRE(id.size() == 32);
    CHECK(reply.lines ==
          std::vector<std::string>{"status|pending", "stream_id|" + id,
                                   "expires_at|" + std::to_string(created + 600),
                                   "user|CORP\\jsmith", "user|CORP\\adoe"});
    CHECK(h.store.get_entry("__bridge__", "stream/" + id)->has_value());

    REQUIRE(h.watch.until([&] { return state_in(h.result_of(id)) == "complete"; }));
    const auto done = h.result_of(id);
    CHECK(done.rc == 0);
    CHECK(done.status == YUZU_RESULT_STATUS_OK);
    CHECK(done.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(done.lines[0] == "stream_id|" + id);
    CHECK(has_line(done, "user|CORP\\jsmith"));
    CHECK(has_line(done, "user|CORP\\adoe"));
    CHECK(std::ranges::count(done.lines, "status|answered") == 2);
    CHECK(std::ranges::count(done.lines, "answer|yes") == 2);
    // The delivery trail: written before each form was sent to a helper, and the way each one ended.
    const std::string requested = "trail|requested " + stream::utc_text(created);
    CHECK(std::ranges::count(done.lines, requested) == 2);
    CHECK(std::ranges::count(done.lines, "trail|closed answered " + stream::utc_text(created)) == 2);

    SECTION("the same survey is found by its command id") {
        const auto by_command = h.result({{"survey_command_id", "cmd-s1"}});
        CHECK(by_command.lines == done.lines);
    }
    SECTION("each helper was started once, greeted once, and sent the collector with its snapshot") {
        CHECK(h.events("helper_started") == 2);
        for (std::size_t i = 0; i < 2; ++i) {
            const auto pipe = h.backend->pipe(i);
            CHECK(pipe->sent_of<wire::Hello>().size() == 1);
            const auto starts = pipe->sent_of<wire::StreamStart>();
            REQUIRE(starts.size() == 1);
            const auto& start = starts[0].second;
            CHECK(start.plugin == "survey_plugin");
            CHECK(start.collector == "ask_collector");
            CHECK(start.expires_at == created + 600);
            CHECK(start.params == std::vector<wire::KeyValue>{{"title", "Hello"}});
            CHECK(start.kv == std::vector<wire::KeyValue>{{"pref", "dnd-off"}});
        }
    }
    SECTION("no survey is made twice for one command") {
        const auto again = h.defer({{"title", "Hello"}});
        CHECK(stream_id_in(again) == id);
        CHECK(again.lines == reply.lines);
        CHECK(stored_streams(h.store) == 1);
    }
}

TEST_CASE("session bridge: a survey's window and parameters are checked", "[session_bridge][stream]") {
    Harness h;
    for (const char* bad : {"0", "1441", "abc", "", "5.5", "-1"}) {
        const auto reply = h.defer({}, "cmd-bad", bad);
        CHECK(reply.rc == 1);
        CHECK(reply.lines.front().starts_with("status|error|answer_window_minutes"));
        CHECK(reply.provenance == "bridge:bad_request");
    }
    CHECK(stored_streams(h.store) == 0);
    CHECK(h.defer({}, "cmd-1", "1").rc == 0);
    CHECK(h.defer({}, "cmd-2", "1440").rc == 0);

    SECTION("parameters over 16 KiB are refused") {
        const std::string big(16 * 1024, 'x');
        const auto reply = h.defer({{"big", big.c_str()}}, "cmd-big");
        CHECK(reply.rc == 1);
        CHECK(reply.provenance == "bridge:bad_request");
    }
    SECTION("a first serialisation over 64 KiB is refused") {
        const std::string ctrl(16000, '\x01'); // each byte becomes \u0001 in the record
        const auto reply = h.defer({{"ctrl", ctrl.c_str()}}, "cmd-ctrl");
        CHECK(reply.rc == 1);
        CHECK(reply.lines.front() == "status|error|the survey is over the 64 KiB limit");
    }
    SECTION("nobody signed in and no name: not reachable, nothing stored") {
        Harness empty{SessionListing{ListingState::usable, {}}};
        const auto reply = empty.defer();
        CHECK(has_line(reply, "status|not_reachable"));
        CHECK(stored_streams(empty.store) == 0);
    }
    SECTION("an unusable session list is not reachable") {
        Harness down{SessionListing{ListingState::unavailable, {}}};
        CHECK(has_line(down.defer(), "status|not_reachable"));
        Harness many{SessionListing{ListingState::too_many, {}}};
        CHECK(many.defer().rc == 1);
        CHECK(stored_streams(many.store) == 0);
    }
    SECTION("a named user who is signed out is kept, and asked at their next sign-in") {
        const auto reply = h.defer({{"session_user", "CORP\\nobody"}}, "cmd-named");
        REQUIRE(reply.rc == 0);
        CHECK(has_line(reply, "user|CORP\\nobody"));
    }
}

TEST_CASE("session bridge: result and cancel pick a survey by one selector", "[session_bridge][stream]") {
    Harness h;
    const auto id = stream_id_in(h.defer());
    for (const auto& reply :
         {h.result({}), h.result({{"stream_id", id.c_str()}, {"survey_command_id", "cmd-s1"}}),
          h.result({{"stream_id", "nothex"}}), h.cancel({})}) {
        CHECK(reply.rc == 1);
        CHECK(reply.lines.front() == "status|error|give stream_id or survey_command_id");
    }
    const std::string unknown(32, 'f');
    const auto missing = h.result_of(unknown);
    CHECK(missing.rc == 0);
    CHECK(missing.lines == std::vector<std::string>{"stream_id|" + unknown, "state|not_found"});
    CHECK(missing.status == YUZU_RESULT_STATUS_OK);
    CHECK(missing.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(h.cancel_of(unknown).lines.back() == "state|not_found");
    CHECK(h.result({{"survey_command_id", "no-such-command"}}).lines ==
          std::vector<std::string>{"state|not_found"});
}

TEST_CASE("session bridge: after a store reset a read that finds no survey says it cannot tell why",
          "[session_bridge][stream]") {
    Harness h;
    const std::string unknown(32, 'f');
    const std::vector<std::string> rows{"stream_id|" + unknown, "state|not_found"};
    const auto reads = [&] {
        return std::vector<RouteReply>{h.result_of(unknown), h.cancel_of(unknown)};
    };
    SECTION("an ordinary start: plain not_found") {
        for (const auto& reply : reads()) {
            CHECK(reply.rc == 0);
            CHECK(reply.lines == rows);
            CHECK(reply.status == YUZU_RESULT_STATUS_OK);
            CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
            CHECK(reply.provenance.empty());
        }
    }
    SECTION("the store was moved aside at this start: the same rows, but not the whole story") {
        h.store_reset = true;
        h.restart();
        auto replies = reads();
        replies.push_back(h.result({{"survey_command_id", "no-such-command"}}));
        for (const auto& reply : replies) {
            CHECK(reply.rc == 0);
            CHECK(reply.lines.back() == "state|not_found");
            CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
            CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
            CHECK(reply.provenance == "bridge:store_reset");
        }
        CHECK(replies[0].lines == rows);
        // A survey the reset store does hold reads as itself.
        const auto reply = h.result_of(stream_id_in(h.defer()));
        CHECK(reply.status == YUZU_RESULT_STATUS_OK);
        CHECK(reply.provenance.empty());
    }
}

TEST_CASE("session bridge: a survey outlives its bridge and its command is answered again",
          "[session_bridge][stream]") {
    Harness h;
    const auto reply = h.defer();
    const std::string id = stream_id_in(reply);
    REQUIRE(stored_streams(h.store) == 1);

    SECTION("a duplicate of a stream made in this process answers itself") {
        CHECK(h.bridge->replay_rows("cmd-s1", false).empty()); // still in flight: the original speaks
        CHECK(h.bridge->replay_rows("cmd-s1", true) == reply.lines); // a terminal replay has none
        CHECK(h.bridge->replay_rows("other", true).empty());
        CHECK(h.bridge->replay_rows("", true).empty());
    }
    SECTION("after a restart the same id comes back from the store") {
        h.restart();
        CHECK(h.bridge->replay_rows("cmd-s1", false) == reply.lines); // loaded at start
        CHECK(h.bridge->replay_rows("cmd-s1", true) == reply.lines);
        CHECK(h.result_of(id).lines[1] == "state|pending");
        const auto again = h.defer(); // the same command id
        CHECK(stream_id_in(again) == id);
        CHECK(again.lines == reply.lines);
        CHECK(stored_streams(h.store) == 1);
    }
}

TEST_CASE("session bridge: a claim a crash left in flight is resolved at start",
          "[session_bridge][stream]") {
    yuzu::test::TempDir dir{"yuzu_test_bridge_claims_"};
    std::filesystem::create_directories(dir.path);
    auto dedup = CommandDedupStore::open(dir.path / "command_dedup.db");
    REQUIRE(dedup);
    const auto record = [&dedup](std::string_view id, std::string_view response) {
        return dedup->record_terminal(id, response);
    };

    Harness h;
    REQUIRE(h.defer({}, "cmd-open").rc == 0);
    REQUIRE(h.defer({}, "cmd-done").rc == 0);
    // The agent crashed with cmd-open claimed and unresolved; cmd-done had a terminal outcome.
    REQUIRE(dedup->claim("cmd-open").status == ClaimStatus::Claimed);
    REQUIRE(dedup->claim("cmd-done").status == ClaimStatus::Claimed);
    const auto original = make_final_frame("cmd-done", "ask", 1).SerializeAsString();
    REQUIRE(dedup->record_terminal("cmd-done", original) == RecordOutcome::Recorded);

    h.recorder = record;
    h.restart();

    CHECK(h.events("claim_resolved") == 1);
    const auto resolved = dedup->claim("cmd-open");
    REQUIRE(resolved.status == ClaimStatus::Duplicate);
    REQUIRE(resolved.state == DedupState::Terminal);
    ::yuzu::agent::v1::CommandResponse parsed;
    REQUIRE(parsed.ParseFromString(resolved.response));
    CHECK(parsed.command_id() == "cmd-open");
    CHECK(parsed.status() == ::yuzu::agent::v1::CommandResponse::SUCCESS);
    CHECK(parsed.action() == "ask");
    CHECK(parsed.output().empty()); // the answer is the handle rows, replayed on a duplicate
    CHECK(parsed.plugin_result_status() == ::yuzu::agent::v1::CommandResponse::PLUGIN_RESULT_OK);

    const auto untouched = dedup->claim("cmd-done");
    CHECK(untouched.response == original); // first write wins
}

TEST_CASE("session bridge: a claim that cannot be resolved is tried again, and never dropped",
          "[session_bridge][stream]") {
    struct Script {
        std::mutex mu;
        std::condition_variable changed;
        std::vector<SteadyTime> at;
        std::vector<RecordOutcome> answers;
        std::size_t calls() {
            const std::lock_guard lock(mu);
            return at.size();
        }
        bool wait_calls(std::size_t n) {
            std::unique_lock lock(mu);
            return changed.wait_for(lock, kHang, [&] { return at.size() >= n; });
        }
    } script;
    const auto recorder = [&script](std::string_view, std::string_view) {
        const std::lock_guard lock(script.mu);
        script.at.push_back(test_now());
        const auto answer = script.answers[(std::min)(script.at.size(), script.answers.size()) - 1];
        script.changed.notify_all();
        return answer;
    };

    Harness h;
    const auto reply = h.defer();
    REQUIRE(reply.rc == 0);

    SECTION("an error and then success, on the injected clock") {
        script.answers = {RecordOutcome::Error, RecordOutcome::Recorded};
        h.recorder = recorder;
        h.restart();
        REQUIRE(script.calls() == 1);
        CHECK(h.events("store_failed") == 1);
        CHECK(h.events("claim_resolved") == 0);
        CHECK(h.bridge->replay_rows("cmd-s1", false) == reply.lines); // answered meanwhile
        advance(5s);
        h.bridge->poke();
        REQUIRE(script.wait_calls(2));
        CHECK(h.events("claim_resolved") == 1);
        CHECK(h.events("store_failed") == 1);
    }
    SECTION("a recorder that keeps failing is tried at 5, 15, 45 ... 300 seconds") {
        script.answers = {RecordOutcome::Error};
        h.recorder = recorder;
        h.restart();
        REQUIRE(script.calls() == 1);
        std::size_t seen = 1;
        for (const auto gap : {5s, 15s, 45s, 135s, 300s, 300s}) {
            advance(gap);
            h.bridge->poke();
            REQUIRE(script.wait_calls(seen + 1));
            ++seen;
            const std::lock_guard lock(script.mu);
            CHECK(std::chrono::duration_cast<std::chrono::seconds>(script.at[seen - 1] -
                                                                  script.at[seen - 2]) == gap);
        }
        CHECK(h.events("claim_resolved") == 0);
        CHECK(h.bridge->replay_rows("cmd-s1", false) == reply.lines);
    }
}

TEST_CASE("session bridge: a collector, one greeting per helper, and the reads it needs",
          "[session_bridge][stream]") {
    Harness h;
    h.store.set("survey_plugin", "pref", "one");
    const std::string a = stream_id_in(h.defer({}, "cmd-a"));
    REQUIRE_FALSE(a.empty());
    const auto pipe = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(pipe, 1));
    CHECK(h.call().rc == 0); // a call and a second survey on the same channel
    h.defer({}, "cmd-b");
    REQUIRE(wait_stream_starts(pipe, 2));
    CHECK(h.backend->starts() == 1);
    CHECK(pipe->sent_of<wire::Hello>().size() == 1); // two collectors and a call, one Hello

    SECTION("a helper that crashes is started again with a snapshot read afresh") {
        h.store.set("survey_plugin", "pref", "two");
        pipe->hang_up(); // the helper's end goes
        // The loss is in the survey once its reader has settled the runs on the channel.
        REQUIRE(yuzu::test::spin_until([&] {
            const auto lines = h.result_of(a).lines;
            return std::ranges::any_of(
                lines, [](const auto& l) { return l.starts_with("trail|closed disconnect"); });
        }, kHang));
        advance(5s);
        h.bridge->poke();
        const auto second = h.backend->pipe(1);
        REQUIRE(wait_stream_starts(second, 2)); // both surveys, on the new channel
        for (const auto& start : second->sent_of<wire::StreamStart>())
            CHECK(start.second.kv == std::vector<wire::KeyValue>{{"pref", "two"}});
        const auto lines = h.result_of(a).lines;
        CHECK(std::ranges::count_if(lines, [](const auto& l) { return l.starts_with("trail|re_requested"); }) == 1);
        CHECK(std::ranges::any_of(lines, [](const auto& l) { return l.find(" disconnect") != std::string::npos; }));
    }
}

TEST_CASE("session bridge: a collector whose storage read fails starts nothing until it can read",
          "[session_bridge][stream]") {
    std::atomic<bool> failing{true};
    std::atomic<int> failed_reads{0};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_get_entry = [&](std::string_view plugin, std::string_view key)
                      -> std::optional<yuzu::test::FakeJournalStore::ReadResult> {
                      if (plugin == "survey_plugin" && key == "pref" && failing) {
                          ++failed_reads;
                          return std::unexpected(KvStoreError{"fake read failure"});
                      }
                      return std::nullopt;
                  };
              }};
    h.store.set("survey_plugin", "pref", "one");
    const std::string id = stream_id_in(h.defer());
    REQUIRE_FALSE(id.empty());
    // The failure is in the survey before anything else can be asked of the bridge.
    REQUIRE(yuzu::test::spin_until([&] {
        const auto lines = h.result_of(id).lines;
        return std::ranges::any_of(lines,
                                   [](const auto& l) { return l.find(" start_failed") != std::string::npos; });
    }, kHang));
    CHECK(failed_reads >= 1);
    CHECK(h.events("store_failed") >= 1);
    CHECK(count_sent(h.backend->pipe(0), [](const auto& f) {
              return std::holds_alternative<wire::StreamStart>(f.body);
          }) == 0); // do-not-disturb could not be read: no form is started

    failing = false;
    advance(5s);
    h.bridge->poke();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    CHECK(h.backend->pipe(0)->sent_of<wire::StreamStart>()[0].second.kv ==
          std::vector<wire::KeyValue>{{"pref", "one"}});
}

TEST_CASE("session bridge: a store that cannot be written keeps nothing and shows nothing",
          "[session_bridge][stream]") {
    std::atomic<bool> fail_streams{false};
    std::atomic<int> fail_on_write{0}; // the nth write to a survey fails
    std::atomic<int> writes{0};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      if (!is_stream_write(plugin, key))
                          return std::nullopt;
                      const int n = ++writes;
                      return fail_streams || n == fail_on_write ? std::optional{false} : std::nullopt;
                  };
              }};

    SECTION("a survey that cannot be stored is refused and starts no collector") {
        fail_streams = true;
        const auto reply = h.defer();
        CHECK(reply.rc == 1);
        CHECK(reply.lines == std::vector<std::string>{"status|error|stream store unavailable"});
        CHECK(reply.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(stored_streams(h.store) == 0);
        CHECK(h.backend->starts() == 0);
        CHECK(h.events("store_failed") >= 1);
    }
    SECTION("a form is not shown when its trail cannot be written, and is, once it can") {
        fail_on_write = 2; // the survey is stored; the entry that says it is about to be shown is not
        const std::string id = stream_id_in(h.defer());
        REQUIRE_FALSE(id.empty());
        REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));
        (void)h.result_of(id); // after the bridge's critical section for it
        CHECK(h.backend->starts() == 0); // nothing was shown, nothing was even started
        advance(5s);
        h.bridge->poke();
        REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
        CHECK(has_line(h.result_of(id), "trail|requested " + stream::utc_text(test_wall())));
    }
    SECTION("an outcome the store will not take is held, and the collector is not restarted") {
        const std::string id = stream_id_in(h.defer());
        const auto pipe = h.backend->pipe(0);
        REQUIRE(wait_stream_starts(pipe, 1));
        const std::uint32_t run = pipe->sent_of<wire::StreamStart>()[0].first;
        fail_streams = true;
        pipe->push(run, wire::Row{"answer|yes"});
        pipe->push(run, wire::StreamEnd{YUZU_COLLECT_DONE});
        REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));
        const auto held = h.result_of(id); // after the write failed, under the same lock
        CHECK(held.lines[1] == "state|pending");
        CHECK_FALSE(has_line(held, "answer|yes")); // given to no one until it is stored
        CHECK(has_line(held, "status|pending"));

        advance(1h); // far past every retry, and past the window, with the store still failing
        h.bridge->poke();
        const auto late = h.result_of(id);
        CHECK(late.lines[1] == "state|expired"); // a survey is never complete on an answer it lacks
        CHECK_FALSE(has_line(late, "answer|yes"));

        fail_streams = false;
        advance(5min);
        h.bridge->poke();
        REQUIRE(h.watch.until([&] { return h.result_of(id).lines[1] == "state|complete"; }));
        CHECK(has_line(h.result_of(id), "answer|yes"));
        CHECK(count_sent(pipe, [](const auto& f) {
                  return std::holds_alternative<wire::StreamStart>(f.body);
              }) == 1); // never started again
    }
    SECTION("a cancel that cannot be stored leaves the collector running") {
        const std::string id = stream_id_in(h.defer());
        const auto pipe = h.backend->pipe(0);
        REQUIRE(wait_stream_starts(pipe, 1));
        fail_streams = true;
        const auto failed = h.cancel_of(id);
        CHECK(failed.rc == 1);
        CHECK(failed.lines == std::vector<std::string>{"status|error|stream store unavailable"});
        CHECK(failed.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(count_sent(pipe, [](const auto& f) { return std::holds_alternative<wire::Cancel>(f.body); }) == 0);
        CHECK(h.result_of(id).lines[1] == "state|pending"); // memory is unchanged too

        fail_streams = false;
        const auto done = h.cancel_of(id);
        CHECK(done.lines ==
              std::vector<std::string>{"stream_id|" + id, "state|cancelled", "cancelled_members|1"});
        CHECK(count_sent(pipe, [](const auto& f) { return std::holds_alternative<wire::Cancel>(f.body); }) == 1);
        CHECK(h.events("stream_cancelled") == 1);
        // A second cancel changes nothing.
        CHECK(h.cancel_of(id).lines.back() == "cancelled_members|0");
        CHECK(h.events("stream_cancelled") == 1);
        CHECK(h.result_of(id).lines[1] == "state|cancelled");
    }
}

TEST_CASE("session bridge: a user whose SID is not known is never taken for answered",
          "[session_bridge][stream]") {
    Harness h{SessionListing{ListingState::usable,
                             {{1, "CORP\\jsmith", kSidA}, {2, "CORP\\adoe", ""}}}};
    helper_answers(h, {"answer|yes"}, YUZU_COLLECT_DONE);
    const auto reply = h.defer();
    REQUIRE(reply.rc == 0);
    CHECK(has_line(reply, "user|CORP\\jsmith"));
    CHECK(has_line(reply, "user|CORP\\adoe"));
    const std::string id = stream_id_in(reply);

    REQUIRE(h.watch.until([&] {
        return std::ranges::count(h.result_of(id).lines, "status|answered") == 1;
    }));
    const auto partial = h.result_of(id);
    CHECK(partial.lines[1] == "state|pending"); // one asked and answered, one never asked
    CHECK(partial.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(h.backend->starts() == 1); // no helper for a session with no SID to give it access
}

TEST_CASE("session bridge: a survey ends with its window, and a collector that will not stop is closed",
          "[session_bridge][stream]") {
    Harness h;
    const auto pipe_for = [&h](std::size_t i) { return h.backend->pipe(i); };
    std::vector<std::string> ids;
    for (int i = 0; i < 16; ++i) {
        const auto reply = h.defer({}, ("cmd-" + std::to_string(i)).c_str(), "1");
        REQUIRE(reply.rc == 0);
        ids.push_back(stream_id_in(reply));
    }
    const auto pipe = pipe_for(0);
    REQUIRE(wait_stream_starts(pipe, 16));
    CHECK(h.defer({}, "cmd-17", "1").lines.front() == "status|error|too many pending surveys (limit 16)");
    CHECK(h.events("admission_refused") == 1);

    advance(61s); // the window ends: each live collector is told to stop; the helper ignores it
    h.bridge->poke();
    REQUIRE(pipe->wait([](Pipe& p) {
        return std::ranges::count_if(p.sent, [](const auto& f) {
                   return std::holds_alternative<wire::Cancel>(f.body);
               }) >= 16;
    }));
    CHECK(h.result_of(ids[0]).lines[1] == "state|expired");
    // Still held open by its live collector until the grace is over: no room yet.
    CHECK(h.defer({}, "cmd-17", "1").lines.front() == "status|error|too many pending surveys (limit 16)");
    CHECK(h.events("stop_ignored") == 0);

    advance(kStopGrace);
    h.bridge->poke();
    REQUIRE(pipe->wait_closed());
    CHECK(h.events("stop_ignored") == 16); // each of the runs that would not stop
    // The runs ended as disconnects once the channel's reader had settled them.
    REQUIRE(yuzu::test::spin_until([&] {
        const auto lines = h.result_of(ids[15]).lines;
        return std::ranges::any_of(lines, [](const auto& l) { return l.starts_with("trail|closed disconnect"); });
    }, kHang));
    CHECK(h.defer({}, "cmd-17", "1").rc == 0); // the slots are free
    const auto lines = h.result_of(ids[0]).lines;
    CHECK(std::ranges::any_of(lines, [](const auto& l) { return l.starts_with("trail|closed window_end"); }));
    CHECK(std::ranges::any_of(lines, [](const auto& l) { return l.starts_with("trail|closed disconnect"); }));
    CHECK(lines[1] == "state|expired");
}

TEST_CASE("session bridge: a member waiting for a sign-in is looked for every five minutes, with or without a notification",
          "[session_bridge][stream][reconcile]") {
    Harness h{SessionListing{ListingState::usable, {{1, "CORP\\jsmith", kSidA}}}};
    std::atomic<int> lists{0};
    std::atomic<bool> signed_in{false};
    h.backend->on_list = [&] { // before the bridge has anything to list for
        ++lists;
        h.backend->listing.targets = {{1, "CORP\\jsmith", kSidA}};
        if (signed_in)
            h.backend->listing.targets.push_back({2, "CORP\\late", kSidB});
    };
    // Two surveys for users who are not signed in. Each creation looks at the sessions once itself
    // and once on the bridge thread; after both of the second's, nothing is left to be woken for.
    const auto other = stream_id_in(h.defer({{"session_user", "CORP\\other"}}, "cmd-other"));
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 2; }, kHang));
    REQUIRE_FALSE(stream_id_in(h.defer({{"session_user", "CORP\\late"}}, "cmd-late")).empty());
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 4; }, kHang));
    CHECK(h.backend->starts() == 0);

    // The user signs in, and no session notification arrives. Five minutes later any wake of the
    // bridge thread (here a cancel of the other survey, which asks for no new look at the sessions)
    // finds that it is time.
    signed_in = true;
    advance(301s);
    CHECK(h.cancel_of(other).lines[1] == "state|cancelled");
    REQUIRE(yuzu::test::spin_until([&] { return h.backend->starts() == 1; }, kHang));
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    CHECK(h.backend->started.at(0).account == "CORP\\late");
    CHECK(h.backend->started.at(0).session_id == 2);
}

TEST_CASE("session bridge: a poke with no session change starts no survey member, and one after it starts the waiting member at once",
          "[session_bridge][stream][reconcile]") {
    // The macOS console-user watch calls poke() on every change of the console user; the 300 s relist is
    // only its backstop. Nothing here advances the clock.
    Harness h{SessionListing{ListingState::usable, {{1, "CORP\\jsmith", kSidA}}}};
    std::atomic<int> lists{0};
    std::atomic<bool> signed_in{false};
    h.backend->on_list = [&] {
        ++lists;
        h.backend->listing.targets = {{1, "CORP\\jsmith", kSidA}};
        if (signed_in)
            h.backend->listing.targets.push_back({2, "CORP\\late", kSidB});
    };
    REQUIRE_FALSE(stream_id_in(h.defer({{"session_user", "CORP\\late"}}, "cmd-late")).empty());
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 2; }, kHang)); // the creation's look and the bridge's own

    const int before = lists;
    h.bridge->poke(); // nobody signed in or out
    REQUIRE(yuzu::test::spin_until([&] { return lists > before; }, kHang)); // the poke made it look again
    CHECK(h.backend->starts() == 0);

    signed_in = true;
    h.bridge->poke();
    REQUIRE(yuzu::test::spin_until([&] { return h.backend->starts() == 1; }, kHang));
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    CHECK(h.backend->started.at(0).account == "CORP\\late");
    CHECK(h.backend->started.at(0).session_id == 2);
}

TEST_CASE("session bridge: a survey reaches the console session only, even when it names a background user",
          "[session_bridge][stream][reconcile]") {
    Harness h{console_and_background()};
    std::atomic<int> lists{0};
    h.backend->on_list = [&] { ++lists; };
    // A survey that names nobody is asked in the console session and in no other.
    const std::string everyone = stream_id_in(h.defer({}, "cmd-all"));
    REQUIRE_FALSE(everyone.empty());
    REQUIRE(yuzu::test::spin_until([&] { return h.backend->starts() == 1; }, kHang));
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    CHECK(h.backend->started.at(0).user_key == "uid:501");

    // A survey that names the background user is kept pending: the relist pass starts nothing for it.
    const auto named = h.defer({{"session_user", "sam"}}, "cmd-sam");
    REQUIRE(named.rc == 0);
    CHECK(has_line(named, "user|sam"));
    const int seen = lists;
    advance(301s);
    CHECK(h.cancel_of(everyone).lines[1] == "state|cancelled"); // wakes the bridge thread
    REQUIRE(yuzu::test::spin_until([&] { return lists > seen; }, kHang));
    CHECK(h.backend->starts() == 1);
}

namespace {

/// True when the survey's result carries a gap line of this reason.
bool has_gap(Harness& h, const std::string& id, const char* reason) {
    const auto lines = h.result_of(id).lines;
    return std::ranges::any_of(lines, [reason](const auto& l) {
        return l.find(std::string{" "} + reason) != std::string::npos;
    });
}

/// A survey that was stored by an earlier run: one member, answered or not.
void put_survey(yuzu::test::FakeJournalStore& store, const std::string& id, std::string_view command,
                std::int64_t expires_at, bool answered) {
    auto rec = stream::make_record(id, command, "survey_plugin", "ask", "ask_collector", {},
                                   {{.account = "CORP\\jsmith", .user_key = kSidA}}, expires_at - 600, 10);
    rec.expires_at = expires_at;
    if (answered)
        rec.members[0].state = stream::MemberState::answered;
    store.set("__bridge__", "stream/" + id, stream::record_to_json(rec));
}

} // namespace

TEST_CASE("session bridge: a collector the helper never loaded is a failed start, not a form",
          "[session_bridge][stream]") {
    Harness h;
    acks_only(h, {"fake_plugin"}); // survey_plugin is listed in the Hello, and absent from this
    const std::string id = stream_id_in(h.defer());
    REQUIRE_FALSE(id.empty());
    REQUIRE(yuzu::test::spin_until([&] { return has_gap(h, id, "start_failed"); }, kHang));
    CHECK(count_sent(h.backend->pipe(0), [](const auto& f) {
              return std::holds_alternative<wire::StreamStart>(f.body);
          }) == 0);
    CHECK(h.backend->starts() == 1);
}

TEST_CASE("session bridge: a collector that failed to start is started at the end of its backoff, "
          "with no notification of a session change",
          "[session_bridge][stream][reconcile]") {
    std::atomic<int> lists{0};
    Harness h;
    h.backend->on_list = [&] { ++lists; }; // the defers' own looks, and the bridge thread's
    const std::string a = stream_id_in(h.defer({}, "cmd-a"));
    REQUIRE_FALSE(a.empty());
    const auto first = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(first, 1));
    // A survey for a user who is not signed in keeps the bridge looking for sessions, and its cancel
    // is a wake that asks for no new look at them (only a sign-in or a sign-out does that).
    const std::string other = stream_id_in(h.defer({{"session_user", "CORP\\other"}}, "cmd-other"));
    REQUIRE_FALSE(other.empty());
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 4; }, kHang));

    first->hang_up(); // the helper dies: the run ends as a disconnect, and a backoff of 5 s begins
    REQUIRE(yuzu::test::spin_until([&] {
        const auto lines = h.result_of(a).lines;
        return std::ranges::any_of(
            lines, [](const auto& l) { return l.starts_with("trail|closed disconnect"); });
    }, kHang));
    // The wake the disconnect asked for has been taken, and looked at the sessions (it could not
    // start anything: the backoff was not over).
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 5; }, kHang));
    CHECK(h.backend->starts() == 1);

    advance(5s);
    CHECK(h.cancel_of(other).lines[1] == "state|cancelled"); // wakes the thread, asks for nothing
    REQUIRE(wait_stream_starts(h.backend->pipe(1), 1));
    CHECK(h.backend->starts() == 2);
}

TEST_CASE("session bridge: one session whose helper cannot start costs one attempt a pass",
          "[session_bridge][stream][start]") {
    yuzu::test::FakeJournalStore store;
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    std::vector<std::string> ids;
    for (char c : {'1', '2', '3'}) { // three surveys for one user, found pending at start
        ids.push_back(std::string(31, '0') + c);
        put_survey(store, ids.back(), "", now + 3600, false);
    }
    yuzu::MetricsRegistry metrics;
    auto backend = std::make_unique<FakeBackend>();
    backend->listing = one_user();
    backend->start_error = "windows:helper_connect_timeout";
    auto* fake = backend.get();
    SessionBridge bridge(fake_plugins(), std::move(backend), store, metrics, test_env());
    const auto gap_of = [&bridge](const std::string& id) {
        const auto lines = bridge.route({RouteKind::stream_result, survey_plugin(), "ask_result",
                                         std::vector<YuzuParam>{{"stream_id", id.c_str()}}, "c"})
                               .lines;
        return std::ranges::any_of(
            lines, [](const auto& l) { return l.find(" start_failed") != std::string::npos; });
    };
    REQUIRE(yuzu::test::spin_until([&] {
        return std::ranges::all_of(ids, gap_of);
    }, kHang));
    CHECK(fake->starts() == 1); // not one for each survey
}

TEST_CASE("session bridge: a stop that fell due during one helper start is enforced before the next",
          "[session_bridge][stream][deadline]") {
    Harness h{SessionListing{ListingState::usable,
                             {{1, "CORP\\jsmith", kSidA},
                              {2, "CORP\\adoe", kSidB},
                              {3, "CORP\\third", kSidC}}}};
    // Survey A, for one user: its collector runs, is told to stop, and ignores it.
    const std::string a = stream_id_in(h.defer({{"session_user", "CORP\\jsmith"}}, "cmd-a"));
    const auto first = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(first, 1));
    CHECK(h.cancel_of(a).lines[1] == "state|cancelled");
    REQUIRE(first->wait([](Pipe& p) {
        return std::ranges::any_of(p.sent, [](const auto& f) { return std::holds_alternative<wire::Cancel>(f.body); });
    }));

    // Survey B reaches all three users. Starting the second helper takes the clock past A's stop
    // grace; the helper for the third must not be started before A's channel has been closed.
    std::atomic<int> third_saw_first_closed{-1};
    h.backend->on_start = [&](const SessionTarget& target) {
        if (target.session_id == 2)
            advance(kStopGrace + 1s);
        if (target.session_id == 3) {
            const std::lock_guard lock(first->mu);
            third_saw_first_closed = first->closed ? 1 : 0;
        }
    };
    REQUIRE_FALSE(stream_id_in(h.defer({}, "cmd-b")).empty());
    REQUIRE(yuzu::test::spin_until([&] { return third_saw_first_closed != -1; }, kHang));
    CHECK(third_saw_first_closed == 1);
    CHECK(h.events("stop_ignored") == 1);
}

TEST_CASE("session bridge: result and cancel answer only for the plugin that made the survey",
          "[session_bridge][stream]") {
    Harness h;
    const std::string id = stream_id_in(h.defer());
    REQUIRE_FALSE(id.empty());
    const auto asked_by_another = [&](RouteKind kind, const char* action) {
        const std::vector<YuzuParam> selector{{"stream_id", id.c_str()}};
        return h.bridge->route({kind, fake_plugin(), action, selector, "cmd-x"});
    };
    for (const auto& reply : {asked_by_another(RouteKind::stream_result, "ask_result"),
                              asked_by_another(RouteKind::stream_cancel, "ask_cancel")}) {
        CHECK(reply.rc == 0);
        CHECK(reply.lines == std::vector<std::string>{"stream_id|" + id, "state|not_found"});
    }
    CHECK(h.result_of(id).lines[1] == "state|pending"); // untouched
    CHECK(h.events("stream_cancelled") == 0);
}

TEST_CASE("session bridge: a start that throws after the collector was registered is undone",
          "[session_bridge][stream][start]") {
    std::atomic<bool> throwing{true};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_get_entry = [&](std::string_view plugin, std::string_view key)
                      -> std::optional<yuzu::test::FakeJournalStore::ReadResult> {
                      if (plugin == "survey_plugin" && key == "pref" && throwing)
                          throw std::runtime_error("injected"); // after the run is registered
                      return std::nullopt;
                  };
              }};
    h.store.set("survey_plugin", "pref", "one");
    const std::string id = stream_id_in(h.defer());
    REQUIRE_FALSE(id.empty());
    // The member carries the gap and its backoff: it is not left live with no collector behind it.
    REQUIRE(yuzu::test::spin_until([&] { return has_gap(h, id, "start_failed"); }, kHang));
    CHECK(h.result_of(id).lines[1] == "state|pending");
    CHECK(count_sent(h.backend->pipe(0), [](const auto& f) {
              return std::holds_alternative<wire::StreamStart>(f.body);
          }) == 0);

    throwing = false;
    advance(5s);
    h.bridge->poke();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
}

TEST_CASE("session bridge: rows past a collector's budget count toward closing its channel",
          "[session_bridge][stream]") {
    Harness h;
    REQUIRE_FALSE(stream_id_in(h.defer()).empty());
    const auto pipe = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(pipe, 1));
    const std::uint32_t run = pipe->sent_of<wire::StreamStart>()[0].first;
    // The row budget is filled; what follows is cut, and each cut frame counts toward the close.
    const auto fill_then_cut = [&](auto&& filler, auto&& cut) {
        for (std::size_t i = 0; i < wire::kStreamRowsPerRun; ++i)
            pipe->push(run, wire::Row{filler(i)});
        for (std::size_t i = 0; i < kMaxRejectedFrames; ++i)
            pipe->push(run, wire::Row{cut(i)});
        REQUIRE(pipe->wait_drained());
        {
            const std::lock_guard lock(pipe->mu);
            CHECK_FALSE(pipe->closed); // the limit is one more than this
        }
        CHECK(h.events("row_dropped") == kMaxRejectedFrames);
        pipe->push(run, wire::Row{"answer|more"});
        CHECK(pipe->wait_closed());
    };
    SECTION("rows with text") {
        fill_then_cut([](std::size_t i) { return "answer|" + std::to_string(i); },
                      [](std::size_t) { return std::string{"answer|more"}; });
    }
    SECTION("empty and control-only rows take a row each, so they are cut and counted too") {
        fill_then_cut([](std::size_t) { return std::string{}; },
                      [](std::size_t i) { return i % 2 == 0 ? std::string{} : std::string{"\x01\n\x02"}; });
    }
}

TEST_CASE("session bridge: an answer the store has not taken is not lost to a cancel",
          "[session_bridge][stream]") {
    std::atomic<bool> fail_streams{false};
    Harness h{two_users(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      return fail_streams && is_stream_write(plugin, key) ? std::optional{false} : std::nullopt;
                  };
              }};
    const std::string id = stream_id_in(h.defer());
    const auto pipe = h.backend->pipe(0); // CORP\jsmith
    REQUIRE(wait_stream_starts(pipe, 1));
    REQUIRE(wait_stream_starts(h.backend->pipe(1), 1)); // CORP\adoe, who never answers
    fail_streams = true;
    const std::uint32_t run = pipe->sent_of<wire::StreamStart>()[0].first;
    pipe->push(run, wire::Row{"answer|yes"});
    pipe->push(run, wire::StreamEnd{YUZU_COLLECT_DONE});
    REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));
    const auto held = h.result_of(id);
    CHECK_FALSE(has_line(held, "answer|yes")); // held, given to no one until it is stored
    CHECK(held.status == YUZU_RESULT_STATUS_CONSTRAINED); // but the caller can tell
    CHECK(held.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(held.provenance == "bridge:answer_held");
    fail_streams = false; // the store is back

    const auto reply = h.cancel_of(id);
    CHECK(reply.lines ==
          std::vector<std::string>{"stream_id|" + id, "state|cancelled", "cancelled_members|1"});
    const auto read = h.result_of(id);
    CHECK(has_line(read, "answer|yes")); // stored with the cancellation, not dropped by it
    CHECK(read.provenance.empty()); // and not held
    CHECK(std::ranges::count(read.lines, "status|answered") == 1);
    CHECK(std::ranges::count(read.lines, "status|cancelled") == 1);
    CHECK(h.events("row_dropped") == 0);

    h.restart(); // and it is what the store holds
    CHECK(has_line(h.result_of(id), "answer|yes"));
}

TEST_CASE("session bridge: a cancel after the last answer was held only stores that answer",
          "[session_bridge][stream]") {
    std::atomic<bool> fail_streams{false};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      return fail_streams && is_stream_write(plugin, key) ? std::optional{false} : std::nullopt;
                  };
              }};
    const std::string id = stream_id_in(h.defer());
    const auto pipe = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(pipe, 1));
    fail_streams = true;
    const std::uint32_t run = pipe->sent_of<wire::StreamStart>()[0].first;
    pipe->push(run, wire::Row{"answer|yes"});
    pipe->push(run, wire::StreamEnd{YUZU_COLLECT_DONE});
    REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));
    fail_streams = false;

    const auto reply = h.cancel_of(id);
    CHECK(reply.lines ==
          std::vector<std::string>{"stream_id|" + id, "state|complete", "cancelled_members|0"});
    CHECK(has_line(h.result_of(id), "answer|yes"));
    CHECK(h.events("stream_cancelled") == 0); // nothing was cancelled
}

TEST_CASE("session bridge: a clean stop tries once more to store an answer it was holding",
          "[session_bridge][stream]") {
    std::atomic<bool> fail_streams{false};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      return fail_streams && is_stream_write(plugin, key) ? std::optional{false} : std::nullopt;
                  };
              }};
    const std::string id = stream_id_in(h.defer());
    const auto pipe = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(pipe, 1));
    fail_streams = true;
    const std::uint32_t run = pipe->sent_of<wire::StreamStart>()[0].first;
    pipe->push(run, wire::Row{"answer|yes"});
    pipe->push(run, wire::StreamEnd{YUZU_COLLECT_DONE});
    REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));

    SECTION("the store is back: the answer is kept across the restart") {
        fail_streams = false;
        h.restart();
        const auto read = h.result_of(id);
        CHECK(read.lines[1] == "state|complete");
        CHECK(has_line(read, "answer|yes"));
    }
    SECTION("the store is still down: the stop is not held up, and nothing was written") {
        h.restart();
        CHECK(has_line(h.result_of(id), "state|pending"));
        CHECK_FALSE(has_line(h.result_of(id), "answer|yes"));
    }
    SECTION("the timer is parked in a session listing: the stop stores the answer before it ends") {
        std::mutex mu;
        std::condition_variable cv;
        bool park = false, parked = false, release = false;
        std::atomic<int> lists{0};
        h.backend->on_list = [&] {
            ++lists;
            std::unique_lock lock(mu);
            if (!park)
                return;
            parked = true;
            cv.notify_all();
            cv.wait(lock, [&] { return release; });
        };
        fail_streams = false; // the store is back; the backoff (5 s of a clock no one moves) holds the answer
        // A second survey, for a user who is not signed in, keeps the bridge thread listing sessions.
        REQUIRE_FALSE(stream_id_in(h.defer({{"session_user", "CORP\\other"}}, "cmd-other")).empty());
        REQUIRE(yuzu::test::spin_until([&] { return lists >= 2; }, kHang)); // its own look, and the thread's
        CHECK(has_line(h.result_of(id), "state|pending")); // still held
        {
            const std::lock_guard lock(mu);
            park = true;
        }
        h.bridge->poke(); // the thread lists the sessions again and parks there
        {
            std::unique_lock lock(mu);
            REQUIRE(cv.wait_for(lock, kHang, [&] { return parked; }));
        }
        std::thread stopper([&] { h.bridge->stop(); });
        const bool stored = h.watch.until([&] {
            const auto row = h.store.get_entry("__bridge__", "stream/" + id);
            return row && *row && (*row)->find("answer|yes") != std::string::npos;
        });
        {
            const std::lock_guard lock(mu);
            release = true;
        }
        cv.notify_all();
        stopper.join();
        CHECK(stored); // written by the stop while the listing was still held
    }
}

TEST_CASE("session bridge: a survey row removed outside the bridge reads as not found",
          "[session_bridge][stream][load]") {
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    // Ids the test's counting id source (0000...0001, 0000...0002, ...) cannot reach in this process.
    const std::string gone = std::string(31, 'f') + "7", again = std::string(31, 'f') + "8",
                      replayed = std::string(31, 'f') + "9";
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  put_survey(store, gone, "cmd-gone", now - 3600, true);
                  put_survey(store, again, "cmd-again", now - 3600, true);
                  put_survey(store, replayed, "cmd-replayed", now - 3600, true);
              }};
    const auto missing = [](const std::string& id) {
        return std::vector<std::string>{"stream_id|" + id, "state|not_found"};
    };
    CHECK(h.result_of(gone).lines[1] == "state|complete"); // read from the store
    REQUIRE(h.store.del_keys("__bridge__", {"stream/" + gone, "stream/" + again,
                                            "stream/" + replayed}) == 3);

    CHECK(h.result_of(gone).lines == missing(gone)); // not "stream store unavailable"
    CHECK(h.cancel_of(gone).lines == missing(gone));
    // The command that made one can be sent again: nothing is left to answer for it.
    const auto resent = h.defer({}, "cmd-again");
    CHECK(resent.rc == 0);
    CHECK(has_line(resent, "status|pending"));
    CHECK(stream_id_in(resent) != again);
    CHECK(h.bridge->replay_rows("cmd-replayed", true).empty());
    CHECK(h.events("store_failed") == 0);
}

TEST_CASE("session bridge: a helper that ends in time is not closed", "[session_bridge][stream]") {
    Harness h;
    helper_answers(h, {"answer|yes"}, YUZU_COLLECT_DONE);
    const std::string id = stream_id_in(h.defer());
    REQUIRE(h.watch.until([&] { return h.result_of(id).lines[1] == "state|complete"; }));
    advance(kStopGrace * 3);
    h.bridge->poke();
    CHECK(h.call().rc == 0);
    CHECK(h.events("stop_ignored") == 0);
    CHECK(h.backend->starts() == 1);
}

TEST_CASE("session bridge: a survey held back for room reads pending until it has some",
          "[session_bridge][stream]") {
    yuzu::test::FakeJournalStore store;
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    std::vector<std::string> ids;
    for (int i = 0; i < 20; ++i) { // 20 pending surveys stored by an earlier run
        std::string id(30, '0');
        id += (i < 10 ? "0" : "") + std::to_string(i);
        auto rec = stream::make_record(id, "", "survey_plugin", "ask", "ask_collector", {},
                                       {{.account = "CORP\\jsmith", .user_key = kSidA}}, now - 1000 + i, 60);
        rec.expires_at = now + 3600;
        store.set("__bridge__", "stream/" + id, stream::record_to_json(rec));
        ids.push_back(id);
    }
    yuzu::MetricsRegistry metrics;
    auto backend = std::make_unique<FakeBackend>();
    backend->listing = one_user();
    SessionBridge bridge(fake_plugins(), std::move(backend), store, metrics, test_env());
    const auto result = [&bridge](const std::string& id) {
        return bridge.route({RouteKind::stream_result, survey_plugin(), "ask_result",
                             std::vector<YuzuParam>{{"stream_id", id.c_str()}}, "c"});
    };
    const auto event = [&metrics](const char* e) {
        return metrics.counter(std::string{kBridgeEventsMetric}, {{"event", e}}).value();
    };

    CHECK(event("reopen_deferred") == 4);
    CHECK(result(ids[0]).provenance != "bridge:capacity_deferred");
    CHECK(result(ids[15]).provenance != "bridge:capacity_deferred");
    for (int i = 16; i < 20; ++i) {
        const auto reply = result(ids[i]);
        CHECK(reply.lines[1] == "state|pending");
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(reply.provenance == "bridge:capacity_deferred");
    }
    // All twenty are still stored, and a new survey is refused while any waits.
    CHECK(stored_streams(store) == 20);
    std::vector<YuzuParam> params{{"answer_window_minutes", "5"}};
    const auto refused =
        bridge.route({RouteKind::session_defer, survey_plugin(), "ask", params, "cmd-new"});
    CHECK(refused.lines.front() == "status|error|too many pending surveys (limit 16)");
}

TEST_CASE("session bridge: stored surveys are read at start, and only open ones keep a body",
          "[session_bridge][stream][load]") {
    yuzu::test::FakeJournalStore store;
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    const auto put = [&](const std::string& id, bool answered) {
        auto rec = stream::make_record(id, "", "survey_plugin", "ask", "ask_collector", {},
                                       {{.account = "CORP\\jsmith", .user_key = kSidA}}, now - 100, 60);
        rec.expires_at = now + 3600;
        if (answered)
            rec.members[0].state = stream::MemberState::answered;
        store.set("__bridge__", "stream/" + id, stream::record_to_json(rec));
    };
    const std::string open_id = std::string(31, '0') + "0", closed_id = std::string(31, '0') + "1",
                      bad_id = std::string(31, '0') + "2";
    put(open_id, false);
    put(closed_id, true);
    store.set("__bridge__", "stream/" + bad_id, "{ this is not a record");

    std::atomic<int> body_reads{0};
    std::mutex reads_mu;
    std::vector<std::string> start_reads; // the stream bodies the start-up load asked for, in order
    store.on_get_entry = [&](std::string_view, std::string_view key)
        -> std::optional<yuzu::test::FakeJournalStore::ReadResult> {
        if (key.starts_with("stream/")) {
            const std::lock_guard lock(reads_mu);
            start_reads.emplace_back(key.substr(7));
        }
        return std::nullopt;
    };
    yuzu::MetricsRegistry metrics;
    auto backend = std::make_unique<FakeBackend>();
    backend->listing = SessionListing{ListingState::usable, {}};
    SessionBridge bridge(fake_plugins(), std::move(backend), store, metrics, test_env());
    const auto event = [&metrics](const char* e) {
        return metrics.counter(std::string{kBridgeEventsMetric}, {{"event", e}}).value();
    };
    const auto result = [&bridge](const std::string& id) {
        return bridge.route({RouteKind::stream_result, survey_plugin(), "ask_result",
                             std::vector<YuzuParam>{{"stream_id", id.c_str()}}, "c"});
    };
    CHECK(event("store_failed") == 1); // the one that does not parse: kept and counted
    {
        // One pass reads every record once and keeps only its index entry; the open survey's body
        // is read again after that pass, and no other body is.
        const std::lock_guard lock(reads_mu);
        CHECK(start_reads == std::vector<std::string>{open_id, closed_id, bad_id, open_id});
    }

    store.on_get_entry = [&](std::string_view, std::string_view key)
        -> std::optional<yuzu::test::FakeJournalStore::ReadResult> {
        if (key.starts_with("stream/"))
            ++body_reads;
        return std::nullopt;
    };
    CHECK(result(open_id).lines[1] == "state|pending");
    CHECK(body_reads == 0); // open: in memory
    CHECK(result(closed_id).lines[1] == "state|complete");
    CHECK(body_reads == 1); // closed: read from the store when asked
    const auto bad = result(bad_id);
    CHECK(bad.rc == 1); // kept, never opened, never answered as if it were one
    CHECK(stored_streams(store) == 3);
}

TEST_CASE("session bridge: a store that cannot be read at start fails the stream actions until it can",
          "[session_bridge][stream][load]") {
    std::atomic<bool> failing{false};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_list_keys = [&](std::string_view, std::string_view)
                      -> std::optional<yuzu::test::FakeJournalStore::ListResult> {
                      if (failing)
                          return std::unexpected(KvStoreError{"fake list failure"});
                      return std::nullopt;
                  };
              }};
    const std::string id = stream_id_in(h.defer());
    failing = true;
    h.restart(); // the load fails

    const auto unavailable = std::vector<std::string>{"status|error|stream store unavailable"};
    for (const auto& reply : {h.defer({}, "cmd-new"), h.result_of(id), h.cancel_of(id)}) {
        CHECK(reply.rc == 1);
        CHECK(reply.lines == unavailable);
        CHECK(reply.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    }
    CHECK(h.events("store_failed") >= 1);

    failing = false; // the next trigger tries again
    const auto back = h.result_of(id);
    CHECK(back.rc == 0);
    CHECK(back.lines[1] == "state|pending");
}

TEST_CASE("session bridge: a survey that ended long ago is purged, behind its clock guard",
          "[session_bridge][stream][purge]") {
    yuzu::test::FakeJournalStore store;
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    const auto put = [&](const std::string& id, std::int64_t expires_at) {
        auto rec = stream::make_record(id, "", "survey_plugin", "ask", "ask_collector", {},
                                       {{.account = "CORP\\jsmith", .user_key = kSidA}}, expires_at - 600, 10);
        rec.members[0].state = stream::MemberState::answered;
        store.set("__bridge__", "stream/" + id, stream::record_to_json(rec));
    };
    const std::string old_id(31, '1'), recent_id(31, '2');
    put(old_id + "a", now - 31 * 86400);
    put(recent_id + "b", now - 5 * 86400);
    stream::RetentionMeta meta;
    meta.present = true;
    meta.anchor_s = now - 100;
    store.set("__bridge__", "retention", stream::meta_to_json(meta));

    const auto run = [&](bool meta_write_fails) {
        store.on_set = [meta_write_fails](std::string_view, std::string_view key) -> std::optional<bool> {
            return meta_write_fails && key == "retention" ? std::optional{false} : std::nullopt;
        };
        yuzu::MetricsRegistry metrics;
        auto backend = std::make_unique<FakeBackend>();
        backend->listing = SessionListing{ListingState::usable, {}};
        SessionBridge bridge(fake_plugins(), std::move(backend), store, metrics, test_env());
    };

    SECTION("a reading that cannot be stored deletes nothing") {
        run(true);
        CHECK(stored_streams(store) == 2);
    }
    SECTION("a clean pass stores its reading first, then deletes the old one only") {
        run(false);
        CHECK(stored_streams(store) == 1);
        CHECK(store.get_entry("__bridge__", "stream/" + recent_id + "b")->has_value());
        const auto kept = stream::meta_from_json(**store.get_entry("__bridge__", "retention"));
        CHECK(kept.anchor_s == now);
        CHECK_FALSE(kept.declined);
    }
    SECTION("a clock that jumped is declined, counted, and deletes nothing") {
        meta.anchor_s = now - 3 * 86400;
        store.set("__bridge__", "retention", stream::meta_to_json(meta));
        yuzu::MetricsRegistry metrics;
        auto backend = std::make_unique<FakeBackend>();
        backend->listing = SessionListing{ListingState::usable, {}};
        SessionBridge bridge(fake_plugins(), std::move(backend), store, metrics, test_env());
        CHECK(metrics.counter(std::string{kBridgeEventsMetric}, {{"event", "purge_declined"}}).value() == 1);
        CHECK(stored_streams(store) == 2);
        CHECK(stream::meta_from_json(**store.get_entry("__bridge__", "retention")).declined);
    }
}

TEST_CASE("session bridge: a purge leaves a survey whose answer the store has not taken",
          "[session_bridge][stream][purge]") {
    std::atomic<bool> fail_streams{false};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      return fail_streams && is_stream_write(plugin, key) ? std::optional{false} : std::nullopt;
                  };
                  stream::RetentionMeta meta;
                  meta.present = true;
                  meta.anchor_s = test_wall() - 100;
                  store.set("__bridge__", "retention", stream::meta_to_json(meta));
              }};
    // Two surveys, one collector each on the session's helper.
    const std::string idle = stream_id_in(h.defer({}, "cmd-idle"));
    const auto pipe = h.backend->pipe(0);
    REQUIRE(wait_stream_starts(pipe, 1));
    const std::string held = stream_id_in(h.defer({}, "cmd-held"));
    REQUIRE(wait_stream_starts(pipe, 2));
    const auto starts = pipe->sent_of<wire::StreamStart>();
    const auto answer = [&](std::size_t n) { // the n-th collector says yes and ends
        pipe->push(starts[n].first, wire::Row{"answer|yes"});
        pipe->push(starts[n].first, wire::StreamEnd{YUZU_COLLECT_DONE});
    };
    // One survey answered and stored; the other's answer the store refuses, so it is held.
    answer(0);
    REQUIRE(yuzu::test::spin_until([&] { return state_in(h.result_of(idle)) == "complete"; }, kHang));
    fail_streams = true;
    answer(1);
    REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));

    // The clock goes past both retention dates: the first pass is held back by the guard, the second
    // (it finds the same readings) goes ahead and takes the idle survey only.
    advance(31 * 24h);
    h.bridge->poke();
    REQUIRE(yuzu::test::spin_until([&] { return h.events("purge_declined") >= 1; }, kHang));
    advance(kPurgeEvery + 1s);
    h.bridge->poke();
    REQUIRE(h.watch.until([&] { return !h.store.get_entry("__bridge__", "stream/" + idle)->has_value(); }));
    CHECK(h.store.get_entry("__bridge__", "stream/" + held)->has_value()); // still there to be written
}

TEST_CASE("session bridge: a purge of rows that are already gone clears them from memory too",
          "[session_bridge][stream][purge]") {
    yuzu::test::FakeJournalStore store;
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    const std::string first = std::string(31, '1') + "a", second = std::string(31, '2') + "b",
                      recent = std::string(31, '3') + "c";
    put_survey(store, first, "", now - 31 * 86400, true);
    put_survey(store, second, "", now - 31 * 86400, true);
    put_survey(store, recent, "", now - 5 * 86400, true);
    stream::RetentionMeta meta;
    meta.present = true;
    meta.anchor_s = now - 100;
    store.set("__bridge__", "retention", stream::meta_to_json(meta));

    struct Outcome {
        std::vector<std::string> first, second, recent;
        double store_failed{0};
        std::size_t stored{0};
    };
    // `removed` leave the store as the purge reads its clock reading: after the bridge has listed
    // its rows and before it deletes any (another tool, a restore).
    const auto run = [&](std::vector<std::string> removed) {
        store.on_get_entry = [&store, removed = std::move(removed)](std::string_view plugin,
                                                                   std::string_view key)
            -> std::optional<yuzu::test::FakeJournalStore::ReadResult> {
            if (plugin == "__bridge__" && key == "retention")
                for (const auto& id : removed)
                    (void)store.del_keys("__bridge__", {"stream/" + id});
            return std::nullopt;
        };
        yuzu::MetricsRegistry metrics;
        auto backend = std::make_unique<FakeBackend>();
        backend->listing = SessionListing{ListingState::usable, {}};
        SessionBridge bridge(fake_plugins(), std::move(backend), store, metrics, test_env());
        const auto result = [&bridge](const std::string& id) {
            return bridge.route({RouteKind::stream_result, survey_plugin(), "ask_result",
                                 std::vector<YuzuParam>{{"stream_id", id.c_str()}}, "c"})
                .lines;
        };
        return Outcome{result(first), result(second), result(recent),
                       metrics.counter(std::string{kBridgeEventsMetric}, {{"event", "store_failed"}}).value(),
                       stored_streams(store)};
    };
    const auto missing = [](const std::string& id) {
        return std::vector<std::string>{"stream_id|" + id, "state|not_found"};
    };

    SECTION("one of the two listed rows was already gone: the delete still counted, both are") {
        const auto out = run({first});
        CHECK(out.first == missing(first));
        CHECK(out.second == missing(second));
        CHECK(out.recent[1] == "state|complete");
        CHECK(out.store_failed == 0);
        CHECK(out.stored == 1);
    }
    SECTION("both rows were gone: a count of zero that the listing explains") {
        const auto out = run({first, second});
        CHECK(out.first == missing(first));
        CHECK(out.second == missing(second));
        CHECK(out.store_failed == 0);
        CHECK(out.stored == 1);
    }
    SECTION("a delete that did not happen stays a failure, and the rows stay") {
        store.on_del_keys = [](std::string_view) { return std::optional<int>{0}; };
        const auto out = run({});
        CHECK(out.first[1] == "state|complete");
        CHECK(out.second[1] == "state|complete");
        CHECK(out.store_failed == 1);
        CHECK(out.stored == 3);
    }
}

TEST_CASE("session bridge: the least that fits 500 surveys and 32 MiB, and no more",
          "[session_bridge][stream][capacity]") {
    // A real store, in memory (no disk, no clock): 500 records of about 66 KB each. Their ids start
    // with "f", which the counting test_random() never produces (its ids start with sixteen zeros):
    // a new survey must never overwrite one of these, or the store holds one record fewer than
    // the test expects, and which limit is reached depends on how many ids earlier cases took
    // (#10023).
    auto kv = KvStore::open(":memory:");
    REQUIRE(kv);
    g_clock_offset = 0;
    const std::int64_t now = test_wall();
    std::vector<std::string> ids;
    std::size_t total = 0;
    for (int i = 0; i < 500; ++i) {
        ids.push_back(std::format("f{:031x}", i + 1));
        auto rec = stream::make_record(ids.back(), "", "survey_plugin", "ask", "ask_collector", {},
                                       {{.account = "CORP\\jsmith", .user_key = kSidA}}, now - 7200, 10);
        rec.members[0].state = stream::MemberState::answered;
        for (std::size_t r = 0; r < wire::kStreamRowsPerRun; ++r) // the budget's worst case
            rec.members[0].rows.push_back(std::string(wire::kStreamRowBytesPerRun / wire::kStreamRowsPerRun, '"'));
        const auto json = stream::record_to_json(rec);
        total += json.size();
        REQUIRE(kv->set("__bridge__", "stream/" + ids.back(), json));
    }
    CHECK(total < stream::kMaxRetainedBytes);
    CHECK(total > stream::kMaxRetainedBytes - 1024 * 1024); // just under 32 MiB
    const auto listed = kv->list_keys_sized("__bridge__", "stream/");
    REQUIRE(listed);
    std::uint64_t exact = 0;
    for (const auto& k : *listed)
        exact += k.bytes;
    CHECK(exact == total);

    yuzu::MetricsRegistry metrics;
    auto make = [&](std::vector<SessionTarget> users) {
        auto backend = std::make_unique<FakeBackend>();
        backend->listing = SessionListing{ListingState::usable, std::move(users)};
        return std::make_unique<SessionBridge>(fake_plugins(), std::move(backend), *kv, metrics, test_env());
    };
    const auto result = [](SessionBridge& b, const std::string& id) {
        return b.route({RouteKind::stream_result, survey_plugin(), "ask_result",
                        std::vector<YuzuParam>{{"stream_id", id.c_str()}}, "c"});
    };
    const auto defer = [](SessionBridge& b, std::string command) {
        std::vector<YuzuParam> params{{"answer_window_minutes", "10"}};
        return b.route({RouteKind::session_defer, survey_plugin(), "ask", params, command});
    };

    auto bridge = make({{1, "CORP\\jsmith", kSidA}});
    for (const auto* id : {&ids.front(), &ids[250], &ids.back()}) { // the first, a middle, the last
        const auto reply = result(*bridge, *id);
        CHECK(reply.rc == 0);
        CHECK(reply.lines[0] == "stream_id|" + *id);
        CHECK(reply.lines[1] == "state|complete");
        CHECK(std::ranges::count(reply.lines, "status|answered") == 1);
    }
    // The 501st is refused, naming the survey limit.
    CHECK(defer(*bridge, "cmd-501").lines.front() == "status|error|survey store full (limit 500 surveys)");
    // Refused, never evicted: all 500 are still stored and the oldest still reads whole.
    const auto after_501 = kv->list_keys_sized("__bridge__", "stream/");
    REQUIRE(after_501);
    CHECK(after_501->size() == 500);
    CHECK(result(*bridge, ids.front()).lines[1] == "state|complete");
    bridge.reset();

    // Two records purged, so that 499 are stored once the survey that fits is in and the last
    // refusal can only be the byte limit. The room left is what the exact total says, and not a
    // byte more.
    REQUIRE(kv->del_keys("__bridge__", {"stream/" + ids[7], "stream/" + ids[8]}) == 2);
    const std::uint64_t after = exact - listed->at(7).bytes - listed->at(8).bytes; // sorted keys
    const std::size_t left = stream::kMaxRetainedBytes - static_cast<std::size_t>(after);
    const std::size_t members_that_fit = (left - 4096) / stream::kMemberGrowthMax;
    REQUIRE(members_that_fit >= 1);
    REQUIRE(members_that_fit + 1 <= stream::kMaxMembers);
    const auto users = [](std::size_t n) {
        std::vector<SessionTarget> out;
        for (std::size_t i = 0; i < n; ++i)
            out.push_back({static_cast<std::uint32_t>(i + 1), "CORP\\u" + std::to_string(i),
                           "S-1-5-21-1-2-3-" + std::to_string(2000 + i)});
        return out;
    };
    bridge = make(users(members_that_fit + 2)); // one more than the room allows
    const auto too_big = defer(*bridge, "cmd-big");
    CHECK(too_big.lines.front() == "status|error|survey store full (limit 32 MiB)");
    CHECK(too_big.provenance == "bridge:store_full");
    const auto after_big = kv->list_keys_sized("__bridge__", "stream/");
    REQUIRE(after_big);
    CHECK(after_big->size() == 498); // the refusal stored nothing and evicted nothing
    bridge.reset();
    bridge = make(users(members_that_fit));
    CHECK(defer(*bridge, "cmd-fits").rc == 0);
    const auto after_fits = kv->list_keys_sized("__bridge__", "stream/");
    REQUIRE(after_fits);
    CHECK(after_fits->size() == 499); // stored beside the others, overwriting none
    // And now there is no room for even one more.
    bridge.reset();
    bridge = make(users(2));
    CHECK(defer(*bridge, "cmd-last").lines.front() == "status|error|survey store full (limit 32 MiB)");
}

// ── The helper loop in the same process ──────────────────────────────────────

namespace {

/// The two ends of one in-memory pipe between a bridge and a real helper loop.
struct Duplex {
    std::mutex mu;
    std::condition_variable changed;
    std::string to_daemon, to_helper;
    bool closed{false};
    std::vector<wire::Frame> from_helper; // every frame the helper sent
    std::vector<wire::Frame> from_daemon; // every frame the daemon sent

    template <class Pred> bool wait(Pred pred) {
        std::unique_lock lock(mu);
        return changed.wait_for(lock, kHang, [&] { return pred(*this); });
    }
};

class LoopEnd final : public HelperChannel {
public:
    LoopEnd(std::shared_ptr<Duplex> d, bool daemon_side, std::optional<std::uint32_t> session)
        : d_{std::move(d)}, daemon_side_{daemon_side}, session_{session} {}
    std::optional<std::uint32_t> peer_session_id() override { return session_; }
    ChannelStatus send(std::span<const std::byte> data, SteadyTime) override {
        const auto frame = wire::decode_frame(data);
        const std::lock_guard lock(d_->mu);
        if (d_->closed || !frame)
            return ChannelStatus::closed;
        (daemon_side_ ? d_->from_daemon : d_->from_helper).push_back(*frame);
        (daemon_side_ ? d_->to_helper : d_->to_daemon)
            .append(reinterpret_cast<const char*>(data.data()), data.size());
        d_->changed.notify_all();
        return ChannelStatus::ok;
    }
    ChannelRead recv(std::span<std::byte> buffer, SteadyTime until) override {
        std::unique_lock lock(d_->mu);
        std::string& in = daemon_side_ ? d_->to_daemon : d_->to_helper;
        const auto ready = [&] { return d_->closed || !in.empty(); };
        if (until == (SteadyTime::max)())
            d_->changed.wait(lock, ready);
        else if (!d_->changed.wait_until(lock, until, ready))
            return {ChannelStatus::timeout, 0};
        if (in.empty())
            return {ChannelStatus::closed, 0};
        const std::size_t n = (std::min)(buffer.size(), in.size());
        std::memcpy(buffer.data(), in.data(), n);
        in.erase(0, n);
        return {ChannelStatus::ok, n};
    }
    void close() noexcept override {
        const std::lock_guard lock(d_->mu);
        d_->closed = true;
        d_->changed.notify_all();
    }

private:
    std::shared_ptr<Duplex> d_;
    bool daemon_side_;
    std::optional<std::uint32_t> session_;
};

/// A backend whose helpers are real helper loops, run on threads of this process.
struct LoopBackend final : SessionBackend {
    struct Helper {
        std::shared_ptr<Duplex> duplex = std::make_shared<Duplex>();
        std::unique_ptr<LoopEnd> side;
        std::future<HelperExit> done;
    };
    SessionListing listing;
    std::mutex mu;
    std::condition_variable opened;
    std::vector<std::unique_ptr<Helper>> helpers;

    ~LoopBackend() override {
        for (auto& helper : helpers) {
            {
                const std::lock_guard lock(helper->duplex->mu);
                helper->duplex->closed = true;
                helper->duplex->changed.notify_all();
            }
            auto exit = helper->done.get();
            for (auto& worker : exit.workers)
                worker.join();
        }
    }
    SessionListing list_sessions(SteadyTime) override { return listing; }
    std::expected<std::unique_ptr<HelperChannel>, StartError>
    start_helper(const SessionTarget& target, SteadyTime) override {
        auto helper = std::make_unique<Helper>();
        helper->side = std::make_unique<LoopEnd>(helper->duplex, false, std::nullopt);
        helper->done = std::async(std::launch::async,
                                  [side = helper->side.get()] { return run_session_helper(*side, HelperTimes{}); });
        auto daemon_end = std::make_unique<LoopEnd>(helper->duplex, true, target.session_id);
        const std::lock_guard lock(mu);
        helpers.push_back(std::move(helper));
        opened.notify_all();
        return daemon_end;
    }
    /// The i-th helper's pipe, waiting for the bridge thread to start it. Throws out_of_range when
    /// none was started within kHang.
    std::shared_ptr<Duplex> duplex(std::size_t i) {
        std::unique_lock lock(mu);
        opened.wait_for(lock, kHang, [&] { return helpers.size() > i; });
        return helpers.at(i)->duplex;
    }
};

} // namespace

namespace {

#ifdef _WIN32
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

std::filesystem::path fixture_path(std::string_view base_name) {
    std::filesystem::path directory;
    if (const auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        directory = std::filesystem::path{build_root} / "tests";
    else
        directory = current_executable_path().parent_path();
    const auto fixture = directory / (std::string{base_name} + kPluginExt);
    INFO("Required compiled fixture: " << fixture.string());
    REQUIRE(std::filesystem::is_regular_file(fixture));
    return std::filesystem::absolute(fixture);
}

/// The session fixture plugin as the daemon has it loaded, with the file a helper is told to load.
struct FixturePlugin {
    PluginLoader::ScanResult loaded;
    BridgePlugin plugin;
    FixturePlugin() {
        const auto path = fixture_path("session_fixture_plugin");
        const auto sha = sha256_file(path);
        loaded = PluginLoader::load_listed(std::vector<ListedPlugin>{{path, sha}});
        REQUIRE(loaded.loaded.size() == 1);
        plugin = {{path, sha}, loaded.loaded.front().descriptor()};
    }
};

std::size_t frames_with(Duplex& d, std::vector<wire::Frame> Duplex::*log, auto holds) {
    const std::lock_guard lock(d.mu);
    return static_cast<std::size_t>(std::ranges::count_if(d.*log, holds));
}

bool is_row(const wire::Frame& f, std::string_view text) {
    const auto* row = std::get_if<wire::Row>(&f.body);
    return row != nullptr && row->text == text;
}

bool is_end(const wire::Frame& f, std::int32_t rc) {
    const auto* end = std::get_if<wire::StreamEnd>(&f.body);
    return end != nullptr && end->rc == rc;
}

} // namespace

TEST_CASE("session bridge: a call and a survey round trip through the helper loop",
          "[session_bridge][roundtrip]") {
    g_clock_offset = 0;
    FixturePlugin fx;
    yuzu::test::FakeJournalStore store;
    yuzu::MetricsRegistry metrics;
    WriteWatch watch;
    watch.attach(store);
    store.set("session_fixture", "fixture_pref", "one");
    auto backend = std::make_unique<LoopBackend>();
    backend->listing = one_user();
    SessionBridge bridge({fx.plugin}, std::move(backend), store, metrics, test_env());
    const auto route = [&](RouteKind kind, const char* action, std::vector<YuzuParam> params,
                           const char* command) {
        return bridge.route({kind, fx.plugin.descriptor, action, params, command});
    };

    // Daemon mode and helper mode side by side: a call reaches the user's session and answers.
    const auto call = route(RouteKind::session_call, "ask", {{"mode", "pref"}}, "cmd-call");
    CHECK(call.rc == 0);
    CHECK(call.lines ==
          std::vector<std::string>{"user|CORP\\jsmith", "session|1", "echo|ask", "pref|one"});

    // A survey: the collector reads its snapshot, answers, and the rows are stored.
    const auto first = route(RouteKind::session_defer, "ask",
                             {{"answer_window_minutes", "10"}, {"mode", "answer"}}, "cmd-s1");
    REQUIRE(first.rc == 0);
    const std::string id = stream_id_in(first);
    const auto read_by_id = [&](const std::string& what) {
        return route(RouteKind::stream_result, "ask_result", {{"stream_id", what.c_str()}}, "c");
    };
    REQUIRE(watch.until([&] { return state_in(read_by_id(id)) == "complete"; }));
    const auto done = read_by_id(id);
    CHECK(has_line(done, "user|CORP\\jsmith"));
    CHECK(has_line(done, "status|answered"));
    CHECK(has_line(done, "answer|yes"));
    const auto by_command =
        route(RouteKind::stream_result, "ask_result", {{"survey_command_id", "cmd-s1"}}, "c");
    CHECK(by_command.lines == done.lines);

    const auto second = route(RouteKind::session_defer, "ask",
                              {{"answer_window_minutes", "10"}, {"mode", "pref"}}, "cmd-s2");
    const std::string id2 = stream_id_in(second);
    REQUIRE(watch.until([&] { return state_in(read_by_id(id2)) == "complete"; }));
    CHECK(has_line(read_by_id(id2), "pref|one")); // the daemon's value, read when the form was started
}

TEST_CASE("session bridge: a cancel reaches a live collector, whose callback fires",
          "[session_bridge][roundtrip]") {
    g_clock_offset = 0;
    FixturePlugin fx;
    yuzu::test::FakeJournalStore store;
    yuzu::MetricsRegistry metrics;
    std::atomic<bool> fail_streams{false};
    store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
        return fail_streams && is_stream_write(plugin, key) ? std::optional{false} : std::nullopt;
    };
    auto backend = std::make_unique<LoopBackend>();
    backend->listing = one_user();
    auto* loop = backend.get();
    SessionBridge bridge({fx.plugin}, std::move(backend), store, metrics, test_env());
    const auto defer = [&](const char* command) {
        std::vector<YuzuParam> params{{"answer_window_minutes", "10"}, {"mode", "cancel"}};
        return bridge.route({RouteKind::session_defer, fx.plugin.descriptor, "ask", params, command});
    };
    const auto cancel = [&](const std::string& id) {
        std::vector<YuzuParam> params{{"stream_id", id.c_str()}};
        return bridge.route({RouteKind::stream_cancel, fx.plugin.descriptor, "ask_cancel", params, "c"});
    };
    const auto result = [&](const std::string& id) {
        std::vector<YuzuParam> params{{"stream_id", id.c_str()}};
        return bridge.route({RouteKind::stream_result, fx.plugin.descriptor, "ask_result", params, "c"});
    };
    const auto cancels = [&](Duplex& d) {
        return frames_with(d, &Duplex::from_daemon,
                           [](const wire::Frame& f) { return std::holds_alternative<wire::Cancel>(f.body); });
    };

    const std::string id = stream_id_in(defer("cmd-1"));
    REQUIRE_FALSE(id.empty());
    // The collector says it is ready after it registered its callback.
    // The helper is started by the bridge thread, once the survey has been stored.
    const auto duplex = loop->duplex(0);
    REQUIRE(duplex->wait([](Duplex& d) {
        return std::ranges::any_of(d.from_helper, [](const auto& f) { return is_row(f, "ready|1"); });
    }));

    SECTION("a cancel that cannot be stored sends nothing, and the collector goes on") {
        fail_streams = true;
        const auto failed = cancel(id);
        CHECK(failed.rc == 1);
        CHECK(failed.lines == std::vector<std::string>{"status|error|stream store unavailable"});
        CHECK(cancels(*duplex) == 0);
        CHECK(result(id).lines[1] == "state|pending");
        fail_streams = false;
        CHECK(cancel(id).lines[1] == "state|cancelled");
        CHECK(cancels(*duplex) == 1);
    }
    SECTION("a cancel that is stored closes the form: the callback fires and the collector ends") {
        const auto reply = cancel(id);
        CHECK(reply.lines ==
              std::vector<std::string>{"stream_id|" + id, "state|cancelled", "cancelled_members|1"});
        REQUIRE(duplex->wait([](Duplex& d) {
            return std::ranges::any_of(d.from_helper, [](const auto& f) { return is_end(f, YUZU_COLLECT_RETRY); });
        }));
        CHECK(cancels(*duplex) == 1);
        const auto read = result(id);
        CHECK(read.lines[1] == "state|cancelled");
        CHECK(has_line(read, "status|cancelled"));
        // A second cancel finds nothing pending.
        CHECK(cancel(id).lines.back() == "cancelled_members|0");
        CHECK(cancels(*duplex) == 1);
    }
}

TEST_CASE("session bridge: the daemon never runs a session action itself",
          "[session_bridge][dispatch]") {
    set_session_router(nullptr);
    g_executed = 0;
    LocalDispatcher dispatcher;
    const auto without = dispatcher.run(fake_plugin(), "ask");
    CHECK(without.rc == 1);
    CHECK(without.captured == "status|not_reachable");
    CHECK(without.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(without.result_provenance == "bridge:no_backend");

    const std::vector<YuzuParam> window{{"answer_window_minutes", "5"}};
    const auto refused = dispatcher.run(fake_plugin(), "ask", window);
    CHECK(refused.rc == 1);
    CHECK(refused.result_provenance == "bridge:bad_request");
    CHECK(g_executed == 0);

    CHECK(dispatcher.run(fake_plugin(), "local").captured == "in_process|yes");
    CHECK(g_executed == 1);

    Harness h;
    set_session_router(h.bridge.get());
    const auto routed = dispatcher.run(fake_plugin(), "ask");
    CHECK(routed.rc == 0);
    CHECK(routed.captured == "user|CORP\\jsmith\nsession|1\nresponse|ok");
    CHECK(routed.result_status == YUZU_RESULT_STATUS_OK);
    CHECK(routed.result_completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(routed.result_provenance == "fake:ok");
    CHECK(g_executed == 1);
    h.bridge.reset(); // the router never outlives its bridge
    CHECK(session_router() == nullptr);
}


// ── Standing collectors: the switch ──────────────────────────────────────────

namespace {
constexpr const char* kTickKey = "standing/survey_plugin.tick";
} // namespace

TEST_CASE("standing: switch on writes the key; on twice is unchanged", "[session_bridge][standing]") {
    Harness h;
    CHECK_FALSE(h.stored(kTickKey));
    const auto first = h.tick_on();
    CHECK(first.rc == 0);
    CHECK(first.status == YUZU_RESULT_STATUS_OK);
    CHECK(first.lines == std::vector<std::string>{"state|on|1800000000", "status|changed"});
    const auto stored = h.stored(kTickKey);
    REQUIRE(stored);
    CHECK(standing::wanted_from_json(*stored)->since == 1'800'000'000);
    advance(60s);
    const auto again = h.tick_on();
    CHECK(again.lines == std::vector<std::string>{"state|on|1800000000", "status|unchanged"});
    CHECK(h.stored(kTickKey) == stored);
}

TEST_CASE("standing: the switch is stored before the first helper is asked for", "[session_bridge][standing]") {
    Harness h;
    std::atomic<int> keyed{-1}; // 1: the key was in the store when the first helper was asked for
    h.backend->on_start = [&](const SessionTarget&) {
        int first = -1;
        keyed.compare_exchange_strong(first, h.stored(kTickKey).has_value() ? 1 : 0);
    };
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    CHECK(keyed == 1);
}

TEST_CASE("standing: switch off deletes the key; off twice is unchanged", "[session_bridge][standing]") {
    Harness h;
    const auto never = h.tick_off();
    CHECK(never.lines == std::vector<std::string>{"state|off|0", "status|unchanged"});
    REQUIRE(h.tick_on().rc == 0);
    const auto off = h.tick_off();
    CHECK(off.rc == 0);
    CHECK(off.lines == std::vector<std::string>{"state|off|0", "status|changed"});
    CHECK_FALSE(h.stored(kTickKey));
    CHECK(h.tick_off().lines == std::vector<std::string>{"state|off|0", "status|unchanged"});
}

TEST_CASE("standing: a bad state parameter is error|bad_param|state and changes nothing",
          "[session_bridge][standing]") {
    Harness h;
    for (auto params : {std::vector<YuzuParam>{}, std::vector<YuzuParam>{{"state", "maybe"}},
                        std::vector<YuzuParam>{{"state", "on"}, {"x", "1"}}}) {
        const auto reply = h.tick_switch(params);
        CHECK(reply.rc == 1);
        CHECK(reply.lines == std::vector<std::string>{"error|bad_param|state"});
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK_FALSE(h.stored(kTickKey));
    }
}

TEST_CASE("standing: a fifth standing collector is refused", "[session_bridge][standing]") {
    Harness h{one_user(), {}, [](yuzu::test::FakeJournalStore& store) {
                  for (const char* name : {"a.one", "a.two", "a.three", "a.four"})
                      REQUIRE(store.set(std::string{kBridgeKvNamespace},
                                        std::string{"standing/"} + name,
                                        standing::wanted_to_json({1'700'000'000})));
              }};
    const auto refused = h.tick_on();
    CHECK(refused.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(refused.rc == 1);
    CHECK(h.events("admission_refused") == 1);
    CHECK_FALSE(h.stored(kTickKey));
}

TEST_CASE("standing: a store failure on the switch changes nothing", "[session_bridge][standing]") {
    Harness h;
    h.store.on_set = [](std::string_view, std::string_view key) -> std::optional<bool> {
        return key == kTickKey ? std::optional<bool>{false} : std::nullopt;
    };
    const auto failed = h.tick_on();
    CHECK(failed.rc == 1);
    CHECK(failed.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK_FALSE(h.stored(kTickKey));
    CHECK(h.events("store_failed") >= 1);
    h.store.on_set = nullptr;
    CHECK(h.tick_on().lines.back() == "status|changed"); // the failure left no half-state

    // A delete the store refuses leaves the switch on.
    h.store.on_del_keys = [](std::string_view) -> std::optional<int> { return 0; };
    const auto stuck = h.tick_off();
    CHECK(stuck.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(h.stored(kTickKey));
    h.store.on_del_keys = nullptr;
    CHECK(h.tick_off().lines.back() == "status|changed");
}

TEST_CASE("standing: a restart of the bridge on the same store resumes the switch",
          "[session_bridge][standing]") {
    Harness h;
    REQUIRE(h.tick_on().rc == 0);
    h.restart();
    const auto again = h.tick_on();
    CHECK(again.lines == std::vector<std::string>{"state|on|1800000000", "status|unchanged"});
    h.restart();
    REQUIRE(h.tick_off().lines.back() == "status|changed");
    h.restart();
    CHECK(h.tick_off().lines.back() == "status|unchanged");
}

TEST_CASE("standing: an unreadable stored switch is kept and counted, and the collector is off",
          "[session_bridge][standing]") {
    Harness h{one_user(), {}, [](yuzu::test::FakeJournalStore& store) {
                  REQUIRE(store.set(std::string{kBridgeKvNamespace}, kTickKey, "garbage"));
              }};
    CHECK(h.events("store_failed") >= 1);
    CHECK(h.stored(kTickKey) == std::optional<std::string>{"garbage"});
    CHECK(h.tick_off().lines.back() == "status|unchanged"); // off, and left as it was
    CHECK(h.tick_on().lines.back() == "status|changed");    // a fresh switch replaces it
}

TEST_CASE("standing: a survey collector's cancel action is not the switch", "[session_bridge][standing]") {
    Harness h;
    const auto reply = h.cancel({{"state", "on"}});
    CHECK(reply.rc == 1);
    CHECK(reply.lines == std::vector<std::string>{"status|error|give stream_id or survey_command_id"});
    CHECK_FALSE(h.stored(kTickKey));
}

// ── Standing collectors: looking at the sessions with no survey open ─────────

TEST_CASE("standing: switching on lists the sessions at once, although a listing already happened",
          "[session_bridge][standing]") {
    Harness h;
    std::atomic<int> lists{0};
    h.backend->on_list = [&] { ++lists; };
    h.bridge->poke(); // nothing is on: nothing is looked at
    CHECK(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 1; }, kHang));
    const int first = lists;
    // Off, then on again with the clock hardly moved: the switch asks for a new look.
    REQUIRE(h.tick_off().rc == 0);
    advance(10s);
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return lists > first; }, kHang));
}

TEST_CASE("standing: enabled before anybody signs in, then a poke looks again",
          "[session_bridge][standing]") {
    Harness h{SessionListing{ListingState::usable, {}}};
    std::atomic<int> lists{0};
    h.backend->on_list = [&] { ++lists; };
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 1; }, kHang));
    const int before = lists;
    h.bridge->poke(); // a session change: the macOS console watch, the Windows session notification
    REQUIRE(yuzu::test::spin_until([&] { return lists > before; }, kHang));
}

TEST_CASE("standing: a listing that fails is tried again at the next poke", "[session_bridge][standing]") {
    Harness h{SessionListing{ListingState::unavailable, {}}};
    std::atomic<int> lists{0};
    h.backend->on_list = [&] { ++lists; };
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return lists >= 1; }, kHang));
    h.backend->listing = {ListingState::usable, {{1, "CORP\\jsmith", kSidA}}};
    const int failed = lists;
    h.bridge->poke();
    REQUIRE(yuzu::test::spin_until([&] { return lists > failed; }, kHang));
}

// ── Standing collectors: starting a slice ────────────────────────────────────

namespace {

std::size_t stream_starts_sent(FakeBackend& backend) {
    const std::lock_guard lock(backend.mu);
    std::size_t n = 0;
    for (const auto& pipe : backend.pipes)
        n += count_sent(pipe, [](const auto& f) { return std::holds_alternative<wire::StreamStart>(f.body); });
    return n;
}

bool is_usage_write(std::string_view plugin, std::string_view key) {
    return plugin == "__bridge__" && key.starts_with("usage/");
}

std::string tick_day_key(const char* user_key, const char* day = "20270115") {
    return standing::usage_key("survey_plugin.tick", day, user_key);
}

std::optional<standing::DayRecord> stored_day(Harness& h, const std::string& key) {
    const auto text = h.stored(key);
    return text ? standing::day_record_from_json(*text) : std::nullopt;
}

} // namespace

TEST_CASE("standing: a slice is marked in its day record before it is sent, one per session",
          "[session_bridge][standing]") {
    struct Seen {
        std::mutex mu;
        FakeBackend* backend{nullptr};
        std::vector<std::size_t> sent_at_marker; // StreamStart frames out when each marker landed
    } seen;
    Harness h{two_users(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      if (is_usage_write(plugin, key) && seen.backend != nullptr) {
                          const std::size_t sent = stream_starts_sent(*seen.backend);
                          const std::lock_guard lock(seen.mu);
                          seen.sent_at_marker.push_back(sent);
                      }
                      return std::nullopt;
                  };
              }};
    seen.backend = h.backend;
    REQUIRE(h.tick_on().rc == 0);
    for (std::size_t i = 0; i < 2; ++i)
        REQUIRE(wait_stream_starts(h.backend->pipe(i), 1));

    {
        const std::lock_guard lock(seen.mu);
        CHECK(seen.sent_at_marker == std::vector<std::size_t>{0, 1}); // each marker before its own start
    }
    for (std::size_t i = 0; i < 2; ++i) {
        const auto starts = h.backend->pipe(i)->sent_of<wire::StreamStart>();
        REQUIRE(starts.size() == 1);
        CHECK(starts[0].second.plugin == "survey_plugin");
        CHECK(starts[0].second.collector == "tick");
        CHECK(starts[0].second.expires_at == 1'800'000'300); // the slice's own length
    }
    const auto a = stored_day(h, tick_day_key(kSidA));
    const auto b = stored_day(h, tick_day_key(kSidB));
    REQUIRE(a);
    REQUIRE(b);
    CHECK(a->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'000}});
    CHECK(b->open == std::map<std::uint32_t, std::int64_t>{{2, 1'800'000'000}});
    CHECK(a->gaps.empty()); // a session seen for the first time owes nothing before it
}

TEST_CASE("standing: a marker the store refuses sends nothing; the start is tried again on the backoff",
          "[session_bridge][standing]") {
    std::atomic<bool> refuse{true};
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  store.on_set = [&](std::string_view plugin, std::string_view key) -> std::optional<bool> {
                      return is_usage_write(plugin, key) && refuse ? std::optional<bool>{false}
                                                                   : std::nullopt;
                  };
              }};
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return h.events("store_failed") >= 1; }, kHang));
    CHECK(h.backend->starts() == 0); // no helper, no frame
    CHECK_FALSE(h.stored(tick_day_key(kSidA)));

    refuse = false;
    advance(5s);
    h.bridge->poke();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    const auto rec = stored_day(h, tick_day_key(kSidA));
    REQUIRE(rec);
    CHECK(rec->open.size() == 1);
    CHECK(rec->gaps.at("not_collected") == 5000); // the wait is a gap, not a hole
}

TEST_CASE("standing: a start that fails five times and then works records the whole wait as not_collected",
          "[session_bridge][standing]") {
    Harness h;
    h.backend->start_error = "no helper";
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    // The failures wait 5, 15, 45, 135 and 300 s; the gap grows by each wait as the next start begins.
    const std::int64_t waits[] = {5, 15, 45, 135};
    std::uint64_t gap_ms = 0;
    const auto settled = [&](std::uint64_t expect_ms) {
        return h.watch.until([&] {
            const auto rec = stored_day(h, key);
            return rec && rec->open.empty() &&
                   (expect_ms == 0 ? rec->gaps.empty() : rec->gaps.contains("not_collected") &&
                                                             rec->gaps.at("not_collected") == expect_ms);
        });
    };
    REQUIRE(settled(0)); // the first failure: the marker is taken back and nothing is owed yet
    for (const std::int64_t wait : waits) {
        gap_ms += static_cast<std::uint64_t>(wait) * 1000;
        advance(std::chrono::seconds{wait});
        h.bridge->poke();
        REQUIRE(settled(gap_ms));
    }
    CHECK(h.backend->starts() == 5);
    CHECK(stream_starts_sent(*h.backend) == 0); // never reached a helper

    h.backend->start_error.reset();
    advance(300s);
    h.bridge->poke();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    CHECK(rec->gaps.at("not_collected") == 500'000); // 5 + 15 + 45 + 135 + 300 s
    CHECK(rec->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'500}});
}

TEST_CASE("standing: the 33rd user of a day is refused and the other 32 are untouched",
          "[session_bridge][standing]") {
    std::vector<std::pair<std::string, std::string>> others;
    for (int i = 0; i < 32; ++i)
        others.emplace_back(tick_day_key(("S-1-5-21-9-9-9-" + std::to_string(2000 + i)).c_str()),
                            standing::day_record_to_json({{{"x|y", 7}}, {}, {}}));
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  for (const auto& [key, body] : others)
                      REQUIRE(store.set(std::string{kBridgeKvNamespace}, key, body));
              }};
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return h.events("admission_refused") >= 1; }, kHang));
    CHECK(h.backend->starts() == 0);
    CHECK_FALSE(h.stored(tick_day_key(kSidA)));
    for (const auto& [key, body] : others)
        CHECK(h.stored(key) == std::optional<std::string>{body});
    // The next day is a new count: the user is admitted there.
    advance(std::chrono::hours{16});
    h.bridge->poke();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    CHECK(h.stored(tick_day_key(kSidA, "20270116")));
}

// ── Standing collectors: rows and the fold at DONE ───────────────────────────

namespace {

/// The run id of the n-th StreamStart a pipe was sent (0-based), once it has been.
std::uint32_t run_of(const std::shared_ptr<Pipe>& pipe, std::size_t n) {
    REQUIRE(wait_stream_starts(pipe, n + 1));
    return pipe->sent_of<wire::StreamStart>()[n].first;
}

/// A helper's slice: its row frames and then its end.
void send_slice(const std::shared_ptr<Pipe>& pipe, std::uint32_t run, const std::vector<std::string>& rows,
                std::int32_t rc = YUZU_COLLECT_DONE) {
    for (const auto& row : rows)
        pipe->push(run, wire::Row{row});
    pipe->push(run, wire::StreamEnd{rc});
}

bool wait_cancel(const std::shared_ptr<Pipe>& pipe, std::uint32_t run) {
    return pipe->wait([run](Pipe& p) {
        return std::ranges::any_of(p.sent, [run](const auto& f) {
            return f.id == run && std::holds_alternative<wire::Cancel>(f.body);
        });
    });
}

} // namespace

TEST_CASE("standing: a slice folds at DONE, its marker goes, and the next slice starts at once",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    advance(300s); // the collector covers its slice, then returns
    send_slice(pipe, first, {"foreground|notepad.exe|250000", "foreground|calc.exe|50000"});
    const auto second = run_of(pipe, 1);
    CHECK(second != first);
    // The rows are in, the first marker is gone and the second slice is marked: one write each.
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'300}};
    }));
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    CHECK(rec->ms == std::map<std::string, std::uint64_t>{{"foreground|calc.exe", 50000},
                                                          {"foreground|notepad.exe", 250000}});
    CHECK(rec->gaps.empty());

    // The second slice adds to the first's rows.
    advance(300s);
    send_slice(pipe, second, {"foreground|notepad.exe|300000"});
    REQUIRE(h.watch.until([&] {
        const auto again = stored_day(h, key);
        return again && again->ms.contains("foreground|notepad.exe") &&
               again->ms.at("foreground|notepad.exe") == 550000 &&
               again->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'600}};
    }));
    CHECK(stored_day(h, key)->gaps.empty()); // slices that follow each other leave no gap
}

TEST_CASE("standing: the sessions are listed again every kRelistSeconds while on, with every run live",
          "[session_bridge][standing]") {
    ListGate listing; // before the harness: the bridge thread calls it until the harness is gone
    Harness h;
    listing.attach(h);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    const int listed = listing.lists;
    // A slice's end wakes the thread without asking for a new look (a poke asks for one). Its next
    // slice starts in the pass that decides about the listing, so that start is the barrier.
    advance(299s);
    send_slice(pipe, first, {"foreground|notepad.exe|299000"});
    const auto second = run_of(pipe, 1);
    CHECK(listing.lists == listed); // the last listing is 299 s old
    advance(300s);
    send_slice(pipe, second, {"foreground|notepad.exe|1000"});
    (void)run_of(pipe, 2);
    CHECK(listing.lists == listed + 1); // the last listing is 599 s old: one look, then the next slice
}

TEST_CASE("standing: a listing that fails keeps the live run and the session it is on",
          "[session_bridge][standing]") {
    ListGate listing;
    Harness h;
    listing.attach(h);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    (void)run_of(pipe, 0);
    h.backend->listing = {ListingState::unavailable, {}};
    listing.run_one_pass_then_hold(h, 5s); // the first pass lists and fails; the second is held
    const auto reply = h.tick_result();
    CHECK(has_line(reply, "listing|unavailable"));
    CHECK(has_line(reply, "session|1|collecting"));
    CHECK(count_sent(pipe, [](const auto& f) { return std::holds_alternative<wire::Cancel>(f.body); }) == 0);
    CHECK(stream_starts_sent(*h.backend) == 1);
    h.backend->listing = one_user(); // the held listing answers with this one
    listing.release();
}

TEST_CASE("standing: switching off ends the listing of the sessions, however long since the last",
          "[session_bridge][standing]") {
    ListGate listing;
    Harness h;
    listing.attach(h);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    const int listed = listing.lists;
    advance(std::chrono::seconds{stream::kRelistSeconds + 1}); // a listing is due
    REQUIRE(h.tick_off().rc == 0);
    REQUIRE(wait_cancel(pipe, run)); // sent in the pass after it has decided about the listing
    CHECK(listing.lists == listed);
}

TEST_CASE("standing: two sessions fold under their own user keys and never cross",
          "[session_bridge][standing]") {
    Harness h{two_users()};
    REQUIRE(h.tick_on().rc == 0);
    const auto a = h.backend->pipe(0);
    const auto b = h.backend->pipe(1);
    const auto run_a = run_of(a, 0);
    const auto run_b = run_of(b, 0);
    advance(300s);
    send_slice(a, run_a, {"foreground|a.exe|1000"});
    send_slice(b, run_b, {"foreground|b.exe|2000"});
    REQUIRE(h.watch.until([&] {
        const auto ra = stored_day(h, tick_day_key(kSidA));
        const auto rb = stored_day(h, tick_day_key(kSidB));
        return ra && rb && !ra->ms.empty() && !rb->ms.empty();
    }));
    CHECK(stored_day(h, tick_day_key(kSidA))->ms ==
          std::map<std::string, std::uint64_t>{{"foreground|a.exe", 1000}});
    CHECK(stored_day(h, tick_day_key(kSidB))->ms ==
          std::map<std::string, std::uint64_t>{{"foreground|b.exe", 2000}});
}

TEST_CASE("standing: a slice with a bad row is refused whole and its time becomes gap slice_refused",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    std::vector<std::string> bad;
    SECTION("a forged reserved key") {
        bad = {"foreground|good.exe|1000", "state|x|1"};
    }
    SECTION("an embedded newline, although the rows around it are valid") {
        bad = {"foreground|a.exe|100", "foreground|b.exe|100\nforeground|c.exe|100",
               "foreground|d.exe|100"};
    }
    SECTION("a total over the slice's ceiling") {
        bad = {"foreground|a.exe|200000", "foreground|b.exe|200000"};
    }
    SECTION("a row the grammar does not take") {
        bad = {"foreground|a.exe|many"};
    }
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    advance(300s);
    send_slice(pipe, run, bad);
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->gaps.contains("slice_refused");
    }));
    const auto rec = stored_day(h, key);
    CHECK(rec->ms.empty()); // not one row of a refused slice is kept
    CHECK(rec->gaps.at("slice_refused") == 300'000);
    CHECK(h.events("row_dropped") >= 1);
}

TEST_CASE("standing: a slice that starts a second before midnight folds into its own day",
          "[session_bridge][standing]") {
    Harness h;
    std::atomic<int> lists{0};
    h.backend->on_list = [&] { ++lists; };
    advance(std::chrono::seconds{57599}); // 23:59:59 UTC
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    CHECK(pipe->sent_of<wire::StreamStart>()[0].second.expires_at == 1'800'057'600); // a one-second slice
    const int listed = lists;
    advance(1s);
    send_slice(pipe, first, {"foreground|late.exe|1000"});
    const auto second = run_of(pipe, 1);
    CHECK(second != first);
    CHECK(lists == listed); // the next slice came from the kept targets: no listing in between
    REQUIRE(h.watch.until([&] {
        const auto next_day = stored_day(h, tick_day_key(kSidA, "20270116"));
        return next_day && next_day->open.size() == 1;
    }));
    const auto old_day = stored_day(h, tick_day_key(kSidA, "20270115"));
    REQUIRE(old_day);
    CHECK(old_day->ms == std::map<std::string, std::uint64_t>{{"foreground|late.exe", 1000}});
    CHECK(old_day->open.empty());
    CHECK(stored_day(h, tick_day_key(kSidA, "20270116"))->ms.empty());
}

TEST_CASE("standing: at the 16 MiB edge the slice that does not fit is refused, nothing is evicted",
          "[session_bridge][standing]") {
    // 62 rows with the longest subjects the slice grammar takes: a fold that grows its record a lot.
    std::vector<std::string> rows;
    standing::DayRecord full;
    for (int i = 0; i < 62; ++i) {
        std::string subject(120, 'a');
        subject += std::to_string(1000 + i);
        rows.push_back("foreground|" + subject + "|1000");
        full.ms["foreground|" + subject] = 1000;
    }
    const std::uint64_t marker =
        standing::day_record_to_json({{}, {}, {{1, 1'800'000'000}}}).size();
    const std::uint64_t growth = standing::day_record_to_json(full).size() - marker;
    // Room for the two markers and one and a half folds, not two.
    const std::uint64_t seeded =
        standing::kMaxUsageBytes - 2 * marker - growth - growth / 2;
    std::vector<std::pair<std::string, std::string>> seed;
    for (std::uint64_t left = seeded, i = 0; left != 0; ++i) {
        const std::uint64_t size = (std::min)(left, std::uint64_t{90'000});
        seed.emplace_back(tick_day_key(("S-1-5-21-9-9-9-" + std::to_string(3000 + i)).c_str(),
                                       i % 2 == 0 ? "20270101" : "20270102"),
                          std::string(static_cast<std::size_t>(size), 'x'));
        left -= size;
    }
    Harness h{two_users(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  for (const auto& [key, body] : seed)
                      REQUIRE(store.set(std::string{kBridgeKvNamespace}, key, body));
              }};
    REQUIRE(h.tick_on().rc == 0);
    const auto a = h.backend->pipe(0);
    const auto b = h.backend->pipe(1);
    const auto run_a = run_of(a, 0);
    const auto run_b = run_of(b, 0);
    advance(300s);
    send_slice(a, run_a, rows);
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, tick_day_key(kSidA));
        return rec && rec->ms.size() == 62 && rec->open.size() == 1; // folded, and the next marked
    }));
    send_slice(b, run_b, rows);
    REQUIRE(yuzu::test::spin_until([&] { return h.events("admission_refused") >= 1; }, kHang));

    const auto refused = stored_day(h, tick_day_key(kSidB));
    REQUIRE(refused);
    CHECK(refused->ms.empty());                                   // the fold was not admitted
    CHECK(refused->open == std::map<std::uint32_t, std::int64_t>{{2, 1'800'000'000}}); // marker kept
    std::uint64_t total = 0;
    const auto keys = h.store.list_keys_sized("__bridge__", "usage/");
    REQUIRE(keys);
    for (const auto& k : *keys)
        total += k.bytes;
    CHECK(total <= standing::kMaxUsageBytes);
    for (const auto& [key, body] : seed)
        CHECK(h.stored(key) == std::optional<std::string>{body}); // nothing was evicted
}

// ── Standing collectors: a fold the store did not take ───────────────────────

namespace {
/// Refuses the day-record writes a test says to: the next `failures`, or all of them.
struct UsageWrites {
    std::atomic<int> failures{0};
    std::atomic<bool> always{false};
    std::atomic<int> failed{0};
    void attach(yuzu::test::FakeJournalStore& store) {
        store.on_set = [this](std::string_view plugin, std::string_view key) -> std::optional<bool> {
            if (!is_usage_write(plugin, key))
                return std::nullopt;
            if (always || failures.load() > 0) {
                if (!always)
                    --failures;
                ++failed;
                return false;
            }
            return std::nullopt;
        };
    }
};
} // namespace

TEST_CASE("standing: a fold the store refuses is held, tried again on the backoff, and stored once",
          "[session_bridge][standing]") {
    UsageWrites writes;
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) { writes.attach(store); }};
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    writes.failures = 2;
    advance(300s);
    send_slice(pipe, first, {"foreground|notepad.exe|300000"});
    REQUIRE(yuzu::test::spin_until([&] { return writes.failed >= 1; }, kHang));
    advance(5s); // the first retry: refused again
    h.bridge->poke();
    REQUIRE(yuzu::test::spin_until([&] { return writes.failed >= 2; }, kHang));
    CHECK(stream_starts_sent(*h.backend) == 1); // no second slice while the first is held
    CHECK(stored_day(h, key)->ms.empty());

    advance(15s); // the second retry lands
    h.bridge->poke();
    REQUIRE(wait_stream_starts(pipe, 2));
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->ms.size() == 1 && rec->open.size() == 1;
    }));
    const auto rec = stored_day(h, key);
    CHECK(rec->ms == std::map<std::string, std::uint64_t>{{"foreground|notepad.exe", 300000}}); // once
    CHECK(rec->gaps.at("not_collected") == 20'000); // from the slice's end to the next start
}

TEST_CASE("standing: stop() tries a held fold once more", "[session_bridge][standing]") {
    UsageWrites writes;
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) { writes.attach(store); }};
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    writes.always = true;
    advance(300s);
    send_slice(pipe, first, {"foreground|notepad.exe|250000"});
    REQUIRE(yuzu::test::spin_until([&] { return writes.failed >= 1; }, kHang));
    writes.always = false; // the store is back by the time the bridge stops
    h.bridge.reset();
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    CHECK(rec->ms == std::map<std::string, std::uint64_t>{{"foreground|notepad.exe", 250000}});
    CHECK(rec->open.empty());
}

TEST_CASE("standing: a fold still held when the bridge goes leaves its marker, read as lost by the next bridge",
          "[session_bridge][standing]") {
    UsageWrites writes;
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) { writes.attach(store); }};
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    writes.always = true;
    advance(300s);
    send_slice(pipe, first, {"foreground|notepad.exe|250000"});
    REQUIRE(yuzu::test::spin_until([&] { return writes.failed >= 1; }, kHang));
    h.bridge.reset(); // the stop's last try fails too
    const auto left = stored_day(h, key);
    REQUIRE(left);
    CHECK(left->ms.empty());
    CHECK(left->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'000}});

    writes.always = false;
    h.restart();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    const auto next = stored_day(h, key);
    REQUIRE(next);
    CHECK(next->gaps.at("slice_lost") == 300'000); // the slice nobody settled, in full
    CHECK(next->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'300}});
}

// ── Standing collectors: stopping a slice ────────────────────────────────────

TEST_CASE("standing: off before the start is sent takes the marker back and sends nothing",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    std::atomic<bool> switched{false};
    h.backend->on_start = [&](const SessionTarget&) { // between the marker and the registration
        if (!switched.exchange(true))
            REQUIRE(h.tick_off().rc == 0);
    };
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return switched && rec && rec->open.empty();
    }));
    CHECK(stream_starts_sent(*h.backend) == 0);
}

TEST_CASE("standing: off while the start is being sent cancels the run it started",
          "[session_bridge][standing]") {
    Harness h;
    std::atomic<bool> switched{false};
    h.backend->setup = [&](Pipe& p, std::size_t) {
        p.helper = [&](Pipe& pipe, const wire::Frame& frame) {
            answer_ok(pipe, frame);
            if (std::holds_alternative<wire::StreamStart>(frame.body) && !switched.exchange(true))
                REQUIRE(h.tick_off().rc == 0); // after the registration, while the frame is out
        };
    };
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    CHECK(wait_cancel(pipe, run_of(pipe, 0)));
}

TEST_CASE("standing: a slice that does not return is told to stop although the wall clock stepped back",
          "[session_bridge][standing]") {
    g_wall_back = 0;
    Harness h;
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    g_wall_back = 100'000; // a backward step: the wall deadline is far ahead
    advance(1000s);        // the monotonic clock is past the slice and its grace
    h.bridge->poke();
    CHECK(wait_cancel(pipe, run));
    g_wall_back = 0;
}

TEST_CASE("standing: off mid-slice cancels it; its time becomes gap slice_lost and no later gap follows",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    advance(100s);
    REQUIRE(h.tick_off().rc == 0);
    REQUIRE(wait_cancel(pipe, run));
    // The collector answers the cancel with what it has: a stopped slice is a gap, never rows.
    send_slice(pipe, run, {"foreground|notepad.exe|90000"});
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->open.empty() && rec->gaps.contains("slice_lost");
    }));
    const auto rec = stored_day(h, key);
    CHECK(rec->gaps.at("slice_lost") == 100'000);
    CHECK(rec->ms.empty());

    // An hour with the collector off is not a gap when it is switched on again.
    advance(1h);
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(wait_stream_starts(pipe, 2));
    REQUIRE(h.watch.until([&] {
        const auto again = stored_day(h, key);
        return again && !again->open.empty();
    }));
    CHECK_FALSE(stored_day(h, key)->gaps.contains("not_collected"));
}

TEST_CASE("standing: a slice that ends after the switch-off was answered is a gap, whatever the timer is doing",
          "[session_bridge][standing]") {
    ListGate listing;
    Harness h;
    listing.attach(h);
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    advance(100s);
    // The timer thread is held inside a listing: the next pass, which would mark the slice told to
    // stop, has not begun when the switch-off is answered.
    listing.hold_at = listing.lists + 1;
    h.bridge->poke();
    REQUIRE(yuzu::test::spin_until([&] { return listing.lists == listing.hold_at; }, kHang));
    REQUIRE(h.tick_off().rc == 0);
    send_slice(pipe, run, {"foreground|notepad.exe|90000"});
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->open.empty();
    }));
    const auto rec = stored_day(h, key);
    CHECK(rec->ms.empty());
    CHECK(rec->gaps.at("slice_lost") == 100'000);
    listing.release();
}

TEST_CASE("standing: the switch is deleted before the collector's run is cancelled", "[session_bridge][standing]") {
    Harness h;
    std::atomic<int> keyed{-1}; // 0: the key was gone when the cancel went out
    h.backend->setup = [&](Pipe& p, std::size_t) {
        p.send_outcome = [&](const wire::Frame& f) {
            if (std::holds_alternative<wire::Cancel>(f.body)) {
                int first = -1;
                keyed.compare_exchange_strong(first, h.stored(kTickKey).has_value() ? 1 : 0);
            }
            return ChannelStatus::ok;
        };
    };
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    REQUIRE(h.stored(kTickKey));
    REQUIRE(h.tick_off().rc == 0);
    REQUIRE(wait_cancel(pipe, run));
    // The frame is recorded before the pipe's hook runs, so the hook's answer is awaited by itself.
    REQUIRE(yuzu::test::spin_until([&] { return keyed.load() != -1; }, kHang));
    CHECK(keyed == 0);
}

TEST_CASE("standing: a session that goes away is stopped, and no gap covers the time until it returns",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    h.backend->listing = {ListingState::usable, {}}; // signed out
    advance(100s);
    h.bridge->poke();
    REQUIRE(wait_cancel(pipe, run));
    send_slice(pipe, run, {});
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->open.empty() && rec->gaps.contains("slice_lost");
    }));
    h.backend->listing = one_user(); // signed back in an hour later
    advance(1h);
    h.bridge->poke();
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && !rec->open.empty();
    }));
    CHECK_FALSE(stored_day(h, key)->gaps.contains("not_collected"));
    CHECK(stored_day(h, key)->gaps.at("slice_lost") == 100'000);
}

TEST_CASE("standing: a helper that crashes mid-slice is a gap, then restarts after the backoff",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto first = h.backend->pipe(0);
    (void)run_of(first, 0);
    advance(100s);
    first->hang_up(); // the helper is gone
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->open.empty() && rec->gaps.contains("slice_lost");
    }));
    advance(5s); // the first backoff
    h.bridge->poke();
    const auto second = h.backend->pipe(1); // a new helper
    REQUIRE(wait_stream_starts(second, 1));
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    CHECK(rec->gaps.at("slice_lost") == 100'000);
    CHECK(rec->gaps.at("not_collected") == 5'000);
    CHECK(rec->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'105}});
}

TEST_CASE("standing: a slice that returns early still folds, and the next one waits out the backoff",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto first = run_of(pipe, 0);
    advance(10s); // 290 s early
    send_slice(pipe, first, {"foreground|notepad.exe|10000"});
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->open.empty() && !rec->ms.empty();
    }));
    advance(5s);
    h.bridge->poke();
    REQUIRE(wait_stream_starts(pipe, 2));
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    // Started when the backoff ended, not when the slice did.
    CHECK(rec->open == std::map<std::uint32_t, std::int64_t>{{1, 1'800'000'015}});
    // Only the 5 s wait for its next start: the 290 s it did not run is covered by that next slice.
    CHECK(rec->gaps.at("not_collected") == 5'000);
}

TEST_CASE("standing: a slice that does not return is cancelled after its end, then its channel is closed",
          "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    const auto run = run_of(pipe, 0);
    advance(310s); // the slice's end plus the grace
    h.bridge->poke();
    REQUIRE(wait_cancel(pipe, run));
    advance(10s); // the grace to stop, with the collector still silent
    h.bridge->poke();
    REQUIRE(pipe->wait_closed());
    REQUIRE(h.watch.until([&] {
        const auto rec = stored_day(h, key);
        return rec && rec->gaps.contains("slice_lost");
    }));
    CHECK(stored_day(h, key)->gaps.at("slice_lost") == 300'000); // at most the slice's own length
    CHECK(h.events("stop_ignored") == 1);
}

TEST_CASE("standing: stop() ends a live slice as a gap", "[session_bridge][standing]") {
    Harness h;
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    const auto pipe = h.backend->pipe(0);
    (void)run_of(pipe, 0);
    advance(100s);
    h.bridge.reset();
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    CHECK(rec->open.empty());
    CHECK(rec->gaps.at("slice_lost") == 100'000);
}

TEST_CASE("standing: a bridge that goes mid-slice with the store refusing writes leaves a marker the next bridge reads as lost",
          "[session_bridge][standing]") {
    UsageWrites writes;
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) { writes.attach(store); }};
    const std::string key = tick_day_key(kSidA);
    REQUIRE(h.tick_on().rc == 0);
    (void)run_of(h.backend->pipe(0), 0);
    writes.always = true;
    h.bridge.reset(); // the settle cannot be written: the stand-in for an agent that was killed
    CHECK(stored_day(h, key)->open.size() == 1);

    writes.always = false;
    h.restart();
    REQUIRE(wait_stream_starts(h.backend->pipe(0), 1));
    const auto rec = stored_day(h, key);
    REQUIRE(rec);
    CHECK(rec->gaps.at("slice_lost") == 300'000);
    CHECK(rec->open.size() == 1); // only the new bridge's own slice
}

// ── Standing collectors: the result action ───────────────────────────────────

namespace {

standing::DayRecord day_with(std::initializer_list<std::pair<const std::string, std::uint64_t>> ms) {
    standing::DayRecord rec;
    rec.ms = ms;
    return rec;
}

void seed_day(yuzu::test::FakeJournalStore& store, const std::string& key, const std::string& body) {
    REQUIRE(store.set(std::string{kBridgeKvNamespace}, key, body));
}

/// The result once its lines satisfy `ready`: the bridge thread's pass is asynchronous.
template <class Pred> RouteReply tick_result_when(Harness& h, Pred ready, std::vector<YuzuParam> params = {}) {
    RouteReply reply;
    REQUIRE(yuzu::test::spin_until([&] { reply = h.tick_result(params); return ready(reply); }, kHang));
    return reply;
}

} // namespace

TEST_CASE("standing result: off and empty is a complete answer", "[session_bridge][standing]") {
    Harness h;
    const auto reply = h.tick_result();
    CHECK(reply.rc == 0);
    CHECK(reply.lines == std::vector<std::string>{"state|off|0"});
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
}

TEST_CASE("standing result: after a store reset an answer with no switch and no day is not the whole story",
          "[session_bridge][standing]") {
    SECTION("nothing held: off and empty says so") {
        Harness h;
        h.store_reset = true;
        h.restart();
        const auto reply = h.tick_result();
        CHECK(reply.rc == 0);
        CHECK(reply.lines == std::vector<std::string>{"state|off|0", "constrained|store_reset"});
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(reply.provenance == "bridge:store_reset");
    }
    SECTION("a switch the reset store holds reads as itself") {
        Harness h;
        h.store_reset = true;
        h.restart();
        REQUIRE(h.tick_on().rc == 0);
        const auto reply = tick_result_when(h, [](const RouteReply& r) { return has_line(r, "session|1|collecting"); });
        CHECK(reply.status == YUZU_RESULT_STATUS_OK);
        CHECK(reply.provenance.empty());
    }
    SECTION("a day the reset store holds reads as itself") {
        Harness h{one_user(), {}, [](yuzu::test::FakeJournalStore& store) {
                      seed_day(store, tick_day_key(kSidA),
                               standing::day_record_to_json(day_with({{"foreground|a.exe", 2000}})));
                  }};
        h.store_reset = true;
        h.restart();
        const auto reply = h.tick_result();
        CHECK(has_line(reply, "foreground|2027-01-15|" + std::string{kSidA} + "|a.exe|2"));
        CHECK(reply.status == YUZU_RESULT_STATUS_OK);
        CHECK(reply.provenance.empty());
    }
}

TEST_CASE("standing result: on, one session collecting, rows after a slice", "[session_bridge][standing]") {
    Harness h;
    REQUIRE(h.tick_on().rc == 0);
    const auto collecting = tick_result_when(h, [](const RouteReply& r) { return has_line(r, "session|1|collecting"); });
    CHECK(collecting.lines == std::vector<std::string>{"state|on|1800000000", "session|1|collecting"});
    CHECK(collecting.status == YUZU_RESULT_STATUS_OK);

    const auto pipe = h.backend->pipe(0);
    advance(300s);
    send_slice(pipe, run_of(pipe, 0), {"foreground|notepad.exe|295000", "unobserved|secure_desktop|5000"});
    const auto rows = tick_result_when(h, [](const RouteReply& r) {
        return has_line(r, std::string{"foreground|2027-01-15|"} + kSidA + "|notepad.exe|295");
    });
    CHECK(has_line(rows, std::string{"unobserved|2027-01-15|"} + kSidA + "|secure_desktop|5"));
    CHECK(rows.status == YUZU_RESULT_STATUS_OK); // a slice running behind it is not a gap
}

TEST_CASE("standing result: a session whose helper could not be started reads not_reachable",
          "[session_bridge][standing]") {
    Harness h;
    h.backend->setup = [](Pipe& p, std::size_t) {
        p.send_outcome = [](const wire::Frame&) { return ChannelStatus::closed; };
    };
    REQUIRE(h.tick_on().rc == 0);
    const auto rows = tick_result_when(h, [](const RouteReply& r) { return has_line(r, "session|1|not_reachable"); });
    CHECK(rows.status == YUZU_RESULT_STATUS_CONSTRAINED); // never OK/FULL while a session is not collected
}

TEST_CASE("standing result: a slice being started is not a lost slice",
          "[session_bridge][standing]") {
    Gate greeting;
    std::atomic<bool> parked{false};
    Harness h;
    h.backend->setup = [&](Pipe& p, std::size_t) {
        p.helper = [&](Pipe& pipe, const wire::Frame& frame) {
            if (std::holds_alternative<wire::Hello>(frame.body)) {
                parked = true;
                (void)greeting.wait(); // the marker is stored, the slice is not yet registered
            }
            answer_ok(pipe, frame);
        };
    };
    REQUIRE(h.tick_on().rc == 0);
    REQUIRE(yuzu::test::spin_until([&] { return parked.load(); }, kHang));
    const auto rows = h.tick_result();
    const bool lost = std::ranges::any_of(rows.lines, [](const std::string& l) {
        return l.find("|slice_lost|") != std::string::npos;
    });
    greeting.open();
    CHECK_FALSE(lost);
}

TEST_CASE("standing result: the days window and its bounds", "[session_bridge][standing]") {
    Harness h{one_user(), {}, [](yuzu::test::FakeJournalStore& store) {
                  for (const char* day : {"20270115", "20270114", "20270113", "20270112"})
                      seed_day(store, tick_day_key(kSidA, day),
                               standing::day_record_to_json(day_with({{"foreground|a.exe", 2000}})));
              }};
    const auto count_days = [&](std::vector<YuzuParam> params) {
        const auto reply = h.tick_result(params);
        return std::ranges::count_if(reply.lines, [](const std::string& l) { return l.starts_with("foreground|"); });
    };
    CHECK(count_days({}) == 1); // today
    CHECK(count_days({{"days", "3"}}) == 3);
    CHECK(count_days({{"days", "31"}}) == 4);
    for (const char* bad : {"0", "32", "-1", "+3", "x", "", "1.5"}) {
        const auto reply = h.tick_result({{"days", bad}});
        CHECK(reply.rc == 1);
        CHECK(reply.lines == std::vector<std::string>{"error|bad_param|days"});
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    }
    CHECK(h.tick_result({{"days", "2"}, {"days", "3"}}).rc == 1); // a repeated parameter
    CHECK(h.tick_result({{"day", "2"}}).rc == 1);                 // another parameter
}

TEST_CASE("standing result: an unreadable record, a marker nobody settled and a store failure",
          "[session_bridge][standing]") {
    Harness h{one_user(), {}, [](yuzu::test::FakeJournalStore& store) {
                  seed_day(store, tick_day_key(kSidA, "20270114"), "not json");
                  standing::DayRecord marked;
                  marked.open[1] = 1'800'000'000 - 3600;
                  seed_day(store, tick_day_key(kSidB, "20270115"), standing::day_record_to_json(marked));
              }};
    const auto reply = h.tick_result({{"days", "2"}});
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(has_line(reply, std::string{"gap|2027-01-14|"} + kSidA + "|unreadable|0"));
    CHECK(has_line(reply, std::string{"gap|2027-01-15|"} + kSidB + "|slice_lost|300")); // no run: lost

    h.store.on_get_entry = [](std::string_view plugin, std::string_view key)
        -> std::optional<yuzu::test::FakeJournalStore::ReadResult> {
        if (plugin == "__bridge__" && key.starts_with("usage/"))
            return std::unexpected(yuzu::agent::KvStoreError{"disk"});
        return std::nullopt;
    };
    const auto failed = h.tick_result({{"days", "2"}});
    CHECK(failed.rc == 1);
    CHECK(failed.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(failed.provenance == "bridge:store_unavailable");
    h.store.on_get_entry = nullptr;
}

TEST_CASE("standing result: a capped answer says so", "[session_bridge][standing]") {
    standing::DayRecord big;
    for (int i = 0; i < 256; ++i)
        big.ms["foreground|app" + std::to_string(1000 + i)] = 1000;
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  for (const char* day : {"20270115", "20270114", "20270113", "20270112", "20270111",
                                          "20270110", "20270109", "20270108", "20270107", "20270106",
                                          "20270105", "20270104", "20270103", "20270102", "20270101",
                                          "20261231", "20261230"})
                      seed_day(store, tick_day_key(kSidA, day), standing::day_record_to_json(big));
              }};
    const auto reply = h.tick_result({{"days", "17"}});
    CHECK(reply.lines.size() == standing::kMaxResultRows);
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.provenance == "bridge:result_capped");
    CHECK(reply.lines.back() == "constrained|result_capped");
}

TEST_CASE("standing result: a failed listing and a refused user are shown", "[session_bridge][standing]") {
    SECTION("listing") {
        Harness h{SessionListing{ListingState::unavailable, {}}};
        REQUIRE(h.tick_on().rc == 0);
        const auto reply = tick_result_when(h, [](const RouteReply& r) { return has_line(r, "listing|unavailable"); });
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.provenance == "bridge:sessions_unavailable");
    }
    SECTION("the 33rd user of a day") {
        ListGate listing; // before the harness: the bridge thread calls it until the harness is gone
        Harness h{one_user(), {}, [](yuzu::test::FakeJournalStore& store) {
                      for (int i = 0; i < 32; ++i)
                          seed_day(store, tick_day_key(("S-1-5-21-9-9-9-" + std::to_string(2000 + i)).c_str()),
                                   standing::day_record_to_json({}));
                  }};
        listing.attach(h);
        REQUIRE(h.tick_on().rc == 0);
        const auto reply = tick_result_when(h, [](const RouteReply& r) { return has_line(r, "session|1|user_cap"); });
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.provenance == "bridge:rows_limited");
        // The backoff ends and the start is refused again: the session is never read as collecting.
        listing.run_one_pass_then_hold(h, 5s);
        const auto again = h.tick_result();
        CHECK(has_line(again, "session|1|user_cap"));
        CHECK_FALSE(has_line(again, "session|1|collecting"));
        listing.release();
    }
}

TEST_CASE("standing result: a session whose store write failed reads store_failed, then collecting again",
          "[session_bridge][standing]") {
    UsageWrites writes;
    ListGate listing; // before the harness: the bridge thread calls it until the harness is gone
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) { writes.attach(store); }};
    listing.attach(h);
    writes.always = true;
    REQUIRE(h.tick_on().rc == 0);
    const auto reply = tick_result_when(h, [](const RouteReply& r) { return has_line(r, "session|1|store_failed"); });
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    // The backoff ends and the start fails again: the session is never read as collecting.
    const int failed = writes.failed;
    listing.run_one_pass_then_hold(h, 5s);
    CHECK(writes.failed > failed); // the start was tried again
    const auto again = h.tick_result();
    CHECK(has_line(again, "session|1|store_failed"));
    CHECK_FALSE(has_line(again, "session|1|collecting"));
    listing.release();
    writes.always = false;
    advance(15s); // the second failure doubled the wait
    h.bridge->poke();
    tick_result_when(h, [](const RouteReply& r) { return has_line(r, "session|1|collecting"); });
}

TEST_CASE("standing result: a survey's result action still answers by selector", "[session_bridge][standing]") {
    Harness h;
    const auto reply = h.result({{"stream_id", "00000000000000000000000000000001"}});
    CHECK(reply.lines.front() == "stream_id|00000000000000000000000000000001");
    CHECK(has_line(reply, "state|not_found"));
    CHECK(h.result({}).rc == 1); // no selector: the survey's own bad request
}

// ── Standing collectors: retention ───────────────────────────────────────────

namespace {

std::string day_back(int n) { return standing::day_of(1'800'000'000 - static_cast<std::int64_t>(n) * 86400); }

std::string seeded_key(const std::string& day, int user = 0) {
    return tick_day_key(user == 0 ? kSidA : ("S-1-5-21-8-8-8-" + std::to_string(user)).c_str(), day.c_str());
}

void seed_anchor(yuzu::test::FakeJournalStore& store, std::int64_t anchor_s,
                 const char* key = "standing_retention") {
    stream::RetentionMeta meta;
    meta.present = true;
    meta.anchor_s = anchor_s;
    seed_day(store, key, stream::meta_to_json(meta));
}

std::size_t usage_keys(Harness& h) {
    const auto keys = h.store.list_keys_sized("__bridge__", "usage/");
    return keys ? keys->size() : 0;
}

} // namespace

TEST_CASE("standing purge: day 30 is kept and day 31 goes, with no survey ever stored",
          "[session_bridge][standing][purge]") {
    const std::string empty = standing::day_record_to_json({});
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  seed_day(store, seeded_key(day_back(31)), empty);
                  seed_day(store, seeded_key(day_back(30)), empty);
                  seed_anchor(store, 1'800'000'000 - 100);
              }};
    REQUIRE(h.watch.until([&] { return !h.stored(seeded_key(day_back(31))); }));
    CHECK(h.stored(seeded_key(day_back(30))));
    CHECK(stream::meta_from_json(*h.stored("standing_retention")).anchor_s == 1'800'000'000);
    CHECK_FALSE(h.stored("retention")); // the survey anchor is a survey's: not written here

    // After a restart with only standing records, with the collector off, the pass still runs.
    h.store.set("__bridge__", seeded_key(day_back(33)), empty);
    h.restart();
    REQUIRE(h.watch.until([&] { return !h.stored(seeded_key(day_back(33))); }));
    CHECK(h.stored(seeded_key(day_back(30))));
}

TEST_CASE("standing purge: a clock that stepped ahead is declined, then goes ahead on the identical repeat",
          "[session_bridge][standing][purge]") {
    const std::string empty = standing::day_record_to_json({});
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  seed_day(store, seeded_key(day_back(10)), empty);
                  seed_anchor(store, 1'800'000'000 - 100);
              }};
    REQUIRE(h.watch.until([&] {
        return h.stored("standing_retention") &&
               stream::meta_from_json(*h.stored("standing_retention")).anchor_s == 1'800'000'000;
    }));
    advance(std::chrono::hours{21 * 24}); // a step of 21 days takes the record past retention
    h.bridge->poke();
    REQUIRE(yuzu::test::spin_until([&] { return h.events("purge_declined") >= 1; }, kHang));
    CHECK(h.stored(seeded_key(day_back(10))));
    advance(1h);
    h.bridge->poke();
    REQUIRE(h.watch.until([&] { return !h.stored(seeded_key(day_back(10))); }));
}

TEST_CASE("standing purge: a missing anchor declines once", "[session_bridge][standing][purge]") {
    const std::string empty = standing::day_record_to_json({});
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  seed_day(store, seeded_key(day_back(31)), empty);
                  seed_day(store, seeded_key(day_back(5)), empty);
              }};
    REQUIRE(yuzu::test::spin_until([&] { return h.events("purge_declined") >= 1; }, kHang));
    CHECK(h.stored(seeded_key(day_back(31))));
    advance(1h);
    h.bridge->poke();
    REQUIRE(h.watch.until([&] { return !h.stored(seeded_key(day_back(31))); }));
    CHECK(h.stored(seeded_key(day_back(5))));
}

TEST_CASE("standing purge: at most 16 records a pass", "[session_bridge][standing][purge]") {
    const std::string empty = standing::day_record_to_json({});
    Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                  for (int user = 1; user <= 20; ++user)
                      seed_day(store, seeded_key(day_back(31), user), empty);
                  seed_day(store, seeded_key(day_back(5)), empty);
                  seed_anchor(store, 1'800'000'000 - 100);
              }};
    REQUIRE(h.watch.until([&] { return usage_keys(h) == 5; })); // 20 + 1 - 16
    advance(1h);
    h.bridge->poke();
    REQUIRE(h.watch.until([&] { return usage_keys(h) == 1; }));
    CHECK(h.stored(seeded_key(day_back(5))));
}

TEST_CASE("standing purge: surveys and day records each keep to their own anchor and records",
          "[session_bridge][standing][purge]") {
    const std::string empty = standing::day_record_to_json({});
    const std::int64_t now = 1'800'000'000;
    const auto put_survey = [&](yuzu::test::FakeJournalStore& store, const std::string& id,
                                std::int64_t expires_at) {
        auto rec = stream::make_record(id, "", "survey_plugin", "ask", "ask_collector", {},
                                       {{.account = "CORP\\jsmith", .user_key = kSidA}}, expires_at - 600, 10);
        rec.members[0].state = stream::MemberState::answered;
        store.set("__bridge__", "stream/" + id, stream::record_to_json(rec));
    };
    SECTION("both kinds present") {
        Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                      put_survey(store, std::string(31, '1') + "a", now - 31 * 86400);
                      put_survey(store, std::string(31, '2') + "b", now - 5 * 86400);
                      seed_day(store, seeded_key(day_back(31)), empty);
                      seed_day(store, seeded_key(day_back(5)), empty);
                      seed_anchor(store, now - 100, "retention");
                      seed_anchor(store, now - 100);
                  }};
        REQUIRE(h.watch.until([&] { return stored_streams(h.store) == 1 && usage_keys(h) == 1; }));
        CHECK(h.stored(seeded_key(day_back(5))));
        CHECK(stream::meta_from_json(*h.stored("retention")).anchor_s == now);
        CHECK(stream::meta_from_json(*h.stored("standing_retention")).anchor_s == now);
    }
    SECTION("surveys alone leave the standing anchor unwritten") {
        Harness h{one_user(), {}, [&](yuzu::test::FakeJournalStore& store) {
                      put_survey(store, std::string(31, '1') + "a", now - 31 * 86400);
                      put_survey(store, std::string(31, '2') + "b", now - 5 * 86400);
                      seed_anchor(store, now - 100, "retention");
                  }};
        REQUIRE(h.watch.until([&] { return stored_streams(h.store) == 1; }));
        CHECK_FALSE(h.stored("standing_retention"));
    }
}
