// test_session_bridge.cpp -- the daemon side of the user-session bridge over a scripted backend and
// pipe: fan-out, the helper checks, the one deadline, channel reuse, the stop grace and shutdown,
// and agent.cpp's routing of a dispatch to it. No process, pipe, file or network: the "helper" is a
// function, the clock is real time plus an offset the test moves, and every wait is on a condition
// variable (the long limit on those waits only turns a hang into a failure).

#include "command_frames.hpp"
#include "fake_journal_store.hpp"
#include "local_dispatcher.hpp"
#include "session_bridge.hpp"

#include <session_bridge_wire.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/plugin.h>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;
namespace wire = yuzu::shared::session_wire;

namespace {

using SteadyTime = std::chrono::steady_clock::time_point;

constexpr auto kHang = 30s; // only a broken bridge ever waits this long
constexpr const char* kSidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr const char* kSidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
const std::string kSha(64, 'b');

std::atomic<std::int64_t> g_clock_offset{0};
SteadyTime test_now() {
    return std::chrono::steady_clock::now() +
           std::chrono::steady_clock::duration{g_clock_offset.load()};
}
void advance(std::chrono::steady_clock::duration by) { g_clock_offset += by.count(); }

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
        pipe.push(0, wire::HelloAck{1, {"fake_plugin"}});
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
    start_helper(const SessionTarget& target, std::chrono::seconds idle,
                 SteadyTime until) override {
        {
            const std::lock_guard lock(mu);
            started.push_back(target);
            start_until.push_back(until);
        }
        if (idle != kHelperIdle)
            return std::unexpected(StartError{"fake:wrong_idle"});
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

struct Harness {
    yuzu::test::FakeJournalStore store;
    yuzu::MetricsRegistry metrics;
    FakeBackend* backend{nullptr};
    std::unique_ptr<SessionBridge> bridge;

    explicit Harness(SessionListing listing = one_user()) {
        g_clock_offset = 0;
        auto owned = std::make_unique<FakeBackend>();
        backend = owned.get();
        backend->listing = std::move(listing);
        bridge = std::make_unique<SessionBridge>(
            std::vector<ListedPlugin>{{"/opt/yuzu/plugins/fake_plugin.so", kSha}}, std::move(owned),
            store, metrics, &test_now);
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
        CHECK(hellos[0].second.idle_s == 60);
        REQUIRE(hellos[0].second.plugins.size() == 1);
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
    pipe->push(999, wire::Row{"k|v"}); // number 257
    CHECK(pipe->wait_closed());
    CHECK(h.events("frame_rejected") == kMaxRejectedFrames + 1);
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
    Harness h;
    CHECK(h.call().rc == 0); // the channel exists before the two racing calls
    h.store.on_get_entry = [&](std::string_view, std::string_view) {
        std::unique_lock lock(mu);
        const int n = ++reads;
        log.push_back("read " + std::to_string(n));
        changed.notify_all();
        if (n == 1) {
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
    SECTION("a greeting that is not one") {
        Harness h;
        h.backend->setup = [](Pipe& p, std::size_t) {
            p.helper = [](Pipe& pipe, const wire::Frame&) {
                pipe.push(0, wire::HelloAck{2, {}});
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
}

TEST_CASE("session bridge: stream routes are not served yet", "[session_bridge][call]") {
    Harness h;
    for (const auto kind :
         {RouteKind::session_defer, RouteKind::stream_result, RouteKind::stream_cancel}) {
        const auto reply = h.bridge->route({kind, fake_plugin(), "ask", {}, "cmd-1"});
        CHECK(reply.rc == 1);
        CHECK(reply.provenance == "bridge:streams_unavailable");
    }
    CHECK(h.backend->starts() == 0);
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

TEST_CASE("session bridge: the terminal frame carries no output", "[session_bridge][dispatch]") {
    // What is stored for a replay is this frame: an answer sent as output never reaches it.
    CHECK(make_final_frame("cmd-1", "ask", 0).output().empty());
}
