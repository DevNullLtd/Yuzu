// Command writes on a direct agent's Subscribe stream (agent_registry.cpp). The invariants: the
// session state lock is not held across a stream write; writes to one session are serialised and
// each has a deadline; a stream's handler waits for an in-flight write before it returns; a stream
// and its session id are published together, and a finished stream is cleared by identity.
//
// The stream is a fake behind AgentCommandStream whose writes can be parked until released (the
// BlockingWire handshake, test_mcp_stream_bridge.cpp). A case attaches a null context unless it
// needs a published one: a default-constructed context, which belongs to no call (as in the
// sweep_revoked cases of test_agent_service_impl.cpp), or a stand-in pointer that is never
// dereferenced. Every registry is built with no sweeper thread, so a deadline passes only when a
// case steps the watchdog's clock and sweeps it itself. A call that must not wait runs under a
// bounded wait: a regression fails the case instead of hanging it. These are lock properties, so
// they need real threads and cannot be pure functions.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "../test_log_capture.hpp"
#include "agent_registry.hpp"
#include "event_bus.hpp"
#include "source_scan.hpp"

#include <yuzu/metrics.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using yuzu::server::detail::AgentCommandStream;
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::AgentSession;
using yuzu::server::detail::ClassifiedCommand;
using yuzu::server::detail::ClassifiedCommandTestAccess;
using yuzu::server::detail::EventBus;
using yuzu::server::detail::stream_write_deadline;
using namespace std::chrono_literals;

namespace agent_pb = ::yuzu::agent::v1;

namespace {

constexpr auto kBounded = 10s;
/// How long a call that has to be still waiting is given to return. A correct build always uses it
/// up; it can only make a wrong build fail.
constexpr auto kStillWaiting = 100ms;
const std::string kCancelCounter = "yuzu_server_agent_stream_write_deadline_exceeded_total";
constexpr std::string_view kReapWarning = "Session timeout: cancelling Subscribe stream";

using Events = std::vector<std::string>;

class FakeStream final : public AgentCommandStream {
public:
    void SendInitialMetadata() override {}
    bool NextMessageSize(std::uint32_t*) override { return false; }
    bool Read(agent_pb::CommandResponse*) override { return false; }
    bool Write(const agent_pb::CommandRequest& msg, grpc::WriteOptions) override {
        std::unique_lock lk(mu_);
        const int nth = ++writes_;
        events_.push_back("write " + msg.command_id());
        cv_.notify_all();
        cv_.wait(lk, [this, nth] { return !parking_ || nth <= released_; });
        events_.push_back("returned " + msg.command_id());
        return result_;
    }

    /// Writes from now on wait until released.
    void park() {
        std::lock_guard lk(mu_);
        parking_ = true;
    }
    /// Lets the oldest parked write return `result`; later ones still wait.
    void release_one(bool result = true) {
        {
            std::lock_guard lk(mu_);
            ++released_;
            result_ = result;
        }
        cv_.notify_all();
    }
    /// Lets every write return `result`, parked ones and later ones.
    void release(bool result = true) {
        {
            std::lock_guard lk(mu_);
            parking_ = false;
            result_ = result;
        }
        cv_.notify_all();
    }
    /// True once the n-th write has started.
    bool await_write(int n, std::chrono::milliseconds within = kBounded) {
        std::unique_lock lk(mu_);
        return cv_.wait_for(lk, within, [this, n] { return writes_ >= n; });
    }
    void record(std::string event) {
        std::lock_guard lk(mu_);
        events_.push_back(std::move(event));
    }
    Events events() {
        std::lock_guard lk(mu_);
        return events_;
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool parking_ = false;
    bool result_ = true;
    int writes_ = 0;
    int released_ = 0;
    Events events_;
};

/// Releases a fake on scope exit, so a failed assertion cannot leave a write parked (a future's
/// destructor would then hang instead of the case failing). Declare it after the futures.
struct ReleaseOnExit {
    FakeStream& stream;
    ~ReleaseOnExit() { stream.release(); }
};

struct Fixture {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry{bus, metrics, 0ms}; // no sweeper thread

    std::shared_ptr<AgentSession> add(const std::string& agent_id) {
        agent_pb::AgentInfo info;
        info.set_agent_id(agent_id);
        info.mutable_platform()->set_os("linux");
        auto session = registry.register_agent(info);
        REQUIRE(session.has_value());
        return *session;
    }
    /// One command through either entry point; true when it was sent to the one agent, agent-1.
    bool send(bool broadcast, const ClassifiedCommand& cmd) {
        return broadcast ? registry.send_to_all(cmd) == 1 : registry.send_to("agent-1", cmd);
    }
    double cancels() { return metrics.counter(kCancelCounter).value(); }
    /// From now on a sweep sees every registered deadline as passed.
    void pass_deadlines() {
        registry.write_watchdog_for_test().set_clock_for_test(
            [] { return std::chrono::steady_clock::now() + 2h; });
    }
};

ClassifiedCommand command(const std::string& command_id, std::size_t payload_bytes = 0) {
    agent_pb::CommandRequest c;
    c.set_command_id(command_id);
    c.set_plugin("os_info");
    c.set_action("version");
    c.set_dispatch_tag("v1|ro|none|0123456789abcdef0123456789abcdef");
    c.set_payload(std::string(payload_bytes, 'x'));
    return ClassifiedCommandTestAccess::make(std::move(c));
}

/// True once `session` publishes no stream. The registry signals nothing when that changes, so the
/// field is read under its lock until it does, for at most kBounded.
bool await_unpublished(AgentSession& session) {
    const auto until = std::chrono::steady_clock::now() + kBounded;
    while (std::chrono::steady_clock::now() < until) {
        {
            std::lock_guard lock(session.stream_mu);
            if (session.stream == nullptr)
                return true;
        }
        std::this_thread::yield();
    }
    return false;
}

/// One definition's text: from `signature` up to the next `scope` qualifier.
std::string_view definition(std::string_view source, std::string_view signature,
                            std::string_view scope) {
    const auto begin = source.find(signature);
    REQUIRE(begin != std::string_view::npos);
    const auto end = source.find(scope, begin + signature.size());
    REQUIRE(end != std::string_view::npos);
    return source.substr(begin, end - begin);
}

} // namespace

TEST_CASE("stream_write_deadline: 30 s per started 64 KiB up to 32 minutes",
          "[server][agent_registry][stream_write]") {
    static_assert(stream_write_deadline(0) == 30s);
    static_assert(stream_write_deadline(1) == 30s);
    static_assert(stream_write_deadline(65536) == 30s);
    static_assert(stream_write_deadline(65537) == 60s);
    static_assert(stream_write_deadline(4 * 1024 * 1024) == 1920s);
    static_assert(stream_write_deadline(4 * 1024 * 1024 + 1) == 1920s);
    static_assert(stream_write_deadline(1024 * 1024 * 1024) == 1920s);
    CHECK(stream_write_deadline(0) == 30s);
    CHECK(stream_write_deadline(1) == 30s);
    CHECK(stream_write_deadline(65536) == 30s);
    CHECK(stream_write_deadline(65537) == 60s);
    CHECK(stream_write_deadline(4 * 1024 * 1024) == 1920s);
    CHECK(stream_write_deadline(4 * 1024 * 1024 + 1) == 1920s);
    CHECK(stream_write_deadline(1024 * 1024 * 1024) == 1920s);
}

TEST_CASE("the session state lock is not held across a stream write",
          "[server][agent_registry][stream_write]") {
    const bool broadcast = GENERATE(false, true);
    CAPTURE(broadcast);
    FakeStream stream;
    stream.park();
    Fixture f;
    const auto session = f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    const auto cmd = command("c1");
    std::future<bool> sender;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.send(broadcast, cmd); });
    REQUIRE(stream.await_write(1));
    {
        std::unique_lock state(session->stream_mu, std::try_to_lock);
        CHECK(state.owns_lock());
    }
    {
        std::unique_lock write(session->write_mu, std::try_to_lock);
        CHECK_FALSE(write.owns_lock());
    }
    stream.release();
    CHECK(sender.get());
}

TEST_CASE("state readers do not wait on a parked stream write",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    stream.park();
    Fixture f;
    const auto session = f.add("agent-1");
    f.registry.set_stream("agent-1", &stream, nullptr, "PEM", "sid-1");
    const auto cmd = command("c1");
    std::future<bool> sender;
    std::future<std::size_t> readers;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to("agent-1", cmd); });
    REQUIRE(stream.await_write(1));
    session->last_activity_epoch_ms.store(0); // stale, so the reap looks at this session
    readers = std::async(std::launch::async, [&] {
        (void)f.registry.sweep_revoked([](const std::string&) { return false; });
        f.registry.reap_stale_sessions(0s);
        (void)f.registry.gateway_has_wire_capability("agent-1", "any");
        (void)f.registry.gateway_stream_home_id("agent-1", "sid-1");
        f.registry.clear_stream_if_session("agent-1", "sid-1");
        return f.registry.agent_count();
    });
    const bool returned = readers.wait_for(kBounded) == std::future_status::ready;
    stream.release(); // either way, so a blocked reader can finish and join
    REQUIRE(returned);
    CHECK(readers.get() == 1u);
    CHECK(sender.get());
    // The session-id clear ran while the write was parked.
    std::lock_guard lock(session->stream_mu);
    CHECK(session->stream == nullptr);
    CHECK(session->peer_cert_pem.empty());
}

TEST_CASE("the stale-session reap leaves a session with a write in flight to the write deadline",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    stream.park();
    grpc::ServerContext context;
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &stream, &context);
    REQUIRE(session != nullptr);
    const auto cmd = command("c1");
    yuzu::test::LogCapture capture; // before the sender, so it outlives the sending thread
    std::future<bool> sender;
    std::future<void> reap;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to("agent-1", cmd); });
    REQUIRE(stream.await_write(1));
    session->last_activity_epoch_ms.store(0);
    // On a worker under a bounded wait: a reap that waited for the write fails here, not hangs.
    reap = std::async(std::launch::async, [&] { f.registry.reap_stale_sessions(0s); });
    const bool reaped = reap.wait_for(kBounded) == std::future_status::ready;
    stream.release(true); // either way, so a reap that did wait can finish and be joined
    REQUIRE(reaped);
    reap.get(); // rethrows whatever the reap threw
    CHECK(sender.get());
    CHECK(f.cancels() == 0.0);
    capture.stop();
    CHECK(capture.text().find(kReapWarning) == std::string::npos);
}

TEST_CASE("the stale-session reap still cancels a stale session with no write in flight",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    grpc::ServerContext context;
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &stream, &context);
    REQUIRE(session != nullptr);
    session->last_activity_epoch_ms.store(0);
    yuzu::test::LogCapture capture;
    f.registry.reap_stale_sessions(0s);
    capture.stop();
    CHECK(yuzu::test::source_scan::count_occurrences(capture.text(), kReapWarning) == 1);
}

TEST_CASE("a second attach and the registry do not wait on a parked stream write",
          "[server][agent_registry][stream_write]") {
    const bool broadcast = GENERATE(false, true);
    CAPTURE(broadcast);
    FakeStream first;
    FakeStream second;
    first.park();
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &first);
    const auto cmd = command("c1");
    std::future<bool> sender;
    std::future<std::size_t> attach;
    ReleaseOnExit release{first};
    sender = std::async(std::launch::async, [&] { return f.send(broadcast, cmd); });
    REQUIRE(first.await_write(1));
    attach = std::async(std::launch::async, [&] {
        f.registry.set_stream("agent-1", &second);
        return f.registry.agent_count();
    });
    const bool returned = attach.wait_for(kBounded) == std::future_status::ready;
    first.release();
    REQUIRE(returned);
    CHECK(attach.get() == 1u);
    CHECK(sender.get());
}

TEST_CASE("a write cancelled at its deadline is counted once and the send reports the write's "
          "own result",
          "[server][agent_registry][stream_write]") {
    const bool ok = GENERATE(false, true);
    CAPTURE(ok);
    FakeStream stream;
    stream.park();
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    f.pass_deadlines();
    const auto cmd = command("c1");
    yuzu::test::LogCapture capture; // before the sender, so it outlives the sending thread
    std::future<bool> sender;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to("agent-1", cmd); });
    REQUIRE(stream.await_write(1));
    CHECK(f.registry.write_watchdog_for_test().sweep_once() == 1u);
    stream.release(ok);
    CHECK(sender.get() == ok);
    CHECK(f.cancels() == 1.0);
    CHECK(f.registry.write_watchdog_for_test().in_flight_count() == 0u);

    capture.stop();
    const std::string logs = capture.text();
    const std::string warning = "Cancelled the Subscribe stream of agent agent-1";
    const auto at = logs.find(warning);
    REQUIRE(at != std::string::npos);
    CHECK(logs.find(warning, at + 1) == std::string::npos);
    const std::string line = logs.substr(at, logs.find('\n', at) - at);
    CHECK(line.find(ok ? "command written: true" : "command written: false") != std::string::npos);
    CHECK(line.find("command c1") != std::string::npos);
}

TEST_CASE("a send registers the write deadline for the size of its command",
          "[server][agent_registry][stream_write]") {
    const bool broadcast = GENERATE(false, true);
    const bool large = GENERATE(false, true);
    CAPTURE(broadcast, large);
    const std::chrono::seconds deadline = large ? 60s : 30s;
    FakeStream stream;
    stream.park();
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    auto& watchdog = f.registry.write_watchdog_for_test();
    // The large payload is exactly one unit; the serialised command is longer, so it is two.
    const auto cmd = command("c1", large ? 64 * 1024 : 0);
    std::future<bool> sender;
    ReleaseOnExit release{stream};
    const auto before = std::chrono::steady_clock::now();
    sender = std::async(std::launch::async, [&] {
        return broadcast ? f.registry.send_to_all(cmd) == 1 : f.registry.send_to("agent-1", cmd);
    });
    REQUIRE(stream.await_write(1));
    const auto after = std::chrono::steady_clock::now();
    // The registration was made between those two instants, so both sweeps hold on any host speed.
    watchdog.set_clock_for_test([t = before + deadline - 1s] { return t; });
    CHECK(watchdog.sweep_once() == 0u);
    watchdog.set_clock_for_test([t = after + deadline] { return t; });
    CHECK(watchdog.sweep_once() == 1u);
    stream.release(false);
    CHECK_FALSE(sender.get());
    CHECK(f.cancels() == 1.0);
}

TEST_CASE("a write that fails before its deadline is not counted as a cancel",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    stream.release(false); // every write returns false at once: the peer is gone
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    CHECK_FALSE(f.registry.send_to("agent-1", command("c1")));
    CHECK(f.cancels() == 0.0);
}

TEST_CASE("a write that completes in time leaves nothing registered or counted",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    Fixture f;
    // Described and seeded by the constructor, before anything else touches the series.
    const std::string series = f.metrics.serialize();
    CHECK(series.find("# HELP " + kCancelCounter + " ") != std::string::npos);
    CHECK(series.find("# TYPE " + kCancelCounter + " counter") != std::string::npos);
    CHECK(series.find(kCancelCounter + " 0") != std::string::npos);
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    CHECK(f.registry.send_to("agent-1", command("c1")));
    CHECK(f.cancels() == 0.0);
    CHECK(f.registry.write_watchdog_for_test().in_flight_count() == 0u);
    CHECK(f.registry.write_watchdog_for_test().sweep_once() == 0u);
}

TEST_CASE("send_to_all goes on to the other agents after a cancelled write",
          "[server][agent_registry][stream_write]") {
    FakeStream stream; // on both agents, so whichever is visited first is the one that parks
    stream.park();
    Fixture f;
    f.add("agent-1");
    f.add("agent-2");
    f.registry.set_stream("agent-1", &stream);
    f.registry.set_stream("agent-2", &stream);
    f.pass_deadlines();
    const auto cmd = command("c1");
    std::future<int> sender;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to_all(cmd); });
    REQUIRE(stream.await_write(1));
    CHECK(f.registry.write_watchdog_for_test().sweep_once() == 1u);
    stream.release_one(false);
    REQUIRE(stream.await_write(2)); // the loop went on
    stream.release();
    CHECK(sender.get() == 1);
    CHECK(f.cancels() == 1.0);
    CHECK(stream.events() == Events{"write c1", "returned c1", "write c1", "returned c1"});
}

TEST_CASE("two sends to one session are serialised", "[server][agent_registry][stream_write]") {
    const bool broadcast = GENERATE(false, true);
    CAPTURE(broadcast);
    FakeStream stream;
    stream.park();
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    const auto first_cmd = command("c1");
    const auto second_cmd = command("c2");
    std::future<bool> first;
    std::future<bool> second;
    ReleaseOnExit release{stream};
    first = std::async(std::launch::async, [&] { return f.send(broadcast, first_cmd); });
    REQUIRE(stream.await_write(1));
    second = std::async(std::launch::async, [&] { return f.send(broadcast, second_cmd); });
    CHECK_FALSE(stream.await_write(2, kStillWaiting));
    stream.release_one();
    REQUIRE(stream.await_write(2));
    stream.release();
    CHECK(first.get());
    CHECK(second.get());
    CHECK(stream.events() == Events{"write c1", "returned c1", "write c2", "returned c2"});
}

TEST_CASE("detach_stream on a replaced session returns only after the in-flight write",
          "[server][agent_registry][stream_write]") {
    const bool broadcast = GENERATE(false, true);
    CAPTURE(broadcast);
    FakeStream stream;
    stream.park();
    Fixture f;
    f.add("agent-1");
    const auto replaced = f.registry.set_stream("agent-1", &stream);
    const auto cmd = command("c1");
    std::future<bool> sender;
    std::future<void> detach;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.send(broadcast, cmd); });
    REQUIRE(stream.await_write(1));
    f.add("agent-1"); // a re-registration replaces the session while the write is parked
    detach = std::async(std::launch::async, [&] {
        f.registry.detach_stream(replaced, &stream);
        stream.record("detached");
    });
    CHECK(detach.wait_for(kStillWaiting) == std::future_status::timeout);
    stream.release();
    REQUIRE(detach.wait_for(kBounded) == std::future_status::ready);
    CHECK(sender.get());
    CHECK(stream.events() == Events{"write c1", "returned c1", "detached"});
    std::lock_guard lock(replaced->stream_mu);
    CHECK(replaced->stream == nullptr);
}

TEST_CASE("detach_stream clears the connection fields only for the session's current stream",
          "[server][agent_registry][stream_write]") {
    FakeStream a;
    FakeStream b;
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &a, nullptr, "PEM-A");
    REQUIRE(session != nullptr);
    REQUIRE(f.registry.set_stream("agent-1", &b, nullptr, "PEM-B") == session);
    alignas(std::max_align_t) char stand_in = 0; // only compared and cleared, never dereferenced
    auto* const context = reinterpret_cast<grpc::ServerContext*>(&stand_in);
    {
        std::lock_guard lock(session->stream_mu);
        session->server_context = context;
        session->gateway_wire_capabilities.insert("cap");
    }

    f.registry.detach_stream(session, &a); // no longer the session's stream: nothing changes
    {
        std::lock_guard lock(session->stream_mu);
        CHECK(session->stream == &b);
        CHECK(session->server_context == context);
        CHECK(session->peer_cert_pem == "PEM-B");
        CHECK(session->gateway_wire_capabilities.contains("cap"));
    }

    f.registry.detach_stream(session, &b);
    {
        std::lock_guard lock(session->stream_mu);
        CHECK(session->stream == nullptr);
        CHECK(session->server_context == nullptr);
        CHECK(session->peer_cert_pem.empty());
        CHECK(session->gateway_wire_capabilities.empty());
        session->gateway_wire_capabilities.insert("later");
    }

    f.registry.detach_stream(nullptr, &b);      // no session
    f.registry.detach_stream(session, &b);      // a repeat
    f.registry.detach_stream(session, nullptr); // a null stream matches nothing
    std::lock_guard lock(session->stream_mu);
    CHECK(session->gateway_wire_capabilities.contains("later"));
}

TEST_CASE("a detaching stream keeps its context and certificate published until no write is "
          "using it",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    stream.park();
    grpc::ServerContext context;
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &stream, &context, "PEM", "sid-1");
    REQUIRE(session != nullptr);
    const auto cmd = command("c1");
    std::future<bool> sender;
    std::future<void> detach;
    ReleaseOnExit release{stream};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to("agent-1", cmd); });
    REQUIRE(stream.await_write(1));
    detach = std::async(std::launch::async, [&] { f.registry.detach_stream(session, &stream); });
    REQUIRE(await_unpublished(*session));
    {
        std::lock_guard lock(session->stream_mu);
        CHECK(session->server_context == &context);
        CHECK(session->peer_cert_pem == "PEM");
    }
    CHECK(detach.wait_for(kStillWaiting) == std::future_status::timeout);
    CHECK(f.registry.sweep_revoked([](const std::string&) { return true; }) ==
          std::vector<std::string>{"agent-1"});
    stream.release(false);
    REQUIRE(detach.wait_for(kBounded) == std::future_status::ready);
    CHECK_FALSE(sender.get());
    std::lock_guard lock(session->stream_mu);
    CHECK(session->server_context == nullptr);
    CHECK(session->peer_cert_pem.empty());
}

TEST_CASE("a stream attached while another is detaching keeps its own context and certificate",
          "[server][agent_registry][stream_write]") {
    FakeStream first;
    FakeStream second;
    first.park();
    alignas(std::max_align_t) char stand_in = 0; // only compared, never dereferenced
    auto* const second_context = reinterpret_cast<grpc::ServerContext*>(&stand_in);
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &first, nullptr, "PEM", "sid-1");
    REQUIRE(session != nullptr);
    const auto cmd = command("c1");
    std::future<bool> sender;
    std::future<void> detach;
    ReleaseOnExit release{first};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to("agent-1", cmd); });
    REQUIRE(first.await_write(1));
    detach = std::async(std::launch::async, [&] { f.registry.detach_stream(session, &first); });
    REQUIRE(await_unpublished(*session));
    REQUIRE(f.registry.set_stream("agent-1", &second, second_context, "PEM-B") == session);
    first.release();
    REQUIRE(detach.wait_for(kBounded) == std::future_status::ready);
    CHECK(sender.get());
    std::lock_guard lock(session->stream_mu);
    CHECK(session->stream == &second);
    CHECK(session->server_context == second_context);
    CHECK(session->peer_cert_pem == "PEM-B");
}

TEST_CASE("a replaced stream's detach still waits for the write in flight",
          "[server][agent_registry][stream_write]") {
    FakeStream a;
    FakeStream b;
    a.park();
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &a);
    REQUIRE(session != nullptr);
    const auto cmd = command("c1");
    std::future<bool> sender;
    std::future<void> detach;
    ReleaseOnExit release{a};
    sender = std::async(std::launch::async, [&] { return f.registry.send_to("agent-1", cmd); });
    REQUIRE(a.await_write(1));
    REQUIRE(f.registry.set_stream("agent-1", &b) == session);
    detach = std::async(std::launch::async, [&] { f.registry.detach_stream(session, &a); });
    CHECK(detach.wait_for(kStillWaiting) == std::future_status::timeout);
    a.release();
    REQUIRE(detach.wait_for(kBounded) == std::future_status::ready);
    CHECK(sender.get());
    std::lock_guard lock(session->stream_mu);
    CHECK(session->stream == &b);
    CHECK(session->server_context == nullptr);
    CHECK(session->peer_cert_pem.empty());
}

TEST_CASE("the exit steps of a replaced stream act on that stream and session id only",
          "[server][agent_registry][stream_write]") {
    FakeStream older;
    FakeStream newer;
    Fixture f;
    f.add("agent-1");
    const auto session = f.registry.set_stream("agent-1", &older, nullptr, "", "sid-a");
    REQUIRE(f.registry.set_stream("agent-1", &newer, nullptr, "", "sid-b") == session);

    // Subscribe's two exit steps, for the older stream.
    f.registry.detach_stream(session, &older);
    CHECK_FALSE(f.registry.remove_agent_if_session("agent-1", "sid-a"));

    CHECK(f.registry.get_session("agent-1") == session);
    CHECK(f.registry.session_is("agent-1", "sid-b"));
    CHECK(f.registry.send_to("agent-1", command("c1")));
    CHECK(newer.events() == Events{"write c1", "returned c1"});
    CHECK(older.events().empty());
}

TEST_CASE("set_stream with a session id maps it and returns the session attached to",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    Fixture f;
    const auto added = f.add("agent-1");
    CHECK(f.registry.set_stream("agent-1", &stream, nullptr, "", "sid-1") == added);
    CHECK(f.registry.find_by_session("sid-1") == added);
    CHECK(f.registry.session_is("agent-1", "sid-1"));
    CHECK(f.registry.set_stream("agent-unknown", &stream, nullptr, "", "sid-2") == nullptr);
}

TEST_CASE("a gateway-routed session is queued and its stream is never written",
          "[server][agent_registry][stream_write]") {
    FakeStream stream;
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream, nullptr, "", "sid-1");
    REQUIRE(f.registry.set_gateway_route(
        "agent-1", "sid-1", "node-1",
        {std::string(yuzu::server::detail::kGatewayWireCapabilityDispatchTagV1)}));
    CHECK(f.registry.send_to("agent-1", command("c1")));
    const auto queued = f.registry.drain_gateway_pending();
    REQUIRE(queued.size() == 1u);
    CHECK(queued.front().agent_id == "agent-1");
    CHECK(queued.front().cmd.command_id() == "c1");
    CHECK(stream.events().empty());
}

// The handler itself needs a live RPC, so its use of the calls above is pinned on the source.
TEST_CASE("Subscribe publishes the stream with its session id and detaches it on every exit",
          "[server][agent_registry][stream_write]") {
    const auto body =
        definition(yuzu::test::source_scan::comment_free_source("agent_service_impl.cpp"),
                   "grpc::Status AgentServiceImpl::Subscribe(", "AgentServiceImpl::");

    const auto attach = body.find("registry_.set_stream(");
    const auto read_loop = body.find("while (stream->Read(");
    REQUIRE(attach != std::string_view::npos);
    REQUIRE(read_loop != std::string_view::npos);
    const auto attach_call = body.substr(attach, body.find(';', attach) - attach);
    CHECK(attach_call.find("session_id") != std::string_view::npos);
    // The scope guard: a detach_stream stands between the attach and the read loop, and so does the
    // instance that runs it.
    CHECK(body.find("detach_stream(", attach) < read_loop);
    CHECK(body.find("detach_on_exit{registry_, attached, stream}", attach) < read_loop);
    CHECK(body.find("registry_.map_session(") == std::string_view::npos);
    CHECK(body.find("clear_stream_if_session(") == std::string_view::npos);
}

// Neither shows in a final state, and a real cancel needs a live RPC, so both are pinned on the
// source. So is the order of the reap's try-lock and its cancel.
TEST_CASE("the registry publishes a stream and its session id together and registers a write's "
          "cancel before the write",
          "[server][agent_registry][stream_write]") {
    const std::string_view source =
        yuzu::test::source_scan::comment_free_source("agent_registry.cpp");
    const auto attach = definition(source, "AgentRegistry::set_stream(", "AgentRegistry::");
    constexpr std::string_view kHold = "std::lock_guard lock(mu_)";
    CHECK(yuzu::test::source_scan::count_occurrences(attach, kHold) == 1);
    const auto map = attach.find("map_session_locked(session_id, agent_id)");
    const auto publish = attach.find("session->stream = stream");
    REQUIRE(publish != std::string_view::npos);
    CHECK(attach.find(kHold) < map);
    CHECK(map < publish);
    CHECK(attach.find("map_session(") == std::string_view::npos);
    // No brace closes the scope that holds mu_ before the stream is published.
    int depth = 0;
    bool hold_closed = false;
    for (const char c : attach.substr(attach.find(kHold), publish - attach.find(kHold))) {
        depth += c == '{' ? 1 : c == '}' ? -1 : 0;
        hold_closed = hold_closed || depth < 0;
    }
    CHECK_FALSE(hold_closed);

    const auto deliver = definition(source, "AgentRegistry::deliver(", "AgentRegistry::");
    const auto registered = deliver.find("write_watchdog_.register_transfer(");
    const auto cancel = deliver.find("context->TryCancel()");
    const auto write = deliver.find("stream->Write(");
    REQUIRE(write != std::string_view::npos);
    CHECK(registered < cancel);
    CHECK(cancel < write);
    // The context the cancel borrows is read before the registration, and the registration is gone
    // before its result is read.
    const auto borrowed = deliver.find("context = s.server_context");
    CHECK(borrowed < registered);
    const auto reset = deliver.find("guard.reset()");
    const auto verdict = deliver.find("if (cancelled)");
    REQUIRE(verdict != std::string_view::npos);
    CHECK(write < reset);
    CHECK(reset < verdict);

    // The reap tries the write lock, never waits on it, and still cancels a stale session.
    const auto reap = definition(source, "AgentRegistry::reap_stale_sessions(", "AgentRegistry::");
    const auto try_lock = reap.find("std::unique_lock wlock(session->write_mu, std::try_to_lock)");
    const auto reap_cancel = reap.find("session->server_context->TryCancel()");
    REQUIRE(try_lock != std::string_view::npos);
    REQUIRE(reap_cancel != std::string_view::npos);
    CHECK(try_lock < reap_cancel);

    // The server builds the registry with the default sweep interval, so the default is not 0.
    const std::string_view header =
        yuzu::test::source_scan::comment_free_source("agent_registry.hpp");
    const auto interval = header.find("write_sweep_interval =");
    REQUIRE(interval != std::string_view::npos);
    CHECK(header.substr(interval, header.find(';', interval) - interval)
              .find("std::chrono::milliseconds{1000}") != std::string_view::npos);
}

// Governance F2: the direct path's protective route is decided from the server's own record of
// what it wrote to the stream, never from the answering frame.
TEST_CASE("take_protective_answer: once per protective command written to the stream, never "
          "for an ordinary or unknown command",
          "[server][agent_registry][stream_write][protective_route]") {
    FakeStream stream;
    Fixture f;
    f.add("agent-1");
    f.registry.set_stream("agent-1", &stream);
    auto prot = [](const std::string& id, const char* plugin, const char* action) {
        agent_pb::CommandRequest c;
        c.set_command_id(id);
        c.set_plugin(plugin);
        c.set_action(action);
        c.set_dispatch_tag("v1|ro|none|0123456789abcdef0123456789abcdef");
        return ClassifiedCommandTestAccess::make(std::move(c));
    };
    REQUIRE(f.registry.send_to("agent-1", prot("q1", "firewall", "quarantine")));
    REQUIRE(f.registry.send_to("agent-1", prot("g1", "__guard__", "push_rules")));
    REQUIRE(f.registry.send_to("agent-1", command("o1")));
    CHECK_FALSE(f.registry.take_protective_answer("agent-1", "o1"));     // ordinary
    CHECK_FALSE(f.registry.take_protective_answer("agent-1", "made-up")); // never sent
    CHECK_FALSE(f.registry.take_protective_answer("agent-2", "q1"));     // another agent
    CHECK(f.registry.take_protective_answer("agent-1", "q1"));
    CHECK_FALSE(f.registry.take_protective_answer("agent-1", "q1")); // consumed: one frame only
    // Gate 3 F6: a Guardian rule push is not recorded: its direct answer is dropped by the
    // Subscribe loop before the ingest gate, so a record would never be consumed.
    CHECK_FALSE(f.registry.take_protective_answer("agent-1", "g1"));
    // A write that failed is forgotten.
    stream.release(false);
    CHECK_FALSE(f.registry.send_to("agent-1", prot("q2", "firewall", "release")));
    CHECK_FALSE(f.registry.take_protective_answer("agent-1", "q2"));
    // Bounded: the oldest record is forgotten past the cap.
    stream.release(true);
    for (std::size_t i = 0; i <= AgentRegistry::kMaxProtectiveAwaiting; ++i)
        REQUIRE(f.registry.send_to("agent-1",
                                   prot("s" + std::to_string(i), "firewall", "quarantine_status")));
    CHECK_FALSE(f.registry.take_protective_answer("agent-1", "s0"));
    CHECK(f.registry.take_protective_answer(
        "agent-1", "s" + std::to_string(AgentRegistry::kMaxProtectiveAwaiting)));
}
