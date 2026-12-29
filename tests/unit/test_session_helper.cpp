// test_session_helper.cpp -- the user-session helper's loop, run in this process over an in-memory
// channel with the real fixture plugins. The "daemon" is the test: it sends frames and waits for the
// frames that answer them. No process, pipe or network; every wait is on a condition variable, and
// ordering comes from the frames (the long limit on a wait only turns a hang into a failure).

#include "local_dispatcher.hpp"
#include "session_helper.hpp"
#include "test_getenv.hpp"

#include <cert_coverage.hpp>
#include <session_bridge_wire.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/updater.hpp> // current_executable_path: fixtures belong to this build

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;
namespace wire = yuzu::shared::session_wire;
namespace fs = std::filesystem;

namespace {

constexpr auto kHang = 30s; // only a broken helper ever waits this long

#ifdef _WIN32
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

fs::path fixture_path(std::string_view base_name) {
    fs::path directory;
    if (const auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        directory = fs::path{build_root} / "tests";
    else
        directory = current_executable_path().parent_path();
    const auto fixture = directory / (std::string{base_name} + kPluginExt);
    INFO("Required compiled fixture: " << fixture.string());
    REQUIRE(fs::is_regular_file(fixture));
    return fs::absolute(fixture);
}

wire::PluginFile listed_file(const fs::path& path, std::string sha256 = {}) {
    const auto u8 = path.u8string();
    return {std::string{u8.begin(), u8.end()}, sha256.empty() ? sha256_file(path) : sha256};
}

wire::PluginFile listed(std::string_view base_name, std::string sha256 = {}) {
    return listed_file(fixture_path(base_name), std::move(sha256));
}

/// The real certificates plugin of this build, which the test executable depends on.
fs::path certificates_library() {
    fs::path root;
    if (const auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        root = fs::path{build_root};
    else
        root = current_executable_path().parent_path().parent_path();
    const auto library = root / "agents" / "plugins" / "certificates" / (std::string{"certificates"} + kPluginExt);
    INFO("Required compiled plugin: " << library.string());
    REQUIRE(fs::is_regular_file(library));
    return fs::absolute(library);
}

/// The two ends of one in-memory pipe. The helper's end is a HelperChannel; the test's end is below.
struct Wire {
    std::mutex mu;
    std::condition_variable changed;
    std::string to_helper;
    std::deque<wire::Frame> from_helper;
    bool closed{false};
};

class PipeEnd final : public HelperChannel {
public:
    explicit PipeEnd(std::shared_ptr<Wire> w) : wire_{std::move(w)} {}

    std::optional<std::uint32_t> peer_session_id() override { return std::nullopt; }
    ChannelStatus send(std::span<const std::byte> data,
                       std::chrono::steady_clock::time_point) override {
        const auto frame = wire::decode_frame(data);
        if (frame)
            if (const auto* row = std::get_if<wire::Row>(&frame->body); row && row->text == "send|throws")
                throw std::runtime_error{"send failed"};
        const std::lock_guard lock(wire_->mu);
        if (wire_->closed || !frame)
            return ChannelStatus::closed;
        wire_->from_helper.push_back(*frame);
        wire_->changed.notify_all();
        return ChannelStatus::ok;
    }
    ChannelRead recv(std::span<std::byte> buffer,
                     std::chrono::steady_clock::time_point until) override {
        std::unique_lock lock(wire_->mu);
        const auto ready = [&] { return wire_->closed || !wire_->to_helper.empty(); };
        if (until == (std::chrono::steady_clock::time_point::max)())
            wire_->changed.wait(lock, ready);
        else if (!wire_->changed.wait_until(lock, until, ready))
            return {ChannelStatus::timeout, 0};
        if (wire_->to_helper.empty())
            return {ChannelStatus::closed, 0};
        const std::size_t n = (std::min)(buffer.size(), wire_->to_helper.size());
        std::memcpy(buffer.data(), wire_->to_helper.data(), n);
        wire_->to_helper.erase(0, n);
        return {ChannelStatus::ok, n};
    }
    void close() noexcept override {
        const std::lock_guard lock(wire_->mu);
        wire_->closed = true;
        wire_->changed.notify_all();
    }

private:
    std::shared_ptr<Wire> wire_;
};

/// One helper loop running on its own thread, and the test's end of its channel.
struct Run {
    std::shared_ptr<Wire> pipe{std::make_shared<Wire>()};
    PipeEnd end{pipe};
    std::future<HelperExit> done;
    std::vector<std::thread> workers;

    explicit Run(HelperTimes times = {60s, 5s}) {
        done = std::async(std::launch::async,
                          [this, times] { return run_session_helper(end, times); });
    }
    ~Run() {
        end.close();
        (void)finish();
    }
    Run(const Run&) = delete;
    Run& operator=(const Run&) = delete;

    void send(std::uint32_t id, wire::Body body) {
        const auto frame = wire::encode_frame({id, std::move(body)});
        REQUIRE(frame);
        const std::lock_guard lock(pipe->mu);
        pipe->to_helper += *frame;
        pipe->changed.notify_all();
    }
    /// The first frame from the helper whose body is a T that `match` accepts; removed.
    template <class T, class Match> std::optional<std::pair<std::uint32_t, T>> take(Match match) {
        std::unique_lock lock(pipe->mu);
        std::optional<std::pair<std::uint32_t, T>> found;
        pipe->changed.wait_for(lock, kHang, [&] {
            for (auto it = pipe->from_helper.begin(); it != pipe->from_helper.end(); ++it)
                if (const auto* body = std::get_if<T>(&it->body); body && match(it->id, *body)) {
                    found = std::pair{it->id, *body};
                    pipe->from_helper.erase(it);
                    return true;
                }
            return false;
        });
        return found;
    }
    template <class T> std::optional<std::pair<std::uint32_t, T>> take_any() {
        return take<T>([](std::uint32_t, const T&) { return true; });
    }
    /// The rows a run sent, in order, up to and including its StreamEnd.
    std::pair<std::vector<std::string>, std::int32_t> rows_until_end(std::uint32_t id) {
        std::vector<std::string> rows;
        for (;;) {
            std::unique_lock lock(pipe->mu);
            std::optional<wire::Frame> next;
            pipe->changed.wait_for(lock, kHang, [&] {
                for (auto it = pipe->from_helper.begin(); it != pipe->from_helper.end(); ++it)
                    if (it->id == id && (std::holds_alternative<wire::Row>(it->body) ||
                                         std::holds_alternative<wire::StreamEnd>(it->body))) {
                        next = *it;
                        pipe->from_helper.erase(it);
                        return true;
                    }
                return false;
            });
            REQUIRE(next);
            if (const auto* row = std::get_if<wire::Row>(&next->body))
                rows.push_back(row->text);
            else
                return {rows, std::get<wire::StreamEnd>(next->body).rc};
        }
    }
    HelperExit finish() {
        if (!done.valid())
            return {};
        auto exit = done.get();
        for (auto& worker : exit.workers)
            worker.join();
        exit.workers.clear();
        return exit;
    }

    /// Hello, and the names the helper answers with.
    std::vector<std::string> hello(std::vector<wire::PluginFile> plugins) {
        send(0, wire::Hello{std::move(plugins)});
        const auto ack = take_any<wire::HelloAck>();
        REQUIRE(ack);
        return ack->second.names;
    }
    wire::Result call(std::uint32_t id, std::string action, std::vector<wire::KeyValue> params = {},
                      std::vector<wire::KeyValue> kv = {}, std::uint32_t deadline_s = 30,
                      std::string plugin = "session_fixture") {
        send(id, wire::Call{std::move(plugin), std::move(action), deadline_s, std::move(params),
                            std::move(kv)});
        const auto result = take<wire::Result>([id](std::uint32_t got, const wire::Result&) {
            return got == id;
        });
        REQUIRE(result);
        return result->second;
    }
    void start(std::uint32_t id, std::string mode, std::vector<wire::KeyValue> kv = {},
               std::string collector = "ask_collector") {
        send(id, wire::StreamStart{"session_fixture", std::move(collector), 1'900'000'000,
                                   {{"mode", std::move(mode)}}, std::move(kv)});
    }
};

std::string lines_of(const wire::Result& r) { return r.output; }

const std::vector<wire::KeyValue> kPrefOne{{"fixture_pref", "one"}};
const std::vector<wire::KeyValue> kPrefTwo{{"fixture_pref", "two"}};

} // namespace

TEST_CASE("session helper: only the listed files are loaded, by hash", "[session_helper][load]") {
    // Checked first: nothing in this process may have mapped the unlisted fixture before.
    REQUIRE(yuzu::test::get_env("YUZU_TEST_UNLISTED_FIXTURE_LOADED") == nullptr);
    {
        Run run;
        // The unlisted fixture sits beside the listed one and is never named.
        CHECK(run.hello({listed("session_fixture_plugin")}) ==
              std::vector<std::string>{"session_fixture"});
        CHECK(yuzu::test::get_env("YUZU_TEST_UNLISTED_FIXTURE_LOADED") == nullptr);
        const auto refused = run.call(1, "ask", {}, {}, 30, "unlisted_fixture");
        CHECK(refused.rc == 1);
        CHECK(refused.output == "status|error|not a session action");
    }
    SECTION("a hash that does not match is refused before the library is mapped") {
        Run run;
        CHECK(run.hello({listed("session_fixture_plugin", std::string(64, '0'))}).empty());
    }
    SECTION("a listed plugin with nothing for this OS is unloaded and refused") {
        Run run;
        CHECK(run.hello({listed("abi3_fixture_plugin"), listed("session_fixture_plugin")}) ==
              std::vector<std::string>{"session_fixture"});
    }
    SECTION("the control: the unlisted fixture does set the variable when it is loaded") {
        auto result = PluginLoader::load_listed(
            std::vector<ListedPlugin>{{fixture_path("unlisted_fixture_plugin"),
                                       sha256_file(fixture_path("unlisted_fixture_plugin"))}});
        REQUIRE(result.errors.empty());
        CHECK(yuzu::test::get_env("YUZU_TEST_UNLISTED_FIXTURE_LOADED") != nullptr);
    }
}

TEST_CASE("session helper: the memory store creates no file and config reads answer null",
          "[session_helper][store]") {
    const auto before = fs::exists(fs::current_path() / ":memory:");
    {
        auto store = KvStore::open(":memory:");
        REQUIRE(store);
        CHECK(store->set("p", "k", "v"));
    }
    CHECK(fs::exists(fs::current_path() / ":memory:") == before);
    CHECK_FALSE(fs::exists(fs::current_path() / ":memory:-wal"));
    CHECK_FALSE(fs::exists(fs::current_path() / ":memory:-shm"));

    Run run;
    run.hello({listed("session_fixture_plugin")});
    CHECK(lines_of(run.call(1, "ask", {{"mode", "config"}})) == "echo|ask\nconfig|null");
}

TEST_CASE("session helper: a call runs a session action and refuses the rest",
          "[session_helper][call]") {
    Run run;
    run.hello({listed("session_fixture_plugin")});

    SECTION("a flagged action runs, and its typed result and captured output come back") {
        const auto result = run.call(1, "ask");
        CHECK(result.rc == 0);
        CHECK(result.output == "echo|ask");
        CHECK(result.truncated == 0);
    }
    SECTION("an unflagged action is refused") {
        const auto result = run.call(1, "local");
        CHECK(result.rc == 1);
        CHECK(result.output == "status|error|not a session action");
        CHECK(result.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        // and the helper goes on
        CHECK(run.call(2, "ask").rc == 0);
    }
    SECTION("a plugin that throws is a failed call, and the helper keeps serving") {
        const auto result = run.call(1, "ask", {{"mode", "throw"}});
        CHECK(result.rc == 1);
        CHECK(result.output == "status|error|plugin threw exception");
        CHECK(run.call(2, "ask").rc == 0);
    }
    SECTION("more output than a call may capture is one Result with truncated set") {
        const auto result = run.call(1, "ask", {{"mode", "big"}});
        CHECK(result.truncated == 1);
        CHECK(result.output.size() <= wire::kResultOutputMax);
        CHECK(result.output.size() > 900 * 1024);
        CHECK(run.call(2, "ask").rc == 0); // never a failed frame
    }
    SECTION("the plugin sees the time left, positive and within the call's deadline") {
        const auto result = run.call(1, "ask", {{"mode", "time_left"}}, {}, 30);
        const auto at = result.output.find("left|");
        REQUIRE(at != std::string::npos);
        const long left = std::stol(result.output.substr(at + 5));
        CHECK(left > 0);
        CHECK(left <= 30'000);
    }
}

TEST_CASE("session helper: a plugin run by the daemon itself is told there is no deadline",
          "[session_helper][call]") {
    auto loaded = PluginLoader::load_listed(std::vector<ListedPlugin>{
        {fixture_path("session_fixture_plugin"), sha256_file(fixture_path("session_fixture_plugin"))}});
    REQUIRE(loaded.loaded.size() == 1);
    const std::vector<YuzuParam> params{{"mode", "time_left"}};
    // `local` is not a session action, so the daemon runs it in this process.
    const auto result = LocalDispatcher{}.run(loaded.loaded.front().descriptor(), "local", params);
    CHECK(result.rc == 0);
    CHECK(result.captured == "echo|local\nleft|-1");
}

TEST_CASE("session helper: the plugin reads the daemon's values, as one live mirror",
          "[session_helper][storage]") {
    Run run;
    run.hello({listed("session_fixture_plugin")});

    // cutover-ok: a key the daemon removes between two calls of this one run
    SECTION("a value changes between two calls, and a key the daemon no longer has is gone") {
        CHECK(lines_of(run.call(1, "ask", {{"mode", "pref"}}, kPrefOne)) == "echo|ask\npref|one");
        CHECK(lines_of(run.call(2, "ask", {{"mode", "pref"}}, kPrefTwo)) == "echo|ask\npref|two");
        CHECK(lines_of(run.call(3, "ask", {{"mode", "pref"}}, {})) == "echo|ask\npref|");
    }
    SECTION("a plugin's own write stays in the helper and the next snapshot replaces it") {
        CHECK(run.call(1, "ask", {{"mode", "write_pref"}}, kPrefOne).rc == 0);
        CHECK(lines_of(run.call(2, "ask", {{"mode", "pref"}}, kPrefOne)) == "echo|ask\npref|one");
    }
    SECTION("a key the plugin did not declare is never written") {
        const std::vector<wire::KeyValue> other{{"not_declared", "x"}, {"fixture_pref", "one"}};
        CHECK(lines_of(run.call(1, "ask", {{"mode", "pref"}}, other)) == "echo|ask\npref|one");
    }
    SECTION("a collector reads what its own StreamStart carried") {
        run.start(1, "pref", kPrefOne);
        CHECK(run.rows_until_end(1) ==
              std::pair{std::vector<std::string>{"pref|one"}, std::int32_t{YUZU_COLLECT_DONE}});
        run.start(2, "pref", kPrefTwo); // a second start with a changed snapshot
        CHECK(run.rows_until_end(2) ==
              std::pair{std::vector<std::string>{"pref|two"}, std::int32_t{YUZU_COLLECT_DONE}});
    }
}

TEST_CASE("session helper: a run in progress sees the newest snapshot and never an older one",
          "[session_helper][storage]") {
    Run run;
    run.hello({listed("session_fixture_plugin")});

    run.start(1, "hold_pref", kPrefOne); // A reads 1, then holds
    REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
        return id == 1 && r.text == "ready|1";
    }));
    run.start(2, "pref", kPrefTwo); // B starts later with 2, and reads 2 (never before its snapshot)
    CHECK(run.rows_until_end(2).first == std::vector<std::string>{"pref|two"});
    // The release call carries the snapshot the daemon read last, in frame order.
    CHECK(run.call(3, "ask", {{"mode", "release"}}, kPrefTwo).rc == 0);
    const auto [rows, rc] = run.rows_until_end(1);
    CHECK(rc == YUZU_COLLECT_DONE);
    // A's first read was 1, and its next is the live mirror's 2: it never returns to 1.
    CHECK(rows == std::vector<std::string>{"pref|one", "pref|two"});
}

TEST_CASE("session helper: a collector's rows, budgets and cancellation", "[session_helper][stream]") {
    Run run;
    run.hello({listed("session_fixture_plugin")});

    SECTION("it receives the context its plugin was initialised with") {
        run.start(1, "ctx");
        CHECK(run.rows_until_end(1).first == std::vector<std::string>{"ctx|same"});
    }
    SECTION("the end code is the collector's, clamped") {
        run.start(1, "decline");
        CHECK(run.rows_until_end(1) == std::pair{std::vector<std::string>{}, std::int32_t{YUZU_COLLECT_DECLINED}});
        run.start(2, "suppress");
        CHECK(run.rows_until_end(2).second == YUZU_COLLECT_SUPPRESSED);
        run.start(3, "retry");
        CHECK(run.rows_until_end(3).second == YUZU_COLLECT_RETRY);
    }
    SECTION("a collector that throws ends in RETRY and the helper keeps serving") {
        run.start(1, "throw");
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_RETRY);
        CHECK(run.call(2, "ask").rc == 0);
    }
    SECTION("an unknown collector ends in RETRY") {
        run.start(1, "done", {}, "no_such_collector");
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_RETRY);
    }
    SECTION("emit past YUZU_STREAM_MAX_ROWS, past YUZU_STREAM_MAX_BYTES or over a row refuses") {
        run.start(1, "rows");
        const auto [rows, rc] = run.rows_until_end(1);
        CHECK(rows.size() == YUZU_STREAM_MAX_ROWS);
        CHECK(rc == YUZU_COLLECT_DONE);

        run.start(2, "bytes");
        CHECK(run.rows_until_end(2).first.size() == 8); // 8 x 4000 bytes fit in 32768, not 9

        run.start(3, "bigrow");
        CHECK(run.rows_until_end(3).first == std::vector<std::string>{"refused|1"});
    }
    SECTION("a row the host could not send is refused and not counted") {
        run.start(1, "send_throws");
        const auto [rows, rc] = run.rows_until_end(1);
        CHECK(rc == YUZU_COLLECT_DONE);
        CHECK(rows.size() == YUZU_STREAM_MAX_ROWS);
        REQUIRE_FALSE(rows.empty());
        CHECK(rows.front() == "r|0");

        run.start(2, "answer"); // the channel still sends after the thrown send
        CHECK(run.rows_until_end(2).first == std::vector<std::string>{"answer|yes"});
    }
    SECTION("a callback that throws when called at once is refused") {
        run.start(1, "cb_throws");
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        run.send(1, wire::Cancel{});
        CHECK(run.call(2, "ask", {{"mode", "release"}}).rc == 0);
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_DONE);
        CHECK(run.call(3, "ask").rc == 0); // the helper still serves
    }
    SECTION("a callback that throws when the Cancel arrives does not end the helper") {
        run.start(1, "cb_throws_later");
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        run.send(1, wire::Cancel{});
        CHECK(run.call(2, "ask", {{"mode", "release"}}).rc == 0);
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_DONE);
        run.start(3, "answer"); // the helper still serves a run
        CHECK(run.rows_until_end(3).first == std::vector<std::string>{"answer|yes"});
    }
    SECTION("a Cancel fires the registered callback once, and the collector then ends in RETRY") {
        run.start(1, "cancel");
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        run.send(1, wire::Cancel{}); // after the row: ordered by frames
        const auto [rows, rc] = run.rows_until_end(1);
        CHECK(rows.empty());
        CHECK(rc == YUZU_COLLECT_RETRY);
    }
    SECTION("a callback registered after the cancel fires at once") {
        run.start(1, "late_cb");
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        run.send(1, wire::Cancel{});
        CHECK(run.call(2, "ask", {{"mode", "release"}}).rc == 0);
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_DONE);
    }
    SECTION("clearing the callback returns only after a call of it in progress has finished") {
        run.start(1, "cb_clear");
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        run.send(1, wire::Cancel{});
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_DONE);
    }
    SECTION("a Cancel for a call, or for nothing, changes nothing") {
        run.send(9, wire::Cancel{});
        CHECK(run.call(1, "ask").rc == 0);
    }
}

TEST_CASE("session helper: a standing collector runs one slice and answers a Cancel once",
          "[session_helper][stream][standing]") {
    Run run;
    run.hello({listed("session_fixture_plugin")});

    SECTION("a slice sends its rows and ends in DONE, run after run") {
        const std::vector<std::string> slice{"foreground|a.exe|1000", "foreground|b.exe|2000"};
        run.start(1, "slice", {}, "tick_collector");
        CHECK(run.rows_until_end(1) == std::pair{slice, std::int32_t{YUZU_COLLECT_DONE}});
        run.start(2, "slice", {}, "tick_collector");
        CHECK(run.rows_until_end(2) == std::pair{slice, std::int32_t{YUZU_COLLECT_DONE}});
    }
    SECTION("a Cancel after the callback is registered runs it once and refuses the later row") {
        run.start(1, "cancel_then_emit", {}, "tick_collector");
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        run.send(1, wire::Cancel{}); // after the row: ordered by frames
        CHECK(run.call(2, "ask", {{"mode", "release"}}).rc == 0);
        // DONE: the callback ran exactly once and the emit after the cancel was refused
        CHECK(run.rows_until_end(1) ==
              std::pair{std::vector<std::string>{}, std::int32_t{YUZU_COLLECT_DONE}});

        run.start(3, "slice", {}, "tick_collector"); // the helper serves a second run
        CHECK(run.rows_until_end(3).first.size() == 2);
    }
}

TEST_CASE("session helper: it leaves when idle, when told, or when the channel closes",
          "[session_helper][exit]") {
    SECTION("with nothing to do it says Bye and returns") {
        Run run{HelperTimes{20ms, 5s}};
        run.hello({listed("session_fixture_plugin")});
        REQUIRE(run.take_any<wire::HelperBye>());
        CHECK(run.finish().end == HelperEnd::idle);
    }
    SECTION("a helper with work does not idle out") {
        Run run{HelperTimes{250ms, 5s}};
        // Hello and the run are queued together, so the helper has work before its idle time can pass.
        run.send(0, wire::Hello{{listed("session_fixture_plugin")}});
        run.start(1, "hold_pref", kPrefOne);
        REQUIRE(run.take_any<wire::HelloAck>());
        REQUIRE(run.take<wire::Row>([](std::uint32_t id, const wire::Row& r) {
            return id == 1 && r.text == "ready|1";
        }));
        // It is held, so the idle clock is not running: the only frames are the run's own.
        CHECK(run.call(2, "ask", {{"mode", "release"}}, kPrefOne).rc == 0);
        CHECK(run.rows_until_end(1).second == YUZU_COLLECT_DONE);
        CHECK(run.take_any<wire::HelperBye>()); // now idle: it leaves
        CHECK(run.finish().end == HelperEnd::idle);
    }
    SECTION("a closed channel ends it at once") {
        Run run;
        run.hello({listed("session_fixture_plugin")});
        run.end.close();
        CHECK(run.finish().end == HelperEnd::channel_closed);
    }
    SECTION("Bye from the daemon ends it") {
        Run run;
        run.hello({listed("session_fixture_plugin")});
        run.send(0, wire::Bye{});
        CHECK(run.finish().end == HelperEnd::channel_closed);
    }
    SECTION("a call that outlives its deadline by the grace makes it leave") {
        Run run{HelperTimes{60s, 20ms}};
        run.hello({listed("session_fixture_plugin")});
        run.send(1, wire::Call{"session_fixture", "ask", 0, {{"mode", "hold"}}, {}});
        auto exit = run.done.get();
        CHECK(exit.end == HelperEnd::wedged);
        CHECK(exit.workers.size() == 1); // still in the plugin; the process would end with it
        // Let the held call go, as the end of the process would.
        auto loaded = PluginLoader::load_listed(std::vector<ListedPlugin>{
            {fixture_path("session_fixture_plugin"), sha256_file(fixture_path("session_fixture_plugin"))}});
        REQUIRE(loaded.loaded.size() == 1);
        const std::vector<YuzuParam> params{{"mode", "release"}};
        (void)LocalDispatcher{}.run(loaded.loaded.front().descriptor(), "local", params);
        for (auto& worker : exit.workers)
            worker.join();
    }
}

TEST_CASE("session helper: the first frame is Hello, once", "[session_helper][protocol]") {
    SECTION("a Call before Hello closes the channel") {
        Run run;
        run.send(1, wire::Call{"session_fixture", "ask", 30, {}, {}});
        CHECK(run.finish().end == HelperEnd::protocol_error);
        CHECK(run.pipe->closed);
    }
    SECTION("a second Hello closes the channel") {
        Run run;
        run.hello({listed("session_fixture_plugin")});
        run.send(0, wire::Hello{});
        CHECK(run.finish().end == HelperEnd::protocol_error);
        CHECK(run.pipe->closed);
    }
    SECTION("a frame only a helper sends, or garbage, closes the channel") {
        Run run;
        run.hello({listed("session_fixture_plugin")});
        run.send(1, wire::Result{});
        CHECK(run.finish().end == HelperEnd::protocol_error);

        Run garbage;
        garbage.hello({listed("session_fixture_plugin")});
        {
            const std::lock_guard lock(garbage.pipe->mu);
            garbage.pipe->to_helper += std::string("\x05\x00\x00\x00\x7F\x00\x00\x00\x00", 9);
            garbage.pipe->changed.notify_all();
        }
        CHECK(garbage.finish().end == HelperEnd::protocol_error);
    }
}

// ---- the real certificates plugin: certificates.login_keychain runs in the helper (ADR-3003) ----

#if defined(__APPLE__)
namespace {

/// The non-empty lines of a call's captured output.
std::vector<std::string> output_rows(const wire::Result& r) {
    std::vector<std::string> rows;
    for (std::size_t at = 0; at < r.output.size();) {
        const auto end = (std::min)(r.output.find('\n', at), r.output.size());
        if (end > at)
            rows.push_back(r.output.substr(at, end - at));
        at = end + 1;
    }
    return rows;
}

} // namespace

// Both calls read the test account's own login keychain, read only; the rows stay in this process.
TEST_CASE("session helper: login_keychain answers in the helper, inside the call's capture cap",
          "[session_helper][certificates_login_keychain]") {
    Run run;
    REQUIRE(run.hello({listed_file(certificates_library())}) == std::vector<std::string>{"certificates"});
    const auto result = run.call(1, "login_keychain", {}, {}, 90, "certificates");
    CHECK(result.rc == 0);
    CHECK(result.truncated == 0);
    CHECK(result.output.size() <= wire::kCallCaptureCap);
    const auto rows = output_rows(result);
    REQUIRE_FALSE(rows.empty());
    INFO(rows.back());
    if (rows.back().starts_with("discover|busy|")) // a loaded host answers busy and reads nothing
        return;
    CHECK(rows.back().starts_with("discover|ok|"));
    const auto is_login = [](const std::string& row) { return row.starts_with("coverage|mac:login|"); };
    REQUIRE(std::ranges::count_if(rows, is_login) == 1);
    // coverage|<id>|<kind>|<state>|...: the state is one of the closed tokens
    const auto& login = *std::ranges::find_if(rows, is_login);
    std::size_t at = 0;
    for (int column = 0; column < 3; ++column)
        at = login.find('|', at) + 1;
    const std::string_view state = std::string_view{login}.substr(at, login.find('|', at) - at);
    CHECK(std::ranges::find(yuzu::shared::cert::kCoverageStateTokens, state) !=
          yuzu::shared::cert::kCoverageStateTokens.end());
}

// A call with no time left for a read: the 2 s the plugin holds back leave a budget of zero, whatever the clock says.
TEST_CASE("session helper: login_keychain with no time left answers a cursor and reads no certificate",
          "[session_helper][certificates_login_keychain]") {
    Run run{HelperTimes{60s, 60s}}; // the grace outlasts the call, so the helper never calls it wedged
    REQUIRE(run.hello({listed_file(certificates_library())}) == std::vector<std::string>{"certificates"});
    const auto result = run.call(1, "login_keychain", {}, {}, 1, "certificates");
    CHECK(result.truncated == 0);
    const auto rows = output_rows(result);
    REQUIRE_FALSE(rows.empty());
    INFO(rows.back());
    if (rows.back().starts_with("discover|busy|"))
        return;
    CHECK(rows.back().starts_with("discover|ok|"));
    CHECK(rows.back().find("|coverage=partial|") != std::string::npos);
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row.starts_with("cursor|"); }));
    // no row of a certificate: only coverage, the cursor and the trailer
    CHECK(std::ranges::all_of(rows, [](const std::string& row) {
        return row.starts_with("coverage|") || row.starts_with("cursor|") || row.starts_with("discover|");
    }));
}
#else
TEST_CASE("session helper: certificates declares nothing for this OS, so login_keychain is refused",
          "[session_helper][certificates_login_keychain]") {
    Run run;
    CHECK(run.hello({listed_file(certificates_library())}).empty());
    const auto refused = run.call(1, "login_keychain", {}, {}, 30, "certificates");
    CHECK(refused.rc == 1);
    CHECK(refused.output == "status|error|not a session action");
}
#endif
