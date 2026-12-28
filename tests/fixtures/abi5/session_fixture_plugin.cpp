// Fixture plugin for the session bridge (ABI v5): one action that runs in a user session, one
// ordinary action, a collector with its result and cancel actions, and a standing collector (one
// no session action names) with its result and switch actions, on all three OS bits.
// What an action or a collector does is chosen by its `mode` parameter, so one library serves every
// test. Built a second time with -DYUZU_SESSION_FIXTURE_INVALID as a plugin whose session table names
// an action it does not list, which PluginLoader must refuse.
// Not shipped; built only when -Dbuild_tests=true.

#include <yuzu/plugin.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <format>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr uint32_t kAllOs =
    YUZU_SESSION_OS_LINUX | YUZU_SESSION_OS_MACOS | YUZU_SESSION_OS_WINDOWS;

#ifdef YUZU_SESSION_FIXTURE_INVALID
constexpr const char* kName = "session_invalid_fixture";
constexpr const char* kFlaggedAction = "missing";
#else
constexpr const char* kName = "session_fixture";
constexpr const char* kFlaggedAction = "ask";
#endif

/// How many times `release` has run. A run that holds waits for the count to pass the value it
/// started at, so nothing here is reset between tests and nothing is timed.
struct Releases {
    std::mutex mu;
    std::condition_variable changed;
    std::uint64_t count{0};

    std::uint64_t now() {
        const std::lock_guard lock(mu);
        return count;
    }
    void release() {
        {
            const std::lock_guard lock(mu);
            ++count;
        }
        changed.notify_all();
    }
    void wait_past(std::uint64_t seen) {
        std::unique_lock lock(mu);
        changed.wait(lock, [&] { return count > seen; });
    }
    /// As wait_past(), but a `release` that came before the caller looked cannot hold it for good.
    void wait_past_for(std::uint64_t seen, std::chrono::seconds limit) {
        std::unique_lock lock(mu);
        changed.wait_for(lock, limit, [&] { return count > seen; });
    }
};
Releases g_releases;

std::string param(const YuzuParam* params, size_t n, std::string_view key) {
    for (size_t i = 0; i < n; ++i)
        if (params[i].key != nullptr && key == params[i].key)
            return params[i].value != nullptr ? params[i].value : "";
    return {};
}

/// What a cancel callback sets, for a collector that waits for its own cancellation.
struct CancelWait {
    std::mutex mu;
    std::condition_variable changed;
    bool fired{false};
    static void fire(void* self) {
        auto* w = static_cast<CancelWait*>(self);
        {
            const std::lock_guard lock(w->mu);
            w->fired = true;
        }
        w->changed.notify_all();
    }
};

/// The context the plugin's init() received: a collector must be handed the very same one.
YuzuPluginContext* g_init_context = nullptr;

std::string pref_row(YuzuPluginContext* plugin) {
    return "pref|" + yuzu::PluginContext{plugin}.storage_get("fixture_pref");
}

int ask_collector(YuzuPluginContext* plugin, YuzuStreamContext* stream, const YuzuParam* params,
                  size_t n) {
    const std::string mode = param(params, n, "mode");
    yuzu::StreamContext s{stream};
    if (mode == "answer") {
        s.emit("answer|yes");
        return YUZU_COLLECT_DONE;
    }
    if (mode == "decline")
        return YUZU_COLLECT_DECLINED;
    if (mode == "suppress")
        return YUZU_COLLECT_SUPPRESSED;
    if (mode == "retry") {
        s.emit("answer|discarded");
        return YUZU_COLLECT_RETRY;
    }
    if (mode == "pref") {
        s.emit(pref_row(plugin));
        return YUZU_COLLECT_DONE;
    }
    if (mode == "hold_pref") { // reads, waits for `release`, reads again
        const auto seen = g_releases.now();
        s.emit(pref_row(plugin));
        s.emit("ready|1");
        g_releases.wait_past(seen);
        s.emit(pref_row(plugin));
        return YUZU_COLLECT_DONE;
    }
    if (mode == "cancel") { // says it is ready, then waits for its callback
        CancelWait wait;
        s.on_cancel(&CancelWait::fire, &wait);
        s.emit("ready|1");
        {
            std::unique_lock lock(wait.mu);
            wait.changed.wait(lock, [&] { return wait.fired; });
        }
        s.on_cancel(nullptr, nullptr);
        return YUZU_COLLECT_RETRY;
    }
    if (mode == "ignore_cancel") { // says it is ready, then waits for `release` and ignores Cancel
        const auto seen = g_releases.now();
        s.emit("ready|1");
        g_releases.wait_past(seen);
        return YUZU_COLLECT_RETRY;
    }
    if (mode == "ctx") {
        s.emit(plugin == g_init_context ? "ctx|same" : "ctx|other");
        return YUZU_COLLECT_DONE;
    }
    if (mode == "late_cb") { // cancelled before it registers: the callback must fire at once
        const auto seen = g_releases.now();
        s.emit("ready|1");
        g_releases.wait_past(seen); // the test cancels this run, then releases it
        CancelWait wait;
        s.on_cancel(&CancelWait::fire, &wait);
        s.on_cancel(nullptr, nullptr);
        std::lock_guard lock(wait.mu);
        return wait.fired ? YUZU_COLLECT_DONE : YUZU_COLLECT_RETRY;
    }
    if (mode == "cb_clear") { // clearing the callback waits for a call of it that is in progress
        struct Slow {
            std::mutex mu;
            std::condition_variable changed;
            bool entered{false}, clearing{false}, clear_returned{false}, finished{false},
                overlapped{false};
            static void fire(void* self) {
                auto* w = static_cast<Slow*>(self);
                std::unique_lock lock(w->mu);
                w->entered = true;
                w->changed.notify_all();
                w->changed.wait(lock, [&] { return w->clearing; });
                // A correct clear is still waiting for this call, so clear_returned stays false;
                // this wait only ends early when it is not.
                w->changed.wait_for(lock, std::chrono::milliseconds{100},
                                    [&] { return w->clear_returned; });
                w->overlapped = w->clear_returned;
                w->finished = true;
                w->changed.notify_all();
            }
        } slow;
        s.on_cancel(&Slow::fire, &slow);
        s.emit("ready|1");
        {
            std::unique_lock lock(slow.mu);
            slow.changed.wait(lock, [&] { return slow.entered; });
            slow.clearing = true;
            slow.changed.notify_all();
        }
        s.on_cancel(nullptr, nullptr); // must not return while fire() is running
        std::unique_lock lock(slow.mu);
        slow.clear_returned = true;
        slow.changed.notify_all();
        return slow.finished && !slow.overlapped ? YUZU_COLLECT_DONE : YUZU_COLLECT_RETRY;
    }
    if (mode == "rows") { // more rows than the budget allows: the refused ones tell it so
        for (int i = 0; i < 70; ++i)
            if (!s.emit(std::format("r|{}", i)))
                break;
        return YUZU_COLLECT_DONE;
    }
    if (mode == "send_throws") { // a row the host could not send is refused and not counted
        if (s.emit("send|throws"))
            return YUZU_COLLECT_DECLINED;
        for (int i = 0; i < 70; ++i)
            if (!s.emit(std::format("r|{}", i)))
                break;
        return YUZU_COLLECT_DONE;
    }
    if (mode == "cb_throws") { // a callback that throws when called at once is refused
        const auto seen = g_releases.now();
        s.emit("ready|1");
        // the test cancels this run, then releases it; the wait is bounded so a failed check
        // before the release cannot hold the harness's teardown
        g_releases.wait_past_for(seen, std::chrono::seconds{30});
        return s.on_cancel([](void*) { throw std::runtime_error{"cancel callback"}; }, nullptr)
                   ? YUZU_COLLECT_RETRY
                   : YUZU_COLLECT_DONE;
    }
    if (mode == "cb_throws_later") { // a callback that throws when the Cancel arrives
        const auto seen = g_releases.now();
        s.on_cancel([](void*) { throw std::runtime_error{"cancel callback"}; }, nullptr);
        s.emit("ready|1");
        // the test cancels this run, then releases it; the wait is bounded so a failed check
        // before the release cannot hold the harness's teardown
        g_releases.wait_past_for(seen, std::chrono::seconds{30});
        s.on_cancel(nullptr, nullptr);
        return YUZU_COLLECT_DONE;
    }
    if (mode == "bytes") { // 4000-byte rows: eight fit in 32768 bytes, the ninth does not
        const std::string row = "k|" + std::string(3998, 'x');
        for (int i = 0; i < 10; ++i)
            if (!s.emit(row))
                break;
        return YUZU_COLLECT_DONE;
    }
    if (mode == "bigrow") { // over the row limit: refused, and the run goes on
        const bool refused = !s.emit("k|" + std::string(4100, 'x'));
        s.emit(refused ? "refused|1" : "refused|0");
        return YUZU_COLLECT_DONE;
    }
    if (mode == "throw")
        throw std::runtime_error("collector failed");
    return YUZU_COLLECT_DONE;
}

/// A standing collector: one slice of rows per run, and no session action names it.
int tick_collector(YuzuPluginContext*, YuzuStreamContext* stream, const YuzuParam* params,
                   size_t n) {
    yuzu::StreamContext s{stream};
    if (param(params, n, "mode") == "cancel_then_emit") {
        // The callback is registered before the first row, so a Cancel after that row finds it.
        std::atomic<int> fired{0};
        s.on_cancel([](void* self) { ++*static_cast<std::atomic<int>*>(self); }, &fired);
        const auto seen = g_releases.now();
        s.emit("ready|1");
        // the test cancels this run, then releases it; the wait is bounded so a failed check
        // before the release cannot hold the harness's teardown
        g_releases.wait_past_for(seen, std::chrono::seconds{30});
        const bool refused = !s.emit("late|1");
        s.on_cancel(nullptr, nullptr);
        return refused && fired.load() == 1 ? YUZU_COLLECT_DONE : YUZU_COLLECT_RETRY;
    }
    s.emit("foreground|a.exe|1000");
    s.emit("foreground|b.exe|2000");
    return YUZU_COLLECT_DONE;
}

const YuzuSessionAction kSessionActions[] = {{kFlaggedAction, kAllOs, 30, "ask_collector"}};
const YuzuSessionCollector kSessionCollectors[] = {
    {"ask_collector", kAllOs, ask_collector, "ask_result", "ask_cancel"},
    {"tick_collector", kAllOs, tick_collector, "tick_result", "tick_switch"}};
const char* const kStorageKeys[] = {"fixture_pref", nullptr};

} // namespace

class SessionFixturePlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return kName; }
    std::string_view version() const noexcept override { return "0.0.0-test"; }
    std::string_view description() const noexcept override {
        return "Fixture plugin declaring session bridge tables";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"ask",        "local",       "ask_result", "ask_cancel",
                                     "tick_result", "tick_switch", nullptr};
        return acts;
    }

    const YuzuSessionAction* session_actions() const noexcept override { return kSessionActions; }
    size_t session_action_count() const noexcept override { return 1; }
    const YuzuSessionCollector* session_collectors() const noexcept override {
        return kSessionCollectors;
    }
    size_t session_collector_count() const noexcept override { return 2; }
    const char* const* session_storage_keys() const noexcept override { return kStorageKeys; }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        plugin_ = ctx.raw();
        g_init_context = plugin_;
        return {};
    }
    void shutdown(yuzu::PluginContext&) noexcept override {}
    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        ctx.write_output(std::format("echo|{}", action));
        const std::string mode{params.get("mode")};
        if (mode == "pref") {
            ctx.write_output(pref_row(plugin_));
        } else if (mode == "time_left") {
            ctx.write_output(std::format("left|{}", ctx.time_left_ms()));
        } else if (mode == "big") { // past the capture cap of a call
            const std::string line(1024, 'z');
            for (int i = 0; i < 1100; ++i)
                ctx.write_output(line);
        } else if (mode == "throw") {
            throw std::runtime_error("action failed");
        } else if (mode == "hold") { // until `release`
            const auto seen = g_releases.now();
            ctx.write_output("held|1");
            g_releases.wait_past_for(seen, std::chrono::seconds{2});
        } else if (mode == "release") {
            g_releases.release();
        } else if (mode == "config") {
            ctx.write_output(yuzu_ctx_get_config(plugin_, "agent.id") == nullptr ? "config|null"
                                                                                  : "config|set");
        } else if (mode == "write_pref") { // a write lands in the helper's memory store only
            yuzu::PluginContext{plugin_}.storage_set("fixture_pref", "plugin-wrote");
        }
        return 0;
    }

private:
    YuzuPluginContext* plugin_{nullptr};
};

YUZU_PLUGIN_EXPORT(SessionFixturePlugin)
