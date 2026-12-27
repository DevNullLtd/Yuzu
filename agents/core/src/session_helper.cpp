// session_helper.cpp -- see session_helper.hpp. One reader thread takes frames and starts one worker
// per call or collector run; the calling thread supervises (idle, wedged call) on a condition
// variable, with no periodic wake-up. Everything the daemon sends is checked by the wire decoder; the
// plugin files it names are loaded by hash only.

#include "session_helper.hpp"

#include "local_dispatcher.hpp"
#include "session_bridge_route.hpp"

#include <session_bridge_wire.hpp>
#include <wire_utf8.hpp>
#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::agent {

// Defined in agent.cpp beside dispatch_with_capture; this file is its only caller (no public header,
// the same convention local_dispatcher.cpp uses).
int dispatch_in_session_helper(const YuzuPluginDescriptor* descriptor, const char* action,
                               const YuzuParam* params, std::size_t param_count,
                               std::string* capture_out, bool* truncated_out,
                               std::size_t capture_cap, YuzuResultStatus* result_status_out,
                               YuzuResultCompleteness* result_completeness_out,
                               std::string* result_provenance_out,
                               std::chrono::steady_clock::time_point deadline);

namespace detail {
class HelperLoop;
}

} // namespace yuzu::agent

/// One run of a collector (plugin.h). Held by the helper for the run only.
struct YuzuStreamContext {
    yuzu::agent::detail::HelperLoop* loop{nullptr};
    std::uint32_t id{0};
    std::int64_t expires_at{0};
    std::mutex mu; // guards everything below, and is held while the cancel callback runs
    bool cancelled{false};
    void (*on_cancel)(void*){nullptr};
    void* user{nullptr};
    std::size_t rows{0};
    std::size_t bytes{0};

    void cancel() {
        const std::lock_guard lock(mu);
        cancelled = true;
        if (on_cancel != nullptr) {
            const auto fn = std::exchange(on_cancel, nullptr); // at most once
            try { // a plugin's callback never unwinds into the frame handler or the shutdown sweep
                fn(user);
            } catch (...) { // NOLINT(bugprone-empty-catch) -- the run is cancelled either way
            }
        }
    }
};

namespace yuzu::agent::detail {

namespace wire = yuzu::shared::session_wire;
using SteadyTime = std::chrono::steady_clock::time_point;

constexpr std::chrono::seconds kPipeWriteBound{5};

inline std::span<const std::byte> bytes_of(std::string_view s) {
    return std::as_bytes(std::span{s.data(), s.size()});
}

struct LoadedPlugin {
    PluginHandle handle;
    std::unique_ptr<StandalonePluginContext> context;
    SessionDeclarations decl;
    std::string name;
};

struct Worker {
    std::thread thread;
    std::shared_ptr<std::atomic<bool>> done;
};

class HelperLoop : public std::enable_shared_from_this<HelperLoop> {
public:
    HelperLoop(HelperChannel& channel, const HelperTimes& times)
        : channel_{channel}, times_{times} {}

    HelperExit run();

    /// One row of a collector, to the daemon; false when it could not be sent within the bound.
    bool send_row(std::uint32_t id, std::string_view text) {
        return send_frame({id, wire::Row{std::string{text}}});
    }

private:
    bool send_frame(const wire::Frame& frame) {
        const auto bytes = wire::encode_frame(frame);
        if (!bytes)
            return false;
        const std::lock_guard lock(send_mu_);
        const ChannelStatus sent = channel_.send(bytes_of(*bytes), now() + kPipeWriteBound);
        if (sent == ChannelStatus::timeout)
            channel_.close(); // a partly written frame leaves the pipe unusable
        return sent == ChannelStatus::ok;
    }

    static SteadyTime now() { return std::chrono::steady_clock::now(); }

    void stop(HelperEnd end) {
        {
            const std::lock_guard lock(mu_);
            if (!stop_) {
                stop_ = true;
                end_ = end;
            }
        }
        wake_.notify_all();
    }

    void load_plugins(const wire::Hello& hello);
    void install_snapshot(LoadedPlugin& plugin, const std::vector<wire::KeyValue>& kv);
    void read_loop();
    bool handle(wire::Frame&& frame);
    bool on_call(std::uint32_t id, wire::Call&& call);
    bool on_stream(std::uint32_t id, wire::StreamStart&& start);
    void run_call(std::uint32_t id, const LoadedPlugin& plugin, const wire::Call& call,
                  SteadyTime deadline) noexcept;
    void run_stream(std::uint32_t id, const LoadedPlugin& plugin,
                    const YuzuSessionCollector& collector, const wire::StreamStart& start,
                    YuzuStreamContext& ctx) noexcept;
    /// Start `job` on a worker. False when the loop is already stopping.
    bool spawn(std::function<void()> job);
    void finish(std::uint32_t id);
    void cancel_all_runs();
    void shut_plugins_down();

    HelperChannel& channel_;
    const HelperTimes times_;
    std::mutex send_mu_;
    std::unique_ptr<KvStore> memory_;
    std::map<std::string, LoadedPlugin, std::less<>> plugins_;
    std::thread reader_;

    std::mutex mu_; // guards what follows
    std::condition_variable wake_;
    bool stop_{false};
    HelperEnd end_{HelperEnd::channel_closed};
    int active_{0};
    SteadyTime last_activity_{};
    std::map<std::uint32_t, SteadyTime> calls_; // running calls and the time the daemon allows them
    std::map<std::uint32_t, std::shared_ptr<YuzuStreamContext>> runs_;
    std::list<Worker> workers_;
};

void HelperLoop::load_plugins(const wire::Hello& hello) {
    auto opened = KvStore::open(":memory:"); // an empty parent path: no directory, no file
    if (!opened) {
        spdlog::error("session helper: no in-memory store ({})", opened.error().message);
        return;
    }
    memory_ = std::make_unique<KvStore>(std::move(*opened));
    std::vector<ListedPlugin> listed;
    for (const auto& file : hello.plugins) {
        const std::u8string path{file.path.begin(), file.path.end()};
        listed.push_back({std::filesystem::path{path}, file.sha256});
    }
    auto result = PluginLoader::load_listed(listed);
    for (const auto& error : result.errors)
        spdlog::warn("session helper: {} not loaded: {}", error.path, error.reason);
    for (auto& handle : result.loaded) {
        const YuzuPluginDescriptor* desc = handle.descriptor();
        const SessionDeclarations decl = session_declarations(desc);
        if (!has_host_session_entry(decl)) {
            spdlog::warn("session helper: {} declares nothing for this OS; unloaded", desc->name);
            continue; // the handle goes out of scope and unloads the library
        }
        // Storage lands in the memory store and vanishes; config reads answer null; no triggers.
        auto context =
            std::make_unique<StandalonePluginContext>(desc->name, std::unordered_map<std::string, std::string>{},
                                                      memory_.get());
        if (desc->init != nullptr && desc->init(context->get()) != 0) {
            spdlog::warn("session helper: {} failed to initialise; unloaded", desc->name);
            continue;
        }
        std::string name = desc->name;
        plugins_.emplace(name, LoadedPlugin{std::move(handle), std::move(context), decl, name});
    }
}

/// The ONE live mirror of the daemon's values for the plugin's storage keys: every key it sent is
/// set, every declared key it did not send is gone, and nothing else is ever written.
void HelperLoop::install_snapshot(LoadedPlugin& plugin, const std::vector<wire::KeyValue>& kv) {
    for (const char* key : plugin.decl.storage_keys) {
        const auto it = std::ranges::find(kv, std::string_view{key}, &wire::KeyValue::key);
        if (it != kv.end())
            memory_->set(plugin.name, key, it->value);
        else
            memory_->del(plugin.name, key);
    }
}

HelperExit HelperLoop::run() {
    HelperExit out;
    // The first frame, and only the first, is Hello.
    const auto first = read_frame(channel_, now() + times_.idle);
    std::optional<wire::Frame> frame;
    if (first)
        if (auto decoded = wire::decode_frame(bytes_of(*first)))
            frame = std::move(*decoded);
    const auto* hello = frame ? std::get_if<wire::Hello>(&frame->body) : nullptr;
    if (hello == nullptr) {
        channel_.close();
        out.end = HelperEnd::protocol_error;
        return out;
    }
    load_plugins(*hello);

    wire::HelloAck ack;
    for (const auto& [name, plugin] : plugins_)
        ack.names.push_back(name);
    if (!memory_ || !send_frame({0, std::move(ack)})) {
        channel_.close();
        out.end = HelperEnd::channel_closed;
        return out;
    }

    {
        const std::lock_guard lock(mu_);
        last_activity_ = now();
    }
    reader_ = std::thread([this] { read_loop(); });

    std::unique_lock lock(mu_);
    while (!stop_) {
        // Sleep to the one moment something could need doing; with work in hand and no call
        // deadline there is nothing to wait for but a frame or a worker's end.
        SteadyTime until = (SteadyTime::max)();
        if (active_ == 0)
            until = last_activity_ + times_.idle;
        for (const auto& [id, deadline] : calls_)
            until = (std::min)(until, deadline + times_.call_grace);
        if (until == (SteadyTime::max)())
            wake_.wait(lock);
        else if (wake_.wait_until(lock, until) == std::cv_status::no_timeout)
            continue;
        if (stop_)
            break;
        const SteadyTime t = now();
        const bool wedged = std::ranges::any_of(
            calls_, [&](const auto& call) { return t >= call.second + times_.call_grace; });
        if (wedged || (active_ == 0 && t >= last_activity_ + times_.idle)) {
            stop_ = true;
            end_ = wedged ? HelperEnd::wedged : HelperEnd::idle;
        }
    }
    out.end = end_;
    lock.unlock();

    if (out.end == HelperEnd::idle)
        (void)send_frame({0, wire::HelperBye{}});
    channel_.close(); // wakes the reader
    reader_.join();
    cancel_all_runs();

    lock.lock();
    for (auto& worker : workers_) {
        if (worker.done->load())
            worker.thread.join();
        else
            out.workers.push_back(std::move(worker.thread));
    }
    workers_.clear();
    const bool quiet = out.workers.empty();
    lock.unlock();
    if (quiet)
        shut_plugins_down();
    return out;
}

void HelperLoop::read_loop() {
    try {
        for (;;) {
            auto bytes = read_frame(channel_, (SteadyTime::max)());
            if (!bytes) {
                stop(bytes.error() == FrameReadError::bad_length ? HelperEnd::protocol_error
                                                                  : HelperEnd::channel_closed);
                return;
            }
            auto frame = wire::decode_frame(bytes_of(*bytes));
            if (!frame) {
                stop(HelperEnd::protocol_error);
                return;
            }
            {
                const std::lock_guard lock(mu_);
                last_activity_ = now();
            }
            if (!handle(std::move(*frame)))
                return;
        }
    } catch (const std::exception& e) {
        spdlog::error("session helper: reading failed: {}", e.what());
    } catch (...) {
        spdlog::error("session helper: reading failed");
    }
    stop(HelperEnd::protocol_error);
}

/// False when the loop must end (it has been told why).
bool HelperLoop::handle(wire::Frame&& frame) {
    const std::uint32_t id = frame.id;
    if (auto* call = std::get_if<wire::Call>(&frame.body))
        return on_call(id, std::move(*call));
    if (auto* start = std::get_if<wire::StreamStart>(&frame.body))
        return on_stream(id, std::move(*start));
    if (std::holds_alternative<wire::Cancel>(frame.body)) {
        std::shared_ptr<YuzuStreamContext> run;
        {
            const std::lock_guard lock(mu_);
            if (const auto it = runs_.find(id); it != runs_.end())
                run = it->second;
        }
        if (run) // a call has no cancel channel in the C ABI: its Cancel is only a hint
            run->cancel();
        return true;
    }
    // Bye ends it; a second Hello, or a frame only the helper sends, is a protocol error.
    stop(std::holds_alternative<wire::Bye>(frame.body) ? HelperEnd::channel_closed
                                                       : HelperEnd::protocol_error);
    return false;
}

bool HelperLoop::spawn(std::function<void()> job) {
    const std::lock_guard lock(mu_);
    if (stop_)
        return false;
    for (auto it = workers_.begin(); it != workers_.end();) { // reap the finished
        if (it->done->load()) {
            it->thread.join();
            it = workers_.erase(it);
        } else {
            ++it;
        }
    }
    // The node exists before the thread does, so a running thread is never outside a node;
    // splice neither allocates nor throws.
    std::list<Worker> fresh;
    Worker& worker = fresh.emplace_back();
    worker.done = std::make_shared<std::atomic<bool>>(false);
    worker.thread = std::thread{[job = std::move(job), done = worker.done] {
        job();
        done->store(true);
    }};
    workers_.splice(workers_.end(), fresh);
    return true;
}

void HelperLoop::finish(std::uint32_t id) {
    {
        const std::lock_guard lock(mu_);
        --active_;
        last_activity_ = now();
        calls_.erase(id);
        runs_.erase(id);
    }
    wake_.notify_all();
}

bool HelperLoop::on_call(std::uint32_t id, wire::Call&& call) {
    const auto it = plugins_.find(call.plugin);
    if (it == plugins_.end()) {
        (void)send_frame({id, wire::Result{1, YUZU_RESULT_STATUS_UNAVAILABLE,
                                           YUZU_RESULT_COMPLETENESS_PARTIAL, 0,
                                           "bridge:not_a_session_action",
                                           "status|error|not a session action"}});
        return true;
    }
    LoadedPlugin& plugin = it->second;
    const SteadyTime deadline = now() + std::chrono::seconds{call.deadline_s};
    {
        const std::lock_guard lock(mu_);
        if (calls_.contains(id) || runs_.contains(id)) {
            stop_ = true;
            end_ = HelperEnd::protocol_error;
            wake_.notify_all();
            return false;
        }
        ++active_;
        calls_.emplace(id, deadline);
    }
    wake_.notify_all(); // the supervisor now has this call's deadline to keep
    // In frame order, BEFORE this call's worker starts: it never reads an older snapshot.
    install_snapshot(plugin, call.kv);
    const auto self = shared_from_this();
    if (!spawn([self, id, &plugin, c = std::move(call), deadline] {
            self->run_call(id, plugin, c, deadline);
        })) {
        finish(id);
        return false;
    }
    return true;
}

void HelperLoop::run_call(std::uint32_t id, const LoadedPlugin& plugin, const wire::Call& call,
                          SteadyTime deadline) noexcept {
    std::string capture;
    std::string provenance;
    bool truncated = false;
    YuzuResultStatus status = YUZU_RESULT_STATUS_UNDECLARED;
    YuzuResultCompleteness completeness = YUZU_RESULT_COMPLETENESS_UNKNOWN;
    int rc = 1;
    try {
        std::vector<YuzuParam> params;
        for (const auto& p : call.params)
            params.push_back({p.key.c_str(), p.value.c_str()});
        // The same firewall execute_command_task has: a throw is a failed call, not a dead helper.
        rc = dispatch_in_session_helper(plugin.handle.descriptor(), call.action.c_str(),
                                        params.data(), params.size(), &capture, &truncated,
                                        wire::kCallCaptureCap, &status, &completeness,
                                        &provenance, deadline);
    } catch (...) {
        rc = 1;
        capture = "status|error|plugin threw exception";
        truncated = false;
        status = YUZU_RESULT_STATUS_UNAVAILABLE;
        completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        provenance = "bridge:plugin_exception";
    }
    try {
        // The capture is bounded to the call's cap plus the host's sentinel; the frame still has
        // to fit, so a larger one is cut and says so, never refused.
        if (capture.size() > wire::kResultOutputMax) {
            capture.resize(yuzu::shared::utf8_prefix_len(capture, wire::kResultOutputMax));
            truncated = true;
        }
        provenance.resize(yuzu::shared::utf8_prefix_len(provenance, wire::kMaxProvenanceBytes));
        (void)send_frame({id, wire::Result{static_cast<std::int32_t>(rc),
                                           static_cast<std::uint8_t>(status),
                                           static_cast<std::uint8_t>(completeness),
                                           static_cast<std::uint8_t>(truncated), provenance,
                                           capture}});
    } catch (...) { // NOLINT(bugprone-empty-catch) -- the daemon's deadline settles the call
    }
    finish(id);
}

bool HelperLoop::on_stream(std::uint32_t id, wire::StreamStart&& start) {
    const auto it = plugins_.find(start.plugin);
    const YuzuSessionCollector* collector = nullptr;
    if (it != plugins_.end())
        for (const auto& c : it->second.decl.collectors)
            if ((c.os_mask & kHostSessionOs) != 0 && std::string_view{c.name} == start.collector)
                collector = &c;
    if (collector == nullptr) {
        (void)send_frame({id, wire::StreamEnd{YUZU_COLLECT_RETRY}});
        return true;
    }
    LoadedPlugin& plugin = it->second;
    auto run = std::make_shared<YuzuStreamContext>();
    run->loop = this;
    run->id = id;
    run->expires_at = start.expires_at;
    {
        const std::lock_guard lock(mu_);
        if (calls_.contains(id) || runs_.contains(id)) {
            stop_ = true;
            end_ = HelperEnd::protocol_error;
            wake_.notify_all();
            return false;
        }
        ++active_;
        runs_.emplace(id, run);
    }
    wake_.notify_all();
    install_snapshot(plugin, start.kv);
    const auto self = shared_from_this();
    if (!spawn([self, id, &plugin, collector, s = std::move(start), run] {
            self->run_stream(id, plugin, *collector, s, *run);
        })) {
        finish(id);
        return false;
    }
    return true;
}

void HelperLoop::run_stream(std::uint32_t id, const LoadedPlugin& plugin,
                            const YuzuSessionCollector& collector, const wire::StreamStart& start,
                            YuzuStreamContext& ctx) noexcept {
    int rc = YUZU_COLLECT_RETRY;
    try {
        std::vector<YuzuParam> params;
        for (const auto& p : start.params)
            params.push_back({p.key.c_str(), p.value.c_str()});
        rc = collector.run(plugin.context->get(), &ctx, params.data(), params.size());
    } catch (...) {
        rc = YUZU_COLLECT_RETRY;
    }
    try {
        (void)send_frame({id, wire::StreamEnd{wire::clamp_collect_rc(rc)}});
    } catch (...) { // NOLINT(bugprone-empty-catch) -- a closed channel ends the run on the daemon's side
    }
    finish(id);
}

void HelperLoop::cancel_all_runs() {
    std::vector<std::shared_ptr<YuzuStreamContext>> runs;
    {
        const std::lock_guard lock(mu_);
        for (const auto& [id, run] : runs_)
            runs.push_back(run);
    }
    for (const auto& run : runs)
        run->cancel();
}

void HelperLoop::shut_plugins_down() {
    for (auto& [name, plugin] : plugins_)
        if (const auto* desc = plugin.handle.descriptor(); desc->shutdown != nullptr)
            desc->shutdown(plugin.context->get());
}

} // namespace yuzu::agent::detail

namespace yuzu::agent {

HelperExit run_session_helper(HelperChannel& channel, const HelperTimes& times) {
    // Shared with every worker, so the loop's state outlives a return that leaves workers running.
    return std::make_shared<detail::HelperLoop>(channel, times)->run();
}

namespace {
// A counted row, given back unless it was sent.
struct RowCharge {
    YuzuStreamContext& stream;
    std::size_t bytes;
    bool sent{false};
    ~RowCharge() {
        if (sent)
            return;
        const std::lock_guard lock(stream.mu);
        --stream.rows;
        stream.bytes -= bytes;
    }
};
} // namespace

// The yuzu_stream_* half of the plugin ABI (plugin.h), implemented by the host that runs a collector.
extern "C" {

YUZU_EXPORT int yuzu_stream_emit(YuzuStreamContext* stream, const char* row) {
    if (stream == nullptr || row == nullptr)
        return 1;
    try { // C ABI boundary: nothing unwinds into the plugin; the call is refused instead
        const std::string_view text{row};
        if (text.size() > YUZU_STREAM_MAX_ROW_BYTES)
            return 1;
        {
            const std::lock_guard lock(stream->mu);
            if (stream->cancelled || stream->rows >= YUZU_STREAM_MAX_ROWS ||
                stream->bytes + text.size() > YUZU_STREAM_MAX_BYTES)
                return 1;
            ++stream->rows;
            stream->bytes += text.size();
        }
        // The daemon enforces the same budgets again; these only tell the plugin first.
        RowCharge charge{*stream, text.size()};
        charge.sent = stream->loop->send_row(stream->id, text);
        return charge.sent ? 0 : 1;
    } catch (...) {
        return 1;
    }
}

YUZU_EXPORT int64_t yuzu_stream_expires_at(YuzuStreamContext* stream) {
    return stream == nullptr ? 0 : stream->expires_at;
}

YUZU_EXPORT int yuzu_stream_on_cancel(YuzuStreamContext* stream, void (*fn)(void* user),
                                      void* user) {
    if (stream == nullptr)
        return 1;
    try { // C ABI boundary: nothing unwinds into the plugin; the call is refused instead
        const std::lock_guard lock(stream->mu); // clearing waits for a call of fn in progress
        if (fn != nullptr && stream->cancelled) {
            fn(user); // already cancelled: at once
            return 0;
        }
        stream->on_cancel = fn;
        stream->user = fn != nullptr ? user : nullptr;
        return 0;
    } catch (...) {
        return 1;
    }
}

} // extern "C"

} // namespace yuzu::agent
