#pragma once
// Shared plumbing for the #8277 destination-guard dispatch tests: find a built agent plugin by
// name, load it, init it under a StandalonePluginContext carrying (or not) the endpoint-wide
// `agent.allow_loopback_destinations` opt-in, and run one action through LocalDispatcher.
// POSIX only: the plugins are loaded by path and the macOS/Windows legs are not built here.

#ifndef _WIN32

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"
#include "plugin_pin.hpp"
#include "test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::test::outbound {

namespace fs = std::filesystem;

#if defined(__APPLE__)
inline constexpr const char* kPluginExt = ".dylib";
#else
inline constexpr const char* kPluginExt = ".so";
#endif

inline fs::path find_plugin(const std::string& name) {
    const std::string lib = name + kPluginExt;
    std::vector<fs::path> candidates;
    if (auto* root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        candidates.emplace_back(fs::path{root} / "agents" / "plugins" / name / lib);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / name / lib);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / name / lib);
    candidates.emplace_back(fs::path{"build-linux"} / "agents" / "plugins" / name / lib);
    candidates.emplace_back(fs::path{"build-macos"} / "agents" / "plugins" / name / lib);
    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

/// True when the plugin library was built (netprobe is built only with build_examples).
inline bool plugin_present(const std::string& name) { return !find_plugin(name).empty(); }

/// A plugin init()'d under a config map; shut down in the destructor. The DSO is pinned, so it
/// stays mapped after the handle closes (#7872: discovery's hostname lookup runs on a bounded
/// helper that can still be in plugin code when the test case ends). Plugin statics therefore
/// persist across LoadedSink instances: each plugin's init() must set whatever state it reads.
class LoadedSink {
  public:
    LoadedSink(const std::string& name, bool allow_loopback)
        : ctx_(name, {{"agent.allow_loopback_destinations", allow_loopback ? "true" : "false"}}) {
        const auto path = find_plugin(name);
        REQUIRE_FALSE(path.empty()); // the plugin build is ordered ahead of this test (link_depends)
        auto h = yuzu::agent::PluginHandle::load(path);
        REQUIRE(h.has_value());
        handle_.emplace(std::move(*h));
        yuzu::test::pin_loaded_plugin(*handle_); // #7872: bounded helpers can outlive dlclose
        desc_ = handle_->descriptor();
        REQUIRE(desc_ != nullptr);
        REQUIRE(desc_->init != nullptr);
        REQUIRE(desc_->init(ctx_.get()) == 0);
    }
    ~LoadedSink() {
        if (desc_ != nullptr && desc_->shutdown != nullptr)
            desc_->shutdown(ctx_.get());
    }
    LoadedSink(const LoadedSink&) = delete;
    LoadedSink& operator=(const LoadedSink&) = delete;

    yuzu::agent::LocalDispatcher::Result run(std::string_view action,
                                             std::vector<YuzuParam> params) {
        return dispatcher_.run(desc_, action, params);
    }

  private:
    yuzu::agent::StandalonePluginContext ctx_;
    std::optional<yuzu::agent::PluginHandle> handle_;
    const YuzuPluginDescriptor* desc_{nullptr};
    yuzu::agent::LocalDispatcher dispatcher_;
};

} // namespace yuzu::test::outbound

#endif // !_WIN32
