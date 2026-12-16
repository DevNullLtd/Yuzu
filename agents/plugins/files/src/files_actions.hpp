#pragma once
/// @file files_actions.hpp
/// The file actions of the plugin (files_actions.cpp), as free functions.

#include <yuzu/plugin.hpp>

#include <cstddef>
#include <functional>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::filesystem {

/// The number of actions on one path that this file declares and runs.
inline constexpr std::size_t kFileActionCount = 15;
/// Their capability declarations, in the order of the plugin's action list.
[[nodiscard]] std::span<const YuzuActionDescriptor, kFileActionCount>
file_action_descriptors() noexcept;

/// Build the reserved-path set (the agent's own data dir, log and key paths) from the plugin
/// config. Call once, before any action runs: an action called first refuses nothing extra.
void init_reserved_set(yuzu::PluginContext& ctx);

/// The reserved-path refusal for one search slice: the agent's own secrets, judged as every file action judges
/// them, with a walk cache of its own. Anything it cannot decide is reserved.
[[nodiscard]] std::function<bool(const std::string& path)> make_reserved_check();

/// Run one file action. An unknown action writes one line and returns 1.
int execute_file_action(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params);

} // namespace yuzu::filesystem
