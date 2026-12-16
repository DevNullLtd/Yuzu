#pragma once
/// @file files_actions.hpp
/// The file actions of the plugin (files_actions.cpp), as free functions.

#include <yuzu/plugin.hpp>

#include <string_view>

namespace yuzu::filesystem {

/// Build the reserved-path set (the agent's own data dir, log and key paths) from the plugin
/// config. Call once, before any action runs: an action called first refuses nothing extra.
void init_reserved_set(yuzu::PluginContext& ctx);

/// Run one file action. An unknown action writes one line and returns 1.
int execute_file_action(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params);

} // namespace yuzu::filesystem
