#pragma once

/// @file server_four_eyes_options.hpp
/// CLI/env registration for the four-eyes (two-person integrity) flags, ADR-1009 P1. Split out of
/// `main.cpp` so `test_four_eyes_state.cpp` pins the names, env spellings and defaults (same
/// shape as `server_gateway_peer_options.hpp`). The names appear in the boot refusal message
/// (`four_eyes_state.cpp`) and in `docs/user-manual/four-eyes.md`.
///
/// Both flags are bound to the `bool` itself, never to an `->each()` callback: CLI11 runs
/// `each` for an environment value too, so `=0` or `=false` would switch it ON.

#include <CLI/CLI.hpp>

#include <string_view>

#include <yuzu/server/server.hpp>

namespace yuzu::server {

inline constexpr std::string_view kFourEyesMandatoryFlag = "--four-eyes-mandatory";
inline constexpr std::string_view kFourEyesMandatoryEnv{"YUZU_FOUR_EYES_MANDATORY"};
inline constexpr std::string_view kFourEyesAcknowledgeDisableFlag =
    "--four-eyes-acknowledge-disable";
inline constexpr std::string_view kFourEyesAcknowledgeDisableEnv{
    "YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE"};

inline void register_four_eyes_options(CLI::App& app, Config& cfg) {
    app.add_flag(std::string{kFourEyesMandatoryFlag}, cfg.four_eyes_mandatory,
                 "PREVIEW, do not enable in production. Require a second person's approval for "
                 "every action that changes a device. This build has no way to approve one yet, "
                 "so with this on every such action is refused, except three system pushes "
                 "(__guard__.push_rules, asset_tags.sync, __sync__.settings) and the "
                 "re-apply of a device quarantine the server has already stored (see "
                 "docs/user-manual/four-eyes.md). Turning it on is recorded in the "
                 "database; a later start without it refuses to start unless "
                 "--four-eyes-acknowledge-disable is also given.")
        ->envname(std::string{kFourEyesMandatoryEnv});
    app.add_flag(std::string{kFourEyesAcknowledgeDisableFlag}, cfg.four_eyes_acknowledge_disable,
                 "Turn four-eyes OFF in the database when it was turned on by an earlier start. "
                 "Writes a critical audit row and raises an alert. Does nothing when four-eyes is "
                 "already off. Ignored when --four-eyes-mandatory is also given.")
        ->envname(std::string{kFourEyesAcknowledgeDisableEnv});
}

} // namespace yuzu::server
