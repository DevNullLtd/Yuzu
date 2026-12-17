#include "command_secrets.hpp"

namespace yuzu::agent {

namespace {
// Lives here, not in the header, so the agent and the tests see ONE copy through
// libyuzu_agent_core.
thread_local const ScopedCommandSecrets* g_scope = nullptr;
} // namespace

ScopedCommandSecrets::ScopedCommandSecrets(std::string_view plugin, const CommandSecrets& secrets)
    : plugin_(plugin), secrets_(&secrets), prev_(g_scope) {
    g_scope = this;
}

ScopedCommandSecrets::~ScopedCommandSecrets() {
    g_scope = prev_;
}

const char* current_command_secret(std::string_view plugin, std::string_view key) noexcept {
    return g_scope != nullptr ? g_scope->lookup(plugin, key) : nullptr;
}

} // namespace yuzu::agent
